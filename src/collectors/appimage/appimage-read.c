/* SPDX-License-Identifier: GPL-3.0-only */
#include "appimage-read.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>

#define MAX_SECTIONS    4096
#define MAX_STRTAB      65536
#define META_MAX        8192     /* a squashfs metadata block, uncompressed */
#define SIG_MAX         1024
#define KEY_MAX         8192

static unsigned le16(const unsigned char *p) { return (unsigned)p[0] | (unsigned)p[1] << 8; }
static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

/* Reads exactly len bytes at off, if they all lie inside the file. */
static int read_at(int fd, long long size, unsigned long long off, void *buf, size_t len)
{
    if (off > (unsigned long long)size || len > (unsigned long long)size - off)
        return 0;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, (char *)buf + done, len - done, (off_t)(off + done));
        if (n <= 0)
            return 0;
        done += (size_t)n;
    }
    return 1;
}

static int any_nonzero(const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0)
            return 1;
    return 0;
}

/* The section's name against a fixed one, inside the string table. */
static int name_is(const unsigned char *strtab, size_t strsz, uint32_t at, const char *want)
{
    size_t n = strlen(want);
    if (at >= strsz || strsz - at < n + 1)
        return 0;
    return memcmp(strtab + at, want, n) == 0 && strtab[at + n] == 0;
}

/* The root directory's modification time, from the squashfs at base. */
static void read_built(int fd, long long size, unsigned long long base, gaudit_ai_info *out)
{
    unsigned char sb[96];
    out->built = -1;
    out->built_status = GAUDIT_AI_BUILT_UNREADABLE;
    if (!read_at(fd, size, base, sb, sizeof sb))
        return;
    if (le32(sb) != 0x73717368u)      /* "hsqs" */
        return;
    if (le16(sb + 28) != 4 || le16(sb + 30) != 0)
        return;
    int comp = (int)le16(sb + 20);
    out->compression = comp;
    if (comp != 1 && comp != 6) {
        out->built_status = GAUDIT_AI_BUILT_UNSUPPORTED;
        return;
    }
    uint64_t root = le64(sb + 32);
    uint64_t inode_table = le64(sb + 64);
    uint64_t block = root >> 16;
    unsigned inode_off = (unsigned)(root & 0xffff);
    if (inode_table > (unsigned long long)size || block > (unsigned long long)size
        || inode_off >= META_MAX)
        return;
    unsigned long long at = base + inode_table + block;
    unsigned char hdr[2];
    if (!read_at(fd, size, at, hdr, 2))
        return;
    unsigned h = le16(hdr);
    int stored = (h & 0x8000) != 0;
    size_t csize = h & 0x7fff;
    if (csize == 0 || csize > META_MAX)
        return;
    unsigned char in[META_MAX], plain[META_MAX];
    if (!read_at(fd, size, at + 2, in, csize))
        return;
    size_t plen = 0;
    if (stored) {
        memcpy(plain, in, csize);
        plen = csize;
    } else if (comp == 1) {
        uLongf dl = META_MAX;
        if (uncompress(plain, &dl, in, (uLong)csize) != Z_OK)
            return;
        plen = dl;
    } else {
        size_t r = ZSTD_decompress(plain, META_MAX, in, csize);
        if (ZSTD_isError(r))
            return;
        plen = r;
    }
    if (inode_off + 12 > plen)
        return;
    unsigned type = le16(plain + inode_off);
    if (type != 1 && type != 8)       /* a basic or an extended directory */
        return;
    uint32_t mtime = le32(plain + inode_off + 8);
    if (mtime == 0) {
        out->built_status = GAUDIT_AI_BUILT_NONE;
        return;
    }
    out->built = (long long)mtime;
    out->built_status = GAUDIT_AI_BUILT_OK;
}


/* --- The files inside the squashfs ---------------------------------------
 *
 * Squashfs 4.0, read as far as needed to take a few small files out: the
 * root directory, the directories on the way, and the files themselves. Every
 * offset is checked against the file's size, every read has a limit, a link is
 * followed only inside the filesystem and at most eight times, and anything
 * that does not hold gives nothing. */

#define SQ_BLOCK_MAX   (1u << 20)   /* a data block, uncompressed */
#define SQ_FILE_MAX    65536        /* the largest file taken out */
#define SQ_DIR_ENTRIES 20000
#define SQ_NAME_MAX    255

typedef struct {
    int fd;
    long long size;
    unsigned long long base;
    int comp;
    uint32_t block_size;
    uint64_t inode_table, dir_table, frag_table;
    uint32_t frag_count;
    uint64_t root;
} Sq;

typedef struct {
    unsigned type;
    /* directory */
    uint32_t dir_block;
    unsigned dir_off;
    uint32_t dir_size;
    /* file */
    uint64_t blocks_start, file_size;
    uint32_t frag_index, block_offset;
    unsigned n_blocks;
    uint32_t sizes[16];
    /* symlink */
    char target[SQ_NAME_MAX + 1];
} Inode;

static unsigned char sq_in[SQ_BLOCK_MAX + 8];

static int decompress(int comp, const unsigned char *in, size_t inlen, unsigned char *out, size_t cap,
                      size_t *outlen)
{
    if (comp == 1) {
        uLongf dl = cap;
        if (uncompress(out, &dl, in, (uLong)inlen) != Z_OK)
            return 0;
        *outlen = dl;
        return 1;
    }
    if (comp == 6) {
        size_t r = ZSTD_decompress(out, cap, in, inlen);
        if (ZSTD_isError(r))
            return 0;
        *outlen = r;
        return 1;
    }
    return 0;
}

/* A cursor over a run of metadata blocks (the inode table or the directory table). */
typedef struct {
    Sq *sq;
    uint64_t table, block_off;
    unsigned off;
    unsigned char buf[META_MAX];
    size_t len, csize;
    int loaded;
    unsigned blocks;
} Cursor;

static int cur_load(Cursor *c)
{
    Sq *sq = c->sq;
    unsigned long long at = sq->base + c->table + c->block_off;
    unsigned char hdr[2];
    if (c->blocks++ > 64 || !read_at(sq->fd, sq->size, at, hdr, 2))
        return 0;
    unsigned h = le16(hdr);
    size_t csize = h & 0x7fff;
    if (csize == 0 || csize > META_MAX || !read_at(sq->fd, sq->size, at + 2, sq_in, csize))
        return 0;
    if (h & 0x8000) {
        memcpy(c->buf, sq_in, csize);
        c->len = csize;
    } else if (!decompress(sq->comp, sq_in, csize, c->buf, META_MAX, &c->len)) {
        return 0;
    }
    c->csize = csize;
    c->loaded = 1;
    return 1;
}

static int cur_open(Cursor *c, Sq *sq, uint64_t table, uint64_t block_off, unsigned off)
{
    memset(c, 0, sizeof *c);
    c->sq = sq;
    c->table = table;
    c->block_off = block_off;
    c->off = off;
    return off < META_MAX && cur_load(c);
}

static int cur_read(Cursor *c, void *dst, size_t len)
{
    unsigned char *d = dst;
    while (len > 0) {
        if (c->off >= c->len) {
            c->block_off += 2 + c->csize;
            c->off = 0;
            if (!cur_load(c))
                return 0;
        }
        size_t n = c->len - c->off;
        if (n > len)
            n = len;
        memcpy(d, c->buf + c->off, n);
        c->off += (unsigned)n;
        d += n;
        len -= n;
    }
    return 1;
}

static int read_inode(Sq *sq, uint64_t ref, Inode *ino)
{
    Cursor *c = malloc(sizeof *c);
    int ok = 0;
    unsigned char h[160];
    if (c == NULL)
        return 0;
    memset(ino, 0, sizeof *ino);
    if (!cur_open(c, sq, sq->inode_table, ref >> 16, (unsigned)(ref & 0xffff)) || !cur_read(c, h, 16))
        goto done;
    ino->type = le16(h);
    switch (ino->type) {
    case 1:                              /* a basic directory */
        if (!cur_read(c, h + 16, 16))
            goto done;
        ino->dir_block = le32(h + 16);
        ino->dir_size = le16(h + 24);
        ino->dir_off = le16(h + 26);
        ok = 1;
        break;
    case 8:                              /* an extended directory */
        if (!cur_read(c, h + 16, 24))
            goto done;
        ino->dir_size = le32(h + 20);
        ino->dir_block = le32(h + 24);
        ino->dir_off = le16(h + 34);
        ok = 1;
        break;
    case 2:                              /* a basic file */
    case 9: {                            /* an extended file */
        size_t fixed = ino->type == 2 ? 32 : 56;
        if (!cur_read(c, h + 16, fixed - 16))
            goto done;
        if (ino->type == 2) {
            ino->blocks_start = le32(h + 16);
            ino->frag_index = le32(h + 20);
            ino->block_offset = le32(h + 24);
            ino->file_size = le32(h + 28);
        } else {
            ino->blocks_start = le64(h + 16);
            ino->file_size = le64(h + 24);
            ino->frag_index = le32(h + 44);
            ino->block_offset = le32(h + 48);
        }
        if (ino->file_size > SQ_FILE_MAX || sq->block_size == 0)
            goto done;
        unsigned n = (unsigned)(ino->file_size / sq->block_size);
        if (ino->frag_index == 0xffffffffu && ino->file_size % sq->block_size != 0)
            n++;
        if (n > 16)
            goto done;
        ino->n_blocks = n;
        for (unsigned i = 0; i < n; i++) {
            unsigned char w[4];
            if (!cur_read(c, w, 4))
                goto done;
            ino->sizes[i] = le32(w);
        }
        ok = 1;
        break;
    }
    case 3:                              /* a symbolic link */
    case 10: {
        if (!cur_read(c, h + 16, 8))
            goto done;
        uint32_t tl = le32(h + 20);
        if (tl == 0 || tl > SQ_NAME_MAX || !cur_read(c, ino->target, tl))
            goto done;
        ino->target[tl] = '\0';
        ok = strchr(ino->target, '\n') == NULL;
        break;
    }
    default:
        break;
    }
done:
    free(c);
    return ok;
}

typedef int (*dir_cb)(void *ctx, const char *name, uint64_t ref, unsigned type);

/* Each entry of a directory, until the callback says stop (non-zero). */
static int dir_each(Sq *sq, const Inode *dir, dir_cb cb, void *ctx)
{
    if ((dir->type != 1 && dir->type != 8) || dir->dir_size < 3)
        return 0;
    Cursor *c = malloc(sizeof *c);
    int found = 0;
    if (c == NULL)
        return 0;
    if (cur_open(c, sq, sq->dir_table, dir->dir_block, dir->dir_off)) {
        long long left = (long long)dir->dir_size - 3;
        unsigned entries = 0;
        while (left >= 12 && !found) {
            unsigned char hd[12];
            if (!cur_read(c, hd, 12))
                break;
            left -= 12;
            uint32_t count = le32(hd) + 1u;
            uint32_t start = le32(hd + 4);
            if (count > 256)
                break;
            for (uint32_t i = 0; i < count && left >= 8 && !found; i++) {
                unsigned char eh[8];
                char name[SQ_NAME_MAX + 2];
                if (entries++ > SQ_DIR_ENTRIES || !cur_read(c, eh, 8))
                    goto out;
                unsigned nl = le16(eh + 6) + 1u;
                if (nl > SQ_NAME_MAX || left < (long long)(8 + nl) || !cur_read(c, name, nl))
                    goto out;
                left -= 8 + nl;
                name[nl] = '\0';
                if (strchr(name, '/') != NULL || memchr(name, '\0', nl) != NULL)
                    continue;
                found = cb(ctx, name, ((uint64_t)start << 16) | le16(eh), le16(eh + 4));
            }
        }
    }
out:
    free(c);
    return found;
}

typedef struct {
    const char *want;
    uint64_t ref;
    unsigned type;
    int hit;
} FindCtx;

static int find_cb(void *p, const char *name, uint64_t ref, unsigned type)
{
    FindCtx *f = p;
    if (strcmp(name, f->want) != 0)
        return 0;
    f->ref = ref;
    f->type = type;
    f->hit = 1;
    return 1;
}

/* The inode a path leads to, from a directory, links followed inside the filesystem. */
static int resolve(Sq *sq, uint64_t start, const char *path, int depth, uint64_t *out)
{
    char copy[512];
    uint64_t cur = start;
    if (depth > 8 || strlen(path) >= sizeof copy)
        return 0;
    snprintf(copy, sizeof copy, "%s", path);
    if (copy[0] == '/')
        cur = sq->root;
    char *rest = copy;
    for (;;) {
        while (*rest == '/')
            rest++;
        if (*rest == '\0')
            break;
        char *slash = strchr(rest, '/');
        char part[SQ_NAME_MAX + 1];
        size_t pl = slash != NULL ? (size_t)(slash - rest) : strlen(rest);
        if (pl == 0 || pl > SQ_NAME_MAX)
            return 0;
        memcpy(part, rest, pl);
        part[pl] = '\0';
        rest += pl;
        if (strcmp(part, ".") == 0)
            continue;
        if (strcmp(part, "..") == 0)
            return 0;
        Inode dir;
        if (!read_inode(sq, cur, &dir))
            return 0;
        FindCtx f = { .want = part };
        dir_each(sq, &dir, find_cb, &f);
        if (!f.hit)
            return 0;
        if (f.type == 3) {                 /* a link: its target, then what is left */
            Inode l;
            char joined[512];
            if (!read_inode(sq, f.ref, &l) || (l.type != 3 && l.type != 10))
                return 0;
            if (snprintf(joined, sizeof joined, "%s%s", l.target, rest) >= (int)sizeof joined)
                return 0;
            return resolve(sq, cur, joined, depth + 1, out);
        }
        cur = f.ref;
    }
    *out = cur;
    return 1;
}

static int read_block(Sq *sq, unsigned long long at, uint32_t word, size_t cap, unsigned char *dst, size_t *len)
{
    size_t csize = word & 0xffffff;
    if (csize == 0) {                       /* a hole: zeros */
        if (cap > SQ_BLOCK_MAX)
            return 0;
        memset(dst, 0, cap);
        *len = cap;
        return 1;
    }
    if (csize > SQ_BLOCK_MAX || !read_at(sq->fd, sq->size, at, sq_in, csize))
        return 0;
    if (word & 0x1000000) {
        if (csize > cap)
            return 0;
        memcpy(dst, sq_in, csize);
        *len = csize;
        return 1;
    }
    return decompress(sq->comp, sq_in, csize, dst, cap, len);
}

/* A small file's bytes, at most cap, nothing more. */
static int read_file(Sq *sq, uint64_t ref, unsigned char *out, size_t cap, size_t *outlen)
{
    Inode f;
    if (!read_inode(sq, ref, &f) || (f.type != 2 && f.type != 9) || f.file_size > cap)
        return 0;
    size_t got = 0;
    unsigned long long at = sq->base + f.blocks_start;
    static unsigned char blk[SQ_BLOCK_MAX];
    for (unsigned i = 0; i < f.n_blocks; i++) {
        size_t want = f.file_size - got < sq->block_size ? (size_t)(f.file_size - got) : sq->block_size;
        size_t bl = 0;
        if (!read_block(sq, at, f.sizes[i], sq->block_size, blk, &bl) || bl < want)
            return 0;
        memcpy(out + got, blk, want);
        got += want;
        at += f.sizes[i] & 0xffffff;
    }
    if (got < f.file_size) {                /* the tail is in a fragment */
        if (f.frag_index == 0xffffffffu || f.frag_index >= sq->frag_count)
            return 0;
        unsigned char ptr[8], ent[16];
        uint64_t table_at = sq->frag_table + (uint64_t)(f.frag_index / 512) * 8;
        if (!read_at(sq->fd, sq->size, sq->base + table_at, ptr, 8))
            return 0;
        Cursor *c = malloc(sizeof *c);
        if (c == NULL)
            return 0;
        int ok = cur_open(c, sq, le64(ptr), 0, (f.frag_index % 512) * 16u) && cur_read(c, ent, 16);
        free(c);
        if (!ok)
            return 0;
        size_t tail = (size_t)(f.file_size - got), fl = 0;
        if (!read_block(sq, sq->base + le64(ent), le32(ent + 8), sq->block_size, blk, &fl)
            || f.block_offset > fl || tail > fl - f.block_offset)
            return 0;
        memcpy(out + got, blk + f.block_offset, tail);
        got += tail;
    }
    *outlen = got;
    return 1;
}

typedef struct {
    const char *suffix1, *suffix2;
    char name[SQ_NAME_MAX + 1];
    int hit;
} SuffixCtx;

static int ends_with(const char *s, const char *suffix)
{
    if (suffix == NULL || suffix[0] == '\0')
        return 0;
    size_t n = strlen(s), m = strlen(suffix);
    return n > m && strcmp(s + n - m, suffix) == 0;
}

static int suffix_cb(void *p, const char *name, uint64_t ref, unsigned type)
{
    SuffixCtx *s = p;
    (void)ref;
    if ((type != 2 && type != 3) || (!ends_with(name, s->suffix1) && !ends_with(name, s->suffix2)))
        return 0;
    snprintf(s->name, sizeof s->name, "%s", name);
    s->hit = 1;
    return 1;
}

/* The first file in a directory whose name ends in one of the suffixes. */
static int first_with_suffix(Sq *sq, const char *dirpath, const char *s1, const char *s2, char *name, size_t nl)
{
    uint64_t dref;
    Inode dir;
    if (!resolve(sq, sq->root, dirpath, 0, &dref) || !read_inode(sq, dref, &dir))
        return 0;
    SuffixCtx s = { .suffix1 = s1, .suffix2 = s2 };
    dir_each(sq, &dir, suffix_cb, &s);
    if (!s.hit || strlen(s.name) >= nl)
        return 0;
    snprintf(name, nl, "%s", s.name);
    return 1;
}

static int text_value_ok(const char *v, size_t max)
{
    size_t n = strlen(v);
    if (n == 0 || n > max)
        return 0;
    const unsigned char *p = (const unsigned char *)v;
    for (size_t i = 0; i < n;) {
        unsigned c = p[i];
        size_t extra = c < 0x80 ? 0 : (c & 0xe0) == 0xc0 ? 1 : (c & 0xf0) == 0xe0 ? 2 : (c & 0xf8) == 0xf0 ? 3 : 99;
        if (c < 0x20 || c == 0x7f || extra == 99 || (extra > 0 && (c == 0xc0 || c == 0xc1)))
            return 0;
        for (size_t k = 1; k <= extra; k++)
            if (i + k >= n || (p[i + k] & 0xc0) != 0x80)
                return 0;
        i += extra + 1;
    }
    return 1;
}

/* A value in a "Key=value" line of the [Desktop Entry] group, the unlocalized key only. */
static void desktop_values(const char *text, gaudit_ai_info *out)
{
    int in_entry = 0;
    for (const char *line = text; *line != '\0';) {
        const char *nl = strchr(line, '\n');
        size_t ll = nl != NULL ? (size_t)(nl - line) : strlen(line);
        char buf[300];
        if (ll > 0 && line[ll - 1] == '\r')
            ll--;
        if (ll < sizeof buf) {
            memcpy(buf, line, ll);
            buf[ll] = '\0';
            if (buf[0] == '[')
                in_entry = strcmp(buf, "[Desktop Entry]") == 0;
            else if (in_entry) {
                if (strncmp(buf, "Name=", 5) == 0 && out->name[0] == '\0' && text_value_ok(buf + 5, 120))
                    snprintf(out->name, sizeof out->name, "%s", buf + 5);
                else if (strncmp(buf, "X-AppImage-Version=", 19) == 0 && out->version[0] == '\0'
                         && text_value_ok(buf + 19, 60))
                    snprintf(out->version, sizeof out->version, "%s", buf + 19);
            }
        }
        if (nl == NULL)
            break;
        line = nl + 1;
    }
}

static int url_ok(const char *u)
{
    size_t n = strlen(u);
    if (n < 9 || n > 199 || (strncmp(u, "https://", 8) != 0 && strncmp(u, "http://", 7) != 0))
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)u[i];
        if (!(isalnum(c) || strchr("-._~:/?#@!$&'()*+,;=%", c) != NULL))
            return 0;
    }
    return 1;
}

/* <url type="homepage">...</url> in an AppStream file: found by text, never by evaluating anything. */
static void metainfo_homepage(const char *xml, gaudit_ai_info *out)
{
    for (const char *p = xml; (p = strstr(p, "<url")) != NULL; p += 4) {
        const char *gt = strchr(p, '>');
        if (gt == NULL)
            return;
        char tag[200];
        size_t tl = (size_t)(gt - p);
        if (tl >= sizeof tag)
            continue;
        memcpy(tag, p, tl);
        tag[tl] = '\0';
        if (strstr(tag, "type=\"homepage\"") == NULL && strstr(tag, "type='homepage'") == NULL)
            continue;
        const char *end = strstr(gt + 1, "</url>");
        if (end == NULL || end - (gt + 1) >= 200)
            return;
        char url[200];
        memcpy(url, gt + 1, (size_t)(end - (gt + 1)));
        url[end - (gt + 1)] = '\0';
        if (url_ok(url))
            snprintf(out->homepage, sizeof out->homepage, "%s", url);
        return;
    }
}

static int plain_ident(const char *v, size_t max)
{
    size_t n = strlen(v);
    if (n == 0 || n > max)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!(isalnum((unsigned char)v[i]) || v[i] == '.' || v[i] == '_' || v[i] == '-'))
            return 0;
    return 1;
}

/* resources/app-update.yml, as electron-builder writes it: provider, owner and repo, all plain. */
static void update_yml(const char *text, gaudit_ai_info *out)
{
    char provider[32] = "", owner[64] = "", repo[100] = "";
    for (const char *line = text; *line != '\0';) {
        const char *nl = strchr(line, '\n');
        size_t ll = nl != NULL ? (size_t)(nl - line) : strlen(line);
        char buf[200];
        if (ll > 0 && line[ll - 1] == '\r')
            ll--;
        if (ll < sizeof buf) {
            memcpy(buf, line, ll);
            buf[ll] = '\0';
            char *colon = strchr(buf, ':');
            if (colon != NULL && buf[0] != ' ' && buf[0] != '#') {
                *colon = '\0';
                char *v = colon + 1;
                while (*v == ' ')
                    v++;
                size_t vl = strlen(v);
                if (vl >= 2 && (v[0] == '\'' || v[0] == '"') && v[vl - 1] == v[0]) {
                    v[vl - 1] = '\0';
                    v++;
                }
                if (strcmp(buf, "provider") == 0 && strlen(v) < sizeof provider)
                    strcpy(provider, v);
                else if (strcmp(buf, "owner") == 0 && plain_ident(v, sizeof owner - 1))
                    strcpy(owner, v);
                else if (strcmp(buf, "repo") == 0 && plain_ident(v, sizeof repo - 1))
                    strcpy(repo, v);
            }
        }
        if (nl == NULL)
            break;
        line = nl + 1;
    }
    if (strcmp(provider, "github") == 0 && owner[0] != '\0' && repo[0] != '\0') {
        snprintf(out->gh_owner, sizeof out->gh_owner, "%s", owner);
        snprintf(out->gh_repo, sizeof out->gh_repo, "%s", repo);
    }
}

static int file_text(Sq *sq, const char *path, char *buf, size_t cap)
{
    uint64_t ref;
    size_t len = 0;
    unsigned char *tmp = malloc(SQ_FILE_MAX + 1);
    int ok = 0;
    if (tmp == NULL)
        return 0;
    if (resolve(sq, sq->root, path, 0, &ref) && read_file(sq, ref, tmp, SQ_FILE_MAX, &len) && len < cap
        && memchr(tmp, '\0', len) == NULL) {
        memcpy(buf, tmp, len);
        buf[len] = '\0';
        ok = 1;
    }
    free(tmp);
    return ok;
}

static void read_inside(int fd, long long size, unsigned long long base, gaudit_ai_info *out)
{
    unsigned char sb[96];
    if (!read_at(fd, size, base, sb, sizeof sb) || le32(sb) != 0x73717368u || le16(sb + 28) != 4
        || le16(sb + 30) != 0)
        return;
    Sq sq = { .fd = fd, .size = size, .base = base, .comp = (int)le16(sb + 20),
              .block_size = le32(sb + 12), .root = le64(sb + 32), .inode_table = le64(sb + 64),
              .dir_table = le64(sb + 72), .frag_table = le64(sb + 80), .frag_count = le32(sb + 16) };
    unsigned log = le16(sb + 22);
    if ((sq.comp != 1 && sq.comp != 6) || sq.block_size < 4096 || sq.block_size > SQ_BLOCK_MAX
        || log > 20 || (1u << log) != sq.block_size)
        return;
    static char text[SQ_FILE_MAX + 2];
    char name[SQ_NAME_MAX + 1], path[300];
    /* The desktop file at the root, then the metainfo, then an Electron app's update file. */
    if (first_with_suffix(&sq, "/", ".desktop", NULL, name, sizeof name) && file_text(&sq, name, text, sizeof text))
        desktop_values(text, out);
    if (first_with_suffix(&sq, "usr/share/metainfo", ".appdata.xml", ".metainfo.xml", name, sizeof name)) {
        snprintf(path, sizeof path, "usr/share/metainfo/%s", name);
        if (file_text(&sq, path, text, sizeof text))
            metainfo_homepage(text, out);
    }
    if (file_text(&sq, "resources/app-update.yml", text, sizeof text))
        update_yml(text, out);
}

gaudit_ai_status gaudit_ai_read(int fd, gaudit_ai_info *out)
{
    memset(out, 0, sizeof *out);
    out->built = -1;
    out->built_status = GAUDIT_AI_BUILT_UNREADABLE;
    out->status = GAUDIT_AI_NOT_APPIMAGE;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 64)
        return out->status;
    long long size = st.st_size;
    out->size = size;

    unsigned char d[64];
    if (!read_at(fd, size, 0, d, sizeof d))
        return out->status;
    if (memcmp(d, "\x7f" "ELF", 4) != 0 || d[8] != 'A' || d[9] != 'I')
        return out->status;
    if (d[10] == 1)
        return out->status = GAUDIT_AI_TYPE1;
    if (d[10] != 2)
        return out->status = GAUDIT_AI_OTHER_TYPE;

    out->status = GAUDIT_AI_MALFORMED;
    int is64 = d[4] == 2;
    if ((d[4] != 1 && d[4] != 2) || d[5] != 1)   /* ELF32 or ELF64, little endian */
        return out->status;
    unsigned long long shoff;
    unsigned shentsize, shnum, shstrndx;
    if (is64) {
        shoff = le64(d + 0x28);
        shentsize = le16(d + 0x3A);
        shnum = le16(d + 0x3C);
        shstrndx = le16(d + 0x3E);
    } else {
        shoff = le32(d + 0x20);
        shentsize = le16(d + 0x2E);
        shnum = le16(d + 0x30);
        shstrndx = le16(d + 0x32);
    }
    if (shentsize != (is64 ? 64u : 40u) || shnum < 2 || shnum > MAX_SECTIONS || shstrndx >= shnum
        || shoff < 52 || shoff > (unsigned long long)size)
        return out->status;
    unsigned long long tbl = (unsigned long long)shentsize * shnum;
    if (tbl > (unsigned long long)size - shoff)
        return out->status;
    unsigned long long base = shoff + tbl;    /* the squashfs starts here */

    static unsigned char sections[MAX_SECTIONS * 64];
    if (!read_at(fd, size, shoff, sections, (size_t)tbl))
        return out->status;
    unsigned long long str_off, str_sz;
    {
        const unsigned char *s = sections + (size_t)shstrndx * shentsize;
        str_off = is64 ? le64(s + 0x18) : le32(s + 0x10);
        str_sz = is64 ? le64(s + 0x20) : le32(s + 0x14);
    }
    if (str_sz == 0 || str_sz > MAX_STRTAB)
        return out->status;
    static unsigned char strtab[MAX_STRTAB];
    if (!read_at(fd, size, str_off, strtab, (size_t)str_sz))
        return out->status;

    /* The squashfs must be there: a type 2 image without one is not one. */
    unsigned char magic[4];
    if (!read_at(fd, size, base, magic, 4) || le32(magic) != 0x73717368u)
        return out->status;
    out->status = GAUDIT_AI_OK;

    for (unsigned i = 0; i < shnum; i++) {
        const unsigned char *s = sections + (size_t)i * shentsize;
        uint32_t nm = le32(s);
        unsigned long long off = is64 ? le64(s + 0x18) : le32(s + 0x10);
        unsigned long long sz = is64 ? le64(s + 0x20) : le32(s + 0x14);
        unsigned char buf[KEY_MAX];
        if (name_is(strtab, (size_t)str_sz, nm, ".upd_info")) {
            if (sz == 0 || sz > GAUDIT_AI_UPDATE_MAX || !read_at(fd, size, off, buf, (size_t)sz))
                continue;
            size_t n = (size_t)sz;
            while (n > 0 && buf[n - 1] == 0)
                n--;
            if (n == 0)
                continue;
            int plain = 1;
            for (size_t k = 0; k < n; k++)
                if (buf[k] < 0x20 || buf[k] > 0x7e)
                    plain = 0;
            if (plain) {
                memcpy(out->update_info, buf, n);
                out->update_info[n] = '\0';
                out->update_state = 1;
            } else {
                out->update_state = 2;
            }
        } else if (name_is(strtab, (size_t)str_sz, nm, ".sha256_sig")
                   || name_is(strtab, (size_t)str_sz, nm, ".sig_key")) {
            /* A signature or key starts at the start of its section, so the start is enough when the
             * section is larger than the reader takes; a section that cannot be read is not known. */
            int sig = name_is(strtab, (size_t)str_sz, nm, ".sha256_sig");
            size_t cap = sig ? SIG_MAX : KEY_MAX;
            size_t n = sz < cap ? (size_t)sz : cap;
            int state = 0;
            if (n > 0) {
                if (!read_at(fd, size, off, buf, n))
                    state = 2;
                else
                    state = any_nonzero(buf, n) ? 1 : 0;
            }
            if (sig) {
                out->has_signature = state;
                out->sig_off = (long long)off;
                out->sig_len = (long long)sz;
            } else {
                out->has_key = state;
                out->key_off = (long long)off;
                out->key_len = (long long)sz;
            }
        }
    }
    read_built(fd, size, base, out);
    read_inside(fd, size, base, out);
    return out->status;
}
