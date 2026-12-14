/* SPDX-License-Identifier: GPL-3.0-only */
/* The copies on a disk for secondary copies. See store.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* O_DIRECT */
#endif
#include "store.h"

#include "sha256.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define NOTES_MAX (1024 * 1024)
#define BLOCK (1 << 20)
#define ALIGN 4096

static const char *const MANIFEST_HEAD = "gaudit-extstore-copy 1";
static const char *const PROGRESS_HEAD = "gaudit-extstore-progress 1";

int xs_archive_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > XS_ARCHIVE_MAX || s[0] == '.')
        return 0;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              strchr("._:+-", *p)))
            return 0;
    return 1;
}

static int folder_chars(const char *s, size_t max)
{
    size_t n = strlen(s);
    if (n == 0 || n > max || s[0] == '.')
        return 0;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              strchr("._:+-", *p)))
            return 0;
    return 1;
}

int xs_folder_ok(const char *s)
{
    return folder_chars(s, XS_FOLDER_MAX);
}

void xs_folder_name(const char *archive, const char *sel, int other, char out[XS_FOLDER_MAX + 1])
{
    if (other)
        snprintf(out, XS_FOLDER_MAX + 1, "%s+%.8s", archive, sel);
    else
        snprintf(out, XS_FOLDER_MAX + 1, "%s", archive);
}

int xs_sha_ok(const char *s)
{
    if (strlen(s) != 64)
        return 0;
    for (; *s; s++)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f')))
            return 0;
    return 1;
}

int xs_recipient_ok(const char *s)
{
    if (strlen(s) != 62 || strncmp(s, "age1", 4) != 0)
        return 0;
    for (s += 4; *s; s++)
        if (!strchr("qpzry9x8gf2tvdw0s3jn54khce6mua7l", *s))
            return 0;
    return 1;
}

void xs_part_name(size_t i, char *buf, size_t size)
{
    snprintf(buf, size, "part-%04zu.zst.age", i);
}

int xs_top_open(int rootfd)
{
    if (mkdirat(rootfd, XS_TOP, 0755) != 0 && errno != EEXIST)
        return -1;
    return openat(rootfd, XS_TOP, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

void xs_copy_clear(xs_copy *c)
{
    free(c->parts);
    memset(c, 0, sizeof *c);
}

void xs_copies_free(xs_copy *copies, size_t n)
{
    for (size_t i = 0; i < n; i++)
        xs_copy_clear(&copies[i]);
    free(copies);
}

static int read_small(int dirfd, const char *name, char **out, size_t *len)
{
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > NOTES_MAX) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    size_t got = 0;
    while (buf && got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    if (!buf)
        return -1;
    buf[got] = '\0';
    *out = buf;
    *len = got;
    return 0;
}

int xs_notes_read(int dirfd, int manifest, xs_copy *c)
{
    char *buf;
    size_t len;
    char folder[XS_FOLDER_MAX + 1] = "";
    memcpy(folder, c->folder, sizeof folder);
    xs_copy_clear(c);
    memcpy(c->folder, folder, sizeof folder);
    if (read_small(dirfd, manifest ? "manifest" : "progress", &buf, &len) != 0)
        return -1;
    if (strlen(buf) != len) {   /* a NUL inside */
        free(buf);
        return -1;
    }
    char archive[XS_ARCHIVE_MAX + 1] = "";
    long end = -1;
    int rc = 0, line_no = 0;
    char *save = NULL;
    for (char *l = strtok_r(buf, "\n", &save); l && rc == 0; l = strtok_r(NULL, "\n", &save), line_no++) {
        if (line_no == 0) {
            if (strcmp(l, manifest ? MANIFEST_HEAD : PROGRESS_HEAD) != 0)
                rc = -1;
        } else if (strncmp(l, "archive ", 8) == 0) {
            if (!xs_archive_ok(l + 8))
                rc = -1;
            else
                snprintf(archive, sizeof archive, "%s", l + 8);
        } else if (strncmp(l, "made ", 5) == 0) {
            char *e;
            errno = 0;
            c->made = strtoll(l + 5, &e, 10);
            if (errno || *e)
                rc = -1;
        } else if (strncmp(l, "selection ", 10) == 0) {
            if (!xs_sha_ok(l + 10))
                rc = -1;
            else
                memcpy(c->selection, l + 10, 65);
        } else if (strncmp(l, "recipient ", 10) == 0) {
            if (!xs_recipient_ok(l + 10))
                rc = -1;
            else
                snprintf(c->recipient, sizeof c->recipient, "%s", l + 10);
        } else if (strncmp(l, "part ", 5) == 0) {
            xs_part p = { 0 };
            char expect[32];
            xs_part_name(c->n_parts, expect, sizeof expect);
            if (c->n_parts >= XS_MAX_PARTS ||
                sscanf(l, "part %31s %" SCNu64 " %64s %" SCNu64 " %64s", p.name, &p.plain, p.plain_sha, &p.enc,
                       p.enc_sha) != 5 ||
                strcmp(p.name, expect) != 0 || !xs_sha_ok(p.plain_sha) || !xs_sha_ok(p.enc_sha) || p.plain == 0 ||
                p.plain > XS_PART_PLAIN || p.enc == 0 || p.enc > XS_PART_MAX) {
                rc = -1;
                break;
            }
            xs_part *grown = realloc(c->parts, (c->n_parts + 1) * sizeof *grown);
            if (!grown) {
                rc = -1;
                break;
            }
            c->parts = grown;
            c->parts[c->n_parts++] = p;
            c->bytes += p.enc;
        } else if (strncmp(l, "end ", 4) == 0) {
            end = strtol(l + 4, NULL, 10);
        }
    }
    free(buf);
    char own[XS_FOLDER_MAX + 1], other[XS_FOLDER_MAX + 1];
    if (rc == 0 && archive[0] && c->selection[0]) {
        xs_folder_name(archive, c->selection, 0, own);
        xs_folder_name(archive, c->selection, 1, other);
    }
    if (rc == 0 &&
        (!archive[0] || !c->selection[0] || (strcmp(folder, own) != 0 && strcmp(folder, other) != 0)))
        rc = -1;
    if (rc == 0)
        snprintf(c->name, sizeof c->name, "%s", archive);
    if (rc == 0 && manifest && (end < 0 || (size_t)end != c->n_parts || c->n_parts == 0))
        rc = -1;
    if (rc != 0) {
        xs_copy_clear(c);
        memcpy(c->folder, folder, sizeof folder);
    }
    return rc;
}

static void append(char **buf, size_t *len, size_t *cap, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

#include <stdarg.h>
static void append(char **buf, size_t *len, size_t *cap, const char *fmt, ...)
{
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        int n = *buf ? vsnprintf(*buf + *len, *cap - *len, fmt, ap) : -1;
        va_end(ap);
        if (*buf && n >= 0 && (size_t)n < *cap - *len) {
            *len += (size_t)n;
            return;
        }
        size_t want = *cap ? *cap * 2 : 4096;
        char *grown = realloc(*buf, want);
        if (!grown)
            abort();
        *buf = grown;
        *cap = want;
    }
}

char *xs_notes_text(const xs_copy *c, int manifest, const char *written)
{
    char *buf = NULL;
    size_t len = 0, cap = 0;
    append(&buf, &len, &cap, "%s\narchive %s\nmade %" PRId64 "\nselection %s\n",
           manifest ? MANIFEST_HEAD : PROGRESS_HEAD, c->name, c->made, c->selection);
    if (manifest)
        append(&buf, &len, &cap, "written %s\n", written ? written : "");
    if (c->recipient[0])
        append(&buf, &len, &cap, "recipient %s\n", c->recipient);
    if (manifest)
        append(&buf, &len, &cap, "format tar.zst\n");
    for (size_t i = 0; i < c->n_parts; i++) {
        const xs_part *p = &c->parts[i];
        append(&buf, &len, &cap, "part %s %" PRIu64 " %s %" PRIu64 " %s\n", p->name, p->plain, p->plain_sha,
               p->enc, p->enc_sha);
    }
    if (manifest)
        append(&buf, &len, &cap, "end %zu\n", c->n_parts);
    return buf;
}

static int copy_older(const void *a, const void *b)
{
    const xs_copy *x = a, *y = b;
    if (x->made != y->made)
        return x->made < y->made ? -1 : 1;
    return strcmp(x->folder, y->folder);
}

/* Each part noted is there, a file of the size noted. */
static int sizes_ok(int cfd, const xs_copy *c)
{
    for (size_t i = 0; i < c->n_parts; i++) {
        struct stat st;
        if (fstatat(cfd, c->parts[i].name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode) ||
            (uint64_t)st.st_size != c->parts[i].enc)
            return 0;
    }
    return 1;
}

int xs_list(int topfd, xs_copy **copies, size_t *n)
{
    *copies = NULL;
    *n = 0;
    int fd = dup(topfd);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if (!d) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    rewinddir(d);
    struct dirent *e;
    while ((e = readdir(d))) {
        struct stat st;
        if (!xs_folder_ok(e->d_name) || fstatat(topfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISDIR(st.st_mode))
            continue;
        int cfd = openat(topfd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (cfd < 0)
            continue;
        xs_copy c = { 0 };
        memcpy(c.folder, e->d_name, strlen(e->d_name) + 1);   /* xs_folder_ok: at most XS_FOLDER_MAX */
        if (xs_notes_read(cfd, 1, &c) == 0)
            c.complete = 1;
        else if (xs_notes_read(cfd, 0, &c) != 0)
            snprintf(c.name, sizeof c.name, "%.*s", XS_ARCHIVE_MAX, c.folder);   /* unread: by its folder */
        c.damaged = !sizes_ok(cfd, &c);
        close(cfd);
        xs_copy *grown = realloc(*copies, (*n + 1) * sizeof *grown);
        if (!grown) {
            xs_copy_clear(&c);
            break;
        }
        *copies = grown;
        (*copies)[(*n)++] = c;
    }
    closedir(d);
    if (*n > 1)
        qsort(*copies, *n, sizeof **copies, copy_older);
    return 0;
}

static int ours(const char *n)
{
    size_t len = strlen(n);
    if (!strcmp(n, "manifest") || !strcmp(n, "manifest.partial") || !strcmp(n, "progress") ||
        !strcmp(n, "progress.partial"))
        return 1;
    if (strncmp(n, "part-", 5) != 0)
        return 0;
    return (len > 8 && !strcmp(n + len - 8, ".zst.age")) ||
           (len > 16 && !strcmp(n + len - 16, ".zst.age.partial"));
}

int xs_remove(int topfd, const char *folder)
{
    if (!xs_folder_ok(folder))
        return -1;
    int cfd = openat(topfd, folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0)
        return -1;
    DIR *d = fdopendir(cfd);
    if (!d) {
        close(cfd);
        return -1;
    }
    struct dirent *e;
    /* The manifest first: a copy half removed is never taken as finished. */
    unlinkat(dirfd(d), "manifest", 0);
    while ((e = readdir(d)))
        if (ours(e->d_name))
            unlinkat(dirfd(d), e->d_name, 0);
    closedir(d);
    return unlinkat(topfd, folder, AT_REMOVEDIR);
}

uint64_t xs_free(int fd)
{
    struct statvfs v;
    return fstatvfs(fd, &v) == 0 ? (uint64_t)v.f_bavail * v.f_frsize : 0;
}

int xs_readonly(int fd)
{
    struct statvfs v;
    return fstatvfs(fd, &v) == 0 && (v.f_flag & ST_RDONLY);
}

int xs_read_back(int dirfd, const char *name, uint64_t *size, char sha[65])
{
    *size = 0;
    sha[0] = '\0';
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECT);
    if (fd < 0 && errno == EINVAL) {
        /* A filesystem without it: what is in memory is dropped instead, as
         * far as the kernel will. All of it is on the disk already. */
        fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0)
            (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    }
    if (fd < 0)
        return errno;
    void *buf = NULL;
    if (posix_memalign(&buf, ALIGN, BLOCK) != 0) {
        close(fd);
        return ENOMEM;
    }
    gaudit_sha256 ctx;
    gaudit_sha256_init(&ctx);
    int error = 0;
    for (;;) {
        ssize_t n = read(fd, buf, BLOCK);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            error = errno;
        if (n <= 0)
            break;
        gaudit_sha256_update(&ctx, buf, (size_t)n);
        *size += (uint64_t)n;
        /* Shorter than asked for is the end, and the next would not begin
         * on a whole block. */
        if (n % ALIGN != 0)
            break;
    }
    close(fd);
    free(buf);
    unsigned char d[32];
    gaudit_sha256_final(&ctx, d);
    for (int i = 0; i < 32; i++)
        snprintf(sha + 2 * i, 3, "%02x", d[i]);
    return error;
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

int xs_note_write(int dirfd, const char *name, const char *text, size_t len)
{
    char tmp[64];
    if (snprintf(tmp, sizeof tmp, "%s.partial", name) >= (int)sizeof tmp)
        return -1;
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0)
        return -1;
    int rc = write_all(fd, text, len) == 0 && fsync(fd) == 0 ? 0 : -1;
    close(fd);
    if (rc == 0)
        rc = renameat(dirfd, tmp, dirfd, name);
    if (rc == 0)
        rc = fsync(dirfd);
    return rc;
}

int xs_readme(int rootfd, const char *text, size_t len)
{
    size_t mark = strlen(XS_README_MARK);
    if (len < mark || len > XS_README_MAX || memcmp(text, XS_README_MARK, mark) != 0 || memchr(text, '\0', len))
        return -1;
    int fd = openat(rootfd, "README.md", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        char head[64] = "";
        ssize_t n = read(fd, head, mark);
        close(fd);
        if (n != (ssize_t)mark || memcmp(head, XS_README_MARK, mark) != 0)
            return 0;   /* the user's own */
    } else if (errno != ENOENT) {
        return 0;
    }
    return xs_note_write(rootfd, "README.md", text, len) == 0 ? 1 : -1;
}

int xs_readme_remove(int rootfd)
{
    size_t mark = strlen(XS_README_MARK);
    int fd = openat(rootfd, "README.md", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    char head[64] = "";
    struct stat st;
    ssize_t n = read(fd, head, mark);
    int regular = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    close(fd);
    if (!regular || n != (ssize_t)mark || memcmp(head, XS_README_MARK, mark) != 0)
        return 0;   /* the user's own */
    return unlinkat(rootfd, "README.md", 0) == 0 ? 1 : -1;
}
