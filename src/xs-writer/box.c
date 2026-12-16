/* SPDX-License-Identifier: GPL-3.0-only */
/* The container for secondary copies kept by root. See box.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "box.h"
#include "store.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define BLOCK 512
#define BUF (1 << 20)

/* Names in the container: letters, digits and ._:+-, as the writer's
 * folders have them (an archive's name, as {hostname}-{now} with its
 * colons), not starting with a dot but for the padding entry. */
static int name_ok(const char *s, size_t max)
{
    size_t n = strlen(s);
    if (n == 0 || n > max || (s[0] == '.' && strcmp(s, XS_BOX_PAD) != 0))
        return 0;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || strchr("._:+-", *s)))
            return 0;
    return 1;
}

static int write_all(int fd, const void *buf, size_t len)
{
    const char *p = buf;
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return errno ? errno : EIO;
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t len, off_t at)
{
    char *p = buf;
    while (len > 0) {
        ssize_t r = pread(fd, p, len, at);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        p += r;
        len -= (size_t)r;
        at += r;
    }
    return 0;
}

/* --- ustar headers --------------------------------------------------------------- */

static void octal(char *field, size_t width, uint64_t v)
{
    snprintf(field, width, "%0*llo", (int)width - 1, (unsigned long long)v);
}

/* A header for prefix/name: name in name, the folder in prefix, so a long
 * folder name never needs a GNU extension. */
static void header(unsigned char h[BLOCK], const char *prefix, const char *name, uint64_t size, int64_t mtime)
{
    memset(h, 0, BLOCK);
    char *c = (char *)h;
    snprintf(c, 100, "%s", name);
    octal(c + 100, 8, 0644);
    octal(c + 108, 8, 0);
    octal(c + 116, 8, 0);
    octal(c + 124, 12, size);
    octal(c + 136, 12, mtime > 0 ? (uint64_t)mtime : 0);
    memset(c + 148, ' ', 8);
    c[156] = '0';
    memcpy(c + 257, "ustar", 6);
    memcpy(c + 263, "00", 2);
    snprintf(c + 265, 32, "root");
    snprintf(c + 297, 32, "root");
    snprintf(c + 345, 155, "%s", prefix);
    unsigned sum = 0;
    for (int i = 0; i < BLOCK; i++)
        sum += h[i];
    snprintf(c + 148, 8, "%06o", sum);
    c[155] = ' ';
}

static int parse_octal(const char *f, size_t width, uint64_t *out)
{
    uint64_t v = 0;
    size_t i = 0;
    while (i < width && f[i] == ' ')
        i++;
    if (i == width || f[i] < '0' || f[i] > '7')
        return -1;
    for (; i < width && f[i] >= '0' && f[i] <= '7'; i++) {
        if (v > (UINT64_MAX >> 3))
            return -1;
        v = v * 8 + (uint64_t)(f[i] - '0');
    }
    for (; i < width; i++)
        if (f[i] != '\0' && f[i] != ' ')
            return -1;
    *out = v;
    return 0;
}

/* One header read and checked: its folder, file name, size and time. */
static int read_header(const unsigned char h[BLOCK], char *folder, size_t fsize, char *name, size_t nsize,
                       uint64_t *size, int64_t *mtime)
{
    const char *c = (const char *)h;
    uint64_t sum, t;
    if (memcmp(c + 257, "ustar", 6) != 0 || c[156] != '0' || parse_octal(c + 148, 8, &sum) != 0
        || parse_octal(c + 124, 12, size) != 0 || parse_octal(c + 136, 12, &t) != 0)
        return -1;
    unsigned check = 0;
    for (int i = 0; i < BLOCK; i++)
        check += (i >= 148 && i < 156) ? ' ' : h[i];
    if (check != sum || memchr(c, '\0', 100) == NULL || memchr(c + 345, '\0', 155) == NULL)
        return -1;
    snprintf(name, nsize, "%s", c);
    snprintf(folder, fsize, "%s", c + 345);
    if (!name_ok(folder, 127) || folder[0] == '.' || !name_ok(name, 99))
        return -1;
    *mtime = (int64_t)t;
    return 0;
}

/* --- Listing ------------------------------------------------------------------------ */

int xs_box_list(int fd, xs_box_copy *out, size_t max)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size % BLOCK != 0)
        return -1;
    uint64_t at = 0, len = (uint64_t)st.st_size;
    size_t n = 0;
    xs_box_copy *cur = NULL;
    unsigned char h[BLOCK];
    while (at < len) {
        char folder[128], name[100];
        uint64_t size;
        int64_t mtime;
        if (read_full(fd, h, BLOCK, (off_t)at) != 0 || read_header(h, folder, sizeof folder, name, sizeof name, &size,
                                                                     &mtime) != 0)
            return -1;
        uint64_t data = (size + BLOCK - 1) / BLOCK * BLOCK;
        if (data > len - at - BLOCK)
            return -1;
        if (cur == NULL) {
            /* A copy begins on a boundary, under a folder of its own. */
            if (at % XS_BOX_ALIGN != 0 || n >= max)
                return -1;
            cur = &out[n++];
            memset(cur, 0, sizeof *cur);
            snprintf(cur->folder, sizeof cur->folder, "%s", folder);
            cur->start = at;
        } else if (strcmp(cur->folder, folder) != 0) {
            return -1;   /* another copy before this one was ended */
        }
        at += BLOCK + data;
        if (strcmp(name, XS_BOX_PAD) == 0) {
            if (at % XS_BOX_ALIGN != 0)
                return -1;
            cur->end = at;
            cur = NULL;
            continue;
        }
        cur->bytes += size;
        if (strcmp(name, "manifest") == 0) {
            cur->whole = 1;
            cur->written = mtime;
        }
    }
    /* A copy not ended (cut short while it was added) is not as written. */
    return cur == NULL ? (int)n : -1;
}

/* --- Reading a copy out ------------------------------------------------------------- */

int xs_box_read(int fd, const char *folder, xs_box_file_fn file, xs_box_data_fn data, void *ctx)
{
    if (folder == NULL || !name_ok(folder, 127) || folder[0] == '.')
        return EINVAL;
    xs_box_copy copies[XS_BOX_COPIES_MAX];
    int n = xs_box_list(fd, copies, XS_BOX_COPIES_MAX);
    int at = -1;
    for (int i = 0; i < n; i++)
        if (strcmp(copies[i].folder, folder) == 0 && copies[i].whole)
            at = i;
    if (at < 0)
        return n < 0 ? EINVAL : ENOENT;
    char *buf = malloc(BUF);
    if (buf == NULL)
        return ENOMEM;
    int rc = 0;
    unsigned char h[BLOCK];
    /* The manifest first, then the rest: what reads it out needs to know
     * the copy before its parts come. */
    for (int pass = 0; pass < 2; pass++)
    for (uint64_t pos = copies[at].start; rc == 0 && pos < copies[at].end;) {
        char f[128], name[100];
        uint64_t size;
        int64_t mtime;
        if (read_full(fd, h, BLOCK, (off_t)pos) != 0 || read_header(h, f, sizeof f, name, sizeof name, &size, &mtime) != 0) {
            rc = EIO;
            break;
        }
        pos += BLOCK;
        int manifest = strcmp(name, "manifest") == 0;
        if (strcmp(name, XS_BOX_PAD) != 0 && manifest == (pass == 0)) {
            rc = file(ctx, name, size);
            for (uint64_t done = 0; rc == 0 && done < size;) {
                size_t want = size - done < BUF ? (size_t)(size - done) : BUF;
                if (read_full(fd, buf, want, (off_t)(pos + done)) != 0)
                    rc = EIO;
                else
                    rc = data(ctx, buf, want);
                done += want;
            }
        }
        pos += (size + BLOCK - 1) / BLOCK * BLOCK;
    }
    free(buf);
    return rc;
}

/* --- Adding a copy ------------------------------------------------------------------ */

static int by_name(const void *a, const void *b)
{
    const char *x = *(const char *const *)a, *y = *(const char *const *)b;
    /* The manifest last: a copy cut short is never taken as whole. */
    int mx = strcmp(x, "manifest") == 0, my = strcmp(y, "manifest") == 0;
    if (mx != my)
        return mx - my;
    return strcmp(x, y);
}

static int append_file(int fd, int cfd, const char *folder, const char *name, char *buf)
{
    int f = openat(cfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (f < 0)
        return errno;
    if (fstat(f, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(f);
        return EINVAL;
    }
    unsigned char h[BLOCK];
    header(h, folder, name, (uint64_t)st.st_size, st.st_mtim.tv_sec);
    int rc = write_all(fd, h, BLOCK);
    uint64_t left = (uint64_t)st.st_size;
    while (rc == 0 && left > 0) {
        ssize_t r = read(f, buf, left < BUF ? (size_t)left : BUF);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            rc = r < 0 ? errno : EIO;   /* the file changed while it was read */
            break;
        }
        rc = write_all(fd, buf, (size_t)r);
        left -= (uint64_t)r;
    }
    close(f);
    size_t tail = (size_t)(st.st_size % BLOCK);
    if (rc == 0 && tail != 0) {
        memset(buf, 0, BLOCK);
        rc = write_all(fd, buf, BLOCK - tail);
    }
    return rc;
}

int xs_box_append(int fd, int parent, const char *folder)
{
    struct stat st;
    if (!name_ok(folder, 127) || folder[0] == '.' || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
        || st.st_size % XS_BOX_ALIGN != 0)
        return EINVAL;
    off_t start = st.st_size;
    int cfd = openat(parent, folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0)
        return errno;
    DIR *d = fdopendir(cfd);
    if (d == NULL) {
        close(cfd);
        return errno;
    }
    char *names[4096];
    size_t n = 0;
    int rc = 0, manifest = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        /* Only a whole copy is added: never one still under way. */
        if (strcmp(e->d_name, "progress") == 0 || !name_ok(e->d_name, 99) || strcmp(e->d_name, XS_BOX_PAD) == 0
            || n >= sizeof names / sizeof names[0]) {
            rc = EINVAL;
            break;
        }
        manifest |= strcmp(e->d_name, "manifest") == 0;
        names[n++] = strdup(e->d_name);
    }
    if (rc == 0 && !manifest)
        rc = EINVAL;
    qsort(names, n, sizeof names[0], by_name);
    char *buf = rc == 0 ? malloc(BUF) : NULL;
    if (rc == 0 && buf == NULL)
        rc = ENOMEM;
    for (size_t i = 0; rc == 0 && i < n; i++)
        rc = append_file(fd, dirfd(d), folder, names[i], buf);
    /* The padding: the copy ends on a boundary. */
    if (rc == 0) {
        off_t at = lseek(fd, 0, SEEK_END);
        uint64_t pad = (XS_BOX_ALIGN - (uint64_t)(at + BLOCK) % XS_BOX_ALIGN) % XS_BOX_ALIGN;
        unsigned char h[BLOCK];
        header(h, folder, XS_BOX_PAD, pad, 0);
        rc = write_all(fd, h, BLOCK);
        if (rc == 0 && pad > 0) {
            memset(buf, 0, pad);
            rc = write_all(fd, buf, pad);
        }
    }
    if (rc == 0 && fsync(fd) != 0)
        rc = errno;
    /* Cut short: the container as it was. */
    if (rc != 0 && ftruncate(fd, start) != 0)
        fprintf(stderr, "gaudit-xs-writer: the container could not be put back as it was\n");
    for (size_t i = 0; i < n; i++)
        free(names[i]);
    free(buf);
    closedir(d);
    return rc;
}

/* --- Dropping the oldest ------------------------------------------------------------ */

/* The rest from at, written anew beside the container and put in its place:
 * where the filesystem cannot cut from the head. */
/* The container written anew beside it without [from, to), and put in its
 * place: for a filesystem without collapse-range. */
static int rewrite_without(int dirfd, const char *name, int fd, uint64_t from, uint64_t to)
{
    char tmp[300];
    snprintf(tmp, sizeof tmp, ".%s.new", name);
    unlinkat(dirfd, tmp, 0);
    int out = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0)
        return errno;
    char *buf = malloc(BUF);
    int rc = buf == NULL ? ENOMEM : 0;
    for (off_t pos = 0; rc == 0;) {
        if (pos == (off_t)from)
            pos = (off_t)to;
        size_t want = pos < (off_t)from && (off_t)from - pos < BUF ? (size_t)((off_t)from - pos) : BUF;
        ssize_t r = pread(fd, buf, want, pos);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            rc = errno;
        if (r <= 0)
            break;
        rc = write_all(out, buf, (size_t)r);
        pos += r;
    }
    free(buf);
    if (rc == 0 && fsync(out) != 0)
        rc = errno;
    close(out);
    if (rc == 0 && renameat(dirfd, tmp, dirfd, name) != 0)
        rc = errno;
    if (rc != 0)
        unlinkat(dirfd, tmp, 0);
    return rc;
}

/* Cuts the copy named folder, or the oldest when folder is NULL. */
static int drop(int dirfd, const char *name, const char *folder)
{
    if (!name_ok(name, 200) || name[0] == '.' || (folder != NULL && (!name_ok(folder, 127) || folder[0] == '.')))
        return EINVAL;
    int fd = openat(dirfd, name, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno;
    xs_box_copy copies[XS_BOX_COPIES_MAX];
    int n = xs_box_list(fd, copies, XS_BOX_COPIES_MAX);
    int at = n > 0 && folder == NULL ? 0 : -1;
    for (int i = 0; folder != NULL && i < n; i++)
        if (strcmp(copies[i].folder, folder) == 0)
            at = i;
    struct stat st;
    int rc = 0;
    if (n < 0 || fstat(fd, &st) != 0) {
        rc = EINVAL;
    } else if (at < 0) {
        rc = ENOENT;
    } else {
        uint64_t from = copies[at].start, to = copies[at].end;
        if ((off_t)to == st.st_size)
            /* The last: cut at its start. */
            rc = ftruncate(fd, (off_t)from) == 0 ? 0 : errno;
        else if (fallocate(fd, FALLOC_FL_COLLAPSE_RANGE, (off_t)from, (off_t)(to - from)) != 0)
            rc = errno == EOPNOTSUPP || errno == EINVAL ? rewrite_without(dirfd, name, fd, from, to) : errno;
    }
    if (rc == 0 && fsync(fd) != 0)
        rc = errno;
    close(fd);
    return rc;
}

int xs_box_drop_head(int dirfd, const char *name)
{
    return drop(dirfd, name, NULL);
}

int xs_box_drop(int dirfd, const char *name, const char *folder)
{
    return folder == NULL ? EINVAL : drop(dirfd, name, folder);
}

/* --- Taking a copy from staging ------------------------------------------------- */

int xs_box_status_write(const char *path, const xs_box_copy *copies, size_t n)
{
    char tmp[512], *text = malloc(64 + n * 200);
    if (text == NULL)
        return ENOMEM;
    size_t len = (size_t)sprintf(text, "gaudit-xs-box 1\n");
    for (size_t i = 0; i < n; i++)
        if (copies[i].whole)
            len += (size_t)sprintf(text + len, "copy %s %lld %llu\n", copies[i].folder, (long long)copies[i].written,
                                   (unsigned long long)copies[i].bytes);
    snprintf(tmp, sizeof tmp, "%s.partial", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    int rc = fd < 0 ? errno : 0;
    if (rc == 0) {
        rc = write_all(fd, text, len);
        if (rc == 0 && (fchmod(fd, 0644) != 0 || fsync(fd) != 0))
            rc = errno;
        close(fd);
        if (rc == 0 && rename(tmp, path) != 0)
            rc = errno;
        if (rc != 0)
            unlink(tmp);
    }
    free(text);
    return rc;
}

static int open_box(int dirfd)
{
    return openat(dirfd, XS_BOX_FILE, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
}

int xs_box_take(int topfd, const char *folder, const char *box_dir, unsigned keep, const char (*drops)[128],
                size_t n_drops, const char *status)
{
    if (keep < 1 || keep > XS_BOX_COPIES_MAX || box_dir == NULL || box_dir[0] != '/')
        return EINVAL;
    int dirfd = open(box_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0)
        return errno;
    /* The writer's own folder, closed to everyone else. */
    struct stat st;
    if (fstat(dirfd, &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        close(dirfd);
        return EPERM;
    }
    int fd = open_box(dirfd);
    if (fd < 0) {
        int e = errno;
        close(dirfd);
        return e;
    }
    (void)xs_box_append_only(fd, 0);
    int rc = xs_box_append(fd, topfd, folder);
    if (rc == 0) {
        if (xs_remove(topfd, folder) != 0)
            fprintf(stderr, "gaudit-xs-writer: %s was added to the container, but not taken out of staging\n", folder);
    }
    /* Those the user took out of the pool first, now that a new one is
     * whole; never the new one. One not there any more is no matter. */
    for (size_t i = 0; rc == 0 && i < n_drops; i++) {
        if (strcmp(drops[i], folder) == 0)
            continue;
        close(fd);
        int drc = xs_box_drop(dirfd, XS_BOX_FILE, drops[i]);
        fd = open_box(dirfd);
        if ((drc != 0 && drc != ENOENT) || fd < 0) {
            rc = drc != 0 && drc != ENOENT ? drc : errno;
            break;
        }
    }
    /* The oldest dropped while more than keep are there; never the last. */
    xs_box_copy copies[XS_BOX_COPIES_MAX];
    int n = fd >= 0 ? xs_box_list(fd, copies, XS_BOX_COPIES_MAX) : -1;
    while (rc == 0 && n > (int)keep) {
        close(fd);
        int drc = xs_box_drop_head(dirfd, XS_BOX_FILE);
        fd = open_box(dirfd);
        if (drc != 0 || fd < 0) {
            rc = drc != 0 ? drc : errno;
            break;
        }
        n = xs_box_list(fd, copies, XS_BOX_COPIES_MAX);
    }
    if (fd >= 0) {
        int m = xs_box_append_only(fd, 1);
        if (m != 0 && m != EOPNOTSUPP)
            fprintf(stderr, "gaudit-xs-writer: the container could not be marked append-only: %s\n", strerror(m));
        close(fd);
    }
    if (status != NULL && n >= 0 && xs_box_status_write(status, copies, (size_t)n) != 0)
        fprintf(stderr, "gaudit-xs-writer: the container's status could not be written\n");
    close(dirfd);
    return rc;
}

int xs_box_remove(const char *box_dir, const char *folder, const char *status)
{
    if (box_dir == NULL || box_dir[0] != '/' || folder == NULL || !name_ok(folder, 127) || folder[0] == '.')
        return EINVAL;
    int dirfd = open(box_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0)
        return errno;
    struct stat st;
    if (fstat(dirfd, &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        close(dirfd);
        return EPERM;
    }
    int fd = openat(dirfd, XS_BOX_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        close(dirfd);
        return e;
    }
    (void)xs_box_append_only(fd, 0);
    close(fd);
    int rc = xs_box_drop(dirfd, XS_BOX_FILE, folder);
    xs_box_copy copies[XS_BOX_COPIES_MAX];
    int n = -1;
    fd = openat(dirfd, XS_BOX_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        n = xs_box_list(fd, copies, XS_BOX_COPIES_MAX);
        int m = xs_box_append_only(fd, 1);
        if (m != 0 && m != EOPNOTSUPP)
            fprintf(stderr, "gaudit: the container could not be marked append-only: %s\n", strerror(m));
        close(fd);
    }
    if (rc == 0 && status != NULL && n >= 0 && xs_box_status_write(status, copies, (size_t)n) != 0)
        fprintf(stderr, "gaudit: the container's status could not be written\n");
    close(dirfd);
    return rc;
}

int xs_box_has(const char *box_dir, const char *folder, const char *selection)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", box_dir, XS_BOX_FILE);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    int found = 0;
    uint64_t at = 0, len = fstat(fd, &st) == 0 ? (uint64_t)st.st_size : 0;
    unsigned char h[BLOCK];
    while (at + BLOCK <= len && found != 1) {
        char f[128], name[100];
        uint64_t size;
        int64_t mtime;
        if (read_full(fd, h, BLOCK, (off_t)at) != 0
            || read_header(h, f, sizeof f, name, sizeof name, &size, &mtime) != 0)
            break;
        if (strcmp(f, folder) == 0 && strcmp(name, "manifest") == 0 && size < 1024 * 1024) {
            /* Its selection, from the head of its manifest. */
            char head[1024];
            size_t want = size < sizeof head - 1 ? (size_t)size : sizeof head - 1;
            if (read_full(fd, head, want, (off_t)(at + BLOCK)) == 0) {
                head[want] = '\0';
                char line[96];
                snprintf(line, sizeof line, "\nselection %s\n", selection);
                found = strstr(head, line) != NULL ? 1 : 2;
            }
        }
        at += BLOCK + (size + BLOCK - 1) / BLOCK * BLOCK;
    }
    close(fd);
    return found;
}

/* --- The append-only mark ----------------------------------------------------------- */

int xs_box_append_only(int fd, int on)
{
    int flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0)
        return errno == ENOTTY ? EOPNOTSUPP : errno;
    int want = on ? (flags | FS_APPEND_FL) : (flags & ~FS_APPEND_FL);
    if (want == flags)
        return 0;
    if (ioctl(fd, FS_IOC_SETFLAGS, &want) != 0)
        return errno == ENOTTY ? EOPNOTSUPP : errno;
    return 0;
}
