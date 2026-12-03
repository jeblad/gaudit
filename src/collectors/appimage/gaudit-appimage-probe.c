/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-appimage-probe: the AppImages plugin's collector.
 *
 * "apps" is its one mode: the plugin's lines (appimage-lines.h) for the
 * AppImages in known places, never the whole disk: ~/Applications,
 * ~/.local/bin, ~/Downloads (files directly in them) and /opt (files
 * directly in a folder in it). A regular file, never through a link, whose
 * name ends in .AppImage or that can be run, and whose own marks say it is
 * an AppImage. Each is read with appimage-read.h: nothing is run.
 *
 * This is the only part of gAudit linked against libzstd and zlib; exit
 * status 127 (the dynamic loader failing) means a library is missing. Any
 * other failure exits with 1 and prints nothing. It runs as the user with
 * an empty environment but HOME. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "appimage-lines.h"
#include "appimage-read.h"
#include "appimage-verify.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_EXAMINED 4000   /* files looked at in all */
#define MAX_PER_DIR  3000   /* entries read in one folder */

typedef struct {
    gaudit_ai_file files[GAUDIT_AI_FILES_MAX];
    unsigned n, skipped, examined;
    int more;
} Found;

static int plain_name(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 127)
        return 0;
    const unsigned char *p = (const unsigned char *)s;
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

static int has_suffix(const char *name)
{
    size_t n = strlen(name), s = 9;
    return n > s && strcasecmp(name + n - s, ".appimage") == 0;
}

static void look(int dirfd, const char *where, const char *name, const struct stat *st, Found *fnd)
{
    if (st->st_size < 64 || (!has_suffix(name) && (st->st_mode & 0111) == 0))
        return;
    if (fnd->examined++ >= MAX_EXAMINED) {
        fnd->more = 1;
        return;
    }
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0)
        return;
    gaudit_ai_info in;
    gaudit_ai_status s = gaudit_ai_read(fd, &in);
    close(fd);
    if (s == GAUDIT_AI_NOT_APPIMAGE || s == GAUDIT_AI_OTHER_TYPE)
        return;
    if (s == GAUDIT_AI_MALFORMED || !plain_name(name) || strlen(where) >= sizeof ((gaudit_ai_file *)0)->where) {
        fnd->skipped++;
        return;
    }
    if (fnd->n >= GAUDIT_AI_FILES_MAX) {
        fnd->more = 1;
        return;
    }
    gaudit_ai_file *f = &fnd->files[fnd->n];
    memset(f, 0, sizeof *f);
    snprintf(f->where, sizeof f->where, "%s", where);
    snprintf(f->name, sizeof f->name, "%s", name);
    f->type = s == GAUDIT_AI_TYPE1 ? 1 : 2;
    f->size = in.size;
    f->touched = st->st_mtime > 0 && st->st_mtime <= 4102444800LL ? (long long)st->st_mtime : 0;
    f->built = in.built_status == GAUDIT_AI_BUILT_OK ? in.built : -1;
    f->built_status = f->type == 1 ? GAUDIT_AI_BUILT_UNREADABLE : (int)in.built_status;
    f->compression = in.compression;
    f->update_state = in.update_state;
    if (in.update_state == 1) {
        size_t ul = strlen(in.update_info);
        if (ul < sizeof f->update) {
            memcpy(f->update, in.update_info, ul + 1);
            snprintf(f->update_kind, sizeof f->update_kind, "%s", gaudit_ail_update_kind(f->update));
        } else {
            f->update_state = 2;
        }
    }
    f->signed_ = in.has_signature;
    f->key = in.has_key;
    gaudit_ail_stem(name, f->stem, sizeof f->stem);
    snprintf(f->app_name, sizeof f->app_name, "%s", in.name);
    snprintf(f->app_version, sizeof f->app_version, "%s", in.version);
    snprintf(f->homepage, sizeof f->homepage, "%s", in.homepage);
    snprintf(f->gh_owner, sizeof f->gh_owner, "%s", in.gh_owner);
    snprintf(f->gh_repo, sizeof f->gh_repo, "%s", in.gh_repo);
    if (f->built > 4102444800LL) {            /* a time out of any sense is no time */
        f->built = -1;
        f->built_status = GAUDIT_AI_BUILT_UNREADABLE;
    }
    fnd->n++;
}

/* A folder, its files, and (depth > 1) the folders directly in it. */
static void scan(int dirfd, const char *where, int depth, Found *fnd)
{
    DIR *d = fdopendir(dirfd);
    if (d == NULL) {
        close(dirfd);
        return;
    }
    struct dirent *e;
    for (int seen = 0; (e = readdir(d)) != NULL && seen < MAX_PER_DIR; seen++) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(dirfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            continue;
        if (S_ISREG(st.st_mode)) {
            look(dirfd, where, e->d_name, &st, fnd);
        } else if (S_ISDIR(st.st_mode) && depth > 1) {
            int sub = openat(dirfd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            char w[256];
            if (sub >= 0 && snprintf(w, sizeof w, "%s/%s", where, e->d_name) < (int)sizeof w)
                scan(sub, w, depth - 1, fnd);
            else if (sub >= 0)
                close(sub);
        }
    }
    closedir(d);
}

/* A folder under the home folder, one component at a time, never through a link. */
static int open_under(int home, const char *rel)
{
    char copy[64];
    if (snprintf(copy, sizeof copy, "%s", rel) >= (int)sizeof copy)
        return -1;
    int cur = dup(home);
    for (char *part = strtok(copy, "/"); part != NULL && cur >= 0; part = strtok(NULL, "/")) {
        int next = openat(cur, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(cur);
        cur = next;
    }
    return cur;
}

static int by_place(const void *a, const void *b)
{
    const gaudit_ai_file *x = a, *y = b;
    int c = strcmp(x->where, y->where);
    return c != 0 ? c : strcmp(x->name, y->name);
}

/* "verify <file> [fingerprint]": the signature the file carries, as one line. The file is a path the
 * caller gives, opened without following a link. */
static int verify_mode(const char *path, const char *fingerprint)
{
    static const char *const names[] = { "valid", "invalid", "no-signature", "no-key", "unreadable", "no-tool",
                                         "not-appimage" };
    if (path[0] != '/' || strlen(path) > 400)
        return 2;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    gaudit_aiv_result r;
    if (fd < 0) {
        memset(&r, 0, sizeof r);
        r.status = GAUDIT_AIV_UNREADABLE;
        r.expected = 2;
    } else {
        gaudit_aiv_verify(fd, fingerprint, "/usr/bin/sqv", &r);
        close(fd);
    }
    gaudit_ai_verify v;
    memset(&v, 0, sizeof v);
    snprintf(v.status, sizeof v.status, "%s", names[r.status]);
    snprintf(v.fingerprint, sizeof v.fingerprint, "%s", r.fingerprint);
    snprintf(v.digest, sizeof v.digest, "%s", r.digest);
    v.expected = r.expected;
    char line[512];
    if (gaudit_ail_format_verify(&v, line, sizeof line) != 0)
        return 1;
    fputs(line, stdout);
    return fflush(stdout) == 0 ? 0 : 1;
}

int main(int argc, char *argv[])
{
    if ((argc == 3 || argc == 4) && strcmp(argv[1], "verify") == 0)
        return verify_mode(argv[2], argc == 4 ? argv[3] : NULL);
    if (argc != 2 || strcmp(argv[1], "apps") != 0)
        return 2;
    const char *home = getenv("HOME");
    if (home == NULL || home[0] != '/' || strlen(home) > 150)
        return 1;
    static Found fnd;
    int hfd = open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    static const struct { const char *rel, *where; } under[] = {
        { "Applications", "~/Applications" }, { ".local/bin", "~/.local/bin" }, { "Downloads", "~/Downloads" },
    };
    if (hfd >= 0) {
        for (size_t i = 0; i < sizeof under / sizeof under[0]; i++) {
            int fd = open_under(hfd, under[i].rel);
            if (fd >= 0)
                scan(fd, under[i].where, 1, &fnd);
        }
        close(hfd);
    }
    int opt = open("/opt", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (opt >= 0)
        scan(opt, "/opt", 2, &fnd);

    qsort(fnd.files, fnd.n, sizeof fnd.files[0], by_place);
    char line[4096];
    for (unsigned i = 0; i < fnd.n; i++) {
        if (gaudit_ail_format_file(&fnd.files[i], line, sizeof line) != 0)
            return 1;
        fputs(line, stdout);
    }
    gaudit_ai_end end = { .files = fnd.n, .skipped = fnd.skipped, .more = fnd.more, .now = (long long)time(NULL) };
    if (gaudit_ail_format_end(&end, line, sizeof line) != 0)
        return 1;
    fputs(line, stdout);
    return fflush(stdout) == 0 ? 0 : 1;
}
