/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "public-share.h"

#include "dconf-read.h"
#include "listening.h"

#include "xdg-public-names.h"

#include <dirent.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_FILE   (1 << 20)   /* a catalog or a settings file */
#define MAX_NAMES  512

/* --- Reading files ----------------------------------------------------------- */

static unsigned char *read_file(const char *path, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > MAX_FILE) {
        close(fd);
        return NULL;
    }
    /* Read to the end, whatever size it gives: a file in /proc (a
     * process's status) says 0 and has text all the same. At most MAX_FILE. */
    size_t cap = (size_t)st.st_size + 1 > 4096 ? (size_t)st.st_size + 1 : 4096, got = 0;
    unsigned char *buf = malloc(cap);
    while (buf != NULL) {
        if (got + 1 >= cap) {
            if (cap > MAX_FILE) {
                free(buf);
                buf = NULL;  /* too large: not read at all, never cut */
                break;
            }
            unsigned char *more = realloc(buf, cap * 2);
            if (more == NULL) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = more;
            cap *= 2;
        }
        ssize_t n = read(fd, buf + got, cap - 1 - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    if (buf != NULL) {
        buf[got] = '\0';
        *len = got;
    }
    return buf;
}

/* --- A .mo catalog ------------------------------------------------------------ */

static int u32_at(const unsigned char *d, size_t len, uint64_t off, int big, uint32_t *v)
{
    if (off + 4 > len)
        return -1;
    const unsigned char *p = d + off;
    *v = big ? (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]
             : (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
    return 0;
}

/* String i of the table at off: its bytes, NUL-terminated within the data. */
static const char *mo_string(const unsigned char *d, size_t len, uint32_t table, uint32_t i,
                             int big, uint32_t *slen)
{
    uint32_t l, o;
    if (u32_at(d, len, (uint64_t)table + 8ULL * i, big, &l) != 0
        || u32_at(d, len, (uint64_t)table + 8ULL * i + 4, big, &o) != 0
        || (uint64_t)o + l >= len || d[(size_t)o + l] != '\0')
        return NULL;
    *slen = l;
    return (const char *)d + o;
}

int gaudit_mo_lookup(const unsigned char *d, size_t len, const char *msgid, char *out,
                     size_t out_len)
{
    if (d == NULL || msgid == NULL || out == NULL || out_len == 0 || len < 28)
        return -1;
    uint32_t magic, rev, n, orig, trans;
    if (u32_at(d, len, 0, 0, &magic) != 0)
        return -1;
    int big;
    if (magic == 0x950412deU)
        big = 0;
    else if (magic == 0xde120495U)
        big = 1;
    else
        return -1;
    if (u32_at(d, len, 4, big, &rev) != 0 || (rev >> 16) > 1 || u32_at(d, len, 8, big, &n) != 0
        || u32_at(d, len, 12, big, &orig) != 0 || u32_at(d, len, 16, big, &trans) != 0
        || n > 100000)
        return -1;
    size_t want = strlen(msgid);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t ol, tl;
        const char *o = mo_string(d, len, orig, i, big, &ol);
        if (o == NULL)
            return -1;  /* not well formed: trust none of it */
        if (ol != want || memcmp(o, msgid, want) != 0)
            continue;
        const char *t = mo_string(d, len, trans, i, big, &tl);
        if (t == NULL)
            return -1;
        size_t first = strnlen(t, tl);  /* the first form of a plural */
        if (first == 0 || first >= out_len)
            return -1;
        memcpy(out, t, first);
        out[first] = '\0';
        return 0;
    }
    return -1;
}

/* --- user-dirs.dirs ------------------------------------------------------------ */

gaudit_public_config gaudit_public_parse_user_dirs(const char *text, const char *home, char *out,
                                                   size_t out_len)
{
    return gaudit_user_dirs_parse_key(text, home, "XDG_PUBLICSHARE_DIR", out, out_len);
}

gaudit_public_config gaudit_user_dirs_parse_key(const char *text, const char *home,
                                                const char *name, char *out, size_t out_len)
{
    char key[64];
    if (snprintf(key, sizeof key, "%s=", name) >= (int)sizeof key)
        return GAUDIT_PUBLIC_CONFIG_UNKNOWN;
    gaudit_public_config result = GAUDIT_PUBLIC_CONFIG_NONE;
    out[0] = '\0';
    for (const char *line = text; line != NULL && *line != '\0';) {
        const char *end = strchr(line, '\n');
        size_t ll = end != NULL ? (size_t)(end - line) : strlen(line);
        const char *p = line;
        while (p < line + ll && (*p == ' ' || *p == '\t'))
            p++;
        if (p < line + ll && *p != '#' && strncmp(p, key, strlen(key)) == 0) {
            /* The last definition counts, as in a shell. */
            p += strlen(key);
            char value[512];
            size_t v = 0;
            int ok = p < line + ll && *p == '"', closed = 0, dollar_home = 0;
            if (ok)
                p++;
            if (ok && strncmp(p, "$HOME", 5) == 0 && (p[5] == '/' || p[5] == '"')) {
                dollar_home = 1;
                p += 5;
            }
            while (ok && p < line + ll) {
                char c = *p++;
                if (c == '"') {
                    closed = 1;
                    break;
                }
                if (c == '\\' && p < line + ll)
                    c = *p++;
                else if (c == '$' || c == '`')
                    ok = 0;  /* another variable or a command: not what xdg-user-dirs writes */
                if (v + 1 >= sizeof value)
                    ok = 0;
                else
                    value[v++] = c;
            }
            value[v] = '\0';
            /* Nothing but blanks or a comment after the closing quote. */
            while (closed && p < line + ll && (*p == ' ' || *p == '\t'))
                p++;
            if (!ok || !closed || (p < line + ll && *p != '#')
                || (!dollar_home && value[0] != '/')) {
                result = GAUDIT_PUBLIC_CONFIG_UNKNOWN;
                out[0] = '\0';
            } else {
                char full[1024];
                snprintf(full, sizeof full, "%s%s", dollar_home ? home : "", value);
                size_t fl = strlen(full);
                while (fl > 1 && full[fl - 1] == '/')
                    full[--fl] = '\0';
                char h[512];
                snprintf(h, sizeof h, "%s", home);
                size_t hl = strlen(h);
                while (hl > 1 && h[hl - 1] == '/')
                    h[--hl] = '\0';
                if (strcmp(full, h) == 0) {
                    result = GAUDIT_PUBLIC_CONFIG_DISABLED;
                    out[0] = '\0';
                } else if (fl < out_len && strstr(full, "/../") == NULL
                           && (fl < 3 || strcmp(full + fl - 3, "/..") != 0)) {
                    result = GAUDIT_PUBLIC_CONFIG_SET;
                    memcpy(out, full, fl + 1);
                } else {
                    result = GAUDIT_PUBLIC_CONFIG_UNKNOWN;
                    out[0] = '\0';
                }
            }
        }
        line = end != NULL ? end + 1 : NULL;
    }
    return result;
}

/* --- The names ---------------------------------------------------------------- */

typedef struct {
    char name[256];
    char lang[32];
    int from_machine, current;
} name_entry;

typedef struct {
    name_entry *e;
    unsigned n;
} names;

/* A name a folder can have: one path component, no control characters. */
static int plain_name(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= 256 || strcmp(s, ".") == 0 || strcmp(s, "..") == 0)
        return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++)
        if (*p < 0x20 || *p == 0x7f || *p == '/')
            return 0;
    return 1;
}

static void add_name(names *ns, const char *name, const char *lang, int from_machine, int current)
{
    if (!plain_name(name))
        return;
    for (unsigned i = 0; i < ns->n; i++)
        if (strcmp(ns->e[i].name, name) == 0 && strcmp(ns->e[i].lang, lang) == 0) {
            ns->e[i].from_machine |= from_machine;
            ns->e[i].current |= current;
            return;
        }
    if (ns->n >= MAX_NAMES)
        return;
    name_entry *e = &ns->e[ns->n++];
    snprintf(e->name, sizeof e->name, "%s", name);
    snprintf(e->lang, sizeof e->lang, "%s", lang);
    e->from_machine = from_machine;
    e->current = current;
}

/* A language folder's name: letters, digits, '_', '@', '.', '-'. */
static int plain_lang(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= 32 || s[0] == '.')
        return 0;
    for (const char *c = s; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9')
              || *c == '_' || *c == '@' || *c == '.' || *c == '-'))
            return 0;
    return 1;
}

static void add_machine_names(names *ns, const char *dir)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!plain_lang(de->d_name))
            continue;
        char path[1024];
        snprintf(path, sizeof path, "%s/%s/LC_MESSAGES/xdg-user-dirs.mo", dir, de->d_name);
        size_t len = 0;
        unsigned char *mo = read_file(path, &len);
        char name[256];
        if (mo != NULL && gaudit_mo_lookup(mo, len, "Public", name, sizeof name) == 0)
            add_name(ns, name, de->d_name, 1, 1);
        free(mo);
    }
    closedir(d);
}

/* --- The search --------------------------------------------------------------- */

static void first_line(const char *path, char *out, size_t len)
{
    size_t got = 0;
    unsigned char *text = read_file(path, &got);
    out[0] = '\0';
    if (text != NULL) {
        snprintf(out, len, "%.*s", (int)strcspn((char *)text, "\r\n"), (char *)text);
        for (char *c = out; *c != '\0'; c++)
            if ((unsigned char)*c < 0x20 || *c == 0x7f)
                *c = '?';
    }
    free(text);
}

static void system_default(const char *path, char *out, size_t len)
{
    size_t got = 0;
    char *text = (char *)read_file(path, &got);
    out[0] = '\0';
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        while (*line == ' ' || *line == '\t')
            line++;
        if (strncmp(line, "PUBLICSHARE=", 12) == 0) {
            char *v = line + 12;
            v[strcspn(v, " \t#")] = '\0';
            if (plain_name(v))
                snprintf(out, len, "%s", v);
            else
                out[0] = '\0';
        }
    }
    free(text);
}

/* What a folder holds, counted up to 1000, never through a link; -1 when
 * it cannot be read. */
static long count_entries(const char *path)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if (d == NULL) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    long n = 0;
    struct dirent *de;
    while (n < 1000 && (de = readdir(d)) != NULL)
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
            n++;
    closedir(d);
    return n;
}

/* The language of user-dirs.locale as a catalog's would start ("nb_NO" -> "nb"). */
static int lang_matches(const char *catalog_lang, const char *locale)
{
    size_t n = strcspn(locale, "_.@");
    return n > 0 && strncmp(catalog_lang, locale, n) == 0
           && (catalog_lang[n] == '\0' || catalog_lang[n] == '_' || catalog_lang[n] == '@');
}

int gaudit_public_share_find(const gaudit_public_where *where, gaudit_public_share *out)
{
    memset(out, 0, sizeof *out);
    if (where == NULL || where->home == NULL || where->home[0] != '/')
        return -1;
    const char *home = where->home;
    char user_dirs[1024], user_locale[1024];
    snprintf(user_dirs, sizeof user_dirs, "%s/.config/user-dirs.dirs", home);
    snprintf(user_locale, sizeof user_locale, "%s/.config/user-dirs.locale", home);

    size_t len = 0;
    char *dirs_text = (char *)read_file(where->user_dirs != NULL ? where->user_dirs : user_dirs, &len);
    if (dirs_text != NULL)
        out->config = gaudit_public_parse_user_dirs(dirs_text, home, out->standard,
                                                    sizeof out->standard);
    free(dirs_text);
    struct stat st;
    out->standard_exists = out->config == GAUDIT_PUBLIC_CONFIG_SET && stat(out->standard, &st) == 0
                           && S_ISDIR(st.st_mode);
    first_line(where->user_locale != NULL ? where->user_locale : user_locale, out->locale,
               sizeof out->locale);
    system_default(where->system_defaults != NULL ? where->system_defaults
                                                  : "/etc/xdg/user-dirs.defaults",
                   out->system_default, sizeof out->system_default);

    /* Every name it can have: the project's table, the machine's catalogs,
     * the system's default and the one user-dirs.dirs names. */
    names ns = { calloc(MAX_NAMES, sizeof(name_entry)), 0 };
    if (ns.e == NULL)
        return -1;
    for (unsigned i = 0; i < gaudit_xdg_public_names_count; i++)
        add_name(&ns, gaudit_xdg_public_names[i].name, gaudit_xdg_public_names[i].lang, 0,
                 gaudit_xdg_public_names[i].current);
    static const char *const usual[] = { "/usr/share/locale", "/usr/share/locale-langpack", NULL };
    const char *const *dirs = where->locale_dirs != NULL ? where->locale_dirs : usual;
    for (size_t i = 0; dirs[i] != NULL; i++)
        add_machine_names(&ns, dirs[i]);
    if (out->system_default[0] != '\0')
        add_name(&ns, out->system_default, "", 1, 1);
    const char *standard_base = NULL;
    if (out->config == GAUDIT_PUBLIC_CONFIG_SET) {
        size_t hl = strlen(home);
        const char *rest = out->standard + hl;
        if (strncmp(out->standard, home, hl) == 0 && rest[0] == '/' && strchr(rest + 1, '/') == NULL)
            standard_base = rest + 1;  /* straight in the home folder */
        if (standard_base != NULL)
            add_name(&ns, standard_base, "", 1, 1);
    }
    out->names = ns.n;

    /* The home folder's own folders (and links) with one of those names. */
    struct stat home_st;
    dev_t home_dev = stat(home, &home_st) == 0 ? home_st.st_dev : 0;
    DIR *d = opendir(home);
    if (d == NULL) {
        free(ns.e);
        return -1;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char path[1024];
        snprintf(path, sizeof path, "%s/%s", home, de->d_name);
        if (lstat(path, &st) != 0 || !(S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)))
            continue;
        const name_entry *best = NULL;
        int best_score = -1, case_differs = 0;
        for (unsigned i = 0; i < ns.n; i++) {
            int exact = strcmp(ns.e[i].name, de->d_name) == 0;
            if (!exact && strcasecmp(ns.e[i].name, de->d_name) != 0)
                continue;
            /* Prefer exact, then the language the names were made in, then
             * what the machine itself says. */
            int score = exact * 4 + (out->locale[0] != '\0' && lang_matches(ns.e[i].lang, out->locale)) * 2
                        + ns.e[i].from_machine;
            if (score > best_score) {
                best = &ns.e[i];
                best_score = score;
                case_differs = !exact;
            }
        }
        if (best == NULL)
            continue;
        if (out->n_found >= GAUDIT_PUBLIC_MAX_FOUND) {
            out->more = 1;
            continue;
        }
        gaudit_public_folder *f = &out->found[out->n_found++];
        snprintf(f->name, sizeof f->name, "%s", de->d_name);
        snprintf(f->lang, sizeof f->lang, "%s", best->lang);
        f->from_machine = best->from_machine;
        f->current_name = best->current;
        f->case_differs = case_differs;
        f->is_standard = standard_base != NULL && strcmp(standard_base, de->d_name) == 0;
        if (S_ISLNK(st.st_mode)) {
            f->symlink = 1;
            ssize_t n = readlink(path, f->link_target, sizeof f->link_target - 1);
            f->link_target[n > 0 ? n : 0] = '\0';
        } else if (st.st_dev != home_dev) {
            /* A mount (a network or cloud folder, another disk): never
             * listed, since listing it may fetch it over the network. */
            f->entries = -2;
        } else {
            f->entries = count_entries(path);
        }
    }
    closedir(d);
    free(ns.e);
    return 0;
}

/* --- Tidying up the structure ------------------------------------------------- */

/* A folder straight beneath dirfd by one plain name, never through a link,
 * the user's own; -1 otherwise. */
static int open_own_folder(int dirfd, const char *name)
{
    if (name == NULL || !plain_name(name))
        return -1;
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    int fd = (int)syscall(SYS_openat2, dirfd, name, &how, sizeof how);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid())) {
        close(fd);
        fd = -1;
    }
    return fd;
}

/* Both folders opened, checked, and the duplicate's listing; -1 refused. */
static int merge_open(const char *home, const char *from, const char *to, int *from_fd, int *to_fd,
                      DIR **d)
{
    *from_fd = *to_fd = -1;
    *d = NULL;
    if (home == NULL || home[0] != '/' || from == NULL || to == NULL || strcmp(from, to) == 0)
        return -1;
    int home_fd = open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (home_fd < 0)
        return -1;
    *from_fd = open_own_folder(home_fd, from);
    *to_fd = open_own_folder(home_fd, to);
    close(home_fd);
    struct stat a, b;
    int list_fd = *from_fd >= 0 ? dup(*from_fd) : -1;
    *d = list_fd >= 0 ? fdopendir(list_fd) : NULL;
    if (*d == NULL && list_fd >= 0)
        close(list_fd);
    struct stat h;
    /* Both on the home folder's own filesystem: a mount is never listed
     * (that may fetch it over the network) nor moved across. */
    if (*from_fd < 0 || *to_fd < 0 || *d == NULL || fstat(*from_fd, &a) != 0
        || fstat(*to_fd, &b) != 0 || (a.st_dev == b.st_dev && a.st_ino == b.st_ino)
        || stat(home, &h) != 0 || a.st_dev != h.st_dev || b.st_dev != h.st_dev) {
        if (*d != NULL)
            closedir(*d);
        if (*from_fd >= 0)
            close(*from_fd);
        if (*to_fd >= 0)
            close(*to_fd);
        return -1;
    }
    return 0;
}

static void note_clash(gaudit_public_merge_result *r, const char *name)
{
    if (r->clashes < GAUDIT_PUBLIC_MAX_CLASHES)
        snprintf(r->clash[r->clashes], sizeof r->clash[0], "%s", name);
    r->clashes++;
}

/* The check, on open folders: each entry by itself, never through a link. */
static int merge_scan(int from_fd, int to_fd, DIR *d, gaudit_public_merge_result *r)
{
    struct stat to_st;
    if (fstat(to_fd, &to_st) != 0)
        return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(to_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0)
            note_clash(r, de->d_name);         /* a name already in use: the user decides */
        else if (errno != ENOENT)
            r->failed++;
        else if (fstatat(from_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            r->failed++;
        else if (st.st_dev != to_st.st_dev)
            r->other_disk++;                   /* a mount inside: never copied */
        else
            r->moved++;                        /* can go */
    }
    rewinddir(d);
    return r->clashes + r->other_disk + r->failed == 0 ? 0 : 1;
}

int gaudit_public_merge_check(const char *home, const char *from, const char *to,
                              gaudit_public_merge_result *r)
{
    memset(r, 0, sizeof *r);
    int from_fd, to_fd;
    DIR *d;
    if (merge_open(home, from, to, &from_fd, &to_fd, &d) != 0)
        return -1;
    int result = merge_scan(from_fd, to_fd, d, r);
    closedir(d);
    close(from_fd);
    close(to_fd);
    return result;
}

int gaudit_public_merge(const char *home, const char *from, const char *to,
                        gaudit_public_merge_result *r)
{
    memset(r, 0, sizeof *r);
    int from_fd, to_fd;
    DIR *d;
    if (merge_open(home, from, to, &from_fd, &to_fd, &d) != 0)
        return -1;
    int result = merge_scan(from_fd, to_fd, d, r);
    if (result == 0) {
        /* Nothing in the way: move, still never replacing. */
        memset(r, 0, sizeof *r);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (renameat2(from_fd, de->d_name, to_fd, de->d_name, RENAME_NOREPLACE) == 0)
                r->moved++;
            else if (errno == EEXIST)
                note_clash(r, de->d_name);
            else if (errno == EXDEV)
                r->other_disk++;
            else
                r->failed++;
        }
        result = r->clashes + r->other_disk + r->failed == 0 ? 0 : 1;
    } else {
        r->moved = 0;  /* nothing was moved */
    }
    closedir(d);
    close(from_fd);
    close(to_fd);
    return result;
}

int gaudit_public_remove_empty(const char *home, const char *name)
{
    if (home == NULL || home[0] != '/')
        return -1;
    int home_fd = open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (home_fd < 0)
        return -1;
    int fd = open_own_folder(home_fd, name);
    if (fd < 0) {
        close(home_fd);
        return -1;
    }
    close(fd);
    /* Fails by itself unless it is an empty folder, also if it was swapped
     * for a link meanwhile: a link is not a folder to remove. */
    int r = unlinkat(home_fd, name, AT_REMOVEDIR);
    int err = errno;
    close(home_fd);
    if (r == 0)
        return 0;
    return err == ENOTEMPTY || err == EEXIST ? 1 : -1;
}

/* --- Services that share folders ------------------------------------------- */

int gaudit_path_within(const char *path, const char *folder)
{
    size_t n = strlen(folder);
    return n > 0 && strncmp(path, folder, n) == 0 && (path[n] == '\0' || path[n] == '/'
                                                      || strcmp(folder, "/") == 0);
}

static void add_share(gaudit_share_services *out, gaudit_share_kind kind, const char *name,
                      const char *path)
{
    if (path == NULL || path[0] != '/')
        return;
    if (out->n >= GAUDIT_SHARE_MAX) {
        out->more = 1;
        return;
    }
    gaudit_share_service *s = &out->s[out->n++];
    s->kind = kind;
    snprintf(s->name, sizeof s->name, "%s", name);
    snprintf(s->path, sizeof s->path, "%s", path);
    size_t l = strlen(s->path);
    while (l > 1 && s->path[l - 1] == '/')
        s->path[--l] = '\0';
    for (char *c = s->name; *c != '\0'; c++)
        if ((unsigned char)*c < 0x20 || *c == 0x7f)
            *c = '?';
}

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r'))
        s[--n] = '\0';
    return s;
}

/* A Samba boolean: 1 yes, 0 no, -1 neither. */
static int smb_bool(const char *v)
{
    if (strcasecmp(v, "yes") == 0 || strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0)
        return 1;
    if (strcasecmp(v, "no") == 0 || strcasecmp(v, "false") == 0 || strcmp(v, "0") == 0)
        return 0;
    return -1;
}

/* What a parameter says about guests and writing, into guest and write
 * (left as they are when it says nothing). Samba's synonyms: "public" for
 * "guest ok", "guest only" implies it; "writable", "writeable" and
 * "write ok" are the inverse of "read only". */
static void smb_access(const char *key, const char *value, int *guest, int *write)
{
    int b = smb_bool(value);
    if (b < 0)
        return;
    if (strcmp(key, "guestok") == 0 || strcmp(key, "public") == 0)
        *guest = b;
    else if (strcmp(key, "guestonly") == 0 && b)
        *guest = 1;
    else if (strcmp(key, "readonly") == 0)
        *write = !b;
    else if (strcmp(key, "writable") == 0 || strcmp(key, "writeable") == 0 || strcmp(key, "writeok") == 0)
        *write = b;
}

/* server min protocol below SMB2: SMB1 and its forerunners. */
static int smb1_protocol(const char *v)
{
    static const char *const old[] = { "CORE", "COREPLUS", "LANMAN1", "LANMAN2", "NT1" };
    for (size_t i = 0; i < sizeof old / sizeof old[0]; i++)
        if (strcasecmp(v, old[i]) == 0)
            return 1;
    return 0;
}

typedef struct {
    int guest, write;            /* the defaults [global] sets for every share */
    int usershare_guests;        /* usershare allow guests */
} smb_globals;

/* One pass over smb.conf: globals (pass 0), or the shares (pass 1). */
static void smb_pass(char *text, int pass, const char *home, smb_globals *g,
                     gaudit_share_services *out, char *usershare_dir, size_t len)
{
    char section[128] = "";
    int in_share = 0, guest = 0, write = 0;
    char share_path[512] = "";
    /* A share ends where the next section starts, or at the end. */
#define FLUSH_SHARE()                                                                  \
    do {                                                                               \
        if (pass == 1 && in_share && share_path[0] != '\0') {                          \
            unsigned before = out->n;                                                  \
            add_share(out, GAUDIT_SHARE_SAMBA, section, share_path);                   \
            if (out->n > before) {                                                     \
                out->s[out->n - 1].guest = guest;                                      \
                out->s[out->n - 1].writable = write;                                   \
            }                                                                          \
        }                                                                              \
    } while (0)
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        char *l = trim(line);
        if (*l == '#' || *l == ';' || *l == '\0')
            continue;
        if (*l == '[') {
            char *close = strchr(l, ']');
            if (close != NULL) {
                FLUSH_SHARE();
                *close = '\0';
                snprintf(section, sizeof section, "%s", l + 1);
                in_share = strcasecmp(section, "global") != 0 && strcasecmp(section, "printers") != 0
                           && strcasecmp(section, "print$") != 0;
                guest = g->guest;
                write = g->write;
                share_path[0] = '\0';
                if (strcasecmp(section, "homes") == 0)
                    snprintf(share_path, sizeof share_path, "%s", home);
            }
            continue;
        }
        char *eq = strchr(l, '=');
        if (eq == NULL)
            continue;
        *eq = '\0';
        char key[64];
        size_t k = 0;
        for (char *c = l; *c != '\0' && k + 1 < sizeof key; c++)
            if (*c != ' ' && *c != '\t')
                key[k++] = (char)(*c >= 'A' && *c <= 'Z' ? *c + 32 : *c);
        key[k] = '\0';
        char *value = trim(eq + 1);
        int global = strcasecmp(section, "global") == 0;
        if (pass == 0 && global) {
            if (strcmp(key, "usersharepath") == 0)
                snprintf(usershare_dir, len, "%s", value);
            else if (strcmp(key, "serverminprotocol") == 0 || strcmp(key, "minprotocol") == 0)
                out->smb1 = smb1_protocol(value);
            else if (strcmp(key, "usershareallowguests") == 0)
                g->usershare_guests = smb_bool(value) == 1;
            else
                smb_access(key, value, &g->guest, &g->write);
        }
        if (pass == 0 && strcmp(key, "include") == 0)
            out->includes = 1;
        if (pass == 1 && in_share) {
            if (strcmp(key, "path") == 0 && strcasecmp(section, "homes") != 0)
                snprintf(share_path, sizeof share_path, "%s", strstr(value, "%") == NULL ? value : "");
            else
                smb_access(key, value, &guest, &write);
        }
    }
    FLUSH_SHARE();
#undef FLUSH_SHARE
}

/* smb.conf: the shares' paths ([homes] is the home folder), how each is
 * set up, Samba as a whole, and where the usershares are kept. Parameter
 * names are compared without case or spaces, as Samba does. */
static void read_smb_conf(const char *path, const char *home, gaudit_share_services *out,
                          char *usershare_dir, size_t len, smb_globals *g)
{
    size_t got = 0;
    char *text = (char *)read_file(path, &got);
    if (text == NULL)
        return;
    out->samba_read = 1;
    char *copy = strdup(text);
    if (copy != NULL) {
        smb_pass(text, 0, home, g, out, usershare_dir, len);
        smb_pass(copy, 1, home, g, out, usershare_dir, len);
    }
    free(copy);
    free(text);
}

/* A usershare's ACL ("S-1-1-0:F,S-1-5-21-...:R"): whether everyone
 * (S-1-1-0) may change files, not denied. */
static int acl_everyone_writes(const char *acl)
{
    const char *p = strstr(acl, "S-1-1-0:");
    if (p == NULL)
        return 0;
    char right = p[8];
    return right == 'F' || right == 'f';
}

static void read_usershares(const char *dir, const smb_globals *g, gaudit_share_services *out)
{
    DIR *d = opendir(dir);
    if (d == NULL) {
        struct stat st;
        if (errno == EACCES && stat(dir, &st) == 0)
            out->usershares_unreadable = 1;
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char path[1024];
        snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
        size_t got = 0;
        char *text = (char *)read_file(path, &got);
        char shared[512] = "", name[128] = "";
        int guest_ok = 0, writes = 0;
        snprintf(name, sizeof name, "%.127s", de->d_name);
        for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
            next = strchr(line, '\n');
            if (next != NULL)
                *next++ = '\0';
            if (strncmp(line, "path=", 5) == 0)
                snprintf(shared, sizeof shared, "%s", trim(line + 5));
            else if (strncmp(line, "sharename=", 10) == 0)
                snprintf(name, sizeof name, "%s", trim(line + 10));
            else if (strncmp(line, "guest_ok=", 9) == 0)
                guest_ok = line[9] == 'y' || line[9] == 'Y';
            else if (strncmp(line, "usershare_acl=", 14) == 0)
                writes = acl_everyone_writes(line + 14);
        }
        free(text);
        unsigned before = out->n;
        add_share(out, GAUDIT_SHARE_SAMBA_USER, name, shared);
        if (out->n > before) {
            /* guest_ok counts only where smb.conf allows guests for
             * usershares; without the file, not known. */
            out->s[out->n - 1].guest = !guest_ok ? 0 : !out->samba_read ? 2 : g->usershare_guests;
            out->s[out->n - 1].writable = writes;
        }
    }
    closedir(d);
}

/* GNOME Sharing's settings, from the user's dconf database. */
static int user_unit_locked(const gaudit_share_where *w, int lock);

static void read_gnome_settings(const gaudit_share_where *where, gaudit_share_services *out)
{
    struct stat st;
    const char *program = where->gnome_share != NULL ? where->gnome_share
                                                     : "/usr/libexec/gnome-user-share-webdav";
    out->gnome_installed = lstat(program, &st) == 0 && S_ISREG(st.st_mode)
                           && (where->gnome_share != NULL || st.st_uid == 0);
    if (!out->gnome_installed)
        return;
    out->locked[GAUDIT_LOCK_WEBDAV] = user_unit_locked(where, GAUDIT_LOCK_WEBDAV);
    char db[1024];
    if (where->dconf_user != NULL)
        snprintf(db, sizeof db, "%s", where->dconf_user);
    else
        snprintf(db, sizeof db, "%s/.config/dconf/user", where->home != NULL ? where->home : "");
    snprintf(out->gnome_password, sizeof out->gnome_password, "never");
    out->gnome_read = 1;
    char pw[16];
    gaudit_dconf_status a = gaudit_dconf_string(db, "/org/gnome/desktop/file-sharing/require-password",
                                                pw, sizeof pw);
    if (a == GAUDIT_DCONF_FOUND && (strcmp(pw, "never") == 0 || strcmp(pw, "on_write") == 0
                                    || strcmp(pw, "always") == 0))
        snprintf(out->gnome_password, sizeof out->gnome_password, "%s", pw);
    else if (a != GAUDIT_DCONF_MISSING)
        out->gnome_read = 0;
    unsigned n = 0;
    gaudit_dconf_status b = gaudit_dconf_strv_count(
        db, "/org/gnome/settings-daemon/plugins/sharing/gnome-user-share-webdav/enabled-connections", &n);
    if (b == GAUDIT_DCONF_FOUND)
        out->gnome_networks = (int)n;
    else if (b != GAUDIT_DCONF_MISSING)
        out->gnome_read = 0;
}

/* The user's own processes: gnome-user-share's and Rygel's programs
 * running as uid, by the program each runs. */
static void read_running(const char *proc, unsigned uid, int *gnome, char *gnome_name, size_t len,
                         int *rygel)
{
    *gnome = *rygel = 0;
    DIR *d = opendir(proc);
    if (d == NULL)
        return;
    struct dirent *de;
    while ((!*gnome || !*rygel) && (de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9')
            continue;
        char path[512], target[512];
        snprintf(path, sizeof path, "%s/%s/status", proc, de->d_name);
        size_t got = 0;
        char *status = (char *)read_file(path, &got);
        const char *u = status != NULL ? strstr(status, "\nUid:") : NULL;
        unsigned real = 0;
        int mine = u != NULL && sscanf(u + 6, "%u", &real) == 1 && real == uid;
        free(status);
        if (!mine)
            continue;
        snprintf(path, sizeof path, "%s/%s/exe", proc, de->d_name);
        ssize_t n = readlink(path, target, sizeof target - 1);
        if (n <= 0)
            continue;
        target[n] = '\0';
        const char *base = strrchr(target, '/');
        base = base != NULL ? base + 1 : target;
        if (!*gnome && strncmp(base, "gnome-user-share", 16) == 0) {
            *gnome = 1;
            snprintf(gnome_name, len, "%s", base);
        } else if (strcmp(base, "rygel") == 0) {
            *rygel = 1;
        }
    }
    closedir(d);
}

static void add_gnome(gaudit_share_services *out, const char *name, const char *publicshare)
{
    unsigned before = out->n;
    add_share(out, GAUDIT_SHARE_GNOME, name, publicshare);
    if (out->n > before) {
        /* Its own setting, when it could be read: no password at all, a
         * password only for changes, or always one. */
        gaudit_share_service *g = &out->s[out->n - 1];
        const char *pw = out->gnome_password;
        g->guest = !out->gnome_read || pw[0] == '\0' ? 2 : strcmp(pw, "always") != 0;
        g->writable = !out->gnome_read || pw[0] == '\0' ? 2 : strcmp(pw, "never") == 0;
    }
}

/* A folder Rygel or MiniDLNA shares: DLNA has no login, so anyone on the
 * network can read it, and none can change it. */
static void add_media(gaudit_share_services *out, gaudit_share_kind kind, const char *name,
                      const char *path)
{
    unsigned before = out->n;
    add_share(out, kind, name, path);
    if (out->n > before) {
        out->s[out->n - 1].guest = 1;
        out->s[out->n - 1].writable = 0;
    }
}

static void under_etc(const gaudit_share_where *w, const char *path, char *out, size_t len)
{
    snprintf(out, len, "%s%s", w->etc != NULL ? w->etc : "", path);
}

static int root_file(const gaudit_share_where *w, const char *path)
{
    char p[1024];
    struct stat st;
    under_etc(w, path, p, sizeof p);
    return lstat(p, &st) == 0 && S_ISREG(st.st_mode) && (w->etc != NULL || st.st_uid == 0);
}

/* [MediaExport] in a rygel.conf: 1 with its uris (and enabled) read, 0
 * when the file has no such section, -1 when it cannot be read. */
static int rygel_uris(const char *path, int *enabled, char *uris, size_t len)
{
    size_t got = 0;
    char *text = (char *)read_file(path, &got);
    if (text == NULL)
        return -1;
    int in = 0, found = 0;
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        char *l = trim(line);
        if (*l == '[') {
            in = strncmp(l, "[MediaExport]", 13) == 0;
            found |= in;
            continue;
        }
        char *eq = strchr(l, '=');
        if (!in || eq == NULL || *l == '#')
            continue;
        *eq = '\0';
        char *key = trim(l), *value = trim(eq + 1);
        if (strcmp(key, "uris") == 0)
            snprintf(uris, len, "%s", value);
        else if (strcmp(key, "enabled") == 0)
            *enabled = strcmp(value, "false") != 0;
    }
    free(text);
    return found;
}

/* Rygel's folders, each an absolute path: @MUSIC@, @VIDEOS@ and
 * @PICTURES@ through user-dirs.dirs, file:// URIs and plain paths; anything
 * else (another scheme, an escaped character) is left out. */
static void rygel_folders(const gaudit_share_where *w, gaudit_share_services *out)
{
    char user_conf[1024], sys_conf[1024], uris[2048] = "";
    int enabled = 1;
    snprintf(user_conf, sizeof user_conf, "%s/.config/rygel.conf", w->home != NULL ? w->home : "");
    under_etc(w, "/etc/rygel.conf", sys_conf, sizeof sys_conf);
    if (rygel_uris(user_conf, &enabled, uris, sizeof uris) != 1) {
        enabled = 1;
        uris[0] = '\0';
        if (rygel_uris(sys_conf, &enabled, uris, sizeof uris) < 0)
            snprintf(uris, sizeof uris, "@MUSIC@;@VIDEOS@;@PICTURES@");  /* Rygel's own default */
    }
    if (!enabled)
        return;
    char dirs_file[1024];
    snprintf(dirs_file, sizeof dirs_file, "%s/.config/user-dirs.dirs", w->home != NULL ? w->home : "");
    size_t got = 0;
    char *dirs = (char *)read_file(dirs_file, &got);
    static const struct { const char *var, *key; } vars[] = {
        { "@MUSIC@", "XDG_MUSIC_DIR" }, { "@VIDEOS@", "XDG_VIDEOS_DIR" }, { "@PICTURES@", "XDG_PICTURES_DIR" },
    };
    char *save = NULL;
    for (char *u = strtok_r(uris, ";", &save); u != NULL; u = strtok_r(NULL, ";", &save)) {
        u = trim(u);
        char path[1024] = "";
        for (size_t v = 0; v < sizeof vars / sizeof vars[0]; v++)
            if (strcmp(u, vars[v].var) == 0 && dirs != NULL
                && gaudit_user_dirs_parse_key(dirs, w->home, vars[v].key, path, sizeof path)
                       != GAUDIT_PUBLIC_CONFIG_SET)
                path[0] = '\0';
        if (path[0] == '\0' && strncmp(u, "file://", 7) == 0 && u[7] == '/')
            snprintf(path, sizeof path, "%s", u + 7);
        else if (path[0] == '\0' && u[0] == '/')
            snprintf(path, sizeof path, "%s", u);
        if (path[0] != '/' || strchr(path, '%') != NULL)
            continue;
        add_media(out, GAUDIT_SHARE_RYGEL, "rygel", path);
    }
    free(dirs);
}

static const struct { const char *id, *unit, *program; } locks[GAUDIT_LOCK_COUNT] = {
    { "rygel", "rygel.service", "/usr/bin/rygel" },
    { "webdav", "gnome-user-share-webdav.service", "/usr/libexec/gnome-user-share-webdav" },
    { "minidlna", "minidlna.service", "/usr/sbin/minidlnad" },
    { "nfs", "nfs-server.service", "/usr/sbin/rpc.nfsd" },
    { "vsftpd", "vsftpd.service", "/usr/sbin/vsftpd" },
    { "proftpd", "proftpd.service", "/usr/sbin/proftpd" },
    { "pure-ftpd", "pure-ftpd.service", "/usr/sbin/pure-ftpd" },
    { "ksmbd", "ksmbd.service", "/usr/sbin/ksmbd.mountd" },
    { "rsync", "rsync.service", "/usr/bin/rsync" },
    { "netatalk", "netatalk.service", "/usr/sbin/netatalk" },
    { "apache2", "apache2.service", "/usr/sbin/apache2" },
    { "nginx", "nginx.service", "/usr/sbin/nginx" },
    { "lighttpd", "lighttpd.service", "/usr/sbin/lighttpd" },
    { "remote-desktop", "gnome-remote-desktop.service", "/usr/libexec/gnome-remote-desktop-daemon" },
    { "remote-login", "gnome-remote-desktop.service", "/usr/libexec/gnome-remote-desktop-daemon" },
};

const char *gaudit_share_lock_id(int lock)
{
    return lock >= 0 && lock < GAUDIT_LOCK_COUNT ? locks[lock].id : NULL;
}

const char *gaudit_share_lock_unit(int lock)
{
    return lock >= 0 && lock < GAUDIT_LOCK_COUNT ? locks[lock].unit : NULL;
}

const char *gaudit_share_lock_program(int lock)
{
    return lock >= 0 && lock < GAUDIT_LOCK_COUNT ? locks[lock].program : NULL;
}

int gaudit_share_lock_find(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_LOCK_COUNT; i++)
        if (strcmp(locks[i].id, id) == 0)
            return i;
    return -1;
}

/* A unit masked: its file a link to /dev/null. */
static int masked(const char *path)
{
    char target[64];
    ssize_t n = readlink(path, target, sizeof target - 1);
    if (n <= 0)
        return 0;
    target[n] = '\0';
    return strcmp(target, "/dev/null") == 0;
}

/* A user unit's lock: 2 masked for every account, 1 masked by the user. */
static int user_unit_locked(const gaudit_share_where *w, int lock)
{
    char unit[1024], sys[256];
    snprintf(sys, sizeof sys, "/etc/systemd/user/%s", locks[lock].unit);
    under_etc(w, sys, unit, sizeof unit);
    if (masked(unit))
        return 2;
    snprintf(unit, sizeof unit, "%s/.config/systemd/user/%s", w->home != NULL ? w->home : "",
             locks[lock].unit);
    return masked(unit);
}

static void read_media(const gaudit_share_where *w, gaudit_share_services *out)
{
    out->rygel_installed = root_file(w, "/usr/bin/rygel");
    if (out->rygel_installed) {
        out->locked[GAUDIT_LOCK_RYGEL] = user_unit_locked(w, GAUDIT_LOCK_RYGEL);
        char db[1024];
        if (w->dconf_user != NULL)
            snprintf(db, sizeof db, "%s", w->dconf_user);
        else
            snprintf(db, sizeof db, "%s/.config/dconf/user", w->home != NULL ? w->home : "");
        unsigned n = 0;
        gaudit_dconf_status st = gaudit_dconf_strv_count(
            db, "/org/gnome/settings-daemon/plugins/sharing/rygel/enabled-connections", &n);
        out->rygel_read = st != GAUDIT_DCONF_BAD;
        out->rygel_networks = st == GAUDIT_DCONF_FOUND ? (int)n : 0;
        /* Its folders while it shares: running, or switched on for a network
         * and not locked (locked, Settings cannot start it). */
        if (out->rygel_running || (out->rygel_networks > 0 && !out->locked[GAUDIT_LOCK_RYGEL]))
            rygel_folders(w, out);
    }
    out->minidlna_installed = root_file(w, "/usr/sbin/minidlnad");
    if (!out->minidlna_installed)
        return;
    char link[1024];
    struct stat st;
    under_etc(w, "/etc/systemd/system/minidlna.service", link, sizeof link);
    out->locked[GAUDIT_LOCK_MINIDLNA] = masked(link);
    under_etc(w, "/etc/systemd/system/multi-user.target.wants/minidlna.service", link, sizeof link);
    /* Masked, the link left by enabling it starts nothing. */
    out->minidlna_on = lstat(link, &st) == 0 && !out->locked[GAUDIT_LOCK_MINIDLNA];
    if (!out->minidlna_on)
        return;
    char conf[1024];
    under_etc(w, "/etc/minidlna.conf", conf, sizeof conf);
    size_t got = 0;
    char *text = (char *)read_file(conf, &got);
    int any = 0;
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        char *l = trim(line);
        if (strncmp(l, "media_dir=", 10) != 0)
            continue;
        /* media_dir=[A|V|P|...,]/path: the types first, when given. */
        char *v = l + 10, *comma = strchr(v, ',');
        if (comma != NULL && comma < strchr(v, '/'))
            v = comma + 1;
        add_media(out, GAUDIT_SHARE_MINIDLNA, "minidlna", trim(v));
        any = 1;
    }
    free(text);
    if (text != NULL && !any)
        add_media(out, GAUDIT_SHARE_MINIDLNA, "minidlna", "/var/lib/minidlna");  /* its default */
}

/* --- NFS ------------------------------------------------------------------------ */

/* One client's options into the export's facts; defaults ro, root_squash,
 * secure, sec=sys. */
static void nfs_options(const char *opts, int *rw, int *root, int *insecure, int *krb)
{
    char copy[256];
    snprintf(copy, sizeof copy, "%s", opts != NULL ? opts : "");
    int this_rw = 0, this_krb = 0;
    char *save = NULL;
    for (char *o = strtok_r(copy, ",", &save); o != NULL; o = strtok_r(NULL, ",", &save)) {
        if (strcmp(o, "rw") == 0)
            this_rw = 1;
        else if (strcmp(o, "ro") == 0)
            this_rw = 0;
        else if (strcmp(o, "no_root_squash") == 0)
            *root = 1;
        else if (strcmp(o, "insecure") == 0)
            *insecure = 1;
        else if (strncmp(o, "sec=", 4) == 0)
            this_krb = strncmp(o + 4, "krb5", 4) == 0 && strstr(o + 4, "sys") == NULL;
    }
    *rw |= this_rw;
    *krb &= this_krb;
}

static int nfs_everyone(const char *client)
{
    if (client[0] == '\0' || strcmp(client, "*") == 0)
        return 1;
    const char *slash = strrchr(client, '/');
    return slash != NULL && (strcmp(slash, "/0") == 0 || strcmp(slash, "/0.0.0.0") == 0);
}

static void nfs_line(char *l, gaudit_share_services *out)
{
    /* The path: plain, or in double quotes; \040 as a space. */
    char path[512] = "";
    size_t n = 0;
    if (*l == '"') {
        l++;
        while (*l != '\0' && *l != '"' && n + 1 < sizeof path)
            path[n++] = *l++;
        if (*l == '"')
            l++;
    } else {
        while (*l != '\0' && *l != ' ' && *l != '\t' && n + 1 < sizeof path)
            path[n++] = *l++;
    }
    path[n] = '\0';
    if (path[0] != '/' || out->n_nfs >= sizeof out->nfs / sizeof out->nfs[0])
        return;
    char *w = strstr(path, "\\040");
    while (w != NULL) {
        *w = ' ';
        memmove(w + 1, w + 4, strlen(w + 4) + 1);
        w = strstr(w + 1, "\\040");
    }
    int rw = 0, root = 0, insecure = 0, krb = 1, everyone = 0, clients = 0;
    char defaults[256] = "", shown[128] = "";
    char *save = NULL;
    for (char *t = strtok_r(l, " \t", &save); t != NULL; t = strtok_r(NULL, " \t", &save)) {
        if (t[0] == '-') {
            snprintf(defaults, sizeof defaults, "%s", t + 1);
            continue;
        }
        char *paren = strchr(t, '(');
        char opts[256];
        if (paren != NULL) {
            *paren = '\0';
            snprintf(opts, sizeof opts, "%s", paren + 1);
            char *close = strchr(opts, ')');
            if (close != NULL)
                *close = '\0';
        } else {
            snprintf(opts, sizeof opts, "%s", defaults);
        }
        nfs_options(opts, &rw, &root, &insecure, &krb);
        everyone |= nfs_everyone(t);
        size_t used = strlen(shown);
        snprintf(shown + used, sizeof shown - used, "%s%s", used > 0 ? " " : "", t[0] != '\0' ? t : "*");
        clients++;
    }
    if (clients == 0) {  /* no client at all: every computer, read-only */
        nfs_options(defaults, &rw, &root, &insecure, &krb);
        everyone = 1;
        snprintf(shown, sizeof shown, "*");
    }
    unsigned i = out->n_nfs++;
    snprintf(out->nfs[i].path, sizeof out->nfs[i].path, "%s", path);
    snprintf(out->nfs[i].clients, sizeof out->nfs[i].clients, "%s", shown);
    out->nfs[i].everyone = everyone;
    out->nfs[i].rw = rw;
    out->nfs[i].root = root;
    out->nfs[i].insecure = insecure;
    out->nfs[i].krb = krb;
}

static void nfs_file(const char *path, gaudit_share_services *out)
{
    size_t got = 0;
    char *text = (char *)read_file(path, &got);
    if (text == NULL)
        return;
    /* A backslash at the end of a line joins the next. */
    for (char *bs = strstr(text, "\\\n"); bs != NULL; bs = strstr(bs, "\\\n")) {
        bs[0] = ' ';
        bs[1] = ' ';
    }
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        char *hash = strchr(line, '#');
        if (hash != NULL)
            *hash = '\0';
        char *l = trim(line);
        if (*l != '\0')
            nfs_line(l, out);
    }
    free(text);
}

static void read_nfs(const gaudit_share_where *w, gaudit_share_services *out)
{
    out->nfs_installed = root_file(w, "/usr/sbin/rpc.nfsd");
    if (!out->nfs_installed)
        return;
    char p[1024];
    struct stat st;
    under_etc(w, "/etc/systemd/system/nfs-server.service", p, sizeof p);
    out->locked[GAUDIT_LOCK_NFS] = masked(p);
    under_etc(w, "/etc/systemd/system/multi-user.target.wants/nfs-server.service", p, sizeof p);
    out->nfs_on = lstat(p, &st) == 0 && !out->locked[GAUDIT_LOCK_NFS];
    under_etc(w, "/etc/exports", p, sizeof p);
    nfs_file(p, out);
    under_etc(w, "/etc/exports.d", p, sizeof p);
    DIR *d = opendir(p);
    if (d != NULL) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            size_t len = strlen(de->d_name);
            if (de->d_name[0] == '.' || len < 9 || strcmp(de->d_name + len - 8, ".exports") != 0)
                continue;
            char f[1300];
            snprintf(f, sizeof f, "%s/%s", p, de->d_name);
            nfs_file(f, out);
        }
        closedir(d);
    }
    /* While it starts, each export is a folder shared on the network. */
    for (unsigned i = 0; out->nfs_on && i < out->n_nfs; i++) {
        unsigned before = out->n;
        add_share(out, GAUDIT_SHARE_NFS, "nfs", out->nfs[i].path);
        if (out->n > before) {
            out->s[out->n - 1].guest = !out->nfs[i].krb;
            out->s[out->n - 1].writable = out->nfs[i].rw;
        }
    }
}

/* --- FTP ------------------------------------------------------------------------ */

/* KEY=VALUE in vsftpd.conf: 1 YES, 0 NO, def when missing (its compiled
 * default). */
static int vsftpd_bool(const char *text, const char *key, int def)
{
    int v = def;
    size_t k = strlen(key);
    for (const char *l = text; l != NULL && *l != '\0'; l = strchr(l, '\n') != NULL ? strchr(l, '\n') + 1 : NULL) {
        while (*l == ' ' || *l == '\t')
            l++;
        if (strncmp(l, key, k) != 0 || l[k] != '=')
            continue;
        const char *val = l + k + 1;
        v = strncasecmp(val, "YES", 3) == 0 ? 1 : strncasecmp(val, "NO", 2) == 0 ? 0 : v;
    }
    return v;
}

/* A file's first word, for pure-ftpd's one file per option. */
static int pure_option(const char *dir, const char *name, char *out, size_t len)
{
    char p[1100];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    size_t got = 0;
    char *text = (char *)read_file(p, &got);
    if (text == NULL)
        return -1;
    snprintf(out, len, "%s", trim(text));
    out[strcspn(out, "\r\n")] = '\0';
    free(text);
    return 0;
}

static int unit_on(const gaudit_share_where *w, int lock)
{
    char p[1024], q[300];
    struct stat st;
    snprintf(q, sizeof q, "/etc/systemd/system/%s", locks[lock].unit);
    under_etc(w, q, p, sizeof p);
    if (masked(p))
        return 0;
    snprintf(q, sizeof q, "/etc/systemd/system/multi-user.target.wants/%s", locks[lock].unit);
    under_etc(w, q, p, sizeof p);
    return lstat(p, &st) == 0;
}

static void read_ftp(const gaudit_share_where *w, gaudit_share_services *out)
{
    for (int i = 0; i < 3; i++) {
        int lock = GAUDIT_LOCK_VSFTPD + i;
        char sysunit[300], p[1024];
        out->ftp[i].installed = root_file(w, locks[lock].program);
        if (!out->ftp[i].installed)
            continue;
        snprintf(sysunit, sizeof sysunit, "/etc/systemd/system/%s", locks[lock].unit);
        under_etc(w, sysunit, p, sizeof p);
        out->locked[lock] = masked(p);
        out->ftp[i].anonymous = out->ftp[i].anon_write = out->ftp[i].local = out->ftp[i].tls = 2;
    }
    /* vsftpd: its one file; a key missing has vsftpd's own default. */
    if (out->ftp[0].installed) {
        char p[1024];
        out->ftp[0].on = unit_on(w, GAUDIT_LOCK_VSFTPD);
        under_etc(w, "/etc/vsftpd.conf", p, sizeof p);
        size_t got = 0;
        char *text = (char *)read_file(p, &got);
        if (text != NULL) {
            out->ftp[0].anonymous = vsftpd_bool(text, "anonymous_enable", 1);
            out->ftp[0].anon_write = out->ftp[0].anonymous && vsftpd_bool(text, "anon_upload_enable", 0)
                                     && vsftpd_bool(text, "write_enable", 0);
            out->ftp[0].local = vsftpd_bool(text, "local_enable", 0);
            out->ftp[0].tls = vsftpd_bool(text, "ssl_enable", 0)
                              && vsftpd_bool(text, "force_local_logins_ssl", 1);
            free(text);
        }
    }
    /* proftpd: an <Anonymous> section, and TLSRequired, as far as its
     * files say; how logins go is not read further. */
    if (out->ftp[1].installed) {
        out->ftp[1].on = unit_on(w, GAUDIT_LOCK_PROFTPD);
        char p[1024];
        under_etc(w, "/etc/proftpd/proftpd.conf", p, sizeof p);
        size_t got = 0;
        char *text = (char *)read_file(p, &got);
        if (text != NULL) {
            out->ftp[1].anonymous = 0;
            out->ftp[1].tls = 0;
            out->ftp[1].local = 1;
            for (char *l = text, *next; l != NULL && *l != '\0'; l = next) {
                next = strchr(l, '\n');
                if (next != NULL)
                    *next++ = '\0';
                char *t = trim(l);
                if (strncasecmp(t, "<Anonymous", 10) == 0)
                    out->ftp[1].anonymous = 1;
                else if (strncasecmp(t, "Include", 7) == 0)
                    out->ftp[1].tls = 2;  /* other files, not read */
                else if (strncasecmp(t, "TLSRequired", 11) == 0 && strstr(t, "on") != NULL)
                    out->ftp[1].tls = 1;
            }
            free(text);
        }
    }
    /* pure-ftpd: one file per option; started by its init script. */
    if (out->ftp[2].installed) {
        char dir[1024], v[64];
        under_etc(w, "/etc/pure-ftpd/conf", dir, sizeof dir);
        out->ftp[2].on = !out->locked[GAUDIT_LOCK_PUREFTPD];
        out->ftp[2].anonymous = pure_option(dir, "NoAnonymous", v, sizeof v) == 0
                                    ? strcasecmp(v, "yes") != 0 : 1;
        int unix_auth = pure_option(dir, "UnixAuthentication", v, sizeof v) == 0 && strcasecmp(v, "yes") == 0;
        int pam_auth = pure_option(dir, "PAMAuthentication", v, sizeof v) == 0 && strcasecmp(v, "yes") == 0;
        out->ftp[2].local = unix_auth || pam_auth;
        out->ftp[2].tls = pure_option(dir, "TLS", v, sizeof v) == 0 ? atoi(v) >= 2 : 0;
    }
}

/* rsyncd.conf: global parameters first, as every module's defaults, then
 * one [module] each with its path; no "auth users" means no password,
 * "read only = no" that others may write (read only is the default). */
static void read_rsyncd(const char *path, gaudit_share_services *out)
{
    size_t got = 0;
    char *text = (char *)read_file(path, &got);
    if (text == NULL)
        return;
    int g_auth = 0, g_write = 0, in = 0, auth = 0, write = 0;
    char module[128] = "", mpath[512] = "";
#define RSYNC_FLUSH()                                                        \
    do {                                                                     \
        if (in && mpath[0] == '/') {                                         \
            unsigned before = out->n;                                        \
            add_share(out, GAUDIT_SHARE_RSYNC, module, mpath);               \
            if (out->n > before) {                                           \
                out->s[out->n - 1].guest = !auth;                            \
                out->s[out->n - 1].writable = write;                         \
            }                                                                \
        }                                                                    \
    } while (0)
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        char *l = trim(line);
        if (*l == '#' || *l == '\0')
            continue;
        if (*l == '[') {
            RSYNC_FLUSH();
            char *close = strchr(l, ']');
            if (close != NULL)
                *close = '\0';
            snprintf(module, sizeof module, "%s", trim(l + 1));
            in = 1;
            auth = g_auth;
            write = g_write;
            mpath[0] = '\0';
            continue;
        }
        char *eq = strchr(l, '=');
        if (eq == NULL)
            continue;
        *eq = '\0';
        char *key = trim(l), *value = trim(eq + 1);
        int *a = in ? &auth : &g_auth, *wr = in ? &write : &g_write;
        if (strcasecmp(key, "auth users") == 0)
            *a = value[0] != '\0';
        else if (strcasecmp(key, "read only") == 0)
            *wr = smb_bool(value) == 0;
        else if (in && strcasecmp(key, "path") == 0)
            snprintf(mpath, sizeof mpath, "%s", value);
    }
    RSYNC_FLUSH();
#undef RSYNC_FLUSH
    free(text);
}

/* afp.conf: guests allowed when [Global]'s "uam list" names uams_guest;
 * each volume section with a path (not [Homes], whose paths are every
 * account's own). */
static void read_afp(const char *path, gaudit_share_services *out)
{
    size_t got = 0;
    char *text = (char *)read_file(path, &got);
    if (text == NULL)
        return;
    char *copy = strdup(text);
    int guest = strstr(text, "uams_guest") != NULL;
    char section[128] = "";
    for (char *line = copy, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        char *l = trim(line);
        if (*l == '#' || *l == ';' || *l == '\0')
            continue;
        if (*l == '[') {
            char *close = strchr(l, ']');
            if (close != NULL)
                *close = '\0';
            snprintf(section, sizeof section, "%s", trim(l + 1));
            continue;
        }
        char *eq = strchr(l, '=');
        if (eq == NULL || strcasecmp(section, "Global") == 0 || strcasecmp(section, "Homes") == 0)
            continue;
        *eq = '\0';
        if (strcasecmp(trim(l), "path") != 0)
            continue;
        unsigned before = out->n;
        add_share(out, GAUDIT_SHARE_AFP, section, trim(eq + 1));
        if (out->n > before) {
            out->s[out->n - 1].guest = guest;
            out->s[out->n - 1].writable = 2;  /* its rights are not read */
        }
    }
    free(copy);
    free(text);
}

/* The other servers: that they are there, start, and are not locked. */
static void read_others(const gaudit_share_where *w, gaudit_share_services *out)
{
    for (int i = 0; i < 6; i++) {
        int lock = GAUDIT_LOCK_KSMBD + i;
        char q[300], p[1024];
        snprintf(q, sizeof q, "/usr/lib/systemd/system/%s", locks[lock].unit);
        out->other[i].installed = root_file(w, q);
        if (!out->other[i].installed)
            continue;
        snprintf(q, sizeof q, "/etc/systemd/system/%s", locks[lock].unit);
        under_etc(w, q, p, sizeof p);
        out->locked[lock] = masked(p);
        out->other[i].on = unit_on(w, lock);
        if (lock == GAUDIT_LOCK_RSYNC && out->other[i].on) {
            struct stat st;
            under_etc(w, "/etc/rsyncd.conf", p, sizeof p);
            out->other[i].on = stat(p, &st) == 0;  /* its unit's condition */
            if (out->other[i].on)
                read_rsyncd(p, out);
        }
        if (lock == GAUDIT_LOCK_NETATALK && out->other[i].on) {
            under_etc(w, "/etc/netatalk/afp.conf", p, sizeof p);
            read_afp(p, out);
        }
        if (lock == GAUDIT_LOCK_APACHE) {
            struct stat st;
            under_etc(w, "/etc/apache2/mods-enabled/userdir.load", p, sizeof p);
            out->other[i].userdir = lstat(p, &st) == 0;
            /* userdir serves every account's public_html: this user's, here. */
            snprintf(p, sizeof p, "%s/public_html", w->home != NULL ? w->home : "");
            if (out->other[i].on && out->other[i].userdir && lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
                unsigned before = out->n;
                add_share(out, GAUDIT_SHARE_APACHE, "apache2", p);
                if (out->n > before) {
                    out->s[out->n - 1].guest = 1;
                    out->s[out->n - 1].writable = 0;
                }
            }
        }
    }
}

/* --- Remote desktop -------------------------------------------------------------- */

static void read_remote(const gaudit_share_where *w, gaudit_share_services *out)
{
    out->rd_installed = root_file(w, "/usr/libexec/gnome-remote-desktop-daemon");
    if (!out->rd_installed)
        return;
    char db[1024], p[1024];
    if (w->dconf_user != NULL)
        snprintf(db, sizeof db, "%s", w->dconf_user);
    else
        snprintf(db, sizeof db, "%s/.config/dconf/user", w->home != NULL ? w->home : "");
    out->rd_read = 1;
    /* Each key's default first, as the schema has it. */
    int rdp = 0, rdp_view = 1, vnc = 0, vnc_view = 1;
    char auth[32] = "prompt";
    gaudit_dconf_status st[6] = {
        gaudit_dconf_bool(db, "/org/gnome/desktop/remote-desktop/rdp/enable", &rdp),
        gaudit_dconf_bool(db, "/org/gnome/desktop/remote-desktop/rdp/view-only", &rdp_view),
        gaudit_dconf_bool(db, "/org/gnome/desktop/remote-desktop/vnc/enable", &vnc),
        gaudit_dconf_bool(db, "/org/gnome/desktop/remote-desktop/vnc/view-only", &vnc_view),
        gaudit_dconf_string(db, "/org/gnome/desktop/remote-desktop/vnc/auth-method", auth, sizeof auth),
        GAUDIT_DCONF_MISSING,
    };
    unsigned nets = 0;
    st[5] = gaudit_dconf_strv_count(
        db, "/org/gnome/settings-daemon/plugins/sharing/gnome-remote-desktop/enabled-connections", &nets);
    for (int i = 0; i < 6; i++)
        if (st[i] == GAUDIT_DCONF_BAD)
            out->rd_read = 0;
    out->rd_rdp = rdp;
    out->rd_vnc = vnc;
    out->rd_control = (rdp && !rdp_view) || (vnc && !vnc_view);
    out->rd_prompt = strcmp(auth, "prompt") == 0;
    out->rd_networks = st[5] == GAUDIT_DCONF_FOUND ? (int)nets : 0;
    out->locked[GAUDIT_LOCK_REMOTE] = user_unit_locked(w, GAUDIT_LOCK_REMOTE);
    struct stat sb;
    snprintf(p, sizeof p, "%s/.config/systemd/user/gnome-session.target.wants/gnome-remote-desktop.service",
             w->home != NULL ? w->home : "");
    out->rd_desktop_on = lstat(p, &sb) == 0 && !out->locked[GAUDIT_LOCK_REMOTE];
    under_etc(w, "/etc/systemd/system/gnome-remote-desktop.service", p, sizeof p);
    out->locked[GAUDIT_LOCK_REMOTE_LOGIN] = masked(p);
    under_etc(w, "/etc/systemd/system/graphical.target.wants/gnome-remote-desktop.service", p, sizeof p);
    out->rd_login_on = lstat(p, &sb) == 0 && !out->locked[GAUDIT_LOCK_REMOTE_LOGIN];
}

void gaudit_share_remote_find(const gaudit_share_where *where, gaudit_share_services *out)
{
    memset(out, 0, sizeof *out);
    read_remote(where, out);
}

/* --- Web servers the user started (John, 2026-11-22) ------------------------- */

/* A word's own name: after the last '/', without .js, .mjs or .cjs. */
static void word_name(const char *w, char *out, size_t len)
{
    const char *slash = strrchr(w, '/');
    snprintf(out, len, "%s", slash != NULL ? slash + 1 : w);
    size_t n = strlen(out);
    static const char *const ext[] = { ".js", ".mjs", ".cjs" };
    for (size_t i = 0; i < sizeof ext / sizeof ext[0]; i++) {
        size_t e = strlen(ext[i]);
        if (n > e && strcmp(out + n - e, ext[i]) == 0) {
            out[n - e] = '\0';
            break;
        }
    }
}

/* The first argument after index i that is not an option, or NULL. */
static const char *first_plain(char *const *argv, int argc, int i)
{
    for (int k = i + 1; k < argc; k++)
        if (argv[k][0] != '-')
            return argv[k];
        else if (strcmp(argv[k], "-p") == 0 || strcmp(argv[k], "--port") == 0 || strcmp(argv[k], "-a") == 0
                 || strcmp(argv[k], "-l") == 0 || strcmp(argv[k], "--listen") == 0)
            k++;  /* its value */
    return NULL;
}

static int has(char *const *argv, int argc, const char *w)
{
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], w) == 0)
            return i;
    return 0;
}

int gaudit_web_server_kind(const char *cmdline, size_t len, char *program, size_t plen, char *dir,
                           size_t dlen)
{
    program[0] = dir[0] = '\0';
    char buf[4096];
    if (cmdline == NULL || len == 0 || len >= sizeof buf)
        return 0;
    memcpy(buf, cmdline, len);
    buf[len] = '\0';
    char *argv[64];
    int argc = 0;
    for (size_t i = 0; i < len && argc < 64; i += strlen(buf + i) + 1)
        if (buf[i] != '\0')
            argv[argc++] = buf + i;
    if (argc == 0)
        return 0;
    char base[64];
    word_name(argv[0], base, sizeof base);
    /* Servers of files: what they serve is a folder. */
    if (strncmp(base, "python", 6) == 0) {
        int m = has(argv, argc, "-m");
        if (m > 0 && m + 1 < argc && (strcmp(argv[m + 1], "http.server") == 0 || strcmp(argv[m + 1], "SimpleHTTPServer") == 0)) {
            snprintf(program, plen, "python http.server");
            for (int i = m + 2; i < argc; i++) {
                if ((strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--directory") == 0) && i + 1 < argc)
                    snprintf(dir, dlen, "%s", argv[i + 1]);
                else if (strncmp(argv[i], "--directory=", 12) == 0)
                    snprintf(dir, dlen, "%s", argv[i] + 12);
            }
            return 2;
        }
        if (m > 0 && m + 1 < argc && strcmp(argv[m + 1], "flask") == 0 && has(argv, argc, "run"))
            return snprintf(program, plen, "Flask"), 1;
        if (m > 0 && m + 1 < argc && strcmp(argv[m + 1], "uvicorn") == 0)
            return snprintf(program, plen, "Uvicorn"), 1;
        for (int i = 1; i < argc; i++) {
            char w[64];
            word_name(argv[i], w, sizeof w);
            if (strcmp(w, "manage.py") == 0 && has(argv, argc, "runserver"))
                return snprintf(program, plen, "Django"), 1;
        }
    }
    if (strcmp(base, "php") == 0 && has(argv, argc, "-S")) {
        snprintf(program, plen, "php -S");
        int t = has(argv, argc, "-t");
        if (t > 0 && t + 1 < argc)
            snprintf(dir, dlen, "%s", argv[t + 1]);
        return 2;
    }
    if (strcmp(base, "ruby") == 0 && has(argv, argc, "-run") && has(argv, argc, "httpd")) {
        snprintf(program, plen, "ruby httpd");
        const char *d = first_plain(argv, argc, has(argv, argc, "httpd"));
        if (d != NULL)
            snprintf(dir, dlen, "%s", d);
        return 2;
    }
    /* A program run by an interpreter (node, bun, deno, ruby, python), or on its own. */
    static const struct { const char *name; const char *shown; int file; const char *needs; } table[] = {
        { "http-server", "http-server", 2, NULL }, { "serve", "serve", 2, NULL },
        { "vite", "Vite", 1, NULL }, { "next", "Next.js", 1, NULL }, { "webpack", "webpack", 1, "serve" },
        { "webpack-dev-server", "webpack", 1, NULL }, { "react-scripts", "React", 1, "start" },
        { "nuxt", "Nuxt", 1, NULL }, { "nuxi", "Nuxt", 1, NULL }, { "astro", "Astro", 1, NULL },
        { "ng", "Angular", 1, "serve" }, { "eleventy", "Eleventy", 1, "--serve" },
        { "hugo", "Hugo", 1, "server" }, { "mkdocs", "MkDocs", 1, "serve" }, { "jekyll", "Jekyll", 1, "serve" },
        { "rails", "Rails", 1, "server" }, { "flask", "Flask", 1, "run" }, { "uvicorn", "Uvicorn", 1, NULL },
        { "gunicorn", "Gunicorn", 1, NULL },
    };
    for (int i = 0; i < argc && i < 3; i++) {
        char w[64];
        word_name(argv[i], w, sizeof w);
        for (size_t t = 0; t < sizeof table / sizeof table[0]; t++) {
            if (strcmp(w, table[t].name) != 0)
                continue;
            if (table[t].needs != NULL && !has(argv, argc, table[t].needs)
                && !(strcmp(table[t].needs, "server") == 0 && (has(argv, argc, "serve") || has(argv, argc, "s"))))
                continue;
            snprintf(program, plen, "%s", table[t].shown);
            if (table[t].file == 2) {
                const char *d = first_plain(argv, argc, i);
                if (d != NULL)
                    snprintf(dir, dlen, "%s", d);
            }
            return table[t].file;
        }
    }
    return 0;
}

/* Each of the user's processes holding one of socks: what it is, and for a
 * server of files the folder it serves (its argument, against the folder it
 * runs in, or that folder). */
static void read_web(const gaudit_share_where *where, gaudit_share_services *out)
{
    const char *proc = where->proc != NULL ? where->proc : "/proc";
    char tcp[512], tcp6[512];
    snprintf(tcp, sizeof tcp, "%s/net/tcp", proc);
    snprintf(tcp6, sizeof tcp6, "%s/net/tcp6", proc);
    gaudit_listen_socket socks[64];
    int n = gaudit_listening_own(tcp, tcp6, (uid_t)where->uid, socks, 64);
    if (n <= 0)
        return;
    DIR *d = opendir(proc);
    if (d == NULL)
        return;
    struct dirent *de;
    while (out->n_web < sizeof out->web / sizeof out->web[0] && (de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9')
            continue;
        char path[600];
        snprintf(path, sizeof path, "%s/%s/status", proc, de->d_name);
        size_t got = 0;
        char *status = (char *)read_file(path, &got);
        const char *u = status != NULL ? strstr(status, "\nUid:") : NULL;
        unsigned real = 0;
        int mine = u != NULL && sscanf(u + 6, "%u", &real) == 1 && real == where->uid;
        free(status);
        if (!mine)
            continue;
        /* Which of the sockets it holds, if any. */
        snprintf(path, sizeof path, "%s/%s/fd", proc, de->d_name);
        DIR *fds = opendir(path);
        unsigned port = 0;
        struct dirent *fe;
        while (port == 0 && fds != NULL && (fe = readdir(fds)) != NULL) {
            char link[1000], target[64];
            snprintf(link, sizeof link, "%s/%s", path, fe->d_name);
            ssize_t l = readlink(link, target, sizeof target - 1);
            unsigned long inode;
            if (l <= 0)
                continue;
            target[l] = '\0';
            if (sscanf(target, "socket:[%lu]", &inode) != 1)
                continue;
            for (int k = 0; k < n; k++)
                if (socks[k].inode == inode)
                    port = socks[k].port;
        }
        if (fds != NULL)
            closedir(fds);
        if (port == 0)
            continue;
        snprintf(path, sizeof path, "%s/%s/cmdline", proc, de->d_name);
        size_t clen = 0;
        char *cmd = (char *)read_file(path, &clen);
        char program[32], arg_dir[512];
        int kind = cmd != NULL ? gaudit_web_server_kind(cmd, clen, program, sizeof program, arg_dir, sizeof arg_dir) : 0;
        free(cmd);
        if (kind == 0)
            continue;
        out->web[out->n_web].port = port;
        out->web[out->n_web].file = kind == 2;
        snprintf(out->web[out->n_web].program, sizeof out->web[out->n_web].program, "%s", program);
        out->n_web++;
        if (kind != 2)
            continue;
        /* The folder it serves, absolute. */
        char cwd[512] = "", folder[1100];
        snprintf(path, sizeof path, "%s/%s/cwd", proc, de->d_name);
        ssize_t cl = readlink(path, cwd, sizeof cwd - 1);
        if (cl > 0)
            cwd[cl] = '\0';
        else
            cwd[0] = '\0';
        if (arg_dir[0] == '/')
            snprintf(folder, sizeof folder, "%s", arg_dir);
        else if (cwd[0] == '/' && arg_dir[0] != '\0' && strcmp(arg_dir, ".") != 0)
            snprintf(folder, sizeof folder, "%s/%s", cwd, arg_dir);
        else
            snprintf(folder, sizeof folder, "%s", cwd);
        unsigned before = out->n;
        add_share(out, GAUDIT_SHARE_WEB, program, folder);
        if (out->n > before) {
            out->s[out->n - 1].guest = 1;     /* no login */
            out->s[out->n - 1].writable = 0;  /* they only serve */
        }
    }
    closedir(d);
}

void gaudit_share_services_find(const gaudit_share_where *where, gaudit_share_services *out)
{
    memset(out, 0, sizeof *out);
    char usershare_dir[512] = "/var/lib/samba/usershares";
    smb_globals g = { 0 };
    read_smb_conf(where->smb_conf != NULL ? where->smb_conf : "/etc/samba/smb.conf",
                  where->home != NULL ? where->home : "", out, usershare_dir,
                  sizeof usershare_dir, &g);
    read_usershares(usershare_dir, &g, out);
    read_gnome_settings(where, out);
    int gnome = 0;
    char gnome_name[128] = "";
    read_running(where->proc != NULL ? where->proc : "/proc", where->uid, &gnome, gnome_name,
                 sizeof gnome_name, &out->rygel_running);
    if (gnome && where->publicshare != NULL && where->publicshare[0] == '/')
        add_gnome(out, gnome_name, where->publicshare);
    read_media(where, out);
    read_nfs(where, out);
    read_ftp(where, out);
    read_others(where, out);
    read_remote(where, out);
    read_web(where, out);
    out->bt_obexd = root_file(where, "/usr/libexec/bluetooth/obexd");
    out->bt_blueman = root_file(where, "/usr/bin/blueman-applet");
}

/* --- The language the folders are named in -------------------------------------- */

/* The languages a folder's name can be: English when it is the English
 * name, and each installed catalog that translates one of msgids to it.
 * At most max codes into langs; how many. */
static unsigned name_languages(const char *name, const char *const *msgids,
                               const char *const *dirs, char langs[][32], unsigned max)
{
    unsigned n = 0;
    for (const char *const *m = msgids; *m != NULL && n == 0; m++)
        if (strcmp(name, *m) == 0)
            snprintf(langs[n++], 32, "en");
    for (const char *const *dir = dirs; *dir != NULL; dir++) {
        DIR *d = opendir(*dir);
        if (d == NULL)
            continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL && n < max) {
            if (!plain_lang(de->d_name) || strlen(de->d_name) >= 32)
                continue;
            char path[1024];
            snprintf(path, sizeof path, "%s/%s/LC_MESSAGES/xdg-user-dirs.mo", *dir, de->d_name);
            size_t len = 0;
            unsigned char *mo = read_file(path, &len);
            int match = 0;
            for (const char *const *m = msgids; mo != NULL && *m != NULL && !match; m++) {
                char t[256];
                match = gaudit_mo_lookup(mo, len, *m, t, sizeof t) == 0 && strcmp(t, name) == 0;
            }
            free(mo);
            int seen = 0;
            for (unsigned k = 0; k < n && !seen; k++)
                seen = strcmp(langs[k], de->d_name) == 0;
            if (match && !seen)
                snprintf(langs[n++], 32, "%.31s", de->d_name);
        }
        closedir(d);
    }
    return n;
}

unsigned gaudit_user_dirs_language(const gaudit_public_where *where, char *out, size_t out_len)
{
    out[0] = '\0';
    if (where == NULL || where->home == NULL)
        return 0;
    static const char *const usual[] = { "/usr/share/locale", "/usr/share/locale-langpack", NULL };
    const char *const *dirs = where->locale_dirs != NULL ? where->locale_dirs : usual;
    char p[1024], locale[64] = "";
    snprintf(p, sizeof p, "%s/.config/user-dirs.dirs", where->home);
    size_t len = 0;
    char *text = (char *)read_file(where->user_dirs != NULL ? where->user_dirs : p, &len);
    if (text == NULL)
        return 0;
    snprintf(p, sizeof p, "%s/.config/user-dirs.locale", where->home);
    first_line(where->user_locale != NULL ? where->user_locale : p, locale, sizeof locale);
    /* The folders whose names were made in the language of the time:
     * three, so that one renamed by hand does not decide alone. The msgids
     * are the English names xdg-user-dirs translates. */
    static const struct { const char *key; const char *msgids[3]; } folders[] = {
        { "XDG_PUBLICSHARE_DIR", { "Public", NULL } },
        { "XDG_DOWNLOAD_DIR", { "Downloads", "Download", NULL } },
        { "XDG_DOCUMENTS_DIR", { "Documents", NULL } },
    };
    char common[16][32];
    unsigned n_common = 0, told = 0;
    size_t hl = strlen(where->home);
    for (size_t f = 0; f < sizeof folders / sizeof folders[0]; f++) {
        char path[1024];
        if (gaudit_user_dirs_parse_key(text, where->home, folders[f].key, path, sizeof path)
                != GAUDIT_PUBLIC_CONFIG_SET
            || strncmp(path, where->home, hl) != 0 || path[hl] != '/'
            || strchr(path + hl + 1, '/') != NULL)
            continue;  /* not a folder straight in the home folder: says nothing */
        char langs[16][32];
        unsigned n = name_languages(path + hl + 1, folders[f].msgids, dirs, langs, 16);
        if (n == 0)
            continue;  /* a name of the user's own */
        if (told++ == 0) {
            memcpy(common, langs, sizeof langs[0] * n);
            n_common = n;
            continue;
        }
        unsigned kept = 0;
        for (unsigned i = 0; i < n_common; i++)
            for (unsigned k = 0; k < n; k++)
                if (strcmp(common[i], langs[k]) == 0) {
                    memmove(common[kept++], common[i], 32);
                    break;
                }
        n_common = kept;
    }
    free(text);
    if (told == 0 || n_common == 0)
        return told;
    /* Several languages give the same names (French has Public, Documents
     * too): user-dirs.locale's, if among them, then English, then the first. */
    const char *pick = common[0];
    for (unsigned i = 0; i < n_common; i++)
        if (strcmp(common[i], "en") == 0)
            pick = common[i];
    for (unsigned i = 0; i < n_common; i++)
        if (locale[0] != '\0' && lang_matches(common[i], locale))
            pick = common[i];
    snprintf(out, out_len, "%s", pick);
    return told;
}
