/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "place-names.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_MAX (16 * 1024)

static int id_ok(const char *id)
{
    if (strlen(id) != 8)
        return 0;
    for (const char *c = id; *c; c++)
        if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f')))
            return 0;
    return 1;
}

/* Valid UTF-8, strictly (no overlong forms, no surrogates). */
static int utf8_ok(const unsigned char *s)
{
    while (*s) {
        unsigned c = *s;
        int n = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
        if (n < 0 || (n == 1 && c < 0xC2) || (n == 3 && c > 0xF4))
            return 0;
        unsigned cp = n == 0 ? c : c & (0x3F >> n);
        for (int i = 1; i <= n; i++) {
            if ((s[i] & 0xC0) != 0x80)
                return 0;
            cp = (cp << 6) | (s[i] & 0x3F);
        }
        if ((n == 2 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) || (n == 3 && (cp < 0x10000 || cp > 0x10FFFF)))
            return 0;
        s += n + 1;
    }
    return 1;
}

int gaudit_place_name_ok(const char *name)
{
    size_t len = name != NULL ? strlen(name) : 0;
    if (len == 0 || len >= GAUDIT_PLACE_NAME_MAX || name[0] == ' ' || name[len - 1] == ' ')
        return 0;
    for (const unsigned char *c = (const unsigned char *)name; *c; c++)
        if (*c < 0x20 || *c == 0x7F || *c == '"' || *c == '\\')
            return 0;
    return utf8_ok((const unsigned char *)name);
}

int gaudit_place_names_parse(const char *text, gaudit_place_name *out, int max)
{
    int n = 0;
    for (const char *line = text != NULL ? text : ""; *line != '\0' && n < max;) {
        const char *nl = strchr(line, '\n');
        size_t ll = nl != NULL ? (size_t)(nl - line) : strlen(line);
        if (ll > 9 && ll < 9 + GAUDIT_PLACE_NAME_MAX && line[8] == ' ') {
            gaudit_place_name p;
            memcpy(p.id, line, 8);
            p.id[8] = '\0';
            memcpy(p.name, line + 9, ll - 9);
            p.name[ll - 9] = '\0';
            if (id_ok(p.id) && gaudit_place_name_ok(p.name)
                && gaudit_place_name_for(out, n, p.id) == NULL)
                out[n++] = p;
        }
        line += ll + (nl != NULL ? 1 : 0);
    }
    return n;
}

const char *gaudit_place_name_for(const gaudit_place_name *names, int n, const char *id)
{
    for (int i = 0; id != NULL && i < n; i++)
        if (strcmp(names[i].id, id) == 0)
            return names[i].name;
    return NULL;
}

/* home/.config/gaudit, opened (made when asked) without following a link. */
static int config_dir(const char *home, int make)
{
    static const char *const parts[] = { ".config", "gaudit" };
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    for (size_t i = 0; dir >= 0 && i < sizeof parts / sizeof parts[0]; i++) {
        if (make && mkdirat(dir, parts[i], 0700) != 0 && errno != EEXIST) {
            close(dir);
            return -1;
        }
        int next = openat(dir, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = next;
    }
    return dir;
}

static char *read_names(int dir)
{
    int fd = openat(dir, "place-names", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == getuid() && st.st_size < FILE_MAX) {
        text = malloc((size_t)st.st_size + 1);
        ssize_t r = text != NULL ? read(fd, text, (size_t)st.st_size) : -1;
        if (r == st.st_size)
            text[r] = '\0';
        else {
            free(text);
            text = NULL;
        }
    }
    close(fd);
    return text;
}

char *gaudit_place_names_load(const char *home)
{
    if (home == NULL || home[0] != '/')
        return NULL;
    int dir = config_dir(home, 0);
    if (dir < 0)
        return NULL;
    char *text = read_names(dir);
    close(dir);
    return text;
}

int gaudit_place_name_set(const char *home, const char *id, const char *name)
{
    if (home == NULL || home[0] != '/' || id == NULL || !id_ok(id) || name == NULL
        || (name[0] != '\0' && !gaudit_place_name_ok(name)))
        return -1;
    int dir = config_dir(home, 1);
    if (dir < 0)
        return -1;
    char *text = read_names(dir);
    static gaudit_place_name names[GAUDIT_PLACE_NAMES_MAX];
    int n = gaudit_place_names_parse(text, names, GAUDIT_PLACE_NAMES_MAX);
    free(text);
    int at = -1;
    for (int i = 0; i < n; i++)
        if (strcmp(names[i].id, id) == 0)
            at = i;
    if ((at < 0 && name[0] == '\0') || (at >= 0 && strcmp(names[at].name, name) == 0)) {
        close(dir);  /* as it should be: nothing is written */
        return 0;
    }
    if (name[0] == '\0') {
        if (at >= 0)
            names[at] = names[--n];
    } else if (at >= 0) {
        snprintf(names[at].name, sizeof names[at].name, "%s", name);
    } else if (n < GAUDIT_PLACE_NAMES_MAX) {
        snprintf(names[n].id, sizeof names[n].id, "%s", id);
        snprintf(names[n].name, sizeof names[n].name, "%s", name);
        n++;
    } else {
        close(dir);
        return -1;
    }
    int fd = openat(dir, "place-names.gaudit", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    int ok = fd >= 0;
    for (int i = 0; ok && i < n; i++)
        ok = dprintf(fd, "%s %s\n", names[i].id, names[i].name) > 0;
    if (fd >= 0) {
        ok = ok && fsync(fd) == 0;
        close(fd);
    }
    if (!ok || renameat(dir, "place-names.gaudit", dir, "place-names") != 0) {
        unlinkat(dir, "place-names.gaudit", 0);
        close(dir);
        return -1;
    }
    close(dir);
    return 0;
}

#define ASIDE "place-names.undo"

int gaudit_place_names_set_aside(const char *home)
{
    if (home == NULL || home[0] != '/')
        return -1;
    int dir = config_dir(home, 0);
    if (dir < 0)
        return 0;  /* no folder, so no file */
    (void)unlinkat(dir, ASIDE, 0);  /* from the time before */
    int r = renameat(dir, "place-names", dir, ASIDE) == 0 || errno == ENOENT ? 0 : -1;
    close(dir);
    return r;
}

int gaudit_place_names_return(const char *home, int give_back)
{
    if (home == NULL || home[0] != '/')
        return -1;
    int dir = config_dir(home, 0);
    if (dir < 0)
        return 0;
    int r = (give_back ? renameat(dir, ASIDE, dir, "place-names") : unlinkat(dir, ASIDE, 0)) == 0 || errno == ENOENT
                ? 0 : -1;
    close(dir);
    return r;
}
