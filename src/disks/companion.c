/* SPDX-License-Identifier: GPL-3.0-only */
/* What gaudit-copies and gaudit-disk-scan share. See companion.h. */
#define _GNU_SOURCE
#include "config.h"

#include "companion.h"

#include <adwaita.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glib/gi18n.h>
#include <glib-unix.h>
#include <limits.h>
#include <locale.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "gaudit-environ.h"

/* --- The setup file ------------------------------------------------------- */

/* The home folder from the password database, never $HOME. */
const char *home_dir(void)
{
    const struct passwd *pw = getpwuid(getuid());
    return pw && pw->pw_dir ? pw->pw_dir : NULL;
}

/* Reads the user's setup file: a regular file of the user's own, opened
 * without following a link. 0 when read and valid. */
int load_config(gaudit_xs_config *cfg)
{
    const char *home = home_dir();
    char path[PATH_MAX];
    if (!home || gaudit_xs_config_path(home, path, sizeof path) < 0)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        st.st_size > CONFIG_MAX) {
        close(fd);
        return -1;
    }
    char *text = malloc(CONFIG_MAX + 1);
    size_t len = 0;
    ssize_t n;
    while (text && len <= CONFIG_MAX &&
           (n = read(fd, text + len, CONFIG_MAX + 1 - len)) > 0)
        len += (size_t)n;
    close(fd);
    unsigned bad;
    int rc = (text && len <= CONFIG_MAX) ? gaudit_xs_parse(text, len, cfg, &bad) : -1;
    if (rc != 0 && text)
        fprintf(stderr, "%s: %s is not valid (line %u)\n", g_get_prgname() ? g_get_prgname() : "gaudit", path, bad);
    free(text);
    return rc;
}

/* --- Where the disk is mounted --------------------------------------------- */

/* Reads a file in /proc to its end: such files say 0 for their size. */
static char *read_proc(const char *path, size_t max)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    size_t cap = 64 * 1024, len = 0;
    char *buf = malloc(cap + 1);
    ssize_t n;
    while (buf) {
        if (len == cap) {
            if (cap >= max) {
                free(buf);
                buf = NULL;
                break;
            }
            cap *= 2;
            char *more = realloc(buf, cap + 1);
            if (!more) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = more;
        }
        n = read(fd, buf + len, cap - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        len += (size_t)n;
    }
    close(fd);
    if (buf)
        buf[len] = '\0';
    return buf;
}

/* Undoes the octal escapes mountinfo uses (\040 for a space) in place. */
static void unescape_octal(char *s)
{
    char *w = s;
    for (char *r = s; *r; r++) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '3' && r[2] >= '0' && r[2] <= '7' &&
            r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 3;
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
}

/* Where the filesystem with this UUID is mounted now, by the device its
 * /dev/disk/by-uuid link leads to, never by a label. 0 when found. */
int mounted_at(const char *uuid, char *out, size_t size)
{
    char link[128], dev[PATH_MAX];
    snprintf(link, sizeof link, "/dev/disk/by-uuid/%s", uuid);
    if (!realpath(link, dev))
        return -1;
    char *info = read_proc("/proc/self/mountinfo", MOUNTINFO_MAX);
    if (!info)
        return -1;
    int found = -1;
    char *save = NULL;
    for (char *line = strtok_r(info, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        /* id parent major:minor root mountpoint options [optional...] - fstype source super */
        char *sep = strstr(line, " - ");
        if (!sep)
            continue;
        *sep = '\0';
        char *after = sep + 3;
        char *fields[6] = { 0 };
        char *fs = NULL;
        int i = 0;
        for (char *f = strtok_r(line, " ", &fs); f && i < 6; f = strtok_r(NULL, " ", &fs))
            fields[i++] = f;
        char *as = NULL;
        char *fstype = strtok_r(after, " ", &as);
        char *source = fstype ? strtok_r(NULL, " ", &as) : NULL;
        if (i < 5 || !source)
            continue;
        unescape_octal(source);
        if (strcmp(source, dev) != 0)
            continue;
        unescape_octal(fields[4]);
        if (strlen(fields[4]) >= size)
            continue;
        memcpy(out, fields[4], strlen(fields[4]) + 1);
        found = 0;
        break;
    }
    free(info);
    return found;
}

char *notification_id(const char *uuid)
{
    return g_strconcat("extstore-", uuid, NULL);
}

void close_window(GApplication *app, const char *uuid)
{
    GList *windows = gtk_application_get_windows(GTK_APPLICATION(app));
    for (GList *l = windows; l; l = l->next) {
        const char *for_uuid = g_object_get_data(l->data, "extstore-uuid");
        if (for_uuid && strcmp(for_uuid, uuid) == 0) {
            gtk_window_destroy(l->data);
            return;
        }
    }
}


void companion_init(char *argv[])
{
    gaudit_environ_clean(argv);
    setlocale(LC_ALL, "");
    bindtextdomain(GETTEXT_PACKAGE, GAUDIT_LOCALEDIR);
    bind_textdomain_codeset(GETTEXT_PACKAGE, "UTF-8");
    textdomain(GETTEXT_PACKAGE);
}
