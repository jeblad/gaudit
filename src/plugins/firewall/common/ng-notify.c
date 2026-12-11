/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "ng-notify.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HEADER                                                              \
    "# Written by gAudit: tells you what Places decided for the network.\n" \
    "# gAudit replaces or removes this file only while it is exactly as\n"  \
    "# written. To change it, use gAudit's Firewall page.\n"

int gaudit_ng_notify_path_text(char *buf, size_t len)
{
    int n = snprintf(buf, len,
                     HEADER
                     "[Unit]\n"
                     "Description=Tell what Places decided for the network (set up by gAudit)\n"
                     "StartLimitIntervalSec=0\n"
                     "\n"
                     "[Path]\n"
                     "PathChanged=" GAUDIT_NG_STATE_FILE "\n"
                     "Unit=" GAUDIT_NG_NOTIFY_SERVICE "\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=default.target\n");
    return n > 0 && (size_t)n < len ? 0 : -1;
}

static int plain_exe(const char *p)
{
    if (p == NULL || p[0] != '/' || strstr(p, "/..") != NULL)
        return 0;
    for (const char *c = p; *c; c++)
        if (*c <= ' ' || strchr("\"'%$\\`;", *c) != NULL)
            return 0;
    return 1;
}

int gaudit_ng_notify_service_text(const char *exe, char *buf, size_t len)
{
    if (!plain_exe(exe))
        return -1;
    int n = snprintf(buf, len,
                     HEADER
                     "[Unit]\n"
                     "Description=Tell what Places decided for the network (set up by gAudit)\n"
                     "StartLimitIntervalSec=0\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "ExecStart=%s check\n",
                     exe);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* A file's text under dir, never through a link: NULL and *there 0 when it
 * is not there, NULL and *there 1 when it cannot be read. */
static char *read_at(int dir, const char *name, int *there)
{
    *there = 0;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        *there = errno != ENOENT;
        return NULL;
    }
    *there = 1;
    struct stat st;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < 8192) {
        text = malloc((size_t)st.st_size + 1);
        ssize_t n = text ? read(fd, text, (size_t)st.st_size) : -1;
        if (n == st.st_size)
            text[n] = '\0';
        else {
            free(text);
            text = NULL;
        }
    }
    close(fd);
    return text;
}

static int write_at(int dir, const char *name, const char *text)
{
    char tmp[128];
    snprintf(tmp, sizeof tmp, "%s.gaudit", name);
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t len = strlen(text);
    int ok = write(fd, text, len) == (ssize_t)len && fsync(fd) == 0;
    close(fd);
    if (!ok || renameat(dir, tmp, dir, name) != 0) {
        unlinkat(dir, tmp, 0);
        return -1;
    }
    return 0;
}

static int same_text(const char *have, int (*make)(const char *, char *, size_t), const char *exe)
{
    char want[1024];
    return have != NULL && make(exe, want, sizeof want) == 0 && strcmp(have, want) == 0;
}

static int path_text(const char *exe, char *buf, size_t len)
{
    (void)exe;
    return gaudit_ng_notify_path_text(buf, len);
}

int gaudit_ng_notify_find(const char *dir_path, const char *exe)
{
    int dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int p_there, s_there;
    char *path = read_at(dir, GAUDIT_NG_NOTIFY_PATH, &p_there);
    char *service = read_at(dir, GAUDIT_NG_NOTIFY_SERVICE, &s_there);
    struct stat st;
    int wanted = fstatat(dir, "default.target.wants/" GAUDIT_NG_NOTIFY_PATH, &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dir);
    int mine = same_text(path, path_text, exe) && same_text(service, gaudit_ng_notify_service_text, exe);
    free(path);
    free(service);
    if (!p_there && !s_there)
        return 0;
    if (!mine)
        return 3;
    return wanted ? 1 : 2;
}

/* The user's unit folder, made where it is not there, never through a link. */
static int unit_dir(const char *home)
{
    static const char *const parts[] = { ".config", "systemd", "user" };
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    for (size_t i = 0; dir >= 0 && i < sizeof parts / sizeof parts[0]; i++) {
        if (mkdirat(dir, parts[i], 0755) != 0 && errno != EEXIST) {
            close(dir);
            return -1;
        }
        int next = openat(dir, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = next;
    }
    return dir;
}

int gaudit_ng_notify_files(const char *home, const char *exe, int on, char *result, size_t len)
{
    char path[1024], service[1024];
    if (home == NULL || home[0] != '/' || gaudit_ng_notify_path_text(path, sizeof path) != 0
        || gaudit_ng_notify_service_text(exe, service, sizeof service) != 0) {
        snprintf(result, len, "error");
        return 1;
    }
    int dir = unit_dir(home);
    if (dir < 0) {
        snprintf(result, len, "error");
        return 1;
    }
    int p_there, s_there;
    char *have_p = read_at(dir, GAUDIT_NG_NOTIFY_PATH, &p_there);
    char *have_s = read_at(dir, GAUDIT_NG_NOTIFY_SERVICE, &s_there);
    int p_mine = !p_there || (have_p != NULL && strcmp(have_p, path) == 0);
    int s_mine = !s_there || (have_s != NULL && strcmp(have_s, service) == 0);
    free(have_p);
    free(have_s);
    int r = 0;
    if (!p_mine || !s_mine) {
        snprintf(result, len, "foreign");
        r = 1;
    } else if (!on) {
        int gone = (p_there && unlinkat(dir, GAUDIT_NG_NOTIFY_PATH, 0) == 0)
                 | (s_there && unlinkat(dir, GAUDIT_NG_NOTIFY_SERVICE, 0) == 0);
        snprintf(result, len, "%s", gone ? "removed" : "not-there");
    } else if (p_there && s_there) {
        snprintf(result, len, "unchanged");
    } else if (write_at(dir, GAUDIT_NG_NOTIFY_SERVICE, service) != 0
               || write_at(dir, GAUDIT_NG_NOTIFY_PATH, path) != 0) {
        snprintf(result, len, "error");
        r = 1;
    } else {
        snprintf(result, len, "written");
    }
    close(dir);
    return r;
}

gaudit_ng_notice gaudit_ng_notice_for(const gaudit_ng_state *s)
{
    if (s == NULL)
        return GAUDIT_NG_NOTICE_KEEP;
    if (!s->ok)
        return GAUDIT_NG_NOTICE_FAILED;
    if (s->pending)
        return GAUDIT_NG_NOTICE_KEEP;
    switch (s->place) {
    case GAUDIT_PLACE_KNOWN:
        return GAUDIT_NG_NOTICE_NONE;
    case GAUDIT_PLACE_LOOKALIKE:
        return GAUDIT_NG_NOTICE_LOOKALIKE;
    case GAUDIT_PLACE_UNKNOWN:
        /* Only once NetworkManager says the connection is up, or the
         * program looked at it again: the events before it come while the
         * network is still on its way. */
        switch (s->event) {
        case GAUDIT_NG_EV_UP:
        case GAUDIT_NG_EV_WAKE:
        case GAUDIT_NG_EV_DHCP4:
        case GAUDIT_NG_EV_DHCP6:
        case GAUDIT_NG_EV_CONNECTIVITY:
        case GAUDIT_NG_EV_CHECK:
            return GAUDIT_NG_NOTICE_UNKNOWN;
        default:
            return GAUDIT_NG_NOTICE_KEEP;
        }
    default:
        return GAUDIT_NG_NOTICE_KEEP;
    }
}

int gaudit_ng_notice_key(gaudit_ng_notice n, const gaudit_ng_state *s, const char *net, char *buf, size_t len)
{
    int r = snprintf(buf, len, "%d %s %s\n", (int)n, s != NULL ? s->id : "", net != NULL ? net : "");
    return r > 0 && (size_t)r < len ? 0 : -1;
}
