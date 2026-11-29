/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "av-scan.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The same choices as Flatpak's timer (John, 2026-11-23). OnCalendar=
 * checked with systemd-analyze calendar: every two days is the odd days of
 * the month, so the 31st and the 1st come one after the other; weekly is
 * Monday at midnight; every two weeks the 1st and the 15th. Persistent= catches up a scan missed while the computer was off;
 * the random delay keeps it from starting the moment the computer does. */
static const struct {
    const char *id;
    const char *calendar;
    const char *what;
    unsigned days;
} profiles[GAUDIT_AV_SCAN_N] = {
    { "daily",   "daily",              "every day",             1 },
    { "2days",   "*-*-01/2 00:00:00",  "about every two days",  2 },
    { "weekly",  "weekly",             "every week",            7 },
    { "2weeks",  "*-*-01,15 00:00:00", "about every two weeks", 16 },
};

const char *gaudit_av_scan_id(int profile)
{
    return profile >= 0 && profile < GAUDIT_AV_SCAN_N ? profiles[profile].id : NULL;
}

int gaudit_av_scan_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_AV_SCAN_N; i++)
        if (strcmp(id, profiles[i].id) == 0)
            return i;
    return -1;
}

unsigned gaudit_av_scan_days(int profile)
{
    return profile >= 0 && profile < GAUDIT_AV_SCAN_N ? profiles[profile].days : 0;
}

/* English, since the files are not translated. Lowest priority and idle
 * I/O: a large home folder takes long, and the scan should not slow the
 * computer down. --cross-fs=no stays on the home folder's own filesystem,
 * so a network or cloud folder mounted in it is not fetched to be
 * scanned. */
static const char *const methods[GAUDIT_AV_METHOD_N] = { "clamscan", "clamd" };

const char *gaudit_av_method_id(int method)
{
    return method >= 0 && method < GAUDIT_AV_METHOD_N ? methods[method] : NULL;
}

int gaudit_av_method_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_AV_METHOD_N; i++)
        if (strcmp(id, methods[i]) == 0)
            return i;
    return -1;
}

static const char service_clamscan[] =
    "# Written by gAudit: your home folder scanned for known harmful files.\n"
    "# The last scan's result is in ~/" GAUDIT_AV_SCAN_LOG ".\n"
    "# gAudit replaces or removes this file only while it is exactly as\n"
    "# written. To change it, use gAudit's Antivirus page.\n"
    "[Unit]\n"
    "Description=Scan your home folder with ClamAV (set up by gAudit)\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    "ExecStart=/usr/bin/clamscan --recursive --infected --cross-fs=no %h\n"
    "StandardOutput=truncate:%h/" GAUDIT_AV_SCAN_LOG "\n"
    "StandardError=journal\n"
    "SuccessExitStatus=1\n"
    "Nice=19\n"
    "IOSchedulingClass=idle\n";

/* ClamAV's service does the work, so Nice= and idle I/O reach only the
 * client; the service's own settings decide what it scans and how. */
static const char service_clamd[] =
    "# Written by gAudit: your home folder scanned for known harmful files,\n"
    "# by ClamAV's service (clamav-daemon), which must be running.\n"
    "# The last scan's result is in ~/" GAUDIT_AV_SCAN_LOG ".\n"
    "# gAudit replaces or removes this file only while it is exactly as\n"
    "# written. To change it, use gAudit's Antivirus page.\n"
    "[Unit]\n"
    "Description=Scan your home folder with ClamAV's service (set up by gAudit)\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    "ExecStart=/usr/bin/clamdscan --fdpass --infected %h\n"
    "StandardOutput=truncate:%h/" GAUDIT_AV_SCAN_LOG "\n"
    "StandardError=journal\n"
    "SuccessExitStatus=1\n"
    "Nice=19\n"
    "IOSchedulingClass=idle\n";

const char *gaudit_av_scan_service_text(int method)
{
    return method == GAUDIT_AV_METHOD_CLAMSCAN ? service_clamscan
         : method == GAUDIT_AV_METHOD_CLAMD    ? service_clamd
                                               : NULL;
}

/* Which method's service text is, or -1. */
static int service_method(const char *text)
{
    for (int i = 0; text != NULL && i < GAUDIT_AV_METHOD_N; i++)
        if (strcmp(text, gaudit_av_scan_service_text(i)) == 0)
            return i;
    return -1;
}

int gaudit_av_scan_timer_text(int profile, char *buf, size_t len)
{
    if (profile < 0 || profile >= GAUDIT_AV_SCAN_N || buf == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "# Written by gAudit: your home folder scanned %s.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Antivirus page.\n"
                     "[Unit]\n"
                     "Description=Scan your home folder %s (set up by gAudit)\n"
                     "\n"
                     "[Timer]\n"
                     "OnCalendar=%s\n"
                     "Persistent=true\n"
                     "RandomizedDelaySec=1h\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=timers.target\n",
                     profiles[profile].what, profiles[profile].what, profiles[profile].calendar);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_av_scan_timer_profile(const char *text)
{
    char buf[1024];
    for (int i = 0; text != NULL && i < GAUDIT_AV_SCAN_N; i++)
        if (gaudit_av_scan_timer_text(i, buf, sizeof buf) == 0 && strcmp(text, buf) == 0)
            return i;
    return -1;
}

#define MAX_UNIT 65536
#define LOG_TAIL 65536

/* The text of name in dir (no link), NULL when not there; *there set when
 * something of that name is there at all. */
static char *read_at(int dir, const char *name, int *there)
{
    struct stat st;
    *there = fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < MAX_UNIT
        && (text = malloc((size_t)st.st_size + 1)) != NULL) {
        ssize_t n = read(fd, text, (size_t)st.st_size);
        if (n != st.st_size) {
            free(text);
            text = NULL;
        } else {
            text[n] = '\0';
        }
    }
    close(fd);
    return text;
}

int gaudit_av_scan_own(const char *dir_path, char *profile, size_t len, char *method, size_t mlen)
{
    profile[0] = '\0';
    method[0] = '\0';
    int dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int t_there, s_there;
    char *timer = read_at(dir, GAUDIT_AV_SCAN_TIMER, &t_there);
    char *service = read_at(dir, GAUDIT_AV_SCAN_SERVICE, &s_there);
    int p = gaudit_av_scan_timer_profile(timer);
    int m = service_method(service);
    int mine = p >= 0 && m >= 0;
    free(timer);
    free(service);
    struct stat st;
    int wanted = fstatat(dir, "timers.target.wants/" GAUDIT_AV_SCAN_TIMER, &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dir);
    if (!t_there && !s_there)
        return 0;
    if (!mine)
        return 3;
    snprintf(profile, len, "%s", gaudit_av_scan_id(p));
    snprintf(method, mlen, "%s", gaudit_av_method_id(m));
    return wanted ? 1 : 2;
}

/* The log's end, at most LOG_TAIL bytes, NUL-terminated; NULL when there
 * is no log. Its mtime into *mtime. */
static char *log_tail(const char *home, long long *mtime)
{
    char path[1200];
    if (home == NULL || snprintf(path, sizeof path, "%s/" GAUDIT_AV_SCAN_LOG, home) >= (int)sizeof path)
        return NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (text = malloc(LOG_TAIL + 1)) != NULL) {
        off_t from = st.st_size > LOG_TAIL ? st.st_size - LOG_TAIL : 0;
        ssize_t n = pread(fd, text, LOG_TAIL, from);
        if (n < 0) {
            free(text);
            text = NULL;
        } else {
            text[n] = '\0';
            /* Cut in the middle of a line: start at the next whole one. */
            if (from > 0) {
                char *nl = strchr(text, '\n');
                memmove(text, nl != NULL ? nl + 1 : text + n, strlen(nl != NULL ? nl + 1 : text + n) + 1);
            }
        }
        if (mtime != NULL)
            *mtime = (long long)st.st_mtime;
    }
    close(fd);
    return text;
}

int gaudit_av_plain_signature(const char *s)
{
    size_t n = s != NULL ? strlen(s) : 0;
    if (n == 0 || n > 63)
        return 0;
    for (const char *c = s; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '.'
              || *c == '_' || *c == '-' || *c == '+' || *c == ':'))
            return 0;
    return 1;
}

unsigned gaudit_av_scan_found(const char *home, gaudit_av_found *out, unsigned max)
{
    char *text = log_tail(home, NULL);
    unsigned n = 0;
    size_t hlen = home != NULL ? strlen(home) : 0;
    static const char tail[] = " FOUND";
    for (char *line = text, *next; line != NULL && *line != '\0' && n < max; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        size_t len = strlen(line);
        if (len <= sizeof tail - 1 || strcmp(line + len - (sizeof tail - 1), tail) != 0)
            continue;
        line[len - (sizeof tail - 1)] = '\0';
        /* The path may hold ": " itself, the signature never: split at the last. */
        char *sep = NULL;
        for (char *p = strstr(line, ": "); p != NULL; p = strstr(p + 1, ": "))
            sep = p;
        if (sep == NULL)
            continue;
        *sep = '\0';
        const char *sig = sep + 2;
        if (hlen == 0 || strncmp(line, home, hlen) != 0 || line[hlen] != '/' || !gaudit_av_plain_signature(sig))
            continue;
        int plain = 1;
        for (const unsigned char *c = (const unsigned char *)line; *c != '\0'; c++)
            if (*c < 0x20 || *c == 0x7f)
                plain = 0;
        if (!plain || snprintf(out[n].path, sizeof out[n].path, "~%s", line + hlen) >= (int)sizeof out[n].path)
            continue;
        snprintf(out[n].signature, sizeof out[n].signature, "%s", sig);
        n++;
    }
    free(text);
    return n;
}

int gaudit_av_scan_last(const char *home, long long now, unsigned *age_days, unsigned *infected)
{
    *age_days = 0;
    *infected = 0;
    char path[1200];
    if (home == NULL || snprintf(path, sizeof path, "%s/" GAUDIT_AV_SCAN_LOG, home) >= (int)sizeof path)
        return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    *age_days = now > (long long)st.st_mtime ? (unsigned)((now - (long long)st.st_mtime) / 86400) : 0;
    /* The summary is at the end; with many files found, only the end is read. */
    off_t from = st.st_size > LOG_TAIL ? st.st_size - LOG_TAIL : 0;
    char *text = malloc(LOG_TAIL + 1);
    ssize_t n = text != NULL ? pread(fd, text, LOG_TAIL, from) : -1;
    close(fd);
    if (n < 0) {
        free(text);
        return 2;
    }
    text[n] = '\0';
    /* The summary's own line, at the start of a line, then its digits. */
    int state = 2;
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        static const char key[] = "Infected files: ";
        if (strncmp(line, key, sizeof key - 1) != 0)
            continue;
        char *end;
        errno = 0;
        unsigned long v = strtoul(line + sizeof key - 1, &end, 10);
        if (errno == 0 && end != line + sizeof key - 1 && *end == '\0' && v <= 1000000) {
            *infected = (unsigned)v;
            state = 1;
        }
    }
    free(text);
    return state;
}

/* --- The user's own timer, written or removed -------------------------------- */

/* home/parts..., opened beneath home without following links; made when missing. */
static int dir_beneath(const char *home, const char *const *parts, size_t n, mode_t mode)
{
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (size_t i = 0; dir >= 0 && i < n; i++) {
        if (mkdirat(dir, parts[i], mode) != 0 && errno != EEXIST) {
            close(dir);
            return -1;
        }
        int next = openat(dir, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = next;
    }
    return dir;
}

/* text written beside it under a dot name, synced, and renamed over it. */
static int write_at(int dir, const char *name, const char *text)
{
    char tmp[128];
    snprintf(tmp, sizeof tmp, ".%s.gaudit-new", name);
    unlinkat(dir, tmp, 0);
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t want = strlen(text);
    int ok = write(fd, text, want) == (ssize_t)want && fsync(fd) == 0;
    close(fd);
    if (!ok || renameat(dir, tmp, dir, name) != 0) {
        unlinkat(dir, tmp, 0);
        return -1;
    }
    return 0;
}

int gaudit_av_scan_user_files(const char *home, int method, int profile, char *result, size_t len)
{
    char timer[1024];
    const char *service_text = gaudit_av_scan_service_text(method);
    if (home == NULL || home[0] != '/' || (profile >= 0 && service_text == NULL)
        || (profile >= 0 && gaudit_av_scan_timer_text(profile, timer, sizeof timer) != 0)) {
        snprintf(result, len, "error");
        return 1;
    }
    static const char *const units[] = { ".config", "systemd", "user" };
    int dir = dir_beneath(home, units, 3, 0755);
    if (dir < 0) {
        snprintf(result, len, "error");
        return 1;
    }
    int t_there, s_there;
    char *have_t = read_at(dir, GAUDIT_AV_SCAN_TIMER, &t_there);
    char *have_s = read_at(dir, GAUDIT_AV_SCAN_SERVICE, &s_there);
    /* Each file there must be the program's own text, or nothing is touched. */
    int t_mine = !t_there || gaudit_av_scan_timer_profile(have_t) >= 0;
    int s_mine = !s_there || service_method(have_s) >= 0;
    int same = profile >= 0 && t_there && s_there && have_t != NULL && strcmp(have_t, timer) == 0
               && have_s != NULL && strcmp(have_s, service_text) == 0;
    free(have_t);
    free(have_s);
    int r = 0;
    if (!t_mine || !s_mine) {
        snprintf(result, len, "foreign");
        r = 1;
    } else if (profile < 0) {
        int gone = (t_there && unlinkat(dir, GAUDIT_AV_SCAN_TIMER, 0) == 0)
                 | (s_there && unlinkat(dir, GAUDIT_AV_SCAN_SERVICE, 0) == 0);
        snprintf(result, len, "%s", gone ? "removed" : "not-there");
    } else {
        /* The log's folder first: systemd opens the output before the scan starts. */
        static const char *const state[] = { ".local", "state", "gaudit" };
        int log_dir = dir_beneath(home, state, 3, 0700);
        if (log_dir < 0) {
            snprintf(result, len, "error");
            r = 1;
        } else if (same) {
            close(log_dir);
            snprintf(result, len, "unchanged");
        } else {
            close(log_dir);
            if (write_at(dir, GAUDIT_AV_SCAN_SERVICE, service_text) != 0
                || write_at(dir, GAUDIT_AV_SCAN_TIMER, timer) != 0) {
                snprintf(result, len, "error");
                r = 1;
            } else {
                snprintf(result, len, "written");
            }
        }
    }
    close(dir);
    return r;
}
