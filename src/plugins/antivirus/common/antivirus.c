/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "antivirus.h"

#include "collector.h"

#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_LINE 1024
#define MAX_FILE (256 * 1024)

static int exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

/* Wanted by any target in dir ("<dir>/<target>.wants/<unit>"). */
static int wanted(const char *dir, const char *unit)
{
    char pattern[1200];
    snprintf(pattern, sizeof pattern, "%s/*.wants/%s", dir, unit);
    glob_t g;
    int found = glob(pattern, GLOB_NOSORT, NULL, &g) == 0 && g.gl_pathc > 0;
    globfree(&g);
    return found;
}

static char *read_text(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return NULL;
    struct stat st;
    char *t = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < MAX_FILE
        && (t = malloc((size_t)st.st_size + 1)) != NULL) {
        ssize_t n = read(fd, t, (size_t)st.st_size);
        if (n < 0) {
            free(t);
            t = NULL;
        } else {
            t[n] = '\0';
        }
    }
    close(fd);
    return t;
}

/* A command in text that scans: clamscan, clamdscan, ClamTk's or ClamUI's. */
static int scans(const char *text)
{
    return text != NULL
        && (strstr(text, "clamscan") != NULL || strstr(text, "clamdscan") != NULL
            || strstr(text, "clamtk") != NULL || strstr(text, "clamui") != NULL
            || strstr(text, "ClamUI") != NULL);
}

/* Lines of a cron file that scan, comments left out. */
static unsigned cron_scans(const char *text)
{
    unsigned n = 0;
    for (const char *line = text; text != NULL && *line != '\0';) {
        const char *end = strchr(line, '\n');
        size_t len = end != NULL ? (size_t)(end - line) : strlen(line);
        const char *p = line;
        while (p < line + len && (*p == ' ' || *p == '\t'))
            p++;
        if (p < line + len && *p != '#') {
            char buf[1024];
            snprintf(buf, sizeof buf, "%.*s", (int)(line + len - p), p);
            n += scans(buf);
        }
        line = end != NULL ? end + 1 : line + len;
    }
    return n;
}

/* Timers wanted in dir whose service, beside them in dir, runs a scan. */
static unsigned timer_scans(const char *dir)
{
    char pattern[1200];
    snprintf(pattern, sizeof pattern, "%s/*.wants/*.timer", dir);
    glob_t g;
    unsigned n = 0;
    if (glob(pattern, GLOB_NOSORT, NULL, &g) == 0) {
        for (size_t i = 0; i < g.gl_pathc; i++) {
            const char *base = strrchr(g.gl_pathv[i], '/');
            char service[1400];
            size_t l = strlen(base + 1);
            snprintf(service, sizeof service, "%s/%.*s.service", dir, (int)(l - 6), base + 1);
            char *t = read_text(service);
            /* Only its ExecStart lines count. */
            int found = 0;
            for (const char *line = t; !found && t != NULL && *line != '\0';) {
                const char *end = strchr(line, '\n');
                size_t len = end != NULL ? (size_t)(end - line) : strlen(line);
                if (len > 10 && strncmp(line, "ExecStart=", 10) == 0) {
                    char buf[1024];
                    snprintf(buf, sizeof buf, "%.*s", (int)len, line);
                    found = scans(buf);
                }
                line = end != NULL ? end + 1 : line + len;
            }
            free(t);
            n += (unsigned)found;
        }
    }
    globfree(&g);
    return n;
}

int gaudit_av_find(const gaudit_av_where *w, gaudit_av_clamav *out)
{
    if (w == NULL || w->home == NULL || w->home[0] != '/' || out == NULL)
        return -1;
    const char *root = w->root != NULL ? w->root : "";
    memset(out, 0, sizeof *out);
    char path[1200];
    snprintf(path, sizeof path, "%s/usr/bin/clamscan", root);
    out->installed = exists(path);
    /* The newest of the daily signatures, in any of their forms. */
    static const char *const daily[] = { "daily.cvd", "daily.cld", "daily.inc" };
    long long newest = 0;
    for (size_t i = 0; i < sizeof daily / sizeof daily[0]; i++) {
        struct stat st;
        snprintf(path, sizeof path, "%s/var/lib/clamav/%s", root, daily[i]);
        if (stat(path, &st) == 0 && (long long)st.st_mtime > newest)
            newest = (long long)st.st_mtime;
    }
    out->signatures = newest > 0;
    out->age_days = newest > 0 && w->now > newest ? (unsigned)((w->now - newest) / 86400) : 0;
    char sysdir[1100];
    snprintf(sysdir, sizeof sysdir, "%s/etc/systemd/system", root);
    snprintf(path, sizeof path, "%s/etc/cron.d/clamav-freshclam", root);
    snprintf(out->updater, sizeof out->updater, "%s",
             wanted(sysdir, "clamav-freshclam.service")         ? "service"
             : wanted(sysdir, "clamav-freshclam-once.timer")    ? "timer"
             : exists(path)                                      ? "cron"
                                                                 : "none");
    out->onaccess = wanted(sysdir, "clamav-clamonacc.service");
    /* Scheduled scans: timers of the system's and the user's, and cron. */
    char userdir[1100];
    snprintf(userdir, sizeof userdir, "%s/.config/systemd/user", w->home);
    out->scans = timer_scans(sysdir) + timer_scans(userdir);
    char *t;
    snprintf(path, sizeof path, "%s/etc/crontab", root);
    t = read_text(path);
    out->scans += cron_scans(t);
    free(t);
    static const char *const cron_dirs[] = { "/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly" };
    for (size_t i = 0; i < sizeof cron_dirs / sizeof cron_dirs[0]; i++) {
        snprintf(path, sizeof path, "%s%s", root, cron_dirs[i]);
        DIR *d = opendir(path);
        struct dirent *de;
        while (d != NULL && (de = readdir(d)) != NULL) {
            /* freshclam's own cron updates; it does not scan. */
            if (de->d_name[0] == '.' || strcmp(de->d_name, "clamav-freshclam") == 0)
                continue;
            char file[1500];
            snprintf(file, sizeof file, "%s/%s", path, de->d_name);
            t = read_text(file);
            out->scans += i == 0 ? cron_scans(t) : (unsigned)scans(t);
            free(t);
        }
        if (d != NULL)
            closedir(d);
    }
    /* The user's own crontab, where ClamTk keeps its schedule: its folder is
     * root's and closed to others, so most often it cannot be read. */
    if (w->user != NULL && w->user[0] != '\0' && strchr(w->user, '/') == NULL) {
        snprintf(path, sizeof path, "%s/var/spool/cron/crontabs/%s", root, w->user);
        if (exists(path) || access(path, F_OK) == 0) {
            t = read_text(path);
            out->crontab = t != NULL ? 1 : 2;
            out->scans += cron_scans(t);
            free(t);
        } else {
            char dir[1200];
            snprintf(dir, sizeof dir, "%s/var/spool/cron/crontabs", root);
            out->crontab = access(dir, X_OK) == 0 ? 0 : 2;
        }
    } else {
        out->crontab = 2;
    }
    snprintf(path, sizeof path, "%s/usr/bin/clamtk", root);
    out->clamtk = exists(path);
    snprintf(path, sizeof path, "%s/var/lib/flatpak/app/io.github.linx_systems.ClamUI", root);
    char user_app[1200];
    snprintf(user_app, sizeof user_app, "%s/.local/share/flatpak/app/io.github.linx_systems.ClamUI", w->home);
    out->clamui = exists(path) || exists(user_app);
    return 0;
}

/* --- The lines ------------------------------------------------------------------ */

static int done(int n, size_t len)
{
    return n > 0 && (size_t)n < len ? 0 : -1;
}

static int one_line(const char *line, char *copy)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    return 0;
}

static int known_updater(const char *u)
{
    return strcmp(u, "service") == 0 || strcmp(u, "timer") == 0 || strcmp(u, "cron") == 0
        || strcmp(u, "none") == 0;
}

static int ok(const gaudit_av_clamav *c)
{
    return (c->installed == 0 || c->installed == 1) && (c->signatures == 0 || c->signatures == 1)
        && known_updater(c->updater) && (c->onaccess == 0 || c->onaccess == 1) && c->crontab >= 0
        && c->crontab <= 2 && (c->clamtk == 0 || c->clamtk == 1) && (c->clamui == 0 || c->clamui == 1)
        && c->age_days <= 100000 && c->scans <= 1000;
}

int gaudit_av_format_clamav(const gaudit_av_clamav *c, char *buf, size_t len)
{
    if (!ok(c))
        return -1;
    return done(snprintf(buf, len,
                         "(av-clamav (installed %d) (signatures %d) (age-days %u) (updater \"%s\") (onaccess %d)"
                         " (scans %u) (crontab %d) (clamtk %d) (clamui %d))\n",
                         c->installed, c->signatures, c->age_days, c->updater, c->onaccess, c->scans,
                         c->crontab, c->clamtk, c->clamui), len);
}

int gaudit_av_parse_clamav(const char *line, gaudit_av_clamav *out)
{
    char copy[MAX_LINE];
    gaudit_av_clamav c = { 0 };
    long long v[8];
    const gaudit_sexpr_field f[] = {
        { .key = "installed", .value = &v[0], .max = 1 },
        { .key = "signatures", .value = &v[1], .max = 1 },
        { .key = "age-days", .value = &v[2], .max = 100000 },
        { .key = "updater", .text = c.updater, .text_len = sizeof c.updater },
        { .key = "onaccess", .value = &v[3], .max = 1 },
        { .key = "scans", .value = &v[4], .max = 1000 },
        { .key = "crontab", .value = &v[5], .max = 2 },
        { .key = "clamtk", .value = &v[6], .max = 1 },
        { .key = "clamui", .value = &v[7], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "av-clamav", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    c.installed = (int)v[0];
    c.signatures = (int)v[1];
    c.age_days = (unsigned)v[2];
    c.onaccess = (int)v[3];
    c.scans = (unsigned)v[4];
    c.crontab = (int)v[5];
    c.clamtk = (int)v[6];
    c.clamui = (int)v[7];
    if (!ok(&c))
        return -1;
    if (out != NULL)
        *out = c;
    return 0;
}

int gaudit_av_format_end(unsigned programs, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(av-end (programs %u))\n", programs), len);
}

int gaudit_av_parse_end(const char *line, unsigned *programs)
{
    char copy[MAX_LINE];
    long long v;
    const gaudit_sexpr_field f[] = { { .key = "programs", .value = &v, .max = 100 } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "av-end", f, 1) != 0)
        return -1;
    if (programs != NULL)
        *programs = (unsigned)v;
    return 0;
}
