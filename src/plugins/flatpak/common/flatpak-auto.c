/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "flatpak-auto.h"

#include "flatpak-lines.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* OnCalendar= checked with systemd-analyze calendar (2026-11-22): every two
 * days is the odd days of the month, so the 31st and the 1st come one
 * after the other; every two weeks is the 1st and the 15th. Persistent=
 * catches up a run missed while the computer was off; the random delay
 * spreads the load on the remote. */
static const struct {
    const char *id;
    const char *calendar;
    const char *what;
} profiles[GAUDIT_FP_AUTO_N] = {
    { "daily",  "daily",              "every day" },
    { "2days",  "*-*-01/2 00:00:00",  "about every two days" },
    { "weekly", "weekly",             "every week" },
    { "2weeks", "*-*-01,15 00:00:00", "about every two weeks" },
};

const char *gaudit_fp_auto_id(int profile)
{
    return profile >= 0 && profile < GAUDIT_FP_AUTO_N ? profiles[profile].id : NULL;
}

int gaudit_fp_auto_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_FP_AUTO_N; i++)
        if (strcmp(id, profiles[i].id) == 0)
            return i;
    return -1;
}

const char *gaudit_fp_auto_calendar(int profile)
{
    return profile >= 0 && profile < GAUDIT_FP_AUTO_N ? profiles[profile].calendar : NULL;
}

/* English, since the helper never translates. Nice and idle I/O: an update
 * can be large, and it should not slow the computer down. A user unit
 * cannot wait for the system's network-online.target, so only the
 * system's does. */
static const char service_system[] =
    "# Written by gAudit: Flatpak apps for every account updated automatically.\n"
    "# Updates are installed even when they give an app new permissions.\n"
    "# gAudit replaces or removes this file only while it is exactly as\n"
    "# written. To change it, use gAudit's Flatpak page.\n"
    "[Unit]\n"
    "Description=Update Flatpak apps for every account (set up by gAudit)\n"
    "Wants=network-online.target\n"
    "After=network-online.target\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    "ExecStart=/usr/bin/flatpak update --system --noninteractive\n"
    "Nice=10\n"
    "IOSchedulingClass=idle\n";

static const char service_user[] =
    "# Written by gAudit: your own Flatpak apps updated automatically.\n"
    "# Updates are installed even when they give an app new permissions.\n"
    "# gAudit replaces or removes this file only while it is exactly as\n"
    "# written. To change it, use gAudit's Flatpak page.\n"
    "[Unit]\n"
    "Description=Update your own Flatpak apps (set up by gAudit)\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    "ExecStart=/usr/bin/flatpak update --user --noninteractive\n"
    "Nice=10\n"
    "IOSchedulingClass=idle\n";

const char *gaudit_fp_auto_service_text(int system)
{
    return system ? service_system : service_user;
}

int gaudit_fp_auto_timer_text(int profile, char *buf, size_t len)
{
    if (profile < 0 || profile >= GAUDIT_FP_AUTO_N || buf == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "# Written by gAudit: Flatpak apps updated %s.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Flatpak page.\n"
                     "[Unit]\n"
                     "Description=Update Flatpak apps %s (set up by gAudit)\n"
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

int gaudit_fp_auto_timer_profile(const char *text)
{
    char buf[1024];
    for (int i = 0; text != NULL && i < GAUDIT_FP_AUTO_N; i++)
        if (gaudit_fp_auto_timer_text(i, buf, sizeof buf) == 0 && strcmp(text, buf) == 0)
            return i;
    return -1;
}

/* --- Finding what updates the apps ------------------------------------------ */

#define MAX_UNIT 65536

/* The text of a regular file, never through a link; NULL otherwise. */
static char *read_unit(const char *path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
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

/* 0 none, 1 gAudit's and wanted by timers.target, 2 gAudit's and not,
 * 3 a file of that name that is not gAudit's; the profile into profile. */
static int own_timer(const char *dir, int system, char *profile, size_t len)
{
    char path[1200];
    profile[0] = '\0';
    snprintf(path, sizeof path, "%s/" GAUDIT_FP_AUTO_TIMER, dir);
    char *timer = read_unit(path);
    snprintf(path, sizeof path, "%s/" GAUDIT_FP_AUTO_SERVICE, dir);
    char *service = read_unit(path);
    struct stat st;
    snprintf(path, sizeof path, "%s/" GAUDIT_FP_AUTO_TIMER, dir);
    int timer_there = timer != NULL || lstat(path, &st) == 0;
    snprintf(path, sizeof path, "%s/" GAUDIT_FP_AUTO_SERVICE, dir);
    int service_there = service != NULL || lstat(path, &st) == 0;
    int p = gaudit_fp_auto_timer_profile(timer);
    int mine = p >= 0 && service != NULL && strcmp(service, gaudit_fp_auto_service_text(system)) == 0;
    free(timer);
    free(service);
    if (!timer_there && !service_there)
        return 0;
    if (!mine)
        return 3;
    snprintf(profile, len, "%s", gaudit_fp_auto_id(p));
    snprintf(path, sizeof path, "%s/timers.target.wants/" GAUDIT_FP_AUTO_TIMER, dir);
    return lstat(path, &st) == 0 ? 1 : 2;
}

/* A unit other than gAudit's whose ExecStart= runs flatpak update. */
static int runs_flatpak_update(const char *dir)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;
    int found = 0;
    struct dirent *e;
    while (!found && (e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n < 9 || strcmp(e->d_name + n - 8, ".service") != 0 || strcmp(e->d_name, GAUDIT_FP_AUTO_SERVICE) == 0)
            continue;
        char path[1200];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        char *text = read_unit(path);
        for (char *line = text, *next; !found && line != NULL && *line != '\0'; line = next) {
            next = strchr(line, '\n');
            if (next != NULL)
                *next++ = '\0';
            const char *cmd = strncmp(line, "ExecStart=", 10) == 0 ? line + 10 : NULL;
            const char *f = cmd != NULL ? strstr(cmd, "flatpak") : NULL;
            found = f != NULL && strstr(f, " update") != NULL;
        }
        free(text);
    }
    closedir(d);
    return found;
}

static int any_match(const char *root, const char *const *patterns, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char pattern[512];
        snprintf(pattern, sizeof pattern, "%s%s", root, patterns[i]);
        glob_t g;
        int r = glob(pattern, GLOB_NOSORT, NULL, &g);
        size_t found = r == 0 ? g.gl_pathc : 0;
        globfree(&g);
        if (found > 0)
            return 1;
    }
    return 0;
}

int gaudit_fp_auto_find(const char *root, const char *home, void *out_line)
{
    gaudit_fp_auto_line *out = out_line;
    if (root == NULL || home == NULL || out == NULL)
        return -1;
    memset(out, 0, sizeof *out);
    char dir[1100];
    snprintf(dir, sizeof dir, "%s/etc/systemd/system", root);
    out->system = own_timer(dir, 1, out->system_profile, sizeof out->system_profile);
    char user_dir[1100];
    snprintf(user_dir, sizeof user_dir, "%s/.config/systemd/user", home);
    out->user = own_timer(user_dir, 0, out->user_profile, sizeof out->user_profile);
    const char *const unit_dirs[] = { "/etc/systemd/system", "/usr/lib/systemd/system",
                                      "/etc/systemd/user", "/usr/lib/systemd/user" };
    for (size_t i = 0; i < sizeof unit_dirs / sizeof unit_dirs[0] && !out->other; i++) {
        snprintf(dir, sizeof dir, "%s%s", root, unit_dirs[i]);
        out->other = runs_flatpak_update(dir);
    }
    if (!out->other)
        out->other = runs_flatpak_update(user_dir);
    /* Their Flatpak plugins, wherever the distribution puts libraries. */
    static const char *const gs[] = {
        "/usr/lib*/*/gnome-software/plugins-*/libgs_plugin_flatpak.so",
        "/usr/lib*/gnome-software/plugins-*/libgs_plugin_flatpak.so",
    };
    static const char *const discover[] = {
        "/usr/lib*/*/qt[56]/plugins/discover/flatpak-backend.so",
        "/usr/lib*/qt[56]/plugins/discover/flatpak-backend.so",
        "/usr/lib*/*/plugins/discover/flatpak-backend.so",
    };
    if (any_match(root, gs, sizeof gs / sizeof gs[0]))
        snprintf(out->tool, sizeof out->tool, "gnome-software");
    else if (any_match(root, discover, sizeof discover / sizeof discover[0]))
        snprintf(out->tool, sizeof out->tool, "discover");
    return 0;
}

/* --- The user's own timer, written or removed -------------------------------- */

/* dir, opened beneath home without following links; made when missing. */
static int user_unit_dir(const char *home)
{
    const char *parts[] = { ".config", "systemd", "user" };
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (size_t i = 0; dir >= 0 && i < 3; i++) {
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

/* The text of name in dir (no link), NULL when not there; *there set
 * when something of that name is there at all. */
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

int gaudit_fp_auto_user_files(const char *home, int profile, char *result, size_t len)
{
    char timer[1024];
    if (home == NULL || home[0] != '/' || (profile >= 0 && gaudit_fp_auto_timer_text(profile, timer, sizeof timer) != 0)) {
        snprintf(result, len, "error");
        return 1;
    }
    int dir = user_unit_dir(home);
    if (dir < 0) {
        snprintf(result, len, "error");
        return 1;
    }
    int t_there, s_there;
    char *have_t = read_at(dir, GAUDIT_FP_AUTO_TIMER, &t_there);
    char *have_s = read_at(dir, GAUDIT_FP_AUTO_SERVICE, &s_there);
    const char *service = gaudit_fp_auto_service_text(0);
    /* Each file there must be gAudit's own text, or nothing is touched. */
    int t_mine = !t_there || gaudit_fp_auto_timer_profile(have_t) >= 0;
    int s_mine = !s_there || (have_s != NULL && strcmp(have_s, service) == 0);
    int same = profile >= 0 && t_there && s_there && have_t != NULL && strcmp(have_t, timer) == 0 && s_mine;
    free(have_t);
    free(have_s);
    int r = 0;
    if (!t_mine || !s_mine) {
        snprintf(result, len, "foreign");
        r = 1;
    } else if (profile < 0) {
        int gone = (t_there && unlinkat(dir, GAUDIT_FP_AUTO_TIMER, 0) == 0)
                 | (s_there && unlinkat(dir, GAUDIT_FP_AUTO_SERVICE, 0) == 0);
        snprintf(result, len, "%s", gone ? "removed" : "not-there");
    } else if (same) {
        snprintf(result, len, "unchanged");
    } else if (write_at(dir, GAUDIT_FP_AUTO_SERVICE, service) != 0 || write_at(dir, GAUDIT_FP_AUTO_TIMER, timer) != 0) {
        snprintf(result, len, "error");
        r = 1;
    } else {
        snprintf(result, len, "written");
    }
    close(dir);
    return r;
}
