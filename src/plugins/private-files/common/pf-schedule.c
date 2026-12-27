/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "pf-schedule.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Seldom, since it is upkeep: weekly is Monday at midnight, every two
 * weeks the 1st and the 15th, monthly the 1st (as the scan's timer, checked
 * with systemd-analyze calendar). Persistent= catches up a run missed while
 * the computer was off; the random delay keeps it from starting the moment
 * the user logs in. */
static const struct {
    const char *id;
    const char *calendar;
    const char *what;
} profiles[GAUDIT_PF_SCHED_N] = {
    { "weekly",  "weekly",             "every week" },
    { "2weeks",  "*-*-01,15 00:00:00", "about every two weeks" },
    { "monthly", "monthly",            "every month" },
};

const char *gaudit_pf_sched_id(int profile)
{
    return profile >= 0 && profile < GAUDIT_PF_SCHED_N ? profiles[profile].id : NULL;
}

int gaudit_pf_sched_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_PF_SCHED_N; i++)
        if (strcmp(id, profiles[i].id) == 0)
            return i;
    return -1;
}

/* English, since the files are not translated. The lowest priority for
 * the processor and the disk, so it never competes with what the user
 * does; only on mains power, since a search at Thorough reads much. */
int gaudit_pf_sched_service_text(const char *program, char *buf, size_t len)
{
    if (program == NULL || program[0] != '/' || buf == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "# Written by gAudit: your home folder searched for secrets others can read.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Private Files page.\n"
                     "[Unit]\n"
                     "Description=Search your home folder for secrets others can read (set up by gAudit)\n"
                     "ConditionACPower=true\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "ExecStart=%s --run\n"
                     "Nice=19\n"
                     "CPUSchedulingPolicy=idle\n"
                     "IOSchedulingClass=idle\n",
                     program);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_pf_sched_timer_text(int profile, char *buf, size_t len)
{
    if (profile < 0 || profile >= GAUDIT_PF_SCHED_N || buf == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "# Written by gAudit: your home folder searched for secrets %s.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Private Files page.\n"
                     "[Unit]\n"
                     "Description=Search your home folder for secrets %s (set up by gAudit)\n"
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

/* Which profile text is the timer of, or -1. */
static int timer_profile(const char *text)
{
    char buf[1024];
    for (int i = 0; text != NULL && i < GAUDIT_PF_SCHED_N; i++)
        if (gaudit_pf_sched_timer_text(i, buf, sizeof buf) == 0 && strcmp(text, buf) == 0)
            return i;
    return -1;
}

static int service_mine(const char *text, const char *program)
{
    char buf[2048];
    return text != NULL && gaudit_pf_sched_service_text(program, buf, sizeof buf) == 0 && strcmp(text, buf) == 0;
}

#define MAX_UNIT 65536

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

int gaudit_pf_sched_own(const char *dir_path, const char *program, char *profile, size_t len)
{
    profile[0] = '\0';
    int dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int t_there, s_there;
    char *timer = read_at(dir, GAUDIT_PF_SCHED_TIMER, &t_there);
    char *service = read_at(dir, GAUDIT_PF_SCHED_SERVICE, &s_there);
    int p = timer_profile(timer);
    int mine = p >= 0 && service_mine(service, program);
    free(timer);
    free(service);
    struct stat st;
    int wanted = fstatat(dir, "timers.target.wants/" GAUDIT_PF_SCHED_TIMER, &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dir);
    if (!t_there && !s_there)
        return 0;
    if (!mine)
        return 3;
    snprintf(profile, len, "%s", gaudit_pf_sched_id(p));
    return wanted ? 1 : 2;
}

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

int gaudit_pf_sched_user_files(const char *home, const char *program, int profile, char *result, size_t len)
{
    char timer[1024], service[2048];
    if (home == NULL || home[0] != '/' || gaudit_pf_sched_service_text(program, service, sizeof service) != 0
        || (profile >= 0 && gaudit_pf_sched_timer_text(profile, timer, sizeof timer) != 0)) {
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
    char *have_t = read_at(dir, GAUDIT_PF_SCHED_TIMER, &t_there);
    char *have_s = read_at(dir, GAUDIT_PF_SCHED_SERVICE, &s_there);
    /* Each file there must be the program's own text, or nothing is touched. */
    int t_mine = !t_there || timer_profile(have_t) >= 0;
    int s_mine = !s_there || service_mine(have_s, program);
    int same = profile >= 0 && t_there && s_there && have_t != NULL && strcmp(have_t, timer) == 0;
    free(have_t);
    free(have_s);
    int r = 0;
    if (!t_mine || !s_mine) {
        snprintf(result, len, "foreign");
        r = 1;
    } else if (profile < 0) {
        int gone = (t_there && unlinkat(dir, GAUDIT_PF_SCHED_TIMER, 0) == 0)
                 | (s_there && unlinkat(dir, GAUDIT_PF_SCHED_SERVICE, 0) == 0);
        snprintf(result, len, "%s", gone ? "removed" : "not-there");
    } else if (same) {
        snprintf(result, len, "unchanged");
    } else if (write_at(dir, GAUDIT_PF_SCHED_SERVICE, service) != 0
               || write_at(dir, GAUDIT_PF_SCHED_TIMER, timer) != 0) {
        snprintf(result, len, "error");
        r = 1;
    } else {
        snprintf(result, len, "written");
    }
    close(dir);
    return r;
}
