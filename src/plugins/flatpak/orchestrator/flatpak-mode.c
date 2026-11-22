/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "flatpak" mode, as the user:
 *
 *   flatpak quick    the collection: each app and what it may reach, and
 *                    what no installed app runs on
 *   flatpak auto <daily|2days|weekly|2weeks|off>
 *                    the user's own timer that updates their apps, written
 *                    or removed (flatpak-auto.h), on a click on its page
 *
 * The collector (gaudit-flatpak-probe, the only part linked against
 * libflatpak) reads local data only; its lines are checked here before
 * they go on, and the state comes first. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "flatpak-mode.h"

#include "collector.h"
#include "config.h"
#include "flatpak-auto.h"
#include "flatpak-lines.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_OUT (512 * 1024)

static int state(const char *status)
{
    char buf[128];
    if (gaudit_fp_format_state(status, buf, sizeof buf) != 0 || fputs(buf, stdout) < 0)
        return 1;
    return fflush(stdout) == 0 ? 0 : 1;
}

int gaudit_flatpak_collect(const char *flatpak_bin, const char *probe, const char *root,
                           const char *home, FILE *out)
{
    if (access(flatpak_bin, X_OK) != 0)
        return state("none");
    char *buf = malloc(MAX_OUT);
    if (buf == NULL)
        return 1;
    gaudit_backend_status st = gaudit_collector_run_arg(probe, "apps", 60000, buf, MAX_OUT);
    if (st != GAUDIT_BACKEND_OK) {
        free(buf);
        return state(st == GAUDIT_BACKEND_MISSING_DEPENDENCY ? "missing-library"
                     : st == GAUDIT_BACKEND_NOT_IMPLEMENTED   ? "not-built"
                                                              : "error");
    }
    /* Every line one of the collector's kinds, the end last and once. */
    int ended = 0, bad = 0;
    unsigned apps = 0, left = 0, stale = 0;
    int updates = 0;
    for (char *line = buf, *next; line != NULL && *line != '\0' && !bad; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        gaudit_fp_app a;
        gaudit_fp_left l;
        gaudit_fp_stale s;
        gaudit_fp_updates up;
        gaudit_fp_end e;
        if (!ended && gaudit_fp_parse_app(line, &a) == 0 && apps < GAUDIT_FP_APPS_MAX)
            apps++;
        else if (!ended && gaudit_fp_parse_left(line, &l) == 0 && left < GAUDIT_FP_LEFT_MAX)
            left++;
        else if (!ended && gaudit_fp_parse_stale(line, &s) == 0 && stale < GAUDIT_FP_LEFT_MAX)
            stale++;
        else if (!ended && !updates && gaudit_fp_parse_updates(line, &up) == 0)
            updates = 1;
        else if (!ended && gaudit_fp_parse_end(line, &e) == 0)
            ended = 1;
        else
            bad = 1;
    }
    if (bad || !ended) {
        free(buf);
        return state("error");
    }
    int r = state("ok");
    /* What updates the apps, from files: before the end, which stays last. */
    gaudit_fp_auto_line au;
    char auto_buf[256];
    int have_auto = gaudit_fp_auto_find(root, home, &au) == 0
                    && gaudit_fp_format_auto(&au, auto_buf, sizeof auto_buf) == 0;
    /* The checked lines, as they came (the buffer was split in place). */
    for (char *line = buf; r == 0 && line < buf + MAX_OUT && *line != '\0'; line += strlen(line) + 1) {
        if (have_auto && strncmp(line, "(fp-end ", 8) == 0 && fputs(auto_buf, out) < 0)
            r = 1;
        if (r == 0 && fprintf(out, "%s\n", line) < 0)
            r = 1;
    }
    free(buf);
    return r == 0 && fflush(out) == 0 ? 0 : 1;
}

/* systemctl --user verb [--now] unit, as the user: an environment of
 * HOME, LC_ALL=C and XDG_RUNTIME_DIR worked out from the uid, never taken
 * from the environment. Its exit status, or -1. */
static int user_systemctl(const char *systemctl, const char *home, unsigned uid, const char *verb,
                          int now, const char *unit)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char env_home[1100], env_run[64];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        snprintf(env_run, sizeof env_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
        char *const env[] = { env_home, (char *)"LC_ALL=C", env_run, NULL };
        char *argv[6];
        size_t n = 0;
        argv[n++] = (char *)systemctl;
        argv[n++] = (char *)"--user";
        argv[n++] = (char *)verb;
        if (now)
            argv[n++] = (char *)"--now";
        if (unit != NULL)
            argv[n++] = (char *)unit;
        argv[n] = NULL;
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int gaudit_flatpak_auto_user(const char *home, unsigned uid, int profile, const char *systemctl,
                             FILE *out)
{
    char result[16];
    if (profile < 0 && systemctl != NULL)  /* stopped before its files go */
        (void)user_systemctl(systemctl, home, uid, "disable", 1, GAUDIT_FP_AUTO_TIMER);
    int r = gaudit_fp_auto_user_files(home, profile, result, sizeof result);
    if (systemctl != NULL && r == 0) {
        if (user_systemctl(systemctl, home, uid, "daemon-reload", 0, NULL) != 0
            || (profile >= 0
                && (user_systemctl(systemctl, home, uid, "enable", 0, GAUDIT_FP_AUTO_TIMER) != 0
                    || user_systemctl(systemctl, home, uid, "restart", 0, GAUDIT_FP_AUTO_TIMER) != 0)))
            snprintf(result, sizeof result, "error");
    }
    fprintf(out, "(fp-auto-done (result \"%s\"))\n", result);
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_flatpak_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    const char *home = pw != NULL && pw->pw_dir != NULL && pw->pw_dir[0] == '/' ? pw->pw_dir : NULL;
    if (argc == 4 && strcmp(argv[2], "auto") == 0) {
        int off = strcmp(argv[3], "off") == 0;
        int profile = off ? -1 : gaudit_fp_auto_from_id(argv[3]);
        if (home == NULL || (!off && profile < 0))
            return 2;
        return gaudit_flatpak_auto_user(home, (unsigned)getuid(), profile, "/usr/bin/systemctl", stdout);
    }
    if (argc != 3 || strcmp(argv[2], "quick") != 0 || home == NULL)
        return 2;
#ifdef GAUDIT_FLATPAK_PROBE_PATH
    return gaudit_flatpak_collect("/usr/bin/flatpak", GAUDIT_FLATPAK_PROBE_PATH, "", home, stdout);
#else
    return state("not-built");
#endif
}
