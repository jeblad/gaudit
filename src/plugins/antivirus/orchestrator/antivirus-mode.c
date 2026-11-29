/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "antivirus" mode, as the user (John, 2026-11-23):
 *
 *   antivirus quick           the antivirus program there, its signatures,
 *                             what keeps them up to date, scans set up, the
 *                             program's own scan and its last result, and a
 *                             program to scan with (antivirus.h)
 *   antivirus scan <method> <profile>   the program's own scan of the home
 *   antivirus scan off                  folder written or removed (av-scan.h), then
 *                             systemctl --user; "(av-scan-done (result ...))"
 *
 * quick reads files only, and changes nothing. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "config.h"

#include "antivirus-mode.h"

#include "antivirus.h"
#include "av-scan.h"
#include "gaudit/backend.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int gaudit_antivirus_collect(const char *root, const char *home, const char *user, long long now,
                             const char *pretend, FILE *out)
{
    gaudit_av_where w = { .root = root, .home = home, .user = user, .now = now, .pretend = pretend };
    gaudit_av_clamav c;
    if (gaudit_av_find(&w, &c) != 0)
        return 1;
    char buf[1024];
    if (gaudit_av_format_clamav(&c, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    /* The files the last scan found, for the report's Findings. */
    static gaudit_av_found found[GAUDIT_AV_FOUND_MAX];
    unsigned n = c.installed ? gaudit_av_scan_found(home, found, GAUDIT_AV_FOUND_MAX) : 0;
    for (unsigned i = 0; i < n; i++)
        if (gaudit_av_format_found(&found[i], buf, sizeof buf) == 0 && fputs(buf, out) < 0)
            return 1;
    if (gaudit_av_format_end(c.installed ? 1 : 0, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

/* systemctl --user verb [--now] [unit], as the user: an environment of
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

int gaudit_antivirus_scan_user(const char *home, unsigned uid, int method, int profile, const char *systemctl,
                               FILE *out)
{
    char result[16];
    if (profile < 0 && systemctl != NULL)  /* stopped before its files go */
        (void)user_systemctl(systemctl, home, uid, "disable", 1, GAUDIT_AV_SCAN_TIMER);
    int r = gaudit_av_scan_user_files(home, method, profile, result, sizeof result);
    if (systemctl != NULL && r == 0) {
        if (user_systemctl(systemctl, home, uid, "daemon-reload", 0, NULL) != 0
            || (profile >= 0
                && (user_systemctl(systemctl, home, uid, "enable", 0, GAUDIT_AV_SCAN_TIMER) != 0
                    || user_systemctl(systemctl, home, uid, "restart", 0, GAUDIT_AV_SCAN_TIMER) != 0)))
            snprintf(result, sizeof result, "error");
    }
    fprintf(out, "(av-scan-done (result \"%s\"))\n", result);
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_antivirus_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 2;
    if (argc == 4 && strcmp(argv[2], "scan") == 0 && strcmp(argv[3], "off") == 0)
        return gaudit_antivirus_scan_user(pw->pw_dir, (unsigned)getuid(), -1, -1, "/usr/bin/systemctl", stdout);
    if (argc == 5 && strcmp(argv[2], "scan") == 0) {
        int method = gaudit_av_method_from_id(argv[3]);
        int profile = gaudit_av_scan_from_id(argv[4]);
        if (method < 0 || profile < 0)
            return 2;
        return gaudit_antivirus_scan_user(pw->pw_dir, (unsigned)getuid(), method, profile, "/usr/bin/systemctl",
                                          stdout);
    }
    if (argc != 3 || strcmp(argv[2], "quick") != 0)
        return 2;
    const char *pretend = NULL;
#if GAUDIT_DEVELOPER_BUILD
    pretend = gaudit_capability_pretended();
#endif
    return gaudit_antivirus_collect("", pw->pw_dir, pw->pw_name, (long long)time(NULL), pretend, stdout);
}
