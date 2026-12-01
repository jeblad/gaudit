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
#include "av-disks.h"
#include "gaudit/backend.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CRONTAB_MAX (64 * 1024)
#define CRONTAB_TIMEOUT_MS 5000

static char crontab_text[CRONTAB_MAX + 1];
static int crontab_state = -1;  /* -1 not read, 0 none (or crontab said no), 1 read */

void gaudit_antivirus_read_crontab(const char *home)
{
    if (home == NULL || home[0] != '/' || access("/usr/bin/crontab", X_OK) != 0)
        return;
    int fd[2];
    if (pipe2(fd, O_CLOEXEC) != 0)
        return;
    pid_t pid = fork();
    if (pid < 0) {
        close(fd[0]);
        close(fd[1]);
        return;
    }
    if (pid == 0) {
        char env_home[1100];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        char *const env[] = { env_home, (char *)"LC_ALL=C", NULL };
        char *const argv[] = { (char *)"/usr/bin/crontab", (char *)"-l", NULL };
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(null, STDIN_FILENO) < 0
            || dup2(fd[1], STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    close(fd[1]);
    size_t used = 0;
    int too_much = 0;
    struct pollfd p = { .fd = fd[0], .events = POLLIN };
    for (;;) {
        int r = poll(&p, 1, CRONTAB_TIMEOUT_MS);
        if (r <= 0) {
            too_much = 1;  /* timed out: nothing trusted */
            break;
        }
        ssize_t n = read(fd[0], crontab_text + used, CRONTAB_MAX - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        used += (size_t)n;
        if (used >= CRONTAB_MAX) {
            too_much = 1;
            break;
        }
    }
    close(fd[0]);
    if (too_much)
        kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    crontab_text[used] = '\0';
    if (too_much || !WIFEXITED(status))
        return;
    /* 0: its text; 1 with nothing written: no crontab ("no crontab for ..."). */
    if (WEXITSTATUS(status) == 0)
        crontab_state = 1;
    else if (WEXITSTATUS(status) == 1 && used == 0)
        crontab_state = 0;
}

int gaudit_antivirus_collect(const char *root, const char *home, const char *user, long long now,
                             const char *pretend, FILE *out)
{
    gaudit_av_where w = { .root = root, .home = home, .user = user, .now = now, .pretend = pretend };
    gaudit_av_clamav c;
    if (gaudit_av_find(&w, &c) != 0)
        return 1;
    /* The crontab's folder closed to the user: crontab -l, read before the
     * orchestrator confined itself, says what the file would. */
    if (c.crontab == 2 && root[0] == '\0' && crontab_state >= 0) {
        c.crontab = crontab_state;
        if (crontab_state == 1)
            c.scans += gaudit_av_cron_scans(crontab_text, &c.broken);
    }
    char buf[1024];
    if (gaudit_av_format_clamav(&c, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    /* The files the last scan found, for the report's Findings. */
    static gaudit_av_found found[GAUDIT_AV_FOUND_MAX];
    unsigned n = c.installed ? gaudit_av_scan_found(home, found, GAUDIT_AV_FOUND_MAX) : 0;
    for (unsigned i = 0; i < n; i++)
        if (gaudit_av_format_found(&found[i], buf, sizeof buf) == 0 && fputs(buf, out) < 0)
            return 1;
    /* Scanning disks put in: on or off, and its limit (John, 2026-12-01). */
    char units[1100];
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);
    int again = -1;
    int dstate = gaudit_av_disks_find(units, GAUDIT_DISKS_PATH, &again);
    if (gaudit_av_format_disks(dstate, again, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    /* And what each disk's scan found (John, 2026-12-01). */
    static gaudit_av_disk disks[GAUDIT_AV_DISKS_MAX];
    unsigned nd = root[0] == '\0' ? gaudit_av_disk_notes(home, now, disks, GAUDIT_AV_DISKS_MAX) : 0;
    for (unsigned i = 0; i < nd; i++)
        if (gaudit_av_format_disk(&disks[i], buf, sizeof buf) == 0 && fputs(buf, out) < 0)
            return 1;
    /* The disks never asked about, for the page (John, 2026-12-01): the
     * volume name kept in the list, which gaudit-disks updates each time
     * the disk is mounted, else the one the scan notes keep, and when
     * each was last scanned in full. */
    static gaudit_av_except_entry except[GAUDIT_AV_EXCEPT_MAX];
    unsigned ne = root[0] == '\0' ? gaudit_av_exceptions(home, except, GAUDIT_AV_EXCEPT_MAX) : 0;
    for (unsigned i = 0; i < ne; i++) {
        char name[128] = "";
        long long scanned = 0;
        int how = 0;
        (void)gaudit_av_disk_note(home, except[i].uuid, name, sizeof name, &scanned, &how);
        const char *shown = except[i].label[0] != '\0' ? except[i].label : name;
        if (gaudit_av_format_except(except[i].uuid, shown, scanned, how, buf, sizeof buf) != 0
            && gaudit_av_format_except(except[i].uuid, "", scanned, how, buf, sizeof buf) != 0)
            continue;
        if (fputs(buf, out) < 0)
            return 1;
    }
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
        if (now == 1)
            argv[n++] = (char *)"--now";
        else if (now == 2)
            argv[n++] = (char *)"--no-block";  /* started, not waited for */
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

/* gaudit-orchestrator antivirus disks <limit>|off: the units for scanning
 * disks put in written and the path unit switched on, or switched off and
 * removed; only the program's own files. */
static int disks_user(const char *home, unsigned uid, int again)
{
    char result[16];
    const char *sc = "/usr/bin/systemctl";
    if (again < 0)
        (void)user_systemctl(sc, home, uid, "disable", 1, GAUDIT_AV_DISKS_PATH);
    int r = gaudit_av_disks_files(home, GAUDIT_DISKS_PATH, again, result, sizeof result);
    if (r == 0 && (user_systemctl(sc, home, uid, "daemon-reload", 0, NULL) != 0
                   || (again >= 0 && user_systemctl(sc, home, uid, "enable", 1, GAUDIT_AV_DISKS_PATH) != 0)))
        snprintf(result, sizeof result, "error");
    printf("(av-disks-done (result \"%s\"))\n", result);
    return fflush(stdout) == 0 ? 0 : 1;
}

int gaudit_antivirus_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 2;
    /* Scan Now (John, 2026-11-29): the program's own scan started at once,
     * only while it is the program's own; its result comes in its log. */
    if (argc == 3 && strcmp(argv[2], "scan-now") == 0) {
        char dir[1100], profile[16], method[16];
        snprintf(dir, sizeof dir, "%s/.config/systemd/user", pw->pw_dir);
        int own = gaudit_av_scan_own(dir, profile, sizeof profile, method, sizeof method);
        const char *result = own != 1 && own != 2 ? "none"
            : user_systemctl("/usr/bin/systemctl", pw->pw_dir, (unsigned)getuid(), "start", 2,
                             GAUDIT_AV_SCAN_SERVICE) == 0 ? "started" : "failed";
        printf("(av-scan-now (result \"%s\"))\n", result);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (argc == 4 && strcmp(argv[2], "disks") == 0) {
        int again = strcmp(argv[3], "off") == 0 ? -1 : gaudit_av_again_from_id(argv[3]);
        if (again < 0 && strcmp(argv[3], "off") != 0)
            return 2;
        return disks_user(pw->pw_dir, (unsigned)getuid(), again);
    }
    /* The disks never asked about (John, 2026-12-01): edited on the page
     * only, never from the notification. */
    if ((argc == 5 || argc == 6) && strcmp(argv[2], "except") == 0
        && (strcmp(argv[3], "add") == 0 || (strcmp(argv[3], "remove") == 0 && argc == 5))) {
        const char *label = argc == 6 ? argv[5] : "";
        if (!gaudit_av_uuid_ok(argv[4]) || !gaudit_av_label_ok(label))
            return 2;
        int r = gaudit_av_except(pw->pw_dir, argv[4], label, strcmp(argv[3], "add") == 0);
        if (r >= 0 && strcmp(argv[3], "add") == 0) {
            char name[128], line[512];
            long long scanned = 0;
            int how = 0;
            (void)gaudit_av_disk_note(pw->pw_dir, argv[4], name, sizeof name, &scanned, &how);
            if (gaudit_av_format_except(argv[4], label[0] != '\0' ? label : name, scanned, how, line, sizeof line)
                == 0)
                fputs(line, stdout);
        }
        printf("(av-except-done (result \"%s\"))\n", r == 0 ? "ok" : r == 1 ? "unchanged" : "failed");
        return fflush(stdout) == 0 ? 0 : 1;
    }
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
