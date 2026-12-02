/* SPDX-License-Identifier: GPL-3.0-only */
/* Locking one of the user's own services until it is needed (see user-lock.h). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "user-lock.h"

#include "public-share.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* --- Locking a sharing service (John, 2026-11-21) -------------------------------
 *
 * Until it is needed: systemctl --user mask --now, so nothing starts it,
 * not Settings nor a program over D-Bus; then anything still running the
 * program as the user (started by hand, or outside systemd) is stopped,
 * since a lock that leaves it running locks nothing. Unlocking is unmask,
 * and starts nothing. The user's own services only; MiniDLNA, the
 * system's, goes through the helper. */

static int run_systemctl(const char *systemctl, const char *home, unsigned uid, const char *verb,
                         const char *unit, int now)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char env_home[1100], env_run[64];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        snprintf(env_run, sizeof env_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
        char *const env[] = { env_home, (char *)"LC_ALL=C", env_run, NULL };
        char *const args_now[] = { (char *)systemctl, (char *)"--user", (char *)verb, (char *)"--now",
                                   (char *)unit, NULL };
        char *const args[] = { (char *)systemctl, (char *)"--user", (char *)verb, (char *)unit, NULL };
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(systemctl, now ? args_now : args, env);
        _exit(127);
    }
    for (int waited = 0; waited < 600; waited++) {  /* at most a minute */
        int status;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (r < 0 && errno != EINTR)
            return -1;
        struct timespec t = { 0, 100 * 1000 * 1000 };
        nanosleep(&t, NULL);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
}

/* The user's processes running program: signal them, and count those
 * still there. */
static unsigned signal_program(const char *proc, unsigned uid, const char *program, int sig)
{
    DIR *d = opendir(proc);
    if (d == NULL)
        return 0;
    unsigned n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9')
            continue;
        char path[512], target[512];
        struct stat st;
        snprintf(path, sizeof path, "%s/%s", proc, de->d_name);
        if (stat(path, &st) != 0 || st.st_uid != uid)
            continue;
        snprintf(path, sizeof path, "%s/%s/exe", proc, de->d_name);
        ssize_t len = readlink(path, target, sizeof target - 1);
        if (len <= 0)
            continue;
        target[len] = '\0';
        if (strcmp(target, program) != 0)
            continue;
        n++;
        if (sig != 0)
            kill((pid_t)atoi(de->d_name), sig);
    }
    closedir(d);
    return n;
}

int gaudit_user_lock_service(const char *home, unsigned uid, const char *how, const char *id,
                               const char *systemctl, const char *proc, const char *etc)
{
    int lock = gaudit_share_lock_find(id);
    int locking = how != NULL && strcmp(how, "lock") == 0;
    int unlocking = how != NULL && strcmp(how, "unlock") == 0;
    /* The user's own services only; the system's go through the helper. */
    if (lock != GAUDIT_LOCK_RYGEL && lock != GAUDIT_LOCK_WEBDAV && lock != GAUDIT_LOCK_REMOTE)
        return 2;
    if (!locking && !unlocking)
        return 2;
    /* Only as the collection sees it: locking what is unlocked, unlocking
     * the user's own lock (never the administrator's). */
    gaudit_share_where w = { .home = home, .uid = uid, .proc = proc, .etc = etc,
                             .smb_conf = "/nonexistent" };
    gaudit_share_services sv;
    gaudit_share_services_find(&w, &sv);
    int there = lock == GAUDIT_LOCK_RYGEL ? sv.rygel_installed
              : lock == GAUDIT_LOCK_REMOTE ? sv.rd_installed : sv.gnome_installed;
    if (!there || (locking && sv.locked[lock] != 0) || (unlocking && sv.locked[lock] != 1))
        return 2;
    const char *bin = systemctl != NULL ? systemctl : "/usr/bin/systemctl";
    int r = run_systemctl(bin, home, uid, locking ? "mask" : "unmask", gaudit_share_lock_unit(lock),
                          locking);
    if (r != 0)
        return 1;
    if (!locking)
        return 0;
    /* What runs outside the unit: asked to stop, then made to. */
    const char *p = proc != NULL ? proc : "/proc";
    const char *program = gaudit_share_lock_program(lock);
    if (signal_program(p, uid, program, SIGTERM) > 0) {
        for (int i = 0; i < 30 && signal_program(p, uid, program, 0) > 0; i++) {
            struct timespec t = { 0, 100 * 1000 * 1000 };
            nanosleep(&t, NULL);
        }
        signal_program(p, uid, program, SIGKILL);
        struct timespec t = { 0, 300 * 1000 * 1000 };
        nanosleep(&t, NULL);
    }
    return signal_program(p, uid, program, 0) == 0 ? 0 : 1;
}
