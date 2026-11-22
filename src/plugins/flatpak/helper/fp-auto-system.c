/* SPDX-License-Identifier: GPL-3.0-only */
#include "fp-auto-system.h"

#include "flatpak-auto.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define SERVICE_PATH "etc/systemd/system/" GAUDIT_FP_AUTO_SERVICE
#define TIMER_PATH   "etc/systemd/system/" GAUDIT_FP_AUTO_TIMER

/* One systemctl call, its output to /dev/null; its exit status, or -1. */
static int systemctl_run(const char *systemctl, const char *verb, const char *now, const char *unit)
{
    static char *const env[] = { (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", (char *)"LC_ALL=C", NULL };
    char *argv[5];
    size_t n = 0;
    argv[n++] = (char *)systemctl;
    argv[n++] = (char *)verb;
    if (now != NULL)
        argv[n++] = (char *)now;
    if (unit != NULL)
        argv[n++] = (char *)unit;
    argv[n] = NULL;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0
            || dup2(null, STDERR_FILENO) < 0)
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

static int ok(gaudit_conf_result r)
{
    return r == GAUDIT_CONF_WRITTEN || r == GAUDIT_CONF_UNCHANGED || r == GAUDIT_CONF_REMOVED
        || r == GAUDIT_CONF_NOT_THERE;
}

/* Without the program, the timer would run nothing. */
static const gaudit_conf_expect needs[] = {
    { "usr/bin/flatpak", GAUDIT_EXPECT_PRESENT, NULL },
};

gaudit_conf_result gaudit_fp_auto_system_set(const gaudit_conf_env *env, int profile,
                                             const char *systemctl)
{
    if (profile < 0) {
        /* Stopped first, so nothing runs from files about to go. */
        if (systemctl != NULL)
            (void)systemctl_run(systemctl, "disable", "--now", GAUDIT_FP_AUTO_TIMER);
        gaudit_conf_result t = gaudit_conf_remove(env, TIMER_PATH);
        gaudit_conf_result s = gaudit_conf_remove(env, SERVICE_PATH);
        if (systemctl != NULL)
            (void)systemctl_run(systemctl, "daemon-reload", NULL, NULL);
        if (!ok(t))
            return t;
        if (!ok(s))
            return s;
        return t == GAUDIT_CONF_REMOVED || s == GAUDIT_CONF_REMOVED ? GAUDIT_CONF_REMOVED
                                                                    : GAUDIT_CONF_NOT_THERE;
    }
    char timer[1024];
    if (gaudit_fp_auto_timer_text(profile, timer, sizeof timer) != 0)
        return GAUDIT_CONF_ERROR;
    const char *service = gaudit_fp_auto_service_text(1);
    gaudit_conf_plan sp = {
        .path = SERVICE_PATH, .template_id = GAUDIT_FP_AUTO_TEMPLATE, .values = "service",
        .content = service, .len = strlen(service), .mode = 0644,
        .expect = needs, .n_expect = sizeof needs / sizeof needs[0],
    };
    gaudit_conf_result s = gaudit_conf_write(env, &sp);
    if (!ok(s))
        return s;
    gaudit_conf_plan tp = {
        .path = TIMER_PATH, .template_id = GAUDIT_FP_AUTO_TEMPLATE, .values = gaudit_fp_auto_id(profile),
        .content = timer, .len = strlen(timer), .mode = 0644,
        .expect = needs, .n_expect = sizeof needs / sizeof needs[0],
    };
    gaudit_conf_result t = gaudit_conf_write(env, &tp);
    if (!ok(t))
        return t;
    /* Seen, switched on, and started again so a changed calendar counts. */
    if (systemctl != NULL
        && (systemctl_run(systemctl, "daemon-reload", NULL, NULL) != 0
            || systemctl_run(systemctl, "enable", NULL, GAUDIT_FP_AUTO_TIMER) != 0
            || systemctl_run(systemctl, "restart", NULL, GAUDIT_FP_AUTO_TIMER) != 0))
        return GAUDIT_CONF_ERROR;
    return s == GAUDIT_CONF_WRITTEN || t == GAUDIT_CONF_WRITTEN ? GAUDIT_CONF_WRITTEN
                                                                : GAUDIT_CONF_UNCHANGED;
}
