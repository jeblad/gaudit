/* SPDX-License-Identifier: GPL-3.0-only */
#include "ssh-brake-set.h"

#include "ssh-brake.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* One systemctl call, its output to /dev/null; its exit status, or -1. */
static int systemctl_run(const char *systemctl)
{
    static char *const env[] = { (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", (char *)"LC_ALL=C", NULL };
    /* Reloads the server if it runs, and does nothing if not (socket
     * activation starts a new one for each connection, which reads the
     * file itself). Debian's unit tests the configuration before it sends
     * the signal, so a file sshd refuses leaves the old one running. */
    char *argv[] = { (char *)systemctl, (char *)"try-reload-or-restart", (char *)"ssh.service",
                     (char *)"sshd.service", NULL };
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

/* Without the server, the file would do nothing. */
static const gaudit_conf_expect needs[] = {
    { "usr/sbin/sshd", GAUDIT_EXPECT_PRESENT, NULL },
};

gaudit_conf_result gaudit_ssh_brake_set(const gaudit_conf_env *env, int profile, const char *systemctl)
{
    gaudit_conf_result r;
    if (profile < 0) {
        r = gaudit_conf_remove(env, GAUDIT_SSH_BRAKE_PATH);
    } else {
        const char *text = gaudit_ssh_brake_text(profile);
        if (text == NULL)
            return GAUDIT_CONF_ERROR;
        unsigned version = gaudit_ssh_version(env->root);
        if (version < GAUDIT_SSH_BRAKE_MIN_VERSION)
            return GAUDIT_CONF_PRECONDITION;
        gaudit_conf_plan plan = {
            .path = GAUDIT_SSH_BRAKE_PATH,
            .template_id = GAUDIT_SSH_BRAKE_TEMPLATE,
            .values = gaudit_ssh_brake_id(profile),
            .content = text,
            .len = strlen(text),
            .mode = 0644,
            .expect = needs,
            .n_expect = sizeof needs / sizeof needs[0],
        };
        r = gaudit_conf_write(env, &plan);
    }
    if (ok(r) && systemctl != NULL)
        (void)systemctl_run(systemctl);
    return r;
}
