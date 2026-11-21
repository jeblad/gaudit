/* SPDX-License-Identifier: GPL-3.0-only */
/* Whether a process runs in a local or a remote session: on /proc and
 * /run trees the test builds, as the kernel and logind write them. */
#define _GNU_SOURCE
#include "gaudit-local-session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static char root[64];

static void put(const char *rel, const char *text)
{
    char p[512];
    snprintf(p, sizeof p, "%s%s", root, rel);
    for (char *s = strchr(p + strlen(root) + 1, '/'); s != NULL; s = strchr(s + 1, '/')) {
        *s = '\0';
        mkdir(p, 0755);
        *s = '/';
    }
    FILE *f = fopen(p, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static gaudit_session_kind kind(pid_t pid)
{
    char proc[128], run[128];
    snprintf(proc, sizeof proc, "%s/proc", root);
    snprintf(run, sizeof run, "%s/run", root);
    return gaudit_session_kind_of(proc, run, pid, 1000);
}

int main(void)
{
    snprintf(root, sizeof root, "gaudit-session-XXXXXX");
    if (mkdtemp(root) == NULL)
        return 1;

    /* The process's own session, as logind records it. */
    put("/proc/10/sessionid", "2");
    put("/run/systemd/sessions/2", "# This is private data. Do not parse.\nUID=1000\nTYPE=wayland\nREMOTE=0\nACTIVE=1\n");
    CHECK(kind(10) == GAUDIT_SESSION_LOCAL);
    put("/proc/11/sessionid", "7");
    put("/run/systemd/sessions/7", "UID=1000\nTYPE=tty\nREMOTE=1\nREMOTE_HOST=192.0.2.4\nSERVICE=sshd\n");
    CHECK(kind(11) == GAUDIT_SESSION_REMOTE);
    put("/proc/12/sessionid", "8");
    put("/run/systemd/sessions/8", "UID=1000\nTYPE=x11\n");          /* no REMOTE: local */
    CHECK(kind(12) == GAUDIT_SESSION_LOCAL);

    /* Under the user's service manager, which has no audit session of its
     * own: the user's graphical session. */
    put("/proc/13/sessionid", "4294967295");
    put("/run/systemd/users/1000", "NAME=u\nSTATE=active\nDISPLAY=7\nSESSIONS=2 7\n");
    CHECK(kind(13) == GAUDIT_SESSION_REMOTE);
    put("/run/systemd/users/1000", "NAME=u\nSTATE=active\nDISPLAY=2\nSESSIONS=2 7\n");
    CHECK(kind(13) == GAUDIT_SESSION_LOCAL);
    /* A session logind has no record of falls back the same way. */
    put("/proc/14/sessionid", "99");
    CHECK(kind(14) == GAUDIT_SESSION_LOCAL);

    /* The service manager's own session, local whatever the user came in
     * through: the graphical session decides. */
    put("/proc/17/sessionid", "3");
    put("/run/systemd/sessions/3", "UID=1000\nCLASS=manager\nREMOTE=0\n");
    put("/run/systemd/users/1000", "NAME=u\nDISPLAY=7\nSESSIONS=3 7\n");
    CHECK(kind(17) == GAUDIT_SESSION_REMOTE);
    put("/run/systemd/users/1000", "NAME=u\nDISPLAY=2\nSESSIONS=3 2\n");
    CHECK(kind(17) == GAUDIT_SESSION_LOCAL);

    /* Nothing to go by, or ids that are not plain. */
    put("/run/systemd/users/1000", "NAME=u\n");
    CHECK(kind(13) == GAUDIT_SESSION_UNKNOWN);
    CHECK(kind(15) == GAUDIT_SESSION_UNKNOWN);                     /* no such process */
    put("/proc/16/sessionid", "../7");
    CHECK(kind(16) == GAUDIT_SESSION_UNKNOWN);

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", root);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
