/* SPDX-License-Identifier: GPL-3.0-only */
/* Private Files' search on a schedule: the user's timer and service are
 * written as the program's own text, recognized again, changed to another
 * profile, and removed; a file of that name that is not the program's is
 * never touched. Runs on a home folder the test builds. */
#define _GNU_SOURCE
#include "pf-schedule.h"

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static int rm_one(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb; (void)flag; (void)ftw;
    return remove(path);
}

int main(void)
{
    static const char program[] = "/usr/libexec/gaudit/gaudit-pf-schedule";
    char home[] = "/tmp/gaudit-pfsched-XXXXXX";
    CHECK(mkdtemp(home) != NULL);
    char units[512], profile[16], result[16];
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);

    CHECK(gaudit_pf_sched_own(units, program, profile, sizeof profile) == 0);
    /* Switched on: written, recognized, not yet wanted (systemctl enables it). */
    CHECK(gaudit_pf_sched_user_files(home, program, GAUDIT_PF_SCHED_WEEKLY, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    CHECK(gaudit_pf_sched_own(units, program, profile, sizeof profile) == 2 && strcmp(profile, "weekly") == 0);
    /* The same again changes nothing; another profile replaces it. */
    CHECK(gaudit_pf_sched_user_files(home, program, GAUDIT_PF_SCHED_WEEKLY, result, sizeof result) == 0
          && strcmp(result, "unchanged") == 0);
    CHECK(gaudit_pf_sched_user_files(home, program, GAUDIT_PF_SCHED_MONTHLY, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    CHECK(gaudit_pf_sched_own(units, program, profile, sizeof profile) == 2 && strcmp(profile, "monthly") == 0);
    /* Another program in the service is not the program's own. */
    CHECK(gaudit_pf_sched_own(units, "/elsewhere/gaudit-pf-schedule", profile, sizeof profile) == 3);
    /* Switched off: both files go. */
    CHECK(gaudit_pf_sched_user_files(home, program, -1, result, sizeof result) == 0
          && strcmp(result, "removed") == 0);
    CHECK(gaudit_pf_sched_own(units, program, profile, sizeof profile) == 0);

    /* A file of that name changed by hand: never written over or removed. */
    CHECK(gaudit_pf_sched_user_files(home, program, GAUDIT_PF_SCHED_WEEKLY, result, sizeof result) == 0);
    char timer[600];
    snprintf(timer, sizeof timer, "%s/%s", units, GAUDIT_PF_SCHED_TIMER);
    FILE *f = fopen(timer, "a");
    CHECK(f != NULL);
    if (f != NULL) {
        fputs("# changed by hand\n", f);
        fclose(f);
    }
    CHECK(gaudit_pf_sched_own(units, program, profile, sizeof profile) == 3);
    CHECK(gaudit_pf_sched_user_files(home, program, -1, result, sizeof result) == 1
          && strcmp(result, "foreign") == 0);
    CHECK(access(timer, F_OK) == 0);

    /* The service runs only the program given, at the lowest priority. */
    char service[2048];
    CHECK(gaudit_pf_sched_service_text(program, service, sizeof service) == 0);
    CHECK(strstr(service, "ExecStart=/usr/libexec/gaudit/gaudit-pf-schedule --run\n") != NULL
          && strstr(service, "Nice=19\n") != NULL && strstr(service, "IOSchedulingClass=idle\n") != NULL
          && strstr(service, "ConditionACPower=true\n") != NULL);
    CHECK(gaudit_pf_sched_service_text("relative", service, sizeof service) == -1);

    nftw(home, rm_one, 16, FTW_DEPTH | FTW_PHYS);
    if (failures == 0)
        puts("pf-schedule: all checks passed");
    return failures == 0 ? 0 : 1;
}
