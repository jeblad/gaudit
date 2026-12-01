/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in: its units, their states and their line
 * (av-disks.h), in a home folder the test makes. */
#define _GNU_SOURCE
#include "av-disks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);  \
            failures++;                                                                \
        }                                                                              \
    } while (0)

#define EXE "/usr/libexec/gaudit/gaudit-disks"

int main(void)
{
    char tmpl[] = "/tmp/gaudit-avd-XXXXXX";
    char *home = mkdtemp(tmpl);
    CHECK(home != NULL);
    if (home == NULL)
        return 1;
    char units[1024], buf[1024], result[16];
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);

    /* The limits. */
    CHECK(gaudit_av_again_from_id("4d") == GAUDIT_AV_AGAIN_4D && gaudit_av_again_seconds(GAUDIT_AV_AGAIN_4D) == 4 * 86400);
    CHECK(gaudit_av_again_from_id("2d") == -1 && gaudit_av_again_id(GAUDIT_AV_AGAIN_N) == NULL);

    /* The texts: both folders watched, the limit in the service. */
    CHECK(gaudit_av_disks_path_text(buf, sizeof buf) == 0 && strstr(buf, "PathChanged=/run/media/%u\n") != NULL
          && strstr(buf, "PathChanged=/media/%u\n") != NULL && strstr(buf, "WantedBy=default.target\n") != NULL);
    CHECK(gaudit_av_disks_service_text(EXE, GAUDIT_AV_AGAIN_8H, buf, sizeof buf) == 0
          && strstr(buf, "\nExecStart=" EXE " mounted --again 8h\n") != NULL);
    CHECK(gaudit_av_disks_service_text("/opt/my tools/x", GAUDIT_AV_AGAIN_8H, buf, sizeof buf) == -1);
    CHECK(gaudit_av_disks_service_text(EXE, 9, buf, sizeof buf) == -1);

    /* Nothing; written; the same again; another limit; switched on. */
    int again = 9;
    CHECK(gaudit_av_disks_find(units, EXE, &again) == 0 && again == -1);
    CHECK(gaudit_av_disks_files(home, EXE, GAUDIT_AV_AGAIN_1D, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    CHECK(gaudit_av_disks_find(units, EXE, &again) == 2 && again == GAUDIT_AV_AGAIN_1D);
    CHECK(gaudit_av_disks_files(home, EXE, GAUDIT_AV_AGAIN_1D, result, sizeof result) == 0
          && strcmp(result, "unchanged") == 0);
    CHECK(gaudit_av_disks_files(home, EXE, GAUDIT_AV_AGAIN_1W, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    char wants[1100], link[1200];
    snprintf(wants, sizeof wants, "%s/default.target.wants", units);
    mkdir(wants, 0755);
    snprintf(link, sizeof link, "%s/" GAUDIT_AV_DISKS_PATH, wants);
    CHECK(symlink("../" GAUDIT_AV_DISKS_PATH, link) == 0);
    CHECK(gaudit_av_disks_find(units, EXE, &again) == 1 && again == GAUDIT_AV_AGAIN_1W);

    /* Changed by hand: not the program's, left alone. */
    char sp[1200];
    snprintf(sp, sizeof sp, "%s/" GAUDIT_AV_DISKS_SERVICE, units);
    FILE *f = fopen(sp, "w");
    fputs("[Service]\nExecStart=/bin/true\n", f);
    fclose(f);
    CHECK(gaudit_av_disks_find(units, EXE, &again) == 3);
    CHECK(gaudit_av_disks_files(home, EXE, -1, result, sizeof result) == 1 && strcmp(result, "foreign") == 0);
    CHECK(gaudit_av_disks_service_text(EXE, GAUDIT_AV_AGAIN_1W, buf, sizeof buf) == 0);
    f = fopen(sp, "w");
    fputs(buf, f);
    fclose(f);
    CHECK(gaudit_av_disks_files(home, EXE, -1, result, sizeof result) == 0 && strcmp(result, "removed") == 0);
    CHECK(gaudit_av_disks_files(home, EXE, -1, result, sizeof result) == 0 && strcmp(result, "not-there") == 0);

    /* The line. */
    int st, ag;
    CHECK(gaudit_av_format_disks(1, GAUDIT_AV_AGAIN_4H, buf, sizeof buf) == 0
          && strcmp(buf, "(av-disks (state 1) (again \"4h\"))\n") == 0);
    CHECK(gaudit_av_parse_disks(buf, &st, &ag) == 0 && st == 1 && ag == GAUDIT_AV_AGAIN_4H);
    CHECK(gaudit_av_format_disks(0, -1, buf, sizeof buf) == 0 && strcmp(buf, "(av-disks (state 0) (again \"\"))\n") == 0);
    CHECK(gaudit_av_parse_disks(buf, &st, &ag) == 0 && st == 0 && ag == -1);
    CHECK(gaudit_av_format_disks(1, -1, buf, sizeof buf) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 1) (again \"\"))", NULL, NULL) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 0) (again \"1d\"))", NULL, NULL) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 2) (again \"2d\"))", NULL, NULL) == -1);

    char cmd[1100];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", home);
    CHECK(system(cmd) == 0);
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
