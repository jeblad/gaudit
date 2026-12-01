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
    char units[1024], buf[1024], result[16], cmd0[1300];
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

    /* The disks' scan notes: one scanned in full, one with a finding in an
     * unfinished scan, one never finished; the names from the notes. */
    char nd[1100], np[1300];
    snprintf(nd, sizeof nd, "%s/.local/state/gaudit/disk-scan", home);
    snprintf(np, sizeof np, "mkdir -p '%s'", nd);
    CHECK(system(np) == 0);
    struct { const char *file, *text; } notes[] = {
        { "AAAA-0001", "gaudit-disk-scan 1\nscanned 1000000\nname EXTSTORE_A\nfiles 4\nfound 0\n" },
        { "BBBB-0002.progress", "gaudit-disk-scan-progress 1\nname MY STICK\nfiles 2\nafter m.com\nfile Eicar\tm.com\n" },
        { "CCCC-0003.progress", "gaudit-disk-scan-progress 1\nname LENT\nfiles 9\nafter x\n" },
        { "CCCC-0003.asked", "boot 12\n" },
    };
    for (size_t i = 0; i < sizeof notes / sizeof notes[0]; i++) {
        snprintf(np, sizeof np, "%s/%s", nd, notes[i].file);
        f = fopen(np, "w");
        fputs(notes[i].text, f);
        fclose(f);
    }
    gaudit_av_disk dk[8];
    unsigned nk = gaudit_av_disk_notes(home, 1000000 + 2 * 86400 + 5, dk, 8);
    CHECK(nk == 3);
    int seen_a = 0, seen_b = 0, seen_c = 0;
    for (unsigned i = 0; i < nk; i++) {
        if (strcmp(dk[i].name, "EXTSTORE_A") == 0)
            seen_a = dk[i].days == 2 && dk[i].found == 0 && !dk[i].unfinished;
        else if (strcmp(dk[i].name, "MY STICK") == 0)
            seen_b = dk[i].days == -1 && dk[i].found == 1 && dk[i].unfinished;
        else if (strcmp(dk[i].name, "LENT") == 0)
            seen_c = dk[i].days == -1 && dk[i].found == 0 && dk[i].unfinished;
    }
    CHECK(seen_a && seen_b && seen_c);
    char dl[256];
    CHECK(gaudit_av_format_disk(&dk[0], dl, sizeof dl) == 0);
    gaudit_av_disk back;
    CHECK(gaudit_av_parse_disk(dl, &back) == 0 && strcmp(back.name, dk[0].name) == 0);
    CHECK(gaudit_av_parse_disk("(av-disk (name \"a\\\"b\") (days 0) (found 0) (unfinished 0))", NULL) == -1);
    CHECK(gaudit_av_parse_disk("(av-disk (name \"a\") (days -2) (found 0) (unfinished 0))", NULL) == -1);

    /* The exceptions: names from the notes, the progress note too. */
    char nm[128];
    CHECK(gaudit_av_disk_name(home, "AAAA-0001", nm, sizeof nm) == 0 && strcmp(nm, "EXTSTORE_A") == 0);
    CHECK(gaudit_av_disk_name(home, "BBBB-0002", nm, sizeof nm) == 0 && strcmp(nm, "MY STICK") == 0);
    CHECK(gaudit_av_disk_name(home, "DDDD-0004", nm, sizeof nm) == -1);
    CHECK(gaudit_av_disk_name(home, "../x", nm, sizeof nm) == -1);
    CHECK(gaudit_av_uuid_ok("1234-ABCD") && gaudit_av_uuid_ok("0c7d1b9e-55aa-4f3e-9a1d-3c2b1a0f9e8d"));
    CHECK(!gaudit_av_uuid_ok("") && !gaudit_av_uuid_ok("-12") && !gaudit_av_uuid_ok("12/34")
          && !gaudit_av_uuid_ok("0c7d1b9e-55aa-4f3e-9a1d-3c2b1a0f9e8d0"));
    char ex[GAUDIT_AV_EXCEPT_MAX][40];
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 0);
    CHECK(gaudit_av_except(home, "1234-ABCD", 0) == 1);
    CHECK(gaudit_av_except(home, "1234-ABCD", 1) == 0);
    CHECK(gaudit_av_except(home, "1234-abcd", 1) == 1);
    CHECK(gaudit_av_except(home, "AAAA-0001", 1) == 0);
    CHECK(gaudit_av_except(home, "bad/uuid", 1) == -1);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 2 && strcmp(ex[0], "1234-ABCD") == 0
          && strcmp(ex[1], "AAAA-0001") == 0);
    /* gaudit-disks reads the same file: a comment first, a UUID a line. */
    char exf[1200];
    snprintf(exf, sizeof exf, "%s/.config/gaudit/disk-scan-exceptions", home);
    f = fopen(exf, "r");
    char first[128] = "";
    CHECK(f != NULL && fgets(first, sizeof first, f) != NULL && first[0] == '#');
    if (f)
        fclose(f);
    CHECK(gaudit_av_except(home, "1234-abcd", 0) == 0);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 1 && strcmp(ex[0], "AAAA-0001") == 0);
    /* A file written by hand: blanks, comments and junk passed over. */
    f = fopen(exf, "w");
    fputs("  5555-6666  \n# a comment\n\nnot a uuid!\n7777-8888\r\n", f);
    fclose(f);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 2 && strcmp(ex[0], "5555-6666") == 0
          && strcmp(ex[1], "7777-8888") == 0);
    /* Never through a link. */
    char exl[1200];
    snprintf(exl, sizeof exl, "%s/elsewhere", home);
    CHECK(mkdir(exl, 0700) == 0);
    snprintf(exf, sizeof exf, "%s/.config/gaudit", home);
    snprintf(cmd0, sizeof cmd0, "rm -rf '%s'", exf);
    CHECK(system(cmd0) == 0);
    CHECK(symlink(exl, exf) == 0);
    CHECK(gaudit_av_except(home, "1234-ABCD", 1) == -1);
    /* The line. */
    char el[256], eu[40], en[128];
    CHECK(gaudit_av_format_except("1234-ABCD", "MY STICK", el, sizeof el) == 0
          && strcmp(el, "(av-except (uuid \"1234-ABCD\") (name \"MY STICK\"))\n") == 0);
    CHECK(gaudit_av_parse_except(el, eu, en) == 0 && strcmp(eu, "1234-ABCD") == 0 && strcmp(en, "MY STICK") == 0);
    CHECK(gaudit_av_format_except("1234-ABCD", "", el, sizeof el) == 0);
    CHECK(gaudit_av_parse_except(el, eu, en) == 0 && en[0] == '\0');
    CHECK(gaudit_av_format_except("12/34", "", el, sizeof el) == -1);
    CHECK(gaudit_av_format_except("1234", "a\"b", el, sizeof el) == -1);
    CHECK(gaudit_av_parse_except("(av-except (uuid \"1234\") (name \"x\")) ", NULL, NULL) == -1);
    CHECK(gaudit_av_parse_except("(av-except (uuid \"-\") (name \"\"))", NULL, NULL) == -1);

    char cmd[1100];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", home);
    CHECK(system(cmd) == 0);
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
