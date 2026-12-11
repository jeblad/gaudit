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
    int st, ag, un;
    CHECK(gaudit_av_format_disks(1, GAUDIT_AV_AGAIN_4H, 0, buf, sizeof buf) == 0
          && strcmp(buf, "(av-disks (state 1) (again \"4h\") (undo 0))\n") == 0);
    CHECK(gaudit_av_parse_disks(buf, &st, &ag, &un) == 0 && st == 1 && ag == GAUDIT_AV_AGAIN_4H && un == 0);
    CHECK(gaudit_av_format_disks(0, -1, 1, buf, sizeof buf) == 0
          && strcmp(buf, "(av-disks (state 0) (again \"\") (undo 1))\n") == 0);
    CHECK(gaudit_av_parse_disks(buf, &st, &ag, &un) == 0 && st == 0 && ag == -1 && un == 1);
    CHECK(gaudit_av_format_disks(1, -1, 0, buf, sizeof buf) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 1) (again \"\") (undo 0))", NULL, NULL, NULL) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 0) (again \"1d\") (undo 0))", NULL, NULL, NULL) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 2) (again \"2d\") (undo 0))", NULL, NULL, NULL) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 0) (again \"\") (undo 2))", NULL, NULL, NULL) == -1);
    CHECK(gaudit_av_parse_disks("(av-disks (state 0) (again \"\"))", NULL, NULL, NULL) == -1);

    /* The disks' scan notes: one scanned in full, one with a finding in an
     * unfinished scan, one never finished; the names from the notes. */
    char nd[1100], np[1300];
    snprintf(nd, sizeof nd, "%s/.local/state/gaudit/disk-scan", home);
    snprintf(np, sizeof np, "mkdir -p '%s'", nd);
    CHECK(system(np) == 0);
    struct { const char *file, *text; } notes[] = {
        { "AAAA-0001", "gaudit-disk-scan 1\nscanned 1000000\nname EXTSTORE_A\nhow 1\nfiles 4\nfound 0\n" },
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
    long long now = 1000000 + 2 * 86400 + 5;
    unsigned nk = gaudit_av_disk_notes(home, now, dk, 8);
    CHECK(nk == 3);
    int seen_a = 0, seen_b = 0, seen_c = 0;
    for (unsigned i = 0; i < nk; i++) {
        if (strcmp(dk[i].volume, "EXTSTORE_A") == 0)
            seen_a = dk[i].days == 2 && dk[i].found == 0 && !dk[i].unfinished && dk[i].how == 1;
        else if (strcmp(dk[i].volume, "MY STICK") == 0)
            seen_b = dk[i].days == -1 && dk[i].found == 1 && dk[i].unfinished && dk[i].how == 0;
        else if (strcmp(dk[i].volume, "LENT") == 0)
            seen_c = dk[i].days == -1 && dk[i].found == 0 && dk[i].unfinished && dk[i].how == 0;
        CHECK(dk[i].name[0] == '\0');
    }
    CHECK(seen_a && seen_b && seen_c);

    /* The line: the names may be empty; only the form it is written in. */
    char dl[640];
    gaudit_av_disk back, one = { .uuid = "EEEE-0005", .days = -1, .again = GAUDIT_AV_AGAIN_1D };
    const char *plain = "(av-disk (uuid \"EEEE-0005\") (name \"\") (volume \"\") (sized 0) (never 0) (again \"1d\") (here 0) "
                        "(days -1) (how 0) (found 0) (unfinished 0))\n";
    CHECK(gaudit_av_format_disk(&one, dl, sizeof dl) == 0 && strcmp(dl, plain) == 0);
    CHECK(gaudit_av_parse_disk(dl, &back) == 0 && strcmp(back.uuid, "EEEE-0005") == 0 && back.days == -1);
    snprintf(one.name, sizeof one.name, "Bl\xc3\xa5 pinne");
    snprintf(one.volume, sizeof one.volume, "124 GB");
    one.never = one.here = 1;
    one.days = 3;
    one.how = 2;
    CHECK(gaudit_av_format_disk(&one, dl, sizeof dl) == 0 && strstr(dl, "(sized 1)") != NULL);
    CHECK(gaudit_av_parse_disk(dl, &back) == 0 && strcmp(back.name, one.name) == 0
          && strcmp(back.volume, "124 GB") == 0 && back.never && back.here && back.how == 2);
    dl[strcspn(dl, "\n")] = '\0';   /* as a line is read */
    CHECK(gaudit_av_parse_disk(dl, NULL) == 0);
    static const char *const bad[] = {
        "(av-disk (uuid \"E-5\") (name \"a\\\"b\") (volume \"\") (sized 0) (never 0) (again \"1d\") (here 0) (days 0) (how 0) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (volume \"\") (sized 1) (never 0) (again \"1d\") (here 0) (days 0) (how 0) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (volume \"\") (sized 0) (never 2) (again \"1d\") (here 0) (days 0) (how 0) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (volume \"\") (sized 0) (never 0) (again \"1d\") (here 0) (days -2) (how 0) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (volume \"\") (sized 0) (never 0) (again \"1d\") (here 0) (days 0) (how 3) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (volume \"\") (sized 0) (never 0) (again \"1d\") (here 0) (days 0) (how 0) (found 0) (unfinished 0)) x",
        "(av-disk (uuid \"E/5\") (name \"\") (volume \"\") (sized 0) (never 0) (again \"1d\") (here 0) (days 0) (how 0) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (volume \"\") (sized 0) (never 0) (again \"2d\") (here 0) (days 0) (how 0) (found 0) (unfinished 0))",
        "(av-disk (uuid \"E-5\") (name \"\") (days 0) (how 0) (found 0) (unfinished 0))",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(gaudit_av_parse_disk(bad[i], NULL) == -1);

    /* One list: those scanned, those never asked about, those named; by
     * volume name, so naming one does not move it. */
    CHECK(gaudit_av_known_set(home, "AAAA-0001", NULL, "Blue", 0) == 1);          /* not there, and not added */
    CHECK(gaudit_av_known_set(home, "aaaa-0001", NULL, "Blue", 1) == 0);
    CHECK(gaudit_av_known_set(home, "AAAA-0001", NULL, "Blue", 1) == 1);
    CHECK(gaudit_av_known_set(home, "AAAA-0001", NULL, "a\tb", 1) == -1);
    CHECK(gaudit_av_known_set(home, "../x", NULL, "Blue", 1) == -1);
    CHECK(gaudit_av_disk_again(home, "DDDD-0004", -1) == 0 && gaudit_av_disk_again(home, "DDDD-0004", -1) == 1);
    CHECK(gaudit_av_known_set(home, "DDDD-0004", "124 GB", NULL, 0) == 0);
    nk = gaudit_av_disk_list(home, now, dk, 8);
    CHECK(nk == 4 && strcmp(dk[0].volume, "124 GB") == 0 && dk[0].never && dk[0].days == -1
          && strcmp(dk[1].volume, "EXTSTORE_A") == 0 && strcmp(dk[1].name, "Blue") == 0 && dk[1].days == 2
          && !dk[1].never && strcmp(dk[2].volume, "LENT") == 0 && strcmp(dk[3].volume, "MY STICK") == 0);
    /* Asked about again, it is still known. */
    CHECK(dk[0].again == -1 && gaudit_av_again_for(home, "DDDD-0004", GAUDIT_AV_AGAIN_1H) == GAUDIT_AV_AGAIN_1H);
    CHECK(gaudit_av_disk_again(home, "dddd-0004", GAUDIT_AV_AGAIN_4D) == 0);
    CHECK(gaudit_av_disk_again(home, "DDDD-0004", GAUDIT_AV_AGAIN_4D) == 1);
    CHECK(gaudit_av_disk_again(home, "DDDD-0004", GAUDIT_AV_AGAIN_N) == -1);
    CHECK(gaudit_av_again_for(home, "DDDD-0004", GAUDIT_AV_AGAIN_1H) == GAUDIT_AV_AGAIN_4D);
    nk = gaudit_av_disk_list(home, now, dk, 8);
    CHECK(nk == 4 && !dk[0].never && dk[0].again == GAUDIT_AV_AGAIN_4D && strcmp(dk[0].uuid, "DDDD-0004") == 0);
    /* Set aside whole, and given back whole, but for a scan noted since. */
    CHECK(gaudit_av_disk_again(home, "BBBB-0002", -1) == 0);
    CHECK(gaudit_av_list_aside(home) == -1 && gaudit_av_list_restore(home) == -1);
    CHECK(gaudit_av_list_set_aside(home, -1) == -1);
    CHECK(gaudit_av_list_set_aside(home, GAUDIT_AV_AGAIN_8H) == 0);
    CHECK(gaudit_av_disk_list(home, now, dk, 8) == 0 && gaudit_av_list_aside(home) == GAUDIT_AV_AGAIN_8H);
    CHECK(mkdir(nd, 0700) == 0);
    snprintf(np, sizeof np, "%s/AAAA-0001", nd);
    f = fopen(np, "w");
    fputs("gaudit-disk-scan 1\nscanned 1172805\nname EXTSTORE_A\nhow 2\nfiles 4\nfound 0\n", f);
    fclose(f);
    CHECK(gaudit_av_list_restore(home) == 0 && gaudit_av_list_aside(home) == -1);
    nk = gaudit_av_disk_list(home, now, dk, 8);
    CHECK(nk == 4 && dk[0].again == GAUDIT_AV_AGAIN_4D && strcmp(dk[1].name, "Blue") == 0 && dk[1].days == 0
          && dk[1].how == 2 && dk[3].never && dk[3].found == 1);
    /* Set aside again, what was there before goes; dropped, it is gone. */
    CHECK(gaudit_av_list_set_aside(home, GAUDIT_AV_AGAIN_1D) == 0);
    gaudit_av_list_drop(home);
    CHECK(gaudit_av_list_aside(home) == -1 && gaudit_av_disk_list(home, now, dk, 8) == 0);
    CHECK(mkdir(nd, 0700) == 0);
    for (size_t i = 0; i < sizeof notes / sizeof notes[0]; i++) {
        snprintf(np, sizeof np, "%s/%s", nd, notes[i].file);
        f = fopen(np, "w");
        fputs(notes[i].text, f);
        fclose(f);
    }
    CHECK(gaudit_av_known_set(home, "AAAA-0001", NULL, "Blue", 1) == 0);
    CHECK(gaudit_av_known_set(home, "DDDD-0004", "124 GB", NULL, 1) == 0);
    /* Its volume name follows the disk, the user's name stays. */
    CHECK(gaudit_av_known_set(home, "AAAA-0001", "RENAMED", NULL, 0) == 0);
    nk = gaudit_av_disk_list(home, now, dk, 8);
    CHECK(nk == 4 && strcmp(dk[3].volume, "RENAMED") == 0 && strcmp(dk[3].name, "Blue") == 0);
    /* Forgotten: names, never asked, scans. That it has been asked about
     * this time stays. */
    CHECK(gaudit_av_disk_again(home, "AAAA-0001", -1) == 0);
    CHECK(gaudit_av_disk_forget(home, "aaaa-0001") == 0 && gaudit_av_disk_forget(home, "AAAA-0001") == 1);
    CHECK(gaudit_av_disk_forget(home, "CCCC-0003") == 0 && gaudit_av_disk_forget(home, "DDDD-0004") == 0);
    CHECK(gaudit_av_disk_forget(home, "../x") == -1);
    nk = gaudit_av_disk_list(home, now, dk, 8);
    CHECK(nk == 1 && strcmp(dk[0].uuid, "BBBB-0002") == 0);
    snprintf(np, sizeof np, "%s/CCCC-0003.asked", nd);
    CHECK(access(np, F_OK) == 0);
    /* What is written to a disk, from the kernel's two files. */
    unsigned long long sec = 0;
    unsigned going = 9;
    CHECK(gaudit_av_parse_written("    5043      120   301234     8000      77       3     4096      600        0     8100 \n",
                                  "       2        1\n", &sec, &going) == 0 && sec == 4096 && going == 1);
    CHECK(gaudit_av_parse_written("1 2 3\n", "0 0\n", &sec, &going) == -1);
    CHECK(gaudit_av_parse_written("1 2 3 4 5 6 7 8 9 10 11\n", "", &sec, &going) == -1);
    CHECK(gaudit_av_written("../x", &sec, &going) == -1);
    CHECK(gaudit_av_is_size("124 GB") && !gaudit_av_is_size("124GB") && !gaudit_av_is_size("GB")
          && !gaudit_av_is_size("") && !gaudit_av_is_size("124 GB x"));

    /* The exceptions' file. */
    CHECK(gaudit_av_uuid_ok("1234-ABCD") && gaudit_av_uuid_ok("0c7d1b9e-55aa-4f3e-9a1d-3c2b1a0f9e8d"));
    CHECK(!gaudit_av_uuid_ok("") && !gaudit_av_uuid_ok("-12") && !gaudit_av_uuid_ok("12/34")
          && !gaudit_av_uuid_ok("0c7d1b9e-55aa-4f3e-9a1d-3c2b1a0f9e8d0"));
    CHECK(gaudit_av_label_ok("") && gaudit_av_label_ok("MY STICK") && !gaudit_av_label_ok("a\"b")
          && !gaudit_av_label_ok("a\nb"));
    gaudit_av_except_entry ex[GAUDIT_AV_EXCEPT_MAX];
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 0);
    CHECK(gaudit_av_except(home, "1234-ABCD", "", 0) == 1);
    CHECK(gaudit_av_except(home, "1234-ABCD", "MY STICK", 1) == 0);
    CHECK(gaudit_av_except(home, "1234-abcd", "", 1) == 1);
    CHECK(gaudit_av_except(home, "1234-abcd", "MY STICK", 1) == 1);
    CHECK(gaudit_av_except(home, "AAAA-0001", "", 1) == 0);
    CHECK(gaudit_av_except(home, "bad/uuid", "", 1) == -1);
    CHECK(gaudit_av_except(home, "5555-6666", "a\"b", 1) == -1);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 2 && strcmp(ex[0].uuid, "1234-ABCD") == 0
          && strcmp(ex[0].label, "MY STICK") == 0 && strcmp(ex[1].uuid, "AAAA-0001") == 0 && ex[1].label[0] == '\0');
    /* A new name for one on the list replaces the old. */
    CHECK(gaudit_av_except(home, "1234-ABCD", "RENAMED", 1) == 0);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 2 && strcmp(ex[0].label, "RENAMED") == 0);
    /* Renamed when mounted: only a disk on the list, never added. */
    CHECK(gaudit_av_except_rename(home, "1234-abcd", "RENAMED") == 1);
    CHECK(gaudit_av_except_rename(home, "1234-abcd", "MOUNTED") == 0);
    CHECK(gaudit_av_except_rename(home, "FFFF-0000", "OTHER") == 1);
    CHECK(gaudit_av_except_rename(home, "1234-abcd", "") == -1);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 2 && strcmp(ex[0].uuid, "1234-ABCD") == 0
          && strcmp(ex[0].label, "MOUNTED") == 0);
    CHECK(gaudit_av_except_rename(home, "1234-ABCD", "RENAMED") == 0);
    /* gaudit-disks reads the same file: a comment first, then a UUID and
     * its name a line. */
    char exf[1200];
    snprintf(exf, sizeof exf, "%s/.config/gaudit/disk-scan-exceptions", home);
    f = fopen(exf, "r");
    char first[128] = "", second[128] = "";
    CHECK(f != NULL && fgets(first, sizeof first, f) != NULL && first[0] == '#'
          && fgets(second, sizeof second, f) != NULL && strcmp(second, "1234-ABCD RENAMED\n") == 0);
    if (f)
        fclose(f);
    CHECK(gaudit_av_except(home, "1234-abcd", "", 0) == 0);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 1 && strcmp(ex[0].uuid, "AAAA-0001") == 0);
    /* A file written by hand: blanks, comments, a name with spaces, and
     * junk passed over; a name the line cannot carry dropped, not the disk. */
    f = fopen(exf, "w");
    fputs("  5555-6666  \n# a comment\n\nnot a uuid!\n7777-8888\tMY  DISK \r\n9999-0000 a\"b\n", f);
    fclose(f);
    CHECK(gaudit_av_exceptions(home, ex, GAUDIT_AV_EXCEPT_MAX) == 3 && strcmp(ex[0].uuid, "5555-6666") == 0
          && ex[0].label[0] == '\0' && strcmp(ex[1].uuid, "7777-8888") == 0 && strcmp(ex[1].label, "MY  DISK") == 0
          && strcmp(ex[2].uuid, "9999-0000") == 0 && ex[2].label[0] == '\0');
    /* Never through a link. */
    char exl[1200];
    snprintf(exl, sizeof exl, "%s/elsewhere", home);
    CHECK(mkdir(exl, 0700) == 0);
    snprintf(exf, sizeof exf, "%s/.config/gaudit", home);
    snprintf(cmd0, sizeof cmd0, "rm -rf '%s'", exf);
    CHECK(system(cmd0) == 0);
    CHECK(symlink(exl, exf) == 0);
    CHECK(gaudit_av_except(home, "1234-ABCD", "", 1) == -1);
    /* A disk without a volume name, named by its size: decimal units, the
     * largest giving at least 10, rounded to a whole number. */
    char sz[32];
    CHECK(gaudit_av_size_name(124017180672LL, sz, sizeof sz) == 0 && strcmp(sz, "124 GB") == 0);
    CHECK(gaudit_av_size_name(123500000000LL, sz, sizeof sz) == 0 && strcmp(sz, "124 GB") == 0);
    CHECK(gaudit_av_size_name(62914560000LL, sz, sizeof sz) == 0 && strcmp(sz, "63 GB") == 0);
    CHECK(gaudit_av_size_name(8000000000LL, sz, sizeof sz) == 0 && strcmp(sz, "8000 MB") == 0);
    CHECK(gaudit_av_size_name(2000398934016LL, sz, sizeof sz) == 0 && strcmp(sz, "2000 GB") == 0);
    CHECK(gaudit_av_size_name(16000900661248LL, sz, sizeof sz) == 0 && strcmp(sz, "16 TB") == 0);
    CHECK(gaudit_av_size_name(0, sz, sizeof sz) == -1 && gaudit_av_size_name(-1, sz, sizeof sz) == -1);
    CHECK(gaudit_av_device_size("../sda") == -1 && gaudit_av_device_size("") == -1
          && gaudit_av_device_size("no-such-disk") == -1);

    char cmd[1100];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", home);
    CHECK(system(cmd) == 0);
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
