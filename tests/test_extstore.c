/* SPDX-License-Identifier: GPL-3.0-only */
/* The secondary copy on external disks: the setup file, the rotation and
 * the device unit's name (extstore.h). */
#define _POSIX_C_SOURCE 200809L
#include "av-disks.h"
#include "extstore.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define RECIPIENT "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

static const char good[] =
    "gaudit-extstore 1\n"
    "period week\n"
    "keep 0\n"
    "recipient " RECIPIENT "\n"
    "repo /srv/backup/gaudit-borg\n"
    "secret 0123456789abcdef0123456789abcdef\n"
    "include /home/someone/Documents\n"
    "include /home/someone/Pictures\n"
    "exclude /home/someone/Pictures/Cache\n"
    "disk 9F32-795D EXTSTORE_1\n"
    "disk 1A2B-3C4D EXTSTORE_2\n";

static int parses(const char *text)
{
    gaudit_xs_config cfg;
    unsigned bad;
    return gaudit_xs_parse(text, strlen(text), &cfg, &bad) == 0;
}

/* The good text with one line replaced (1-based), or removed when with is NULL. */
static char *with_line(unsigned no, const char *with)
{
    static char out[4096];
    out[0] = '\0';
    const char *p = good;
    unsigned at = 1;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (at == no) {
            if (with) {
                strcat(out, with);
                strcat(out, "\n");
            }
        } else {
            strncat(out, p, (size_t)(nl - p + 1));
        }
        p = nl + 1;
        at++;
    }
    return out;
}

static void test_parse(void)
{
    CHECK(strlen(RECIPIENT) == GAUDIT_XS_RECIPIENT_LEN);
    gaudit_xs_config cfg;
    unsigned bad = 99;
    CHECK(gaudit_xs_parse(good, strlen(good), &cfg, &bad) == 0);
    CHECK(bad == 0);
    CHECK(cfg.period == GAUDIT_XS_WEEK);
    CHECK(cfg.keep == 0);
    CHECK(strcmp(cfg.repo, "/srv/backup/gaudit-borg") == 0);
    CHECK(cfg.n_includes == 2);
    CHECK(cfg.n_excludes == 1);
    CHECK(strcmp(cfg.excludes[0], "/home/someone/Pictures/Cache") == 0);
    CHECK(cfg.n_disks == 2);
    CHECK(strcmp(cfg.disks[0].uuid, "9F32-795D") == 0);
    CHECK(strcmp(cfg.disks[1].name, "EXTSTORE_2") == 0);
    CHECK(gaudit_xs_find(&cfg, "1A2B-3C4D") == 1);
    CHECK(gaudit_xs_find(&cfg, "FFFF-FFFF") == -1);

    /* Round trip: written as read. */
    char buf[4096];
    int n = gaudit_xs_format(&cfg, buf, sizeof buf);
    CHECK(n == (int)strlen(good));
    CHECK(n > 0 && memcmp(buf, good, (size_t)n) == 0);
    CHECK(gaudit_xs_format(&cfg, buf, 40) == -1);

    /* A name with a space inside, a day period, a limit on copies. */
    CHECK(parses("gaudit-extstore 1\nperiod day\nkeep 3\nrecipient " RECIPIENT
                 "\nrepo /r\nsecret 0123456789abcdef0123456789abcdef\ndisk ABCD-EF01 MY STICK\n"));

    /* Refused, and which line. */
    CHECK(gaudit_xs_parse(good, strlen(good) - 1, &cfg, &bad) == -1 && bad == 0);
    CHECK(!parses(with_line(1, "gaudit-extstore 2")));
    CHECK(!parses(with_line(1, NULL)));
    CHECK(!parses(with_line(2, "period month")));
    CHECK(!parses(with_line(3, "keep 01")));
    CHECK(!parses(with_line(3, "keep 1001")));
    CHECK(!parses(with_line(3, "keep -1")));
    CHECK(!parses(with_line(4, "recipient age1short")));
    CHECK(!parses(with_line(4, "recipient " "AGE1QL3Z7HJY54PW3HYWW5AYYFG7ZQGVC7W3J2ELW8ZMRJ2KG5SFN9AQMCAC8P")));
    CHECK(!parses(with_line(5, "repo relative/path")));
    CHECK(!parses(with_line(5, "repo /srv/../etc")));
    CHECK(!parses(with_line(5, "repo /srv//backup")));
    CHECK(!parses(with_line(5, "repo /srv/backup/")));
    CHECK(!parses(with_line(7, "# a comment")));
    CHECK(!parses(with_line(7, "")));
    CHECK(!parses(with_line(7, "include /home/someone/Pictures")));   /* twice */
    CHECK(!parses(with_line(9, "exclude /home/someone/Pictures/Cache\nexclude /home/someone/Pictures/Cache")));
    CHECK(!parses(with_line(9, "exclude /home/someone/Pictures/Cache\ninclude /home/someone/Music")));  /* include after exclude */
    CHECK(!parses(with_line(9, "exclude relative")));
    CHECK(!parses(with_line(9, "folder /home/someone/Music")));   /* the old keyword */
    CHECK(!parses(with_line(11, "disk 9F32-795D EXTSTORE_3")));       /* uuid twice */
    CHECK(!parses(with_line(11, "disk 1A2B-3C4D EXTSTORE_1")));       /* name twice */
    CHECK(!parses(with_line(11, "disk 1A2B-3C4D EXTSTORE_123")));     /* 12 characters */
    CHECK(!parses(with_line(11, "disk 1A2B-3C4D  LEADING")));
    CHECK(!parses(with_line(11, "disk 1A2B-3C4D EXT\xc3\x85")));      /* not ASCII */
    CHECK(!parses(with_line(11, "disk 1A2B-3C4G EXTSTORE_2")));       /* not hex */
    CHECK(!parses(with_line(11, "disk -1A2B EXTSTORE_2")));
    CHECK(!parses(with_line(11, "disk 1A2B-3C4D")));
    CHECK(!parses(with_line(11, "include /home/someone/Music")));      /* after a disk */
    CHECK(!parses(with_line(11, "exclude /home/someone/Music")));      /* after a disk */
    CHECK(!parses("gaudit-extstore 1\nperiod day\nkeep 0\nrecipient " RECIPIENT "\nrepo /r\n"
                 "secret 0123456789abcdef0123456789abcdef\n"));
    CHECK(!parses(with_line(6, "secret 0123456789ABCDEF0123456789ABCDEF")));   /* upper case */
    CHECK(!parses(with_line(6, "secret 0123")));
    CHECK(!parses(with_line(6, NULL)));

    const char *eighth = with_line(6, "secret 0123456789abcdef0123456789abcdef\ninclude /home/x");
    CHECK(gaudit_xs_parse(eighth, strlen(eighth), &cfg, &bad) == 0);
    const char *dup = with_line(11, "disk 9F32-795D OTHER");
    CHECK(gaudit_xs_parse(dup, strlen(dup), &cfg, &bad) == -1 && bad == 11);
}

/* Days since the epoch for a local date, through mktime at noon. */
static long day_of(int y, int m, int d)
{
    struct tm tm = { .tm_year = y - 1900, .tm_mon = m - 1, .tm_mday = d, .tm_hour = 12, .tm_isdst = -1 };
    return gaudit_xs_local_day(mktime(&tm));
}

static void test_rotation(void)
{
    setenv("TZ", "Europe/Oslo", 1);
    tzset();

    CHECK(day_of(1970, 1, 1) == 0);
    CHECK(day_of(1970, 1, 5) == 4);
    /* A day begins at local midnight, not UTC's: 00:30 in Oslo is the
     * day before in UTC. */
    struct tm tm = { .tm_year = 2026 - 1900, .tm_mon = 10, .tm_mday = 30, .tm_min = 30, .tm_isdst = -1 };
    CHECK(gaudit_xs_local_day(mktime(&tm)) == day_of(2026, 11, 30));

    /* Weeks begin on Monday. */
    CHECK(gaudit_xs_period_of(GAUDIT_XS_WEEK, 4) == 0);     /* Mon 1970-01-05 */
    CHECK(gaudit_xs_period_of(GAUDIT_XS_WEEK, 10) == 0);    /* Sun 1970-01-11 */
    CHECK(gaudit_xs_period_of(GAUDIT_XS_WEEK, 11) == 1);
    CHECK(gaudit_xs_period_of(GAUDIT_XS_WEEK, 3) == -1);    /* Sun 1970-01-04 */
    CHECK(gaudit_xs_period_of(GAUDIT_XS_DAY, 20000) == 20000);

    gaudit_xs_config cfg;
    unsigned bad;
    CHECK(gaudit_xs_parse(good, strlen(good), &cfg, &bad) == 0);

    /* 2026 has a week 53: by week numbers the weeks of 2026-12-28 and
     * 2027-01-04 are both odd, so one disk would get them both. Counted
     * from the epoch they follow each other. */
    long w53 = gaudit_xs_period_of(GAUDIT_XS_WEEK, day_of(2026, 12, 28));
    long w1 = gaudit_xs_period_of(GAUDIT_XS_WEEK, day_of(2027, 1, 4));
    CHECK(w1 == w53 + 1);
    CHECK(gaudit_xs_owner(&cfg, w53) != gaudit_xs_owner(&cfg, w1));
    /* The whole of a week belongs to one disk. */
    CHECK(gaudit_xs_period_of(GAUDIT_XS_WEEK, day_of(2027, 1, 10)) == w1);

    CHECK(gaudit_xs_owner(&cfg, 0) == 0);
    CHECK(gaudit_xs_owner(&cfg, 1) == 1);
    CHECK(gaudit_xs_owner(&cfg, 2) == 0);
    CHECK(gaudit_xs_owner(&cfg, -1) == 1);
    cfg.n_disks = 3;
    CHECK(gaudit_xs_owner(&cfg, -1) == 2);
    CHECK(gaudit_xs_owner(&cfg, 7) == 1);
}

static void test_minutes_left(void)
{
    const unsigned long long gb = 1000000000ULL;
    /* 5 MB/s over five minutes. */
    CHECK(gaudit_xs_minutes_left(10 * gb, 15 * gb, 1500000000ULL, 300) == 20);
    CHECK(gaudit_xs_minutes_left(0, 24 * gb, 1500000000ULL, 300) == 80);
    CHECK(gaudit_xs_minutes_left(14 * gb, 15 * gb, 1500000000ULL, 300) == 0);
    CHECK(gaudit_xs_minutes_left(13 * gb, 15 * gb, 1500000000ULL, 300) == 10);
    /* Not known: no size to go by, outgrown, too short, or nothing moving. */
    CHECK(gaudit_xs_minutes_left(10 * gb, 0, gb, 300) == -1);
    CHECK(gaudit_xs_minutes_left(15 * gb, 15 * gb, gb, 300) == -1);
    CHECK(gaudit_xs_minutes_left(10 * gb, 15 * gb, gb, 0) == -1);
    CHECK(gaudit_xs_minutes_left(10 * gb, 15 * gb, 0, 300) == -1);
}

static void test_device_unit(void)
{
    char buf[128];
    int n = gaudit_xs_device_unit("9F32-795D", buf, sizeof buf);
    CHECK(n > 0 && strcmp(buf, "dev-disk-by\\x2duuid-9F32\\x2d795D.device") == 0);
    n = gaudit_xs_device_unit("d757941f-0dd3-46f6-9013-5c7c5eddbcb4", buf, sizeof buf);
    CHECK(n > 0 && strcmp(buf, "dev-disk-by\\x2duuid-d757941f\\x2d0dd3\\x2d46f6\\x2d9013"
                               "\\x2d5c7c5eddbcb4.device") == 0);
    CHECK(gaudit_xs_device_unit("9F32-795D", buf, 20) == -1);
    CHECK(gaudit_xs_device_unit("../x", buf, sizeof buf) == -1);
}

static void test_unit(void)
{
    char buf[1024];
    CHECK(gaudit_xs_unit_name("9F32-795D", buf, sizeof buf) > 0 &&
          strcmp(buf, "gaudit-extstore-9F32-795D.service") == 0);
    CHECK(gaudit_xs_unit_name("9F32 795D", buf, sizeof buf) == -1);
    int n = gaudit_xs_unit_text("9F32-795D", "/usr/libexec/gaudit/gaudit-disks", buf, sizeof buf);
    CHECK(n > 0);
    CHECK(strstr(buf, "\nBindsTo=dev-disk-by\\x2duuid-9F32\\x2d795D.device\n") != NULL);
    CHECK(strstr(buf, "\nWantedBy=dev-disk-by\\x2duuid-9F32\\x2d795D.device\n") != NULL);
    CHECK(strstr(buf, "\nExecStart=/usr/libexec/gaudit/gaudit-disks inserted 9F32-795D\n") != NULL);
    CHECK(strstr(buf, "\nRemainAfterExit=yes\n") != NULL);
    CHECK(strstr(buf, "\nExecStop=/usr/libexec/gaudit/gaudit-disks removed 9F32-795D\n") != NULL);
    CHECK(gaudit_xs_unit_text("9F32-795D", "/opt/my tools/x", buf, sizeof buf) == -1);
    CHECK(gaudit_xs_unit_text("9F32-795D", "/opt/%h/x", buf, sizeof buf) == -1);
    CHECK(gaudit_xs_unit_text("9F32-795D", "relative/x", buf, sizeof buf) == -1);
    CHECK(gaudit_xs_unit_text("9F32-795D", "/usr/x", buf, 40) == -1);
    CHECK(gaudit_xs_config_path("/home/someone", buf, sizeof buf) > 0 &&
          strcmp(buf, "/home/someone/.config/gaudit/extstore.conf") == 0);
    CHECK(gaudit_xs_config_path("home", buf, sizeof buf) == -1);
}

static void test_keygen(void)
{
    char rec[GAUDIT_XS_RECIPIENT_LEN + 1], sec[GAUDIT_XS_SECRET_KEY_LEN + 1];
    const char *secret = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";
    char text[512];
    snprintf(text, sizeof text, "# created: 2026-12-01T06:18:44+01:00\n# public key: %s\n%s\n", RECIPIENT, secret);
    CHECK(strlen(secret) == GAUDIT_XS_SECRET_KEY_LEN);
    CHECK(gaudit_xs_keygen_parse(text, rec, sec) == 0);
    CHECK(strcmp(rec, RECIPIENT) == 0 && strcmp(sec, secret) == 0);
    snprintf(text, sizeof text, "# public key: %s\n", RECIPIENT);
    CHECK(gaudit_xs_keygen_parse(text, rec, sec) == -1);                 /* no secret */
    snprintf(text, sizeof text, "# public key: %s\n%s\nmore\n", RECIPIENT, secret);
    CHECK(gaudit_xs_keygen_parse(text, rec, sec) == -1);                 /* a line not known */
    snprintf(text, sizeof text, "# public key: %s\n%sq\n", RECIPIENT, secret);
    CHECK(gaudit_xs_keygen_parse(text, rec, sec) == -1);                 /* too long */
    CHECK(!gaudit_xs_secret_key_ok("AGE-SECRET-KEY-1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"));
}

static void test_state_and_lines(void)
{
    char tmpl[] = "/tmp/gaudit-xs-XXXXXX";
    char *home = mkdtemp(tmpl);
    CHECK(home != NULL);
    if (!home)
        return;
    long long made, written;
    CHECK(gaudit_xs_state_read(home, "9F32-795D", &made, &written) == -1 && made == 0 && written == 0);
    CHECK(gaudit_xs_state_write(home, "9F32-795D", 1796093308, 1796097000) == 0);
    CHECK(gaudit_xs_state_read(home, "9F32-795D", &made, &written) == 0);
    CHECK(made == 1796093308 && written == 1796097000);
    CHECK(gaudit_xs_state_write(home, "../x", 1, 1) == -1);
    CHECK(gaudit_xs_state_write(home, "9F32-795D", -1, 1) == -1);

    /* No setup: one line saying so. */
    char out[4096];
    FILE *f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, 1796097000 + 2 * 86400 + 5, f) == 0);
    fclose(f);
    CHECK(strcmp(out, "(bk-xs (configured 0) (period \"\") (disks 0))\n") == 0);
    gaudit_xs_summary sum;
    char first[256];
    sscanf(out, "%255[^\n]", first);
    CHECK(gaudit_xs_parse_summary(first, &sum) == 0 && sum.configured == 0);

    /* With a setup: a line per disk, the note where there is one. */
    char path[1024];
    snprintf(path, sizeof path, "%s/.config", home);
    mkdir(path, 0700);
    snprintf(path, sizeof path, "%s/.config/gaudit", home);
    mkdir(path, 0700);
    snprintf(path, sizeof path, "%s/.config/gaudit/extstore.conf", home);
    f = fopen(path, "w");
    fputs(good, f);
    fclose(f);
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, 1796097000 + 2 * 86400 + 5, f) == 0);
    fclose(f);
    CHECK(strstr(out, "(bk-xs (configured 1) (period \"week\") (disks 2))\n") == out);
    CHECK(strstr(out, "(bk-xs-disk (uuid \"9F32-795D\") (volume \"EXTSTORE_1\") (name \"\") (written 1796097000) "
                      "(made 1796093308) (days 2) (kept 0))\n") != NULL);
    CHECK(strstr(out, "(bk-xs-disk (uuid \"1A2B-3C4D\") (volume \"EXTSTORE_2\") (name \"\") (written 0) (made 0) "
                      "(days -1) (kept 0))\n") != NULL);
    /* The user's own name for a disk, from the names Antivirus' disks
     * keep too: one name for a disk in both lists. */
    CHECK(gaudit_av_known_set(home, "1A2B-3C4D", NULL, "Blue stick", 1) == 0);
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, 1796097000 + 2 * 86400 + 5, f) == 0);
    fclose(f);
    CHECK(strstr(out, "(bk-xs-disk (uuid \"1A2B-3C4D\") (volume \"EXTSTORE_2\") (name \"Blue stick\") (written 0) "
                      "(made 0) (days -1) (kept 0))\n") != NULL);

    /* The folders, after the disks, in the order of the setup; none of
     * them is a folder on this test's computer. */
    const char *inc1 = strstr(out, "(bk-xs-folder (kind \"include\") (here 0) (path \"/home/someone/Documents\"))\n");
    const char *inc2 = strstr(out, "(bk-xs-folder (kind \"include\") (here 0) (path \"/home/someone/Pictures\"))\n");
    const char *exc = strstr(out, "(bk-xs-folder (kind \"exclude\") (here 0) (path \"/home/someone/Pictures/Cache\"))\n");
    CHECK(inc1 != NULL && inc2 != NULL && exc != NULL && inc1 < inc2 && inc2 < exc
          && strstr(out, "(bk-xs-disk (uuid \"1A2B-3C4D\")") < inc1);
    {
        char fb[256], fp[256];
        int ex = -1, here = -1;
        CHECK(gaudit_xs_format_folder_line(1, 1, "/home/u/Video \"x\"", fb, sizeof fb) == 0
              && strcmp(fb, "(bk-xs-folder (kind \"exclude\") (here 1) (path \"/home/u/Video \\\"x\\\"\"))\n") == 0
              && gaudit_xs_parse_folder_line(fb, &ex, &here, fp, sizeof fp) == 0 && ex == 1 && here == 1
              && strcmp(fp, "/home/u/Video \"x\"") == 0);
        CHECK(gaudit_xs_format_folder_line(0, 0, "relative/path", fb, sizeof fb) == -1);
        CHECK(gaudit_xs_format_folder_line(0, 2, "/a", fb, sizeof fb) == -1);
        CHECK(gaudit_xs_parse_folder_line("(bk-xs-folder (kind \"other\") (here 1) (path \"/a\"))", &ex, &here, fp, sizeof fp) == -1);
        CHECK(gaudit_xs_parse_folder_line("(bk-xs-folder (kind \"include\") (here 1) (path \"a\"))", &ex, &here, fp, sizeof fp) == -1);
        CHECK(gaudit_xs_parse_folder_line("(bk-xs-folder (kind \"include\") (here 2) (path \"/a\"))", &ex, &here, fp, sizeof fp) == -1);
        CHECK(gaudit_xs_parse_folder_line("(bk-xs-folder (kind \"include\") (path \"/a\"))", &ex, &here, fp, sizeof fp) == -1);
        CHECK(gaudit_xs_parse_folder_line("(bk-xs-folder (kind \"include\") (here 1) (path \"/a\")) x", &ex, &here, fp, sizeof fp) == -1);
    }

    /* Kept from the account: the writer's socket, and the udev rule naming
     * the disk, under a root of this test's own. */
    {
        char p[1024];
        const char *dirs[] = { "etc", "etc/systemd", "etc/systemd/system", "etc/udev", "etc/udev/rules.d" };
        for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
            snprintf(p, sizeof p, "%s/%s", home, dirs[i]);
            mkdir(p, 0755);
        }
        snprintf(p, sizeof p, "%s/etc/udev/rules.d/90-gaudit-xs.rules", home);
        FILE *r = fopen(p, "w");
        fputs("# Written by gAudit.\n"
              "SUBSYSTEM==\"block\", ENV{ID_FS_UUID}==\"9F32-795D\", ENV{UDISKS_IGNORE}=\"1\", ENV{UDISKS_AUTO}=\"0\"\n", r);
        fclose(r);
        CHECK(gaudit_xs_kept(home, "9F32-795D") == 0);   /* no socket */
        snprintf(p, sizeof p, "%s/etc/systemd/system/gaudit-xs-writer.socket", home);
        r = fopen(p, "w");
        fputs("[Socket]\n", r);
        fclose(r);
        CHECK(gaudit_xs_kept(home, "9F32-795D") == 1);
        CHECK(gaudit_xs_kept(home, "9F32-795") == 0);
        CHECK(gaudit_xs_kept(home, "1A2B-3C4D") == 0);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, 1796097000 + 2 * 86400 + 5, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(made 1796093308) (days 2) (kept 1))\n") != NULL);
        CHECK(strstr(out, "(name \"Blue stick\") (written 0) (made 0) (days -1) (kept 0))\n") != NULL);
    }

    gaudit_xs_disk_line d;
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"9F32-795D\") (volume \"MY STICK\") (name \"Mine\") "
                                    "(written 5) (made 4) (days 0) (kept 1))", &d) == 0);
    CHECK(strcmp(d.uuid, "9F32-795D") == 0 && strcmp(d.volume, "MY STICK") == 0 && strcmp(d.name, "Mine") == 0
          && d.written == 5 && d.made == 4 && d.kept == 1);
    char round[512];
    CHECK(gaudit_xs_format_disk_line(&d, round, sizeof round) == 0
          && strcmp(round, "(bk-xs-disk (uuid \"9F32-795D\") (volume \"MY STICK\") (name \"Mine\") (written 5) "
                           "(made 4) (days 0) (kept 1))\n") == 0);
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"9F32-795D\") (volume \"A\") (name \"\") (written -5) "
                                    "(made 4) (days 0))", &d) == -1);
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"9F32-795D\") (volume \"A\") (name \"\") (written 5) "
                                    "(made 4) (days -2) (kept 0))", &d) == -1);
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"9F32-795D\") (volume \"A\") (name \"\") (written 5) "
                                    "(made 4)) x", &d) == -1);
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"not a uuid\") (volume \"A\") (name \"\") (written 5) "
                                    "(made 4) (days 0) (kept 0))", &d) == -1);
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"9F32-795D\") (volume \"A\") (name \"\") (written 5) "
                                    "(made 4) (days 0) (kept 2))", &d) == -1);
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (name \"A\") (written 5) (made 4) (days 0))", &d) == -1);
    CHECK(gaudit_xs_parse_summary("(bk-xs (configured 1) (period \"month\") (disks 2))", &sum) == -1);
    CHECK(gaudit_xs_parse_summary("(bk-xs (configured 0) (period \"week\") (disks 0))", &sum) == -1);
    CHECK(gaudit_xs_parse_summary("(bk-xs (configured 1) (period \"day\") (disks 9))", &sum) == -1);

    char cmd[1100];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", home);
    CHECK(system(cmd) == 0);
}

/* A folder's path: any the user may have, also one not on this computer,
 * in a form that cannot be taken for something else. Borg is given it
 * with pp:, so one that looks like a pattern or an option is just a path. */
static void test_path(void)
{
    CHECK(gaudit_xs_path_ok("/home/someone/Gone since"));
    CHECK(gaudit_xs_path_ok("/home/someone/-rf"));
    CHECK(gaudit_xs_path_ok("/re:.*"));
    CHECK(gaudit_xs_path_ok("/home/someone/Bilder \"2026\" \\ ting"));
    CHECK(gaudit_xs_path_ok("/home/someone/Søknader"));
    CHECK(gaudit_xs_path_ok("/home/someone/日本"));
    CHECK(!gaudit_xs_path_ok("home/someone"));
    CHECK(!gaudit_xs_path_ok("/"));
    CHECK(!gaudit_xs_path_ok("/home/someone/"));
    CHECK(!gaudit_xs_path_ok("/home//someone"));
    CHECK(!gaudit_xs_path_ok("/home/./someone"));
    CHECK(!gaudit_xs_path_ok("/home/../etc"));
    CHECK(!gaudit_xs_path_ok("/home/some\none"));
    CHECK(!gaudit_xs_path_ok("/home/some\x7f"));
    CHECK(!gaudit_xs_path_ok("/home/some\xc2\x85"));          /* NEL, a control character */
    CHECK(!gaudit_xs_path_ok("/home/s\xff"));                  /* not UTF-8 */
    CHECK(!gaudit_xs_path_ok("/home/s\xc3"));                  /* cut short */
    CHECK(!gaudit_xs_path_ok("/home/s\xc0\xaf"));              /* overlong '/' */
    CHECK(!gaudit_xs_path_ok("/home/s\xed\xa0\x80"));          /* a surrogate */
    CHECK(!gaudit_xs_path_ok("/home/gpj.\xe2\x80\xae" "exe"));      /* U+202E turns the text */
    CHECK(!gaudit_xs_path_ok("/home/a\xe2\x80\x8b" "b"));           /* U+200B, zero width */
    CHECK(!gaudit_xs_path_ok("/home/a\xe2\x81\xa6" "b"));           /* U+2066 */
    CHECK(!gaudit_xs_path_ok("/home/\xef\xbb\xbf" "a"));            /* U+FEFF */
}

int main(void)
{
    test_path();
    test_state_and_lines();
    test_keygen();
    test_parse();
    test_rotation();
    test_minutes_left();
    test_device_unit();
    test_unit();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    return 0;
}
