/* SPDX-License-Identifier: GPL-3.0-only */
/* The secondary copy on external disks: the setup file, the rotation and
 * the device unit's name (extstore.h). */
#define _POSIX_C_SOURCE 200809L
#include "av-disks.h"
#include "backup.h"
#include "extstore.h"
#include "../src/helper/sha256.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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

/* The cloud folder: one line, last, the path with spaces; with no disk
 * too, but one of them must be there. */
/* The cloud folder's timer and service, and when a copy is due. */
static void test_cloud_timer(void)
{
    char buf[2048];
    const char *exe = "/usr/libexec/gaudit/gaudit-disks";
    int n = gaudit_xs_cloud_service_text(exe, buf, sizeof buf);
    CHECK(n > 0 && (size_t)n == strlen(buf));
    CHECK(strncmp(buf, GAUDIT_XS_CLOUD_MARK "\n", strlen(GAUDIT_XS_CLOUD_MARK) + 1) == 0);
    CHECK(strstr(buf, "\nExecStart=/usr/libexec/gaudit/gaudit-disks cloud\n") != NULL);
    CHECK(strstr(buf, "\nConditionACPower=true\n") != NULL);
    CHECK(strstr(buf, "\nType=oneshot\n") != NULL);
    CHECK(gaudit_xs_cloud_service_text("/opt/my tools/x", buf, sizeof buf) == -1);
    CHECK(gaudit_xs_cloud_service_text("/opt/%h/x", buf, sizeof buf) == -1);
    CHECK(gaudit_xs_cloud_service_text("relative/x", buf, sizeof buf) == -1);
    CHECK(gaudit_xs_cloud_service_text(exe, buf, 40) == -1);
    n = gaudit_xs_cloud_timer_text(buf, sizeof buf);
    CHECK(n > 0 && strncmp(buf, GAUDIT_XS_CLOUD_MARK "\n", strlen(GAUDIT_XS_CLOUD_MARK) + 1) == 0);
    CHECK(strstr(buf, "\nOnCalendar=daily\n") != NULL && strstr(buf, "\nPersistent=true\n") != NULL);
    CHECK(strstr(buf, "\nWantedBy=timers.target\n") != NULL);
    CHECK(gaudit_xs_cloud_timer_text(buf, 40) == -1);

    /* What borg info --json says, the archive's own figure and not the
     * cache's before it. */
    CHECK(gaudit_xs_info_size("{\"cache\": {\"stats\": {\"compressed_size\": 99}}, \"archives\": [{\"name\": \"x\", "
                              "\"stats\": {\"compressed_size\": 15400000000, \"original_size\": 3}}]}") == 15400000000LL);
    CHECK(gaudit_xs_info_size("{\"archives\": [{\"stats\": {\"compressed_size\":\n  42}}]}") == 42);
    CHECK(gaudit_xs_info_size("{\"archives\": []}") == -1);
    CHECK(gaudit_xs_info_size("{\"archives\": [{\"stats\": {\"compressed_size\": \"7\"}}]}") == -1);
    CHECK(gaudit_xs_info_size(NULL) == -1);
    CHECK(gaudit_xs_info_number("{\"archives\": [{\"name\": \"x\", \"stats\": {\"original_size\": 120, "
                                "\"compressed_size\": 60}}]}", "original_size") == 120);
    {
        char name[128];
        CHECK(gaudit_xs_info_name("{\"repository\": {\"name\": \"no\"}, \"archives\": [{\"name\": "
                                  "\"host-2026-12-14T03:00:01\"}]}", name, sizeof name) == 0
              && strcmp(name, "host-2026-12-14T03:00:01") == 0);
        /* Never a name the writer would not take. */
        CHECK(gaudit_xs_info_name("{\"archives\": [{\"name\": \"a b\"}]}", name, sizeof name) == -1);
        CHECK(gaudit_xs_info_name("{\"archives\": [{\"name\": \"--x\\\"\"}]}", name, sizeof name) == -1);
        CHECK(gaudit_xs_info_name("{\"archives\": [{\"name\": \".x\"}]}", name, sizeof name) == -1);
        CHECK(gaudit_xs_info_name("{\"archives\": []}", name, sizeof name) == -1);
    }

    CHECK(gaudit_xs_cloud_days(GAUDIT_XS_CLOUD_WEEK) == 7);
    CHECK(gaudit_xs_cloud_days(GAUDIT_XS_CLOUD_FORTNIGHT) == 14);
    CHECK(gaudit_xs_cloud_days(GAUDIT_XS_CLOUD_MONTH) == 30);
    CHECK(gaudit_xs_cloud_days((gaudit_xs_cloud_profile)7) == 0);
    const long long now = 1800000000LL, day = 86400;
    CHECK(gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_WEEK, 0, now));                 /* never written */
    CHECK(gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_WEEK, now + day, now));         /* a clock set back */
    CHECK(!gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_WEEK, now - 6 * day, now));
    CHECK(gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_WEEK, now - 7 * day, now));
    /* The timer's random hour never puts it off a whole day. */
    CHECK(gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_WEEK, now - 7 * day + 3600, now));
    CHECK(!gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_WEEK, now - 6 * day - day / 4, now));
    CHECK(!gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_FORTNIGHT, now - 13 * day, now));
    CHECK(gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_FORTNIGHT, now - 14 * day, now));
    CHECK(!gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_MONTH, now - 29 * day, now));
    CHECK(gaudit_xs_cloud_due(GAUDIT_XS_CLOUD_MONTH, now - 30 * day, now));
    CHECK(!gaudit_xs_cloud_due((gaudit_xs_cloud_profile)7, 0, now));
}

/* The cloud folder in the collection: there or not, and what the program
 * keeps in it, counted from the files, never through a link. */
static void put(const char *dir, const char *name, size_t size)
{
    char p[1200];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    for (size_t i = 0; f && i < size; i++)
        fputc('x', f);
    if (f)
        fclose(f);
}

static void test_cloud_collect(void)
{
    char tmpl[] = "/tmp/gaudit-xsc-XXXXXX";
    char *home = mkdtemp(tmpl);
    CHECK(home != NULL);
    if (!home)
        return;
    char p[1200], q[1300], out[8192];
    snprintf(p, sizeof p, "%s/.config", home);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/.config/gaudit", home);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/.config/gaudit/extstore.conf", home);
    FILE *f = fopen(p, "w");
    fprintf(f, "%scloud 2 fortnight %s/Cloud Drive\n", good, home);
    fclose(f);
    const long long now = 1796097000 + 3 * 86400 + 5;

    /* Not there: said so, and nothing read. */
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, now, f) == 0);
    fclose(f);
    char want[2048];
    snprintf(want, sizeof want,
             "(bk-xs-cloud (keep 2) (every \"fortnight\") (here 0) (written 0) (made 0) (days -1) (read 0) "
             "(copies 0) (last-bytes 0) (bytes 0) (unfinished 0) (changes 1) (service \"\") (path \"%s/Cloud Drive\"))\n", home);
    const char *line = strstr(out, "(bk-xs-cloud ");
    CHECK(line != NULL && strncmp(line, want, strlen(want)) == 0);   /* then the positions */
    CHECK(line != NULL && strstr(line, "(bk-xs-cloud-slot (id 2) (marked 0) (state \"empty\")") != NULL);
    gaudit_xs_cloud_line c;
    CHECK(line != NULL && gaudit_xs_parse_cloud_line(want, &c) == 0 && c.keep == 2
          && c.profile == GAUDIT_XS_CLOUD_FORTNIGHT && c.here == 0 && c.days == -1);
    CHECK(gaudit_bk_line(want, NULL) == 0);

    /* Two finished copies, one unfinished, and a link that is not followed. */
    const char *dirs[] = { "Cloud Drive", "Cloud Drive/gaudit-extstore", "Cloud Drive/gaudit-extstore/a",
                           "Cloud Drive/gaudit-extstore/b", "Cloud Drive/gaudit-extstore/c", "elsewhere" };
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s/%s", home, dirs[i]);
        mkdir(p, 0700);
    }
    snprintf(p, sizeof p, "%s/Cloud Drive/gaudit-extstore/a", home);
    put(p, "part-00001.age", 100);
    put(p, "manifest", 10);
    snprintf(q, sizeof q, "%s/manifest", p);
    struct timespec old[2] = { { 1796000000, 0 }, { 1796000000, 0 } };
    utimensat(AT_FDCWD, q, old, 0);
    snprintf(p, sizeof p, "%s/Cloud Drive/gaudit-extstore/b", home);
    put(p, "part-00001.age", 50);
    put(p, "manifest", 10);
    snprintf(p, sizeof p, "%s/Cloud Drive/gaudit-extstore/c", home);
    put(p, "part-00001.age", 30);
    put(p, "progress", 5);
    snprintf(p, sizeof p, "%s/elsewhere", home);
    put(p, "manifest", 1000);
    snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/d", home);
    CHECK(symlink(p, q) == 0);
    CHECK(gaudit_xs_state_write(home, GAUDIT_XS_CLOUD_STATE, 1796093308, 1796097000) == 0);
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, now, f) == 0);
    fclose(f);
    snprintf(want, sizeof want,
             "(bk-xs-cloud (keep 2) (every \"fortnight\") (here 1) (written 1796097000) (made 1796093308) (days 3) "
             "(read 1) (copies 2) (last-bytes 60) (bytes 205) (unfinished 1) (changes 1) (service \"\") (path \"%s/Cloud Drive\"))\n", home);
    line = strstr(out, "(bk-xs-cloud ");
    CHECK(line != NULL && strncmp(line, want, strlen(want)) == 0);
    CHECK(line != NULL && gaudit_xs_parse_cloud_line(want, &c) == 0 && c.copies == 2 && c.last_bytes == 60
          && c.bytes == 205 && c.unfinished == 1 && c.read == 1);
    char round[2048];
    CHECK(gaudit_xs_format_cloud_line(&c, round, sizeof round) == 0 && strcmp(round, want) == 0);
    /* Then a line per position of the pool: with no record, the new
     * copies take them oldest first, and the oldest gives way (the writer
     * lets it go at the next copy); the link is not a copy. */
    {
        unsigned n = 0, n_whole = 0, n_under = 0, n_old = 0, whole_at = 0;
        const char *at = line != NULL ? strchr(line, '\n') : NULL;
        while (at != NULL && at[1] != '\0') {
            const char *l = at + 1;
            at = strchr(l, '\n');
            char one[512];
            size_t len = at != NULL ? (size_t)(at - l) : strlen(l);
            if (len >= sizeof one)
                break;
            memcpy(one, l, len);
            one[len] = '\0';
            gaudit_xs_old_line ol;
            if (gaudit_xs_parse_old_line(one, &ol) == 0) {
                /* a, given way to b: the copy before, of b's position. */
                CHECK(gaudit_bk_line(one, NULL) == 0 && ol.bytes == 110 && ol.days == 4 && ol.of == whole_at);
                n_old++;
                continue;
            }
            gaudit_xs_slot_line sl;
            CHECK(gaudit_xs_parse_slot_line(one, &sl) == 0 && gaudit_bk_line(one, NULL) == 0);
            CHECK(sl.id == n + 1 && !sl.marked && sl.name[0] == '\0');
            if (sl.state == GAUDIT_XS_SLOT_WHOLE && sl.bytes == 60) {
                n_whole++;
                whole_at = sl.id;
            }
            n_under += sl.state == GAUDIT_XS_SLOT_UNFINISHED && sl.bytes == 35;
            n++;
        }
        CHECK(n == 2 && n_whole == 1 && n_under == 1 && n_old == 1);
    }

    /* The program's own record: as listed, read back newest first. */
    {
        snprintf(p, sizeof p, "%s/Cloud Drive", home);
        gaudit_xs_cloud_copy listed[GAUDIT_XS_CLOUD_COPIES_MAX], back[GAUDIT_XS_CLOUD_COPIES_MAX];
        int n = gaudit_xs_cloud_list(p, listed, GAUDIT_XS_CLOUD_COPIES_MAX);
        CHECK(n == 3 && listed[2].state == GAUDIT_XS_COPY_WHOLE && listed[2].written == 1796000000
              && strcmp(listed[2].name, "a") == 0);
        CHECK(gaudit_xs_cloud_record_write(home, listed, (unsigned)n) == 0);
        CHECK(gaudit_xs_cloud_record_read(home, back, GAUDIT_XS_CLOUD_COPIES_MAX) == n);
        CHECK(memcmp(listed, back, (size_t)n * sizeof listed[0]) == 0);
        CHECK(gaudit_xs_cloud_record_read(home, back, 2) == -1);   /* more than asked for */
        /* No copy written yet is none, not unknown. */
        snprintf(p, sizeof p, "%s/elsewhere", home);
        CHECK(gaudit_xs_cloud_list(p, listed, GAUDIT_XS_CLOUD_COPIES_MAX) == 0);
        snprintf(p, sizeof p, "%s/nowhere", home);
        CHECK(gaudit_xs_cloud_list(p, listed, GAUDIT_XS_CLOUD_COPIES_MAX) == -1);
        /* A record changed by hand is not read. */
        snprintf(q, sizeof q, "%s/.local/state/gaudit/extstore/cloud-copies", home);
        FILE *rf = fopen(q, "w");
        fputs("gaudit-xs-cloud-copies 2\ncopy 5 -1 0 0 a\n", rf);
        fclose(rf);
        CHECK(gaudit_xs_cloud_record_read(home, back, GAUDIT_XS_CLOUD_COPIES_MAX) == -1);
        rf = fopen(q, "w");
        fputs("gaudit-xs-cloud-copies 2\ncopy 5 10 0 1 a b\n", rf);
        fclose(rf);
        CHECK(gaudit_xs_cloud_record_read(home, back, GAUDIT_XS_CLOUD_COPIES_MAX) == -1);
    }
    {
        gaudit_xs_slot_line sl = { .id = 7, .state = GAUDIT_XS_SLOT_EMPTY, .days = -1 };
        snprintf(sl.name, sizeof sl.name, "Hytta, blå");
        char sb[512];
        CHECK(gaudit_xs_format_slot_line(&sl, sb, sizeof sb) == 0
              && !strcmp(sb, "(bk-xs-cloud-slot (id 7) (marked 0) (state \"empty\") (days -1) (bytes 0) (copy \"\") (name \"Hytta, blå\"))\n"));
        gaudit_xs_slot_line back;
        CHECK(gaudit_xs_parse_slot_line(sb, &back) == 0 && back.id == 7 && !strcmp(back.name, "Hytta, blå"));
        CHECK(gaudit_xs_parse_slot_line("(bk-xs-cloud-slot (id 0) (marked 0) (state \"empty\") (days -1) (bytes 0) (copy \"\") (name \"\"))", NULL) == -1);
        CHECK(gaudit_xs_parse_slot_line("(bk-xs-cloud-slot (id 1) (marked 0) (state \"gone\") (days -1) (bytes 0) (copy \"\") (name \"\"))", NULL) == -1);
        CHECK(gaudit_xs_parse_slot_line("(bk-xs-cloud-slot (id 1) (marked 2) (state \"empty\") (days -1) (bytes 0) (copy \"\") (name \"\"))", NULL) == -1);
        CHECK(gaudit_xs_parse_slot_line("(bk-xs-cloud-slot (id 1) (marked 0) (state \"empty\") (days -1) (bytes 0) (copy \"\") (name \" a\"))", NULL) == -1);
        CHECK(gaudit_xs_parse_slot_line("(bk-xs-cloud-slot (id 1) (marked 0) (state \"empty\") (days -1) (bytes 0) (name \"\"))", NULL) == -1);
        CHECK(gaudit_xs_parse_slot_line("(bk-xs-cloud-slot (id 1) (marked 0) (state \"whole\") (days 1) (bytes 9) (copy \"../a\") (name \"\"))", NULL) == -1);
        gaudit_xs_old_line ol = { .of = 2, .days = 3, .bytes = 9 };
        snprintf(ol.copy, sizeof ol.copy, "h-2026");
        CHECK(gaudit_xs_format_old_line(&ol, sb, sizeof sb) == 0
              && !strcmp(sb, "(bk-xs-cloud-old (of 2) (days 3) (bytes 9) (copy \"h-2026\"))\n"));
        gaudit_xs_old_line ob;
        CHECK(gaudit_xs_parse_old_line(sb, &ob) == 0 && ob.of == 2 && !strcmp(ob.copy, "h-2026"));
        CHECK(gaudit_xs_parse_old_line("(bk-xs-cloud-old (of 2) (days 3) (bytes 9))", NULL) == -1);
    }

    /* The fingerprint of the folders, the same as gaudit-disks has always
     * made it; a position filled once more has one of its own. */
    {
        gaudit_xs_config sc = { 0 };
        char plain[65], other[65], fill[65], fill2[65];
        gaudit_xs_selection(&sc, plain);
        char want_all[65];
        gaudit_sha256_hex("all\n", 4, want_all);
        CHECK(!strcmp(plain, want_all));
        sc.n_includes = 1;
        snprintf(sc.includes[0], sizeof sc.includes[0], "/home/u/Documents");
        gaudit_xs_selection(&sc, other);
        char want_inc[65];
        gaudit_sha256_hex("include /home/u/Documents\n", 26, want_inc);
        CHECK(!strcmp(other, want_inc));
        gaudit_xs_selection_fill(plain, 2, fill);
        gaudit_xs_selection_fill(plain, 3, fill2);
        CHECK(strcmp(fill, plain) != 0 && strcmp(fill, fill2) != 0);
        CHECK(gaudit_xs_selection_is(plain, plain) && gaudit_xs_selection_is(fill, plain)
              && !gaudit_xs_selection_is(other, plain) && !gaudit_xs_selection_is("", plain));
    }

    /* Positions kept from the record; a new copy takes a free one, else the
     * oldest's; a marked position never takes a new one. */
    {
        gaudit_xs_config pc = { 0 };
        pc.cloud_keep = 3;
        pc.n_slots = 3;
        pc.slots[0].id = 4;
        pc.slots[1].id = 2;
        pc.slots[2].id = 9;
        gaudit_xs_cloud_copy was[2] = { { .name = "old", .written = 100, .state = GAUDIT_XS_COPY_WHOLE, .slot = 9 },
                                        { .name = "mid", .written = 200, .state = GAUDIT_XS_COPY_WHOLE, .slot = 4 } };
        gaudit_xs_cloud_copy is[3] = { { .name = "new", .written = 300, .state = GAUDIT_XS_COPY_WHOLE },
                                       { .name = "mid", .written = 200, .state = GAUDIT_XS_COPY_WHOLE },
                                       { .name = "old", .written = 100, .state = GAUDIT_XS_COPY_WHOLE } };
        gaudit_xs_cloud_assign(&pc, is, 3, was, 2);
        CHECK(is[0].slot == 2 && is[1].slot == 4 && is[2].slot == 9);
        /* Full: the next one takes the oldest's position. */
        gaudit_xs_cloud_copy is2[4] = { { .name = "newer", .written = 400, .state = GAUDIT_XS_COPY_UNFINISHED },
                                        is[0], is[1], is[2] };
        gaudit_xs_cloud_assign(&pc, is2, 4, is, 3);
        CHECK(is2[0].slot == 9 && is2[1].slot == 2 && is2[2].slot == 4 && is2[3].slot == 0);
        /* Marked: its copy stays in it, a new one goes elsewhere. */
        pc.slots[1].marked = 1;
        gaudit_xs_cloud_copy is3[2] = { { .name = "x", .written = 500, .state = GAUDIT_XS_COPY_WHOLE },
                                        { .name = "mid", .written = 200, .state = GAUDIT_XS_COPY_WHOLE } };
        gaudit_xs_cloud_copy was3[1] = { { .name = "mid", .written = 200, .state = GAUDIT_XS_COPY_WHOLE, .slot = 2 } };
        gaudit_xs_cloud_assign(&pc, is3, 2, was3, 1);
        CHECK(is3[1].slot == 2 && is3[0].slot == 4);
    }

    /* Nothing to bring up to date: every position holds a whole copy made
     * with the folders the setup has now (one filled once more counts too).
     * A folder chosen anew, or a position marked, is a change again. */
    {
        gaudit_xs_config cf;
        unsigned bad;
        char cpath[1300], ctext[8192];
        snprintf(cpath, sizeof cpath, "%s/.config/gaudit/extstore.conf", home);
        FILE *cfp = fopen(cpath, "r");
        size_t clen = cfp ? fread(ctext, 1, sizeof ctext, cfp) : 0;
        if (cfp)
            fclose(cfp);
        CHECK(gaudit_xs_parse(ctext, clen, &cf, &bad) == 0);
        char plain[65], fill[65];
        gaudit_xs_selection(&cf, plain);
        gaudit_xs_selection_fill(plain, 2, fill);
        const char *names[] = { "a", "b" };
        const char *sels[] = { plain, fill };
        for (int i = 0; i < 2; i++) {
            snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/%s/manifest", home, names[i]);
            FILE *mf = fopen(q, "w");
            fprintf(mf, "gaudit-extstore-manifest 1\narchive %s\nmade 1\nselection %s\n", names[i], sels[i]);
            fclose(mf);
        }
        snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/c/progress", home);
        unlink(q);
        snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/c/part-00001.age", home);
        unlink(q);
        snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/c", home);
        CHECK(rmdir(q) == 0);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 0)") != NULL);
        /* Other folders chosen: no copy has them. */
        cfp = fopen(cpath, "w");
        fwrite(ctext, 1, clen, cfp);
        fclose(cfp);
        cf.n_includes = 1;
        snprintf(cf.includes[0], sizeof cf.includes[0], "/home/u/Documents");
        CHECK(gaudit_xs_config_write(home, &cf) == 0);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 1)") != NULL);
        cf.n_includes = 0;
        cf.slots[1].marked = 1;
        CHECK(gaudit_xs_config_write(home, &cf) == 0);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 1)") != NULL);
    }

    /* Removing one copy: its files and its folder, nothing else. */
    {
        snprintf(p, sizeof p, "%s/Cloud Drive", home);
        CHECK(gaudit_xs_cloud_remove(p, "b") == 0);
        snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/b", home);
        struct stat st;
        CHECK(lstat(q, &st) != 0);
        snprintf(q, sizeof q, "%s/Cloud Drive/gaudit-extstore/a/manifest", home);
        CHECK(lstat(q, &st) == 0);
        CHECK(gaudit_xs_cloud_remove(p, "d") == -1);   /* the link */
        snprintf(q, sizeof q, "%s/elsewhere/manifest", home);
        CHECK(lstat(q, &st) == 0);
        CHECK(gaudit_xs_cloud_remove(p, "../a") == -1);
    }

    /* Refused. */
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 5) (every \"week\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 0) (copies 0) (last-bytes 0) (bytes 0) (unfinished 0) (changes 0) (service \"\") (path \"/a\"))", &c) == -1);
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 1) (every \"daily\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 0) (copies 0) (last-bytes 0) (bytes 0) (unfinished 0) (changes 0) (service \"\") (path \"/a\"))", &c) == -1);
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 1) (every \"week\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 0) (copies 0) (last-bytes 0) (bytes 0) (unfinished 0) (path \"a\"))", &c) == -1);
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 1) (every \"week\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 0) (copies 0) (last-bytes 0) (bytes 0) (unfinished 0) (changes 0) (service \"jottacloud\") (path \"/a\"))", &c) == 0
          && strcmp(c.service, "jottacloud") == 0);
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 1) (every \"week\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 0) (copies 0) (last-bytes 0) (bytes 0) (unfinished 0) (changes 0) (service \"Jotta\") (path \"/a\"))", &c) == -1);
    /* Not read, yet copies counted: not a line the collection makes. */
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 1) (every \"week\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 0) (copies 2) (last-bytes 0) (bytes 0) (unfinished 0) (changes 0) (service \"\") (path \"/a\"))", &c) == -1);
    CHECK(gaudit_xs_parse_cloud_line("(bk-xs-cloud (keep 1) (every \"week\") (here 1) (written 0) (made 0) (days -1) "
                                     "(read 1) (copies 1) (last-bytes 9) (bytes 5) (unfinished 0) (changes 0) (service \"\") (path \"/a\"))", &c) == -1);
    char cmd[1300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", home);
    CHECK(system(cmd) == 0);
}

/* Kept by root: the lines, the two statuses, and the collector reading
 * them from a tree the test builds, in place of the cloud folder's. */
static void test_box_collect(void)
{
    /* The lines round-trip, and refuse what they should. */
    gaudit_xs_box_line b = { .keep = 2, .profile = GAUDIT_XS_CLOUD_MONTH, .read = 1, .days = 3, .upload_days = 0,
                             .changes = 1 };
    snprintf(b.upload, sizeof b.upload, "failed");
    char line[512], round[512];
    CHECK(gaudit_xs_format_box_line(&b, line, sizeof line) == 0);
    CHECK(strcmp(line, "(bk-xs-box (keep 2) (every \"month\") (read 1) (days 3) (upload \"failed\") (upload-days 0) (changes 1) (pool 0))\n") == 0);
    gaudit_xs_box_line bb;
    CHECK(gaudit_xs_parse_box_line(line, &bb) == 0 && bb.keep == 2 && bb.profile == GAUDIT_XS_CLOUD_MONTH
          && !strcmp(bb.upload, "failed") && bb.days == 3 && bb.changes == 1);
    CHECK(gaudit_xs_format_box_line(&bb, round, sizeof round) == 0 && !strcmp(round, line));
    CHECK(gaudit_bk_line(line, NULL) == 0);
    CHECK(gaudit_xs_parse_box_line("(bk-xs-box (keep 5) (every \"month\") (read 1) (days 3) (upload \"ok\") (upload-days 0) (changes 0) (pool 0))", NULL) == -1);
    CHECK(gaudit_xs_parse_box_line("(bk-xs-box (keep 2) (every \"month\") (read 1) (days 3) (upload \"maybe\") (upload-days 0) (changes 0) (pool 0))", NULL) == -1);
    gaudit_xs_box_copy_line c = { .days = 1, .bytes = 42, .uploaded = 1 };
    snprintf(c.copy, sizeof c.copy, "h-2026-12-01+0123abcd");
    CHECK(gaudit_xs_format_box_copy_line(&c, line, sizeof line) == 0);
    gaudit_xs_box_copy_line cc;
    CHECK(gaudit_xs_parse_box_copy_line(line, &cc) == 0 && cc.uploaded == 1 && cc.bytes == 42
          && !strcmp(cc.copy, c.copy));
    CHECK(gaudit_bk_line(line, NULL) == 0);
    CHECK(gaudit_xs_parse_box_copy_line("(bk-xs-box-copy (days 1) (bytes 4) (uploaded 1) (copy \"../x\"))", NULL) == -1);

    /* The statuses: strict, a line cut short or a bad name refused. */
    gaudit_xs_box_entry e[8];
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 1\ncopy a 100 5\ncopy b 200 6\n", e, 8) == 2
          && !strcmp(e[1].copy, "b") && e[1].written == 200 && e[1].bytes == 6);
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 1\n", e, 8) == 0);
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 1\ncopy a 100 5", e, 8) == -1);
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 1\ncopy .a 100 5\n", e, 8) == -1);
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 1\ncopy a 100 5 x\n", e, 8) == -1);
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 2\n", e, 8) == -1);
    CHECK(gaudit_xs_box_status_parse("gaudit-xs-box 1\ncopy a 1 1\ncopy b 1 1\n", e, 1) == -1);
    long long ended;
    char result[8], names[4][GAUDIT_XS_COPY_NAME_MAX + 1];
    int n;
    CHECK(gaudit_xs_upload_status_parse("gaudit-xs-upload 1\nended 500 ok\ncopy a\n", &ended, result, names, 4, &n) == 0
          && ended == 500 && !strcmp(result, "ok") && n == 1 && !strcmp(names[0], "a"));
    CHECK(gaudit_xs_upload_status_parse("gaudit-xs-upload 1\nended 500 none\n", &ended, result, names, 4, &n) == -1);
    CHECK(gaudit_xs_upload_status_parse("gaudit-xs-upload 1\n", &ended, result, names, 4, &n) == -1);
    CHECK(gaudit_xs_upload_status_parse("gaudit-xs-upload 1\nended 500 ok\ncopy a/b\n", &ended, result, names, 4, &n) == -1);

    /* The collector, with the statuses under a root the test made. */
    char tmpl[] = "/tmp/gaudit-xsb-XXXXXX";
    char *home = mkdtemp(tmpl);
    CHECK(home != NULL);
    if (!home)
        return;
    char p[1200], out[8192];
    const char *dirs[] = { ".config", ".config/gaudit", "var", "var/lib", "var/lib/gaudit-xs-public", "var/backups",
                           "var/backups/gaudit" };
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s/%s", home, dirs[i]);
        mkdir(p, 0700);
    }
    snprintf(p, sizeof p, "%s/.config/gaudit/extstore.conf", home);
    FILE *f = fopen(p, "w");
    fprintf(f, "%scloud 2 week root jottacloud /var/backups/gaudit\n", good);
    fclose(f);
    const long long now = 1796097000;
    /* No status yet: nothing read, nothing uploaded, and no positions. */
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, now, f) == 0);
    fclose(f);
    CHECK(strstr(out, "(bk-xs-box (keep 2) (every \"week\") (read 0) (days -1) (upload \"none\") (upload-days -1) (changes 1) (pool 0))\n") != NULL);
    /* The same lines as for a cloud folder: the service the setup names,
     * and its positions. */
    CHECK(strstr(out, "(bk-xs-cloud (keep 2) (every \"week\") (here 1)") != NULL);
    CHECK(strstr(out, "(service \"jottacloud\") (path \"/var/backups/gaudit\"))\n") != NULL);
    CHECK(strstr(out, "(bk-xs-cloud-slot (id 2) (marked 0) (state \"empty\")") != NULL);
    /* Two copies, the older one at the remote, the last upload failed. */
    snprintf(p, sizeof p, "%s/var/lib/gaudit-xs-public/box", home);
    f = fopen(p, "w");
    fprintf(f, "gaudit-xs-box 1\ncopy old %lld 10\ncopy new %lld 20\n", now - 9 * 86400, now - 86400);
    fclose(f);
    snprintf(p, sizeof p, "%s/var/lib/gaudit-xs-public/upload", home);
    f = fopen(p, "w");
    fprintf(f, "gaudit-xs-upload 1\nended %lld failed\ncopy old\n", now - 2 * 86400);
    fclose(f);
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, now, f) == 0);
    fclose(f);
    const char *bl = strstr(out, "(bk-xs-box (keep 2) (every \"week\") (read 1) (days 1) (upload \"failed\") (upload-days 2) (changes 1) (pool 0))\n");
    CHECK(bl != NULL);
    /* Newest first. */
    const char *c1 = strstr(out, "(bk-xs-box-copy (days 1) (bytes 20) (uploaded 0) (copy \"new\"))\n");
    const char *c2 = strstr(out, "(bk-xs-box-copy (days 9) (bytes 10) (uploaded 1) (copy \"old\"))\n");
    CHECK(bl != NULL && c1 != NULL && c2 != NULL && bl < c1 && c1 < c2);
    /* Whether the uploader has finished with a copy: a run that ended
     * before it was there says nothing; one after, failed, says so. */
    CHECK(gaudit_xs_upload_after(home, "old", now - 3 * 86400) == -1);
    CHECK(gaudit_xs_upload_after(home, "old", now - 86400) == 0);
    snprintf(p, sizeof p, "%s/var/lib/gaudit-xs-public/upload", home);
    f = fopen(p, "w");
    fprintf(f, "gaudit-xs-upload 1\nended %lld ok\ncopy old\ncopy new\n", now - 60);
    fclose(f);
    CHECK(gaudit_xs_upload_after(home, "new", now - 600) == 1);
    CHECK(gaudit_xs_upload_after(home, "newer", now - 600) == 0);   /* begun before it was there */
    CHECK(gaudit_xs_upload_after(home, "new", now) == 0);
    f = fopen(p, "w");
    fprintf(f, "gaudit-xs-upload 1\nended %lld failed\ncopy old\n", now - 2 * 86400);
    fclose(f);
    /* Each copy in a position, the newer taking the second. */
    CHECK(strstr(out, "(bk-xs-cloud-slot (id 1) (marked 0) (state \"whole\") (days 9) (bytes 10) (copy \"old\")") != NULL);
    CHECK(strstr(out, "(bk-xs-cloud-slot (id 2) (marked 0) (state \"whole\") (days 1) (bytes 20) (copy \"new\")") != NULL);
    /* A copy noted with the folders chosen now: nothing to bring up to date. */
    {
        gaudit_xs_config cf;
        unsigned bad;
        snprintf(p, sizeof p, "%s/.config/gaudit/extstore.conf", home);
        FILE *cfp = fopen(p, "r");
        static char ctext[8192];
        size_t clen = cfp ? fread(ctext, 1, sizeof ctext, cfp) : 0;
        if (cfp)
            fclose(cfp);
        CHECK(gaudit_xs_parse(ctext, clen, &cf, &bad) == 0);
        char sel[65];
        gaudit_xs_selection(&cf, sel);
        CHECK(gaudit_xs_state_write_sel(home, GAUDIT_XS_CLOUD_STATE, now - 86400, now - 86400, sel) == 0);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(upload-days 2) (changes 0) (pool 0))\n") != NULL);
    }
    /* Root's pool against the user's: the same, then a copy root is to
     * drop that no position of the user's is marked for, then as many
     * kept on both sides but for a copy gone already. */
    {
        snprintf(p, sizeof p, "%s/var/lib/gaudit-xs-public/pool", home);
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 2\n");
        fclose(f);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 0) (pool 1))\n") != NULL);
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 2\ndrop new\n");
        fclose(f);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 0) (pool 2))\n") != NULL);
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 2\ndrop gone-already\n");
        fclose(f);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 0) (pool 1))\n") != NULL);
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 1\n");
        fclose(f);
        f = fmemopen(out, sizeof out, "w");
        CHECK(gaudit_xs_collect(home, home, now, f) == 0);
        fclose(f);
        CHECK(strstr(out, "(changes 0) (pool 2))\n") != NULL);
        unsigned keep, nd;
        char drops[4][GAUDIT_XS_COPY_NAME_MAX + 1];
        CHECK(gaudit_xs_pool_read(home, &keep, drops, &nd) == 0 && keep == 1 && nd == 0);
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 9\n");
        fclose(f);
        CHECK(gaudit_xs_pool_read(home, &keep, drops, &nd) == -1);
        /* Where root uploads them, after the drops; one that is not a
         * remote's folder is not read. */
        char remote[256];
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 2\ndrop new\nremote jotta:gaudit-extstore\n");
        fclose(f);
        CHECK(gaudit_xs_pool_read(home, &keep, drops, &nd) == 0 && keep == 2 && nd == 1);
        CHECK(gaudit_xs_pool_remote(home, remote, sizeof remote) == 0 && !strcmp(remote, "jotta:gaudit-extstore"));
        f = fopen(p, "w");
        fprintf(f, "gaudit-xs-pool 1\nkeep 2\nremote jotta:\n");
        fclose(f);
        CHECK(gaudit_xs_pool_remote(home, remote, sizeof remote) == -1);
        CHECK(gaudit_xs_pool_read(home, &keep, drops, &nd) == -1);
    }
    /* A status through a link is not read. */
    snprintf(p, sizeof p, "%s/var/lib/gaudit-xs-public/box", home);
    char q[1300];
    snprintf(q, sizeof q, "%s/var/lib/gaudit-xs-public/box.real", home);
    CHECK(rename(p, q) == 0 && symlink(q, p) == 0);
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, now, f) == 0);
    fclose(f);
    CHECK(strstr(out, "(bk-xs-box (keep 2) (every \"week\") (read 0)") != NULL);
}

/* The move's plan and state: written and read back, and refused when not
 * as written. */
static void test_move_state(void)
{
    char tmpl[] = "/tmp/gaudit-xsm-XXXXXX";
    char *home = mkdtemp(tmpl);
    CHECK(home != NULL);
    if (!home)
        return;
    gaudit_xs_move m = { .to_root = 1, .state = GAUDIT_XS_MOVE_RUNNING, .n = 2 };
    snprintf(m.folder, sizeof m.folder, "/home/u/Jottacloud");
    snprintf(m.copies[0].name, sizeof m.copies[0].name, "h-2026-12-15T03:00:01");
    m.copies[0].moved = 1;
    snprintf(m.copies[1].name, sizeof m.copies[1].name, "70ec31-c57d4cc4+00d82ad6");
    CHECK(gaudit_xs_move_write(home, &m) == 0);
    gaudit_xs_move back;
    CHECK(gaudit_xs_move_read(home, &back) == 0 && back.to_root && back.state == GAUDIT_XS_MOVE_RUNNING
          && back.n == 2 && back.copies[0].moved && !back.copies[1].moved
          && !strcmp(back.copies[1].name, "70ec31-c57d4cc4+00d82ad6") && !strcmp(back.folder, "/home/u/Jottacloud"));
    char p[512];
    snprintf(p, sizeof p, "%s/.local/state/gaudit/extstore/move", home);
    FILE *f = fopen(p, "w");
    fputs("gaudit-xs-move 1\nto root\nstate sideways\nfolder /a\n", f);
    fclose(f);
    CHECK(gaudit_xs_move_read(home, &back) == -1);
    f = fopen(p, "w");
    fputs("gaudit-xs-move 1\nto folder\nstate moved\nfolder /a\ncopy 2 x\n", f);
    fclose(f);
    CHECK(gaudit_xs_move_read(home, &back) == -1);
    snprintf(m.copies[1].name, sizeof m.copies[1].name, "../x");
    CHECK(gaudit_xs_move_write(home, &m) == -1);
    CHECK(gaudit_xs_move_remove(home) == 0 && gaudit_xs_move_read(home, &back) == -1);
    CHECK(gaudit_xs_move_remove(home) == 0);
}

static void test_cloud(void)
{
    char text[4096];
    gaudit_xs_config cfg;
    unsigned bad;
    snprintf(text, sizeof text, "%scloud 2 fortnight /home/someone/Cloud/Proton Drive\n", good);
    CHECK(gaudit_xs_parse(text, strlen(text), &cfg, &bad) == 0);
    CHECK(!strcmp(cfg.cloud, "/home/someone/Cloud/Proton Drive") && cfg.cloud_keep == 2 &&
          cfg.cloud_profile == GAUDIT_XS_CLOUD_FORTNIGHT && cfg.n_disks == 2);
    char out[4096];
    /* Without slot lines, positions 1 and 2, unnamed, written out. */
    CHECK(cfg.n_slots == 2 && cfg.slots[0].id == 1 && cfg.slots[1].id == 2 && !cfg.slots[1].marked
          && cfg.slots[1].name[0] == '\0');
    char with_slots[4200];
    snprintf(with_slots, sizeof with_slots, "%sslot 1 -\nslot 2 -\n", text);
    CHECK(gaudit_xs_format(&cfg, out, sizeof out) == (int)strlen(with_slots) && !strcmp(out, with_slots));

    /* Kept by root: the container's folder after "root", read back as
     * written; never a relative one. */
    {
        char rtext[4096], rout[4096];
        snprintf(rtext, sizeof rtext, "%scloud 2 week root /var/backups/gaudit\nslot 1 -\nslot 2 -\n", good);
        CHECK(gaudit_xs_parse(rtext, strlen(rtext), &cfg, &bad) == 0 && cfg.cloud_root
              && !strcmp(cfg.cloud, "/var/backups/gaudit") && cfg.cloud_keep == 2);
        CHECK(gaudit_xs_format(&cfg, rout, sizeof rout) == (int)strlen(rtext) && !strcmp(rout, rtext));
        snprintf(rtext, sizeof rtext, "%scloud 2 week root var/backups\n", good);
        CHECK(!parses(rtext));
        snprintf(rtext, sizeof rtext, "%scloud 2 week rooted /var/backups\n", good);
        CHECK(!parses(rtext));
        snprintf(rtext, sizeof rtext, "%scloud 2 week /home/u/Cloud\n", good);
        CHECK(gaudit_xs_parse(rtext, strlen(rtext), &cfg, &bad) == 0 && !cfg.cloud_root);
        /* The service, for the rows' titles; read back as written. */
        snprintf(rtext, sizeof rtext, "%scloud 1 week root jottacloud /var/backups/gaudit\nslot 1 - Hytta\n", good);
        CHECK(gaudit_xs_parse(rtext, strlen(rtext), &cfg, &bad) == 0 && cfg.cloud_root
              && !strcmp(cfg.cloud_service, "jottacloud") && !strcmp(cfg.cloud, "/var/backups/gaudit"));
        CHECK(gaudit_xs_format(&cfg, rout, sizeof rout) == (int)strlen(rtext) && !strcmp(rout, rtext));
        snprintf(rtext, sizeof rtext, "%scloud 1 week root Jotta /var/backups/gaudit\n", good);
        CHECK(!parses(rtext));
        snprintf(rtext, sizeof rtext, "%scloud 1 week root jottacloud  /var/backups/gaudit\n", good);
        CHECK(!parses(rtext));
        snprintf(rtext, sizeof rtext, "%scloud 1 week jottacloud /var/backups/gaudit\n", good);
        CHECK(!parses(rtext));
    }

    /* Named, one marked, in their own order; read back as written. */
    snprintf(text, sizeof text, "%scloud 3 week /home/someone/Jottacloud\nslot 4 - Hytta\nslot 2 x\n"
             "slot 7 - Jotta, den blå\n", good);
    CHECK(gaudit_xs_parse(text, strlen(text), &cfg, &bad) == 0 && cfg.n_slots == 3 && cfg.slots[0].id == 4
          && !strcmp(cfg.slots[0].name, "Hytta") && cfg.slots[1].marked && cfg.slots[1].name[0] == '\0'
          && !strcmp(cfg.slots[2].name, "Jotta, den blå") && gaudit_xs_cloud_kept(&cfg) == 2);
    CHECK(gaudit_xs_format(&cfg, out, sizeof out) == (int)strlen(text) && !strcmp(out, text));
    const char *const bad_slots[] = {
        "cloud 2 week /a\nslot 1 -\n",                 /* fewer than N */
        "cloud 1 week /a\nslot 1 -\nslot 2 -\n",      /* more */
        "cloud 2 week /a\nslot 1 -\nslot 1 -\n",      /* twice */
        "cloud 1 week /a\nslot 1 x\n",                 /* none kept */
        "cloud 1 week /a\nslot 0 -\n",
        "cloud 1 week /a\nslot 100 -\n",
        "cloud 1 week /a\nslot 01 -\n",
        "cloud 1 week /a\nslot 1 y\n",
        "cloud 1 week /a\nslot 1 - \n",                /* an empty name is no name */
        "cloud 1 week /a\nslot 1 -  A\n",
        "cloud 1 week /a\nslot 1 - A \n",
        "cloud 1 week /a\nslot 1 - A\"B\n",
        "cloud 1 week /a\nslot 1 - A\xe2\x80\x8b" "B\n",   /* zero width */
        "slot 1 -\ncloud 1 week /a\n",                 /* before the cloud line */
    };
    for (size_t i = 0; i < sizeof bad_slots / sizeof bad_slots[0]; i++) {
        snprintf(text, sizeof text, "%s%s", good, bad_slots[i]);
        if (parses(text))
            fprintf(stderr, "taken: %s\n", bad_slots[i]);
        CHECK(!parses(text));
    }
    CHECK(gaudit_xs_slot_name_ok("") && gaudit_xs_slot_name_ok("Jottacloud #2")
          && !gaudit_xs_slot_name_ok("012345678901234567890123456789012345678901234567890123456789012345"));

    /* No disk, only the cloud folder. */
    char *nodisk = with_line(10, NULL);
    char only[4096];
    snprintf(only, sizeof only, "%.*scloud 1 week /home/someone/Dropbox\n",
             (int)(strstr(nodisk, "disk ") - nodisk), nodisk);
    CHECK(parses(only));
    CHECK(gaudit_xs_parse(only, strlen(only), &cfg, &bad) == 0 && cfg.n_disks == 0);
    char only_slots[4200];
    snprintf(only_slots, sizeof only_slots, "%sslot 1 -\n", only);
    CHECK(gaudit_xs_format(&cfg, out, sizeof out) > 0 && !strcmp(out, only_slots));
    /* Neither: refused, as before. */
    snprintf(only, sizeof only, "%.*s", (int)(strstr(nodisk, "disk ") - nodisk), nodisk);
    CHECK(!parses(only));
    gaudit_xs_config none = cfg;
    none.cloud[0] = '\0';
    CHECK(gaudit_xs_format(&none, out, sizeof out) == -1);

    const char *const bad_lines[] = {
        "cloud 0 week /home/someone/Dropbox",      /* at least one */
        "cloud 5 week /home/someone/Dropbox",      /* at most four */
        "cloud 12 week /home/someone/Dropbox",
        "cloud 2 daily /home/someone/Dropbox",     /* not a profile */
        "cloud 2 week relative/Dropbox",
        "cloud 2 week /home/someone/Dropbox/",
        "cloud 2  week /home/someone/Dropbox",     /* not as written */
        "cloud 2 week  /home/someone/Dropbox",
        "cloud 2 week",
    };
    for (size_t i = 0; i < sizeof bad_lines / sizeof bad_lines[0]; i++) {
        snprintf(text, sizeof text, "%s%s\n", good, bad_lines[i]);
        CHECK(!parses(text));
    }
    /* Last, and once. */
    snprintf(text, sizeof text, "%scloud 1 week /a/b\ncloud 1 week /c/d\n", good);
    CHECK(!parses(text));
    snprintf(text, sizeof text, "%scloud 1 week /a/b\ndisk 5E6F-7A8B EXTSTORE_3\n", good);
    CHECK(!parses(text));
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

/* A Borg repository is in use while its lock is there: a folder for the
 * exclusive part, a file listing who holds it. */
static void test_repo_in_use(void)
{
    char tmpl[] = "/tmp/gaudit-repo-XXXXXX";
    char *repo = mkdtemp(tmpl);
    CHECK(repo != NULL);
    char p[256];
    CHECK(gaudit_xs_repo_in_use(repo) == 0);
    snprintf(p, sizeof p, "%s/lock.exclusive", repo);
    CHECK(mkdir(p, 0700) == 0);
    CHECK(gaudit_xs_repo_in_use(repo) == 1);
    CHECK(rmdir(p) == 0);
    snprintf(p, sizeof p, "%s/lock.roster", repo);
    FILE *f = fopen(p, "w");
    CHECK(f != NULL);
    fclose(f);
    CHECK(gaudit_xs_repo_in_use(repo) == 1);
    CHECK(unlink(p) == 0);
    CHECK(gaudit_xs_repo_in_use(repo) == 0);
    /* Not there, not absolute, or a link: cannot be told here. */
    snprintf(p, sizeof p, "%s/gone", repo);
    CHECK(gaudit_xs_repo_in_use(p) == -1);
    CHECK(gaudit_xs_repo_in_use("relative/repo") == -1);
    char link[256];
    snprintf(link, sizeof link, "%s/link", repo);
    CHECK(symlink(repo, link) == 0);
    CHECK(gaudit_xs_repo_in_use(link) == -1);
    CHECK(unlink(link) == 0);
    CHECK(rmdir(repo) == 0);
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
    /* A copy under way: the mark while its process lives, never a key that
     * is not a disk's or the cloud folder's. Skipped without a runtime
     * folder of the user's own. */
    {
        char run[64];
        snprintf(run, sizeof run, "/run/user/%u", (unsigned)getuid());
        if (access(run, W_OK) == 0) {
            /* Counted for the program its process runs, and that one only. */
            char self[PATH_MAX];
            ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
            self[sl > 0 ? sl : 0] = '\0';
            CHECK(gaudit_xs_writing_set("1A2B-3C4D", 1) == 0 && gaudit_xs_writing_under_way("1A2B-3C4D", self) == 1);
            CHECK(gaudit_xs_writing_under_way("1A2B-3C4D", "/usr/bin/true") == 0);
            CHECK(gaudit_xs_writing_set("1A2B-3C4D", 0) == 0 && gaudit_xs_writing_under_way("1A2B-3C4D", self) == 0);
            CHECK(gaudit_xs_writing_set("1A2B-3C4D", 0) == 0);   /* none: fine */
            CHECK(gaudit_xs_writing_set("../x", 1) == -1 && gaudit_xs_writing_under_way("../x", self) == 0);
            /* A mark left by a process that is gone says nothing. */
            char mark[128];
            snprintf(mark, sizeof mark, "%s/gaudit/writing-cloud", run);
            FILE *mf = fopen(mark, "w");
            if (mf != NULL) {
                fputs("2147483646\n", mf);
                fclose(mf);
                CHECK(gaudit_xs_writing_under_way("cloud", self) == 0);
                unlink(mark);
            }
        }
    }
    /* With the fingerprint of the folders; an old note has none. */
    {
        char sel[65], got[65];
        gaudit_sha256_hex("all\n", 4, sel);
        CHECK(gaudit_xs_state_read_sel(home, "9F32-795D", &made, &written, got) == 0 && got[0] == '\0');
        CHECK(gaudit_xs_state_write_sel(home, "9F32-795D", 7, 8, sel) == 0);
        CHECK(gaudit_xs_state_read_sel(home, "9F32-795D", &made, &written, got) == 0 && made == 7 && written == 8
              && !strcmp(got, sel));
        CHECK(gaudit_xs_state_read(home, "9F32-795D", &made, &written) == 0 && made == 7);
        CHECK(gaudit_xs_state_write_sel(home, "9F32-795D", 7, 8, "nothex") == -1);
        CHECK(gaudit_xs_state_write(home, "9F32-795D", 1796093308, 1796097000) == 0);
    }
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
                      "(made 1796093308) (days 2) (kept 0) (changes 1))\n") != NULL);
    CHECK(strstr(out, "(bk-xs-disk (uuid \"1A2B-3C4D\") (volume \"EXTSTORE_2\") (name \"\") (written 0) (made 0) "
                      "(days -1) (kept 0) (changes 1))\n") != NULL);
    /* The user's own name for a disk, from the names Antivirus' disks
     * keep too: one name for a disk in both lists. */
    CHECK(gaudit_av_known_set(home, "1A2B-3C4D", NULL, "Blue stick", 1) == 0);
    f = fmemopen(out, sizeof out, "w");
    CHECK(gaudit_xs_collect(home, home, 1796097000 + 2 * 86400 + 5, f) == 0);
    fclose(f);
    CHECK(strstr(out, "(bk-xs-disk (uuid \"1A2B-3C4D\") (volume \"EXTSTORE_2\") (name \"Blue stick\") (written 0) "
                      "(made 0) (days -1) (kept 0) (changes 1))\n") != NULL);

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
        CHECK(strstr(out, "(made 1796093308) (days 2) (kept 1) (changes 1))\n") != NULL);
        CHECK(strstr(out, "(name \"Blue stick\") (written 0) (made 0) (days -1) (kept 0) (changes 1))\n") != NULL);
    }

    gaudit_xs_disk_line d;
    CHECK(gaudit_xs_parse_disk_line("(bk-xs-disk (uuid \"9F32-795D\") (volume \"MY STICK\") (name \"Mine\") "
                                    "(written 5) (made 4) (days 0) (kept 1) (changes 0))", &d) == 0);
    CHECK(strcmp(d.uuid, "9F32-795D") == 0 && strcmp(d.volume, "MY STICK") == 0 && strcmp(d.name, "Mine") == 0
          && d.written == 5 && d.made == 4 && d.kept == 1);
    char round[512];
    CHECK(gaudit_xs_format_disk_line(&d, round, sizeof round) == 0
          && strcmp(round, "(bk-xs-disk (uuid \"9F32-795D\") (volume \"MY STICK\") (name \"Mine\") (written 5) "
                           "(made 4) (days 0) (kept 1) (changes 0))\n") == 0);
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
    test_cloud();
    test_cloud_timer();
    test_cloud_collect();
    test_box_collect();
    test_move_state();
    test_rotation();
    test_minutes_left();
    test_repo_in_use();
    test_device_unit();
    test_unit();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    return 0;
}
