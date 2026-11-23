/* SPDX-License-Identifier: GPL-3.0-only */
/* Antivirus: what is found on a tree of the test's own, in the forms
 * Ubuntu 26.04's clamav packages leave, and the collection's lines. */
#define _GNU_SOURCE
#include "antivirus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static char base[1100];

static void put(const char *rel, const char *text)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", base, rel);
    for (char *p = path + strlen(base) + 1; (p = strchr(p, '/')) != NULL; p++) {
        *p = '\0';
        mkdir(path, 0755);
        *p = '/';
    }
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static void link_at(const char *target, const char *rel)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", base, rel);
    for (char *p = path + strlen(base) + 1; (p = strchr(p, '/')) != NULL; p++) {
        *p = '\0';
        mkdir(path, 0755);
        *p = '/';
    }
    if (symlink(target, path) != 0)
        failures++;
}

int main(void)
{
    char cwd[1024];
    snprintf(base, sizeof base, "%s/gaudit-av-XXXXXX", getcwd(cwd, sizeof cwd) != NULL ? cwd : ".");
    if (mkdtemp(base) == NULL)
        return 1;
    char home[1200];
    snprintf(home, sizeof home, "%s/home", base);
    long long now = (long long)time(NULL);

    /* Nothing there. */
    mkdir(home, 0755);
    gaudit_av_where w = { .root = base, .home = home, .user = "u", .now = now };
    gaudit_av_clamav c;
    CHECK(gaudit_av_find(&w, &c) == 0 && !c.installed && !c.signatures && strcmp(c.updater, "none") == 0
          && c.scans == 0 && !c.clamtk && !c.clamui);

    /* ClamAV, its signatures ten days old, freshclam's service, a user timer
     * that scans, a cron line that scans and one commented out, ClamUI. */
    put("usr/bin/clamscan", "");
    put("var/lib/clamav/daily.cld", "x");
    char sig[2048];
    snprintf(sig, sizeof sig, "%s/var/lib/clamav/daily.cld", base);
    struct utimbuf t = { .actime = (time_t)(now - 10 * 86400), .modtime = (time_t)(now - 10 * 86400) };
    utime(sig, &t);
    link_at("/usr/lib/systemd/system/clamav-freshclam.service", "etc/systemd/system/multi-user.target.wants/clamav-freshclam.service");
    put("home/.config/systemd/user/scan.service", "[Service]\nExecStart=/usr/bin/clamscan -r /home/u\n");
    put("home/.config/systemd/user/scan.timer", "[Timer]\nOnCalendar=daily\n");
    link_at("../scan.timer", "home/.config/systemd/user/timers.target.wants/scan.timer");
    put("etc/cron.d/weekly-scan", "# a comment with clamscan\n0 3 * * 0 root clamdscan /srv\n");
    put("etc/cron.d/clamav-freshclam", "0 * * * * clamav freshclam\n");
    put("var/lib/flatpak/app/io.github.linx_systems.ClamUI/x", "");
    CHECK(gaudit_av_find(&w, &c) == 0);
    CHECK(c.installed && c.signatures && c.age_days == 10 && strcmp(c.updater, "service") == 0);
    CHECK(c.scans == 2 && c.clamui && !c.clamtk && !c.onaccess);
    /* The crontab folder there but closed: not readable. */
    put("var/spool/cron/crontabs/.keep", "");
    char spool[2048];
    snprintf(spool, sizeof spool, "%s/var/spool/cron/crontabs", base);
    chmod(spool, 0);
    CHECK(gaudit_av_find(&w, &c) == 0 && (c.crontab == 2 || geteuid() == 0));
    chmod(spool, 0755);

    /* The lines. */
    char buf[1024];
    gaudit_av_clamav c2;
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == 0 && gaudit_av_parse_clamav(buf, &c2) == 0
          && c2.age_days == 10 && strcmp(c2.updater, "service") == 0 && c2.scans == 2);
    snprintf(c.updater, sizeof c.updater, "magic");
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == -1);
    unsigned programs = 9;
    CHECK(gaudit_av_format_end(1, buf, sizeof buf) == 0 && gaudit_av_parse_end(buf, &programs) == 0 && programs == 1);

    char cmd[1200];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", base);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
