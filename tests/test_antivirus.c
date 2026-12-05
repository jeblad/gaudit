/* SPDX-License-Identifier: GPL-3.0-only */
/* Antivirus: what is found on a tree of the test's own, in the forms
 * Ubuntu 26.04's clamav packages leave, the program's own scan (its files,
 * written and recognized, and the last scan's log), the developer switch,
 * and the collection's lines. */
#define _GNU_SOURCE
#include "antivirus.h"
#include "av-scan.h"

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
    put("usr/bin/clamdscan", "");
    char bin[2048];
    snprintf(bin, sizeof bin, "%s/usr/bin/clamscan", base);
    chmod(bin, 0755);
    snprintf(bin, sizeof bin, "%s/usr/bin/clamdscan", base);
    chmod(bin, 0755);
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
    CHECK(c.scans == 2 && c.broken == 0 && c.clamui && !c.clamtk && !c.onaccess);
    /* A schedule left behind (John, 2026-11-30): ClamUI's timer after ClamUI
     * went; and clamdscan gone, so its cron line cannot run either. */
    put("home/.config/systemd/user/ui.service", "[Service]\nExecStart=/usr/bin/flatpak run io.github.linx_systems.ClamUI --scan\n");
    put("home/.config/systemd/user/ui.timer", "[Timer]\nOnCalendar=weekly\n");
    link_at("../ui.timer", "home/.config/systemd/user/timers.target.wants/ui.timer");
    CHECK(gaudit_av_find(&w, &c) == 0 && c.scans == 3 && c.broken == 0);  /* ClamUI is there */
    snprintf(bin, sizeof bin, "%s/var/lib/flatpak/app/io.github.linx_systems.ClamUI/x", base);
    unlink(bin);
    snprintf(bin, sizeof bin, "%s/var/lib/flatpak/app/io.github.linx_systems.ClamUI", base);
    rmdir(bin);
    snprintf(bin, sizeof bin, "%s/usr/bin/clamdscan", base);
    unlink(bin);
    CHECK(gaudit_av_find(&w, &c) == 0 && c.scans == 1 && c.broken == 2 && !c.clamui);
    /* Back as it was for what follows. */
    put("usr/bin/clamdscan", "");
    chmod(bin, 0755);
    put("var/lib/flatpak/app/io.github.linx_systems.ClamUI/x", "");
    snprintf(bin, sizeof bin, "%s/home/.config/systemd/user/timers.target.wants/ui.timer", base);
    unlink(bin);
    CHECK(gaudit_av_find(&w, &c) == 0 && c.scans == 2 && c.broken == 0);
    /* The crontab folder there but closed: not readable. */
    put("var/spool/cron/crontabs/.keep", "");
    char spool[2048];
    snprintf(spool, sizeof spool, "%s/var/spool/cron/crontabs", base);
    chmod(spool, 0);
    CHECK(gaudit_av_find(&w, &c) == 0 && (c.crontab == 2 || geteuid() == 0));
    chmod(spool, 0755);

    /* The developer switch: ClamUI taken as not installed. */
    w.pretend = "ufw,clamui";
    CHECK(gaudit_av_find(&w, &c) == 0 && !c.clamui && !c.clamtk);
    w.pretend = "clamui-x";
    CHECK(gaudit_av_find(&w, &c) == 0 && c.clamui);
    w.pretend = NULL;

    /* The program's own scan: written, not yet wanted by timers.target,
     * then wanted; not counted among the other scans. */
    char result[16];
    CHECK(c.own == 0 && c.own_profile[0] == '\0' && c.last == 0);
    CHECK(gaudit_av_scan_user_files(home, GAUDIT_AV_METHOD_CLAMSCAN, GAUDIT_AV_SCAN_2WEEKS, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    struct stat st;
    char logdir[2048];
    snprintf(logdir, sizeof logdir, "%s/" GAUDIT_AV_SCAN_LOG_DIR, home);
    CHECK(stat(logdir, &st) == 0 && S_ISDIR(st.st_mode));
    CHECK(gaudit_av_find(&w, &c) == 0 && c.own == 2 && strcmp(c.own_profile, "2weeks") == 0 && c.scans == 2);
    link_at("../" GAUDIT_AV_SCAN_TIMER, "home/.config/systemd/user/timers.target.wants/" GAUDIT_AV_SCAN_TIMER);
    CHECK(gaudit_av_find(&w, &c) == 0 && c.own == 1 && c.scans == 2);
    CHECK(gaudit_av_scan_user_files(home, GAUDIT_AV_METHOD_CLAMSCAN, GAUDIT_AV_SCAN_2WEEKS, result, sizeof result) == 0
          && strcmp(result, "unchanged") == 0);
    CHECK(gaudit_av_scan_user_files(home, GAUDIT_AV_METHOD_CLAMSCAN, GAUDIT_AV_SCAN_2DAYS, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    CHECK(gaudit_av_find(&w, &c) == 0 && strcmp(c.own_profile, "2days") == 0);
    CHECK(strcmp(c.own_method, "clamscan") == 0 && c.daemon == 0);
    /* With ClamAV's service instead; the service there, then started with the computer. */
    CHECK(gaudit_av_scan_user_files(home, GAUDIT_AV_METHOD_CLAMD, GAUDIT_AV_SCAN_2DAYS, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    put("usr/sbin/clamd", "");
    put("usr/lib/systemd/system/clamav-daemon.service", "[Service]\n");
    CHECK(gaudit_av_find(&w, &c) == 0 && strcmp(c.own_method, "clamd") == 0 && c.own == 1 && c.daemon == 1);
    link_at("/usr/lib/systemd/system/clamav-daemon.socket", "etc/systemd/system/sockets.target.wants/clamav-daemon.socket");
    CHECK(gaudit_av_find(&w, &c) == 0 && c.daemon == 2);
    CHECK(gaudit_av_method_from_id("clamonacc") == -1 && gaudit_av_scan_service_text(GAUDIT_AV_METHOD_N) == NULL);
    /* Its service changed by hand: not the program's, left alone. */
    put("home/.config/systemd/user/" GAUDIT_AV_SCAN_SERVICE, "[Service]\nExecStart=/bin/true\n");
    CHECK(gaudit_av_find(&w, &c) == 0 && c.own == 3 && c.own_profile[0] == '\0' && c.own_method[0] == '\0');
    CHECK(gaudit_av_scan_user_files(home, -1, -1, result, sizeof result) == 1 && strcmp(result, "foreign") == 0);
    put("home/.config/systemd/user/" GAUDIT_AV_SCAN_SERVICE, gaudit_av_scan_service_text(GAUDIT_AV_METHOD_CLAMSCAN));
    CHECK(gaudit_av_scan_user_files(home, -1, -1, result, sizeof result) == 0 && strcmp(result, "removed") == 0);
    CHECK(gaudit_av_scan_user_files(home, -1, -1, result, sizeof result) == 0 && strcmp(result, "not-there") == 0);
    char timer[1024];
    CHECK(gaudit_av_scan_timer_text(GAUDIT_AV_SCAN_N, timer, sizeof timer) == -1);
    CHECK(gaudit_av_scan_from_id("monthly") == -1 && gaudit_av_scan_from_id("weekly") == GAUDIT_AV_SCAN_WEEKLY);

    /* The last scan's log, in the form clamscan --infected writes it. */
    put("home/" GAUDIT_AV_SCAN_LOG, "/home/u/sub/eicar.com: Test.EICAR.UNOFFICIAL FOUND\n\n"
                                    "----------- SCAN SUMMARY -----------\nKnown viruses: 1\n"
                                    "Scanned files: 2\nInfected files: 2\nEnd Date:   2026:11:23 02:00:58\n");
    CHECK(gaudit_av_find(&w, &c) == 0 && c.last == 1 && c.infected == 2 && c.last_days == 0);
    char buf[1024];
    /* The files found, from the same log: the path may hold ": ", a path
     * outside the home folder or an odd signature is left out. */
    char log[4096];
    snprintf(log, sizeof log,
             "%s/Downloads/a: b.exe: Win.Test.EICAR_HDB-1 FOUND\n"
             "/etc/elsewhere: Other.Sig FOUND\n"
             "%s/odd: Sig with space FOUND\n"
             "%s/mail/x.eml: Heuristics.Phishing.Email.SpoofedDomain FOUND\n\n"
             "----------- SCAN SUMMARY -----------\nInfected files: 4\n",
             home, home, home);
    put("home/" GAUDIT_AV_SCAN_LOG, log);
    gaudit_av_found found[GAUDIT_AV_FOUND_MAX];
    CHECK(gaudit_av_scan_found(home, found, GAUDIT_AV_FOUND_MAX) == 2);
    CHECK(strcmp(found[0].path, "~/Downloads/a: b.exe") == 0 && strcmp(found[0].signature, "Win.Test.EICAR_HDB-1") == 0);
    CHECK(strcmp(found[1].path, "~/mail/x.eml") == 0);
    CHECK(gaudit_av_scan_found(home, found, 1) == 1);
    gaudit_av_found f2;
    CHECK(gaudit_av_format_found(&found[0], buf, sizeof buf) == 0 && gaudit_av_parse_found(buf, &f2) == 0
          && strcmp(f2.path, found[0].path) == 0 && strcmp(f2.signature, found[0].signature) == 0);
    snprintf(found[0].path, sizeof found[0].path, "/etc/passwd");
    CHECK(gaudit_av_format_found(&found[0], buf, sizeof buf) == -1);
    CHECK(gaudit_av_parse_found("(av-found (path \"~/x\") (signature \"a b\"))", NULL) == -1);
    put("home/" GAUDIT_AV_SCAN_LOG, "/home/u/x: Y FOUND\n");  /* under way, or stopped */
    CHECK(gaudit_av_find(&w, &c) == 0 && c.last == 2 && c.infected == 0);
    put("home/" GAUDIT_AV_SCAN_LOG, "Infected files: many\n");
    CHECK(gaudit_av_find(&w, &c) == 0 && c.last == 2);
    put("home/" GAUDIT_AV_SCAN_LOG, "\n----------- SCAN SUMMARY -----------\nInfected files: 0\n");
    CHECK(gaudit_av_find(&w, &c) == 0 && c.last == 1 && c.infected == 0);

    /* The lines. */
    gaudit_av_clamav c2;
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == 0 && gaudit_av_parse_clamav(buf, &c2) == 0
          && c2.age_days == 10 && strcmp(c2.updater, "service") == 0 && c2.scans == 2 && c2.broken == 0);
    c.broken = 4;
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == 0 && gaudit_av_parse_clamav(buf, &c2) == 0
          && c2.broken == 4);
    c.broken = 0;
    c.own = 1;
    snprintf(c.own_profile, sizeof c.own_profile, "weekly");
    c.infected = 3;
    snprintf(c.own_method, sizeof c.own_method, "clamd");
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == 0 && gaudit_av_parse_clamav(buf, &c2) == 0
          && c2.own == 1 && strcmp(c2.own_profile, "weekly") == 0 && c2.infected == 3 && c2.last == 1
          && strcmp(c2.own_method, "clamd") == 0 && c2.daemon == 2);
    c.own_profile[0] = '\0';  /* on, but with no profile */
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == -1);
    snprintf(c.own_profile, sizeof c.own_profile, "monthly");
    CHECK(gaudit_av_format_clamav(&c, buf, sizeof buf) == -1);
    c.own = 0;
    c.own_profile[0] = '\0';
    c.own_method[0] = '\0';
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
