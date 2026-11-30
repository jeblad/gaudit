/* SPDX-License-Identifier: GPL-3.0-only */
/* Antivirus (John, 2026-11-23): whether a known antivirus program is
 * there, whether its signatures are kept up to date, whether it scans on
 * its own, and whether a program to scan with is installed. ClamAV first,
 * the one the distributions ship. Read from files only, as the user; the
 * forms are Ubuntu 26.04's clamav 1.5.4 (checked 2026-11-23): signatures
 * in /var/lib/clamav (daily.cvd, daily.cld or daily.inc, readable by all),
 * kept up to date by clamav-freshclam.service (freshclam -d, Checks 24),
 * or clamav-freshclam-once.timer, or /etc/cron.d/clamav-freshclam; on
 * access by clamav-clamonacc.service; ClamTk in the archive, ClamUI a
 * Flatpak (io.github.linx_systems.ClamUI). Plain C.
 *
 * The collection's lines ("gaudit-orchestrator antivirus quick"):
 *
 *   (av-clamav (installed 0|1) (signatures 0|1) (age-days N) (updater "service"|"timer"|"cron"|"none")
 *              (onaccess 0|1) (scans N) (crontab 0|1|2) (clamtk 0|1) (clamui 0|1)
 *              (own 0|1|2|3) (own-profile "daily"|"2days"|"weekly"|"2weeks"|"") (last 0|1|2)
 *              (last-days N) (infected N) (own-method "clamscan"|"clamd"|"") (daemon 0|1|2))
 *   (av-found (path "~/...") (signature "..."))                        a file the last scan
 *                                                                      found, at most 50
 *   (av-end (programs N))                                              last
 *
 * age-days: since the daily signatures last changed; scans: scheduled
 * scans found (a timer of the system's or the user's whose service runs
 * clamscan, clamdscan or ClamUI's scan, a cron line that does); crontab:
 * the user's own crontab, where ClamTk keeps its schedule, read (1), not
 * there (0) or not readable (2: its folder is root's). own: the program's
 * own scan (av-scan.h), 0 none, 1 on, 2 there but not wanted by
 * timers.target, 3 a file of that name not the program's, and not counted
 * in scans; last: its last scan, 0 none, 1 finished with infected files
 * found, 2 not finished; last-days since its log last changed; own-method
 * how it scans; daemon: ClamAV's service (clamav-daemon) not installed,
 * installed but not started with the computer, or started with it (its
 * service or its socket wanted by a target). */
#pragma once

#include <stddef.h>

#include "av-scan.h"

typedef struct {
    int installed, signatures;
    unsigned age_days;
    char updater[8];
    int onaccess;
    unsigned scans;
    int crontab, clamtk, clamui;
    int own;
    char own_profile[8];
    int last;
    unsigned last_days, infected;
    char own_method[12];
    int daemon;
    /* Scheduled scans whose program is no longer installed (John,
     * 2026-11-30): left behind, they never run; not counted in scans. */
    unsigned broken;
} gaudit_av_clamav;

typedef struct {
    const char *root;  /* "" on a real system: put before /usr, /etc, /var */
    const char *home;
    const char *user;  /* the account's name, for its crontab */
    long long now;     /* seconds since 1970 */
    /* Developer builds only (John, 2026-11-23): capability ids taken as not
     * installed, comma-separated ("clamtk,clamui"), to see the program's
     * own scan set up as if no other program could. NULL otherwise. */
    const char *pretend;
} gaudit_av_where;

/* How many lines of a crontab's text scan (clamscan, clamdscan, ClamTk,
 * ClamUI) with a program still installed, comments left out; those whose
 * programs are all gone are added to *broken (may be NULL). After
 * gaudit_av_find, which says where the programs are looked for. */
unsigned gaudit_av_cron_scans(const char *text, unsigned *broken);

int gaudit_av_find(const gaudit_av_where *w, gaudit_av_clamav *out);

int gaudit_av_format_clamav(const gaudit_av_clamav *c, char *buf, size_t len);
int gaudit_av_parse_clamav(const char *line, gaudit_av_clamav *out);
int gaudit_av_format_found(const gaudit_av_found *f, char *buf, size_t len);
int gaudit_av_parse_found(const char *line, gaudit_av_found *out);
int gaudit_av_format_end(unsigned programs, char *buf, size_t len);
int gaudit_av_parse_end(const char *line, unsigned *programs);
