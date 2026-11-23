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
 *              (onaccess 0|1) (scans N) (crontab 0|1|2) (clamtk 0|1) (clamui 0|1))
 *   (av-end (programs N))                                              last
 *
 * age-days: since the daily signatures last changed; scans: scheduled
 * scans found (a timer of the system's or the user's whose service runs
 * clamscan, clamdscan or ClamUI's scan, a cron line that does); crontab:
 * the user's own crontab, where ClamTk keeps its schedule, read (1), not
 * there (0) or not readable (2: its folder is root's). */
#pragma once

#include <stddef.h>

typedef struct {
    int installed, signatures;
    unsigned age_days;
    char updater[8];
    int onaccess;
    unsigned scans;
    int crontab, clamtk, clamui;
} gaudit_av_clamav;

typedef struct {
    const char *root;  /* "" on a real system: put before /usr, /etc, /var */
    const char *home;
    const char *user;  /* the account's name, for its crontab */
    long long now;     /* seconds since 1970 */
} gaudit_av_where;

int gaudit_av_find(const gaudit_av_where *w, gaudit_av_clamav *out);

int gaudit_av_format_clamav(const gaudit_av_clamav *c, char *buf, size_t len);
int gaudit_av_parse_clamav(const char *line, gaudit_av_clamav *out);
int gaudit_av_format_end(unsigned programs, char *buf, size_t len);
int gaudit_av_parse_end(const char *line, unsigned *programs);
