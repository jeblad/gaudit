/* SPDX-License-Identifier: GPL-3.0-only */
/* A minimum scan of the program's own (John, 2026-11-23): ClamTk is no
 * longer kept up and ClamUI is being left by its developer, so the
 * program can set up the one scan that matters, not a front end for
 * ClamAV: the user's home folder, with clamscan, by a systemd timer of the
 * user's, on one of a few profiles, never a free setting. The same text is
 * shown on the page, written by the orchestrator as the user, and
 * recognized again in the collection, so the three cannot drift apart.
 * Plain C, no GLib.
 *
 * Checked in an Ubuntu 26.04 container (clamav 1.5.4, 2026-11-23):
 * StandardOutput=truncate: keeps only the last scan, which with
 * --infected is the files found and the summary ("Infected files: N");
 * clamscan exits 1 when it finds something, so SuccessExitStatus=1; the
 * output file is opened before StateDirectory= makes its folder, so the
 * program makes ~/.local/state/gaudit itself when it writes the unit.
 *
 * The method (John, 2026-11-23), chosen on the page: clamscan, which loads
 * every signature at each scan (about 1 GB, measured with real signatures)
 * and leaves nothing running between scans, the default; or clamdscan,
 * which asks ClamAV's service (clamav-daemon, holding the same 1 GB all the
 * time) to scan, with --fdpass since the service runs as its own account,
 * and without --multiscan, which would have it use many threads at once.
 * clamdscan writes the same summary (checked in the same container). */
#pragma once

#include <stddef.h>

typedef enum {
    GAUDIT_AV_SCAN_DAILY,
    GAUDIT_AV_SCAN_2DAYS,
    GAUDIT_AV_SCAN_WEEKLY,
    GAUDIT_AV_SCAN_2WEEKS,
    GAUDIT_AV_SCAN_N,
} gaudit_av_scan_profile;

typedef enum {
    GAUDIT_AV_METHOD_CLAMSCAN,
    GAUDIT_AV_METHOD_CLAMD,
    GAUDIT_AV_METHOD_N,
} gaudit_av_scan_method;

/* "clamscan", "clamd"; NULL out of range. */
const char *gaudit_av_method_id(int method);
/* The method named id, or -1. */
int gaudit_av_method_from_id(const char *id);

#define GAUDIT_AV_SCAN_NAME    "gaudit-clamav-scan"
#define GAUDIT_AV_SCAN_SERVICE GAUDIT_AV_SCAN_NAME ".service"
#define GAUDIT_AV_SCAN_TIMER   GAUDIT_AV_SCAN_NAME ".timer"
/* Where the last scan's result is, under the home folder. */
#define GAUDIT_AV_SCAN_LOG_DIR ".local/state/gaudit"
#define GAUDIT_AV_SCAN_LOG     GAUDIT_AV_SCAN_LOG_DIR "/clamav-scan.log"

/* "daily", "2days", "weekly", "2weeks"; NULL out of range. */
const char *gaudit_av_scan_id(int profile);
/* The profile named id, or -1. */
int gaudit_av_scan_from_id(const char *id);
/* Days between scans, roughly, for the rule's "overdue". */
unsigned gaudit_av_scan_days(int profile);

/* The service for method; NULL out of range. */
const char *gaudit_av_scan_service_text(int method);
/* The timer for profile into buf; 0, or -1. */
int gaudit_av_scan_timer_text(int profile, char *buf, size_t len);
/* Which profile text is the timer of, or -1 when it is none of the program's. */
int gaudit_av_scan_timer_profile(const char *text);

/* The program's timer in the user's unit folder dir: 0 none, 1 the
 * program's and wanted by timers.target, 2 the program's and not, 3 a file
 * of that name that is not the program's; the profile's id into profile,
 * the method's into method ("" for 0 and 3). */
int gaudit_av_scan_own(const char *dir, char *profile, size_t len, char *method, size_t mlen);

/* The last scan, from the log: 0 none, 1 finished (*infected the count),
 * 2 not finished (under way, or stopped); *age_days since it last changed. */
int gaudit_av_scan_last(const char *home, long long now, unsigned *age_days, unsigned *infected);

/* A file the last scan found, from its line "<path>: <signature> FOUND":
 * the path in the home folder as "~/...", the signature's name as ClamAV
 * gives it. */
#define GAUDIT_AV_FOUND_MAX 50
typedef struct {
    char path[256];
    char signature[64];
} gaudit_av_found;

/* The files the last scan found, at most max into out, in the log's order;
 * a line whose path is not in the home folder, is too long or has control
 * bytes, or whose signature is not a plain name, is left out (the summary
 * still counts it). Their number. */
unsigned gaudit_av_scan_found(const char *home, gaudit_av_found *out, unsigned max);
/* A signature's name as ClamAV writes them: letters, digits and . _ - + :,
 * at most 63 bytes. */
int gaudit_av_plain_signature(const char *s);

/* Writes or removes the timer and its service under home/.config/systemd/user
 * (profile -1: off), and makes the log's folder: only files that are the
 * program's text, a new file or replaced, never through a link, never
 * another file of that name. The result into result: written, unchanged,
 * removed, not-there, foreign or error. systemctl is not run here. */
int gaudit_av_scan_user_files(const char *home, int method, int profile, char *result, size_t len);
