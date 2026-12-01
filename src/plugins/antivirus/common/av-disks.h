/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in (John, 2026-12-01; see AGENTS.md, "Scanning a
 * disk that is put in"): off until the user switches it on, on Antivirus'
 * page. Switched on, a user path unit watches the folders disks are
 * mounted under and starts gaudit-disks, which asks whether to scan a
 * removable disk not scanned within the time limit. The limit is in the
 * service's own text, as the program's own scan keeps its profile, so the
 * units say all there is: on or off, and the limit. Plain C, no GLib. */
#pragma once

#include <stddef.h>

#define GAUDIT_AV_DISKS_NAME    "gaudit-disks-scan"
#define GAUDIT_AV_DISKS_PATH    GAUDIT_AV_DISKS_NAME ".path"
#define GAUDIT_AV_DISKS_SERVICE GAUDIT_AV_DISKS_NAME ".service"

/* The time limit after which a disk is offered a scan again: 1, 4 and 8
 * hours, 1 and 4 days, a week. */
typedef enum {
    GAUDIT_AV_AGAIN_1H,
    GAUDIT_AV_AGAIN_4H,
    GAUDIT_AV_AGAIN_8H,
    GAUDIT_AV_AGAIN_1D,
    GAUDIT_AV_AGAIN_4D,
    GAUDIT_AV_AGAIN_1W,
    GAUDIT_AV_AGAIN_N,
} gaudit_av_again;

const char *gaudit_av_again_id(int again);
int gaudit_av_again_from_id(const char *id);
long long gaudit_av_again_seconds(int again);

/* The two units' text, for gaudit-disks at exe (absolute and plain). 0, or -1. */
int gaudit_av_disks_path_text(char *buf, size_t len);
int gaudit_av_disks_service_text(const char *exe, int again, char *buf, size_t len);

/* What the user's unit folder holds: 0 none, 1 the program's and switched
 * on (default.target wants the path unit), 2 the program's and not, 3 a
 * file of that name not the program's; *again the limit when 1 or 2. */
int gaudit_av_disks_find(const char *dir, const char *exe, int *again);

/* Writes both units under home/.config/systemd/user (again >= 0), or
 * removes them (again < 0), only files that are the program's own, never
 * through a link. result: "written", "unchanged", "removed", "not-there",
 * "foreign" or "error". 0, or 1. */
int gaudit_av_disks_files(const char *home, const char *exe, int again, char *result, size_t len);

/* (av-disks (state N) (again "1d"|"")) */
int gaudit_av_format_disks(int state, int again, char *buf, size_t len);
int gaudit_av_parse_disks(const char *line, int *state, int *again);

/* --- What the disks' scans found (John, 2026-12-01) -------------------------
 *
 * From the notes gaudit-disks keeps under home/.local/state/gaudit/disk-scan/:
 * per disk, when it was last scanned in full, what was found, and whether a
 * scan is not finished. Sent as
 *   (av-disk (name "...") (days D) (found N) (unfinished 0|1))
 * days since the last full scan, -1 for none. */
#define GAUDIT_AV_DISKS_MAX 16

typedef struct {
    char name[128];
    long long days;
    unsigned found;
    int unfinished;
} gaudit_av_disk;

unsigned gaudit_av_disk_notes(const char *home, long long now, gaudit_av_disk *out, unsigned max);
int gaudit_av_format_disk(const gaudit_av_disk *d, char *buf, size_t len);
int gaudit_av_parse_disk(const char *line, gaudit_av_disk *out);

/* --- The exceptions: disks never asked about (John, 2026-12-01) -------------
 *
 * ~/.config/gaudit/disk-scan-exceptions, a filesystem UUID a line ('#' a
 * comment), read by gaudit-disks; edited on Antivirus' page only, never from
 * the notification. */
#define GAUDIT_AV_EXCEPT_MAX 32

int gaudit_av_uuid_ok(const char *s);
/* The UUIDs listed, at most max; their number. */
unsigned gaudit_av_exceptions(const char *home, char uuids[][40], unsigned max);
/* Adds (add) or takes out one; the file written beside and renamed, never
 * through a link. 0 changed, 1 nothing to change, -1 failed. */
int gaudit_av_except(const char *home, const char *uuid, int add);
/* The name the scan notes keep for a disk, into out; 0, or -1 none. */
int gaudit_av_disk_name(const char *home, const char *uuid, char *out, size_t len);

/* (av-except (uuid "...") (name "..."|"")): a disk on the list, with the
 * name its scan notes keep, "" when none. */
int gaudit_av_format_except(const char *uuid, const char *name, char *buf, size_t len);
int gaudit_av_parse_except(const char *line, char uuid[40], char name[128]);
