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
 *   (av-disk (uuid "...") (name "..."|"") (days D) (how H) (found N) (unfinished 0|1))
 * days since the last full scan, -1 for none; the name "" when the notes
 * keep none; how the last scan was started: 1 by hand (Scan Now on the
 * page), 2 when plugged in (the question), 0 not known (scanned before
 * this was noted). */
#define GAUDIT_AV_DISKS_MAX 16

typedef struct {
    char uuid[40];
    char name[128];
    long long days;
    int how;
    unsigned found;
    int unfinished;
} gaudit_av_disk;

unsigned gaudit_av_disk_notes(const char *home, long long now, gaudit_av_disk *out, unsigned max);
int gaudit_av_format_disk(const gaudit_av_disk *d, char *buf, size_t len);
int gaudit_av_parse_disk(const char *line, gaudit_av_disk *out);

/* --- The exceptions: disks never asked about (John, 2026-12-01) -------------
 *
 * ~/.config/gaudit/disk-scan-exceptions, a line per disk: its filesystem
 * UUID, then, after a space, its volume name when known ('#' a comment);
 * read by gaudit-disks, which takes the first word only. Edited on
 * Antivirus' page only, never from the notification. */
#define GAUDIT_AV_EXCEPT_MAX 32

typedef struct {
    char uuid[40];
    char label[128];   /* "" when not known */
} gaudit_av_except_entry;

int gaudit_av_uuid_ok(const char *s);
/* A volume name the file and the line can carry: printable, no quote or
 * backslash, below 128 bytes; "" is fine. */
int gaudit_av_label_ok(const char *s);
/* The disks listed, at most max; their number. */
unsigned gaudit_av_exceptions(const char *home, gaudit_av_except_entry *out, unsigned max);
/* Adds (add, with its label, which may be "") or takes out one; the file
 * written beside and renamed, never through a link. 0 changed, 1 nothing
 * to change, -1 failed. */
int gaudit_av_except(const char *home, const char *uuid, const char *label, int add);
/* What the scan notes keep for a disk: its name (into name, "" when none)
 * and when it was last scanned in full (0 never). 0, or -1 no note. */
int gaudit_av_disk_note(const char *home, const char *uuid, char *name, size_t len, long long *scanned, int *how);

/* (av-except (uuid "...") (name "..."|"") (scanned N) (how H)): a disk on
 * the list, its volume name, when last scanned in full (0 never), and how
 * that scan was started (as (av-disk ...)'s how). */
int gaudit_av_format_except(const char *uuid, const char *name, long long scanned, int how, char *buf, size_t len);
int gaudit_av_parse_except(const char *line, char uuid[40], char name[128], long long *scanned, int *how);

/* --- A disk without a volume name is named by its size (John, 2026-12-01) ---
 *
 * The size of the device itself, as sold, not of its filesystem (a 124 GB
 * stick's filesystem shows 123 GB): /sys/class/block/<name>/size in 512-byte
 * sectors, for a partition its disk's. */
/* name: a block device's name (sdc, sdc1). Bytes, or -1. */
long long gaudit_av_device_size(const char *name);
/* "124 GB": decimal units, the largest that gives at least 10, rounded to
 * a whole number, so the same in every language. 0, or -1. */
int gaudit_av_size_name(long long bytes, char *out, size_t len);

/* A disk on the list gets the volume name it has now, read when it is
 * mounted (John, 2026-12-01); one not on the list is never added. 0
 * changed, 1 not on the list or the same name, -1 failed. */
int gaudit_av_except_rename(const char *home, const char *uuid, const char *label);
