/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in (see AGENTS.md, "Scanning a
 * disk that is put in"): off until the user switches it on, on Antivirus'
 * page. Switched on, a user path unit watches the folders disks are
 * mounted under and starts gaudit-disk-scan, which asks whether to scan a
 * removable disk not scanned within its time limit. The limit in the
 * service's own text is for a disk without one of its own, which is chosen
 * in the report; switched on, it is a day. Plain C, no GLib. */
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

/* The two units' text, for gaudit-disk-scan at exe (absolute and plain). 0, or -1. */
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

/* (av-disks (state N) (again "1d"|"") (undo 0|1)): undo, that it was
 * switched off with the list of disks set aside. */
int gaudit_av_format_disks(int state, int again, int undo, char *buf, size_t len);
int gaudit_av_parse_disks(const char *line, int *state, int *again, int *undo);

/* --- The disks the program knows -------------------------
 *
 * Those scanned, from the notes gaudit-disk-scan keeps under
 * home/.local/state/gaudit/disk-scan/ (when last scanned in full, what was
 * found, whether a scan is not finished); those never asked about; and
 * those the user has named or added. One line each:
 *   (av-disk (uuid "...") (name "..."|"") (volume "..."|"") (sized 0|1) (never 0|1)
 *            (again "1d") (here 0|1) (days D) (how H) (found N) (unfinished 0|1))
 * name: what the user calls it. volume: its volume name, or (sized 1) its
 * size, "124 GB", when it has none; "" not known. never: never asked about.
 * again: how long after a scan it is asked about again, its own or the one
 * for disks without.
 * here: mounted now.
 * days since the last full scan, -1 for none; how that was started: 1 by
 * hand (Scan Now), 2 when plugged in (the question), 0 not known. */
#define GAUDIT_AV_DISKS_MAX 32

typedef struct {
    char uuid[40];
    char name[128];
    char volume[128];
    int never;
    int again;       /* gaudit_av_again; -1 none of its own */
    int here;
    long long days;
    int how;
    unsigned found;
    int unfinished;
} gaudit_av_disk;

/* Those scanned only, their volume names as the notes have them. */
unsigned gaudit_av_disk_notes(const char *home, long long now, gaudit_av_disk *out, unsigned max);
/* All of them, each once, by volume name and then UUID, so a disk stays in
 * its place when the user names it. */
unsigned gaudit_av_disk_list(const char *home, long long now, gaudit_av_disk *out, unsigned max);
int gaudit_av_format_disk(const gaudit_av_disk *d, char *buf, size_t len);
int gaudit_av_parse_disk(const char *line, gaudit_av_disk *out);

/* ~/.config/gaudit/disk-names, a line per disk: its UUID, its volume name
 * when last seen, the user's name for it, and its time limit, a tab
 * between; all but the first may be empty. */
typedef struct {
    char uuid[40];
    char volume[128];
    char name[128];
    int again;         /* gaudit_av_again; -1 none of its own */
} gaudit_av_known;

unsigned gaudit_av_known_disks(const char *home, gaudit_av_known *out, unsigned max);
/* Changes one: volume or name NULL leaves that one as it is. One not there
 * is added only with add, with what the other lists have for its volume
 * name. 0 changed, 1 nothing to change, -1 failed. */
int gaudit_av_known_set(const char *home, const char *uuid, const char *volume, const char *name, int add);
/* Never asked about (again -1), or asked about again that long after a
 * scan; the disk stays known. 0, 1 or -1 as above. */
int gaudit_av_disk_again(const char *home, const char *uuid, int again);
/* A disk's own time limit, or otherwise when it has none. */
int gaudit_av_again_for(const char *home, const char *uuid, int otherwise);
/* Everything kept about a disk goes: its names, that it is never asked
 * about, and its scans with what they found. Nothing on the disk is
 * touched. 0, 1 or -1 as above. */
int gaudit_av_disk_forget(const char *home, const char *uuid);

/* --- The list set aside when it is switched off -----------
 *
 * The names, the disks never asked about and the notes are moved beside
 * themselves ("….undo"), with the limit that was set, so undoing it gives
 * back all of it. They stay until they are given back or dropped, or it is
 * switched off again. */
/* 0, or -1 with the list where it was. */
int gaudit_av_list_set_aside(const char *home, int again);
/* The limit set aside, or -1 when nothing is. */
int gaudit_av_list_aside(const char *home);
/* Given back (a scan noted since stays the newer), or dropped. 0, or -1. */
int gaudit_av_list_restore(const char *home);
void gaudit_av_list_drop(const char *home);

/* --- The exceptions: disks never asked about -------------
 *
 * ~/.config/gaudit/disk-scan-exceptions, a line per disk: its filesystem
 * UUID, then, after a space, its volume name when known ('#' a comment);
 * read by gaudit-disk-scan, which takes the first word only. Edited in the
 * report only, never from the notification. */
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
/* --- A disk without a volume name is named by its size ---
 *
 * The size of the device itself, as sold, not of its filesystem (a 124 GB
 * stick's filesystem shows 123 GB): /sys/class/block/<name>/size in 512-byte
 * sectors, for a partition its disk's. */
/* name: a block device's name (sdc, sdc1). Bytes, or -1. */
long long gaudit_av_device_size(const char *name);
/* "124 GB": decimal units, the largest that gives at least 10, rounded to
 * a whole number, so the same in every language. 0, or -1. */
int gaudit_av_size_name(long long bytes, char *out, size_t len);
/* Whether a name is one gaudit_av_size_name gives. */
int gaudit_av_is_size(const char *name);

/* What has been written to a mounted disk's partition since it was plugged
 * in, in sectors, as the kernel counts it (/sys/class/block/<name>/stat),
 * and the writes it has under way (inflight). 0, or -1 when the disk is not
 * there. */
int gaudit_av_written(const char *uuid, unsigned long long *sectors, unsigned *under_way);
/* The same from the two files' text. 0, or -1. */
int gaudit_av_parse_written(const char *stat, const char *inflight, unsigned long long *sectors,
                            unsigned *under_way);

/* A disk on the list gets the volume name it has now, read when it is
 * mounted; one not on the list is never added. 0
 * changed, 1 not on the list or the same name, -1 failed. */
int gaudit_av_except_rename(const char *home, const char *uuid, const char *label);
