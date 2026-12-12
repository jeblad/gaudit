/* SPDX-License-Identifier: GPL-3.0-only */
/* A secondary copy on external disks, in rotation (see
 * AGENTS.md). The primary backup is the nightly one to an internal disk;
 * this writes an extra copy to one of a few external disks or USB sticks,
 * each period belonging to one of them in turn. This part is plain C, no
 * GLib: the setup file, which disk owns a period, and the name of a disk's
 * device unit. Writing the copy and the companion program come later.
 *
 * The setup file, ~/.config/gaudit/extstore.conf, is the program's own
 * strict text format, one item per line, in this order:
 *
 *   gaudit-extstore 1
 *   period day|week
 *   keep N                 copies kept on each disk, 0 as many as fit
 *   recipient age1...      the age public key the copies are encrypted to
 *   repo /absolute/path    the Borg repository the copy is exported from
 *   secret TOKEN           its passphrase in the keyring: secret-tool lookup
 *                          gaudit-borg TOKEN (32 hex digits), never the passphrase
 *   include /absolute/path zero or more: only these, else the whole archive
 *   exclude /absolute/path zero or more: left out of what is copied
 *   disk UUID NAME         one or more, in the order of the rotation
 *
 * Nothing else is accepted: not a comment, not a blank line, not a key
 * twice, not a line out of order. It lies in the user's own area, so
 * anything on the account can change it; the worst that does is send the
 * copy to another disk of the user's, or to another key, which the page
 * shows. */
#pragma once

#include <stddef.h>
#include <stdio.h>
#include <time.h>

#define GAUDIT_XS_DISKS_MAX 8
#define GAUDIT_XS_FOLDERS_MAX 16    /* each of include and exclude */
#define GAUDIT_XS_UUID_MAX 36       /* a filesystem UUID, as udev gives it */
#define GAUDIT_XS_NAME_MAX 11       /* a FAT or exFAT label */
#define GAUDIT_XS_PATH_MAX 1024
#define GAUDIT_XS_RECIPIENT_LEN 62  /* "age1" and 58 bech32 characters */
#define GAUDIT_XS_KEEP_MAX 1000
#define GAUDIT_XS_SECRET_LEN 32     /* the keyring token, hex */

typedef enum {
    GAUDIT_XS_DAY,
    GAUDIT_XS_WEEK,
} gaudit_xs_period_kind;

typedef struct {
    char uuid[GAUDIT_XS_UUID_MAX + 1];
    char name[GAUDIT_XS_NAME_MAX + 1];
} gaudit_xs_disk;

typedef struct {
    gaudit_xs_period_kind period;
    unsigned keep;
    char recipient[GAUDIT_XS_RECIPIENT_LEN + 1];
    char repo[GAUDIT_XS_PATH_MAX];
    char secret[GAUDIT_XS_SECRET_LEN + 1];
    size_t n_includes;
    char includes[GAUDIT_XS_FOLDERS_MAX][GAUDIT_XS_PATH_MAX];
    size_t n_excludes;
    char excludes[GAUDIT_XS_FOLDERS_MAX][GAUDIT_XS_PATH_MAX];
    size_t n_disks;
    gaudit_xs_disk disks[GAUDIT_XS_DISKS_MAX];
} gaudit_xs_config;

/* Each part checked on its own. */
int gaudit_xs_uuid_ok(const char *s);
int gaudit_xs_name_ok(const char *s);
int gaudit_xs_recipient_ok(const char *s);
int gaudit_xs_path_ok(const char *s);
int gaudit_xs_secret_ok(const char *s);

/* Read the setup file's text (len bytes, need not end in a NUL). Returns 0
 * and fills cfg, or -1 with the 1-based line that was refused in *bad_line
 * (0 when the text as a whole was: too long, not ended, no disk). */
int gaudit_xs_parse(const char *text, size_t len, gaudit_xs_config *cfg, unsigned *bad_line);

/* Write cfg in the same format. Returns the length, or -1 when it does not
 * fit or cfg would not be read back (it is checked as parse checks it). */
int gaudit_xs_format(const gaudit_xs_config *cfg, char *buf, size_t size);

/* The local calendar date of t as days since 1970-01-01, so a day begins
 * at local midnight. */
long gaudit_xs_local_day(time_t t);

/* The number of the period a local day falls in, counted from the epoch,
 * never from week numbers (a year with week 53 would give one disk two
 * periods in a row). Weeks begin on Monday: 1970-01-05 is day 4. */
long gaudit_xs_period_of(gaudit_xs_period_kind kind, long day);

/* Which disk (0-based) owns a period: each in turn. */
size_t gaudit_xs_owner(const gaudit_xs_config *cfg, long period);

/* The disk with this UUID, or -1. */
int gaudit_xs_find(const gaudit_xs_config *cfg, const char *uuid);

/* The device unit systemd makes for /dev/disk/by-uuid/<uuid>, escaped as
 * systemd-escape --path does ("9F32-795D" gives
 * "dev-disk-by\x2duuid-9F32\x2d795D.device"). Returns its length, or -1. */
int gaudit_xs_device_unit(const char *uuid, char *buf, size_t size);

/* The user unit that starts the companion when a registered disk is put
 * in, named gaudit-extstore-<uuid>.service and kept in
 * ~/.config/systemd/user: bound to the disk's device unit, so it starts
 * each time the disk appears, never by its mount point, which follows the
 * label. exe is the companion's absolute path, plain (no space, quote,
 * '%', '$' or backslash, which a unit file would read otherwise). The same
 * text is shown on the page and written. Returns its length, or -1. */
int gaudit_xs_unit_name(const char *uuid, char *buf, size_t size);
int gaudit_xs_unit_text(const char *uuid, const char *exe, char *buf, size_t size);

/* Where the setup file lies under a home folder; -1 when it does not fit. */
int gaudit_xs_config_path(const char *home, char *buf, size_t size);

/* An age private key as age-keygen writes it: "AGE-SECRET-KEY-1" and 58
 * upper-case bech32 characters. */
#define GAUDIT_XS_SECRET_KEY_LEN 74
int gaudit_xs_secret_key_ok(const char *s);

/* Reads age-keygen's output ("# created: …", "# public key: age1…",
 * "AGE-SECRET-KEY-1…"), each line strictly. 0 and both keys, or -1. */
int gaudit_xs_keygen_parse(const char *text, char recipient[GAUDIT_XS_RECIPIENT_LEN + 1],
                           char secret[GAUDIT_XS_SECRET_KEY_LEN + 1]);

/* Minutes left of a copy: done of total bytes are written, the last run
 * bytes in seconds. Rounded up to five minutes, from an hour to ten, since
 * the speed varies; 0 for less than five, -1 when it cannot be said. */
int gaudit_xs_minutes_left(unsigned long long done, unsigned long long total, unsigned long long run,
                           long long seconds);

/* --- What the report knows of the copies ----------------------------------
 *
 * The disks are seldom in, so after each copy the companion notes, per
 * disk, when it was written and when the backup it came from was made:
 * ~/.local/state/gaudit/extstore/<uuid>, "gaudit-extstore-state 1",
 * "made N", "written N" (seconds since 1970). The Backup collection reads
 * the setup and these notes, and sends
 *   (bk-xs (configured 0|1) (period "week"|"day") (disks N))
 *   (bk-xs-disk (uuid "…") (volume "…") (name "…"|"") (written N) (made N) (days D) (kept 0|1))
 *       one per disk, in the order of the rotation. uuid is what the disk is
 *       known by; volume its volume name as the setup has it; name the
 *       user's own for it, kept in ~/.config/gaudit/disk-names with the
 *       names Antivirus' disks have (one name for a disk in both), "" for
 *       none. 0 written: no copy noted yet; days since it was written, -1
 *       for none. kept: the disk is kept from the account (the polkit and
 *       udev rules of xs-set.h, and the writer's socket, are there for it):
 *       read from the udev rule, which every account can read, to be said;
 *       what keeps the copies safe is the writer, never this
 *   (bk-xs-folder (kind "include"|"exclude") (here 0|1) (path "/…"))
 *       after the disks, one per folder the copies take only, or leave out;
 *       here: it is a folder on this computer now. The copies take the path
 *       as it is in the backup, so one that is not here may still be in an
 *       older backup, or be a typing error */
int gaudit_xs_state_write(const char *home, const char *uuid, long long made, long long written);
int gaudit_xs_state_read(const char *home, const char *uuid, long long *made, long long *written);

typedef struct {
    int configured;
    gaudit_xs_period_kind period;
    unsigned disks;
} gaudit_xs_summary;

typedef struct {
    char uuid[GAUDIT_XS_UUID_MAX + 1];
    char volume[GAUDIT_XS_NAME_MAX + 1];
    char name[128];
    long long written, made, days;
    int kept;
} gaudit_xs_disk_line;

int gaudit_xs_format_summary(const gaudit_xs_summary *s, char *buf, size_t size);
int gaudit_xs_parse_summary(const char *line, gaudit_xs_summary *out);
int gaudit_xs_format_disk_line(const gaudit_xs_disk_line *d, char *buf, size_t size);
int gaudit_xs_parse_disk_line(const char *line, gaudit_xs_disk_line *out);

/* exclude: 0 a folder the copies take only, 1 one they leave out. here: 1
 * it is a folder now, 0 not. */
int gaudit_xs_format_folder_line(int exclude, int here, const char *path, char *buf, size_t size);
int gaudit_xs_parse_folder_line(const char *line, int *exclude, int *here, char *path, size_t size);

/* Whether the disk is kept from the account: the writer's socket unit is
 * there, and the udev rule names the disk. root: "" for the system, or a
 * test tree. */
int gaudit_xs_kept(const char *root, const char *uuid);

/* The lines for the Backup collection, from the setup and the notes under
 * home, written to out. root as for gaudit_xs_kept. 0, or -1. */
int gaudit_xs_collect(const char *home, const char *root, long long now, FILE *out);
