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
 *   disk UUID NAME         zero or more, in the order of the rotation
 *   cloud N PROFILE /path  at most one: copies in a cloud folder (AGENTS.md,
 *                          "Copies in a cloud folder"), N positions in its
 *                          pool (1 to 4), written week|fortnight|month; the
 *                          path last, since it may hold spaces
 *   cloud N PROFILE root [SERVICE] /path
 *                          the same, kept by root ("Kept by root"): the path
 *                          the container's folder, as on root's list; the
 *                          copies go to gaudit-xs-writer's target 0, and
 *                          root's list says how many it keeps
 *   slot ID -|x [NAME]     after it, none or exactly N: the pool's positions
 *                          in order, ID 1 to 99, each once, never reused
 *                          while it is there; x marked for removal (it goes
 *                          with its copy when the next copy is written); the
 *                          name the user gave it, none for the default. With
 *                          no slot line, positions 1 to N, unnamed
 *
 * A target is in use when it has a place: at least one disk, or the cloud
 * folder; one of them must be there.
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
#define GAUDIT_XS_CLOUD_KEEP_MAX 4
#define GAUDIT_XS_SLOT_ID_MAX 99
#define GAUDIT_XS_SLOT_NAME_MAX 64   /* bytes */

typedef enum {
    GAUDIT_XS_DAY,
    GAUDIT_XS_WEEK,
} gaudit_xs_period_kind;

typedef struct {
    char uuid[GAUDIT_XS_UUID_MAX + 1];
    char name[GAUDIT_XS_NAME_MAX + 1];
} gaudit_xs_disk;

/* How often a copy is written to the cloud folder: fixed profiles. */
typedef enum {
    GAUDIT_XS_CLOUD_WEEK,
    GAUDIT_XS_CLOUD_FORTNIGHT,
    GAUDIT_XS_CLOUD_MONTH,
} gaudit_xs_cloud_profile;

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
    char cloud[GAUDIT_XS_PATH_MAX];   /* the cloud folder, "" when none is chosen */
    int cloud_root;                   /* kept by root: cloud is the container's folder */
    char cloud_service[16];           /* kept by root: the service, as Cloud Services names it ("jottacloud"); "" not known */
    unsigned cloud_keep;              /* copies kept there, 1 to GAUDIT_XS_CLOUD_KEEP_MAX */
    gaudit_xs_cloud_profile cloud_profile;
    /* The pool's positions, cloud_keep of them once parsed; 0 to format
     * means positions 1 to cloud_keep, unnamed. */
    size_t n_slots;
    struct {
        unsigned id;
        int marked;
        char name[GAUDIT_XS_SLOT_NAME_MAX + 1];
    } slots[GAUDIT_XS_CLOUD_KEEP_MAX];
} gaudit_xs_config;

/* A position's name as the user may give it: at most 64 bytes of valid
 * UTF-8, no control or invisible characters, no " or \, no space at either
 * end. "" is the default. */
int gaudit_xs_slot_name_ok(const char *s);
/* Positions not marked for removal: how many copies the writer keeps. */
unsigned gaudit_xs_cloud_kept(const gaudit_xs_config *cfg);

/* What the setup chose to copy, as a fingerprint (64 hex digits): a copy is
 * the same as another only when its archive and its folders are. The
 * writer refuses to write the same copy twice. */
void gaudit_xs_selection(const gaudit_xs_config *cfg, char out[65]);
/* The same folders, written once more into the cloud folder's position id
 * when the user asks to fill the pool: a fingerprint of its own, so the
 * writer takes it as another copy and keeps it in a folder of its own. */
void gaudit_xs_selection_fill(const char base[65], unsigned id, char out[65]);
/* Whether sel is base, or base written once more into some position. */
int gaudit_xs_selection_is(const char *sel, const char base[65]);

/* Each part checked on its own. */
int gaudit_xs_uuid_ok(const char *s);
int gaudit_xs_name_ok(const char *s);
int gaudit_xs_recipient_ok(const char *s);
int gaudit_xs_path_ok(const char *s);

/* Whether the Borg repository at repo is in use now: Borg 1.x keeps
 * lock.exclusive (a folder) and lock.roster beside its other files while a
 * program has it open, and takes both away when it lets go. 1 in use, 0
 * not, -1 not a folder that can be looked in. A lock left by a program
 * that died stays until Borg itself breaks it. */
int gaudit_xs_repo_in_use(const char *repo);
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

/* The cloud folder's user units, gaudit-xs-cloud.timer and .service in
 * ~/.config/systemd/user, there while a cloud folder is chosen. The timer
 * runs each day, at a random time within the hour and after the computer
 * was off; the service only on mains power, and "gaudit-copies cloud" then
 * writes a copy only when one is due by the profile in the setup file
 * (gaudit_xs_cloud_due), or goes on with one left unfinished. So the text
 * is the same for every profile, and a skipped day on battery is made up
 * the next. Each returns its length, or -1. */
#define GAUDIT_XS_CLOUD_UNIT "gaudit-xs-cloud"
#define GAUDIT_XS_CLOUD_MARK "# Written by gAudit: copies to a cloud folder, on a schedule."
#define GAUDIT_XS_CLOUD_STATE "0"   /* the state notes' key for the cloud folder (gaudit_xs_state_write) */
int gaudit_xs_cloud_service_text(const char *exe, char *buf, size_t size);
int gaudit_xs_cloud_timer_text(char *buf, size_t size);

/* Days between copies for the profile: 7, 14 or 30; 0 out of range. */
unsigned gaudit_xs_cloud_days(gaudit_xs_cloud_profile profile);

/* Whether a copy is due at now, the last written at written (0: never).
 * Half a day early counts, so the timer's random time never puts it off a
 * whole day. */
int gaudit_xs_cloud_due(gaudit_xs_cloud_profile profile, long long written, long long now);

/* About how large a copy of the newest archive is: its compressed size
 * from "borg info --json --last 1", the first "compressed_size" after
 * "archives". The copy is that archive as tar, compressed again with
 * zstd, so it is said as "about". -1 when not found. */
long long gaudit_xs_info_size(const char *json);
/* The first number under key after "archives" (original_size,
 * compressed_size), or -1; the newest archive's name, only when it is a
 * name the writer takes (letters, digits, ._:+-), 0 or -1. */
long long gaudit_xs_info_number(const char *json, const char *key);
int gaudit_xs_info_name(const char *json, char *buf, size_t size);

/* Where the setup file lies under a home folder; -1 when it does not fit. */
int gaudit_xs_config_path(const char *home, char *buf, size_t size);
/* Writes the setup file anew, as the user, never through a link: a file
 * beside it first, then put in its place. 0 or -1. */
int gaudit_xs_config_write(const char *home, const gaudit_xs_config *cfg);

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
 *       older backup, or be a typing error
 *   (bk-xs-cloud (keep N) (every "week"|"fortnight"|"month") (here 0|1) (written N) (made N) (days D)
 *                (read 0|1|2) (copies N) (last-bytes N) (bytes N) (unfinished 0|1) (changes 0|1)
 *                (service "…") (path "/…"))
 *       last, while a cloud folder is chosen. here: the folder is there now.
 *       written, made, days as for a disk, from the note under the key
 *       GAUDIT_XS_CLOUD_STATE. read: 1 the copies in it were looked at, only
 *       when the folder is on the home folder's filesystem, since listing
 *       a mount would fetch it over the network; 2 they are known from the
 *       program's own record (gaudit_xs_cloud_record_read); then copies is how many
 *       finished ones there are, last-bytes what the newest takes, bytes
 *       what everything the program keeps there takes, and unfinished
 *       whether one is left unfinished; all 0 when not known. service: the
 *       service whose folder it is, as Cloud Services names it. changes:
 *       a position is marked or has no copy, or the newest copy was made
 *       with other folders than the setup has now, so a copy written now
 *       would change something; 1 when what is there is not known. The pool's
 *       positions follow, one line each (bk-xs-cloud-slot) */
int gaudit_xs_state_write(const char *home, const char *uuid, long long made, long long written);
int gaudit_xs_state_read(const char *home, const char *uuid, long long *made, long long *written);
/* The same, with the fingerprint of the folders the copy was made with
 * (gaudit_xs_selection), so a disk can be told whether a copy written now
 * would differ; sel "" read from a note that has none. */
int gaudit_xs_state_write_sel(const char *home, const char *uuid, long long made, long long written,
                              const char *sel);
int gaudit_xs_state_read_sel(const char *home, const char *uuid, long long *made, long long *written, char sel[65]);

/* While gaudit-copies writes a copy, a mark in /run/user/<uid>/gaudit
 * (writing-<key>, key a disk's UUID or "cloud") holds its process id, so
 * the report can tell a copy is under way. Gone at logout. set: on or off,
 * 0 or -1; under_way: 1 while the mark is there and its process lives and
 * runs program (gaudit-copies, absolute). */
int gaudit_xs_writing_set(const char *key, int on);
int gaudit_xs_writing_under_way(const char *key, const char *program);
/* How the copy ended, left beside the mark as it goes, for the report to
 * say where the user started it (done-<key>): "ok", "already" (nothing new
 * to write), "failed", or "kept" (kept by root, not at the service within
 * the time the companion waits), and for a failure what it said, one line. take
 * reads it and takes it away: 0, or -1 when there is none. */
int gaudit_xs_writing_result_set(const char *key, const char *code, const char *message);
int gaudit_xs_writing_result_take(const char *key, char *code, size_t code_size, char *message, size_t message_size);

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
    int changes;   /* a copy written to it now would differ: none noted, or other folders */
} gaudit_xs_disk_line;

int gaudit_xs_format_summary(const gaudit_xs_summary *s, char *buf, size_t size);
int gaudit_xs_parse_summary(const char *line, gaudit_xs_summary *out);
int gaudit_xs_format_disk_line(const gaudit_xs_disk_line *d, char *buf, size_t size);
int gaudit_xs_parse_disk_line(const char *line, gaudit_xs_disk_line *out);

/* exclude: 0 a folder the copies take only, 1 one they leave out. here: 1
 * it is a folder now, 0 not. */
int gaudit_xs_format_folder_line(int exclude, int here, const char *path, char *buf, size_t size);
int gaudit_xs_parse_folder_line(const char *line, int *exclude, int *here, char *path, size_t size);

typedef struct {
    char path[GAUDIT_XS_PATH_MAX];
    unsigned keep;
    gaudit_xs_cloud_profile profile;
    int here, read, unfinished;
    long long written, made, days;
    unsigned copies;
    long long last_bytes, bytes;
    int changes;        /* the pool or the folders changed since the newest copy: a copy now would write */
    char service[16];   /* the Cloud Services collection's id for the folder's service, "" not known */
} gaudit_xs_cloud_line;

int gaudit_xs_format_cloud_line(const gaudit_xs_cloud_line *c, char *buf, size_t size);
int gaudit_xs_parse_cloud_line(const char *line, gaudit_xs_cloud_line *out);

/* The copies the program keeps in the cloud folder, one per folder under
 * gaudit-extstore, never through a link. whole: its manifest is there and
 * nothing says it is under way, written when the manifest was; unfinished:
 * under way, written when its newest file was; other: neither (left over,
 * removed at the next copy). */
#define GAUDIT_XS_CLOUD_COPIES_MAX 16
typedef enum { GAUDIT_XS_COPY_WHOLE, GAUDIT_XS_COPY_UNFINISHED, GAUDIT_XS_COPY_OTHER } gaudit_xs_copy_state;
#define GAUDIT_XS_COPY_NAME_MAX 109   /* the writer's folder names: an archive's, and "+" and 8 more */
typedef struct {
    char name[GAUDIT_XS_COPY_NAME_MAX + 1];   /* its folder's name: letters, digits and ._:+- */
    long long written;   /* seconds since the epoch, 0 when not known */
    long long bytes;
    gaudit_xs_copy_state state;
    unsigned slot;       /* the pool's position it is in (its id), 0 for none */
    char sel[65];        /* the fingerprint of its folders, from its notes; "" not known */
} gaudit_xs_cloud_copy;

/* Newest first, at most max; 0 with no copy there yet, -1 when the folder
 * cannot be read. The caller decides whether it may be read. */
int gaudit_xs_cloud_list(const char *folder, gaudit_xs_cloud_copy *out, unsigned max);
/* copies, last-bytes, bytes and unfinished of the line, from a list. */
void gaudit_xs_cloud_sum(const gaudit_xs_cloud_copy *copies, unsigned n, gaudit_xs_cloud_line *c);
/* Both at once, as the folder has it now. */
void gaudit_xs_cloud_copies(const char *folder, gaudit_xs_cloud_line *c);

/* The program's own record of the copies in the cloud folder, under
 * ~/.local/state/gaudit/extstore, written each time a copy has been
 * written there, so the report can say what is there when listing the
 * folder would fetch it over the network. In the user's area, so anything
 * on the account can change it: it says what the program saw last. */
int gaudit_xs_cloud_record_write(const char *home, const gaudit_xs_cloud_copy *copies, unsigned n);
int gaudit_xs_cloud_record_read(const char *home, gaudit_xs_cloud_copy *copies, unsigned max);

/* Which position of the pool each copy is in: one the record had keeps
 * its position while that is there; a new one, oldest first, takes a
 * position not marked for removal that has no copy, else the one whose copy
 * is oldest, which then has none (the writer lets it go at the next copy).
 * before: the record as it was, for the positions the copies had. */
void gaudit_xs_cloud_assign(const gaudit_xs_config *cfg, gaudit_xs_cloud_copy *copies, unsigned n,
                            const gaudit_xs_cloud_copy *before, unsigned n_before);

/* Removes one copy the program wrote in the cloud folder: its folder under
 * gaudit-extstore and the files in it, never through a link; 0 or -1. */
int gaudit_xs_cloud_remove(const char *folder, const char *name);
/* A copy's folder name as the writer makes it: letters, digits and
 * ._:+-, not starting with a dot. */
int gaudit_xs_copy_name_ok(const char *s);

/* One line per position of the pool, in the setup's order, after the cloud
 * line:
 *   (bk-xs-cloud-slot (id N) (marked 0|1) (state "whole"|"unfinished"|"empty"|"unknown")
 *                     (days D) (bytes N) (copy "…") (name "…"))
 * state: its copy whole, being written, none yet, or not known (a mount,
 * and no record yet); days since it was written, -1 when not known; bytes
 * what it takes; copy its copy's folder name, "" for none; name as the
 * user gave it, "" for the default. */
typedef enum { GAUDIT_XS_SLOT_EMPTY, GAUDIT_XS_SLOT_WHOLE, GAUDIT_XS_SLOT_UNFINISHED, GAUDIT_XS_SLOT_UNKNOWN } gaudit_xs_slot_state;
typedef struct {
    unsigned id;
    int marked;
    gaudit_xs_slot_state state;
    long long days, bytes;
    char copy[GAUDIT_XS_COPY_NAME_MAX + 1];
    char name[GAUDIT_XS_SLOT_NAME_MAX + 1];
} gaudit_xs_slot_line;
int gaudit_xs_format_slot_line(const gaudit_xs_slot_line *l, char *buf, size_t size);
int gaudit_xs_parse_slot_line(const char *line, gaudit_xs_slot_line *out);

/* A whole copy in no position: with one copy kept, the one before stays
 * until the new one is whole, so the service holds both. After the
 * positions:
 *   (bk-xs-cloud-old (of N) (days D) (bytes N) (copy "…"))
 * of: the position whose newer copy took its place, 0 when none; copy its
 * folder name. */
typedef struct {
    unsigned of;
    long long days, bytes;
    char copy[GAUDIT_XS_COPY_NAME_MAX + 1];
} gaudit_xs_old_line;
int gaudit_xs_format_old_line(const gaudit_xs_old_line *l, char *buf, size_t size);
int gaudit_xs_parse_old_line(const char *line, gaudit_xs_old_line *out);

/* Kept by root ("Kept by root"): the container's copies, as the writer's
 * status says, and the uploader's last run, both readable by all in
 * /var/lib/gaudit-xs-public. Instead of bk-xs-cloud and its positions:
 *   (bk-xs-box (keep N) (every "week"|"fortnight"|"month") (read 0|1) (days D)
 *              (upload "ok"|"failed"|"nothing"|"none") (upload-days D) (changes 0|1) (pool 0|1|2))
 *   (bk-xs-box-copy (days D) (bytes N) (uploaded 0|1) (copy "…"))
 * read: the writer's status was there; days since the newest whole copy
 * was written, -1 for none; upload: how the uploader's last run ended,
 * "none" when it has not run, upload-days how long ago, -1 then. One
 * copy line per whole copy in the container, newest first; uploaded: the
 * uploader's last status has it at the remote. changes: a copy written now
 * would differ, as the companion's note tells: none noted, or one made with
 * other folders than chosen now; a new backup is not seen here. pool: root's
 * pool as its list says (in the status open to all) against the user's:
 * 1 the same (as many kept as positions not marked, and to go at the next
 * exactly the copies of the marked ones), 2 not, 0 not read. */
#define GAUDIT_XS_BOX_COPIES_MAX 8
typedef struct {
    unsigned keep;
    gaudit_xs_cloud_profile profile;
    int read;
    long long days;
    char upload[8];
    long long upload_days;
    int changes;
    int pool;
} gaudit_xs_box_line;
typedef struct {
    long long days, bytes;
    int uploaded;
    char copy[GAUDIT_XS_COPY_NAME_MAX + 1];
} gaudit_xs_box_copy_line;
int gaudit_xs_format_box_line(const gaudit_xs_box_line *b, char *buf, size_t size);
int gaudit_xs_parse_box_line(const char *line, gaudit_xs_box_line *out);
int gaudit_xs_format_box_copy_line(const gaudit_xs_box_copy_line *c, char *buf, size_t size);
int gaudit_xs_parse_box_copy_line(const char *line, gaudit_xs_box_copy_line *out);

/* The container's whole copies, newest first, from the writer's status
 * under root ("" for the system): as the cloud folder's are listed, each
 * whole, its fingerprint not known. At most max; -1 when the status cannot
 * be read. */
int gaudit_xs_box_list(const char *root, gaudit_xs_cloud_copy *out, unsigned max);

/* Whether the uploader has finished with copy since since (seconds since
 * the epoch), by its status under root: 1 a run ended after it with the
 * copy at the remote; -1 a run ended after it and failed; 0 not yet (none
 * ended since, or one that began before the copy was there). */
int gaudit_xs_upload_after(const char *root, const char *copy, long long since);

/* Moving the copies between the two ways to the cloud (AGENTS.md), the
 * plan and how far it has come, in ~/.local/state/gaudit/extstore/move:
 *   gaudit-xs-move 1
 *   to root|folder
 *   state ready|running|stopped|moved|failed
 *   folder <the cloud folder: where they come from, or go to>
 *   copy 0|1 <name>        one per copy, oldest first; 1 moved
 * ready: confirmed, not begun; running: under way; stopped: stopped by the
 * user or the computer, to go on with; moved: every copy is at the new
 * place here, to be confirmed at the service; failed: a copy could not be
 * moved. In the user's area: it says what the program did, nothing more. */
#define GAUDIT_XS_MOVE_MAX GAUDIT_XS_CLOUD_COPIES_MAX
typedef enum {
    GAUDIT_XS_MOVE_READY,
    GAUDIT_XS_MOVE_RUNNING,
    GAUDIT_XS_MOVE_STOPPED,
    GAUDIT_XS_MOVE_MOVED,
    GAUDIT_XS_MOVE_FAILED,
} gaudit_xs_move_state;
typedef struct {
    int to_root;
    gaudit_xs_move_state state;
    char folder[GAUDIT_XS_PATH_MAX];
    unsigned n;
    struct {
        int moved;
        char name[GAUDIT_XS_COPY_NAME_MAX + 1];
    } copies[GAUDIT_XS_MOVE_MAX];
} gaudit_xs_move;
/* 0, or -1 (none, or not as written). */
int gaudit_xs_move_read(const char *home, gaudit_xs_move *m);
/* For the report, while a move's plan is there:
 *   (bk-xs-move (to "root"|"folder") (state "ready"|…) (copies N) (moved N)) */
int gaudit_xs_format_move_line(const gaudit_xs_move *m, char *buf, size_t size);
int gaudit_xs_parse_move_line(const char *line, gaudit_xs_move *out);
int gaudit_xs_move_write(const char *home, const gaudit_xs_move *m);
/* Taken away once the move is confirmed, or given up: 0 or -1. */
int gaudit_xs_move_remove(const char *home);

/* Root's pool from its status under root: how many it keeps, and the
 * copies to go at the next (at most 4). 0, or -1 when it cannot be read. */
int gaudit_xs_pool_read(const char *root, unsigned *keep, char (*drops)[GAUDIT_XS_COPY_NAME_MAX + 1], unsigned *n);
/* Where root uploads them, from the same status: 0, or -1 when not said. */
int gaudit_xs_pool_remote(const char *root, char *out, size_t size);

/* The writer's status of the container ("gaudit-xs-box 1", then "copy
 * <folder> <written> <bytes>" per whole copy, oldest first): the copies,
 * at most max, or -1 when it is not that. */
typedef struct {
    char copy[GAUDIT_XS_COPY_NAME_MAX + 1];
    long long written, bytes;
} gaudit_xs_box_entry;
int gaudit_xs_box_status_parse(const char *text, gaudit_xs_box_entry *out, int max);
/* The uploader's status ("gaudit-xs-upload 1", "ended <seconds>
 * ok|failed|nothing", then "copy <folder>" per copy at the remote): 0 with
 * ended, result and the names (at most max, *n of them), or -1. */
int gaudit_xs_upload_status_parse(const char *text, long long *ended, char result[8],
                                  char (*names)[GAUDIT_XS_COPY_NAME_MAX + 1], int max, int *n);

/* Whether the disk is kept from the account: the writer's socket unit is
 * there, and the udev rule names the disk. root: "" for the system, or a
 * test tree. */
int gaudit_xs_kept(const char *root, const char *uuid);

/* The lines for the Backup collection, from the setup and the notes under
 * home, written to out. root as for gaudit_xs_kept. 0, or -1. */
int gaudit_xs_collect(const char *home, const char *root, long long now, FILE *out);
