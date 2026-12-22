/* SPDX-License-Identifier: GPL-3.0-only */
/* Backup: whether the user's files are backed up, read
 * from what the programs that do it have set up, never by asking them or
 * the backends. Deja Dup and Pika Backup are front ends; the backup itself
 * is the backend's (duplicity or restic, Borg), so the report reads the
 * effect: where each backup goes, when it last succeeded, how the newest
 * run ended, and whether a schedule runs it. Only backups set up now
 * count: repositories and caches left from earlier setups or a cloned
 * home folder are never read. Plain C.
 *
 * The forms, from a real install (2026-11-23): Pika Backup as a Flatpak
 * keeps ~/.var/app/org.gnome.World.PikaBackup/config/pika-backup/
 * backup.json (a list: id, repo_id, repo {type, path, mount_path, uri},
 * encrypted, schedule {enabled, settings {run_on_battery}, frequency
 * {"Daily": {...}}}) and history.json (per id, run: newest first, each
 * with end and outcome "Completed", "Failed" or "Aborted"); natively the
 * same under ~/.config/pika-backup. Deja Dup as a Flatpak keeps its
 * settings in ~/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile
 * ([org/gnome/deja-dup] backend, tool, periodic, periodic-period,
 * last-backup; [org/gnome/deja-dup/local] folder; [.../drive] name),
 * natively in dconf (/org/gnome/deja-dup/...).
 *
 * The collection's lines ("gaudit-orchestrator backup quick"):
 *
 *   (bk-set (tool "pika"|"dejadup"|"gaudit") (app "flatpak"|"package"|"gaudit") (engine "borg"|"duplicity"|"restic"|"")
 *           (where "...") (drive "...") (disk 0|1|2) (scheduled 0|1|2)
 *           (every "hourly"|"daily"|"weekly"|"monthly"|"days"|"") (every-days N)
 *           (battery 0|1|2) (encrypted 0|1|2) (last 0|1) (last-days N)
 *           (outcome "completed"|"failed"|"aborted"|""))
 *   (bk-tool (id "pika"|"dejadup"|"vorta"|"backintime"|"luckybackup"|"timeshift") (how "flatpak"|"package"))
 *   (bk-engine (id "borg"|"restic"|"duplicity"))                      a solution installed
 *                                                                      on the system (not one
 *                                                                      a Flatpak brings along)
 *   (bk-monitor (tool "pika"|"vorta"|"dejadup") (app "flatpak"|"package") (login 0|1|2))
 *                                                                      whether the program that
 *                                                                      runs its schedule starts
 *                                                                      at login; one per app with
 *                                                                      backups set up
 *   (bk-read (tool "vorta"))                                          Vorta's database was read,
 *                                                                      so a Vorta with no backup
 *                                                                      has none, not unknown
 *   (bk-own (state 0|1|2|3) (repo "...") (every "...") (keep "...") (borg 0|1) (keyring 0|1))
 *                                                                      the program's own backup
 *                                                                      (bk-own.h), for its page
 *   (bk-end (sets N) (more 0|1))                                      last
 *
 * where: the folder the backup goes to, "~/..." in the home folder, or a
 * remote address with no credentials, or "" when not known (a removable
 * drive, named in drive); disk: 0 on another disk than the home folder, 1
 * on the same disk, 2 not known (not mounted now, a filesystem that does
 * not say); scheduled: 0 by hand, 1 on a schedule, 2 not known; battery: 0
 * waits for mains power, 1 runs on battery too, 2 not known; last: it has
 * succeeded at least once, last-days since; outcome: the newest run's, ""
 * when not known (Deja Dup keeps only its last success). */
#pragma once

#include <stddef.h>

#include "vorta-lines.h"

#define GAUDIT_BK_SETS_MAX 16
/* Cloud folders a backup takes in, at most. */
#define GAUDIT_BK_CLOUD_MAX 4
#define GAUDIT_BK_CLOUD_DIRS_MAX 16

typedef struct {
    char tool[12];
    char app[10];      /* the front end as a Flatpak, or installed natively */
    char engine[12];
    char where[256];
    char drive[64];
    int disk, scheduled;
    char every[10];
    unsigned every_days;
    int battery, encrypted, last;
    unsigned last_days;
    char outcome[12];
    /* The cloud folders it takes in, as shown ("~/Cloud"): their files
     * are fetched over the network on each backup. Sent as lines of their
     * own, (bk-cloud …), after the set's. */
    char cloud[GAUDIT_BK_CLOUD_MAX][192];
    unsigned n_cloud;
    /* Mounted in the home folder: network mounts it
     * takes in, fetched over the network each time; and, for one that
     * stays within a filesystem (the program's own), local filesystems
     * it skips without a word. Sent as (bk-mount …) lines. */
    char net[GAUDIT_BK_CLOUD_MAX][192];
    unsigned n_net;
    char skipped[GAUDIT_BK_CLOUD_MAX][192];
    unsigned n_skipped;
} gaudit_bk_set;

typedef struct {
    char id[12];
    char how[10];
} gaudit_bk_tool;

typedef struct {
    const char *root;   /* "" on a real system: put before /usr, /var, /proc, /sys */
    const char *home;
    long long now;
    /* Developer builds only: programs taken as not installed ("pika,borg"),
     * also by group: backup-frontends, backup-engines, backup. NULL
     * otherwise. */
    const char *pretend;
    /* The cloud folders under home, absolute (gaudit_bk_cloud_dirs); none
     * when n_cloud_dirs is 0. */
    char (*cloud_dirs)[512];
    unsigned n_cloud_dirs;
    /* Mounts under home, from gaudit_bk_home_mounts: network ones, and
     * local filesystems. */
    char (*net_dirs)[512];
    unsigned n_net_dirs;
    char (*disk_dirs)[512];
    unsigned n_disk_dirs;
} gaudit_bk_where;

/* The mounts strictly under home in mountinfo (NULL for
 * /proc/self/mountinfo), by their filesystem's type: network ones (nfs,
 * cifs, sshfs, davfs ...) into net, local ones (ext4, btrfs, zfs, xfs,
 * vfat, exfat, ntfs ...) into disk, at most max each; the rest (tmpfs,
 * squashfs, overlay, and cloud mounts such as rclone's, which the cloud
 * folders cover) left out. */
void gaudit_bk_home_mounts(const char *home, const char *mountinfo, char net[][512], unsigned *n_net,
                           char disk[][512], unsigned *n_disk, unsigned max);

/* (bk-mount (set N) (path "~/…") (kind "net"|"skipped")) */
int gaudit_bk_format_mount(unsigned set, const char *path, int skipped, char *buf, size_t len);
int gaudit_bk_parse_mount(const char *line, unsigned *set, char *path, size_t len, int *skipped);

/* The cloud folders under home: the gathering folder
 * and every folder a cloud client keeps there, as the Cloud Services
 * collection finds them; none inside another. Their number, at most max. */
unsigned gaudit_bk_cloud_dirs(const char *home, char dirs[][512], unsigned max);

/* The cloud folders (w->cloud_dirs) a backup takes in, into s: under one
 * of inc, not under one of exc, not matched by one of pat (fnmatch against
 * the path from home, the folder's own name, and the path without its
 * leading '/', as Borg matches fm: and sh:); with skip_mounts, not on
 * another filesystem than home. */
void gaudit_bk_cloud_cover(const gaudit_bk_where *w, gaudit_bk_set *s, char inc[][512], unsigned n_inc,
                           char exc[][512], unsigned n_exc, char pat[][256], unsigned n_pat, int skip_mounts);

/* (bk-cloud (set N) (path "~/…")): set N, counted from 0 in the order the
 * sets were sent, takes in that cloud folder. */
int gaudit_bk_format_cloud(unsigned set, const char *path, char *buf, size_t len);
int gaudit_bk_parse_cloud(const char *line, unsigned *set, char *path, size_t len);

/* The backups set up, at most max into sets; *n_sets their number, *more
 * when there were more. The front ends installed into tools (at most 8). */
int gaudit_bk_find(const gaudit_bk_where *w, gaudit_bk_set *sets, unsigned max, unsigned *n_sets, int *more,
                   gaudit_bk_tool *tools, unsigned *n_tools);

/* Whether path is on the same disk as home: 0 another, 1 the same, 2 not
 * known. By the device of each, then the filesystem's source in
 * mountinfo (a ZFS pool by name, a block device by the disk it is a
 * partition of, through device-mapper to what lies beneath). */
int gaudit_bk_same_disk(const char *root, const char *home, const char *path);

/* A Vorta profile, as the Vorta collector read it, as a backup like any
 * other; -1 when it does not make a valid one. */
int gaudit_bk_set_from_vorta(const gaudit_bk_vorta *v, const char *root, const char *home, long long now,
                             gaudit_bk_set *s);

/* "2026-11-23T04:01:31.4+01:00", "...Z", "...+02" or no zone (local
 * time): seconds since 1970, or -1. */
long long gaudit_bk_time(const char *iso);

/* The backup program that writes to a repository on a schedule, as far as
 * its own files tell, for the secondary copies to give way to it (see
 * AGENTS.md, "A copy never stands in the backup's way"). Pika Backup only,
 * so far. */
typedef struct {
    int found;            /* 1: a schedule switched on that backs up to the repository */
    long long last;       /* its newest finished backup, 0 none */
    long long interval;   /* how often, in seconds */
    long long due;        /* when the next is due by the interval: last + interval, 0 now */
} gaudit_bk_primary;

/* Pika's folders under home (Flatpak's and the package's) are read; the
 * repository is matched by its path. 0, with p->found 0 when none backs
 * up there on a schedule. */
int gaudit_bk_primary_for(const char *home, const char *repo, gaudit_bk_primary *p);
/* The same from the files' text, for the tests: backup.json and
 * history.json (NULL: none). */
int gaudit_bk_primary_from_pika(const char *backup_json, size_t blen, const char *history_json, size_t hlen,
                                const char *repo, gaudit_bk_primary *p);

/* Whether a copy is to give way to the primary at now: from shortly before
 * it is due until a while after, when it has evidently not come (stopped,
 * its disk away), so a copy is never held up for long by a backup that
 * does not run. */
int gaudit_bk_primary_near(const gaudit_bk_primary *p, long long now);

int gaudit_bk_format_set(const gaudit_bk_set *s, char *buf, size_t len);
int gaudit_bk_parse_set(const char *line, gaudit_bk_set *out);
int gaudit_bk_format_tool(const gaudit_bk_tool *t, char *buf, size_t len);
int gaudit_bk_parse_tool(const char *line, gaudit_bk_tool *out);

/* The backup solutions installed on the system: /usr/bin/borg, restic,
 * duplicity, as w->root and w->pretend say. */
#define GAUDIT_BK_ENGINES_MAX 3
typedef struct {
    char id[12];
} gaudit_bk_engine_line;
int gaudit_bk_engines(const gaudit_bk_where *w, gaudit_bk_engine_line *out, unsigned *n);
int gaudit_bk_format_engine(const gaudit_bk_engine_line *e, char *buf, size_t len);

/* Whether Pika Backup's monitor, pika-backup-monitor, which runs its
 * schedule, starts at login: 1 it does, 0 nothing starts it, 2 not known.
 * app "flatpak": the autostart entry the background portal writes when
 * the schedule is switched on in Pika (~/.config/autostart/
 * org.gnome.World.PikaBackup.desktop, running pika-backup-monitor), or
 * none. "package": the system's entry (/etc/xdg/autostart/
 * org.gnome.World.PikaBackup.Monitor.desktop), unless the user's own of
 * that name switches it off. Read as Pika's source has it (read
 * 2026-12-12, 0.9.0-alpha). */
int gaudit_bk_pika_login(const gaudit_bk_where *w, const char *app);
/* Whether Vorta, which runs its schedule itself while it runs, starts at
 * login: the autostart entry Vorta writes when "Automatically start Vorta
 * at login" is switched on in its settings (~/.config/autostart/
 * vorta.desktop, running vorta or com.borgbase.Vorta), and removes when
 * it is switched off; as a Flatpak and natively alike (read 2026-12-12,
 * borgbase/vorta src/vorta/autostart.py). 1, 0 or 2 as for Pika. */
int gaudit_bk_vorta_login(const gaudit_bk_where *w);
/* Whether Deja Dup's monitor, deja-dup-monitor, which runs its schedule,
 * starts at login, as for Pika: as a Flatpak, the background portal's
 * entry (~/.config/autostart/org.gnome.DejaDup.desktop, running
 * deja-dup-monitor), written when automatic backups are switched on in
 * Deja Dup; installed natively, the system's entry (/etc/xdg/autostart/
 * org.gnome.DejaDup.Monitor.desktop), unless the user's own of that name
 * switches it off (read 2026-12-12, GNOME/deja-dup 50.3,
 * app/Background.vala, data/monitor.desktop.in). */
int gaudit_bk_dejadup_login(const gaudit_bk_where *w, const char *app);
/* tool "pika", "vorta" or "dejadup". */
int gaudit_bk_format_monitor(const char *tool, const char *app, int login, char *buf, size_t len);
int gaudit_bk_parse_monitor(const char *line, char *tool, size_t tool_len, char *app, size_t app_len, int *login);
int gaudit_bk_format_read(const char *tool, char *buf, size_t len);
int gaudit_bk_parse_read(const char *line, char *tool, size_t tool_len);
int gaudit_bk_parse_engine(const char *line, gaudit_bk_engine_line *out);
typedef struct {
    int state;
    char repo[256];
    char every[10], keep[10];
    int borg, keyring;   /* /usr/bin/borg and /usr/bin/secret-tool installed */
} gaudit_bk_own_line;

/* The program's own backup, for the bk-own line (root as for find). */
void gaudit_bk_own_state(const gaudit_bk_where *w, gaudit_bk_own_line *out);
int gaudit_bk_format_own(const gaudit_bk_own_line *o, char *buf, size_t len);
int gaudit_bk_parse_own(const char *line, gaudit_bk_own_line *out);
/* A target the page offers ("backup targets", "backup check <folder>"):
 *   (bk-target (path "...") (name "...") (free-mb N) (disk 0|1|2) (writable 0|1)), then (bk-targets-end) */
typedef struct {
    char path[256];
    char name[128];
    unsigned long long free_mb;
    int disk, writable;
} gaudit_bk_target;
int gaudit_bk_parse_target(const char *line, gaudit_bk_target *out);
int gaudit_bk_format_end(unsigned sets, int more, char *buf, size_t len);

/* Whether line is one the collection writes ("gaudit-orchestrator backup
 * quick"), each kind parsed strictly: 0 it is, -1 not. *last is set when it
 * is the last, bk-end. What the GUI takes from the collection, and what
 * the test holds every line the collection writes to. */
int gaudit_bk_line(const char *line, int *last);
int gaudit_bk_parse_end(const char *line, unsigned *sets, int *more);

/* --- Leaving cloud folders out of Deja Dup's backup ------
 *
 * Deja Dup as a Flatpak keeps its settings in a GLib keyfile, in the form
 * gsettings writes it. exclude-list in [org/gnome/deja-dup] is a GVariant
 * array of strings; the folders are written as "$HOME/<path from home>",
 * as Deja Dup writes them. Everything else in the file is kept as it is. */

/* rels: paths from home ("Cloud"), n of them. add: put each in the list
 * where it is not there already; else take out each that is there, as the
 * program wrote it. The new text into out. Returns how many were added or
 * taken out, or -1 (not a keyfile we read, too long). With none to change
 * it returns 0 and out is the text as it was. */
int gaudit_bk_deja_exclude(const char *text, const char *const *rels, unsigned n, int add, char *out,
                           size_t size);

/* --- Leaving cloud folders out of Pika Backup's backups ---
 *
 * Pika's backup.json is a JSON array of backups, written pretty by serde
 * (two spaces a level). In each backup's "exclude" array, a cloud folder
 * is {"PathPrefix": "<path from home>"}, the form Pika makes itself. Added
 * after the last entry, indented as the others; taken out only where it
 * is exactly that. Everything else is copied as it was, byte for byte.
 * Returns how many were added or taken out over all backups, or -1 (not
 * the form expected, too long). */
int gaudit_bk_pika_exclude(const char *text, const char *const *rels, unsigned n, int add, char *out,
                           size_t size);
