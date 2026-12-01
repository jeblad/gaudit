/* SPDX-License-Identifier: GPL-3.0-only */
/* Backup (John, 2026-11-23): whether the user's files are backed up, read
 * from what the programs that do it have set up, never by asking them or
 * the backends. Deja Dup and Pika Backup are front ends; the backup itself
 * is the backend's (duplicity or restic, Borg), so the report reads the
 * effect: where each backup goes, when it last succeeded, how the newest
 * run ended, and whether a schedule runs it. Only backups set up now
 * count: repositories and caches left from earlier setups or a cloned
 * home folder are never read (John, 2026-11-23). Plain C.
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
 *   (bk-tool (id "pika"|"dejadup"|"vorta"|"backintime") (how "flatpak"|"package"))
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
/* Cloud folders a backup takes in, at most (John, 2026-12-01). */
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
} gaudit_bk_set;

typedef struct {
    char id[12];
    char how[10];
} gaudit_bk_tool;

typedef struct {
    const char *root;   /* "" on a real system: put before /usr, /var, /proc, /sys */
    const char *home;
    long long now;
    /* Developer builds only: front ends taken as not installed ("pika,dejadup"),
     * to see the program's own backup offered. NULL otherwise. */
    const char *pretend;
    /* The cloud folders under home, absolute (gaudit_bk_cloud_dirs); none
     * when n_cloud_dirs is 0. */
    char (*cloud_dirs)[512];
    unsigned n_cloud_dirs;
} gaudit_bk_where;

/* The cloud folders under home (John, 2026-12-01): the gathering folder
 * and every folder a cloud client keeps there, as the Cloud Services
 * collection finds them; none inside another. Their number, at most max. */
unsigned gaudit_bk_cloud_dirs(const char *home, char dirs[][512], unsigned max);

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
 * other (John, 2026-11-30); -1 when it does not make a valid one. */
int gaudit_bk_set_from_vorta(const gaudit_bk_vorta *v, const char *root, const char *home, long long now,
                             gaudit_bk_set *s);

/* "2026-11-23T04:01:31.4+01:00", "...Z", "...+02" or no zone (local
 * time): seconds since 1970, or -1. */
long long gaudit_bk_time(const char *iso);

int gaudit_bk_format_set(const gaudit_bk_set *s, char *buf, size_t len);
int gaudit_bk_parse_set(const char *line, gaudit_bk_set *out);
int gaudit_bk_format_tool(const gaudit_bk_tool *t, char *buf, size_t len);
int gaudit_bk_parse_tool(const char *line, gaudit_bk_tool *out);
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
int gaudit_bk_parse_end(const char *line, unsigned *sets, int *more);
