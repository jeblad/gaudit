/* SPDX-License-Identifier: GPL-3.0-only */
/* A search through a home directory for files that look like secrets
 * (private keys, password databases, stored credentials), wherever they
 * are. Slow compared with the known locations on Home; meant for the deep
 * scan and for finding out which locations Home should know about.
 *
 * Never follows symlinks. It goes on into another local filesystem
 * mounted beneath (a ZFS dataset, a btrfs subvolume), but not into a slow
 * one (network, FUSE) or one on a removable disk: those are handed to the
 * caller (gaudit_secret_scan_set_mounts), which searches the slow ones as
 * areas of their own at Thorough. Never reports any content: only path,
 * mode and why it looks secret.
 * Backend internal; exposed for tests and tools. */
#pragma once

#include <stddef.h>
#include <sys/types.h>

#include "look-for.h"

/* Who besides the owner can read the file, taking every folder on the way
 * from the home directory into account (a 0644 file in a 0700 folder is
 * out of reach). */
typedef enum {
    GAUDIT_REACH_OWNER = 0,  /* owner only */
    GAUDIT_REACH_GROUP = 1,  /* members of the groups on the way */
    GAUDIT_REACH_OTHERS = 2, /* every account on the machine */
} gaudit_reach;

typedef struct {
    const char *rel;     /* relative to home, no leading "~/" */
    const char *reason;  /* stable id, e.g. "pem-private-key", "keepass" */
    mode_t mode;
    int owned;           /* owned by the expected uid */
    gid_t gid;           /* the file's group, for judging GAUDIT_REACH_GROUP */
    gaudit_reach reach;
    int own;             /* found by the user's own list: 1 + the entry's index; 0 not */
} gaudit_secret_hit;

typedef struct {
    unsigned dirs;
    unsigned files;
    unsigned read;       /* files whose start was read */
    unsigned skipped;    /* folders left out (program code, caches, other filesystems) */
    unsigned caches;     /* of them, caches (searched only on request) */
    int truncated;       /* no longer set: the search has no entry limit; kept for the line format */
} gaudit_secret_stats;

typedef void (*gaudit_secret_fn)(const gaudit_secret_hit *hit, void *ctx);

/* Walks home (absolute) for owner uid and calls fn for each hit. Returns 0,
 * or -1 if home cannot be opened. */
int gaudit_secret_scan(const char *home, uid_t uid, gaudit_secret_fn fn, void *ctx,
                       gaudit_secret_stats *stats);

/* The same for a folder elsewhere (absolute, canonical): its whole tree,
 * within its filesystem; reach also takes the folders above it into
 * account, from "/" down (looked at with stat, never listed). rel is then
 * relative to root. */
/* The files whose start is read to recognize a key: up to this size (one
 * of GAUDIT_SECRET_READ_LIMITS; the smallest still holds every real key
 * file). Larger files are judged by name only. */
#define GAUDIT_SECRET_READ_LIMITS { 16384, 65536, 262144, 1048576, 0 }
#define GAUDIT_SECRET_READ_LIMIT_DEFAULT 65536
/* 0 reads every file in full, in pieces, so a key anywhere in a large
 * file is found too (one split over more than GAUDIT_SECRET_OVERLAP bytes
 * is not). */
#define GAUDIT_SECRET_READ_ALL 0
#define GAUDIT_SECRET_OVERLAP 65536
/* 0, or -1 for a size not in the list (nothing changes then). */
int gaudit_secret_scan_set_read_limit(size_t bytes);
size_t gaudit_secret_scan_read_limit(void);

/* One file checked again, as the scan would judge it (after a fix): rel
 * beneath root, opened without following any symbolic link; reach from
 * root down, and from "/" when outside_home. 1 still a secret (in *out;
 * out->rel is rel), 0 gone or no longer a secret, -1 cannot be checked. */
int gaudit_secret_check_one(const char *root, int outside_home, const char *rel, uid_t uid,
                            gaudit_secret_hit *out);
/* The same for a finding of the user's list: own is its 1 + entry, and a
 * regular file the program's own rules do not know still counts. */
int gaudit_secret_check_own(const char *root, int outside_home, const char *rel, uid_t uid, int own,
                            gaudit_secret_hit *out);

/* The user's own list (look-for.h): names and patterns are matched by
 * every scan of Private Files after this, a file the program's own rules
 * do not know counting as a hit with reason "own-list". Kept by the
 * caller; NULL, 0 for none. */
void gaudit_secret_scan_set_own(const gaudit_lf_entry *entries, size_t n);

/* Whether caches are searched too (default: left out). */
void gaudit_secret_scan_set_caches(int search);

/* Whether the start of files is read to recognize a key by its content
 * (default: yes). Without it, files are judged by name alone, and the
 * usual names of key files (id_rsa, id_ed25519, *.ppk) count as one, said
 * as a guess: the Quick level, which reads nothing. */
void gaudit_secret_scan_set_content(int read);

/* A mounted filesystem the search does not go into: rel is where it is
 * mounted, relative to the root searched; kind says why. */
typedef enum {
    GAUDIT_MOUNT_SLOW = 0,       /* network or FUSE: slow, and the server decides who reads */
    GAUDIT_MOUNT_REMOVABLE = 1,  /* on a removable disk (USB): not searched */
} gaudit_mount_kind;
typedef void (*gaudit_secret_mount_fn)(const char *rel, gaudit_mount_kind kind, void *ctx);
void gaudit_secret_scan_set_mounts(gaudit_secret_mount_fn fn, void *ctx);

/* Whether the filesystem path is on is a network or FUSE one. */
int gaudit_secret_fs_slow(const char *path);

/* Called now and then during a scan with the entries looked at in the
 * folder being walked (every 256) and the folder it is in, relative to the
 * root ("" for the root), so a caller can show it is alive and where. */
typedef void (*gaudit_secret_progress_fn)(unsigned long entries, const char *rel, void *ctx);
void gaudit_secret_scan_set_progress(gaudit_secret_progress_fn fn, void *ctx);

/* Why a path looks secret by its name alone, relative to the folder
 * searched ("keys/id_ed25519"); NULL when it does not. With name_only,
 * where the content cannot be read (a cloud service's listing), also the
 * usual names of key files the scan otherwise knows by their content
 * (id_rsa, id_ed25519, *.ppk, *.pem, *.key): a guess, said as one. */
const char *gaudit_secret_reason_by_name(const char *rel, int name_only);

int gaudit_secret_scan_area(const char *root, uid_t uid, gaudit_secret_fn fn, void *ctx,
                            gaudit_secret_stats *stats);
