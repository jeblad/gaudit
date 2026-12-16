/* SPDX-License-Identifier: GPL-3.0-only */
/* The container for secondary copies kept by root (AGENTS.md, "Kept by
 * root"): one uncompressed tar file holding the copies, each as the folder
 * the writer makes for it (its encrypted parts, its manifest last), in the
 * order they were written. A copy is added only at the end, and the oldest
 * goes from the head; nothing inside is ever changed. So no index of the
 * whole is kept: each copy carries its own manifest, and a copy with none
 * was never finished.
 *
 * Each copy starts and ends on a 4 KiB boundary (a padding entry of its
 * own at its end), so dropping the oldest is cutting whole filesystem
 * blocks from the head: fallocate's collapse-range where the filesystem
 * has it (ext4, XFS), else the rest written anew beside it and put in its
 * place (ZFS and others). No end-of-archive blocks are written, since the
 * file may only grow at its end: tar and libarchive (archivemount) read it
 * to its last entry.
 *
 * Between changes the file is append-only (chattr +a): not even root can
 * change or cut it without lifting that first. Plain C, no GLib: it runs as
 * root. Every name in it is checked, and the file is opened from its folder
 * without following a link. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define XS_BOX_ALIGN 4096
#define XS_BOX_PAD ".padding"   /* the entry that ends a copy on a boundary */
#define XS_BOX_COPIES_MAX 64

typedef struct {
    char folder[128];   /* the copy's folder name: the first part of its entries' names (letters, digits, ._:+-) */
    uint64_t start;     /* its first byte in the container, on a boundary */
    uint64_t end;       /* one past its last, on a boundary */
    uint64_t bytes;     /* what its files take, padding left out */
    int64_t written;    /* its manifest's time, 0 when it has none */
    int whole;          /* it has a manifest */
} xs_box_copy;

/* The copies in the container open at fd, from its head: how many, or -1
 * when it is not as written (a broken entry, a name not allowed, a copy
 * not on a boundary). */
int xs_box_list(int fd, xs_box_copy *out, size_t max);

/* The files of the whole copy named folder in the container at fd, the
 * manifest first, then its parts in the order they lie there, its padding
 * left out: file for each with its size, then data with its bytes in pieces.
 * Either may stop it with a value not 0, which is given back. 0, ENOENT
 * when there is no whole copy of that name, or an errno. */
typedef int (*xs_box_file_fn)(void *ctx, const char *name, uint64_t size);
typedef int (*xs_box_data_fn)(void *ctx, const void *data, size_t len);
int xs_box_read(int fd, const char *folder, xs_box_file_fn file, xs_box_data_fn data, void *ctx);

/* Adds the copy in folder (a folder of the writer's under dirfd) at the
 * end of the container at fd: its regular files in order of name, the
 * manifest last, then its padding. 0, or an errno; on a failure what was
 * added is cut away again, so the container is as it was. */
int xs_box_append(int fd, int dirfd, const char *folder);

/* Drops the oldest copy, from the head. The container is the file name in
 * the folder dirfd; it may be put back as a new file (rename), so the
 * caller opens it anew afterwards. 0, or an errno. */
int xs_box_drop_head(int dirfd, const char *name);
/* The same for the copy named folder, wherever it is: each copy lies on
 * boundaries of its own, so it is cut out whole. ENOENT when it is not
 * there. */
int xs_box_drop(int dirfd, const char *name, const char *folder);

/* The copy named folder taken out of the container in box_dir at the
 * user's word, through the helper: the append-only mark lifted meanwhile,
 * and the status written anew (status NULL for none), so the uploader
 * removes it at the remote too. The folder must be the caller's own and
 * closed to others. 0, ENOENT when it is not there, or an errno. */
int xs_box_remove(const char *box_dir, const char *folder, const char *status);

#define XS_BOX_FILE "copies.tar"
/* What the report may read, in a folder of its own open to all (the
 * writer's state folder is root's alone): made by the helper. */
#define XS_PUBLIC_DIR "var/lib/gaudit-xs-public"
#define XS_BOX_STATUS_PATH XS_PUBLIC_DIR "/box"
/* Root's pool, as its list has it, for the report to compare with the
 * user's (nothing in it that the box status does not show already):
 *   gaudit-xs-pool 1
 *   keep 2
 *   drop <folder>      one per copy to go at the next
 *   remote <remote>    where root uploads them (its folder at the service),
 *                      so the user can look there; the login is elsewhere */
#define XS_POOL_STATUS_PATH XS_PUBLIC_DIR "/pool"

/* After a copy is whole in the staging folder (folder under topfd): added
 * to the container in box_dir, taken out of staging, the oldest dropped
 * while more than keep are there, and the status written to status (NULL
 * for none). The folder must be the writer's own and closed to others. The
 * append-only mark is lifted only meanwhile. 0, or an errno; the copy
 * stays in staging when it could not be added. */
int xs_box_take(int topfd, const char *folder, const char *box_dir, unsigned keep, const char (*drops)[128],
                size_t n_drops, const char *status);

/* The status, for the report: one line per copy in the container, nothing
 * of what is in them, readable by all:
 *   gaudit-xs-box 1
 *   copy <folder> <written> <bytes>
 * 0, or an errno. */
int xs_box_status_write(const char *path, const xs_box_copy *copies, size_t n);

/* Whether the container in box_dir has a whole copy in folder: 1 made with
 * selection (its manifest's "selection" line), 2 with another, 0 none. */
int xs_box_has(const char *box_dir, const char *folder, const char *selection);

/* The append-only mark, on or off. 0, or an errno (EOPNOTSUPP where the
 * filesystem has no such mark: said, never a reason to stop). */
int xs_box_append_only(int fd, int on);
