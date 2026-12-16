/* SPDX-License-Identifier: GPL-3.0-only */
/* Root's list of the disks for secondary copies, /etc/gaudit/xs-disks,
 * written by the helper through the register and read by
 * gaudit-xs-writer: the one account that may write copies, and the disks,
 * by their filesystem's UUID. Nothing in it is secret; it is root's so
 * that nothing on the account can add a disk to write to, or another
 * account.
 *
 *   gaudit-xs-disks 1
 *   uid 1000
 *   disk 1234-ABCD
 *   disk 0f3c9a1e-5b2d-4c8e-9f1a-2b3c4d5e6f70
 *   box 2 /var/backups/gaudit
 *   drop host-2026-12-06T03:00:01
 *
 * box, at most once and last: the copies for the cloud kept by root (box.h),
 * in a container in that folder, how many kept there (1 to 4). Root's to
 * say, never the user's side's, so nothing on the account can have root
 * remove copies by asking to keep fewer. Its target in a session is the key
 * XS_BOX_KEY. drop, after box: a copy the user took out of the pool, to go
 * when the next copy is whole, before the oldest; at most XS_BOX_KEEP_MAX. */
#pragma once

#include <stddef.h>
#include <sys/types.h>

#define XS_DISKS_PATH "etc/gaudit/xs-disks"
#define XS_DISKS_MAX 32
#define XS_BOX_KEY "0"          /* the session's target for the container, never a disk's UUID */
#define XS_BOX_KEEP_MAX 4
#define XS_BOX_PATH_MAX 256

typedef struct {
    uid_t uid;
    size_t n;
    char uuid[XS_DISKS_MAX][65];
    char box[XS_BOX_PATH_MAX];   /* the container's folder, "" for none */
    unsigned box_keep;
    size_t n_drop;
    char drop[XS_BOX_KEEP_MAX][128];   /* copies' folder names, to go at the next copy */
} xs_disks;

/* A copy's folder name in the container: letters, digits and ._:+-, not
 * starting with a dot, at most 127. */
int xs_box_folder_ok(const char *s);

/* A folder for the container: absolute, its parts letters, digits and
 * ._-, none of them "." or "..". */
int xs_box_dir_ok(const char *s);

/* A filesystem UUID as udev and blkid give it: [0-9A-Fa-f-], at most 64. */
int xs_uuid_ok(const char *s);

/* 0 when text is a whole, well-formed list. */
int xs_disks_parse(const char *text, size_t len, xs_disks *out);
/* The text of a list, into buf. Its length, or -1 when it does not fit or
 * a UUID is not one. */
int xs_disks_format(const xs_disks *d, char *buf, size_t size);
/* Whether uuid is on the list; UUIDs are compared without regard to case,
 * as udev and blkid give them in either. */
int xs_disks_has(const xs_disks *d, const char *uuid);
