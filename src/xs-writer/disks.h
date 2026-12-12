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
 */
#pragma once

#include <stddef.h>
#include <sys/types.h>

#define XS_DISKS_PATH "etc/gaudit/xs-disks"
#define XS_DISKS_MAX 32

typedef struct {
    uid_t uid;
    size_t n;
    char uuid[XS_DISKS_MAX][65];
} xs_disks;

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
