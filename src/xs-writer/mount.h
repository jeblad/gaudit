/* SPDX-License-Identifier: GPL-3.0-only */
/* Finding and mounting a disk for secondary copies, in gaudit-xs-writer's
 * own mount namespace, so that nothing outside the writer sees it mounted.
 * The disk is found by its filesystem's UUID in /dev/disk/by-uuid, its
 * type read from udev's own record of it; only the types the copies are
 * written to are mounted, never one already mounted anywhere (then
 * something else has it open, perhaps for writing), and always without
 * set-user-id programs, device files or anything to run. */
#pragma once

#include <stddef.h>

/* The filesystem type in a udev database record ("E:ID_FS_TYPE=vfat").
 * 0, or -1 when there is none. */
int xs_udev_fs_type(const char *text, char *type, size_t size);
/* Whether /proc/self/mountinfo's text has a mount of device maj:min. */
int xs_mountinfo_has(const char *text, unsigned maj, unsigned min);
/* vfat, exfat and ext4 only. */
int xs_fs_allowed(const char *type);

/* Moves this process into a mount namespace of its own, whose mounts do
 * not reach the rest of the system. 0, or -1. */
int xs_private_mounts(void);
/* Mounts the disk with this UUID at dir (made, root's alone). 0, or -1
 * with code set to "disk", "mounted", "fstype" or "io". */
int xs_disk_mount(const char *uuid, const char *dir, const char **code);
/* Unmounts dir and removes it. 0 when it was unmounted at once; -1 when
 * something still had it open (said in the journal), and it is let go of
 * when that is closed. */
int xs_disk_unmount(const char *dir);
