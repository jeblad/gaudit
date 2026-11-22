/* SPDX-License-Identifier: GPL-3.0-only */
/* The interfaces the Snap report speaks of, and what each lets a snap
 * reach (John, 2026-11-22). Only these are collected; any other interface
 * is narrow enough to leave out. The rule decides the verdict; this
 * table only sorts:
 *
 *   escape  a way out of the sandbox: always a warning
 *   wide    wide access an app taken over could misuse: a warning when the
 *           store has not verified the publisher, a recommendation when it
 *           has
 *
 * personal-files and system-files are wide when they only read, and a way
 * out when they may write (particular files, e.g. ~/.bashrc). The home
 * interface gives read and write to the files in the home folder that are
 * not hidden, so not the ones that start programs at login (snapd 2.78,
 * interfaces/builtin/home.go). */
#pragma once

typedef enum {
    GAUDIT_SN_IFACE_NONE,
    GAUDIT_SN_IFACE_ESCAPE,
    GAUDIT_SN_IFACE_WIDE,
} gaudit_sn_iface_kind;

/* The kind of iface, for a plug that writes (write 1) or not. */
gaudit_sn_iface_kind gaudit_sn_iface_kind_of(const char *iface, int write);
/* Whether the plug's write attribute matters for iface. */
int gaudit_sn_iface_has_write(const char *iface);
