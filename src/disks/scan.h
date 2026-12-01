/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in: which disks to ask about (John, 2026-12-01; see
 * AGENTS.md, "Scanning a disk that is put in"). The disks removable and
 * mounted now; the exceptions, disks never asked about; when each was last
 * scanned in full; and which mount of a disk was asked about already, since
 * the path unit starts more than once for one disk put in.
 *
 *   ~/.config/gaudit/disk-scan-exceptions   a UUID a line, '#' a comment
 *   ~/.local/state/gaudit/disk-scan/<uuid>  "gaudit-disk-scan 1", "scanned N"
 *   ~/.local/state/gaudit/disk-scan/<uuid>.asked  "<boot id> <mount id>" */
#pragma once

#include <glib.h>

typedef struct {
    char uuid[40];
    char label[128];
    char mount[1024];
    long long mount_id;   /* mountinfo's first field: one mount, this boot */
} GauditDisk;

/* The removable disks mounted now with a filesystem UUID, at most max.
 * Their number. */
guint gaudit_disks_removable(GauditDisk *out, guint max);

gboolean gaudit_disks_excepted(const char *home, const char *uuid);

/* When the disk was last scanned in full, seconds since 1970, 0 never. */
gint64 gaudit_disks_scanned(const char *home, const char *uuid);
gboolean gaudit_disks_note_scanned(const char *home, const char *uuid, gint64 when);
/* The name in the disk's scan notes, the finished one and one not
 * finished, replaced by the one it has now, read when it is mounted (John,
 * 2026-12-01); notes without a name, or with this one, are left. How many
 * notes were changed. */
guint gaudit_disks_note_rename(const char *home, const char *uuid, const char *name);

/* Whether this mount of the disk was asked about already; and noting it. */
gboolean gaudit_disks_asked(const char *home, const GauditDisk *d);
void gaudit_disks_note_asked(const char *home, const GauditDisk *d);
