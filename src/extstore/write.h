/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing the copy to an external disk (John, 2026-11-30; see AGENTS.md):
 * the newest archive of the Borg repository, exported as tar
 * (borg export-tar), compressed (zstd), split into parts and each part
 * encrypted on its own (age, to the user's public key), each part read
 * back for its checksum, and a manifest written last, which marks the
 * copy complete. Run in a thread; the result comes back in the main loop.
 *
 * Every program is started by its absolute path with a fixed argv and a
 * small environment of its own, never through a shell. */
#pragma once

#include <glib.h>

#include "extstore.h"

/* A part's size before encryption: below FAT32's 4 GiB limit per file. */
#define GAUDIT_XS_PART_BYTES ((guint64)2 << 30)

typedef struct {
    gboolean ok;
    gboolean already;    /* the newest archive was on the disk already */
    char *message;       /* why it failed, for the user */
    char *archive;
    gint64 made;         /* when the archive was made, seconds since the epoch, 0 unknown */
    guint parts;
    guint64 bytes;       /* written to the disk, encrypted */
} GauditXsWriteResult;

typedef void (*GauditXsWriteDone)(const GauditXsWriteResult *result, gpointer data);

/* Writes the copy into <mount>/gaudit-extstore/<archive>/. */
void gaudit_xs_write_start(const gaudit_xs_config *cfg, const char *mount,
                           GauditXsWriteDone done, gpointer data);
