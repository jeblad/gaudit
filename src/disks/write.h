/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing the copy to an external disk (see AGENTS.md):
 * the newest archive of the Borg repository, exported as tar
 * (borg export-tar), compressed (zstd), split into parts and each part
 * encrypted on its own (age, to the user's public key), each part read
 * back from the disk and compared with what was written, and a manifest
 * written last, which marks the
 * copy complete. A progress file, rewritten after each part, lets an
 * interrupted copy go on: the export of the same archive gives the same
 * bytes (zstd with one thread), and each part skipped is checked against
 * the checksum noted for it. Run in a thread; the result comes back in the main loop.
 *
 * Every program is started by its absolute path with a fixed argv and a
 * small environment of its own, never through a shell. */
#pragma once

#include <glib.h>

#include "extstore.h"

/* A part's size before encryption: below FAT32's 4 GiB limit per file. */
#define GAUDIT_XS_PART_BYTES ((guint64)2 << 30)

typedef enum {
    GAUDIT_XS_WRITE_NEW,      /* a new copy of the newest archive */
    GAUDIT_XS_WRITE_RESUME,   /* go on with the unfinished copy on the disk */
} GauditXsWriteMode;

typedef struct {
    gboolean ok;
    gboolean already;    /* the newest archive was on the disk already */
    gboolean resumed;    /* an unfinished copy was continued */
    char *message;       /* why it failed, for the user */
    char *archive;
    char *missing;       /* chosen folders that are not in the backup, or NULL */
    gint64 made;         /* when the archive was made, seconds since the epoch, 0 unknown */
    guint parts;
    guint removed;       /* older copies removed to make room */
    guint64 bytes;       /* written to the disk, encrypted */
} GauditXsWriteResult;

typedef void (*GauditXsWriteDone)(const GauditXsWriteResult *result, gpointer data);

/* Writes the copy into <mount>/gaudit-extstore/<archive>/. A new copy
 * first removes unfinished ones and, by the setup's keep, the oldest
 * finished ones; never the last finished one before a new one is
 * written. Resuming checks each part already written against its
 * checksum before going on, on the disk and from the archive. */
typedef struct GauditXsWriting GauditXsWriting;

/* What is returned is there until done has been called. */
GauditXsWriting *gaudit_xs_write_start(const gaudit_xs_config *cfg, const char *mount,
                           GauditXsWriteMode mode, GauditXsWriteDone done, gpointer data);

/* How far it has come, at any time until done: to_disk is what the kernel
 * has written to the disk since the start. What has been handed over may
 * still be in memory for minutes, so to_disk decides between the parts that
 * are known to be there and what has been handed over. *total is the size
 * of the newest finished copy on the disk, as a measure of this one; 0 when
 * there is none, or when this one has outgrown it. */
void gaudit_xs_write_progress(const GauditXsWriting *w, guint64 to_disk, guint64 *written, guint64 *total);

/* An unfinished copy on the disk: 1, with its archive (to be freed) and
 * when the archive was made; 0 when there is none. */
int gaudit_xs_unfinished(const char *mount, char **archive, gint64 *made);
