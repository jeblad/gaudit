/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing the copy to an external disk (see AGENTS.md), as the user, with
 * gaudit-xs-writer (src/xs-writer/) as root keeping what is on the disk:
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
 * The disk is never mounted here: the writer mounts it where only it sees
 * it, and refuses a disk that is not on root's list (a disk not protected),
 * so nothing on the account can change the copies on it.
 *
 * Every program is started by its absolute path with a fixed argv and a
 * small environment of its own, never through a shell. */
#pragma once

#include <glib.h>

#include "extstore.h"

/* A part's size before encryption: below FAT32's 4 GiB limit per file. */
#define GAUDIT_XS_PART_BYTES ((guint64)2 << 30)

/* The writer's socket (xs-set.h). */
#define GAUDIT_XS_WRITER_SOCKET "/run/gaudit-xs-writer.sock"

typedef enum {
    GAUDIT_XS_WRITE_NEW,      /* a new copy of the newest archive */
    GAUDIT_XS_WRITE_RESUME,   /* go on with the unfinished copy on the disk */
    GAUDIT_XS_WRITE_FIRST,    /* a new copy, the copies on the disk removed first: the user said yes */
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
    /* Not room for a new copy beside the old one, but another disk has a
     * whole copy, by the writer's record: the user may let the old one go
     * first (GAUDIT_XS_WRITE_FIRST). NULL otherwise. */
    char *offer_uuid;
    gint64 offer_made;   /* when the other disk's archive was made */
} GauditXsWriteResult;

typedef void (*GauditXsWriteDone)(const GauditXsWriteResult *result, gpointer data);

/* Writes the copy to the disk with this UUID, into gaudit-extstore/<archive>/
 * there. A new copy
 * first removes unfinished ones and, by the setup's keep, the oldest
 * finished ones; never the last finished one before a new one is
 * written. Resuming checks each part already written against its
 * checksum before going on, on the disk and from the archive. */
typedef struct GauditXsWriting GauditXsWriting;

/* What is returned is there until done has been called. */
GauditXsWriting *gaudit_xs_write_start(const gaudit_xs_config *cfg, const char *uuid,
                           GauditXsWriteMode mode, GauditXsWriteDone done, gpointer data);

/* The same, to a folder of the user's own (a cloud folder, absolute) with
 * gaudit-xs-folder as the user, keeping keep copies there (1 to 4): an
 * unfinished copy there is gone on with, else a new one written. */
GauditXsWriting *gaudit_xs_write_folder_start(const gaudit_xs_config *cfg, const char *folder, unsigned keep,
                                              GauditXsWriteDone done, gpointer data);
/* The same, to the container kept by root (AGENTS.md, "Kept by root"):
 * through gaudit-xs-writer's socket, its target 0, as the user's side of a
 * disk's copy; an unfinished copy in its staging is gone on with when it
 * has the same folders, else a new one written. */
GauditXsWriting *gaudit_xs_write_box_start(const gaudit_xs_config *cfg, GauditXsWriteDone done, gpointer data);

/* Moves the whole copy named copy (its folder's name) between the two ways
 * to the cloud (AGENTS.md, "Moving the copies between the two ways"):
 * to_root, from the cloud folder (absolute) into the container through
 * the writer's socket; else out of the container, read through the same
 * socket (get), into the cloud folder with gaudit-xs-folder, keeping keep
 * copies there. The copy as it is, its parts never made anew: each part
 * checked against its manifest on the way, and the copy is whole at its
 * new place only once the writer there has read every part back and
 * written its manifest. The old one is left as it is. result.already: it
 * was there already. */
GauditXsWriting *gaudit_xs_move_start(const gaudit_xs_config *cfg, gboolean to_root, const char *folder,
                                      const char *copy, unsigned keep, GauditXsWriteDone done, gpointer data);
/* Asks a move to stop, at the next piece; done is called as always, not
 * ok. What is half written at the new place is left as it is. */
void gaudit_xs_write_stop(GauditXsWriting *w);

/* The newest backup written once more, to fill a position of the cloud
 * folder's pool at the user's word: with selection, the fingerprint of the
 * same folders for that position (gaudit_xs_selection_fill), so the writer
 * takes it as a copy of its own. Always a new copy. */
GauditXsWriting *gaudit_xs_write_folder_fill(const gaudit_xs_config *cfg, const char *folder, unsigned keep,
                                             const char *selection, GauditXsWriteDone done, gpointer data);

/* How far it has come, at any time until done: to_disk is what the kernel
 * has written to the disk since the start. What has been handed over may
 * still be in memory for minutes, so to_disk decides between the parts that
 * are known to be there and what has been handed over. *total is the size
 * of the newest finished copy on the disk, as a measure of this one; 0 when
 * there is none, or when this one has outgrown it. */
void gaudit_xs_write_progress(const GauditXsWriting *w, guint64 to_disk, guint64 *written, guint64 *total);

/* What is checked while nothing is written: a copy that is resumed has
 * its parts on the disk checked before anything more is written, and
 * every copy has all of its parts read back before it is finished. */
typedef enum {
    GAUDIT_XS_CHECKING_NONE,
    GAUDIT_XS_CHECKING_RESUMED,
    GAUDIT_XS_CHECKING_FINISHED,
    GAUDIT_XS_CHECKING_WAITING,   /* waiting for a backup to the repository to finish */
} GauditXsChecking;
GauditXsChecking gaudit_xs_write_checking(const GauditXsWriting *w);

/* What the writer says of the disk with this UUID: 0, with the newest
 * unfinished copy's archive (to be freed; NULL for none) and when it was
 * made; -1 when it could not be asked, with the writer's code (to be freed:
 * "absent" when it is not there, "disk" when the disk is not protected,
 * "busy", "mounted", …). Blocks while the writer mounts the disk. */
int gaudit_xs_peek(const char *uuid, char **archive, gint64 *made, char **code);
