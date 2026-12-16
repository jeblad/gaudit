/* SPDX-License-Identifier: GPL-3.0-only */
/* What the user's side and gaudit-xs-writer say to each other over the
 * socket: lines of ASCII, at most XS_LINE bytes, and the encrypted parts in
 * chunks. The user's side reads the backup and encrypts it; the writer only
 * keeps what is on the disk (see store.h). Language-neutral: the user's
 * side turns the codes into text.
 *
 *   user                                     writer
 *   gaudit-xs 1 <uuid>                       ready | error <code>
 *                                            copy <name> <made> <selection> <complete> <damaged> <bytes> <parts>
 *                                            part <name> <plain> <plain-sha> <enc> <enc-sha>   (an unfinished copy's)
 *                                            free <bytes> <readonly>
 *                                            end
 *   new <archive> <made> <selection> <recipient> <keep> [<first> [<form>]]
 *                                            removed <name> ... then ok | already | error <code> [<need>]
 *
 * error noroom <need> <uuid> <made>: there is not room for a new copy
 * beside the whole ones here, and the disk <uuid> has a whole copy of an
 * archive made at <made>, by the writer's own record (record.h). Asked
 * again with <first> 1, once the user has said yes, the copies here are
 * removed first, as long as the record still says so. <form> 1: the copy's
 * folder is named with its selection's first eight even when the
 * archive's own name is free, so a copy moved here keeps the name it had.
 *   resume <archive> <selection> <recipient> ok <parts> | error <code>
 *   part
 *   data <n> + n bytes, as often as needed (n at most XS_CHUNK)
 *   end <plain> <plain-sha> <enc-sha>        removed <name> ... then stored <enc> | error <code>
 *
 * A part's size and checksum before encryption are the user's side's to
 * check when a copy is gone on with; the writer only notes them. Its size
 * and checksum after are checked on what came, and on what the disk gives
 * back.
 *   finish                                   done | error <code>   (every part read back from the disk first)
 *   get <folder>                             file <name> <size>, data <n> + n bytes as often as needed, for
 *                                            each file of the whole copy (the manifest first, then its parts), then
 *                                            end | error notfound | error io   (the container only: a copy
 *                                            moved out of it, to a cloud folder)
 *   quit
 *
 * Codes: protocol, denied (not the account on root's list), disk, busy, mounted, fstype, readonly, noroom, full,
 * stored (the disk did not keep what was written), notfound, mismatch, io.
 * Anything out of order ends the session. The writer closes the
 * connection only once the disk is unmounted, so the user's side waits for
 * the end of it before it says the disk can be taken out. */
#pragma once

#include "box.h"
#include "disks.h"

#include <stddef.h>
#include <stdint.h>

#define XS_LINE 512
#define XS_CHUNK (1 << 20)

/* Opens the disk with this filesystem UUID (already checked to be one of
 * [0-9A-Fa-f-]) and gives its root folder, or -1 with code set to one of
 * the codes above. */
typedef int (*xs_open_disk)(const char *uuid, const char **code, void *data);

/* The README's text in English, built by the writer itself, never taken
 * from the user's side. To be freed. */
char *xs_readme_text(void);

/* Runs one session on in and out. 0 when it ended as it should,
 * XS_SESSION_GONE when the user's side went away without quit (an
 * unfinished copy stays, to be resumed), -1 when something was wrong. */
#define XS_SESSION_GONE 1
typedef struct {
    const char *record;       /* root's record of whole copies (record.h); NULL for none */
    const xs_disks *disks;    /* the disks on root's list */
    int64_t now;              /* 0 for the clock; set by the tests */
    uint64_t (*free_bytes)(int rootfd);   /* NULL for the filesystem's; set by the tests */
    /* Called once a copy is whole (its manifest written), with the folder
     * it is in under topfd: the container takes it from there (box.h). 0,
     * or an errno, said as error io. NULL for none. */
    int (*whole)(int topfd, const char *folder, void *data);
    void *whole_data;
    /* Whether a whole copy in folder is kept elsewhere (the container): 1
     * with this selection, 2 with another, 0 none; with whole_data. NULL
     * for none. So the same copy is never written twice, and one of the
     * same archive with other folders goes in a folder of its own. */
    int (*has_copy)(const char *folder, const char *selection, void *data);
    /* A whole copy read out (get), with whole_data: file and data for each
     * of its files, as xs_box_read gives them. 0, ENOENT, or an errno. NULL
     * where there is nothing to read out (a disk). */
    int (*get)(const char *folder, xs_box_file_fn file, xs_box_data_fn data, void *ctx, void *whole_data);
} xs_session_opts;
int xs_session(int in, int out, xs_open_disk open_disk, void *data, const xs_session_opts *opts);

