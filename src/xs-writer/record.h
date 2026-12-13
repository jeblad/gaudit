/* SPDX-License-Identifier: GPL-3.0-only */
/* The writer's own record of the whole copies on its disks,
 * /var/lib/gaudit-xs/written: root's, written by gaudit-xs-writer only,
 * one line per disk for the newest copy it finished and read back there.
 *
 *   gaudit-xs-written 1
 *   copy <uuid> <archive> <made> <written>
 *
 * It is what lets the old copy on a disk too small for two be removed
 * before the new one is written, once the user has said yes: only while
 * another disk on root's list has a whole copy, not older, written within
 * XS_RECORD_MAX_AGE. Nothing on the account can write it, so a "yes" sent
 * by something else than the user cannot take the last whole copy away.
 * It says the copy was whole when it was written, not that it still is. */
#pragma once

#include "disks.h"
#include "store.h"

#include <stdint.h>

#define XS_RECORD_PATH "var/lib/gaudit-xs/written"
#define XS_RECORD_MAX_AGE ((int64_t)14 * 24 * 3600)

typedef struct {
    char uuid[65];
    char archive[XS_ARCHIVE_MAX + 1];
    int64_t made;
    int64_t written;
} xs_whole;

typedef struct {
    size_t n;
    xs_whole w[XS_DISKS_MAX];
} xs_record;

/* 0 when text is a whole, well-formed record. */
int xs_record_parse(const char *text, size_t len, xs_record *r);
/* Reads the record at path: root's file, not writable by others. 0 also
 * when there is none (an empty record); -1 when it is not as written. */
int xs_record_read(const char *path, xs_record *r);
/* Notes uuid's newest whole copy, or forgets the disk when archive is NULL
 * (its copy is about to be removed). Written as .partial, then renamed. 0,
 * or -1 with errno. */
int xs_record_note(const char *path, const char *uuid, const char *archive, int64_t made, int64_t written);
/* The other disk on the list whose copy may stand in for this one's: made
 * no earlier than min_made, written no longer than XS_RECORD_MAX_AGE
 * before now; the newest such. Its index, or -1. */
int xs_record_other(const xs_record *r, const xs_disks *d, const char *this_uuid, int64_t min_made, int64_t now);
