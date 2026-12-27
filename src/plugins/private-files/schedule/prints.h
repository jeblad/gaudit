/* SPDX-License-Identifier: GPL-3.0-only */
/* The fingerprints of Private Files' search on a schedule (AGENTS.md, "A
 * search on a schedule"): for each file others can read, an HMAC-SHA256 of
 * its whole path, keyed by a secret of the user's own, so the file that
 * keeps them names no file. Kept in a file only the user can read, one
 * fingerprint a line, sorted, after a first line saying what it is. */
#pragma once

#include <glib.h>

/* Whether the collection's summary says the search went through: a failed
 * one holds no findings, and keeping its empty list would make every file
 * look new at the next run. */
gboolean gaudit_pf_prints_complete(GPtrArray *lines);

/* The fingerprints of a collection's findings others can read (any account
 * but the owner): its lines as the orchestrator gives them. Sorted, each
 * once; never NULL. */
GPtrArray *gaudit_pf_prints_from_lines(GPtrArray *lines, const guint8 *key, gsize key_len);

/* The fingerprints kept at path: NULL when there is no such file; an empty
 * array when it is not one of the program's (it is then taken as none). A
 * link is never followed. */
GPtrArray *gaudit_pf_prints_read(const char *path);

/* prints written to path, only the user able to read it, by a new file
 * renamed over the old; never through a link. TRUE on success. */
gboolean gaudit_pf_prints_write(const char *path, GPtrArray *prints);

/* How many of now are not in before (*added), and of before not in now
 * (*gone); both sorted. */
void gaudit_pf_prints_compare(GPtrArray *before, GPtrArray *now, guint *added, guint *gone);
