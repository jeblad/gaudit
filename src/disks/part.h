/* SPDX-License-Identifier: GPL-3.0-only */
/* What makes a copy on an external disk one to rely on: each part is hashed
 * on its way to the disk, read back from the disk itself, and compared; and
 * Borg's warnings are told apart, never passed over. */
#pragma once

#include <glib.h>

/* Writes what comes from in to file, in a thread of its own, hashing it on
 * the way. Takes both; in is closed as soon as file cannot be written, so
 * whoever writes to it is told. */
typedef struct GauditXsTee GauditXsTee;
GauditXsTee *gaudit_xs_tee_start(int in, int file);
/* Waits for the end of in, has the disk store all of it, and gives its size
 * and SHA-256. 0, or the errno it failed with. */
int gaudit_xs_tee_finish(GauditXsTee *tee, guint64 *size, char sha[65]);

/* A file's size and SHA-256 read from the disk, not from what the kernel
 * still has of it in memory. 0, or an errno. */
int gaudit_xs_read_back(int dirfd, const char *name, guint64 *size, char sha[65]);

/* Keeps what a program says on in, at most some of it, and passes it on to
 * this program's own. The text once it has ended; to be freed. */
typedef struct GauditXsSaid GauditXsSaid;
GauditXsSaid *gaudit_xs_said_start(int in);
char *gaudit_xs_said_finish(GauditXsSaid *said);

/* Borg's exit code and what it said, after an export: the chosen folders
 * that are not in the archive (paths without the leading '/', as Borg has
 * them), an empty array when all are; NULL when it warned of anything else,
 * so the export is not to be taken as whole. With BORG_EXIT_CODES=modern
 * 101 is that a pattern never matched; an older Borg gives 1 for every
 * warning. */
GPtrArray *gaudit_xs_borg_missing(int code, const char *said);
