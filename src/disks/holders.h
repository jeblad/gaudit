/* SPDX-License-Identifier: GPL-3.0-only */
/* Which of the user's programs use a disk, for saying why it could not be
 * ejected: those with a file open on it, or started from it or standing in
 * one of its folders. Read from /proc; other accounts' programs cannot be
 * seen, so none found does not mean none. */
#pragma once

#include <glib.h>

/* The programs' names, each once, at most max: the executable's, with no
 * folder; "" for a shell, which is a terminal to the user. proc is "/proc",
 * or a test's own. Never NULL. */
GPtrArray *gaudit_disks_holders(const char *proc, const char *mount, guint max);
