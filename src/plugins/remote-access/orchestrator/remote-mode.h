/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "remote" mode (see remote-mode.c), as the user:
 *
 *   remote quick|full                    the collection (the same at both levels for now)
 *   remote lock|unlock remote-desktop    Remote Desktop masked until needed, or unmasked
 *
 * Remote Login is the system's, locked through the helper. */
#pragma once

#include <stdio.h>

int gaudit_remote_mode(int argc, char *argv[]);

/* The collection for home and uid, written to out; etc and dconf may be
 * given for tests (NULL for the usual ones). 0 on success. */
int gaudit_remote_collect(const char *home, unsigned uid, const char *etc, const char *dconf, FILE *out);
