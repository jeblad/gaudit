/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "backup" mode (see backup-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_backup_mode(int argc, char *argv[]);

/* The collection; root "" on a real system, a test tree otherwise. */
int gaudit_backup_collect(const char *root, const char *home, long long now, const char *pretend, FILE *out);

/* The program's own backup set up (every, keep, target) or removed (every
 * -1); one "(bk-own-done (result ...))" line. */
int gaudit_backup_own(const char *home, unsigned uid, int every, int keep, const char *target, FILE *out);
