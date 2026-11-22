/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "snap" mode (see snap-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_snap_mode(int argc, char *argv[]);

/* The collection: the state, then the collector's checked lines; for
 * tests, the snap program and the collector may be any paths. */
int gaudit_snap_collect(const char *snap_bin, const char *probe, FILE *out);
