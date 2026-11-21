/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "flatpak" mode (see flatpak-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_flatpak_mode(int argc, char *argv[]);

/* The collection: the state, then the collector's checked lines; for
 * tests, the flatpak program and the collector may be any paths. */
int gaudit_flatpak_collect(const char *flatpak_bin, const char *probe, FILE *out);
