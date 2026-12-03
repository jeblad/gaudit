/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "appimage" mode (see appimage-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_appimage_mode(int argc, char *argv[]);

/* The collection: the state, then the collector's checked lines; for
 * tests, the collector may be any path. */
int gaudit_appimage_collect(const char *probe, FILE *out);

/* The signature check of one file: one line, always (see appimage-lines.h). */
int gaudit_appimage_verify(const char *probe, const char *path, const char *fingerprint, FILE *out);
