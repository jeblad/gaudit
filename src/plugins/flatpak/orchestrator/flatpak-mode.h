/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "flatpak" mode (see flatpak-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_flatpak_mode(int argc, char *argv[]);

/* The collection: the state, then the collector's checked lines, and
 * what updates the apps (flatpak-auto.h) before the end; for tests, the
 * flatpak program and the collector may be any paths, root a tree of the
 * test's own ("" on a real system) and home its home folder. */
int gaudit_flatpak_collect(const char *flatpak_bin, const char *probe, const char *root,
                           const char *home, FILE *out);

/* The user's own timer set to profile (flatpak-auto.h), or off with -1:
 * the files, then systemctl --user (systemctl NULL: not run, for tests).
 * Prints (fp-auto-done (result "...")). */
int gaudit_flatpak_auto_user(const char *home, unsigned uid, int profile, const char *systemctl,
                             FILE *out);
