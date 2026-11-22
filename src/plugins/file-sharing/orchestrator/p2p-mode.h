/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "p2p" mode (see p2p-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_p2p_mode(int argc, char *argv[]);

/* The collection; root "" on a real system, a test tree otherwise. */
int gaudit_p2p_collect(const char *root, const char *home, const char *proc, unsigned uid, int full,
                       FILE *out);
