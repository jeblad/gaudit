/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "antivirus" mode (see antivirus-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_antivirus_mode(int argc, char *argv[]);

/* The collection; root "" on a real system, a test tree otherwise. */
int gaudit_antivirus_collect(const char *root, const char *home, const char *user, long long now, FILE *out);
