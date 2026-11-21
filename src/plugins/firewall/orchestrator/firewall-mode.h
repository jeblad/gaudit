/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "firewall" mode (see firewall.c), as the user:
 *
 *   firewall quick    the collection: how the firewall programs are set up,
 *                     the services that listen, whether IPv6 is in use
 *
 * The rules the kernel holds need the administrator: the helper's check
 * ("run firewall"), whose line the GUI joins to this collection. */
#pragma once

#include <stdio.h>
#include <sys/types.h>

int gaudit_firewall_mode(int argc, char *argv[]);

/* The collection, written to out. root ("" for the real system) is put
 * before every path read, for tests; installed[GAUDIT_FW_PROGRAM_COUNT],
 * or NULL to look for each program's file under root. 0 on success. */
int gaudit_firewall_collect(const char *root, const int *installed, uid_t uid, FILE *out);
