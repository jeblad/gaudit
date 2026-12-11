/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "firewall" mode (see firewall.c), as the user:
 *
 *   firewall quick    the collection: how the firewall programs are set up,
 *                     the services that listen, whether IPv6 is in use
 *   firewall places   its place lines alone, then (fw-places-end)
 *   firewall place-name <id> [name]
 *                     the user's own name for a place (place-names.h)
 *   firewall notify on|off|restore
 *                     the user units that start gaudit-places-notify when
 *                     Places decides (ng-notify.h), written and switched on,
 *                     or switched off and removed; off sets the user's
 *                     names for the places aside, restore gives them back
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
/* The (fw-netguard ...) line and a (fw-place ...) per place: pub the
 * public list's text (NULL when the function is off), state_line the
 * state file's line (NULL when none), now in seconds since 1970. Exposed
 * for tests: the files are root's, which a test cannot make. */
/* names: the user's place-names file's text (NULL for none); here_ssid:
 * the network's name over the air where the computer is now ("" or NULL
 * when not read), which wins over the one on the list; undo: switched off,
 * with the places set aside for undoing it. */
int gaudit_firewall_places_emit(const char *pub, const char *state_line, int battery, int undo,
                                const char *names, const char *here_ssid, long long now, FILE *out);

int gaudit_firewall_collect(const char *root, const int *installed, uid_t uid, FILE *out);
