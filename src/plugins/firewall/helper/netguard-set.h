/* SPDX-License-Identifier: GPL-3.0-only */
/* Switching gaudit-netguard on and off, in the helper (John, 2026-12-07;
 * "Places", AGENTS.md). Everything is written through conf-write.h's
 * register, so off removes exactly what on wrote, and only while it is
 * still as written:
 *
 *   etc/gaudit/places                          the list, 0600, empty at first
 *   etc/gaudit/places.public                   what the page may show, 0644
 *   etc/systemd/system/gaudit-netguard-{boot,sleep,wake}.service
 *   etc/NetworkManager/dispatcher.d/90-gaudit-netguard          links to
 *   etc/NetworkManager/dispatcher.d/pre-up.d/90-gaudit-netguard  the
 *   etc/NetworkManager/dispatcher.d/pre-down.d/90-gaudit-netguard program
 *
 * On: the program and nft must be there; a list already registered as the
 * program's is kept (switching on again never empties it); the units are
 * enabled and the boot unit started, which closes the network at once: an
 * empty list knows no place. Off: the units are stopped and disabled, what
 * was written removed, the table taken away, the state file under
 * /run/gaudit removed, and /etc/gaudit too when nothing else is in it.
 *
 * Off sets the two lists aside under /run/gaudit-undo, root's alone, so that
 * switching off can be undone with the places as they were (John,
 * 2026-12-11): only root knows what they are recognized by. They are gone
 * once they are put back, when the program is switched on without them, when
 * it is switched off again (which sets its own aside), and at a restart. */
#pragma once

#include "conf-write.h"

#define GAUDIT_NG_TEMPLATE        "core.firewall.netguard"
#define GAUDIT_NG_LIST_TEMPLATE   "core.firewall.places"
#define GAUDIT_NG_LIST_PATH       "etc/gaudit/places"
#define GAUDIT_NG_PUBLIC_PATH     "etc/gaudit/places.public"

typedef enum {
    GAUDIT_NG_SET_OFF = 0,
    GAUDIT_NG_SET_ON,
    GAUDIT_NG_SET_RESTORE,  /* on, with the lists set aside; precondition when they are gone */
} gaudit_ng_set_op;

#define GAUDIT_NG_UNDO_DIR        "run/gaudit-undo"

/* program: the absolute path of gaudit-netguard; systemctl and nft: the
 * absolute paths of those, or NULL (tests) to run nothing. One result for
 * the whole: the first that was not fine, else written, unchanged, removed
 * or not-there. */
gaudit_conf_result gaudit_ng_set(const gaudit_conf_env *env, gaudit_ng_set_op op, const char *program,
                                 const char *systemctl, const char *nft);
