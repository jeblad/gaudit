/* SPDX-License-Identifier: GPL-3.0-only */
/* The Snap plugin's description, in C until the plugin description format
 * exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-plugins.h"
#include "gaudit-snap.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_snap = {
    .id = "core.snap",
    .title = N_("Snap"),
    .summary = N_("Shows what each snap may reach beyond its sandbox."),
    .details = N_("A snap runs in a sandbox, a fence that keeps it from the rest of the computer, "
                  "and reaches more only through interfaces that are connected: your files, your "
                  "keys, the camera, the way out of the sandbox altogether. Some snaps have no "
                  "sandbox at all. This plugin reads which interfaces every installed snap has "
                  "connected, whether the store has verified who publishes it, and whether it is "
                  "kept up to date.\n\n"
                  "It reads only what is on this computer, from snapd, and says who can reach "
                  "what. It does not judge how well a snap is made. It changes nothing unless you "
                  "ask it to."),
    .why = N_("A snap that may read your SSH keys, or leave its sandbox, can do so as you if it is "
              "taken over. Knowing which snaps have that is the first step to deciding whether "
              "they should."),
    .about_parameters = NULL,
    .about_report = N_("The report lists every installed snap with what it may reach. No sandbox, "
                       "developer mode, an interface out of the sandbox, a snap installed from a "
                       "file or held from updates without end is a warning. Wide access (your "
                       "files, keys, X11, cameras and microphones, the network's or the "
                       "firewall's settings) is a warning when the store has not verified who "
                       "publishes the snap, since someone other than the developer is then one "
                       "more who can change what runs, and a recommendation when it has. Each "
                       "problem leads to what can be done."),
    .icon = "gaudit-packages-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user snap quick",
    .home_probe = NULL,
    .home_tooltip = N_("See what each snap may reach"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user snap quick" },
    .home_title = N_("Snap"),
    .collection_line = gaudit_snap_line,
    .text_domain = GAUDIT_SNAP_DOMAIN,
    .fix_page = gaudit_snap_fix_page,
    .run_waiting = N_("Looking at the snaps…"),
    .run_running = N_("Looking at the snaps…"),
};
