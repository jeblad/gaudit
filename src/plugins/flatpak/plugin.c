/* SPDX-License-Identifier: GPL-3.0-only */
/* The Flatpak plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-flatpak.h"
#include "gaudit-plugins.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_flatpak = {
    .id = "core.flatpak",
    .title = N_("Flatpak"),
    .summary = N_("Shows what each Flatpak app may reach beyond its sandbox."),
    .details = N_("A Flatpak app runs in a sandbox, a fence that keeps it from the rest of the "
                  "computer unless it asks for more. Each app says what it needs: the whole home "
                  "folder, every device, or a way out of the sandbox altogether. This plugin reads "
                  "what every installed app is allowed, including changes made with overrides, "
                  "and whether its runtime still gets security updates.\n\n"
                  "It reads only what is on this computer, and shows what each app can reach. It "
                  "does not judge how well an app is made, and changes nothing."),
    .why = N_("An app that may reach your whole home folder can read every file there, keys and "
              "passwords included. One that may leave its sandbox can do anything you can. "
              "Knowing which apps have that is the first step to deciding whether they should."),
    .about_parameters = NULL,
    .about_report = N_("The report lists every installed app with what it may reach.\n"
                       "\n"
                       "These are warnings:\n"
                       "• a way out of the sandbox\n"
                       "• the whole session or system bus\n"
                       "• an app that no longer gets updates\n"
                       "\n"
                       "These count as wide access:\n"
                       "• the whole home folder or the computer, to read or change\n"
                       "• X11 without Wayland\n"
                       "• every device\n"
                       "\n"
                       "Wide access is a warning when Flathub has not verified who publishes the "
                       "app, and a recommendation when it has. Without verification, someone "
                       "other than the developer is one more who can change what runs. The report "
                       "also notes whether an app downloads software from its vendor, and whether "
                       "Flathub has verified who publishes it. Each problem leads to what can be "
                       "done."),
    .icon = "gaudit-page-flatpak-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user flatpak quick",
    .home_probe = NULL,
    .home_tooltip = N_("See what each Flatpak app may reach"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user flatpak quick" },
    .home_title = N_("Flatpak"),
    .collection_line = gaudit_flatpak_line,
    .text_domain = GAUDIT_FLATPAK_DOMAIN,
    .wiki = "Flatpak",
    .fix_page = gaudit_flatpak_fix_page,
    .run_waiting = N_("Checking the Flatpak apps…"),
    .run_running = N_("Checking the Flatpak apps…"),
};
