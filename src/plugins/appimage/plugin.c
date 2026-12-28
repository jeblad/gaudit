/* SPDX-License-Identifier: GPL-3.0-only */
/* The AppImages plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-appimage.h"
#include "gaudit-plugins.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_appimage = {
    .id = "core.appimage",
    .title = N_("AppImage"),
    .summary = N_("Finds AppImages and says how old each is."),
    .details = N_("An AppImage is a program in a single file that you download and run. This plugin "
                  "looks for AppImages in the places they are usually kept, reads when each was "
                  "built, and says which are old. It never runs one.\n"
                  "\n"
                  "It reads the files only and asks nobody over the network. It changes nothing."),
    .why = N_("Nothing updates an AppImage, and nothing checks it for you. It carries its own copies "
              "of the libraries it needs, which grow old, and it runs with all your rights. The older "
              "it is, the more fixes it has missed."),
    .about_parameters = NULL,
    .about_report = N_("The report lists every AppImage the program found, and shows when each was "
                       "built. The age is that of your copy, read from inside the file, not of the "
                       "app.\n"
                       "\n"
                       "This is how each is judged:\n"
                       "• under six months: only a fact\n"
                       "• six months or more: a recommendation to update, since a new version should "
                       "be out\n"
                       "• a year or more: a warning that the app seems abandoned, or that the copy is "
                       "an old one\n"
                       "• not readable: the age is not known\n"
                       "\n"
                       "An AppImage can carry its own update information, and the report then says so. "
                       "The program never runs it, since it knows nothing about the app inside and "
                       "there is no signature to check. Running it is your own responsibility."),
    .icon = "gaudit-page-appimage-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user appimage quick",
    .home_probe = NULL,
    .home_tooltip = N_("See which AppImages are old"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user appimage quick" },
    .home_title = N_("AppImage"),
    .collection_line = gaudit_appimage_line,
    .text_domain = GAUDIT_APPIMAGE_DOMAIN,
    .wiki = "AppImage",
    .fix_page = gaudit_appimage_fix_page,
    .run_waiting = N_("Looking for AppImages…"),
    .run_running = N_("Looking for AppImages…"),
};
