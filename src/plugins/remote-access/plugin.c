/* SPDX-License-Identifier: GPL-3.0-only */
/* The Remote Access plugin's description, in C until the plugin
 * description format exists; it then moves to it, marked core. Services
 * that let another computer see, control or log in to this one,
 * apart from Shared Folders, which is about files. */
#include "config.h"

#include "gaudit-plugins.h"
#include "gaudit-remote-access.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_remote_access = {
    .id = "core.remote-access",
    .title = N_("Remote Access"),
    .summary = N_("Finds what lets another computer see, control or log in to this one."),
    .details = N_("Remote Access is about reaching this computer from another one: seeing or "
                  "controlling its desktop, or logging in to it over the network. The firewall "
                  "decides who can reach such a service at all. This plugin checks how anyone who "
                  "reaches it must prove who they are.\n\nIt looks at two things in GNOME. Remote "
                  "Desktop shares the session you are already logged in to. Remote Login makes a "
                  "new session for whoever logs in from the network. It needs no password.\n\n"
                  "Each of them can be locked until you need it, so nothing can start it, not "
                  "Settings nor another program. Locking changes nothing else, and unlocking "
                  "starts nothing by itself."),
    .why = N_("Whoever is let in this way sees or does what you can: as you, with everything you "
              "are logged in to. Or they get a desktop of their own under an account on this "
              "computer. While someone is connected, this program cannot tell them from you. Such "
              "services are often switched on once, for a reason, and then forgotten."),
    .about_parameters = N_("There is nothing to set."),
    .about_report = N_("The report shows, for each way in, whether it is switched on, can be "
                       "started, or is locked. One that is switched on is a warning. One that can "
                       "be started but is not locked is a recommendation to lock it until you "
                       "need it. Each leads to a page that locks or unlocks it."),
    .icon = "gaudit-page-remote-access-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user remote quick",
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user remote quick" },
    .home_title = N_("Remote access"),
    .home_tooltip = N_("See what lets another computer in"),
    .collection_line = gaudit_remote_access_line,
    .text_domain = GAUDIT_REMOTE_ACCESS_DOMAIN,
    .wiki = "Remote-Access",
    .fix_page = gaudit_remote_access_fix_page,
    .run_waiting = N_("Looking for remote access…"),
    .run_running = N_("Looking for remote access…"),
};
