/* SPDX-License-Identifier: GPL-3.0-only */
/* The File Sharing plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-file-sharing.h"
#include "gaudit-plugins.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_file_sharing = {
    .id = "core.file-sharing",
    .title = N_("File Sharing"),
    .summary = N_("Finds programs that share files with strangers on the internet, and who can control them."),
    .details = N_("File Sharing checks programs that share files directly between your computer "
                  "and others on the internet, without a service in between, for as long as they "
                  "run. This includes programs such as qBittorrent, Transmission, Deluge and "
                  "Nicotine+, which often start at login. Tools for sending files directly to one "
                  "person at a time, such as Warp or LocalSend, are listed separately: they do "
                  "not share anything on their own.\n"
                  "\n"
                  "For each program, this plugin checks:\n"
                  "• whether it is running and starts at login\n"
                  "• whether it opens a port in the router by itself\n"
                  "• who can control it from the network\n"
                  "• which folders it shares\n"
                  "\n"
                  "It also finds tunnels that expose services on this computer to the internet. "
                  "It only reads the programs' settings and which ones are running, and changes "
                  "nothing. It never looks at which files are downloaded or shared, only which "
                  "folders."),
    .why = N_("A program that shares with strangers is reachable by them. One that can be "
              "controlled from the network without a password can be made to do anything it can. "
              "Knowing which run, and how they are set up, is the first step to deciding whether "
              "that is what you want."),
    .about_parameters = NULL,
    .about_report = N_("The report lists the programs found and how each is set up.\n"
                       "\n"
                       "These are warnings:\n"
                       "• control from the network without a password, or with one everyone can "
                       "look up\n"
                       "• a tunnel to the internet\n"
                       "• a secret in what is shared\n"
                       "\n"
                       "These are recommendations:\n"
                       "• control with a password\n"
                       "• a port opened in the router by the program\n"
                       "• folders chosen to share\n"
                       "\n"
                       "At the Thorough level, what is shared is also searched for files that "
                       "look like secrets."),
    .icon = "gaudit-page-file-sharing-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user p2p full",
    .home_probe = NULL,
    .home_tooltip = N_("See which programs share files, and how"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user p2p quick", [GAUDIT_LEVEL_THOROUGH] = "user p2p full" },
    .home_title = N_("File Sharing"),
    .collection_line = gaudit_file_sharing_line,
    .text_domain = GAUDIT_FILE_SHARING_DOMAIN,
    .wiki = "File-Sharing",
    .fix_page = gaudit_file_sharing_fix_page,
    .run_waiting = N_("Looking for file sharing programs…"),
    .run_running = N_("Looking for file sharing programs…"),
};
