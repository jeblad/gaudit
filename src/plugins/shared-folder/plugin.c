/* SPDX-License-Identifier: GPL-3.0-only */
/* The Shared Folders plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. Who on the network can
 * read and write files here; began as the proof of concept for the known
 * folders (the public share folder). Services that let another computer
 * see, control or log in to this one are Remote Access'.
 * */
#include "config.h"

#include "gaudit-plugins.h"
#include "gaudit-shared-folder.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_shared_folder = {
    .id = "core.shared-folder",
    .title = N_("Shared Folders"),
    .summary = N_("Finds what shares folders on the local network, and the folder meant for "
                  "sharing."),
    .details = N_("Shared Folders is about sharing on the local network: folders and services "
                  "that other computers on the same network can reach. Whether they can also be "
                  "reached from outside depends on the router and any firewall beyond it, which "
                  "the program does not see.\n\n"
                  "A desktop that follows the usual standard has one folder for what you share "
                  "with others on the local network, called Public in English. Its name follows "
                  "the language you had when you first logged in, so after a change of language "
                  "there can be two, such as Offentlig and Public, and it becomes unclear which "
                  "one is shared.\n\n"
                  "Shared Folders finds the folder in use and every other folder in your home "
                  "folder with a name it could have had, in any language and from older "
                  "versions. It also looks for what shares folders, and how: Samba, including "
                  "the sharing you do from the file manager, GNOME Sharing, media sharing, NFS, "
                  "FTP, and web servers you have started yourself. It needs no "
                  "password.\n\n"
                  "It can tidy a duplicate: move what is in it into the folder in use, never "
                  "replacing anything, and remove it once it is empty. It never deletes files, "
                  "and changes nothing while something shares one of the folders."),
    .why = N_("What is in a shared folder can be read by others on the same network, at home "
              "or on a café's Wi-Fi. With two folders for the same thing, it is easy to put a "
              "file in the one that is shared when you meant the other, or the other way "
              "round. Sharing is often switched on without people knowing it."),
    .about_parameters = N_("There is nothing to set yet. Later you will be asked which folder you "
                           "mean to use for sharing, and whether the sharing found is intentional."),
    .about_report = N_("The report shows the folder in use for sharing, the other folders that "
                       "look like it, and what shares folders on this computer. A folder that "
                       "looks like it leads to a page that can tidy it.\n\nIt also looks in them "
                       "for files that look like secrets, such as keys and stored logins, put "
                       "there by mistake. In a folder shared on the local network, such a file is "
                       "a warning. In a folder for sharing that nothing shares now, it is a "
                       "recommendation. From the Thorough level, every other folder a service "
                       "shares is searched too. A folder on another disk, a network folder or a "
                       "link is not searched."),
    .icon = "gaudit-page-shared-folder-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user shared full",
    /* Thorough also searches every folder a service shares for secrets. */
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user shared quick",
                       [GAUDIT_LEVEL_THOROUGH] = "user shared full" },
    .home_title = N_("Shared folders"),
    .home_tooltip = N_("See what shares folders, and the folder for sharing"),
    .collection_line = gaudit_shared_folder_line,
    .text_domain = GAUDIT_SHARED_FOLDER_DOMAIN,
    .wiki = "Shared-Folders",
    .fix_page = gaudit_shared_folder_fix_page,
    .run_waiting = N_("Checking your folders…"),
    .run_running = N_("Checking your folders…"),
};
