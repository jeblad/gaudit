/* SPDX-License-Identifier: GPL-3.0-only */
/* The Private Files plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-plugins.h"
#include "gaudit-private-files.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_private_files = {
    .id = "core.private-files",
    .title = N_("Private Files"),
    .summary = N_("Searches your home folder for keys, passwords and other secrets that others "
                  "could read."),
    .details = N_("Private Files looks for secrets in your home folder: private keys, password "
                  "databases and stored logins, wherever they are. An example is a key copied to "
                  "the desktop. For each one it looks at who besides you can read it, taking every "
                  "folder on the way into account. A secret only you can read is normal: your SSH "
                  "keys are an example. One others can read is a warning.\n\nAt the Quick level "
                  "it goes by file names only. The Normal level also reads the start of files, to "
                  "recognize a key whatever it is called. The Thorough level also searches caches, "
                  "and the network folders mounted in your home folder by file name only.\n\nIt never shows the "
                  "content of a file, and keeps nothing: the list lives on screen only. It needs no "
                  "password. It changes nothing unless you ask it to fix a file, and then only "
                  "takes others' access away."),
    .why = N_("A key or password file others can read can be copied without you noticing. It "
              "gives access to what it protects: servers you log in to, your accounts, your "
              "passwords. Old copies count too: a key from a machine you no longer use may still "
              "open a server today."),
    .about_parameters = N_("Also Look For: file names you want looked for besides the program's "
                           "own, such as id_rsa or *.env. They are found by name only, never by "
                           "what is in them, at every level and wherever that level searches. Show "
                           "Up To says how many of the files they find the report lists; the rest "
                           "are on a page of their own.\n\nRead Files Up To: from the Normal "
                           "level, files up to this size have their start read, to recognize a key "
                           "in a file of any name. Larger files are recognized by name only, "
                           "unless All is chosen. A lower limit is faster on large disks; even the "
                           "lowest covers every real key file."),
    .about_report = N_("The report lists the secrets found: private keys, password databases and "
                       "stored logins, grouped by who besides you can read them. Each one others "
                       "can read is marked with a warning and leads on to a fix that makes it "
                       "readable by you only. Those only you can read are listed so you know "
                       "where they are.\n\n"
                       "The notes at the end say what the search left out, and where it stopped "
                       "before the end."),
    .icon = "gaudit-page-private-files-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user secrets thorough",
    .home_probe = "status.private-files",
    .home_tooltip = N_("Search your whole home folder"),
    /* Every level searches the whole home folder: Quick by name only,
     * Normal reading the start of files too (about 10 s on a large one),
     * Thorough with caches and network folders. */
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user secrets quick",
                       [GAUDIT_LEVEL_NORMAL] = "user secrets normal",
                       [GAUDIT_LEVEL_THOROUGH] = "user secrets thorough" },
    .home_title = N_("Secrets in your home folder"),
    .collection_line = gaudit_private_files_line,
    .text_domain = GAUDIT_PRIVATE_FILES_DOMAIN,
    .wiki = "Private-Files",
    .param_read_limit = TRUE,
    .param_look_for = TRUE,
    .fix_page = gaudit_private_files_fix_page,
    .schedule = gaudit_private_files_schedule,
    .run_waiting = N_("Searching your home folder…"),
    .run_running = N_("Searching… Large folders can take a long time."),
};
