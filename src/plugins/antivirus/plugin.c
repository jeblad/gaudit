/* SPDX-License-Identifier: GPL-3.0-only */
/* The Antivirus plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-antivirus.h"
#include "gaudit-plugins.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_antivirus = {
    .id = "core.antivirus",
    .title = N_("Antivirus"),
    .summary = N_("Checks that an antivirus program is there, kept up to date, and scans."),
    .details = N_("An antivirus program finds known harmful files by their signatures. This "
                  "plugin checks:\n"
                  "• that one is installed (ClamAV, which the distributions ship)\n"
                  "• that its signatures are kept up to date\n"
                  "• whether files are scanned on a schedule or as they are opened\n"
                  "• whether a program to scan with is installed\n"
                  "\n"
                  "It reads how ClamAV is set up, and changes nothing unless you ask it to. It "
                  "never runs scans itself, but it can set up a scan of your home folder that "
                  "ClamAV runs on a schedule, and shows what the last one found."),
    .why = N_("Signatures that are not kept up to date leave new threats unknown. An antivirus "
              "program that never scans finds nothing. A green result means no signs were found, "
              "not that the computer is clean."),
    .about_parameters = NULL,
    .about_report = N_("The report says:\n"
                       "• whether ClamAV is installed\n"
                       "• how old its signatures are\n"
                       "• what keeps them up to date\n"
                       "• which scans are set up\n"
                       "• whether a program to scan with is there\n"
                       "\n"
                       "These are warnings:\n"
                       "• no antivirus program\n"
                       "• no signatures\n"
                       "• signatures older than a week\n"
                       "• nothing to keep them up to date\n"
                       "• files found in the last scan the program set up\n"
                       "\n"
                       "These are recommendations:\n"
                       "• no scheduled scan\n"
                       "• no program to scan with"),
    .icon = "gaudit-page-antivirus-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user antivirus quick",
    .home_probe = NULL,
    .home_tooltip = N_("See how the antivirus program is set up"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user antivirus quick" },
    .home_title = N_("Antivirus"),
    .collection_line = gaudit_antivirus_line,
    .text_domain = GAUDIT_ANTIVIRUS_DOMAIN,
    .wiki = "Antivirus",
    .fix_page = gaudit_antivirus_fix_page,
    .group_edit = gaudit_antivirus_group_edit,
    .setup = gaudit_antivirus_setup,
    .setup_fixes = gaudit_antivirus_setup_fixes,
    .actions = gaudit_antivirus_actions,
    .run_waiting = N_("Checking the antivirus…"),
    .run_running = N_("Checking the antivirus…"),
};
