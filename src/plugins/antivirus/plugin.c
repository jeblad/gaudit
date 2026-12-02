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
    .details = N_("An antivirus program finds known harmful files by their signatures. This plugin "
                  "checks that one is installed (ClamAV, which the distributions ship), that its "
                  "signatures are kept up to date, whether files are scanned on a schedule or as they "
                  "are opened, and whether a program to scan with is installed.\n\n"
                  "It reads how ClamAV is set up, and changes nothing unless you ask it to. It never "
                  "scans itself, but it can set up a scan of your home folder that ClamAV runs on a "
                  "schedule, and shows what the last one found."),
    .why = N_("Signatures that are not kept up to date leave new threats unknown, and an antivirus "
              "program that never scans finds nothing. A green result means no signs were found, not "
              "that the computer is clean."),
    .about_parameters = NULL,
    .about_report = N_("The report says whether ClamAV is installed, how old its signatures are, "
                       "what keeps them up to date, which scans are set up, and whether a program "
                       "to scan with is there. These are warnings: no antivirus program, no "
                       "signatures, signatures older than a week, nothing to keep them up to "
                       "date, and files found in the last scan the program set up. These are "
                       "recommendations: no scheduled scan and no program to scan with."),
    .icon = "gaudit-bug-symbolic",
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
    .fix_page = gaudit_antivirus_fix_page,
    .setup = gaudit_antivirus_setup,
    .setup_fixes = gaudit_antivirus_setup_fixes,
    .actions = gaudit_antivirus_actions,
    .run_waiting = N_("Checking the antivirus…"),
    .run_running = N_("Checking the antivirus…"),
};
