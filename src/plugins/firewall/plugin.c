/* SPDX-License-Identifier: GPL-3.0-only */
/* The Firewall plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-firewall.h"
#include "gaudit-plugins.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_firewall = {
    .id = "core.firewall",
    .title = N_("Firewall"),
    .summary = N_("Checks that a firewall is actually filtering incoming network traffic."),
    .details = N_("A firewall decides which connections from other computers may reach this one. "
                  "Having a firewall program installed is not enough: it also has to be switched "
                  "on. The Quick level looks at how the firewall programs are set up; Normal and "
                  "above look at the rules the system is using right now, whichever program set "
                  "them up, for both IPv4 and IPv6.\n\nReading the rules needs the administrator "
                  "password, because only the administrator may look at them. It only reads; it "
                  "changes nothing."),
    .why = N_("Programs that wait for connections from other computers can be reached by "
              "anyone on the same network, at home or on a café's Wi-Fi. A firewall keeps "
              "out what you have not allowed, including connections to programs started later."),
    .about_parameters = NULL,
    .about_report = N_("The report shows whether incoming traffic is filtered, for both IPv4 and "
                       "IPv6, which firewall programs are installed and switched on, and "
                       "how many services listen for connections from the network. A problem "
                       "leads on to what to do about it. Without the rules, the report says "
                       "only how the programs are set up."),
    .icon = "gaudit-page-firewall-symbolic",
    .capabilities = NULL,  /* reads the kernel's rules: nothing to install */
    .params = NULL,
    .n_params = 0,
    /* How the programs are set up as the user, then the rules in the
     * helper, as one collection. */
    .run_command = "user firewall quick then run firewall",
    .home_probe = NULL,
    .home_tooltip = N_("Check the firewall"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user firewall quick",
                       /* under a second, and the password */
                       [GAUDIT_LEVEL_NORMAL] = "user firewall quick then run firewall" },
    .home_title = N_("Firewall"),
    .collection_line = gaudit_firewall_line,
    .text_domain = GAUDIT_FIREWALL_DOMAIN,
    .wiki = "Firewall",
    .fix_page = gaudit_firewall_fix_page,
    .group_edit = gaudit_firewall_group_edit,
    /* No firewall: Set Up on its page (the services to let
     * in are rows of its report, each with its page). */
    .setup = gaudit_firewall_setup,
    .setup_fixes = gaudit_firewall_setup_fixes,
    .run_waiting = N_("Reading the firewall rules needs the administrator password."),
    .run_running = N_("Checking the firewall…"),
};
