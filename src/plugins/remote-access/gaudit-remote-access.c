/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n-lib.h>
#include <string.h>

#include "gaudit-lock-page.h"
#include "gaudit-remote-access.h"
#include "remote-access.h"

/* The plugin's own texts. */
#define P_(s) g_dgettext(GAUDIT_REMOTE_ACCESS_DOMAIN, s)

gboolean gaudit_remote_access_line(const char *line, gboolean *last)
{
    *last = gaudit_ra_parse_end(line, NULL) == 0;
    return *last || gaudit_ra_parse_desktop(line, NULL) == 0 || gaudit_ra_parse_lock(line, NULL) == 0;
}

/* --- Locked until needed (John, 2026-11-21) ----------------------------------
 *
 * The shared page (gaudit-lock-page.c), with this plugin's texts. Remote
 * Desktop is the user's own, by the orchestrator, no password; Remote
 * Login the system's, through the helper and the switch. */

static AdwNavigationPage *lock_page(GPtrArray *lines, guint item)
{
    gaudit_ra_lock l;
    if (lines == NULL || item >= lines->len || gaudit_ra_parse_lock(g_ptr_array_index(lines, item), &l) != 0
        || l.locked == 2)
        return NULL;
    gboolean locked = l.locked == 1;
    gboolean login = strcmp(l.id, "remote-login") == 0;
    const char *what =
        !login ? (locked ? P_("Remote Desktop shares the session you are already logged in to. It is "
                              "locked: nothing can start it, not Settings nor another program, so no one "
                              "can see or control this desktop from elsewhere.")
                         : P_("Remote Desktop shares the session you are already logged in to. "
                              "Another computer sees what is on your screen. Where it is allowed, "
                              "it also controls it as you, with everything you are logged in to."))
               : (locked ? P_("Remote Login makes a new session for whoever logs in from the network. It "
                              "is locked: no one can log in to this computer that way.")
                         : P_("Remote Login makes a new session for whoever logs in from the network: "
                              "someone gives a user name and password, and gets a desktop of their own "
                              "on this computer, one that does not show on your screen. This program is "
                              "for the computer in front of you, not one run from elsewhere."));
    const char *how =
        locked ? P_("Unlocking lets Settings and other programs start it again; it starts nothing by "
                    "itself.")
               : P_("Locking it until you have a clear need for it is recommended: it is then "
                    "stopped, and nothing can start it, until it is unlocked here. Nothing else is "
                    "changed.");
    const char *note =
        login ? P_("It is the system's service, so the switch in the header bar asks for the "
                   "administrator password.")
              : P_("The program runs systemctl --user for this service only, as you and with no "
                   "password. It also stops the service if it was started some other way. Run by "
                   "hand, its program can still be started.");
    GauditLockSpec spec = {
        .task_id = "core.remote-access", .locked = locked, .unit = "gnome-remote-desktop.service",
        .helper_lock = login ? "run service-lock gnome-remote-desktop.service" : NULL,
        .helper_unlock = login ? "run service-unlock gnome-remote-desktop.service" : NULL,
        .mode = "remote", .id = l.id,
        .title = login ? P_("Lock Remote Login") : P_("Lock Remote Desktop"),
        .what = what, .how = how, .note = note,
    };
    return gaudit_lock_page_new(&spec);
}

AdwNavigationPage *gaudit_remote_access_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id != NULL && strcmp(fix_id, "lock") == 0)
        return lock_page(lines, item);
    return NULL;
}
