/* SPDX-License-Identifier: GPL-3.0-only */
/* Firewall in the GUI: checking its collection's lines, and the pages
 * the report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_FIREWALL_DOMAIN "gaudit-firewall"

/* One line of the collection, strictly: "gaudit-orchestrator firewall
 * quick", or the helper's (firewall ...) line joined to it; *last for the
 * collection's own end. */
gboolean gaudit_firewall_line(const char *line, gboolean *last);

/* The fix the report names: "enable" or "ipv6" for the program at item,
 * "choose" (item: the end line) for choosing a firewall. */
AdwNavigationPage *gaudit_firewall_fix_page(const char *fix_id, GPtrArray *lines, guint item);

/* The rows at the end of the report's Places group, to change the list there. */
GtkWidget *gaudit_firewall_group_edit(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                     AdwPreferencesGroup *group);

/* The Set Up section until a firewall is switched on; NULL then. */
GtkWidget *gaudit_firewall_setup(GPtrArray *lines);
extern const char *const gaudit_firewall_setup_fixes[];

G_END_DECLS
