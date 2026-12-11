/* SPDX-License-Identifier: GPL-3.0-only */
/* Antivirus in the GUI: checking its collection's lines, and the pages the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_ANTIVIRUS_DOMAIN "gaudit-antivirus"

gboolean gaudit_antivirus_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_antivirus_fix_page(const char *fix_id, GPtrArray *lines, guint item);
/* The last rows of the group User-Mounted Disks (GauditTaskInfo's group_edit). */
GtkWidget *gaudit_antivirus_group_edit(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                       AdwPreferencesGroup *group);
/* The Set Up section until ClamAV is set up and works; NULL then. */
GtkWidget *gaudit_antivirus_setup(GPtrArray *lines);
/* The fixes Set Up does while it shows. */
extern const char *const gaudit_antivirus_setup_fixes[];
/* Scan Now, under the shield, when the program's own scan is set up. */
GtkWidget *gaudit_antivirus_actions(GPtrArray *lines);

G_END_DECLS
