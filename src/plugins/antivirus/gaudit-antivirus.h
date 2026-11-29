/* SPDX-License-Identifier: GPL-3.0-only */
/* Antivirus in the GUI: checking its collection's lines, and the pages the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_ANTIVIRUS_DOMAIN "gaudit-antivirus"

gboolean gaudit_antivirus_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_antivirus_fix_page(const char *fix_id, GPtrArray *lines, guint item);
/* The Set Up section when no antivirus program is installed; NULL otherwise. */
GtkWidget *gaudit_antivirus_setup(GPtrArray *lines);

G_END_DECLS
