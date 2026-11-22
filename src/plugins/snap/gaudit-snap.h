/* SPDX-License-Identifier: GPL-3.0-only */
/* Snap in the GUI: checking its collection's lines, and the pages the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_SNAP_DOMAIN "gaudit-snap"

gboolean gaudit_snap_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_snap_fix_page(const char *fix_id, GPtrArray *lines, guint item);

G_END_DECLS
