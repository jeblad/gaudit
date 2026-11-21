/* SPDX-License-Identifier: GPL-3.0-only */
/* Flatpak in the GUI: checking its collection's lines, and the pages the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_FLATPAK_DOMAIN "gaudit-flatpak"

gboolean gaudit_flatpak_line(const char *line, gboolean *last);

/* "reach" (what it may reach, and the overrides that take it away), "gone"
 * (no longer offered by its source), "eol",
 * "extra" and "unverified", for the app at item. */
AdwNavigationPage *gaudit_flatpak_fix_page(const char *fix_id, GPtrArray *lines, guint item);

G_END_DECLS
