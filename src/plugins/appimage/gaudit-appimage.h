/* SPDX-License-Identifier: GPL-3.0-only */
/* AppImages in the GUI: checking its collection's lines, and the page the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_APPIMAGE_DOMAIN "gaudit-appimage"

gboolean gaudit_appimage_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_appimage_fix_page(const char *fix_id, GPtrArray *lines, guint item);

G_END_DECLS
