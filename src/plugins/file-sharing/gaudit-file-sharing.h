/* SPDX-License-Identifier: GPL-3.0-only */
/* File Sharing in the GUI: checking its collection's lines, and the pages
 * the report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_FILE_SHARING_DOMAIN "gaudit-file-sharing"

gboolean gaudit_file_sharing_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_file_sharing_fix_page(const char *fix_id, GPtrArray *lines, guint item);

G_END_DECLS
