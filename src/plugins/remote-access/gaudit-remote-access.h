/* SPDX-License-Identifier: GPL-3.0-only */
/* Remote Access in the GUI: checking its collection's lines, and its fix
 * pages. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_REMOTE_ACCESS_DOMAIN "gaudit-remote-access"

/* One line of "gaudit-orchestrator remote", strictly; *last for the end. */
gboolean gaudit_remote_access_line(const char *line, gboolean *last);

/* The fix the report names: "lock" for the service at item in lines. */
AdwNavigationPage *gaudit_remote_access_fix_page(const char *fix_id, GPtrArray *lines, guint item);

G_END_DECLS
