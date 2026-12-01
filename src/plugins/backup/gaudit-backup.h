/* SPDX-License-Identifier: GPL-3.0-only */
/* Backup in the GUI: checking its collection's lines, and the pages the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

#define GAUDIT_BACKUP_DOMAIN "gaudit-backup"

gboolean gaudit_backup_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_backup_fix_page(const char *fix_id, GPtrArray *lines, guint item);

/* Copies to External Disks: its page in Backup's folder (gaudit-extstore-page.c). */
AdwNavigationPage *gaudit_backup_extstore_page(void);
/* The Set Up section until a backup is up to date; NULL then. */
GtkWidget *gaudit_backup_setup(GPtrArray *lines);
extern const char *const gaudit_backup_setup_fixes[];
/* Back Up Now, under the shield, when the program's own backup is set up. */
GtkWidget *gaudit_backup_actions(GPtrArray *lines);

G_END_DECLS
