/* SPDX-License-Identifier: GPL-3.0-only */
/* Backup in the GUI: checking its collection's lines, and the pages the
 * report's rows lead to. Texts are in the plugin's own text domain. */
#pragma once

#include <adwaita.h>

#include "backup.h"

G_BEGIN_DECLS

#define GAUDIT_BACKUP_DOMAIN "gaudit-backup"

gboolean gaudit_backup_line(const char *line, gboolean *last);
AdwNavigationPage *gaudit_backup_fix_page(const char *fix_id, GPtrArray *lines, guint item);

/* Copies to External Disks: its page in Backup's folder (gaudit-extstore-page.c). */
AdwNavigationPage *gaudit_backup_extstore_page(void);
/* Set Up a Backup, which page 2 shows in place of the report while no
 * backup is set up (gaudit-setup-first.c); see GauditTaskInfo.first. */
GtkWidget *gaudit_backup_first(GPtrArray *lines, GtkWidget *shown);
const char *gaudit_backup_tool_name(const char *id);

/* The program's own backup's controls, appended to box: how often, how
 * many, where, what is written, Undo and Apply. Shared by its page and
 * Set Up a Backup. */
void gaudit_backup_own_append(GtkWidget *box, const gaudit_bk_own_line *o);
const char *gaudit_backup_own_how(void);
const char *gaudit_backup_own_note(void);
/* Only the place, for a program that sets up the rest itself, appended
 * to box: changed is called while it is being chosen; the place chosen,
 * "" while none is; done: it can no longer be changed. */
void gaudit_backup_place_append(GtkWidget *box, void (*changed)(gpointer data), gpointer data);
const char *gaudit_backup_place(GtkWidget *box);
void gaudit_backup_place_done(GtkWidget *box);
/* Back Up Now, under the shield, when the program's own backup is set up. */
GtkWidget *gaudit_backup_actions(GPtrArray *lines);

G_END_DECLS
