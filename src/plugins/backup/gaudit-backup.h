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
AdwNavigationPage *gaudit_backup_extstore_page(gboolean cloud);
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

/* The disks of the secondary copies, changed in their own group of the
 * report (edit xs-disks): named, added, taken out of the rotation. As
 * GauditReportEditFn; recollect is called after every change. */
GtkWidget *gaudit_backup_xs_disks_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep, AdwPreferencesGroup *group,
                                       void (*recollect)(gpointer));
/* The folders the secondary copies take only (exclude FALSE) or leave out,
 * changed in their own group of the report (edit xs-include, xs-exclude). */
GtkWidget *gaudit_backup_xs_folders_edit(gboolean exclude, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                         AdwPreferencesGroup *group, void (*recollect)(gpointer));
/* How many copies are kept in the cloud folder, changed in its own group of
 * the report (edit xs-cloud): one more, or one fewer. */
GtkWidget *gaudit_backup_xs_cloud_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep, AdwPreferencesGroup *group,
                                       void (*recollect)(gpointer));
/* GauditTaskInfo.group_edit for Backup. */
GtkWidget *gaudit_backup_group_edit(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                    AdwPreferencesGroup *group);

#include "gaudit/run.h"

/* A disk for the secondary copies kept from the account (keep TRUE), or
 * no longer, through the helper (xs-set.h): run xs-disk-add or -remove,
 * which waits for the administrator switch. To be kept it is unmounted
 * first, as the user, since afterwards nothing on the account can. done
 * gets the run's status and the register's result ("written", …), or
 * "busy" when it could not be unmounted, or "error". */
typedef void (*GauditXsKeptDone)(gaudit_run_status status, const char *result, gpointer data);
void gaudit_backup_xs_keep(const char *uuid, gboolean keep, GauditXsKeptDone done, gpointer data);
/* Whether that result is the change made, or nothing to make. */
gboolean gaudit_backup_xs_kept_good(const char *result);
/* What to say of it; NULL when all is well. */
const char *gaudit_backup_xs_kept_text(gaudit_run_status status, const char *result, gboolean keep);
