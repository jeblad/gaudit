/* SPDX-License-Identifier: GPL-3.0-only */
/* View: presents verdicts. Holds no security logic. */
#pragma once

#include <adwaita.h>

#include "gaudit-session.h"

#include "gaudit/model.h"
#include "gaudit/run.h"

G_BEGIN_DECLS

#define GAUDIT_TYPE_WINDOW (gaudit_window_get_type())
G_DECLARE_FINAL_TYPE(GauditWindow, gaudit_window, GAUDIT, WINDOW, AdwApplicationWindow)

GauditWindow *gaudit_window_new(GtkApplication *app);

/* The user/administrator switch before the title follows the helper. */
void gaudit_window_set_elevated(GauditWindow *self, gboolean elevated);

/* The summary on Home: begin shows it as being found out, finish gives
 * the overall verdict from the model. */
void gaudit_window_begin_status(GauditWindow *self);
void gaudit_window_finish_status(GauditWindow *self, gaudit_verdict worst);

/* Home's tasks above Quick (home_level), run by the controller when the
 * user picks a level or switches to administrator. The chosen level;
 * running shows a task's row as being checked, failed says why a run gave
 * nothing (GAUDIT_RUN_OK: another run was under way). */
#define GAUDIT_WINDOW_MAX_TASKS 16
guint gaudit_window_home_level(GauditWindow *self);
void gaudit_window_task_running(GauditWindow *self, gsize task_index);
void gaudit_window_task_failed(GauditWindow *self, gsize task_index, gaudit_run_status status);

/* gAudit checking itself, a row of "This computer" at Thorough: passed as
 * the task index to the three above, it is that row's state. */
#define GAUDIT_WINDOW_SELF G_MAXSIZE

/* Its result (kind GAUDIT_RESULT_SELF), kept for the session. */
void gaudit_window_self_report(GauditWindow *self, const GauditRunResult *result);

/* Its run waits for administrator rights, or no longer does. */
void gaudit_window_task_waiting(GauditWindow *self, gsize task_index, gboolean waiting);

/* A check that needs administrator rights, waiting its turn in the
 * helper's queue after the check titled behind (translated); NULL: its
 * turn has come. */
void gaudit_window_task_queued(GauditWindow *self, gsize task_index, const char *behind);

/* The plugin task_id's page at level, searching anew: the level set in
 * the header bar without running any other report. defer_home: Home's
 * reports at the level run only once Home is gone to (gAudit opened from
 * a notification for this one plugin). */
void gaudit_window_open_search(GauditWindow *self, const char *task_id, guint level, gboolean defer_home);

/* What waits for administrator rights, said on each page's banner with
 * Unlock…; NULL while nothing waits. */
void gaudit_window_set_wanted(GauditWindow *self, const char *text);

/* A result of a task shown on Home, kept for the rest of the session: its
 * row then shows the verdict and what was found. rows (GauditHomeRow, may
 * be NULL): a plugin's condensate of what fails, one row each, copied. */
void gaudit_window_task_report(GauditWindow *self, gsize task_index, gaudit_verdict verdict,
                               const char *title, GPtrArray *rows);

/* A short in-app message at the bottom of the window. */
void gaudit_window_toast(GauditWindow *self, const char *text);
/* A warning (something did not go as asked): it stays until the user
 * closes it, so it is not missed. */
void gaudit_window_toast_warning(GauditWindow *self, const char *text);

/* The summary at the top of Home, after a result came in. */
void gaudit_window_set_worst(GauditWindow *self, gaudit_verdict worst);

/* --- Going to a page -------------------------------------------------------
 *
 * The window keeps a history of the pages the user has gone to, as a web
 * browser does: Back and Forward in the content's header bar walk it, and
 * going to a page from one further back takes away what lay forward, so
 * there are never two ways forward from one step. The content shows one
 * page at a time, so no page has a back button of its own. */

/* page, which the user goes to from the widget from (a fix, information):
 * in the window, the next step of its history; elsewhere pushed on from's
 * navigation view. Takes page's floating reference. */
void gaudit_window_open_page(GtkWidget *from, AdwNavigationPage *page);

/* How page is made again when the history comes back to it, so it shows
 * what is so then and starts from the beginning: the plugin task_id's fix
 * fix_id for the collection line line, found again, byte for byte, in the
 * task's latest collection. While the line is not there, the step is not
 * gone to and its button is gray: the page would show what is no longer
 * so, or another item. A page with no way to be made again is shown as it
 * was left. */
void gaudit_window_page_from_fix(AdwNavigationPage *page, const char *task_id, const char *fix_id,
                                 const char *line);
/* Made again by make, which needs nothing (a setup page). */
void gaudit_window_page_from_maker(AdwNavigationPage *page, AdwNavigationPage *(*make)(void));
/* Made again as the help's page name; while the help does not have it, as
 * it was built, the step is not gone to. */
void gaudit_window_page_from_help(AdwNavigationPage *page, const char *name);

G_END_DECLS
