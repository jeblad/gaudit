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

/* The switch's disc in the accent color, while any check waits for it. */
void gaudit_window_set_attention(GauditWindow *self, gboolean on);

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
/* A toast that a run waits for administrator rights, one per key (the
 * run's command): no time limit, so it stays until the user closes it or
 * it is withdrawn, for one key or every one (key NULL). */
void gaudit_window_admin_toast(GauditWindow *self, const char *key, const char *text);
void gaudit_window_admin_toast_withdraw(GauditWindow *self, const char *key);

/* The summary at the top of Home, after a result came in. */
void gaudit_window_set_worst(GauditWindow *self, gaudit_verdict worst);

G_END_DECLS
