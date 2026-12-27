/* SPDX-License-Identifier: GPL-3.0-only */
/* Page 2 for a task: starts the run through the orchestrator, shows its
 * progress and then the result. The run goes on if the page is left. */
#pragma once

#include <adwaita.h>

#include "gaudit-session.h"
#include "gaudit-task.h"

G_BEGIN_DECLS

AdwNavigationPage *gaudit_run_page_new(const GauditTaskInfo *task);

/* The run that made the task's cached collection, again, with the
 * parameters as they are now; without a cache, the full run. For Reload. */
AdwNavigationPage *gaudit_run_page_again(const GauditTaskInfo *task);

/* The task's report at level (one level for Home and
 * the plugins' pages): from the collection kept for that level, or a new
 * one; NULL when the task has no report at any level. */
AdwNavigationPage *gaudit_level_report_page_new(const GauditTaskInfo *task, guint level);

/* The same, always collected anew: Update, after the parameters changed. */
AdwNavigationPage *gaudit_level_report_page_fresh(const GauditTaskInfo *task, guint level);

/* The same for Search, after the parameters changed: a run under way with
 * other parameters is stopped and this one started, without asking. */
AdwNavigationPage *gaudit_level_report_page_search(const GauditTaskInfo *task, guint level);

/* Page 2 for the task's run under way (Home's, or a full one), showing its
 * result when it is done; NULL when none runs. */
AdwNavigationPage *gaudit_run_page_follow(const GauditTaskInfo *task);

/* The report from the task's cached collection, without collecting again.
 * NULL if nothing is cached. */
AdwNavigationPage *gaudit_cached_report_page_new(const GauditTaskInfo *task);

/* A result in one translated line, e.g. "No changed package files found".
 * Free with g_free. */
char *gaudit_run_result_title(const GauditRunResult *result);

G_END_DECLS
