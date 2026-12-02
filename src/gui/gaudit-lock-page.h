/* SPDX-License-Identifier: GPL-3.0-only */
/* A service locked until it is needed (John, 2026-11-21): one page for
 * every plugin that locks one (Shared Folders, Remote Access). The service
 * is masked, so nothing starts it: not Settings, not a program over D-Bus,
 * not the computer. The action is the change from the state the page
 * opened with (Lock, or Unlock), to the right, in the accent colour, as the
 * default; Undo, its opposite, plain, to the far left. The user's own
 * services by the orchestrator as the user, no password; the system's
 * through the helper and the switch. Then the plugin's collection runs
 * again, so the report and Home follow. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

typedef struct {
    const char *task_id;   /* the plugin, whose collection runs again after a change */
    gboolean locked;       /* as the page opened */
    const char *unit;      /* the systemd unit, for the command shown */
    /* The system's: the helper's commands, "run service-lock x.service" and
     * the like. NULL for the user's own. */
    const char *helper_lock, *helper_unlock;
    /* The user's own: the orchestrator's mode and the service's id, run as
     * "<mode> lock|unlock <id>", which answers "(<word>-locked (result ...))". */
    const char *mode, *id;
    /* Already translated. */
    const char *title, *what, *how, *note;
} GauditLockSpec;

AdwNavigationPage *gaudit_lock_page_new(const GauditLockSpec *spec);

G_END_DECLS
