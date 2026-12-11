/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-places.h"

#include "firewall.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "ng-notify.h"

#include <string.h>

/* Places in the report follow what gaudit-netguard writes (John,
 * 2026-12-11): a place added from the notification, or another network, is
 * seen without asking for the report again. While gAudit is open only, and
 * only its own file: when that is written, the places alone are read again
 * as the user, and put in the cached collection in place of the old ones.
 * Every report made from it is then made again where it stands. */

static GFileMonitor *watch;
static guint due;             /* a reading is to start, or 0 */
static gboolean reading;
static gboolean again;        /* written once more while it was read */
static GPtrArray *fresh;      /* the lines being read */
static gboolean whole;        /* they came to their end */

static gboolean start(gpointer unused);

static gboolean is_place_line(const char *line)
{
    gaudit_fw_netguard g;
    gaudit_fw_place p;
    return gaudit_fw_parse_netguard(line, &g) == 0 || gaudit_fw_parse_place(line, &p) == 0;
}

/* lines with the place lines in it replaced by fresh's; NULL when nothing
 * would change, or when it has none to replace. */
GPtrArray *gaudit_places_merge(GPtrArray *lines, GPtrArray *with)
{
    g_autoptr(GPtrArray) next = g_ptr_array_new_with_free_func(g_free);
    gboolean placed = FALSE;
    for (guint i = 0; i < lines->len; i++) {
        const char *line = g_ptr_array_index(lines, i);
        if (!is_place_line(line)) {
            g_ptr_array_add(next, g_strdup(line));
            continue;
        }
        for (guint k = 0; !placed && k < with->len; k++)
            g_ptr_array_add(next, g_strdup(g_ptr_array_index(with, k)));
        placed = TRUE;
    }
    gboolean same = next->len == lines->len;
    for (guint i = 0; same && i < next->len; i++)
        same = strcmp(g_ptr_array_index(next, i), g_ptr_array_index(lines, i)) == 0;
    return placed && !same ? g_steal_pointer(&next) : NULL;
}

static gboolean on_line(const char *line, gpointer unused)
{
    (void)unused;
    if (strcmp(line, "(fw-places-end)") == 0) {
        whole = TRUE;
        return TRUE;
    }
    if (whole || !is_place_line(line) || fresh->len > GAUDIT_FW_PLACE_MAX)
        return FALSE;
    g_ptr_array_add(fresh, g_strdup(line));
    return TRUE;
}

static void on_done(gboolean broken, gpointer unused)
{
    (void)unused;
    g_autoptr(GPtrArray) got = g_steal_pointer(&fresh);
    reading = FALSE;
    const GauditTaskInfo *task = gaudit_task_by_id("core.firewall");
    GPtrArray *lines = task != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    if (!broken && whole && got->len > 0 && lines != NULL) {
        g_autoptr(GPtrArray) next = gaudit_places_merge(lines, got);
        if (next != NULL) {
            g_autofree char *command = g_strdup(gaudit_cache_command(task));
            g_auto(GStrv) args = g_strdupv((char **)gaudit_cache_args(task));
            gaudit_cache_store(task, command, next, gaudit_cache_full(task), (const char *const *)args);
            gaudit_cache_changed(task);
        }
    }
    if (again) {
        again = FALSE;
        due = g_timeout_add(400, start, NULL);
    }
}

static gboolean start(gpointer unused)
{
    (void)unused;
    due = 0;
    reading = TRUE;
    whole = FALSE;
    fresh = g_ptr_array_new_with_free_func(g_free);
    const char *args[] = { "firewall", "places", NULL };
    gaudit_orchestrator_start(args, 30, FALSE, on_line, on_done, NULL);
    return G_SOURCE_REMOVE;
}

/* Several writes in a row, as when the network changes, are read once. */
static void on_written(GFileMonitor *m, GFile *f, GFile *other, GFileMonitorEvent ev, gpointer unused)
{
    (void)m; (void)f; (void)other; (void)ev; (void)unused;
    if (reading)
        again = TRUE;
    else if (due == 0)
        due = g_timeout_add(400, start, NULL);
}

void gaudit_places_follow(void)
{
    if (watch != NULL)
        return;
    g_autoptr(GFile) state = g_file_new_for_path(GAUDIT_NG_STATE_FILE);
    watch = g_file_monitor_file(state, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (watch != NULL)
        g_signal_connect(watch, "changed", G_CALLBACK(on_written), NULL);
}
