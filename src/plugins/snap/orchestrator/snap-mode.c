/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "snap" mode, as the user:
 *
 *   snap quick    the collection: each snap, what it may reach, and what
 *                 no installed snap uses
 *
 * The collector (gaudit-snap-probe, the only part linked against
 * json-glib) asks snapd's local REST API only; its lines are checked here
 * before they go on, and the state comes first. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "snap-mode.h"

#include "collector.h"
#include "config.h"
#include "snap-lines.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_OUT (512 * 1024)

static int state(FILE *out, const char *status)
{
    char buf[128];
    if (gaudit_sn_format_state(status, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_snap_collect(const char *snap_bin, const char *probe, FILE *out)
{
    if (access(snap_bin, X_OK) != 0)
        return state(out, "none");
    char *buf = malloc(MAX_OUT);
    if (buf == NULL)
        return 1;
    gaudit_backend_status st = gaudit_collector_run_arg(probe, "apps", 30000, buf, MAX_OUT);
    if (st != GAUDIT_BACKEND_OK) {
        free(buf);
        return state(out, st == GAUDIT_BACKEND_MISSING_DEPENDENCY ? "missing-library"
                          : st == GAUDIT_BACKEND_NOT_IMPLEMENTED ? "not-built"
                                                                  : "error");
    }
    /* snapd not answering: the collector says so, and that is all. */
    char status[32];
    char *nl = strchr(buf, '\n');
    if (nl != NULL && nl[1] == '\0' && gaudit_sn_parse_state(buf, status, sizeof status) == 0
        && strcmp(status, "not-running") == 0) {
        free(buf);
        return state(out, "not-running");
    }
    /* Every line one of the collector's kinds, within its limits, the end
     * last and once. */
    int ended = 0, bad = 0;
    unsigned apps = 0, conns = 0, left = 0, refresh = 0;
    for (char *line = buf, *next; line != NULL && *line != '\0' && !bad; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        if (!ended && gaudit_sn_parse_app(line, NULL) == 0 && apps < GAUDIT_SN_APPS_MAX)
            apps++;
        else if (!ended && gaudit_sn_parse_conn(line, NULL) == 0 && conns < GAUDIT_SN_CONNS_MAX)
            conns++;
        else if (!ended && gaudit_sn_parse_left(line, NULL) == 0 && left < GAUDIT_SN_LEFT_MAX)
            left++;
        else if (!ended && gaudit_sn_parse_refresh(line, NULL) == 0 && refresh++ == 0)
            ;
        else if (!ended && gaudit_sn_parse_end(line, NULL) == 0)
            ended = 1;
        else
            bad = 1;
    }
    if (bad || !ended) {
        free(buf);
        return state(out, "error");
    }
    int r = state(out, "ok");
    /* The checked lines, as they came (the buffer was split in place). */
    for (char *line = buf; r == 0 && line < buf + MAX_OUT && *line != '\0'; line += strlen(line) + 1)
        if (fprintf(out, "%s\n", line) < 0)
            r = 1;
    free(buf);
    return r == 0 && fflush(out) == 0 ? 0 : 1;
}

int gaudit_snap_mode(int argc, char *argv[])
{
    if (argc != 3 || strcmp(argv[2], "quick") != 0)
        return 2;
#ifdef GAUDIT_SNAP_PROBE_PATH
    return gaudit_snap_collect("/usr/bin/snap", GAUDIT_SNAP_PROBE_PATH, stdout);
#else
    return state(stdout, "not-built");
#endif
}
