/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "flatpak" mode, as the user:
 *
 *   flatpak quick    the collection: each app and what it may reach, and
 *                    what no installed app runs on
 *
 * The collector (gaudit-flatpak-probe, the only part linked against
 * libflatpak) reads local data only; its lines are checked here before
 * they go on, and the state comes first. */
#include "flatpak-mode.h"

#include "collector.h"
#include "config.h"
#include "flatpak-lines.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_OUT (512 * 1024)

static int state(const char *status)
{
    char buf[128];
    if (gaudit_fp_format_state(status, buf, sizeof buf) != 0 || fputs(buf, stdout) < 0)
        return 1;
    return fflush(stdout) == 0 ? 0 : 1;
}

int gaudit_flatpak_collect(const char *flatpak_bin, const char *probe, FILE *out)
{
    if (access(flatpak_bin, X_OK) != 0)
        return state("none");
    char *buf = malloc(MAX_OUT);
    if (buf == NULL)
        return 1;
    gaudit_backend_status st = gaudit_collector_run_arg(probe, "apps", 60000, buf, MAX_OUT);
    if (st != GAUDIT_BACKEND_OK) {
        free(buf);
        return state(st == GAUDIT_BACKEND_MISSING_DEPENDENCY ? "missing-library"
                     : st == GAUDIT_BACKEND_NOT_IMPLEMENTED   ? "not-built"
                                                              : "error");
    }
    /* Every line one of the collector's kinds, the end last and once. */
    int ended = 0, bad = 0;
    unsigned apps = 0, left = 0, stale = 0;
    for (char *line = buf, *next; line != NULL && *line != '\0' && !bad; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        gaudit_fp_app a;
        gaudit_fp_left l;
        gaudit_fp_stale s;
        gaudit_fp_end e;
        if (!ended && gaudit_fp_parse_app(line, &a) == 0 && apps < GAUDIT_FP_APPS_MAX)
            apps++;
        else if (!ended && gaudit_fp_parse_left(line, &l) == 0 && left < GAUDIT_FP_LEFT_MAX)
            left++;
        else if (!ended && gaudit_fp_parse_stale(line, &s) == 0 && stale < GAUDIT_FP_LEFT_MAX)
            stale++;
        else if (!ended && gaudit_fp_parse_end(line, &e) == 0)
            ended = 1;
        else
            bad = 1;
    }
    if (bad || !ended) {
        free(buf);
        return state("error");
    }
    int r = state("ok");
    /* The checked lines, as they came (the buffer was split in place). */
    for (char *line = buf; r == 0 && line < buf + MAX_OUT && *line != '\0'; line += strlen(line) + 1)
        if (fprintf(out, "%s\n", line) < 0)
            r = 1;
    free(buf);
    return r == 0 && fflush(out) == 0 ? 0 : 1;
}

int gaudit_flatpak_mode(int argc, char *argv[])
{
    if (argc != 3 || strcmp(argv[2], "quick") != 0)
        return 2;
#ifdef GAUDIT_FLATPAK_PROBE_PATH
    return gaudit_flatpak_collect("/usr/bin/flatpak", GAUDIT_FLATPAK_PROBE_PATH, stdout);
#else
    return state("not-built");
#endif
}
