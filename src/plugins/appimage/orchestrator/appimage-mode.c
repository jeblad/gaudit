/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "appimage" mode, as the user:
 *
 *   appimage quick   the collection: each AppImage in the known places, how
 *                    old it is, and what it says of its own updates
 *
 * The collector (gaudit-appimage-probe, the only part linked against
 * libzstd and zlib) reads the files and runs none of them; its lines are
 * checked here before they go on, and the state comes first. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "appimage-mode.h"

#include "appimage-lines.h"
#include "collector.h"
#include "config.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_OUT (256 * 1024)

static int state(FILE *out, const char *status)
{
    char buf[128];
    if (gaudit_ail_format_state(status, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_appimage_collect(const char *probe, FILE *out)
{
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
    /* Every line one of the collector's kinds, within its limit, the end
     * last and once, and its count the number of files. */
    int ended = 0, bad = 0;
    unsigned files = 0;
    gaudit_ai_end end = { 0 };
    for (char *line = buf, *next; line != NULL && *line != '\0' && !bad; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        if (!ended && gaudit_ail_parse_file(line, NULL) == 0 && files < GAUDIT_AI_FILES_MAX)
            files++;
        else if (!ended && gaudit_ail_parse_end(line, &end) == 0)
            ended = 1;
        else
            bad = 1;
    }
    if (bad || !ended || end.files != files) {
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

/* The check of a file's signature: its path (absolute, plain) and a fingerprint the user gives, if any. What
 * the collector says is checked as a line of its kind and goes on; if it says nothing right, the answer is
 * that the file could not be read. */
int gaudit_appimage_verify(const char *probe, const char *path, const char *fingerprint, FILE *out)
{
    char line[512];
    gaudit_ai_verify v = { .status = "unreadable", .expected = 2 };
    int plain = path != NULL && path[0] == '/' && strlen(path) < 400;
    for (const char *c = path; plain && *c != '\0'; c++)
        if ((unsigned char)*c < 0x20 || *c == 0x7f)
            plain = 0;
    size_t fl = fingerprint != NULL ? strlen(fingerprint) : 0;
    for (size_t i = 0; plain && i < fl; i++)
        if ((unsigned char)fingerprint[i] < 0x20 || (unsigned char)fingerprint[i] > 0x7e)
            plain = 0;
    if (plain && fl <= 120) {
        const char *args[3] = { "verify", path, fingerprint };
        char *buf = malloc(2048);
        if (buf != NULL) {
            gaudit_backend_status st = gaudit_collector_run_args(probe, args, fl > 0 ? 3 : 2, 60000, buf, 2048);
            char *nl = strchr(buf, '\n');
            gaudit_ai_verify got;
            if (st == GAUDIT_BACKEND_OK && nl != NULL && nl[1] == '\0' && gaudit_ail_parse_verify(buf, &got) == 0)
                v = got;
            free(buf);
        }
    }
    if (gaudit_ail_format_verify(&v, line, sizeof line) != 0 || fputs(line, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_appimage_mode(int argc, char *argv[])
{
    if ((argc == 4 || argc == 5) && strcmp(argv[2], "verify") == 0) {
#ifdef GAUDIT_APPIMAGE_PROBE_PATH
        return gaudit_appimage_verify(GAUDIT_APPIMAGE_PROBE_PATH, argv[3], argc == 5 ? argv[4] : NULL, stdout);
#else
        return 1;
#endif
    }
    if (argc != 3 || strcmp(argv[2], "quick") != 0)
        return 2;
#ifdef GAUDIT_APPIMAGE_PROBE_PATH
    return gaudit_appimage_collect(GAUDIT_APPIMAGE_PROBE_PATH, stdout);
#else
    return state(stdout, "not-built");
#endif
}
