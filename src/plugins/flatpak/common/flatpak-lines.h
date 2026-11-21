/* SPDX-License-Identifier: GPL-3.0-only */
/* The Flatpak collection's lines ("gaudit-orchestrator flatpak quick"),
 * parsed strictly wherever they are read:
 *
 *   (fp-state (status "ok"|"none"|"missing-library"|"not-built"|"error"))   first
 *   (fp-app (id "...") (name "...") (where "system"|"user") (eol 0|1) (home 0|1|2) (host 0|1|2)
 *           (x11 0|1) (devall 0|1) (bus 0|1) (escape 0|1) (extra 0|1) (verified 0|1|2)
 *           (deployed N) (offered 0|1|2))                         one per app, at most 200
 *   (fp-end (apps N) (eol-apps N) (eol-unused N) (eol-pinned N) (more 0|1))  last
 *
 * none: Flatpak is not installed; missing-library: libflatpak0 is not
 * (the collector could not start); not-built: gAudit was built without
 * the collector. eol: the app, or its runtime, is end-of-life. The
 * permissions are flatpak-perms.h's (home and host 0 none, 1 to read, 2 to
 * read and change). verified: Flathub has verified who
 * publishes it (1), it has not (0), not known (2: not from Flathub, or its
 * appstream not there). offered: its remote still offers it (1), it no
 * longer does (0: it gets no updates), not known (2: no cached list of the
 * remote's refs), from the list Flatpak keeps from its last look for
 * updates, never the network (John, 2026-11-22). deployed: when it was last installed or updated,
 * seconds since 1970. name is the app's own, shown as plain text. */
#pragma once

#include <stddef.h>

#define GAUDIT_FP_APPS_MAX 200

typedef struct {
    char id[128];
    char name[128];
    char where[8];
    int eol, home, host, x11, devall, bus, escape, extra, verified, offered;
    long long deployed;
} gaudit_fp_app;

typedef struct {
    unsigned apps, eol_apps, eol_unused, eol_pinned;
    int more;
} gaudit_fp_end;

/* An app id as Flatpak allows them: letters, digits, '.', '_' and '-'. */
int gaudit_fp_plain_id(const char *id);

int gaudit_fp_format_app(const gaudit_fp_app *a, char *buf, size_t len);
int gaudit_fp_parse_app(const char *line, gaudit_fp_app *out);
int gaudit_fp_format_state(const char *status, char *buf, size_t len);
/* The status into out; 0, or -1. */
int gaudit_fp_parse_state(const char *line, char *out, size_t len);
int gaudit_fp_format_end(const gaudit_fp_end *e, char *buf, size_t len);
int gaudit_fp_parse_end(const char *line, gaudit_fp_end *out);
