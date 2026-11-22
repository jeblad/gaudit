/* SPDX-License-Identifier: GPL-3.0-only */
/* The Flatpak collection's lines ("gaudit-orchestrator flatpak quick"),
 * parsed strictly wherever they are read:
 *
 *   (fp-state (status "ok"|"none"|"missing-library"|"not-built"|"error"))   first
 *   (fp-app (id "...") (name "...") (where "system"|"user") (eol 0|1) (home 0|1|2) (host 0|1|2)
 *           (x11 0|1) (devall 0|1) (bus 0|1) (escape 0|1) (extra 0|1) (verified 0|1|2)
 *           (deployed N) (offered 0|1|2) (flathub 0|1))           one per app, at most 200
 *   (fp-left (id "...") (arch "...") (branch "...") (where "system"|"user")
 *            (kind "base"|"sdk"|"sdk-ext"|"runtime") (eol 0|1) (built N))   at most 50
 *   (fp-stale (id "...") (arch "...") (branch "...") (where "system"|"user")
 *             (origin "...") (other "..."|"") (used 0|1))            at most 50
 *   (fp-updates (pending N) (known 0|1) (system-refs N) (user-refs N) (changed-days N))
 *   (fp-auto (user 0|1|2|3) (user-profile "...") (system 0|1|2|3) (system-profile "...")
 *            (other 0|1) (tool "gnome-software"|"discover"|""))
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
 * updates, never the network (John, 2026-11-22). flathub: it came from a
 * remote whose address is Flathub's own (https://dl.flathub.org/repo/),
 * whatever the remote is named, so its page there can be linked. deployed: when it was last installed or updated,
 * seconds since 1970. name is the app's own, shown as plain text.
 *
 * fp-left (John, 2026-11-22): installed, but no installed app runs on it,
 * often left from building or trying an app. base: an app named
 * "*.BaseApp", whose files flatpak-builder copies into an app it builds
 * (built: how many installed apps name it as their "base=", none of which
 * needs it to run); sdk: a runtime named "*.Sdk", or one an app names as
 * its "sdk="; sdk-ext: an extension of such an SDK ("<sdk>.Extension.*"),
 * listed when no installed app runs on the SDK; runtime: any other
 * runtime that is not an extension. Base apps are listed here, never as
 * fp-app. The app or runtime is never a guess: each is its own ref.
 *
 * fp-stale (John, 2026-11-22): a runtime or extension its remote (origin)
 * no longer offers, from the same cached list as an app's "offered", so
 * it gets no updates. other: another remote of the same installation
 * whose cached list offers the very ref, Flathub first, "" when none.
 * used: an app runs on it, or on what it extends.
 *
 * fp-updates (John, 2026-11-22): pending, the installed refs whose commit
 * is not the one their remote's cached list names, so what was waiting
 * when Flatpak last looked (never the network); known 0 when there is no
 * such list at all; how many refs each installation has; and how many
 * days since anything was last installed or updated (its deploy folder).
 * fp-auto: gAudit's own timer for the user's apps and for every
 * account's (0 none, 1 there and switched on, 2 there but off, 3 a file
 * of that name that is not gAudit's) with its profile (flatpak-auto.h);
 * other: another unit runs "flatpak update"; tool: GNOME Software or
 * Discover with Flatpak support is installed, which updates while it
 * runs, by its own settings. */
#pragma once

#include <stddef.h>

#define GAUDIT_FP_APPS_MAX 200
#define GAUDIT_FP_LEFT_MAX 50

typedef struct {
    char id[128];
    char name[128];
    char where[8];
    int eol, home, host, x11, devall, bus, escape, extra, verified, offered, flathub;
    long long deployed;
} gaudit_fp_app;

typedef struct {
    char id[128];
    char arch[32];
    char branch[64];
    char where[8];
    char kind[8];
    int eol;
    unsigned built;
} gaudit_fp_left;

typedef struct {
    unsigned apps, eol_apps, eol_unused, eol_pinned;
    int more;
} gaudit_fp_end;

/* An app id as Flatpak allows them: letters, digits, '.', '_' and '-'. */
int gaudit_fp_plain_id(const char *id);

int gaudit_fp_format_app(const gaudit_fp_app *a, char *buf, size_t len);
int gaudit_fp_parse_app(const char *line, gaudit_fp_app *out);
int gaudit_fp_format_left(const gaudit_fp_left *l, char *buf, size_t len);
int gaudit_fp_parse_left(const char *line, gaudit_fp_left *out);
/* The kind is an app (base) rather than a runtime. */
int gaudit_fp_left_is_app(const gaudit_fp_left *l);
typedef struct {
    char id[128];
    char arch[32];
    char branch[64];
    char where[8];
    char origin[64];
    char other[64];
    int used;
} gaudit_fp_stale;

typedef struct {
    unsigned pending, system_refs, user_refs, changed_days;
    int known;
} gaudit_fp_updates;

typedef struct {
    int user, system, other;
    char user_profile[8], system_profile[8];
    char tool[16];
} gaudit_fp_auto_line;

int gaudit_fp_format_updates(const gaudit_fp_updates *u, char *buf, size_t len);
int gaudit_fp_parse_updates(const char *line, gaudit_fp_updates *out);
int gaudit_fp_format_auto(const gaudit_fp_auto_line *a, char *buf, size_t len);
int gaudit_fp_parse_auto(const char *line, gaudit_fp_auto_line *out);
int gaudit_fp_format_stale(const gaudit_fp_stale *st, char *buf, size_t len);
int gaudit_fp_parse_stale(const char *line, gaudit_fp_stale *out);
int gaudit_fp_format_state(const char *status, char *buf, size_t len);
/* The status into out; 0, or -1. */
int gaudit_fp_parse_state(const char *line, char *out, size_t len);
int gaudit_fp_format_end(const gaudit_fp_end *e, char *buf, size_t len);
int gaudit_fp_parse_end(const char *line, gaudit_fp_end *out);
