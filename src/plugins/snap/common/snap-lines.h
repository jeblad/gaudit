/* SPDX-License-Identifier: GPL-3.0-only */
/* The Snap collection's lines ("gaudit-orchestrator snap quick"), parsed
 * strictly wherever they are read (John, 2026-11-22: the same principles
 * as Flatpak, only facts read locally, said as who can reach what):
 *
 *   (sn-state (status "ok"|"none"|"not-running"|"missing-library"|"not-built"|"error"))   first
 *   (sn-app (name "...") (title "...") (type "app"|...) (publisher "...") (verified 0|1|2)
 *           (confinement "strict"|"classic"|"devmode") (local 0|1) (held 0|1|2)
 *           (base "...") (inhibit N))                                   one per snap, at most 200
 *   (sn-conn (snap "...") (plug "...") (interface "...") (manual 0|1) (write 0|1))
 *                                                                  one per connection, at most 400
 *   (sn-left (name "...") (kind "base"|"content"))                at most 50
 *   (sn-refresh (known 0|1) (age N) (hold N))                      at most once
 *   (sn-end (snaps N) (more 0|1))                                 last
 *
 * Read from snapd's REST API on /run/snapd.socket (/v2/snaps and
 * /v2/connections, readable without root: openAccess in snapd 2.78's
 * daemon), never the network:
 *   verified  the publisher's validation is "verified" or "starred" (1),
 *             anything else, "unproven" included (0), none given (2)
 *   local     installed from a file (revision "x1", ...): never refreshed,
 *             not signed by the store
 *   held      0 not held, 1 held for a while, 2 held without end ("forever")
 *   inhibit   a refresh waits while the app runs, forced from this time
 *             (seconds since 1970), 0 none
 *   sn-conn   only connections whose interface is in snap-ifaces.h, the
 *             plug side; write: personal-files or system-files that may
 *             write (its plug's "write" attribute)
 *   sn-left   a base no installed snap uses, or a content snap whose slots
 *             no snap is connected to
 *   sn-refresh  snapd's own refreshes (/v2/system-info): known 0 when it
 *             gave no time; age, seconds since the last; hold, seconds
 *             until refreshes held system-wide go again, 0 not held
 * Names are snapd's ([a-z0-9-]); title and publisher are shown as plain
 * text. */
#pragma once

#include <stddef.h>

#define GAUDIT_SN_APPS_MAX  200
#define GAUDIT_SN_CONNS_MAX 400
#define GAUDIT_SN_LEFT_MAX  50

typedef struct {
    char name[64];
    char title[128];
    char type[16];
    char publisher[128];
    int verified;
    char confinement[16];
    int local, held;
    char base[64];
    long long inhibit;
} gaudit_sn_app;

typedef struct {
    char snap[64];
    char plug[64];
    char iface[64];
    int manual, write;
} gaudit_sn_conn;

typedef struct {
    char name[64];
    char kind[16];
} gaudit_sn_left;

typedef struct {
    int known;
    long long age;   /* seconds since the last refresh */
    long long hold;  /* seconds until a system-wide hold ends, 0 none */
} gaudit_sn_refresh;

typedef struct {
    unsigned snaps;
    int more;
} gaudit_sn_end;

/* A snap, plug or interface name as snapd allows them: [a-z0-9-], not
 * starting or ending with '-', at most 63 bytes. */
int gaudit_sn_plain_name(const char *name);

int gaudit_sn_format_state(const char *status, char *buf, size_t len);
int gaudit_sn_parse_state(const char *line, char *out, size_t len);
int gaudit_sn_format_app(const gaudit_sn_app *a, char *buf, size_t len);
int gaudit_sn_parse_app(const char *line, gaudit_sn_app *out);
int gaudit_sn_format_conn(const gaudit_sn_conn *c, char *buf, size_t len);
int gaudit_sn_parse_conn(const char *line, gaudit_sn_conn *out);
int gaudit_sn_format_left(const gaudit_sn_left *l, char *buf, size_t len);
int gaudit_sn_parse_left(const char *line, gaudit_sn_left *out);
int gaudit_sn_format_refresh(const gaudit_sn_refresh *r, char *buf, size_t len);
int gaudit_sn_parse_refresh(const char *line, gaudit_sn_refresh *out);
int gaudit_sn_format_end(const gaudit_sn_end *e, char *buf, size_t len);
int gaudit_sn_parse_end(const char *line, gaudit_sn_end *out);
