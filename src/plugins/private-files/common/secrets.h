/* SPDX-License-Identifier: GPL-3.0-only */
/* The collection's lines, between orchestrator and GUI ("gaudit-orchestrator
 * secrets quick|normal|thorough"): the areas searched, one line per file,
 * those others can reach first, then a summary line, parsed strictly on the
 * receiving side. Never any content: path, why it looks secret, mode and
 * who can reach it.
 *
 *   (area (index I) (path "...") (status S) (remote 0|1) (exact 0|1))  before its search
 *   (area-stats (index I) (entries N) (seconds T) (truncated 0|1) (caches C))  after it
 *   (read-limit (bytes N))                       normal and thorough: files up to N had their
 *                                                start read; 0, every file was read in full
 *   (rechecked (count N) (when "HH:MM"))         findings checked again after a fix (GUI)
 *
 * "gaudit-orchestrator secrets item <area> <root> <path>" checks one
 * finding again: a (secret ...) line as above, or (secret-gone) when it is
 * gone or no longer a secret.
 *   (secret (area I) (path "...") (reason "...") (mode M) (reach R) (owned 0|1) (exact 0|1))
 *   (secrets (status S) (count N) (shown M) (others A) (groups B) (truncated 0|1))  last
 *
 * The user's own list (look-for.h), at every level: each entry as given,
 * before the search, then the findings it gave, apart from the others and
 * after them, each with the entry that found it (0-based), then their
 * count, before the summary.
 *   (look-for (index K) (text "...") (kind 0|1|2) (broad 0|1) (status 0|1|2))
 *       kind: 1 name, 2 pattern (0, a path, is no longer given); status: used, -, refused
 *   (secret ... (entry K))                       a finding of the user's list
 *   (own-list (count N) (shown M) (others A) (groups B) (show-up-to L))
 *
 * Area 0 is the home folder (its path is the home folder's); the others
 * are network or FUSE folders mounted inside it, searched at Thorough,
 * absolute. A mounted folder that was not searched (slow below Thorough,
 * or on a removable disk) has a line of its own with index 0. A finding's
 * path is relative to its area. remote: the area is on a network filesystem, where modes and
 * owners may not say who can reach a file on the server. exact is 0 when
 * bytes had to be replaced to be sent, so the path shown is not the real
 * name and must not be put in a command. */
#pragma once

#include <stddef.h>


#ifdef __cplusplus
extern "C" {
#endif

/* At most this many findings are sent; the summary counts them all. */
#define GAUDIT_SECRETS_MAX_SHOWN 100
/* Of the user's own list, apart: the report shows show-up-to of them and
 * a page all that were sent. */
#define GAUDIT_SECRETS_OWN_MAX_SHOWN 1000
#define GAUDIT_SECRETS_SHOW_UP_TO_DEFAULT 50
#define GAUDIT_SECRETS_SHOW_UP_TO_MAX 1000
/* Entries of the user's own list that can be numbered. */
#define GAUDIT_SECRETS_MAX_ENTRIES 1000
/* The home folder and at most this many folders mounted inside it. */
#define GAUDIT_SECRETS_MAX_AREAS 16

typedef enum {
    GAUDIT_AREA_SEARCHED = 0,
    GAUDIT_AREA_UNREADABLE = 1,  /* could not be opened */
    GAUDIT_AREA_OVERLAPS = 2,    /* no longer given (folders the user added) */
    GAUDIT_AREA_SLOW = 3,        /* a network or FUSE folder: searched at Thorough only */
    GAUDIT_AREA_REMOVABLE = 4,   /* on a removable disk: not searched */
    GAUDIT_AREA_STATUSES
} gaudit_area_status;

typedef struct {
    unsigned index;
    char path[256];    /* the field parser's limit; longer folders are not searched */
    gaudit_area_status status;
    int remote;
    int exact;
} gaudit_secret_area;

typedef enum {
    GAUDIT_SECRET_OWNER = 0,      /* only the owner */
    GAUDIT_SECRET_OWN_GROUP = 1,  /* the owner's own private group: counts as the owner */
    GAUDIT_SECRET_GROUP = 2,      /* members of other groups on the way */
    GAUDIT_SECRET_OTHERS = 3,     /* every account on the machine */
    GAUDIT_SECRET_REACHES
} gaudit_secret_reach;

typedef struct {
    unsigned area;     /* 0: the home folder */
    char path[256];
    char reason[32];   /* stable id, e.g. "pem-private-key" */
    unsigned mode;     /* permission bits */
    gaudit_secret_reach reach;
    int owned;         /* owned by the user */
    int exact;         /* path is the real name */
    int own;           /* found by the user's own list: 1 + the entry's index; 0 not */
} gaudit_secret_finding;

typedef enum {
    GAUDIT_LOOK_FOR_USED = 0,
    GAUDIT_LOOK_FOR_MISSING = 1,   /* no longer given (a path not there) */
    GAUDIT_LOOK_FOR_REFUSED = 2,   /* not read as an entry (look-for.h) */
    GAUDIT_LOOK_FOR_STATUSES
} gaudit_look_for_status;

typedef struct {
    unsigned index;
    char text[256];
    int kind;          /* gaudit_lf_kind */
    int broad;
    gaudit_look_for_status status;
} gaudit_look_for_line;

typedef struct {
    unsigned count;      /* findings of the user's list */
    unsigned shown;      /* sent */
    unsigned others;
    unsigned groups;
    unsigned show_up_to; /* how many the report lists before it is cut short */
} gaudit_own_summary;

int gaudit_secrets_format_look_for(const gaudit_look_for_line *l, char *buf, size_t len);
int gaudit_secrets_parse_look_for(const char *line, gaudit_look_for_line *out);
int gaudit_secrets_format_own(const gaudit_own_summary *s, char *buf, size_t len);
int gaudit_secrets_parse_own(const char *line, gaudit_own_summary *out);

typedef enum {
    GAUDIT_SECRETS_OK = 0,
    GAUDIT_SECRETS_UNKNOWN = 1,  /* the home directory could not be searched */
} gaudit_secrets_status;

typedef struct {
    gaudit_secrets_status status;
    unsigned count;      /* findings */
    unsigned shown;      /* lines sent before this one */
    unsigned others;     /* findings every account can reach */
    unsigned groups;     /* findings other groups can reach */
    int truncated;       /* the scan stopped at its entry limit */
} gaudit_secrets_summary;

int gaudit_secrets_format_finding(const gaudit_secret_finding *f, char *buf, size_t len);
int gaudit_secrets_format_summary(const gaudit_secrets_summary *s, char *buf, size_t len);

int gaudit_secrets_format_area(const gaudit_secret_area *a, char *buf, size_t len);

/* How an area's search went: entries looked at, how long, and whether it
 * stopped at the limit, so a report can name a large or slow folder. */
typedef struct {
    unsigned index;
    unsigned long entries;
    unsigned seconds;
    int truncated;
    unsigned long caches;  /* cache folders left out */
} gaudit_secret_area_stats;

int gaudit_secrets_format_area_stats(const gaudit_secret_area_stats *a, char *buf, size_t len);

/* One line, strictly: 1 a finding (in *f), 2 the summary (in *s), -1
 * anything else. An area line is 3, read with gaudit_secrets_parse_area;
 * an area-stats line 4, a read-limit line 5, a rechecked line 6,
 * (secret-gone) 7, a look-for line 8, an own-list line 9. */
int gaudit_secrets_parse_line(const char *line, gaudit_secret_finding *f, gaudit_secrets_summary *s);

/* An area line, strictly: 0 (in *a), -1 anything else. */
int gaudit_secrets_parse_area(const char *line, gaudit_secret_area *a);

/* The verdict is the rule script's (rules/report.scm), nowhere else. */

#ifdef __cplusplus
}
#endif
