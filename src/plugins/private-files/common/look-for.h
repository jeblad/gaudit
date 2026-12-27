/* SPDX-License-Identifier: GPL-3.0-only */
/* The user's own list of what Private Files also looks for (AGENTS.md,
 * "The user's own list"): file names only, never paths or content. Read
 * the same way wherever an entry is used, by the GUI that keeps it, the
 * orchestrator that is given it and the search that matches it.
 *
 *   name        a file name, found wherever the level searches
 *   *.env       a pattern (with *, ? or [), matched against the name
 *
 * An entry with "/", or one starting with "~", is refused: the list
 * names files, never places. Plain C: the backend has no GLib. */
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* An entry as kept and sent: the protocol's text limit. */
#define GAUDIT_LF_TEXT_MAX 256
/* At most this many are used; there is no limit on the list itself
 * beyond what the protocol can number. */
#define GAUDIT_LF_MAX 1000

typedef enum {
    GAUDIT_LF_NAME = 1,      /* kept as 1 and 2: the protocol's kind field */
    GAUDIT_LF_PATTERN = 2,
} gaudit_lf_kind;

typedef enum {
    GAUDIT_LF_OK = 0,
    GAUDIT_LF_EMPTY,
    GAUDIT_LF_NOT_PLAIN,   /* not UTF-8, a control or direction character, a backslash, too long, "." or ".." */
    GAUDIT_LF_PATH_GIVEN,  /* has "/" or starts with "~": a path, not a name */
    GAUDIT_LF_TOO_WIDE,    /* wildcards only */
} gaudit_lf_check;

typedef struct {
    gaudit_lf_kind kind;
    char text[GAUDIT_LF_TEXT_MAX];  /* as kept: trimmed */
    int broad;                      /* a pattern with very little fixed text: many findings */
} gaudit_lf_entry;

/* text read and checked; out filled only on GAUDIT_LF_OK. */
gaudit_lf_check gaudit_lf_parse(const char *text, gaudit_lf_entry *out);

/* Whether a file the search came to matches, by its own name. */
int gaudit_lf_matches(const gaudit_lf_entry *e, const char *name);

#ifdef __cplusplus
}
#endif
