/* SPDX-License-Identifier: GPL-3.0-only */
/* The user's own list of what Private Files also looks for (AGENTS.md,
 * "The user's own list"): names and paths only, never content. Read the
 * same way wherever an entry is used, by the GUI that keeps it, the
 * orchestrator that is given it and the search that matches it.
 *
 *   /a/b or ~/a/b   a path: a folder counts as a fixed place (everything in
 *                   it), a file as a fixed file, at every level
 *   name            a file name, found anywhere the search goes
 *   *.env, ~/k/x*.pem a pattern (with *, ? or [): against the name, or against
 *                   the whole path when it has "/"
 *
 * "~/" is the account's own home folder, given by the caller from the
 * password database, never from $HOME. A relative path with "/" is
 * refused, since what it is relative to is not known. Plain C: the
 * backend has no GLib. */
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
    GAUDIT_LF_PATH = 0,
    GAUDIT_LF_NAME = 1,
    GAUDIT_LF_PATTERN = 2,
} gaudit_lf_kind;

typedef enum {
    GAUDIT_LF_OK = 0,
    GAUDIT_LF_EMPTY,
    GAUDIT_LF_NOT_PLAIN,   /* not UTF-8, a control or direction character, a backslash, too long, or ".." */
    GAUDIT_LF_RELATIVE,    /* a path with "/" that starts with neither "/" nor "~/" */
    GAUDIT_LF_TOO_WIDE,    /* wildcards only, or "/" or the home folder itself */
} gaudit_lf_check;

typedef struct {
    gaudit_lf_kind kind;
    char text[GAUDIT_LF_TEXT_MAX];  /* as kept: trimmed, "~/" left as written */
    char full[4096];                /* what is matched: "~/" made the home folder, a path tidied */
    int broad;                      /* a pattern with very little fixed text: many findings */
} gaudit_lf_entry;

/* text read and checked; out filled only on GAUDIT_LF_OK. home: the
 * account's home folder, absolute. */
gaudit_lf_check gaudit_lf_parse(const char *text, const char *home, gaudit_lf_entry *out);

/* Whether a file the search came to matches a name or a pattern: name is
 * its own name, abs its absolute path. A path entry never matches here;
 * the collection looks at it directly. */
int gaudit_lf_matches(const gaudit_lf_entry *e, const char *name, const char *abs);

#ifdef __cplusplus
}
#endif
