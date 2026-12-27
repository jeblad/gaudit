/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "secrets" mode (see secrets.c). */
#pragma once

#include <pwd.h>
#include <stddef.h>
#include <stdio.h>

/* How deep the collection goes (AGENTS.md, Private Files). */
typedef enum {
    GAUDIT_SECRETS_QUICK = 0,     /* the whole home folder by name, nothing read */
    GAUDIT_SECRETS_NORMAL = 1,    /* and the start of files read */
    GAUDIT_SECRETS_THOROUGH = 2,  /* and caches, and network and FUSE folders mounted inside it */
} gaudit_secrets_depth;

/* The collection for pw's home directory and uid, written to out (for
 * tests: any home). 0 on success. */
int gaudit_private_files_collect(const struct passwd *pw, gaudit_secrets_depth depth, FILE *out);

/* The user's own list (look-for.h) and how many of its findings the
 * report lists, for the collections after this; NULL, 0 for none. The
 * entries are kept by the caller. */
void gaudit_private_files_set_look_for(const char *const *entries, size_t n, unsigned show_up_to);

/* Writes the findings and the summary on stdout; level "quick", "normal"
 * or "thorough", or "item" (a finding checked again). 0 on success, 2 for
 * anything else. */
int gaudit_private_files_secrets(const char *level, const char *const *args, size_t n_args);
