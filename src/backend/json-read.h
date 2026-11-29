/* SPDX-License-Identifier: GPL-3.0-only */
/* A strict JSON reader for the files of the user's own programs (Pika
 * Backup's backup.json and history.json), read as data, never trusted:
 * plain C, no GLib, since the orchestrator has none. RFC 8259 only: no
 * comments, no trailing commas, no NaN; strings must be valid UTF-8 once
 * \u escapes are decoded, with surrogates in pairs; a number is kept as
 * its text and read as an integer only on request. Anything not well
 * formed, deeper than 32 levels, larger than 4 MiB or with more than
 * 500 000 values is refused as a whole. An object's keys are kept in their
 * order; a key given twice is refused, since the two would disagree. */
#pragma once

#include <stddef.h>

typedef enum {
    GAUDIT_JSON_NULL,
    GAUDIT_JSON_BOOL,
    GAUDIT_JSON_NUMBER,
    GAUDIT_JSON_STRING,
    GAUDIT_JSON_ARRAY,
    GAUDIT_JSON_OBJECT,
} gaudit_json_kind;

typedef struct gaudit_json gaudit_json;

/* The tree, or NULL when text is not JSON as above. */
gaudit_json *gaudit_json_parse(const char *text, size_t len);
void gaudit_json_free(gaudit_json *j);

/* Values are numbered; -1 is none, and every call takes -1 and gives -1 or
 * NULL back, so lookups chain without checks in between. */
int gaudit_json_root(const gaudit_json *j);
int gaudit_json_kind_of(const gaudit_json *j, int v);  /* a gaudit_json_kind, or -1 */
/* An object's member named key, or -1. */
int gaudit_json_get(const gaudit_json *j, int v, const char *key);
/* An array's element, or an object's member, by position; -1 past the end. */
int gaudit_json_at(const gaudit_json *j, int v, size_t i);
size_t gaudit_json_count(const gaudit_json *j, int v);  /* 0 for a scalar */
/* The key of an object's member by position, or NULL. */
const char *gaudit_json_key_at(const gaudit_json *j, int v, size_t i);
/* A string's text (UTF-8, may hold no NUL: one decoded as \u0000 is refused), or NULL. */
const char *gaudit_json_string(const gaudit_json *j, int v);
/* A boolean: 0 or 1, -1 when v is not one. */
int gaudit_json_bool(const gaudit_json *j, int v);
/* An integer number within [min, max] into out: 0, or -1. */
int gaudit_json_int(const gaudit_json *j, int v, long long min, long long max, long long *out);
