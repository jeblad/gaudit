/* SPDX-License-Identifier: GPL-3.0-only */
/* A user's dconf settings, read directly from the database file
 * (~/.config/dconf/user, GVDB), never through dconf, gsettings or D-Bus:
 * the orchestrator has no GLib, and settings are read as files are. Strict:
 * a file not well formed, in the other byte order or larger than 1 MiB is
 * not trusted at all. Only what the program needs: one key's string, its
 * array of strings counted, a boolean or a 32-bit integer.
 *
 * A key missing from the file has its schema's default, which the caller
 * knows; system-wide defaults and locks (/etc/dconf/db) are not read. */
#pragma once

#include <stddef.h>

typedef enum {
    GAUDIT_DCONF_FOUND = 0,
    GAUDIT_DCONF_MISSING = 1,   /* no such key, or no file: the default holds */
    GAUDIT_DCONF_BAD = -1,      /* the file is not one to trust, or the value has another type */
} gaudit_dconf_status;

/* key is a full path, "/org/gnome/desktop/file-sharing/require-password". */
gaudit_dconf_status gaudit_dconf_string(const char *path, const char *key, char *out, size_t len);
gaudit_dconf_status gaudit_dconf_strv_count(const char *path, const char *key, unsigned *count);
/* A boolean: one byte, 0 or 1. */
gaudit_dconf_status gaudit_dconf_bool(const char *path, const char *key, int *out);
/* A 32-bit integer ("i"). */
gaudit_dconf_status gaudit_dconf_int32(const char *path, const char *key, int *out);
