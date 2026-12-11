/* SPDX-License-Identifier: GPL-3.0-only */
/* The names the user gives the places on the list (John, 2026-12-10: a row
 * says the user's name for the place, else the network's name over the air).
 *
 * Kept in the user's own area, ~/.config/gaudit/place-names, never in the
 * lists root writes: those take no free text from the user. A name is the user's own
 * word for a place, shown on the user's own pages; the account can change
 * it, as it can any of its files, and it decides nothing. One line per
 * place, its id, a space, and its name:
 *
 *   a3f9c2d1 Home
 *   1cfe7d1d home net
 *
 * When a place is added from the notification's window, the name suggested
 * is the network's SSID, read by the user's own process.
 * Plain C, no GLib. */
#pragma once

#include <stddef.h>

#define GAUDIT_PLACE_NAME_MAX 65   /* 64 bytes and the NUL */
#define GAUDIT_PLACE_NAMES_MAX 32

typedef struct {
    char id[9];
    char name[GAUDIT_PLACE_NAME_MAX];
} gaudit_place_name;

/* 1 when name may be kept: 1 to 64 bytes of valid UTF-8, no control bytes,
 * no quote or backslash, not starting or ending with a space. */
int gaudit_place_name_ok(const char *name);

/* The names in text (the file's contents); lines that are not an id and a
 * name that may be kept are skipped. The number read, at most max. */
int gaudit_place_names_parse(const char *text, gaudit_place_name *out, int max);

/* The name for id among names, or NULL. */
const char *gaudit_place_name_for(const gaudit_place_name *names, int n, const char *id);

/* home/.config/gaudit/place-names, read: the file's text (malloc'd), or NULL
 * when it is not there or not a regular file of the caller's own. */
char *gaudit_place_names_load(const char *home);

/* Sets id's name, or removes it when name is "" (the folder made when it is
 * not there, the file written beside and renamed, never through a link).
 * 0, or -1. */
int gaudit_place_name_set(const char *home, const char *id, const char *name);

/* Every name set aside beside the file, when Places is switched off, so that
 * undoing it gives them back. 0, or -1. */
int gaudit_place_names_set_aside(const char *home);
/* Those set aside given back, or with give_back 0 dropped. 0, or -1. */
int gaudit_place_names_return(const char *home, int give_back);
