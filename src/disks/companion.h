/* SPDX-License-Identifier: GPL-3.0-only */
/* What gaudit-copies and gaudit-disk-scan share: the user's home folder and
 * setup, where a disk is mounted, a message's id and the window for a disk,
 * and how each starts. Each is a program of its own, with a name of its own
 * in GNOME, so their notifications are apart. */
#pragma once

#include <adwaita.h>

#include "extstore.h"

#define COPIES_ID GAUDIT_APP_ID ".Copies"
#define SCAN_ID GAUDIT_APP_ID ".DiskScan"
#define CONFIG_MAX (64 * 1024)
#define MOUNTINFO_MAX (1024 * 1024)

/* The home folder from the password database, never $HOME. */
const char *home_dir(void);
/* The user's setup file, read strictly: 0 when read and valid. */
int load_config(gaudit_xs_config *cfg);
/* Where the filesystem with this UUID is mounted now: 0, or -1. */
int mounted_at(const char *uuid, char *out, size_t size);
/* A disk's message: one per disk. */
char *notification_id(const char *uuid);
/* Closes the window shown for a disk, if one is. */
void close_window(GApplication *app, const char *uuid);
/* As the GUI: no code from the caller's environment, then the language. */
void companion_init(char *argv[]);
