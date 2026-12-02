/* SPDX-License-Identifier: GPL-3.0-only */
/* The Remote Access collection's lines, between orchestrator and GUI
 * ("gaudit-orchestrator remote quick"), parsed strictly on the receiving
 * side (John, 2026-12-01: services that let another computer see, control
 * or log in to this one, apart from Shared Folders):
 *
 *   (ra-desktop (read 0|1) (rdp 0|1) (vnc 0|1) (control 0|1) (prompt 0|1) (networks N)
 *               (desktop-on 0|1) (login-on 0|1))    when GNOME's remote desktop is installed
 *   (ra-lock (id "remote-desktop"|"remote-login") (locked 0|1|2))   one each, with it
 *   (ra-end (desktop 0|1))                          last; desktop: GNOME's remote desktop installed
 *   (ra-locked (result "done"|"failed"|"refused"))  after "remote lock|unlock remote-desktop"
 *
 * read: its settings could be read; rdp, vnc: switched on; control: the
 * other side may control it, not only see it; prompt: VNC asks before each
 * connection; networks: the networks Settings switches it on for;
 * desktop-on: Remote Desktop starts with the session; login-on: Remote
 * Login starts with the computer. locked: 1 masked by the user (Remote
 * Desktop) or the system (Remote Login), 2 by the administrator for
 * every account. Plain C, no GLib. */
#pragma once

#include <stddef.h>

typedef struct {
    int read, rdp, vnc, control, prompt, desktop_on, login_on;
    unsigned networks;
} gaudit_ra_desktop;

typedef struct {
    char id[16];
    int locked;
} gaudit_ra_lock;

int gaudit_ra_format_desktop(const gaudit_ra_desktop *d, char *buf, size_t len);
int gaudit_ra_parse_desktop(const char *line, gaudit_ra_desktop *out);
int gaudit_ra_format_lock(const gaudit_ra_lock *l, char *buf, size_t len);
int gaudit_ra_parse_lock(const char *line, gaudit_ra_lock *out);
int gaudit_ra_format_end(int desktop, char *buf, size_t len);
int gaudit_ra_parse_end(const char *line, int *desktop);
