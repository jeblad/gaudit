/* SPDX-License-Identifier: GPL-3.0-only */
/* What a Flatpak app may reach beyond its sandbox (John, 2026-11-21), from
 * its metadata and the overrides, merged as Flatpak merges them: the
 * metadata first, then each override in turn (the system's global and the
 * app's, then the user's global and the app's); an entry with "!" in front
 * takes away what came before. Plain C, no GLib: compiled into the
 * collector and the tests.
 *
 * Only facts that can be read locally, said as who can reach what: */
#pragma once

#include <stddef.h>

typedef struct {
    int home;     /* filesystems: the whole home folder ("home", "~"): 0 no, 1 to read, 2 to read and change */
    int host;     /* filesystems: the whole computer ("host"): 0, 1, 2 as home */
    int x11;      /* sockets: X11 (or fallback-x11) and no Wayland: it can see keys typed elsewhere */
    int devall;   /* devices: every device ("all") */
    int bus;      /* sockets: the whole session or system bus */
    int escape;   /* [Session Bus Policy]: may talk to org.freedesktop.Flatpak, a way out of the sandbox */
    int extra;    /* [Extra Data]: its program downloaded from the vendor when installed */
} gaudit_fp_perms;

/* metadata and each of overrides are the files' texts (an override may be
 * NULL when the file is not there). */
void gaudit_fp_perms_read(const char *metadata, const char *const *overrides, size_t n_overrides,
                          gaudit_fp_perms *out);
