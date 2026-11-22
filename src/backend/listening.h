/* SPDX-License-Identifier: GPL-3.0-only */
/* Services that listen for connections from the network: TCP sockets in
 * LISTEN on an address other than loopback, read from /proc/net/tcp and
 * tcp6 (no privileges needed). Which program listens needs root and is
 * not known here; the owning account is. Backend internal; exposed for
 * tests. */
#pragma once

#include <sys/types.h>

typedef struct {
    unsigned services;  /* distinct ports */
    unsigned own;       /* ... of those, with a socket owned by uid */
    int ssh;            /* 1 when port 22, SSH's, is among them */
} gaudit_listening;

/* Reads the given files (either may be missing). -1 if neither could be
 * read, or one is malformed. */
int gaudit_listening_read(const char *tcp, const char *tcp6, uid_t uid, gaudit_listening *out);

/* The user's own TCP sockets in LISTEN on an address other than loopback,
 * with the socket's inode (to find the process holding it in /proc/<pid>/fd)
 * and its port (John, 2026-11-22: web servers people start while making a
 * site). At most max into out; how many, or -1 when neither file could be
 * read or one is malformed. */
typedef struct {
    unsigned long inode;
    unsigned port;
} gaudit_listen_socket;

int gaudit_listening_own(const char *tcp, const char *tcp6, uid_t uid, gaudit_listen_socket *out,
                         int max);
