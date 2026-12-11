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

/* The distinct ports, each once (John, 2026-12-07: the report names them):
 * the port, whether a socket on it is owned by uid, and the inode of one of
 * the user's own (0 when none), to find the program holding it. At most max
 * into out, ordered as the kernel lists them; how many were found, or -1
 * when neither file could be read or one is malformed. A count above max
 * is cut at max. */
typedef struct {
    unsigned port;
    int own;
    unsigned long inode;
} gaudit_listen_port;

int gaudit_listening_ports(const char *tcp, const char *tcp6, uid_t uid, gaudit_listen_port *out,
                           int max);

/* The name of the program one of uid's processes holds the socket with this
 * inode for (its /proc/<pid>/comm, read from the folder proc), 0, or -1 when
 * none is found or the name is not a plain one (letters, digits and
 * ._+:-). Only the user's own processes can be looked into. */
int gaudit_listening_program(const char *proc, uid_t uid, unsigned long inode, char *name, size_t len);

/* The name a port number usually has, the first TCP entry for it in a
 * services file (/etc/services): 0, or -1 when there is none or it is not a
 * plain name. A convention, not proof of what listens. */
int gaudit_service_name(const char *file, unsigned port, char *name, size_t len);
