/* SPDX-License-Identifier: GPL-3.0-only */
/* The File Sharing collection's lines ("gaudit-orchestrator p2p quick|full"),
 * parsed strictly wherever they are read (John, 2026-11-22):
 *
 *   (fs-client (id "...") (running 0|1) (autostart 0|1) (read 0|1|2) (forward 0|1|2)
 *              (remote 0|1|2) (password 0|1|2|3) (folder "..."))       one per client installed
 *   (fs-share (client "...") (path "..."))                             folders chosen to share
 *   (fs-adhoc (id "...") (running 0|1) (autostart 0|1))                one per tool for single
 *                                                                      transfers installed
 *   (fs-tunnel (program "...") (system 0|1))                           one per tunnel running or on
 *   (fs-secret (path "...") (reason "...") (client "..."))             full only
 *   (fs-secret-scan (folders N) (found N) (more 0|1))                  full only
 *   (fs-end (clients N) (shares N) (more 0|1))                         last
 *
 * The values are file-sharing.h's (backend). Paths in the home folder are
 * "~/...". Ids are the backend's own names, checked against its tables. */
#pragma once

#include <stddef.h>

typedef struct {
    char id[24];
    int running, autostart, read, forward, remote, password;
    char folder[256];
} gaudit_fs_client_line;

typedef struct {
    char client[24];
    char path[256];
} gaudit_fs_share_line;

typedef struct {
    char id[24];
    int running, autostart;
} gaudit_fs_adhoc_line;

typedef struct {
    char program[16];
    int system;
} gaudit_fs_tunnel_line;

typedef struct {
    char path[256];
    char reason[32];
    char client[24];
} gaudit_fs_secret_line;

typedef struct {
    unsigned folders, found;
    int more;
} gaudit_fs_scan_line;

typedef struct {
    unsigned clients, shares;
    int more;
} gaudit_fs_end_line;

int gaudit_fs_format_client(const gaudit_fs_client_line *c, char *buf, size_t len);
int gaudit_fs_parse_client(const char *line, gaudit_fs_client_line *out);
int gaudit_fs_format_share(const gaudit_fs_share_line *s, char *buf, size_t len);
int gaudit_fs_parse_share(const char *line, gaudit_fs_share_line *out);
int gaudit_fs_format_adhoc(const gaudit_fs_adhoc_line *a, char *buf, size_t len);
int gaudit_fs_parse_adhoc(const char *line, gaudit_fs_adhoc_line *out);
int gaudit_fs_format_tunnel(const gaudit_fs_tunnel_line *t, char *buf, size_t len);
int gaudit_fs_parse_tunnel(const char *line, gaudit_fs_tunnel_line *out);
int gaudit_fs_format_secret(const gaudit_fs_secret_line *s, char *buf, size_t len);
int gaudit_fs_parse_secret(const char *line, gaudit_fs_secret_line *out);
int gaudit_fs_format_scan(const gaudit_fs_scan_line *s, char *buf, size_t len);
int gaudit_fs_parse_scan(const char *line, gaudit_fs_scan_line *out);
int gaudit_fs_format_end(const gaudit_fs_end_line *e, char *buf, size_t len);
int gaudit_fs_parse_end(const char *line, gaudit_fs_end_line *out);
