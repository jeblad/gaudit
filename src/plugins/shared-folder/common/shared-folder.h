/* SPDX-License-Identifier: GPL-3.0-only */
/* The Shared Folder collection's lines, between orchestrator and GUI
 * ("gaudit-orchestrator shared quick"), parsed strictly on the receiving
 * side:
 *
 *   (shared-config (state S) (standard "...") (exists 0|1) (locale "...") (default "...")
 *                  (names N))
 *   (shared-folder (name "...") (lang "...") (machine 0|1) (current 0|1) (standard 0|1)
 *                  (link 0|1) (target "...") (case 0|1) (entries N))      one per folder
 *   (shared-service (kind "...") (name "...") (path "...") (guest G) (write W) (outside 0|1))
 *                                                                        one per service
 *   (shared-samba (smb1 0|1) (includes 0|1))                when smb.conf could be read
 *   (shared-gnome (password "never"|"on_write"|"always") (networks N) (read 0|1))
 *                                                     when GNOME Sharing is installed
 *   (shared-media (rygel 0|1) (rygel-networks N) (rygel-read 0|1) (rygel-running 0|1)
 *                 (minidlna 0|1) (minidlna-on 0|1))    when Rygel or MiniDLNA is installed
 *   (shared-lock (id "rygel"|"webdav"|"minidlna"|"nfs") (locked 0|1|2))   one per such service installed
 *   (shared-nfs-server (on 0|1) (exports N))           when the NFS server is installed
 *   (shared-ftp (id "vsftpd"|"proftpd"|"pure-ftpd") (on 0|1) (anonymous A) (anon-write A)
 *               (local A) (tls A))                     one per FTP server installed; A 0, 1, 2
 *   (shared-server (id "ksmbd"|"rsync"|"netatalk"|"apache2"|"nginx"|"lighttpd") (on 0|1) (userdir 0|1))
 *                                                     one per other server installed
 *   (shared-remote (read 0|1) (rdp 0|1) (vnc 0|1) (control 0|1) (prompt 0|1) (networks N)
 *                  (desktop-on 0|1) (login-on 0|1))     when GNOME's remote desktop is installed
 *   (shared-bluetooth (blueman 0|1))                    when Bluetooth file transfer (obexd) is installed
 *   (shared-web (program "...") (port N))              one per web server the user started that serves
 *                                                     its own pages to the local network (John, 2026-11-22);
 *                                                     one that serves files is a shared-service of kind "web"
 *   (shared-nfs (path "...") (clients "...") (everyone 0|1) (rw 0|1) (root 0|1) (insecure 0|1)
 *               (krb 0|1))                             one per export
 *   (shared-locked (result "done"|"failed"|"refused"))  after "shared lock|unlock rygel|webdav"
 *   (shared-end (folders N) (services N) (more 0|1) (usershares 0|1))    last
 *
 * state: 0 none set up, 1 set, 2 switched off, 3 could not be read. The
 * guest: the share can be reached without a password; write: others can
 * change and delete its files; each 0 no, 1 yes, 2 not known (GNOME
 * Sharing's own settings, for now); outside: the folder is not the folder
 * for sharing or inside it, which people overlook (DLNA shares Music,
 * Videos and Pictures by default, John, 2026-11-21). smb1: Samba accepts SMB1; includes:
 * smb.conf includes other files, which are not read. The
 * standard folder is "~/name" when it is in the home folder, else
 * absolute. A folder's name is straight in the home folder. entries:
 * counted up to 1000, -1 could not be read, -2 on another filesystem (a
 * mount), not looked in. kind: "samba", "samba-user",
 * "gnome". usershares: 1 when Samba's usershares could not be read.
 *
 * The tidying, on request ("gaudit-orchestrator shared check|merge <from>
 * <to>", "shared remove <name>"):
 *
 *   (shared-clash (name "..."))                                           at most 16
 *   (shared-moves (result R) (moved N) (clashes N) (other-disk N) (failed N))
 *   (shared-removed (result R))
 *
 * result: 0 done (or, for check, all can go), 1 something stands in the
 * way (nothing moved; for remove, not empty), 2 refused (a service shares
 * one of the folders, or not plain names, links, not the user's). */
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int state;
    char standard[256];
    int exists;
    char locale[64];
    char default_name[128];
    unsigned names;
} gaudit_shared_config;

typedef struct {
    char name[256];
    char lang[32];
    int machine, current, standard, link;
    char target[256];
    int case_differs;
    long entries;
} gaudit_shared_folder;

typedef struct {
    char kind[16];
    char name[128];
    char path[256];
    int guest, write;  /* 0, 1, 2 */
    int outside;       /* not the folder for sharing, nor inside it */
} gaudit_shared_service;

typedef struct {
    int smb1, includes;
} gaudit_shared_samba;

/* GNOME Sharing's WebDAV: its password setting, how many networks it is
 * switched on for, and whether its settings could be read. */
typedef struct {
    char password[16];
    unsigned networks;
    int read;
} gaudit_shared_gnome;

typedef struct {
    unsigned folders, services;
    int more, usershares;
} gaudit_shared_end;

typedef struct {
    int result;
    unsigned moved, clashes, other_disk, failed;
} gaudit_shared_moves;

typedef enum {
    GAUDIT_SHARED_LINE_CONFIG = 1,
    GAUDIT_SHARED_LINE_FOLDER,
    GAUDIT_SHARED_LINE_SERVICE,
    GAUDIT_SHARED_LINE_END,
} gaudit_shared_line;

/* One line written (newline at the end); 0, or -1 when it does not fit. */
int gaudit_shared_format_config(const gaudit_shared_config *c, char *buf, size_t len);
int gaudit_shared_format_folder(const gaudit_shared_folder *f, char *buf, size_t len);
int gaudit_shared_format_service(const gaudit_shared_service *s, char *buf, size_t len);
int gaudit_shared_format_end(const gaudit_shared_end *e, char *buf, size_t len);
int gaudit_shared_format_samba(const gaudit_shared_samba *s, char *buf, size_t len);
/* (shared-samba ...): 0, or -1 for anything else. */
int gaudit_shared_parse_samba(const char *line, gaudit_shared_samba *out);
/* Media sharing over DLNA, which has no login: Rygel (GNOME's Media
 * Sharing) installed, how many networks it is switched on for, whether
 * its settings could be read, whether it runs; MiniDLNA installed, and
 * switched on at start-up. The folders each shares are shared-service
 * lines of kind "rygel" (while it runs) and "minidlna" (while on). */
typedef struct {
    int rygel, rygel_read, rygel_running, minidlna, minidlna_on;
    unsigned rygel_networks;
} gaudit_shared_media;

/* A sharing service that can be locked until it is needed (John,
 * 2026-11-21): its id and whether it is locked, 2 by the administrator. */
typedef struct {
    char id[16];
    int locked;
} gaudit_shared_lock;

/* An NFS export: who may reach it and what they get (see public-share.h). */
typedef struct {
    char path[256];
    char clients[128];
    int everyone, rw, root, insecure, krb;
} gaudit_shared_nfs;

int gaudit_shared_format_nfs(const gaudit_shared_nfs *n, char *buf, size_t len);
int gaudit_shared_parse_nfs(const char *line, gaudit_shared_nfs *out);
/* (shared-nfs-server (on) (exports)): 0, or -1. */
int gaudit_shared_format_nfs_server(int on, unsigned exports, char *buf, size_t len);
int gaudit_shared_parse_nfs_server(const char *line, int *on, unsigned *exports);
/* An FTP server (see public-share.h). */
typedef struct {
    char id[16];
    int on, anonymous, anon_write, local, tls;
} gaudit_shared_ftp;

/* Another server that shares files: only that it is there and starts. */
typedef struct {
    char id[16];
    int on, userdir;
} gaudit_shared_server;

/* GNOME's remote desktop (see public-share.h). */
typedef struct {
    int read, rdp, vnc, control, prompt, desktop_on, login_on;
    unsigned networks;
} gaudit_shared_remote;

int gaudit_shared_format_bluetooth(int blueman, char *buf, size_t len);

typedef struct {
    char program[32];
    unsigned port;
} gaudit_shared_web;

int gaudit_shared_format_web(const gaudit_shared_web *w, char *buf, size_t len);
int gaudit_shared_parse_web(const char *line, gaudit_shared_web *out);
int gaudit_shared_parse_bluetooth(const char *line, int *blueman);
int gaudit_shared_format_remote(const gaudit_shared_remote *r, char *buf, size_t len);
int gaudit_shared_parse_remote(const char *line, gaudit_shared_remote *out);
int gaudit_shared_format_server(const gaudit_shared_server *s, char *buf, size_t len);
int gaudit_shared_parse_server(const char *line, gaudit_shared_server *out);
int gaudit_shared_format_ftp(const gaudit_shared_ftp *f, char *buf, size_t len);
int gaudit_shared_parse_ftp(const char *line, gaudit_shared_ftp *out);
int gaudit_shared_format_lock(const gaudit_shared_lock *l, char *buf, size_t len);
int gaudit_shared_parse_lock(const char *line, gaudit_shared_lock *out);
int gaudit_shared_format_media(const gaudit_shared_media *m, char *buf, size_t len);
int gaudit_shared_parse_media(const char *line, gaudit_shared_media *out);
int gaudit_shared_format_gnome(const gaudit_shared_gnome *g, char *buf, size_t len);
int gaudit_shared_parse_gnome(const char *line, gaudit_shared_gnome *out);

/* One collection line: its kind (gaudit_shared_line), the matching struct
 * filled in (any may be NULL when not wanted); -1 for anything else. */
int gaudit_shared_parse_line(const char *line, gaudit_shared_config *c, gaudit_shared_folder *f,
                             gaudit_shared_service *s, gaudit_shared_end *e);

/* --- Secrets in folders for sharing (John, 2026-11-19) -----------------------
 *
 * Files that look like secrets in the folder for sharing and the folders
 * that look like it, and, in the full collection, in every folder a service
 * shares, searched as the private files are; never a folder on another
 * filesystem than the home folder, never through a link. Never content.
 *
 *   (shared-secret (path "...") (reason "...") (by "samba|samba-user|gnome|"))
 *   (shared-secret-scan (folders N) (skipped N) (found N) (more 0|1) (truncated 0|1))
 *
 * path "~/..." in the home folder, else absolute; by: the kind of the
 * first service that shares the folder it is in, "" for none. skipped:
 * folders not looked in (on another filesystem, or a link). At most
 * GAUDIT_SHARED_SECRETS_MAX secrets are sent, found counts them all. */
#define GAUDIT_SHARED_SECRETS_MAX 100

typedef struct {
    char path[256];
    char reason[32];
    char by[16];
} gaudit_shared_secret;

typedef struct {
    unsigned folders, skipped, found;
    int more, truncated;
} gaudit_shared_secret_scan;

int gaudit_shared_format_secret(const gaudit_shared_secret *s, char *buf, size_t len);
int gaudit_shared_format_secret_scan(const gaudit_shared_secret_scan *s, char *buf, size_t len);
/* 0, or -1 for anything else; s may be NULL. */
int gaudit_shared_parse_secret(const char *line, gaudit_shared_secret *s);
int gaudit_shared_parse_secret_scan(const char *line, gaudit_shared_secret_scan *s);

/* The tidying's lines: 1 a clash (name filled in), 2 the moves, 3 removed
 * (result in moves->result); -1 for anything else. */
int gaudit_shared_parse_tidy(const char *line, char *clash, size_t clash_len,
                             gaudit_shared_moves *moves);

#ifdef __cplusplus
}
#endif
