/* SPDX-License-Identifier: GPL-3.0-only */
/* File sharing straight with strangers on the internet, peer to peer, and
 * what makes something on this computer reachable from there (John,
 * 2026-11-22). Standing sharing only: a program that shares as long as it
 * runs, and often starts at login. Tools for one transfer at a time are
 * found too, as facts, since they share nothing once the transfer is done.
 *
 * Read from files and /proc only, never by asking the programs; formats
 * and defaults checked in Ubuntu 26.04's packages and their source
 * (2026-11-22): qBittorrent 5.1.4 (qBittorrent.conf: [Network]
 * PortForwardingEnabled, true by default; [Preferences] WebUI\Enabled,
 * true by default only in qbittorrent-nox, WebUI\Address "*" by default,
 * WebUI\AuthSubnetWhitelistEnabled; [BitTorrent] Session\DefaultSavePath,
 * Downloads by default; with no password set, nox makes a temporary one at
 * each start), Transmission 4.1.1 (settings.json, keys with '_' since 4.1
 * and '-' before: port_forwarding_enabled true, rpc_enabled true for the
 * daemon, rpc_bind_address 0.0.0.0, rpc_whitelist_enabled with
 * "127.0.0.1,::1", rpc_authentication_required false; the system daemon's
 * file is readable by its own account only), Deluge 2.2.1 (core.conf and
 * web.conf, each a header object then the settings: upnp and natpmp true,
 * allow_remote false; the web interface on 0.0.0.0:8112 over plain HTTP,
 * with a fixed default password, salt c26ab3bb… and SHA-1 2ce1a410… in its
 * source) and Nicotine+ 3.3.10 (an INI file whose values are Python
 * literals: [server] upnp True, [transfers] shared and buddyshared lists of
 * (name, folder), empty by default). KTorrent's and Fragments' settings are
 * not read. */
#pragma once

#include <stddef.h>

#define GAUDIT_FS_MAX_SHARES 32
#define GAUDIT_FS_MAX_TUNNELS 8

typedef enum {
    GAUDIT_FS_QBITTORRENT = 0,
    GAUDIT_FS_QBITTORRENT_NOX,
    GAUDIT_FS_TRANSMISSION,
    GAUDIT_FS_TRANSMISSION_DAEMON,
    GAUDIT_FS_DELUGE,
    GAUDIT_FS_DELUGE_WEB,
    GAUDIT_FS_NICOTINE,
    GAUDIT_FS_KTORRENT,
    GAUDIT_FS_FRAGMENTS,
    GAUDIT_FS_CLIENTS
} gaudit_fs_client_id;

typedef enum {
    GAUDIT_FS_WARP = 0,     /* GNOME's Warp: magic wormhole, one code per transfer */
    GAUDIT_FS_WORMHOLE,     /* magic-wormhole itself */
    GAUDIT_FS_CROC,
    GAUDIT_FS_WARPINATOR,   /* on the local network, while it runs */
    GAUDIT_FS_LOCALSEND,    /* on the local network, while it runs */
    GAUDIT_FS_ONIONSHARE,   /* over Tor, while it shares */
    GAUDIT_FS_ADHOC
} gaudit_fs_adhoc_id;

/* 0 no, 1 yes, 2 not known; password also 3: a known default password. */
typedef struct {
    int installed, running, autostart;
    int read;        /* 0 no settings read (none there, or not read for it), 1 read, 2 there but unreadable */
    int forward;     /* opens its port in the router by itself (UPnP, NAT-PMP) */
    int remote;      /* can be controlled from the network */
    int password;    /* control needs a password */
    char folder[512];  /* what it shares while it seeds: its download folder, absolute; "" none */
} gaudit_fs_client;

typedef struct {
    int installed, running, autostart;
} gaudit_fs_adhoc;

typedef struct {
    gaudit_fs_client client[GAUDIT_FS_CLIENTS];
    gaudit_fs_adhoc adhoc[GAUDIT_FS_ADHOC];
    unsigned n_shares;
    struct {
        int client;
        char path[512];
    } share[GAUDIT_FS_MAX_SHARES];  /* folders chosen to share (Nicotine+) */
    int more;
    unsigned n_tunnels;
    struct {
        char program[16];  /* "ngrok", "cloudflared", "ssh", "autossh" */
        int system;        /* a service of the system's, switched on at start-up */
    } tunnel[GAUDIT_FS_MAX_TUNNELS];
} gaudit_fs_found;

typedef struct {
    const char *root;  /* "" on a real system: put before /usr, /etc, /var paths, for tests */
    const char *home;
    const char *proc;  /* default /proc */
    unsigned uid;
} gaudit_fs_where;

const char *gaudit_fs_client_name(int id);  /* "qbittorrent", "transmission-daemon", ... */
const char *gaudit_fs_adhoc_name(int id);   /* "warp", "croc", ... */

int gaudit_fs_find(const gaudit_fs_where *w, gaudit_fs_found *out);

/* The readers, exposed for tests. */

/* The value of key in [section] of an INI text (Qt's and Python's: keys may
 * hold '\' or '/'), copied into out; 0 found, -1 not. */
int gaudit_fs_ini_get(const char *text, const char *section, const char *key, char *out, size_t len);

/* The value of a top-level key of the n-th JSON object in text (0 the
 * first), a string unquoted, a number or true/false as written; 0 found,
 * -1 not, or not well formed. */
int gaudit_fs_json_get(const char *text, int n, const char *key, char *out, size_t len);

/* The folders of a Python literal list of (name, folder) pairs or of plain
 * strings, as Nicotine+ writes its shares; at most max into out; how many,
 * or -1 when it is anything else. */
int gaudit_fs_python_folders(const char *text, char out[][512], int max);
