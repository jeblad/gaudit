/* SPDX-License-Identifier: GPL-3.0-only */
/* The public share folder: the one place a desktop following XDG means for
 * what may be shared openly on the local network (XDG_PUBLICSHARE_DIR,
 * ~/Public in English), and other folders in the home folder with a name
 * it could have had, which can make it unclear which one is shared.
 *
 * Its name depends on the language of the first login and may be kept when
 * the language changes, so the names looked for are every name the
 * project knows (xdg-public-names.h) and every name the catalogs installed
 * on the machine give it (xdg-user-dirs.mo, read directly). Reads only;
 * never follows a link when listing. Plain C, for the collection. */
#pragma once

#include <stddef.h>

#define GAUDIT_PUBLIC_MAX_FOUND 32

typedef enum {
    GAUDIT_PUBLIC_CONFIG_NONE = 0,   /* no user-dirs.dirs, or it does not name it */
    GAUDIT_PUBLIC_CONFIG_SET,        /* it names a folder */
    GAUDIT_PUBLIC_CONFIG_DISABLED,   /* it names the home folder itself: switched off */
    GAUDIT_PUBLIC_CONFIG_UNKNOWN,    /* it could not be read, or not in the form xdg-user-dirs writes */
} gaudit_public_config;

typedef struct {
    char name[256];        /* the folder's name in the home folder */
    char lang[32];         /* a language the name belongs to ("" English, or not known) */
    int from_machine;      /* the name came from a catalog installed here */
    int current_name;      /* some translation still gives this name today */
    int is_standard;       /* it is the folder user-dirs.dirs names */
    int symlink;           /* it is a symbolic link */
    char link_target[512]; /* ... and where it leads, as written */
    int case_differs;      /* matched only when case is ignored (ASCII) */
    long entries;          /* what is in it, counted up to 1000 (1000: that many or more);
                              -1 could not be read; -2 on another filesystem than the home
                              folder (a mount), not looked in; 0 for a link */
} gaudit_public_folder;

typedef struct {
    gaudit_public_config config;
    char standard[512];          /* CONFIG_SET: the folder it names, absolute */
    int standard_exists;         /* ... and it is there, as a folder */
    char system_default[256];    /* /etc/xdg/user-dirs.defaults' PUBLICSHARE, "" for none */
    char locale[64];             /* user-dirs.locale: the language the names were made in */
    unsigned names;              /* how many names were looked for */
    gaudit_public_folder found[GAUDIT_PUBLIC_MAX_FOUND];  /* in the home folder, the standard one too */
    unsigned n_found;
    int more;                    /* more were found than listed */
} gaudit_public_share;

/* Where to look; every path may be NULL for the usual place (tests give
 * their own). locale_dirs: NULL-terminated, folders holding
 * <lang>/LC_MESSAGES/xdg-user-dirs.mo. */
typedef struct {
    const char *home;
    const char *user_dirs;       /* default <home>/.config/user-dirs.dirs */
    const char *user_locale;     /* default <home>/.config/user-dirs.locale */
    const char *system_defaults; /* default /etc/xdg/user-dirs.defaults */
    const char *const *locale_dirs;  /* default /usr/share/locale, /usr/share/locale-langpack */
} gaudit_public_where;

/* 0 when the home folder could be read, -1 otherwise. */
int gaudit_public_share_find(const gaudit_public_where *where, gaudit_public_share *out);

/* --- Tidying up the structure (John, 2026-11-19) -------------------------------
 *
 * Only the structure is tidied: what is in a duplicate is moved into the
 * folder in use, never overwriting, and a folder is removed only when it
 * is empty. Files are never deleted; a user who wants that is told to do
 * it themselves. Both work on folders straight in the home folder, by
 * name (one component), the user's own, never through a link, as the
 * user. */

#define GAUDIT_PUBLIC_MAX_CLASHES 16

typedef struct {
    unsigned moved;                 /* entries moved over */
    unsigned clashes;               /* left: the folder in use has one of that name */
    char clash[GAUDIT_PUBLIC_MAX_CLASHES][256];  /* the first of them */
    unsigned other_disk;            /* left: on another filesystem (never copied) */
    unsigned failed;                /* left for another reason */
} gaudit_public_merge_result;

/* What moving everything in <home>/<from> into <home>/<to> would do,
 * changing nothing: moved counts what can go, clashes the names already in
 * <to>, other_disk what is on another filesystem. 0 when all can go, 1
 * when something stands in the way, -1 refused (not plain names, the same
 * folder, not the user's, a link). */
int gaudit_public_merge_check(const char *home, const char *from, const char *to,
                              gaudit_public_merge_result *r);

/* Moves everything in <home>/<from> into <home>/<to>, each entry as it is
 * (a folder with all in it), only when the check finds nothing in the way:
 * otherwise nothing is moved and the result says why (1), so a merge is
 * never left half done. Each move still never replaces anything
 * (RENAME_NOREPLACE), should something appear in between. 0 when all
 * moved, 1 nothing moved or some left, -1 refused. */
int gaudit_public_merge(const char *home, const char *from, const char *to,
                        gaudit_public_merge_result *r);

/* Removes <home>/<name> when it is an empty folder of the user's, not a
 * link. 0 removed, 1 not empty (nothing done), -1 refused or failed. */
int gaudit_public_remove_empty(const char *home, const char *name);

/* --- Services that share folders --------------------------------------------
 *
 * Before anything is moved: what shares a folder, read as the user from
 * files and /proc only. Samba (its shares in smb.conf, [homes] as the home
 * folder, and the usershares the file managers' one-click sharing makes,
 * in smb.conf's "usershare path", by default /var/lib/samba/usershares),
 * and GNOME Sharing (gnome-user-share, which always shares the public
 * folder) when it runs as the user. */

#define GAUDIT_SHARE_MAX 32

typedef enum {
    GAUDIT_SHARE_SAMBA = 0,          /* a share in smb.conf */
    GAUDIT_SHARE_SAMBA_USER,         /* a usershare */
    GAUDIT_SHARE_GNOME,              /* gnome-user-share, running */
    GAUDIT_SHARE_RYGEL,              /* Rygel, GNOME's Media Sharing, on or running: DLNA, no login */
    GAUDIT_SHARE_MINIDLNA,           /* MiniDLNA, switched on at start-up: DLNA, no login */
    GAUDIT_SHARE_NFS,                /* an NFS export, while the NFS server starts */
    GAUDIT_SHARE_RSYNC,              /* a module of rsync's server, while it starts */
    GAUDIT_SHARE_AFP,                /* a Netatalk volume, while it starts */
    GAUDIT_SHARE_APACHE,             /* a user's public_html, while Apache starts with userdir */
    GAUDIT_SHARE_WEB,                /* a folder a web server the user started serves, while it runs */
} gaudit_share_kind;

/* How a share is set up, as far as can be told (John, 2026-11-21): 0 no,
 * 1 yes, 2 not known. guest: it can be reached without a password;
 * writable: others can change and delete files in it. */
typedef struct {
    gaudit_share_kind kind;
    char name[128];   /* the share's name; the program for GNOME */
    char path[512];   /* what it shares, absolute */
    int guest;
    int writable;
} gaudit_share_service;

/* The sharing services that can be locked until they are needed. */
typedef enum {
    GAUDIT_LOCK_RYGEL = 0,     /* rygel.service, the user's */
    GAUDIT_LOCK_WEBDAV,        /* gnome-user-share-webdav.service, the user's */
    GAUDIT_LOCK_MINIDLNA,      /* minidlna.service, the system's */
    GAUDIT_LOCK_NFS,           /* nfs-server.service, the system's */
    GAUDIT_LOCK_VSFTPD,        /* vsftpd.service, the system's */
    GAUDIT_LOCK_PROFTPD,       /* proftpd.service, the system's */
    GAUDIT_LOCK_PUREFTPD,      /* pure-ftpd (its init script, through systemd), the system's */
    GAUDIT_LOCK_KSMBD,         /* the other servers (John, 2026-11-21): only that they are there and start */
    GAUDIT_LOCK_RSYNC,
    GAUDIT_LOCK_NETATALK,
    GAUDIT_LOCK_APACHE,
    GAUDIT_LOCK_NGINX,
    GAUDIT_LOCK_LIGHTTPD,
    GAUDIT_LOCK_REMOTE,        /* gnome-remote-desktop.service, the user's: sharing this desktop */
    GAUDIT_LOCK_REMOTE_LOGIN,  /* gnome-remote-desktop.service, the system's: remote login */
    GAUDIT_LOCK_COUNT
} gaudit_share_lock;

/* "rygel", "webdav", "minidlna"; the unit; the program it runs. */
const char *gaudit_share_lock_id(int lock);
const char *gaudit_share_lock_unit(int lock);
const char *gaudit_share_lock_program(int lock);
int gaudit_share_lock_find(const char *id);

typedef struct {
    gaudit_share_service s[GAUDIT_SHARE_MAX];
    unsigned n;
    int more;
    int usershares_unreadable;  /* the usershare folder is there, but not readable by the user */
    /* Samba as a whole, from smb.conf's [global]: samba_read, the file was
     * read; smb1, it accepts SMB1 (server min protocol NT1 or older; since
     * Samba 4.11 the default is SMB2_02); includes, it includes other
     * files, which are not read. */
    int samba_read, smb1, includes;
    /* GNOME Sharing (gnome-user-share's WebDAV, John, 2026-11-21), from the
     * user's dconf settings: installed, its program there; password, its
     * require-password ("never" by default, "on_write", "always"); networks,
     * how many network connections gsd-sharing switches it on for
     * (enabled-connections, none by default); read, 0 when the settings file
     * could not be trusted. Over plain HTTP, whatever it is set to. */
    int gnome_installed, gnome_networks, gnome_read;
    char gnome_password[16];
    /* Media sharing over DLNA/UPnP, which has no login at all (John,
     * 2026-11-21): Rygel, GNOME's Media Sharing, switched on per network as
     * GNOME Sharing is (enabled-connections at .../sharing/rygel/), its
     * folders from [MediaExport] uris in ~/.config/rygel.conf, else
     * /etc/rygel.conf (@MUSIC@, @VIDEOS@, @PICTURES@ by default, through
     * user-dirs.dirs); MiniDLNA, a system service, its media_dir lines in
     * /etc/minidlna.conf. rygel_read 0: its settings could not be trusted. */
    int rygel_installed, rygel_networks, rygel_read, rygel_running;
    /* Locked (John, 2026-11-21): the service's unit masked, so nothing
     * starts it, not Settings nor a program over D-Bus (their D-Bus
     * services name the units): 1 locked (for Rygel and GNOME Sharing by
     * the user, ~/.config/systemd/user/<unit> a link to /dev/null; for
     * MiniDLNA in /etc/systemd/system), 2 locked by the administrator for
     * every account (/etc/systemd/user), which the user cannot undo. */
    int locked[GAUDIT_LOCK_COUNT];
    /* NFS (John, 2026-11-21): the server installed, and on at start-up
     * (nfs-server.service enabled, not masked); each export in /etc/exports
     * and the .exports files in /etc/exports.d, with what its clients get. Without
     * Kerberos (sec=krb5*), NFS takes each computer's own word for who a
     * user is, so it has no password in the sense a person means. */
    int nfs_installed, nfs_on;
    unsigned n_nfs;
    struct {
        char path[512];
        char clients[128];  /* as written, cut short with "…" */
        int everyone;       /* "*", no client, or a /0 network */
        int rw;             /* any client may write */
        int root;           /* no_root_squash: root elsewhere is root on its files */
        int insecure;       /* insecure: from any port, not only root's */
        int krb;            /* every client needs Kerberos */
    } nfs[16];
    /* FTP servers (John, 2026-11-21), indexed as GAUDIT_LOCK_VSFTPD and on
     * less that: installed; on at start-up; anonymous, anyone logs in without
     * a password; anon_write, and may upload; local, accounts log in with
     * their own password; tls, passwords are encrypted (only when TLS is
     * required). 0 no, 1 yes, 2 not known. */
    struct {
        int installed, on, anonymous, anon_write, local, tls;
    } ftp[3];
    /* Other servers that share files, from GAUDIT_LOCK_KSMBD on: installed
     * (the unit its package ships, in /usr/lib/systemd/system), on at
     * start-up (enabled, not masked; rsync also needs /etc/rsyncd.conf), and
     * for Apache whether userdir is on (every account's public_html). How
     * each is set up is not read yet. */
    struct {
        int installed, on, userdir;
    } other[6];
    /* Remote desktop (John, 2026-11-21), GNOME's: rd_installed, its daemon
     * there; from the user's dconf settings, rd_rdp and rd_vnc switched on
     * (both off by default), rd_control, either lets the other side control
     * it (view-only is on by default), rd_prompt, VNC asks before each
     * connection (its default 'prompt'), rd_networks, gsd-sharing's
     * networks for it; rd_desktop_on, its user unit enabled for the
     * session; rd_login_on, the system unit enabled, which lets others log
     * in with a desktop of their own (its settings only root can read). */
    int rd_installed, rd_read, rd_rdp, rd_vnc, rd_control, rd_prompt, rd_networks;
    int rd_desktop_on, rd_login_on;
    /* Receiving files over Bluetooth (John, 2026-11-21; checked in Ubuntu
     * 26.04's bluez-obexd and gnome-bluetooth 47.1): obexd takes a transfer
     * only when an agent accepts it, and GNOME's agent runs only while the
     * Bluetooth page in Settings is open, taking files from paired devices
     * without asking, into Downloads, and asking for others. Blueman, when
     * installed, has an agent of its own while it runs. */
    int bt_obexd, bt_blueman;
    int minidlna_installed, minidlna_on;
    /* Web servers the user started (John, 2026-11-22: often while making a
     * site), listening on an address other than loopback, so the local
     * network reaches them: the user's own sockets joined to the user's own
     * processes through /proc/<pid>/fd, only while they run. file, a server
     * of files, whose folder is also a share of kind GAUDIT_SHARE_WEB;
     * otherwise a program's own pages, whose files are not known. */
    unsigned n_web;
    struct {
        char program[32];
        unsigned port;
        int file;
    } web[8];
} gaudit_share_services;

typedef struct {
    const char *home;
    const char *publicshare;  /* the public folder in use, or NULL */
    const char *smb_conf;     /* default /etc/samba/smb.conf */
    const char *proc;         /* default /proc */
    unsigned uid;
    const char *dconf_user;   /* default <home>/.config/dconf/user */
    const char *gnome_share;  /* default /usr/libexec/gnome-user-share-webdav */
    const char *etc;          /* default "": put before /etc/... and /usr/... paths, for tests */
} gaudit_share_where;

void gaudit_share_services_find(const gaudit_share_where *where, gaudit_share_services *out);
/* GNOME's remote desktop only (rd_* and its two locks), for Remote Access. */
void gaudit_share_remote_find(const gaudit_share_where *where, gaudit_share_services *out);

/* What a running program is, from its arguments (NUL-separated, as in
 * /proc/<pid>/cmdline): 0 not a web server the table knows, 1 a program's
 * own pages (Vite, Django, Flask …), 2 a server of files (python3 -m
 * http.server, php -S, http-server, serve, ruby -run -e httpd). Its name
 * into program; for a server of files, the folder it was given, if any,
 * into dir (empty when it serves the folder it runs in). Exposed for tests. */
int gaudit_web_server_kind(const char *cmdline, size_t len, char *program, size_t plen, char *dir,
                           size_t dlen);

/* Whether path is folder or inside it (both absolute, no trailing '/'). */
int gaudit_path_within(const char *path, const char *folder);

/* The translation of msgid in a .mo catalog's bytes (no context, the first
 * form of a plural), copied into out. 0 found, -1 not there or not a
 * well-formed catalog. Exposed for tests. */
int gaudit_mo_lookup(const unsigned char *data, size_t len, const char *msgid, char *out,
                     size_t out_len);

/* XDG_PUBLICSHARE_DIR from user-dirs.dirs' text, in the form xdg-user-dirs
 * writes ("$HOME/name" or "/absolute", backslash escapes), resolved
 * against home into out. Exposed for tests. */
gaudit_public_config gaudit_public_parse_user_dirs(const char *text, const char *home, char *out,
                                                   size_t out_len);

/* The same for any key ("XDG_DOWNLOAD_DIR"). */
gaudit_public_config gaudit_user_dirs_parse_key(const char *text, const char *home,
                                                const char *key, char *out, size_t out_len);

/* The language the user's folders are actually named in (John,
 * 2026-11-20), told from their names on the disk, since user-dirs.locale
 * may say another: a folder renamed in one language can stay when the
 * language changes and the user says no to new names. Public, Downloads
 * and Documents, as user-dirs.dirs gives them straight in the home folder,
 * each named as English or as an installed xdg-user-dirs catalog
 * translates it; out gets the language code ("en", "nb") when every one
 * that can be told agrees, "" otherwise (a name of the user's own tells
 * nothing). Returns how many could be told. */
unsigned gaudit_user_dirs_language(const gaudit_public_where *where, char *out, size_t out_len);
