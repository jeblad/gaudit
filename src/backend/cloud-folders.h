/* SPDX-License-Identifier: GPL-3.0-only */
/* Cloud folders: which file synchronization clients are set up, and where
 * their folders are, found as the user from their own files, /proc and
 * known places only, never by running them. Only what the project's table
 * knows (AGENTS.md, the cloud plugin): Dropbox, Nextcloud, ownCloud,
 * MEGAsync, pCloud, Tresorit, the onedrive client, Insync, Jottacloud's
 * jotta-cli and rclone. Of rclone only each remote's name and type are
 * read (and a crypt remote's "remote"), never anything else in its
 * section, which holds tokens and passwords. Also the gathering folder
 * (~/Cloud, ~/Skytjenester, ...), and whether each folder is under it.
 * Plain C, for the collection. */
#pragma once

#include <stddef.h>

#define GAUDIT_CLOUD_MAX 48

typedef enum {
    GAUDIT_CLOUD_FOLDER = 0,   /* the client's own settings name the folder */
    GAUDIT_CLOUD_DEFAULT,      /* the client's default folder is there; its settings
                                  cannot be read, so it may not be the one it uses */
    GAUDIT_CLOUD_INSTALLED,    /* the client is installed; where its folder is cannot be seen */
    GAUDIT_CLOUD_MOUNT,        /* mounted (pCloud, rclone mount) */
    GAUDIT_CLOUD_SETUP,        /* set up, with no folder of its own (an rclone remote) */
} gaudit_cloud_how;

typedef struct {
    char client[16];    /* dropbox, nextcloud, owncloud, megasync, pcloud, tresorit,
                           onedrive, insync, jotta-cli, rclone */
    char service[16];   /* dropbox, nextcloud, owncloud, mega, pcloud, tresorit, onedrive,
                           google-drive, jottacloud, proton-drive, webdav */
    gaudit_cloud_how how;
    char path[512];     /* the folder or mount point, absolute; "" for none */
    char name[128];     /* an rclone remote's name, an Insync account; "" for none */
    int encrypted;      /* an rclone crypt remote over it: encrypted before it leaves */
    char via[128];      /* ... that crypt remote's name, "" for none */
    char under[128];    /* ... and the folder on this remote it keeps its files in
                           ("Encrypted"), "" when it is the remote's whole root */
    char disk[8];       /* an rclone mount: "private" when what is mounted is the
                           crypt remote, "plain" when it is the remote itself (each
                           disk is judged for itself); "" for
                           anything else, an rclone remote not mounted too */
    int gathered;       /* the folder is under the gathering folder */
} gaudit_cloud_finding;

/* A systemd user unit that mounts an rclone remote (rclone-*.service, as
 * the cloud plugin makes them, or any of that name that runs rclone mount). */
#define GAUDIT_CLOUD_MAX_UNITS 16
typedef struct {
    char file[64];      /* its file name */
    char path[512];     /* where it mounts, absolute */
    int enabled;        /* started at login (default.target wants it) */
    int mounted;        /* mounted now */
} gaudit_cloud_unit;

typedef struct {
    gaudit_cloud_finding f[GAUDIT_CLOUD_MAX];
    unsigned n;
    int more;
    char gathering[512];        /* the gathering folder, "" for none */
    unsigned gathering_count;   /* how many gathering folders there are (a duplicate: > 1) */
    int rclone_unreadable;      /* rclone's settings are encrypted, or could not be read */
    gaudit_cloud_unit units[GAUDIT_CLOUD_MAX_UNITS];
    unsigned n_units;
} gaudit_cloud_findings;

typedef struct {
    const char *home;
    const char *mounts;   /* default /proc/self/mounts */
    const char *root;     /* prefix for /usr/bin and the like, "" in use; for tests */
} gaudit_cloud_where;

/* 0 when the home folder could be used, -1 otherwise. */
int gaudit_cloud_find(const gaudit_cloud_where *where, gaudit_cloud_findings *out);

/* The remote's name (before its colon) and the mount point (absolute) of
 * the rclone unit file in home's ~/.config/systemd/user; 0 when read. */
int gaudit_cloud_unit_mount(const char *home, const char *file, char name[128], char path[512]);

/* Whether something is mounted at path (mounts: NULL for /proc/self/mounts). */
int gaudit_cloud_is_mounted(const char *mounts, const char *path);

/* The rclone remotes that go with file's unit: its own, and a crypt
 * remote's one under it, each only while no other unit mounts it, nothing
 * else has it mounted now (mounts: NULL for /proc/self/mounts), and no
 * other crypt remote is over it: a service's setup shared by several
 * folders stays. names gets *n of them; -1 when the unit
 * or rclone's settings cannot be read (encrypted ones too). */
int gaudit_cloud_remove_plan(const char *home, const char *mounts, const char *file, char names[2][128],
                             unsigned *n);

/* The "path" values in Dropbox's info.json text, one per account, in order:
 * how many, at most max, each copied into out[i] (absolute, plain). For
 * tests. */
unsigned gaudit_cloud_dropbox_paths(const char *json, char out[][512], unsigned max);

/* A text file read whole, to its end whatever size it gives (a file in
 * /proc, such as the mount list, says 0), at most 1 MiB; NULL when it
 * cannot be read or is larger. The caller frees it. For tests. */
char *gaudit_cloud_read_text(const char *path);

/* --- The gathering folder's name, and the words for the two disks -------------
 *
 * Named in the language the user's folders were named in at the first
 * login (~/.config/user-dirs.locale, which stays when the language changes
 * later), so they sit with the other folders. English
 * for any language not in the table. The words name an encrypted service's
 * two mounts: "Dropbox (privat)" and "Dropbox (delt)", the service
 * first so both sort together. */
typedef struct {
    const char *lang;        /* "en", "nb", ... */
    const char *gathering;   /* "Cloud", "Skytjenester", ... */
    const char *private_word;
    const char *shared_word;
    const char *shared_before;  /* the word the shareable disk was named with before */
} gaudit_cloud_language;

extern const gaudit_cloud_language gaudit_cloud_languages[];
extern const unsigned gaudit_cloud_languages_count;

/* The language for a locale as user-dirs.locale gives it ("nb_NO"); the
 * first entry, English, for NULL or one not in the table. */
const gaudit_cloud_language *gaudit_cloud_language_for(const char *locale);
/* The language by its code ("nb"), NULL for one not in the table. */
const gaudit_cloud_language *gaudit_cloud_language_by_code(const char *lang);

/* The language the folders are actually named in, from
 * what is on the disk, since user-dirs.locale may say another: the words of
 * a disk already there (a name ending in " (private)", " (delt)", or the
 * earlier " (delt mappe)");
 * else dirs_lang, the language the user's own folders are named in
 * (gaudit_user_dirs_language: Public, Downloads, Documents; "" not known);
 * else fallback. Any argument may be NULL. */
const gaudit_cloud_language *gaudit_cloud_language_in_use(const char *const *disk_names,
                                                          size_t n_disks, const char *dirs_lang,
                                                          const gaudit_cloud_language *fallback);

/* 1 when name is a gathering folder's name the program knows: every
 * language's, and those seen before (SkyTjenester). */
int gaudit_cloud_gathering_known(const char *name);

/* Where new cloud folders go in this home: the gathering folder there is,
 * when there is exactly one, else the one named in the language of
 * user-dirs.locale; and that language, for the disks' words. gathering
 * gets the name alone ("Skytjenester"). */
void gaudit_cloud_choose(const char *home, char *gathering, size_t len,
                         const gaudit_cloud_language **lang);
