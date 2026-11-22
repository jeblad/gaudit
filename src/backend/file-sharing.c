/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "file-sharing.h"

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_FILE (1024 * 1024)

/* --- The programs -------------------------------------------------------------- */

typedef struct {
    const char *name;
    const char *bins[3];      /* under /usr/bin */
    const char *flatpak;      /* app id, or NULL */
    const char *snap;         /* snap name, or NULL */
    const char *procs[3];     /* process names, as /proc/<pid>/comm gives them */
    const char *autostart;    /* a word in its autostart file's name */
    const char *units[2];     /* system units, a template's prefix ending in '@' */
} program;

static const program clients[GAUDIT_FS_CLIENTS] = {
    { "qbittorrent", { "qbittorrent" }, "org.qbittorrent.qBittorrent", NULL, { "qbittorrent" }, "qbittorrent", { NULL } },
    { "qbittorrent-nox", { "qbittorrent-nox" }, NULL, NULL, { "qbittorrent-nox" }, NULL, { "qbittorrent-nox@" } },
    { "transmission", { "transmission-gtk", "transmission-qt" }, "com.transmissionbt.Transmission", NULL,
      { "transmission-gtk", "transmission-qt" }, "transmission", { NULL } },
    { "transmission-daemon", { "transmission-daemon" }, NULL, NULL, { "transmission-daemon" }, NULL,
      { "transmission-daemon.service" } },
    { "deluge", { "deluge", "deluge-gtk", "deluged" }, "org.deluge_torrent.deluge", NULL, { "deluged", "deluge-gtk", "deluge" },
      "deluge", { "deluged.service" } },
    { "deluge-web", { "deluge-web" }, NULL, NULL, { "deluge-web" }, NULL, { "deluge-web.service" } },
    { "nicotine", { "nicotine" }, "org.nicotine_plus.Nicotine", NULL, { "nicotine" }, "nicotine", { NULL } },
    { "ktorrent", { "ktorrent" }, "org.kde.ktorrent", NULL, { "ktorrent" }, "ktorrent", { NULL } },
    { "fragments", { "fragments" }, "de.haeckerfelix.Fragments", NULL, { "fragments" }, "fragments", { NULL } },
};

static const program adhoc[GAUDIT_FS_ADHOC] = {
    { "warp", { "warp" }, "app.drey.Warp", NULL, { "warp" }, NULL, { NULL } },
    { "wormhole", { "wormhole" }, NULL, NULL, { "wormhole" }, NULL, { NULL } },
    { "croc", { "croc" }, NULL, "croc", { "croc" }, NULL, { NULL } },
    { "warpinator", { "warpinator" }, "org.x.Warpinator", NULL, { "warpinator" }, "warpinator", { NULL } },
    { "localsend", { "localsend", "localsend_app" }, "org.localsend.localsend_app", "localsend",
      { "localsend_app", "localsend" }, "localsend", { NULL } },
    { "onionshare", { "onionshare", "onionshare-cli" }, "org.onionshare.OnionShare", "onionshare",
      { "onionshare", "onionshare-cli" }, NULL, { NULL } },
};

const char *gaudit_fs_client_name(int id)
{
    return id >= 0 && id < GAUDIT_FS_CLIENTS ? clients[id].name : NULL;
}

const char *gaudit_fs_adhoc_name(int id)
{
    return id >= 0 && id < GAUDIT_FS_ADHOC ? adhoc[id].name : NULL;
}

/* --- Small helpers ---------------------------------------------------------------- */

static char *read_text(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    size_t cap = 8192, n = 0;
    char *buf = malloc(cap + 1);
    while (buf != NULL) {
        if (n == cap) {
            if (cap >= MAX_FILE) {
                free(buf);
                buf = NULL;
                break;
            }
            cap *= 2;
            char *b = realloc(buf, cap + 1);
            if (b == NULL) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = b;
        }
        ssize_t r = read(fd, buf + n, cap - n);
        if (r < 0) {
            free(buf);
            buf = NULL;
            break;
        }
        if (r == 0)
            break;
        n += (size_t)r;
    }
    close(fd);
    if (buf != NULL)
        buf[n] = '\0';
    return buf;
}

/* 1 there and readable, 2 there but not readable, 0 not there. */
static int file_state(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return 0;
    return access(path, R_OK) == 0 ? 1 : 2;
}

static int exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static int truthy(const char *v)
{
    return strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0 || strcasecmp(v, "yes") == 0;
}

static int loopback(const char *addr)
{
    return strncmp(addr, "127.", 4) == 0 || strcmp(addr, "::1") == 0 || strcasecmp(addr, "localhost") == 0;
}

/* --- INI ------------------------------------------------------------------------- */

int gaudit_fs_ini_get(const char *text, const char *section, const char *key, char *out, size_t len)
{
    if (text == NULL || section == NULL || key == NULL)
        return -1;
    int in = 0, found = -1;
    size_t klen = strlen(key);
    for (const char *line = text; *line != '\0';) {
        const char *end = strchr(line, '\n');
        size_t n = end != NULL ? (size_t)(end - line) : strlen(line);
        while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t'))
            n--;
        const char *p = line;
        while (n > 0 && (*p == ' ' || *p == '\t')) {
            p++;
            n--;
        }
        if (n > 0 && p[0] == '[') {
            in = n == strlen(section) + 2 && strncmp(p + 1, section, strlen(section)) == 0 && p[n - 1] == ']';
        } else if (in && n > klen && strncmp(p, key, klen) == 0) {
            const char *q = p + klen;
            size_t rest = n - klen;
            while (rest > 0 && (*q == ' ' || *q == '\t')) {
                q++;
                rest--;
            }
            if (rest > 0 && *q == '=') {
                q++;
                rest--;
                while (rest > 0 && (*q == ' ' || *q == '\t')) {
                    q++;
                    rest--;
                }
                snprintf(out, len, "%.*s", (int)rest, q);
                found = 0;  /* the last one counts */
            }
        }
        line = end != NULL ? end + 1 : line + strlen(line);
    }
    return found;
}

/* --- JSON, as far as top-level scalars ---------------------------------------- */

static const char *ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    return p;
}

/* A string at p; its text into out (may be NULL); past it, or NULL. */
static const char *json_string(const char *p, char *out, size_t len)
{
    if (*p != '"')
        return NULL;
    size_t n = 0;
    for (p++; *p != '\0' && *p != '"'; p++) {
        char c = *p;
        if (c == '\\') {
            p++;
            c = *p == 'n' ? '\n' : *p == 't' ? '\t' : *p == 'u' ? '?' : *p;
            if (*p == 'u') {
                for (int i = 0; i < 4; i++)
                    if (!isxdigit((unsigned char)p[1 + i]))
                        return NULL;
                p += 4;
            } else if (*p == '\0') {
                return NULL;
            }
        } else if ((unsigned char)c < 0x20) {
            return NULL;
        }
        if (out != NULL && n + 1 < len)
            out[n++] = c;
    }
    if (*p != '"')
        return NULL;
    if (out != NULL && len > 0)
        out[n] = '\0';
    return p + 1;
}

/* Any value at p, skipped; a scalar's text into out (may be NULL). */
static const char *json_value(const char *p, char *out, size_t len, int depth)
{
    p = ws(p);
    if (depth > 32)
        return NULL;
    if (*p == '"')
        return json_string(p, out, len);
    if (*p == '{' || *p == '[') {
        char close = *p == '{' ? '}' : ']';
        int object = *p == '{';
        p = ws(p + 1);
        if (*p == close)
            return p + 1;
        for (;;) {
            if (object) {
                p = json_string(ws(p), NULL, 0);
                if (p == NULL || *(p = ws(p)) != ':')
                    return NULL;
                p++;
            }
            p = json_value(p, NULL, 0, depth + 1);
            if (p == NULL)
                return NULL;
            p = ws(p);
            if (*p == ',') {
                p++;
                continue;
            }
            return *p == close ? p + 1 : NULL;
        }
    }
    const char *s = p;
    while (*p != '\0' && (isalnum((unsigned char)*p) || *p == '-' || *p == '+' || *p == '.'))
        p++;
    if (p == s)
        return NULL;
    if (out != NULL)
        snprintf(out, len, "%.*s", (int)(p - s), s);
    return p;
}

int gaudit_fs_json_get(const char *text, int n, const char *key, char *out, size_t len)
{
    if (text == NULL)
        return -1;
    const char *p = ws(text);
    for (int i = 0; i < n; i++) {
        p = json_value(p, NULL, 0, 0);
        if (p == NULL)
            return -1;
        p = ws(p);
    }
    if (*p != '{')
        return -1;
    p = ws(p + 1);
    int found = -1;
    while (*p != '}') {
        char k[128];
        p = json_string(p, k, sizeof k);
        if (p == NULL || *(p = ws(p)) != ':')
            return -1;
        char v[512] = "";
        p = json_value(p + 1, v, sizeof v, 1);
        if (p == NULL)
            return -1;
        if (strcmp(k, key) == 0) {
            snprintf(out, len, "%s", v);
            found = 0;
        }
        p = ws(p);
        if (*p == ',')
            p = ws(p + 1);
        else if (*p != '}')
            return -1;
    }
    return found;
}

/* Either form Transmission has used: "download_dir" (4.1) or "download-dir". */
static int json_get_either(const char *text, const char *key, char *out, size_t len)
{
    if (gaudit_fs_json_get(text, 0, key, out, len) == 0)
        return 0;
    char dashed[128];
    snprintf(dashed, sizeof dashed, "%s", key);
    for (char *c = dashed; *c != '\0'; c++)
        if (*c == '_')
            *c = '-';
    return gaudit_fs_json_get(text, 0, dashed, out, len);
}

/* --- Python literals, as Nicotine+ writes its shares ---------------------------- */

static const char *py_string(const char *p, char *out, size_t len)
{
    char q = *p;
    if (q != '\'' && q != '"')
        return NULL;
    size_t n = 0;
    for (p++; *p != '\0' && *p != q; p++) {
        char c = *p;
        if (c == '\\') {
            p++;
            if (*p == '\0')
                return NULL;
            c = *p;
        }
        if (n + 1 < len)
            out[n++] = c;
    }
    if (*p != q)
        return NULL;
    out[n] = '\0';
    return p + 1;
}

int gaudit_fs_python_folders(const char *text, char out[][512], int max)
{
    if (text == NULL)
        return -1;
    const char *p = ws(text);
    if (*p != '[')
        return -1;
    p = ws(p + 1);
    int n = 0;
    while (*p != ']') {
        char a[512], b[512];
        const char *folder = NULL;
        if (*p == '(') {
            p = py_string(ws(p + 1), a, sizeof a);
            if (p == NULL || *(p = ws(p)) != ',')
                return -1;
            p = py_string(ws(p + 1), b, sizeof b);
            if (p == NULL)
                return -1;
            p = ws(p);
            if (*p == ',')
                p = ws(p + 1);
            if (*p != ')')
                return -1;
            p++;
            folder = b;
        } else {
            p = py_string(p, a, sizeof a);
            if (p == NULL)
                return -1;
            folder = a;
        }
        if (n < max)
            snprintf(out[n++], 512, "%s", folder);
        p = ws(p);
        if (*p == ',')
            p = ws(p + 1);
        else if (*p != ']')
            return -1;
    }
    return n;
}

/* --- What is there, what runs, what starts ------------------------------------- */

static int installed(const gaudit_fs_where *w, const program *pr)
{
    char path[1200];
    for (int i = 0; i < 3 && pr->bins[i] != NULL; i++) {
        snprintf(path, sizeof path, "%s/usr/bin/%s", w->root, pr->bins[i]);
        if (exists(path))
            return 1;
    }
    if (pr->flatpak != NULL) {
        snprintf(path, sizeof path, "%s/var/lib/flatpak/app/%s", w->root, pr->flatpak);
        if (exists(path))
            return 1;
        snprintf(path, sizeof path, "%s/.local/share/flatpak/app/%s", w->home, pr->flatpak);
        if (exists(path))
            return 1;
    }
    if (pr->snap != NULL) {
        snprintf(path, sizeof path, "%s/snap/%s", w->root, pr->snap);
        if (exists(path))
            return 1;
    }
    return 0;
}

/* Every process's name, once: /proc/<pid>/comm, readable for any account. */
typedef struct {
    char (*names)[16];
    unsigned n, cap;
} comms;

static void read_comms(const char *proc, comms *c)
{
    c->n = 0;
    c->cap = 4096;
    c->names = calloc(c->cap, 16);
    DIR *d = opendir(proc);
    if (d == NULL || c->names == NULL) {
        if (d != NULL)
            closedir(d);
        return;
    }
    struct dirent *de;
    while (c->n < c->cap && (de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9')
            continue;
        char path[600];
        snprintf(path, sizeof path, "%s/%s/comm", proc, de->d_name);
        char *t = read_text(path);
        if (t == NULL)
            continue;
        t[strcspn(t, "\n")] = '\0';
        snprintf(c->names[c->n++], 16, "%s", t);
        free(t);
    }
    closedir(d);
}

/* The kernel keeps 15 bytes of a name. */
static int running(const comms *c, const program *pr)
{
    for (unsigned i = 0; i < c->n; i++)
        for (int k = 0; k < 3 && pr->procs[k] != NULL; k++)
            if (strncmp(c->names[i], pr->procs[k], 15) == 0
                && strlen(c->names[i]) == (strlen(pr->procs[k]) < 15 ? strlen(pr->procs[k]) : 15))
                return 1;
    return 0;
}

/* An autostart file naming it, not hidden; or one of its system units
 * wanted by a target. */
static int autostarts(const gaudit_fs_where *w, const program *pr)
{
    if (pr->autostart != NULL) {
        char dirs[2][1100];
        snprintf(dirs[0], sizeof dirs[0], "%s/.config/autostart", w->home);
        snprintf(dirs[1], sizeof dirs[1], "%s/etc/xdg/autostart", w->root);
        for (int i = 0; i < 2; i++) {
            DIR *d = opendir(dirs[i]);
            struct dirent *de;
            while (d != NULL && (de = readdir(d)) != NULL) {
                char lower[256];
                snprintf(lower, sizeof lower, "%s", de->d_name);
                for (char *c = lower; *c != '\0'; c++)
                    *c = (char)tolower((unsigned char)*c);
                size_t l = strlen(lower);
                if (l < 9 || strcmp(lower + l - 8, ".desktop") != 0 || strstr(lower, pr->autostart) == NULL)
                    continue;
                char path[1400];
                snprintf(path, sizeof path, "%s/%s", dirs[i], de->d_name);
                char *t = read_text(path);
                int hidden = t != NULL && (strstr(t, "\nHidden=true") != NULL || strstr(t, "\nX-GNOME-Autostart-enabled=false") != NULL);
                free(t);
                if (!hidden) {
                    closedir(d);
                    return 1;
                }
            }
            if (d != NULL)
                closedir(d);
        }
    }
    for (int i = 0; i < 2 && pr->units[i] != NULL; i++) {
        char pattern[1200];
        size_t l = strlen(pr->units[i]);
        snprintf(pattern, sizeof pattern, "%s/etc/systemd/system/*.wants/%s%s", w->root, pr->units[i],
                 pr->units[i][l - 1] == '@' ? "*.service" : "");
        glob_t g;
        int found = glob(pattern, GLOB_NOSORT, NULL, &g) == 0 && g.gl_pathc > 0;
        globfree(&g);
        if (found)
            return 1;
    }
    return 0;
}

/* The settings file of a program: the first of paths that is there. */
static char *settings(const char *const *paths, int n, int *state)
{
    *state = 0;
    for (int i = 0; i < n; i++) {
        if (paths[i] == NULL)
            continue;
        int s = file_state(paths[i]);
        if (s == 1) {
            char *t = read_text(paths[i]);
            *state = t != NULL ? 1 : 2;
            return t;
        }
        if (s == 2)
            *state = 2;
    }
    return NULL;
}

static void folder_of(const gaudit_fs_where *w, const char *value, char *out, size_t len)
{
    if (value[0] == '/')
        snprintf(out, len, "%s", value);
    else if (value[0] == '~' && value[1] == '/')
        snprintf(out, len, "%s/%s", w->home, value + 2);
    else
        out[0] = '\0';
}

static void read_qbittorrent(const gaudit_fs_where *w, gaudit_fs_client *c, int nox)
{
    char a[1100], b[1100];
    snprintf(a, sizeof a, "%s/.config/qBittorrent/qBittorrent.conf", w->home);
    snprintf(b, sizeof b, "%s/.var/app/org.qbittorrent.qBittorrent/config/qBittorrent/qBittorrent.conf", w->home);
    const char *paths[] = { a, nox ? NULL : b };
    char *t = settings(paths, 2, &c->read);
    char v[512];
    /* Defaults where the file says nothing, as qBittorrent 5.1 has them. */
    c->forward = gaudit_fs_ini_get(t, "Network", "PortForwardingEnabled", v, sizeof v) == 0 ? truthy(v)
               : gaudit_fs_ini_get(t, "Preferences", "Connection\\UPnP", v, sizeof v) == 0 ? truthy(v) : 1;
    int webui = gaudit_fs_ini_get(t, "Preferences", "WebUI\\Enabled", v, sizeof v) == 0 ? truthy(v) : nox;
    int local = gaudit_fs_ini_get(t, "Preferences", "WebUI\\Address", v, sizeof v) == 0 && loopback(v);
    c->remote = webui && !local;
    int skip = gaudit_fs_ini_get(t, "Preferences", "WebUI\\AuthSubnetWhitelistEnabled", v, sizeof v) == 0 && truthy(v);
    c->password = c->remote ? (skip ? 0 : 1) : 0;  /* nox makes a temporary one when none is set */
    if (gaudit_fs_ini_get(t, "BitTorrent", "Session\\DefaultSavePath", v, sizeof v) == 0)
        folder_of(w, v, c->folder, sizeof c->folder);
    else
        snprintf(c->folder, sizeof c->folder, "%s/Downloads", w->home);
    free(t);
}

static void read_transmission(const gaudit_fs_where *w, gaudit_fs_client *c, int daemon)
{
    char a[1100], b[1100], s[1100];
    snprintf(a, sizeof a, "%s/.config/%s/settings.json", w->home, daemon ? "transmission-daemon" : "transmission");
    snprintf(b, sizeof b, "%s/.var/app/com.transmissionbt.Transmission/config/transmission/settings.json", w->home);
    snprintf(s, sizeof s, "%s/etc/transmission-daemon/settings.json", w->root);
    const char *paths[] = { a, daemon ? s : b };
    char *t = settings(paths, 2, &c->read);
    if (t == NULL) {
        c->forward = c->remote = c->password = 2;
        return;
    }
    char v[512];
    c->forward = json_get_either(t, "port_forwarding_enabled", v, sizeof v) == 0 ? truthy(v) : 1;
    int rpc = json_get_either(t, "rpc_enabled", v, sizeof v) == 0 ? truthy(v) : 2;
    int local = json_get_either(t, "rpc_bind_address", v, sizeof v) == 0 && loopback(v);
    int listed = json_get_either(t, "rpc_whitelist_enabled", v, sizeof v) == 0 ? truthy(v) : 1;
    int others = 0;
    if (json_get_either(t, "rpc_whitelist", v, sizeof v) == 0) {
        char *save = NULL;
        for (char *e = strtok_r(v, ", ", &save); e != NULL; e = strtok_r(NULL, ", ", &save))
            others |= !loopback(e);
    }
    c->remote = rpc == 2 ? 2 : rpc && !local && (!listed || others);
    c->password = json_get_either(t, "rpc_authentication_required", v, sizeof v) == 0 ? truthy(v) : 0;
    if (json_get_either(t, "download_dir", v, sizeof v) == 0)
        folder_of(w, v, c->folder, sizeof c->folder);
    free(t);
}

/* Deluge's web interface's own default password (deluge/ui/web/server.py). */
#define DELUGE_DEFAULT_SHA1 "2ce1a410bcdcc53064129b6d950f2e9fee4edc1e"

static void read_deluge(const gaudit_fs_where *w, gaudit_fs_client *c)
{
    char a[1100];
    snprintf(a, sizeof a, "%s/.config/deluge/core.conf", w->home);
    const char *paths[] = { a };
    char *t = settings(paths, 1, &c->read);
    char v[512];
    if (t == NULL) {
        c->forward = 1;  /* upnp and natpmp on by default */
        snprintf(c->folder, sizeof c->folder, "%s/Downloads", w->home);
        return;
    }
    int upnp = gaudit_fs_json_get(t, 1, "upnp", v, sizeof v) == 0 ? truthy(v) : 1;
    int natpmp = gaudit_fs_json_get(t, 1, "natpmp", v, sizeof v) == 0 ? truthy(v) : 1;
    c->forward = upnp || natpmp;
    c->remote = gaudit_fs_json_get(t, 1, "allow_remote", v, sizeof v) == 0 && truthy(v);
    c->password = c->remote ? 1 : 0;  /* the daemon always asks, from its auth file */
    if (gaudit_fs_json_get(t, 1, "download_location", v, sizeof v) == 0)
        folder_of(w, v, c->folder, sizeof c->folder);
    free(t);
}

static void read_deluge_web(const gaudit_fs_where *w, gaudit_fs_client *c)
{
    char a[1100];
    snprintf(a, sizeof a, "%s/.config/deluge/web.conf", w->home);
    const char *paths[] = { a };
    char *t = settings(paths, 1, &c->read);
    char v[512];
    /* Without its file, its defaults: every address, the default password. */
    int local = t != NULL && gaudit_fs_json_get(t, 1, "interface", v, sizeof v) == 0 && loopback(v);
    c->remote = !local;
    int dflt = t == NULL || (gaudit_fs_json_get(t, 1, "pwd_sha1", v, sizeof v) == 0 && strcmp(v, DELUGE_DEFAULT_SHA1) == 0);
    c->password = c->remote ? (dflt ? 3 : 1) : 0;
    free(t);
}

static void read_nicotine(const gaudit_fs_where *w, gaudit_fs_client *c, gaudit_fs_found *out)
{
    char a[1100], b[1100];
    snprintf(a, sizeof a, "%s/.config/nicotine/config", w->home);
    snprintf(b, sizeof b, "%s/.var/app/org.nicotine_plus.Nicotine/config/nicotine/config", w->home);
    const char *paths[] = { a, b };
    char *t = settings(paths, 2, &c->read);
    char v[8192];
    c->forward = gaudit_fs_ini_get(t, "server", "upnp", v, sizeof v) == 0 ? truthy(v) : 1;
    const char *keys[] = { "shared", "buddyshared" };
    for (int k = 0; t != NULL && k < 2; k++) {
        if (gaudit_fs_ini_get(t, "transfers", keys[k], v, sizeof v) != 0)
            continue;
        char folders[GAUDIT_FS_MAX_SHARES][512];
        int n = gaudit_fs_python_folders(v, folders, GAUDIT_FS_MAX_SHARES);
        if (n < 0) {
            c->read = 2;  /* a form not known: not guessed */
            continue;
        }
        for (int i = 0; i < n; i++) {
            if (out->n_shares >= GAUDIT_FS_MAX_SHARES) {
                out->more = 1;
                break;
            }
            out->share[out->n_shares].client = GAUDIT_FS_NICOTINE;
            folder_of(w, folders[i], out->share[out->n_shares].path, sizeof out->share[out->n_shares].path);
            if (out->share[out->n_shares].path[0] == '/')
                out->n_shares++;
        }
    }
    free(t);
}

/* The user's own processes that make something here reachable from the
 * internet: ngrok, cloudflared tunnel, ssh or autossh with -R. */
static void read_tunnels(const gaudit_fs_where *w, gaudit_fs_found *out)
{
    DIR *d = opendir(w->proc);
    struct dirent *de;
    while (d != NULL && out->n_tunnels < GAUDIT_FS_MAX_TUNNELS && (de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9')
            continue;
        char path[600];
        snprintf(path, sizeof path, "%s/%s/status", w->proc, de->d_name);
        char *status = read_text(path);
        const char *u = status != NULL ? strstr(status, "\nUid:") : NULL;
        unsigned real = 0;
        int mine = u != NULL && sscanf(u + 6, "%u", &real) == 1 && real == w->uid;
        free(status);
        if (!mine)
            continue;
        snprintf(path, sizeof path, "%s/%s/cmdline", w->proc, de->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        char cmd[4096];
        ssize_t n = fd >= 0 ? read(fd, cmd, sizeof cmd - 1) : -1;
        if (fd >= 0)
            close(fd);
        if (n <= 0)
            continue;
        cmd[n] = '\0';
        const char *base = strrchr(cmd, '/');
        base = base != NULL ? base + 1 : cmd;
        int remote = 0, tunnel = 0;
        for (ssize_t i = (ssize_t)strlen(cmd) + 1; i < n; i += (ssize_t)strlen(cmd + i) + 1) {
            remote |= strncmp(cmd + i, "-R", 2) == 0;
            tunnel |= strcmp(cmd + i, "tunnel") == 0;
        }
        const char *prog = strcmp(base, "ngrok") == 0 ? "ngrok"
                            : strcmp(base, "cloudflared") == 0 && tunnel ? "cloudflared"
                            : (strcmp(base, "ssh") == 0 && remote) ? "ssh"
                            : (strcmp(base, "autossh") == 0 && remote) ? "autossh" : NULL;
        if (prog == NULL)
            continue;
        int seen = 0;
        for (unsigned k = 0; k < out->n_tunnels; k++)
            seen |= strcmp(out->tunnel[k].program, prog) == 0 && !out->tunnel[k].system;
        if (seen)
            continue;
        snprintf(out->tunnel[out->n_tunnels].program, sizeof out->tunnel[0].program, "%s", prog);
        out->tunnel[out->n_tunnels++].system = 0;
    }
    if (d != NULL)
        closedir(d);
    /* Services of the system's, switched on at start-up. */
    static const char *const units[][2] = { { "cloudflared.service", "cloudflared" }, { "ngrok.service", "ngrok" } };
    for (size_t i = 0; i < 2 && out->n_tunnels < GAUDIT_FS_MAX_TUNNELS; i++) {
        char pattern[1200];
        snprintf(pattern, sizeof pattern, "%s/etc/systemd/system/*.wants/%s", w->root, units[i][0]);
        glob_t g;
        int found = glob(pattern, GLOB_NOSORT, NULL, &g) == 0 && g.gl_pathc > 0;
        globfree(&g);
        if (!found)
            continue;
        snprintf(out->tunnel[out->n_tunnels].program, sizeof out->tunnel[0].program, "%s", units[i][1]);
        out->tunnel[out->n_tunnels++].system = 1;
    }
}

int gaudit_fs_find(const gaudit_fs_where *where, gaudit_fs_found *out)
{
    if (where == NULL || where->home == NULL || where->home[0] != '/' || out == NULL)
        return -1;
    gaudit_fs_where w = *where;
    if (w.root == NULL)
        w.root = "";
    if (w.proc == NULL)
        w.proc = "/proc";
    memset(out, 0, sizeof *out);
    comms c;
    read_comms(w.proc, &c);
    for (int i = 0; i < GAUDIT_FS_CLIENTS; i++) {
        gaudit_fs_client *cl = &out->client[i];
        cl->installed = installed(&w, &clients[i]);
        if (!cl->installed)
            continue;
        cl->running = running(&c, &clients[i]);
        cl->autostart = autostarts(&w, &clients[i]);
        switch (i) {
        case GAUDIT_FS_QBITTORRENT: read_qbittorrent(&w, cl, 0); break;
        case GAUDIT_FS_QBITTORRENT_NOX: read_qbittorrent(&w, cl, 1); break;
        case GAUDIT_FS_TRANSMISSION: read_transmission(&w, cl, 0); break;
        case GAUDIT_FS_TRANSMISSION_DAEMON: read_transmission(&w, cl, 1); break;
        case GAUDIT_FS_DELUGE: read_deluge(&w, cl); break;
        case GAUDIT_FS_DELUGE_WEB: read_deluge_web(&w, cl); break;
        case GAUDIT_FS_NICOTINE: read_nicotine(&w, cl, out); break;
        default: cl->forward = cl->remote = cl->password = 2; break;  /* settings not read */
        }
    }
    for (int i = 0; i < GAUDIT_FS_ADHOC; i++) {
        out->adhoc[i].installed = installed(&w, &adhoc[i]);
        if (!out->adhoc[i].installed)
            continue;
        out->adhoc[i].running = running(&c, &adhoc[i]);
        out->adhoc[i].autostart = autostarts(&w, &adhoc[i]);
    }
    free(c.names);
    read_tunnels(&w, out);
    return 0;
}
