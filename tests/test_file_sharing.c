/* SPDX-License-Identifier: GPL-3.0-only */
/* File Sharing: the readers of each program's settings, in the forms the
 * packages write them, what is found on a tree of the test's own, and the
 * collection's lines. */
#define _GNU_SOURCE
#include "file-sharing.h"
#include "fs-lines.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static char base[1024];

static void put(const char *rel, const char *text)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", base, rel);
    /* Every folder on the way. */
    for (char *p = path + strlen(base) + 1; (p = strchr(p, '/')) != NULL; p++) {
        *p = '\0';
        mkdir(path, 0755);
        *p = '/';
    }
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static void put_bytes(const char *rel, const char *data, size_t len)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", base, rel);
    FILE *f = fopen(path, "wb");
    if (f != NULL) {
        fwrite(data, 1, len, f);
        fclose(f);
    }
}

int main(void)
{
    char v[512];
    /* INI, Qt's and Python's. */
    const char *qt = "[BitTorrent]\nSession\\DefaultSavePath=/srv/torrents\n\n[Preferences]\nWebUI\\Enabled=true\n";
    CHECK(gaudit_fs_ini_get(qt, "Preferences", "WebUI\\Enabled", v, sizeof v) == 0 && strcmp(v, "true") == 0);
    CHECK(gaudit_fs_ini_get(qt, "BitTorrent", "Session\\DefaultSavePath", v, sizeof v) == 0 && strcmp(v, "/srv/torrents") == 0);
    CHECK(gaudit_fs_ini_get(qt, "Preferences", "Session\\DefaultSavePath", v, sizeof v) == -1);
    CHECK(gaudit_fs_ini_get("[server]\nupnp = False\n", "server", "upnp", v, sizeof v) == 0 && strcmp(v, "False") == 0);
    /* JSON: the first object, and the second (Deluge's header first). */
    const char *json = "{\"rpc_enabled\": true, \"rpc_whitelist\": \"127.0.0.1,::1\", \"x\": {\"y\": [1, 2]}, \"n\": 9091}";
    CHECK(gaudit_fs_json_get(json, 0, "rpc_whitelist", v, sizeof v) == 0 && strcmp(v, "127.0.0.1,::1") == 0);
    CHECK(gaudit_fs_json_get(json, 0, "n", v, sizeof v) == 0 && strcmp(v, "9091") == 0);
    CHECK(gaudit_fs_json_get(json, 0, "y", v, sizeof v) == -1);  /* not top level */
    const char *deluge = "{\n \"file\": 1,\n \"format\": 1\n}{\n \"allow_remote\": true,\n \"upnp\": false\n}";
    CHECK(gaudit_fs_json_get(deluge, 1, "allow_remote", v, sizeof v) == 0 && strcmp(v, "true") == 0);
    CHECK(gaudit_fs_json_get("{\"a\": }", 0, "a", v, sizeof v) == -1);
    /* Python literals, as Nicotine+ writes its shares. */
    char folders[4][512];
    CHECK(gaudit_fs_python_folders("[('Music', '/home/u/Music'), (\"Odd 'name'\", \"/srv/x\")]", folders, 4) == 2
          && strcmp(folders[0], "/home/u/Music") == 0 && strcmp(folders[1], "/srv/x") == 0);
    CHECK(gaudit_fs_python_folders("[]", folders, 4) == 0);
    CHECK(gaudit_fs_python_folders("['/home/u/Old']", folders, 4) == 1 && strcmp(folders[0], "/home/u/Old") == 0);
    CHECK(gaudit_fs_python_folders("__import__('os')", folders, 4) == -1);

    /* A tree of the test's own. */
    snprintf(base, sizeof base, "%s/gaudit-fs-XXXXXX", getcwd(v, sizeof v) != NULL ? v : ".");
    if (mkdtemp(base) == NULL)
        return 1;
    char home[1100], proc[1100];
    snprintf(home, sizeof home, "%s/home", base);
    snprintf(proc, sizeof proc, "%s/proc", base);
    put("usr/bin/qbittorrent", "");
    put("usr/bin/transmission-gtk", "");
    put("usr/bin/deluge-web", "");
    put("usr/bin/nicotine", "");
    put("usr/bin/croc", "");
    put("usr/bin/warpinator", "");
    put("home/.config/qBittorrent/qBittorrent.conf",
        "[Network]\nPortForwardingEnabled=true\n\n[Preferences]\nWebUI\\Enabled=true\nWebUI\\Address=*\n"
        "WebUI\\AuthSubnetWhitelistEnabled=true\n");
    put("home/.config/transmission/settings.json",
        "{\n \"download-dir\": \"/srv/dl\",\n \"rpc-enabled\": true,\n \"rpc-bind-address\": \"0.0.0.0\",\n"
        " \"rpc-whitelist-enabled\": true,\n \"rpc-whitelist\": \"127.0.0.1,::1\",\n \"port-forwarding-enabled\": false\n}\n");
    put("home/.config/deluge/web.conf", "{\"file\": 2, \"format\": 1}{\"interface\": \"0.0.0.0\", \"pwd_sha1\": \"2ce1a410bcdcc53064129b6d950f2e9fee4edc1e\"}");
    put("home/.config/nicotine/config", "[server]\nupnp = True\n\n[transfers]\nshared = [('Music', '/srv/music')]\nbuddyshared = []\n");
    put("home/.config/autostart/org.x.Warpinator.desktop", "[Desktop Entry]\nName=Warpinator\n");
    put("home/.config/autostart/org.qbittorrent.qBittorrent.desktop", "[Desktop Entry]\nName=qBittorrent\nHidden=true\n");
    /* Processes: qBittorrent and Deluge's web page run; an ssh tunnel of the user's. */
    put("proc/10/comm", "qbittorrent\n");
    put("proc/10/status", "Name:\tqbittorrent\nUid:\t1000\t1000\t1000\t1000\n");
    put("proc/11/comm", "deluge-web\n");
    put("proc/11/status", "Name:\tdeluge-web\nUid:\t1000\t1000\t1000\t1000\n");
    put("proc/12/comm", "ssh\n");
    put("proc/12/status", "Name:\tssh\nUid:\t1000\t1000\t1000\t1000\n");
    put_bytes("proc/12/cmdline", "/usr/bin/ssh\0-R\0" "8080:localhost:80\0host", 40);
    put("proc/13/comm", "ssh\n");
    put("proc/13/status", "Name:\tssh\nUid:\t1000\t1000\t1000\t1000\n");
    put_bytes("proc/13/cmdline", "/usr/bin/ssh\0host", 18);
    gaudit_fs_where w = { .root = base, .home = home, .proc = proc, .uid = 1000 };
    gaudit_fs_found f;
    CHECK(gaudit_fs_find(&w, &f) == 0);
    const gaudit_fs_client *q = &f.client[GAUDIT_FS_QBITTORRENT];
    CHECK(q->installed && q->running && !q->autostart && q->read == 1 && q->forward == 1 && q->remote == 1
          && q->password == 0);  /* the subnet whitelist lets some in without one */
    CHECK(strstr(q->folder, "/home/Downloads") != NULL);
    const gaudit_fs_client *t = &f.client[GAUDIT_FS_TRANSMISSION];
    CHECK(t->installed && !t->running && t->forward == 0 && t->remote == 0 && strcmp(t->folder, "/srv/dl") == 0);
    const gaudit_fs_client *d = &f.client[GAUDIT_FS_DELUGE_WEB];
    CHECK(d->installed && d->running && d->remote == 1 && d->password == 3);
    CHECK(!f.client[GAUDIT_FS_DELUGE].installed && !f.client[GAUDIT_FS_KTORRENT].installed);
    CHECK(f.client[GAUDIT_FS_NICOTINE].forward == 1 && f.n_shares == 1 && strcmp(f.share[0].path, "/srv/music") == 0);
    CHECK(f.adhoc[GAUDIT_FS_CROC].installed && !f.adhoc[GAUDIT_FS_CROC].autostart);
    CHECK(f.adhoc[GAUDIT_FS_WARPINATOR].installed && f.adhoc[GAUDIT_FS_WARPINATOR].autostart);
    CHECK(f.n_tunnels == 1 && strcmp(f.tunnel[0].program, "ssh") == 0 && !f.tunnel[0].system);

    /* The lines round-trip and refuse what they should. */
    char buf[2048];
    gaudit_fs_client_line cl = { .id = "deluge-web", .running = 1, .remote = 1, .password = 3, .folder = "~/Downloads" }, cl2;
    CHECK(gaudit_fs_format_client(&cl, buf, sizeof buf) == 0 && gaudit_fs_parse_client(buf, &cl2) == 0
          && cl2.password == 3 && strcmp(cl2.folder, "~/Downloads") == 0);
    snprintf(cl.id, sizeof cl.id, "evil");
    CHECK(gaudit_fs_format_client(&cl, buf, sizeof buf) == -1);
    gaudit_fs_tunnel_line tl = { .program = "cloudflared", .system = 1 };
    CHECK(gaudit_fs_format_tunnel(&tl, buf, sizeof buf) == 0 && gaudit_fs_parse_tunnel(buf, NULL) == 0);
    CHECK(gaudit_fs_parse_tunnel("(fs-tunnel (program \"nc\") (system 0))", NULL) == -1);
    gaudit_fs_share_line sl = { .client = "nicotine", .path = "relative" };
    CHECK(gaudit_fs_format_share(&sl, buf, sizeof buf) == -1);

    char cmd[1200];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", base);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
