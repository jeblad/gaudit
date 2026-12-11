/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "p2p" mode, as the user (John, 2026-11-22):
 *
 *   p2p quick    the file sharing programs there, how each is set up, the
 *                interactive tools between two parties, and tunnels
 *   p2p full     the same, and files that look like secrets in what the
 *                programs share (their download folders and the folders
 *                chosen to share)
 *
 * Read from files and /proc only (file-sharing.h); nothing changes. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "p2p-mode.h"

#include "file-sharing.h"
#include "fs-lines.h"
#include "public-share.h"
#include "secret-scan.h"

#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SECRETS_MAX 50

/* "~/..." in the home folder, else as it is. */
static void shown(const char *home, const char *path, char *out, size_t len)
{
    size_t h = strlen(home);
    if (strncmp(path, home, h) == 0 && (path[h] == '/' || path[h] == '\0'))
        snprintf(out, len, "~%s", path + h);
    else
        snprintf(out, len, "%s", path);
}

typedef struct {
    FILE *out;
    const char *home, *folder, *client;
    unsigned found, sent;
} secret_ctx;

static void on_secret(const gaudit_secret_hit *hit, void *data)
{
    secret_ctx *c = data;
    c->found++;
    char abs[2048], path[2048];
    snprintf(abs, sizeof abs, "%s/%s", c->folder, hit->rel);
    shown(c->home, abs, path, sizeof path);
    gaudit_fs_secret_line s = { 0 };
    /* A name cut short would point at another file: left out of the list. */
    if (c->sent >= SECRETS_MAX || strlen(path) >= sizeof s.path)
        return;
    snprintf(s.path, sizeof s.path, "%.255s", path);
    snprintf(s.reason, sizeof s.reason, "%s", hit->reason);
    snprintf(s.client, sizeof s.client, "%s", c->client);
    char buf[2048];
    if (gaudit_fs_format_secret(&s, buf, sizeof buf) == 0 && fputs(buf, c->out) >= 0)
        c->sent++;
}

/* Each folder once, on the home folder's own filesystem only (a network
 * folder: listing it may fetch it), never the home folder itself or above
 * it (that is Private Files' search). */
static void search(const char *home, const gaudit_fs_found *f, FILE *out)
{
    struct stat hs;
    if (stat(home, &hs) != 0)
        return;
    secret_ctx c = { .out = out, .home = home };
    gaudit_fs_scan_line sum = { 0 };
    char done[64][512];
    unsigned n_done = 0;
    for (int pass = 0; pass < 2; pass++) {
        unsigned n = pass == 0 ? GAUDIT_FS_CLIENTS : f->n_shares;
        for (unsigned i = 0; i < n && n_done < 64; i++) {
            const char *folder = pass == 0 ? f->client[i].folder : f->share[i].path;
            int client = pass == 0 ? (int)i : f->share[i].client;
            /* A download folder counts while the program shares: running, or started at login. */
            if (folder[0] != '/' || (pass == 0 && !(f->client[i].running || f->client[i].autostart)))
                continue;
            struct stat st;
            if (lstat(folder, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_dev != hs.st_dev
                || gaudit_path_within(home, folder))
                continue;
            int seen = 0;
            for (unsigned k = 0; k < n_done && !seen; k++)
                seen = gaudit_path_within(folder, done[k]);
            if (seen)
                continue;
            snprintf(done[n_done++], sizeof done[0], "%s", folder);
            c.folder = folder;
            c.client = gaudit_fs_client_name(client);
            gaudit_secret_stats stats;
            if (gaudit_secret_scan_area(folder, getuid(), on_secret, &c, &stats) == 0)
                sum.folders++;
        }
    }
    sum.found = c.found;
    sum.more = c.found > c.sent;
    char buf[256];
    if (gaudit_fs_format_scan(&sum, buf, sizeof buf) == 0)
        fputs(buf, out);
}

int gaudit_p2p_collect(const char *root, const char *home, const char *proc, unsigned uid, int full,
                       FILE *out)
{
    gaudit_fs_where w = { .root = root, .home = home, .proc = proc, .uid = uid };
    static gaudit_fs_found f;
    if (gaudit_fs_find(&w, &f) != 0)
        return 1;
    char buf[2048];
    unsigned clients = 0;
    for (int i = 0; i < GAUDIT_FS_CLIENTS; i++) {
        const gaudit_fs_client *c = &f.client[i];
        if (!c->installed)
            continue;
        gaudit_fs_client_line l = { .running = c->running, .autostart = c->autostart, .read = c->read,
                                    .forward = c->forward, .remote = c->remote, .password = c->password };
        snprintf(l.id, sizeof l.id, "%s", gaudit_fs_client_name(i));
        /* A folder too long to send whole is left out: cut, it names another. */
        char folder[2048];
        shown(home, c->folder, folder, sizeof folder);
        if (strlen(folder) < sizeof l.folder)
            snprintf(l.folder, sizeof l.folder, "%.255s", folder);
        if (gaudit_fs_format_client(&l, buf, sizeof buf) == 0 && fputs(buf, out) >= 0)
            clients++;
    }
    unsigned shares = 0;
    for (unsigned i = 0; i < f.n_shares; i++) {
        gaudit_fs_share_line s = { 0 };
        snprintf(s.client, sizeof s.client, "%s", gaudit_fs_client_name(f.share[i].client));
        char path[2048];
        shown(home, f.share[i].path, path, sizeof path);
        if (strlen(path) >= sizeof s.path)
            continue;
        snprintf(s.path, sizeof s.path, "%.255s", path);
        if (gaudit_fs_format_share(&s, buf, sizeof buf) == 0 && fputs(buf, out) >= 0)
            shares++;
    }
    for (int i = 0; i < GAUDIT_FS_ADHOC; i++) {
        if (!f.adhoc[i].installed)
            continue;
        gaudit_fs_adhoc_line a = { .running = f.adhoc[i].running, .autostart = f.adhoc[i].autostart };
        snprintf(a.id, sizeof a.id, "%s", gaudit_fs_adhoc_name(i));
        if (gaudit_fs_format_adhoc(&a, buf, sizeof buf) == 0)
            fputs(buf, out);
    }
    for (unsigned i = 0; i < f.n_tunnels; i++) {
        gaudit_fs_tunnel_line t = { .system = f.tunnel[i].system };
        snprintf(t.program, sizeof t.program, "%s", f.tunnel[i].program);
        if (gaudit_fs_format_tunnel(&t, buf, sizeof buf) == 0)
            fputs(buf, out);
    }
    if (full)
        search(home, &f, out);
    gaudit_fs_end_line e = { .clients = clients, .shares = shares, .more = f.more };
    if (gaudit_fs_format_end(&e, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_p2p_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 1;
    if (argc == 3 && (strcmp(argv[2], "quick") == 0 || strcmp(argv[2], "full") == 0))
        return gaudit_p2p_collect("", pw->pw_dir, "/proc", (unsigned)getuid(), strcmp(argv[2], "full") == 0, stdout);
    return 2;
}
