/* SPDX-License-Identifier: GPL-3.0-only */
#include "fs-lines.h"

#include "collector.h"
#include "file-sharing.h"
#include "probe-quote.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 2048
#define N(a) (sizeof (a) / sizeof (a)[0])

static int done(int n, size_t len)
{
    return n > 0 && (size_t)n < len ? 0 : -1;
}

static int one_line(const char *line, char *copy)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    return 0;
}

static int known_client(const char *id)
{
    for (int i = 0; i < GAUDIT_FS_CLIENTS; i++)
        if (strcmp(id, gaudit_fs_client_name(i)) == 0)
            return 1;
    return 0;
}

static int known_adhoc(const char *id)
{
    for (int i = 0; i < GAUDIT_FS_ADHOC; i++)
        if (strcmp(id, gaudit_fs_adhoc_name(i)) == 0)
            return 1;
    return 0;
}

static int known_tunnel(const char *p)
{
    static const char *const ok[] = { "ngrok", "cloudflared", "ssh", "autossh" };
    for (size_t i = 0; i < N(ok); i++)
        if (strcmp(p, ok[i]) == 0)
            return 1;
    return 0;
}

/* "~/..." or absolute, printable. */
static int plain_path(const char *p, int may_be_empty)
{
    if (p[0] == '\0')
        return may_be_empty;
    if (p[0] != '/' && !(p[0] == '~' && (p[1] == '/' || p[1] == '\0')))
        return 0;
    for (const unsigned char *c = (const unsigned char *)p; *c != '\0'; c++)
        if (*c < 0x20 || *c == 0x7f)
            return 0;
    return 1;
}

static int plain_word(const char *w)
{
    if (w[0] == '\0')
        return 0;
    for (const char *c = w; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-'))
            return 0;
    return 1;
}

static int client_ok(const gaudit_fs_client_line *c)
{
    return known_client(c->id) && (c->running == 0 || c->running == 1) && (c->autostart == 0 || c->autostart == 1)
        && c->read >= 0 && c->read <= 2 && c->forward >= 0 && c->forward <= 2 && c->remote >= 0 && c->remote <= 2
        && c->password >= 0 && c->password <= 3 && plain_path(c->folder, 1);
}

int gaudit_fs_format_client(const gaudit_fs_client_line *c, char *buf, size_t len)
{
    char folder[sizeof c->folder * 2 + 3];
    if (!client_ok(c) || gaudit_probe_quote(folder, sizeof folder, c->folder) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(fs-client (id \"%s\") (running %d) (autostart %d) (read %d) (forward %d)"
                         " (remote %d) (password %d) (folder %s))\n",
                         c->id, c->running, c->autostart, c->read, c->forward, c->remote, c->password, folder),
                len);
}

int gaudit_fs_parse_client(const char *line, gaudit_fs_client_line *out)
{
    char copy[MAX_LINE];
    gaudit_fs_client_line c = { 0 };
    long long v[6];
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = c.id, .text_len = sizeof c.id },
        { .key = "running", .value = &v[0], .max = 1 },
        { .key = "autostart", .value = &v[1], .max = 1 },
        { .key = "read", .value = &v[2], .max = 2 },
        { .key = "forward", .value = &v[3], .max = 2 },
        { .key = "remote", .value = &v[4], .max = 2 },
        { .key = "password", .value = &v[5], .max = 3 },
        { .key = "folder", .text = c.folder, .text_len = sizeof c.folder },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-client", f, N(f)) != 0)
        return -1;
    c.running = (int)v[0];
    c.autostart = (int)v[1];
    c.read = (int)v[2];
    c.forward = (int)v[3];
    c.remote = (int)v[4];
    c.password = (int)v[5];
    if (!client_ok(&c))
        return -1;
    if (out != NULL)
        *out = c;
    return 0;
}

int gaudit_fs_format_share(const gaudit_fs_share_line *s, char *buf, size_t len)
{
    char path[sizeof s->path * 2 + 3];
    if (!known_client(s->client) || !plain_path(s->path, 0) || gaudit_probe_quote(path, sizeof path, s->path) != 0)
        return -1;
    return done(snprintf(buf, len, "(fs-share (client \"%s\") (path %s))\n", s->client, path), len);
}

int gaudit_fs_parse_share(const char *line, gaudit_fs_share_line *out)
{
    char copy[MAX_LINE];
    gaudit_fs_share_line s = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "client", .text = s.client, .text_len = sizeof s.client },
        { .key = "path", .text = s.path, .text_len = sizeof s.path },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-share", f, N(f)) != 0
        || !known_client(s.client) || !plain_path(s.path, 0))
        return -1;
    if (out != NULL)
        *out = s;
    return 0;
}

int gaudit_fs_format_adhoc(const gaudit_fs_adhoc_line *a, char *buf, size_t len)
{
    if (!known_adhoc(a->id) || a->running < 0 || a->running > 1 || a->autostart < 0 || a->autostart > 1)
        return -1;
    return done(snprintf(buf, len, "(fs-adhoc (id \"%s\") (running %d) (autostart %d))\n", a->id, a->running,
                         a->autostart), len);
}

int gaudit_fs_parse_adhoc(const char *line, gaudit_fs_adhoc_line *out)
{
    char copy[MAX_LINE];
    gaudit_fs_adhoc_line a = { 0 };
    long long v[2];
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = a.id, .text_len = sizeof a.id },
        { .key = "running", .value = &v[0], .max = 1 },
        { .key = "autostart", .value = &v[1], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-adhoc", f, N(f)) != 0 || !known_adhoc(a.id))
        return -1;
    a.running = (int)v[0];
    a.autostart = (int)v[1];
    if (out != NULL)
        *out = a;
    return 0;
}

int gaudit_fs_format_tunnel(const gaudit_fs_tunnel_line *t, char *buf, size_t len)
{
    if (!known_tunnel(t->program) || t->system < 0 || t->system > 1)
        return -1;
    return done(snprintf(buf, len, "(fs-tunnel (program \"%s\") (system %d))\n", t->program, t->system), len);
}

int gaudit_fs_parse_tunnel(const char *line, gaudit_fs_tunnel_line *out)
{
    char copy[MAX_LINE];
    gaudit_fs_tunnel_line t = { 0 };
    long long v;
    const gaudit_sexpr_field f[] = {
        { .key = "program", .text = t.program, .text_len = sizeof t.program },
        { .key = "system", .value = &v, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-tunnel", f, N(f)) != 0 || !known_tunnel(t.program))
        return -1;
    t.system = (int)v;
    if (out != NULL)
        *out = t;
    return 0;
}

int gaudit_fs_format_secret(const gaudit_fs_secret_line *s, char *buf, size_t len)
{
    char path[sizeof s->path * 2 + 3];
    if (!plain_path(s->path, 0) || !plain_word(s->reason) || !known_client(s->client)
        || gaudit_probe_quote(path, sizeof path, s->path) != 0)
        return -1;
    return done(snprintf(buf, len, "(fs-secret (path %s) (reason \"%s\") (client \"%s\"))\n", path, s->reason,
                         s->client), len);
}

int gaudit_fs_parse_secret(const char *line, gaudit_fs_secret_line *out)
{
    char copy[MAX_LINE];
    gaudit_fs_secret_line s = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "path", .text = s.path, .text_len = sizeof s.path },
        { .key = "reason", .text = s.reason, .text_len = sizeof s.reason },
        { .key = "client", .text = s.client, .text_len = sizeof s.client },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-secret", f, N(f)) != 0 || !plain_path(s.path, 0)
        || !plain_word(s.reason) || !known_client(s.client))
        return -1;
    if (out != NULL)
        *out = s;
    return 0;
}

int gaudit_fs_format_scan(const gaudit_fs_scan_line *s, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(fs-secret-scan (folders %u) (found %u) (more %d))\n", s->folders, s->found,
                         s->more ? 1 : 0), len);
}

int gaudit_fs_parse_scan(const char *line, gaudit_fs_scan_line *out)
{
    char copy[MAX_LINE];
    long long v[3];
    const gaudit_sexpr_field f[] = {
        { .key = "folders", .value = &v[0], .max = 1000 },
        { .key = "found", .value = &v[1], .max = 1000000 },
        { .key = "more", .value = &v[2], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-secret-scan", f, N(f)) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_fs_scan_line){ .folders = (unsigned)v[0], .found = (unsigned)v[1], .more = (int)v[2] };
    return 0;
}

int gaudit_fs_format_end(const gaudit_fs_end_line *e, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(fs-end (clients %u) (shares %u) (more %d))\n", e->clients, e->shares,
                         e->more ? 1 : 0), len);
}

int gaudit_fs_parse_end(const char *line, gaudit_fs_end_line *out)
{
    char copy[MAX_LINE];
    long long v[3];
    const gaudit_sexpr_field f[] = {
        { .key = "clients", .value = &v[0], .max = 100 },
        { .key = "shares", .value = &v[1], .max = 1000 },
        { .key = "more", .value = &v[2], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fs-end", f, N(f)) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_fs_end_line){ .clients = (unsigned)v[0], .shares = (unsigned)v[1], .more = (int)v[2] };
    return 0;
}
