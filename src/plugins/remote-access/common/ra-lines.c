/* SPDX-License-Identifier: GPL-3.0-only */
#include "remote-access.h"

#include "collector.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 1024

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

static int known_lock(const char *id)
{
    return strcmp(id, "remote-desktop") == 0 || strcmp(id, "remote-login") == 0;
}

int gaudit_ra_format_desktop(const gaudit_ra_desktop *d, char *buf, size_t len)
{
    if (d->networks > 1000)
        return -1;
    return done(snprintf(buf, len,
                         "(ra-desktop (read %d) (rdp %d) (vnc %d) (control %d) (prompt %d) (networks %u)"
                         " (desktop-on %d) (login-on %d))\n",
                         d->read ? 1 : 0, d->rdp ? 1 : 0, d->vnc ? 1 : 0, d->control ? 1 : 0,
                         d->prompt ? 1 : 0, d->networks, d->desktop_on ? 1 : 0, d->login_on ? 1 : 0), len);
}

int gaudit_ra_parse_desktop(const char *line, gaudit_ra_desktop *out)
{
    char copy[MAX_LINE];
    long long v[8];
    const gaudit_sexpr_field f[] = {
        { .key = "read", .value = &v[0], .max = 1 },
        { .key = "rdp", .value = &v[1], .max = 1 },
        { .key = "vnc", .value = &v[2], .max = 1 },
        { .key = "control", .value = &v[3], .max = 1 },
        { .key = "prompt", .value = &v[4], .max = 1 },
        { .key = "networks", .value = &v[5], .max = 1000 },
        { .key = "desktop-on", .value = &v[6], .max = 1 },
        { .key = "login-on", .value = &v[7], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ra-desktop", f, 8) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_ra_desktop){ .read = (int)v[0], .rdp = (int)v[1], .vnc = (int)v[2],
                                    .control = (int)v[3], .prompt = (int)v[4], .networks = (unsigned)v[5],
                                    .desktop_on = (int)v[6], .login_on = (int)v[7] };
    return 0;
}

int gaudit_ra_format_lock(const gaudit_ra_lock *l, char *buf, size_t len)
{
    if (!known_lock(l->id) || l->locked < 0 || l->locked > 2)
        return -1;
    return done(snprintf(buf, len, "(ra-lock (id \"%s\") (locked %d))\n", l->id, l->locked), len);
}

int gaudit_ra_parse_lock(const char *line, gaudit_ra_lock *out)
{
    char copy[MAX_LINE];
    gaudit_ra_lock l = { 0 };
    long long a;
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = l.id, .text_len = sizeof l.id },
        { .key = "locked", .value = &a, .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ra-lock", f, 2) != 0 || !known_lock(l.id))
        return -1;
    l.locked = (int)a;
    if (out != NULL)
        *out = l;
    return 0;
}

int gaudit_ra_format_ssh(const gaudit_ra_ssh *s, char *buf, size_t len)
{
    if (s->root < 0 || s->root > 3 || s->methods < 0 || s->methods > 4 || s->port > 65535 || s->version > 9999 || s->own < -2 || s->own > 1)
        return -1;
    return done(snprintf(buf, len,
                         "(ra-ssh (installed %d) (enabled %d) (read %d) (incomplete %d) (match %d)"
                         " (password %d) (kbd %d) (pam %d) (pubkey %d) (empty %d) (root %d) (methods %d)"
                         " (sk-only %d) (verify %d) (penalties %d) (version %u) (own %d) (port %u))\n",
                         s->installed ? 1 : 0, s->enabled ? 1 : 0, s->read ? 1 : 0, s->incomplete ? 1 : 0,
                         s->match ? 1 : 0, s->password ? 1 : 0, s->kbd ? 1 : 0, s->pam ? 1 : 0,
                         s->pubkey ? 1 : 0, s->empty ? 1 : 0, s->root, s->methods, s->sk_only ? 1 : 0,
                         s->verify ? 1 : 0, s->penalties ? 1 : 0, s->version, s->own, s->port), len);
}

int gaudit_ra_parse_ssh(const char *line, gaudit_ra_ssh *out)
{
    char copy[MAX_LINE];
    long long v[18];
    static const char *const keys[18] = { "installed", "enabled", "read", "incomplete", "match", "password",
                                          "kbd", "pam", "pubkey", "empty", "root", "methods", "sk-only",
                                          "verify", "penalties", "version", "own", "port" };
    static const long long max[18] = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 4, 1, 1, 1, 9999, 1, 65535 };
    static const long long min[18] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -2, 0 };
    gaudit_sexpr_field f[18];
    for (int i = 0; i < 18; i++)
        f[i] = (gaudit_sexpr_field){ .key = keys[i], .value = &v[i], .max = max[i], .min = min[i] };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ra-ssh", f, 18) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_ra_ssh){ .installed = (int)v[0], .enabled = (int)v[1], .read = (int)v[2],
                                .incomplete = (int)v[3], .match = (int)v[4], .password = (int)v[5],
                                .kbd = (int)v[6], .pam = (int)v[7], .pubkey = (int)v[8], .empty = (int)v[9],
                                .root = (int)v[10], .methods = (int)v[11], .sk_only = (int)v[12],
                                .verify = (int)v[13], .penalties = (int)v[14], .version = (unsigned)v[15],
                                .own = (int)v[16], .port = (unsigned)v[17] };
    return 0;
}

int gaudit_ra_format_ssh_keys(const gaudit_ra_ssh_keys *k, char *buf, size_t len)
{
    if (k->read < 0 || k->read > 2 || k->security > 100000 || k->verify > k->security || k->files > 100000
        || k->unknown > 100000)
        return -1;
    return done(snprintf(buf, len, "(ra-ssh-keys (read %d) (security %u) (verify %u) (files %u) (unknown %u))\n",
                         k->read, k->security, k->verify, k->files, k->unknown), len);
}

int gaudit_ra_parse_ssh_keys(const char *line, gaudit_ra_ssh_keys *out)
{
    char copy[MAX_LINE];
    long long v[5];
    const gaudit_sexpr_field f[] = {
        { .key = "read", .value = &v[0], .max = 2 },
        { .key = "security", .value = &v[1], .max = 100000 },
        { .key = "verify", .value = &v[2], .max = 100000 },
        { .key = "files", .value = &v[3], .max = 100000 },
        { .key = "unknown", .value = &v[4], .max = 100000 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ra-ssh-keys", f, 5) != 0 || v[2] > v[1])
        return -1;
    if (out != NULL)
        *out = (gaudit_ra_ssh_keys){ .read = (int)v[0], .security = (unsigned)v[1], .verify = (unsigned)v[2],
                                     .files = (unsigned)v[3], .unknown = (unsigned)v[4] };
    return 0;
}

int gaudit_ra_format_end(int desktop, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(ra-end (desktop %d))\n", desktop ? 1 : 0), len);
}

int gaudit_ra_parse_end(const char *line, int *desktop)
{
    char copy[MAX_LINE];
    long long d;
    const gaudit_sexpr_field f[] = { { .key = "desktop", .value = &d, .max = 1 } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ra-end", f, 1) != 0)
        return -1;
    if (desktop != NULL)
        *desktop = (int)d;
    return 0;
}
