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
