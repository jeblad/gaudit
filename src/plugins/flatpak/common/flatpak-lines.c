/* SPDX-License-Identifier: GPL-3.0-only */
#include "flatpak-lines.h"

#include "collector.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 1024

/* text in double quotes, '"' and '\\' escaped, control bytes refused. */
static int quote(char *out, size_t len, const char *text)
{
    size_t n = 0;
    if (len < 3)
        return -1;
    out[n++] = '"';
    for (const unsigned char *c = (const unsigned char *)text; *c != '\0'; c++) {
        if (*c < 0x20 || *c == 0x7f || n + 3 >= len)
            return -1;
        if (*c == '"' || *c == '\\')
            out[n++] = '\\';
        out[n++] = (char)*c;
    }
    out[n++] = '"';
    out[n] = '\0';
    return 0;
}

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

int gaudit_fp_plain_id(const char *id)
{
    if (id == NULL || id[0] == '\0' || strlen(id) >= 128)
        return 0;
    for (const char *c = id; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9')
              || *c == '.' || *c == '_' || *c == '-'))
            return 0;
    return 1;
}

static int known_status(const char *s)
{
    static const char *const ok[] = { "ok", "none", "missing-library", "not-built", "error" };
    for (size_t i = 0; i < sizeof ok / sizeof ok[0]; i++)
        if (strcmp(s, ok[i]) == 0)
            return 1;
    return 0;
}

int gaudit_fp_format_app(const gaudit_fp_app *a, char *buf, size_t len)
{
    char name[sizeof a->name * 2 + 3];
    if (!gaudit_fp_plain_id(a->id) || (strcmp(a->where, "system") != 0 && strcmp(a->where, "user") != 0)
        || a->home < 0 || a->home > 2 || a->host < 0 || a->host > 2
        || a->verified < 0 || a->verified > 2 || a->offered < 0 || a->offered > 2 || a->deployed < 0
        || quote(name, sizeof name, a->name) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(fp-app (id \"%s\") (name %s) (where \"%s\") (eol %d) (home %d) (host %d) (x11 %d)"
                         " (devall %d) (bus %d) (escape %d) (extra %d) (verified %d) (deployed %lld) (offered %d))\n",
                         a->id, name, a->where, a->eol ? 1 : 0, a->home, a->host,
                         a->x11 ? 1 : 0, a->devall ? 1 : 0, a->bus ? 1 : 0, a->escape ? 1 : 0,
                         a->extra ? 1 : 0, a->verified, a->deployed, a->offered), len);
}

int gaudit_fp_parse_app(const char *line, gaudit_fp_app *out)
{
    char copy[MAX_LINE];
    gaudit_fp_app a = { 0 };
    long long v[11];
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = a.id, .text_len = sizeof a.id },
        { .key = "name", .text = a.name, .text_len = sizeof a.name },
        { .key = "where", .text = a.where, .text_len = sizeof a.where },
        { .key = "eol", .value = &v[0], .max = 1 },
        { .key = "home", .value = &v[1], .max = 2 },
        { .key = "host", .value = &v[2], .max = 2 },
        { .key = "x11", .value = &v[3], .max = 1 },
        { .key = "devall", .value = &v[4], .max = 1 },
        { .key = "bus", .value = &v[5], .max = 1 },
        { .key = "escape", .value = &v[6], .max = 1 },
        { .key = "extra", .value = &v[7], .max = 1 },
        { .key = "verified", .value = &v[8], .max = 2 },
        { .key = "deployed", .value = &v[9], .max = 4102444800LL },
        { .key = "offered", .value = &v[10], .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-app", f, 14) != 0
        || !gaudit_fp_plain_id(a.id) || (strcmp(a.where, "system") != 0 && strcmp(a.where, "user") != 0))
        return -1;
    a.eol = (int)v[0];
    a.home = (int)v[1];
    a.host = (int)v[2];
    a.x11 = (int)v[3];
    a.devall = (int)v[4];
    a.bus = (int)v[5];
    a.escape = (int)v[6];
    a.extra = (int)v[7];
    a.verified = (int)v[8];
    a.deployed = v[9];
    a.offered = (int)v[10];
    if (out != NULL)
        *out = a;
    return 0;
}

int gaudit_fp_format_state(const char *status, char *buf, size_t len)
{
    if (status == NULL || !known_status(status))
        return -1;
    return done(snprintf(buf, len, "(fp-state (status \"%s\"))\n", status), len);
}

int gaudit_fp_parse_state(const char *line, char *out, size_t len)
{
    char copy[MAX_LINE], status[32];
    const gaudit_sexpr_field f[] = { { .key = "status", .text = status, .text_len = sizeof status } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-state", f, 1) != 0 || !known_status(status))
        return -1;
    if (out != NULL)
        snprintf(out, len, "%s", status);
    return 0;
}

int gaudit_fp_format_end(const gaudit_fp_end *e, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(fp-end (apps %u) (eol-apps %u) (eol-unused %u) (eol-pinned %u) (more %d))\n",
                         e->apps, e->eol_apps, e->eol_unused, e->eol_pinned, e->more ? 1 : 0), len);
}

int gaudit_fp_parse_end(const char *line, gaudit_fp_end *out)
{
    char copy[MAX_LINE];
    long long v[5];
    const gaudit_sexpr_field f[] = {
        { .key = "apps", .value = &v[0], .max = 1000000 },
        { .key = "eol-apps", .value = &v[1], .max = 1000000 },
        { .key = "eol-unused", .value = &v[2], .max = 1000000 },
        { .key = "eol-pinned", .value = &v[3], .max = 1000000 },
        { .key = "more", .value = &v[4], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-end", f, 5) != 0 || v[1] > v[0])
        return -1;
    if (out != NULL)
        *out = (gaudit_fp_end){ .apps = (unsigned)v[0], .eol_apps = (unsigned)v[1],
                                .eol_unused = (unsigned)v[2], .eol_pinned = (unsigned)v[3], .more = (int)v[4] };
    return 0;
}
