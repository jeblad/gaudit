/* SPDX-License-Identifier: GPL-3.0-only */
#include "snap-lines.h"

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

int gaudit_sn_plain_name(const char *name)
{
    size_t n = name != NULL ? strlen(name) : 0;
    if (n == 0 || n > 63 || name[0] == '-' || name[n - 1] == '-')
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= '0' && name[i] <= '9') || name[i] == '-'))
            return 0;
    return 1;
}

static int one_of(const char *s, const char *const *ok, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(s, ok[i]) == 0)
            return 1;
    return 0;
}

static const char *const states[] = { "ok", "none", "not-running", "missing-library", "not-built", "error" };
static const char *const types[] = { "app", "base", "os", "snapd", "kernel", "gadget" };
static const char *const confinements[] = { "strict", "classic", "devmode" };
static const char *const kinds[] = { "base", "content" };
#define N(a) (sizeof (a) / sizeof (a)[0])

int gaudit_sn_format_state(const char *status, char *buf, size_t len)
{
    if (status == NULL || !one_of(status, states, N(states)))
        return -1;
    return done(snprintf(buf, len, "(sn-state (status \"%s\"))\n", status), len);
}

int gaudit_sn_parse_state(const char *line, char *out, size_t len)
{
    char copy[MAX_LINE], status[32];
    const gaudit_sexpr_field f[] = { { .key = "status", .text = status, .text_len = sizeof status } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "sn-state", f, 1) != 0
        || !one_of(status, states, N(states)))
        return -1;
    if (out != NULL)
        snprintf(out, len, "%s", status);
    return 0;
}

static int app_ok(const gaudit_sn_app *a)
{
    return gaudit_sn_plain_name(a->name) && one_of(a->type, types, N(types))
        && one_of(a->confinement, confinements, N(confinements))
        && a->verified >= 0 && a->verified <= 2 && (a->local == 0 || a->local == 1)
        && a->held >= 0 && a->held <= 2 && a->inhibit >= 0
        && (a->base[0] == '\0' || gaudit_sn_plain_name(a->base));
}

int gaudit_sn_format_app(const gaudit_sn_app *a, char *buf, size_t len)
{
    char title[sizeof a->title * 2 + 3], publisher[sizeof a->publisher * 2 + 3];
    if (!app_ok(a) || quote(title, sizeof title, a->title) != 0
        || quote(publisher, sizeof publisher, a->publisher) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(sn-app (name \"%s\") (title %s) (type \"%s\") (publisher %s) (verified %d)"
                         " (confinement \"%s\") (local %d) (held %d) (base \"%s\") (inhibit %lld))\n",
                         a->name, title, a->type, publisher, a->verified, a->confinement, a->local,
                         a->held, a->base, a->inhibit), len);
}

int gaudit_sn_parse_app(const char *line, gaudit_sn_app *out)
{
    char copy[MAX_LINE];
    gaudit_sn_app a = { 0 };
    long long v[4];
    const gaudit_sexpr_field f[] = {
        { .key = "name", .text = a.name, .text_len = sizeof a.name },
        { .key = "title", .text = a.title, .text_len = sizeof a.title },
        { .key = "type", .text = a.type, .text_len = sizeof a.type },
        { .key = "publisher", .text = a.publisher, .text_len = sizeof a.publisher },
        { .key = "verified", .value = &v[0], .max = 2 },
        { .key = "confinement", .text = a.confinement, .text_len = sizeof a.confinement },
        { .key = "local", .value = &v[1], .max = 1 },
        { .key = "held", .value = &v[2], .max = 2 },
        { .key = "base", .text = a.base, .text_len = sizeof a.base },
        { .key = "inhibit", .value = &v[3], .max = 4102444800LL },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "sn-app", f, N(f)) != 0)
        return -1;
    a.verified = (int)v[0];
    a.local = (int)v[1];
    a.held = (int)v[2];
    a.inhibit = v[3];
    if (!app_ok(&a))
        return -1;
    if (out != NULL)
        *out = a;
    return 0;
}

static int conn_ok(const gaudit_sn_conn *c)
{
    return gaudit_sn_plain_name(c->snap) && gaudit_sn_plain_name(c->plug) && gaudit_sn_plain_name(c->iface)
        && (c->manual == 0 || c->manual == 1) && (c->write == 0 || c->write == 1);
}

int gaudit_sn_format_conn(const gaudit_sn_conn *c, char *buf, size_t len)
{
    if (!conn_ok(c))
        return -1;
    return done(snprintf(buf, len,
                         "(sn-conn (snap \"%s\") (plug \"%s\") (interface \"%s\") (manual %d) (write %d))\n",
                         c->snap, c->plug, c->iface, c->manual, c->write), len);
}

int gaudit_sn_parse_conn(const char *line, gaudit_sn_conn *out)
{
    char copy[MAX_LINE];
    gaudit_sn_conn c = { 0 };
    long long v[2];
    const gaudit_sexpr_field f[] = {
        { .key = "snap", .text = c.snap, .text_len = sizeof c.snap },
        { .key = "plug", .text = c.plug, .text_len = sizeof c.plug },
        { .key = "interface", .text = c.iface, .text_len = sizeof c.iface },
        { .key = "manual", .value = &v[0], .max = 1 },
        { .key = "write", .value = &v[1], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "sn-conn", f, N(f)) != 0)
        return -1;
    c.manual = (int)v[0];
    c.write = (int)v[1];
    if (!conn_ok(&c))
        return -1;
    if (out != NULL)
        *out = c;
    return 0;
}

int gaudit_sn_format_left(const gaudit_sn_left *l, char *buf, size_t len)
{
    if (!gaudit_sn_plain_name(l->name) || !one_of(l->kind, kinds, N(kinds)))
        return -1;
    return done(snprintf(buf, len, "(sn-left (name \"%s\") (kind \"%s\"))\n", l->name, l->kind), len);
}

int gaudit_sn_parse_left(const char *line, gaudit_sn_left *out)
{
    char copy[MAX_LINE];
    gaudit_sn_left l = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "name", .text = l.name, .text_len = sizeof l.name },
        { .key = "kind", .text = l.kind, .text_len = sizeof l.kind },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "sn-left", f, N(f)) != 0
        || !gaudit_sn_plain_name(l.name) || !one_of(l.kind, kinds, N(kinds)))
        return -1;
    if (out != NULL)
        *out = l;
    return 0;
}

/* At most ten years either way: beyond that the clock is not to be trusted. */
#define SN_SPAN (10LL * 366 * 86400)

int gaudit_sn_format_refresh(const gaudit_sn_refresh *r, char *buf, size_t len)
{
    if (r->age < 0 || r->age > SN_SPAN || r->hold < 0 || r->hold > SN_SPAN)
        return -1;
    return done(snprintf(buf, len, "(sn-refresh (known %d) (age %lld) (hold %lld))\n", r->known ? 1 : 0,
                         r->age, r->hold), len);
}

int gaudit_sn_parse_refresh(const char *line, gaudit_sn_refresh *out)
{
    char copy[MAX_LINE];
    long long v[3];
    const gaudit_sexpr_field f[] = {
        { .key = "known", .value = &v[0], .max = 1 },
        { .key = "age", .value = &v[1], .max = SN_SPAN },
        { .key = "hold", .value = &v[2], .max = SN_SPAN },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "sn-refresh", f, N(f)) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_sn_refresh){ .known = (int)v[0], .age = v[1], .hold = v[2] };
    return 0;
}

int gaudit_sn_format_end(const gaudit_sn_end *e, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(sn-end (snaps %u) (more %d))\n", e->snaps, e->more ? 1 : 0), len);
}

int gaudit_sn_parse_end(const char *line, gaudit_sn_end *out)
{
    char copy[MAX_LINE];
    long long v[2];
    const gaudit_sexpr_field f[] = {
        { .key = "snaps", .value = &v[0], .max = 100000 },
        { .key = "more", .value = &v[1], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "sn-end", f, N(f)) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_sn_end){ .snaps = (unsigned)v[0], .more = (int)v[1] };
    return 0;
}
