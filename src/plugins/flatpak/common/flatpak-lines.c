/* SPDX-License-Identifier: GPL-3.0-only */
#include "flatpak-lines.h"

#include "collector.h"
#include "flatpak-auto.h"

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
                         " (devall %d) (bus %d) (escape %d) (extra %d) (verified %d) (deployed %lld) (offered %d)"
                         " (flathub %d))\n",
                         a->id, name, a->where, a->eol ? 1 : 0, a->home, a->host,
                         a->x11 ? 1 : 0, a->devall ? 1 : 0, a->bus ? 1 : 0, a->escape ? 1 : 0,
                         a->extra ? 1 : 0, a->verified, a->deployed, a->offered, a->flathub ? 1 : 0), len);
}

int gaudit_fp_parse_app(const char *line, gaudit_fp_app *out)
{
    char copy[MAX_LINE];
    gaudit_fp_app a = { 0 };
    long long v[12];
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
        { .key = "flathub", .value = &v[11], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-app", f, 15) != 0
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
    a.flathub = (int)v[11];
    if (out != NULL)
        *out = a;
    return 0;
}

static int known_kind(const char *k)
{
    return strcmp(k, "base") == 0 || strcmp(k, "sdk") == 0 || strcmp(k, "sdk-ext") == 0
        || strcmp(k, "runtime") == 0;
}

static int left_ok(const gaudit_fp_left *l)
{
    return gaudit_fp_plain_id(l->id) && gaudit_fp_plain_id(l->arch) && strlen(l->arch) < sizeof l->arch
        && gaudit_fp_plain_id(l->branch) && strlen(l->branch) < sizeof l->branch
        && (strcmp(l->where, "system") == 0 || strcmp(l->where, "user") == 0) && known_kind(l->kind)
        && (strcmp(l->kind, "base") == 0 || l->built == 0);
}

int gaudit_fp_left_is_app(const gaudit_fp_left *l)
{
    return strcmp(l->kind, "base") == 0;
}

int gaudit_fp_format_left(const gaudit_fp_left *l, char *buf, size_t len)
{
    if (!left_ok(l))
        return -1;
    return done(snprintf(buf, len,
                         "(fp-left (id \"%s\") (arch \"%s\") (branch \"%s\") (where \"%s\") (kind \"%s\")"
                         " (eol %d) (built %u))\n",
                         l->id, l->arch, l->branch, l->where, l->kind, l->eol ? 1 : 0, l->built), len);
}

int gaudit_fp_parse_left(const char *line, gaudit_fp_left *out)
{
    char copy[MAX_LINE];
    gaudit_fp_left l = { 0 };
    long long v[2];
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = l.id, .text_len = sizeof l.id },
        { .key = "arch", .text = l.arch, .text_len = sizeof l.arch },
        { .key = "branch", .text = l.branch, .text_len = sizeof l.branch },
        { .key = "where", .text = l.where, .text_len = sizeof l.where },
        { .key = "kind", .text = l.kind, .text_len = sizeof l.kind },
        { .key = "eol", .value = &v[0], .max = 1 },
        { .key = "built", .value = &v[1], .max = GAUDIT_FP_APPS_MAX * 10 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-left", f, 7) != 0)
        return -1;
    l.eol = (int)v[0];
    l.built = (unsigned)v[1];
    if (!left_ok(&l))
        return -1;
    if (out != NULL)
        *out = l;
    return 0;
}

int gaudit_fp_format_updates(const gaudit_fp_updates *u, char *buf, size_t len)
{
    return done(snprintf(buf, len,
                         "(fp-updates (pending %u) (known %d) (system-refs %u) (user-refs %u) (changed-days %u))\n",
                         u->pending, u->known ? 1 : 0, u->system_refs, u->user_refs, u->changed_days), len);
}

int gaudit_fp_parse_updates(const char *line, gaudit_fp_updates *out)
{
    char copy[MAX_LINE];
    long long v[5];
    const gaudit_sexpr_field f[] = {
        { .key = "pending", .value = &v[0], .max = 100000 },
        { .key = "known", .value = &v[1], .max = 1 },
        { .key = "system-refs", .value = &v[2], .max = 100000 },
        { .key = "user-refs", .value = &v[3], .max = 100000 },
        { .key = "changed-days", .value = &v[4], .max = 100000 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-updates", f, 5) != 0
        || v[0] > v[2] + v[3])
        return -1;
    if (out != NULL)
        *out = (gaudit_fp_updates){ .pending = (unsigned)v[0], .known = (int)v[1], .system_refs = (unsigned)v[2],
                                    .user_refs = (unsigned)v[3], .changed_days = (unsigned)v[4] };
    return 0;
}

static int auto_profile_ok(int state, const char *profile)
{
    /* A profile only for gAudit's own timer, and then one it knows. */
    if (state == 1 || state == 2)
        return gaudit_fp_auto_from_id(profile) >= 0;
    return profile[0] == '\0';
}

static int auto_ok(const gaudit_fp_auto_line *a)
{
    return a->user >= 0 && a->user <= 3 && a->system >= 0 && a->system <= 3
        && auto_profile_ok(a->user, a->user_profile) && auto_profile_ok(a->system, a->system_profile)
        && (a->other == 0 || a->other == 1)
        && (a->tool[0] == '\0' || strcmp(a->tool, "gnome-software") == 0 || strcmp(a->tool, "discover") == 0);
}

int gaudit_fp_format_auto(const gaudit_fp_auto_line *a, char *buf, size_t len)
{
    if (!auto_ok(a))
        return -1;
    return done(snprintf(buf, len,
                         "(fp-auto (user %d) (user-profile \"%s\") (system %d) (system-profile \"%s\")"
                         " (other %d) (tool \"%s\"))\n",
                         a->user, a->user_profile, a->system, a->system_profile, a->other, a->tool), len);
}

int gaudit_fp_parse_auto(const char *line, gaudit_fp_auto_line *out)
{
    char copy[MAX_LINE];
    gaudit_fp_auto_line a = { 0 };
    long long v[3];
    const gaudit_sexpr_field f[] = {
        { .key = "user", .value = &v[0], .max = 3 },
        { .key = "user-profile", .text = a.user_profile, .text_len = sizeof a.user_profile },
        { .key = "system", .value = &v[1], .max = 3 },
        { .key = "system-profile", .text = a.system_profile, .text_len = sizeof a.system_profile },
        { .key = "other", .value = &v[2], .max = 1 },
        { .key = "tool", .text = a.tool, .text_len = sizeof a.tool },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-auto", f, 6) != 0)
        return -1;
    a.user = (int)v[0];
    a.system = (int)v[1];
    a.other = (int)v[2];
    if (!auto_ok(&a))
        return -1;
    if (out != NULL)
        *out = a;
    return 0;
}

static int stale_ok(const gaudit_fp_stale *st)
{
    return gaudit_fp_plain_id(st->id) && gaudit_fp_plain_id(st->arch) && strlen(st->arch) < sizeof st->arch
        && gaudit_fp_plain_id(st->branch) && strlen(st->branch) < sizeof st->branch
        && (strcmp(st->where, "system") == 0 || strcmp(st->where, "user") == 0)
        && gaudit_fp_plain_id(st->origin) && strlen(st->origin) < sizeof st->origin
        && (st->other[0] == '\0' || (gaudit_fp_plain_id(st->other) && strlen(st->other) < sizeof st->other
                                     && strcmp(st->other, st->origin) != 0));
}

int gaudit_fp_format_stale(const gaudit_fp_stale *st, char *buf, size_t len)
{
    if (!stale_ok(st))
        return -1;
    return done(snprintf(buf, len,
                         "(fp-stale (id \"%s\") (arch \"%s\") (branch \"%s\") (where \"%s\") (origin \"%s\")"
                         " (other \"%s\") (used %d))\n",
                         st->id, st->arch, st->branch, st->where, st->origin, st->other, st->used ? 1 : 0), len);
}

int gaudit_fp_parse_stale(const char *line, gaudit_fp_stale *out)
{
    char copy[MAX_LINE];
    gaudit_fp_stale st = { 0 };
    long long used;
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = st.id, .text_len = sizeof st.id },
        { .key = "arch", .text = st.arch, .text_len = sizeof st.arch },
        { .key = "branch", .text = st.branch, .text_len = sizeof st.branch },
        { .key = "where", .text = st.where, .text_len = sizeof st.where },
        { .key = "origin", .text = st.origin, .text_len = sizeof st.origin },
        { .key = "other", .text = st.other, .text_len = sizeof st.other },
        { .key = "used", .value = &used, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fp-stale", f, 7) != 0)
        return -1;
    st.used = (int)used;
    if (!stale_ok(&st))
        return -1;
    if (out != NULL)
        *out = st;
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
