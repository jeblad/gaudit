/* SPDX-License-Identifier: GPL-3.0-only */
#include "vorta-lines.h"

#include "collector.h"
#include "probe-quote.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 1200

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

static int known_app(const char *app)
{
    return strcmp(app, "native") == 0 || strcmp(app, "flatpak") == 0;
}

int gaudit_bk_format_vorta(const gaudit_bk_vorta *v, char *buf, size_t len)
{
    char name[300], repo[600], enc[80], mode[40], unit[40];
    if (!known_app(v->app) || v->rc < -1 || v->rc > 255 || v->last < 0 || v->count > 100000
        || gaudit_probe_quote(name, sizeof name, v->name) != 0 || gaudit_probe_quote(repo, sizeof repo, v->repo) != 0
        || gaudit_probe_quote(enc, sizeof enc, v->encryption) != 0
        || gaudit_probe_quote(mode, sizeof mode, v->mode) != 0 || gaudit_probe_quote(unit, sizeof unit, v->unit) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(vorta-profile (app \"%s\") (name %s) (repo %s) (encryption %s) (mode %s) (count %u)"
                         " (unit %s) (last %lld) (ran %d) (rc %d))\n",
                         v->app, name, repo, enc, mode, v->count, unit, v->last, v->rc >= 0 ? 1 : 0,
                         v->rc >= 0 ? v->rc : 0), len);
}

int gaudit_bk_parse_vorta(const char *line, gaudit_bk_vorta *out)
{
    char copy[MAX_LINE];
    gaudit_bk_vorta v = { 0 };
    long long count, last, ran, rc;
    const gaudit_sexpr_field f[] = {
        { .key = "app", .text = v.app, .text_len = sizeof v.app },
        { .key = "name", .text = v.name, .text_len = sizeof v.name },
        { .key = "repo", .text = v.repo, .text_len = sizeof v.repo },
        { .key = "encryption", .text = v.encryption, .text_len = sizeof v.encryption },
        { .key = "mode", .text = v.mode, .text_len = sizeof v.mode },
        { .key = "count", .value = &count, .max = 100000 },
        { .key = "unit", .text = v.unit, .text_len = sizeof v.unit },
        { .key = "last", .value = &last, .max = 4102444800LL },
        { .key = "ran", .value = &ran, .max = 1 },
        { .key = "rc", .value = &rc, .max = 255 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "vorta-profile", f, sizeof f / sizeof f[0]) != 0
        || !known_app(v.app) || (!ran && rc != 0))
        return -1;
    v.count = (unsigned)count;
    v.last = last;
    v.rc = ran ? (int)rc : -1;
    if (out != NULL)
        *out = v;
    return 0;
}

int gaudit_bk_format_vorta_path(int exclude, unsigned profile, const char *text, char *buf, size_t len)
{
    char q[1100];
    /* At most 255 bytes: what the shared parser takes in a text field. */
    if (profile >= GAUDIT_BK_VORTA_MAX || text == NULL || text[0] == '\0' || strlen(text) >= 256
        || gaudit_probe_quote(q, sizeof q, text) != 0)
        return -1;
    return done(snprintf(buf, len, exclude ? "(vorta-exclude (profile %u) (pattern %s))\n"
                                           : "(vorta-source (profile %u) (path %s))\n",
                         profile, q), len);
}

int gaudit_bk_parse_vorta_path(const char *line, int *exclude, unsigned *profile, char *text, size_t len)
{
    char copy[MAX_LINE], t[256] = "";
    long long n;
    int ex = strncmp(line, "(vorta-exclude ", 15) == 0;
    const gaudit_sexpr_field f[] = {
        { .key = "profile", .value = &n, .max = GAUDIT_BK_VORTA_MAX - 1 },
        { .key = ex ? "pattern" : "path", .text = t, .text_len = sizeof t },
    };
    if (one_line(line, copy) != 0
        || gaudit_sexpr_parse(copy, ex ? "vorta-exclude" : "vorta-source", f, 2) != 0 || t[0] == '\0'
        || (!ex && t[0] != '/'))
        return -1;
    if (exclude != NULL)
        *exclude = ex;
    if (profile != NULL)
        *profile = (unsigned)n;
    if (text != NULL && snprintf(text, len, "%s", t) >= (int)len)
        return -1;
    return 0;
}

int gaudit_bk_format_vorta_end(unsigned profiles, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(vorta-end (profiles %u))\n", profiles), len);
}

int gaudit_bk_parse_vorta_end(const char *line, unsigned *profiles)
{
    char copy[MAX_LINE];
    long long n;
    const gaudit_sexpr_field f[] = { { .key = "profiles", .value = &n, .max = GAUDIT_BK_VORTA_MAX } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "vorta-end", f, 1) != 0)
        return -1;
    if (profiles != NULL)
        *profiles = (unsigned)n;
    return 0;
}
