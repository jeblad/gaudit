/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "appimage-lines.h"

#include "collector.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define MAX_LINE 2048
#define N(a) (sizeof (a) / sizeof (a)[0])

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

static const char *const states[] = { "ok", "missing-library", "not-built", "error" };

static int state_ok(const char *s)
{
    for (size_t i = 0; s != NULL && i < N(states); i++)
        if (strcmp(s, states[i]) == 0)
            return 1;
    return 0;
}

/* The folder as the collection writes it: under the home folder as "~/..." or
 * an absolute path; never empty, no "..", no control bytes. */
static int where_ok(const char *w)
{
    size_t n = strlen(w);
    if (n == 0 || (w[0] != '~' && w[0] != '/') || (w[0] == '~' && n > 1 && w[1] != '/'))
        return 0;
    if (strstr(w, "/../") != NULL || (n >= 3 && strcmp(w + n - 3, "/..") == 0))
        return 0;
    return 1;
}

static int name_ok(const char *s)
{
    size_t n = strlen(s);
    return n > 0 && strchr(s, '/') == NULL && strcmp(s, ".") != 0 && strcmp(s, "..") != 0;
}

void gaudit_ail_stem(const char *name, char *out, size_t len)
{
    static const char *const dropped[] = { "x86_64", "x86", "amd64", "x64", "aarch64", "arm64", "armhf",
                                           "armv7l", "i386", "i686", "linux", "latest", "appimage" };
    char low[260];
    size_t n = 0;
    if (len == 0)
        return;
    out[0] = '\0';
    for (const unsigned char *c = (const unsigned char *)name; *c != '\0' && n < sizeof low - 1; c++)
        low[n++] = (char)(*c < 0x80 ? tolower(*c) : *c);
    low[n] = '\0';
    if (n > 9 && strcmp(low + n - 9, ".appimage") == 0)
        low[n - 9] = '\0';
    size_t o = 0;
    for (char *save = NULL, *tok = strtok_r(low, "-. ()[]", &save); tok != NULL; tok = strtok_r(NULL, "-. ()[]", &save)) {
        size_t tl = strlen(tok);
        int skip = 0;
        for (size_t i = 0; i < sizeof dropped / sizeof dropped[0]; i++)
            if (strcmp(tok, dropped[i]) == 0)
                skip = 1;
        int digits = 1, hex = 1, has_digit = 0;
        for (size_t i = 0; i < tl; i++) {
            if (!isdigit((unsigned char)tok[i]))
                digits = 0;
            else
                has_digit = 1;
            if (!isxdigit((unsigned char)tok[i]))
                hex = 0;
        }
        if (digits || (tl >= 2 && tok[0] == 'v' && isdigit((unsigned char)tok[1])
                       && strspn(tok + 1, "0123456789") == tl - 1) || (hex && has_digit && tl >= 7))
            skip = 1;
        if (skip)
            continue;
        if (o + tl + 2 >= len)
            break;
        if (o > 0)
            out[o++] = '-';
        memcpy(out + o, tok, tl);
        o += tl;
        out[o] = '\0';
    }
}

const char *gaudit_ail_update_kind(const char *update)
{
    static const char *const kinds[] = { "zsync", "gh-releases-zsync", "pling-v1-zsync" };
    if (update == NULL || update[0] == '\0')
        return "";
    size_t n = strcspn(update, "|");
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
        if (strlen(kinds[i]) == n && strncmp(update, kinds[i], n) == 0)
            return kinds[i];
    return "other";
}

static int kind_ok(const gaudit_ai_file *f)
{
    if (f->update_state != 1)
        return f->update_kind[0] == '\0';
    return strcmp(f->update_kind, gaudit_ail_update_kind(f->update)) == 0;
}

static int plain_ident(const char *v)
{
    size_t n = strlen(v);
    if (n == 0)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!(isalnum((unsigned char)v[i]) || v[i] == '.' || v[i] == '_' || v[i] == '-'))
            return 0;
    return 1;
}

/* A plain web address: http or https, and only the characters an address is made of. */
static int url_ok(const char *u)
{
    size_t n = strlen(u);
    if (n < 9 || (strncmp(u, "https://", 8) != 0 && strncmp(u, "http://", 7) != 0))
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!(isalnum((unsigned char)u[i]) || strchr("-._~:/?#@!$&'()*+,;=%", u[i]) != NULL))
            return 0;
    return 1;
}

static int source_ok(const gaudit_ai_file *f)
{
    int owner = f->gh_owner[0] != '\0', repo = f->gh_repo[0] != '\0';
    return (f->homepage[0] == '\0' || url_ok(f->homepage)) && owner == repo
           && (!owner || (plain_ident(f->gh_owner) && plain_ident(f->gh_repo)));
}

static int file_ok(const gaudit_ai_file *f)
{
    return where_ok(f->where) && name_ok(f->name) && strchr(f->stem, '/') == NULL && (f->type == 1 || f->type == 2)
        && f->size >= 0 && f->touched >= 0 && f->built >= -1
        && f->built_status >= 0 && f->built_status <= 3
        && ((f->built_status == 0) == (f->built >= 0))
        && f->compression >= 0 && f->compression <= 255
        && f->update_state >= 0 && f->update_state <= 2
        && ((f->update_state == 1) == (f->update[0] != '\0')) && kind_ok(f)
        && f->signed_ >= 0 && f->signed_ <= 2 && f->key >= 0 && f->key <= 2 && source_ok(f);
}

int gaudit_ail_format_state(const char *status, char *buf, size_t len)
{
    if (!state_ok(status))
        return -1;
    int n = snprintf(buf, len, "(ai-state (status \"%s\"))\n", status);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_ail_parse_state(const char *line, char *out, size_t len)
{
    char copy[MAX_LINE], status[32];
    const gaudit_sexpr_field f[] = { { .key = "status", .text = status, .text_len = sizeof status } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ai-state", f, 1) != 0
        || !state_ok(status))
        return -1;
    if (out != NULL)
        snprintf(out, len, "%s", status);
    return 0;
}

int gaudit_ail_format_file(const gaudit_ai_file *f, char *buf, size_t len)
{
    char where[sizeof f->where * 2 + 3], name[sizeof f->name * 2 + 3], update[sizeof f->update * 2 + 3],
         stem[sizeof f->stem * 2 + 3], kind[sizeof f->update_kind * 2 + 3],
         appn[sizeof f->app_name * 2 + 3], appv[sizeof f->app_version * 2 + 3],
         home[sizeof f->homepage * 2 + 3], gho[sizeof f->gh_owner * 2 + 3], ghr[sizeof f->gh_repo * 2 + 3];
    if (!file_ok(f) || quote(where, sizeof where, f->where) != 0 || quote(name, sizeof name, f->name) != 0
        || quote(update, sizeof update, f->update) != 0 || quote(stem, sizeof stem, f->stem) != 0
        || quote(kind, sizeof kind, f->update_kind) != 0 || quote(appn, sizeof appn, f->app_name) != 0
        || quote(appv, sizeof appv, f->app_version) != 0 || quote(home, sizeof home, f->homepage) != 0
        || quote(gho, sizeof gho, f->gh_owner) != 0 || quote(ghr, sizeof ghr, f->gh_repo) != 0)
        return -1;
    int n = snprintf(buf, len,
                     "(ai-file (where %s) (name %s) (type %d) (size %lld) (touched %lld) (built %lld)"
                     " (built-status %d) (compression %d) (update-state %d) (update-kind %s) (update %s) (signed %d) (key %d) (stem %s)"
                     " (app-name %s) (app-version %s) (homepage %s) (gh-owner %s) (gh-repo %s))\n",
                     where, name, f->type, f->size, f->touched, f->built, f->built_status,
                     f->compression, f->update_state, kind, update, f->signed_, f->key, stem, appn, appv, home,
                     gho, ghr);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_ail_parse_file(const char *line, gaudit_ai_file *out)
{
    char copy[MAX_LINE];
    gaudit_ai_file f;
    memset(&f, 0, sizeof f);
    long long v[9];
    const gaudit_sexpr_field fields[] = {
        { .key = "where", .text = f.where, .text_len = sizeof f.where },
        { .key = "name", .text = f.name, .text_len = sizeof f.name },
        { .key = "type", .value = &v[0], .max = 2 },
        { .key = "size", .value = &v[1], .max = 1LL << 50 },
        { .key = "touched", .value = &v[2], .max = 4102444800LL },
        { .key = "built", .value = &v[3], .max = 4102444800LL, .min = -1 },
        { .key = "built-status", .value = &v[4], .max = 3 },
        { .key = "compression", .value = &v[5], .max = 255 },
        { .key = "update-state", .value = &v[6], .max = 2 },
        { .key = "update-kind", .text = f.update_kind, .text_len = sizeof f.update_kind },
        { .key = "update", .text = f.update, .text_len = sizeof f.update },
        { .key = "signed", .value = &v[7], .max = 2 },
        { .key = "key", .value = &v[8], .max = 2 },
        { .key = "stem", .text = f.stem, .text_len = sizeof f.stem },
        { .key = "app-name", .text = f.app_name, .text_len = sizeof f.app_name },
        { .key = "app-version", .text = f.app_version, .text_len = sizeof f.app_version },
        { .key = "homepage", .text = f.homepage, .text_len = sizeof f.homepage },
        { .key = "gh-owner", .text = f.gh_owner, .text_len = sizeof f.gh_owner },
        { .key = "gh-repo", .text = f.gh_repo, .text_len = sizeof f.gh_repo },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ai-file", fields, N(fields)) != 0)
        return -1;
    f.type = (int)v[0];
    f.size = v[1];
    f.touched = v[2];
    f.built = v[3];
    f.built_status = (int)v[4];
    f.compression = (int)v[5];
    f.update_state = (int)v[6];
    f.signed_ = (int)v[7];
    f.key = (int)v[8];
    if (!file_ok(&f))
        return -1;
    if (out != NULL)
        *out = f;
    return 0;
}

int gaudit_ail_format_end(const gaudit_ai_end *e, char *buf, size_t len)
{
    if (e->more < 0 || e->more > 1 || e->files > 100000 || e->skipped > 100000 || e->now < 0
        || e->now > 4102444800LL)
        return -1;
    int n = snprintf(buf, len, "(ai-end (files %u) (skipped %u) (more %d) (now %lld))\n", e->files,
                     e->skipped, e->more, e->now);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_ail_parse_end(const char *line, gaudit_ai_end *out)
{
    char copy[MAX_LINE];
    long long v[4];
    const gaudit_sexpr_field f[] = {
        { .key = "files", .value = &v[0], .max = 100000 },
        { .key = "skipped", .value = &v[1], .max = 100000 },
        { .key = "more", .value = &v[2], .max = 1 },
        { .key = "now", .value = &v[3], .max = 4102444800LL },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ai-end", f, N(f)) != 0)
        return -1;
    if (out != NULL) {
        out->files = (unsigned)v[0];
        out->skipped = (unsigned)v[1];
        out->more = (int)v[2];
        out->now = v[3];
    }
    return 0;
}

static const char *const verify_states[] = { "valid", "invalid", "no-signature", "no-key", "unreadable",
                                              "no-tool", "not-appimage" };

static int hex_ok(const char *s, size_t n_ok1, size_t n_ok2, int upper)
{
    size_t n = strlen(s);
    if (n != n_ok1 && n != n_ok2)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isdigit(c) || (upper ? (c >= 'A' && c <= 'F') : (c >= 'a' && c <= 'f'))))
            return 0;
    }
    return 1;
}

static int verify_ok(const gaudit_ai_verify *v)
{
    int known = 0;
    for (size_t i = 0; i < N(verify_states); i++)
        if (strcmp(v->status, verify_states[i]) == 0)
            known = 1;
    int valid = strcmp(v->status, "valid") == 0;
    return known && v->expected >= 0 && v->expected <= 3
           && (valid == (v->fingerprint[0] != '\0')) && (!valid || hex_ok(v->fingerprint, 40, 64, 1))
           && (v->digest[0] == '\0' || hex_ok(v->digest, 64, 64, 0))
           && (valid || v->expected >= 2);
}

int gaudit_ail_format_verify(const gaudit_ai_verify *v, char *buf, size_t len)
{
    if (!verify_ok(v))
        return -1;
    int n = snprintf(buf, len, "(ai-verify (status \"%s\") (fingerprint \"%s\") (digest \"%s\") (expected %d))\n",
                     v->status, v->fingerprint, v->digest, v->expected);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_ail_parse_verify(const char *line, gaudit_ai_verify *out)
{
    char copy[MAX_LINE];
    gaudit_ai_verify v;
    long long e;
    memset(&v, 0, sizeof v);
    const gaudit_sexpr_field f[] = {
        { .key = "status", .text = v.status, .text_len = sizeof v.status },
        { .key = "fingerprint", .text = v.fingerprint, .text_len = sizeof v.fingerprint },
        { .key = "digest", .text = v.digest, .text_len = sizeof v.digest },
        { .key = "expected", .value = &e, .max = 3 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "ai-verify", f, N(f)) != 0)
        return -1;
    v.expected = (int)e;
    if (!verify_ok(&v))
        return -1;
    if (out != NULL)
        *out = v;
    return 0;
}
