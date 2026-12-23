/* SPDX-License-Identifier: GPL-3.0-only */
#include "secrets.h"

#include "collector.h"
#include "probe-quote.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 1024

int gaudit_secrets_format_finding(const gaudit_secret_finding *f, char *buf, size_t len)
{
    char path[sizeof f->path * 2 + 3], reason[sizeof f->reason * 2 + 3];
    if (f == NULL || buf == NULL || f->reach < 0 || f->reach >= GAUDIT_SECRET_REACHES
        || f->mode > 07777 || gaudit_probe_quote(path, sizeof path, f->path) != 0
        || gaudit_probe_quote(reason, sizeof reason, f->reason) != 0)
        return -1;
    if (f->area >= GAUDIT_SECRETS_MAX_AREAS || f->own < 0 || f->own > GAUDIT_SECRETS_MAX_ENTRIES)
        return -1;
    char entry[32] = "";
    if (f->own > 0)
        snprintf(entry, sizeof entry, " (entry %d)", f->own - 1);
    int n = snprintf(buf, len, "(secret (area %u) (path %s) (reason %s) (mode %u) (reach %d) (owned %d) (exact %d)%s)\n",
                     f->area, path, reason, f->mode, (int)f->reach, f->owned ? 1 : 0, f->exact ? 1 : 0, entry);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_secrets_format_look_for(const gaudit_look_for_line *l, char *buf, size_t len)
{
    char text[sizeof l->text * 2 + 3];
    if (l == NULL || buf == NULL || l->index >= GAUDIT_SECRETS_MAX_ENTRIES || l->kind < 0 || l->kind > 2
        || l->status < 0 || l->status >= GAUDIT_LOOK_FOR_STATUSES
        || gaudit_probe_quote(text, sizeof text, l->text) != 0)
        return -1;
    int n = snprintf(buf, len, "(look-for (index %u) (text %s) (kind %d) (broad %d) (status %d))\n", l->index,
                     text, l->kind, l->broad ? 1 : 0, (int)l->status);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_secrets_format_own(const gaudit_own_summary *s, char *buf, size_t len)
{
    if (s == NULL || buf == NULL || s->shown > s->count || s->others + s->groups > s->count
        || s->show_up_to > GAUDIT_SECRETS_SHOW_UP_TO_MAX)
        return -1;
    int n = snprintf(buf, len, "(own-list (count %u) (shown %u) (others %u) (groups %u) (show-up-to %u))\n",
                     s->count, s->shown, s->others, s->groups, s->show_up_to);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* A line copied for the field parser, without its newline; -1 if not one line. */
static int one_line(const char *line, char *copy, size_t size)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= size || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    return 0;
}

int gaudit_secrets_parse_look_for(const char *line, gaudit_look_for_line *out)
{
    char copy[MAX_LINE];
    if (out == NULL || one_line(line, copy, sizeof copy) != 0)
        return -1;
    gaudit_look_for_line l;
    memset(&l, 0, sizeof l);
    long long index, kind, broad, status;
    const gaudit_sexpr_field fields[] = {
        { .key = "index",  .value = &index,  .max = GAUDIT_SECRETS_MAX_ENTRIES - 1 },
        { .key = "text",   .text = l.text,   .text_len = sizeof l.text },
        { .key = "kind",   .value = &kind,   .max = 2 },
        { .key = "broad",  .value = &broad,  .max = 1 },
        { .key = "status", .value = &status, .max = GAUDIT_LOOK_FOR_STATUSES - 1 },
    };
    if (gaudit_sexpr_parse(copy, "look-for", fields, sizeof fields / sizeof fields[0]) != 0)
        return -1;
    l.index = (unsigned)index;
    l.kind = (int)kind;
    l.broad = (int)broad;
    l.status = (gaudit_look_for_status)status;
    *out = l;
    return 0;
}

int gaudit_secrets_parse_own(const char *line, gaudit_own_summary *out)
{
    char copy[MAX_LINE];
    if (out == NULL || one_line(line, copy, sizeof copy) != 0)
        return -1;
    long long count, shown, others, groups, upto;
    const gaudit_sexpr_field fields[] = {
        { .key = "count",      .value = &count,  .max = 10000000 },
        { .key = "shown",      .value = &shown,  .max = GAUDIT_SECRETS_OWN_MAX_SHOWN },
        { .key = "others",     .value = &others, .max = 10000000 },
        { .key = "groups",     .value = &groups, .max = 10000000 },
        { .key = "show-up-to", .value = &upto,   .max = GAUDIT_SECRETS_SHOW_UP_TO_MAX },
    };
    if (gaudit_sexpr_parse(copy, "own-list", fields, sizeof fields / sizeof fields[0]) != 0
        || shown > count || others + groups > count)
        return -1;
    *out = (gaudit_own_summary){ .count = (unsigned)count, .shown = (unsigned)shown, .others = (unsigned)others,
                                 .groups = (unsigned)groups, .show_up_to = (unsigned)upto };
    return 0;
}

int gaudit_secrets_format_area(const gaudit_secret_area *a, char *buf, size_t len)
{
    char path[sizeof a->path * 2 + 3];
    if (a == NULL || buf == NULL || a->index >= GAUDIT_SECRETS_MAX_AREAS || a->path[0] != '/'
        || a->status < 0 || a->status >= GAUDIT_AREA_STATUSES
        || gaudit_probe_quote(path, sizeof path, a->path) != 0)
        return -1;
    int n = snprintf(buf, len, "(area (index %u) (path %s) (status %d) (remote %d) (exact %d))\n",
                     a->index, path, (int)a->status, a->remote ? 1 : 0, a->exact ? 1 : 0);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_secrets_format_area_stats(const gaudit_secret_area_stats *a, char *buf, size_t len)
{
    if (a == NULL || buf == NULL || a->index >= GAUDIT_SECRETS_MAX_AREAS)
        return -1;
    int n = snprintf(buf, len, "(area-stats (index %u) (entries %lu) (seconds %u) (truncated %d) (caches %lu))\n",
                     a->index, a->entries, a->seconds, a->truncated ? 1 : 0, a->caches);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_secrets_parse_area(const char *line, gaudit_secret_area *out)
{
    if (line == NULL || out == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    char copy[MAX_LINE];
    memcpy(copy, line, len);
    copy[len] = '\0';
    gaudit_secret_area a;
    memset(&a, 0, sizeof a);
    long long index, status, remote, exact;
    const gaudit_sexpr_field fields[] = {
        { .key = "index",  .value = &index,  .max = GAUDIT_SECRETS_MAX_AREAS - 1 },
        { .key = "path",   .text = a.path,   .text_len = sizeof a.path },
        { .key = "status", .value = &status, .max = GAUDIT_AREA_STATUSES - 1 },
        { .key = "remote", .value = &remote, .max = 1 },
        { .key = "exact",  .value = &exact,  .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "area", fields, sizeof fields / sizeof fields[0]) != 0
        || a.path[0] != '/')
        return -1;
    a.index = (unsigned)index;
    a.status = (gaudit_area_status)status;
    a.remote = (int)remote;
    a.exact = (int)exact;
    *out = a;
    return 0;
}

int gaudit_secrets_format_summary(const gaudit_secrets_summary *s, char *buf, size_t len)
{
    if (s == NULL || buf == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "(secrets (status %d) (count %u) (shown %u) (others %u) (groups %u) (truncated %d))\n",
                     (int)s->status, s->count, s->shown, s->others, s->groups, s->truncated ? 1 : 0);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_secrets_parse_line(const char *line, gaudit_secret_finding *f, gaudit_secrets_summary *s)
{
    if (line == NULL || f == NULL || s == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    char copy[MAX_LINE];
    memcpy(copy, line, len);
    copy[len] = '\0';

    gaudit_secret_finding hit;
    memset(&hit, 0, sizeof hit);
    long long area, mode, reach, owned, exact, entry = -1;
    const gaudit_sexpr_field fields[] = {
        { .key = "area",   .value = &area,     .max = GAUDIT_SECRETS_MAX_AREAS - 1 },
        { .key = "path",   .text = hit.path,   .text_len = sizeof hit.path },
        { .key = "reason", .text = hit.reason, .text_len = sizeof hit.reason },
        { .key = "mode",   .value = &mode,     .max = 07777 },
        { .key = "reach",  .value = &reach,    .max = GAUDIT_SECRET_REACHES - 1 },
        { .key = "owned",  .value = &owned,    .max = 1 },
        { .key = "exact",  .value = &exact,    .max = 1 },
        { .key = "entry",  .value = &entry,    .max = GAUDIT_SECRETS_MAX_ENTRIES - 1 },
    };
    /* A finding of the user's list carries its entry; the others none. */
    size_t n_fields = 8;
    if (gaudit_sexpr_parse(copy, "secret", fields, n_fields) != 0) {
        n_fields = 7;
        memset(&hit, 0, sizeof hit);
    }
    if (gaudit_sexpr_parse(copy, "secret", fields, n_fields) == 0) {
        /* The user's list's own reason, and only with an entry. */
        if ((strcmp(hit.reason, "own-list") == 0) != (n_fields == 8))
            return -1;
        /* Relative to home, never leaving it. */
        if (hit.path[0] == '\0' || hit.path[0] == '/' || hit.reason[0] == '\0'
            || strcmp(hit.path, "..") == 0 || strncmp(hit.path, "../", 3) == 0
            || strstr(hit.path, "/../") != NULL)
            return -1;
        hit.area = (unsigned)area;
        hit.mode = (unsigned)mode;
        hit.reach = (gaudit_secret_reach)reach;
        hit.owned = (int)owned;
        hit.exact = (int)exact;
        hit.own = n_fields == 8 ? (int)entry + 1 : 0;
        *f = hit;
        return 1;
    }
    long long index, entries, seconds, cut, caches;
    const gaudit_sexpr_field stats[] = {
        { .key = "index",     .value = &index,   .max = GAUDIT_SECRETS_MAX_AREAS - 1 },
        { .key = "entries",   .value = &entries, .max = 100000000000LL },
        { .key = "seconds",   .value = &seconds, .max = 100000000 },
        { .key = "truncated", .value = &cut,     .max = 1 },
        { .key = "caches",    .value = &caches,  .max = 100000000000LL },
    };
    if (gaudit_sexpr_parse(copy, "area-stats", stats, 5) == 0)
        return 4;
    long long bytes;
    const gaudit_sexpr_field limit[] = {
        { .key = "bytes", .value = &bytes, .min = 16384, .max = 1048576 },
    };
    if (gaudit_sexpr_parse(copy, "read-limit", limit, 1) == 0)
        return 5;
    long long rechecked;
    char when[16];
    const gaudit_sexpr_field again[] = {
        { .key = "count", .value = &rechecked, .max = 100000 },
        { .key = "when",  .text = when, .text_len = sizeof when },
    };
    if (gaudit_sexpr_parse(copy, "rechecked", again, 2) == 0)
        return 6;
    if (strcmp(copy, "(secret-gone)") == 0)
        return 7;
    gaudit_look_for_line lf;
    if (strncmp(copy, "(look-for ", 10) == 0)
        return gaudit_secrets_parse_look_for(copy, &lf) == 0 ? 8 : -1;
    gaudit_own_summary own;
    if (strncmp(copy, "(own-list ", 10) == 0)
        return gaudit_secrets_parse_own(copy, &own) == 0 ? 9 : -1;
    if (strncmp(copy, "(area ", 6) == 0) {
        gaudit_secret_area a;
        return gaudit_secrets_parse_area(copy, &a) == 0 ? 3 : -1;
    }
    long long status, count, shown, others, groups, truncated;
    const gaudit_sexpr_field summary[] = {
        { .key = "status",    .value = &status,    .max = GAUDIT_SECRETS_UNKNOWN },
        { .key = "count",     .value = &count,     .max = 10000000 },
        { .key = "shown",     .value = &shown,     .max = GAUDIT_SECRETS_MAX_SHOWN },
        { .key = "others",    .value = &others,    .max = 10000000 },
        { .key = "groups",    .value = &groups,    .max = 10000000 },
        { .key = "truncated", .value = &truncated, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "secrets", summary, sizeof summary / sizeof summary[0]) == 0) {
        if (shown > count || others + groups > count)
            return -1;
        *s = (gaudit_secrets_summary){
            .status = (gaudit_secrets_status)status, .count = (unsigned)count,
            .shown = (unsigned)shown, .others = (unsigned)others, .groups = (unsigned)groups,
            .truncated = (int)truncated,
        };
        return 2;
    }
    return -1;
}
