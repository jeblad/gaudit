/* SPDX-License-Identifier: GPL-3.0-only */
#include "json-read.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TEXT   (4u * 1024 * 1024)
#define MAX_DEPTH  32
#define MAX_VALUES 500000

typedef struct {
    int kind;
    char *text;      /* string's text, number's text */
    char *key;       /* its key, as an object's member */
    int first, next; /* first child, next sibling */
    size_t count;
    int boolean;
} node;

struct gaudit_json {
    node *v;
    size_t n, cap;
};

typedef struct {
    const char *s, *end;
    gaudit_json *j;
} parser;

static void ws(parser *p)
{
    while (p->s < p->end && (*p->s == ' ' || *p->s == '\t' || *p->s == '\n' || *p->s == '\r'))
        p->s++;
}

static int add(parser *p, int kind)
{
    gaudit_json *j = p->j;
    if (j->n >= MAX_VALUES)
        return -1;
    if (j->n == j->cap) {
        size_t cap = j->cap == 0 ? 64 : j->cap * 2;
        node *v = realloc(j->v, cap * sizeof *v);
        if (v == NULL)
            return -1;
        j->v = v;
        j->cap = cap;
    }
    j->v[j->n] = (node){ .kind = kind, .first = -1, .next = -1 };
    return (int)j->n++;
}

static int hex4(const char *s, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (unsigned)(c - 'A' + 10);
        else
            return -1;
    }
    *out = v;
    return 0;
}

static size_t put_utf8(char *o, unsigned cp)
{
    if (cp < 0x80) {
        o[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        o[0] = (char)(0xc0 | cp >> 6);
        o[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        o[0] = (char)(0xe0 | cp >> 12);
        o[1] = (char)(0x80 | (cp >> 6 & 0x3f));
        o[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    o[0] = (char)(0xf0 | cp >> 18);
    o[1] = (char)(0x80 | (cp >> 12 & 0x3f));
    o[2] = (char)(0x80 | (cp >> 6 & 0x3f));
    o[3] = (char)(0x80 | (cp & 0x3f));
    return 4;
}

/* One UTF-8 sequence at s, well formed (no overlongs, no surrogates); its length, or 0. */
static size_t utf8_ok(const unsigned char *s, const unsigned char *end)
{
    unsigned c = s[0];
    size_t n = c < 0x80 ? 1 : (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 0;
    if (n == 0 || (size_t)(end - s) < n)
        return 0;
    unsigned cp = n == 1 ? c : n == 2 ? c & 0x1f : n == 3 ? c & 0x0f : c & 0x07;
    for (size_t i = 1; i < n; i++) {
        if ((s[i] & 0xc0) != 0x80)
            return 0;
        cp = cp << 6 | (s[i] & 0x3f);
    }
    static const unsigned min[] = { 0, 0, 0x80, 0x800, 0x10000 };
    if (cp < min[n] || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
        return 0;
    return n;
}

/* A string at p->s (on its opening quote), decoded into a new buffer. */
static char *string(parser *p)
{
    const char *s = p->s + 1;
    /* Decoded is never longer than written. */
    const char *q = s;
    while (q < p->end && *q != '"') {
        if (*q == '\\')
            q++;
        q++;
    }
    if (q >= p->end)
        return NULL;
    char *out = malloc((size_t)(q - s) + 1);
    if (out == NULL)
        return NULL;
    size_t o = 0;
    while (s < q) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20)
            goto bad;
        if (c != '\\') {
            size_t n = utf8_ok((const unsigned char *)s, (const unsigned char *)q);
            if (n == 0)
                goto bad;
            memcpy(out + o, s, n);
            o += n;
            s += n;
            continue;
        }
        if (s + 1 >= q)
            goto bad;
        char e = s[1];
        s += 2;
        switch (e) {
        case '"': out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; break;
        case '/': out[o++] = '/'; break;
        case 'b': out[o++] = '\b'; break;
        case 'f': out[o++] = '\f'; break;
        case 'n': out[o++] = '\n'; break;
        case 'r': out[o++] = '\r'; break;
        case 't': out[o++] = '\t'; break;
        case 'u': {
            unsigned cp;
            if (q - s < 4 || hex4(s, &cp) != 0)
                goto bad;
            s += 4;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                unsigned lo;
                if (q - s < 6 || s[0] != '\\' || s[1] != 'u' || hex4(s + 2, &lo) != 0 || lo < 0xdc00 || lo > 0xdfff)
                    goto bad;
                s += 6;
                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            } else if ((cp >= 0xdc00 && cp <= 0xdfff) || cp == 0) {
                goto bad;
            }
            o += put_utf8(out + o, cp);
            break;
        }
        default:
            goto bad;
        }
    }
    out[o] = '\0';
    p->s = q + 1;
    return out;
bad:
    free(out);
    return NULL;
}

static int value(parser *p, int depth);

static int number(parser *p)
{
    const char *s = p->s;
    if (s < p->end && *s == '-')
        s++;
    if (s >= p->end)
        return -1;
    if (*s == '0')
        s++;
    else if (*s >= '1' && *s <= '9')
        while (s < p->end && *s >= '0' && *s <= '9')
            s++;
    else
        return -1;
    if (s < p->end && *s == '.') {
        s++;
        if (s >= p->end || *s < '0' || *s > '9')
            return -1;
        while (s < p->end && *s >= '0' && *s <= '9')
            s++;
    }
    if (s < p->end && (*s == 'e' || *s == 'E')) {
        s++;
        if (s < p->end && (*s == '+' || *s == '-'))
            s++;
        if (s >= p->end || *s < '0' || *s > '9')
            return -1;
        while (s < p->end && *s >= '0' && *s <= '9')
            s++;
    }
    if (s - p->s > 64)
        return -1;
    int v = add(p, GAUDIT_JSON_NUMBER);
    if (v < 0 || (p->j->v[v].text = strndup(p->s, (size_t)(s - p->s))) == NULL)
        return -1;
    p->s = s;
    return v;
}

static int word(parser *p, const char *w, int kind, int boolean)
{
    size_t n = strlen(w);
    if ((size_t)(p->end - p->s) < n || strncmp(p->s, w, n) != 0)
        return -1;
    p->s += n;
    int v = add(p, kind);
    if (v >= 0)
        p->j->v[v].boolean = boolean;
    return v;
}

/* Links child as the last of parent's children. */
static void link_child(gaudit_json *j, int parent, int *last, int child)
{
    if (*last < 0)
        j->v[parent].first = child;
    else
        j->v[*last].next = child;
    *last = child;
    j->v[parent].count++;
}

static int container(parser *p, int depth, int object)
{
    int v = add(p, object ? GAUDIT_JSON_OBJECT : GAUDIT_JSON_ARRAY);
    if (v < 0)
        return -1;
    p->s++;
    ws(p);
    char close = object ? '}' : ']';
    if (p->s < p->end && *p->s == close) {
        p->s++;
        return v;
    }
    int last = -1;
    for (;;) {
        char *key = NULL;
        if (object) {
            ws(p);
            if (p->s >= p->end || *p->s != '"' || (key = string(p)) == NULL)
                return -1;
            for (int c = p->j->v[v].first; c >= 0; c = p->j->v[c].next)
                if (strcmp(p->j->v[c].key, key) == 0) {
                    free(key);
                    return -1;
                }
            ws(p);
            if (p->s >= p->end || *p->s != ':') {
                free(key);
                return -1;
            }
            p->s++;
        }
        int child = value(p, depth + 1);
        if (child < 0) {
            free(key);
            return -1;
        }
        p->j->v[child].key = key;
        link_child(p->j, v, &last, child);
        ws(p);
        if (p->s < p->end && *p->s == ',') {
            p->s++;
            continue;
        }
        if (p->s < p->end && *p->s == close) {
            p->s++;
            return v;
        }
        return -1;
    }
}

static int value(parser *p, int depth)
{
    if (depth > MAX_DEPTH)
        return -1;
    ws(p);
    if (p->s >= p->end)
        return -1;
    switch (*p->s) {
    case '{': return container(p, depth, 1);
    case '[': return container(p, depth, 0);
    case '"': {
        char *t = string(p);
        int v = t != NULL ? add(p, GAUDIT_JSON_STRING) : -1;
        if (v < 0) {
            free(t);
            return -1;
        }
        p->j->v[v].text = t;
        return v;
    }
    case 't': return word(p, "true", GAUDIT_JSON_BOOL, 1);
    case 'f': return word(p, "false", GAUDIT_JSON_BOOL, 0);
    case 'n': return word(p, "null", GAUDIT_JSON_NULL, 0);
    default: return number(p);
    }
}

void gaudit_json_free(gaudit_json *j)
{
    if (j == NULL)
        return;
    for (size_t i = 0; i < j->n; i++) {
        free(j->v[i].text);
        free(j->v[i].key);
    }
    free(j->v);
    free(j);
}

gaudit_json *gaudit_json_parse(const char *text, size_t len)
{
    if (text == NULL || len > MAX_TEXT)
        return NULL;
    gaudit_json *j = calloc(1, sizeof *j);
    if (j == NULL)
        return NULL;
    parser p = { text, text + len, j };
    int root = value(&p, 0);
    ws(&p);
    if (root != 0 || p.s != p.end) {
        gaudit_json_free(j);
        return NULL;
    }
    return j;
}

static const node *at(const gaudit_json *j, int v)
{
    return j != NULL && v >= 0 && (size_t)v < j->n ? &j->v[v] : NULL;
}

int gaudit_json_root(const gaudit_json *j)
{
    return j != NULL && j->n > 0 ? 0 : -1;
}

int gaudit_json_kind_of(const gaudit_json *j, int v)
{
    const node *n = at(j, v);
    return n != NULL ? n->kind : -1;
}

int gaudit_json_get(const gaudit_json *j, int v, const char *key)
{
    const node *n = at(j, v);
    if (n == NULL || n->kind != GAUDIT_JSON_OBJECT || key == NULL)
        return -1;
    for (int c = n->first; c >= 0; c = j->v[c].next)
        if (strcmp(j->v[c].key, key) == 0)
            return c;
    return -1;
}

int gaudit_json_at(const gaudit_json *j, int v, size_t i)
{
    const node *n = at(j, v);
    if (n == NULL || (n->kind != GAUDIT_JSON_ARRAY && n->kind != GAUDIT_JSON_OBJECT))
        return -1;
    int c = n->first;
    while (c >= 0 && i-- > 0)
        c = j->v[c].next;
    return c;
}

size_t gaudit_json_count(const gaudit_json *j, int v)
{
    const node *n = at(j, v);
    return n != NULL && (n->kind == GAUDIT_JSON_ARRAY || n->kind == GAUDIT_JSON_OBJECT) ? n->count : 0;
}

const char *gaudit_json_key_at(const gaudit_json *j, int v, size_t i)
{
    const node *n = at(j, v);
    if (n == NULL || n->kind != GAUDIT_JSON_OBJECT)
        return NULL;
    const node *c = at(j, gaudit_json_at(j, v, i));
    return c != NULL ? c->key : NULL;
}

const char *gaudit_json_string(const gaudit_json *j, int v)
{
    const node *n = at(j, v);
    return n != NULL && n->kind == GAUDIT_JSON_STRING ? n->text : NULL;
}

int gaudit_json_bool(const gaudit_json *j, int v)
{
    const node *n = at(j, v);
    return n != NULL && n->kind == GAUDIT_JSON_BOOL ? n->boolean : -1;
}

int gaudit_json_int(const gaudit_json *j, int v, long long min, long long max, long long *out)
{
    const node *n = at(j, v);
    if (n == NULL || n->kind != GAUDIT_JSON_NUMBER || strpbrk(n->text, ".eE") != NULL)
        return -1;
    char *end;
    errno = 0;
    long long x = strtoll(n->text, &end, 10);
    if (errno != 0 || *end != '\0' || x < min || x > max)
        return -1;
    *out = x;
    return 0;
}
