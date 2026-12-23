/* SPDX-License-Identifier: GPL-3.0-only */
#include "look-for.h"

#include <fnmatch.h>
#include <stdio.h>
#include <string.h>

/* Valid UTF-8 with nothing that hides or turns the text: no control
 * characters, no direction marks or overrides (U+200E, U+200F, U+202A to
 * U+202E, U+2066 to U+2069). */
static int plain_utf8(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p != '\0') {
        unsigned c = *p;
        size_t n;
        unsigned cp;
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f)
                return 0;
            p++;
            continue;
        }
        if ((c & 0xe0) == 0xc0) {
            n = 1;
            cp = c & 0x1f;
        } else if ((c & 0xf0) == 0xe0) {
            n = 2;
            cp = c & 0x0f;
        } else if ((c & 0xf8) == 0xf0) {
            n = 3;
            cp = c & 0x07;
        } else {
            return 0;
        }
        for (size_t i = 1; i <= n; i++) {
            if ((p[i] & 0xc0) != 0x80)
                return 0;
            cp = (cp << 6) | (p[i] & 0x3f);
        }
        /* Overlong forms, surrogates and beyond Unicode. */
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000)
            || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
            return 0;
        if (cp == 0x200e || cp == 0x200f || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)
            || (cp >= 0x80 && cp < 0xa0))
            return 0;
        p += n + 1;
    }
    return 1;
}

static int wild(const char *s)
{
    return strpbrk(s, "*?[") != NULL;
}

/* Characters that are not wildcards, slashes or dots: how much the text
 * itself narrows what it finds. A bracket expression counts as a wildcard. */
static size_t fixed_chars(const char *s)
{
    size_t n = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '[') {
            const char *close = strchr(p + 1, ']');
            if (close != NULL) {
                p = close;
                continue;
            }
        }
        if (*p != '*' && *p != '?' && *p != '/' && *p != '.')
            n++;
    }
    return n;
}

/* A path tidied: doubled slashes, "." parts and a slash at the end go; ".."
 * is refused (-1). */
static int tidy(const char *in, char *out, size_t size)
{
    size_t o = 0;
    const char *p = in;
    if (*p != '/' || size < 2)
        return -1;
    out[o++] = '/';
    while (*p != '\0') {
        while (*p == '/')
            p++;
        const char *end = strchr(p, '/');
        size_t len = end != NULL ? (size_t)(end - p) : strlen(p);
        if (len == 0)
            break;
        if (len == 2 && p[0] == '.' && p[1] == '.')
            return -1;
        if (!(len == 1 && p[0] == '.')) {
            if (o > 1) {
                if (o + 1 >= size)
                    return -1;
                out[o++] = '/';
            }
            if (o + len >= size)
                return -1;
            memcpy(out + o, p, len);
            o += len;
        }
        p += len;
    }
    out[o] = '\0';
    return 0;
}

gaudit_lf_check gaudit_lf_parse(const char *text, const char *home, gaudit_lf_entry *out)
{
    if (text == NULL || home == NULL || home[0] != '/' || out == NULL)
        return GAUDIT_LF_NOT_PLAIN;
    /* Trimmed of spaces and tabs at either end; a name may have them inside. */
    while (*text == ' ' || *text == '\t')
        text++;
    size_t len = strlen(text);
    while (len > 0 && (text[len - 1] == ' ' || text[len - 1] == '\t'))
        len--;
    if (len == 0)
        return GAUDIT_LF_EMPTY;
    gaudit_lf_entry e;
    memset(&e, 0, sizeof e);
    if (len >= sizeof e.text)
        return GAUDIT_LF_NOT_PLAIN;
    memcpy(e.text, text, len);
    e.text[len] = '\0';
    if (!plain_utf8(e.text) || strchr(e.text, '\\') != NULL)
        return GAUDIT_LF_NOT_PLAIN;

    int anchored = e.text[0] == '/' || strcmp(e.text, "~") == 0 || strncmp(e.text, "~/", 2) == 0;
    if (!anchored && strchr(e.text, '/') != NULL)
        return GAUDIT_LF_RELATIVE;
    if (!anchored) {
        if (strcmp(e.text, ".") == 0 || strcmp(e.text, "..") == 0)
            return GAUDIT_LF_NOT_PLAIN;
        e.kind = wild(e.text) ? GAUDIT_LF_PATTERN : GAUDIT_LF_NAME;
        if (e.kind == GAUDIT_LF_PATTERN && fixed_chars(e.text) == 0)
            return GAUDIT_LF_TOO_WIDE;
        e.broad = e.kind == GAUDIT_LF_PATTERN && fixed_chars(e.text) < 3;
        snprintf(e.full, sizeof e.full, "%s", e.text);
        *out = e;
        return GAUDIT_LF_OK;
    }

    char joined[sizeof e.full];
    int n = e.text[0] == '~' ? snprintf(joined, sizeof joined, "%s%s", home, e.text + 1)
                             : snprintf(joined, sizeof joined, "%s", e.text);
    if (n < 0 || (size_t)n >= sizeof joined || tidy(joined, e.full, sizeof e.full) != 0)
        return GAUDIT_LF_NOT_PLAIN;
    char home_tidy[sizeof e.full];
    if (tidy(home, home_tidy, sizeof home_tidy) != 0)
        return GAUDIT_LF_NOT_PLAIN;
    e.kind = wild(e.text) ? GAUDIT_LF_PATTERN : GAUDIT_LF_PATH;
    if (strcmp(e.full, "/") == 0 || strcmp(e.full, home_tidy) == 0)
        return GAUDIT_LF_TOO_WIDE;
    if (e.kind == GAUDIT_LF_PATTERN) {
        if (fixed_chars(e.full) == 0)
            return GAUDIT_LF_TOO_WIDE;
        /* What it finds is narrowed by its last part. */
        const char *last = strrchr(e.full, '/');
        e.broad = fixed_chars(last != NULL ? last + 1 : e.full) < 3;
    }
    *out = e;
    return GAUDIT_LF_OK;
}

int gaudit_lf_matches(const gaudit_lf_entry *e, const char *name, const char *abs)
{
    if (e == NULL || name == NULL)
        return 0;
    switch (e->kind) {
    case GAUDIT_LF_NAME:
        return strcmp(e->full, name) == 0;
    case GAUDIT_LF_PATTERN:
        if (e->full[0] == '/')
            return abs != NULL && fnmatch(e->full, abs, FNM_PATHNAME) == 0;
        return fnmatch(e->full, name, 0) == 0;
    case GAUDIT_LF_PATH:
        break;
    }
    return 0;
}
