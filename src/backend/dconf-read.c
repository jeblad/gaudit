/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dconf-read.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_FILE  (1024 * 1024)
#define ITEM_SIZE 24
#define MAX_DEPTH 64

/* The whole file, at most MAX_FILE, read to its end; NULL when missing
 * (errno ENOENT) or anything else. */
static unsigned char *slurp(const char *path, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return NULL;
    unsigned char *buf = malloc(MAX_FILE + 1);
    size_t used = 0;
    ssize_t n;
    while (buf != NULL && used <= MAX_FILE && (n = read(fd, buf + used, MAX_FILE + 1 - used)) != 0) {
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            free(buf);
            buf = NULL;
            break;
        }
        used += (size_t)n;
    }
    close(fd);
    if (buf != NULL && used > MAX_FILE) {
        free(buf);
        errno = EFBIG;
        return NULL;
    }
    *len = used;
    return buf;
}

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint16_t le16(const unsigned char *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

typedef struct {
    const unsigned char *data;
    size_t len;
    size_t items;        /* offset of the first item */
    uint32_t n_items;
} gvdb;

/* The header and the root table: GVariant, version 0, little-endian. */
static int gvdb_open(gvdb *g, const unsigned char *data, size_t len)
{
    if (len < 24 || memcmp(data, "GVariant", 8) != 0 || le32(data + 8) != 0)
        return -1;
    uint32_t start = le32(data + 16), end = le32(data + 20);
    if (start > end || end > len || end - start < 8 || start % 4 != 0)
        return -1;
    uint32_t bloom = le32(data + start) & ((1u << 27) - 1), buckets = le32(data + start + 4);
    uint64_t items = (uint64_t)start + 8 + 4ull * bloom + 4ull * buckets;
    if (items > end || (end - items) % ITEM_SIZE != 0)
        return -1;
    g->data = data;
    g->len = len;
    g->items = (size_t)items;
    g->n_items = (uint32_t)((end - items) / ITEM_SIZE);
    return 0;
}

static const unsigned char *item(const gvdb *g, uint32_t i)
{
    return g->data + g->items + (size_t)i * ITEM_SIZE;
}

/* The full key of item i, its fragments joined up through its parents,
 * into out; -1 when it does not fit or a pointer is out of the file. */
static int full_key(const gvdb *g, uint32_t i, char *out, size_t len)
{
    uint32_t chain[MAX_DEPTH];
    int depth = 0;
    for (uint32_t k = i; k != 0xffffffffu; k = le32(item(g, k) + 4)) {
        if (k >= g->n_items || depth == MAX_DEPTH)
            return -1;
        chain[depth++] = k;
    }
    size_t used = 0;
    for (int d = depth - 1; d >= 0; d--) {
        const unsigned char *it = item(g, chain[d]);
        uint32_t start = le32(it + 8);
        uint16_t size = le16(it + 12);
        if ((uint64_t)start + size > g->len || used + size >= len)
            return -1;
        memcpy(out + used, g->data + start, size);
        used += size;
    }
    out[used] = '\0';
    return memchr(out, '\0', used) == NULL ? 0 : -1;
}

/* The value of key: a variant's bytes, and its type string. */
static gaudit_dconf_status lookup(const gvdb *g, const char *key, const unsigned char **value,
                                  size_t *value_len, char *type, size_t type_len)
{
    for (uint32_t i = 0; i < g->n_items; i++) {
        const unsigned char *it = item(g, i);
        if (it[14] != 'v')
            continue;
        char k[512];
        if (full_key(g, i, k, sizeof k) != 0)
            return GAUDIT_DCONF_BAD;
        if (strcmp(k, key) != 0)
            continue;
        uint32_t start = le32(it + 16), end = le32(it + 20);
        if (start > end || end > g->len || end - start < 2)
            return GAUDIT_DCONF_BAD;
        /* A variant: the value's bytes, a zero byte, the type string. */
        const unsigned char *v = g->data + start;
        size_t n = end - start, sep = n;
        while (sep > 0 && v[sep - 1] != '\0')
            sep--;
        if (sep == 0 || n - sep == 0 || n - sep >= type_len)
            return GAUDIT_DCONF_BAD;
        memcpy(type, v + sep, n - sep);
        type[n - sep] = '\0';
        *value = v;
        *value_len = sep - 1;
        return GAUDIT_DCONF_FOUND;
    }
    return GAUDIT_DCONF_MISSING;
}

/* Opens path and finds key; the caller frees *file. */
static gaudit_dconf_status find(const char *path, const char *key, unsigned char **file,
                                const unsigned char **value, size_t *value_len, char *type,
                                size_t type_len)
{
    size_t len = 0;
    *file = slurp(path, &len);
    if (*file == NULL)
        return errno == ENOENT ? GAUDIT_DCONF_MISSING : GAUDIT_DCONF_BAD;
    gvdb g;
    if (gvdb_open(&g, *file, len) != 0)
        return GAUDIT_DCONF_BAD;
    return lookup(&g, key, value, value_len, type, type_len);
}

gaudit_dconf_status gaudit_dconf_string(const char *path, const char *key, char *out, size_t len)
{
    unsigned char *file = NULL;
    const unsigned char *v = NULL;
    size_t n = 0;
    char type[8];
    gaudit_dconf_status st = find(path, key, &file, &v, &n, type, sizeof type);
    if (st == GAUDIT_DCONF_FOUND) {
        /* A string: its bytes and their own terminating zero, no other. */
        if (strcmp(type, "s") != 0 || n == 0 || v[n - 1] != '\0' || memchr(v, '\0', n - 1) != NULL
            || n > len)
            st = GAUDIT_DCONF_BAD;
        else
            memcpy(out, v, n);
    }
    free(file);
    return st;
}

gaudit_dconf_status gaudit_dconf_strv_count(const char *path, const char *key, unsigned *count)
{
    unsigned char *file = NULL;
    const unsigned char *v = NULL;
    size_t n = 0;
    char type[8];
    gaudit_dconf_status st = find(path, key, &file, &v, &n, type, sizeof type);
    if (st == GAUDIT_DCONF_FOUND) {
        if (strcmp(type, "as") != 0) {
            st = GAUDIT_DCONF_BAD;
        } else if (n == 0) {
            *count = 0;  /* the empty array */
        } else {
            /* Strings, each with its zero, then the framing offsets, each
             * 1, 2 or 4 bytes by the size; the last gives where they start. */
            size_t os = n <= 0xff ? 1 : n <= 0xffff ? 2 : 4;
            size_t last = os == 1 ? v[n - 1] : os == 2 ? le16(v + n - 2) : le32(v + n - 4);
            if (last > n || (n - last) % os != 0 || (n - last) / os == 0) {
                st = GAUDIT_DCONF_BAD;
            } else {
                size_t k = (n - last) / os, prev = 0;
                for (size_t i = 0; i < k && st == GAUDIT_DCONF_FOUND; i++) {
                    const unsigned char *o = v + last + i * os;
                    size_t end = os == 1 ? o[0] : os == 2 ? le16(o) : le32(o);
                    if (end <= prev || end > last || v[end - 1] != '\0')
                        st = GAUDIT_DCONF_BAD;
                    prev = end;
                }
                if (st == GAUDIT_DCONF_FOUND)
                    *count = (unsigned)k;
            }
        }
    }
    free(file);
    return st;
}

gaudit_dconf_status gaudit_dconf_bool(const char *path, const char *key, int *out)
{
    unsigned char *file = NULL;
    const unsigned char *v = NULL;
    size_t n = 0;
    char type[8];
    gaudit_dconf_status st = find(path, key, &file, &v, &n, type, sizeof type);
    if (st == GAUDIT_DCONF_FOUND) {
        if (strcmp(type, "b") != 0 || n != 1 || v[0] > 1)
            st = GAUDIT_DCONF_BAD;
        else
            *out = v[0];
    }
    free(file);
    return st;
}

gaudit_dconf_status gaudit_dconf_int32(const char *path, const char *key, int *out)
{
    unsigned char *file = NULL;
    const unsigned char *v = NULL;
    size_t n = 0;
    char type[8];
    gaudit_dconf_status st = find(path, key, &file, &v, &n, type, sizeof type);
    if (st == GAUDIT_DCONF_FOUND) {
        if (strcmp(type, "i") != 0 || n != 4) {
            st = GAUDIT_DCONF_BAD;
        } else {
            /* Little-endian, as the whole file is (checked by find). */
            uint32_t u = (uint32_t)v[0] | (uint32_t)v[1] << 8 | (uint32_t)v[2] << 16 | (uint32_t)v[3] << 24;
            *out = (int)(int32_t)u;
        }
    }
    free(file);
    return st;
}
