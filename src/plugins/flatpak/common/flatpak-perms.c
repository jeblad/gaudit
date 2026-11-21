/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "flatpak-perms.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ITEMS 64
#define ITEM_LEN  128

typedef struct {
    char item[MAX_ITEMS][ITEM_LEN];
    int n;
} set;

/* An entry's name without its ":ro", ":rw" or ":create". */
static void base_of(const char *entry, char *out, size_t len)
{
    snprintf(out, len, "%s", entry);
    out[strcspn(out, ":")] = '\0';
}

static int has(const set *s, const char *name)
{
    for (int i = 0; i < s->n; i++) {
        char b[ITEM_LEN];
        base_of(s->item[i], b, sizeof b);
        if (strcmp(b, name) == 0)
            return 1;
    }
    return 0;
}

/* The access a name gives: 0 none, 1 to read (":ro"), 2 to read and
 * change (no suffix, ":rw", ":create"). */
static int mode_of(const set *s, const char *name)
{
    for (int i = 0; i < s->n; i++) {
        char b[ITEM_LEN];
        base_of(s->item[i], b, sizeof b);
        if (strcmp(b, name) != 0)
            continue;
        const char *colon = strchr(s->item[i], ':');
        return colon != NULL && strcmp(colon, ":ro") == 0 ? 1 : 2;
    }
    return 0;
}

static void take_away(set *s, const char *name)
{
    for (int i = 0; i < s->n;) {
        char b[ITEM_LEN];
        base_of(s->item[i], b, sizeof b);
        if (strcmp(b, name) == 0) {
            memmove(s->item[i], s->item[i + 1], (size_t)(s->n - i - 1) * ITEM_LEN);
            s->n--;
        } else {
            i++;
        }
    }
}

/* A list as Flatpak writes them, "a;b;!c;", applied to s. */
static void apply(set *s, const char *list)
{
    char copy[2048];
    snprintf(copy, sizeof copy, "%s", list);
    char *save = NULL;
    for (char *t = strtok_r(copy, ";", &save); t != NULL; t = strtok_r(NULL, ";", &save)) {
        while (*t == ' ')
            t++;
        if (*t == '\0')
            continue;
        char b[ITEM_LEN];
        if (*t == '!') {
            base_of(t + 1, b, sizeof b);
            take_away(s, b);
            continue;
        }
        base_of(t, b, sizeof b);
        take_away(s, b);  /* the newest of one name counts */
        if (s->n < MAX_ITEMS)
            snprintf(s->item[s->n++], ITEM_LEN, "%s", t);
    }
}

typedef struct {
    set filesystems, sockets, devices;
    int flatpak_talk;  /* org.freedesktop.Flatpak in [Session Bus Policy] */
    int extra;
} context;

/* One keyfile's text into the context. */
static void read_text(const char *text, context *c, int is_metadata)
{
    if (text == NULL)
        return;
    char group[64] = "";
    const char *p = text;
    while (*p != '\0') {
        const char *end = strchr(p, '\n');
        size_t len = end != NULL ? (size_t)(end - p) : strlen(p);
        char line[2048];
        snprintf(line, sizeof line, "%.*s", (int)(len < sizeof line ? len : sizeof line - 1), p);
        p += len + (end != NULL ? 1 : 0);
        char *l = line;
        while (*l == ' ' || *l == '\t')
            l++;
        size_t n = strlen(l);
        while (n > 0 && (l[n - 1] == '\r' || l[n - 1] == ' '))
            l[--n] = '\0';
        if (*l == '#' || *l == '\0')
            continue;
        if (*l == '[') {
            char *close = strchr(l, ']');
            if (close != NULL)
                *close = '\0';
            snprintf(group, sizeof group, "%s", l + 1);
            if (is_metadata && strcmp(group, "Extra Data") == 0)
                c->extra = 1;
            continue;
        }
        char *eq = strchr(l, '=');
        if (eq == NULL)
            continue;
        *eq = '\0';
        const char *key = l, *value = eq + 1;
        if (strcmp(group, "Context") == 0) {
            if (strcmp(key, "filesystems") == 0)
                apply(&c->filesystems, value);
            else if (strcmp(key, "sockets") == 0)
                apply(&c->sockets, value);
            else if (strcmp(key, "devices") == 0)
                apply(&c->devices, value);
        } else if (strcmp(group, "Session Bus Policy") == 0 && strcmp(key, "org.freedesktop.Flatpak") == 0) {
            c->flatpak_talk = strcmp(value, "talk") == 0 || strcmp(value, "own") == 0;
        }
    }
}

void gaudit_fp_perms_read(const char *metadata, const char *const *overrides, size_t n_overrides,
                          gaudit_fp_perms *out)
{
    static context c;
    memset(&c, 0, sizeof c);
    read_text(metadata, &c, 1);
    for (size_t i = 0; overrides != NULL && i < n_overrides; i++)
        read_text(overrides[i], &c, 0);
    memset(out, 0, sizeof *out);
    int home = mode_of(&c.filesystems, "home"), tilde = mode_of(&c.filesystems, "~");
    out->home = home > tilde ? home : tilde;
    out->host = mode_of(&c.filesystems, "host");
    out->x11 = (has(&c.sockets, "x11") || has(&c.sockets, "fallback-x11")) && !has(&c.sockets, "wayland");
    out->devall = has(&c.devices, "all");
    out->bus = has(&c.sockets, "session-bus") || has(&c.sockets, "system-bus");
    out->escape = c.flatpak_talk;
    out->extra = c.extra;
}
