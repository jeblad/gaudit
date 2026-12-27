/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "prints.h"

#include "secrets.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HEAD "gaudit-pf-prints 1"
#define PRINT_LEN 64                 /* SHA-256 in hex */
#define MAX_FILE (4u << 20)

static gint by_text(gconstpointer a, gconstpointer b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Sorted, each once. */
static void tidy(GPtrArray *prints)
{
    g_ptr_array_sort(prints, by_text);
    for (guint i = 1; i < prints->len;)
        if (strcmp(g_ptr_array_index(prints, i), g_ptr_array_index(prints, i - 1)) == 0)
            g_ptr_array_remove_index(prints, i);
        else
            i++;
}

gboolean gaudit_pf_prints_complete(GPtrArray *lines)
{
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        gaudit_secret_finding f;
        gaudit_secrets_summary s;
        if (gaudit_secrets_parse_line(g_ptr_array_index(lines, i), &f, &s) == 2)
            return s.status == GAUDIT_SECRETS_OK;
    }
    return FALSE;
}

GPtrArray *gaudit_pf_prints_from_lines(GPtrArray *lines, const guint8 *key, gsize key_len)
{
    GPtrArray *prints = g_ptr_array_new_with_free_func(g_free);
    /* The areas' roots first: a finding's path is relative to its area. */
    g_autoptr(GHashTable) roots = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        gaudit_secret_area a;
        if (gaudit_secrets_parse_area(g_ptr_array_index(lines, i), &a) == 0 && a.status == GAUDIT_AREA_SEARCHED
            && !g_hash_table_contains(roots, GUINT_TO_POINTER(a.index)))
            g_hash_table_insert(roots, GUINT_TO_POINTER(a.index), g_strdup(a.path));
    }
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        gaudit_secret_finding f;
        gaudit_secrets_summary s;
        if (gaudit_secrets_parse_line(g_ptr_array_index(lines, i), &f, &s) != 1
            || f.reach < GAUDIT_SECRET_GROUP)
            continue;
        const char *root = g_hash_table_lookup(roots, GUINT_TO_POINTER(f.area));
        if (root == NULL)
            continue;
        g_autofree char *path = strcmp(f.path, ".") == 0 ? g_strdup(root) : g_build_filename(root, f.path, NULL);
        GHmac *mac = g_hmac_new(G_CHECKSUM_SHA256, key, key_len);
        g_hmac_update(mac, (const guchar *)path, (gssize)strlen(path));
        g_ptr_array_add(prints, g_strdup(g_hmac_get_string(mac)));
        g_hmac_unref(mac);
    }
    tidy(prints);
    return prints;
}

static gboolean a_print(const char *s)
{
    if (strlen(s) != PRINT_LEN)
        return FALSE;
    for (const char *p = s; *p != '\0'; p++)
        if (!g_ascii_isxdigit(*p) || g_ascii_isupper(*p))
            return FALSE;
    return TRUE;
}

GPtrArray *gaudit_pf_prints_read(const char *path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    GPtrArray *prints = g_ptr_array_new_with_free_func(g_free);
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > (off_t)MAX_FILE) {
        close(fd);
        return prints;
    }
    g_autofree char *text = g_malloc((gsize)st.st_size + 1);
    ssize_t n = read(fd, text, (size_t)st.st_size);
    close(fd);
    if (n != st.st_size)
        return prints;
    text[n] = '\0';
    g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
    if (lines[0] == NULL || strcmp(lines[0], HEAD) != 0)
        return prints;  /* not the program's: as none */
    for (guint i = 1; lines[i] != NULL; i++) {
        if (lines[i][0] == '\0')
            continue;
        if (!a_print(lines[i])) {
            g_ptr_array_set_size(prints, 0);  /* changed by hand: as none */
            return prints;
        }
        g_ptr_array_add(prints, g_strdup(lines[i]));
    }
    tidy(prints);
    return prints;
}

gboolean gaudit_pf_prints_write(const char *path, GPtrArray *prints)
{
    g_autofree char *dir = g_path_get_dirname(path);
    g_autofree char *base = g_path_get_basename(path);
    g_autofree char *tmp = g_strdup_printf("%s/.%s.new", dir, base);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return FALSE;
    GString *out = g_string_new(HEAD "\n");
    for (guint i = 0; i < prints->len; i++)
        g_string_append_printf(out, "%s\n", (const char *)g_ptr_array_index(prints, i));
    gboolean ok = write(fd, out->str, out->len) == (ssize_t)out->len && fsync(fd) == 0;
    g_string_free(out, TRUE);
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return FALSE;
    }
    return TRUE;
}

void gaudit_pf_prints_compare(GPtrArray *before, GPtrArray *now, guint *added, guint *gone)
{
    guint i = 0, j = 0;
    *added = *gone = 0;
    guint nb = before != NULL ? before->len : 0, nn = now != NULL ? now->len : 0;
    while (i < nb || j < nn) {
        int c = i == nb ? 1 : j == nn ? -1
              : strcmp(g_ptr_array_index(before, i), g_ptr_array_index(now, j));
        if (c == 0) {
            i++;
            j++;
        } else if (c < 0) {
            (*gone)++;
            i++;
        } else {
            (*added)++;
            j++;
        }
    }
}
