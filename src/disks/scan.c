/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in: which disks to ask about. See scan.h. */
#define _GNU_SOURCE
#include "scan.h"
#include "av-disks.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "extstore.h"

static void unescape_octal(char *s)
{
    char *w = s;
    for (char *r = s; *r; r++) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '3' && r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 3;
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
}

/* The name of the link in a /dev/disk/by-* folder that leads to dev; udev's
 * \x escapes undone. */
static gboolean link_to(const char *folder, const char *dev, char *out, size_t size)
{
    g_autoptr(GDir) d = g_dir_open(folder, 0, NULL);
    const char *name;
    while (d != NULL && (name = g_dir_read_name(d)) != NULL) {
        g_autofree char *path = g_build_filename(folder, name, NULL);
        char real[PATH_MAX];
        if (realpath(path, real) == NULL || strcmp(real, dev) != 0)
            continue;
        size_t o = 0;
        for (const char *p = name; *p && o + 1 < size; p++) {
            unsigned v;
            if (p[0] == '\\' && p[1] == 'x' && sscanf(p + 2, "%2x", &v) == 1) {
                out[o++] = (char)v;
                p += 3;
            } else {
                out[o++] = *p;
            }
        }
        out[o] = '\0';
        return TRUE;
    }
    return FALSE;
}

/* Removable: its disk says so, or it hangs on USB. */
static gboolean removable(const char *name)
{
    g_autofree char *sys = g_strdup_printf("/sys/class/block/%s", name);
    char real[PATH_MAX];
    if (realpath(sys, real) == NULL)
        return FALSE;
    if (strstr(real, "/usb") != NULL)
        return TRUE;
    g_autofree char *p1 = g_strdup_printf("%s/removable", real);
    g_autofree char *p2 = g_strdup_printf("%s/../removable", real);
    g_autofree char *v = NULL;
    if (!g_file_get_contents(p1, &v, NULL, NULL) && !g_file_get_contents(p2, &v, NULL, NULL))
        return FALSE;
    return v != NULL && v[0] == '1';
}

guint gaudit_disks_removable(GauditDisk *out, guint max)
{
    /* /proc files say 0 for their size: read to the end. */
    int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    GString *info = g_string_new(NULL);
    char buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0 && info->len < (1u << 20))
        g_string_append_len(info, buf, n);
    close(fd);
    guint count = 0;
    char **lines = g_strsplit(info->str, "\n", -1);
    g_string_free(info, TRUE);
    for (char **l = lines; *l && count < max; l++) {
        char *sep = strstr(*l, " - ");
        if (sep == NULL)
            continue;
        *sep = '\0';
        char **f = g_strsplit(*l, " ", 6);
        char **t = g_strsplit(sep + 3, " ", 3);
        if (g_strv_length(f) >= 5 && g_strv_length(t) >= 2 && g_str_has_prefix(t[1], "/dev/")) {
            char dev[PATH_MAX];
            unescape_octal(t[1]);
            unescape_octal(f[4]);
            GauditDisk d = { 0 };
            if (realpath(t[1], dev) != NULL && removable(dev + 5)
                && link_to("/dev/disk/by-uuid", dev, d.uuid, sizeof d.uuid) && gaudit_xs_uuid_ok(d.uuid)
                && strlen(f[4]) < sizeof d.mount) {
                link_to("/dev/disk/by-label", dev, d.label, sizeof d.label);
                /* No volume name: named by the device's own size, "124 GB". */
                if (d.label[0] == '\0')
                    gaudit_av_size_name(gaudit_av_device_size(dev + 5), d.label, sizeof d.label);
                g_strlcpy(d.mount, f[4], sizeof d.mount);
                d.mount_id = g_ascii_strtoll(f[0], NULL, 10);
                out[count++] = d;
            }
        }
        g_strfreev(f);
        g_strfreev(t);
    }
    g_strfreev(lines);
    return count;
}

gboolean gaudit_disks_excepted(const char *home, const char *uuid)
{
    g_autofree char *path = g_build_filename(home, ".config", "gaudit", "disk-scan-exceptions", NULL);
    g_autofree char *text = NULL;
    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) || g_file_test(path, G_FILE_TEST_IS_SYMLINK)
        || !g_file_get_contents(path, &text, NULL, NULL))
        return FALSE;
    char **lines = g_strsplit(text, "\n", -1);
    gboolean found = FALSE;
    /* A line is the UUID, then its name after a space: the first word counts. */
    for (char **l = lines; *l && !found; l++) {
        char *line = g_strstrip(*l);
        line[strcspn(line, " \t")] = '\0';
        found = line[0] != '#' && g_ascii_strcasecmp(line, uuid) == 0;
    }
    g_strfreev(lines);
    return found;
}

static char *state_path(const char *home, const char *uuid, const char *suffix)
{
    g_autofree char *name = g_strconcat(uuid, suffix, NULL);
    return g_build_filename(home, ".local", "state", "gaudit", "disk-scan", name, NULL);
}

static gboolean write_state(const char *path, const char *text)
{
    g_autofree char *dir = g_path_get_dirname(path);
    if (g_mkdir_with_parents(dir, 0700) != 0 || g_file_test(path, G_FILE_TEST_IS_SYMLINK))
        return FALSE;
    return g_file_set_contents_full(path, text, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0600, NULL);
}

gint64 gaudit_disks_scanned(const char *home, const char *uuid)
{
    if (!gaudit_xs_uuid_ok(uuid))
        return 0;
    g_autofree char *path = state_path(home, uuid, "");
    g_autofree char *text = NULL;
    long long when = 0;
    if (g_file_test(path, G_FILE_TEST_IS_SYMLINK) || !g_file_get_contents(path, &text, NULL, NULL)
        || sscanf(text, "gaudit-disk-scan 1\nscanned %lld", &when) != 1 || when < 0)
        return 0;
    return when;
}

gboolean gaudit_disks_note_scanned(const char *home, const char *uuid, gint64 when)
{
    if (!gaudit_xs_uuid_ok(uuid) || when < 0)
        return FALSE;
    g_autofree char *path = state_path(home, uuid, "");
    g_autofree char *text = g_strdup_printf("gaudit-disk-scan 1\nscanned %" G_GINT64_FORMAT "\n", when);
    return write_state(path, text);
}

guint gaudit_disks_note_rename(const char *home, const char *uuid, const char *name)
{
    if (!gaudit_xs_uuid_ok(uuid) || name == NULL || name[0] == '\0' || !gaudit_av_label_ok(name))
        return 0;
    static const char *const suffixes[] = { "", ".progress" };
    guint changed = 0;
    for (gsize i = 0; i < G_N_ELEMENTS(suffixes); i++) {
        g_autofree char *path = state_path(home, uuid, suffixes[i]);
        g_autofree char *text = NULL;
        if (g_file_test(path, G_FILE_TEST_IS_SYMLINK) || !g_file_get_contents(path, &text, NULL, NULL))
            continue;
        g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
        gboolean differs = FALSE;
        for (char **l = lines; *l != NULL; l++)
            if (g_str_has_prefix(*l, "name ") && strcmp(*l + 5, name) != 0) {
                g_free(*l);
                *l = g_strconcat("name ", name, NULL);
                differs = TRUE;
            }
        if (!differs)
            continue;
        g_autofree char *joined = g_strjoinv("\n", lines);
        if (write_state(path, joined))
            changed++;
    }
    return changed;
}

/* This boot's id, so a mount id is never taken for one of another boot. */
static char *boot_id(void)
{
    g_autofree char *text = NULL;
    if (!g_file_get_contents("/proc/sys/kernel/random/boot_id", &text, NULL, NULL))
        return g_strdup("");
    return g_strdup(g_strstrip(text));
}

gboolean gaudit_disks_asked(const char *home, const GauditDisk *d)
{
    if (!gaudit_xs_uuid_ok(d->uuid))
        return FALSE;
    g_autofree char *path = state_path(home, d->uuid, ".asked");
    g_autofree char *text = NULL;
    g_autofree char *boot = boot_id();
    g_autofree char *want = g_strdup_printf("%s %lld\n", boot, d->mount_id);
    return !g_file_test(path, G_FILE_TEST_IS_SYMLINK) && g_file_get_contents(path, &text, NULL, NULL)
           && strcmp(text, want) == 0;
}

void gaudit_disks_note_asked(const char *home, const GauditDisk *d)
{
    if (!gaudit_xs_uuid_ok(d->uuid))
        return;
    g_autofree char *path = state_path(home, d->uuid, ".asked");
    g_autofree char *boot = boot_id();
    g_autofree char *text = g_strdup_printf("%s %lld\n", boot, d->mount_id);
    write_state(path, text);
}
