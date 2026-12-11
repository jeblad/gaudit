/* SPDX-License-Identifier: GPL-3.0-only */
/* Which programs use a disk, on a /proc of the test's own: links that lead
 * nowhere, as only what they say is read. */
#include "holders.h"

#include <glib/gstdio.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static char proc[] = "/tmp/gaudit-holders-XXXXXX";

static void program(const char *pid, const char *exe, const char *cwd, const char *file)
{
    g_autofree char *fd = g_build_filename(proc, pid, "fd", NULL);
    g_autofree char *e = g_build_filename(proc, pid, "exe", NULL);
    g_autofree char *c = g_build_filename(proc, pid, "cwd", NULL);
    g_autofree char *f = g_build_filename(fd, "3", NULL);
    CHECK(g_mkdir_with_parents(fd, 0700) == 0);
    CHECK(symlink(exe, e) == 0 && symlink(cwd, c) == 0 && symlink(file, f) == 0);
}

static gboolean has(GPtrArray *a, const char *name)
{
    return g_ptr_array_find_with_equal_func(a, name, g_str_equal, NULL);
}

int main(void)
{
    const char *mount = "/run/media/me/STICK";
    CHECK(g_mkdtemp(proc) != NULL);
    program("10", "/usr/bin/nautilus", "/home/me", "/run/media/me/STICK/a/b.txt");
    program("11", "/usr/bin/bash", "/run/media/me/STICK", "/dev/pts/0");
    program("12", "/usr/bin/zsh", "/run/media/me/STICK/a", "/dev/pts/1");      /* a terminal once only */
    program("13", "/usr/bin/vlc (deleted)", "/home/me", "/run/media/me/STICK/film.mkv");
    program("14", "/usr/bin/gedit", "/home/me", "/run/media/me/STICK2/x");     /* another disk */
    program("15", "/run/media/me/STICK/tool", "/home/me", "/dev/null");
    program("self", "/usr/bin/cat", "/run/media/me/STICK", "/dev/null");       /* no process number */
    g_autofree char *own = g_strdup_printf("%d", (int)getpid());
    program(own, "/usr/bin/gaudit-disks", "/run/media/me/STICK", "/dev/null");

    g_autoptr(GPtrArray) all = gaudit_disks_holders(proc, mount, 10);
    CHECK(all->len == 4 && has(all, "nautilus") && has(all, "") && has(all, "vlc") && has(all, "tool"));
    g_autoptr(GPtrArray) two = gaudit_disks_holders(proc, mount, 2);
    CHECK(two->len == 2);
    g_autoptr(GPtrArray) none = gaudit_disks_holders(proc, "/run/media/me/OTHER", 10);
    CHECK(none->len == 0);
    g_autoptr(GPtrArray) gone = gaudit_disks_holders("/tmp/gaudit-no-such-proc", mount, 10);
    CHECK(gone->len == 0);

    g_autofree char *rm = g_strdup_printf("rm -rf '%s'", proc);
    CHECK(system(rm) == 0);
    if (failures > 0)
        fprintf(stderr, "%d failed\n", failures);
    return failures > 0;
}
