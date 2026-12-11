/* SPDX-License-Identifier: GPL-3.0-only */
#include "holders.h"

#include <string.h>
#include <unistd.h>

static gboolean on_disk(const char *link, const char *mount)
{
    g_autofree char *to = g_file_read_link(link, NULL);
    size_t n = strlen(mount);
    return to != NULL && strncmp(to, mount, n) == 0 && (to[n] == '\0' || to[n] == '/');
}

static gboolean uses(const char *dir, const char *mount)
{
    static const char *const links[] = { "cwd", "root", "exe" };
    for (gsize i = 0; i < G_N_ELEMENTS(links); i++) {
        g_autofree char *l = g_build_filename(dir, links[i], NULL);
        if (on_disk(l, mount))
            return TRUE;
    }
    g_autofree char *fds = g_build_filename(dir, "fd", NULL);
    g_autoptr(GDir) d = g_dir_open(fds, 0, NULL);
    const char *fd;
    while (d != NULL && (fd = g_dir_read_name(d)) != NULL) {
        g_autofree char *l = g_build_filename(fds, fd, NULL);
        if (on_disk(l, mount))
            return TRUE;
    }
    return FALSE;
}

static char *program(const char *dir)
{
    g_autofree char *l = g_build_filename(dir, "exe", NULL);
    g_autofree char *exe = g_file_read_link(l, NULL);
    if (exe == NULL)
        return NULL;
    /* Replaced by an update while it runs. */
    if (g_str_has_suffix(exe, " (deleted)"))
        exe[strlen(exe) - strlen(" (deleted)")] = '\0';
    char *name = g_path_get_basename(exe);
    static const char *const shells[] = { "bash", "dash", "sh", "zsh", "fish", NULL };
    if (g_strv_contains(shells, name))
        name[0] = '\0';
    return name;
}

GPtrArray *gaudit_disks_holders(const char *proc, const char *mount, guint max)
{
    GPtrArray *out = g_ptr_array_new_with_free_func(g_free);
    g_autoptr(GDir) d = g_dir_open(proc, 0, NULL);
    g_autofree char *self = g_strdup_printf("%d", (int)getpid());
    const char *pid;
    while (d != NULL && out->len < max && (pid = g_dir_read_name(d)) != NULL) {
        if (!g_ascii_isdigit(pid[0]) || strcmp(pid, self) == 0)
            continue;
        g_autofree char *dir = g_build_filename(proc, pid, NULL);
        if (!uses(dir, mount))
            continue;
        char *name = program(dir);
        if (name == NULL || g_ptr_array_find_with_equal_func(out, name, g_str_equal, NULL))
            g_free(name);
        else
            g_ptr_array_add(out, name);
    }
    return out;
}
