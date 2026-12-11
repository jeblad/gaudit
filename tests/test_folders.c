/* SPDX-License-Identifier: GPL-3.0-only */
/* The folders to search: what is taken, changed and removed, with the file
 * manager's places from a home folder of the test's own and the settings in
 * memory. */
#include "gaudit-plugins.h"
#include "gaudit-task.h"

#include <glib/gstdio.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>

static int failures;
static char home[] = "/tmp/gaudit-folders-XXXXXX";

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* Only one task is used; the table in gaudit-task.c names them all. */
const GauditTaskInfo gaudit_plugin_private_files = { .id = "core.private-files", .param_folders = TRUE };
#define OTHER(name) const GauditTaskInfo gaudit_plugin_##name = { .id = "core." #name }
OTHER(firewall);
OTHER(updates);
OTHER(flatpak);
OTHER(snap);
OTHER(appimage);
OTHER(file_sharing);
OTHER(antivirus);
OTHER(backup);
OTHER(shared_folder);
OTHER(remote_access);
OTHER(cloud);

/* The test's own home folder and no mounted disks, not the real ones. */
struct passwd *getpwuid(uid_t uid)
{
    static struct passwd pw;
    pw.pw_uid = uid;
    pw.pw_name = (char *)"gaudit/test";   /* so there is no /mnt/<user> */
    pw.pw_dir = g_build_filename(home, "me", NULL);
    return &pw;
}

GList *g_volume_monitor_get_mounts(GVolumeMonitor *monitor)
{
    (void)monitor;
    return NULL;
}

static const GauditTaskInfo *const task = &gaudit_plugin_private_files;

/* The list as one string, places marked with "*". */
static gboolean is(const char *want)
{
    g_auto(GStrv) places = NULL;
    g_auto(GStrv) now = gaudit_task_folders_split(task, &places);
    g_autoptr(GString) s = g_string_new(NULL);
    for (guint i = 0; now[i] != NULL; i++)
        g_string_append_printf(s, "%s%s%s", i > 0 ? " " : "",
                               g_str_has_prefix(now[i], home) ? now[i] + strlen(home) : now[i],
                               g_strv_contains((const char *const *)places, now[i]) ? "*" : "");
    if (strcmp(s->str, want) != 0)
        fprintf(stderr, "the list is \"%s\"\n", s->str);
    return strcmp(s->str, want) == 0;
}

static GauditFolderResult add(const char *folder, const char *want)
{
    g_autofree char *kept = NULL;
    GauditFolderResult r = gaudit_task_add_folder(task, folder, &kept);
    CHECK(want == NULL || g_strcmp0(kept, want) == 0);
    return r;
}

static GauditFolderResult change(const char *old, const char *folder)
{
    g_autofree char *kept = NULL;
    return gaudit_task_change_folder(task, old, folder, &kept);
}

int main(void)
{
    g_setenv("GSETTINGS_BACKEND", "memory", TRUE);
    CHECK(g_mkdtemp(home) != NULL);
    g_autofree char *config = g_build_filename(home, "me", ".config", "gtk-3.0", NULL);
    g_autofree char *place = g_build_filename(home, "place", NULL);
    g_autofree char *conf_home = g_build_filename(home, "me", ".config", NULL);
    g_autofree char *data_home = g_build_filename(home, "me", ".local", NULL);
    g_autofree char *marks = g_build_filename(config, "bookmarks", NULL);
    g_setenv("XDG_CONFIG_HOME", conf_home, TRUE);
    g_setenv("XDG_DATA_HOME", data_home, TRUE);
    CHECK(g_mkdir_with_parents(config, 0700) == 0 && g_mkdir(place, 0700) == 0);
    g_autofree char *text = g_strdup_printf("file://%s A place\n", place);
    CHECK(g_file_set_contents(marks, text, -1, NULL));
    CHECK(is("/place*"));

    /* What is not taken changes nothing. */
    CHECK(add("", NULL) == GAUDIT_FOLDER_NOT_PLAIN);
    CHECK(add("srv/old", NULL) == GAUDIT_FOLDER_NOT_PLAIN);
    CHECK(add("/srv/../etc", NULL) == GAUDIT_FOLDER_NOT_PLAIN);
    CHECK(add("/srv/a\tb", NULL) == GAUDIT_FOLDER_NOT_PLAIN);
    CHECK(add("~", NULL) == GAUDIT_FOLDER_UNDER_HOME);
    CHECK(add("~/Documents", NULL) == GAUDIT_FOLDER_UNDER_HOME);
    CHECK(add(place, place) == GAUDIT_FOLDER_LISTED);
    CHECK(is("/place*"));

    /* Kept in one form; it need not exist. */
    CHECK(add(" //srv//old/./a/ ", "/srv/old/a") == GAUDIT_FOLDER_OK);
    CHECK(add("/srv/old/a/", "/srv/old/a") == GAUDIT_FOLDER_LISTED);
    CHECK(add("/srv/b", "/srv/b") == GAUDIT_FOLDER_OK);
    CHECK(is("/srv/old/a /srv/b /place*"));

    /* Changed where it stands; refused, it is as it was. */
    CHECK(change("/srv/old/a", "/srv/c") == GAUDIT_FOLDER_OK);
    CHECK(is("/srv/c /srv/b /place*"));
    CHECK(change("/srv/c", "/srv/c/") == GAUDIT_FOLDER_OK);
    CHECK(change("/srv/c", "/srv/b") == GAUDIT_FOLDER_LISTED);
    CHECK(change("/srv/c", "~/x") == GAUDIT_FOLDER_UNDER_HOME);
    CHECK(change("/srv/c", "c") == GAUDIT_FOLDER_NOT_PLAIN);
    CHECK(is("/srv/c /srv/b /place*"));

    /* A place changed is taken off, and the new path is the user's own. */
    CHECK(change(place, "/srv/d") == GAUDIT_FOLDER_OK);
    CHECK(is("/srv/c /srv/b /srv/d"));
    /* A folder changed to a place taken off. */
    CHECK(change("/srv/d", place) == GAUDIT_FOLDER_OK);
    CHECK(is("/srv/c /srv/b /place"));
    /* Removed once, it is gone: not back as the file manager's. */
    gaudit_task_remove_folder(task, place);
    CHECK(is("/srv/c /srv/b"));
    /* Added again, it is a place again. */
    CHECK(add(place, NULL) == GAUDIT_FOLDER_OK);
    CHECK(is("/srv/c /srv/b /place*"));

    /* A place taken off that the file manager then forgets can be added. */
    gaudit_task_remove_folder(task, place);
    CHECK(g_unlink(marks) == 0);
    CHECK(add(place, NULL) == GAUDIT_FOLDER_OK);
    CHECK(is("/srv/c /srv/b /place"));

    /* The list has an end. */
    for (int i = 3; i < GAUDIT_TASK_MAX_FOLDERS; i++) {
        g_autofree char *f = g_strdup_printf("/srv/n%d", i);
        CHECK(add(f, f) == GAUDIT_FOLDER_OK);
    }
    CHECK(add("/srv/one-more", NULL) == GAUDIT_FOLDER_FULL);
    CHECK(change("/srv/n3", "/srv/one-more") == GAUDIT_FOLDER_OK);

    g_autofree char *gtk_dir = g_steal_pointer(&config);
    g_rmdir(gtk_dir);
    g_rmdir(conf_home);
    g_autofree char *me = g_build_filename(home, "me", NULL);
    g_rmdir(me);
    g_rmdir(place);
    g_rmdir(home);
    if (failures > 0)
        fprintf(stderr, "%d failed\n", failures);
    return failures > 0;
}
