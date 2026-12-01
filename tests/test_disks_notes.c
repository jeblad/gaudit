/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-disks' scan notes: the name replaced when a disk is mounted with
 * a new one (src/disks/scan.c). */
#define _GNU_SOURCE
#include "scan.h"

#include <glib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);  \
            failures++;                                                                \
        }                                                                              \
    } while (0)

static char *note(const char *home, const char *file)
{
    g_autofree char *path = g_build_filename(home, ".local", "state", "gaudit", "disk-scan", file, NULL);
    char *text = NULL;
    g_file_get_contents(path, &text, NULL, NULL);
    return text;
}

static void put(const char *home, const char *file, const char *text)
{
    g_autofree char *dir = g_build_filename(home, ".local", "state", "gaudit", "disk-scan", NULL);
    g_mkdir_with_parents(dir, 0700);
    g_autofree char *path = g_build_filename(dir, file, NULL);
    g_file_set_contents(path, text, -1, NULL);
}

int main(void)
{
    g_autoptr(GError) err = NULL;
    g_autofree char *home = g_dir_make_tmp("gaudit-notes-XXXXXX", &err);
    CHECK(home != NULL);
    if (home == NULL)
        return 1;

    put(home, "AAAA-0001", "gaudit-disk-scan 1\nscanned 1000\nname OLD\nfiles 4\nfound 0\n");
    put(home, "AAAA-0001.progress", "gaudit-disk-scan-progress 1\nname OLD\nfiles 2\nafter x\n");
    CHECK(gaudit_disks_note_rename(home, "AAAA-0001", "NEW NAME") == 2);
    g_autofree char *done = note(home, "AAAA-0001");
    g_autofree char *prog = note(home, "AAAA-0001.progress");
    CHECK(done != NULL && strcmp(done, "gaudit-disk-scan 1\nscanned 1000\nname NEW NAME\nfiles 4\nfound 0\n") == 0);
    CHECK(prog != NULL && strcmp(prog, "gaudit-disk-scan-progress 1\nname NEW NAME\nfiles 2\nafter x\n") == 0);
    /* The same name again, none, one the notes cannot carry, no notes. */
    CHECK(gaudit_disks_note_rename(home, "AAAA-0001", "NEW NAME") == 0);
    CHECK(gaudit_disks_note_rename(home, "AAAA-0001", "") == 0);
    CHECK(gaudit_disks_note_rename(home, "AAAA-0001", "A\nB") == 0);
    CHECK(gaudit_disks_note_rename(home, "BBBB-0002", "X") == 0);
    CHECK(gaudit_disks_note_rename(home, "../x", "X") == 0);
    /* A note without a name is left as it is. */
    put(home, "CCCC-0003", "gaudit-disk-scan 1\nscanned 5\n");
    CHECK(gaudit_disks_note_rename(home, "CCCC-0003", "X") == 0);
    g_autofree char *plain = note(home, "CCCC-0003");
    CHECK(plain != NULL && strcmp(plain, "gaudit-disk-scan 1\nscanned 5\n") == 0);
    /* Never through a link. */
    g_autofree char *dir = g_build_filename(home, ".local", "state", "gaudit", "disk-scan", NULL);
    g_autofree char *target = g_build_filename(home, "elsewhere", NULL);
    g_file_set_contents(target, "name OLD\n", -1, NULL);
    g_autofree char *link = g_build_filename(dir, "DDDD-0004", NULL);
    CHECK(symlink(target, link) == 0);
    CHECK(gaudit_disks_note_rename(home, "DDDD-0004", "NEW") == 0);
    g_autofree char *kept = NULL;
    CHECK(g_file_get_contents(target, &kept, NULL, NULL) && strcmp(kept, "name OLD\n") == 0);

    g_autofree char *cmd = g_strdup_printf("rm -rf '%s'", home);
    CHECK(system(cmd) == 0);
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
