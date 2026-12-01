/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in. See scan-run.h.
 *
 * Kept per disk under ~/.local/state/gaudit/disk-scan/:
 *   <uuid>            when it was last scanned in full, how many files, and
 *                     what was found then: "gaudit-disk-scan 1", "scanned N",
 *                     "files N", "found N", then "file <signature>\t<path>"
 *   <uuid>.progress   a scan not finished: "gaudit-disk-scan-progress 1",
 *                     "files N", "after <path>", then the files found so far
 * Paths from the disk's root, since it may be mounted elsewhere next time. */
#define _GNU_SOURCE
#include "config.h"

#include "scan-run.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glib/gi18n.h>
#include <gio/gio.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CLAMSCAN "/usr/bin/clamscan"
#define CLAMDSCAN "/usr/bin/clamdscan"
#define CLAMD_SOCKET "/run/clamav/clamd.ctl"
#define NICE "/usr/bin/nice"
#define IONICE "/usr/bin/ionice"
#define FILES_MAX 2000000
#define COPY_FOLDER "gaudit-extstore"
#define SAVE_EVERY 200

struct _GauditDisksScan {
    char *home, *uuid, *mount, *name;
    int how;              /* 1 by hand, 2 when plugged in */
    GauditDisksScanDone done;
    gpointer data;
    gint stop;            /* atomic */
    gint pid;             /* atomic */
    GauditDisksScanResult result;
    GPtrArray *found;     /* "<signature>\t<path>" */
};

/* --- The list of files ------------------------------------------------------ */

static void walk(int dir, dev_t dev, const char *rel, GPtrArray *out, int depth)
{
    if (depth > 64 || out->len >= FILES_MAX)
        return;
    int fd = dup(dir);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if (d == NULL) {
        if (fd >= 0)
            close(fd);
        return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL && out->len < FILES_MAX) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        /* The program's own folder for copies: encrypted, harmless. */
        if (depth == 0 && strcmp(e->d_name, COPY_FOLDER) == 0)
            continue;
        struct stat st;
        if (fstatat(dir, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || st.st_dev != dev)
            continue;
        char *path = rel[0] ? g_strconcat(rel, "/", e->d_name, NULL) : g_strdup(e->d_name);
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dir, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub >= 0) {
                walk(sub, dev, path, out, depth + 1);
                close(sub);
            }
            g_free(path);
        } else if (S_ISREG(st.st_mode) && strchr(path, '\n') == NULL) {
            g_ptr_array_add(out, path);
        } else {
            g_free(path);
        }
    }
    closedir(d);
}

static gint by_name(gconstpointer a, gconstpointer b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* --- What is kept per disk ------------------------------------------------- */

static char *state_path(const GauditDisksScan *s, const char *suffix)
{
    g_autofree char *name = g_strconcat(s->uuid, suffix, NULL);
    return g_build_filename(s->home, ".local", "state", "gaudit", "disk-scan", name, NULL);
}

static void put_state(const char *path, const char *text)
{
    g_autofree char *dir = g_path_get_dirname(path);
    if (g_mkdir_with_parents(dir, 0700) == 0 && !g_file_test(path, G_FILE_TEST_IS_SYMLINK))
        g_file_set_contents_full(path, text, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0600, NULL);
}

/* An unfinished scan's progress: how many files before, the last done, and
 * what was found. */
static void read_progress(GauditDisksScan *s, guint64 *files, char **after)
{
    g_autofree char *path = state_path(s, ".progress");
    g_autofree char *text = NULL;
    *files = 0;
    *after = NULL;
    if (g_file_test(path, G_FILE_TEST_IS_SYMLINK) || !g_file_get_contents(path, &text, NULL, NULL))
        return;
    char **lines = g_strsplit(text, "\n", -1);
    if (lines[0] != NULL && strcmp(lines[0], "gaudit-disk-scan-progress 1") == 0) {
        for (char **l = lines + 1; *l; l++) {
            if (g_str_has_prefix(*l, "files "))
                *files = g_ascii_strtoull(*l + 6, NULL, 10);
            else if (g_str_has_prefix(*l, "after ") && (*l)[6])
                *after = g_strdup(*l + 6);
            else if (g_str_has_prefix(*l, "file ") && s->found->len < GAUDIT_DISKS_FOUND_MAX)
                g_ptr_array_add(s->found, g_strdup(*l + 5));
        }
    }
    g_strfreev(lines);
}

static void save_progress(GauditDisksScan *s, guint64 files, const char *after)
{
    GString *t = g_string_new("gaudit-disk-scan-progress 1\n");
    g_string_append_printf(t, "name %s\nhow %d\nfiles %" G_GUINT64_FORMAT "\nafter %s\n", s->name, s->how, files,
                           after);
    for (guint i = 0; i < s->found->len; i++)
        g_string_append_printf(t, "file %s\n", (const char *)g_ptr_array_index(s->found, i));
    g_autofree char *path = state_path(s, ".progress");
    put_state(path, t->str);
    g_string_free(t, TRUE);
}

static void save_finished(GauditDisksScan *s, guint64 files)
{
    GString *t = g_string_new("gaudit-disk-scan 1\n");
    g_string_append_printf(t, "scanned %" G_GINT64_FORMAT "\nname %s\nhow %d\nfiles %" G_GUINT64_FORMAT "\nfound %u\n",
                           (gint64)time(NULL), s->name, s->how, files, s->found->len);
    for (guint i = 0; i < s->found->len; i++)
        g_string_append_printf(t, "file %s\n", (const char *)g_ptr_array_index(s->found, i));
    g_autofree char *path = state_path(s, "");
    put_state(path, t->str);
    g_string_free(t, TRUE);
    g_autofree char *prog = state_path(s, ".progress");
    unlink(prog);
}

/* --- The scan ------------------------------------------------------------------ */

static void fail(GauditDisksScan *s, const char *message)
{
    g_free(s->result.message);
    s->result.message = g_strdup(message);
}

static void scan_thread(GTask *task, G_GNUC_UNUSED gpointer source, gpointer data,
                        G_GNUC_UNUSED GCancellable *cancel)
{
    GauditDisksScan *s = data;
    gboolean clamd = g_file_test(CLAMD_SOCKET, G_FILE_TEST_EXISTS) && access(CLAMDSCAN, X_OK) == 0;
    if (!clamd && access(CLAMSCAN, X_OK) != 0) {
        fail(s, _("ClamAV is not installed."));
        g_task_return_boolean(task, TRUE);
        return;
    }
    /* The files, sorted, from after the last one done before. */
    int root = open(s->mount, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat rs;
    if (root < 0 || fstat(root, &rs) != 0) {
        if (root >= 0)
            close(root);
        fail(s, _("The disk could not be read."));
        g_task_return_boolean(task, TRUE);
        return;
    }
    GPtrArray *files = g_ptr_array_new_with_free_func(g_free);
    walk(root, rs.st_dev, "", files, 0);
    close(root);
    g_ptr_array_sort(files, by_name);
    guint64 before = 0;
    g_autofree char *after = NULL;
    read_progress(s, &before, &after);
    guint start = 0;
    while (after != NULL && start < files->len && strcmp(g_ptr_array_index(files, start), after) <= 0)
        start++;
    if (start == 0)
        before = 0, g_ptr_array_set_size(s->found, 0);   /* nothing to go on from */

    g_autofree char *list_path = g_build_filename(g_get_user_runtime_dir(), "gaudit-disks-scan.list", NULL);
    GString *list = g_string_new(NULL);
    for (guint i = start; i < files->len; i++)
        g_string_append_printf(list, "%s/%s\n", s->mount, (const char *)g_ptr_array_index(files, i));
    gboolean wrote = g_file_set_contents_full(list_path, list->str, (gssize)list->len,
                                              G_FILE_SET_CONTENTS_CONSISTENT, 0600, NULL);
    g_string_free(list, TRUE);
    guint total = files->len - start;
    s->result.files = before;
    if (!wrote) {
        g_ptr_array_unref(files);
        fail(s, _("The list of files could not be made."));
        g_task_return_boolean(task, TRUE);
        return;
    }
    if (total == 0) {
        save_finished(s, before);
        s->result.complete = TRUE;
        s->result.found = s->found->len;
        g_ptr_array_unref(files);
        unlink(list_path);
        g_task_return_boolean(task, TRUE);
        return;
    }

    g_autofree char *list_arg = g_strconcat("--file-list=", list_path, NULL);
    char *clamd_argv[] = { (char *)CLAMDSCAN, (char *)"--fdpass", (char *)"--no-summary", list_arg, NULL };
    char *clamscan_argv[] = { (char *)NICE, (char *)"-n", (char *)"19", (char *)IONICE, (char *)"-c", (char *)"3",
                              (char *)CLAMSCAN, (char *)"--no-summary", list_arg, NULL };
    char **argv = clamd ? clamd_argv : clamscan_argv;
    const struct passwd *pw = getpwuid(getuid());
    g_autofree char *env_home = g_strdup_printf("HOME=%s", pw && pw->pw_dir ? pw->pw_dir : "/");
    char *envp[] = { env_home, (char *)"LC_ALL=C", (char *)"PATH=/usr/bin:/bin", NULL };
    int out[2];
    if (pipe2(out, O_CLOEXEC) != 0) {
        g_ptr_array_unref(files);
        fail(s, _("The scan could not be started."));
        g_task_return_boolean(task, TRUE);
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR);
        dup2(null, 0);
        dup2(out[1], 1);
        dup2(null, 2);
        signal(SIGPIPE, SIG_DFL);
        execve(argv[0], argv, envp);
        _exit(127);
    }
    close(out[1]);
    g_atomic_int_set(&s->pid, pid);
    FILE *f = pid > 0 ? fdopen(out[0], "r") : NULL;
    char *line = NULL;
    size_t cap = 0;
    guint seen = 0;
    g_autofree char *last = NULL;
    size_t ml = strlen(s->mount);
    while (f != NULL && getline(&line, &cap, f) > 0) {
        line[strcspn(line, "\n")] = '\0';
        char *sep = g_strrstr(line, ": ");
        if (sep == NULL || strncmp(line, s->mount, ml) != 0 || line[ml] != '/')
            continue;
        *sep = '\0';
        const char *rel = line + ml + 1;
        const char *status = sep + 2;
        size_t sl = strlen(status);
        /* The disk taken out: every file left gives an error at once,
         * none of them looked at. */
        if (sl >= 6 && strcmp(status + sl - 6, " ERROR") == 0 && access(s->mount, R_OK) != 0) {
            g_atomic_int_set(&s->stop, 1);
            break;
        }
        gboolean hit = sl > 6 && strcmp(status + sl - 6, " FOUND") == 0;
        if (hit && s->found->len < GAUDIT_DISKS_FOUND_MAX)
            g_ptr_array_add(s->found, g_strdup_printf("%.*s\t%s", (int)(sl - 6), status, rel));
        seen++;
        g_free(last);
        last = g_strdup(rel);
        /* Something found: nothing more is done with the disk (John,
         * 2026-12-01); the scanner ended, how far it came kept. */
        if (hit) {
            s->result.halted = TRUE;
            g_atomic_int_set(&s->stop, 1);
            break;
        }
        if (seen % SAVE_EVERY == 0)
            save_progress(s, before + seen, last);
        if (g_atomic_int_get(&s->stop))
            break;
    }
    free(line);
    if (pid > 0 && g_atomic_int_get(&s->stop))
        kill(pid, SIGTERM);
    if (f != NULL)
        fclose(f);
    else
        close(out[0]);
    int status = 0;
    while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    unlink(list_path);
    g_ptr_array_unref(files);
    s->result.files = before + seen;
    s->result.found = s->found->len;
    gboolean gone = access(s->mount, R_OK) != 0;
    if (seen >= total && !g_atomic_int_get(&s->stop)) {
        save_finished(s, before + seen);
        s->result.complete = TRUE;
    } else {
        if (last != NULL)
            save_progress(s, before + seen, last);
        if (s->result.halted)
            ;   /* what was found says it */
        else if (g_atomic_int_get(&s->stop) || gone)
            s->result.stopped = TRUE;
        else
            fail(s, WIFEXITED(status) && WEXITSTATUS(status) == 127 ? _("The scanner could not be started.")
                                                                    : _("The scan stopped before it was done."));
    }
    g_task_return_boolean(task, TRUE);
}

static void scan_done(G_GNUC_UNUSED GObject *source, G_GNUC_UNUSED GAsyncResult *res, gpointer data)
{
    GauditDisksScan *s = data;
    if (s->found->len > 0)
        s->result.finding = g_strdup(g_ptr_array_index(s->found, s->found->len - 1));
    s->done(&s->result, s->data);
    g_free(s->result.finding);
    g_free(s->result.message);
    g_ptr_array_unref(s->found);
    g_free(s->home);
    g_free(s->uuid);
    g_free(s->mount);
    g_free(s->name);
    g_free(s);
}

GauditDisksScan *gaudit_disks_scan_start(const char *home, const char *uuid, const char *name, const char *mount,
                                         gboolean by_hand, GauditDisksScanDone done, gpointer data)
{
    GauditDisksScan *s = g_new0(GauditDisksScan, 1);
    s->how = by_hand ? 1 : 2;
    /* Kept on a line of its own: printable, no quote or backslash. */
    s->name = g_strdup(name != NULL ? name : "");
    for (char *c = s->name; *c; c++)
        if ((unsigned char)*c < 0x20 || *c == '"' || *c == '\\')
            *c = '_';
    s->home = g_strdup(home);
    s->uuid = g_strdup(uuid);
    s->mount = g_strdup(mount);
    s->done = done;
    s->data = data;
    s->found = g_ptr_array_new_with_free_func(g_free);
    GTask *task = g_task_new(NULL, NULL, scan_done, s);
    g_task_set_task_data(task, s, NULL);
    g_task_run_in_thread(task, scan_thread);
    g_object_unref(task);
    return s;
}

void gaudit_disks_scan_stop(GauditDisksScan *scan)
{
    g_atomic_int_set(&scan->stop, 1);
    pid_t pid = g_atomic_int_get(&scan->pid);
    if (pid > 0)
        kill(pid, SIGTERM);
}
