/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing the copy to an external disk. See write.h. */
#define _GNU_SOURCE
#include "config.h"

#include "write.h"

#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib/gi18n.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BORG "/usr/bin/borg"
#define ZSTD "/usr/bin/zstd"
#define AGE "/usr/bin/age"
#define SECRET_TOOL "/usr/bin/secret-tool"
#define COPY_DIR "gaudit-extstore"
#define ARCHIVE_MAX 100
#define BUF_BYTES (1 << 20)

typedef struct {
    gaudit_xs_config cfg;
    char *mount;
    GauditXsWriteDone done;
    gpointer data;
    GauditXsWriteResult result;
    char *env[8];
} Job;

static void job_free(Job *job)
{
    g_free(job->mount);
    g_free(job->result.message);
    g_free(job->result.archive);
    for (size_t i = 0; i < G_N_ELEMENTS(job->env); i++)
        g_free(job->env[i]);
    g_free(job);
}

/* The children's environment: what Borg and secret-tool need to reach the
 * keyring, and nothing from ours. */
static void job_env(Job *job)
{
    const struct passwd *pw = getpwuid(getuid());
    unsigned uid = (unsigned)getuid();
    job->env[0] = g_strdup_printf("HOME=%s", pw && pw->pw_dir ? pw->pw_dir : "/");
    job->env[1] = g_strdup("LC_ALL=C.UTF-8");
    job->env[2] = g_strdup("PATH=/usr/bin:/bin");
    job->env[3] = g_strdup_printf("XDG_RUNTIME_DIR=/run/user/%u", uid);
    job->env[4] = g_strdup_printf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%u/bus", uid);
    job->env[5] = g_strdup_printf("BORG_PASSCOMMAND=%s lookup gaudit-borg %s", SECRET_TOOL,
                                  job->cfg.secret);
    job->env[6] = NULL;
}

/* Starts argv with stdin and stdout as given (-1: /dev/null). Returns the
 * pid, or -1. */
static pid_t spawn(Job *job, char *const argv[], int in, int out)
{
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    int null = open("/dev/null", O_RDWR);
    dup2(in >= 0 ? in : null, 0);
    dup2(out >= 0 ? out : null, 1);
    /* stderr is kept: it goes to the journal with the service's. */
    signal(SIGPIPE, SIG_DFL);
    execve(argv[0], argv, job->env);
    _exit(127);
}

static int wait_for(pid_t pid)
{
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Runs argv and keeps its output, at most max bytes. Returns its exit code. */
static int run_capture(Job *job, char *const argv[], char *out, size_t max)
{
    int p[2];
    if (pipe2(p, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = spawn(job, argv, -1, p[1]);
    close(p[1]);
    size_t len = 0;
    ssize_t n;
    while ((n = read(p[0], out + len, max - 1 - len)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0 && (len += (size_t)n) == max - 1)
            break;
    out[len] = '\0';
    close(p[0]);
    return pid < 0 ? -1 : wait_for(pid);
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int archive_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > ARCHIVE_MAX || s[0] == '.')
        return 0;
    for (const char *p = s; *p; p++)
        if (!g_ascii_isalnum(*p) && !strchr("._:+-", *p))
            return 0;
    return 1;
}

static void fail(Job *job, char *message)
{
    job->result.ok = FALSE;
    g_free(job->result.message);
    job->result.message = message;
}

/* A part read back from the disk: its size and SHA-256, so the stick is
 * known to hold what was written. */
static int part_checksum(const char *path, guint64 *size, char **sha)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    char *buf = g_malloc(BUF_BYTES);
    ssize_t n;
    *size = 0;
    while ((n = read(fd, buf, BUF_BYTES)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0) {
            g_checksum_update(sum, (const guchar *)buf, n);
            *size += (guint64)n;
        }
    close(fd);
    g_free(buf);
    *sha = n < 0 ? NULL : g_strdup(g_checksum_get_string(sum));
    g_checksum_free(sum);
    return n < 0 ? -1 : 0;
}

static int fsync_path(const char *path, int flags)
{
    int fd = open(path, flags | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int rc = fsync(fd);
    close(fd);
    return rc;
}

static void write_copy(Job *job)
{
    char out[4096];

    /* Borg 2 reads no 1.x repository: never use one. */
    char *version[] = { BORG, "--version", NULL };
    if (run_capture(job, version, out, sizeof out) != 0 || strncmp(out, "borg 1.", 7) != 0) {
        fail(job, g_strdup(_("Borg 1.x is not installed (the package borgbackup).")));
        return;
    }
    if (access(ZSTD, X_OK) != 0 || access(AGE, X_OK) != 0 || access(SECRET_TOOL, X_OK) != 0) {
        fail(job, g_strdup(_("A program the copy needs is missing (age, zstd or secret-tool).")));
        return;
    }

    /* The newest archive. */
    char *list[] = { BORG, "list", "--last", "1", "--format", "{archive}{TAB}{time}{NL}",
                     job->cfg.repo, NULL };
    if (run_capture(job, list, out, sizeof out) != 0) {
        fail(job, g_strdup(_("The backup repository could not be read: is it there, and is its passphrase in the keyring?")));
        return;
    }
    g_strchomp(out);
    /* "<archive>\t<weekday>, YYYY-MM-DD HH:MM:SS", the time local. */
    char *tab = strchr(out, '\t');
    if (tab) {
        *tab = '\0';
        const char *comma = strchr(tab + 1, ',');
        int y, mo, d, h, mi, se;
        if (comma && sscanf(comma + 1, " %4d-%2d-%2d %2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) == 6) {
            GDateTime *dt = g_date_time_new_local(y, mo, d, h, mi, se);
            if (dt) {
                job->result.made = g_date_time_to_unix(dt);
                g_date_time_unref(dt);
            }
        }
    }
    if (!archive_ok(out)) {
        fail(job, g_strdup(_("The backup repository has no archive to copy.")));
        return;
    }
    job->result.archive = g_strdup(out);

    g_autofree char *top = g_build_filename(job->mount, COPY_DIR, NULL);
    g_autofree char *dir = g_build_filename(top, job->result.archive, NULL);
    g_autofree char *manifest = g_build_filename(dir, "manifest", NULL);
    g_autofree char *manifest_tmp = g_build_filename(dir, "manifest.partial", NULL);
    if (g_file_test(manifest, G_FILE_TEST_IS_REGULAR)) {
        job->result.ok = TRUE;
        job->result.already = TRUE;
        return;
    }
    if ((mkdir(top, 0700) != 0 && errno != EEXIST) || (mkdir(dir, 0700) != 0 && errno != EEXIST)) {
        fail(job, g_strdup_printf(_("A folder could not be made on the disk: %s"), g_strerror(errno)));
        return;
    }

    /* borg export-tar | zstd, read here and fed to age a part at a time. */
    GPtrArray *exp = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(exp, g_strdup(BORG));
    g_ptr_array_add(exp, g_strdup("export-tar"));
    g_ptr_array_add(exp, g_strdup_printf("%s::%s", job->cfg.repo, job->result.archive));
    g_ptr_array_add(exp, g_strdup("-"));
    for (size_t i = 0; i < job->cfg.n_folders; i++)
        g_ptr_array_add(exp, g_strdup(job->cfg.folders[i] + 1));   /* archives keep paths without '/' */
    g_ptr_array_add(exp, NULL);
    char *zstd[] = { ZSTD, "-q", "-3", "-T0", "-c", NULL };

    int a[2], b[2];
    if (pipe2(a, O_CLOEXEC) != 0 || pipe2(b, O_CLOEXEC) != 0) {
        g_ptr_array_unref(exp);
        fail(job, g_strdup(g_strerror(errno)));
        return;
    }
    pid_t borg = spawn(job, (char *const *)exp->pdata, -1, a[1]);
    close(a[1]);
    pid_t zst = spawn(job, zstd, a[0], b[1]);
    close(a[0]);
    close(b[1]);
    g_ptr_array_unref(exp);

    GString *lines = g_string_new(NULL);
    char *buf = g_malloc(BUF_BYTES);
    gboolean broken = borg < 0 || zst < 0;
    guint part = 0;
    int eof = 0;
    while (!broken && !eof) {
        g_autofree char *name = g_strdup_printf("part-%04u.zst.age", part);
        g_autofree char *path = g_build_filename(dir, name, NULL);
        g_autofree char *tmp = g_strconcat(path, ".partial", NULL);
        int c[2];
        if (pipe2(c, O_CLOEXEC) != 0) {
            broken = TRUE;
            break;
        }
        char *age[] = { AGE, "-r", job->cfg.recipient, "-o", tmp, NULL };
        pid_t ag = spawn(job, age, c[0], -1);
        close(c[0]);
        guint64 fed = 0;
        while (fed < GAUDIT_XS_PART_BYTES) {
            size_t want = BUF_BYTES;
            if (GAUDIT_XS_PART_BYTES - fed < want)
                want = (size_t)(GAUDIT_XS_PART_BYTES - fed);
            ssize_t n = read(b[0], buf, want);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                broken = TRUE;
                break;
            }
            if (n == 0) {
                eof = 1;
                break;
            }
            if (write_all(c[1], buf, (size_t)n) != 0) {
                broken = TRUE;
                break;
            }
            fed += (guint64)n;
        }
        close(c[1]);
        int rc = ag < 0 ? -1 : wait_for(ag);
        if (broken || rc != 0) {
            broken = TRUE;
            break;
        }
        if (fed == 0 && part > 0) {   /* the stream ended on a part's boundary */
            unlink(tmp);
            break;
        }
        guint64 size;
        g_autofree char *sha = NULL;
        if (fsync_path(tmp, O_RDONLY) != 0 || part_checksum(tmp, &size, &sha) != 0 ||
            rename(tmp, path) != 0) {
            broken = TRUE;
            break;
        }
        g_string_append_printf(lines, "part %s %" G_GUINT64_FORMAT " %" G_GUINT64_FORMAT " %s\n",
                               name, fed, size, sha);
        job->result.bytes += size;
        part++;
    }
    int write_errno = errno;
    g_free(buf);
    close(b[0]);
    int zrc = zst < 0 ? -1 : wait_for(zst);
    int brc = borg < 0 ? -1 : wait_for(borg);
    job->result.parts = part;

    if (broken || zrc != 0 || (brc != 0 && brc != 1)) {
        if (brc != 0 && brc != 1)
            fail(job, g_strdup_printf(_("Borg could not export the archive (exit code %d)."), brc));
        else
            fail(job, g_strdup_printf(_("The copy could not be written to the disk: %s"),
                                      g_strerror(write_errno ? write_errno : EIO)));
        g_string_free(lines, TRUE);
        return;
    }

    /* The manifest last: a copy without one is unfinished. */
    char when[32];
    time_t now = time(NULL);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));
    g_autofree char *text = g_strdup_printf(
        "gaudit-extstore-copy 1\narchive %s\nmade %" G_GINT64_FORMAT "\nwritten %s\nrecipient %s\n"
        "format tar.zst\n%send %u\n",
        job->result.archive, job->result.made, when, job->cfg.recipient, lines->str, part);
    g_string_free(lines, TRUE);
    int fd = open(manifest_tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || write_all(fd, text, strlen(text)) != 0 || fsync(fd) != 0) {
        if (fd >= 0)
            close(fd);
        fail(job, g_strdup_printf(_("The copy could not be written to the disk: %s"), g_strerror(errno)));
        return;
    }
    close(fd);
    if (rename(manifest_tmp, manifest) != 0 || fsync_path(dir, O_RDONLY | O_DIRECTORY) != 0) {
        fail(job, g_strdup_printf(_("The copy could not be written to the disk: %s"), g_strerror(errno)));
        return;
    }
    job->result.ok = TRUE;
}

static void thread_func(GTask *task, G_GNUC_UNUSED gpointer source, gpointer data,
                        G_GNUC_UNUSED GCancellable *cancel)
{
    write_copy(data);
    g_task_return_boolean(task, TRUE);
}

static void thread_done(G_GNUC_UNUSED GObject *source, G_GNUC_UNUSED GAsyncResult *res, gpointer data)
{
    Job *job = data;
    job->done(&job->result, job->data);
    job_free(job);
}

void gaudit_xs_write_start(const gaudit_xs_config *cfg, const char *mount,
                           GauditXsWriteDone done, gpointer data)
{
    /* A child that ends early must not take this process with it. */
    signal(SIGPIPE, SIG_IGN);
    Job *job = g_new0(Job, 1);
    job->cfg = *cfg;
    job->mount = g_strdup(mount);
    job->done = done;
    job->data = data;
    job_env(job);
    GTask *task = g_task_new(NULL, NULL, thread_done, job);
    g_task_set_task_data(task, job, NULL);
    g_task_run_in_thread(task, thread_func);
    g_object_unref(task);
}
