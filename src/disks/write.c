/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing the copy to an external disk. See write.h. */
#define _GNU_SOURCE
#include "config.h"

#include "write.h"

#include "part.h"

#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib/gi18n.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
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

typedef struct GauditXsWriting {
    gaudit_xs_config cfg;
    char *mount;
    /* How far it has come, read by the main loop while this is written. */
    _Atomic guint64 resumed_from, finished, handed_over, expected;
    GauditXsWriteMode mode;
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
    g_free(job->result.missing);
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
    /* A warning of its own code for each kind (1.4; before it, 1 for all). */
    job->env[6] = g_strdup("BORG_EXIT_CODES=modern");
    job->env[7] = NULL;
}

/* Starts argv with stdin and stdout as given (-1: /dev/null), and stderr
 * (-1: this program's own, the journal with the service's). Returns the
 * pid, or -1. */
static pid_t spawn_err(Job *job, char *const argv[], int in, int out, int err)
{
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    int null = open("/dev/null", O_RDWR);
    dup2(in >= 0 ? in : null, 0);
    dup2(out >= 0 ? out : null, 1);
    if (err >= 0)
        dup2(err, 2);
    signal(SIGPIPE, SIG_DFL);
    execve(argv[0], argv, job->env);
    _exit(127);
}

static pid_t spawn(Job *job, char *const argv[], int in, int out)
{
    return spawn_err(job, argv, in, out, -1);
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

/* --- What is noted on the disk ------------------------------------------- */

/* One part: its name, its size and SHA-256 before encryption (to check it
 * when skipped on resuming) and after (to check the disk). */
typedef struct {
    char name[32];
    guint64 plain;
    char plain_sha[65];
    guint64 enc;
    char enc_sha[65];
} Part;

static int sha_ok(const char *s)
{
    if (strlen(s) != 64)
        return 0;
    for (; *s; s++)
        if (!g_ascii_isxdigit(*s) || g_ascii_isupper(*s))
            return 0;
    return 1;
}

static void part_name(guint i, char *buf, size_t size)
{
    snprintf(buf, size, "part-%04u.zst.age", i);
}

/* Reads a progress or manifest file: its archive, when it was made, and
 * its parts, which must be named in order. Returns 0 when it is one of
 * ours and well formed. */
static int read_notes(int dirfd, const char *file, const char *header, char **archive,
                      gint64 *made, GArray *parts, char selection[65])
{
    int fd = openat(dirfd, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    char buf[64 * 1024];
    size_t len = 0;
    ssize_t n;
    while ((n = read(fd, buf + len, sizeof buf - 1 - len)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0 && (len += (size_t)n) == sizeof buf - 1)
            break;
    close(fd);
    buf[len] = '\0';
    char **lines = g_strsplit(buf, "\n", -1);
    int rc = -1;
    *made = 0;
    if (lines[0] && strcmp(lines[0], header) == 0) {
        rc = 0;
        for (char **l = lines + 1; *l && **l; l++) {
            if (g_str_has_prefix(*l, "archive ")) {
                if (!archive_ok(*l + 8)) {
                    rc = -1;
                    break;
                }
                g_free(*archive);
                *archive = g_strdup(*l + 8);
            } else if (g_str_has_prefix(*l, "made ")) {
                *made = g_ascii_strtoll(*l + 5, NULL, 10);
            } else if (g_str_has_prefix(*l, "selection ")) {
                if (!sha_ok(*l + 10)) {
                    rc = -1;
                    break;
                }
                g_strlcpy(selection, *l + 10, 65);
            } else if (g_str_has_prefix(*l, "part ")) {
                Part p = { 0 };
                char expect[32];
                part_name(parts->len, expect, sizeof expect);
                if (sscanf(*l, "part %31s %" G_GUINT64_FORMAT " %64s %" G_GUINT64_FORMAT " %64s", p.name,
                           &p.plain, p.plain_sha, &p.enc, p.enc_sha) != 5 ||
                    strcmp(p.name, expect) != 0 || !sha_ok(p.plain_sha) || !sha_ok(p.enc_sha) ||
                    p.plain == 0 || p.plain > GAUDIT_XS_PART_BYTES) {
                    rc = -1;
                    break;
                }
                g_array_append_val(parts, p);
            }
        }
    }
    g_strfreev(lines);
    if (rc == 0 && (!*archive || !selection[0]))
        rc = -1;
    return rc;
}

static void parts_text(GString *out, GArray *parts)
{
    for (guint i = 0; i < parts->len; i++) {
        const Part *p = &g_array_index(parts, Part, i);
        g_string_append_printf(out, "part %s %" G_GUINT64_FORMAT " %s %" G_GUINT64_FORMAT " %s\n",
                               p->name, p->plain, p->plain_sha, p->enc, p->enc_sha);
    }
}

/* Writes a file in the copy's folder as .partial, then renames it: never
 * half written. */
static int write_note(int dirfd, const char *file, const char *text)
{
    g_autofree char *tmp = g_strconcat(file, ".partial", NULL);
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    int rc = write_all(fd, text, strlen(text)) == 0 && fsync(fd) == 0 ? 0 : -1;
    close(fd);
    if (rc == 0)
        rc = renameat(dirfd, tmp, dirfd, file);
    if (rc == 0)
        rc = fsync(dirfd);
    return rc;
}

/* --- The copies on the disk ----------------------------------------------- */

typedef struct {
    char *name;
    gint64 made;
    guint64 bytes;
    gboolean complete;
} Copy;

static void copy_clear(gpointer p)
{
    g_free(((Copy *)p)->name);
}

static gint copy_older(gconstpointer a, gconstpointer b)
{
    const Copy *x = a, *y = b;
    return x->made < y->made ? -1 : x->made > y->made;
}

/* The copies in gaudit-extstore/, each a folder of ours: finished when it
 * has a manifest. Oldest first. */
static GArray *list_copies(int topfd)
{
    GArray *copies = g_array_new(FALSE, TRUE, sizeof(Copy));
    g_array_set_clear_func(copies, copy_clear);
    int fd = dup(topfd);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if (!d) {
        if (fd >= 0)
            close(fd);
        return copies;
    }
    rewinddir(d);
    struct dirent *e;
    while ((e = readdir(d))) {
        struct stat st;
        if (!archive_ok(e->d_name) || fstatat(topfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISDIR(st.st_mode))
            continue;
        int cfd = openat(topfd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (cfd < 0)
            continue;
        Copy c = { g_strdup(e->d_name), 0, 0, FALSE };
        g_autofree char *archive = NULL;
        g_autoptr(GArray) parts = g_array_new(FALSE, TRUE, sizeof(Part));
        char sel[65] = "";
        if (read_notes(cfd, "manifest", "gaudit-extstore-copy 1", &archive, &c.made, parts, sel) == 0) {
            c.complete = TRUE;
        } else {
            g_array_set_size(parts, 0);
            g_clear_pointer(&archive, g_free);
            sel[0] = '\0';
            read_notes(cfd, "progress", "gaudit-extstore-progress 1", &archive, &c.made, parts, sel);
        }
        for (guint i = 0; i < parts->len; i++)
            c.bytes += g_array_index(parts, Part, i).enc;
        close(cfd);
        g_array_append_val(copies, c);
    }
    closedir(d);
    g_array_sort(copies, copy_older);
    return copies;
}

/* Removes a copy: only the files the program writes, never through a
 * link, then the folder if nothing else is left in it. */
static int remove_copy(int topfd, const char *name)
{
    int cfd = openat(topfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0)
        return -1;
    DIR *d = fdopendir(cfd);
    if (!d) {
        close(cfd);
        return -1;
    }
    struct dirent *e;
    while ((e = readdir(d))) {
        const char *n = e->d_name;
        gboolean ours = strcmp(n, "manifest") == 0 || strcmp(n, "manifest.partial") == 0 ||
                        strcmp(n, "progress") == 0 || strcmp(n, "progress.partial") == 0 ||
                        (g_str_has_prefix(n, "part-") &&
                         (g_str_has_suffix(n, ".zst.age") || g_str_has_suffix(n, ".zst.age.partial")));
        if (ours)
            unlinkat(dirfd(d), n, 0);
    }
    closedir(d);
    return unlinkat(topfd, name, AT_REMOVEDIR);
}

/* The kernel sets a FAT filesystem read-only when it finds it damaged,
 * most often after the disk was taken out while it was written. */
static gboolean disk_readonly(const char *mount)
{
    struct statvfs v;
    return statvfs(mount, &v) == 0 && (v.f_flag & ST_RDONLY);
}

static char *readonly_message(void)
{
    return g_strdup(_("The disk is set to read only, often because it was taken out while it was written. "
                      "Repair it in Disks (Repair Filesystem), then put it in again."));
}

static guint64 free_bytes(const char *mount)
{
    struct statvfs v;
    return statvfs(mount, &v) == 0 ? (guint64)v.f_bavail * v.f_frsize : 0;
}

/* Makes room for a new copy of the archive `keep`: unfinished copies go;
 * then the oldest finished ones, by the setup's keep, or while there is
 * not room for one as large as the newest, plus a tenth; never the last
 * finished one. 0, or -1 with the reason set. */
static int make_room(Job *job, int topfd, const char *keep)
{
    g_autoptr(GArray) copies = list_copies(topfd);
    for (guint i = 0; i < copies->len;) {
        Copy *c = &g_array_index(copies, Copy, i);
        if (!c->complete || strcmp(c->name, keep) == 0) {
            if (!c->complete)
                remove_copy(topfd, c->name);
            g_array_remove_index(copies, i);
        } else {
            i++;
        }
    }
    if (job->cfg.keep > 0) {
        while (copies->len >= job->cfg.keep && copies->len > 0) {
            if (remove_copy(topfd, g_array_index(copies, Copy, 0).name) == 0)
                job->result.removed++;
            g_array_remove_index(copies, 0);
        }
        return 0;
    }
    if (copies->len == 0)
        return 0;
    guint64 need = g_array_index(copies, Copy, copies->len - 1).bytes;
    need += need / 10;
    while (copies->len > 1 && free_bytes(job->mount) < need) {
        if (remove_copy(topfd, g_array_index(copies, Copy, 0).name) == 0)
            job->result.removed++;
        g_array_remove_index(copies, 0);
    }
    if (free_bytes(job->mount) < need) {
        g_autofree char *size = g_format_size(need);
        fail(job, g_strdup_printf(_("There is not room for a new copy (about %s) beside the one already on the disk. "
                                    "Choose fewer folders, or a larger disk."), size));
        return -1;
    }
    return 0;
}

void gaudit_xs_write_progress(const GauditXsWriting *w, guint64 to_disk, guint64 *written, guint64 *total)
{
    guint64 low = w->finished, high = w->handed_over, at = w->resumed_from + to_disk;
    *written = at < low ? low : at > high ? MAX(high, low) : at;
    *total = w->expected > *written ? w->expected : 0;
}

/* The size of the newest finished copy other than the one written. */
static guint64 newest_size(int topfd, const char *writing)
{
    g_autoptr(GArray) copies = list_copies(topfd);
    guint64 bytes = 0;
    for (guint i = 0; i < copies->len; i++) {
        const Copy *c = &g_array_index(copies, Copy, i);
        if (c->complete && strcmp(c->name, writing) != 0)
            bytes = c->bytes;
    }
    return bytes;
}

/* Room for one more part, checked before each: the disk may hold other
 * files, and a copy may grow beyond what was foreseen. While there is
 * not room, the oldest finished copy other than the one written goes;
 * never the last of them. When none is left to remove, the part is tried
 * all the same: the last part is often smaller. */
#define PART_ROOM (GAUDIT_XS_PART_BYTES + ((guint64)64 << 20))

static int room_for_part(Job *job, const char *top, const char *writing)
{
    while (free_bytes(job->mount) < PART_ROOM) {
        int topfd = open(top, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (topfd < 0)
            return -1;
        g_autoptr(GArray) copies = list_copies(topfd);
        guint n = 0, oldest = 0;
        for (guint i = 0; i < copies->len; i++) {
            const Copy *c = &g_array_index(copies, Copy, i);
            if (c->complete && strcmp(c->name, writing) != 0 && n++ == 0)
                oldest = i;
        }
        if (n <= 1) {
            close(topfd);
            return 0;
        }
        int rc = remove_copy(topfd, g_array_index(copies, Copy, oldest).name);
        close(topfd);
        if (rc != 0)
            return 0;
        job->result.removed++;
    }
    return 0;
}

int gaudit_xs_unfinished(const char *mount, char **archive, gint64 *made)
{
    g_autofree char *top = g_build_filename(mount, COPY_DIR, NULL);
    int topfd = open(top, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (topfd < 0)
        return 0;
    g_autoptr(GArray) copies = list_copies(topfd);
    close(topfd);
    for (guint i = copies->len; i-- > 0;) {
        const Copy *c = &g_array_index(copies, Copy, i);
        if (!c->complete && c->bytes > 0) {
            *archive = g_strdup(c->name);
            *made = c->made;
            return 1;
        }
    }
    return 0;
}

/* --- The README at the disk's root --------------------------------------- */

#define README "README.md"
#define README_MARK "<!-- written by gAudit: copies to external disks -->"

/* What the copies are and how to unpack one, readable without the
 * program: the last line of defense. In the user's language; the
 * commands as they are. */
static char *readme_text(void)
{
    GString *t = g_string_new(README_MARK "\n\n");
    g_string_append_printf(t, "# %s\n\n", _("Copies of your backup"));
    g_string_append_printf(t, "%s\n\n",
        _("This disk holds encrypted copies of your backup, written by gAudit. Each copy is a folder "
          "in gaudit-extstore/, named after the Borg archive it was made from. It holds the copy in "
          "parts (part-0000.zst.age, part-0001.zst.age, …) and a manifest. A folder without a manifest "
          "is a copy that was not finished."));
    g_string_append_printf(t, "## %s\n\n", _("What you need"));
    g_string_append_printf(t, "- %s\n", _("The age private key: the line that starts with AGE-SECRET-KEY-1. "
                                           "Without it you cannot read the copies. The key must be kept in a "
                                           "safe place. Write it down, or store it so you can reach it when it "
                                           "is needed."));
    g_string_append_printf(t, "- %s\n", _("The programs age, zstd and tar. On Debian and Ubuntu: "
                                           "sudo apt install age zstd"));
    g_string_append_printf(t, "- %s\n\n", _("You do not need the passphrase of the backup program (Borg): "
                                             "the copies on this disk are opened with the age key alone."));
    g_string_append_printf(t, "## %s\n\n", _("Unpack a copy"));
    g_string_append_printf(t, "%s\n\n", _("Put the private key in a file (key.txt below), go into the "
                                           "copy's folder, and run this. Each part is encrypted on its own, "
                                           "so each is decrypted in turn and the results joined:"));
    g_string_append(t, "```\nmkdir -p ~/restored\n"
                       "for p in part-*.zst.age; do age -d -i key.txt \"$p\" || exit 1; done | zstd -d | tar -x -C ~/restored\n"
                       "```\n\n");
    g_string_append_printf(t, "%s\n\n", _("To see what a copy holds without unpacking it, end the line with "
                                           "tar -t instead. Delete key.txt afterwards."));
    g_string_append_printf(t, "## %s\n\n", _("Check a copy"));
    g_string_append_printf(t, "%s\n\n", _("The manifest names each part with its size and checksum before and "
                                           "after encryption. This checks the parts on the disk, without the key:"));
    g_string_append(t, "```\nawk '/^part /{print $6\"  \"$2}' manifest | sha256sum -c\n```\n\n");
    g_string_append_printf(t, "%s\n\n", _("The line “made” in the manifest is when the backup was made, in "
                                           "seconds since 1970; date -d @<number> shows it as a date."));
    return g_string_free(t, FALSE);
}

/* Writes the README at the disk's root, as .partial then renamed: only
 * where there is none, or ours, never over the user's own. */
static void write_readme(const char *mount)
{
    int root = open(mount, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0)
        return;
    int fd = openat(root, README, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        char head[sizeof README_MARK] = "";
        ssize_t n = read(fd, head, sizeof head - 1);
        close(fd);
        if (n != (ssize_t)(sizeof head - 1) || memcmp(head, README_MARK, sizeof head - 1) != 0) {
            close(root);
            return;   /* the user's own */
        }
    } else if (errno != ENOENT) {
        close(root);
        return;
    }
    g_autofree char *text = readme_text();
    if (write_note(root, README, text) != 0)
        fprintf(stderr, "gaudit-disks: the README could not be written: %s\n", g_strerror(errno));
    close(root);
}

/* --- Writing ---------------------------------------------------------------- */

/* The newest archive and when it was made. */
static int newest_archive(Job *job, char **archive, gint64 *made)
{
    char out[4096];
    char *list[] = { BORG, "list", "--last", "1", "--format", "{archive}{TAB}{time}{NL}",
                     job->cfg.repo, NULL };
    if (run_capture(job, list, out, sizeof out) != 0) {
        fail(job, g_strdup(_("The backup repository could not be read: is it there, and is its passphrase in the keyring?")));
        return -1;
    }
    g_strchomp(out);
    /* "<archive>\t<weekday>, YYYY-MM-DD HH:MM:SS", the time local. */
    *made = 0;
    char *tab = strchr(out, '\t');
    if (tab) {
        *tab = '\0';
        const char *comma = strchr(tab + 1, ',');
        int y, mo, d, h, mi, se;
        if (comma && sscanf(comma + 1, " %4d-%2d-%2d %2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) == 6) {
            GDateTime *dt = g_date_time_new_local(y, mo, d, h, mi, se);
            if (dt) {
                *made = g_date_time_to_unix(dt);
                g_date_time_unref(dt);
            }
        }
    }
    if (!archive_ok(out)) {
        fail(job, g_strdup(_("The backup repository has no archive to copy.")));
        return -1;
    }
    *archive = g_strdup(out);
    return 0;
}

/* What the setup chose to copy, as a fingerprint: a copy is the same only
 * when its archive and its folders are. */
static void selection_of(const gaudit_xs_config *cfg, char out[65])
{
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (cfg->n_includes == 0)
        g_checksum_update(sum, (const guchar *)"all\n", 4);
    for (size_t i = 0; i < cfg->n_includes; i++) {
        g_checksum_update(sum, (const guchar *)"include ", 8);
        g_checksum_update(sum, (const guchar *)cfg->includes[i], (gssize)strlen(cfg->includes[i]));
        g_checksum_update(sum, (const guchar *)"\n", 1);
    }
    for (size_t i = 0; i < cfg->n_excludes; i++) {
        g_checksum_update(sum, (const guchar *)"exclude ", 8);
        g_checksum_update(sum, (const guchar *)cfg->excludes[i], (gssize)strlen(cfg->excludes[i]));
        g_checksum_update(sum, (const guchar *)"\n", 1);
    }
    g_strlcpy(out, g_checksum_get_string(sum), 65);
    g_checksum_free(sum);
}

/* Reads exactly len bytes from fd, or fewer at its end. */
static ssize_t read_full(int fd, char *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (n == 0)
            break;
        got += (size_t)n;
    }
    return (ssize_t)got;
}

static void write_copy(Job *job)
{
    char out[256];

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

    if (disk_readonly(job->mount)) {
        fail(job, readonly_message());
        return;
    }
    g_autofree char *top = g_build_filename(job->mount, COPY_DIR, NULL);
    if (mkdir(top, 0700) != 0 && errno != EEXIST) {
        fail(job, g_strdup_printf(_("A folder could not be made on the disk: %s"), g_strerror(errno)));
        return;
    }
    int topfd = open(top, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (topfd < 0) {
        fail(job, g_strdup_printf(_("A folder could not be made on the disk: %s"), g_strerror(errno)));
        return;
    }
    write_readme(job->mount);

    char selection[65];
    selection_of(&job->cfg, selection);
    g_autoptr(GArray) done = g_array_new(FALSE, TRUE, sizeof(Part));
    int dirfd_ = -1;
    if (job->mode == GAUDIT_XS_WRITE_RESUME) {
        char *archive = NULL;
        gint64 made = 0;
        if (gaudit_xs_unfinished(job->mount, &archive, &made)) {
            dirfd_ = openat(topfd, archive, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            g_autofree char *again = NULL;
            char sel[65] = "";
            if (dirfd_ < 0 ||
                read_notes(dirfd_, "progress", "gaudit-extstore-progress 1", &again, &made, done, sel) != 0 ||
                strcmp(sel, selection) != 0) {
                fail(job, g_strdup(_("The unfinished copy could not be read, or the folders chosen have changed since. Write a new copy instead.")));
                g_free(archive);
                if (dirfd_ >= 0)
                    close(dirfd_);
                close(topfd);
                return;
            }
            job->result.archive = archive;
            job->result.made = made;
            job->result.resumed = TRUE;
            job->expected = newest_size(topfd, archive);
        } else {
            job->mode = GAUDIT_XS_WRITE_NEW;   /* nothing to go on with */
        }
    }
    if (job->mode == GAUDIT_XS_WRITE_NEW) {
        if (newest_archive(job, &job->result.archive, &job->result.made) != 0) {
            close(topfd);
            return;
        }
        int has = openat(topfd, job->result.archive, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (has >= 0) {
            /* Complete only when its manifest reads in full, as the
             * rotation reads it; anything else is written anew. */
            g_autofree char *name = NULL;
            gint64 when = 0;
            g_autoptr(GArray) parts = g_array_new(FALSE, TRUE, sizeof(Part));
            char sel[65] = "";
            gboolean complete = read_notes(has, "manifest", "gaudit-extstore-copy 1", &name, &when,
                                           parts, sel) == 0 &&
                                g_strcmp0(name, job->result.archive) == 0 && parts->len > 0 &&
                                strcmp(sel, selection) == 0;
            close(has);
            if (complete) {
                job->result.ok = TRUE;
                job->result.already = TRUE;
                close(topfd);
                return;
            }
        }
        if (make_room(job, topfd, job->result.archive) != 0) {
            close(topfd);
            return;
        }
        job->expected = newest_size(topfd, job->result.archive);
        remove_copy(topfd, job->result.archive);   /* an unfinished one of the same archive */
        if (mkdirat(topfd, job->result.archive, 0700) != 0 ||
            (dirfd_ = openat(topfd, job->result.archive, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0) {
            fail(job, g_strdup_printf(_("A folder could not be made on the disk: %s"), g_strerror(errno)));
            close(topfd);
            return;
        }
    }
    close(topfd);
    g_autofree char *head = g_strdup_printf("archive %s\nmade %" G_GINT64_FORMAT "\nselection %s\n",
                                            job->result.archive, job->result.made, selection);

    /* borg export-tar | zstd, read here and fed to age a part at a time.
     * zstd with one thread, so the same archive gives the same bytes. */
    GPtrArray *exp = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(exp, g_strdup(BORG));
    g_ptr_array_add(exp, g_strdup("export-tar"));
    /* Archives keep paths without the leading '/': pp: matches a path
     * and everything below it, and is given to the folders taken too, so
     * Borg never reads one as a pattern style (re:, sh: …) or an option. */
    for (size_t i = 0; i < job->cfg.n_excludes; i++)
        g_ptr_array_add(exp, g_strdup_printf("--exclude=pp:%s", job->cfg.excludes[i] + 1));
    g_ptr_array_add(exp, g_strdup_printf("%s::%s", job->cfg.repo, job->result.archive));
    g_ptr_array_add(exp, g_strdup("-"));
    for (size_t i = 0; i < job->cfg.n_includes; i++)
        g_ptr_array_add(exp, g_strdup_printf("pp:%s", job->cfg.includes[i] + 1));
    g_ptr_array_add(exp, NULL);
    char *zstd[] = { ZSTD, "-q", "-3", "-T1", "-c", NULL };

    int a[2], b[2], e[2];
    if (pipe2(a, O_CLOEXEC) != 0 || pipe2(b, O_CLOEXEC) != 0 || pipe2(e, O_CLOEXEC) != 0) {
        g_ptr_array_unref(exp);
        fail(job, g_strdup(g_strerror(errno)));
        close(dirfd_);
        return;
    }
    pid_t borg = spawn_err(job, (char *const *)exp->pdata, -1, a[1], e[1]);
    close(a[1]);
    close(e[1]);
    GauditXsSaid *borg_said = gaudit_xs_said_start(e[0]);
    pid_t zst = spawn(job, zstd, a[0], b[1]);
    close(a[0]);
    close(b[1]);
    g_ptr_array_unref(exp);

    char *buf = g_malloc(BUF_BYTES);
    gboolean broken = borg < 0 || zst < 0;
    gboolean mismatch = FALSE, stored_wrong = FALSE;
    int eof = 0;
    int write_errno = 0;

    /* Resuming: the parts written already are read back from the disk, which
     * was perhaps taken out while it was written, and read from the stream
     * again; both checked, neither written. */
    for (guint i = 0; !broken && i < done->len; i++) {
        const Part *p = &g_array_index(done, Part, i);
        guint64 size;
        char on_disk[65];
        if (gaudit_xs_read_back(dirfd_, p->name, &size, on_disk) != 0 || size != p->enc ||
            strcmp(on_disk, p->enc_sha) != 0) {
            stored_wrong = broken = TRUE;
            break;
        }
        GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
        guint64 left = p->plain;
        while (left > 0) {
            ssize_t n = read_full(b[0], buf, left < BUF_BYTES ? (size_t)left : BUF_BYTES);
            if (n <= 0)
                break;
            g_checksum_update(sum, (const guchar *)buf, n);
            left -= (guint64)n;
        }
        if (left != 0 || strcmp(g_checksum_get_string(sum), p->plain_sha) != 0)
            mismatch = broken = TRUE;
        g_checksum_free(sum);
        if (p->plain < GAUDIT_XS_PART_BYTES)
            eof = 1;   /* that was the last part */
    }
    job->result.bytes = 0;
    for (guint i = 0; i < done->len; i++)
        job->result.bytes += g_array_index(done, Part, i).enc;
    job->resumed_from = job->finished = job->handed_over = job->result.bytes;

    while (!broken && !eof) {
        room_for_part(job, top, job->result.archive);
        Part p = { 0 };
        part_name(done->len, p.name, sizeof p.name);
        g_autofree char *tmp = g_strconcat(p.name, ".partial", NULL);
        int c[2], d[2], file = openat(dirfd_, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (file < 0 || pipe2(c, O_CLOEXEC) != 0 || pipe2(d, O_CLOEXEC) != 0) {
            write_errno = errno;
            broken = TRUE;
            break;
        }
        /* age gives it here, not to the disk, so what it gave is known. */
        char *age[] = { AGE, "-r", job->cfg.recipient, NULL };
        pid_t ag = spawn(job, age, c[0], d[1]);
        close(c[0]);
        close(d[1]);
        GauditXsTee *tee = gaudit_xs_tee_start(d[0], file);
        GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
        while (p.plain < GAUDIT_XS_PART_BYTES) {
            guint64 room = GAUDIT_XS_PART_BYTES - p.plain;
            ssize_t n = read(b[0], buf, room < BUF_BYTES ? (size_t)room : BUF_BYTES);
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
                broken = TRUE;   /* why is the tee's to say */
                break;
            }
            g_checksum_update(sum, (const guchar *)buf, n);
            p.plain += (guint64)n;
            /* Encrypted it is a little larger, which does not matter here. */
            job->handed_over = job->result.bytes + p.plain;
        }
        close(c[1]);
        g_strlcpy(p.plain_sha, g_checksum_get_string(sum), sizeof p.plain_sha);
        g_checksum_free(sum);
        int rc = ag < 0 ? -1 : wait_for(ag);
        int not_stored = gaudit_xs_tee_finish(tee, &p.enc, p.enc_sha);
        if (broken || rc != 0 || not_stored != 0) {
            write_errno = not_stored;
            broken = TRUE;
            break;
        }
        if (p.plain == 0) {   /* the stream ended on a part's boundary */
            unlinkat(dirfd_, tmp, 0);
            break;
        }
        /* Read back from the disk itself: it must hold what age gave. */
        guint64 size;
        char on_disk[65];
        write_errno = gaudit_xs_read_back(dirfd_, tmp, &size, on_disk);
        if (write_errno == 0 && (size != p.enc || strcmp(on_disk, p.enc_sha) != 0)) {
            unlinkat(dirfd_, tmp, 0);
            stored_wrong = TRUE;
        }
        if (write_errno == 0 && !stored_wrong && renameat(dirfd_, tmp, dirfd_, p.name) != 0)
            write_errno = errno;
        if (write_errno != 0 || stored_wrong) {
            broken = TRUE;
            break;
        }
        g_array_append_val(done, p);
        job->result.bytes += p.enc;
        job->finished = job->handed_over = job->result.bytes;
        /* Noted after each part, so an interrupted copy can go on. */
        GString *prog = g_string_new("gaudit-extstore-progress 1\n");
        g_string_append(prog, head);
        parts_text(prog, done);
        if (write_note(dirfd_, "progress", prog->str) != 0) {
            write_errno = errno;
            broken = TRUE;
        }
        g_string_free(prog, TRUE);
    }
    g_free(buf);
    close(b[0]);
    int zrc = zst < 0 ? -1 : wait_for(zst);
    int brc = borg < 0 ? -1 : wait_for(borg);
    g_autofree char *said = gaudit_xs_said_finish(borg_said);
    g_autoptr(GPtrArray) missing = gaudit_xs_borg_missing(brc, said);
    job->result.parts = done->len;

    if (stored_wrong) {
        fail(job, g_strdup(_("What was read back from the disk is not what was written to it. The disk may be worn "
                             "out, or hold less than it says. Do not rely on it, nor on older copies on it.")));
        close(dirfd_);
        return;
    }

    if (mismatch) {
        fail(job, g_strdup(_("The unfinished copy does not match the backup any longer. Write a new copy instead.")));
        close(dirfd_);
        return;
    }
    if (broken && free_bytes(job->mount) < ((guint64)64 << 20) && !disk_readonly(job->mount)) {
        fail(job, g_strdup(_("The disk is full, and no older copy is left to remove but the last. "
                             "Make room on the disk, then put it in again and continue the copy.")));
        close(dirfd_);
        return;
    }
    if (broken) {
        if (disk_readonly(job->mount))
            fail(job, readonly_message());
        else
            fail(job, g_strdup_printf(_("The copy could not be written to the disk: %s"),
                                      g_strerror(write_errno ? write_errno : EIO)));
        close(dirfd_);
        return;
    }
    if (missing == NULL) {
        /* A warning too: a copy said to be finished is whole. */
        g_strchomp(said);
        const char *last = strrchr(said, '\n');
        g_autofree char *why = g_strdup_printf(_("Borg could not export the archive (exit code %d)."), brc);
        fail(job, g_strdup_printf("%s\n%s", why, last != NULL ? last + 1 : said));
        close(dirfd_);
        return;
    }
    if (missing->len > 0 && missing->len >= job->cfg.n_includes) {
        fail(job, g_strdup(_("None of the folders chosen for the copies are in the backup.")));
        close(dirfd_);
        return;
    }
    if (zrc != 0) {
        fail(job, g_strdup(_("The copy could not be compressed (zstd failed).")));
        close(dirfd_);
        return;
    }

    /* The manifest last: a copy without one is unfinished. */
    char when[32];
    time_t now = time(NULL);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));
    GString *text = g_string_new("gaudit-extstore-copy 1\n");
    g_string_append(text, head);
    g_string_append_printf(text, "written %s\nrecipient %s\nformat tar.zst\n", when, job->cfg.recipient);
    parts_text(text, done);
    g_string_append_printf(text, "end %u\n", done->len);
    int rc = write_note(dirfd_, "manifest", text->str);
    g_string_free(text, TRUE);
    if (rc != 0) {
        fail(job, g_strdup_printf(_("The copy could not be written to the disk: %s"), g_strerror(errno)));
        close(dirfd_);
        return;
    }
    unlinkat(dirfd_, "progress", 0);
    fsync(dirfd_);
    close(dirfd_);
    job->result.ok = TRUE;
    if (missing->len > 0) {
        for (guint i = 0; i < missing->len; i++) {
            char *name = g_path_get_basename(g_ptr_array_index(missing, i));
            g_free(g_ptr_array_index(missing, i));
            g_ptr_array_index(missing, i) = name;
        }
        g_ptr_array_add(missing, NULL);
        job->result.missing = g_strjoinv(", ", (char **)missing->pdata);
    }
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

GauditXsWriting *gaudit_xs_write_start(const gaudit_xs_config *cfg, const char *mount,
                                       GauditXsWriteMode mode, GauditXsWriteDone done, gpointer data)
{
    /* A child that ends early must not take this process with it. */
    signal(SIGPIPE, SIG_IGN);
    Job *job = g_new0(Job, 1);
    job->cfg = *cfg;
    job->mount = g_strdup(mount);
    job->mode = mode;
    job->done = done;
    job->data = data;
    job_env(job);
    GTask *task = g_task_new(NULL, NULL, thread_done, job);
    g_task_set_task_data(task, job, NULL);
    g_task_run_in_thread(task, thread_func);
    g_object_unref(task);
    return job;
}
