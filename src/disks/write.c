/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing the copy to an external disk. See write.h. */
#define _GNU_SOURCE
#include "config.h"

#include "write.h"
#include "backup.h"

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
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BORG "/usr/bin/borg"
#define ZSTD "/usr/bin/zstd"
#define AGE "/usr/bin/age"
#define SECRET_TOOL "/usr/bin/secret-tool"
#define ARCHIVE_MAX 100
#define BUF_BYTES (1 << 20)

typedef struct GauditXsWriting {
    gaudit_xs_config cfg;
    char *uuid;
    char *folder;        /* a folder of the user's own (a cloud folder), not a disk; NULL for a disk */
    gboolean box;        /* the container kept by root (the writer's target 0), not a disk */
    unsigned keep;       /* how many copies are kept there; 0 as many as there is room for */
    /* How far it has come, read by the main loop while this is written. */
    _Atomic guint64 resumed_from, finished, handed_over, expected;
    /* What is checked while nothing is written (GauditXsChecking). */
    _Atomic int checking;
    GauditXsWriteMode mode;
    char selection[65];  /* "" for the setup's own; set to fill a position of the pool */
    /* Moving a copy that is whole already between the two ways to the
     * cloud: 1 from the cloud folder to the container, 2 the other way; 0
     * not a move. copy: its folder's name. stop: asked to stop. */
    int move;
    char *copy;
    _Atomic int stop;
    gboolean yielded;    /* gave way to the backup between parts; goes on once it has run */
    GauditXsWriteDone done;
    gpointer data;
    GauditXsWriteResult result;
    char *env[8];
} Job;

static void job_free(Job *job)
{
    g_free(job->uuid);
    g_free(job->folder);
    g_free(job->copy);
    g_free(job->result.message);
    g_free(job->result.archive);
    g_free(job->result.offer_uuid);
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

/* --- Talking to the writer -------------------------------------------------
 *
 * gaudit-xs-writer (src/xs-writer/session.h) keeps what is on the disk, as
 * root; this side reads the backup and encrypts it, as the user. Lines of
 * ASCII both ways, the parts in chunks. */

#define LINE_MAX_ 512
#define CHUNK (1 << 20)

typedef struct {
    int fd;
    pid_t pid;           /* gaudit-xs-folder, for a folder; 0 for the writer's socket */
    char buf[4096];
    size_t start, end;
} Conn;

/* Connects and says which disk. -1 with errno when the writer is not there. */
static int conn_open(Conn *c, const char *uuid)
{
    memset(c, 0, sizeof *c);
    c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (c->fd < 0)
        return -1;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    g_strlcpy(a.sun_path, GAUDIT_XS_WRITER_SOCKET, sizeof a.sun_path);
    if (connect(c->fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int saved = errno;
        close(c->fd);
        c->fd = -1;
        errno = saved;
        return -1;
    }
    char line[128];
    int n = snprintf(line, sizeof line, "gaudit-xs 1 %s\n", uuid);
    return write_all(c->fd, line, (size_t)n);
}

/* For a folder: the writer's session run as the user (gaudit-xs-folder),
 * on one end of a socket pair. -1 when it could not be started. */
static int conn_open_folder(Conn *c, Job *job)
{
    memset(c, 0, sizeof *c);
    c->fd = -1;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        return -1;
    char *argv[] = { (char *)GAUDIT_XS_FOLDER_PATH, job->folder, NULL };
    c->pid = spawn(job, argv, sv[1], sv[1]);
    close(sv[1]);
    if (c->pid < 0) {
        close(sv[0]);
        c->pid = 0;
        return -1;
    }
    c->fd = sv[0];
    return write_all(c->fd, "gaudit-xs 1 0\n", 14);
}

/* Says quit, and waits until the writer has closed its end, which it does
 * only once the disk is unmounted: only then may it be taken out. At most
 * UNMOUNT_WAIT seconds. */
#define UNMOUNT_WAIT 120

static void conn_close(Conn *c)
{
    if (c->fd >= 0) {
        (void)!write(c->fd, "quit\n", 5);
        (void)shutdown(c->fd, SHUT_WR);
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
        char sink[256];
        gint64 until = g_get_monotonic_time() + (gint64)UNMOUNT_WAIT * G_USEC_PER_SEC;
        for (;;) {
            gint64 left = (until - g_get_monotonic_time()) / 1000;
            if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
                break;
            ssize_t n = read(c->fd, sink, sizeof sink);
            if (n == 0 || (n < 0 && errno != EINTR))
                break;   /* the end: the writer has unmounted the disk */
        }
        close(c->fd);
    }
    c->fd = -1;
    if (c->pid > 0)
        (void)wait_for(c->pid);
    c->pid = 0;
}

/* The next line, without its newline, or NULL when the writer has gone. */
static const char *conn_line(Conn *c)
{
    static _Thread_local char line[LINE_MAX_ + 1];
    for (;;) {
        char *nl = memchr(c->buf + c->start, '\n', c->end - c->start);
        if (nl) {
            size_t n = (size_t)(nl - (c->buf + c->start));
            if (n > LINE_MAX_)
                return NULL;
            memcpy(line, c->buf + c->start, n);
            line[n] = '\0';
            c->start += n + 1;
            return line;
        }
        if (c->start > 0) {
            memmove(c->buf, c->buf + c->start, c->end - c->start);
            c->end -= c->start;
            c->start = 0;
        }
        if (c->end == sizeof c->buf)
            return NULL;
        ssize_t n = read(c->fd, c->buf + c->end, sizeof c->buf - c->end);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return NULL;
        c->end += (size_t)n;
    }
}

static int conn_say(Conn *c, const char *text)
{
    return write_all(c->fd, text, strlen(text));
}

/* One part, as the writer has it. */
typedef struct {
    guint64 plain;
    char plain_sha[65];
    guint64 enc;
} Part;

/* What the writer says of the disk when it is opened. */
typedef struct {
    char *unfinished;            /* the newest unfinished copy's archive, or NULL */
    gint64 unfinished_made;
    char unfinished_sel[65];
    GArray *unfinished_parts;    /* of Part */
    guint64 newest_bytes;        /* the newest finished copy that is whole */
} DiskState;

static void state_clear(DiskState *s)
{
    g_clear_pointer(&s->unfinished, g_free);
    g_clear_pointer(&s->unfinished_parts, g_array_unref);
}

/* After "ready", up to "end". 0, or -1 when it is not as it should be. */
static int read_state(Conn *c, DiskState *s)
{
    memset(s, 0, sizeof *s);
    gint64 newest_made = G_MININT64;
    gboolean in_unfinished = FALSE;
    for (;;) {
        const char *l = conn_line(c);
        if (!l)
            return -1;
        if (strcmp(l, "end") == 0)
            return 0;
        char name[128], sel[65];
        long long made;
        int complete, damaged;
        unsigned long long bytes;
        unsigned long nparts;
        Part p = { 0 };
        char pname[32], enc_sha[65];
        if (sscanf(l, "copy %127s %lld %64s %d %d %llu %lu", name, &made, sel, &complete, &damaged, &bytes,
                   &nparts) == 7) {
            in_unfinished = FALSE;
            if (complete && !damaged && made >= newest_made) {
                newest_made = made;
                s->newest_bytes = bytes;
            } else if (!complete && nparts > 0 && strlen(sel) == 64) {
                /* The newest unfinished one is gone on with. */
                g_free(s->unfinished);
                s->unfinished = g_strdup(name);
                s->unfinished_made = made;
                g_strlcpy(s->unfinished_sel, sel, sizeof s->unfinished_sel);
                g_clear_pointer(&s->unfinished_parts, g_array_unref);
                s->unfinished_parts = g_array_new(FALSE, TRUE, sizeof(Part));
                in_unfinished = TRUE;
            }
        } else if (sscanf(l, "part %31s %" G_GUINT64_FORMAT " %64s %" G_GUINT64_FORMAT " %64s", pname, &p.plain,
                          p.plain_sha, &p.enc, enc_sha) == 5) {
            if (in_unfinished)
                g_array_append_val(s->unfinished_parts, p);
        } else if (strncmp(l, "free ", 5) != 0) {
            return -1;
        }
    }
}

/* What a code from the writer means, for the user. */
static char *writer_message(const char *code, guint64 need)
{
    if (strcmp(code, "denied") == 0 || strcmp(code, "disk") == 0)
        return g_strdup(_("The disk is not protected, so no copy is written to it. Protect it in the report on "
                          "backups, under Secondary Copies on External Disks."));
    if (strcmp(code, "busy") == 0)
        return g_strdup(_("A copy is being written to the disk already."));
    if (strcmp(code, "mounted") == 0)
        return g_strdup(_("The disk is mounted on this computer. Take it out, put it in again, and write the copy "
                          "then."));
    if (strcmp(code, "fstype") == 0)
        return g_strdup(_("The copies are written only to disks formatted as FAT, exFAT or ext4."));
    if (strcmp(code, "readonly") == 0)
        return g_strdup(_("The disk is set to read only, often because it was taken out while it was written. "
                          "Repair it in Disks (Repair Filesystem), then put it in again."));
    if (strcmp(code, "noroom") == 0) {
        g_autofree char *size = g_format_size(need);
        return g_strdup_printf(_("There is not room for a new copy (about %s) beside the one already on the disk. "
                                 "Choose fewer folders, or a larger disk."), size);
    }
    if (strcmp(code, "full") == 0)
        return g_strdup(_("The disk is full, and no older copy is left to remove but the last. "
                          "Make room on the disk, then put it in again and continue the copy."));
    if (strcmp(code, "stored") == 0)
        return g_strdup(_("What was read back from the disk is not what was written to it. The disk may be worn "
                          "out, or hold less than it says. Do not rely on it, nor on older copies on it."));
    if (strcmp(code, "mismatch") == 0 || strcmp(code, "notfound") == 0)
        return g_strdup(_("The unfinished copy could not be read, or the folders chosen have changed since. Write a "
                          "new copy instead."));
    if (strncmp(code, "io ", 3) == 0) {
        int e = atoi(code + 3);
        return g_strdup_printf(_("The copy could not be written to the disk: %s"), g_strerror(e > 0 ? e : EIO));
    }
    return g_strdup(_("The writer for the copies refused the copy."));
}

/* The writer's answer: "removed …" lines counted, then the one that says
 * how it went, which is returned. NULL when the writer has gone. */
static const char *answer(Job *job, Conn *c)
{
    for (;;) {
        const char *l = conn_line(c);
        if (!l || strncmp(l, "removed ", 8) != 0)
            return l;
        job->result.removed++;
    }
}

/* Fails the job with what the writer said. */
static void fail_with(Job *job, const char *said)
{
    if (said == NULL) {
        fail(job, g_strdup(_("The writer for the copies stopped before the copy was written.")));
        return;
    }
    guint64 need = 0;
    const char *code = g_str_has_prefix(said, "error ") ? said + 6 : "";
    if (g_str_has_prefix(code, "noroom ")) {
        char uuid[65];
        long long made;
        need = g_ascii_strtoull(code + 7, NULL, 10);
        if (sscanf(code, "noroom %*s %64s %lld", uuid, &made) == 2 && gaudit_xs_uuid_ok(uuid)) {
            job->result.offer_uuid = g_strdup(uuid);
            job->result.offer_made = made;
        }
    }
    g_autofree char *c = g_strdup(code);
    char *sp = strchr(c, ' ');
    if (sp && strncmp(c, "io", 2) != 0)
        *sp = '\0';
    fail(job, writer_message(c, need));
}

/* Sends what comes from in as "data" chunks to the writer, in a thread of
 * its own, hashing it on the way: age writes here while it is fed. */
typedef struct {
    int in, out;
    int error;
    guint64 size;
    GChecksum *sum;
    GThread *thread;
} Framer;

static gpointer framer_run(gpointer data)
{
    Framer *f = data;
    g_autofree char *buf = g_malloc(CHUNK);
    for (;;) {
        ssize_t n = read(f->in, buf, CHUNK);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            f->error = errno;
        if (n <= 0)
            break;
        char head[32];
        int h = snprintf(head, sizeof head, "data %zd\n", n);
        if (write_all(f->out, head, (size_t)h) != 0 || write_all(f->out, buf, (size_t)n) != 0) {
            f->error = errno ? errno : EIO;
            break;
        }
        g_checksum_update(f->sum, (const guchar *)buf, n);
        f->size += (guint64)n;
    }
    close(f->in);
    return NULL;
}

int gaudit_xs_peek(const char *uuid, char **archive, gint64 *made, char **code)
{
    Conn c;
    *archive = NULL;
    *made = 0;
    if (code)
        *code = NULL;
    if (!gaudit_xs_uuid_ok(uuid) || conn_open(&c, uuid) != 0) {
        if (code)
            *code = g_strdup("absent");
        return -1;
    }
    const char *l = conn_line(&c);
    if (!l || strcmp(l, "ready") != 0) {
        if (code)
            *code = g_strdup(l && g_str_has_prefix(l, "error ") ? l + 6 : "protocol");
        conn_close(&c);
        return -1;
    }
    DiskState s;
    int rc = read_state(&c, &s);
    conn_close(&c);
    if (rc == 0 && s.unfinished) {
        *archive = g_steal_pointer(&s.unfinished);
        *made = s.unfinished_made;
    }
    state_clear(&s);
    return rc;
}

void gaudit_xs_write_progress(const GauditXsWriting *w, guint64 to_disk, guint64 *written, guint64 *total)
{
    guint64 low = w->finished, high = w->handed_over, at = w->resumed_from + to_disk;
    *written = at < low ? low : at > high ? MAX(high, low) : at;
    *total = w->expected > *written ? w->expected : 0;
}

GauditXsChecking gaudit_xs_write_checking(const GauditXsWriting *w)
{
    return w->checking;
}

/* --- Writing ---------------------------------------------------------------- */

/* The backup program comes first. It holds Borg's lock while it runs, and
 * gives up when it finds the lock taken (Pika Backup waits a second), while
 * a copy holds it for as long as its export takes. So a copy starts only
 * when the backup is not due soon by its schedule (backup.h) and the
 * repository has been left alone for a while, since a backup runs Borg
 * several times with a moment between; and it gives way between parts
 * when the backup comes due, to go on from there once it has run (see
 * AGENTS.md, "A copy never stands in the backup's way"). */
#define QUIET_SECONDS 120
/* Never held up for longer than this in one wait: what holds a lock for
 * so long is not a backup that is about to end. */
#define WAIT_MAX_SECONDS (6 * 60 * 60)
/* And Borg itself waits this long for a lock. */
#define LOCK_WAIT "600"
/* A copy gives way at most this many times, and then fails, so a backup
 * that comes due over and over is said, not waited out for ever. */
#define YIELD_MAX 24

static int primary_near(Job *job)
{
    const struct passwd *pw = getpwuid(getuid());
    gaudit_bk_primary p;
    if (pw == NULL || pw->pw_dir == NULL || gaudit_bk_primary_for(pw->pw_dir, job->cfg.repo, &p) != 0)
        return 0;
    return gaudit_bk_primary_near(&p, (long long)time(NULL));
}

static int wait_for_turn(Job *job)
{
    int before = job->checking;
    int quiet = 0, waited = 0, waiting = 0;
    for (; waited < WAIT_MAX_SECONDS; waited++) {
        if (job->stop) {
            job->checking = before;
            fail(job, g_strdup(_("The copy was stopped while it waited for the backup to finish.")));
            return -1;
        }
        if (waited % 10 == 0) {
            int used = gaudit_xs_repo_in_use(job->cfg.repo);
            if (used == 1 || primary_near(job)) {
                quiet = 0;
                waiting = 1;
                job->checking = GAUDIT_XS_CHECKING_WAITING;
            } else if (!waiting || quiet >= QUIET_SECONDS) {
                break;   /* free from the start, or left alone long enough */
            }
        }
        sleep(1);
        quiet++;
    }
    job->checking = before;
    return 0;
}

/* The newest archive and when it was made. */
static int newest_archive(Job *job, char **archive, gint64 *made)
{
    char out[4096];
    char *list[] = { BORG, "list", "--lock-wait", LOCK_WAIT, "--last", "1", "--format",
                     "{archive}{TAB}{time}{NL}", job->cfg.repo, NULL };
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

/* What the setup chose to copy, as a fingerprint (extstore.h); one of its
 * own when a position of the cloud folder's pool is filled. */
static void selection_of(const Job *job, char out[65])
{
    if (job->selection[0])
        memcpy(out, job->selection, 65);
    else
        gaudit_xs_selection(&job->cfg, out);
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

    if (wait_for_turn(job) != 0)
        return;

    /* The writer opens the disk; nothing here ever does. A folder is the
     * same session, run as the user. */
    Conn c;
    if (job->folder != NULL ? conn_open_folder(&c, job) != 0 : conn_open(&c, job->uuid) != 0) {
        conn_close(&c);
        fail(job, job->folder != NULL
                      ? g_strdup(_("The program that writes the copies could not be started."))
                      : g_strdup(_("The writer for the copies is not switched on, so no copy is written. Protect "
                                   "the disk in the report on backups, under Secondary Copies on External Disks.")));
        return;
    }
    const char *said = conn_line(&c);
    if (!said || strcmp(said, "ready") != 0) {
        fail_with(job, said);
        conn_close(&c);
        return;
    }
    DiskState st;
    if (read_state(&c, &st) != 0) {
        fail_with(job, NULL);
        conn_close(&c);
        return;
    }
    job->expected = st.newest_bytes;

    char selection[65];
    selection_of(job, selection);
    g_autoptr(GArray) done = g_array_new(FALSE, TRUE, sizeof(Part));
    char line[LINE_MAX_ + 2];
    if (job->mode == GAUDIT_XS_WRITE_RESUME && st.unfinished == NULL)
        job->mode = GAUDIT_XS_WRITE_NEW;   /* nothing to go on with */
    /* A folder is written by a timer, with nobody to ask: an unfinished
     * copy with other folders chosen is left for the rotation, and a new
     * one written. */
    if ((job->folder != NULL || job->box) && job->mode == GAUDIT_XS_WRITE_RESUME
        && strcmp(st.unfinished_sel, selection) != 0)
        job->mode = GAUDIT_XS_WRITE_NEW;
    gboolean go_first = job->mode == GAUDIT_XS_WRITE_FIRST;
    if (go_first)
        job->mode = GAUDIT_XS_WRITE_NEW;
    if (job->mode == GAUDIT_XS_WRITE_RESUME) {
        if (strcmp(st.unfinished_sel, selection) != 0) {
            fail(job, writer_message("mismatch", 0));
            state_clear(&st);
            conn_close(&c);
            return;
        }
        snprintf(line, sizeof line, "resume %s %s %s\n", st.unfinished, selection, job->cfg.recipient);
        said = conn_say(&c, line) == 0 ? answer(job, &c) : NULL;
        unsigned long n = 0;
        if (!said || sscanf(said, "ok %lu", &n) != 1 || n != st.unfinished_parts->len) {
            fail_with(job, said);
            state_clear(&st);
            conn_close(&c);
            return;
        }
        g_array_append_vals(done, st.unfinished_parts->data, st.unfinished_parts->len);
        job->result.archive = g_strdup(st.unfinished);
        job->result.made = st.unfinished_made;
        job->result.resumed = TRUE;
    }
    state_clear(&st);
    if (job->mode == GAUDIT_XS_WRITE_NEW) {
        if (newest_archive(job, &job->result.archive, &job->result.made) != 0) {
            conn_close(&c);
            return;
        }
        snprintf(line, sizeof line, "new %s %" G_GINT64_FORMAT " %s %s %u%s\n", job->result.archive,
                 job->result.made, selection, job->cfg.recipient, job->keep, go_first ? " 1" : "");
        said = conn_say(&c, line) == 0 ? answer(job, &c) : NULL;
        if (said && strcmp(said, "already") == 0) {
            job->result.ok = TRUE;
            job->result.already = TRUE;
            conn_close(&c);
            return;
        }
        if (!said || strcmp(said, "ok") != 0) {
            fail_with(job, said);
            conn_close(&c);
            return;
        }
    }

    /* borg export-tar | zstd, read here and fed to age a part at a time.
     * zstd with one thread, so the same archive gives the same bytes. */
    GPtrArray *exp = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(exp, g_strdup(BORG));
    g_ptr_array_add(exp, g_strdup("export-tar"));
    g_ptr_array_add(exp, g_strdup("--lock-wait"));
    g_ptr_array_add(exp, g_strdup(LOCK_WAIT));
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
        conn_close(&c);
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
    gboolean mismatch = FALSE;
    const char *refused = NULL;   /* what the writer said, when it refused */
    g_autofree char *refused_copy = NULL;
    int eof = 0;

    /* Resuming: the parts on the disk were read back by the writer; here
     * they are read from the stream again and checked, not sent. */
    for (guint i = 0; !broken && i < done->len; i++) {
        const Part *p = &g_array_index(done, Part, i);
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
    job->checking = GAUDIT_XS_CHECKING_NONE;

    gboolean yielded = FALSE;
    while (!broken && !eof) {
        /* Between parts: the backup coming due has the repository. */
        if (primary_near(job)) {
            yielded = TRUE;
            break;
        }
        /* Peeked first, so an export that ends on a part's boundary sends
         * no empty part. */
        Part p = { 0 };
        ssize_t first = read_full(b[0], buf, BUF_BYTES);
        if (first < 0) {
            broken = TRUE;
            break;
        }
        if (first == 0)
            break;
        if (conn_say(&c, "part\n") != 0) {
            broken = TRUE;
            break;
        }
        /* age gives it to the framer, which sends it as it comes. */
        int cin[2], dout[2];
        if (pipe2(cin, O_CLOEXEC) != 0 || pipe2(dout, O_CLOEXEC) != 0) {
            broken = TRUE;
            break;
        }
        char *age[] = { AGE, "-r", job->cfg.recipient, NULL };
        pid_t ag = spawn(job, age, cin[0], dout[1]);
        close(cin[0]);
        close(dout[1]);
        Framer f = { .in = dout[0], .out = c.fd, .sum = g_checksum_new(G_CHECKSUM_SHA256) };
        f.thread = g_thread_new("gaudit-part", framer_run, &f);
        GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
        ssize_t n = first;
        for (;;) {
            if (write_all(cin[1], buf, (size_t)n) != 0) {
                broken = TRUE;   /* why is the framer's to say */
                break;
            }
            g_checksum_update(sum, (const guchar *)buf, n);
            p.plain += (guint64)n;
            /* Encrypted it is a little larger, which does not matter here. */
            job->handed_over = job->result.bytes + p.plain;
            if (p.plain >= GAUDIT_XS_PART_BYTES)
                break;
            guint64 room = GAUDIT_XS_PART_BYTES - p.plain;
            n = read(b[0], buf, room < BUF_BYTES ? (size_t)room : BUF_BYTES);
            if (n < 0 && errno == EINTR) {
                n = 0;
                continue;
            }
            if (n < 0) {
                broken = TRUE;
                break;
            }
            if (n == 0) {
                eof = 1;
                break;
            }
        }
        close(cin[1]);
        g_strlcpy(p.plain_sha, g_checksum_get_string(sum), sizeof p.plain_sha);
        g_checksum_free(sum);
        int rc = ag < 0 ? -1 : wait_for(ag);
        g_thread_join(f.thread);
        p.enc = f.size;
        char enc_sha[65];
        g_strlcpy(enc_sha, g_checksum_get_string(f.sum), sizeof enc_sha);
        g_checksum_free(f.sum);
        if (broken || rc != 0 || f.error != 0) {
            broken = TRUE;
            break;
        }
        snprintf(line, sizeof line, "end %" G_GUINT64_FORMAT " %s %s\n", p.plain, p.plain_sha, enc_sha);
        said = conn_say(&c, line) == 0 ? answer(job, &c) : NULL;
        guint64 stored = 0;
        if (!said || sscanf(said, "stored %" G_GUINT64_FORMAT, &stored) != 1 || stored != p.enc) {
            refused_copy = g_strdup(said ? said : "");
            refused = refused_copy;
            broken = TRUE;
            break;
        }
        g_array_append_val(done, p);
        job->result.bytes += p.enc;
        job->finished = job->handed_over = job->result.bytes;
    }
    g_free(buf);
    if (yielded) {
        /* Borg lets go of its lock as it ends; the parts written stay, and
         * the copy goes on from them. */
        if (borg > 0)
            kill(borg, SIGTERM);
        if (zst > 0)
            kill(zst, SIGTERM);
    }
    close(b[0]);
    int zrc = zst < 0 ? -1 : wait_for(zst);
    int brc = borg < 0 ? -1 : wait_for(borg);
    g_autofree char *borg_text = gaudit_xs_said_finish(borg_said);
    g_autoptr(GPtrArray) missing = gaudit_xs_borg_missing(brc, borg_text);
    job->result.parts = done->len;

    if (yielded) {
        job->yielded = TRUE;
        conn_close(&c);
        return;
    }
    if (mismatch) {
        fail(job, g_strdup(_("The unfinished copy does not match the backup any longer. Write a new copy instead.")));
        conn_close(&c);
        return;
    }
    if (broken) {
        if (refused == NULL || refused[0] != '\0')
            fail_with(job, refused);
        conn_close(&c);
        return;
    }
    if (missing == NULL) {
        /* A warning too: a copy said to be finished is whole. */
        g_strchomp(borg_text);
        const char *last = strrchr(borg_text, '\n');
        g_autofree char *why = g_strdup_printf(_("Borg could not export the archive (exit code %d)."), brc);
        fail(job, g_strdup_printf("%s\n%s", why, last != NULL ? last + 1 : borg_text));
        conn_close(&c);
        return;
    }
    if (missing->len > 0 && missing->len >= job->cfg.n_includes) {
        fail(job, g_strdup(_("None of the folders chosen for the copies are in the backup.")));
        conn_close(&c);
        return;
    }
    if (zrc != 0) {
        fail(job, g_strdup(_("The copy could not be compressed (zstd failed).")));
        conn_close(&c);
        return;
    }
    if (done->len == 0) {
        fail(job, g_strdup(_("The backup gave nothing to copy.")));
        conn_close(&c);
        return;
    }

    /* The manifest, written last by the writer: the copy is finished. */
    job->checking = GAUDIT_XS_CHECKING_FINISHED;
    said = conn_say(&c, "finish\n") == 0 ? answer(job, &c) : NULL;
    if (!said || strcmp(said, "done") != 0) {
        fail_with(job, said);
        conn_close(&c);
        return;
    }
    conn_close(&c);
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

/* --- Moving a copy between the two ways to the cloud ------------------------------ */

typedef struct {
    char archive[ARCHIVE_MAX + 1];
    gint64 made;
    char selection[65];
    char recipient[128];
    GArray *parts;   /* of MovePart */
} Manifest;

typedef struct {
    char name[32];
    guint64 plain, enc;
    char plain_sha[65], enc_sha[65];
} MovePart;

static gboolean sha_ok(const char *s)
{
    if (strlen(s) != 64)
        return FALSE;
    for (; *s; s++)
        if (!g_ascii_isxdigit(*s) || g_ascii_isupper(*s))
            return FALSE;
    return TRUE;
}

/* A copy's manifest, as the writer writes it (src/xs-writer/store.c),
 * checked strictly: 0, or -1. */
static int manifest_parse(const char *text, Manifest *m)
{
    memset(m, 0, sizeof *m);
    m->parts = g_array_new(FALSE, TRUE, sizeof(MovePart));
    g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
    long end = -1;
    if (lines[0] == NULL || strcmp(lines[0], "gaudit-extstore-copy 1") != 0)
        return -1;
    for (guint i = 1; lines[i] != NULL; i++) {
        const char *l = lines[i];
        if (l[0] == '\0')
            continue;
        if (g_str_has_prefix(l, "archive ")) {
            if (!archive_ok(l + 8))
                return -1;
            g_strlcpy(m->archive, l + 8, sizeof m->archive);
        } else if (g_str_has_prefix(l, "made ")) {
            m->made = g_ascii_strtoll(l + 5, NULL, 10);
        } else if (g_str_has_prefix(l, "selection ")) {
            if (!sha_ok(l + 10))
                return -1;
            g_strlcpy(m->selection, l + 10, sizeof m->selection);
        } else if (g_str_has_prefix(l, "recipient ")) {
            if (!gaudit_xs_recipient_ok(l + 10))
                return -1;
            g_strlcpy(m->recipient, l + 10, sizeof m->recipient);
        } else if (g_str_has_prefix(l, "part ")) {
            MovePart p = { 0 };
            char want[32];
            snprintf(want, sizeof want, "part-%04u.zst.age", m->parts->len);
            if (sscanf(l, "part %31s %" G_GUINT64_FORMAT " %64s %" G_GUINT64_FORMAT " %64s", p.name, &p.plain,
                       p.plain_sha, &p.enc, p.enc_sha) != 5
                || strcmp(p.name, want) != 0 || !sha_ok(p.plain_sha) || !sha_ok(p.enc_sha) || p.plain == 0
                || p.enc == 0 || m->parts->len >= 100000)
                return -1;
            g_array_append_val(m->parts, p);
        } else if (g_str_has_prefix(l, "end ")) {
            end = strtol(l + 4, NULL, 10);
        }
    }
    return m->archive[0] && m->selection[0] && m->recipient[0] && end >= 0 && (guint)end == m->parts->len
                   && m->parts->len > 0
               ? 0
               : -1;
}

/* n bytes from the connection, what is buffered first. */
static int conn_read_raw(Conn *c, char *out, size_t n)
{
    while (n > 0) {
        if (c->end > c->start) {
            size_t take = MIN(n, c->end - c->start);
            memcpy(out, c->buf + c->start, take);
            c->start += take;
            out += take;
            n -= take;
            continue;
        }
        ssize_t r = read(c->fd, out, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        out += r;
        n -= (size_t)r;
    }
    return 0;
}

/* One file from a get: "file <name> <size>", then its data. Into buf
 * (grown) when keep is set, else sent on to dst as data lines. sum: of
 * what came. 0, or -1. */
static int get_file(Job *job, Conn *src, const char *want, guint64 size, Conn *dst, GString *keep, GChecksum *sum)
{
    const char *l = conn_line(src);
    char name[100];
    guint64 got_size;
    if (!l || sscanf(l, "file %99s %" G_GUINT64_FORMAT, name, &got_size) != 2 || strcmp(name, want) != 0
        || (size > 0 && got_size != size))
        return -1;
    g_autofree char *buf = g_malloc(CHUNK);
    for (guint64 done = 0; done < got_size;) {
        if (job->stop)
            return -1;
        l = conn_line(src);
        unsigned long n;
        if (!l || sscanf(l, "data %lu", &n) != 1 || n == 0 || n > CHUNK || n > got_size - done
            || conn_read_raw(src, buf, n) != 0)
            return -1;
        if (sum)
            g_checksum_update(sum, (const guchar *)buf, (gssize)n);
        if (keep)
            g_string_append_len(keep, buf, (gssize)n);
        if (dst) {
            char head[32];
            int h = snprintf(head, sizeof head, "data %lu\n", n);
            if (write_all(dst->fd, head, (size_t)h) != 0 || write_all(dst->fd, buf, n) != 0)
                return -1;
            job->handed_over += n;
        }
        done += n;
    }
    return 0;
}

/* A file of the copy in the cloud folder sent on to dst as data lines. */
static int send_file(Job *job, int dirfd, const MovePart *p, Conn *dst, GChecksum *sum)
{
    int fd = openat(dirfd, p->name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (guint64)st.st_size != p->enc) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    g_autofree char *buf = g_malloc(CHUNK);
    int rc = 0;
    for (guint64 done = 0; rc == 0 && done < p->enc;) {
        if (job->stop) {
            rc = -1;
            break;
        }
        ssize_t n = read_full(fd, buf, (size_t)MIN((guint64)CHUNK, p->enc - done));
        if (n <= 0) {
            rc = -1;
            break;
        }
        g_checksum_update(sum, (const guchar *)buf, n);
        char head[32];
        int h = snprintf(head, sizeof head, "data %zd\n", n);
        if (write_all(dst->fd, head, (size_t)h) != 0 || write_all(dst->fd, buf, (size_t)n) != 0)
            rc = -1;
        done += (guint64)n;
        job->handed_over += (guint64)n;
    }
    close(fd);
    return rc;
}

static void move_copy(Job *job)
{
    gboolean to_root = job->move == 1;
    Conn dst, src = { .fd = -1 };
    int dirfd = -1;
    Manifest m = { 0 };
    g_autoptr(GString) text = g_string_new(NULL);
    const char *said;
    /* Where it goes: the writer's target 0, or the cloud folder's session. */
    if (to_root ? conn_open(&dst, "0") != 0 : conn_open_folder(&dst, job) != 0) {
        conn_close(&dst);
        fail(job, g_strdup(_("The program that writes the copies could not be reached.")));
        return;
    }
    said = conn_line(&dst);
    DiskState st;
    if (!said || strcmp(said, "ready") != 0 || read_state(&dst, &st) != 0) {
        fail_with(job, said && strcmp(said, "ready") != 0 ? said : NULL);
        conn_close(&dst);
        return;
    }
    state_clear(&st);
    /* Where it comes from: the cloud folder's copy, or the container read
     * out by the writer. The manifest first. */
    if (to_root) {
        g_autofree char *dir = g_build_filename(job->folder, "gaudit-extstore", job->copy, NULL);
        dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int mfd = dirfd >= 0 ? openat(dirfd, "manifest", O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
        char buf[64 * 1024];
        ssize_t n = mfd >= 0 ? read_full(mfd, buf, sizeof buf - 1) : -1;
        if (mfd >= 0)
            close(mfd);
        if (n > 0 && (size_t)n < sizeof buf - 1)
            g_string_append_len(text, buf, n);
    } else {
        src.fd = -1;
        if (conn_open(&src, "0") == 0 && (said = conn_line(&src)) != NULL && strcmp(said, "ready") == 0
            && read_state(&src, &st) == 0) {
            state_clear(&st);
            g_autofree char *get = g_strdup_printf("get %s\n", job->copy);
            if (conn_say(&src, get) != 0 || get_file(job, &src, "manifest", 0, NULL, text, NULL) != 0)
                g_string_truncate(text, 0);
        }
    }
    if (text->len == 0 || memchr(text->str, '\0', text->len) != NULL || manifest_parse(text->str, &m) != 0) {
        fail(job, g_strdup_printf(_("The copy %s could not be read, so it was not moved."), job->copy));
        goto out;
    }
    job->result.archive = g_strdup(m.archive);
    job->result.made = m.made;
    for (guint i = 0; i < m.parts->len; i++)
        job->expected += g_array_index(m.parts, MovePart, i).enc;

    char line[LINE_MAX_ + 2];
    /* The name it had: with its selection's first eight, or the archive's
     * own (the writer gives it another if that one is taken). */
    snprintf(line, sizeof line, "new %s %" G_GINT64_FORMAT " %s %s %u 0 %d\n", m.archive, m.made, m.selection,
             m.recipient, job->keep, strchr(job->copy, '+') != NULL ? 1 : 0);
    said = conn_say(&dst, line) == 0 ? answer(job, &dst) : NULL;
    if (said && strcmp(said, "already") == 0) {
        job->result.ok = TRUE;
        job->result.already = TRUE;
        goto out;
    }
    if (!said || strcmp(said, "ok") != 0) {
        fail_with(job, said);
        goto out;
    }
    for (guint i = 0; i < m.parts->len; i++) {
        const MovePart *p = &g_array_index(m.parts, MovePart, i);
        GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
        int rc = conn_say(&dst, "part\n") == 0 ? 0 : -1;
        if (rc == 0)
            rc = to_root ? send_file(job, dirfd, p, &dst, sum) : get_file(job, &src, p->name, p->enc, &dst, NULL, sum);
        gboolean same = rc == 0 && strcmp(g_checksum_get_string(sum), p->enc_sha) == 0;
        g_checksum_free(sum);
        if (job->stop) {
            fail(job, g_strdup(_("Stopped.")));
            goto out;
        }
        if (!same) {
            /* Not what its manifest says: never moved as whole. */
            fail(job, g_strdup_printf(_("The copy %s does not match its own manifest, so it was not moved."),
                                      job->copy));
            goto out;
        }
        snprintf(line, sizeof line, "end %" G_GUINT64_FORMAT " %s %s\n", p->plain, p->plain_sha, p->enc_sha);
        said = conn_say(&dst, line) == 0 ? answer(job, &dst) : NULL;
        guint64 stored = 0;
        if (!said || sscanf(said, "stored %" G_GUINT64_FORMAT, &stored) != 1 || stored != p->enc) {
            fail_with(job, said);
            goto out;
        }
        job->result.bytes += p->enc;
        job->finished = job->handed_over = job->result.bytes;
        job->result.parts++;
    }
    /* The container's read out ends with "end". */
    if (!to_root && ((said = conn_line(&src)) == NULL || strcmp(said, "end") != 0)) {
        fail(job, g_strdup_printf(_("The copy %s could not be read, so it was not moved."), job->copy));
        goto out;
    }
    job->checking = GAUDIT_XS_CHECKING_FINISHED;
    said = conn_say(&dst, "finish\n") == 0 ? answer(job, &dst) : NULL;
    if (!said || strcmp(said, "done") != 0) {
        fail_with(job, said);
        goto out;
    }
    job->result.ok = TRUE;
out:
    if (m.parts)
        g_array_unref(m.parts);
    if (dirfd >= 0)
        close(dirfd);
    if (src.fd >= 0)
        conn_close(&src);
    conn_close(&dst);
}

static void thread_func(GTask *task, G_GNUC_UNUSED gpointer source, gpointer data,
                        G_GNUC_UNUSED GCancellable *cancel)
{
    if (((Job *)data)->move) {
        move_copy(data);
        g_task_return_boolean(task, TRUE);
        return;
    }
    Job *job = data;
    for (unsigned n = 0;; n++) {
        job->yielded = FALSE;
        write_copy(job);
        if (!job->yielded)
            break;
        if (n + 1 >= YIELD_MAX) {
            fail(job, g_strdup(_("The copy gave way to the backup too many times. It goes on from where it "
                                 "stopped the next time it is written.")));
            break;
        }
        /* Given way: what this attempt said is dropped, and the copy goes
         * on from its parts once the backup has run. */
        g_clear_pointer(&job->result.archive, g_free);
        g_clear_pointer(&job->result.missing, g_free);
        job->result.resumed = FALSE;
        job->mode = GAUDIT_XS_WRITE_RESUME;
        job->checking = GAUDIT_XS_CHECKING_RESUMED;
    }
    g_task_return_boolean(task, TRUE);
}

static void thread_done(G_GNUC_UNUSED GObject *source, G_GNUC_UNUSED GAsyncResult *res, gpointer data)
{
    Job *job = data;
    job->done(&job->result, job->data);
    job_free(job);
}

GauditXsWriting *gaudit_xs_write_start(const gaudit_xs_config *cfg, const char *uuid,
                                       GauditXsWriteMode mode, GauditXsWriteDone done, gpointer data)
{
    /* A child that ends early must not take this process with it. */
    signal(SIGPIPE, SIG_IGN);
    Job *job = g_new0(Job, 1);
    job->cfg = *cfg;
    job->uuid = g_strdup(uuid);
    job->keep = cfg->keep;
    job->mode = mode;
    job->checking = mode == GAUDIT_XS_WRITE_RESUME ? GAUDIT_XS_CHECKING_RESUMED : GAUDIT_XS_CHECKING_NONE;
    job->done = done;
    job->data = data;
    job_env(job);
    GTask *task = g_task_new(NULL, NULL, thread_done, job);
    g_task_set_task_data(task, job, NULL);
    g_task_run_in_thread(task, thread_func);
    g_object_unref(task);
    return job;
}

static GauditXsWriting *folder_start(const gaudit_xs_config *cfg, const char *folder, unsigned keep,
                                     const char *selection, GauditXsWriteDone done, gpointer data)
{
    signal(SIGPIPE, SIG_IGN);
    Job *job = g_new0(Job, 1);
    job->cfg = *cfg;
    job->uuid = g_strdup("0");
    job->folder = g_strdup(folder);
    job->keep = keep;
    if (selection != NULL)
        g_strlcpy(job->selection, selection, sizeof job->selection);
    /* An unfinished copy there is gone on with, else a new one; a position
     * filled is always a new one. */
    job->mode = selection != NULL ? GAUDIT_XS_WRITE_NEW : GAUDIT_XS_WRITE_RESUME;
    job->checking = GAUDIT_XS_CHECKING_RESUMED;
    job->done = done;
    job->data = data;
    job_env(job);
    GTask *task = g_task_new(NULL, NULL, thread_done, job);
    g_task_set_task_data(task, job, NULL);
    g_task_run_in_thread(task, thread_func);
    g_object_unref(task);
    return job;
}

GauditXsWriting *gaudit_xs_write_box_start(const gaudit_xs_config *cfg, GauditXsWriteDone done, gpointer data)
{
    signal(SIGPIPE, SIG_IGN);
    Job *job = g_new0(Job, 1);
    job->cfg = *cfg;
    job->uuid = g_strdup("0");
    job->box = TRUE;
    /* Staging holds the one copy under way: as many as there is room for,
     * and root's list says how many the container keeps. */
    job->keep = 0;
    job->mode = GAUDIT_XS_WRITE_RESUME;
    job->checking = GAUDIT_XS_CHECKING_RESUMED;
    job->done = done;
    job->data = data;
    job_env(job);
    GTask *task = g_task_new(NULL, NULL, thread_done, job);
    g_task_set_task_data(task, job, NULL);
    g_task_run_in_thread(task, thread_func);
    g_object_unref(task);
    return job;
}

GauditXsWriting *gaudit_xs_write_folder_start(const gaudit_xs_config *cfg, const char *folder, unsigned keep,
                                              GauditXsWriteDone done, gpointer data)
{
    return folder_start(cfg, folder, keep, NULL, done, data);
}

GauditXsWriting *gaudit_xs_move_start(const gaudit_xs_config *cfg, gboolean to_root, const char *folder,
                                      const char *copy, unsigned keep, GauditXsWriteDone done, gpointer data)
{
    signal(SIGPIPE, SIG_IGN);
    Job *job = g_new0(Job, 1);
    job->cfg = *cfg;
    job->uuid = g_strdup("0");
    job->folder = g_strdup(folder);
    job->copy = g_strdup(copy);
    job->move = to_root ? 1 : 2;
    job->keep = to_root ? 0 : keep;
    job->checking = GAUDIT_XS_CHECKING_NONE;
    job->done = done;
    job->data = data;
    job_env(job);
    GTask *task = g_task_new(NULL, NULL, thread_done, job);
    g_task_set_task_data(task, job, NULL);
    g_task_run_in_thread(task, thread_func);
    g_object_unref(task);
    return job;
}

void gaudit_xs_write_stop(GauditXsWriting *w)
{
    w->stop = 1;
}

GauditXsWriting *gaudit_xs_write_folder_fill(const gaudit_xs_config *cfg, const char *folder, unsigned keep,
                                             const char *selection, GauditXsWriteDone done, gpointer data)
{
    return folder_start(cfg, folder, keep, selection, done, data);
}
