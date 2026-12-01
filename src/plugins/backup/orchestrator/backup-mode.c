/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "backup" mode, as the user (John, 2026-11-23):
 *
 *   backup quick                   the backups set up with the front ends
 *                                  installed, when each last succeeded and
 *                                  where it goes, the front ends, and the
 *                                  program's own backup (backup.h)
 *   backup targets                 the disks mounted now the page offers
 *   backup check <folder>          one folder chosen, the same way
 *   backup own <every> <keep> <target>
 *                                  the program's own backup set up (bk-own.h):
 *                                  the passphrase generated and kept in GNOME
 *                                  Keyring, the repository made, the timer
 *                                  written; "(bk-own-done (result ...))"
 *   backup own off                 its timer removed; the repository and the
 *                                  passphrase are kept, never deleted
 *
 * quick, targets and check read only; own changes only on the user's click. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "config.h"

#include "backup-mode.h"

#include "backup.h"
#include "bk-own.h"
#include "extstore.h"
#include "collector.h"
#include "probe-quote.h"
#include "gaudit/backend.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>

#include <pwd.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int gaudit_backup_collect(const char *root, const char *home, long long now, const char *pretend, FILE *out)
{
    gaudit_bk_where w = { .root = root, .home = home, .now = now, .pretend = pretend };
    /* The cloud folders, to see which a backup takes in (John, 2026-12-01). */
    static char cloud[GAUDIT_BK_CLOUD_DIRS_MAX][512];
    w.cloud_dirs = cloud;
    w.n_cloud_dirs = root[0] == '\0' ? gaudit_bk_cloud_dirs(home, cloud, GAUDIT_BK_CLOUD_DIRS_MAX) : 0;
    static gaudit_bk_set sets[GAUDIT_BK_SETS_MAX];
    gaudit_bk_tool tools[8];
    unsigned n = 0, nt = 0;
    int more = 0;
    if (gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) != 0)
        return 1;
    char buf[1600];
    unsigned sent = 0;
    for (unsigned i = 0; i < n; i++)
        if (gaudit_bk_format_set(&sets[i], buf, sizeof buf) == 0) {
            if (fputs(buf, out) < 0)
                return 1;
            for (unsigned k = 0; k < sets[i].n_cloud; k++)
                if (gaudit_bk_format_cloud(sent, sets[i].cloud[k], buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                    return 1;
            sent++;
        } else {
            more = 1;  /* not sent as it is: counted as not shown */
        }
    /* Vorta's profiles, from its own database through the Vorta collector
     * (John, 2026-11-30): backups like any other. When it cannot be read,
     * none are sent, and the report says Vorta's backups are not known. */
    int vorta = 0;
    for (unsigned i = 0; i < nt; i++)
        vorta |= strcmp(tools[i].id, "vorta") == 0;
#ifdef GAUDIT_VORTA_PROBE_PATH
    if (vorta && root[0] == '\0') {
        static char text[64 * 1024];
        if (gaudit_collector_run(GAUDIT_VORTA_PROBE_PATH, 10000, text, sizeof text) == GAUDIT_BACKEND_OK) {
            static gaudit_bk_set got[GAUDIT_BK_VORTA_MAX];
            unsigned ng = 0, ended = 0;
            int bad = 0;
            for (char *line = text, *next; line != NULL && *line != '\0' && !bad; line = next) {
                next = strchr(line, '\n');
                if (next != NULL)
                    *next++ = '\0';
                gaudit_bk_vorta v;
                unsigned profiles;
                if (!ended && gaudit_bk_parse_vorta(line, &v) == 0 && ng < GAUDIT_BK_VORTA_MAX) {
                    if (gaudit_bk_set_from_vorta(&v, root, home, now, &got[ng]) == 0)
                        ng++;
                } else if (!ended && gaudit_bk_parse_vorta_end(line, &profiles) == 0) {
                    ended = 1;
                } else {
                    bad = 1;
                }
            }
            for (unsigned i = 0; ended && !bad && i < ng; i++)
                if (sent >= GAUDIT_BK_SETS_MAX)
                    more = 1;  /* at most as many as the end line may count */
                else if (gaudit_bk_format_set(&got[i], buf, sizeof buf) == 0) {
                    if (fputs(buf, out) < 0)
                        return 1;
                    sent++;
                }
        }
    }
#else
    (void)vorta;
#endif
    for (unsigned i = 0; i < nt; i++)
        if (gaudit_bk_format_tool(&tools[i], buf, sizeof buf) == 0 && fputs(buf, out) < 0)
            return 1;
    gaudit_bk_own_line own;
    gaudit_bk_own_state(&w, &own);
    if (gaudit_bk_format_own(&own, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
        return 1;
    /* The secondary copies on external disks: the setup, and when each
     * disk last got a copy (John, 2026-12-01). */
    if (gaudit_xs_collect(home, now, out) != 0)
        return 1;
    if (gaudit_bk_format_end(sent, more, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

/* --- Targets ------------------------------------------------------------------------ */

static int target_line(const char *home, const char *path, FILE *out)
{
    struct stat st;
    struct statvfs vfs;
    if (!gaudit_bk_plain_path(path) || stat(path, &st) != 0 || !S_ISDIR(st.st_mode) || statvfs(path, &vfs) != 0)
        return 0;
    char quoted[512];
    const char *name = strrchr(path, '/') + 1;
    char qname[256];
    if (gaudit_probe_quote(quoted, sizeof quoted, path) != 0 || gaudit_probe_quote(qname, sizeof qname, name) != 0)
        return 0;
    unsigned long long free_mb = (unsigned long long)vfs.f_bavail * vfs.f_frsize / (1024 * 1024);
    return fprintf(out, "(bk-target (path %s) (name %s) (free-mb %llu) (disk %d) (writable %d))\n", quoted, qname,
                   free_mb, gaudit_bk_same_disk("", home, path), access(path, W_OK) == 0)
                   < 0
               ? -1
               : 1;
}

/* Mount points under /media/<user>, /run/media/<user> and /mnt: the disks
 * the user has, inside the computer or plugged in. */
static int targets(const char *home, const char *user, FILE *out)
{
    FILE *f = fopen("/proc/self/mounts", "re");
    if (f == NULL)
        return 1;
    char line[4096], media[300], run[300];
    snprintf(media, sizeof media, "/media/%s/", user);
    snprintf(run, sizeof run, "/run/media/%s/", user);
    unsigned n = 0;
    while (n < 32 && fgets(line, sizeof line, f) != NULL) {
        char dev[1024], raw[2048];
        if (sscanf(line, "%1023s %2047s", dev, raw) != 2)
            continue;
        /* Undo mountinfo's octal escapes (\040 for a space). */
        char mnt[2048];
        size_t o = 0;
        for (const char *p = raw; *p != '\0' && o + 1 < sizeof mnt; p++) {
            if (p[0] == '\\' && p[1] >= '0' && p[1] <= '3' && p[2] >= '0' && p[2] <= '7' && p[3] >= '0' && p[3] <= '7') {
                mnt[o++] = (char)((p[1] - '0') * 64 + (p[2] - '0') * 8 + (p[3] - '0'));
                p += 3;
            } else {
                mnt[o++] = *p;
            }
        }
        mnt[o] = '\0';
        if (strncmp(mnt, media, strlen(media)) != 0 && strncmp(mnt, run, strlen(run)) != 0
            && strncmp(mnt, "/mnt/", 5) != 0)
            continue;
        int r = target_line(home, mnt, out);
        if (r < 0) {
            fclose(f);
            return 1;
        }
        n += (unsigned)r;
    }
    fclose(f);
    fputs("(bk-targets-end)\n", out);
    return fflush(out) == 0 ? 0 : 1;
}

/* --- Setting up -------------------------------------------------------------------- */

/* argv as the user, with HOME, LC_ALL=C, XDG_RUNTIME_DIR and the session
 * bus worked out from the uid (secret-tool reaches the keyring over it),
 * BORG_REPO and BORG_PASSCOMMAND when given; input on stdin, or /dev/null.
 * Its exit status, or -1. */
static int run_as_user(char *const argv[], const char *home, unsigned uid, const char *repo, const char *token,
                       const char *input)
{
    int in[2] = { -1, -1 };
    if (input != NULL && pipe2(in, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char env_home[1100], env_run[64], env_bus[96], env_repo[300], env_pass[160];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        snprintf(env_run, sizeof env_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
        snprintf(env_bus, sizeof env_bus, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%u/bus", uid);
        char *env[8];
        size_t e = 0;
        env[e++] = env_home;
        env[e++] = (char *)"LC_ALL=C";
        env[e++] = env_run;
        env[e++] = env_bus;
        if (repo != NULL) {
            snprintf(env_repo, sizeof env_repo, "BORG_REPO=%s", repo);
            env[e++] = env_repo;
        }
        if (token != NULL) {
            snprintf(env_pass, sizeof env_pass, "BORG_PASSCOMMAND=/usr/bin/secret-tool lookup gaudit-borg %s", token);
            env[e++] = env_pass;
        }
        env[e] = NULL;
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(input != NULL ? in[0] : null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    if (input != NULL) {
        close(in[0]);
        size_t n = strlen(input);
        ssize_t w = write(in[1], input, n);
        close(in[1]);
        if (w != (ssize_t)n) {
            kill(pid, SIGKILL);
        }
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* n random bytes as hex, or as base64 without padding. */
static int random_text(size_t n, int hex, char *out, size_t len)
{
    unsigned char b[64];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (n > sizeof b || fd < 0 || read(fd, b, n) != (ssize_t)n) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    close(fd);
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    if (hex) {
        if (len < n * 2 + 1)
            return -1;
        for (size_t i = 0; i < n; i++)
            o += (size_t)snprintf(out + o, len - o, "%02x", b[i]);
    } else {
        for (size_t i = 0; i < n; i += 3) {
            unsigned v = (unsigned)b[i] << 16 | (i + 1 < n ? (unsigned)b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
            size_t chars = i + 2 < n ? 4 : i + 1 < n ? 3 : 2;
            for (size_t c = 0; c < chars; c++) {
                if (o + 1 >= len)
                    return -1;
                out[o++] = b64[v >> (18 - 6 * c) & 63];
            }
        }
        out[o] = '\0';
    }
    explicit_bzero(b, sizeof b);
    return 0;
}

static int user_systemctl(const char *home, unsigned uid, const char *verb, int now, const char *unit)
{
    char *argv[6];
    size_t n = 0;
    argv[n++] = (char *)"/usr/bin/systemctl";
    argv[n++] = (char *)"--user";
    argv[n++] = (char *)verb;
    if (now == 1)
        argv[n++] = (char *)"--now";
    else if (now == 2)
        argv[n++] = (char *)"--no-block";  /* started, not waited for */
    if (unit != NULL)
        argv[n++] = (char *)unit;
    argv[n] = NULL;
    return run_as_user(argv, home, uid, NULL, NULL, NULL);
}

static int done(FILE *out, const char *result)
{
    fprintf(out, "(bk-own-done (result \"%s\"))\n", result);
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_backup_own(const char *home, unsigned uid, int every, int keep, const char *target, FILE *out)
{
    char dir[1300];
    snprintf(dir, sizeof dir, "%s/.config/systemd/user", home);
    gaudit_bk_own have;
    gaudit_bk_own_find(dir, &have);
    char result[16];
    if (every < 0) {
        (void)user_systemctl(home, uid, "disable", 1, GAUDIT_BK_OWN_TIMER);
        int r = gaudit_bk_own_files(home, NULL, NULL, -1, -1, result, sizeof result);
        if (r == 0)
            (void)user_systemctl(home, uid, "daemon-reload", 0, NULL);
        return done(out, result);
    }
    struct stat st;
    char repo[256];
    if (!gaudit_bk_plain_path(target) || stat(target, &st) != 0 || !S_ISDIR(st.st_mode) || access(target, W_OK) != 0
        || snprintf(repo, sizeof repo, "%s/" GAUDIT_BK_OWN_REPO, target) >= (int)sizeof repo
        || !gaudit_bk_plain_path(repo))
        return done(out, "bad-target");
    if (access("/usr/bin/borg", X_OK) != 0 || access("/usr/bin/secret-tool", X_OK) != 0)
        return done(out, "no-borg");
    if (have.state == 3)
        return done(out, "foreign");
    char token[GAUDIT_BK_TOKEN_LEN + 1];
    int same_repo = (have.state == 1 || have.state == 2) && strcmp(have.repo, repo) == 0;
    if (same_repo) {
        snprintf(token, sizeof token, "%s", have.token);
    } else {
        /* A new repository: never over one that is there already, which may be
         * someone's backups. */
        if (lstat(repo, &st) == 0)
            return done(out, "exists");
        char pass[64];
        if (random_text(GAUDIT_BK_TOKEN_LEN / 2, 1, token, sizeof token) != 0 || random_text(32, 0, pass, sizeof pass) != 0)
            return done(out, "error");
        char label[320];
        snprintf(label, sizeof label, "--label=gAudit backup to %s", repo);
        char *store[] = { (char *)"/usr/bin/secret-tool", (char *)"store", label, (char *)"gaudit-borg", token, NULL };
        int r = run_as_user(store, home, uid, NULL, NULL, pass);
        explicit_bzero(pass, sizeof pass);
        if (r != 0)
            return done(out, "no-keyring");
        char *init[] = { (char *)"/usr/bin/borg", (char *)"init", (char *)"--encryption=repokey-blake2", NULL };
        if (run_as_user(init, home, uid, repo, token, NULL) != 0)
            return done(out, "init-failed");
    }
    if (gaudit_bk_own_files(home, repo, token, every, keep, result, sizeof result) != 0)
        return done(out, result);
    if (user_systemctl(home, uid, "daemon-reload", 0, NULL) != 0
        || user_systemctl(home, uid, "enable", 0, GAUDIT_BK_OWN_TIMER) != 0
        || user_systemctl(home, uid, "restart", 0, GAUDIT_BK_OWN_TIMER) != 0)
        return done(out, "error");
    return done(out, same_repo ? result : "made");
}

int gaudit_backup_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/' || pw->pw_name == NULL)
        return 2;
    if (argc == 3 && strcmp(argv[2], "quick") == 0) {
        const char *pretend = NULL;
#if GAUDIT_DEVELOPER_BUILD
        pretend = gaudit_capability_pretended();
#endif
        return gaudit_backup_collect("", pw->pw_dir, (long long)time(NULL), pretend, stdout);
    }
    /* Back Up Now (John, 2026-11-29): the program's own backup started at
     * once, only while it is the program's own. */
    if (argc == 3 && strcmp(argv[2], "now") == 0) {
        char dir[1300];
        snprintf(dir, sizeof dir, "%s/.config/systemd/user", pw->pw_dir);
        gaudit_bk_own have;
        gaudit_bk_own_find(dir, &have);
        const char *result = have.state != 1 && have.state != 2 ? "none"
            : user_systemctl(pw->pw_dir, (unsigned)getuid(), "start", 2, GAUDIT_BK_OWN_SERVICE) == 0 ? "started"
                                                                                                    : "failed";
        return done(stdout, result);
    }
    if (argc == 3 && strcmp(argv[2], "targets") == 0)
        return targets(pw->pw_dir, pw->pw_name, stdout);
    if (argc == 4 && strcmp(argv[2], "check") == 0) {
        if (target_line(pw->pw_dir, argv[3], stdout) < 0)
            return 1;
        fputs("(bk-targets-end)\n", stdout);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (argc == 4 && strcmp(argv[2], "own") == 0 && strcmp(argv[3], "off") == 0)
        return gaudit_backup_own(pw->pw_dir, (unsigned)getuid(), -1, -1, NULL, stdout);
    if (argc == 6 && strcmp(argv[2], "own") == 0) {
        int every = gaudit_bk_every_from_id(argv[3]), keep = gaudit_bk_keep_from_id(argv[4]);
        if (every < 0 || keep < 0)
            return 2;
        return gaudit_backup_own(pw->pw_dir, (unsigned)getuid(), every, keep, argv[5], stdout);
    }
    return 2;
}
