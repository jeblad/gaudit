/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "backup" mode, as the user:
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
#include "json-read.h"
#include "probe-quote.h"
#include "gaudit/backend.h"

#include <dirent.h>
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
    /* The cloud folders, to see which a backup takes in. */
    static char cloud[GAUDIT_BK_CLOUD_DIRS_MAX][512];
    w.cloud_dirs = cloud;
    w.n_cloud_dirs = root[0] == '\0' ? gaudit_bk_cloud_dirs(home, cloud, GAUDIT_BK_CLOUD_DIRS_MAX) : 0;
    /* And what is mounted in the home folder. */
    static char net[GAUDIT_BK_CLOUD_DIRS_MAX][512], disk[GAUDIT_BK_CLOUD_DIRS_MAX][512];
    w.net_dirs = net;
    w.disk_dirs = disk;
    if (root[0] == '\0')
        gaudit_bk_home_mounts(home, NULL, net, &w.n_net_dirs, disk, &w.n_disk_dirs, GAUDIT_BK_CLOUD_DIRS_MAX);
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
            for (unsigned k = 0; k < sets[i].n_net; k++)
                if (gaudit_bk_format_mount(sent, sets[i].net[k], 0, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                    return 1;
            for (unsigned k = 0; k < sets[i].n_skipped; k++)
                if (gaudit_bk_format_mount(sent, sets[i].skipped[k], 1, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                    return 1;
            sent++;
        } else {
            more = 1;  /* not sent as it is: counted as not shown */
        }
    /* Whether what runs Pika's and Deja Dup's schedules starts at login,
     * for each way each is installed that has backups set up. */
    static const char *const timed_tools[] = { "pika", "dejadup" };
    static const char *const timed_apps[] = { "flatpak", "package" };
    for (size_t t = 0; t < sizeof timed_tools / sizeof timed_tools[0]; t++)
        for (size_t a = 0; a < sizeof timed_apps / sizeof timed_apps[0]; a++) {
            int has = 0;
            for (unsigned i = 0; i < n && !has; i++)
                has = strcmp(sets[i].tool, timed_tools[t]) == 0 && strcmp(sets[i].app, timed_apps[a]) == 0;
            int login = t == 0 ? gaudit_bk_pika_login(&w, timed_apps[a]) : gaudit_bk_dejadup_login(&w, timed_apps[a]);
            if (has && gaudit_bk_format_monitor(timed_tools[t], timed_apps[a], login, buf, sizeof buf) == 0
                && fputs(buf, out) < 0)
                return 1;
        }
    /* Vorta's profiles, from its own database through the Vorta collector:
     * backups like any other. When it cannot be read,
     * none are sent, and the report says Vorta's backups are not known. */
    int vorta = 0;
    for (unsigned i = 0; i < nt; i++)
        vorta |= strcmp(tools[i].id, "vorta") == 0;
#ifdef GAUDIT_VORTA_PROBE_PATH
    if (vorta && root[0] == '\0') {
        static char text[64 * 1024];
        if (gaudit_collector_run(GAUDIT_VORTA_PROBE_PATH, 10000, text, sizeof text) == GAUDIT_BACKEND_OK) {
            static gaudit_bk_set got[GAUDIT_BK_VORTA_MAX];
            unsigned ng = 0, ended = 0, np = 0;
            int bad = 0;
            /* Each profile's sources and exclusions, by
             * its position among those sent; its set, or -1. */
            static char src[GAUDIT_BK_VORTA_MAX][16][512], exc[GAUDIT_BK_VORTA_MAX][32][512];
            static char pat[GAUDIT_BK_VORTA_MAX][32][256];
            unsigned ns[GAUDIT_BK_VORTA_MAX] = { 0 }, nx[GAUDIT_BK_VORTA_MAX] = { 0 }, npt[GAUDIT_BK_VORTA_MAX] = { 0 };
            int set_of[GAUDIT_BK_VORTA_MAX];
            for (char *line = text, *next; line != NULL && *line != '\0' && !bad; line = next) {
                next = strchr(line, '\n');
                if (next != NULL)
                    *next++ = '\0';
                gaudit_bk_vorta v;
                unsigned profiles, pi;
                int ex;
                char t[512];
                if (!ended && gaudit_bk_parse_vorta(line, &v) == 0 && np < GAUDIT_BK_VORTA_MAX) {
                    set_of[np] = -1;
                    if (ng < GAUDIT_BK_VORTA_MAX && gaudit_bk_set_from_vorta(&v, root, home, now, &got[ng]) == 0)
                        set_of[np] = (int)ng++;
                    np++;
                } else if (!ended && gaudit_bk_parse_vorta_path(line, &ex, &pi, t, sizeof t) == 0 && pi + 1 == np) {
                    /* As Borg reads it: pp: and pf: a path; fm:, sh: and none a
                     * pattern against the path without its leading '/'; re:
                     * not followed here. */
                    if (!ex) {
                        if (ns[pi] < 16)
                            snprintf(src[pi][ns[pi]++], 512, "%s", t);
                    } else if (strncmp(t, "pp:", 3) == 0 || strncmp(t, "pf:", 3) == 0) {
                        if (nx[pi] < 32 && t[3] == '/')
                            snprintf(exc[pi][nx[pi]++], 512, "%s", t + 3);
                    } else if (strncmp(t, "re:", 3) != 0) {
                        const char *pt = strncmp(t, "fm:", 3) == 0 || strncmp(t, "sh:", 3) == 0 ? t + 3 : t;
                        while (*pt == '/')
                            pt++;
                        if (npt[pi] < 32 && *pt && strlen(pt) < 256)
                            snprintf(pat[pi][npt[pi]++], 256, "%.255s", pt);
                    }
                } else if (!ended && gaudit_bk_parse_vorta_end(line, &profiles) == 0) {
                    ended = 1;
                } else {
                    bad = 1;
                }
            }
            for (unsigned i = 0; ended && !bad && i < np; i++)
                if (set_of[i] >= 0)
                    gaudit_bk_cloud_cover(&w, &got[set_of[i]], src[i], ns[i], exc[i], nx[i], pat[i], npt[i], 0);
            /* Read: a Vorta with no backup has none, not unknown. And
             * whether Vorta, which runs its own schedule, starts at login,
             * for each way it is installed that has backups set up. */
            if (ended && !bad) {
                if (gaudit_bk_format_read("vorta", buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                    return 1;
                int login = gaudit_bk_vorta_login(&w);
                static const char *const vorta_apps[] = { "flatpak", "package" };
                for (size_t a = 0; a < sizeof vorta_apps / sizeof vorta_apps[0]; a++) {
                    int has = 0;
                    for (unsigned i = 0; i < ng && !has; i++)
                        has = strcmp(got[i].app, vorta_apps[a]) == 0;
                    if (has && gaudit_bk_format_monitor("vorta", vorta_apps[a], login, buf, sizeof buf) == 0
                        && fputs(buf, out) < 0)
                        return 1;
                }
            }
            for (unsigned i = 0; ended && !bad && i < ng; i++)
                if (sent >= GAUDIT_BK_SETS_MAX)
                    more = 1;  /* at most as many as the end line may count */
                else if (gaudit_bk_format_set(&got[i], buf, sizeof buf) == 0) {
                    if (fputs(buf, out) < 0)
                        return 1;
                    for (unsigned k = 0; k < got[i].n_cloud; k++)
                        if (gaudit_bk_format_cloud(sent, got[i].cloud[k], buf, sizeof buf) == 0
                            && fputs(buf, out) < 0)
                            return 1;
                    for (unsigned k = 0; k < got[i].n_net; k++)
                        if (gaudit_bk_format_mount(sent, got[i].net[k], 0, buf, sizeof buf) == 0
                            && fputs(buf, out) < 0)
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
    gaudit_bk_engine_line engines[GAUDIT_BK_ENGINES_MAX];
    unsigned ne = 0;
    if (gaudit_bk_engines(&w, engines, &ne) == 0)
        for (unsigned i = 0; i < ne; i++)
            if (gaudit_bk_format_engine(&engines[i], buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                return 1;
    gaudit_bk_own_line own;
    gaudit_bk_own_state(&w, &own);
    if (gaudit_bk_format_own(&own, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
        return 1;
    /* The secondary copies on external disks: the setup, and when each
     * disk last got a copy. */
    if (gaudit_xs_collect(home, "", now, out) != 0)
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

/* --- Cloud folders out of a backup --------------------------------- */

/* What may be left out of a backup: the cloud folders and the network
 * mounts under home, as the program finds them itself. Their number. */
static unsigned leave_out_dirs(const char *home, char dirs[][512])
{
    unsigned n = gaudit_bk_cloud_dirs(home, dirs, GAUDIT_BK_CLOUD_DIRS_MAX);
    static char net[GAUDIT_BK_CLOUD_DIRS_MAX][512], disk[GAUDIT_BK_CLOUD_DIRS_MAX][512];
    unsigned nn = 0, nd = 0;
    gaudit_bk_home_mounts(home, NULL, net, &nn, disk, &nd, GAUDIT_BK_CLOUD_DIRS_MAX);
    for (unsigned i = 0; i < nn && n < GAUDIT_BK_CLOUD_DIRS_MAX * 2; i++)
        memcpy(dirs[n++], net[i], 512);
    return n;
}

/* Whether a process runs a program of that name (its comm, 15 bytes). */
static int running(const char *comm)
{
    DIR *d = opendir("/proc");
    if (d == NULL)
        return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d)) != NULL) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9')
            continue;
        char path[64], name[32] = "";
        snprintf(path, sizeof path, "/proc/%.20s/comm", e->d_name);
        FILE *f = fopen(path, "re");
        if (f == NULL)
            continue;
        if (fgets(name, sizeof name, f) != NULL) {
            name[strcspn(name, "\n")] = '\0';
            found = strcmp(name, comm) == 0;
        }
        fclose(f);
    }
    closedir(d);
    return found;
}

static int out_done(const char *result, int count)
{
    printf("(bk-out (result \"%s\") (count %d))\n", result, count);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* gaudit-orchestrator backup cloud-out dejadup add|remove <path from home>...
 * Deja Dup as a Flatpak: its keyfile, the user's own regular file, never
 * through a link, written anew only while Deja Dup is not running; a
 * folder is added only when it is a cloud folder the program finds
 * itself; taken out only as the program writes it. */
static int deja_cloud_out(const char *home, int add, int n, char *rels[])
{
    if (n < 1 || n > GAUDIT_BK_CLOUD_DIRS_MAX)
        return 2;
    static char cloud[GAUDIT_BK_CLOUD_DIRS_MAX * 2][512];
    unsigned nc = add ? leave_out_dirs(home, cloud) : 0;
    for (int i = 0; i < n; i++) {
        if (rels[i][0] == '\0' || rels[i][0] == '/' || strstr(rels[i], "..") != NULL || strchr(rels[i], '\n'))
            return 2;
        if (add) {
            char full[1100];
            int known = 0;
            snprintf(full, sizeof full, "%s/%s", home, rels[i]);
            for (unsigned k = 0; k < nc && !known; k++)
                known = strcmp(cloud[k], full) == 0;
            if (!known)
                return out_done("not-cloud", 0);
        }
    }
    if (running("deja-dup"))
        return out_done("running", 0);
    char path[1300], tmp[1320];
    snprintf(path, sizeof path, "%s/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile", home);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_size > 65536) {
        if (fd >= 0)
            close(fd);
        return out_done("missing", 0);
    }
    static char text[65537], out[65536 + 8192];
    ssize_t len = read(fd, text, sizeof text - 1);
    close(fd);
    if (len < 0)
        return out_done("failed", 0);
    text[len] = '\0';
    int changed = gaudit_bk_deja_exclude(text, (const char *const *)rels, (unsigned)n, add, out, sizeof out);
    if (changed < 0)
        return out_done("failed", 0);
    if (changed == 0)
        return out_done(add ? "ok" : "changed", 0);
    snprintf(tmp, sizeof tmp, "%s.gaudit", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, st.st_mode & 0777);
    size_t ol = strlen(out);
    int ok = fd >= 0 && write(fd, out, ol) == (ssize_t)ol && fsync(fd) == 0;
    if (fd >= 0)
        close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return out_done("failed", 0);
    }
    return out_done("ok", changed);
}

/* gaudit-orchestrator backup cloud-out pika add|remove <path from home>...
 * Pika Backup's own file, an exception kept narrow:
 * only while Pika is not running (pika-backup; its monitor,
 * pika-backup-mon, runs always and writes its history, not this file),
 * only the exclude lists, a copy beside it first (backup.json.gaudit-before),
 * the new text read back as JSON with as many backups as before, then
 * renamed over it; as a Flatpak and installed natively alike. */
static int pika_one(const char *path, char *const *rels, int n, int add, int *changed)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_size > 1048576) {
        close(fd);
        return -1;
    }
    static char text[1048577], out[1048576 + 65536];
    ssize_t len = read(fd, text, sizeof text - 1);
    close(fd);
    if (len < 0)
        return -1;
    text[len] = '\0';
    int c = gaudit_bk_pika_exclude(text, (const char *const *)rels, (unsigned)n, add, out, sizeof out);
    if (c < 0)
        return -1;
    if (c == 0)
        return 0;
    gaudit_json *before = gaudit_json_parse(text, (size_t)len);
    gaudit_json *after = gaudit_json_parse(out, strlen(out));
    int same = before && after && gaudit_json_count(before, gaudit_json_root(before))
                                      == gaudit_json_count(after, gaudit_json_root(after));
    gaudit_json_free(before);
    gaudit_json_free(after);
    if (!same)
        return -1;
    char copy[1400], tmp[1400];
    snprintf(copy, sizeof copy, "%s.gaudit-before", path);
    snprintf(tmp, sizeof tmp, "%s.gaudit", path);
    size_t ol = strlen(out);
    int cfd = open(copy, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    int ok = cfd >= 0 && write(cfd, text, (size_t)len) == len && fsync(cfd) == 0;
    if (cfd >= 0)
        close(cfd);
    int tfd = ok ? open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, st.st_mode & 0777) : -1;
    ok = tfd >= 0 && write(tfd, out, ol) == (ssize_t)ol && fsync(tfd) == 0;
    if (tfd >= 0)
        close(tfd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    *changed += c;
    return 0;
}

/* gaudit-orchestrator backup cloud-out own add|remove <path from home>...
 * The program's own backup: its exclusion file, which its service reads
 * (a service written before it does not, and is to be applied again). */
static int own_cloud_out(const char *home, int add, int n, char *rels[])
{
    if (n < 1 || n > GAUDIT_BK_CLOUD_DIRS_MAX)
        return 2;
    static char cloud[GAUDIT_BK_CLOUD_DIRS_MAX * 2][512];
    unsigned nc = add ? leave_out_dirs(home, cloud) : 0;
    for (int i = 0; i < n; i++) {
        if (rels[i][0] == '\0' || rels[i][0] == '/' || strstr(rels[i], "..") != NULL || strchr(rels[i], '\n'))
            return 2;
        if (add) {
            char full[1100];
            int known = 0;
            snprintf(full, sizeof full, "%s/%s", home, rels[i]);
            for (unsigned k = 0; k < nc && !known; k++)
                known = strcmp(cloud[k], full) == 0;
            if (!known)
                return out_done("not-cloud", 0);
        }
    }
    char units[1300];
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);
    gaudit_bk_own o;
    if (gaudit_bk_own_find(units, &o) != 0 || (o.state != 1 && o.state != 2))
        return out_done("missing", 0);
    if (!o.exclude_file)
        return out_done("old-unit", 0);
    char dir[1300], path[1400], tmp[1420];
    snprintf(dir, sizeof dir, "%s/.config/gaudit", home);
    snprintf(path, sizeof path, "%s/" GAUDIT_BK_OWN_EXCLUDE, home);
    snprintf(tmp, sizeof tmp, "%s.gaudit", path);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return out_done("failed", 0);
    static char text[65537], out[65536 + 32768];
    ssize_t len = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_size > 65536
            || (len = read(fd, text, sizeof text - 1)) < 0) {
            close(fd);
            return out_done("failed", 0);
        }
        close(fd);
    } else if (errno != ENOENT) {
        return out_done("failed", 0);
    }
    text[len] = '\0';
    int changed = gaudit_bk_own_exclude(text, home, (const char *const *)rels, (unsigned)n, add, out, sizeof out);
    if (changed < 0)
        return out_done("failed", 0);
    if (changed == 0)
        return out_done(add ? "ok" : "changed", 0);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    size_t ol = strlen(out);
    int ok = fd >= 0 && write(fd, out, ol) == (ssize_t)ol && fsync(fd) == 0;
    if (fd >= 0)
        close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return out_done("failed", 0);
    }
    return out_done("ok", changed);
}

static int pika_cloud_out(const char *home, int add, int n, char *rels[])
{
    if (n < 1 || n > GAUDIT_BK_CLOUD_DIRS_MAX)
        return 2;
    static char cloud[GAUDIT_BK_CLOUD_DIRS_MAX * 2][512];
    unsigned nc = add ? leave_out_dirs(home, cloud) : 0;
    for (int i = 0; i < n; i++) {
        if (rels[i][0] == '\0' || rels[i][0] == '/' || strstr(rels[i], "..") != NULL || strchr(rels[i], '\n'))
            return 2;
        if (add) {
            char full[1100];
            int known = 0;
            snprintf(full, sizeof full, "%s/%s", home, rels[i]);
            for (unsigned k = 0; k < nc && !known; k++)
                known = strcmp(cloud[k], full) == 0;
            if (!known)
                return out_done("not-cloud", 0);
        }
    }
    if (running("pika-backup"))
        return out_done("running", 0);
    const char *where[] = { "/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json",
                            "/.config/pika-backup/backup.json" };
    int changed = 0, any = 0;
    for (size_t i = 0; i < sizeof where / sizeof where[0]; i++) {
        char path[1300];
        snprintf(path, sizeof path, "%s%s", home, where[i]);
        int r = pika_one(path, rels, n, add, &changed);
        if (r < 0)
            return out_done("failed", changed);
        any |= r == 0;
    }
    if (!any)
        return out_done("missing", 0);
    return out_done(changed > 0 || add ? "ok" : "changed", changed);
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
    /* Back Up Now: the program's own backup started at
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
    if (argc >= 6 && strcmp(argv[2], "cloud-out") == 0 && strcmp(argv[3], "own") == 0
        && (strcmp(argv[4], "add") == 0 || strcmp(argv[4], "remove") == 0))
        return own_cloud_out(pw->pw_dir, strcmp(argv[4], "add") == 0, argc - 5, argv + 5);
    if (argc >= 6 && strcmp(argv[2], "cloud-out") == 0 && strcmp(argv[3], "pika") == 0
        && (strcmp(argv[4], "add") == 0 || strcmp(argv[4], "remove") == 0))
        return pika_cloud_out(pw->pw_dir, strcmp(argv[4], "add") == 0, argc - 5, argv + 5);
    if (argc >= 6 && strcmp(argv[2], "cloud-out") == 0 && strcmp(argv[3], "dejadup") == 0
        && (strcmp(argv[4], "add") == 0 || strcmp(argv[4], "remove") == 0))
        return deja_cloud_out(pw->pw_dir, strcmp(argv[4], "add") == 0, argc - 5, argv + 5);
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
