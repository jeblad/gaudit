/* SPDX-License-Identifier: GPL-3.0-only */
#include "netguard-set.h"

#include "netguard.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define UNIT_DIR  "etc/systemd/system/"
#define DISP_DIR  "etc/NetworkManager/dispatcher.d/"

static const char *const units[] = { GAUDIT_NG_UNIT_BOOT, GAUDIT_NG_UNIT_SLEEP, GAUDIT_NG_UNIT_WAKE };
static const char *const unit_values[] = { "boot", "sleep", "wake" };
static const char *const links[] = {
    DISP_DIR GAUDIT_NG_DISPATCHER,
    DISP_DIR "pre-up.d/" GAUDIT_NG_DISPATCHER,
    DISP_DIR "pre-down.d/" GAUDIT_NG_DISPATCHER,
};
#define N_UNITS (sizeof units / sizeof units[0])
#define N_LINKS (sizeof links / sizeof links[0])

/* A program with a fixed argv and an environment of its own, its output to
 * /dev/null, stdin the text given (or /dev/null); its exit status, or -1. */
static int run(char *const argv[], const char *input)
{
    static char *const env[] = { (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", (char *)"LC_ALL=C", NULL };
    int in[2] = { -1, -1 };
    if (input != NULL && pipe2(in, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        if (input != NULL) {
            close(in[0]);
            close(in[1]);
        }
        return -1;
    }
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (null < 0 || dup2(input != NULL ? in[0] : null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    if (input != NULL) {
        close(in[0]);
        void (*old)(int) = signal(SIGPIPE, SIG_IGN);
        size_t len = strlen(input), done = 0;
        while (done < len) {
            ssize_t w = write(in[1], input + done, len - done);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0)
                break;
            done += (size_t)w;
        }
        close(in[1]);
        signal(SIGPIPE, old);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int systemctl(const char *path, const char *verb, const char *opt, const char *unit)
{
    if (path == NULL)
        return 0;
    char *argv[6];
    size_t n = 0;
    argv[n++] = (char *)path;
    argv[n++] = (char *)verb;
    if (opt != NULL)
        argv[n++] = (char *)opt;
    if (unit != NULL)
        argv[n++] = (char *)unit;
    argv[n] = NULL;
    return run(argv, NULL);
}

static int fine(gaudit_conf_result r)
{
    return r == GAUDIT_CONF_WRITTEN || r == GAUDIT_CONF_UNCHANGED || r == GAUDIT_CONF_REMOVED
        || r == GAUDIT_CONF_NOT_THERE;
}

/* The first result that was not fine, else the strongest of the rest. */
static gaudit_conf_result fold(gaudit_conf_result acc, gaudit_conf_result r)
{
    if (!fine(acc))
        return acc;
    if (!fine(r))
        return r;
    if (acc == GAUDIT_CONF_WRITTEN || r == GAUDIT_CONF_WRITTEN)
        return GAUDIT_CONF_WRITTEN;
    if (acc == GAUDIT_CONF_REMOVED || r == GAUDIT_CONF_REMOVED)
        return GAUDIT_CONF_REMOVED;
    if (acc == GAUDIT_CONF_UNCHANGED || r == GAUDIT_CONF_UNCHANGED)
        return GAUDIT_CONF_UNCHANGED;
    return GAUDIT_CONF_NOT_THERE;
}

/* A path relative to the root from an absolute one. */
static const char *relative(const char *abs)
{
    return abs[0] == '/' ? abs + 1 : abs;
}

/* env->root joined with rel, for the few plain calls (mkdir, rmdir). */
static int joined(const gaudit_conf_env *env, const char *rel, char *buf, size_t len)
{
    int n = snprintf(buf, len, "%s%s%s", env->root,
                     env->root[0] != '\0' && env->root[strlen(env->root) - 1] == '/' ? "" : "/", rel);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* The two lists: the full one root's alone (it says where the computer has
 * been, as NetworkManager's own connections do, which only root can read);
 * the public one for the page. */
static const struct { const char *path, *name, *values; mode_t mode; } lists[] = {
    { GAUDIT_NG_LIST_PATH, "places", "list", 0600 },
    { GAUDIT_NG_PUBLIC_PATH, "places.public", "public", 0644 },
};
#define N_LISTS (sizeof lists / sizeof lists[0])
#define LIST_MAX (64 * 1024)

/* A regular file of root's alone into buf, with its end; its length, or -1. */
static long slurp(const gaudit_conf_env *env, const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    long n = -1;
    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == env->owner
        && (st.st_mode & 022) == 0 && st.st_size >= 0 && (size_t)st.st_size < cap) {
        size_t used = 0;
        ssize_t r = 0;
        while (used < cap - 1 && ((r = read(fd, buf + used, cap - 1 - used)) > 0 || (r < 0 && errno == EINTR)))
            used += r > 0 ? (size_t)r : 0;
        if (r == 0) {
            buf[used] = '\0';
            n = (long)used;
        }
    }
    if (fd >= 0)
        close(fd);
    return n;
}

static void drop_aside(const gaudit_conf_env *env)
{
    char p[512];
    for (size_t i = 0; i < N_LISTS; i++) {
        char rel[128];
        snprintf(rel, sizeof rel, GAUDIT_NG_UNDO_DIR "/%s", lists[i].name);
        if (joined(env, rel, p, sizeof p) == 0)
            (void)unlink(p);
    }
    if (joined(env, GAUDIT_NG_UNDO_DIR, p, sizeof p) == 0)
        (void)rmdir(p);
}

/* Both lists as they stand, for undoing the switching off: only while both
 * are the program's own. Without them it is switched off all the same, and
 * cannot be undone. */
static void set_aside(const gaudit_conf_env *env)
{
    static char text[LIST_MAX];
    char p[512];
    struct stat st;
    for (size_t i = 0; i < N_LISTS; i++)
        if (gaudit_conf_owned(env, lists[i].path, NULL, NULL) != 1)
            return;  /* off already: what was set aside then stays */
    drop_aside(env);
    if (joined(env, GAUDIT_NG_UNDO_DIR, p, sizeof p) != 0 || mkdir(p, 0700) != 0 || lstat(p, &st) != 0
        || !S_ISDIR(st.st_mode) || st.st_uid != env->owner)
        return;
    for (size_t i = 0; i < N_LISTS; i++) {
        char rel[128];
        snprintf(rel, sizeof rel, GAUDIT_NG_UNDO_DIR "/%s", lists[i].name);
        long n = joined(env, lists[i].path, p, sizeof p) == 0 ? slurp(env, p, text, sizeof text) : -1;
        int fd = n >= 0 && joined(env, rel, p, sizeof p) == 0
                     ? open(p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
        int ok = fd >= 0 && write(fd, text, (size_t)n) == n;
        if (fd >= 0)
            close(fd);
        if (!ok) {
            drop_aside(env);
            return;
        }
    }
}

static gaudit_conf_result switch_on(const gaudit_conf_env *env, const char *program,
                                    const char *sctl, int restore)
{
    /* What was set aside, read whole before anything is written. */
    static char content[N_LISTS][LIST_MAX];
    size_t len[N_LISTS] = { 0 };
    for (size_t i = 0; restore && i < N_LISTS; i++) {
        char rel[128], p[512];
        snprintf(rel, sizeof rel, GAUDIT_NG_UNDO_DIR "/%s", lists[i].name);
        long n = joined(env, rel, p, sizeof p) == 0 ? slurp(env, p, content[i], LIST_MAX) : -1;
        if (n < 0)
            return GAUDIT_CONF_PRECONDITION;
        len[i] = (size_t)n;
    }
    char prog_rel[256], nft_rel[] = "usr/sbin/nft";
    if (snprintf(prog_rel, sizeof prog_rel, "%s", relative(program)) >= (int)sizeof prog_rel)
        return GAUDIT_CONF_ERROR;
    const gaudit_conf_expect needs[] = {
        { prog_rel, GAUDIT_EXPECT_PRESENT, NULL },
        { nft_rel, GAUDIT_EXPECT_PRESENT, NULL },
    };

    /* The list's folder: made root's if it is not there. conf-write checks
     * every folder on the way when it writes. */
    char dir[512];
    if (joined(env, "etc/gaudit", dir, sizeof dir) != 0)
        return GAUDIT_CONF_ERROR;
    if (mkdir(dir, 0755) != 0 && errno != EEXIST)
        return GAUDIT_CONF_UNSAFE;

    gaudit_conf_result acc = GAUDIT_CONF_NOT_THERE;
    /* The lists: kept when they are the program's already, else as they were
     * set aside, else empty. */
    for (size_t i = 0; i < N_LISTS && fine(acc); i++) {
        if (gaudit_conf_owned(env, lists[i].path, NULL, NULL) == 1) {
            acc = fold(acc, GAUDIT_CONF_UNCHANGED);
            continue;
        }
        gaudit_conf_plan lp = {
            .path = lists[i].path, .template_id = GAUDIT_NG_LIST_TEMPLATE, .values = lists[i].values,
            .content = restore ? content[i] : "", .len = len[i], .mode = lists[i].mode,
            .expect = needs, .n_expect = sizeof needs / sizeof needs[0],
        };
        acc = fold(acc, gaudit_conf_write(env, &lp));
    }
    if (!fine(acc))
        return acc;

    for (size_t i = 0; i < N_UNITS && fine(acc); i++) {
        char text[2048], path[256];
        int n = i == 0 ? gaudit_ng_unit_boot_text(program, text, sizeof text)
              : i == 1 ? gaudit_ng_unit_sleep_text(program, text, sizeof text)
                       : gaudit_ng_unit_wake_text(program, text, sizeof text);
        if (n < 0)
            return GAUDIT_CONF_ERROR;
        snprintf(path, sizeof path, UNIT_DIR "%s", units[i]);
        gaudit_conf_plan up = {
            .path = path, .template_id = GAUDIT_NG_TEMPLATE, .values = unit_values[i],
            .content = text, .len = (size_t)n, .mode = 0644,
            .expect = needs, .n_expect = sizeof needs / sizeof needs[0],
        };
        acc = fold(acc, gaudit_conf_write(env, &up));
    }
    for (size_t i = 0; i < N_LINKS && fine(acc); i++)
        acc = fold(acc, gaudit_conf_link(env, links[i], program, GAUDIT_NG_TEMPLATE, "dispatcher"));
    if (!fine(acc))
        return acc;

    /* Seen, switched on, and the network closed now: started, the boot
     * unit runs the program once and remains, so it does not run again
     * this boot. */
    if (systemctl(sctl, "daemon-reload", NULL, NULL) != 0)
        return GAUDIT_CONF_ERROR;
    for (size_t i = 0; i < N_UNITS; i++)
        if (systemctl(sctl, "enable", NULL, units[i]) != 0)
            return GAUDIT_CONF_ERROR;
    if (systemctl(sctl, "start", NULL, GAUDIT_NG_UNIT_BOOT) != 0)
        return GAUDIT_CONF_ERROR;
    /* With the places back, the computer may be at one of them now: looked
     * at as after a sleep, asking the router anew, and not waited for. */
    if (restore)
        (void)systemctl(sctl, "start", "--no-block", GAUDIT_NG_UNIT_WAKE);
    drop_aside(env);
    return acc;
}

static gaudit_conf_result switch_off(const gaudit_conf_env *env, const char *sctl,
                                     const char *nft)
{
    /* Stopped first, so nothing runs from files about to go. Not fatal:
     * units already gone or never enabled are fine. */
    for (size_t i = 0; i < N_UNITS; i++)
        (void)systemctl(sctl, "disable", "--now", units[i]);

    set_aside(env);
    gaudit_conf_result acc = GAUDIT_CONF_NOT_THERE;
    for (size_t i = 0; i < N_LINKS; i++)
        acc = fold(acc, gaudit_conf_remove(env, links[i]));
    for (size_t i = 0; i < N_UNITS; i++) {
        char path[256];
        snprintf(path, sizeof path, UNIT_DIR "%s", units[i]);
        acc = fold(acc, gaudit_conf_remove(env, path));
    }
    acc = fold(acc, gaudit_conf_remove(env, GAUDIT_NG_LIST_PATH));
    acc = fold(acc, gaudit_conf_remove(env, GAUDIT_NG_PUBLIC_PATH));
    (void)systemctl(sctl, "daemon-reload", NULL, NULL);

    /* The table taken away, whatever the program left. */
    if (nft != NULL) {
        char *argv[] = { (char *)nft, (char *)"-f", (char *)"-", NULL };
        if (run(argv, gaudit_ng_open_text()) != 0 && fine(acc))
            acc = GAUDIT_CONF_ERROR;
    }

    /* What the program kept under /run, and its folder in /etc when empty. */
    char p[512];
    if (joined(env, "run/gaudit/netguard", p, sizeof p) == 0)
        (void)unlink(p);
    if (joined(env, "run/gaudit/netguard.lock", p, sizeof p) == 0)
        (void)unlink(p);
    if (joined(env, "run/gaudit/netguard.tmp", p, sizeof p) == 0)
        (void)unlink(p);
    if (joined(env, "run/gaudit", p, sizeof p) == 0)
        (void)rmdir(p);
    if (joined(env, "etc/gaudit", p, sizeof p) == 0)
        (void)rmdir(p);
    return acc;
}

gaudit_conf_result gaudit_ng_set(const gaudit_conf_env *env, gaudit_ng_set_op op, const char *program,
                                 const char *sctl, const char *nft)
{
    if (env == NULL || env->root == NULL)
        return GAUDIT_CONF_ERROR;
    if (op != GAUDIT_NG_SET_OFF) {
        char probe[2048];
        if (program == NULL || gaudit_ng_unit_boot_text(program, probe, sizeof probe) < 0)
            return GAUDIT_CONF_ERROR;   /* not a plain absolute path */
        return switch_on(env, program, sctl, op == GAUDIT_NG_SET_RESTORE);
    }
    return switch_off(env, sctl, nft);
}
