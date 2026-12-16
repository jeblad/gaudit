/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-helper: privileged helper, started via pkexec.
 *
 *   gaudit-helper selftest | firewall | integrity | session
 *
 * Writes (helper-start ...) as soon as it runs as root, so the caller
 * knows the authorization went through. Then runs each check in its own
 * child process, reduced to what that check needs (sandbox.c), writes one
 * S-expression line per check on stdout, and ends with a (helper ...)
 * summary line.
 *
 *   selftest  the privileges the checks actually end up with, so the
 *             sandbox can be verified
 *   firewall  the nftables ruleset (root with CAP_NET_ADMIN only) and
 *             whether legacy iptables tables are loaded
 *   integrity every deb package's files against dpkg's md5sums (root with
 *             CAP_DAC_READ_SEARCH only, several threads, up to 15 minutes):
 *             up to 40 (integrity-file ...) lines, then (integrity ...)
 *   automatic-updates-on, automatic-updates-remove
 *             write or remove gAudit's own apt drop-in for automatic
 *             updates (root without any capability: the folders are
 *             root's own), only as conf-write.h allows: one
 *             (conf (template ...) (action ...) (result ...)) line
 *   ssh-brake-standard, -strict, ssh-brake-off: the SSH server's brake on repeated
 *             failed logins, as the program's own drop-in: one (conf ...) line
 *   netguard-on, netguard-off: switch gaudit-netguard on (its units, the
 *             dispatcher's links and an empty list of places, the network
 *             closed at once) or off again (netguard-set.h): one (conf ...) line
 *   netguard-restore: on again with the places as they were when it was
 *             switched off, its undo
 *   netguard-place-add home|known open|closed, netguard-place-remove <id>,
 *   netguard-place-set <id> open|closed: the installed gaudit-netguard,
 *             which reads the place itself, changes its list (in a session
 *             only, since they take arguments): one (conf ...) line
 *   xs-disk-add <uuid>, xs-disk-remove <uuid>, xs-off: the disks for
 *             secondary copies, kept from the account that asked
 *             (xs-set.h; in a session only, since they take an argument):
 *             one (conf ...) line
 *   xs-disk-wipe <uuid>: deletes the program's copies on such a disk, at
 *             the user's word, before it is taken out (xs-set.h): one
 *             (conf ...) line, action "wipe"
 *   xs-box-on <keep> <remote>, xs-box-off: the copies for the cloud kept
 *             by root, on with keep copies and the rclone remote they go
 *             to, or off (xs-set.h): one (conf ...) line, action "add" or
 *             "remove"
 *   xs-box-pool keep <n> | mark|unmark|delete <copy> <n>: their pool, at
 *             the user's word (xs-set.h): one (conf ...) line, action
 *             "pool"
 *   flatpak-auto-daily, -2days, -weekly, -2weeks, flatpak-auto-off
 *             set up, change or remove gAudit's own timer that updates
 *             every account's Flatpak apps (fp-auto-system.h; root, as
 *             with sudo, since systemctl is run): one (conf ...) line
 *   session   keeps the rights for more commands (one per line on stdin:
 *             a command name, or "quit") within the lease of lease.h, and
 *             ends with (helper-end (reason ...)): idle, cap, quit, eof or
 *             bad-command. An unknown command ends the session.
 *
 * Never translates output: it runs as root, and its output is a
 * language-neutral protocol. Verifying the signed manifest, inspecting the
 * other gaudit processes and the root-owned log come later. */
#include "config.h"

#include "apt.h"
#include "vendor-pkg.h"
#include "vendor.h"
#include "selfcheck.h"
#include "gaudit-local-session.h"
#include "manifest-keys.h"
#include "automatic.h"
#include "flatpak-auto.h"
#include "fp-auto-system.h"
#include "ssh-brake-set.h"
#include "netguard-set.h"
#include "disks.h"
#include "xs-set.h"
#include "upload.h"
#include "netguard.h"
#include "ssh-brake.h"
#include "integrity.h"
#include "lease.h"
#include "nft.h"
#include "sandbox.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define CHECK_TIMEOUT_MS 10000
#define MAX_CHECK_OUTPUT 4096

/* --- Running one check ---------------------------------------------------- */

typedef void (*check_fn)(void *ctx);

static long elapsed_ms(const struct timespec *start)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - start->tv_sec) * 1000L + (now.tv_nsec - start->tv_nsec) / 1000000L;
}

/* Fork, sandbox the child as spec says, run fn there with stdout on a pipe,
 * and collect less than len bytes within timeout_ms.
 * 0 on success (buf holds the output), -1 otherwise. */
static int run_check(const gaudit_sandbox *spec, check_fn fn, void *ctx, long timeout_ms,
                     char *buf, size_t len)
{
    int fds[2];
    if (len < 2 || pipe2(fds, O_CLOEXEC) != 0)
        return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        /* Child: nothing of the check runs before the sandbox is in place. */
        if (dup2(fds[1], STDOUT_FILENO) < 0
            || gaudit_sandbox_close_fds(-1) != 0
            || gaudit_sandbox_enter(spec) != 0)
            _exit(2);
        fn(ctx);
        _exit(fflush(stdout) == 0 ? 0 : 1);
    }

    close(fds[1]);
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    size_t used = 0;
    int failed = 0;
    for (;;) {
        long left = timeout_ms - elapsed_ms(&start);
        struct pollfd pfd = { .fd = fds[0], .events = POLLIN };
        int pr = left > 0 ? poll(&pfd, 1, (int)left) : 0;
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0) {
            failed = 1;  /* timeout */
            break;
        }
        ssize_t n = read(fds[0], buf + used, len - 1 - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            failed = 1;
            break;
        }
        if (n == 0)
            break;
        used += (size_t)n;
        if (used >= len - 1) {
            failed = 1;  /* more than any check may write */
            break;
        }
    }
    close(fds[0]);
    buf[used] = '\0';
    if (failed)
        kill(pid, SIGKILL);

    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return !failed && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* --- selftest ------------------------------------------------------------- */

static int seccomp_mode(void)
{
    FILE *f = fopen("/proc/self/status", "re");
    if (f == NULL)
        return -1;
    char line[256];
    int mode = -1;
    while (fgets(line, sizeof line, f) != NULL)
        if (sscanf(line, "Seccomp: %d", &mode) == 1)
            break;
    fclose(f);
    return mode;
}

static int open_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (dir == NULL)
        return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL)
        if (de->d_name[0] != '.')
            n++;
    closedir(dir);
    return n - 1;  /* the directory stream itself */
}

static void selftest(void *ctx)
{
    const char *variant = ctx;
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;
    getresuid(&ruid, &euid, &suid);
    getresgid(&rgid, &egid, &sgid);

    cap_t caps = cap_get_proc();
    char *caps_text = caps != NULL ? cap_to_text(caps, NULL) : NULL;

    int env = 0;
    for (char **e = environ; e != NULL && *e != NULL; e++)
        env++;

    errno = 0;
    int ptrace_blocked = ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1 && errno == EPERM;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    int network_blocked = sock < 0 && errno == EPERM;
    if (sock >= 0)
        close(sock);

    printf("(selftest (variant \"%s\") (ruid %u) (euid %u) (suid %u) (rgid %u) (egid %u)"
           " (caps \"%s\") (no-new-privs %d) (seccomp %d) (fds %d) (env %d)"
           " (ptrace-blocked %d) (network-blocked %d))\n",
           variant, (unsigned)ruid, (unsigned)euid, (unsigned)suid, (unsigned)rgid, (unsigned)egid,
           caps_text != NULL ? caps_text : "?", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0),
           seccomp_mode(), open_fds(), env, ptrace_blocked, network_blocked);
    cap_free(caps_text);
    cap_free(caps);
}

/* --- firewall ------------------------------------------------------------- */

/* Tables loaded in legacy iptables (x_tables), which nftables does not
 * show: a system using them would otherwise look unprotected. Lines in
 * /proc/net/ip{,6}_tables_names, which are absent when the legacy modules
 * are not loaded. */
static int legacy_tables(void)
{
    static const char *const files[] = { "/proc/net/ip_tables_names", "/proc/net/ip6_tables_names" };
    int n = 0;
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        FILE *f = fopen(files[i], "re");
        if (f == NULL)
            continue;
        char line[64];
        while (fgets(line, sizeof line, f) != NULL)
            if (line[0] != '\n')
                n++;
        fclose(f);
    }
    return n;
}

/* Whether the computer has an IPv6 address on anything but loopback, so
 * that other computers can reach it over IPv6 (a link-local address is
 * enough on the local network). /proc/net/if_inet6 lists one address per
 * line, the interface name last; it is absent without IPv6 in the kernel.
 * Read to its end, since files in /proc give no size. */
static int ipv6_used(void)
{
    FILE *f = fopen("/proc/net/if_inet6", "re");
    if (f == NULL)
        return 0;
    char line[256];
    int used = 0;
    while (!used && fgets(line, sizeof line, f) != NULL) {
        char addr[64], name[64];
        unsigned idx, plen, scope, flags;
        if (sscanf(line, "%63s %x %x %x %x %63s", addr, &idx, &plen, &scope, &flags, name) == 6
            && strcmp(name, "lo") != 0)
            used = 1;
    }
    fclose(f);
    return used;
}

static void firewall(void *ctx)
{
    (void)ctx;
    gaudit_nft_summary s;
    if (gaudit_nft_read(&s) != 0)
        _exit(1);  /* no line: the caller reports the check as failed */
    printf("(firewall (tables %u) (chains %u) (input-chains %u) (input-drop %u)"
           " (input-rules %u) (rules %u) (legacy %d) (ipv4 %u) (ipv6 %u) (ipv6-used %d)"
           " (unread %u) (dnat %u))\n",
           s.tables, s.chains, s.input_chains, s.input_drop, s.input_rules, s.rules,
           legacy_tables(), s.ipv4, s.ipv6, ipv6_used(), s.unread, s.dnat);
}

/* --- integrity ------------------------------------------------------------ */

#define INTEGRITY_SHOWN 40

static const char *const kind_names[] = { "changed", "missing", "unreadable" };

/* Printable ASCII only, '"' and '\\' escaped; 0 if it does not fit or has
 * anything else (the finding is then counted but not listed). */
static int quote(const char *in, char *out, size_t len)
{
    size_t n = 0;
    out[n++] = '"';
    for (const char *c = in; *c != '\0'; c++) {
        if (*c < 0x20 || *c > 0x7e || n + 3 >= len)
            return 0;
        if (*c == '"' || *c == '\\')
            out[n++] = '\\';
        out[n++] = *c;
    }
    out[n++] = '"';
    out[n] = '\0';
    return 1;
}

static void on_integrity(gaudit_integrity_kind kind, const char *package, const char *path,
                         void *ctx)
{
    unsigned *shown = ctx;
    char pkg[130], file[258];  /* what the receiving parsers accept */
    if (*shown >= INTEGRITY_SHOWN || !quote(package, pkg, sizeof pkg)
        || !quote(path, file, sizeof file))
        return;
    printf("(integrity-file (kind %s) (package %s) (path %s))\n", kind_names[kind], pkg, file);
    (*shown)++;
}

static void integrity(void *ctx)
{
    (void)ctx;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    /* Past about eight threads the disk sets the pace, not the CPU. */
    gaudit_integrity_paths paths = {
        .root = "", .info_dir = "/var/lib/dpkg/info", .diversions = "/var/lib/dpkg/diversions",
        .cfg_file = "/etc/dpkg/dpkg.cfg", .cfg_dir = "/etc/dpkg/dpkg.cfg.d",
        .threads = cpus < 1 ? 1 : cpus > 8 ? 8 : (unsigned)cpus,
    };
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    unsigned shown = 0;
    gaudit_integrity_result r;
    if (gaudit_integrity_scan(&paths, &r, on_integrity, &shown) != 0)
        _exit(1);
    printf("(integrity (packages %u) (files %lu) (checked %lu) (changed %lu) (missing %lu)"
           " (unreadable %lu) (excluded %lu) (diverted %lu) (bad-lines %lu) (megabytes %llu)"
           " (shown %u) (seconds %ld))\n",
           r.packages, r.files, r.checked, r.changed, r.missing, r.unreadable, r.excluded,
           r.diverted, r.bad_lines, r.bytes / 1000000, shown, elapsed_ms(&start) / 1000);
}

/* --- configuration -------------------------------------------------------- */

static const gaudit_conf_env system_env = { .root = "/", .register_dir = "var/lib/gaudit", .owner = 0 };

static void automatic_on(void *ctx)
{
    (void)ctx;
    printf("(conf (template \"%s\") (action \"on\") (result \"%s\"))\n", GAUDIT_AUTOMATIC_TEMPLATE,
           gaudit_conf_result_name(gaudit_automatic_updates_on(&system_env)));
}

static void automatic_remove(void *ctx)
{
    (void)ctx;
    printf("(conf (template \"%s\") (action \"remove\") (result \"%s\"))\n", GAUDIT_AUTOMATIC_TEMPLATE,
           gaudit_conf_result_name(gaudit_automatic_updates_remove(&system_env)));
}

/* Every account's Flatpak apps updated automatically, or not. */
static void flatpak_auto(void *ctx)
{
    const char *variant = ctx;
    const char *which = variant + strlen("flatpak-auto-");
    int off = strcmp(which, "off") == 0;
    int profile = off ? -1 : gaudit_fp_auto_from_id(which);
    gaudit_conf_result r = !off && profile < 0 ? GAUDIT_CONF_ERROR
                                               : gaudit_fp_auto_system_set(&system_env, profile,
                                                                           "/usr/bin/systemctl");
    printf("(conf (template \"%s\") (action \"%s\") (result \"%s\"))\n", GAUDIT_FP_AUTO_TEMPLATE,
           off ? "remove" : "on", gaudit_conf_result_name(r));
}

/* The SSH server's brake on repeated failed logins, or not. */
static void ssh_brake(void *ctx)
{
    const char *variant = ctx;
    const char *which = variant + strlen("ssh-brake-");
    int off = strcmp(which, "off") == 0;
    int profile = off ? -1 : gaudit_ssh_brake_from_id(which);
    gaudit_conf_result r = !off && profile < 0 ? GAUDIT_CONF_ERROR
                                               : gaudit_ssh_brake_set(&system_env, profile, "/usr/bin/systemctl");
    printf("(conf (template \"%s\") (action \"%s\") (result \"%s\"))\n", GAUDIT_SSH_BRAKE_TEMPLATE,
           off ? "remove" : "on", gaudit_conf_result_name(r));
}

/* gaudit-netguard switched on or off. The program is the installed one,
 * never one in a build tree: these units run it as root at every boot. */
static void netguard(void *ctx)
{
    const char *variant = ctx;
    gaudit_ng_set_op op = strcmp(variant, "netguard-on") == 0        ? GAUDIT_NG_SET_ON
                          : strcmp(variant, "netguard-restore") == 0 ? GAUDIT_NG_SET_RESTORE
                                                                     : GAUDIT_NG_SET_OFF;
    gaudit_conf_result r = gaudit_ng_set(&system_env, op, GAUDIT_PKGLIBEXECDIR "/gaudit-netguard",
                                         "/usr/bin/systemctl", "/usr/sbin/nft");
    printf("(conf (template \"%s\") (action \"%s\") (result \"%s\"))\n", GAUDIT_NG_TEMPLATE,
           op != GAUDIT_NG_SET_OFF ? "on" : "remove", gaudit_conf_result_name(r));
}

/* The list of places: the arguments checked when the command was read
 * (gaudit_ng_place_args_ok), the program run with a fixed argv and no
 * environment, its exit status the register's result (its own
 * PLACE_EXIT_BASE, 10, plus gaudit_conf_result). */
static char *netguard_args[2];
static size_t n_netguard_args;
static const char *netguard_command;

static void netguard_place(void *ctx)
{
    (void)ctx;
    const char *op = gaudit_ng_place_program_op(netguard_command);
    gaudit_conf_result r = GAUDIT_CONF_ERROR;
    if (op != NULL && gaudit_ng_place_args_ok(netguard_command, (const char *const *)netguard_args,
                                              n_netguard_args)) {
        char *argv[5] = { (char *)GAUDIT_PKGLIBEXECDIR "/gaudit-netguard", (char *)op, NULL, NULL, NULL };
        for (size_t i = 0; i < n_netguard_args; i++)
            argv[2 + i] = netguard_args[i];
        char *env[] = { NULL };
        pid_t pid = fork();
        if (pid == 0) {
            int null = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0)
                _exit(126);
            execve(argv[0], argv, env);
            _exit(127);
        }
        int status;
        if (pid > 0) {
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
                ;
            if (WIFEXITED(status) && WEXITSTATUS(status) >= 10
                && WEXITSTATUS(status) <= 10 + (int)GAUDIT_CONF_ERROR)
                r = (gaudit_conf_result)(WEXITSTATUS(status) - 10);
        }
    }
    printf("(conf (template \"%s\") (action \"%s\") (result \"%s\"))\n", GAUDIT_NG_LIST_TEMPLATE,
           gaudit_ng_place_action(netguard_command) != NULL ? gaudit_ng_place_action(netguard_command)
                                                            : "add",
           gaudit_conf_result_name(r));
}

/* The disks for secondary copies. The account is the one whose process
 * started the helper, as the kernel has it, never what it says. */
static char *xs_arg;
static const char *xs_command;
static long xs_account = -1;

static long asker_uid(pid_t pid)
{
    char path[64], buf[4096];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    const char *u = strstr(buf, "\nUid:\t");
    unsigned long real;
    return u != NULL && sscanf(u + 6, "%lu", &real) == 1 ? (long)real : -1;
}

static unsigned xs_box_keep;
static char *xs_box_remote;
static char *xs_pool_op, *xs_pool_folder;   /* xs-box-pool: keep|mark|unmark|delete, and the copy */
static const char *xs_pool_drops[XS_BOX_KEEP_MAX];   /* xs-box-pool set: the copies to go */
static char *xs_upload_op;   /* xs-box-upload: pause, resume or purge */
static size_t xs_pool_n_drops;

static void xs_disks_change(void *ctx)
{
    (void)ctx;
    if (strcmp(xs_command, "xs-box-upload") == 0) {
        gaudit_xs_upload_op op = strcmp(xs_upload_op, "pause") == 0    ? GAUDIT_XS_UPLOAD_PAUSE
                                 : strcmp(xs_upload_op, "resume") == 0 ? GAUDIT_XS_UPLOAD_RESUME
                                                                       : GAUDIT_XS_UPLOAD_PURGE;
        gaudit_conf_result u = xs_account <= 0 ? GAUDIT_CONF_ERROR
                               : gaudit_xs_box_upload(&system_env, (uid_t)xs_account, op,
                                                      GAUDIT_PKGLIBEXECDIR "/gaudit-xs-upload", "/usr/bin/systemctl");
        printf("(conf (template \"%s\") (action \"pool\") (result \"%s\"))\n", GAUDIT_XS_TEMPLATE,
               gaudit_conf_result_name(u));
        return;
    }
    if (strcmp(xs_command, "xs-box-pool") == 0 && strcmp(xs_pool_op, "set") == 0) {
        gaudit_conf_result p = xs_account <= 0 ? GAUDIT_CONF_ERROR
                               : gaudit_xs_box_pool_set(&system_env, (uid_t)xs_account, xs_box_keep, xs_pool_drops,
                                                        xs_pool_n_drops, GAUDIT_PKGLIBEXECDIR "/gaudit-xs-writer");
        printf("(conf (template \"%s\") (action \"pool\") (result \"%s\"))\n", GAUDIT_XS_TEMPLATE,
               gaudit_conf_result_name(p));
        return;
    }
    if (strcmp(xs_command, "xs-box-pool") == 0) {
        gaudit_xs_pool_op op = strcmp(xs_pool_op, "mark") == 0     ? GAUDIT_XS_POOL_MARK
                               : strcmp(xs_pool_op, "unmark") == 0 ? GAUDIT_XS_POOL_UNMARK
                               : strcmp(xs_pool_op, "delete") == 0 ? GAUDIT_XS_POOL_DELETE
                                                                    : GAUDIT_XS_POOL_KEEP;
        gaudit_conf_result p = xs_account <= 0 ? GAUDIT_CONF_ERROR
                               : gaudit_xs_box_pool(&system_env, (uid_t)xs_account, op, xs_pool_folder, xs_box_keep,
                                                    GAUDIT_PKGLIBEXECDIR "/gaudit-xs-writer");
        printf("(conf (template \"%s\") (action \"pool\") (result \"%s\"))\n", GAUDIT_XS_TEMPLATE,
               gaudit_conf_result_name(p));
        return;
    }
    if (strncmp(xs_command, "xs-box-", 7) == 0) {
        int on = strcmp(xs_command, "xs-box-on") == 0;
        gaudit_conf_result b = xs_account <= 0 ? GAUDIT_CONF_ERROR
                               : gaudit_xs_box(&system_env, (uid_t)xs_account, on ? xs_box_keep : 0, xs_box_remote,
                                               GAUDIT_PKGLIBEXECDIR "/gaudit-xs-writer",
                                               GAUDIT_PKGLIBEXECDIR "/gaudit-xs-upload", "/usr/bin/systemctl");
        printf("(conf (template \"%s\") (action \"%s\") (result \"%s\"))\n", GAUDIT_XS_TEMPLATE,
               on ? "add" : "remove", gaudit_conf_result_name(b));
        return;
    }
    if (strcmp(xs_command, "xs-disk-wipe") == 0) {
        gaudit_conf_result w = xs_account <= 0 ? GAUDIT_CONF_ERROR
                               : gaudit_xs_wipe((uid_t)xs_account, xs_arg, GAUDIT_PKGLIBEXECDIR "/gaudit-xs-writer");
        printf("(conf (template \"%s\") (action \"wipe\") (result \"%s\"))\n", GAUDIT_XS_TEMPLATE,
               gaudit_conf_result_name(w));
        return;
    }
    gaudit_xs_set_op op = strcmp(xs_command, "xs-disk-add") == 0      ? GAUDIT_XS_SET_ADD
                          : strcmp(xs_command, "xs-disk-remove") == 0 ? GAUDIT_XS_SET_REMOVE
                                                                       : GAUDIT_XS_SET_OFF;
    gaudit_conf_result r = xs_account <= 0 ? GAUDIT_CONF_ERROR
                           : gaudit_xs_set(&system_env, op, (uid_t)xs_account, xs_arg,
                                           GAUDIT_PKGLIBEXECDIR "/gaudit-xs-writer", "/usr/bin/systemctl",
                                           "/usr/bin/udevadm");
    printf("(conf (template \"%s\") (action \"%s\") (result \"%s\"))\n", GAUDIT_XS_TEMPLATE,
           op == GAUDIT_XS_SET_ADD ? "add" : "remove", gaudit_conf_result_name(r));
}

/* --- apt, on request ---------------------------------------------------- */

/* The arguments of a "reinstall" or "add-ppa" command, checked in apt.c
 * again before use. */
static char *exec_packages[GAUDIT_APT_MAX_PACKAGES];
static size_t n_exec_packages;

static void apt_exec(void *ctx)
{
    const char *op = ctx;
    int status = gaudit_apt_run(op, exec_packages, n_exec_packages);
    printf("(exec (op \"%s\") (status %d))\n", op, status < 0 ? 255 : status > 255 ? 255 : status);
}

/* --- A known vendor package, on request ---------------------------------- */

static const gaudit_vendor_env vendor_env = {
    .cache_dir = "/var/cache/gaudit/vendor",
    .keys_dir = GAUDIT_VENDOR_KEYS_DIR,
    .owner = 0,
#if GAUDIT_DEVELOPER_BUILD
    .check_key_owner = 0,  /* the build tree's key file */
#else
    .check_key_owner = 1,
#endif
    .sqv = "/usr/bin/sqv",
    .weak_policy = GAUDIT_VENDOR_KEYS_DIR "/sha1-only.toml",
    .dpkg_deb = "/usr/bin/dpkg-deb",
    .dpkg_query = "/usr/bin/dpkg-query",
    .dpkg = "/usr/bin/dpkg",
};

/* The arguments of "vendor-verify <id> <version> <path>" or
 * "vendor-install <id> [anyway]", checked when the command is read. */
static char *vendor_args[3];
static size_t n_vendor_args;

static void vendor_report(const char *action, const char *id, const gaudit_vendor_outcome *o)
{
    printf("(vendor (id \"%s\") (action \"%s\") (result \"%s\") (version \"%s\") (hash \"%s\"))\n",
           id, action, o->result, o->version, o->hash);
}

static void vendor_verify(void *ctx)
{
    (void)ctx;
    gaudit_vendor_outcome o;
    gaudit_vendor_verify(&vendor_env, vendor_args[0], vendor_args[1], vendor_args[2], &o);
    vendor_report("verify", vendor_args[0], &o);
}

static void vendor_install(void *ctx)
{
    (void)ctx;
    gaudit_vendor_outcome o;
    gaudit_vendor_install(&vendor_env, vendor_args[0],
                          n_vendor_args == 2 && strcmp(vendor_args[1], "anyway") == 0, &o);
    vendor_report("install", vendor_args[0], &o);
}

static int vendor_args_ok(const char *name)
{
    if (strcmp(name, "vendor-verify") == 0)
        return n_vendor_args == 3
               && gaudit_vendor_verify_args_ok(vendor_args[0], vendor_args[1], vendor_args[2]);
    return gaudit_vendor_find(vendor_args[0]) != NULL
           && (n_vendor_args == 1 || (n_vendor_args == 2 && strcmp(vendor_args[1], "anyway") == 0));
}

/* --- gAudit checking itself -------------------------------------------- */

/* Who asked: the helper's parent (pkexec runs the helper in its own place),
 * taken before anything else. */
static pid_t asker;

static void self_check(void *ctx)
{
    (void)ctx;
    gaudit_manifest_key keys[4];
    size_t n_keys = 0;
    for (size_t i = 0; gaudit_manifest_key_texts[i] != NULL && n_keys < 4; i++)
        if (gaudit_manifest_key_parse(gaudit_manifest_key_texts[i], &keys[n_keys]) == 0)
            n_keys++;
    static const char *const dirs[] = { GAUDIT_RULES_DIR, GAUDIT_VENDOR_KEYS_DIR, GAUDIT_PKGLIBEXECDIR };
#if GAUDIT_DEVELOPER_BUILD
    static const char *const code_dirs[] = { "/usr/", "/lib", GAUDIT_PREFIX "/", PROJECT_BINARY_DIR "/" };
#else
    static const char *const code_dirs[] = { "/usr/", "/lib" };
#endif
    mkdir("/var/lib/gaudit", 0755);
    gaudit_selfcheck_env env = {
        .manifest_path = GAUDIT_MANIFEST_PATH, .sig_path = GAUDIT_MANIFEST_PATH ".minisig",
        .keys = keys, .n_keys = n_keys, .min_version = GAUDIT_MANIFEST_MIN_VERSION,
        .state_file = "/var/lib/gaudit/manifest-version",
        .dirs = dirs, .n_dirs = sizeof dirs / sizeof dirs[0],
        .orchestrator = asker, .orchestrator_exe = GAUDIT_ORCHESTRATOR_PATH,
        .gui_exe = GAUDIT_SELF_GUI_PATH,
        .code_dirs = code_dirs, .n_code_dirs = sizeof code_dirs / sizeof code_dirs[0],
        .developer = GAUDIT_DEVELOPER_BUILD, .now = (int64_t)time(NULL),
    };
    gaudit_selfcheck(&env, stdout);
}

/* --- The root-owned log -------------------------------------------------- */

/* One line per command the helper ran, in a log only root can write, so
 * what the user's side keeps can be compared with it afterwards. Readable
 * by all: it names commands and counts, nothing private. */
static void log_command(long caller, const char *name, int ok, int failed)
{
    mkdir("/var/log/gaudit", 0755);
    int fd = open("/var/log/gaudit/helper.log",
                  O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0) {
        close(fd);
        return;
    }
    fchmod(fd, 0644);
    char when[32] = "";
    time_t now = time(NULL);
    struct tm tm;
    if (gmtime_r(&now, &tm) != NULL)
        strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    char line[256];
    int n = snprintf(line, sizeof line, "%s caller=%ld command=%s ok=%d failed=%d\n", when, caller,
                     name, ok, failed);
    if (n > 0 && (size_t)n < sizeof line && write(fd, line, (size_t)n) < 0) {
        /* nothing to do: the command's own result still goes to the caller */
    }
    close(fd);
}

/* --- main ----------------------------------------------------------------- */

/* PKEXEC_UID as set by pkexec, -1 if absent or not a plain number. Only
 * reported; never used to decide anything. */
static long caller_uid(void)
{
    const char *s = getenv("PKEXEC_UID");
    if (s == NULL || *s == '\0' || strlen(s) > 10)
        return -1;
    long v = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return -1;
        v = v * 10 + (*p - '0');
    }
    return v;
}

/* --- Commands ------------------------------------------------------------- */

typedef struct {
    const char *variant;
    gaudit_sandbox spec;
    check_fn fn;
    long timeout_ms;    /* 0: CHECK_TIMEOUT_MS */
    size_t max_output;  /* 0: MAX_CHECK_OUTPUT */
} check_def;

static const cap_value_t read_caps[] = { CAP_DAC_READ_SEARCH };
static const cap_value_t net_caps[] = { CAP_NET_ADMIN };

static const check_def selftest_checks[] = {
    { "nobody",          { .to_nobody = 1 },                                  selftest, 0, 0 },
    { "dac-read-search", { .to_nobody = 0, .caps = read_caps, .n_caps = 1 }, selftest, 0, 0 },
};
static const check_def firewall_checks[] = {
    { "firewall",        { .to_nobody = 0, .caps = net_caps, .n_caps = 1 },  firewall, 0, 0 },
};

/* Root, but no capability: writing in root's own folders needs none. */
static const check_def automatic_on_checks[] = {
    { "automatic-updates-on",     { .to_nobody = 0 }, automatic_on, 0, 0 },
};
static const check_def automatic_remove_checks[] = {
    { "automatic-updates-remove", { .to_nobody = 0 }, automatic_remove, 0, 0 },
};

/* Writing in root's folders, then systemctl: as with sudo. */
static const check_def fp_auto_daily_checks[] = { { "flatpak-auto-daily", { .unconfined = 1 }, flatpak_auto, 0, 0 } };
static const check_def fp_auto_2days_checks[] = { { "flatpak-auto-2days", { .unconfined = 1 }, flatpak_auto, 0, 0 } };
static const check_def fp_auto_weekly_checks[] = { { "flatpak-auto-weekly", { .unconfined = 1 }, flatpak_auto, 0, 0 } };
static const check_def fp_auto_2weeks_checks[] = { { "flatpak-auto-2weeks", { .unconfined = 1 }, flatpak_auto, 0, 0 } };
static const check_def fp_auto_off_checks[] = { { "flatpak-auto-off", { .unconfined = 1 }, flatpak_auto, 0, 0 } };

/* Writing in root's folders, then systemctl: as with sudo. */
static const check_def ssh_brake_standard_checks[] = { { "ssh-brake-standard", { .unconfined = 1 }, ssh_brake, 0, 0 } };
static const check_def ssh_brake_strict_checks[] = { { "ssh-brake-strict", { .unconfined = 1 }, ssh_brake, 0, 0 } };
static const check_def ssh_brake_off_checks[] = { { "ssh-brake-off", { .unconfined = 1 }, ssh_brake, 0, 0 } };

/* Writing in root's folders, then systemctl and nft: as with sudo. */
static const check_def netguard_on_checks[] = { { "netguard-on", { .unconfined = 1 }, netguard, 0, 0 } };
static const check_def netguard_restore_checks[] = { { "netguard-restore", { .unconfined = 1 }, netguard, 0, 0 } };
static const check_def netguard_off_checks[] = { { "netguard-off", { .unconfined = 1 }, netguard, 0, 0 } };

/* The program's own list, as root: it reads the place and asks the router
 * (a packet socket), writes through the register, then runs nft. */
static const check_def xs_checks[] = { { "xs-disks", { .unconfined = 1 }, xs_disks_change, 60 * 1000L, 0 } };
/* Deleting the copies on a slow stick can take a while. */
static const check_def xs_wipe_checks[] = {
    { "xs-disks", { .unconfined = 1 }, xs_disks_change, 10 * 60 * 1000L, 0 },
};
static const check_def netguard_place_checks[] = {
    { "netguard-place", { .unconfined = 1 }, netguard_place, 60 * 1000L, 0 },
};

static const check_def snap_disconnect_checks[] = {
    { "snap-disconnect", { .unconfined = 1 }, apt_exec, 5 * 60 * 1000L, 0 },
};

/* A system tool as root, as with sudo: no sandbox (apt needs the network,
 * every capability and its maintainer scripts). The operations are fixed
 * (apt.c), and an upgrade can take a long time. */
#define APT_TIMEOUT_MS (45 * 60 * 1000L)
static const check_def apt_update_checks[] = {
    { "apt-update",        { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def apt_upgrade_checks[] = {
    { "apt-upgrade",       { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def apt_upgrade_update_checks[] = {
    { "apt-upgrade-update", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def apt_timers_checks[] = {
    { "enable-apt-timers", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def apt_reinstall_checks[] = {
    { "reinstall",         { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def apt_add_ppa_checks[] = {
    { "add-ppa",           { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
/* The Firewall's: ufw and systemctl as root, as with sudo. */
#define FIREWALL_TIMEOUT_MS (2 * 60 * 1000L)
static const check_def minidlna_lock_checks[] = {
    { "minidlna-lock",     { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def minidlna_unlock_checks[] = {
    { "minidlna-unlock",   { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def nfs_lock_checks[] = {
    { "nfs-lock",          { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def nfs_unlock_checks[] = {
    { "nfs-unlock",        { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def vsftpd_lock_checks[] = {
    { "vsftpd-lock", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def vsftpd_unlock_checks[] = {
    { "vsftpd-unlock", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def proftpd_lock_checks[] = {
    { "proftpd-lock", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def proftpd_unlock_checks[] = {
    { "proftpd-unlock", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def pure_ftpd_lock_checks[] = {
    { "pure-ftpd-lock", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def pure_ftpd_unlock_checks[] = {
    { "pure-ftpd-unlock", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def service_lock_checks[] = {
    { "service-lock",      { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def service_unlock_checks[] = {
    { "service-unlock",    { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def install_gufw_checks[] = {
    { "install-gufw",      { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def freshclam_enable_checks[] = {
    { "freshclam-enable",  { .unconfined = 1 }, apt_exec, 5 * 60 * 1000L, 0 },
};
static const check_def install_clamtk_checks[] = {
    { "install-clamtk",    { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_clamd_checks[] = {
    { "install-clamav-daemon", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_clamav_checks[] = {
    { "install-clamav",    { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def ufw_unit_enable_checks[] = {
    { "ufw-unit-enable",   { .unconfined = 1 }, apt_exec, 5 * 60 * 1000L, 0 },
};
static const check_def install_ufw_checks[] = {
    { "install-ufw",       { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_firewalld_checks[] = {
    { "install-firewalld", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_vorta_checks[] = {
    { "install-vorta", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_deja_dup_checks[] = {
    { "install-deja-dup", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_restic_checks[] = {
    { "install-restic", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_duplicity_checks[] = {
    { "install-duplicity", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_deja_dup_duplicity_checks[] = {
    { "install-deja-dup-duplicity", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_borg_checks[] = {
    { "install-borgbackup", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def install_archivemount_checks[] = {
    { "install-archivemount", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def clamd_enable_checks[] = {
    { "clamd-enable",      { .unconfined = 1 }, apt_exec, 5 * 60 * 1000L, 0 },
};
static const check_def install_fwconfig_checks[] = {
    { "install-firewall-config", { .unconfined = 1 }, apt_exec, APT_TIMEOUT_MS, 0 },
};
static const check_def ufw_allow_ssh_checks[] = {
    { "ufw-allow-ssh",     { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def ufw_allow_kdeconnect_checks[] = {
    { "ufw-allow-kdeconnect", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def ufw_allow_syncthing_checks[] = {
    { "ufw-allow-syncthing", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def ufw_allow_gsconnect_tcp_checks[] = {
    { "ufw-allow-gsconnect-tcp", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def ufw_allow_gsconnect_udp_checks[] = {
    { "ufw-allow-gsconnect-udp", { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def ufw_enable_checks[] = {
    { "ufw-enable",        { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
static const check_def firewalld_enable_checks[] = {
    { "firewalld-enable",  { .unconfined = 1 }, apt_exec, FIREWALL_TIMEOUT_MS, 0 },
};
/* Copying the user's download needs to read their files; checking it runs
 * gpgv and dpkg-deb as root without other capabilities, in the sandbox.
 * Installing is apt, as root like any apt step. */
static const check_def vendor_verify_checks[] = {
    { "vendor-verify",  { .to_nobody = 0, .caps = read_caps, .n_caps = 1 }, vendor_verify,
      10 * 60 * 1000L, 0 },
};
/* Reading the orchestrator's and the GUI's environment and memory map
 * takes CAP_SYS_PTRACE (they are the user's); reading gAudit's files,
 * CAP_DAC_READ_SEARCH. */
static const cap_value_t self_caps[] = { CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH };
static const check_def self_check_checks[] = {
    { "self-check", { .to_nobody = 0, .caps = self_caps, .n_caps = 2 }, self_check,
      2 * 60 * 1000L, 16384 },
};
static const check_def vendor_install_checks[] = {
    { "vendor-install", { .unconfined = 1 }, vendor_install, APT_TIMEOUT_MS, 0 },
};

/* Reading every package file takes time: half a minute on a fast disk,
 * several minutes on a slow one. */
static const check_def integrity_checks[] = {
    { "integrity",       { .to_nobody = 0, .caps = read_caps, .n_caps = 1 }, integrity,
      15 * 60 * 1000L, 16384 },
};

static const struct {
    const char *name;
    const check_def *checks;
    size_t n_checks;
} commands[] = {
    { "selftest", selftest_checks, sizeof selftest_checks / sizeof selftest_checks[0] },
    { "firewall", firewall_checks, sizeof firewall_checks / sizeof firewall_checks[0] },
    { "integrity", integrity_checks, sizeof integrity_checks / sizeof integrity_checks[0] },
    { "automatic-updates-on", automatic_on_checks, 1 },
    { "automatic-updates-remove", automatic_remove_checks, 1 },
    { "apt-update", apt_update_checks, 1 },
    { "apt-upgrade", apt_upgrade_checks, 1 },
    { "apt-upgrade-update", apt_upgrade_update_checks, 1 },
    { "enable-apt-timers", apt_timers_checks, 1 },
    { "reinstall", apt_reinstall_checks, 1 },
    { "add-ppa", apt_add_ppa_checks, 1 },
    { "install-gufw", install_gufw_checks, 1 },
    { "minidlna-lock", minidlna_lock_checks, 1 },
    { "minidlna-unlock", minidlna_unlock_checks, 1 },
    { "nfs-lock", nfs_lock_checks, 1 },
    { "nfs-unlock", nfs_unlock_checks, 1 },
    { "service-lock", service_lock_checks, 1 },
    { "service-unlock", service_unlock_checks, 1 },
    { "vsftpd-lock", vsftpd_lock_checks, 1 },
    { "vsftpd-unlock", vsftpd_unlock_checks, 1 },
    { "proftpd-lock", proftpd_lock_checks, 1 },
    { "proftpd-unlock", proftpd_unlock_checks, 1 },
    { "pure-ftpd-lock", pure_ftpd_lock_checks, 1 },
    { "pure-ftpd-unlock", pure_ftpd_unlock_checks, 1 },
    { "install-firewall-config", install_fwconfig_checks, 1 },
    { "ufw-allow-ssh", ufw_allow_ssh_checks, 1 },
    { "ufw-allow-kdeconnect", ufw_allow_kdeconnect_checks, 1 },
    { "ufw-allow-syncthing", ufw_allow_syncthing_checks, 1 },
    { "ufw-allow-gsconnect-tcp", ufw_allow_gsconnect_tcp_checks, 1 },
    { "ufw-allow-gsconnect-udp", ufw_allow_gsconnect_udp_checks, 1 },
    { "ufw-enable", ufw_enable_checks, 1 },
    { "firewalld-enable", firewalld_enable_checks, 1 },
    { "vendor-verify", vendor_verify_checks, 1 },
    { "vendor-install", vendor_install_checks, 1 },
    { "self-check", self_check_checks, 1 },
    { "flatpak-auto-daily", fp_auto_daily_checks, 1 },
    { "flatpak-auto-2days", fp_auto_2days_checks, 1 },
    { "flatpak-auto-weekly", fp_auto_weekly_checks, 1 },
    { "flatpak-auto-2weeks", fp_auto_2weeks_checks, 1 },
    { "flatpak-auto-off", fp_auto_off_checks, 1 },
    { "ssh-brake-standard", ssh_brake_standard_checks, 1 },
    { "ssh-brake-strict", ssh_brake_strict_checks, 1 },
    { "ssh-brake-off", ssh_brake_off_checks, 1 },
    { "netguard-on", netguard_on_checks, 1 },
    { "netguard-off", netguard_off_checks, 1 },
    { "netguard-restore", netguard_restore_checks, 1 },
    { "netguard-place-add", netguard_place_checks, 1 },
    { "netguard-place-remove", netguard_place_checks, 1 },
    { "netguard-place-set", netguard_place_checks, 1 },
    { "xs-disk-add", xs_checks, 1 },
    { "xs-disk-remove", xs_checks, 1 },
    { "xs-off", xs_checks, 1 },
    { "xs-disk-wipe", xs_wipe_checks, 1 },
    { "xs-box-on", xs_checks, 1 },
    { "xs-box-off", xs_checks, 1 },
    { "xs-box-pool", xs_checks, 1 },
    { "xs-box-upload", xs_wipe_checks, 1 },   /* removing at the service can take a while */
    { "snap-disconnect", snap_disconnect_checks, 1 },
    { "freshclam-enable", freshclam_enable_checks, 1 },
    { "install-clamtk", install_clamtk_checks, 1 },
    { "install-clamav-daemon", install_clamd_checks, 1 },
    { "clamd-enable", clamd_enable_checks, 1 },
    { "install-borgbackup", install_borg_checks, 1 },
    { "install-archivemount", install_archivemount_checks, 1 },
    { "install-clamav", install_clamav_checks, 1 },
    { "install-ufw", install_ufw_checks, 1 },
    { "ufw-unit-enable", ufw_unit_enable_checks, 1 },
    { "install-firewalld", install_firewalld_checks, 1 },
    { "install-vorta", install_vorta_checks, 1 },
    { "install-deja-dup", install_deja_dup_checks, 1 },
    { "install-restic", install_restic_checks, 1 },
    { "install-duplicity", install_duplicity_checks, 1 },
    { "install-deja-dup-duplicity", install_deja_dup_duplicity_checks, 1 },
};

static int find_command(const char *name)
{
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++)
        if (strcmp(commands[i].name, name) == 0)
            return (int)i;
    return -1;
}

/* Runs every check of command i and ends with the (helper ...) summary.
 * 0 when all checks succeeded. */
static int run_command(int i, long caller)
{
    int ok = 0, failed = 0;
    for (size_t c = 0; c < commands[i].n_checks; c++) {
        const check_def *def = &commands[i].checks[c];
        size_t len = def->max_output > 0 ? def->max_output : MAX_CHECK_OUTPUT;
        char *out = malloc(len);
        if (out != NULL
            && run_check(&def->spec, def->fn, (void *)def->variant,
                         def->timeout_ms > 0 ? def->timeout_ms : CHECK_TIMEOUT_MS, out, len) == 0) {
            fputs(out, stdout);
            ok++;
        } else {
            failed++;
        }
        free(out);
    }
    log_command(caller, commands[i].name, ok, failed);
    printf("(helper (version 1) (caller %ld) (checks-ok %d) (checks-failed %d))\n",
           caller, ok, failed);
    return fflush(stdout) == 0 && failed == 0 ? 0 : 1;
}

/* --- Session ------------------------------------------------------------- */

/* A command and, for "reinstall" and "add-ppa" only, its arguments. */
#define MAX_COMMAND 4096

/* One command line from stdin within timeout_ms, without the newline.
 * 1: a line; 0: timeout; -1: end of input, error, or a line too long. */
static int read_command(char *line, size_t len, long long timeout_ms)
{
    static char buf[MAX_COMMAND];
    static size_t used;
    long long deadline = gaudit_lease_now() + timeout_ms;
    for (;;) {
        char *nl = memchr(buf, '\n', used);
        if (nl != NULL) {
            size_t n = (size_t)(nl - buf);
            if (n >= len)
                return -1;
            memcpy(line, buf, n);
            line[n] = '\0';
            used -= n + 1;
            memmove(buf, nl + 1, used);
            return 1;
        }
        if (used >= sizeof buf)
            return -1;
        long long left = deadline - gaudit_lease_now();
        if (left <= 0)
            return 0;
        struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
        int pr = poll(&pfd, 1, left > 60000 ? 60000 : (int)left);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr < 0)
            return -1;
        if (pr == 0)
            continue;  /* re-check the deadline on the boot clock */
        ssize_t n = read(STDIN_FILENO, buf + used, sizeof buf - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        used += (size_t)n;
    }
}

static int session(long caller)
{
    gaudit_lease lease;
    gaudit_lease_begin(&lease, gaudit_lease_now());
    const char *reason = "eof";
    int status = 0;
    for (;;) {
        long long wait_ms;
        gaudit_lease_state st = gaudit_lease_check(&lease, gaudit_lease_now(), &wait_ms);
        if (st != GAUDIT_LEASE_LIVE) {
            reason = st == GAUDIT_LEASE_CAP ? "cap" : "idle";
            break;
        }
        char line[MAX_COMMAND];
        int r = read_command(line, sizeof line, wait_ms);
        if (r == 0)
            continue;  /* the lease decides on the next round */
        if (r < 0) {
            reason = "eof";
            break;
        }
        if (strcmp(line, "quit") == 0) {
            reason = "quit";
            break;
        }
        /* "reinstall <package> ..." and "add-ppa <ppa>" are the only
         * commands with arguments: plain names of installed packages, or
         * a PPA the release upgrade switched off, checked here and again
         * before the tool is run. Anything else is a single word. */
        n_exec_packages = 0;
        n_vendor_args = 0;
        n_netguard_args = 0;
        xs_arg = NULL;
        char *save = NULL;
        char *name = strtok_r(line, " ", &save);
        int i = name != NULL ? find_command(name) : -1;
        /* A known vendor package: its own arguments, checked here and
         * again where they are used. */
        if (i >= 0 && (strcmp(name, "vendor-verify") == 0 || strcmp(name, "vendor-install") == 0)) {
            int bad_args = 0;
            for (char *arg = strtok_r(NULL, " ", &save); !bad_args && arg != NULL;
                 arg = strtok_r(NULL, " ", &save))
                bad_args = n_vendor_args >= 3 || !(vendor_args[n_vendor_args++] = arg);
            if (bad_args || n_vendor_args == 0 || !vendor_args_ok(name)) {
                reason = "bad-command";
                status = 1;
                break;
            }
            run_command(i, caller);
            gaudit_lease_renew(&lease, gaudit_lease_now());
            continue;
        }
        /* The list of places: its own arguments, checked here and in the
         * program again. */
        if (i >= 0 && strncmp(name, "netguard-place-", 15) == 0) {
            int bad_args = 0;
            for (char *arg = strtok_r(NULL, " ", &save); !bad_args && arg != NULL;
                 arg = strtok_r(NULL, " ", &save))
                bad_args = n_netguard_args >= 2 || !(netguard_args[n_netguard_args++] = arg);
            if (bad_args || !gaudit_ng_place_args_ok(name, (const char *const *)netguard_args,
                                                     n_netguard_args)) {
                reason = "bad-command";
                status = 1;
                break;
            }
            netguard_command = name;
            run_command(i, caller);
            gaudit_lease_renew(&lease, gaudit_lease_now());
            continue;
        }
        /* The uploader, while the copies are moved: pause, resume or purge. */
        if (i >= 0 && strcmp(name, "xs-box-upload") == 0) {
            xs_upload_op = strtok_r(NULL, " ", &save);
            if (xs_upload_op == NULL
                || (strcmp(xs_upload_op, "pause") != 0 && strcmp(xs_upload_op, "resume") != 0
                    && strcmp(xs_upload_op, "purge") != 0)
                || strtok_r(NULL, " ", &save) != NULL) {
                reason = "bad-command";
                status = 1;
                break;
            }
            xs_command = name;
            run_command(i, caller);
            gaudit_lease_renew(&lease, gaudit_lease_now());
            continue;
        }
        /* Their pool: keep and a number, or mark, unmark or delete, a
         * copy's folder and a number; checked again where it is used. */
        if (i >= 0 && strcmp(name, "xs-box-pool") == 0) {
            xs_pool_op = strtok_r(NULL, " ", &save);
            /* set <n> [copy ...]: root's pool put in line with the user's. */
            if (xs_pool_op != NULL && strcmp(xs_pool_op, "set") == 0) {
                char *num = strtok_r(NULL, " ", &save);
                int bad = num == NULL || strlen(num) != 1 || num[0] < '1' || num[0] > '4';
                xs_pool_n_drops = 0;
                for (char *f = strtok_r(NULL, " ", &save); !bad && f != NULL; f = strtok_r(NULL, " ", &save))
                    bad = xs_pool_n_drops >= XS_BOX_KEEP_MAX || !xs_box_folder_ok(f)
                          || !(xs_pool_drops[xs_pool_n_drops++] = f);
                if (bad) {
                    reason = "bad-command";
                    status = 1;
                    break;
                }
                xs_box_keep = (unsigned)(num[0] - '0');
                xs_command = name;
                run_command(i, caller);
                gaudit_lease_renew(&lease, gaudit_lease_now());
                continue;
            }
            int keep_op = xs_pool_op != NULL && strcmp(xs_pool_op, "keep") == 0;
            int folder_op = xs_pool_op != NULL && (strcmp(xs_pool_op, "mark") == 0 || strcmp(xs_pool_op, "unmark") == 0
                                                   || strcmp(xs_pool_op, "delete") == 0);
            xs_pool_folder = folder_op ? strtok_r(NULL, " ", &save) : NULL;
            char *num = strtok_r(NULL, " ", &save);
            if ((!keep_op && !folder_op) || (folder_op && (xs_pool_folder == NULL || !xs_box_folder_ok(xs_pool_folder)))
                || num == NULL || strlen(num) != 1 || num[0] < '1' || num[0] > '4'
                || strtok_r(NULL, " ", &save) != NULL) {
                reason = "bad-command";
                status = 1;
                break;
            }
            xs_box_keep = (unsigned)(num[0] - '0');
            xs_command = name;
            run_command(i, caller);
            gaudit_lease_renew(&lease, gaudit_lease_now());
            continue;
        }
        /* The copies for the cloud kept by root: a number and a remote, or
         * nothing; each checked again where it is used. */
        if (i >= 0 && strncmp(name, "xs-box-", 7) == 0) {
            int on = strcmp(name, "xs-box-on") == 0;
            char *keep = strtok_r(NULL, " ", &save);
            xs_box_remote = on ? strtok_r(NULL, " ", &save) : NULL;
            if ((on ? keep == NULL || xs_box_remote == NULL || strlen(keep) != 1 || keep[0] < '1' || keep[0] > '4'
                        || !xs_upload_remote_ok(xs_box_remote)
                    : keep != NULL)
                || strtok_r(NULL, " ", &save) != NULL) {
                reason = "bad-command";
                status = 1;
                break;
            }
            xs_box_keep = on ? (unsigned)(keep[0] - '0') : 0;
            xs_command = name;
            run_command(i, caller);
            gaudit_lease_renew(&lease, gaudit_lease_now());
            continue;
        }
        /* The disks for secondary copies: one UUID, or none for xs-off. */
        if (i >= 0 && strncmp(name, "xs-", 3) == 0) {
            xs_arg = strtok_r(NULL, " ", &save);
            int off = strcmp(name, "xs-off") == 0;
            if ((off ? xs_arg != NULL : xs_arg == NULL || !xs_uuid_ok(xs_arg)) || strtok_r(NULL, " ", &save) != NULL) {
                reason = "bad-command";
                status = 1;
                break;
            }
            xs_command = name;
            run_command(i, caller);
            gaudit_lease_renew(&lease, gaudit_lease_now());
            continue;
        }
        const gaudit_apt_op *op = i >= 0 ? gaudit_apt_op_find(name) : NULL;
        int bad = i < 0;
        for (char *arg = strtok_r(NULL, " ", &save); !bad && arg != NULL; arg = strtok_r(NULL, " ", &save))
            bad = op == NULL || op->args == GAUDIT_APT_ARGS_NONE
                  || n_exec_packages >= GAUDIT_APT_MAX_PACKAGES || !gaudit_apt_arg_ok(op, arg)
                  || !(exec_packages[n_exec_packages++] = arg);
        if (!bad && op != NULL
            && !gaudit_apt_op_args_ok(op, (const char *const *)exec_packages, n_exec_packages))
            bad = 1;
        if (bad) {
            reason = "bad-command";
            status = 1;
            break;
        }
        /* A run under way when the cap is reached may finish. */
        run_command(i, caller);
        gaudit_lease_renew(&lease, gaudit_lease_now());
    }
    /* Nothing checked for installing outlives the session. */
    gaudit_vendor_clean(&vendor_env);
    printf("(helper-end (reason \"%s\"))\n", reason);
    return fflush(stdout) == 0 ? status : 1;
}

/* --- main ----------------------------------------------------------------- */

int main(int argc, char *argv[])
{
    int cmd = argc == 2 ? find_command(argv[1]) : -1;
    /* Commands with arguments come only through a session. */
    if (cmd >= 0 && (strncmp(argv[1], "vendor-", 7) == 0 || strcmp(argv[1], "reinstall") == 0
                     || strcmp(argv[1], "add-ppa") == 0 || strncmp(argv[1], "ufw-allow-", 10) == 0
                     || strncmp(argv[1], "service-", 8) == 0
                     || strncmp(argv[1], "netguard-place-", 15) == 0 || strncmp(argv[1], "xs-", 3) == 0))
        cmd = -1;
    int is_session = argc == 2 && strcmp(argv[1], "session") == 0;
    if (cmd < 0 && !is_session) {
        fputs("usage: gaudit-helper selftest | firewall | integrity | automatic-updates-on"
              " | automatic-updates-remove | session\n", stderr);
        return 2;
    }
    if (getuid() != 0 || geteuid() != 0) {
        fputs("gaudit-helper: must run as root (through pkexec)\n", stderr);
        return 1;
    }

    asker = getppid();
    long caller = caller_uid();
    xs_account = asker_uid(asker);
    if (clearenv() != 0)
        return 1;
    umask(077);
    if (chdir("/") != 0)
        return 1;
    /* Nothing inherited beyond stdin (commands in a session), stdout (to
     * the caller) and stderr. */
    if (syscall(SYS_close_range, 3U, ~0U, 0) != 0)
        return 1;
    /* Never for a session of remote administration:
     * polkit's policy refuses one already; this holds where the policy is
     * not installed (a developer build) or was changed. The asker's own
     * session, by the kernel and logind, never by the environment. Before
     * helper-start, so the caller sees the run fail, not begin. */
    if (caller >= 0
        && gaudit_session_kind_of("/proc", "/run", asker, (uid_t)caller) == GAUDIT_SESSION_REMOTE) {
        fputs("gaudit-helper: refused in a remote session\n", stderr);
        return 1;
    }

    /* The lease in seconds, so the caller can show it; 0 0 for a single
     * command. */
    printf("(helper-start (version 1) (caller %ld) (idle %lld) (cap %lld))\n", caller,
           is_session ? GAUDIT_LEASE_IDLE_MS / 1000 : 0, is_session ? GAUDIT_LEASE_CAP_MS / 1000 : 0);
    if (fflush(stdout) != 0)
        return 1;
    return is_session ? session(caller) : run_command(cmd, caller);
}
