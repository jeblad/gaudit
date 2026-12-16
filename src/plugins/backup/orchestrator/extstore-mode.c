/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-orchestrator extstore: what the setup of copies to external disks
 * needs done as the user (see AGENTS.md, "A secondary
 * copy on external disks"). Plain C, no GLib; every program by its
 * absolute path, a fixed argv and an environment of its own.
 *
 *   extstore keygen          a new age key: (xs-key (public …) (secret …)),
 *                            the private key shown once by the page and
 *                            kept nowhere
 *   extstore secret <repo>   the repository's passphrase on stdin, stored
 *                            in the keyring under a new token and checked
 *                            with borg list: (xs-secret (result …) (token …))
 *   extstore disks           the removable disks mounted now: (xs-disk …)
 *   extstore setup           the setup file on stdin, checked, written,
 *                            and a unit for each of its disks: (xs-setup …) */
#include "config.h"

#include "extstore-mode.h"
#include "extstore.h"
#include "av-disks.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define AGE_KEYGEN "/usr/bin/age-keygen"
#define SECRET_TOOL "/usr/bin/secret-tool"
#define BORG "/usr/bin/borg"
#define SYSTEMCTL "/usr/bin/systemctl"
#define UNIT_MARK "# Written by gAudit: a copy to this disk is offered when it is put in."
#define INPUT_MAX (64 * 1024)
#define PASSPHRASE_MAX 1024

/* A string as an S-expression's quoted text: printable ASCII and UTF-8
 * kept, '"' and '\' escaped, anything else refused. */
static int quoted(FILE *out, const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p < 0x20 || *p == 0x7f)
            return -1;
    fputc('"', out);
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\')
            fputc('\\', out);
        fputc(*p, out);
    }
    fputc('"', out);
    return 0;
}

/* argv as the user, with the environment Borg and secret-tool need to
 * reach the keyring; input on stdin (or /dev/null), stdout kept in out
 * (at most size - 1 bytes, or thrown away). Its exit status, or -1. */
/* In the child: the environment Borg and secret-tool need to reach the
 * keyring, stdin and stdout as given (or /dev/null), then argv. */
static void child(char *const argv[], const char *home, const char *token, const char *repo_env, int in, int out)
{
    unsigned uid = (unsigned)getuid();
    char e_home[PATH_MAX + 8], e_run[64], e_bus[96], e_pass[160], e_repo[GAUDIT_XS_PATH_MAX + 16];
    snprintf(e_home, sizeof e_home, "HOME=%s", home);
    snprintf(e_run, sizeof e_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
    snprintf(e_bus, sizeof e_bus, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%u/bus", uid);
    char *env[8];
    size_t e = 0;
    env[e++] = e_home;
    env[e++] = (char *)"LC_ALL=C.UTF-8";
    env[e++] = (char *)"PATH=/usr/bin:/bin";
    env[e++] = e_run;
    env[e++] = e_bus;
    if (token) {
        snprintf(e_pass, sizeof e_pass, "BORG_PASSCOMMAND=%s lookup gaudit-borg %s", SECRET_TOOL, token);
        env[e++] = e_pass;
    }
    if (repo_env) {
        snprintf(e_repo, sizeof e_repo, "BORG_REPO=%s", repo_env);
        env[e++] = e_repo;
    }
    env[e] = NULL;
    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(in >= 0 ? in : null, STDIN_FILENO) < 0 ||
        dup2(out >= 0 ? out : null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
        _exit(126);
    execve(argv[0], argv, env);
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

/* argv as the user (child); input on stdin (or /dev/null), stdout kept in
 * out (at most size - 1 bytes, or thrown away). Its exit status, or -1. */
static int run(char *const argv[], const char *home, const char *token, const char *repo_env,
               const char *input, size_t input_len, char *out, size_t size)
{
    int in[2] = { -1, -1 }, o[2] = { -1, -1 };
    if ((input && pipe2(in, O_CLOEXEC) != 0) || (out && pipe2(o, O_CLOEXEC) != 0))
        return -1;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0)
        child(argv, home, token, repo_env, input ? in[0] : -1, out ? o[1] : -1);
    if (input) {
        close(in[0]);
        size_t done = 0;
        while (done < input_len) {
            ssize_t w = write(in[1], input + done, input_len - done);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0)
                break;
            done += (size_t)w;
        }
        close(in[1]);
    }
    if (out) {
        close(o[1]);
        size_t len = 0;
        ssize_t n;
        char sink[4096];
        while ((n = read(o[0], len < size - 1 ? out + len : sink,
                         len < size - 1 ? size - 1 - len : sizeof sink)) > 0 || (n < 0 && errno == EINTR))
            if (n > 0 && len < size - 1)
                len += (size_t)n;
        out[len] = '\0';
        close(o[0]);
    }
    return wait_for(pid);
}

/* argv as the user, its stdout one number per line, summed as it comes:
 * the listing of a large archive is too long to keep. -1 on anything else
 * than digits and newlines, or when it fails. */
static long long run_sum(char *const argv[], const char *home, const char *token)
{
    int o[2];
    if (pipe2(o, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0)
        child(argv, home, token, NULL, -1, o[1]);
    close(o[1]);
    long long sum = 0, v = 0;
    int bad = 0;
    char buf[16384];
    ssize_t n;
    while ((n = read(o[0], buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR)) {
        for (ssize_t i = 0; i < n && !bad; i++) {
            if (buf[i] >= '0' && buf[i] <= '9') {
                if (v > 100000000000000LL)
                    bad = 1;
                v = v * 10 + (buf[i] - '0');
            } else if (buf[i] == '\n') {
                if (sum > 1000000000000000000LL - v)
                    bad = 1;
                sum += v;
                v = 0;
            } else {
                bad = 1;
            }
        }
    }
    close(o[0]);
    int rc = wait_for(pid);
    return bad || v != 0 || rc != 0 ? -1 : sum;
}

static int read_stdin(char *buf, size_t size, size_t *len)
{
    *len = 0;
    ssize_t n;
    while ((n = read(STDIN_FILENO, buf + *len, size - *len)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0 && (*len += (size_t)n) == size)
            return -1;   /* too long */
    return n < 0 ? -1 : 0;
}

/* --- keygen ------------------------------------------------------------- */

static int keygen(const char *home)
{
    char out[1024], rec[GAUDIT_XS_RECIPIENT_LEN + 1], sec[GAUDIT_XS_SECRET_KEY_LEN + 1];
    char *argv[] = { (char *)AGE_KEYGEN, NULL };
    int rc = run(argv, home, NULL, NULL, NULL, 0, out, sizeof out);
    if (rc != 0 || gaudit_xs_keygen_parse(out, rec, sec) != 0) {
        explicit_bzero(out, sizeof out);
        puts(rc == 127 || access(AGE_KEYGEN, X_OK) != 0 ? "(xs-key (result \"missing\"))"
                                                        : "(xs-key (result \"failed\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    printf("(xs-key (result \"ok\") (public \"%s\") (secret \"%s\"))\n", rec, sec);
    explicit_bzero(out, sizeof out);
    explicit_bzero(sec, sizeof sec);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* --- secret ---------------------------------------------------------------- */

static int random_hex(char *out, size_t n_bytes)
{
    unsigned char b[32];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (n_bytes > sizeof b || fd < 0 || read(fd, b, n_bytes) != (ssize_t)n_bytes) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    close(fd);
    for (size_t i = 0; i < n_bytes; i++)
        snprintf(out + 2 * i, 3, "%02x", b[i]);
    return 0;
}

static int secret(const char *home, const char *repo)
{
    if (!gaudit_xs_path_ok(repo))
        return 2;
    char pass[PASSPHRASE_MAX + 2];
    size_t len;
    if (read_stdin(pass, sizeof pass - 1, &len) != 0) {
        explicit_bzero(pass, sizeof pass);
        puts("(xs-secret (result \"failed\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (len > 0 && pass[len - 1] == '\n')
        len--;
    if (len == 0 || memchr(pass, '\0', len) || memchr(pass, '\n', len)) {
        explicit_bzero(pass, sizeof pass);
        puts("(xs-secret (result \"empty\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    char token[GAUDIT_XS_SECRET_LEN + 1];
    if (random_hex(token, GAUDIT_XS_SECRET_LEN / 2) != 0) {
        explicit_bzero(pass, sizeof pass);
        return 1;
    }
    char *store[] = { (char *)SECRET_TOOL, (char *)"store",
                      (char *)"--label=gAudit: Borg repository for external copies",
                      (char *)"gaudit-borg", token, NULL };
    int rc = run(store, home, NULL, NULL, pass, len, NULL, 0);
    explicit_bzero(pass, sizeof pass);
    if (rc != 0) {
        puts(access(SECRET_TOOL, X_OK) != 0 ? "(xs-secret (result \"missing\"))"
                                            : "(xs-secret (result \"keyring\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    /* Checked at once: the passphrase must open the repository. */
    char out[256];
    char *list[] = { (char *)BORG, (char *)"list", (char *)"--last", (char *)"1",
                     (char *)"--format", (char *)"{archive}{NL}", (char *)repo, NULL };
    rc = run(list, home, token, NULL, NULL, 0, out, sizeof out);
    if (rc != 0) {
        char *clear[] = { (char *)SECRET_TOOL, (char *)"clear", (char *)"gaudit-borg", token, NULL };
        run(clear, home, NULL, NULL, NULL, 0, NULL, 0);
        printf("(xs-secret (result \"%s\"))\n", access(BORG, X_OK) != 0 ? "missing" : "wrong");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    printf("(xs-secret (result \"ok\") (token \"%s\"))\n", token);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* --- size ------------------------------------------------------------------- */

/* About how large a copy of the repository's newest archive is, for the
 * setup page to say what the copies will take at a cloud service. The
 * passphrase from the keyring by its token, as a copy is written. */
static int load(const char *home, gaudit_xs_config *cfg);

/* About how large a copy is: the newest archive's compressed size, or,
 * when the setup for this backup takes only some folders or leaves some
 * out, the files those give, as Borg lists them with the same patterns as
 * the copy (write.c), at the archive's own rate of compression. */
static int size(const char *home, const char *repo, const char *token)
{
    if (!gaudit_xs_path_ok(repo) || !gaudit_xs_secret_ok(token))
        return 2;
    static char out[256 * 1024];
    char *info[] = { (char *)BORG, (char *)"info", (char *)"--json", (char *)"--last", (char *)"1", (char *)repo, NULL };
    int rc = run(info, home, token, NULL, NULL, 0, out, sizeof out);
    long long bytes = rc == 0 ? gaudit_xs_info_size(out) : -1;
    long long original = rc == 0 ? gaudit_xs_info_number(out, "original_size") : -1;
    char name[128];
    static gaudit_xs_config cfg;
    if (bytes >= 0 && original > 0 && gaudit_xs_info_name(out, name, sizeof name) == 0 && load(home, &cfg) == 0
        && strcmp(cfg.repo, repo) == 0 && (cfg.n_includes > 0 || cfg.n_excludes > 0)) {
        static char args[2 * GAUDIT_XS_FOLDERS_MAX + 8][GAUDIT_XS_PATH_MAX + 16];
        char *list[2 * GAUDIT_XS_FOLDERS_MAX + 10];
        size_t n = 0;
        list[n++] = (char *)BORG;
        list[n++] = (char *)"list";
        list[n++] = (char *)"--format={size}{NL}";
        for (size_t i = 0; i < cfg.n_excludes; i++) {
            snprintf(args[n], sizeof args[n], "--exclude=pp:%s", cfg.excludes[i] + 1);
            list[n] = args[n];
            n++;
        }
        snprintf(args[n], sizeof args[n], "%s::%s", repo, name);
        list[n] = args[n];
        n++;
        for (size_t i = 0; i < cfg.n_includes; i++) {
            snprintf(args[n], sizeof args[n], "pp:%s", cfg.includes[i] + 1);
            list[n] = args[n];
            n++;
        }
        list[n] = NULL;
        long long sum = run_sum(list, home, token);
        /* At the archive's rate; a sum past it would be a fault. */
        bytes = sum < 0 || sum > original ? -1 : (long long)((double)sum * (double)bytes / (double)original);
    }
    if (bytes < 0)
        puts("(xs-size (result \"failed\"))");
    else
        printf("(xs-size (result \"ok\") (bytes %lld))\n", bytes);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* --- disks ------------------------------------------------------------------ */

/* The name of the link in a /dev/disk/by-* folder that leads to dev, or 0. */
static int link_to(const char *folder, const char *dev, char *out, size_t size)
{
    DIR *d = opendir(folder);
    if (!d)
        return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d))) {
        if (e->d_name[0] == '.')
            continue;
        char path[PATH_MAX], real[PATH_MAX];
        snprintf(path, sizeof path, "%s/%s", folder, e->d_name);
        if (realpath(path, real) && strcmp(real, dev) == 0 && strlen(e->d_name) < size) {
            /* udev escapes in labels (\x20 for a space) are undone */
            size_t o = 0;
            for (const char *p = e->d_name; *p && o + 1 < size; p++) {
                unsigned v;
                if (p[0] == '\\' && p[1] == 'x' && sscanf(p + 2, "%2x", &v) == 1) {
                    out[o++] = (char)v;
                    p += 3;
                } else {
                    out[o++] = *p;
                }
            }
            out[o] = '\0';
            found = 1;
        }
    }
    closedir(d);
    return found;
}

/* Whether a block device (sdc, sdc1) is removable: its disk says so, or
 * it hangs on USB. */
static int removable(const char *name)
{
    char sys[PATH_MAX], real[PATH_MAX];
    snprintf(sys, sizeof sys, "/sys/class/block/%s", name);
    if (!realpath(sys, real))
        return 0;
    if (strstr(real, "/usb"))
        return 1;
    char path[PATH_MAX + 32];
    snprintf(path, sizeof path, "%s/removable", real);
    FILE *f = fopen(path, "re");
    if (!f) {   /* a partition: its disk is the folder above */
        snprintf(path, sizeof path, "%s/../removable", real);
        f = fopen(path, "re");
    }
    int c = f ? fgetc(f) : 0;
    if (f)
        fclose(f);
    return c == '1';
}

static void unescape_octal(char *s)
{
    char *w = s;
    for (char *r = s; *r; r++) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '3' && r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 3;
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
}

int gaudit_extstore_each_disk(void (*fn)(const gaudit_extstore_disk *d, void *data), void *data)
{
    int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t cap = 1 << 20, len = 0;
    char *info = malloc(cap + 1);
    ssize_t n;
    while (info && len < cap && ((n = read(fd, info + len, cap - len)) > 0 || (n < 0 && errno == EINTR)))
        if (n > 0)
            len += (size_t)n;
    close(fd);
    if (!info)
        return -1;
    info[len] = '\0';
    int count = 0;
    char *save = NULL;
    for (char *line = strtok_r(info, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *sep = strstr(line, " - ");
        if (!sep)
            continue;
        *sep = '\0';
        char *fields[6] = { 0 }, *fs_save = NULL;
        int i = 0;
        for (char *f = strtok_r(line, " ", &fs_save); f && i < 6; f = strtok_r(NULL, " ", &fs_save))
            fields[i++] = f;
        char *as = NULL, *fstype = strtok_r(sep + 3, " ", &as), *source = fstype ? strtok_r(NULL, " ", &as) : NULL;
        if (i < 5 || !source || strncmp(source, "/dev/", 5) != 0)
            continue;
        unescape_octal(source);
        unescape_octal(fields[4]);
        char dev[PATH_MAX];
        if (!realpath(source, dev) || !removable(dev + 5))
            continue;
        char uuid[GAUDIT_XS_UUID_MAX + 1] = "", label[256] = "";
        if (!link_to("/dev/disk/by-uuid", dev, uuid, sizeof uuid) || !gaudit_xs_uuid_ok(uuid))
            continue;
        link_to("/dev/disk/by-label", dev, label, sizeof label);
        struct statvfs v;
        if (statvfs(fields[4], &v) != 0)
            continue;
        /* The device's own size, as sold, beside its filesystem's:
         * a disk without a volume name is named by it. */
        long long device = gaudit_av_device_size(dev + 5);
        gaudit_extstore_disk d = {
            .uuid = uuid, .label = label, .mount = fields[4], .fs = fstype,
            .size = (unsigned long long)v.f_blocks * v.f_frsize,
            .free = (unsigned long long)v.f_bavail * v.f_frsize,
            .readonly = (v.f_flag & ST_RDONLY) ? 1 : 0, .device_size = device > 0 ? device : 0,
        };
        fn(&d, data);
        count++;
    }
    free(info);
    return count;
}

static void print_disk(const gaudit_extstore_disk *d, void *data)
{
    (void)data;
    printf("(xs-disk (uuid \"%s\") (label ", d->uuid);
    if (quoted(stdout, d->label) != 0)
        fputs("\"\"", stdout);
    fputs(") (mount ", stdout);
    if (quoted(stdout, d->mount) != 0) {
        fputs("\"\"))\n", stdout);
        return;
    }
    printf(") (fs \"%s\") (size %llu) (free %llu) (readonly %d) (device-size %lld))\n", d->fs, d->size, d->free,
           d->readonly, d->device_size);
}

static int disks(void)
{
    int count = gaudit_extstore_each_disk(print_disk, NULL);
    if (count < 0)
        return 1;
    printf("(xs-disks-end (count %d))\n", count);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* --- setup ------------------------------------------------------------------ */

/* Writes path as .partial then renames, never through a link. */
static int write_file(const char *path, const char *text, size_t len, mode_t mode)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s.partial", path) >= (int)sizeof tmp)
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, text + done, len - done);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            break;
        done += (size_t)w;
    }
    int rc = done == len && fsync(fd) == 0 ? 0 : -1;
    close(fd);
    if (rc == 0)
        rc = rename(tmp, path);
    if (rc != 0)
        unlink(tmp);
    return rc;
}

/* 1 when a unit file there is the program's own (its first line), 0 when
 * there is none, -1 when it is someone else's or a link. */
static int unit_marked(const char *path, const char *mark)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    size_t len = strlen(mark);
    char head[128];
    ssize_t n = len < sizeof head ? read(fd, head, len) : -1;
    close(fd);
    return n == (ssize_t)len && memcmp(head, mark, len) == 0 ? 1 : -1;
}

static int unit_ours(const char *path)
{
    return unit_marked(path, UNIT_MARK);
}

/* 1 when the file at path is exactly text, 0 when there is none, -1 when
 * it is something else or a link. */
static int unit_exactly(const char *path, const char *text)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    size_t len = strlen(text);
    char have[2048];
    ssize_t n = len < sizeof have ? read(fd, have, sizeof have) : -1;
    close(fd);
    return n == (ssize_t)len && memcmp(have, text, len) == 0 ? 1 : -1;
}

/* The cloud folder's timer and service: written while a cloud folder is
 * chosen, taken away when not, each only while it is exactly the
 * program's text; want -1 only looks. 1 written or removed, 0 nothing to
 * do, -1 one of them is something else (then nothing is done). *had: the
 * timer is the program's. */
static int cloud_units(const char *units, int want, int *had)
{
    char timer[PATH_MAX + 64], service[PATH_MAX + 64], ttext[1024], stext[1024];
    snprintf(timer, sizeof timer, "%s/" GAUDIT_XS_CLOUD_UNIT ".timer", units);
    snprintf(service, sizeof service, "%s/" GAUDIT_XS_CLOUD_UNIT ".service", units);
    int tl = gaudit_xs_cloud_timer_text(ttext, sizeof ttext);
    int sl = gaudit_xs_cloud_service_text(GAUDIT_COPIES_PATH, stext, sizeof stext);
    if (tl < 0 || sl < 0)
        return -1;
    int t = unit_exactly(timer, ttext), s = unit_exactly(service, stext);
    *had = t == 1;
    if (t < 0 || s < 0)
        return -1;
    if (want < 0)
        return 0;   /* only looked */
    if (!want) {
        if (t)
            unlink(timer);
        if (s)
            unlink(service);
        return t || s;
    }
    if (t && s)
        return 0;
    if (write_file(service, stext, (size_t)sl, 0644) != 0 || write_file(timer, ttext, (size_t)tl, 0644) != 0)
        return -1;
    return 1;
}

static void systemctl(const char *home, const char *verb, const char *unit)
{
    char *argv[] = { (char *)SYSTEMCTL, (char *)"--user", (char *)verb, (char *)unit, NULL };
    if (!unit)
        argv[3] = NULL;
    run(argv, home, NULL, NULL, NULL, 0, NULL, 0);
}

/* enable or disable, and start or stop with it. */
static void systemctl_now(const char *home, const char *verb, const char *unit)
{
    char *argv[] = { (char *)SYSTEMCTL, (char *)"--user", (char *)verb, (char *)"--now", (char *)unit, NULL };
    run(argv, home, NULL, NULL, NULL, 0, NULL, 0);
}

/* The setup written, and a unit for each of its disks; units for disks no
 * longer in it taken away (the program's own only), and the cloud folder's
 * timer written or taken away. -1 when the setup could not be written, and
 * nothing else is done. */
static int apply(const char *home, const char *text, size_t len, const gaudit_xs_config *cfgp, unsigned *n_written,
                 unsigned *n_removed, unsigned *n_foreign)
{
    const gaudit_xs_config cfg = *cfgp;
    char dir[PATH_MAX], path[PATH_MAX], units[PATH_MAX];
    snprintf(dir, sizeof dir, "%s/.config/gaudit", home);
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);
    char sysd[PATH_MAX];
    snprintf(sysd, sizeof sysd, "%s/.config/systemd", home);
    if ((mkdir(dir, 0700) != 0 && errno != EEXIST) || gaudit_xs_config_path(home, path, sizeof path) < 0 ||
        write_file(path, text, len, 0600) != 0)
        return -1;
    mkdir(sysd, 0700);
    mkdir(units, 0700);

    /* A unit for each disk: new, the same, or the program's own replaced;
     * never one that is someone else's. */
    unsigned written = 0, foreign = 0;
    for (size_t i = 0; i < cfg.n_disks; i++) {
        char name[128], unit_path[PATH_MAX + 128], unit[2048];
        int ulen = gaudit_xs_unit_text(cfg.disks[i].uuid, GAUDIT_COPIES_PATH, unit, sizeof unit);
        if (gaudit_xs_unit_name(cfg.disks[i].uuid, name, sizeof name) < 0 || ulen < 0)
            continue;
        snprintf(unit_path, sizeof unit_path, "%s/%s", units, name);
        if (unit_ours(unit_path) < 0) {
            foreign++;
            continue;
        }
        if (write_file(unit_path, unit, (size_t)ulen, 0644) == 0)
            written++;
    }
    /* Units for disks no longer in the setup: the program's own only. */
    DIR *d = opendir(units);
    char gone[GAUDIT_XS_DISKS_MAX * 4][128];
    unsigned n_gone = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) && n_gone < sizeof gone / sizeof gone[0]) {
            const char *u = e->d_name;
            size_t l = strlen(u);
            if (strncmp(u, "gaudit-extstore-", 16) != 0 || l < 24 || strcmp(u + l - 8, ".service") != 0 ||
                l >= sizeof gone[0])
                continue;
            char uuid[GAUDIT_XS_UUID_MAX + 1];
            size_t ul = l - 16 - 8;
            if (ul > GAUDIT_XS_UUID_MAX)
                continue;
            memcpy(uuid, u + 16, ul);
            uuid[ul] = '\0';
            char p[PATH_MAX + 256];
            snprintf(p, sizeof p, "%s/%s", units, u);
            if (gaudit_xs_find(&cfg, uuid) < 0 && unit_ours(p) == 1)
                memcpy(gone[n_gone++], u, l + 1);
        }
        closedir(d);
    }
    for (unsigned i = 0; i < n_gone; i++) {
        char p[PATH_MAX + 128];
        systemctl(home, "disable", gone[i]);
        snprintf(p, sizeof p, "%s/%s", units, gone[i]);
        unlink(p);
    }
    /* The cloud folder's timer, stopped before its files go. */
    int cloud_had = 0;
    if (!cfg.cloud[0] && cloud_units(units, -1, &cloud_had) == 0 && cloud_had)
        systemctl_now(home, "disable", GAUDIT_XS_CLOUD_UNIT ".timer");
    int cloud = cloud_units(units, cfg.cloud[0] != '\0', &cloud_had);
    if (cloud < 0)
        foreign++;
    else if (cloud > 0 && !cfg.cloud[0])
        n_gone++;
    else if (cloud > 0)
        written++;
    systemctl(home, "daemon-reload", NULL);
    for (size_t i = 0; i < cfg.n_disks; i++) {
        char name[128];
        if (gaudit_xs_unit_name(cfg.disks[i].uuid, name, sizeof name) >= 0)
            systemctl(home, "enable", name);
    }
    if (cfg.cloud[0] && cloud >= 0)
        systemctl_now(home, "enable", GAUDIT_XS_CLOUD_UNIT ".timer");
    *n_written = written;
    *n_removed = n_gone;
    *n_foreign = foreign;
    return 0;
}

static int setup(const char *home)
{
    static char text[INPUT_MAX + 1];
    size_t len;
    gaudit_xs_config cfg;
    unsigned bad, written, removed, foreign;
    if (read_stdin(text, INPUT_MAX, &len) != 0 || gaudit_xs_parse(text, len, &cfg, &bad) != 0) {
        puts("(xs-setup (result \"invalid\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (apply(home, text, len, &cfg, &written, &removed, &foreign) != 0) {
        puts("(xs-setup (result \"config\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    printf("(xs-setup (result \"ok\") (units %u) (removed %u) (foreign %u))\n", written, removed, foreign);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* The setup as it is, read strictly; -1 when there is none or it is not
 * the program's format. */
static int load(const char *home, gaudit_xs_config *cfg)
{
    char path[PATH_MAX];
    static char text[INPUT_MAX + 1];
    unsigned bad;
    if (gaudit_xs_config_path(home, path, sizeof path) < 0)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t len = 0;
    ssize_t n;
    while (len < INPUT_MAX && (n = read(fd, text + len, INPUT_MAX - len)) > 0)
        len += (size_t)n;
    close(fd);
    return len < INPUT_MAX && gaudit_xs_parse(text, len, cfg, &bad) == 0 ? 0 : -1;
}

static int disk_done(const char *result)
{
    printf("(xs-disk-done (result \"%s\"))\n", result);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* A volume name the setup can keep: the disk's own when it is one, else a
 * letter of the suggested names not in use (DISK_A, DISK_B …). */
static void keepable_name(const gaudit_xs_config *cfg, const char *label, char *out, size_t size)
{
    if (label != NULL && gaudit_xs_name_ok(label)) {
        snprintf(out, size, "%s", label);
        return;
    }
    for (char c = 'A'; c <= 'Z'; c++) {
        int used = 0;
        snprintf(out, size, "DISK_%c", c);
        for (size_t i = 0; i < cfg->n_disks && !used; i++)
            used = strcmp(cfg->disks[i].name, out) == 0;
        if (!used)
            return;
    }
}

/* gaudit-orchestrator extstore disk add|remove|name <uuid> [text]
 * A disk of the setup, changed in the report: added last in the rotation
 * (text: its volume name), taken out (never the last one: switching the
 * copies off is the setup page's), or named (text: the user's own name,
 * kept with Antivirus' names for the disks, none taking it away). The
 * rotation follows the number of disks by itself. Copies on a disk taken
 * out are left on it. */
static int disk_change(const char *home, const char *act, const char *uuid, const char *text)
{
    gaudit_xs_config cfg;
    if (!gaudit_xs_uuid_ok(uuid) || !gaudit_av_label_ok(text))
        return 2;
    if (load(home, &cfg) != 0)
        return disk_done("no-setup");
    int at = gaudit_xs_find(&cfg, uuid);
    if (strcmp(act, "name") == 0) {
        if (at < 0)
            return disk_done("missing");
        int r = gaudit_av_known_set(home, uuid, NULL, text, 1);
        return disk_done(r == 0 ? "ok" : r == 1 ? "unchanged" : "failed");
    }
    if (strcmp(act, "add") == 0) {
        if (at >= 0)
            return disk_done("unchanged");
        if (cfg.n_disks >= GAUDIT_XS_DISKS_MAX)
            return disk_done("full");
        gaudit_xs_disk *d = &cfg.disks[cfg.n_disks];
        snprintf(d->uuid, sizeof d->uuid, "%s", uuid);
        keepable_name(&cfg, text, d->name, sizeof d->name);
        cfg.n_disks++;
    } else if (strcmp(act, "remove") == 0) {
        if (at < 0)
            return disk_done("unchanged");
        /* The last disk only while a cloud folder takes the copies. */
        if (cfg.n_disks <= 1 && cfg.cloud[0] == '\0')
            return disk_done("last");
        memmove(&cfg.disks[at], &cfg.disks[at + 1], (cfg.n_disks - (size_t)at - 1) * sizeof cfg.disks[0]);
        cfg.n_disks--;
    } else {
        return 2;
    }
    static char out[INPUT_MAX];
    unsigned written, removed, foreign;
    int len = gaudit_xs_format(&cfg, out, sizeof out);
    if (len < 0 || apply(home, out, (size_t)len, &cfg, &written, &removed, &foreign) != 0)
        return disk_done("failed");
    return disk_done(foreign > 0 ? "foreign" : "ok");
}

/* gaudit-orchestrator extstore folder add|remove include|exclude <path>
 * gaudit-orchestrator extstore folder replace include|exclude <old> <new>
 * A folder the copies take only, or leave out, changed in the report; it
 * need not be on this computer, but must have a form gaudit_xs_path_ok
 * takes. Only the setup file is written: the disks and their units stay
 * as they are. */
static int folder_change(const char *home, const char *act, const char *kind, const char *path, const char *with)
{
    gaudit_xs_config cfg;
    int exclude = strcmp(kind, "exclude") == 0;
    if ((!exclude && strcmp(kind, "include") != 0) || !gaudit_xs_path_ok(path) || (with != NULL && !gaudit_xs_path_ok(with)))
        return 2;
    if (load(home, &cfg) != 0)
        return disk_done("no-setup");
    size_t *n = exclude ? &cfg.n_excludes : &cfg.n_includes;
    char (*list)[GAUDIT_XS_PATH_MAX] = exclude ? cfg.excludes : cfg.includes;
    int at = -1, other = -1;
    for (size_t i = 0; i < *n; i++) {
        if (strcmp(list[i], path) == 0)
            at = (int)i;
        if (with != NULL && strcmp(list[i], with) == 0)
            other = (int)i;
    }
    if (strcmp(act, "add") == 0 && with == NULL) {
        if (at >= 0)
            return disk_done("unchanged");
        if (*n >= GAUDIT_XS_FOLDERS_MAX)
            return disk_done("full");
        snprintf(list[(*n)++], GAUDIT_XS_PATH_MAX, "%s", path);
    } else if (strcmp(act, "remove") == 0 && with == NULL) {
        if (at < 0)
            return disk_done("unchanged");
        memmove(list[at], list[at + 1], (*n - (size_t)at - 1) * sizeof list[0]);
        (*n)--;
    } else if (strcmp(act, "replace") == 0 && with != NULL) {
        if (at < 0)
            return disk_done("missing");
        if (other >= 0)
            return disk_done("unchanged");
        snprintf(list[at], GAUDIT_XS_PATH_MAX, "%s", with);
    } else {
        return 2;
    }
    static char out[INPUT_MAX];
    char path_conf[PATH_MAX];
    int len = gaudit_xs_format(&cfg, out, sizeof out);
    if (len < 0 || gaudit_xs_config_path(home, path_conf, sizeof path_conf) < 0
        || write_file(path_conf, out, (size_t)len, 0600) != 0)
        return disk_done("failed");
    return disk_done("ok");
}

static int cloud_now(const char *home, const gaudit_xs_config *cfg, gaudit_xs_cloud_copy *copies);
static int drop_slot(const char *home, gaudit_xs_config *cfg, int at);

/* extstore slot add | name ID [NAME] | mark ID | unmark ID | remove ID | off: the
 * cloud folder's pool, the setup file only, but for off, which takes the
 * cloud folder away as the setup page's None does: its timer goes, and the
 * copies at the service are kept. Never while no disk takes the copies. add: a new position at the end, with
 * an id not in use. name: the user's name for it, none for the default.
 * mark: it goes with its copy when the next copy is written (gaudit-copies
 * removes them), never the last kept; unmark takes that back. */
static int slot_change(const char *home, int argc, char *argv[])
{
    gaudit_xs_config cfg;
    const char *act = argv[3];
    if (load(home, &cfg) != 0 || cfg.cloud[0] == '\0')
        return disk_done("no-setup");
    /* Which copy is in which position, noted as it stands before the
     * change, so a position keeps its copy through it: copies the record
     * has never seen would otherwise be given out anew, and a copy could
     * move out of the position the change was about. */
    {
        static gaudit_xs_cloud_copy held[GAUDIT_XS_CLOUD_COPIES_MAX];
        int nh = cloud_now(home, &cfg, held);
        if (nh >= 0)
            (void)gaudit_xs_cloud_record_write(home, held, (unsigned)nh);
    }
    if (strcmp(act, "off") == 0 && argc == 4) {
        if (cfg.n_disks == 0)
            return disk_done("last");
        cfg.cloud[0] = '\0';
        cfg.cloud_keep = 0;
        cfg.n_slots = 0;
        static char text[INPUT_MAX];
        unsigned written, removed, foreign;
        int len = gaudit_xs_format(&cfg, text, sizeof text);
        if (len < 0 || apply(home, text, (size_t)len, &cfg, &written, &removed, &foreign) != 0)
            return disk_done("failed");
        return disk_done(foreign ? "foreign" : "ok");
    }
    if (strcmp(act, "add") == 0 && argc == 4) {
        if (cfg.n_slots >= GAUDIT_XS_CLOUD_KEEP_MAX)
            return disk_done("full");
        unsigned id = 1;
        for (int again = 1; again;) {
            again = 0;
            for (size_t i = 0; i < cfg.n_slots; i++)
                if (cfg.slots[i].id == id) {
                    id++;
                    again = 1;
                }
        }
        if (id > GAUDIT_XS_SLOT_ID_MAX)
            return disk_done("full");
        memset(&cfg.slots[cfg.n_slots], 0, sizeof cfg.slots[0]);
        cfg.slots[cfg.n_slots++].id = id;
        cfg.cloud_keep = (unsigned)cfg.n_slots;
    } else if (argc == 5 && strcmp(act, "remove") == 0) {
        /* A position with no copy goes at once: there is nothing to wait for. */
        char *end;
        unsigned long id = strtoul(argv[4], &end, 10);
        int at = -1;
        for (size_t i = 0; *end == '\0' && i < cfg.n_slots; i++)
            if (cfg.slots[i].id == id)
                at = (int)i;
        if (at < 0)
            return disk_done("missing");
        if (!cfg.slots[at].marked && gaudit_xs_cloud_kept(&cfg) <= 1)
            return disk_done("last");
        static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX];
        int n = cloud_now(home, &cfg, copies);
        for (int i = 0; i < n; i++)
            if (copies[i].slot == id)
                return disk_done("busy");
        return disk_done(drop_slot(home, &cfg, at) == 0 ? "ok" : "failed");
    } else if ((argc == 5 || argc == 6) && (strcmp(act, "name") == 0 || strcmp(act, "mark") == 0
                                           || strcmp(act, "unmark") == 0)) {
        char *end;
        unsigned long id = strtoul(argv[4], &end, 10);
        int at = -1;
        for (size_t i = 0; *end == '\0' && i < cfg.n_slots; i++)
            if (cfg.slots[i].id == id)
                at = (int)i;
        if (at < 0)
            return disk_done("missing");
        if (strcmp(act, "name") == 0) {
            const char *name = argc == 6 ? argv[5] : "";
            if (!gaudit_xs_slot_name_ok(name))
                return 2;
            snprintf(cfg.slots[at].name, sizeof cfg.slots[at].name, "%s", name);
        } else if (argc != 5) {
            return 2;
        } else if (strcmp(act, "mark") == 0) {
            if (cfg.slots[at].marked)
                return disk_done("unchanged");
            if (gaudit_xs_cloud_kept(&cfg) <= 1)
                return disk_done("last");
            cfg.slots[at].marked = 1;
        } else {
            if (!cfg.slots[at].marked)
                return disk_done("unchanged");
            cfg.slots[at].marked = 0;
        }
    } else {
        return 2;
    }
    static char out[INPUT_MAX];
    char path_conf[PATH_MAX];
    int len = gaudit_xs_format(&cfg, out, sizeof out);
    if (len < 0 || gaudit_xs_config_path(home, path_conf, sizeof path_conf) < 0
        || write_file(path_conf, out, (size_t)len, 0600) != 0)
        return disk_done("failed");
    return disk_done("ok");
}

/* The copies in the cloud folder now, each in its position. Listing the
 * folder is fine here, a mount too: the user asked for this change. */
static int cloud_now(const char *home, const gaudit_xs_config *cfg, gaudit_xs_cloud_copy *copies)
{
    static gaudit_xs_cloud_copy before[GAUDIT_XS_CLOUD_COPIES_MAX];
    int nb = gaudit_xs_cloud_record_read(home, before, GAUDIT_XS_CLOUD_COPIES_MAX);
    /* Kept by root: the container's copies, from the writer's status. */
    int n = cfg->cloud_root ? gaudit_xs_box_list("", copies, GAUDIT_XS_CLOUD_COPIES_MAX)
                            : gaudit_xs_cloud_list(cfg->cloud, copies, GAUDIT_XS_CLOUD_COPIES_MAX);
    if (n > 0)
        gaudit_xs_cloud_assign(cfg, copies, (unsigned)n, before, nb > 0 ? (unsigned)nb : 0);
    return n;
}

/* The setup without position at, and the record as the folder is now. */
static int drop_slot(const char *home, gaudit_xs_config *cfg, int at)
{
    if (at >= 0) {
        memmove(&cfg->slots[at], &cfg->slots[at + 1], (cfg->n_slots - (size_t)at - 1) * sizeof cfg->slots[0]);
        cfg->n_slots--;
        cfg->cloud_keep = (unsigned)cfg->n_slots;
    }
    static char out[INPUT_MAX];
    char path_conf[PATH_MAX];
    int len = gaudit_xs_format(cfg, out, sizeof out);
    if (len < 0 || gaudit_xs_config_path(home, path_conf, sizeof path_conf) < 0
        || write_file(path_conf, out, (size_t)len, 0600) != 0)
        return -1;
    static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = cloud_now(home, cfg, copies);
    if (n >= 0)
        (void)gaudit_xs_cloud_record_write(home, copies, (unsigned)n);
    return 0;
}

/* extstore copy delete NAME: one copy the program wrote in the cloud
 * folder, deleted now at the user's word (the service then deletes it at
 * its end too), with its position, if it has one. Not one being written,
 * and not the last position kept: that one stops the copies instead. */
static int copy_delete(const char *home, const char *name)
{
    gaudit_xs_config cfg;
    if (!gaudit_xs_copy_name_ok(name))
        return 2;
    if (load(home, &cfg) != 0 || cfg.cloud[0] == '\0')
        return disk_done("no-setup");
    /* Kept by root, a copy is taken out by the helper, with the password. */
    if (cfg.cloud_root)
        return disk_done("root");
    static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = cloud_now(home, &cfg, copies);
    int c = -1;
    for (int i = 0; i < n; i++)
        if (strcmp(copies[i].name, name) == 0)
            c = i;
    if (c < 0)
        return disk_done("missing");
    if (copies[c].state != GAUDIT_XS_COPY_WHOLE)
        return disk_done("busy");
    int at = -1;
    for (size_t k = 0; copies[c].slot != 0 && k < cfg.n_slots; k++)
        if (cfg.slots[k].id == copies[c].slot)
            at = (int)k;
    if (at >= 0 && !cfg.slots[at].marked && gaudit_xs_cloud_kept(&cfg) <= 1)
        return disk_done("last");
    if (gaudit_xs_cloud_remove(cfg.cloud, name) != 0)
        return disk_done("failed");
    return disk_done(drop_slot(home, &cfg, at) == 0 ? "ok" : "failed");
}

/* extstore move plan root|folder FOLDER: the copies to move between the
 * two ways to the cloud, whole ones, oldest first, written as the move's
 * plan (extstore.h), ready to be begun by the companion. To root: from the
 * cloud folder the setup has (FOLDER, which must be it); to a folder: out
 * of the container, into FOLDER. extstore move forget: the plan taken
 * away. */
static int move_plan(const char *home, const char *way, const char *folder)
{
    gaudit_xs_config cfg;
    if (load(home, &cfg) != 0 || cfg.cloud[0] == '\0')
        return disk_done("no-setup");
    int to_root = strcmp(way, "root") == 0;
    if ((!to_root && strcmp(way, "folder") != 0) || !gaudit_xs_path_ok(folder))
        return 2;
    struct stat st;
    if (lstat(folder, &st) != 0 || !S_ISDIR(st.st_mode))
        return disk_done("missing");
    /* From where the copies are now: the other way than the one set up. */
    if (to_root == cfg.cloud_root || (to_root && strcmp(cfg.cloud, folder) != 0))
        return disk_done("unchanged");
    static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = to_root ? gaudit_xs_cloud_list(folder, copies, GAUDIT_XS_CLOUD_COPIES_MAX)
                    : gaudit_xs_box_list("", copies, GAUDIT_XS_CLOUD_COPIES_MAX);
    if (n < 0)
        return disk_done("failed");
    gaudit_xs_move m = { .to_root = to_root, .state = GAUDIT_XS_MOVE_READY };
    snprintf(m.folder, sizeof m.folder, "%s", folder);
    /* Listed newest first: oldest first here. */
    for (int i = n - 1; i >= 0 && m.n < GAUDIT_XS_MOVE_MAX; i--)
        if (copies[i].state == GAUDIT_XS_COPY_WHOLE)
            snprintf(m.copies[m.n++].name, sizeof m.copies[0].name, "%s", copies[i].name);
    if (m.n == 0)
        return disk_done("empty");
    return disk_done(gaudit_xs_move_write(home, &m) == 0 ? "ok" : "failed");
}

int gaudit_extstore_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (!pw || !pw->pw_dir || pw->pw_dir[0] != '/')
        return 2;
    if (argc == 3 && strcmp(argv[2], "keygen") == 0)
        return keygen(pw->pw_dir);
    if (argc == 4 && strcmp(argv[2], "secret") == 0)
        return secret(pw->pw_dir, argv[3]);
    if (argc == 3 && strcmp(argv[2], "disks") == 0)
        return disks();
    if (argc == 5 && strcmp(argv[2], "size") == 0)
        return size(pw->pw_dir, argv[3], argv[4]);
    if (argc == 3 && strcmp(argv[2], "setup") == 0)
        return setup(pw->pw_dir);
    if (argc == 6 && strcmp(argv[2], "folder") == 0)
        return folder_change(pw->pw_dir, argv[3], argv[4], argv[5], NULL);
    if (argc == 7 && strcmp(argv[2], "folder") == 0)
        return folder_change(pw->pw_dir, argv[3], argv[4], argv[5], argv[6]);
    if (argc == 6 && strcmp(argv[2], "move") == 0 && strcmp(argv[3], "plan") == 0)
        return move_plan(pw->pw_dir, argv[4], argv[5]);
    if (argc == 4 && strcmp(argv[2], "move") == 0 && strcmp(argv[3], "forget") == 0)
        return disk_done(gaudit_xs_move_remove(pw->pw_dir) == 0 ? "ok" : "failed");
    if (argc == 5 && strcmp(argv[2], "copy") == 0 && strcmp(argv[3], "delete") == 0)
        return copy_delete(pw->pw_dir, argv[4]);
    if (argc >= 4 && argc <= 6 && strcmp(argv[2], "slot") == 0)
        return slot_change(pw->pw_dir, argc, argv);
    if ((argc == 5 || argc == 6) && strcmp(argv[2], "disk") == 0)
        return disk_change(pw->pw_dir, argv[3], argv[4], argc == 6 ? argv[5] : "");
    return 2;
}
