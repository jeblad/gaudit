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
static int run(char *const argv[], const char *home, const char *token, const char *repo_env,
               const char *input, size_t input_len, char *out, size_t size)
{
    int in[2] = { -1, -1 }, o[2] = { -1, -1 };
    if ((input && pipe2(in, O_CLOEXEC) != 0) || (out && pipe2(o, O_CLOEXEC) != 0))
        return -1;
    unsigned uid = (unsigned)getuid();
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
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
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 ||
            dup2(input ? in[0] : null, STDIN_FILENO) < 0 || dup2(out ? o[1] : null, STDOUT_FILENO) < 0 ||
            dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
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
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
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
static int unit_ours(const char *path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    char head[sizeof UNIT_MARK];
    ssize_t n = read(fd, head, sizeof head - 1);
    close(fd);
    return n == (ssize_t)(sizeof head - 1) && memcmp(head, UNIT_MARK, sizeof head - 1) == 0 ? 1 : -1;
}

static void systemctl(const char *home, const char *verb, const char *unit)
{
    char *argv[] = { (char *)SYSTEMCTL, (char *)"--user", (char *)verb, (char *)unit, NULL };
    if (!unit)
        argv[3] = NULL;
    run(argv, home, NULL, NULL, NULL, 0, NULL, 0);
}

static int setup(const char *home)
{
    static char text[INPUT_MAX + 1];
    size_t len;
    gaudit_xs_config cfg;
    unsigned bad;
    if (read_stdin(text, INPUT_MAX, &len) != 0 || gaudit_xs_parse(text, len, &cfg, &bad) != 0) {
        puts("(xs-setup (result \"invalid\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    char dir[PATH_MAX], path[PATH_MAX], units[PATH_MAX];
    snprintf(dir, sizeof dir, "%s/.config/gaudit", home);
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);
    char sysd[PATH_MAX];
    snprintf(sysd, sizeof sysd, "%s/.config/systemd", home);
    if ((mkdir(dir, 0700) != 0 && errno != EEXIST) || gaudit_xs_config_path(home, path, sizeof path) < 0 ||
        write_file(path, text, len, 0600) != 0) {
        puts("(xs-setup (result \"config\"))");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    mkdir(sysd, 0700);
    mkdir(units, 0700);

    /* A unit for each disk: new, the same, or the program's own replaced;
     * never one that is someone else's. */
    unsigned written = 0, foreign = 0;
    for (size_t i = 0; i < cfg.n_disks; i++) {
        char name[128], unit_path[PATH_MAX + 128], unit[2048];
        int ulen = gaudit_xs_unit_text(cfg.disks[i].uuid, GAUDIT_DISKS_PATH, unit, sizeof unit);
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
    systemctl(home, "daemon-reload", NULL);
    for (size_t i = 0; i < cfg.n_disks; i++) {
        char name[128];
        if (gaudit_xs_unit_name(cfg.disks[i].uuid, name, sizeof name) >= 0)
            systemctl(home, "enable", name);
    }
    printf("(xs-setup (result \"ok\") (units %u) (removed %u) (foreign %u))\n", written, n_gone, foreign);
    return fflush(stdout) == 0 ? 0 : 1;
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
    if (argc == 3 && strcmp(argv[2], "setup") == 0)
        return setup(pw->pw_dir);
    return 2;
}
