/* SPDX-License-Identifier: GPL-3.0-only */
/* The disks for secondary copies, kept from the account. See xs-set.h. */
#include "xs-set.h"

#include "box.h"
#include "upload.h"

#include "disks.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define UNIT_DIR "etc/systemd/system/"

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

/* --- The texts ------------------------------------------------------------- */

#define ADD(...)                                                              \
    do {                                                                      \
        int n_ = snprintf(buf + len, size - (size_t)len, __VA_ARGS__);        \
        if (n_ < 0 || (size_t)n_ >= size - (size_t)len)                       \
            return -1;                                                        \
        len += n_;                                                            \
    } while (0)

int gaudit_xs_polkit_text(const char *const *uuids, size_t n, char *buf, size_t size)
{
    int len = 0;
    ADD("// Written by gAudit. The disks for secondary copies are written by\n"
        "// gaudit-xs-writer alone, so that nothing on an account can change the\n"
        "// copies on them: udisks may do nothing with them, for anyone.\n"
        "polkit.addRule(function(action, subject) {\n"
        "    if (action.id.indexOf(\"org.freedesktop.udisks2.\") !== 0)\n"
        "        return polkit.Result.NOT_HANDLED;\n"
        "    var uuid = String(action.lookup(\"id.uuid\") || \"\").toLowerCase();\n"
        "    var disks = [");
    for (size_t i = 0; i < n; i++) {
        if (!xs_uuid_ok(uuids[i]))
            return -1;
        char lower[65];
        size_t j = 0;
        for (; uuids[i][j]; j++)
            lower[j] = (char)tolower((unsigned char)uuids[i][j]);
        lower[j] = '\0';
        ADD("%s\"%s\"", i ? ", " : "", lower);
    }
    ADD("];\n"
        "    if (uuid !== \"\" && disks.indexOf(uuid) >= 0)\n"
        "        return polkit.Result.NO;\n"
        "    return polkit.Result.NOT_HANDLED;\n"
        "});\n");
    return len;
}

int gaudit_xs_udev_text(const char *const *uuids, size_t n, char *buf, size_t size)
{
    int len = 0;
    ADD("# Written by gAudit. The disks for secondary copies are written by\n"
        "# gaudit-xs-writer alone: file managers neither show nor mount them.\n"
        "# What keeps the account out is the polkit rule, 49-gaudit-xs.rules.\n");
    for (size_t i = 0; i < n; i++) {
        if (!xs_uuid_ok(uuids[i]))
            return -1;
        ADD("SUBSYSTEM==\"block\", ENV{ID_FS_UUID}==\"%s\", ENV{UDISKS_IGNORE}=\"1\", ENV{UDISKS_AUTO}=\"0\"\n",
            uuids[i]);
    }
    return len;
}

int gaudit_xs_socket_text(uid_t uid, char *buf, size_t size)
{
    int len = 0;
    if (uid == 0)
        return -1;
    ADD("# Written by gAudit: the socket of gaudit-xs-writer, which writes the\n"
        "# secondary copies to their disks. Only the account that set them up\n"
        "# may connect; the writer checks it again.\n"
        "[Unit]\n"
        "Description=gAudit: writes secondary copies to their disks\n"
        "\n"
        "[Socket]\n"
        "ListenStream=" GAUDIT_XS_SOCKET_PATH "\n"
        "SocketUser=%u\n"
        "SocketMode=0600\n"
        "Accept=yes\n"
        "MaxConnections=4\n"
        "\n"
        "[Install]\n"
        "WantedBy=sockets.target\n",
        (unsigned)uid);
    return len;
}

static int plain_path(const char *p)
{
    if (p == NULL || p[0] != '/' || strlen(p) > 200 || strstr(p, "/../") || strstr(p, "//"))
        return 0;
    for (; *p; p++)
        if (!isalnum((unsigned char)*p) && !strchr("/._-", *p))
            return 0;
    return 1;
}

int gaudit_xs_service_text(const char *program, const char *box, char *buf, size_t size)
{
    int len = 0;
    if (!plain_path(program) || (box != NULL && !plain_path(box)))
        return -1;
    ADD("# Written by gAudit: one gaudit-xs-writer for each connection to its\n"
        "# socket. It mounts a disk for secondary copies where only it sees it,\n"
        "# writes the copy, and unmounts it again.\n"
        "[Unit]\n"
        "Description=gAudit: write a secondary copy to its disk\n"
        "CollectMode=inactive-or-failed\n"
        "\n"
        "[Service]\n"
        "ExecStart=%s\n"
        "StandardInput=socket\n"
        "StandardOutput=socket\n"
        "StandardError=journal\n"
        "RuntimeDirectory=gaudit-xs\n"
        "RuntimeDirectoryMode=0700\n"
        "RuntimeDirectoryPreserve=yes\n"
        "StateDirectory=gaudit-xs\n"
        "StateDirectoryMode=0700\n"
        "ProtectSystem=strict\n"
        "ProtectHome=yes\n"
        "PrivateTmp=yes\n"
        "PrivateNetwork=yes\n"
        "NoNewPrivileges=yes\n"
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH%s\n"
        "RestrictAddressFamilies=AF_UNIX\n"
        "SystemCallArchitectures=native\n"
        "LockPersonality=yes\n"
        "MemoryDenyWriteExecute=yes\n"
        "RestrictRealtime=yes\n"
        "Nice=10\n"
        "IOSchedulingClass=best-effort\n"
        "IOSchedulingPriority=7\n"
        "RuntimeMaxSec=12h\n",
        program, box != NULL ? " CAP_LINUX_IMMUTABLE" : "");
    /* Kept by root: the container's folder, and the statuses for the report. */
    if (box != NULL)
        ADD("ReadWritePaths=%s /" XS_PUBLIC_DIR "\n", box);
    return len;
}

/* --- Running ------------------------------------------------------------------- */

static int run(char *const argv[])
{
    static char *const env[] = { (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", (char *)"LC_ALL=C", NULL };
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0
            || dup2(null, STDERR_FILENO) < 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

gaudit_conf_result gaudit_xs_wipe(uid_t uid, const char *uuid, const char *program)
{
    char uid_text[24];
    snprintf(uid_text, sizeof uid_text, "%u", (unsigned)uid);
    if (program == NULL || program[0] != '/' || !xs_uuid_ok(uuid))
        return GAUDIT_CONF_ERROR;
    char *argv[] = { (char *)program, (char *)"--wipe", (char *)uuid, uid_text, NULL };
    int rc = run(argv);
    return rc == 0   ? GAUDIT_CONF_REMOVED
           : rc == 3 ? GAUDIT_CONF_NOT_THERE
           : rc == 4 ? GAUDIT_CONF_PRECONDITION
                     : GAUDIT_CONF_ERROR;
}

static int systemctl(const char *path, const char *verb, const char *opt, const char *unit)
{
    if (path == NULL)
        return 0;
    char *argv[] = { (char *)path, (char *)verb, (char *)opt, (char *)unit, NULL };
    if (opt == NULL) {
        argv[2] = (char *)unit;
        argv[3] = NULL;
    }
    return run(argv);
}

static void udev_reload(const char *udevadm)
{
    if (udevadm == NULL)
        return;
    char *argv[] = { (char *)udevadm, (char *)"control", (char *)"--reload", NULL };
    (void)run(argv);
}

/* --- The list ------------------------------------------------------------------ */

static int joined(const gaudit_conf_env *env, const char *rel, char *buf, size_t len)
{
    int n = snprintf(buf, len, "%s%s%s", env->root,
                     env->root[0] != '\0' && env->root[strlen(env->root) - 1] == '/' ? "" : "/", rel);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* The list as it stands: 1 read, 0 there is none, -1 one that is not the
 * program's, or not as written. */
static int list_read(const gaudit_conf_env *env, xs_disks *d)
{
    char p[512], buf[4096];
    if (joined(env, XS_DISKS_PATH, p, sizeof p) != 0)
        return -1;
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    struct stat st;
    ssize_t n = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == env->owner && !(st.st_mode & 022)
        && st.st_size < (off_t)sizeof buf)
        n = read(fd, buf, sizeof buf);
    close(fd);
    if (n < 0 || n != st.st_size || gaudit_conf_owned(env, XS_DISKS_PATH, NULL, NULL) != 1)
        return -1;
    return xs_disks_parse(buf, (size_t)n, d) == 0 ? 1 : -1;
}

/* Every file for the list d, through the register. */
static gaudit_conf_result write_all(const gaudit_conf_env *env, const xs_disks *d, const char *program,
                                    const gaudit_conf_expect *needs, size_t n_needs)
{
    static char text[16 * 1024];
    const char *uuids[XS_DISKS_MAX];
    for (size_t i = 0; i < d->n; i++)
        uuids[i] = d->uuid[i];
    gaudit_conf_result acc = GAUDIT_CONF_NOT_THERE;
    for (int f = 0; f < 5 && fine(acc); f++) {
        char path[256];
        const char *values;
        int len;
        switch (f) {
        case 0:
            snprintf(path, sizeof path, "%s", XS_DISKS_PATH);
            values = "list";
            len = xs_disks_format(d, text, sizeof text);
            break;
        case 1:
            snprintf(path, sizeof path, "%s", GAUDIT_XS_POLKIT_PATH);
            values = "polkit";
            len = gaudit_xs_polkit_text(uuids, d->n, text, sizeof text);
            break;
        case 2:
            snprintf(path, sizeof path, "%s", GAUDIT_XS_UDEV_PATH);
            values = "udev";
            len = gaudit_xs_udev_text(uuids, d->n, text, sizeof text);
            break;
        case 3:
            snprintf(path, sizeof path, UNIT_DIR "%s", GAUDIT_XS_SOCKET);
            values = "socket";
            len = gaudit_xs_socket_text(d->uid, text, sizeof text);
            break;
        default:
            snprintf(path, sizeof path, UNIT_DIR "%s", GAUDIT_XS_SERVICE);
            values = "service";
            len = gaudit_xs_service_text(program, d->box[0] ? d->box : NULL, text, sizeof text);
            break;
        }
        if (len < 0)
            return GAUDIT_CONF_ERROR;
        gaudit_conf_plan plan = {
            .path = path, .template_id = GAUDIT_XS_TEMPLATE, .values = values, .content = text,
            .len = (size_t)len, .mode = f == 0 ? 0600 : 0644, .expect = needs, .n_expect = n_needs,
        };
        acc = fold(acc, gaudit_conf_write(env, &plan));
    }
    return acc;
}

static gaudit_conf_result switch_off(const gaudit_conf_env *env, const char *sctl, const char *udevadm)
{
    (void)systemctl(sctl, "disable", "--now", GAUDIT_XS_SOCKET);
    gaudit_conf_result acc = GAUDIT_CONF_NOT_THERE;
    acc = fold(acc, gaudit_conf_remove(env, UNIT_DIR GAUDIT_XS_SOCKET));
    acc = fold(acc, gaudit_conf_remove(env, UNIT_DIR GAUDIT_XS_SERVICE));
    acc = fold(acc, gaudit_conf_remove(env, GAUDIT_XS_POLKIT_PATH));
    acc = fold(acc, gaudit_conf_remove(env, GAUDIT_XS_UDEV_PATH));
    acc = fold(acc, gaudit_conf_remove(env, XS_DISKS_PATH));
    (void)systemctl(sctl, "daemon-reload", NULL, NULL);
    udev_reload(udevadm);
    char p[512];
    if (joined(env, "etc/gaudit", p, sizeof p) == 0)
        (void)rmdir(p);
    /* The writer's record of whole copies (src/xs-writer/record.h): its
     * own, made by systemd's StateDirectory, not the register's. */
    if (joined(env, "var/lib/gaudit-xs/written", p, sizeof p) == 0)
        (void)unlink(p);
    if (joined(env, "var/lib/gaudit-xs", p, sizeof p) == 0)
        (void)rmdir(p);
    return acc;
}

gaudit_conf_result gaudit_xs_set(const gaudit_conf_env *env, gaudit_xs_set_op op, uid_t uid, const char *uuid,
                                 const char *program, const char *sctl, const char *udevadm)
{
    if (env == NULL || env->root == NULL)
        return GAUDIT_CONF_ERROR;
    if (op == GAUDIT_XS_SET_OFF)
        return switch_off(env, sctl, udevadm);
    if (uid == 0 || uuid == NULL || !xs_uuid_ok(uuid) || !plain_path(program))
        return GAUDIT_CONF_ERROR;

    xs_disks d;
    int have = list_read(env, &d);
    if (have < 0)
        return GAUDIT_CONF_FOREIGN;   /* not the program's, or changed since */
    if (have == 0) {
        if (op == GAUDIT_XS_SET_REMOVE)
            return GAUDIT_CONF_NOT_THERE;
        memset(&d, 0, sizeof d);
        d.uid = uid;
    }
    if (d.uid != uid)
        return GAUDIT_CONF_PRECONDITION;   /* another account's disks */

    if (op == GAUDIT_XS_SET_ADD) {
        if (xs_disks_has(&d, uuid))
            return GAUDIT_CONF_UNCHANGED;
        if (d.n >= XS_DISKS_MAX)
            return GAUDIT_CONF_ERROR;
        snprintf(d.uuid[d.n++], sizeof d.uuid[0], "%s", uuid);
    } else {
        size_t j = 0;
        for (size_t i = 0; i < d.n; i++)
            if (strcasecmp(d.uuid[i], uuid) != 0)
                memmove(d.uuid[j++], d.uuid[i], sizeof d.uuid[0]);
        if (j == d.n)
            return GAUDIT_CONF_NOT_THERE;
        d.n = j;
    }

    char prog_rel[256];
    snprintf(prog_rel, sizeof prog_rel, "%s", program + 1);
    const gaudit_conf_expect needs[] = { { prog_rel, GAUDIT_EXPECT_PRESENT, NULL } };
    char dir[512];
    if (joined(env, "etc/gaudit", dir, sizeof dir) != 0)
        return GAUDIT_CONF_ERROR;
    if (mkdir(dir, 0755) != 0 && errno != EEXIST)
        return GAUDIT_CONF_UNSAFE;

    gaudit_conf_result acc = write_all(env, &d, program, needs, sizeof needs / sizeof needs[0]);
    if (!fine(acc))
        return acc;
    udev_reload(udevadm);
    if (systemctl(sctl, "daemon-reload", NULL, NULL) != 0 || systemctl(sctl, "enable", "--now", GAUDIT_XS_SOCKET) != 0)
        return GAUDIT_CONF_ERROR;
    return acc;
}

/* --- Kept by root ------------------------------------------------------------------ */

/* A folder made root's with mode, or left as it is when it is already
 * root's and that mode; never through a link. 0, or -1. */
static int root_dir(const gaudit_conf_env *env, const char *rel, mode_t mode)
{
    char p[512];
    struct stat st;
    if (joined(env, rel, p, sizeof p) != 0)
        return -1;
    if (mkdir(p, mode) != 0 && errno != EEXIST)
        return -1;
    if (lstat(p, &st) != 0 || !S_ISDIR(st.st_mode))
        return -1;
    /* In the tests the folders are the test's own. */
    if (env->owner == 0 && (st.st_uid != 0 || (st.st_mode & 07777) != mode) && (chown(p, 0, 0) != 0 || chmod(p, mode) != 0))
        return -1;
    return 0;
}

/* The copies to go that are gone from the container already (the writer
 * took them out at a copy): their lines taken away, since they say
 * nothing any more. Only when the container could be read; one that is
 * not there holds no copy. */
static void prune_drops(const gaudit_conf_env *env, xs_disks *d)
{
    char path[512];
    if (!d->box[0] || d->n_drop == 0 || joined(env, d->box + 1, path, sizeof path) != 0)
        return;
    size_t l = strlen(path);
    if (snprintf(path + l, sizeof path - l, "/%s", XS_BOX_FILE) >= (int)(sizeof path - l))
        return;
    static xs_box_copy copies[XS_BOX_COPIES_MAX];
    int n = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        n = xs_box_list(fd, copies, XS_BOX_COPIES_MAX);
        close(fd);
    } else if (errno != ENOENT) {
        return;
    }
    if (n < 0)
        return;
    size_t kept = 0;
    for (size_t i = 0; i < d->n_drop; i++) {
        int there = 0;
        for (int k = 0; k < n; k++)
            there |= strcmp(copies[k].folder, d->drop[i]) == 0;
        if (there) {
            if (kept != i)
                memcpy(d->drop[kept], d->drop[i], sizeof d->drop[0]);
            kept++;
        }
    }
    d->n_drop = kept;
}

/* Root's pool, readable by all, beside the box status: written after the
 * list, taken away with the box. Not through the register: like the
 * status, it only says what the list says. */
static void pool_status(const gaudit_conf_env *env, const xs_disks *d)
{
    char path[512], tmp[540], text[1024];
    if (joined(env, XS_POOL_STATUS_PATH, path, sizeof path) != 0)
        return;
    if (!d->box[0]) {
        (void)unlink(path);
        return;
    }
    int len = snprintf(text, sizeof text, "gaudit-xs-pool 1\nkeep %u\n", d->box_keep);
    for (size_t i = 0; len > 0 && (size_t)len < sizeof text && i < d->n_drop; i++)
        len += snprintf(text + len, sizeof text - (size_t)len, "drop %s\n", d->drop[i]);
    /* Where root uploads them, from its own setup, checked as it is read. */
    char setup[512], remote[XS_UPLOAD_REMOTE_MAX + 1];
    if (len > 0 && (size_t)len < sizeof text && joined(env, XS_UPLOAD_SETUP_PATH, setup, sizeof setup) == 0) {
        int fd = open(setup, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        char buf[1024];
        ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf) : -1;
        if (fd >= 0)
            close(fd);
        if (n > 0 && (size_t)n < sizeof buf && xs_upload_parse(buf, (size_t)n, remote, sizeof remote) == 0)
            len += snprintf(text + len, sizeof text - (size_t)len, "remote %s\n", remote);
    }
    if (len < 0 || (size_t)len >= sizeof text)
        return;
    snprintf(tmp, sizeof tmp, "%s.partial", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return;
    int ok = write(fd, text, (size_t)len) == len && fchmod(fd, 0644) == 0 && fsync(fd) == 0;
    ok &= close(fd) == 0;
    if (!ok || rename(tmp, path) != 0)
        (void)unlink(tmp);
}

gaudit_conf_result gaudit_xs_box(const gaudit_conf_env *env, uid_t uid, unsigned keep, const char *remote,
                                 const char *program, const char *uploader, const char *sctl)
{
    if (env == NULL || env->root == NULL || uid == 0 || keep > XS_BOX_KEEP_MAX || !plain_path(program)
        || !plain_path(uploader) || (keep > 0 && (remote == NULL || !xs_upload_remote_ok(remote))))
        return GAUDIT_CONF_ERROR;
    xs_disks d;
    int have = list_read(env, &d);
    if (have < 0)
        return GAUDIT_CONF_FOREIGN;
    if (have == 0) {
        if (keep == 0)
            return GAUDIT_CONF_NOT_THERE;
        memset(&d, 0, sizeof d);
        d.uid = uid;
    }
    if (d.uid != uid)
        return GAUDIT_CONF_PRECONDITION;

    char prog_rel[256], up_rel[256];
    snprintf(prog_rel, sizeof prog_rel, "%s", program + 1);
    snprintf(up_rel, sizeof up_rel, "%s", uploader + 1);
    const gaudit_conf_expect needs[] = { { prog_rel, GAUDIT_EXPECT_PRESENT, NULL },
                                         { up_rel, GAUDIT_EXPECT_PRESENT, NULL } };
    gaudit_conf_result acc = GAUDIT_CONF_NOT_THERE;

    if (keep == 0) {
        /* Off: the uploader's part taken away; the folder and the
         * container kept, their copies never deleted by the program. */
        (void)systemctl(sctl, "disable", "--now", XS_UPLOAD_PATH_UNIT);
        acc = fold(acc, gaudit_conf_remove(env, UNIT_DIR XS_UPLOAD_PATH_UNIT));
        acc = fold(acc, gaudit_conf_remove(env, UNIT_DIR XS_UPLOAD_SERVICE));
        acc = fold(acc, gaudit_conf_remove(env, XS_UPLOAD_SETUP_PATH));
        if (!d.box[0] && fine(acc))
            return acc;
        d.box[0] = '\0';
        d.box_keep = 0;
        d.n_drop = 0;
        pool_status(env, &d);
        if (d.n == 0)
            return fold(acc, switch_off(env, sctl, NULL));
        acc = fold(acc, write_all(env, &d, program, needs, 1));
        if (fine(acc))
            (void)systemctl(sctl, "daemon-reload", NULL, NULL);
        return acc;
    }

    /* On: both programs there, before anything is made or written, so a
     * refusal leaves nothing behind; then the folders, root's, then the
     * files, through the register, each checking both again. */
    for (int k = 0; k < 2; k++) {
        char p[512];
        struct stat st;
        if (joined(env, k == 0 ? prog_rel : up_rel, p, sizeof p) != 0 || lstat(p, &st) != 0 || !S_ISREG(st.st_mode)
            || st.st_uid != env->owner)
            return GAUDIT_CONF_PRECONDITION;
    }
    char etc[512];
    if (joined(env, "etc/gaudit", etc, sizeof etc) != 0 || (mkdir(etc, 0755) != 0 && errno != EEXIST)
        || root_dir(env, "var/backups", 0755) != 0 || root_dir(env, GAUDIT_XS_BOX_DIR, 0700) != 0
        || root_dir(env, "var/lib", 0755) != 0 || root_dir(env, XS_PUBLIC_DIR, 0755) != 0)
        return GAUDIT_CONF_UNSAFE;
    d.box_keep = keep;
    snprintf(d.box, sizeof d.box, "/%s", GAUDIT_XS_BOX_DIR);
    prune_drops(env, &d);
    acc = write_all(env, &d, program, needs, 2);
    if (fine(acc))
        pool_status(env, &d);

    static char text[4096];
    for (int f = 0; f < 3 && fine(acc); f++) {
        const char *path, *values;
        int len;
        mode_t mode = 0644;
        if (f == 0) {
            path = XS_UPLOAD_SETUP_PATH;
            values = "upload-setup";
            mode = 0600;
            len = snprintf(text, sizeof text, "gaudit-xs-upload 1\nremote %s\n", remote);
        } else if (f == 1) {
            path = UNIT_DIR XS_UPLOAD_SERVICE;
            values = "upload-service";
            len = xs_upload_service_text(uploader, text, sizeof text);
        } else {
            path = UNIT_DIR XS_UPLOAD_PATH_UNIT;
            values = "upload-path";
            len = xs_upload_path_text(text, sizeof text);
        }
        if (len < 0 || (size_t)len >= sizeof text)
            return GAUDIT_CONF_ERROR;
        gaudit_conf_plan plan = {
            .path = path, .template_id = GAUDIT_XS_TEMPLATE, .values = values, .content = text,
            .len = (size_t)len, .mode = mode, .expect = needs, .n_expect = 2,
        };
        acc = fold(acc, gaudit_conf_write(env, &plan));
    }
    if (!fine(acc))
        return acc;
    if (systemctl(sctl, "daemon-reload", NULL, NULL) != 0 || systemctl(sctl, "enable", "--now", GAUDIT_XS_SOCKET) != 0
        || systemctl(sctl, "enable", "--now", XS_UPLOAD_PATH_UNIT) != 0)
        return GAUDIT_CONF_ERROR;
    return acc;
}

gaudit_conf_result gaudit_xs_box_pool(const gaudit_conf_env *env, uid_t uid, gaudit_xs_pool_op op, const char *folder,
                                      unsigned keep, const char *program)
{
    if (env == NULL || env->root == NULL || uid == 0 || keep < 1 || keep > XS_BOX_KEEP_MAX || !plain_path(program)
        || (op != GAUDIT_XS_POOL_KEEP && (folder == NULL || !xs_box_folder_ok(folder))))
        return GAUDIT_CONF_ERROR;
    xs_disks d;
    int have = list_read(env, &d);
    if (have < 0)
        return GAUDIT_CONF_FOREIGN;
    if (have == 0 || !d.box[0])
        return GAUDIT_CONF_NOT_THERE;
    if (d.uid != uid)
        return GAUDIT_CONF_PRECONDITION;
    int at = -1;
    for (size_t i = 0; folder != NULL && i < d.n_drop; i++)
        if (strcmp(d.drop[i], folder) == 0)
            at = (int)i;
    if (op == GAUDIT_XS_POOL_MARK && at < 0) {
        if (d.n_drop >= XS_BOX_KEEP_MAX)
            return GAUDIT_CONF_PRECONDITION;
        snprintf(d.drop[d.n_drop++], sizeof d.drop[0], "%s", folder);
    } else if ((op == GAUDIT_XS_POOL_UNMARK || op == GAUDIT_XS_POOL_DELETE) && at >= 0) {
        memmove(&d.drop[at], &d.drop[at + 1], (d.n_drop - (size_t)at - 1) * sizeof d.drop[0]);
        d.n_drop--;
    }
    /* Taken out now: the container is root's, under the root the tests
     * give; its status for the report and the uploader. */
    if (op == GAUDIT_XS_POOL_DELETE) {
        char dir[512], status[512];
        if (joined(env, d.box + 1, dir, sizeof dir) != 0 || joined(env, XS_BOX_STATUS_PATH, status, sizeof status) != 0)
            return GAUDIT_CONF_ERROR;
        int rc = xs_box_remove(dir, folder, status);
        if (rc == ENOENT)
            return GAUDIT_CONF_NOT_THERE;
        if (rc == EPERM)
            return GAUDIT_CONF_UNSAFE;
        if (rc != 0)
            return GAUDIT_CONF_ERROR;
    }
    d.box_keep = keep;
    prune_drops(env, &d);
    char prog_rel[256];
    snprintf(prog_rel, sizeof prog_rel, "%s", program + 1);
    const gaudit_conf_expect needs[] = { { prog_rel, GAUDIT_EXPECT_PRESENT, NULL } };
    gaudit_conf_result acc = write_all(env, &d, program, needs, 1);
    if (fine(acc))
        pool_status(env, &d);
    /* Taken out of the container, it is gone whatever the list says. */
    return op == GAUDIT_XS_POOL_DELETE && fine(acc) ? GAUDIT_CONF_REMOVED : acc;
}

gaudit_conf_result gaudit_xs_box_pool_set(const gaudit_conf_env *env, uid_t uid, unsigned keep,
                                          const char *const *drops, size_t n, const char *program)
{
    if (env == NULL || env->root == NULL || uid == 0 || keep < 1 || keep > XS_BOX_KEEP_MAX || !plain_path(program)
        || n > XS_BOX_KEEP_MAX || (n > 0 && drops == NULL))
        return GAUDIT_CONF_ERROR;
    for (size_t i = 0; i < n; i++) {
        if (drops[i] == NULL || !xs_box_folder_ok(drops[i]))
            return GAUDIT_CONF_ERROR;
        for (size_t k = 0; k < i; k++)
            if (strcmp(drops[k], drops[i]) == 0)
                return GAUDIT_CONF_ERROR;
    }
    xs_disks d;
    int have = list_read(env, &d);
    if (have < 0)
        return GAUDIT_CONF_FOREIGN;
    if (have == 0 || !d.box[0])
        return GAUDIT_CONF_NOT_THERE;
    if (d.uid != uid)
        return GAUDIT_CONF_PRECONDITION;
    d.box_keep = keep;
    d.n_drop = n;
    for (size_t i = 0; i < n; i++)
        snprintf(d.drop[i], sizeof d.drop[i], "%s", drops[i]);
    prune_drops(env, &d);
    char prog_rel[256];
    snprintf(prog_rel, sizeof prog_rel, "%s", program + 1);
    const gaudit_conf_expect needs[] = { { prog_rel, GAUDIT_EXPECT_PRESENT, NULL } };
    gaudit_conf_result acc = write_all(env, &d, program, needs, 1);
    if (fine(acc))
        pool_status(env, &d);
    return acc;
}

gaudit_conf_result gaudit_xs_box_upload(const gaudit_conf_env *env, uid_t uid, gaudit_xs_upload_op op,
                                        const char *uploader, const char *sctl)
{
    if (env == NULL || env->root == NULL || uid == 0 || (uploader != NULL && !plain_path(uploader)))
        return GAUDIT_CONF_ERROR;
    xs_disks d;
    int have = list_read(env, &d);
    if (have < 0)
        return GAUDIT_CONF_FOREIGN;
    if (have == 0 || !d.box[0])
        return GAUDIT_CONF_NOT_THERE;
    if (d.uid != uid)
        return GAUDIT_CONF_PRECONDITION;
    if (op == GAUDIT_XS_UPLOAD_PAUSE) {
        /* The path unit first, so nothing starts it again; then a run under
         * way stopped: its status stays as it was, its own copies known. */
        if (systemctl(sctl, "disable", "--now", XS_UPLOAD_PATH_UNIT) != 0
            || systemctl(sctl, "stop", NULL, XS_UPLOAD_SERVICE) != 0)
            return GAUDIT_CONF_ERROR;
        return GAUDIT_CONF_WRITTEN;
    }
    if (op == GAUDIT_XS_UPLOAD_RESUME)
        return systemctl(sctl, "enable", "--now", XS_UPLOAD_PATH_UNIT) == 0 ? GAUDIT_CONF_WRITTEN : GAUDIT_CONF_ERROR;
    if (uploader == NULL)
        return GAUDIT_CONF_WRITTEN;
    char *argv[] = { (char *)uploader, (char *)"--purge-own", NULL };
    return run(argv) == 0 ? GAUDIT_CONF_REMOVED : GAUDIT_CONF_ERROR;
}
