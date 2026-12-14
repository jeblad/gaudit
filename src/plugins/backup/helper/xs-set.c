/* SPDX-License-Identifier: GPL-3.0-only */
/* The disks for secondary copies, kept from the account. See xs-set.h. */
#include "xs-set.h"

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

int gaudit_xs_service_text(const char *program, char *buf, size_t size)
{
    int len = 0;
    if (!plain_path(program))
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
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH\n"
        "RestrictAddressFamilies=AF_UNIX\n"
        "SystemCallArchitectures=native\n"
        "LockPersonality=yes\n"
        "MemoryDenyWriteExecute=yes\n"
        "RestrictRealtime=yes\n"
        "Nice=10\n"
        "IOSchedulingClass=best-effort\n"
        "IOSchedulingPriority=7\n"
        "RuntimeMaxSec=12h\n",
        program);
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
            len = gaudit_xs_service_text(program, text, sizeof text);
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
