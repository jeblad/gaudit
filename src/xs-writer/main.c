/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-writer: writes the secondary copies to their disks, as root, so
 * that nothing on the user's account can change the copies already there
 * (AGENTS.md, "A secondary copy on external disks"). Never SUID and never
 * started by the account: systemd starts one for each connection to its
 * socket (Accept=yes), the connection on standard input and output.
 *
 * Only the account on root's list may talk to it, told by the kernel's
 * credentials of the connection (SO_PEERCRED), never by anything it says;
 * only a disk on the list is opened, mounted in the writer's own mount
 * namespace, and unmounted again when the session ends. One session per
 * disk at a time. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "disks.h"
#include "mount.h"
#include "record.h"
#include "session.h"

#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define LIST "/" XS_DISKS_PATH
#define RUN_DIR "/run/gaudit-xs"

typedef struct {
    const xs_disks *disks;
    char dir[128];
    int mounted;
    int lock;
} Disk;

static void refuse(int out, const char *code)
{
    char line[64];
    int n = snprintf(line, sizeof line, "error %s\n", code);
    (void)!write(out, line, (size_t)n);
}

/* Root's list: root's own file, written by root only. */
static int read_list(xs_disks *d)
{
    int fd = open(LIST, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    char buf[4096];
    ssize_t n = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022) &&
        st.st_size < (off_t)sizeof buf)
        n = read(fd, buf, sizeof buf);
    close(fd);
    return n > 0 && n == st.st_size ? xs_disks_parse(buf, (size_t)n, d) : -1;
}

static int open_disk(const char *uuid, const char **code, void *data)
{
    Disk *disk = data;
    if (!xs_disks_has(disk->disks, uuid)) {
        *code = "disk";
        return -1;
    }
    char lock[160];
    snprintf(disk->dir, sizeof disk->dir, RUN_DIR "/%s", uuid);
    snprintf(lock, sizeof lock, RUN_DIR "/%s.lock", uuid);
    disk->lock = open(lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (disk->lock < 0 || flock(disk->lock, LOCK_EX | LOCK_NB) != 0) {
        *code = "busy";
        return -1;
    }
    if (xs_disk_mount(uuid, disk->dir, code) != 0)
        return -1;
    disk->mounted = 1;
    int fd = open(disk->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        *code = "io";
    return fd;
}

int main(void)
{
    umask(022);
    /* The user's side going away is said by write's EPIPE, never a signal
     * that would end the program before the disk is unmounted. */
    signal(SIGPIPE, SIG_IGN);
    int conn = 0;
    struct ucred cred;
    socklen_t len = sizeof cred;
    if (getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        fprintf(stderr, "gaudit-xs-writer: not started on a connection\n");
        return 1;
    }
    xs_disks disks;
    if (read_list(&disks) != 0) {
        fprintf(stderr, "gaudit-xs-writer: %s is missing or not as written\n", LIST);
        refuse(conn, "disk");
        return 1;
    }
    if (cred.uid != disks.uid) {
        fprintf(stderr, "gaudit-xs-writer: refused uid %u\n", (unsigned)cred.uid);
        refuse(conn, "denied");
        return 1;
    }
    struct stat st;
    if ((mkdir(RUN_DIR, 0700) != 0 && errno != EEXIST) || lstat(RUN_DIR, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 077) || xs_private_mounts() != 0) {
        fprintf(stderr, "gaudit-xs-writer: %s\n", strerror(errno));
        refuse(conn, "io");
        return 1;
    }
    Disk disk = { .disks = &disks, .lock = -1 };
    const xs_session_opts opts = { .record = "/" XS_RECORD_PATH, .disks = &disks };
    int rc = xs_session(conn, conn, open_disk, &disk, &opts);
    if (disk.mounted)
        (void)xs_disk_unmount(disk.dir);
    if (disk.lock >= 0)
        close(disk.lock);
    /* The connection is closed only now, once the disk is unmounted: the
     * user's side waits for that before it says the disk can be taken out. */
    close(conn);
    /* Stopped from the user's side is not a failure of the unit. */
    return rc == 0 || rc == XS_SESSION_GONE ? 0 : 1;
}
