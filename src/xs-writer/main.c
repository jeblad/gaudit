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
#include "box.h"
#include "disks.h"
#include "mount.h"
#include "record.h"
#include "session.h"

#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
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
    int box;      /* the target is the container's staging, not a disk */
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

/* The container's staging folder, where a copy is written before it goes
 * into the container: root's, closed to everyone else, made as needed. */
static int open_staging(const xs_disks *d, const char **code)
{
    char path[XS_BOX_PATH_MAX + 16];
    snprintf(path, sizeof path, "%s/staging", d->box);
    int dir = open(d->box, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (dir < 0 || fstat(dir, &st) != 0 || st.st_uid != 0 || (st.st_mode & 077) != 0) {
        if (dir >= 0)
            close(dir);
        *code = "disk";
        return -1;
    }
    if (mkdirat(dir, "staging", 0700) != 0 && errno != EEXIST) {
        close(dir);
        *code = "io";
        return -1;
    }
    int fd = openat(dir, "staging", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(dir);
    if (fd < 0 || fstat(fd, &st) != 0 || st.st_uid != 0 || (st.st_mode & 077) != 0) {
        if (fd >= 0)
            close(fd);
        *code = "disk";
        return -1;
    }
    return fd;
}

/* Only for the container: a disk's copy stays on the disk. */
static int box_whole(int topfd, const char *folder, void *data)
{
    const Disk *disk = data;
    if (!disk->box)
        return 0;
    return xs_box_take(topfd, folder, disk->disks->box, disk->disks->box_keep,
                       (const char (*)[128])disk->disks->drop, disk->disks->n_drop, "/" XS_BOX_STATUS_PATH);
}

/* Only for the container: what it holds, for the same copy never twice. */
static int box_has(const char *folder, const char *selection, void *data)
{
    const Disk *disk = data;
    return disk->box ? xs_box_has(disk->disks->box, folder, selection) : 0;
}

/* Only for the container: a whole copy read out, to be moved to a cloud
 * folder. */
static int box_get(const char *folder, xs_box_file_fn file, xs_box_data_fn data, void *ctx, void *whole_data)
{
    const Disk *disk = whole_data;
    if (!disk->box)
        return ENOENT;
    int dir = open(disk->disks->box, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return errno;
    int fd = openat(dir, XS_BOX_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int e = errno;
    close(dir);
    if (fd < 0)
        return e == ENOENT ? ENOENT : e;
    int rc = xs_box_read(fd, folder, file, data, ctx);
    close(fd);
    return rc;
}

static int open_disk(const char *uuid, const char **code, void *data)
{
    Disk *disk = data;
    /* Kept by root: the container's staging, no disk to mount. One session
     * at a time, by the same lock. */
    if (strcmp(uuid, XS_BOX_KEY) == 0) {
        if (!disk->disks->box[0]) {
            *code = "disk";
            return -1;
        }
        char lock[160];
        snprintf(lock, sizeof lock, RUN_DIR "/%s.lock", XS_BOX_KEY);
        disk->lock = open(lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (disk->lock < 0 || flock(disk->lock, LOCK_EX | LOCK_NB) != 0) {
            *code = "busy";
            return -1;
        }
        disk->box = 1;
        return open_staging(disk->disks, code);
    }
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

/* gaudit-xs-writer --wipe <uuid> <uid>: run by the helper as root, with
 * the administrator password, when the user takes a disk out of the
 * rotation and asks for its copies to be deleted too. Never through the
 * socket, which the account can reach without a password. Only a disk on
 * root's list, kept for that account; the program's own copies, its
 * README and its folder, nothing else; the disk is forgotten in the
 * record, so it never stands in for another. Exit 0 done, 3 not plugged
 * in, 4 in use or mounted elsewhere, 2 refused, 1 failed. */
static int wipe(const char *uuid, const char *uid_text)
{
    char *end;
    unsigned long uid = strtoul(uid_text, &end, 10);
    xs_disks disks;
    if (getuid() != 0 || geteuid() != 0 || *end != '\0' || end == uid_text || !xs_uuid_ok(uuid)
        || read_list(&disks) != 0 || disks.uid != (uid_t)uid || !xs_disks_has(&disks, uuid)) {
        fprintf(stderr, "gaudit-xs-writer: wipe refused\n");
        return 2;
    }
    struct stat st;
    if ((mkdir(RUN_DIR, 0700) != 0 && errno != EEXIST) || lstat(RUN_DIR, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 077) || xs_private_mounts() != 0) {
        fprintf(stderr, "gaudit-xs-writer: %s\n", strerror(errno));
        return 1;
    }
    Disk disk = { .disks = &disks, .lock = -1 };
    const char *code = NULL;
    int rootfd = open_disk(uuid, &code, &disk);
    int rc = 0;
    if (rootfd < 0) {
        rc = code != NULL && strcmp(code, "disk") == 0 ? 3
             : code != NULL && (strcmp(code, "busy") == 0 || strcmp(code, "mounted") == 0) ? 4
                                                                                          : 1;
    } else {
        /* Forgotten first: a disk half emptied never stands in for another. */
        if (xs_record_note("/" XS_RECORD_PATH, uuid, NULL, 0, 0) != 0)
            rc = 1;
        int top = rc == 0 ? openat(rootfd, XS_TOP, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
        if (top >= 0) {
            xs_copy *c = NULL;
            size_t n = 0;
            if (xs_list(top, &c, &n) == 0) {
                for (size_t i = 0; i < n; i++)
                    if (c[i].folder[0] && xs_remove(top, c[i].folder) != 0)
                        rc = 1;
                xs_copies_free(c, n);
            } else {
                rc = 1;
            }
            close(top);
            if (rc == 0 && unlinkat(rootfd, XS_TOP, AT_REMOVEDIR) != 0 && errno != ENOENT)
                rc = 1;   /* something not the program's is left in it */
        } else if (rc == 0 && errno != ENOENT) {
            rc = 1;
        }
        if (xs_readme_remove(rootfd) < 0)
            rc = 1;
        syncfs(rootfd);
        close(rootfd);
        fprintf(stderr, "gaudit-xs-writer: the copies on %s were deleted at the user's word%s\n", uuid,
                rc == 0 ? "" : ", not all of them");
    }
    if (disk.mounted)
        (void)xs_disk_unmount(disk.dir);
    if (disk.lock >= 0)
        close(disk.lock);
    return rc;
}

int main(int argc, char *argv[])
{
    if (argc == 4 && strcmp(argv[1], "--wipe") == 0)
        return wipe(argv[2], argv[3]);
    if (argc != 1)
        return 2;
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
    const xs_session_opts opts = { .record = "/" XS_RECORD_PATH, .disks = &disks, .whole = box_whole,
                                   .whole_data = &disk, .has_copy = box_has, .get = box_get };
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
