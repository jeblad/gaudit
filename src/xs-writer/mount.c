/* SPDX-License-Identifier: GPL-3.0-only */
/* Finding and mounting a disk for secondary copies. See mount.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mount.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

int xs_udev_fs_type(const char *text, char *type, size_t size)
{
    static const char key[] = "E:ID_FS_TYPE=";
    for (const char *l = text; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        if (strncmp(l, key, sizeof key - 1) != 0)
            continue;
        const char *v = l + sizeof key - 1;
        size_t n = strcspn(v, "\n");
        if (n == 0 || n >= size)
            return -1;
        memcpy(type, v, n);
        type[n] = '\0';
        return 0;
    }
    return -1;
}

int xs_mountinfo_has(const char *text, unsigned maj, unsigned min)
{
    for (const char *l = text; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        unsigned a, b;
        /* "36 35 8:17 / /media/x rw ..." */
        if (sscanf(l, "%*u %*u %u:%u", &a, &b) == 2 && a == maj && b == min)
            return 1;
    }
    return 0;
}

int xs_fs_allowed(const char *type)
{
    return strcmp(type, "vfat") == 0 || strcmp(type, "exfat") == 0 || strcmp(type, "ext4") == 0;
}

static char *read_text(const char *path, size_t max)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    char *buf = malloc(max + 1);
    size_t len = 0;
    while (buf && len < max) {
        ssize_t n = read(fd, buf + len, max - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        len += (size_t)n;
    }
    close(fd);
    if (buf)
        buf[len] = '\0';
    return buf;
}

int xs_private_mounts(void)
{
    if (unshare(CLONE_NEWNS) != 0)
        return -1;
    return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
}

int xs_disk_mount(const char *uuid, const char *dir, const char **code)
{
    char link[PATH_MAX], dev[PATH_MAX];
    *code = "disk";
    snprintf(link, sizeof link, "/dev/disk/by-uuid/%s", uuid);
    if (!realpath(link, dev) || strncmp(dev, "/dev/", 5) != 0)
        return -1;
    struct stat st;
    if (stat(dev, &st) != 0 || !S_ISBLK(st.st_mode))
        return -1;
    unsigned maj = major(st.st_rdev), min = minor(st.st_rdev);

    char path[64], type[32];
    snprintf(path, sizeof path, "/run/udev/data/b%u:%u", maj, min);
    char *record = read_text(path, 64 * 1024);
    int typed = record && xs_udev_fs_type(record, type, sizeof type) == 0;
    free(record);
    if (!typed || !xs_fs_allowed(type)) {
        *code = "fstype";
        return -1;
    }
    char *info = read_text("/proc/self/mountinfo", 4 * 1024 * 1024);
    int mounted = !info || xs_mountinfo_has(info, maj, min);
    free(info);
    if (mounted) {
        *code = "mounted";
        return -1;
    }

    *code = "io";
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    struct stat d;
    if (lstat(dir, &d) != 0 || !S_ISDIR(d.st_mode) || d.st_uid != 0 || (d.st_mode & 077))
        return -1;
    const char *opts = strcmp(type, "ext4") == 0 ? "" : "umask=077";
    if (mount(dev, dir, type, MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME, opts) != 0)
        return -1;
    *code = NULL;
    return 0;
}

int xs_disk_unmount(const char *dir)
{
    int rc = umount2(dir, 0);
    if (rc != 0) {
        /* Something still has it open: said, and let go of once it is
         * closed, which is when this program ends. */
        fprintf(stderr, "gaudit-xs-writer: %s could not be unmounted cleanly: %s\n", dir, strerror(errno));
        (void)umount2(dir, MNT_DETACH);
    }
    rmdir(dir);
    return rc;
}
