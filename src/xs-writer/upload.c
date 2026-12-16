/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-upload: the copies kept by root, uploaded by root. See upload.h.
 * Run as root by its unit only; plain C, no GLib. Every program it starts
 * has a fixed path, a fixed argv and an environment of its own. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "upload.h"

#include "box.h"
#include "disks.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RCLONE "/usr/bin/rclone"
#define ARCHIVEMOUNT "/usr/bin/archivemount"
#define RUN_DIR "/run/gaudit-xs"
#define MOUNT_DIR RUN_DIR "/upload"
#define LIST_MAX 64
#define TEMP_DIR "/var/cache/gaudit-xs/tmp"

/* A small file of root's own, not writable by others; mode_mask the bits
 * that must be off. Its text, or NULL. */
static char *read_root_file(const char *path, mode_t mode_mask, size_t max, size_t *len)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & mode_mask) != 0
        || (size_t)st.st_size > max) {
        close(fd);
        return NULL;
    }
    char *text = malloc((size_t)st.st_size + 1);
    ssize_t n = text ? read(fd, text, (size_t)st.st_size) : -1;
    close(fd);
    if (n != st.st_size) {
        free(text);
        return NULL;
    }
    text[n] = '\0';
    *len = (size_t)n;
    return text;
}

/* argv run with a fixed environment; its standard output into out (at most
 * size - 1 bytes) when out is not NULL. Its exit status, or -1. */
static int run(char *const argv[], char *out, size_t size)
{
    static char *const env[] = { (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", (char *)"HOME=/root",
                                 (char *)"LC_ALL=C", (char *)"RCLONE_CONFIG=/" XS_UPLOAD_RCLONE_PATH,
                                 (char *)"RCLONE_CACHE_DIR=/var/cache/gaudit-xs/rclone", NULL };
    int p[2] = { -1, -1 };
    if (out != NULL && pipe2(p, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(out != NULL ? p[1] : STDERR_FILENO, STDOUT_FILENO) < 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    if (out != NULL) {
        close(p[1]);
        size_t len = 0;
        ssize_t n;
        char sink[4096];
        while ((n = read(p[0], len < size - 1 ? out + len : sink, len < size - 1 ? size - 1 - len : sizeof sink)) > 0
               || (n < 0 && errno == EINTR))
            if (n > 0 && len < size - 1)
                len += (size_t)n;
        out[len] = '\0';
        close(p[0]);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void write_status(const char *result, const char *const *remote, size_t n)
{
    char tmp[128];
    snprintf(tmp, sizeof tmp, "/%s.partial", XS_UPLOAD_STATUS_PATH);
    FILE *f = fopen(tmp, "w");
    if (f == NULL)
        return;
    fprintf(f, "gaudit-xs-upload 1\nended %lld %s\n", (long long)time(NULL), result);
    for (size_t i = 0; i < n; i++)
        fprintf(f, "copy %s\n", remote[i]);
    int ok = fflush(f) == 0 && fsync(fileno(f)) == 0 && fchmod(fileno(f), 0644) == 0;
    ok &= fclose(f) == 0;
    if (!ok || rename(tmp, "/" XS_UPLOAD_STATUS_PATH) != 0)
        unlink(tmp);
}

/* The folders at the remote, from rclone lsf: one "name/" per line. */
static size_t remote_folders(const char *remote, char *buf, size_t size, const char **out, size_t max)
{
    char *argv[] = { (char *)RCLONE, (char *)"lsf", (char *)"--dirs-only", (char *)"--max-depth", (char *)"1",
                     (char *)remote, NULL };
    if (run(argv, buf, size) != 0)
        return (size_t)-1;
    size_t n = 0;
    for (char *line = strtok(buf, "\n"); line != NULL && n < max; line = strtok(NULL, "\n")) {
        size_t l = strlen(line);
        if (l > 1 && line[l - 1] == '/') {
            line[l - 1] = '\0';
            out[n++] = line;
        }
    }
    return n;
}

/* What this program put at the remote before, by its last status: kept
 * through a run that fails, so a copy of its own is never forgotten and
 * left behind at the remote. */
static const char *prev[LIST_MAX];
static size_t nprev;

static void failed(void)
{
    write_status("failed", prev, nprev);
}

int main(int argc, char *argv[])
{
    umask(077);
    /* --purge-own: every copy this program put at the remote removed, once,
     * whatever the container holds: the copies have been moved elsewhere
     * (a cloud folder) and the user has confirmed they are at the service.
     * Started by the helper only, at the user's word. */
    int purge_own = argc == 2 && strcmp(argv[1], "--purge-own") == 0;
    if (argc > 1 && !purge_own) {
        fprintf(stderr, "gaudit-xs-upload: no such option\n");
        return 2;
    }
    size_t slen;
    char *before = read_root_file("/" XS_UPLOAD_STATUS_PATH, 022, 64 * 1024, &slen);
    nprev = xs_upload_status_copies(before, prev, LIST_MAX);
    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "gaudit-xs-upload: run by its unit, as root\n");
        return 2;
    }
    size_t len;
    xs_disks disks;
    char *text = read_root_file("/" XS_DISKS_PATH, 022, 8192, &len);
    if (text == NULL || xs_disks_parse(text, len, &disks) != 0 || !disks.box[0]) {
        free(text);
        fprintf(stderr, "gaudit-xs-upload: no container on root's list\n");
        return 0;
    }
    free(text);
    char remote[XS_UPLOAD_REMOTE_MAX + 1];
    text = read_root_file("/" XS_UPLOAD_SETUP_PATH, 077, 1024, &len);
    if (text == NULL || xs_upload_parse(text, len, remote, sizeof remote) != 0) {
        free(text);
        fprintf(stderr, "gaudit-xs-upload: /%s is missing or not as written\n", XS_UPLOAD_SETUP_PATH);
        failed();
        return 1;
    }
    free(text);
    struct stat st;
    if (lstat("/" XS_UPLOAD_RCLONE_PATH, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 077)) {
        fprintf(stderr, "gaudit-xs-upload: /%s is missing, or others may read it\n", XS_UPLOAD_RCLONE_PATH);
        failed();
        return 1;
    }

    if (purge_own) {
        const char *left[LIST_MAX];
        size_t nl = 0;
        int rc = 0;
        for (size_t i = 0; i < nprev; i++) {
            char target[XS_UPLOAD_REMOTE_MAX + 160];
            snprintf(target, sizeof target, "%s/%s", remote, prev[i]);
            char *purge_argv[] = { (char *)RCLONE, (char *)"purge", target, NULL };
            int pr = run(purge_argv, NULL, 0);
            /* 3: rclone's "directory not found": gone already. */
            if (pr != 0 && pr != 3) {
                rc = 1;
                left[nl++] = prev[i];   /* still ours, for the next try */
            } else {
                fprintf(stderr, "gaudit-xs-upload: %s removed at the remote\n", prev[i]);
            }
        }
        write_status(rc == 0 ? "ok" : "failed", left, nl);
        free(before);
        return rc;
    }

    /* What the container holds; nothing to do while it holds no whole copy. */
    char box_path[XS_BOX_PATH_MAX + 32];
    snprintf(box_path, sizeof box_path, "%s/%s", disks.box, XS_BOX_FILE);
    int fd = open(box_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    xs_box_copy copies[XS_BOX_COPIES_MAX];
    int n = fd >= 0 ? xs_box_list(fd, copies, XS_BOX_COPIES_MAX) : -1;
    if (fd >= 0)
        close(fd);
    size_t whole = 0;
    for (int i = 0; i < n; i++)
        whole += copies[i].whole != 0;
    if (n < 0 || whole == 0) {
        fprintf(stderr, "gaudit-xs-upload: the container holds no whole copy\n");
        write_status(n < 0 ? "failed" : "nothing", prev, nprev);
        return n < 0 ? 1 : 0;
    }

    /* Mounted where nothing else sees it, read-only. */
    if (unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0
        || (mkdir(RUN_DIR, 0700) != 0 && errno != EEXIST) || (mkdir(MOUNT_DIR, 0700) != 0 && errno != EEXIST)) {
        fprintf(stderr, "gaudit-xs-upload: %s\n", strerror(errno));
        failed();
        return 1;
    }
    char *mount_argv[] = { (char *)ARCHIVEMOUNT, (char *)"-o", (char *)"readonly", box_path, (char *)MOUNT_DIR, NULL };
    if (run(mount_argv, NULL, 0) != 0) {
        fprintf(stderr, "gaudit-xs-upload: the container could not be mounted (is archivemount installed?)\n");
        failed();
        return 1;
    }

    /* Copied, never synced: a container lost never empties the remote. The
     * parts first, each copy's manifest only once they are all there, as on
     * a disk: a copy half uploaded never looks whole at the service. rclone
     * uploads several files at a time, so the small manifest would
     * otherwise be there long before the parts. */
    /* One file at a time, read straight through: archivemount reads the
     * container from its start again for every step back, so files read
     * side by side make it crawl. A service that wants a file's checksum
     * before the upload (Jottacloud) has rclone keep a copy of it while it
     * uploads: on the disk, in root's own folder, never in /tmp, which may
     * be memory. */
    if ((mkdir("/var/cache/gaudit-xs", 0700) != 0 && errno != EEXIST)
        || (mkdir(TEMP_DIR, 0700) != 0 && errno != EEXIST)) {
        fprintf(stderr, "gaudit-xs-upload: %s: %s\n", TEMP_DIR, strerror(errno));
        (void)umount2(MOUNT_DIR, MNT_DETACH);
        failed();
        return 1;
    }
#define ONE_AT_A_TIME (char *)"--transfers", (char *)"1", (char *)"--checkers", (char *)"1", \
                      (char *)"--multi-thread-streams", (char *)"0", (char *)"--temp-dir", (char *)TEMP_DIR
    char *parts_argv[] = { (char *)RCLONE, (char *)"copy", (char *)MOUNT_DIR, remote, ONE_AT_A_TIME,
                           (char *)"--exclude", (char *)"**/" XS_BOX_PAD, (char *)"--exclude", (char *)"**/manifest",
                           NULL };
    char *manifests_argv[] = { (char *)RCLONE, (char *)"copy", (char *)MOUNT_DIR, remote, ONE_AT_A_TIME,
                               (char *)"--include", (char *)"**/manifest", NULL };
    int rc = run(parts_argv, NULL, 0);
    if (rc == 0)
        rc = run(manifests_argv, NULL, 0);

    /* What the container no longer has goes at the remote, one copy's
     * folder at a time: only what this program put there before (its last
     * status), and never while nothing whole is here. */
    static char listing[64 * 1024];
    const char *at_remote[LIST_MAX], *purge[LIST_MAX];
    size_t nr = rc == 0 ? remote_folders(remote, listing, sizeof listing, at_remote, LIST_MAX) : (size_t)-1;
    size_t np = nr != (size_t)-1 ? xs_upload_to_purge(at_remote, nr, prev, nprev, copies, (size_t)n, purge, LIST_MAX) : 0;
    for (size_t i = 0; i < np; i++) {
        char target[XS_UPLOAD_REMOTE_MAX + 160];
        snprintf(target, sizeof target, "%s/%s", remote, purge[i]);
        char *purge_argv[] = { (char *)RCLONE, (char *)"purge", target, NULL };
        if (run(purge_argv, NULL, 0) != 0)
            rc = rc ? rc : 1;
        else
            fprintf(stderr, "gaudit-xs-upload: %s removed at the remote, since the container no longer has it\n",
                    purge[i]);
    }
    if (umount2(MOUNT_DIR, MNT_DETACH) != 0)
        fprintf(stderr, "gaudit-xs-upload: %s could not be unmounted: %s\n", MOUNT_DIR, strerror(errno));

    /* What is ours at the remote now, for the report and the next purge:
     * the container's copies found there. */
    if (rc == 0) {
        nr = remote_folders(remote, listing, sizeof listing, at_remote, LIST_MAX);
        const char *ours[LIST_MAX];
        size_t no = 0;
        for (size_t r = 0; nr != (size_t)-1 && r < nr; r++)
            for (int i = 0; i < n; i++)
                if (copies[i].whole && strcmp(copies[i].folder, at_remote[r]) == 0 && no < LIST_MAX)
                    ours[no++] = at_remote[r];
        write_status("ok", ours, no);
    } else {
        failed();
    }
    free(before);
    return rc == 0 ? 0 : 1;
}
