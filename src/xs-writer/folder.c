/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-folder <folder>: the writer's own session (session.h), run as
 * the user, with a folder of the user's own as its disk: secondary copies
 * in a cloud folder, uploaded by the service's client (AGENTS.md, "Copies
 * in a cloud folder"). The same parts, manifest, rotation and reading back
 * as on the disks; no root, no mount, no record of whole copies, so the
 * old copy here never goes first.
 *
 * Started by gaudit-copies with one end of a socket pair on standard input
 * and output; the folder by its absolute path, opened without following a
 * link at its end, and only the user's own and not writable by others. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "session.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int open_folder(const char *uuid, const char **code, void *data)
{
    (void)uuid;
    int fd = dup(*(int *)data);
    if (fd < 0)
        *code = "io";
    return fd;
}

int main(int argc, char *argv[])
{
    signal(SIGPIPE, SIG_IGN);
    umask(077);
    if (argc != 2 || argv[1][0] != '/') {
        fprintf(stderr, "usage: gaudit-xs-folder /absolute/folder\n");
        return 2;
    }
    int fd = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || st.st_uid != getuid() || (st.st_mode & 022)) {
        fprintf(stderr, "gaudit-xs-folder: %s is not a folder of the user's own\n", argv[1]);
        (void)!write(1, "error disk\n", 11);
        return 1;
    }
    int rc = xs_session(0, 1, open_folder, &fd, NULL);
    close(fd);
    return rc == 0 || rc == XS_SESSION_GONE ? 0 : 1;
}
