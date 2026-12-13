/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "record.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define HEAD "gaudit-xs-written 1"
#define RECORD_MAX (16 * 1024)

int xs_record_parse(const char *text, size_t len, xs_record *r)
{
    memset(r, 0, sizeof *r);
    if (len >= RECORD_MAX || memchr(text, '\0', len))
        return -1;
    char buf[RECORD_MAX];
    memcpy(buf, text, len);
    buf[len] = '\0';
    char *save = NULL;
    int line_no = 0;
    for (char *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save), line_no++) {
        if (line_no == 0) {
            if (strcmp(l, HEAD) != 0)
                return -1;
            continue;
        }
        xs_whole w = { 0 };
        char tail;
        if (r->n >= XS_DISKS_MAX ||
            sscanf(l, "copy %64s %100s %" SCNd64 " %" SCNd64 "%c", w.uuid, w.archive, &w.made, &w.written, &tail) != 4 ||
            !xs_uuid_ok(w.uuid) || !xs_archive_ok(w.archive) || w.made < 0 || w.written < 0)
            return -1;
        r->w[r->n++] = w;
    }
    return line_no > 0 ? 0 : -1;
}

int xs_record_read(const char *path, xs_record *r)
{
    memset(r, 0, sizeof *r);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    struct stat st;
    char buf[RECORD_MAX];
    ssize_t n = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 022) &&
        st.st_size < (off_t)sizeof buf)
        n = read(fd, buf, sizeof buf);
    close(fd);
    return n >= 0 && n == st.st_size ? xs_record_parse(buf, (size_t)n, r) : -1;
}

int xs_record_note(const char *path, const char *uuid, const char *archive, int64_t made, int64_t written)
{
    xs_record r;
    if (!xs_uuid_ok(uuid) || (archive && !xs_archive_ok(archive)))
        return -1;
    if (xs_record_read(path, &r) != 0)
        memset(&r, 0, sizeof r);   /* not as written: begun again */
    size_t at = r.n;
    for (size_t i = 0; i < r.n; i++)
        if (strcasecmp(r.w[i].uuid, uuid) == 0)
            at = i;
    if (archive == NULL) {
        if (at == r.n)
            return 0;
        memmove(&r.w[at], &r.w[at + 1], (r.n - at - 1) * sizeof r.w[0]);
        r.n--;
    } else {
        if (at == r.n) {
            if (r.n >= XS_DISKS_MAX)
                return -1;
            r.n++;
        }
        xs_whole *w = &r.w[at];
        snprintf(w->uuid, sizeof w->uuid, "%s", uuid);
        snprintf(w->archive, sizeof w->archive, "%s", archive);
        w->made = made;
        w->written = written;
    }

    char tmp[512];
    if (snprintf(tmp, sizeof tmp, "%s.partial", path) >= (int)sizeof tmp)
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    fprintf(f, HEAD "\n");
    for (size_t i = 0; i < r.n; i++)
        fprintf(f, "copy %s %s %" PRId64 " %" PRId64 "\n", r.w[i].uuid, r.w[i].archive, r.w[i].made,
                r.w[i].written);
    int rc = fflush(f) == 0 && fsync(fileno(f)) == 0 ? 0 : -1;
    if (fclose(f) != 0)
        rc = -1;
    if (rc == 0)
        rc = rename(tmp, path);
    if (rc != 0)
        unlink(tmp);
    return rc;
}

int xs_record_other(const xs_record *r, const xs_disks *d, const char *this_uuid, int64_t min_made, int64_t now)
{
    int best = -1;
    for (size_t i = 0; i < r->n; i++) {
        const xs_whole *w = &r->w[i];
        if (strcasecmp(w->uuid, this_uuid) == 0 || !xs_disks_has(d, w->uuid) || w->made < min_made ||
            w->written > now || now - w->written > XS_RECORD_MAX_AGE)
            continue;
        if (best < 0 || w->made > r->w[best].made)
            best = (int)i;
    }
    return best;
}
