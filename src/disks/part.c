/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* O_DIRECT */
#endif
#include "part.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define BLOCK (1 << 20)
#define ALIGN 4096          /* what O_DIRECT asks of the buffer and the length */
#define SAID_MAX (64 * 1024)

struct GauditXsTee {
    int in, file;
    int error;
    guint64 size;
    GChecksum *sum;
    GThread *thread;
};

static int write_whole(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? errno : EIO;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static gpointer tee_run(gpointer data)
{
    GauditXsTee *t = data;
    g_autofree char *buf = g_malloc(BLOCK);
    for (;;) {
        ssize_t n = read(t->in, buf, BLOCK);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            t->error = errno;
        if (n <= 0)
            break;
        g_checksum_update(t->sum, (const guchar *)buf, n);
        t->size += (guint64)n;
        t->error = write_whole(t->file, buf, (size_t)n);
        if (t->error != 0)
            break;
    }
    close(t->in);
    return NULL;
}

GauditXsTee *gaudit_xs_tee_start(int in, int file)
{
    GauditXsTee *t = g_new0(GauditXsTee, 1);
    t->in = in;
    t->file = file;
    t->sum = g_checksum_new(G_CHECKSUM_SHA256);
    t->thread = g_thread_new("gaudit-part", tee_run, t);
    return t;
}

int gaudit_xs_tee_finish(GauditXsTee *t, guint64 *size, char sha[65])
{
    g_thread_join(t->thread);
    int error = t->error;
    if (error == 0 && fsync(t->file) != 0)
        error = errno;
    if (close(t->file) != 0 && error == 0)
        error = errno;
    *size = t->size;
    g_strlcpy(sha, g_checksum_get_string(t->sum), 65);
    g_checksum_free(t->sum);
    g_free(t);
    return error;
}

int gaudit_xs_read_back(int dirfd, const char *name, guint64 *size, char sha[65])
{
    *size = 0;
    sha[0] = '\0';
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECT);
    if (fd < 0 && errno == EINVAL) {
        /* A filesystem without it: what is in memory is dropped instead, as
         * far as the kernel will. All of it is on the disk already. */
        fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0)
            (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    }
    if (fd < 0)
        return errno;
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    char *buf = g_aligned_alloc(1, BLOCK, ALIGN);
    int error = 0;
    for (;;) {
        ssize_t n = read(fd, buf, BLOCK);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            error = errno;
        if (n <= 0)
            break;
        g_checksum_update(sum, (const guchar *)buf, n);
        *size += (guint64)n;
        /* Shorter than asked for is the end, and the next would not begin
         * on a whole block. */
        if (n % ALIGN != 0)
            break;
    }
    close(fd);
    g_aligned_free(buf);
    g_strlcpy(sha, g_checksum_get_string(sum), 65);
    g_checksum_free(sum);
    return error;
}

/* --- What Borg says ---------------------------------------------------------- */

struct GauditXsSaid {
    int in;
    GString *text;
    GThread *thread;
};

static gpointer said_run(gpointer data)
{
    GauditXsSaid *s = data;
    char buf[4096];
    for (;;) {
        ssize_t n = read(s->in, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        (void)write_whole(2, buf, (size_t)n);   /* the journal, with the service's own */
        if (s->text->len + (size_t)n <= SAID_MAX)
            g_string_append_len(s->text, buf, n);
    }
    close(s->in);
    return NULL;
}

GauditXsSaid *gaudit_xs_said_start(int in)
{
    GauditXsSaid *s = g_new0(GauditXsSaid, 1);
    s->in = in;
    s->text = g_string_new(NULL);
    s->thread = g_thread_new("gaudit-said", said_run, s);
    return s;
}

char *gaudit_xs_said_finish(GauditXsSaid *s)
{
    g_thread_join(s->thread);
    char *text = g_string_free(s->text, FALSE);
    g_free(s);
    return text;
}

GPtrArray *gaudit_xs_borg_missing(int code, const char *said)
{
    static const char before[] = "Include pattern '", after[] = "' never matched.";
    g_autoptr(GPtrArray) missing = g_ptr_array_new_with_free_func(g_free);
    if (code == 0)
        return g_steal_pointer(&missing);
    if (code != 1 && code != 101)
        return NULL;
    g_auto(GStrv) lines = g_strsplit(said, "\n", -1);
    for (char **l = lines; *l != NULL; l++) {
        char *line = g_strstrip(*l);
        if (g_str_has_prefix(line, before) && g_str_has_suffix(line, after)
            && strlen(line) > strlen(before) + strlen(after))
            g_ptr_array_add(missing, g_strndup(line + strlen(before),
                                               strlen(line) - strlen(before) - strlen(after)));
        else if (line[0] != '\0' && code == 1)
            return NULL;
    }
    return missing->len > 0 ? g_steal_pointer(&missing) : NULL;
}
