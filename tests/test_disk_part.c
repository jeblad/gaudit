/* SPDX-License-Identifier: GPL-3.0-only */
/* A part of a copy: hashed on its way to the disk, read back from the disk
 * and the same; and Borg's warnings told apart. */
#include "part.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* len bytes through the tee to name in dir, then read back. */
static void one(int dir, size_t len)
{
    g_autofree char *data = g_malloc(len + 1);
    for (size_t i = 0; i < len; i++)
        data[i] = (char)(i * 7 + i / 251);
    g_autofree char *want = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (guchar *)data, len);
    int p[2];
    CHECK(pipe2(p, O_CLOEXEC) == 0);
    GauditXsTee *t = gaudit_xs_tee_start(p[0], openat(dir, "part", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    for (size_t o = 0; o < len;) {
        ssize_t n = write(p[1], data + o, len - o);
        if (n <= 0)
            break;
        o += (size_t)n;
    }
    close(p[1]);
    guint64 size = 0, back = 0;
    char sha[65], on_disk[65];
    CHECK(gaudit_xs_tee_finish(t, &size, sha) == 0 && size == len && strcmp(sha, want) == 0);
    CHECK(gaudit_xs_read_back(dir, "part", &back, on_disk) == 0 && back == len && strcmp(on_disk, want) == 0);
    /* One byte not as it was written is seen. */
    if (len > 0) {
        int f = openat(dir, "part", O_WRONLY | O_CLOEXEC);
        char other = (char)(data[len / 2] + 1);
        CHECK(pwrite(f, &other, 1, (off_t)(len / 2)) == 1);
        close(f);
        CHECK(gaudit_xs_read_back(dir, "part", &back, on_disk) == 0 && back == len && strcmp(on_disk, want) != 0);
    }
}

static gboolean missing(int code, const char *said, const char *want)
{
    g_autoptr(GPtrArray) m = gaudit_xs_borg_missing(code, said);
    if (m == NULL)
        return want == NULL;
    g_ptr_array_add(m, NULL);
    g_autofree char *all = g_strjoinv("|", (char **)m->pdata);
    return want != NULL && strcmp(all, want) == 0;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    char top[] = "/tmp/gaudit-part-XXXXXX";
    CHECK(g_mkdtemp(top) != NULL);
    int dir = open(top, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    /* Nothing, less than a block, whole blocks, and an odd end. */
    static const size_t sizes[] = { 0, 1, 4096, 4097, 1 << 20, (3 << 20) + 5 };
    for (size_t i = 0; i < G_N_ELEMENTS(sizes); i++)
        one(dir, sizes[i]);
    guint64 size;
    char sha[65];
    CHECK(gaudit_xs_read_back(dir, "none", &size, sha) == ENOENT);
    CHECK(symlinkat("part", dir, "link") == 0 && gaudit_xs_read_back(dir, "link", &size, sha) != 0);

    /* A disk that takes no more: said, and the writer is told. */
    int full = open("/dev/full", O_WRONLY | O_CLOEXEC), p[2];
    if (full >= 0) {
        CHECK(pipe2(p, O_CLOEXEC) == 0);
        GauditXsTee *t = gaudit_xs_tee_start(p[0], full);
        char block[65536] = { 0 };
        ssize_t n;
        do
            n = write(p[1], block, sizeof block);
        while (n > 0);
        CHECK(n < 0 && errno == EPIPE);
        close(p[1]);
        CHECK(gaudit_xs_tee_finish(t, &size, sha) == ENOSPC);
    }

    /* As Borg 1.4.5 says it. */
    CHECK(missing(0, "", "") && missing(0, "anything", ""));
    CHECK(missing(101, "Include pattern 'home/me/Gone' never matched.\n", "home/me/Gone"));
    CHECK(missing(1, "Include pattern 'a' never matched.\nInclude pattern 'it's b' never matched.\n", "a|it's b"));
    CHECK(missing(1, "Include pattern 'a' never matched.\nsome other warning\n", NULL));
    CHECK(missing(101, "", NULL) && missing(1, "", NULL));
    CHECK(missing(2, "Include pattern 'a' never matched.\n", NULL) && missing(-1, "", NULL) && missing(107, "x", NULL));

    g_autofree char *rm = g_strdup_printf("rm -rf '%s'", top);
    CHECK(system(rm) == 0);
    if (failures > 0)
        fprintf(stderr, "%d failed\n", failures);
    return failures > 0;
}
