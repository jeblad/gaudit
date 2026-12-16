/* SPDX-License-Identifier: GPL-3.0-only */
/* The container for secondary copies kept by root (box.h): copies added at
 * its end and dropped from its head, read back by tar itself, refused where
 * a copy is not whole or a name is not allowed. Run in a folder the test
 * makes; the append-only mark only where the test may set it (root). */
#define _GNU_SOURCE
#include "box.h"
#include "disks.h"
#include "upload.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(c)                                                                                                      \
    do {                                                                                                              \
        if (!(c)) {                                                                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c);                                    \
            failures++;                                                                                               \
        }                                                                                                             \
    } while (0)

static char root[64];

static void put(const char *folder, const char *name, size_t size, char fill)
{
    char p[640];
    snprintf(p, sizeof p, "%s/%s", root, folder);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/%s/%s", root, folder, name);
    FILE *f = fopen(p, "w");
    for (size_t i = 0; i < size; i++)
        fputc(fill, f);
    fclose(f);
}

static int box_fd(void)
{
    char p[640];
    snprintf(p, sizeof p, "%s/copies.tar", root);
    return open(p, O_RDWR | O_APPEND | O_CREAT, 0600);
}

/* What tar says about the container: 0 when it reads it in full. */
static int tar(const char *args)
{
    char cmd[600];
    snprintf(cmd, sizeof cmd, "cd '%s' && tar %s copies.tar > tar.out 2>&1", root, args);
    return system(cmd);
}

static int tar_out_has(const char *line)
{
    char p[256], buf[8192];
    snprintf(p, sizeof p, "%s/tar.out", root);
    FILE *f = fopen(p, "r");
    size_t n = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
    if (f)
        fclose(f);
    buf[n] = '\0';
    return strstr(buf, line) != NULL;
}

/* What xs_box_read gave: each file's name and size, and the bytes that
 * came, each checked against the letter its test file was filled with. */
struct reader {
    int n;
    char names[8][100];
    uint64_t sizes[8], got[8];
    int bad;
};

static int read_file(void *ctx, const char *name, uint64_t size)
{
    struct reader *r = ctx;
    if (r->n >= 8)
        return -1;
    snprintf(r->names[r->n], sizeof r->names[0], "%s", name);
    r->sizes[r->n] = size;
    r->got[r->n++] = 0;
    return 0;
}

static int read_data(void *ctx, const void *data, size_t len)
{
    struct reader *r = ctx;
    const unsigned char *d = data;
    char want = strcmp(r->names[r->n - 1], "manifest") == 0 ? 'm' : 'f';
    for (size_t i = 0; i < len; i++)
        r->bad += d[i] != (unsigned char)want;
    r->got[r->n - 1] += len;
    return 0;
}

int main(void)
{
    snprintf(root, sizeof root, "/tmp/gaudit-box-XXXXXX");
    if (!mkdtemp(root))
        return 1;
    int dir = open(root, O_RDONLY | O_DIRECTORY);

    put("h-1", "part-0000.zst.age", 1000, 'a');
    put("h-1", "part-0001.zst.age", 5000, 'b');
    put("h-1", "manifest", 100, 'm');
    put("h-2+0a1b2c3d", "part-0000.zst.age", 9000, 'c');
    put("h-2+0a1b2c3d", "manifest", 200, 'n');

    int fd = box_fd();
    CHECK(fd >= 0);
    xs_box_copy c[8];
    CHECK(xs_box_list(fd, c, 8) == 0);   /* empty */
    CHECK(xs_box_append(fd, dir, "h-1") == 0);
    CHECK(xs_box_append(fd, dir, "h-2+0a1b2c3d") == 0);
    int n = xs_box_list(fd, c, 8);
    CHECK(n == 2);
    CHECK(c[0].start == 0 && c[0].end % XS_BOX_ALIGN == 0 && c[1].start == c[0].end && c[1].end % XS_BOX_ALIGN == 0);
    CHECK(!strcmp(c[0].folder, "h-1") && c[0].whole && c[0].bytes == 6100);
    CHECK(!strcmp(c[1].folder, "h-2+0a1b2c3d") && c[1].whole && c[1].bytes == 9200);

    /* tar reads it to its last entry, the manifest after the parts. */
    CHECK(tar("-tf") == 0 && tar_out_has("h-1/part-0001.zst.age\nh-1/manifest\nh-1/.padding\nh-2+0a1b2c3d/"));
    char out[300];
    snprintf(out, sizeof out, "%s/out", root);
    mkdir(out, 0700);
    CHECK(tar("-C out -xf") == 0);
    char cmp[600];
    snprintf(cmp, sizeof cmp, "cmp -s '%s/h-1/part-0001.zst.age' '%s/out/h-1/part-0001.zst.age'", root, root);
    CHECK(system(cmp) == 0);

    /* Never one without a manifest, or one still under way. */
    put("h-3", "part-0000.zst.age", 10, 'x');
    CHECK(xs_box_append(fd, dir, "h-3") == EINVAL);
    put("h-3", "manifest", 10, 'x');
    put("h-3", "progress", 10, 'x');
    CHECK(xs_box_append(fd, dir, "h-3") == EINVAL);
    CHECK(xs_box_append(fd, dir, "../h-1") == EINVAL);
    CHECK(xs_box_append(fd, dir, ".hidden") == EINVAL);
    CHECK(xs_box_list(fd, c, 8) == 2);   /* as it was */
    close(fd);

    /* The oldest goes from the head; the rest is as it was. */
    CHECK(xs_box_drop_head(dir, "copies.tar") == 0);
    fd = box_fd();
    n = xs_box_list(fd, c, 8);
    CHECK(n == 1 && c[0].start == 0 && !strcmp(c[0].folder, "h-2+0a1b2c3d") && c[0].whole);
    CHECK(tar("-tf") == 0 && !tar_out_has("h-1/") && tar_out_has("h-2+0a1b2c3d/manifest"));
    close(fd);
    CHECK(xs_box_drop_head(dir, "copies.tar") == 0);
    fd = box_fd();
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 0 && xs_box_list(fd, c, 8) == 0);
    CHECK(xs_box_drop_head(dir, "copies.tar") == ENOENT);

    /* Not as written: a header spoiled. */
    CHECK(xs_box_append(fd, dir, "h-1") == 0);
    pwrite(fd, "x", 1, 0);
    CHECK(xs_box_list(fd, c, 8) == -1);

    /* The append-only mark, where the test may set it. */
    int r = xs_box_append_only(fd, 1);
    if (r == 0) {
        CHECK(ftruncate(fd, 0) != 0);
        CHECK(xs_box_append_only(fd, 0) == 0);
    } else {
        fprintf(stderr, "the append-only mark not tried: %s\n", strerror(r));
    }
    close(fd);

    /* Taken from staging: added, out of staging, rotated to keep, the
     * status written; a folder others may open is refused. */
    {
        char staging[96], box[96], status[96];
        snprintf(staging, sizeof staging, "%s/staging", root);
        snprintf(box, sizeof box, "%s/box", root);
        snprintf(status, sizeof status, "%s/status", root);
        mkdir(staging, 0700);
        mkdir(box, 0700);
        int top = open(staging, O_RDONLY | O_DIRECTORY);
        char save[64];
        snprintf(save, sizeof save, "%s", root);
        if (strlen(staging) >= sizeof root)
            return 1;
        memcpy(root, staging, strlen(staging) + 1);
        put("a-1", "part-0000.zst.age", 3000, 'a');
        put("a-1", "manifest", 50, 'm');
        put("a-2", "part-0000.zst.age", 4000, 'b');
        put("a-2", "manifest", 60, 'm');
        put("a-3", "part-0000.zst.age", 5000, 'c');
        put("a-3", "manifest", 70, 'm');
        memcpy(root, save, strlen(save) + 1);
        CHECK(xs_box_take(top, "a-1", box, 2, NULL, 0, status) == 0);
        CHECK(xs_box_take(top, "a-2", box, 2, NULL, 0, status) == 0);
        CHECK(xs_box_take(top, "a-3", box, 2, NULL, 0, status) == 0);
        struct stat sst;
        char gone[256];
        snprintf(gone, sizeof gone, "%s/a-1", staging);
        CHECK(stat(gone, &sst) != 0);   /* taken out of staging */
        char bp[256];
        snprintf(bp, sizeof bp, "%s/copies.tar", box);
        int bfd = open(bp, O_RDONLY);
        xs_box_copy bc[8];
        int bn = xs_box_list(bfd, bc, 8);
        CHECK(bn == 2 && !strcmp(bc[0].folder, "a-2") && !strcmp(bc[1].folder, "a-3") && bc[0].start == 0);
        close(bfd);
        FILE *sf = fopen(status, "r");
        char sbuf[512] = "";
        size_t sl = sf ? fread(sbuf, 1, sizeof sbuf - 1, sf) : 0;
        if (sf)
            fclose(sf);
        sbuf[sl] = '\0';
        CHECK(!strncmp(sbuf, "gaudit-xs-box 1\ncopy a-2 ", 25) && strstr(sbuf, "\ncopy a-3 ") != NULL
              && strstr(sbuf, "a-1") == NULL);
        CHECK(stat(status, &sst) == 0 && (sst.st_mode & 0777) == 0644);
        /* A copy the user took out of the pool goes first, before the
         * oldest, once the new one is whole; one not there is no matter. */
        memcpy(root, staging, strlen(staging) + 1);
        put("a-5", "part-0000.zst.age", 6000, 'e');
        put("a-5", "manifest", 80, 'm');
        put("a-6", "part-0000.zst.age", 7000, 'f');
        put("a-6", "manifest", 90, 'm');
        memcpy(root, save, strlen(save) + 1);
        const char drops[2][128] = { "a-3", "a-gone" };
        CHECK(xs_box_take(top, "a-5", box, 2, drops, 2, status) == 0);
        bfd = open(bp, O_RDONLY);
        bn = xs_box_list(bfd, bc, 8);
        CHECK(bn == 2 && !strcmp(bc[0].folder, "a-2") && !strcmp(bc[1].folder, "a-5") && bc[1].bytes == 6080);
        close(bfd);
        /* One copy cut out of the middle, the others whole around it. */
        CHECK(xs_box_take(top, "a-6", box, 3, NULL, 0, status) == 0);
        int bd = open(box, O_RDONLY | O_DIRECTORY);
        CHECK(xs_box_drop(bd, "copies.tar", "a-5") == 0);
        CHECK(xs_box_drop(bd, "copies.tar", "a-5") == ENOENT);
        CHECK(xs_box_drop(bd, "copies.tar", "../x") == EINVAL);
        close(bd);
        bfd = open(bp, O_RDONLY);
        bn = xs_box_list(bfd, bc, 8);
        CHECK(bn == 2 && !strcmp(bc[0].folder, "a-2") && !strcmp(bc[1].folder, "a-6") && bc[1].start == bc[0].end
              && bc[0].bytes == 4060 && bc[1].bytes == 7090 && bc[1].whole);
        close(bfd);
        /* A copy read out: the manifest first, then its parts, no padding,
         * every byte as written. */
        {
            struct reader rd = { 0 };
            bfd = open(bp, O_RDONLY);
            CHECK(xs_box_read(bfd, "a-6", read_file, read_data, &rd) == 0);
            CHECK(rd.n == 2 && !strcmp(rd.names[0], "manifest") && !strcmp(rd.names[1], "part-0000.zst.age")
                  && rd.sizes[0] == 90 && rd.sizes[1] == 7000 && rd.got[0] == 90 && rd.got[1] == 7000 && rd.bad == 0);
            CHECK(xs_box_read(bfd, "a-5", read_file, read_data, &rd) == ENOENT);
            CHECK(xs_box_read(bfd, "../a", read_file, read_data, &rd) == EINVAL);
            close(bfd);
        }
        /* An archive's name with colons, as the program's own backup makes
         * them, is taken as any other. */
        memcpy(root, staging, strlen(staging) + 1);
        put("h-2026-12-15T03:00:01", "part-0000.zst.age", 10, 'g');
        put("h-2026-12-15T03:00:01", "manifest", 5, 'm');
        memcpy(root, save, strlen(save) + 1);
        CHECK(xs_box_take(top, "h-2026-12-15T03:00:01", box, 4, NULL, 0, status) == 0);
        bfd = open(bp, O_RDONLY);
        bn = xs_box_list(bfd, bc, 8);
        CHECK(bn == 3 && !strcmp(bc[2].folder, "h-2026-12-15T03:00:01") && bc[2].whole);
        close(bfd);
        bd = open(box, O_RDONLY | O_DIRECTORY);
        CHECK(xs_box_drop(bd, "copies.tar", "h-2026-12-15T03:00:01") == 0);
        close(bd);
        /* Not taken where others may open the folder. */
        chmod(box, 0750);
        put("staging/a-4", "manifest", 10, 'm');
        CHECK(xs_box_take(top, "a-4", box, 2, NULL, 0, NULL) == EPERM);
        CHECK(xs_box_take(top, "a-4", "relative", 2, NULL, 0, NULL) == EINVAL);
        close(top);
    }

    /* What the container holds, by a copy's manifest: the same copy, one
     * of the same archive with other folders, or none. */
    {
        char hb[96], mf[160];
        snprintf(hb, sizeof hb, "%s/hasbox", root);
        mkdir(hb, 0700);
        put("hasbox/x-1", "part-0000.zst.age", 700, 'p');
        snprintf(mf, sizeof mf, "%s/hasbox/x-1/manifest", root);
        FILE *m = fopen(mf, "w");
        fprintf(m, "gaudit-extstore-manifest 1\narchive x-1\nmade 1\nselection %064d\nend 1\n", 7);
        fclose(m);
        int hd = open(hb, O_RDONLY | O_DIRECTORY);
        CHECK(xs_box_take(hd, "x-1", hb, 2, NULL, 0, NULL) == 0);
        char same[65], other[65];
        snprintf(same, sizeof same, "%064d", 7);
        snprintf(other, sizeof other, "%064d", 8);
        CHECK(xs_box_has(hb, "x-1", same) == 1);
        CHECK(xs_box_has(hb, "x-1", other) == 2);
        CHECK(xs_box_has(hb, "x-2", same) == 0);
        CHECK(xs_box_has("/nonexistent", "x-1", same) == 0);
        close(hd);
    }

    /* Root's list with the container: at most once, last, kept 1 to 4. */
    {
        xs_disks d;
        const char *ok = "gaudit-xs-disks 1\nuid 1000\ndisk 1234-ABCD\nbox 2 /var/backups/gaudit\n";
        CHECK(xs_disks_parse(ok, strlen(ok), &d) == 0 && d.box_keep == 2 && !strcmp(d.box, "/var/backups/gaudit"));
        char back[256];
        CHECK(xs_disks_format(&d, back, sizeof back) == (int)strlen(ok) && !strcmp(back, ok));
        /* The copies the user took out of the pool, after the box. */
        const char *dropped = "gaudit-xs-disks 1\nuid 1000\nbox 1 /var/backups/gaudit\ndrop 70ec31-c57d4cc4\n"
                              "drop h-2026+00d82ad6\n";
        CHECK(xs_disks_parse(dropped, strlen(dropped), &d) == 0 && d.n_drop == 2 && !strcmp(d.drop[1], "h-2026+00d82ad6") && !strcmp(d.drop[0], "70ec31-c57d4cc4"));
        CHECK(xs_disks_format(&d, back, sizeof back) == (int)strlen(dropped) && !strcmp(back, dropped));
        const char *bad[] = {
            "gaudit-xs-disks 1\nuid 1000\nbox 5 /var/backups/gaudit\n",
            "gaudit-xs-disks 1\nuid 1000\nbox 2 var/backups\n",
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/../etc\n",
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/b\nbox 2 /var/c\n",
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/b\ndisk 1234-ABCD\n",
            "gaudit-xs-disks 1\nuid 1000\ndrop a-1\nbox 2 /var/b\n",              /* a drop before the box */
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/b\ndrop a-1\ndrop a-1\n",   /* twice */
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/b\ndrop ../a\n",
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/b\ndrop .a\n",
            "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/b\ndrop a\ndrop b\ndrop c\ndrop d\ndrop e\n",
        };
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
            CHECK(xs_disks_parse(bad[i], strlen(bad[i]), &d) == -1);
    }

    /* The uploader's plain logic: the remote, its setup, what goes at the
     * remote, and its units. */
    {
        CHECK(xs_upload_remote_ok("jotta:gaudit-copies") && xs_upload_remote_ok("my_box-2:a/b.c"));
        const char *bad_remote[] = { "jotta:", "jotta:/", ":x", "jot ta:x", "jotta:a/../b", "jotta:./a", "jotta:a/",
                                     "jotta:a//b", "jotta", "jotta:a b", "jotta:a;b" };
        for (size_t i = 0; i < sizeof bad_remote / sizeof bad_remote[0]; i++)
            CHECK(!xs_upload_remote_ok(bad_remote[i]));
        char remote[256];
        const char *setup = "gaudit-xs-upload 1\nremote jotta:gaudit-copies\n";
        CHECK(xs_upload_parse(setup, strlen(setup), remote, sizeof remote) == 0 && !strcmp(remote, "jotta:gaudit-copies"));
        const char *bad_setup[] = { "gaudit-xs-upload 1\nremote jotta:\n", "gaudit-xs-upload 2\nremote jotta:x\n",
                                    "gaudit-xs-upload 1\nremote jotta:x\nremote jotta:y\n",
                                    "gaudit-xs-upload 1\nremote jotta:x" };
        for (size_t i = 0; i < sizeof bad_setup / sizeof bad_setup[0]; i++)
            CHECK(xs_upload_parse(bad_setup[i], strlen(bad_setup[i]), remote, sizeof remote) == -1);

        xs_box_copy local[2] = { { .folder = "h-2", .whole = 1 }, { .folder = "h-3+0a1b2c3d", .whole = 1 } };
        const char *at_remote[] = { "h-1", "h-2", "h-3+0a1b2c3d", "Photos", "h-1+bad" };
        /* Only what it put there before: Photos is a name an archive may
         * have, but it was never this program's. */
        const char *prev[] = { "h-1", "h-2", "h-3+0a1b2c3d" };
        const char *gone[8];
        size_t k = xs_upload_to_purge(at_remote, 5, prev, 3, local, 2, gone, 8);
        CHECK(k == 1 && !strcmp(gone[0], "h-1"));
        CHECK(xs_upload_to_purge(at_remote, 5, NULL, 0, local, 2, gone, 8) == 0);   /* no status: nothing */
        /* Nothing whole here: nothing removed there. */
        local[0].whole = local[1].whole = 0;
        CHECK(xs_upload_to_purge(at_remote, 5, prev, 3, local, 2, gone, 8) == 0);
        CHECK(xs_upload_to_purge(at_remote, 5, prev, 3, local, 0, gone, 8) == 0);
        char status[] = "gaudit-xs-upload 1\nended 5 ok\ncopy h-1\ncopy ../x\ncopy h-2\n";
        const char *sc[8];
        CHECK(xs_upload_status_copies(status, sc, 8) == 2 && !strcmp(sc[0], "h-1") && !strcmp(sc[1], "h-2"));

        char unit[1024];
        CHECK(xs_upload_service_text("/usr/libexec/gaudit/gaudit-xs-upload", unit, sizeof unit) > 0
              && strstr(unit, "\nExecStart=/usr/libexec/gaudit/gaudit-xs-upload\n") != NULL
              && strstr(unit, "Type=oneshot") != NULL);
        CHECK(xs_upload_service_text("relative", unit, sizeof unit) == -1);
        CHECK(xs_upload_service_text("/a b", unit, sizeof unit) == -1);
        CHECK(xs_upload_path_text(unit, sizeof unit) > 0 && strstr(unit, "PathChanged=/var/lib/gaudit-xs-public/box\n") != NULL
              && strstr(unit, "Unit=gaudit-xs-upload.service") != NULL);
    }

    char rm[128];
    snprintf(rm, sizeof rm, "rm -rf '%s'", root);
    if (system(rm) != 0)
        failures++;
    close(dir);
    if (failures)
        fprintf(stderr, "%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
