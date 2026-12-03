/* SPDX-License-Identifier: GPL-3.0-only */
/* The AppImage reader, against images made here in the shape the AppImage
 * type 2 format has: an ELF program with a squashfs right after its last
 * section header. The shape was checked against appimagetool's own releases
 * (1.9.0, 1.9.1 and the continuous build, 2026-12-03); these tests hold the
 * reader to it, and to refusing what does not fit, without those files. */
#include "appimage-image.h"
#include "appimage-read.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

/* The image as a file (in memory) to read. */
static int as_fd(const unsigned char *img, size_t len)
{
    int fd = memfd_create("appimage-test", 0);
    if (fd < 0 || write(fd, img, len) != (ssize_t)len)
        return -1;
    return fd;
}

static gaudit_ai_status read_img(const unsigned char *img, size_t len, gaudit_ai_info *info)
{
    int fd = as_fd(img, len);
    CHECK(fd >= 0);
    gaudit_ai_status st = gaudit_ai_read(fd, info);
    close(fd);
    return st;
}

static unsigned char image[16384];
static unsigned char big_image[1 << 20];

#include <ftw.h>
#include <sys/stat.h>

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st; (void)flag; (void)ftw;
    return remove(path);
}

static void put_file(const char *dir, const char *rel, const char *text)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, rel);
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

/* The files inside, from real filesystems made by mksquashfs: gzip and zstd, small files in a
 * fragment or in blocks of their own, a link followed, and values that must not be taken in. */
static void inside_tests(void)
{
    if (access("/usr/bin/mksquashfs", X_OK) != 0) {
        fprintf(stderr, "mksquashfs is not installed: the files inside are not tested\n");
        return;
    }
    char dir[] = "/tmp/gaudit-ai-read-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char tree[600], p[1200];
    snprintf(tree, sizeof tree, "%s/tree", dir);
    mkdir(tree, 0755);
    const char *subs[] = { "usr", "usr/share", "usr/share/applications", "usr/share/metainfo", "resources" };
    for (size_t i = 0; i < sizeof subs / sizeof subs[0]; i++) {
        snprintf(p, sizeof p, "%s/%s", tree, subs[i]);
        mkdir(p, 0755);
    }
    put_file(tree, "usr/share/applications/test.desktop",
             "[Desktop Entry]\nType=Application\nName[nb]=Testprogram\nName=Test App\n"
             "Comment=a test\nX-AppImage-Version=2.3.4\n[Other]\nName=Wrong\n");
    snprintf(p, sizeof p, "%s/test.desktop", tree);                 /* a link at the root, as appimagetool has */
    CHECK(symlink("usr/share/applications/test.desktop", p) == 0);
    put_file(tree, "usr/share/metainfo/test.appdata.xml",
             "<?xml version=\"1.0\"?>\n<component>\n  <url type=\"bugtracker\">https://example.org/bugs</url>\n"
             "  <url type=\"homepage\">https://example.org/test</url>\n</component>\n");
    put_file(tree, "resources/app-update.yml", "owner: someone\nrepo: SomeRepo\nprovider: github\n"
                                              "updaterCacheDirName: 'x-updater'\n");
    const char *comps[] = { "gzip", "zstd" };
    const char *frags[] = { "", "-no-fragments" };
    for (int c = 0; c < 2; c++)
        for (int f = 0; f < 2; f++) {
            char cmd[2400], sq[700];
            snprintf(sq, sizeof sq, "%s/out.sqfs", dir);
            snprintf(cmd, sizeof cmd, "/usr/bin/mksquashfs '%s' '%s' -comp %s -noappend -quiet -no-progress %s "
                                      ">/dev/null 2>&1", tree, sq, comps[c], frags[f]);
            CHECK(system(cmd) == 0);
            FILE *sf = fopen(sq, "rb");
            static unsigned char sqbytes[1 << 19];
            size_t sl = sf != NULL ? fread(sqbytes, 1, sizeof sqbytes, sf) : 0;
            if (sf != NULL)
                fclose(sf);
            CHECK(sl > 96);
            Spec s = { .comp = 0, .mtime = 1, .inode_type = 1, .ai_type = 2 };
            size_t n = build_with_squashfs(big_image, sizeof big_image, &s, sqbytes, sl);
            CHECK(n > 0);
            gaudit_ai_info info;
            CHECK(read_img(big_image, n, &info) == GAUDIT_AI_OK);
            if (strcmp(info.name, "Test App") != 0 || strcmp(info.version, "2.3.4") != 0
                || strcmp(info.homepage, "https://example.org/test") != 0
                || strcmp(info.gh_owner, "someone") != 0 || strcmp(info.gh_repo, "SomeRepo") != 0)
                fprintf(stderr, "inside (%s %s): name [%s] version [%s] homepage [%s] gh [%s/%s]\n", comps[c],
                        frags[f], info.name, info.version, info.homepage, info.gh_owner, info.gh_repo);
            CHECK(strcmp(info.name, "Test App") == 0);           /* the unlocalized key, in the right group */
            CHECK(strcmp(info.version, "2.3.4") == 0);
            CHECK(strcmp(info.homepage, "https://example.org/test") == 0);
            CHECK(strcmp(info.gh_owner, "someone") == 0 && strcmp(info.gh_repo, "SomeRepo") == 0);
            CHECK(info.built_status == GAUDIT_AI_BUILT_OK && info.built > 0);

            /* Bytes broken anywhere in the filesystem: never a crash, never a value out of nothing. */
            unsigned seed = 12345u + (unsigned)(c * 2 + f);
            for (int round = 0; round < 300; round++) {
                static unsigned char copy[1 << 20];
                memcpy(copy, big_image, n);
                for (int k = 0; k < 1 + round % 4; k++) {
                    seed = seed * 1103515245u + 12345u;
                    size_t at = image_base() + (seed >> 8) % (n - image_base());
                    seed = seed * 1103515245u + 12345u;
                    copy[at] = (unsigned char)(seed >> 16);
                }
                gaudit_ai_info b;
                gaudit_ai_status st = read_img(copy, n, &b);
                CHECK(st == GAUDIT_AI_OK || st == GAUDIT_AI_MALFORMED);
                CHECK(strlen(b.name) < sizeof b.name && strlen(b.homepage) < sizeof b.homepage);
            }
        }

    /* Values that must not be taken in: a homepage that is no web address, an owner with a slash,
     * another provider, and a name with a control byte. */
    put_file(tree, "usr/share/applications/test.desktop", "[Desktop Entry]\nName=Bad\x01Name\n");
    put_file(tree, "usr/share/metainfo/test.appdata.xml",
             "<url type=\"homepage\">javascript:alert(1)</url>\n");
    put_file(tree, "resources/app-update.yml", "provider: github\nowner: a/b\nrepo: r\n");
    {
        char cmd[2400], sq[700];
        snprintf(sq, sizeof sq, "%s/bad.sqfs", dir);
        snprintf(cmd, sizeof cmd, "/usr/bin/mksquashfs '%s' '%s' -comp zstd -noappend -quiet -no-progress "
                                  ">/dev/null 2>&1", tree, sq);
        CHECK(system(cmd) == 0);
        FILE *sf = fopen(sq, "rb");
        static unsigned char sqbytes[1 << 19];
        size_t sl = sf != NULL ? fread(sqbytes, 1, sizeof sqbytes, sf) : 0;
        if (sf != NULL)
            fclose(sf);
        Spec s = { .comp = 0, .mtime = 1, .inode_type = 1, .ai_type = 2 };
        size_t n = build_with_squashfs(big_image, sizeof big_image, &s, sqbytes, sl);
        gaudit_ai_info info;
        CHECK(read_img(big_image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.name[0] == '\0' && info.homepage[0] == '\0' && info.gh_owner[0] == '\0');
    }
    nftw(dir, rm_one, 16, FTW_DEPTH | FTW_PHYS);
}

int main(void)
{
    inside_tests();
    gaudit_ai_info info;
    Spec base = { .comp = 6, .mtime = 1793926047u, .inode_type = 1, .ai_type = 2 };

    /* zstd, gzip and stored give the same time. */
    for (int c = 0; c < 3; c++) {
        Spec s = base;
        s.comp = c == 1 ? 1 : 6;
        s.stored = c == 2;
        size_t n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_OK);
        CHECK(info.built == 1793926047LL);
        CHECK(info.compression == s.comp);
        CHECK(info.update_state == 0 && info.has_signature == 0 && info.has_key == 0);
    }

    /* Update information, a signature and a key are read as facts. */
    {
        Spec s = base;
        s.upd = "gh-releases-zsync|Owner|Repo|latest|App-*x86_64.AppImage.zsync";
        s.sig = 1; s.key = 1;
        size_t n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.update_state == 1);
        CHECK(strcmp(info.update_info, s.upd) == 0);
        CHECK(info.has_signature == 1 && info.has_key == 1);
    }
    /* Not plain text: there, but not taken in. */
    {
        Spec s = base;
        s.upd = "x"; s.plain_bytes = 1;
        size_t n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.update_state == 2 && info.update_info[0] == '\0');
    }
    /* A signature section that cannot be read is not known, never "none"; one larger than the
     * reader takes is judged by its start. */
    {
        Spec s = base;
        s.sig = 1;
        size_t n = build(image, sizeof image, &s);
        size_t shoff = image_base() - 5 * 64;
        unsigned char copy[16384];
        memcpy(copy, image, n);
        put64(copy + shoff + 2 * 64 + 0x18, (unsigned long long)n + 5000);   /* .sha256_sig beyond the file */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OK);
        CHECK(info.has_signature == 2);
        memcpy(copy, image, n);
        put64(copy + shoff + 2 * 64 + 0x20, 1024 * 4);                       /* larger than taken: the start counts */
        put64(copy + shoff + 2 * 64 + 0x18, 1088);
        copy[1088] = 0x42;
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OK);
        CHECK(info.has_signature == 1);
        s.sig = 0;
        n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK && info.has_signature == 0);
    }
    /* A compression this reader does not take: no time, the rest still read. */
    {
        Spec s = base;
        s.comp = 4;
        s.upd = "zsync|x";
        size_t n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_UNSUPPORTED && info.built == -1);
        CHECK(info.compression == 4 && info.update_state == 1);
    }
    /* A time of zero is no time, never 1970. */
    {
        Spec s = base;
        s.mtime = 0;
        size_t n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_NONE && info.built == -1);
    }
    /* The root inode is not a directory. */
    {
        Spec s = base;
        s.inode_type = 2;
        size_t n = build(image, sizeof image, &s);
        CHECK(read_img(image, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_UNREADABLE && info.built == -1);
    }
    /* Not an AppImage, type 1, another type. */
    {
        Spec s = base;
        size_t n = build(image, sizeof image, &s);
        unsigned char copy[16384];
        memcpy(copy, image, n);
        copy[8] = 'X';
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_NOT_APPIMAGE);
        memcpy(copy, image, n);
        copy[10] = 1;
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_TYPE1);
        memcpy(copy, image, n);
        copy[10] = 3;
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OTHER_TYPE);
        memcpy(copy, image, n);
        memcpy(copy, "#!/bin/sh\n", 10);
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_NOT_APPIMAGE);
        CHECK(read_img(copy, 10, &info) == GAUDIT_AI_NOT_APPIMAGE);
    }
    /* A mark with a structure that does not hold. */
    {
        Spec s = base;
        size_t n = build(image, sizeof image, &s);
        unsigned char copy[16384];
        memcpy(copy, image, n);
        put64(copy + 0x28, n + 1000);                 /* section table beyond the file */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_MALFORMED);
        memcpy(copy, image, n);
        put16(copy + 0x3C, 60000);                    /* far too many sections */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_MALFORMED);
        memcpy(copy, image, n);
        put16(copy + 0x3A, 63);                       /* a section size that is not ELF64's */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_MALFORMED);
        memcpy(copy, image, n);
        copy[5] = 2;                                  /* big endian */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_MALFORMED);
        memcpy(copy, image, n);
        put32(copy + 0x28 + 0, 64);                   /* section table at the start: no squashfs there */
        put32(copy + 0x28 + 4, 0);
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_MALFORMED);
    }
    /* The root inode's block outside the file, or too large: no time, no crash. */
    {
        Spec s = base;
        size_t n = build(image, sizeof image, &s);
        size_t sbpos = n - (2 + 20) - 96 + 0;         /* the superblock, for zstd's block size */
        (void)sbpos;
        unsigned char copy[16384];
        size_t shoff = image_base() - 5 * 64;
        size_t bs = shoff + 5 * 64;
        memcpy(copy, image, n);
        put64(copy + bs + 32, (unsigned long long)1 << 40);   /* the block far outside */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_UNREADABLE);
        memcpy(copy, image, n);
        put16(copy + bs + 96, 0x7fff);                         /* a block size beyond the limit */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_UNREADABLE);
        memcpy(copy, image, n);
        put32(copy + bs + 8, 0);
        put16(copy + bs + 28, 3);                              /* another squashfs version */
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_UNREADABLE);
        memcpy(copy, image, n);
        for (size_t i = bs + 98; i < n; i++)                   /* garbage where the zstd data is */
            copy[i] ^= 0xa5;
        CHECK(read_img(copy, n, &info) == GAUDIT_AI_OK);
        CHECK(info.built_status == GAUDIT_AI_BUILT_UNREADABLE && info.built == -1);
    }
    /* Cut short anywhere: never a crash, and never a time out of nothing. */
    {
        Spec s = base;
        s.upd = "zsync|x";
        size_t n = build(image, sizeof image, &s);
        for (size_t len = 0; len < n; len += 7) {
            gaudit_ai_status st = read_img(image, len, &info);
            CHECK(st == GAUDIT_AI_NOT_APPIMAGE || st == GAUDIT_AI_MALFORMED || st == GAUDIT_AI_OK);
            if (st == GAUDIT_AI_OK)
                CHECK(info.built == -1 || info.built == 1793926047LL);
        }
    }
    /* A directory is not read. */
    {
        int fd = open("/", 0);
        CHECK(gaudit_ai_read(fd, &info) == GAUDIT_AI_NOT_APPIMAGE);
        close(fd);
    }

    if (failures == 0)
        printf("appimage-read: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
