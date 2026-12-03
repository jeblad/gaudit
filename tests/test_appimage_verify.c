/* SPDX-License-Identifier: GPL-3.0-only */
/* The signature check of an AppImage: SHA-256 against known values, and the whole chain on images made
 * here: a key and a signature made by gpg in a folder of its own, put in the two sections as
 * appimagetool puts them, and checked by sqv. Skipped where gpg or sqv is not installed. */
#include "appimage-image.h"
#include "appimage-verify.h"

#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st; (void)flag; (void)ftw;
    return remove(path);
}

static size_t slurp(const char *path, unsigned char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    size_t n = f != NULL ? fread(buf, 1, cap, f) : 0;
    if (f != NULL)
        fclose(f);
    return n;
}

static int fd_of(const unsigned char *img, size_t len)
{
    int fd = memfd_create("appimage-verify", 0);
    if (fd < 0 || write(fd, img, len) != (ssize_t)len)
        return -1;
    return fd;
}

static gaudit_aiv_status check(const unsigned char *img, size_t len, const char *expected, const char *sqv,
                               gaudit_aiv_result *r)
{
    int fd = fd_of(img, len);
    CHECK(fd >= 0);
    gaudit_aiv_status st = gaudit_aiv_verify(fd, expected, sqv, r);
    close(fd);
    return st;
}

static int leftovers(const char *dir)
{
    int n = 0;
    DIR *d = opendir(dir);
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
        if (strncmp(e->d_name, "gaudit-appimage-", 16) == 0)
            n++;
    if (d != NULL)
        closedir(d);
    return n;
}

static unsigned char image[1 << 16];

int main(void)
{
    char hex[65];

    /* SHA-256, against the values the standard gives. */
    gaudit_aiv_sha256_hex((const unsigned char *)"", 0, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    gaudit_aiv_sha256_hex((const unsigned char *)"abc", 3, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    gaudit_aiv_sha256_hex((const unsigned char *)two, strlen(two), hex);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    unsigned char *million = malloc(1000000);
    memset(million, 'a', 1000000);
    gaudit_aiv_sha256_hex(million, 1000000, hex);
    CHECK(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
    free(million);

    /* A fingerprint as people write it. */
    char fp[72];
    CHECK(gaudit_aiv_normalize_fingerprint("6c68 0ca8 2bd8 df86 d0d0 f0f4 3ff7 2c32 cfcf 2dc3", fp)
          && strcmp(fp, "6C680CA82BD8DF86D0D0F0F43FF72C32CFCF2DC3") == 0);
    CHECK(gaudit_aiv_normalize_fingerprint("6C:68:0C:A8:2B:D8:DF:86:D0:D0:F0:F4:3F:F7:2C:32:CF:CF:2D:C3", fp));
    CHECK(!gaudit_aiv_normalize_fingerprint("6C680CA82BD8DF86D0D0F0F43FF72C32CFCF2DC", fp));     /* 39 digits */
    CHECK(!gaudit_aiv_normalize_fingerprint("6C680CA82BD8DF86D0D0F0F43FF72C32CFCF2DCZ", fp));
    CHECK(!gaudit_aiv_normalize_fingerprint("", fp) && !gaudit_aiv_normalize_fingerprint(NULL, fp));

    if (access("/usr/bin/gpg", X_OK) != 0 || access("/usr/bin/sqv", X_OK) != 0) {
        fprintf(stderr, "gpg or sqv is not installed: the signature check is not tested\n");
        return failures == 0 ? 0 : 1;
    }

    char dir[] = "/tmp/gaudit-ai-verify-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char home[300], cmd[2000], p[400];
    snprintf(home, sizeof home, "%s/gnupg", dir);
    mkdir(home, 0700);
    setenv("XDG_RUNTIME_DIR", dir, 1);          /* the check makes its folder here, and must remove it */
    for (int k = 0; k < 2; k++) {
        snprintf(cmd, sizeof cmd, "GNUPGHOME='%s' /usr/bin/gpg --batch --quiet --passphrase '' "
                                  "--quick-generate-key 'Test %d <t%d@example.org>' ed25519 sign 1y >/dev/null 2>&1",
                 home, k, k);
        CHECK(system(cmd) == 0);
    }
    char fpr[2][100] = { "", "" };
    for (int k = 0; k < 2; k++) {
        snprintf(cmd, sizeof cmd, "GNUPGHOME='%s' /usr/bin/gpg --batch --list-keys --with-colons t%d@example.org "
                                  "2>/dev/null | awk -F: '/^fpr:/{print $10; exit}'", home, k);
        FILE *pp = popen(cmd, "r");
        if (pp != NULL) {
            if (fgets(fpr[k], sizeof fpr[k], pp) != NULL)
                fpr[k][strcspn(fpr[k], "\n")] = '\0';
            pclose(pp);
        }
        CHECK(strlen(fpr[k]) == 40);
    }

    /* An image, its digest signed with key 0, both put in as appimagetool puts them. */
    Spec s = { .comp = 6, .mtime = 1793926047u, .inode_type = 1, .ai_type = 2 };
    size_t n = build(image, sizeof image, &s);
    char digest[65];
    gaudit_aiv_sha256_hex(image, n, digest);          /* the sections are zero in a fresh image */
    snprintf(p, sizeof p, "%s/digest.txt", dir);
    FILE *df = fopen(p, "w");
    fwrite(digest, 1, 64, df);
    fclose(df);
    for (int k = 0; k < 2; k++) {
        snprintf(cmd, sizeof cmd, "cd '%s' && GNUPGHOME='%s' /usr/bin/gpg --batch --quiet --textmode --armor "
                                  "--detach-sign --local-user t%d@example.org --output sig%d.asc digest.txt && "
                                  "GNUPGHOME='%s' /usr/bin/gpg --batch --quiet --armor --export t%d@example.org "
                                  "> key%d.asc", dir, home, k, k, home, k, k);
        CHECK(system(cmd) == 0);
    }
    static unsigned char sig0[2048], key0[8192], key1[8192];
    snprintf(p, sizeof p, "%s/sig0.asc", dir);
    size_t sl = slurp(p, sig0, sizeof sig0);
    snprintf(p, sizeof p, "%s/key0.asc", dir);
    size_t kl = slurp(p, key0, sizeof key0);
    snprintf(p, sizeof p, "%s/key1.asc", dir);
    size_t k1l = slurp(p, key1, sizeof key1);
    CHECK(sl > 100 && sl <= 1024 && kl > 100 && kl <= IMAGE_KEY_LEN && k1l > 100);
    memcpy(image + IMAGE_SIG_OFF, sig0, sl);
    memcpy(image + IMAGE_KEY_OFF, key0, kl);

    gaudit_aiv_result r;
    CHECK(check(image, n, NULL, "/usr/bin/sqv", &r) == GAUDIT_AIV_VALID);
    CHECK(strcmp(r.fingerprint, fpr[0]) == 0 && strcmp(r.digest, digest) == 0 && r.expected == 2);
    CHECK(leftovers(dir) == 0);

    /* A fingerprint the caller has: equal, written differently, not equal, not a fingerprint. */
    CHECK(check(image, n, fpr[0], "/usr/bin/sqv", &r) == GAUDIT_AIV_VALID && r.expected == 1);
    char spaced[100] = "";
    for (int i = 0; i < 40; i++) {
        char one[3] = { (char)(fpr[0][i] >= 'A' && fpr[0][i] <= 'F' ? fpr[0][i] + 32 : fpr[0][i]), '\0', '\0' };
        strcat(spaced, one);
        if (i % 4 == 3 && i < 39)
            strcat(spaced, " ");
    }
    CHECK(check(image, n, spaced, "/usr/bin/sqv", &r) == GAUDIT_AIV_VALID && r.expected == 1);
    CHECK(check(image, n, fpr[1], "/usr/bin/sqv", &r) == GAUDIT_AIV_VALID && r.expected == 0);
    CHECK(check(image, n, "not a fingerprint", "/usr/bin/sqv", &r) == GAUDIT_AIV_VALID && r.expected == 3);

    /* Changed since signed: a byte outside the sections, and a byte of the signature. */
    {
        static unsigned char copy[1 << 16];
        memcpy(copy, image, n);
        copy[12] ^= 1;
        CHECK(check(copy, n, fpr[0], "/usr/bin/sqv", &r) == GAUDIT_AIV_INVALID && r.fingerprint[0] == '\0');
        memcpy(copy, image, n);
        /* In the signature value, the last of the armor's lines before its checksum: a byte in the
         * unsigned fields of the packet would change nothing. */
        const char *end = strstr((const char *)copy + IMAGE_SIG_OFF, "\n=");
        CHECK(end != NULL);
        size_t at = end != NULL ? (size_t)(end - (const char *)copy) - 12 : IMAGE_SIG_OFF + 100;
        copy[at] = copy[at] == 'A' ? 'B' : 'A';
        gaudit_aiv_status st = check(copy, n, NULL, "/usr/bin/sqv", &r);
        CHECK(st == GAUDIT_AIV_INVALID);
        /* A key that did not make the signature. */
        memcpy(copy, image, n);
        memset(copy + IMAGE_KEY_OFF, 0, IMAGE_KEY_LEN);
        memcpy(copy + IMAGE_KEY_OFF, key1, k1l);
        CHECK(check(copy, n, NULL, "/usr/bin/sqv", &r) == GAUDIT_AIV_INVALID);
        /* No key, no signature. */
        memcpy(copy, image, n);
        memset(copy + IMAGE_KEY_OFF, 0, IMAGE_KEY_LEN);
        CHECK(check(copy, n, NULL, "/usr/bin/sqv", &r) == GAUDIT_AIV_NO_KEY);
        memcpy(copy, image, n);
        memset(copy + IMAGE_SIG_OFF, 0, 1024);
        CHECK(check(copy, n, NULL, "/usr/bin/sqv", &r) == GAUDIT_AIV_NO_SIGNATURE);
    }
    /* No tool, and something that is no AppImage. */
    CHECK(check(image, n, NULL, "/nonexistent/sqv", &r) == GAUDIT_AIV_NO_TOOL);
    CHECK(check((const unsigned char *)"not an appimage at all, a short text file of some length........", 64,
                NULL, "/usr/bin/sqv", &r) == GAUDIT_AIV_NOT_APPIMAGE);
    CHECK(leftovers(dir) == 0);

    nftw(dir, rm_one, 16, FTW_DEPTH | FTW_PHYS);
    if (failures == 0)
        printf("appimage verify: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
