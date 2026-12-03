/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "appimage-verify.h"

#include "appimage-read.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SECTION_MAX (64 * 1024)   /* a signature or a key section is read to this, no further */
#define SQV_TIMEOUT_MS 20000

/* --- SHA-256 ------------------------------------------------------------- */

typedef struct {
    uint32_t h[8];
    uint64_t len;
    unsigned char buf[64];
    size_t fill;
} Sha;

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(Sha *s, const unsigned char *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha_init(Sha *s)
{
    static const uint32_t init[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(s->h, init, sizeof init);
    s->len = 0;
    s->fill = 0;
}

static void sha_update(Sha *s, const unsigned char *data, size_t n)
{
    s->len += n;
    while (n > 0) {
        size_t take = 64 - s->fill < n ? 64 - s->fill : n;
        memcpy(s->buf + s->fill, data, take);
        s->fill += take;
        data += take;
        n -= take;
        if (s->fill == 64) {
            sha_block(s, s->buf);
            s->fill = 0;
        }
    }
}

static void sha_hex(Sha *s, char *out)
{
    uint64_t bits = s->len * 8;
    unsigned char pad = 0x80;
    sha_update(s, &pad, 1);
    unsigned char zero = 0;
    while (s->fill != 56)
        sha_update(s, &zero, 1);
    unsigned char lenb[8];
    for (int i = 0; i < 8; i++)
        lenb[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha_update(s, lenb, 8);
    for (int i = 0; i < 8; i++)
        snprintf(out + i * 8, 9, "%08x", s->h[i]);
}

void gaudit_aiv_sha256_hex(const unsigned char *data, unsigned long long len, char *out)
{
    Sha s;
    sha_init(&s);
    sha_update(&s, data, (size_t)len);
    sha_hex(&s, out);
}

int gaudit_aiv_normalize_fingerprint(const char *text, char *out)
{
    size_t n = 0;
    if (text == NULL)
        return 0;
    for (const char *c = text; *c != '\0'; c++) {
        if (*c == ' ' || *c == ':' || *c == '\t')
            continue;
        if (!isxdigit((unsigned char)*c) || n >= 64)
            return 0;
        out[n++] = (char)toupper((unsigned char)*c);
    }
    out[n] = '\0';
    return n == 40 || n == 64;
}

/* --- Reading the file ---------------------------------------------------- */

static int read_range(int fd, long long size, long long off, long long len, unsigned char *buf)
{
    if (off < 0 || len < 0 || off > size || len > size - off)
        return 0;
    long long done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, (size_t)(len - done), (off_t)(off + done));
        if (n <= 0)
            return 0;
        done += n;
    }
    return 1;
}

/* The SHA-256 of the whole file, the two sections read as zeros. */
static int digest_of(int fd, long long size, const gaudit_ai_info *in, char *hex)
{
    static unsigned char chunk[64 * 1024];
    Sha s;
    sha_init(&s);
    for (long long at = 0; at < size;) {
        size_t n = (size_t)(size - at < (long long)sizeof chunk ? size - at : (long long)sizeof chunk);
        if (!read_range(fd, size, at, (long long)n, chunk))
            return 0;
        const long long ranges[2][2] = { { in->sig_off, in->sig_len }, { in->key_off, in->key_len } };
        for (int r = 0; r < 2; r++) {
            long long a = ranges[r][0], b = ranges[r][0] + ranges[r][1];
            long long lo = a > at ? a : at, hi = b < at + (long long)n ? b : at + (long long)n;
            if (lo < hi)
                memset(chunk + (lo - at), 0, (size_t)(hi - lo));
        }
        sha_update(&s, chunk, n);
        at += (long long)n;
    }
    sha_hex(&s, hex);
    return 1;
}

/* A section's bytes, the padding at the end taken off. */
static long long section_bytes(int fd, long long size, long long off, long long len, unsigned char *buf)
{
    if (len <= 0 || len > SECTION_MAX || !read_range(fd, size, off, len, buf))
        return -1;
    while (len > 0 && buf[len - 1] == 0)
        len--;
    return len;
}

/* --- sqv ------------------------------------------------------------------ */

static int write_private(const char *path, const unsigned char *data, size_t n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return 0;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, data + done, n - done);
        if (w <= 0) {
            close(fd);
            return 0;
        }
        done += (size_t)w;
    }
    return close(fd) == 0;
}

static long elapsed_ms(const struct timespec *a)
{
    struct timespec b;
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (b.tv_sec - a->tv_sec) * 1000L + (b.tv_nsec - a->tv_nsec) / 1000000L;
}

/* Runs sqv with a fixed argument list and an empty environment; its standard output in out (at most
 * cap - 1 bytes), the exit status as the return value, -1 when it could not run or did not finish. */
static int run_sqv(const char *sqv, const char *key, const char *sig, const char *data, char *out, size_t cap)
{
    char keyring[600], sigfile[600];
    snprintf(keyring, sizeof keyring, "--keyring=%s", key);
    snprintf(sigfile, sizeof sigfile, "--signature-file=%s", sig);
    char *argv[] = { (char *)sqv, keyring, sigfile, (char *)data, NULL };
    char *envp[] = { NULL };
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0)
        return -1;
    posix_spawn_file_actions_t act;
    posix_spawn_file_actions_init(&act);
    posix_spawn_file_actions_adddup2(&act, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_addopen(&act, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&act, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t pid;
    int rc = posix_spawn(&pid, sqv, &act, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&act);
    close(fds[1]);
    if (rc != 0) {
        close(fds[0]);
        return -1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    size_t len = 0;
    int timed_out = 0;
    for (;;) {
        long left = SQV_TIMEOUT_MS - elapsed_ms(&start);
        if (left <= 0) {
            timed_out = 1;
            break;
        }
        struct pollfd pfd = { .fd = fds[0], .events = POLLIN };
        int pr = poll(&pfd, 1, (int)left);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            continue;
        char tmp[512];
        ssize_t n = read(fds[0], tmp, sizeof tmp);
        if (n <= 0)
            break;
        if (len + (size_t)n < cap) {
            memcpy(out + len, tmp, (size_t)n);
            len += (size_t)n;
        }
    }
    out[len] = '\0';
    close(fds[0]);
    if (timed_out)
        kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (timed_out || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

/* The first line when it is nothing but 40 or 64 hex digits, upper case. */
static int fingerprint_of(const char *text, char *out)
{
    size_t n = strcspn(text, "\n");
    if ((n != 40 && n != 64) || (text[n] != '\n' && text[n] != '\0'))
        return 0;
    for (size_t i = 0; i < n; i++) {
        if (!isxdigit((unsigned char)text[i]))
            return 0;
        out[i] = (char)toupper((unsigned char)text[i]);
    }
    out[n] = '\0';
    return 1;
}

gaudit_aiv_status gaudit_aiv_verify(int fd, const char *expected, const char *sqv_path, gaudit_aiv_result *out)
{
    memset(out, 0, sizeof *out);
    out->expected = 2;
    char want[72] = "";
    if (expected != NULL && expected[0] != '\0' && !gaudit_aiv_normalize_fingerprint(expected, want))
        out->expected = 3;
    gaudit_ai_info in;
    if (gaudit_ai_read(fd, &in) != GAUDIT_AI_OK)
        return out->status = GAUDIT_AIV_NOT_APPIMAGE;
    if (in.has_signature == 0)
        return out->status = GAUDIT_AIV_NO_SIGNATURE;
    if (in.has_signature != 1 || in.has_key == 2)
        return out->status = GAUDIT_AIV_UNREADABLE;
    if (in.has_key == 0)
        return out->status = GAUDIT_AIV_NO_KEY;
    if (sqv_path == NULL || access(sqv_path, X_OK) != 0)
        return out->status = GAUDIT_AIV_NO_TOOL;

    static unsigned char sig[SECTION_MAX], key[SECTION_MAX];
    long long sl = section_bytes(fd, in.size, in.sig_off, in.sig_len, sig);
    long long kl = section_bytes(fd, in.size, in.key_off, in.key_len, key);
    if (sl <= 0 || kl <= 0 || !digest_of(fd, in.size, &in, out->digest))
        return out->status = GAUDIT_AIV_UNREADABLE;

    /* A folder of its own for the three files, in the user's runtime folder when there is one. */
    const char *base = getenv("XDG_RUNTIME_DIR");
    char dir[400], kp[440], sp[440], dp[440];
    if (base == NULL || base[0] != '/' || strlen(base) > 200)
        base = "/tmp";
    snprintf(dir, sizeof dir, "%s/gaudit-appimage-XXXXXX", base);
    if (mkdtemp(dir) == NULL)
        return out->status = GAUDIT_AIV_UNREADABLE;
    snprintf(kp, sizeof kp, "%s/key", dir);
    snprintf(sp, sizeof sp, "%s/signature", dir);
    snprintf(dp, sizeof dp, "%s/digest", dir);
    int ok = write_private(kp, key, (size_t)kl) && write_private(sp, sig, (size_t)sl)
             && write_private(dp, (const unsigned char *)out->digest, 64);
    char text[4096];
    int exit_code = ok ? run_sqv(sqv_path, kp, sp, dp, text, sizeof text) : -1;
    unlink(kp);
    unlink(sp);
    unlink(dp);
    rmdir(dir);
    if (!ok || exit_code < 0)
        return out->status = GAUDIT_AIV_UNREADABLE;
    if (exit_code != 0)
        return out->status = GAUDIT_AIV_INVALID;
    if (!fingerprint_of(text, out->fingerprint))
        return out->status = GAUDIT_AIV_UNREADABLE;
    if (out->expected != 3)
        out->expected = want[0] == '\0' ? 2 : strcmp(want, out->fingerprint) == 0;
    return out->status = GAUDIT_AIV_VALID;
}
