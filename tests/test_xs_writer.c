/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-writer's session and store: what it says, what it keeps on the
 * disk, what it removes and what it refuses. The disk is a folder the test
 * makes; the session runs in a child on one end of a socket pair. */
#define _GNU_SOURCE
#include "disks.h"
#include "mount.h"
#include "record.h"
#include "session.h"
#include "sha256.h"
#include "store.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define RECIPIENT "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
#define SEL "1111111111111111111111111111111111111111111111111111111111111111"
#define SEL2 "2222222222222222222222222222222222222222222222222222222222222222"
#define PLAIN_SHA "3333333333333333333333333333333333333333333333333333333333333333"
#define UUID "1234-ABCD"

static char disk[64];
/* The session's options: none but in test_first. */
static const xs_session_opts *opts;

static int open_disk(const char *uuid, const char **code, void *data)
{
    (void)data;
    if (strcmp(uuid, UUID) != 0) {
        *code = "disk";
        return -1;
    }
    return open(disk, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

/* --- A client ----------------------------------------------------------------- */

typedef struct {
    int fd;
    pid_t child;
    char buf[8192];
    size_t len;
} C;

static void start(C *c)
{
    int sv[2];
    memset(c, 0, sizeof *c);
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        abort();
    c->child = fork();
    if (c->child == 0) {
        close(sv[0]);
        signal(SIGPIPE, SIG_IGN);
        int rc = xs_session(sv[1], sv[1], open_disk, NULL, opts);
        _exit(rc == 0 ? 0 : rc == XS_SESSION_GONE ? 2 : 1);
    }
    close(sv[1]);
    c->fd = sv[0];
    /* A session that says nothing more fails the test, never hangs it. */
    struct timeval tv = { 5, 0 };
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

/* The session's exit: 0 when it ended as it should, 2 when this side went
 * away without quit, 1 when it was refused. */
static int stop(C *c)
{
    close(c->fd);
    int status;
    waitpid(c->child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void sendf(C *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sendf(C *c, const char *fmt, ...)
{
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line - 1, fmt, ap);
    va_end(ap);
    line[n++] = '\n';
    (void)!write(c->fd, line, (size_t)n);
}

/* The next line, or "" when the session has ended. */
static const char *recv_line(C *c)
{
    static char line[1024];
    for (;;) {
        char *nl = memchr(c->buf, '\n', c->len);
        if (nl) {
            size_t n = (size_t)(nl - c->buf);
            memcpy(line, c->buf, n);
            line[n] = '\0';
            memmove(c->buf, nl + 1, c->len - n - 1);
            c->len -= n + 1;
            return line;
        }
        ssize_t r = read(c->fd, c->buf + c->len, sizeof c->buf - c->len);
        if (r <= 0)
            return "";
        c->len += (size_t)r;
    }
}

/* The state after ready, up to "end", as one text. */
static char *state(C *c)
{
    static char all[8192];
    all[0] = '\0';
    for (;;) {
        const char *l = recv_line(c);
        if (!*l || !strcmp(l, "end"))
            return all;
        strcat(all, l);
        strcat(all, "\n");
    }
}

static void sha(const char *data, size_t len, char out[65])
{
    gaudit_sha256_hex(data, len, out);
}

/* Sends a part in chunks of at most chunk bytes, with the SHA-256 it
 * claims (NULL: the right one). */
static void send_part(C *c, const char *data, size_t chunk, const char *claim)
{
    char real[65];
    sha(data, strlen(data), real);
    sendf(c, "part");
    for (size_t at = 0; at < strlen(data); at += chunk) {
        size_t n = strlen(data) - at < chunk ? strlen(data) - at : chunk;
        sendf(c, "data %zu", n);
        (void)!write(c->fd, data + at, n);
    }
    sendf(c, "end %zu %s %s", strlen(data) * 2, PLAIN_SHA, claim ? claim : real);
}

static int hello(C *c)
{
    start(c);
    sendf(c, "gaudit-xs 1 " UUID);
    return strcmp(recv_line(c), "ready") == 0;
}

static int exists(const char *rel)
{
    char p[256];
    snprintf(p, sizeof p, "%s/%s", disk, rel);
    struct stat st;
    return lstat(p, &st) == 0;
}

static char *slurp(const char *rel)
{
    static char text[64 * 1024];
    char p[256];
    snprintf(p, sizeof p, "%s/%s", disk, rel);
    FILE *f = fopen(p, "r");
    text[0] = '\0';
    if (f) {
        size_t n = fread(text, 1, sizeof text - 1, f);
        text[n] = '\0';
        fclose(f);
    }
    return text;
}

/* A whole copy: new, the parts, finish. */
static void write_copy(const char *archive, long made, const char *sel, unsigned keep, const char *const *parts)
{
    C c;
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new %s %ld %s " RECIPIENT " %u", archive, made, sel, keep);
    const char *l;
    while (!strncmp((l = recv_line(&c)), "removed ", 8))
        ;
    CHECK(!strcmp(l, "ok"));
    for (; *parts; parts++) {
        send_part(&c, *parts, 3, NULL);
        char want[32];
        snprintf(want, sizeof want, "stored %zu", strlen(*parts));
        CHECK(!strcmp(recv_line(&c), want));
    }
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "done"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
}

/* --- The tests ----------------------------------------------------------------- */

static void test_words(void)
{
    CHECK(xs_uuid_ok("1234-ABCD"));
    CHECK(xs_uuid_ok("0f3c9a1e-5b2d-4c8e-9f1a-2b3c4d5e6f70"));
    CHECK(!xs_uuid_ok(""));
    CHECK(!xs_uuid_ok("../x"));
    CHECK(!xs_uuid_ok("12 34"));
    CHECK(xs_recipient_ok(RECIPIENT));
    CHECK(!xs_recipient_ok("age1short"));
    CHECK(!xs_recipient_ok("age1QL3Z7HJY54PW3HYWW5AYYFG7ZQGVC7W3J2ELW8ZMRJ2KG5SFN9AQMCAC8P"));
    CHECK(xs_archive_ok("home-2026-12-12T03:00:01"));
    CHECK(!xs_archive_ok(".hidden"));
    CHECK(!xs_archive_ok("a/b"));
    CHECK(!xs_archive_ok("a b"));
}

static void test_hello(void)
{
    C c;
    start(&c);
    sendf(&c, "hello");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);

    start(&c);
    sendf(&c, "gaudit-xs 1 FFFF-0000");   /* not this disk */
    CHECK(!strcmp(recv_line(&c), "error disk"));
    CHECK(stop(&c) != 0);

    start(&c);
    sendf(&c, "gaudit-xs 1 ../../etc");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);

    CHECK(hello(&c));
    char *s = state(&c);
    CHECK(!strncmp(s, "free ", 5));   /* nothing on it yet */
    CHECK(exists("gaudit-extstore"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
}

static void test_copy(void)
{
    const char *const parts[] = { "first part", "second", NULL };
    write_copy("arch-1", 1000, SEL, 0, parts);
    CHECK(!strcmp(slurp("gaudit-extstore/arch-1/part-0000.zst.age"), "first part"));
    CHECK(!strcmp(slurp("gaudit-extstore/arch-1/part-0001.zst.age"), "second"));
    CHECK(!exists("gaudit-extstore/arch-1/progress"));
    CHECK(!exists("gaudit-extstore/arch-1/part-0001.zst.age.partial"));
    const char *m = slurp("gaudit-extstore/arch-1/manifest");
    CHECK(!strncmp(m, "gaudit-extstore-copy 1\narchive arch-1\nmade 1000\nselection " SEL "\n", 80));
    CHECK(strstr(m, "recipient " RECIPIENT "\n") != NULL);
    CHECK(strstr(m, "end 2\n") != NULL);
    CHECK(!strncmp(slurp("README.md"), XS_README_MARK, strlen(XS_README_MARK)));

    /* The state says it is finished. */
    C c;
    CHECK(hello(&c));
    CHECK(strstr(state(&c), "copy arch-1 1000 " SEL " 1 0 16 2\n") != NULL);
    /* The same archive with the same folders: nothing to write. */
    sendf(&c, "new arch-1 1000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "already"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
}

static void test_refused(void)
{
    C c;
    CHECK(hello(&c));
    state(&c);
    /* A part before a copy is begun. */
    send_part(&c, "x", 1, NULL);
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);

    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-bad 2000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "ok"));
    /* What came is not what the user's side says it sent. */
    send_part(&c, "some bytes", 4, PLAIN_SHA);
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);
    CHECK(!exists("gaudit-extstore/arch-bad/part-0000.zst.age.partial"));
    CHECK(!exists("gaudit-extstore/arch-bad/part-0000.zst.age"));

    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-bad 2000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "ok"));
    sendf(&c, "part");
    sendf(&c, "data %d", XS_CHUNK + 1);   /* too large a chunk */
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);

    /* Names that would leave the folder, and recipients not age's. */
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new ../x 2000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-x 2000 " SEL " age1x 0");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "finish");   /* nothing to finish */
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);
}

static void test_resume(void)
{
    C c;
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-2 3000 " SEL " " RECIPIENT " 0");
    const char *l;
    while (!strncmp((l = recv_line(&c)), "removed ", 8))
        ;
    CHECK(!strcmp(l, "ok"));
    send_part(&c, "part zero", 5, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 9"));
    /* Gone in the middle of the next part: a stop, not a failure, and the
     * part being written is removed. */
    sendf(&c, "part");
    sendf(&c, "data 10");
    (void)!write(c.fd, "half", 4);
    CHECK(stop(&c) == 2);   /* went away: the copy is unfinished */
    CHECK(!exists("gaudit-extstore/arch-2/part-0001.zst.age.partial"));
    CHECK(!exists("gaudit-extstore/arch-2/part-0001.zst.age"));
    CHECK(exists("gaudit-extstore/arch-2/progress"));

    CHECK(hello(&c));
    char *s = state(&c);
    CHECK(strstr(s, "copy arch-2 3000 " SEL " 0 0 9 1\npart part-0000.zst.age 18 " PLAIN_SHA " 9 ") != NULL);
    sendf(&c, "resume arch-2 " SEL2 " " RECIPIENT);   /* other folders */
    CHECK(!strcmp(recv_line(&c), "error mismatch"));
    sendf(&c, "resume arch-2 " SEL " " RECIPIENT);
    CHECK(!strcmp(recv_line(&c), "ok 1"));
    send_part(&c, "part one", 8, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 8"));
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "done"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(strstr(slurp("gaudit-extstore/arch-2/manifest"), "end 2\n") != NULL);

    /* An unfinished copy whose part on the disk changed is not gone on with. */
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-3 4000 " SEL " " RECIPIENT " 0");
    while (!strncmp((l = recv_line(&c)), "removed ", 8))
        ;
    send_part(&c, "abcdef", 6, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 6"));
    CHECK(stop(&c) != 0);
    char p[256];
    snprintf(p, sizeof p, "%s/gaudit-extstore/arch-3/part-0000.zst.age", disk);
    FILE *f = fopen(p, "w");
    fputs("abcdeX", f);
    fclose(f);
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "resume arch-3 " SEL " " RECIPIENT);
    CHECK(!strcmp(recv_line(&c), "error stored"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
}

static void test_rotation(void)
{
    /* arch-1 (1000) and arch-2 (3000) are finished, arch-3 is unfinished. */
    const char *const parts[] = { "four", NULL };
    C c;
    CHECK(hello(&c));
    state(&c);
    /* keep 2: a new copy removes the unfinished one and the oldest. */
    sendf(&c, "new arch-4 5000 " SEL " " RECIPIENT " 2");
    CHECK(!strcmp(recv_line(&c), "removed arch-3"));
    CHECK(!strcmp(recv_line(&c), "removed arch-1"));
    CHECK(!strcmp(recv_line(&c), "ok"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(!exists("gaudit-extstore/arch-1"));
    CHECK(exists("gaudit-extstore/arch-2/manifest"));

    /* keep 1 never takes the last good copy before the new one is written. */
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-4 5000 " SEL " " RECIPIENT " 1");
    CHECK(!strcmp(recv_line(&c), "ok"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(exists("gaudit-extstore/arch-2/manifest"));

    write_copy("arch-4", 5000, SEL, 1, parts);
    CHECK(exists("gaudit-extstore/arch-2/manifest"));
    write_copy("arch-5", 6000, SEL, 1, parts);
    CHECK(!exists("gaudit-extstore/arch-2"));
    CHECK(exists("gaudit-extstore/arch-4/manifest"));

    /* A part of another size than noted marks the copy damaged, and a
     * damaged copy is not counted as the one to keep. */
    char p[256];
    snprintf(p, sizeof p, "%s/gaudit-extstore/arch-5/part-0000.zst.age", disk);
    if (truncate(p, 2) != 0)
        CHECK(0);
    CHECK(hello(&c));
    CHECK(strstr(state(&c), "copy arch-5 6000 " SEL " 1 1 4 1\n") != NULL);
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    write_copy("arch-6", 7000, SEL, 1, parts);
    CHECK(exists("gaudit-extstore/arch-4/manifest"));   /* the last good one before arch-6 */
    CHECK(exists("gaudit-extstore/arch-5/manifest"));   /* damaged: left for the user to see */
}

static void test_files_not_ours(void)
{
    /* Another file in a copy's folder stays, and so does the folder. */
    char p[256];
    snprintf(p, sizeof p, "%s/gaudit-extstore/arch-5/mine.txt", disk);
    FILE *f = fopen(p, "w");
    fputs("x", f);
    fclose(f);
    snprintf(p, sizeof p, "%s/gaudit-extstore", disk);
    int top = open(p, O_RDONLY | O_DIRECTORY);
    CHECK(xs_remove(top, "arch-5") != 0);
    CHECK(exists("gaudit-extstore/arch-5/mine.txt"));
    CHECK(!exists("gaudit-extstore/arch-5/manifest"));
    CHECK(xs_remove(top, "..") != 0);
    close(top);

    /* A README of the user's own is never written over. */
    snprintf(p, sizeof p, "%s/README.md", disk);
    f = fopen(p, "w");
    fputs("my notes\n", f);
    fclose(f);
    int root = open(disk, O_RDONLY | O_DIRECTORY);
    char *text = xs_readme_text();
    CHECK(xs_readme(root, text, strlen(text)) == 0);
    CHECK(!strcmp(slurp("README.md"), "my notes\n"));
    CHECK(xs_readme(root, "not marked", 10) == -1);
    /* Deleting the copies takes the README only when it is the program's. */
    CHECK(xs_readme_remove(root) == 0 && !strcmp(slurp("README.md"), "my notes\n"));
    unlink(p);
    CHECK(xs_readme_remove(root) == 0);   /* none */
    CHECK(xs_readme(root, text, strlen(text)) == 1);
    CHECK(xs_readme_remove(root) == 1 && access(p, F_OK) != 0);
    CHECK(symlink("elsewhere", p) == 0 && xs_readme_remove(root) == -1);   /* never through a link */
    unlink(p);
    CHECK(xs_readme(root, text, strlen(text)) == 1);
    free(text);
    close(root);
}

static void test_list(void)
{
    xs_disks d;
    const char good[] = "gaudit-xs-disks 1\nuid 1000\ndisk 1234-ABCD\ndisk 0f3c9a1e-5b2d-4c8e-9f1a-2b3c4d5e6f70\n";
    CHECK(xs_disks_parse(good, strlen(good), &d) == 0);
    CHECK(d.uid == 1000 && d.n == 2);
    CHECK(xs_disks_has(&d, "1234-abcd"));
    CHECK(!xs_disks_has(&d, "1234-ABCE"));
    char buf[512];
    CHECK(xs_disks_format(&d, buf, sizeof buf) == (int)strlen(good) && !strcmp(buf, good));
    const char none[] = "gaudit-xs-disks 1\nuid 1000\n";
    CHECK(xs_disks_parse(none, strlen(none), &d) == 0 && d.n == 0);

    const char *bad[] = {
        "gaudit-xs-disks 1\nuid 0\ndisk 1234-ABCD\n",              /* root */
        "gaudit-xs-disks 1\ndisk 1234-ABCD\n",                     /* no account */
        "gaudit-xs-disks 1\nuid 1000\nuid 1001\n",                 /* two */
        "gaudit-xs-disks 1\nuid -5\n",
        "gaudit-xs-disks 1\nuid 1000\ndisk ../sda\n",
        "gaudit-xs-disks 1\nuid 1000\ndisk 1234-ABCD\ndisk 1234-abcd\n",   /* twice */
        "gaudit-xs-disks 1\nuid 1000\nsomething else\n",
        "gaudit-xs-disks 2\nuid 1000\n",
        "gaudit-xs-disks 1\nuid 1000",                             /* not whole */
        "",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(xs_disks_parse(bad[i], strlen(bad[i]), &d) != 0);
    d.uid = 0;
    CHECK(xs_disks_format(&d, buf, sizeof buf) == -1);
}

static void test_mount_facts(void)
{
    char type[32];
    CHECK(xs_udev_fs_type("S:disk/by-uuid/1234-ABCD\nE:ID_FS_USAGE=filesystem\nE:ID_FS_TYPE=vfat\nE:ID_FS_UUID=1234-ABCD\n",
                          type, sizeof type) == 0 && !strcmp(type, "vfat"));
    CHECK(xs_udev_fs_type("E:ID_FS_TYPE=\n", type, sizeof type) == -1);
    CHECK(xs_udev_fs_type("E:ID_PART_TABLE_TYPE=gpt\n", type, sizeof type) == -1);
    CHECK(xs_fs_allowed("vfat") && xs_fs_allowed("exfat") && xs_fs_allowed("ext4"));
    CHECK(!xs_fs_allowed("ntfs") && !xs_fs_allowed("crypto_LUKS") && !xs_fs_allowed("squashfs"));
    const char info[] = "22 1 0:21 / /proc rw - proc proc rw\n"
                        "36 25 8:17 / /media/u/STICK rw,nosuid - vfat /dev/sdb1 rw\n";
    CHECK(xs_mountinfo_has(info, 8, 17));
    CHECK(!xs_mountinfo_has(info, 8, 1));
    CHECK(!xs_mountinfo_has(info, 17, 8));
}

/* A part damaged on the disk after it was stored: every part is read back
 * at finish, and the copy is not said to be finished. */
static void test_finish_reads_back(void)
{
    C c;
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-rb 9000 " SEL " " RECIPIENT " 0");
    const char *l;
    while (!strncmp((l = recv_line(&c)), "removed ", 8))
        ;
    CHECK(!strcmp(l, "ok"));
    send_part(&c, "first", 5, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 5"));
    send_part(&c, "second", 6, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 6"));
    char path[256];
    snprintf(path, sizeof path, "%s/gaudit-extstore/arch-rb/part-0000.zst.age", disk);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (f) {
        fputs("firsT", f);   /* the same size, other bytes */
        fclose(f);
    }
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "error stored"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(!exists("gaudit-extstore/arch-rb/manifest"));
    CHECK(exists("gaudit-extstore/arch-rb/progress"));
}

/* The same archive with other folders chosen: the finished copy stays in
 * its folder while the new one is written beside it, and is gone on with
 * there when it was stopped. */
static void test_other_folders(void)
{
    const char *const parts[] = { "one", NULL };
    write_copy("arch-s", 7000, SEL, 0, parts);
    char beside[64];
    snprintf(beside, sizeof beside, "gaudit-extstore/arch-s+%.8s", SEL2);

    C c;
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-s 7000 " SEL2 " " RECIPIENT " 0");
    const char *l;
    while (!strncmp((l = recv_line(&c)), "removed ", 8))
        CHECK(strcmp(l, "removed arch-s") != 0);
    CHECK(!strcmp(l, "ok"));
    CHECK(exists("gaudit-extstore/arch-s/manifest"));
    send_part(&c, "two", 3, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 3"));
    CHECK(stop(&c) == 2);

    CHECK(hello(&c));
    char *st = state(&c);
    CHECK(strstr(st, "copy arch-s 7000 " SEL " 1 0 3 1\n") != NULL);
    CHECK(strstr(st, "copy arch-s 7000 " SEL2 " 0 0 3 1\n") != NULL);
    sendf(&c, "resume arch-s " SEL2 " " RECIPIENT);
    CHECK(!strcmp(recv_line(&c), "ok 1"));
    send_part(&c, "three", 5, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 5"));
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "done"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    char m[96];
    snprintf(m, sizeof m, "%s/manifest", beside);
    CHECK(exists(m));
    CHECK(strstr(slurp(m), "archive arch-s\n") != NULL);
    CHECK(exists("gaudit-extstore/arch-s/manifest"));

    /* Both finished: nothing to write for either. */
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-s 7000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "already"));
    sendf(&c, "new arch-s 7000 " SEL2 " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "already"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);

    /* A manifest in a folder named for another selection is not taken as
     * a finished copy. */
    CHECK(xs_folder_ok("arch-s+0123abcd"));
    CHECK(!xs_folder_ok(".arch"));
    char dir[256], path[300];
    snprintf(dir, sizeof dir, "%s/gaudit-extstore/arch-s+99999999", disk);
    CHECK(mkdir(dir, 0755) == 0);
    snprintf(path, sizeof path, "%s/manifest", dir);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (f) {
        fputs(slurp("gaudit-extstore/arch-s/manifest"), f);
        fclose(f);
    }
    CHECK(hello(&c));
    st = state(&c);
    CHECK(strstr(st, "copy arch-s+99999999 0 - 0 ") != NULL);
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
}

/* A disk of budget bytes: what the copies on it take is gone. */
static uint64_t budget;
static uint64_t small_disk(int rootfd)
{
    int top = openat(rootfd, XS_TOP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    xs_copy *c;
    size_t n;
    uint64_t used = 0;
    if (top >= 0 && xs_list(top, &c, &n) == 0) {
        for (size_t i = 0; i < n; i++)
            used += c[i].bytes;
        xs_copies_free(c, n);
    }
    if (top >= 0)
        close(top);
    return used < budget ? budget - used : 0;
}

/* A disk too small for two copies: the copy on it goes first only when
 * the user's side says so and root's record has another disk's whole
 * copy, not older and not too old. */
static void test_first(void)
{
    char cmd[128], rec[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s/" XS_TOP "'", disk);
    CHECK(system(cmd) == 0);
    snprintf(rec, sizeof rec, "%s/written", disk);
    xs_disks list = { .uid = 1000, .n = 2 };
    snprintf(list.uuid[0], sizeof list.uuid[0], UUID);
    snprintf(list.uuid[1], sizeof list.uuid[1], "0EEF-0001");
    const int64_t now = 2000000;
    xs_session_opts o = { .record = rec, .disks = &list, .now = now, .free_bytes = small_disk };
    opts = &o;
    budget = (uint64_t)1 << 40;

    const char *const parts[] = { "aaaaaaaaaa", NULL };
    write_copy("arch-a", 8000, SEL, 0, parts);
    xs_record r;
    CHECK(xs_record_read(rec, &r) == 0 && r.n == 1 && !strcmp(r.w[0].uuid, UUID) &&
          !strcmp(r.w[0].archive, "arch-a") && r.w[0].made == 8000 && r.w[0].written == now);

    budget = 15;   /* room for one copy of ten, not two */
    C c;
    /* No other disk in the record: refused, with nothing offered. */
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-b 9000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "error noroom 11"));
    /* Asked all the same: nothing removed. */
    sendf(&c, "new arch-b 9000 " SEL " " RECIPIENT " 0 1");
    CHECK(!strcmp(recv_line(&c), "error noroom 11"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(exists(XS_TOP "/arch-a/manifest"));

    /* Another disk's copy older than the one here, written too long ago,
     * or of a disk not on the list: nothing offered. */
    const struct { const char *uuid; int64_t made, written; } no[] = {
        { "0EEF-0001", 7999, now - 100 },
        { "0EEF-0001", 8000, now - XS_RECORD_MAX_AGE - 1 },
        { "0EEF-0002", 8000, now - 100 },
    };
    for (size_t i = 0; i < sizeof no / sizeof no[0]; i++) {
        CHECK(xs_record_note(rec, no[i].uuid, "arch-a", no[i].made, no[i].written) == 0);
        CHECK(hello(&c));
        state(&c);
        sendf(&c, "new arch-b 9000 " SEL " " RECIPIENT " 0 1");
        CHECK(!strcmp(recv_line(&c), "error noroom 11"));
        sendf(&c, "quit");
        CHECK(stop(&c) == 0);
        CHECK(xs_record_note(rec, no[i].uuid, NULL, 0, 0) == 0);
    }
    CHECK(exists(XS_TOP "/arch-a/manifest"));

    /* A whole copy on the other disk: offered, and done once asked. */
    CHECK(xs_record_note(rec, "0EEF-0001", "arch-a", 8000, now - 100) == 0);
    CHECK(hello(&c));
    state(&c);
    sendf(&c, "new arch-b 9000 " SEL " " RECIPIENT " 0");
    CHECK(!strcmp(recv_line(&c), "error noroom 11 0EEF-0001 8000"));
    CHECK(exists(XS_TOP "/arch-a/manifest"));
    sendf(&c, "new arch-b 9000 " SEL " " RECIPIENT " 0 1");
    CHECK(!strcmp(recv_line(&c), "removed arch-a"));
    CHECK(!strcmp(recv_line(&c), "ok"));
    CHECK(xs_record_read(rec, &r) == 0 && r.n == 1 && !strcmp(r.w[0].uuid, "0EEF-0001"));
    send_part(&c, "bbbbbbbbbb", 5, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 10"));
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "done"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(!exists(XS_TOP "/arch-a"));
    CHECK(exists(XS_TOP "/arch-b/manifest"));
    CHECK(xs_record_read(rec, &r) == 0 && r.n == 2);

    /* The record read strictly. */
    CHECK(xs_record_parse("gaudit-xs-written 1\n", 20, &r) == 0 && r.n == 0);
    CHECK(xs_record_parse("gaudit-xs-written 2\n", 20, &r) != 0);
    const char bad[] = "gaudit-xs-written 1\ncopy 1234-ABCD ../x 1 2\n";
    CHECK(xs_record_parse(bad, sizeof bad - 1, &r) != 0);
    const char extra[] = "gaudit-xs-written 1\ncopy 1234-ABCD a 1 2 x\n";
    CHECK(xs_record_parse(extra, sizeof extra - 1, &r) != 0);
    opts = NULL;
}

/* gaudit-xs-folder: the same session as the user, on a folder. */
static const char *folder_prog;

static void start_folder(C *c, const char *dir)
{
    int sv[2];
    memset(c, 0, sizeof *c);
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        abort();
    c->child = fork();
    if (c->child == 0) {
        dup2(sv[1], 0);
        dup2(sv[1], 1);
        execl(folder_prog, folder_prog, dir, (char *)NULL);
        _exit(127);
    }
    close(sv[1]);
    c->fd = sv[0];
    struct timeval tv = { 5, 0 };
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

static void test_folder(void)
{
    if (!folder_prog)
        return;
    char dir[128];
    snprintf(dir, sizeof dir, "%s-cloud", disk);
    CHECK(mkdir(dir, 0700) == 0);
    C c;
    start_folder(&c, dir);
    sendf(&c, "gaudit-xs 1 0");
    CHECK(!strcmp(recv_line(&c), "ready"));
    const char *l;
    while (strcmp((l = recv_line(&c)), "end") != 0 && l[0])
        ;
    sendf(&c, "new arch-c 5000 " SEL " " RECIPIENT " 2");
    CHECK(!strcmp(recv_line(&c), "ok"));
    send_part(&c, "cloud part", 4, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 10"));
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "done"));
    sendf(&c, "quit");
    int status;
    close(c.fd);
    waitpid(c.child, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    char p[256];
    snprintf(p, sizeof p, "%s/" XS_TOP "/arch-c/manifest", dir);
    struct stat st;
    CHECK(stat(p, &st) == 0 && (st.st_mode & 077) == 0);   /* the user's own only */

    /* Not a folder of the user's own, or a relative path: refused. */
    start_folder(&c, "/");
    CHECK(!strcmp(recv_line(&c), "error disk"));
    close(c.fd);
    waitpid(c.child, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) != 0);
    start_folder(&c, "relative");
    close(c.fd);
    waitpid(c.child, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 2);

    char cmd[256];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    CHECK(system(cmd) == 0);
}

/* --- A copy read out (the container's get) ---------------------------------------- */

/* n bytes after a line, as they came. */
static int recv_raw(C *c, char *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        if (c->len > 0) {
            size_t take = c->len < n - got ? c->len : n - got;
            memcpy(out + got, c->buf, take);
            memmove(c->buf, c->buf + take, c->len - take);
            c->len -= take;
            got += take;
            continue;
        }
        ssize_t r = read(c->fd, c->buf, sizeof c->buf);
        if (r <= 0)
            return -1;
        c->len = (size_t)r;
    }
    return 0;
}

/* Stands in for the container: c-1 has a part and a manifest. */
static int fake_get(const char *folder, xs_box_file_fn file, xs_box_data_fn data, void *ctx, void *whole_data)
{
    (void)whole_data;
    if (strcmp(folder, "c-1") != 0)
        return ENOENT;
    int rc = file(ctx, "part-0000.zst.age", 5);
    if (rc == 0)
        rc = data(ctx, "hello", 5);
    if (rc == 0)
        rc = file(ctx, "manifest", 3);
    if (rc == 0)
        rc = data(ctx, "m1\n", 3);
    return rc;
}

static void test_get(void)
{
    const xs_session_opts with = { .get = fake_get };
    opts = &with;
    C c;
    CHECK(hello(&c));
    (void)state(&c);
    sendf(&c, "get c-1");
    char raw[8];
    CHECK(!strcmp(recv_line(&c), "file part-0000.zst.age 5"));
    CHECK(!strcmp(recv_line(&c), "data 5"));
    CHECK(recv_raw(&c, raw, 5) == 0 && !memcmp(raw, "hello", 5));
    CHECK(!strcmp(recv_line(&c), "file manifest 3"));
    CHECK(!strcmp(recv_line(&c), "data 3"));
    CHECK(recv_raw(&c, raw, 3) == 0 && !memcmp(raw, "m1\n", 3));
    CHECK(!strcmp(recv_line(&c), "end"));
    sendf(&c, "get c-2");
    CHECK(!strcmp(recv_line(&c), "error notfound"));
    sendf(&c, "get ../c");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    /* A disk has nothing to read out. */
    opts = NULL;
    CHECK(hello(&c));
    (void)state(&c);
    sendf(&c, "get c-1");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
}

/* A copy moved here keeps its name: with its selection's first eight even
 * where the archive's own name is free. */
static void test_keeps_name(void)
{
    C c;
    CHECK(hello(&c));
    (void)state(&c);
    sendf(&c, "new arch-9 1000 " SEL " " RECIPIENT " 0 0 1");
    CHECK(!strcmp(recv_line(&c), "ok"));
    send_part(&c, "moved", 3, NULL);
    CHECK(!strcmp(recv_line(&c), "stored 5"));
    sendf(&c, "finish");
    CHECK(!strcmp(recv_line(&c), "done"));
    sendf(&c, "quit");
    CHECK(stop(&c) == 0);
    CHECK(exists("gaudit-extstore/arch-9+11111111/manifest"));
    CHECK(!exists("gaudit-extstore/arch-9"));
    /* Asked for again: there already, by its own folder. */
    CHECK(hello(&c));
    (void)state(&c);
    sendf(&c, "new arch-9 1000 " SEL " " RECIPIENT " 0 0 1");
    CHECK(!strcmp(recv_line(&c), "already"));
    sendf(&c, "new arch-9 1000 " SEL " " RECIPIENT " 0 0 2");
    CHECK(!strcmp(recv_line(&c), "error protocol"));
    CHECK(stop(&c) != 0);
}

int main(int argc, char *argv[])
{
    folder_prog = argc > 1 ? argv[1] : NULL;
    snprintf(disk, sizeof disk, "/tmp/gaudit-xs-writer-XXXXXX");
    if (!mkdtemp(disk))
        return 1;
    test_words();
    test_list();
    test_mount_facts();
    test_hello();
    test_copy();
    test_refused();
    test_resume();
    test_rotation();
    test_files_not_ours();
    test_finish_reads_back();
    test_other_folders();
    test_first();
    test_folder();
    test_get();
    test_keeps_name();
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", disk);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
