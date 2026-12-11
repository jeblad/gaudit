/* SPDX-License-Identifier: GPL-3.0-only */
/* Services listening for the network, from /proc/net/tcp and tcp6 files
 * written here in the kernel's format (little-endian words, as on x86 and
 * arm64). Never reads the real /proc. */
#include "listening.h"

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static int remove_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw)
{
    (void)sb;
    (void)type;
    (void)ftw;
    return remove(path);
}

static char base[1024];

static const char *write_file(const char *name, const char *content)
{
    static char paths[16][2048];
    static int next;
    char *path = paths[next++ % 16];
    snprintf(path, sizeof paths[0], "%s/%s", base, name);
    FILE *f = fopen(path, "w");
    if (f == NULL) {
        perror(path);
        exit(1);
    }
    fputs(content, f);
    fclose(f);
    return path;
}

#define HEAD "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
/* One socket: local address:port (hex), state, owner. */
#define SOCK(n, addr, port, st, uid) \
    "   " #n ": " addr ":" port " 00000000:0000 " st " 00000000:00000000 00:00000000 00000000 " \
    #uid "        0 1234 1 0000000000000000 100 0 0 10 0\n"
#define SOCK6(n, addr, port, st, uid) \
    "   " #n ": " addr ":" port " 00000000000000000000000000000000:0000 " st \
    " 00000000:00000000 00:00000000 00000000 " #uid "        0 1234 1 0000000000000000 100 0 0 10 0\n"

int main(void)
{
    snprintf(base, sizeof base, "%s/listening-XXXXXX", GAUDIT_TEST_TMP_DIR);
    mkdir(GAUDIT_TEST_TMP_DIR, 0755);
    if (mkdtemp(base) == NULL) {
        perror("mkdtemp");
        return 1;
    }

    const char *tcp = write_file("tcp", HEAD
        SOCK(0, "00000000", "0016", "0A", 0)        /* sshd on 0.0.0.0:22: counts */
        SOCK(1, "0100007F", "0277", "0A", 0)        /* cupsd on 127.0.0.1:631: loopback */
        SOCK(2, "3500007F", "0035", "0A", 102)      /* resolved on 127.0.0.53: loopback */
        SOCK(3, "00000000", "E115", "0A", 1000)     /* Spotify 57621, the user's own */
        SOCK(4, "1500000A", "974D", "0A", 1000)     /* 10.0.0.21:38733, the user's own */
        SOCK(5, "1500000A", "C350", "01", 1000));   /* an established connection: not listening */
    const char *tcp6 = write_file("tcp6", HEAD
        SOCK6(0, "00000000000000000000000000000000", "0016", "0A", 0)   /* sshd on [::]:22: same service */
        SOCK6(1, "00000000000000000000000001000000", "1F90", "0A", 1000) /* [::1]:8080: loopback */
        SOCK6(2, "0000000000000000FFFF00000100007F", "1F91", "0A", 1000) /* ::ffff:127.0.0.1: loopback */
        SOCK6(3, "0000000000000000FFFF00001500000A", "1F92", "0A", 1000)); /* ::ffff:10.0.0.21: counts */

    gaudit_listening l;
    CHECK(gaudit_listening_read(tcp, tcp6, 1000, &l) == 0);
    CHECK(l.services == 4);   /* 22, 57621, 38733, 8082 */
    CHECK(l.own == 3);
    CHECK(gaudit_listening_read(tcp, tcp6, 4242, &l) == 0 && l.own == 0);

    /* Only one of the files (no IPv6), and none at all. */
    CHECK(gaudit_listening_read(tcp, "/nonexistent", 1000, &l) == 0 && l.services == 3);
    CHECK(gaudit_listening_read("/nonexistent", "/nonexistent", 1000, &l) == -1);

    /* Nothing listening. */
    const char *quiet = write_file("quiet", HEAD SOCK(0, "0100007F", "0277", "0A", 0));
    CHECK(gaudit_listening_read(quiet, NULL, 1000, &l) == 0 && l.services == 0);

    /* Malformed: never a partial count. */
    const char *bad = write_file("bad", HEAD "   0: garbage\n");
    CHECK(gaudit_listening_read(bad, NULL, 1000, &l) == -1);
    const char *nohead = write_file("nohead", SOCK(0, "00000000", "0016", "0A", 0));
    CHECK(gaudit_listening_read(nohead, NULL, 1000, &l) == -1);

    /* The ports one by one (John, 2026-12-07): each once, with whether one
     * is the user's own, and the inode of that socket. */
    gaudit_listen_port ports[16];
    int np = gaudit_listening_ports(tcp, tcp6, 1000, ports, 16);
    CHECK(np == 4);
    int saw22 = 0, saw_own = 0;
    for (int i = 0; i < np; i++) {
        if (ports[i].port == 22)
            saw22 = !ports[i].own && ports[i].inode == 0;
        if (ports[i].port == 57621)
            saw_own = ports[i].own && ports[i].inode == 1234;
    }
    CHECK(saw22 && saw_own);
    CHECK(gaudit_listening_ports(tcp, tcp6, 1000, ports, 2) == 2);   /* cut at max */
    CHECK(gaudit_listening_ports("/nonexistent", "/nonexistent", 1000, ports, 16) == -1);
    CHECK(gaudit_listening_ports(bad, NULL, 1000, ports, 16) == -1);

    /* The program holding a socket: the user's own process, by its fd link. */
    char proc[1100], path[1300], name[32];
    snprintf(proc, sizeof proc, "%s/proc", base);
    mkdir(proc, 0755);
    for (int k = 0; k < 3; k++) {
        const char *pid = k == 0 ? "4242" : k == 1 ? "4243" : "4244";
        const char *owner = k == 1 ? "0" : "1000";
        const char *comm = k == 2 ? "bad name!" : "python3";
        snprintf(path, sizeof path, "%s/%s", proc, pid);
        mkdir(path, 0755);
        snprintf(path, sizeof path, "%s/%s/status", proc, pid);
        FILE *f = fopen(path, "w");
        if (f != NULL) {
            fprintf(f, "Name:\t%s\nUid:\t%s\t%s\t%s\t%s\n", comm, owner, owner, owner, owner);
            fclose(f);
        }
        snprintf(path, sizeof path, "%s/%s/comm", proc, pid);
        f = fopen(path, "w");
        if (f != NULL) {
            fprintf(f, "%s\n", comm);
            fclose(f);
        }
        snprintf(path, sizeof path, "%s/%s/fd", proc, pid);
        mkdir(path, 0755);
        snprintf(path, sizeof path, "%s/%s/fd/3", proc, pid);
        CHECK(symlink(k == 0 ? "socket:[1234]" : k == 1 ? "socket:[777]" : "socket:[555]", path) == 0);
    }
    CHECK(gaudit_listening_program(proc, 1000, 1234, name, sizeof name) == 0 && strcmp(name, "python3") == 0);
    /* Another account's process is never looked into; a name that is not plain is not taken. */
    CHECK(gaudit_listening_program(proc, 1000, 777, name, sizeof name) == -1);
    CHECK(gaudit_listening_program(proc, 1000, 555, name, sizeof name) == -1);
    CHECK(gaudit_listening_program(proc, 1000, 99999, name, sizeof name) == -1);
    CHECK(gaudit_listening_program(proc, 1000, 0, name, sizeof name) == -1);
    CHECK(gaudit_listening_program("/nonexistent", 1000, 1234, name, sizeof name) == -1);

    /* What a port usually is called: the first TCP entry in the services file. */
    const char *services = write_file("services",
        "# comment\n"
        "ssh\t\t22/udp\n"
        "ssh\t\t22/tcp\t\t\t\t# SSH Remote Login Protocol\n"
        "ipp\t\t631/tcp\t\tprintproto\n"
        "weird;name\t9999/tcp\n");
    CHECK(gaudit_service_name(services, 22, name, sizeof name) == 0 && strcmp(name, "ssh") == 0);
    CHECK(gaudit_service_name(services, 631, name, sizeof name) == 0 && strcmp(name, "ipp") == 0);
    CHECK(gaudit_service_name(services, 9999, name, sizeof name) == -1);
    CHECK(gaudit_service_name(services, 80, name, sizeof name) == -1);
    CHECK(gaudit_service_name("/nonexistent", 22, name, sizeof name) == -1);

    if (failures)
        fprintf(stderr, "%d check(s) failed (fixtures in %s)\n", failures, base);
    else
        nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    return failures ? 1 : 0;
}
