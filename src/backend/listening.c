/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "listening.h"

#include "gaudit/backend.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define MAX_LINES 200000
#define TCP_LISTEN 0x0A

typedef struct {
    unsigned char any[65536 / 8];
    unsigned char own[65536 / 8];
} port_sets;

static int hexpair(const char *p)
{
    char b[3] = { p[0], p[1], '\0' };
    return (int)strtoul(b, NULL, 16);
}

static int little_endian(void)
{
    static const unsigned one = 1;
    return *(const unsigned char *)&one;
}

/* The kernel prints each 32-bit word of the address in host byte order;
 * on little-endian machines the first octet is the word's last pair. */
static int word_first_octet(const char *word)
{
    return little_endian() ? hexpair(word + 6) : hexpair(word);
}

static int is_loopback(const char *addr, size_t len)
{
    if (len == 8)
        return word_first_octet(addr) == 127;
    if (len != 32)
        return 0;
    /* ::1 */
    if (strncmp(addr, "000000000000000000000000", 24) == 0)
        return strncmp(addr + 24, little_endian() ? "01000000" : "00000001", 8) == 0;
    /* ::ffff:127.x.x.x */
    return strncmp(addr, "0000000000000000", 16) == 0
           && strncasecmp(addr + 16, little_endian() ? "FFFF0000" : "0000FFFF", 8) == 0
           && word_first_octet(addr + 24) == 127;
}

/* 1 read, 0 missing, -1 malformed. */
static int read_file(const char *path, uid_t uid, port_sets *sets)
{
    if (path == NULL)
        return 0;
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return 0;
    char line[512];
    int n = 0, bad = 0;
    if (fgets(line, sizeof line, f) == NULL || strstr(line, "local_address") == NULL)
        bad = 1;  /* not the header we know */
    while (!bad && fgets(line, sizeof line, f) != NULL) {
        if (++n > MAX_LINES) {
            bad = 1;
            break;
        }
        char addr[40];
        unsigned port, state, owner;
        if (sscanf(line, " %*u: %39[0-9A-Fa-f]:%x %*[0-9A-Fa-f]:%*x %x %*x:%*x %*x:%*x %*x %u",
                   addr, &port, &state, &owner) != 4 || port > 65535) {
            bad = 1;
            break;
        }
        if (state != TCP_LISTEN || is_loopback(addr, strlen(addr)))
            continue;
        sets->any[port / 8] |= (unsigned char)(1u << (port % 8));
        if (owner == uid)
            sets->own[port / 8] |= (unsigned char)(1u << (port % 8));
    }
    fclose(f);
    return bad ? -1 : 1;
}

int gaudit_listening_read(const char *tcp, const char *tcp6, uid_t uid, gaudit_listening *out)
{
    if (out == NULL)
        return -1;
    static port_sets sets;
    memset(&sets, 0, sizeof sets);
    int a = read_file(tcp, uid, &sets);
    int b = read_file(tcp6, uid, &sets);
    if (a < 0 || b < 0 || (a == 0 && b == 0))
        return -1;
    out->services = out->own = 0;
    out->ssh = (sets.any[22 / 8] >> (22 % 8)) & 1;
    for (size_t i = 0; i < sizeof sets.any; i++) {
        out->services += (unsigned)__builtin_popcount(sets.any[i]);
        out->own += (unsigned)__builtin_popcount(sets.own[i]);
    }
    return 0;
}

/* As read_file, collecting the user's own sockets: 1 read, 0 missing, -1 malformed. */
static int read_own(const char *path, uid_t uid, gaudit_listen_socket *out, int max, int *n)
{
    if (path == NULL)
        return 0;
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return 0;
    char line[512];
    int lines = 0, bad = 0;
    if (fgets(line, sizeof line, f) == NULL || strstr(line, "local_address") == NULL)
        bad = 1;
    while (!bad && fgets(line, sizeof line, f) != NULL) {
        if (++lines > MAX_LINES) {
            bad = 1;
            break;
        }
        char addr[40];
        unsigned port, state, owner;
        unsigned long inode;
        if (sscanf(line, " %*u: %39[0-9A-Fa-f]:%x %*[0-9A-Fa-f]:%*x %x %*x:%*x %*x:%*x %*x %u %*u %lu",
                   addr, &port, &state, &owner, &inode) != 5 || port > 65535) {
            bad = 1;
            break;
        }
        if (state != TCP_LISTEN || owner != uid || inode == 0 || is_loopback(addr, strlen(addr)))
            continue;
        if (*n < max)
            out[(*n)++] = (gaudit_listen_socket){ .inode = inode, .port = port };
    }
    fclose(f);
    return bad ? -1 : 1;
}

int gaudit_listening_own(const char *tcp, const char *tcp6, uid_t uid, gaudit_listen_socket *out,
                         int max)
{
    if (out == NULL || max <= 0)
        return -1;
    int n = 0;
    int a = read_own(tcp, uid, out, max, &n);
    int b = read_own(tcp6, uid, out, max, &n);
    return a < 0 || b < 0 || (a == 0 && b == 0) ? -1 : n;
}

/* 1 read, 0 missing, -1 malformed: every listening port off loopback. */
static int read_ports(const char *path, uid_t uid, gaudit_listen_port *out, int max, int *n)
{
    if (path == NULL)
        return 0;
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return 0;
    char line[512];
    int lines = 0, bad = 0;
    if (fgets(line, sizeof line, f) == NULL || strstr(line, "local_address") == NULL)
        bad = 1;
    while (!bad && fgets(line, sizeof line, f) != NULL) {
        if (++lines > MAX_LINES) {
            bad = 1;
            break;
        }
        char addr[40];
        unsigned port, state, owner;
        unsigned long inode;
        if (sscanf(line, " %*u: %39[0-9A-Fa-f]:%x %*[0-9A-Fa-f]:%*x %x %*x:%*x %*x:%*x %*x %u %*u %lu",
                   addr, &port, &state, &owner, &inode) != 5 || port > 65535) {
            bad = 1;
            break;
        }
        if (state != TCP_LISTEN || is_loopback(addr, strlen(addr)))
            continue;
        int k = 0;
        while (k < *n && out[k].port != port)
            k++;
        if (k == *n) {
            if (*n >= max)
                continue;
            out[(*n)++] = (gaudit_listen_port){ .port = port };
        }
        if (owner == uid && !out[k].own) {
            out[k].own = 1;
            out[k].inode = inode;
        }
    }
    fclose(f);
    return bad ? -1 : 1;
}

int gaudit_listening_ports(const char *tcp, const char *tcp6, uid_t uid, gaudit_listen_port *out,
                           int max)
{
    if (out == NULL || max <= 0)
        return -1;
    int n = 0;
    int a = read_ports(tcp, uid, out, max, &n);
    int b = read_ports(tcp6, uid, out, max, &n);
    return a < 0 || b < 0 || (a == 0 && b == 0) ? -1 : n;
}

static int plain_name(const char *s)
{
    if (s[0] == '\0')
        return 0;
    for (; *s != '\0'; s++)
        if (!(isalnum((unsigned char)*s) || *s == '.' || *s == '_' || *s == '+' || *s == ':' || *s == '-'))
            return 0;
    return 1;
}

int gaudit_listening_program(const char *proc, uid_t uid, unsigned long inode, char *name, size_t len)
{
    if (proc == NULL || name == NULL || len < 16 || inode == 0)
        return -1;
    DIR *d = opendir(proc);
    if (d == NULL)
        return -1;
    int found = -1;
    for (struct dirent *de; found != 0 && (de = readdir(d)) != NULL;) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9' || strlen(de->d_name) > 10)
            continue;
        char path[600], line[256];
        snprintf(path, sizeof path, "%s/%s/status", proc, de->d_name);
        FILE *f = fopen(path, "re");
        unsigned real = (unsigned)-1;
        while (f != NULL && fgets(line, sizeof line, f) != NULL)
            if (sscanf(line, "Uid: %u", &real) == 1)
                break;
        if (f != NULL)
            fclose(f);
        if (real != (unsigned)uid)
            continue;
        snprintf(path, sizeof path, "%s/%s/fd", proc, de->d_name);
        DIR *fds = opendir(path);
        int holds = 0;
        for (struct dirent *fe; !holds && fds != NULL && (fe = readdir(fds)) != NULL;) {
            char link[1000], target[64];
            snprintf(link, sizeof link, "%s/%s", path, fe->d_name);
            ssize_t l = readlink(link, target, sizeof target - 1);
            unsigned long ino;
            if (l <= 0)
                continue;
            target[l] = '\0';
            holds = sscanf(target, "socket:[%lu]", &ino) == 1 && ino == inode;
        }
        if (fds != NULL)
            closedir(fds);
        if (!holds)
            continue;
        snprintf(path, sizeof path, "%s/%s/comm", proc, de->d_name);
        f = fopen(path, "re");
        if (f == NULL)
            continue;
        char comm[64];
        if (fgets(comm, sizeof comm, f) != NULL) {
            comm[strcspn(comm, "\n")] = '\0';
            if (plain_name(comm) && strlen(comm) < len) {
                snprintf(name, len, "%s", comm);
                found = 0;
            }
        }
        fclose(f);
    }
    closedir(d);
    return found;
}

int gaudit_service_name(const char *file, unsigned port, char *name, size_t len)
{
    if (file == NULL || name == NULL || len < 2)
        return -1;
    FILE *f = fopen(file, "re");
    if (f == NULL)
        return -1;
    char line[512];
    int lines = 0, found = -1;
    while (found != 0 && fgets(line, sizeof line, f) != NULL && ++lines <= 20000) {
        char n[64];
        unsigned p;
        char proto[8];
        if (line[0] == '#' || sscanf(line, "%63s %u/%7s", n, &p, proto) != 3 || p != port
            || strcmp(proto, "tcp") != 0 || !plain_name(n) || strlen(n) >= len)
            continue;
        snprintf(name, len, "%s", n);
        found = 0;
    }
    fclose(f);
    return found;
}

gaudit_backend_status gaudit_listening_here(unsigned *out_services, unsigned *out_own)
{
    if (out_services == NULL || out_own == NULL)
        return GAUDIT_BACKEND_ERROR;
    gaudit_listening l;
    if (gaudit_listening_read("/proc/net/tcp", "/proc/net/tcp6", getuid(), &l) != 0)
        return GAUDIT_BACKEND_ERROR;
    *out_services = l.services;
    *out_own = l.own;
    return GAUDIT_BACKEND_OK;
}
