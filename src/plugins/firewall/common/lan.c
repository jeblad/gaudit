/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "lan.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RTF_UP_      0x0001
#define RTF_GATEWAY_ 0x0002
#define MAX_IFACES   8

typedef struct {
    char name[MAX_IFACES][32];
    int n;
} ifaces;

static int has_iface(const ifaces *i, const char *name)
{
    for (int k = 0; k < i->n; k++)
        if (strcmp(i->name[k], name) == 0)
            return 1;
    return 0;
}

static void add_iface(ifaces *i, const char *name)
{
    if (!has_iface(i, name) && i->n < MAX_IFACES && strcmp(name, "lo") != 0)
        snprintf(i->name[i->n++], sizeof i->name[0], "%s", name);
}

static int add_net(char nets[][GAUDIT_LAN_NET_MAX], int n, int max, const char *net)
{
    for (int k = 0; k < n; k++)
        if (strcmp(nets[k], net) == 0)
            return n;
    if (n < max)
        snprintf(nets[n++], GAUDIT_LAN_NET_MAX, "%s", net);
    return n;
}

/* A contiguous mask's prefix length, or -1. */
static int prefix_of(uint32_t mask_net)
{
    uint32_t m = ntohl(mask_net);
    int len = __builtin_popcount(m);
    return len == 0 || m == (uint32_t)(0xffffffffu << (32 - len)) ? len : -1;
}

static int ipv4(const char *proc, ifaces *def, char nets[][GAUDIT_LAN_NET_MAX], int n, int max)
{
    char path[512], line[512];
    snprintf(path, sizeof path, "%s/net/route", proc);
    for (int pass = 0; pass < 2; pass++) {
        FILE *f = fopen(path, "re");
        if (f == NULL)
            return n;
        if (fgets(line, sizeof line, f) == NULL) {  /* the header */
            fclose(f);
            return n;
        }
        while (fgets(line, sizeof line, f) != NULL) {
            char name[32];
            unsigned dest, gw, flags, mask;
            if (sscanf(line, "%31s %x %x %x %*d %*d %*d %x", name, &dest, &gw, &flags, &mask) != 5
                || !(flags & RTF_UP_))
                continue;
            /* The kernel prints the address as the 32-bit value it holds,
             * in network order: stored back as it was read. */
            uint32_t d = dest, m = mask;
            if (pass == 0) {
                if (d == 0 && m == 0)
                    add_iface(def, name);
                continue;
            }
            int len = prefix_of(m);
            if (d == 0 || (flags & RTF_GATEWAY_) || !has_iface(def, name) || len <= 0 || len > 32)
                continue;
            char addr[INET_ADDRSTRLEN], net[GAUDIT_LAN_NET_MAX];
            struct in_addr a = { .s_addr = d & m };
            if (inet_ntop(AF_INET, &a, addr, sizeof addr) == NULL)
                continue;
            snprintf(net, sizeof net, "%s/%d", addr, len);
            n = add_net(nets, n, max, net);
        }
        fclose(f);
    }
    return n;
}

static int hex16(const char *s, unsigned char out[16])
{
    for (int i = 0; i < 16; i++) {
        char b[3] = { s[2 * i], s[2 * i + 1], '\0' };
        char *end;
        long v = strtol(b, &end, 16);
        if (*end != '\0')
            return -1;
        out[i] = (unsigned char)v;
    }
    return 0;
}

static int ipv6(const char *proc, ifaces *def, char nets[][GAUDIT_LAN_NET_MAX], int n, int max)
{
    char path[512], line[512];
    snprintf(path, sizeof path, "%s/net/ipv6_route", proc);
    int any = 0;
    for (int pass = 0; pass < 2; pass++) {
        FILE *f = fopen(path, "re");
        if (f == NULL)
            return n;
        while (fgets(line, sizeof line, f) != NULL) {
            char dest[33], src[33], hop[33], name[32];
            unsigned plen, slen, flags;
            if (sscanf(line, "%32s %x %32s %x %32s %*x %*x %*x %x %31s", dest, &plen, src, &slen, hop,
                       &flags, name) != 7
                || strlen(dest) != 32 || strlen(hop) != 32 || !(flags & RTF_UP_))
                continue;
            unsigned char d[16];
            if (hex16(dest, d) != 0)
                continue;
            if (pass == 0) {
                if (plen == 0)
                    add_iface(def, name);
                continue;
            }
            if (!has_iface(def, name) || strcmp(hop, "00000000000000000000000000000000") != 0
                || (flags & RTF_GATEWAY_) || plen == 0 || plen >= 128 || d[0] == 0xff)
                continue;
            if (d[0] == 0xfe && (d[1] & 0xc0) == 0x80) {
                any = 1;  /* link-local: once, as fe80::/10 */
                continue;
            }
            char addr[INET6_ADDRSTRLEN], net[GAUDIT_LAN_NET_MAX];
            if (inet_ntop(AF_INET6, d, addr, sizeof addr) == NULL)
                continue;
            snprintf(net, sizeof net, "%s/%u", addr, plen);
            any = 1;
            n = add_net(nets, n, max, net);
        }
        fclose(f);
    }
    if (any)
        n = add_net(nets, n, max, "fe80::/10");
    return n;
}

int gaudit_lan_nets(const char *proc, int with_ipv6, char nets[][GAUDIT_LAN_NET_MAX], int max)
{
    if (proc == NULL || nets == NULL || max <= 0)
        return 0;
    ifaces def = { .n = 0 };
    int n = ipv4(proc, &def, nets, 0, max);
    /* IPv6 on the interfaces with an IPv4 or an IPv6 default route. */
    if (with_ipv6)
        n = ipv6(proc, &def, nets, n, max);
    return n;
}

int gaudit_lan_plain_net(const char *net)
{
    if (net == NULL)
        return 0;
    const char *slash = strchr(net, '/');
    if (slash == NULL || slash == net || (size_t)(slash - net) >= INET6_ADDRSTRLEN)
        return 0;
    char addr[INET6_ADDRSTRLEN];
    memcpy(addr, net, (size_t)(slash - net));
    addr[slash - net] = '\0';
    char *end;
    long len = strtol(slash + 1, &end, 10);
    if (*end != '\0' || slash[1] == '\0' || slash[1] == '0' || len < 1)
        return 0;
    unsigned char buf[16];
    char again[INET6_ADDRSTRLEN];
    int family = strchr(addr, ':') != NULL ? AF_INET6 : AF_INET;
    if (len > (family == AF_INET ? 32 : 127) || inet_pton(family, addr, buf) != 1
        || inet_ntop(family, buf, again, sizeof again) == NULL)
        return 0;
    /* Its usual form only, so the text shown is the one that runs. */
    return strcmp(again, addr) == 0;
}
