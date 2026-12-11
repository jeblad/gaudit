/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "place.h"

#include "collector.h"
#include "firewall.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_LINE 512
#define RTF_UP_      0x0001
#define RTF_GATEWAY_ 0x0002
#define ZERO16 "00000000000000000000000000000000"

/* /sys/class/net/<iface>/<leaf> under root; iface is a plain name. */
static int net_path(char *path, size_t len, const char *root, const char *iface, const char *leaf)
{
    int n = snprintf(path, len, "%s/sys/class/net/%.15s/%s", root, iface, leaf);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

static int exists(const char *root, const char *iface, const char *leaf)
{
    char path[512];
    struct stat st;
    return net_path(path, sizeof path, root, iface, leaf) == 0 && lstat(path, &st) == 0;
}

static int read_small(const char *root, const char *iface, const char *leaf, char *buf, size_t len)
{
    char path[512];
    if (net_path(path, sizeof path, root, iface, leaf) != 0)
        return -1;
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return -1;
    if (fgets(buf, (int)len, f) == NULL)
        buf[0] = '\0';
    fclose(f);
    return 0;
}

static int medium_of(const char *root, const char *iface)
{
    if (exists(root, iface, "wireless") || exists(root, iface, "phy80211"))
        return GAUDIT_MEDIUM_WIRELESS;
    if (exists(root, iface, "bridge") || exists(root, iface, "tun_flags"))
        return GAUDIT_MEDIUM_OTHER;
    char type[16] = "";
    if (read_small(root, iface, "type", type, sizeof type) == 0 && atoi(type) == 1)
        return GAUDIT_MEDIUM_WIRED;
    return GAUDIT_MEDIUM_OTHER;
}

int gaudit_place_mac_plain(const char *mac)
{
    if (mac == NULL || strlen(mac) != 17)
        return 0;
    for (int i = 0; i < 17; i++) {
        if (i % 3 == 2) {
            if (mac[i] != ':')
                return 0;
        } else if (!((mac[i] >= '0' && mac[i] <= '9') || (mac[i] >= 'a' && mac[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int mac_zero(const char *mac)
{
    return strcmp(mac, "00:00:00:00:00:00") == 0;
}

/* --- Routes ---------------------------------------------------------------- */

typedef struct {
    int found;
    char iface[GAUDIT_PLACE_IFACE_MAX];
    char gateway[GAUDIT_PLACE_ADDR_MAX];
    unsigned char gw6[16];
    uint32_t gw4;       /* as the kernel prints it: network order */
    unsigned metric;
} defroute;

static void v4_default(const char *root, defroute *best)
{
    char path[512], line[MAX_LINE];
    snprintf(path, sizeof path, "%s/proc/net/route", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return;
    if (fgets(line, sizeof line, f) == NULL) {
        fclose(f);
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        char name[32];
        unsigned dest, gw, flags, metric, mask;
        if (sscanf(line, "%31s %x %x %x %*d %*d %u %x", name, &dest, &gw, &flags, &metric, &mask) != 6
            || !(flags & RTF_UP_) || !(flags & RTF_GATEWAY_) || dest != 0 || mask != 0 || gw == 0
            || !gaudit_fw_iface_plain(name))
            continue;
        if (best->found && metric >= best->metric)
            continue;
        struct in_addr a = { .s_addr = gw };
        char text[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &a, text, sizeof text) == NULL)
            continue;
        memset(best, 0, sizeof *best);
        best->found = 4;
        best->gw4 = gw;
        best->metric = metric;
        snprintf(best->iface, sizeof best->iface, "%.15s", name);
        snprintf(best->gateway, sizeof best->gateway, "%s", text);
    }
    fclose(f);
}

static int hex16(const char *s, unsigned char out[16])
{
    if (strlen(s) != 32)
        return -1;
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

static void v6_default(const char *root, defroute *best)
{
    char path[512], line[MAX_LINE];
    snprintf(path, sizeof path, "%s/proc/net/ipv6_route", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return;
    while (fgets(line, sizeof line, f) != NULL) {
        char dest[40], src[40], hop[40], name[32];
        unsigned plen, slen, metric, flags;
        if (sscanf(line, "%39s %x %39s %x %39s %x %*x %*x %x %31s", dest, &plen, src, &slen, hop, &metric,
                   &flags, name) != 8
            || plen != 0 || strcmp(dest, ZERO16) != 0 || !(flags & RTF_UP_) || !(flags & RTF_GATEWAY_)
            || !gaudit_fw_iface_plain(name))
            continue;
        unsigned char h[16];
        if (hex16(hop, h) != 0 || strcmp(hop, ZERO16) == 0)
            continue;
        if (best->found && metric >= best->metric)
            continue;
        char text[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, h, text, sizeof text) == NULL)
            continue;
        memset(best, 0, sizeof *best);
        best->found = 6;
        best->metric = metric;
        memcpy(best->gw6, h, 16);
        snprintf(best->iface, sizeof best->iface, "%.15s", name);
        snprintf(best->gateway, sizeof best->gateway, "%s", text);
    }
    fclose(f);
}

/* The connected route that holds the gateway, as "10.0.0.0/24". */
static void v4_range(const char *root, const defroute *d, char *out, size_t len)
{
    char path[512], line[MAX_LINE];
    snprintf(path, sizeof path, "%s/proc/net/route", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return;
    if (fgets(line, sizeof line, f) == NULL) {
        fclose(f);
        return;
    }
    int best_len = -1;
    while (fgets(line, sizeof line, f) != NULL) {
        char name[32];
        unsigned dest, gw, flags, mask;
        if (sscanf(line, "%31s %x %x %x %*d %*d %*d %x", name, &dest, &gw, &flags, &mask) != 5
            || !(flags & RTF_UP_) || (flags & RTF_GATEWAY_) || dest == 0 || strcmp(name, d->iface) != 0)
            continue;
        uint32_t m = ntohl(mask);
        int plen = __builtin_popcount(m);
        if (plen <= 0 || m != (uint32_t)(0xffffffffu << (32 - plen)) || (d->gw4 & mask) != dest
            || plen <= best_len)
            continue;
        struct in_addr a = { .s_addr = dest };
        char text[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &a, text, sizeof text) == NULL)
            continue;
        snprintf(out, len, "%s/%d", text, plen);
        best_len = plen;
    }
    fclose(f);
}

/* An on-link IPv6 prefix on the interface, not link-local or multicast. */
static void v6_range(const char *root, const defroute *d, char *out, size_t len)
{
    char path[512], line[MAX_LINE];
    snprintf(path, sizeof path, "%s/proc/net/ipv6_route", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return;
    while (fgets(line, sizeof line, f) != NULL) {
        char dest[40], src[40], hop[40], name[32];
        unsigned plen, slen, flags;
        if (sscanf(line, "%39s %x %39s %x %39s %*x %*x %*x %x %31s", dest, &plen, src, &slen, hop, &flags,
                   name) != 7
            || !(flags & RTF_UP_) || (flags & RTF_GATEWAY_) || plen == 0 || plen >= 128
            || strcmp(hop, ZERO16) != 0 || strcmp(name, d->iface) != 0)
            continue;
        unsigned char a[16];
        if (hex16(dest, a) != 0 || a[0] == 0xff || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80))
            continue;
        char text[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, a, text, sizeof text) == NULL)
            continue;
        snprintf(out, len, "%s/%u", text, plen);
        break;
    }
    fclose(f);
}

/* --- The router's MAC ------------------------------------------------------ */

static int arp_mac(const char *root, const defroute *d, char *out)
{
    char path[512], line[MAX_LINE];
    snprintf(path, sizeof path, "%s/proc/net/arp", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return -1;
    if (fgets(line, sizeof line, f) == NULL) {
        fclose(f);
        return -1;
    }
    int found = -1;
    while (fgets(line, sizeof line, f) != NULL) {
        char ip[48], mac[24], dev[32];
        unsigned flags;
        if (sscanf(line, "%47s %*s %x %23s %*s %31s", ip, &flags, mac, dev) != 4)
            continue;
        for (char *s = mac; *s != '\0'; s++)
            *s = (char)tolower((unsigned char)*s);
        /* Complete (0x2), for the gateway, on the interface. */
        if ((flags & 2) && strcmp(ip, d->gateway) == 0 && strcmp(dev, d->iface) == 0
            && gaudit_place_mac_plain(mac) && !mac_zero(mac)) {
            snprintf(out, GAUDIT_PLACE_MAC_MAX, "%.17s", mac);
            found = 0;
            break;
        }
    }
    fclose(f);
    return found;
}

/* The MAC an EUI-64 link-local address holds: fe80::/64 and ff:fe in the middle. */
static int mac_from_eui64(const unsigned char a[16], char *out)
{
    static const unsigned char ll[8] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0 };
    if (memcmp(a, ll, 8) != 0 || a[11] != 0xff || a[12] != 0xfe)
        return -1;
    snprintf(out, GAUDIT_PLACE_MAC_MAX, "%02x:%02x:%02x:%02x:%02x:%02x", a[8] ^ 2, a[9], a[10], a[13], a[14],
             a[15]);
    return mac_zero(out) ? -1 : 0;
}

int gaudit_place_read(const char *root, gaudit_place *out)
{
    if (root == NULL || out == NULL)
        return -1;
    memset(out, 0, sizeof *out);
    defroute d = { 0 };
    v4_default(root, &d);
    defroute d6 = { 0 };
    v6_default(root, &d6);
    int v4 = d.found != 0;
    if (!v4)
        d = d6;
    if (!d.found)
        return 0;
    out->found = 1;
    snprintf(out->iface, sizeof out->iface, "%s", d.iface);
    snprintf(out->gateway, sizeof out->gateway, "%s", d.gateway);
    out->medium = medium_of(root, d.iface);
    if (v4) {
        v4_range(root, &d, out->range, sizeof out->range);
        if (arp_mac(root, &d, out->mac) == 0)
            out->mac_source = GAUDIT_MAC_NEIGHBOR;
        else if (d6.found && strcmp(d6.iface, d.iface) == 0
                 && mac_from_eui64(d6.gw6, out->mac) == 0)
            /* The IPv6 router on the same link, which is the same
             * device in an ordinary home network: a second source. */
            out->mac_source = GAUDIT_MAC_FROM_ADDRESS;
    } else {
        v6_range(root, &d, out->range, sizeof out->range);
        if (mac_from_eui64(d.gw6, out->mac) == 0)
            out->mac_source = GAUDIT_MAC_FROM_ADDRESS;
    }
    if (root[0] == '\0' && out->medium == GAUDIT_MEDIUM_WIRELESS)
        (void)gaudit_ssid_read(out->iface, out->ssid);
    return 0;
}

int gaudit_place_complete(const gaudit_place *p)
{
    return p != NULL && p->found && p->gateway[0] != '\0' && p->mac[0] != '\0' && p->range[0] != '\0';
}

/* --- The list --------------------------------------------------------------- */

int gaudit_place_text_plain(const char *s, size_t max)
{
    if (s == NULL)
        return 0;
    size_t n = strlen(s);
    if (n > max)
        return 0;
    for (size_t i = 0; i < n;) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\')
            return 0;
        if (c < 0x80) {
            i++;
            continue;
        }
        /* A multi-byte character: a lead byte and its continuation bytes. Overlong
         * forms and surrogates are not checked closely: the text is shown as it
         * is, never interpreted. */
        size_t k = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc2 ? 1 : 0;
        if (c > 0xf4 || k == 0)
            return 0;
        for (size_t j = 1; j <= k; j++)
            if (i + j >= n || ((unsigned char)s[i + j] & 0xc0) != 0x80)
                return 0;
        i += k + 1;
    }
    return 1;
}

static int addr_plain(const char *s, size_t max)
{
    if (strlen(s) >= max)
        return 0;
    for (; *s != '\0'; s++)
        if (!(isxdigit((unsigned char)*s) || *s == '.' || *s == ':' || *s == '/'))
            return 0;
    return 1;
}

static int public_ok(const gaudit_known_place *k)
{
    return gaudit_place_id_plain(k->id) && (k->home == 0 || k->home == 1)
           && (k->open == 0 || k->open == 1) && k->medium >= GAUDIT_MEDIUM_OTHER
           && k->medium <= GAUDIT_MEDIUM_WIRELESS && k->added >= 0
           && gaudit_place_text_plain(k->ssid, GAUDIT_PLACE_SSID_MAX - 1);
}

static int known_ok(const gaudit_known_place *k)
{
    return public_ok(k)
           && addr_plain(k->gateway, GAUDIT_PLACE_ADDR_MAX) && addr_plain(k->range, GAUDIT_PLACE_RANGE_MAX)
           && (k->mac[0] == '\0' || gaudit_place_mac_plain(k->mac));
}

int gaudit_known_place_format(const gaudit_known_place *k, char *buf, size_t len)
{
    if (k == NULL || !known_ok(k))
        return -1;
    int n = snprintf(buf, len,
                     "(place (id \"%s\") (home %d) (open %d) (medium %d) (added %lld) (gateway \"%s\")"
                     " (mac \"%s\") (range \"%s\") (ssid \"%s\"))\n",
                     k->id, k->home, k->open, k->medium, k->added, k->gateway, k->mac, k->range,
                     k->ssid);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_public_place_format(const gaudit_known_place *k, char *buf, size_t len)
{
    if (k == NULL || !public_ok(k))
        return -1;
    int n = snprintf(buf, len, "(place (id \"%s\") (home %d) (open %d) (medium %d) (added %lld)"
                     " (ssid \"%s\"))\n",
                     k->id, k->home, k->open, k->medium, k->added, k->ssid);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* One line as the parser wants it: without its newline, no other newline. */
static int one_line(const char *line, char *copy, size_t cap)
{
    if (line == NULL)
        return -1;
    size_t n = strlen(line);
    if (n > 0 && line[n - 1] == '\n')
        n--;
    if (n == 0 || n >= cap || memchr(line, '\n', n) != NULL)
        return -1;
    memcpy(copy, line, n);
    copy[n] = '\0';
    return 0;
}

#define ADDED_MAX 100000000000LL   /* far beyond any clock; below LLONG_MAX / 10 */

int gaudit_public_place_parse(const char *line, gaudit_known_place *out)
{
    char copy[MAX_LINE];
    if (one_line(line, copy, sizeof copy) != 0)
        return -1;
    gaudit_known_place k;
    memset(&k, 0, sizeof k);
    long long home, open, medium, added;
    const gaudit_sexpr_field f[] = {
        { .key = "id",     .text = k.id,     .text_len = sizeof k.id },
        { .key = "home",   .value = &home,   .max = 1 },
        { .key = "open",   .value = &open,   .max = 1 },
        { .key = "medium", .value = &medium, .max = GAUDIT_MEDIUM_WIRELESS },
        { .key = "added",  .value = &added,  .max = ADDED_MAX },
        { .key = "ssid",   .text = k.ssid,   .text_len = sizeof k.ssid },
    };
    /* A line written before the SSID was there (2026-12-11) has none. */
    if (gaudit_sexpr_parse(copy, "place", f, 6) != 0) {
        k.ssid[0] = '\0';
        if (one_line(line, copy, sizeof copy) != 0 || gaudit_sexpr_parse(copy, "place", f, 5) != 0)
            return -1;
    }
    k.home = (int)home;
    k.open = (int)open;
    k.medium = (int)medium;
    k.added = added;
    if (!public_ok(&k))
        return -1;
    *out = k;
    return 0;
}

int gaudit_known_place_parse(const char *line, gaudit_known_place *out)
{
    char copy[MAX_LINE];
    if (one_line(line, copy, sizeof copy) != 0)
        return -1;
    gaudit_known_place k;
    memset(&k, 0, sizeof k);
    long long home, open, medium, added;
    const gaudit_sexpr_field f[] = {
        { .key = "id",      .text = k.id,      .text_len = sizeof k.id },
        { .key = "home",    .value = &home,    .max = 1 },
        { .key = "open",    .value = &open,    .max = 1 },
        { .key = "medium",  .value = &medium,  .max = GAUDIT_MEDIUM_WIRELESS },
        { .key = "added",   .value = &added,   .max = ADDED_MAX },
        { .key = "gateway", .text = k.gateway, .text_len = sizeof k.gateway },
        { .key = "mac",     .text = k.mac,     .text_len = sizeof k.mac },
        { .key = "range",   .text = k.range,   .text_len = sizeof k.range },
        { .key = "ssid",    .text = k.ssid,    .text_len = sizeof k.ssid },
    };
    if (gaudit_sexpr_parse(copy, "place", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    k.home = (int)home;
    k.open = (int)open;
    k.medium = (int)medium;
    k.added = added;
    if (!known_ok(&k))
        return -1;
    *out = k;
    return 0;
}

int gaudit_place_same_way(const gaudit_place *now, const gaudit_known_place *k)
{
    return now->medium == k->medium
           && (now->medium != GAUDIT_MEDIUM_WIRELESS
               || (now->ssid[0] != '\0' && strcmp(now->ssid, k->ssid) == 0));
}

gaudit_place_match gaudit_place_classify(const gaudit_place *now, const gaudit_known_place *list, int n)
{
    gaudit_place_match m = { .state = GAUDIT_PLACE_UNSURE, .index = -1, .diff = 0 };
    if (!gaudit_place_complete(now))
        return m;
    m.state = GAUDIT_PLACE_UNKNOWN;
    int look = -1, look_by_name = 0, incomparable = 0, other_way = 0, nameless = 0;
    unsigned look_diff = 0;
    for (int i = 0; list != NULL && i < n; i++) {
        const gaudit_known_place *k = &list[i];
        /* A place known by its IPv4 router, read now through IPv6 (or the
         * other way round): the same router has another address in the
         * other family, so the two cannot be compared. Seen on a real
         * machine at pre-down, with IPv4 already gone: without this, the
         * home router through IPv6 was a lookalike of itself. */
        if ((strchr(k->gateway, ':') == NULL) != (strchr(now->gateway, ':') == NULL)) {
            incomparable = 1;
            continue;
        }
        unsigned diff = 0;
        if (strcmp(k->mac, now->mac) != 0)
            diff |= GAUDIT_DIFF_MAC;
        if (strcmp(k->gateway, now->gateway) != 0)
            diff |= GAUDIT_DIFF_GATEWAY;
        if (strcmp(k->range, now->range) != 0)
            diff |= GAUDIT_DIFF_RANGE;
        int ssid_both = k->ssid[0] != '\0' && now->ssid[0] != '\0';
        if (ssid_both && strcmp(k->ssid, now->ssid) != 0)
            diff |= GAUDIT_DIFF_SSID;
        if ((diff & (GAUDIT_DIFF_MAC | GAUDIT_DIFF_GATEWAY | GAUDIT_DIFF_RANGE)) == 0) {
            if (gaudit_place_same_way(now, k)) {
                m.state = GAUDIT_PLACE_KNOWN;
                m.index = i;
                return m;
            }
            other_way = 1;
            if (now->medium == GAUDIT_MEDIUM_WIRELESS && now->ssid[0] == '\0'
                && k->medium == GAUDIT_MEDIUM_WIRELESS)
                nameless = 1;
            continue;
        }
        int same_name = ssid_both && !(diff & GAUDIT_DIFF_SSID);
        int same_router = !(diff & GAUDIT_DIFF_MAC);
        if ((same_name && !look_by_name) || (same_router && look < 0)) {
            look = i;
            look_diff = diff;
            look_by_name = same_name;
        }
    }
    if (nameless) {
        m.state = GAUDIT_PLACE_UNSURE;   /* it may be the one on the list, or not */
    } else if (other_way && !look_by_name) {
        m.diff = GAUDIT_DIFF_SSID;
    } else if (look >= 0) {
        m.state = GAUDIT_PLACE_LOOKALIKE;
        m.index = look;
        m.diff = look_diff;
    } else if (incomparable) {
        m.state = GAUDIT_PLACE_UNSURE;   /* not known, and cannot be told new */
    }
    return m;
}

/* --- nl80211 ------------------------------------------------------------------ */

/* The attributes in [p, end); stops at the first malformed one: -1. */
typedef int (*attr_fn)(const struct nlattr *a, const char *data, size_t len, void *ctx);

static int each_attr(const char *p, const char *end, attr_fn f, void *ctx)
{
    while (end - p >= (ptrdiff_t)NLA_HDRLEN) {
        const struct nlattr *a = (const struct nlattr *)p;
        if (a->nla_len < NLA_HDRLEN || a->nla_len > end - p)
            return -1;
        if (f(a, p + NLA_HDRLEN, a->nla_len - NLA_HDRLEN, ctx) != 0)
            return -1;
        size_t step = NLA_ALIGN(a->nla_len);
        if (step >= (size_t)(end - p))
            break;
        p += step;
    }
    return 0;
}

typedef struct {
    char name[GAUDIT_SSID_IFACE_MAX + 1];
    int has_name;
    int has_ssid;
    unsigned char ssid[32];
    size_t ssid_len;
} nl_iface;

static int iface_attr(const struct nlattr *a, const char *d, size_t len, void *ctx)
{
    nl_iface *i = ctx;
    switch (a->nla_type & NLA_TYPE_MASK) {
    case NL80211_ATTR_IFNAME:
        /* A string with its end, as the kernel sends it. */
        if (len < 2 || len > sizeof i->name || d[len - 1] != '\0' || memchr(d, '\0', len - 1) != NULL)
            return 0;  /* a name too long to be one we asked about */
        memcpy(i->name, d, len);
        i->has_name = 1;
        break;
    case NL80211_ATTR_SSID:
        if (len > sizeof i->ssid)
            return -1;
        memcpy(i->ssid, d, len);
        i->ssid_len = len;
        i->has_ssid = 1;
        break;
    }
    return 0;
}

int gaudit_ssid_feed(gaudit_ssid_scan *scan, const void *buf, size_t len, unsigned seq)
{
    if (scan == NULL || buf == NULL)
        return -1;
    const struct nlmsghdr *nh = buf;
    size_t left = len;
    for (; NLMSG_OK(nh, left); nh = NLMSG_NEXT(nh, left)) {
        if (nh->nlmsg_seq != seq)
            return -1;
        if (nh->nlmsg_type == NLMSG_DONE)
            return 1;
        if (nh->nlmsg_type == NLMSG_ERROR)
            return -1;
        if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
            return -1;
        const char *attrs = (const char *)NLMSG_DATA(nh) + GENL_HDRLEN;
        const char *end = (const char *)nh + nh->nlmsg_len;
        nl_iface i;
        memset(&i, 0, sizeof i);
        if (each_attr(attrs, end, iface_attr, &i) != 0)
            return -1;
        if (i.has_name && strcmp(i.name, scan->iface) == 0) {
            scan->found = 1;
            if (i.has_ssid) {
                scan->has_ssid = 1;
                memcpy(scan->ssid, i.ssid, i.ssid_len);
                scan->ssid_len = i.ssid_len;
            }
        }
    }
    return left == 0 ? 0 : -1;
}

/* --- The access point the interface is connected to --- */

typedef struct {
    int connected;
    const unsigned char *ies;  /* what the access point sends out about itself */
    size_t ies_len;
} nl_bss;

static int bss_attr(const struct nlattr *a, const char *d, size_t len, void *ctx)
{
    nl_bss *b = ctx;
    switch (a->nla_type & NLA_TYPE_MASK) {
    case NL80211_BSS_STATUS: {
        uint32_t status;
        if (len != sizeof status)
            return -1;
        memcpy(&status, d, sizeof status);
        b->connected = status == NL80211_BSS_STATUS_ASSOCIATED;
        break;
    }
    case NL80211_BSS_INFORMATION_ELEMENTS:
        b->ies = (const unsigned char *)d;
        b->ies_len = len;
        break;
    }
    return 0;
}

static int scan_attr(const struct nlattr *a, const char *d, size_t len, void *ctx)
{
    return (a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS ? each_attr(d, d + len, bss_attr, ctx) : 0;
}

int gaudit_ssid_bss_feed(gaudit_ssid_scan *scan, const void *buf, size_t len, unsigned seq)
{
    if (scan == NULL || buf == NULL)
        return -1;
    const struct nlmsghdr *nh = buf;
    size_t left = len;
    for (; NLMSG_OK(nh, left); nh = NLMSG_NEXT(nh, left)) {
        if (nh->nlmsg_seq != seq || nh->nlmsg_type == NLMSG_ERROR)
            return -1;
        if (nh->nlmsg_type == NLMSG_DONE)
            return 1;
        if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
            return -1;
        nl_bss b;
        memset(&b, 0, sizeof b);
        if (each_attr((const char *)NLMSG_DATA(nh) + GENL_HDRLEN, (const char *)nh + nh->nlmsg_len, scan_attr, &b)
            != 0)
            return -1;
        if (!b.connected || scan->has_ssid)
            continue;
        /* Elements of a number, a length and that many bytes; 0 is the name. */
        for (size_t i = 0; i + 2 <= b.ies_len && i + 2 + b.ies[i + 1] <= b.ies_len; i += 2 + (size_t)b.ies[i + 1]) {
            size_t n = b.ies[i + 1];
            if (b.ies[i] != 0)
                continue;
            int shown = 0;
            for (size_t k = 0; k < n; k++)
                shown |= b.ies[i + 2 + k];
            if (n <= sizeof scan->ssid && shown) {
                memcpy(scan->ssid, b.ies + i + 2, n);
                scan->ssid_len = n;
                scan->has_ssid = 1;
            }
            break;
        }
    }
    return left == 0 ? 0 : -1;
}

static int family_attr(const struct nlattr *a, const char *d, size_t len, void *ctx)
{
    if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && len == 2)
        memcpy(ctx, d, 2);
    return 0;
}

static int genl_send(int sock, unsigned seq, uint16_t type, uint16_t flags, uint8_t cmd, const char *name,
                     uint32_t ifindex)
{
    char msg[128];
    memset(msg, 0, sizeof msg);
    struct nlmsghdr *nh = (struct nlmsghdr *)msg;
    struct genlmsghdr *g = (struct genlmsghdr *)NLMSG_DATA(nh);
    g->cmd = cmd;
    g->version = 1;
    size_t len = NLMSG_LENGTH(GENL_HDRLEN);
    if (name != NULL) {
        size_t n = strlen(name) + 1;
        struct nlattr *a = (struct nlattr *)(msg + NLMSG_ALIGN(len));
        a->nla_type = CTRL_ATTR_FAMILY_NAME;
        a->nla_len = (uint16_t)(NLA_HDRLEN + n);
        memcpy((char *)a + NLA_HDRLEN, name, n);
        len = NLMSG_ALIGN(len) + NLA_ALIGN(a->nla_len);
    }
    if (ifindex != 0) {
        struct nlattr *a = (struct nlattr *)(msg + NLMSG_ALIGN(len));
        a->nla_type = NL80211_ATTR_IFINDEX;
        a->nla_len = (uint16_t)(NLA_HDRLEN + sizeof ifindex);
        memcpy((char *)a + NLA_HDRLEN, &ifindex, sizeof ifindex);
        len = NLMSG_ALIGN(len) + NLA_ALIGN(a->nla_len);
    }
    nh->nlmsg_len = (uint32_t)len;
    nh->nlmsg_type = type;
    nh->nlmsg_flags = (uint16_t)(NLM_F_REQUEST | flags);
    nh->nlmsg_seq = seq;
    return send(sock, msg, len, 0) == (ssize_t)len ? 0 : -1;
}

int gaudit_ssid_read(const char *iface, char ssid[GAUDIT_PLACE_SSID_MAX])
{
    if (ssid == NULL)
        return -1;
    ssid[0] = '\0';
    if (iface == NULL || strlen(iface) >= GAUDIT_SSID_IFACE_MAX || !gaudit_fw_iface_plain(iface))
        return -1;
    int sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (sock < 0)
        return -1;
    struct timeval tv = { .tv_sec = 5 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    static char buf[32768] __attribute__((aligned(4)));
    int rc = -1;

    /* The family's number. */
    uint16_t id = 0;
    if (genl_send(sock, 1, GENL_ID_CTRL, 0, CTRL_CMD_GETFAMILY, "nl80211", 0) != 0)
        goto out;
    ssize_t n = recv(sock, buf, sizeof buf, 0);
    if (n <= 0)
        goto out;
    const struct nlmsghdr *nh = (const struct nlmsghdr *)buf;
    size_t left = (size_t)n;
    if (!NLMSG_OK(nh, left) || nh->nlmsg_seq != 1 || nh->nlmsg_type == NLMSG_ERROR
        || nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
        goto out;
    if (each_attr((const char *)NLMSG_DATA(nh) + GENL_HDRLEN, (const char *)nh + nh->nlmsg_len, family_attr, &id)
            != 0
        || id == 0)
        goto out;

    /* The interfaces, in a dump that may come in several parts. */
    gaudit_ssid_scan scan;
    memset(&scan, 0, sizeof scan);
    snprintf(scan.iface, sizeof scan.iface, "%s", iface);
    if (genl_send(sock, 2, id, NLM_F_DUMP, NL80211_CMD_GET_INTERFACE, NULL, 0) != 0)
        goto out;
    for (;;) {
        n = recv(sock, buf, sizeof buf, 0);
        if (n <= 0)
            goto out;
        int r = gaudit_ssid_feed(&scan, buf, (size_t)n, 2);
        if (r < 0)
            goto out;
        if (r == 1)
            break;
    }
    rc = 0;
    /* Connected, perhaps, but the interface says no name: the access
     * point's own then. No answer leaves it without one. */
    unsigned index = scan.has_ssid && scan.ssid_len > 0 ? 0 : if_nametoindex(iface);
    if (index != 0 && genl_send(sock, 3, id, NLM_F_DUMP, NL80211_CMD_GET_SCAN, NULL, index) == 0) {
        scan.has_ssid = 0;
        int r = 0;
        while (r == 0 && (n = recv(sock, buf, sizeof buf, 0)) > 0)
            r = gaudit_ssid_bss_feed(&scan, buf, (size_t)n, 3);
        if (r != 1)
            scan.has_ssid = 0;
    }
    if (scan.has_ssid && scan.ssid_len > 0) {
        char text[GAUDIT_PLACE_SSID_MAX];
        memcpy(text, scan.ssid, scan.ssid_len);
        text[scan.ssid_len] = '\0';
        if (strlen(text) == scan.ssid_len && gaudit_place_text_plain(text, GAUDIT_PLACE_SSID_MAX - 1))
            memcpy(ssid, text, scan.ssid_len + 1);
    }
out:
    close(sock);
    return rc;
}
