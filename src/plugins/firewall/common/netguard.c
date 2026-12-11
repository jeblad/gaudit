/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "netguard.h"

#include "collector.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *const event_names[GAUDIT_NG_EV_COUNT] = {
    [GAUDIT_NG_EV_BOOT] = "boot",
    [GAUDIT_NG_EV_SLEEP] = "sleep",
    [GAUDIT_NG_EV_UP] = "up",
    [GAUDIT_NG_EV_PRE_UP] = "pre-up",
    [GAUDIT_NG_EV_DOWN] = "down",
    [GAUDIT_NG_EV_PRE_DOWN] = "pre-down",
    [GAUDIT_NG_EV_DHCP4] = "dhcp4-change",
    [GAUDIT_NG_EV_DHCP6] = "dhcp6-change",
    [GAUDIT_NG_EV_CONNECTIVITY] = "connectivity-change",
    [GAUDIT_NG_EV_WAKE] = "wake",
    [GAUDIT_NG_EV_CHECK] = "check",
};

int gaudit_ng_event_parse(const char *name)
{
    if (!name)
        return -1;
    for (int i = 0; i < GAUDIT_NG_EV_COUNT; i++)
        if (strcmp(name, event_names[i]) == 0)
            return i;
    return -1;
}

const char *gaudit_ng_event_name(int event)
{
    if (event < 0 || event >= GAUDIT_NG_EV_COUNT)
        return "";
    return event_names[event];
}

gaudit_ng_decision gaudit_ng_decide(int event, const gaudit_place *now,
                                    const gaudit_known_place *list, int n,
                                    int was_open, int router_fresh)
{
    gaudit_ng_decision d = { .open = 0, .match = { GAUDIT_PLACE_UNSURE, -1, 0 } };
    if (now)
        d.match = gaudit_place_classify(now, list, n);

    if (event < 0 || event >= GAUDIT_NG_EV_COUNT || !now)
        return d;
    if (event == GAUDIT_NG_EV_BOOT || event == GAUDIT_NG_EV_SLEEP)
        return d;

    int known_open = d.match.state == GAUDIT_PLACE_KNOWN && d.match.index >= 0
                     && d.match.index < n && list[d.match.index].open;
    d.known_open = known_open;
    if (!known_open)
        return d;
    /* A wake opens only when the router has just answered: what the
     * kernel remembers from before the sleep is not enough. */
    if (event == GAUDIT_NG_EV_WAKE || event == GAUDIT_NG_EV_CHECK) {
        d.open = router_fresh == 1;
        return d;
    }
    /* Opened only at up; any other event only keeps it open. */
    d.open = event == GAUDIT_NG_EV_UP || was_open;
    return d;
}

int gaudit_ng_physical_extra(const char *root, char names[][GAUDIT_PLACE_IFACE_MAX], int max)
{
    if (!root || !names || max <= 0)
        return 0;
    char dir[512];
    if (snprintf(dir, sizeof dir, "%s/sys/class/net", root) >= (int)sizeof dir)
        return 0;
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < max) {
        if (!gaudit_ng_iface_plain(e->d_name) || gaudit_ng_iface_covered(e->d_name))
            continue;
        char dev[600];
        if (snprintf(dev, sizeof dev, "%s/%s/device", dir, e->d_name) >= (int)sizeof dev)
            continue;
        struct stat st;
        if (stat(dev, &st) != 0)
            continue;   /* virtual: lo, bridges, veth, tun */
        int seen = 0;
        for (int i = 0; i < n; i++)
            if (strcmp(names[i], e->d_name) == 0)
                seen = 1;
        if (seen)
            continue;
        memcpy(names[n], e->d_name, strlen(e->d_name) + 1);
        n++;
    }
    closedir(d);
    return n;
}

/* --- ARP ------------------------------------------------------------------ */

#define ARP_LEN 28   /* Ethernet and IPv4: 8 bytes of header, 6+4+6+4 */

int gaudit_ng_arp_reply(const unsigned char *pkt, size_t len, const unsigned char gateway[4],
                        const unsigned char me[4], unsigned char mac_out[6])
{
    if (!pkt || len < ARP_LEN || !gateway || !me || !mac_out)
        return 0;
    if (pkt[0] != 0 || pkt[1] != ARPHRD_ETHER       /* hardware: Ethernet */
        || pkt[2] != 0x08 || pkt[3] != 0x00         /* protocol: IPv4 */
        || pkt[4] != 6 || pkt[5] != 4               /* lengths */
        || pkt[6] != 0 || pkt[7] != ARPOP_REPLY)
        return 0;
    const unsigned char *sha = pkt + 8, *spa = pkt + 14, *tpa = pkt + 24;
    if (memcmp(spa, gateway, 4) != 0 || memcmp(tpa, me, 4) != 0)
        return 0;
    memcpy(mac_out, sha, 6);
    return 1;
}

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int gaudit_ng_router_answers(const char *iface, const char *gateway, const char *mac,
                             int timeout_ms)
{
    if (!mac || !gaudit_place_mac_plain(mac))
        return -1;
    char got[GAUDIT_PLACE_MAC_MAX];
    int r = gaudit_ng_router_mac(iface, gateway, got, timeout_ms);
    if (r != 1)
        return r;
    return strcmp(got, mac) == 0 ? 1 : 0;
}

int gaudit_ng_router_mac(const char *iface, const char *gateway,
                         char mac_out[GAUDIT_PLACE_MAC_MAX], int timeout_ms)
{
    struct in_addr gw;
    if (mac_out)
        mac_out[0] = '\0';
    if (!gaudit_ng_iface_plain(iface) || !gateway || !mac_out || timeout_ms <= 0
        || inet_pton(AF_INET, gateway, &gw) != 1)
        return -1;
    unsigned idx = if_nametoindex(iface);
    if (idx == 0)
        return -1;

    /* The interface's own IPv4 address and MAC, the sender of the request. */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    memcpy(ifr.ifr_name, iface, strlen(iface) + 1);
    int q = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (q < 0)
        return -1;
    unsigned char me[4], my_mac[6];
    int got = ioctl(q, SIOCGIFADDR, &ifr) == 0;
    if (got)
        memcpy(me, &((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr, 4);
    if (got && ioctl(q, SIOCGIFHWADDR, &ifr) == 0 && ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER)
        memcpy(my_mac, ifr.ifr_hwaddr.sa_data, 6);
    else
        got = 0;
    close(q);
    if (!got)
        return -1;

    int s = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (s < 0)
        return -1;
    struct sockaddr_ll ll;
    memset(&ll, 0, sizeof ll);
    ll.sll_family = AF_PACKET;
    ll.sll_protocol = htons(ETH_P_ARP);
    ll.sll_ifindex = (int)idx;
    if (bind(s, (struct sockaddr *)&ll, sizeof ll) != 0) {
        close(s);
        return -1;
    }

    unsigned char req[ARP_LEN] = { 0, ARPHRD_ETHER, 0x08, 0x00, 6, 4, 0, ARPOP_REQUEST };
    memcpy(req + 8, my_mac, 6);
    memcpy(req + 14, me, 4);
    memcpy(req + 24, &gw, 4);       /* target MAC (18..23) left zero */
    struct sockaddr_ll to = ll;
    to.sll_halen = 6;
    memset(to.sll_addr, 0xff, 6);

    int answer = 0;
    unsigned char from[6];
    long long end = now_ms() + timeout_ms, next_send = 0;
    while (answer == 0) {
        long long t = now_ms();
        if (t >= end)
            break;
        if (t >= next_send) {
            if (sendto(s, req, sizeof req, 0, (struct sockaddr *)&to, sizeof to) < 0
                && errno != ENETDOWN && errno != ENXIO)
                break;
            next_send = t + 500;
        }
        long long wait = (next_send < end ? next_send : end) - t;
        struct pollfd p = { .fd = s, .events = POLLIN };
        int r = poll(&p, 1, (int)(wait > 0 ? wait : 1));
        if (r < 0 && errno != EINTR)
            break;
        if (r <= 0)
            continue;
        unsigned char buf[128];
        ssize_t n = recv(s, buf, sizeof buf, 0);
        if (n > 0 && gaudit_ng_arp_reply(buf, (size_t)n, (unsigned char *)&gw, me, from))
            answer = 1;
    }
    close(s);
    if (answer != 1)
        return 0;
    snprintf(mac_out, GAUDIT_PLACE_MAC_MAX, "%02x:%02x:%02x:%02x:%02x:%02x",
             from[0], from[1], from[2], from[3], from[4], from[5]);
    return 1;
}

int gaudit_ng_list_parse(const char *text, size_t len, gaudit_known_place *list, int max)
{
    if (!text || !list || max <= 0)
        return -1;
    if (memchr(text, '\0', len))
        return -1;
    int n = 0;
    size_t at = 0;
    while (at < len) {
        const char *nl = memchr(text + at, '\n', len - at);
        size_t end = nl ? (size_t)(nl - text) : len;
        size_t line_len = end - at;
        if (line_len > 0) {
            char line[512];
            if (line_len >= sizeof line || n >= max)
                return -1;
            memcpy(line, text + at, line_len);
            line[line_len] = '\0';
            if (gaudit_known_place_parse(line, &list[n]) != 0)
                return -1;
            n++;
        }
        at = end + 1;
    }
    return n;
}

static int follows_up(int event)
{
    return event == GAUDIT_NG_EV_DHCP4 || event == GAUDIT_NG_EV_DHCP6
           || event == GAUDIT_NG_EV_CONNECTIVITY;
}

int gaudit_ng_effective_event(int event, int pending)
{
    return pending && follows_up(event) ? GAUDIT_NG_EV_WAKE : event;
}

int gaudit_ng_pending_after(int event, int pending, const gaudit_ng_decision *d)
{
    if (!d || d->open)
        return 0;
    int as_up = event == GAUDIT_NG_EV_UP || event == GAUDIT_NG_EV_WAKE
                || event == GAUDIT_NG_EV_CHECK || (pending && follows_up(event));
    return as_up && (d->match.state == GAUDIT_PLACE_UNSURE
                     || (d->match.state == GAUDIT_PLACE_KNOWN && d->known_open));
}

int gaudit_ng_state_format(const gaudit_ng_decision *d, int ok, int pending, int event,
                           const char *id, long long time, char *buf, size_t len)
{
    static const char *const states[] = { "unsure", "unknown", "known", "lookalike" };
    if (!d || !buf || len == 0)
        return -1;
    int s = d->match.state;
    if (s < 0 || s > 3 || event < 0 || event >= GAUDIT_NG_EV_COUNT || id == NULL
        || (id[0] != '\0' && !gaudit_place_id_plain(id)))
        return -1;
    int w = snprintf(buf, len,
                     "(netguard (ok %d) (open %d) (pending %d) (event \"%s\") (place \"%s\") (index %d) "
                     "(id \"%s\") (diff %u) (time %lld))\n",
                     ok ? 1 : 0, d->open ? 1 : 0, pending ? 1 : 0, event_names[event], states[s],
                     d->match.index, id,
                     d->match.diff, time);
    if (w < 0 || (size_t)w >= len)
        return -1;
    return w;
}

int gaudit_ng_state_parse(const char *line, gaudit_ng_state *out)
{
    static const char *const states[] = { "unsure", "unknown", "known", "lookalike" };
    if (line == NULL || out == NULL)
        return -1;
    char copy[384];
    size_t n = strlen(line);
    if (n > 0 && line[n - 1] == '\n')
        n--;
    if (n == 0 || n >= sizeof copy || memchr(line, '\n', n) != NULL)
        return -1;
    memcpy(copy, line, n);
    copy[n] = '\0';
    gaudit_ng_state st;
    memset(&st, 0, sizeof st);
    char event[24], place[16];
    long long ok, open, pending, index, diff, time;
    const gaudit_sexpr_field f[] = {
        { .key = "ok",      .value = &ok,      .max = 1 },
        { .key = "open",    .value = &open,    .max = 1 },
        { .key = "pending", .value = &pending, .max = 1 },
        { .key = "event",   .text = event,     .text_len = sizeof event },
        { .key = "place",   .text = place,     .text_len = sizeof place },
        { .key = "index",   .value = &index,   .max = GAUDIT_PLACE_LIST_MAX, .min = -1 },
        { .key = "id",      .text = st.id,     .text_len = sizeof st.id },
        { .key = "diff",    .value = &diff,    .max = 15 },
        { .key = "time",    .value = &time,    .max = 100000000000LL },
    };
    if (gaudit_sexpr_parse(copy, "netguard", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    st.event = gaudit_ng_event_parse(event);
    st.place = -1;
    for (int i = 0; i < 4; i++)
        if (strcmp(place, states[i]) == 0)
            st.place = i;
    if (st.event < 0 || st.place < 0 || (st.id[0] != '\0' && !gaudit_place_id_plain(st.id)))
        return -1;
    st.ok = (int)ok;
    st.open = (int)open;
    st.pending = (int)pending;
    st.index = (int)index;
    st.diff = (unsigned)diff;
    st.time = time;
    *out = st;
    return 0;
}
