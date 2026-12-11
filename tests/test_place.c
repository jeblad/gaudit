/* SPDX-License-Identifier: GPL-3.0-only */
/* Places: the fingerprint read from a /proc and /sys tree the test builds
 * (never the real system), the list's line format, and the classification
 * of the place now against the list. The values are those seen on a real
 * machine on wifi and on cable, 2026-12-07. */
#define _GNU_SOURCE
#include "place.h"

#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <stdint.h>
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

static char root[64];

static void put(const char *rel, const char *text)
{
    char p[512];
    snprintf(p, sizeof p, "%.63s%.400s", root, rel);
    for (char *s = strchr(p + strlen(root) + 1, '/'); s != NULL; s = strchr(s + 1, '/')) {
        *s = '\0';
        mkdir(p, 0755);
        *s = '/';
    }
    FILE *f = fopen(p, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static void clean(void)
{
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %.40s/proc %.40s/sys", root, root);
    if (system(cmd) != 0)
        failures++;
}

#define ROUTE_HEAD "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
#define V6_DEFAULT(dev) \
    "00000000000000000000000000000000 00 00000000000000000000000000000000 00 " \
    "fe8000000000000002005efffe005327 00000064 00000001 00000000 00000003 " dev "\n"

/* Wifi: the default route and the connected one, metric 600. */
static void wifi(void)
{
    put("/proc/net/route", ROUTE_HEAD
        "wlp9s0\t00000000\t8A00000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlp9s0\t0000000A\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
        "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n");
    put("/proc/net/arp", "IP address       HW type     Flags       HW address            Mask     Device\n"
        "10.0.0.138       0x1         0x2         00:00:5e:00:53:27     *        wlp9s0\n"
        "10.0.0.8         0x1         0x2         38:86:f7:a2:11:b6     *        wlp9s0\n");
    put("/proc/net/ipv6_route", V6_DEFAULT("wlp9s0"));
    put("/sys/class/net/wlp9s0/wireless/link", "0\n");
    put("/sys/class/net/wlp9s0/type", "1\n");
}

static void test_wifi_and_cable(void)
{
    gaudit_place p;
    wifi();
    CHECK(gaudit_place_read(root, &p) == 0);
    CHECK(p.found && strcmp(p.iface, "wlp9s0") == 0 && p.medium == GAUDIT_MEDIUM_WIRELESS);
    CHECK(strcmp(p.gateway, "10.0.0.138") == 0);
    CHECK(strcmp(p.mac, "00:00:5e:00:53:27") == 0 && p.mac_source == GAUDIT_MAC_NEIGHBOR);
    CHECK(strcmp(p.range, "10.0.0.0/24") == 0);
    CHECK(p.ssid[0] == '\0');
    CHECK(gaudit_place_complete(&p));

    /* On cable: another interface, the same router, range and MAC. */
    clean();
    put("/proc/net/route", ROUTE_HEAD
        "eno1\t00000000\t8A00000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eno1\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n");
    put("/proc/net/arp", "IP address       HW type     Flags       HW address            Mask     Device\n"
        "10.0.0.138       0x1         0x2         00:00:5E:00:53:27     *        eno1\n");
    put("/sys/class/net/eno1/type", "1\n");
    gaudit_place c;
    CHECK(gaudit_place_read(root, &c) == 0);
    CHECK(c.medium == GAUDIT_MEDIUM_WIRED);
    CHECK(strcmp(c.mac, p.mac) == 0 && strcmp(c.gateway, p.gateway) == 0 && strcmp(c.range, p.range) == 0);
    CHECK(strcmp(c.iface, "eno1") == 0);
}

static void test_lowest_metric_and_stale(void)
{
    clean();
    /* Both up: the lower metric is the one used. The ARP entry for the
     * other interface and an incomplete one (flags 0) are not taken. */
    put("/proc/net/route", ROUTE_HEAD
        "wlp9s0\t00000000\t8A00000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlp9s0\t0000000A\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
        "eno1\t00000000\t8A00000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eno1\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n");
    put("/proc/net/arp", "IP address       HW type     Flags       HW address            Mask     Device\n"
        "10.0.0.138       0x1         0x2         00:00:5e:00:53:27     *        wlp9s0\n"
        "10.0.0.138       0x1         0x0         00:00:00:00:00:00     *        eno1\n");
    gaudit_place p;
    CHECK(gaudit_place_read(root, &p) == 0);
    CHECK(strcmp(p.iface, "eno1") == 0);
    CHECK(p.mac[0] == '\0' && p.mac_source == GAUDIT_MAC_NONE && !gaudit_place_complete(&p));

    /* With the IPv6 router on the same link, its address holds the MAC. */
    put("/proc/net/ipv6_route", V6_DEFAULT("eno1"));
    CHECK(gaudit_place_read(root, &p) == 0);
    CHECK(strcmp(p.mac, "00:00:5e:00:53:27") == 0 && p.mac_source == GAUDIT_MAC_FROM_ADDRESS);
    CHECK(gaudit_place_complete(&p));

    /* On another link it is not taken for this router's. */
    put("/proc/net/ipv6_route", V6_DEFAULT("wlp9s0"));
    CHECK(gaudit_place_read(root, &p) == 0);
    CHECK(p.mac[0] == '\0');
}

/* Cable without any IPv4 route, as seen after switching from wifi. */
static void test_ipv6_only(void)
{
    clean();
    put("/proc/net/route", ROUTE_HEAD
        "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n");
    put("/proc/net/ipv6_route",
        V6_DEFAULT("eno1")
        "fd000001000200000000000000000000 40 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00000100 00000001 00000000 00000001 eno1\n"
        "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00000100 00000001 00000000 00000001 eno1\n");
    put("/sys/class/net/eno1/type", "1\n");
    gaudit_place p;
    CHECK(gaudit_place_read(root, &p) == 0);
    CHECK(p.found && strcmp(p.gateway, "fe80::200:5eff:fe00:5327") == 0);
    CHECK(strcmp(p.mac, "00:00:5e:00:53:27") == 0 && p.mac_source == GAUDIT_MAC_FROM_ADDRESS);
    CHECK(strcmp(p.range, "fd00:1:2::/64") == 0);
    CHECK(gaudit_place_complete(&p));

    /* A router whose address does not hold a MAC (privacy address). */
    put("/proc/net/ipv6_route",
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
        "fe800000000000000102030405060708 00000064 00000001 00000000 00000003 eno1\n");
    CHECK(gaudit_place_read(root, &p) == 0);
    CHECK(p.found && p.mac[0] == '\0' && !gaudit_place_complete(&p));

    /* No route at all, or no files. */
    clean();
    CHECK(gaudit_place_read(root, &p) == 0 && !p.found);
    CHECK(gaudit_place_read(NULL, &p) == -1);
}

static void test_media(void)
{
    clean();
    put("/proc/net/route", ROUTE_HEAD
        "br0\t00000000\t8A00000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n");
    put("/sys/class/net/br0/bridge/stp_state", "0\n");
    put("/sys/class/net/br0/type", "1\n");
    gaudit_place p;
    CHECK(gaudit_place_read(root, &p) == 0 && p.medium == GAUDIT_MEDIUM_OTHER);
    /* A name that cannot be a device's is not a route we take. */
    clean();
    put("/proc/net/route", ROUTE_HEAD
        "bad/name\t00000000\t8A00000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n");
    CHECK(gaudit_place_read(root, &p) == 0 && !p.found);
}

static gaudit_known_place home_place(void)
{
    gaudit_known_place k = { .home = 1, .open = 1, .medium = GAUDIT_MEDIUM_WIRELESS,
                             .added = 1796641782LL };
    snprintf(k.id, sizeof k.id, "a3f9c2d1");
    snprintf(k.gateway, sizeof k.gateway, "10.0.0.138");
    snprintf(k.mac, sizeof k.mac, "00:00:5e:00:53:27");
    snprintf(k.range, sizeof k.range, "10.0.0.0/24");
    snprintf(k.ssid, sizeof k.ssid, "home net");
    return k;
}

static void test_list_format(void)
{
    gaudit_known_place k = home_place(), back;
    char buf[512];
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(place (id \"a3f9c2d1\") (home 1) (open 1) (medium 2) (added 1796641782) "
                      "(gateway \"10.0.0.138\") (mac \"00:00:5e:00:53:27\") (range \"10.0.0.0/24\") "
                      "(ssid \"home net\"))\n") == 0);
    CHECK(gaudit_known_place_parse(buf, &back) == 0);
    CHECK(strcmp(back.id, "a3f9c2d1") == 0 && back.home == 1 && back.open == 1
          && back.medium == GAUDIT_MEDIUM_WIRELESS && back.added == 1796641782LL);
    CHECK(strcmp(back.mac, k.mac) == 0 && strcmp(back.ssid, "home net") == 0
          && strcmp(back.range, "10.0.0.0/24") == 0);

    /* Norwegian letters in an SSID are fine, a quote or a control byte is not. */
    snprintf(k.ssid, sizeof k.ssid, "Kontoret på Åsen");
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == 0);
    CHECK(gaudit_known_place_parse(buf, &back) == 0 && strcmp(back.ssid, k.ssid) == 0);
    snprintf(k.ssid, sizeof k.ssid, "a\"b");
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    snprintf(k.ssid, sizeof k.ssid, "a\nb");
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    snprintf(k.ssid, sizeof k.ssid, "bad \xc3");              /* cut in the middle of a letter */
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    /* The id is 8 lower-case hex digits, nothing else. */
    k = home_place();
    snprintf(k.id, sizeof k.id, "A3F9C2D1");
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    snprintf(k.id, sizeof k.id, "a3f9c2");
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    k.id[0] = '\0';
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    k = home_place();
    k.medium = 3;
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    k = home_place();
    k.added = -1;
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    k = home_place();
    snprintf(k.mac, sizeof k.mac, "00:00:5E:00:53:27");        /* upper case */
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    k = home_place();
    snprintf(k.gateway, sizeof k.gateway, "10.0.0.138; rm");
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == -1);
    k = home_place();
    CHECK(gaudit_known_place_format(&k, buf, 20) == -1);

    CHECK(gaudit_known_place_parse("(place (id \"a3f9c2d1\"))", &back) == -1);
    CHECK(gaudit_known_place_parse("", &back) == -1);
    CHECK(gaudit_known_place_parse(NULL, &back) == -1);
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == 0);
    char twice[1024];
    snprintf(twice, sizeof twice, "%s%s", buf, buf);
    CHECK(gaudit_known_place_parse(twice, &back) == -1);       /* two lines are not one */

    /* The public line: the network's name, but nothing of its router. */
    k = home_place();
    CHECK(gaudit_public_place_format(&k, buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(place (id \"a3f9c2d1\") (home 1) (open 1) (medium 2) (added 1796641782)"
                      " (ssid \"home net\"))\n") == 0);
    CHECK(strstr(buf, "10.0.0") == NULL && strstr(buf, "00:00:5e") == NULL);
    memset(&back, 0x55, sizeof back);
    CHECK(gaudit_public_place_parse(buf, &back) == 0);
    CHECK(strcmp(back.id, "a3f9c2d1") == 0 && back.home == 1 && back.open == 1 && back.medium == 2
          && back.added == 1796641782LL && back.gateway[0] == '\0' && strcmp(back.ssid, "home net") == 0);
    /* One written before the name was there is still read. */
    CHECK(gaudit_public_place_parse("(place (id \"a3f9c2d1\") (home 1) (open 1) (medium 2) (added 5))", &back) == 0
          && back.added == 5 && back.ssid[0] == '\0');
    /* A full line is not a public one, and the other way round. */
    CHECK(gaudit_known_place_format(&k, buf, sizeof buf) == 0);
    CHECK(gaudit_public_place_parse(buf, &back) == -1);
    CHECK(gaudit_public_place_format(&k, buf, sizeof buf) == 0);
    CHECK(gaudit_known_place_parse(buf, &back) == -1);
    CHECK(gaudit_public_place_parse("(place (id \"x\") (home 1) (open 1) (medium 2) (added 1))", &back) == -1);

    CHECK(gaudit_place_id_plain("0123abcd") && !gaudit_place_id_plain("0123abc")
          && !gaudit_place_id_plain("0123abcg") && !gaudit_place_id_plain(NULL));
}

static gaudit_place here(void)
{
    gaudit_place p = { .found = 1, .medium = GAUDIT_MEDIUM_WIRELESS, .mac_source = GAUDIT_MAC_NEIGHBOR };
    snprintf(p.iface, sizeof p.iface, "wlp9s0");
    snprintf(p.gateway, sizeof p.gateway, "10.0.0.138");
    snprintf(p.mac, sizeof p.mac, "00:00:5e:00:53:27");
    snprintf(p.range, sizeof p.range, "10.0.0.0/24");
    snprintf(p.ssid, sizeof p.ssid, "home net");
    return p;
}

static void test_classify(void)
{
    gaudit_known_place list[2] = { home_place(), home_place() };
    snprintf(list[1].id, sizeof list[1].id, "0b0b0b0b");
    snprintf(list[1].gateway, sizeof list[1].gateway, "192.168.5.1");
    snprintf(list[1].mac, sizeof list[1].mac, "aa:bb:cc:00:11:22");
    snprintf(list[1].range, sizeof list[1].range, "192.168.5.0/24");
    snprintf(list[1].ssid, sizeof list[1].ssid, "work");
    list[1].home = 0;
    list[1].open = 0;
    gaudit_place p = here();
    gaudit_place_match m;

    /* Its router and its name: known. */
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_KNOWN && m.index == 0 && m.diff == 0);

    /* The name cannot be read right now: it may be that one, or not. */
    p.ssid[0] = '\0';
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_UNSURE && m.index == -1);

    /* Another network from the same router (home net and iot net): not on
     * the list, and said that the router is. */
    snprintf(p.ssid, sizeof p.ssid, "iot net");
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_UNKNOWN && m.index == -1 && m.diff == GAUDIT_DIFF_SSID);
    /* The same router under the name of another place: the name counts. */
    snprintf(p.ssid, sizeof p.ssid, "work");
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_LOOKALIKE && m.index == 1);

    /* By cable at a router added by wireless, and the other way round: a
     * place added by cable never opens for a wireless network that says it
     * has that router. */
    p = here();
    p.medium = GAUDIT_MEDIUM_WIRED;
    p.ssid[0] = '\0';
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_UNKNOWN && m.diff == GAUDIT_DIFF_SSID);
    gaudit_known_place cable = home_place();
    cable.medium = GAUDIT_MEDIUM_WIRED;
    cable.ssid[0] = '\0';
    m = gaudit_place_classify(&p, &cable, 1);
    CHECK(m.state == GAUDIT_PLACE_KNOWN && m.index == 0);
    p = here();
    m = gaudit_place_classify(&p, &cable, 1);
    CHECK(m.state == GAUDIT_PLACE_UNKNOWN && m.diff == GAUDIT_DIFF_SSID);
    /* Two wireless names that could not be read are not the same name. */
    gaudit_known_place nameless = home_place();
    nameless.ssid[0] = '\0';
    p.ssid[0] = '\0';
    CHECK(gaudit_place_classify(&p, &nameless, 1).state == GAUDIT_PLACE_UNSURE);
    p = here();
    CHECK(gaudit_place_classify(&p, &nameless, 1).state == GAUDIT_PLACE_UNKNOWN);
    /* Both on the list: each is its own. */
    gaudit_known_place both[2] = { cable, home_place() };
    m = gaudit_place_classify(&p, both, 2);
    CHECK(m.state == GAUDIT_PLACE_KNOWN && m.index == 1);

    /* Home's router read through IPv6 (at pre-down, IPv4 already gone):
     * the same MAC by another address, which is no lookalike but cannot be
     * compared, so unsure. */
    p = here();
    snprintf(p.gateway, sizeof p.gateway, "fe80::200:5eff:fe00:5327");
    snprintf(p.range, sizeof p.range, "fe80::/64");
    p.mac_source = GAUDIT_MAC_FROM_ADDRESS;
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_UNSURE && m.index == -1);

    /* The same name, another router: the false hotspot. */
    p = here();
    snprintf(p.ssid, sizeof p.ssid, "home net");
    snprintf(p.mac, sizeof p.mac, "de:ad:be:ef:00:01");
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_LOOKALIKE && m.index == 0 && (m.diff & GAUDIT_DIFF_MAC));

    /* The same router, set up with another range. */
    p = here();
    snprintf(p.range, sizeof p.range, "10.0.1.0/24");
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_LOOKALIKE && m.index == 0 && m.diff == GAUDIT_DIFF_RANGE);

    /* Only the common range and gateway address alike: a stranger's. */
    p = here();
    snprintf(p.ssid, sizeof p.ssid, "cafe");
    snprintf(p.mac, sizeof p.mac, "de:ad:be:ef:00:01");
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_UNKNOWN && m.index == -1);

    /* A network not on the list at all. */
    p = here();
    snprintf(p.ssid, sizeof p.ssid, "cafe");
    snprintf(p.gateway, sizeof p.gateway, "172.20.0.1");
    snprintf(p.mac, sizeof p.mac, "02:00:00:00:00:09");
    snprintf(p.range, sizeof p.range, "172.20.0.0/16");
    m = gaudit_place_classify(&p, list, 2);
    CHECK(m.state == GAUDIT_PLACE_UNKNOWN);
    CHECK(gaudit_place_classify(&p, NULL, 0).state == GAUDIT_PLACE_UNKNOWN);

    /* Not whole: unsure, whatever the list says. */
    p = here();
    p.mac[0] = '\0';
    CHECK(gaudit_place_classify(&p, list, 2).state == GAUDIT_PLACE_UNSURE);
    gaudit_place none = { 0 };
    CHECK(gaudit_place_classify(&none, list, 2).state == GAUDIT_PLACE_UNSURE);

    /* A known place wins over a lookalike earlier in the list. */
    gaudit_known_place two[2] = { home_place(), home_place() };
    snprintf(two[0].mac, sizeof two[0].mac, "00:11:22:33:44:55");
    p = here();
    m = gaudit_place_classify(&p, two, 2);
    CHECK(m.state == GAUDIT_PLACE_KNOWN && m.index == 1);
}

/* --- The SSID, from replies the test builds --------------------------------- */

static char nlbuf[4096] __attribute__((aligned(4)));
static size_t nlused;
static struct nlmsghdr *nlcur;

static void nl_begin(unsigned seq)
{
    nlcur = (struct nlmsghdr *)(nlbuf + nlused);
    memset(nlcur, 0, NLMSG_LENGTH(GENL_HDRLEN));
    nlcur->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nlcur->nlmsg_type = 42;
    nlcur->nlmsg_flags = NLM_F_MULTI;
    nlcur->nlmsg_seq = seq;
    ((struct genlmsghdr *)NLMSG_DATA(nlcur))->cmd = NL80211_CMD_NEW_INTERFACE;
}

static void nl_attr(int type, const void *data, size_t len)
{
    struct nlattr *a = (struct nlattr *)((char *)nlcur + NLMSG_ALIGN(nlcur->nlmsg_len));
    a->nla_type = (uint16_t)type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + len);
    memcpy((char *)a + NLA_HDRLEN, data, len);
    memset((char *)a + NLA_HDRLEN + len, 0, NLA_ALIGN(a->nla_len) - a->nla_len);
    nlcur->nlmsg_len = (uint32_t)(NLMSG_ALIGN(nlcur->nlmsg_len) + NLA_ALIGN(a->nla_len));
}

static void nl_iface(const char *name, const void *ssid, size_t ssid_len, unsigned seq)
{
    uint32_t idx = 3, type = 2;
    nl_begin(seq);
    nl_attr(NL80211_ATTR_IFINDEX, &idx, 4);
    nl_attr(NL80211_ATTR_IFNAME, name, strlen(name) + 1);
    nl_attr(NL80211_ATTR_IFTYPE, &type, 4);
    if (ssid != NULL)
        nl_attr(NL80211_ATTR_SSID, ssid, ssid_len);
    nlused += NLMSG_ALIGN(nlcur->nlmsg_len);
}

static void nl_done(unsigned seq)
{
    nlcur = (struct nlmsghdr *)(nlbuf + nlused);
    memset(nlcur, 0, NLMSG_LENGTH(4));
    nlcur->nlmsg_len = NLMSG_LENGTH(4);
    nlcur->nlmsg_type = NLMSG_DONE;
    nlcur->nlmsg_flags = NLM_F_MULTI;
    nlcur->nlmsg_seq = seq;
    nlused += NLMSG_ALIGN(nlcur->nlmsg_len);
}

/* One access point in a scan's answer: its status (-1 for none) and the
 * elements it sends out. */
static void nl_bss(int status, const void *ies, size_t len, unsigned seq)
{
    char in[512];
    size_t n = 0;
    struct nlattr *a = (struct nlattr *)in;
    memset(in, 0, sizeof in);
    if (status >= 0) {
        uint32_t s = (uint32_t)status;
        a->nla_type = NL80211_BSS_STATUS;
        a->nla_len = NLA_HDRLEN + 4;
        memcpy(in + NLA_HDRLEN, &s, 4);
        n = NLA_ALIGN(a->nla_len);
    }
    a = (struct nlattr *)(in + n);
    a->nla_type = NL80211_BSS_INFORMATION_ELEMENTS;
    a->nla_len = (uint16_t)(NLA_HDRLEN + len);
    memcpy((char *)a + NLA_HDRLEN, ies, len);
    n += NLA_ALIGN(a->nla_len);
    nl_begin(seq);
    nl_attr(NL80211_ATTR_BSS, in, n);
    nlused += NLMSG_ALIGN(nlcur->nlmsg_len);
}

/* A phone's hotspot: the interface says no name, the access point does. */
static void test_bss(void)
{
    gaudit_ssid_scan sc;
    memset(&sc, 0, sizeof sc);
    nlused = 0;
    nl_bss(-1, "\x00\x08" "home net", 10, 3);                       /* near, not the one */
    nl_bss(NL80211_BSS_STATUS_ASSOCIATED, "\x01\x01\x82\x00\x07" "Hotspot", 12, 3);
    CHECK(gaudit_ssid_bss_feed(&sc, nlbuf, nlused, 3) == 0);
    nlused = 0;
    nl_done(3);
    CHECK(gaudit_ssid_bss_feed(&sc, nlbuf, nlused, 3) == 1);
    CHECK(sc.has_ssid && sc.ssid_len == 7 && memcmp(sc.ssid, "Hotspot", 7) == 0);
    /* Hidden: no bytes, or only zeros. One longer than its message, or
     * than a name may be, is none either. */
    const struct { const char *ies; size_t len; } none[] = {
        { "\x00\x00", 2 }, { "\x00\x03\x00\x00\x00", 5 }, { "\x00\x09" "abc", 5 }, { "\x00", 1 },
        { "\x00\x21" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 35 },
    };
    for (size_t i = 0; i < sizeof none / sizeof none[0]; i++) {
        memset(&sc, 0, sizeof sc);
        nlused = 0;
        nl_bss(NL80211_BSS_STATUS_ASSOCIATED, none[i].ies, none[i].len, 3);
        CHECK(gaudit_ssid_bss_feed(&sc, nlbuf, nlused, 3) == 0 && !sc.has_ssid);
    }
    nlused = 0;
    nl_bss(NL80211_BSS_STATUS_ASSOCIATED, "\x00\x01" "a", 3, 4);
    CHECK(gaudit_ssid_bss_feed(&sc, nlbuf, nlused, 3) == -1);         /* wrong sequence */
    CHECK(gaudit_ssid_bss_feed(&sc, nlbuf, nlused - 1, 4) == -1);     /* cut short */
}

static void test_ssid(void)
{
    gaudit_ssid_scan sc;
    /* The P2P device has no name; a second interface with another SSID is
     * not the one asked about. */
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlp9s0", "home net", 8, 7);
    nl_iface("wlan1", "other", 5, 7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == 0);        /* more to come */
    nlused = 0;
    nl_done(7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == 1);
    CHECK(sc.found && sc.has_ssid && sc.ssid_len == 8 && memcmp(sc.ssid, "home net", 8) == 0);

    /* Present but not associated. */
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlp9s0", NULL, 0, 7);
    nl_done(7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == 1);
    CHECK(sc.found && !sc.has_ssid);

    /* Not in the list at all. */
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlan1", "other", 5, 7);
    nl_done(7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == 1);
    CHECK(!sc.found);

    /* An SSID with bytes that are not text is kept as bytes, 32 at most. */
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlp9s0", "caf\xc3\xa9\x01", 6, 7);
    nl_done(7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == 1 && sc.ssid_len == 6);
    char longssid[40];
    memset(longssid, 'a', sizeof longssid);
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlp9s0", longssid, 33, 7);
    nl_done(7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == -1);       /* more than 32 bytes */
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlp9s0", longssid, 32, 7);
    nl_done(7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == 1 && sc.ssid_len == 32);

    /* Malformed or unexpected replies are errors. */
    memset(&sc, 0, sizeof sc);
    snprintf(sc.iface, sizeof sc.iface, "wlp9s0");
    nlused = 0;
    nl_iface("wlp9s0", "home net", 8, 8);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == -1);       /* wrong sequence */
    nlused = 0;
    nl_iface("wlp9s0", "home net", 8, 7);
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused - 1, 7) == -1);   /* cut short */
    nlused = 0;
    nl_iface("wlp9s0", "home net", 8, 7);
    {   /* an attribute that claims more than the message holds */
        struct nlattr *a = (struct nlattr *)((char *)nlbuf + NLMSG_LENGTH(GENL_HDRLEN));
        a->nla_len = 200;
    }
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlused, 7) == -1);
    nlused = 0;
    nlcur = (struct nlmsghdr *)nlbuf;
    memset(nlcur, 0, NLMSG_LENGTH(sizeof(struct nlmsgerr)));
    nlcur->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
    nlcur->nlmsg_type = NLMSG_ERROR;
    nlcur->nlmsg_seq = 7;
    CHECK(gaudit_ssid_feed(&sc, nlbuf, nlcur->nlmsg_len, 7) == -1);
    CHECK(gaudit_ssid_feed(NULL, nlbuf, 16, 7) == -1);

    /* Asking: a name that cannot be a device's is never sent. */
    char ssid[GAUDIT_PLACE_SSID_MAX] = "x";
    CHECK(gaudit_ssid_read("bad/name", ssid) == -1 && ssid[0] == '\0');
    CHECK(gaudit_ssid_read(NULL, ssid) == -1);
    CHECK(gaudit_ssid_read("0123456789abcdefg", ssid) == -1);
}

int main(void)
{
    snprintf(root, sizeof root, "/tmp/gaudit-place-%d", (int)getpid());
    mkdir(root, 0700);
    test_wifi_and_cable();
    test_lowest_metric_and_stale();
    test_ipv6_only();
    test_media();
    clean();
    rmdir(root);
    test_list_format();
    test_classify();
    test_bss();
    test_ssid();
    return failures == 0 ? 0 : 1;
}
