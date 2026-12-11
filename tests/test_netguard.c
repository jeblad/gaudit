/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-netguard's decisions, the table's text, the physical interfaces
 * from a /sys tree the test builds (never the real system), and the state
 * line. */
#define _GNU_SOURCE
#include "netguard.h"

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

static void put(const char *rel)
{
    char p[512];
    snprintf(p, sizeof p, "%.63s%.400s", root, rel);
    for (char *s = strchr(p + strlen(root) + 1, '/'); s != NULL; s = strchr(s + 1, '/')) {
        *s = '\0';
        mkdir(p, 0755);
        *s = '/';
    }
    FILE *f = fopen(p, "w");
    if (f != NULL)
        fclose(f);
}

static void mkdirs(const char *rel)
{
    char p[512];
    snprintf(p, sizeof p, "%.63s%.400s/", root, rel);
    for (char *s = strchr(p + strlen(root) + 1, '/'); s != NULL; s = strchr(s + 1, '/')) {
        *s = '\0';
        mkdir(p, 0755);
        *s = '/';
    }
}

static void test_events(void)
{
    CHECK(gaudit_ng_event_parse("up") == GAUDIT_NG_EV_UP);
    CHECK(gaudit_ng_event_parse("pre-up") == GAUDIT_NG_EV_PRE_UP);
    CHECK(gaudit_ng_event_parse("dhcp4-change") == GAUDIT_NG_EV_DHCP4);
    CHECK(gaudit_ng_event_parse("connectivity-change") == GAUDIT_NG_EV_CONNECTIVITY);
    CHECK(gaudit_ng_event_parse("boot") == GAUDIT_NG_EV_BOOT);
    CHECK(gaudit_ng_event_parse("sleep") == GAUDIT_NG_EV_SLEEP);
    CHECK(gaudit_ng_event_parse("wake") == GAUDIT_NG_EV_WAKE);
    CHECK(gaudit_ng_event_parse("check") == GAUDIT_NG_EV_CHECK);
    CHECK(gaudit_ng_event_parse("hostname") == -1);
    CHECK(gaudit_ng_event_parse("vpn-up") == -1);
    CHECK(gaudit_ng_event_parse("") == -1);
    CHECK(gaudit_ng_event_parse(NULL) == -1);
    CHECK(strcmp(gaudit_ng_event_name(GAUDIT_NG_EV_DOWN), "down") == 0);
    CHECK(strcmp(gaudit_ng_event_name(99), "") == 0);
}

/* The place seen on wifi, 2026-12-07. */
static gaudit_place home_now(void)
{
    gaudit_place p = { 0 };
    p.found = 1;
    strcpy(p.iface, "wlp9s0");
    p.medium = GAUDIT_MEDIUM_WIRELESS;
    strcpy(p.gateway, "10.0.0.138");
    strcpy(p.mac, "00:00:5e:00:53:27");
    p.mac_source = GAUDIT_MAC_NEIGHBOR;
    strcpy(p.range, "10.0.0.0/24");
    strcpy(p.ssid, "home net");
    return p;
}

static void test_decide(void)
{
    gaudit_known_place list[2] = { 0 };
    strcpy(list[0].id, "a3f9c2d1");
    list[0].home = 1;
    list[0].open = 1;
    strcpy(list[0].gateway, "10.0.0.138");
    strcpy(list[0].mac, "00:00:5e:00:53:27");
    strcpy(list[0].range, "10.0.0.0/24");
    strcpy(list[0].ssid, "home net");
    list[0].medium = GAUDIT_MEDIUM_WIRELESS;
    /* A place remembered but not opened. */
    strcpy(list[1].id, "0b0b0b0b");
    list[1].open = 0;
    strcpy(list[1].gateway, "192.168.1.1");
    strcpy(list[1].mac, "00:11:22:33:44:55");
    strcpy(list[1].range, "192.168.1.0/24");

    gaudit_place home = home_now();
    gaudit_ng_decision d;

    /* Opened at up, at home. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &home, list, 2, 0, 0);
    CHECK(d.open == 1 && d.match.state == GAUDIT_PLACE_KNOWN && d.match.index == 0);
    /* Never at pre-up, even at home. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_PRE_UP, &home, list, 2, 0, 0);
    CHECK(d.open == 0);
    /* Other events keep it open while it is and the place is still home ... */
    d = gaudit_ng_decide(GAUDIT_NG_EV_DHCP6, &home, list, 2, 1, 0);
    CHECK(d.open == 1);
    d = gaudit_ng_decide(GAUDIT_NG_EV_DOWN, &home, list, 2, 1, 0);
    CHECK(d.open == 1);
    /* ... but never open it. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_DHCP4, &home, list, 2, 0, 0);
    CHECK(d.open == 0);
    d = gaudit_ng_decide(GAUDIT_NG_EV_CONNECTIVITY, &home, list, 2, 0, 0);
    CHECK(d.open == 0);
    /* Boot and sleep always close. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_BOOT, &home, list, 2, 1, 0);
    CHECK(d.open == 0 && d.match.state == GAUDIT_PLACE_KNOWN);
    d = gaudit_ng_decide(GAUDIT_NG_EV_SLEEP, &home, list, 2, 1, 0);
    CHECK(d.open == 0);
    /* An unknown event closes. */
    d = gaudit_ng_decide(-1, &home, list, 2, 1, 0);
    CHECK(d.open == 0);

    /* The guest network from the same box: another place, closed. */
    gaudit_place guest = home;
    strcpy(guest.gateway, "10.2.0.138");
    strcpy(guest.mac, "00:00:5e:00:53:28");
    strcpy(guest.range, "10.2.0.0/24");
    strcpy(guest.ssid, "guest net");
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &guest, list, 2, 0, 0);
    CHECK(d.open == 0 && d.match.state == GAUDIT_PLACE_UNKNOWN);
    d = gaudit_ng_decide(GAUDIT_NG_EV_DHCP4, &guest, list, 2, 1, 0);
    CHECK(d.open == 0);

    /* The same name from another router: a lookalike, closed. */
    gaudit_place fake = guest;
    strcpy(fake.ssid, "home net");
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &fake, list, 2, 1, 0);
    CHECK(d.open == 0 && d.match.state == GAUDIT_PLACE_LOOKALIKE);

    /* Home with the router's MAC not read yet: unsure, closed. */
    gaudit_place partial = home;
    partial.mac[0] = '\0';
    partial.mac_source = GAUDIT_MAC_NONE;
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &partial, list, 2, 1, 0);
    CHECK(d.open == 0 && d.match.state == GAUDIT_PLACE_UNSURE);

    /* A known place set to stay closed. */
    gaudit_place library = { 0 };
    library.found = 1;
    strcpy(library.iface, "eno1");
    strcpy(library.gateway, "192.168.1.1");
    strcpy(library.mac, "00:11:22:33:44:55");
    strcpy(library.range, "192.168.1.0/24");
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &library, list, 2, 0, 0);
    CHECK(d.open == 0 && d.match.state == GAUDIT_PLACE_KNOWN && d.match.index == 1);

    /* A wake opens only when the router has just answered from its MAC. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_WAKE, &home, list, 2, 0, 0);
    CHECK(d.open == 0 && d.match.state == GAUDIT_PLACE_KNOWN);
    d = gaudit_ng_decide(GAUDIT_NG_EV_WAKE, &home, list, 2, 0, 1);
    CHECK(d.open == 1);
    d = gaudit_ng_decide(GAUDIT_NG_EV_WAKE, &guest, list, 2, 0, 1);
    CHECK(d.open == 0);
    d = gaudit_ng_decide(GAUDIT_NG_EV_WAKE, &library, list, 2, 0, 1);
    CHECK(d.open == 0);
    /* Being open before the sleep counts for nothing at the wake. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_WAKE, &home, list, 2, 1, 0);
    CHECK(d.open == 0);
    /* After the list changed: decided as a wake. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_CHECK, &home, list, 2, 0, 1);
    CHECK(d.open == 1);
    d = gaudit_ng_decide(GAUDIT_NG_EV_CHECK, &home, list, 2, 1, 0);
    CHECK(d.open == 0);
    /* Only the wake looks at the answer. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_DHCP4, &home, list, 2, 0, 1);
    CHECK(d.open == 0);

    /* No list, no network. */
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &home, list, 0, 1, 0);
    CHECK(d.open == 0);
    gaudit_place none = { 0 };
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, &none, list, 2, 1, 0);
    CHECK(d.open == 0);
    d = gaudit_ng_decide(GAUDIT_NG_EV_UP, NULL, list, 2, 1, 0);
    CHECK(d.open == 0);
}

/* What was seen after a wake on a real machine: up with only the IPv6
 * router (unsure), then dhcp4-change with IPv4 in place. */
static void test_pending(void)
{
    gaudit_ng_decision unsure = { .open = 0, .match = { GAUDIT_PLACE_UNSURE, -1, 0 } };
    gaudit_ng_decision known = { .open = 0, .known_open = 1, .match = { GAUDIT_PLACE_KNOWN, 0, 0 } };
    gaudit_ng_decision known_closed = { .open = 0, .known_open = 0, .match = { GAUDIT_PLACE_KNOWN, 0, 0 } };
    gaudit_ng_decision opened = { .open = 1, .match = { GAUDIT_PLACE_KNOWN, 0, 0 } };
    gaudit_ng_decision unknown = { .open = 0, .match = { GAUDIT_PLACE_UNKNOWN, -1, 0 } };

    /* up and wake that cannot tell the place leave it pending */
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_UP, 0, &unsure) == 1);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_WAKE, 0, &unsure) == 1);
    /* known but the router did not answer: still pending */
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_WAKE, 0, &known) == 1);
    /* a known place set to closed: nothing to wait for (seen after place:set closed) */
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_CHECK, 0, &known_closed) == 0);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_UP, 0, &known_closed) == 0);
    /* opened, or an unknown place: nothing to wait for */
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_UP, 0, &opened) == 0);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_UP, 0, &unknown) == 0);
    /* while pending, dhcp4-change is decided as a wake and keeps waiting */
    CHECK(gaudit_ng_effective_event(GAUDIT_NG_EV_DHCP4, 1) == GAUDIT_NG_EV_WAKE);
    CHECK(gaudit_ng_effective_event(GAUDIT_NG_EV_DHCP6, 1) == GAUDIT_NG_EV_WAKE);
    CHECK(gaudit_ng_effective_event(GAUDIT_NG_EV_CONNECTIVITY, 1) == GAUDIT_NG_EV_WAKE);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_DHCP4, 1, &unsure) == 1);
    /* not pending: dhcp4-change stays what it is and starts nothing */
    CHECK(gaudit_ng_effective_event(GAUDIT_NG_EV_DHCP4, 0) == GAUDIT_NG_EV_DHCP4);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_DHCP4, 0, &unsure) == 0);
    /* down, pre-down, sleep, boot and pre-up end or never start it */
    CHECK(gaudit_ng_effective_event(GAUDIT_NG_EV_DOWN, 1) == GAUDIT_NG_EV_DOWN);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_DOWN, 1, &unsure) == 0);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_PRE_DOWN, 1, &known) == 0);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_SLEEP, 1, &known) == 0);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_BOOT, 1, &known) == 0);
    CHECK(gaudit_ng_effective_event(GAUDIT_NG_EV_PRE_UP, 1) == GAUDIT_NG_EV_PRE_UP);
    CHECK(gaudit_ng_pending_after(GAUDIT_NG_EV_PRE_UP, 0, &unsure) == 0);
}

static void test_names(void)
{
    CHECK(gaudit_ng_iface_plain("eno1"));
    CHECK(gaudit_ng_iface_plain("usb0"));
    CHECK(gaudit_ng_iface_plain("enx00e04c680001"));
    CHECK(gaudit_ng_iface_plain("br-3398c7ebc4e8"));
    CHECK(!gaudit_ng_iface_plain(""));
    CHECK(!gaudit_ng_iface_plain("abcdefghijklmnop"));   /* 16 */
    CHECK(!gaudit_ng_iface_plain("a\"b"));
    CHECK(!gaudit_ng_iface_plain("a b"));
    CHECK(!gaudit_ng_iface_plain("a*"));
    CHECK(!gaudit_ng_iface_plain("-x"));
    CHECK(!gaudit_ng_iface_plain(".x"));
    CHECK(!gaudit_ng_iface_plain(NULL));

    CHECK(gaudit_ng_iface_covered("eno1"));
    CHECK(gaudit_ng_iface_covered("enx00e04c680001"));
    CHECK(gaudit_ng_iface_covered("eth0"));
    CHECK(gaudit_ng_iface_covered("wlp9s0"));
    CHECK(gaudit_ng_iface_covered("wlan0"));
    CHECK(gaudit_ng_iface_covered("wwan0"));
    CHECK(!gaudit_ng_iface_covered("usb0"));
    CHECK(!gaudit_ng_iface_covered("docker0"));
    CHECK(!gaudit_ng_iface_covered("lo"));
}

static void test_text(void)
{
    char buf[4096];
    int n = gaudit_ng_close_text(NULL, 0, buf, sizeof buf);
    CHECK(n > 0 && (size_t)n == strlen(buf));
    /* An atomic replacement: add, delete, then the table. */
    static const char head[] = "table inet gaudit_netguard\ndelete table inet gaudit_netguard\n"
                               "table inet gaudit_netguard {\n";
    CHECK(strncmp(buf, head, sizeof head - 1) == 0);
    CHECK(strstr(buf, "type filter hook input priority filter - 10; policy accept;") != NULL);
    CHECK(strstr(buf, "ct state established,related accept") != NULL);
    CHECK(strstr(buf, "udp sport 67 udp dport 68 accept") != NULL);
    CHECK(strstr(buf, "udp sport 547 udp dport 546 accept") != NULL);
    CHECK(strstr(buf, "nd-neighbor-solicit") != NULL);
    CHECK(strstr(buf, "iifname \"en*\" ct state new drop") != NULL);
    CHECK(strstr(buf, "iifname \"eth*\" ct state new drop") != NULL);
    CHECK(strstr(buf, "iifname \"wl*\" ct state new drop") != NULL);
    CHECK(strstr(buf, "wlan") == NULL);   /* wl* covers it */
    CHECK(strstr(buf, "iifname \"ww*\" ct state new drop") != NULL);
    CHECK(strstr(buf, "\"lo\"") == NULL);
    /* The accepts come before the drops. */
    CHECK(strstr(buf, "nd-redirect") < strstr(buf, "iifname"));
    CHECK(strcmp(buf + n - 5, "\t}\n}\n") == 0);

    const char *extra[] = { "usb0", "enp0" };
    n = gaudit_ng_close_text(extra, 2, buf, sizeof buf);
    CHECK(n > 0 && strstr(buf, "iifname \"usb0\" ct state new drop") != NULL);
    const char *bad[] = { "usb0", "x\"; flush ruleset; \"" };
    CHECK(gaudit_ng_close_text(bad, 2, buf, sizeof buf) == -1);
    CHECK(gaudit_ng_close_text(NULL, 1, buf, sizeof buf) == -1);
    char tiny[64];
    CHECK(gaudit_ng_close_text(NULL, 0, tiny, sizeof tiny) == -1);

    CHECK(strcmp(gaudit_ng_open_text(),
                 "table inet gaudit_netguard\ndelete table inet gaudit_netguard\n") == 0);
}

static void test_physical(void)
{
    snprintf(root, sizeof root, "/tmp/gaudit-netguard-%d", (int)getpid());
    mkdir(root, 0700);
    put("/sys/class/net/eno1/device");          /* covered by en* */
    put("/sys/class/net/wlp9s0/device");        /* covered by wl* */
    put("/sys/class/net/usb0/device");          /* a phone's tethering: extra */
    mkdirs("/sys/class/net/lo");                /* virtual */
    mkdirs("/sys/class/net/docker0");           /* virtual */
    mkdirs("/sys/class/net/br-3398c7ebc4e8");   /* virtual */
    put("/sys/class/net/bad name/device");      /* not plain: left out */

    char names[8][GAUDIT_PLACE_IFACE_MAX];
    int n = gaudit_ng_physical_extra(root, names, 8);
    CHECK(n == 1);
    CHECK(n >= 1 && strcmp(names[0], "usb0") == 0);
    CHECK(gaudit_ng_physical_extra(root, names, 0) == 0);
    CHECK(gaudit_ng_physical_extra("/nonexistent-gaudit", names, 8) == 0);

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %.40s", root);
    if (system(cmd) != 0)
        failures++;
}

static void test_units(void)
{
    char buf[2048];
    const char *prog = "/usr/libexec/gaudit/gaudit-netguard";
    int n = gaudit_ng_unit_boot_text(prog, buf, sizeof buf);
    CHECK(n > 0 && (size_t)n == strlen(buf));
    CHECK(strstr(buf, "DefaultDependencies=no\n") != NULL);
    CHECK(strstr(buf, "Before=network-pre.target shutdown.target\n") != NULL);
    CHECK(strstr(buf, "ConditionPathExists=/etc/gaudit/places\n") != NULL);
    CHECK(strstr(buf, "ExecStart=/usr/libexec/gaudit/gaudit-netguard boot\n") != NULL);
    CHECK(strstr(buf, "WantedBy=sysinit.target\n") != NULL);
    /* Once per boot: started again later (it was, on a real machine) it
     * would close a place NetworkManager had opened. */
    CHECK(strstr(buf, "RemainAfterExit=yes\n") != NULL);

    n = gaudit_ng_unit_sleep_text(prog, buf, sizeof buf);
    CHECK(n > 0);
    CHECK(strstr(buf, "Before=sleep.target\n") != NULL);
    CHECK(strstr(buf, "ExecStart=/usr/libexec/gaudit/gaudit-netguard sleep\n") != NULL);
    CHECK(strstr(buf, "WantedBy=sleep.target\n") != NULL);
    /* Runs again at each sleep: not a unit that remains. */
    CHECK(strstr(buf, "RemainAfterExit") == NULL);

    n = gaudit_ng_unit_wake_text(prog, buf, sizeof buf);
    CHECK(n > 0);
    CHECK(strstr(buf, "After=suspend.target hibernate.target hybrid-sleep.target "
                      "suspend-then-hibernate.target\n") != NULL);
    CHECK(strstr(buf, "ExecStart=/usr/libexec/gaudit/gaudit-netguard wake\n") != NULL);
    CHECK(strstr(buf, "WantedBy=suspend.target hibernate.target") != NULL);
    CHECK(gaudit_ng_unit_wake_text("/x y", buf, sizeof buf) == -1);

    /* Only a plain absolute path goes into a unit. */
    CHECK(gaudit_ng_unit_boot_text("gaudit-netguard", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_unit_boot_text("/usr/bin/x boot\nExecStart=/bin/sh", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_unit_sleep_text("/usr/lib/../bin/sh", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_unit_sleep_text("/usr/lib/gaudit netguard", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_unit_sleep_text("/usr/lib/%h", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_unit_sleep_text(NULL, buf, sizeof buf) == -1);
    char tiny[64];
    CHECK(gaudit_ng_unit_boot_text(prog, tiny, sizeof tiny) == -1);
}

static void test_arp(void)
{
    const unsigned char gw[4] = { 10, 0, 0, 138 }, me[4] = { 10, 0, 0, 21 };
    /* The router's reply, as a packet socket of type SOCK_DGRAM gives it. */
    unsigned char reply[28] = { 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02,
                                0x74, 0x3a, 0xef, 0xbe, 0x97, 0x27, 10, 0, 0, 138,
                                0x00, 0xd8, 0x61, 0x11, 0x22, 0x33, 10, 0, 0, 21 };
    unsigned char mac[6];
    CHECK(gaudit_ng_arp_reply(reply, sizeof reply, gw, me, mac) == 1);
    CHECK(memcmp(mac, "\x74\x3a\xef\xbe\x97\x27", 6) == 0);
    /* Trailing padding, as Ethernet adds to short frames, is fine. */
    unsigned char padded[46] = { 0 };
    memcpy(padded, reply, sizeof reply);
    CHECK(gaudit_ng_arp_reply(padded, sizeof padded, gw, me, mac) == 1);

    unsigned char x[28];
    memcpy(x, reply, sizeof x); x[7] = 1;          /* a request, not a reply */
    CHECK(gaudit_ng_arp_reply(x, sizeof x, gw, me, mac) == 0);
    memcpy(x, reply, sizeof x); x[17] = 1;         /* another sender */
    CHECK(gaudit_ng_arp_reply(x, sizeof x, gw, me, mac) == 0);
    memcpy(x, reply, sizeof x); x[27] = 22;        /* meant for someone else */
    CHECK(gaudit_ng_arp_reply(x, sizeof x, gw, me, mac) == 0);
    memcpy(x, reply, sizeof x); x[2] = 0x86;       /* not IPv4 */
    CHECK(gaudit_ng_arp_reply(x, sizeof x, gw, me, mac) == 0);
    memcpy(x, reply, sizeof x); x[4] = 8;          /* odd lengths */
    CHECK(gaudit_ng_arp_reply(x, sizeof x, gw, me, mac) == 0);
    CHECK(gaudit_ng_arp_reply(reply, 27, gw, me, mac) == 0);
    CHECK(gaudit_ng_arp_reply(NULL, 28, gw, me, mac) == 0);

    /* What cannot be asked is said so, without any socket. */
    CHECK(gaudit_ng_router_answers("eno1", "fe80::1", "00:00:5e:00:53:27", 100) == -1);
    CHECK(gaudit_ng_router_answers("eno1", "10.0.0.138", "not a mac", 100) == -1);
    CHECK(gaudit_ng_router_answers("bad name", "10.0.0.138", "00:00:5e:00:53:27", 100) == -1);
    CHECK(gaudit_ng_router_answers("gauditnone0", "10.0.0.138", "00:00:5e:00:53:27", 100) == -1);
    char got[GAUDIT_PLACE_MAC_MAX] = "x";
    CHECK(gaudit_ng_router_mac("eno1", "fe80::1", got, 100) == -1 && got[0] == '\0');
    CHECK(gaudit_ng_router_mac("gauditnone0", "10.0.0.138", got, 100) == -1);
    CHECK(gaudit_ng_router_mac("eno1", "10.0.0.138", NULL, 100) == -1);
}

static void test_list(void)
{
    gaudit_known_place list[4];
    static const char two[] =
        "(place (id \"a3f9c2d1\") (home 1) (open 1) (medium 2) (added 5) (gateway \"10.0.0.138\") "
        "(mac \"00:00:5e:00:53:27\") (range \"10.0.0.0/24\") (ssid \"home net\"))\n"
        "\n"
        "(place (id \"0b0b0b0b\") (home 0) (open 0) (medium 1) (added 6) (gateway \"192.168.1.1\") "
        "(mac \"00:11:22:33:44:55\") (range \"192.168.1.0/24\") (ssid \"\"))";
    int n = gaudit_ng_list_parse(two, sizeof two - 1, list, 4);
    CHECK(n == 2);
    CHECK(n == 2 && strcmp(list[0].id, "a3f9c2d1") == 0 && list[0].open == 1);
    CHECK(n == 2 && strcmp(list[1].mac, "00:11:22:33:44:55") == 0 && list[1].open == 0);
    /* Empty is an empty list, not an error. */
    CHECK(gaudit_ng_list_parse("", 0, list, 4) == 0);
    CHECK(gaudit_ng_list_parse("\n\n", 2, list, 4) == 0);
    /* Anything else spoils the whole list. */
    static const char comment[] = "# my places\n";
    CHECK(gaudit_ng_list_parse(comment, sizeof comment - 1, list, 4) == -1);
    static const char half[] = "(place (id \"a3f9c2d1\") (home 1)\n";
    CHECK(gaudit_ng_list_parse(half, sizeof half - 1, list, 4) == -1);
    static const char nul[] = "(place\0 (id \"a3f9c2d1\"))";
    CHECK(gaudit_ng_list_parse(nul, sizeof nul - 1, list, 4) == -1);
    /* More than max. */
    CHECK(gaudit_ng_list_parse(two, sizeof two - 1, list, 1) == -1);
    CHECK(gaudit_ng_list_parse(NULL, 0, list, 4) == -1);
}

static void test_state(void)
{
    gaudit_ng_decision d = { .open = 1, .match = { GAUDIT_PLACE_KNOWN, 0, GAUDIT_DIFF_SSID } };
    char buf[256];
    int n = gaudit_ng_state_format(&d, 1, 0, GAUDIT_NG_EV_UP, "a3f9c2d1", 1796630773LL, buf, sizeof buf);
    CHECK(n > 0);
    gaudit_ng_state st0;
    CHECK(gaudit_ng_state_parse(buf, &st0) == 0 && st0.open == 1 && st0.place == GAUDIT_PLACE_KNOWN
          && strcmp(st0.id, "a3f9c2d1") == 0 && st0.time == 1796630773LL);
    CHECK(strcmp(buf, "(netguard (ok 1) (open 1) (pending 0) (event \"up\") (place \"known\") (index 0) "
                      "(id \"a3f9c2d1\") (diff 8) "
                      "(time 1796630773))\n") == 0);
    d.open = 0;
    d.match.state = GAUDIT_PLACE_LOOKALIKE;
    d.match.diff = GAUDIT_DIFF_MAC | GAUDIT_DIFF_RANGE;
    n = gaudit_ng_state_format(&d, 0, 1, GAUDIT_NG_EV_DHCP4, "", 5, buf, sizeof buf);
    CHECK(n > 0 && strstr(buf, "(ok 0) (open 0) (pending 1) (event \"dhcp4-change\") (place \"lookalike\")") != NULL);
    /* Read back as the collection reads it. */
    gaudit_ng_state st;
    CHECK(gaudit_ng_state_parse(buf, &st) == 0 && st.ok == 0 && st.open == 0 && st.pending == 1
          && st.event == GAUDIT_NG_EV_DHCP4 && st.place == GAUDIT_PLACE_LOOKALIKE && st.id[0] == '\0'
          && st.diff == (GAUDIT_DIFF_MAC | GAUDIT_DIFF_RANGE) && st.time == 5);
    CHECK(gaudit_ng_state_parse("(netguard (ok 1))", &st) == -1);
    CHECK(gaudit_ng_state_parse("(netguard (ok 1) (open 1) (pending 0) (event \"nope\") (place \"known\") "
                                "(index 0) (id \"\") (diff 0) (time 1))", &st) == -1);
    CHECK(gaudit_ng_state_format(&d, 1, 0, 99, "", 5, buf, sizeof buf) == -1);
    CHECK(gaudit_ng_state_format(&d, 1, 0, GAUDIT_NG_EV_UP, "not-an-id", 5, buf, sizeof buf) == -1);
    CHECK(gaudit_ng_state_format(&d, 1, 0, GAUDIT_NG_EV_UP, NULL, 5, buf, sizeof buf) == -1);
    char tiny[16];
    CHECK(gaudit_ng_state_format(&d, 1, 0, GAUDIT_NG_EV_UP, "", 5, tiny, sizeof tiny) == -1);
}

int main(void)
{
    test_events();
    test_decide();
    test_pending();
    test_names();
    test_text();
    test_physical();
    test_units();
    test_arp();
    test_list();
    test_state();
    return failures == 0 ? 0 : 1;
}
