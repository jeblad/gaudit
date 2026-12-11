/* SPDX-License-Identifier: GPL-3.0-only */
/* Firewall: its line format round-trips and refuses what it should, and
 * the collection, on a tree the test builds (never the real system), reads
 * ufw's own settings, the units enabled, the listening services and
 * whether IPv6 is in use. */
#define _GNU_SOURCE
#include "firewall.h"
#include "firewall-mode.h"
#include "lan.h"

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
    snprintf(p, sizeof p, "%s%s", root, rel);
    /* Its folders first. */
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

/* The collection into a buffer, one line per entry of lines. */
static int collect(const int *installed, char lines[][512], int max)
{
    char *text = NULL;
    size_t len = 0;
    FILE *out = open_memstream(&text, &len);
    if (out == NULL || gaudit_firewall_collect(root, installed, 1000, out) != 0) {
        if (out != NULL)
            fclose(out);
        free(text);
        return -1;
    }
    fclose(out);
    int n = 0;
    for (char *save = NULL, *l = strtok_r(text, "\n", &save); l != NULL && n < max;
         l = strtok_r(NULL, "\n", &save))
        snprintf(lines[n++], 512, "%s", l);
    free(text);
    return n;
}

int main(void)
{
    char buf[512];

    /* The line format. */
    gaudit_fw_program p = { .id = GAUDIT_FW_UFW, .installed = 1, .on = 1, .ipv6 = 0, .unit = 1 }, pb;
    CHECK(gaudit_fw_format_program(&p, buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 1))\n") == 0);
    CHECK(gaudit_fw_parse_program(buf, &pb) == 0 && pb.unit == 1);
    CHECK(gaudit_fw_parse_program(buf, &pb) == 0 && memcmp(&p, &pb, sizeof p) == 0);
    CHECK(gaudit_fw_parse_program("(fw-program (id \"iptables\") (installed 1) (on 1) (ipv6 2))", &pb) == -1);
    CHECK(gaudit_fw_parse_program("(fw-program (id \"ufw\") (installed 1) (on 3) (ipv6 2))", &pb) == -1);
    CHECK(gaudit_fw_parse_program("(fw-program (id \"ufw\") (installed 1) (on 1))", &pb) == -1);
    CHECK(gaudit_fw_parse_program("(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0))", &pb) == -1);
    CHECK(gaudit_fw_parse_program("(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 3))", &pb) == -1);
    p.id = 7;
    CHECK(gaudit_fw_format_program(&p, buf, sizeof buf) == -1);

    gaudit_fw_listening l = { .status = 0, .services = 4, .own = 1, .ssh = 1 }, lb;
    CHECK(gaudit_fw_format_listening(&l, buf, sizeof buf) == 0);
    CHECK(gaudit_fw_parse_listening(buf, &lb) == 0 && memcmp(&l, &lb, sizeof l) == 0);
    CHECK(gaudit_fw_parse_listening("(fw-listening (status 0) (services 1) (own 2) (ssh 0))", &lb) == -1);

    gaudit_fw_end e = { .programs = 2, .ipv6_used = 1 }, eb;
    CHECK(gaudit_fw_format_end(&e, buf, sizeof buf) == 0);
    CHECK(gaudit_fw_parse_end(buf, &eb) == 0 && memcmp(&e, &eb, sizeof e) == 0);
    CHECK(gaudit_fw_parse_end("(fw-end (programs 4) (ipv6-used 0))", &eb) == -1);
    CHECK(gaudit_fw_parse_end("(fw-end (programs 1) (ipv6-used 0)) x", &eb) == -1);

    /* The collection on a tree of the test's own. */
    snprintf(root, sizeof root, "gaudit-firewall-XXXXXX");
    if (mkdtemp(root) == NULL)
        return 1;
    put("/etc/ufw/ufw.conf", "# comment\nENABLED=no\nLOGLEVEL=low\nENABLED=yes\n");
    put("/etc/default/ufw", "IPV6=\"no\"\n");
    put("/proc/net/if_inet6",
        "00000000000000000000000000000001 01 80 10 80       lo\n"
        "fe800000000000001234567890abcdef 02 40 20 80   enp3s0\n");
    put("/proc/net/tcp",
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
        "   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2\n");
    put("/etc/systemd/system/sysinit.target.wants/nftables.service", "");
    put("/etc/systemd/system/multi-user.target.wants/ufw.service", "");

    char lines[8][512];
    int installed[GAUDIT_FW_PROGRAM_COUNT] = { 1, 0, 1 };
    int n = collect(installed, lines, 8);
    CHECK(n == 6);
    if (n == 6) {
        CHECK(strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 1))") == 0);
        CHECK(strcmp(lines[1], "(fw-program (id \"nftables\") (installed 1) (on 1) (ipv6 2) (unit 2))") == 0);
        CHECK(strcmp(lines[2], "(fw-port (port 22) (own 0) (program \"\") (service \"\"))") == 0);
        /* Places switched off: one line saying so. */
        CHECK(strcmp(lines[3], "(fw-netguard (on 0) (battery 0) (state 0) (ok 1) (open 0) (pending 0) (place 0) (id \"\") (undo 0))") == 0);
        CHECK(strcmp(lines[4], "(fw-listening (status 0) (services 1) (own 0) (ssh 1))") == 0);
        CHECK(strcmp(lines[5], "(fw-end (programs 2) (ipv6-used 1))") == 0);
    }

    /* ufw's service switched off, then masked (John, 2026-11-30): its own
     * setting still says on, but nothing starts it. */
    char path[512];
    snprintf(path, sizeof path, "%s/etc/systemd/system/multi-user.target.wants/ufw.service", root);
    unlink(path);
    n = collect(installed, lines, 8);
    CHECK(n == 6 && strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 0))") == 0);
    put("/etc/systemd/system/multi-user.target.wants/ufw.service", "");
    snprintf(path, sizeof path, "%s/etc/systemd/system/ufw.service", root);
    CHECK(symlink("/dev/null", path) == 0);
    n = collect(installed, lines, 8);
    CHECK(n == 6 && strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 0))") == 0);
    unlink(path);

    /* ufw's settings gone, nft there but its service not enabled, and IPv6
     * on loopback only: nftables is left out, ufw cannot be read. */
    snprintf(path, sizeof path, "%s/etc/ufw/ufw.conf", root);
    unlink(path);
    snprintf(path, sizeof path, "%s/etc/systemd/system/sysinit.target.wants/nftables.service", root);
    unlink(path);
    put("/proc/net/if_inet6", "00000000000000000000000000000001 01 80 10 80       lo\n");
    n = collect(installed, lines, 8);
    CHECK(n == 5);
    if (n == 5) {
        CHECK(strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 2) (ipv6 0) (unit 1))") == 0);
        CHECK(strcmp(lines[4], "(fw-end (programs 1) (ipv6-used 0))") == 0);
    }

    /* firewalld, enabled; and nothing to read about the network. */
    put("/etc/systemd/system/multi-user.target.wants/firewalld.service", "");
    snprintf(path, sizeof path, "%s/proc/net/tcp", root);
    unlink(path);
    int only_firewalld[GAUDIT_FW_PROGRAM_COUNT] = { 0, 1, 0 };
    n = collect(only_firewalld, lines, 8);
    CHECK(n == 4);
    if (n == 4) {
        CHECK(strcmp(lines[0], "(fw-program (id \"firewalld\") (installed 1) (on 1) (ipv6 2) (unit 2))") == 0);
        CHECK(strcmp(lines[2], "(fw-listening (status 1) (services 0) (own 0) (ssh 0))") == 0);
    }

    /* A tool's or a service's file owned by the user, not by root as a
     * package installs it: not taken for one. */
    put("/usr/share/applications/gufw.desktop", "[Desktop Entry]\n");
    put("/etc/ufw/applications.d/kdeconnect", "[KDEConnect]\n");
    n = collect(only_firewalld, lines, 8);
    CHECK(n == 4);
    for (int i = 0; i < n; i++)
        CHECK(strncmp(lines[i], "(fw-tool", 8) != 0 && strncmp(lines[i], "(fw-service", 11) != 0);

    /* Places (gaudit-netguard): the state and the public list, as the
     * collection turns them into lines. */
    {
        char *text = NULL;
        size_t tlen = 0;
        FILE *f = open_memstream(&text, &tlen);
        const char *pub =
            "(place (id \"397cf264\") (home 1) (open 1) (medium 1) (added 1796644207))\n"
            "(place (id \"0b0b0b0b\") (home 0) (open 0) (medium 2) (added 1796000000) (ssid \"cafe\"))\n";
        const char *state = "(netguard (ok 1) (open 1) (pending 0) (event \"check\") (place \"known\") "
                            "(index 0) (id \"397cf264\") (diff 0) (time 1796644207))\n";
        CHECK(gaudit_firewall_places_emit(pub, state, 1, 0, NULL, NULL, 1796644207LL + 3 * 86400, f) == 0);
        fclose(f);
        CHECK(text != NULL && strcmp(text,
              "(fw-netguard (on 1) (battery 1) (state 1) (ok 1) (open 1) (pending 0) (place 2) (id \"397cf264\") (undo 0))\n"
              "(fw-place (id \"397cf264\") (home 1) (open 1) (medium 1) (here 1) (days 3) (name \"\") (ssid \"\"))\n"
              "(fw-place (id \"0b0b0b0b\") (home 0) (open 0) (medium 2) (here 0) (days 10) (name \"\") (ssid \"cafe\"))\n") == 0);
        free(text);
        /* The user's name for a place, and the network's own beside it: as
         * read now where the computer is, else as on the list; a name that
         * may not be kept, none. */
        text = NULL;
        f = open_memstream(&text, &tlen);
        CHECK(gaudit_firewall_places_emit(pub, state, 1, 0, "0b0b0b0b Kontoret\nzzzzzzzz Bad\n", "home net",
                                          1796644207LL + 3 * 86400, f) == 0);
        fclose(f);
        CHECK(text != NULL && strstr(text, "(id \"397cf264\") (home 1) (open 1) (medium 1) (here 1) (days 3) "
                                           "(name \"\") (ssid \"home net\")") != NULL
              && strstr(text, "(id \"0b0b0b0b\") (home 0) (open 0) (medium 2) (here 0) (days 10) "
                              "(name \"Kontoret\") (ssid \"cafe\")") != NULL);
        free(text);
        text = NULL;
        f = open_memstream(&text, &tlen);
        CHECK(gaudit_firewall_places_emit(pub, state, 1, 0, "397cf264 Hjemme\n", "home net",
                                          1796644207LL + 3 * 86400, f) == 0);
        fclose(f);
        CHECK(text != NULL && strstr(text, "(name \"Hjemme\") (ssid \"home net\")") != NULL);
        free(text);
        /* Each line read back strictly. */
        gaudit_fw_netguard g;
        gaudit_fw_place pl;
        CHECK(gaudit_fw_parse_netguard("(fw-netguard (on 1) (battery 0) (state 1) (ok 1) (open 0) (pending 0) (place 3) (id \"\") (undo 0))", &g) == 0
              && g.on == 1 && g.place == 3);
        CHECK(gaudit_fw_parse_netguard("(fw-netguard (on 1) (battery 0) (state 1) (ok 1) (open 0) (pending 0) (place 4) (id \"\") (undo 0))", &g) == -1);
        CHECK(gaudit_fw_parse_netguard("(fw-netguard (on 1) (battery 0) (state 1) (ok 1) (open 0) (pending 0) (place 2) (id \"XYZ\") (undo 0))", &g) == -1);
        CHECK(gaudit_fw_parse_place("(fw-place (id \"397cf264\") (home 1) (open 1) (medium 1) (here 1) (days 3) (name \"Kontoret på Ås\") (ssid \"home net\"))", &pl) == 0
              && strcmp(pl.ssid, "home net") == 0 && pl.here == 1 && pl.days == 3 && strcmp(pl.name, "Kontoret på Ås") == 0);
        CHECK(gaudit_fw_parse_place("(fw-place (id \"397cf264\") (home 1) (open 1) (medium 1) (here 1) (days 3) (name \" padded\") (ssid \"\"))", &pl) == -1);
        CHECK(gaudit_fw_parse_place("(fw-place (id \"397cf264\") (home 1) (open 1) (medium 1) (here 1) (days 3) (name \"\") (ssid \" padded\"))", &pl) == -1);
        CHECK(gaudit_fw_parse_place("(fw-place (id \"\") (home 1) (open 1) (medium 1) (here 1) (days 3))", &pl) == -1);

        /* A full line (with the router) in the public file spoils the list:
         * only the state line comes out. */
        text = NULL;
        f = open_memstream(&text, &tlen);
        const char *full = "(place (id \"397cf264\") (home 1) (open 1) (medium 1) (added 5) "
                           "(gateway \"10.0.0.138\") (mac \"00:00:5e:00:53:27\") (range \"10.0.0.0/24\") (ssid \"\"))\n";
        CHECK(gaudit_firewall_places_emit(full, NULL, 0, 0, NULL, NULL, 10, f) == 0);
        fclose(f);
        CHECK(text != NULL && strncmp(text, "(fw-netguard (on 1) (battery 0) (state 0)", 41) == 0
              && strstr(text, "fw-place") == NULL && strstr(text, "10.0.0") == NULL);
        free(text);
        /* Off: one line, and nothing of any list. */
        text = NULL;
        f = open_memstream(&text, &tlen);
        CHECK(gaudit_firewall_places_emit(NULL, state, 0, 1, NULL, NULL, 10, f) == 0);
        fclose(f);
        CHECK(text != NULL && strcmp(text, "(fw-netguard (on 0) (battery 0) (state 0) (ok 1) (open 0) (pending 0) (place 0) (id \"\") (undo 1))\n") == 0);
        free(text);
    }

    /* The tool, service and network lines. */
    char value[64];
    CHECK(gaudit_fw_format_item("fw-tool", "gufw", buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(fw-tool (id \"gufw\"))\n") == 0);
    CHECK(gaudit_fw_parse_item(buf, value, sizeof value) != NULL && strcmp(value, "gufw") == 0);
    CHECK(gaudit_fw_format_item("fw-service", "telnet", buf, sizeof buf) == -1);
    CHECK(gaudit_fw_format_item("fw-lan", "0.0.0.0/0", buf, sizeof buf) == -1);
    CHECK(gaudit_fw_format_item("fw-lan", "fd00:1:2::/64", buf, sizeof buf) == 0);
    CHECK(strcmp(gaudit_fw_parse_item(buf, value, sizeof value), "fw-lan") == 0
          && strcmp(value, "fd00:1:2::/64") == 0);
    CHECK(gaudit_fw_parse_item("(fw-lan (net \"10.0.0.0\"))", value, sizeof value) == NULL);
    CHECK(gaudit_fw_parse_item("(fw-service (id \"ssh\")) x", value, sizeof value) == NULL);

    /* The local networks: those reached directly on an interface with a
     * default route, not a container's bridge; IPv6 only when asked. */
    put("/proc/net/route",
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
        "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n");
    put("/proc/net/ipv6_route",
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003   wlp2s0\n"
        "fd000001000200000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001   wlp2s0\n"
        "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001   wlp2s0\n"
        "ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001   wlp2s0\n"
        "fd000009000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001  docker0\n");
    char proc[128], nets[GAUDIT_LAN_MAX][GAUDIT_LAN_NET_MAX];
    snprintf(proc, sizeof proc, "%s/proc", root);
    int nn = gaudit_lan_nets(proc, 0, nets, GAUDIT_LAN_MAX);
    CHECK(nn == 1 && strcmp(nets[0], "192.168.1.0/24") == 0);
    nn = gaudit_lan_nets(proc, 1, nets, GAUDIT_LAN_MAX);
    CHECK(nn == 3);
    if (nn == 3)
        CHECK(strcmp(nets[1], "fd00:1:2::/64") == 0 && strcmp(nets[2], "fe80::/10") == 0);
    for (int i = 0; i < nn; i++)
        CHECK(gaudit_lan_plain_net(nets[i]));
    /* Offline: no default route, no network to let anything in from. */
    put("/proc/net/route",
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n");
    put("/proc/net/ipv6_route", "");
    CHECK(gaudit_lan_nets(proc, 1, nets, GAUDIT_LAN_MAX) == 0);

    /* Bridges and forwarding (John, 2026-12-07): the line format. */
    gaudit_fw_bridge br = { .name = "br0", .physical = 1, .guests = 2, .nf = 0 }, brb;
    CHECK(gaudit_fw_format_bridge(&br, buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(fw-bridge (name \"br0\") (physical 1) (guests 2) (nf 0))\n") == 0);
    CHECK(gaudit_fw_parse_bridge(buf, &brb) == 0 && strcmp(brb.name, "br0") == 0 && brb.physical == 1
          && brb.guests == 2 && brb.nf == 0);
    CHECK(gaudit_fw_parse_bridge("(fw-bridge (name \"a b\") (physical 0) (guests 0) (nf 0))", &brb) == -1);
    CHECK(gaudit_fw_parse_bridge("(fw-bridge (name \"../x\") (physical 0) (guests 0) (nf 0))", &brb) == -1);
    CHECK(gaudit_fw_parse_bridge("(fw-bridge (name \"br0\") (physical 0) (guests 0) (nf 3))", &brb) == -1);
    CHECK(gaudit_fw_parse_bridge("(fw-bridge (name \"br0\") (physical 65) (guests 0) (nf 0))", &brb) == -1);
    CHECK(gaudit_fw_parse_bridge("(fw-bridge (name \"br0\") (physical 0) (guests 0))", &brb) == -1);
    CHECK(gaudit_fw_parse_bridge("(fw-bridge (name \"br0\") (physical 0) (guests 0) (nf 0)) x", &brb) == -1);
    CHECK(gaudit_fw_iface_plain("0123456789abcde") && !gaudit_fw_iface_plain("0123456789abcdef"));
    CHECK(!gaudit_fw_iface_plain("") && !gaudit_fw_iface_plain(".x") && !gaudit_fw_iface_plain("a/b"));
    gaudit_fw_forward fwd = { .v4 = 1, .v6 = 2 }, fwdb;
    CHECK(gaudit_fw_format_forward(&fwd, buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(fw-forward (v4 1) (v6 2))\n") == 0);
    CHECK(gaudit_fw_parse_forward(buf, &fwdb) == 0 && fwdb.v4 == 1 && fwdb.v6 == 2);
    CHECK(gaudit_fw_parse_forward("(fw-forward (v4 3) (v6 0))", &fwdb) == -1);

    /* The port line (John, 2026-12-07). */
    gaudit_fw_port po = { .port = 8080, .own = 1, .program = "python3", .service = "http-alt" }, pob;
    CHECK(gaudit_fw_format_port(&po, buf, sizeof buf) == 0);
    CHECK(strcmp(buf, "(fw-port (port 8080) (own 1) (program \"python3\") (service \"http-alt\"))\n") == 0);
    CHECK(gaudit_fw_parse_port(buf, &pob) == 0 && pob.port == 8080 && pob.own == 1
          && strcmp(pob.program, "python3") == 0 && strcmp(pob.service, "http-alt") == 0);
    CHECK(gaudit_fw_parse_port("(fw-port (port 22) (own 0) (program \"\") (service \"ssh\"))", &pob) == 0
          && pob.program[0] == '\0');
    CHECK(gaudit_fw_parse_port("(fw-port (port 0) (own 0) (program \"\") (service \"\"))", &pob) == -1);
    CHECK(gaudit_fw_parse_port("(fw-port (port 70000) (own 0) (program \"\") (service \"\"))", &pob) == -1);
    CHECK(gaudit_fw_parse_port("(fw-port (port 22) (own 2) (program \"\") (service \"\"))", &pob) == -1);
    CHECK(gaudit_fw_parse_port("(fw-port (port 22) (own 0) (program \"a b\") (service \"\"))", &pob) == -1);
    CHECK(gaudit_fw_parse_port("(fw-port (port 22) (own 0) (program \"\"))", &pob) == -1);
    gaudit_fw_port bad_port = { .port = 22, .program = "a;b" };
    CHECK(gaudit_fw_format_port(&bad_port, buf, sizeof buf) == -1);
    CHECK(gaudit_fw_name_plain("") && gaudit_fw_name_plain("sshd") && !gaudit_fw_name_plain("a/b"));

    /* The collection on a tree: a bridge with a card and a virtual machine's
     * tap, a bridge of its own with a container's veth, a bond that is
     * neither, and the bridge setting not loaded. */
    put("/sys/class/net/br0/bridge/stp_state", "0\n");
    put("/sys/class/net/br0/brif/eno1/x", "");
    put("/sys/class/net/br0/brif/vnet0/x", "");
    put("/sys/class/net/br0/brif/bond0/x", "");
    put("/sys/class/net/eno1/device/x", "");
    put("/sys/class/net/vnet0/tun_flags", "0x1002\n");
    put("/sys/class/net/bond0/bonding/mode", "x");
    put("/sys/class/net/docker0/bridge/stp_state", "0\n");
    put("/sys/class/net/docker0/brif/veth1a2b3c/x", "");
    put("/sys/class/net/docker0/brif/veth9/x", "");
    put("/sys/class/net/lo/x", "");
    put("/proc/sys/net/ipv4/ip_forward", "1\n");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
    char more[16][512];
    int m = collect(installed, more, 16);
    int saw_br0 = 0, saw_docker = 0, saw_forward = 0;
    for (int i = 0; i < m; i++) {
        if (strcmp(more[i], "(fw-bridge (name \"br0\") (physical 1) (guests 1) (nf 0))") == 0)
            saw_br0 = 1;
        if (strcmp(more[i], "(fw-bridge (name \"docker0\") (physical 0) (guests 2) (nf 0))") == 0)
            saw_docker = 1;
        if (strcmp(more[i], "(fw-forward (v4 1) (v6 0))") == 0)
            saw_forward = 1;
    }
    CHECK(saw_br0 && saw_docker && saw_forward);
    /* Sorted by name, before the closing lines. */
    CHECK(m >= 3 && strncmp(more[m - 1], "(fw-end", 7) == 0);
    /* The bridge setting on, and unreadable. */
    put("/proc/sys/net/bridge/bridge-nf-call-iptables", "1\n");
    m = collect(installed, more, 16);
    saw_br0 = 0;
    for (int i = 0; i < m; i++)
        if (strcmp(more[i], "(fw-bridge (name \"br0\") (physical 1) (guests 1) (nf 1))") == 0)
            saw_br0 = 1;
    CHECK(saw_br0);
    put("/proc/sys/net/bridge/bridge-nf-call-iptables", "maybe\n");
    m = collect(installed, more, 16);
    saw_br0 = 0;
    for (int i = 0; i < m; i++)
        if (strcmp(more[i], "(fw-bridge (name \"br0\") (physical 1) (guests 1) (nf 2))") == 0)
            saw_br0 = 1;
    CHECK(saw_br0);
    /* No forwarding files: no line, never a guess. */
    snprintf(path, sizeof path, "%s/proc/sys/net/ipv4/ip_forward", root);
    unlink(path);
    snprintf(path, sizeof path, "%s/proc/sys/net/ipv6/conf/all/forwarding", root);
    unlink(path);
    m = collect(installed, more, 16);
    for (int i = 0; i < m; i++)
        CHECK(strncmp(more[i], "(fw-forward", 11) != 0);

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", root);
    if (system(cmd) != 0)
        failures++;

    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
