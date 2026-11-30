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
    CHECK(n == 4);
    if (n == 4) {
        CHECK(strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 1))") == 0);
        CHECK(strcmp(lines[1], "(fw-program (id \"nftables\") (installed 1) (on 1) (ipv6 2) (unit 2))") == 0);
        CHECK(strcmp(lines[2], "(fw-listening (status 0) (services 1) (own 0) (ssh 1))") == 0);
        CHECK(strcmp(lines[3], "(fw-end (programs 2) (ipv6-used 1))") == 0);
    }

    /* ufw's service switched off, then masked (John, 2026-11-30): its own
     * setting still says on, but nothing starts it. */
    char path[512];
    snprintf(path, sizeof path, "%s/etc/systemd/system/multi-user.target.wants/ufw.service", root);
    unlink(path);
    n = collect(installed, lines, 8);
    CHECK(n == 4 && strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 0))") == 0);
    put("/etc/systemd/system/multi-user.target.wants/ufw.service", "");
    snprintf(path, sizeof path, "%s/etc/systemd/system/ufw.service", root);
    CHECK(symlink("/dev/null", path) == 0);
    n = collect(installed, lines, 8);
    CHECK(n == 4 && strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 1) (ipv6 0) (unit 0))") == 0);
    unlink(path);

    /* ufw's settings gone, nft there but its service not enabled, and IPv6
     * on loopback only: nftables is left out, ufw cannot be read. */
    snprintf(path, sizeof path, "%s/etc/ufw/ufw.conf", root);
    unlink(path);
    snprintf(path, sizeof path, "%s/etc/systemd/system/sysinit.target.wants/nftables.service", root);
    unlink(path);
    put("/proc/net/if_inet6", "00000000000000000000000000000001 01 80 10 80       lo\n");
    n = collect(installed, lines, 8);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(strcmp(lines[0], "(fw-program (id \"ufw\") (installed 1) (on 2) (ipv6 0) (unit 1))") == 0);
        CHECK(strcmp(lines[2], "(fw-end (programs 1) (ipv6-used 0))") == 0);
    }

    /* firewalld, enabled; and nothing to read about the network. */
    put("/etc/systemd/system/multi-user.target.wants/firewalld.service", "");
    snprintf(path, sizeof path, "%s/proc/net/tcp", root);
    unlink(path);
    int only_firewalld[GAUDIT_FW_PROGRAM_COUNT] = { 0, 1, 0 };
    n = collect(only_firewalld, lines, 8);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(strcmp(lines[0], "(fw-program (id \"firewalld\") (installed 1) (on 1) (ipv6 2) (unit 2))") == 0);
        CHECK(strcmp(lines[1], "(fw-listening (status 1) (services 0) (own 0) (ssh 0))") == 0);
    }

    /* A tool's or a service's file owned by the user, not by root as a
     * package installs it: not taken for one. */
    put("/usr/share/applications/gufw.desktop", "[Desktop Entry]\n");
    put("/etc/ufw/applications.d/kdeconnect", "[KDEConnect]\n");
    n = collect(only_firewalld, lines, 8);
    CHECK(n == 3);
    for (int i = 0; i < n; i++)
        CHECK(strncmp(lines[i], "(fw-tool", 8) != 0 && strncmp(lines[i], "(fw-service", 11) != 0);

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

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", root);
    if (system(cmd) != 0)
        failures++;

    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
