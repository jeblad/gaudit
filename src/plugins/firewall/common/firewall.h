/* SPDX-License-Identifier: GPL-3.0-only */
/* The Firewall collection's lines, between orchestrator and GUI
 * ("gaudit-orchestrator firewall quick"), parsed strictly on the receiving
 * side:
 *
 *   (fw-program (id "ufw"|"firewalld"|"nftables") (installed 0|1) (on S) (ipv6 S) (unit 0|1|2))
 *                                                        one per program, in table order
 *   (fw-tool (id "gufw"|"firewall-config"|"plasma-firewall"))   one per tool installed
 *   (fw-service (id "ssh"|"kdeconnect"|"gsconnect"|"syncthing"))   one per service found
 *   (fw-lan (net "192.168.1.0/24"))                       one per local network (lan.h)
 *   (fw-bridge (name "br0") (physical N) (guests N) (nf 0|1|2))   one per bridge, at most 8
 *   (fw-forward (v4 0|1|2) (v6 0|1|2))                    when either can be read
 *   (fw-port (port N) (own 0|1) (program "x") (service "y"))   one per listening port, at most 32
 *   (fw-netguard (on 0|1) (battery 0|1) (state 0|1) (ok 0|1) (open 0|1) (pending 0|1)
 *                (place N) (id "a3f9c2d1"))                 once
 *   (fw-place (id "a3f9c2d1") (home 0|1) (open 0|1) (medium 0|1|2) (here 0|1) (days N)
 *             (name "..."|""))
 *       the name the user gave the place (place-names.h), else, where the
 *       computer is now, the network's name over the air; "" for none
 *                                                        one per place, at most 16
 *   (fw-listening (status 0|1) (services N) (own N) (ssh 0|1))
 *   (fw-end (programs N) (ipv6-used 0|1))                last
 *
 * on: whether the program's own settings switch it on at start-up (ufw:
 * ENABLED in /etc/ufw/ufw.conf; firewalld and nftables: their unit
 * enabled), 0 no, 1 yes, 2 could not be read. This is how it is set up,
 * not what the kernel holds: the rules themselves need the administrator
 * (the helper's check, whose (firewall ...) line joins the collection at
 * the Normal level). ipv6: ufw's IPV6 in /etc/default/ufw, 0 no, 1 yes,
 * 2 could not be read or not ufw. status: 0 known, 1 could not be found
 * out; ssh: something listens on port 22, SSH's, from the network.
 * ipv6-used: the computer has an IPv6 address besides loopback.
 *
 * A tool is a graphical firewall program, found by its desktop file in
 * /usr/share/applications (gufw.desktop, firewall-config.desktop,
 * kcm_firewall.desktop; checked in Ubuntu 26.04's packages): the setup
 * page then leaves the setting up to it. A service is one there is reason
 * to believe the user needs let in from the local network, found by what
 * its package installs, owned by root (never the user's files or PATH):
 * ssh, openssh-server's ufw profile and its service or socket enabled;
 * kdeconnect and syncthing, their ufw profiles; gsconnect, its GNOME Shell
 * extension's folder. The networks are worked out as the user here, for
 * the page; the helper works them out again itself. IPv6 networks only
 * when ufw's IPv6 setting is on.
 *
 * A bridge (John, 2026-12-07) is a device with a /sys/class/net/<name>/bridge
 * folder. Its ports are in brif/: physical counts those with a device
 * link (a network card, wifi included), guests those without one that are
 * made for a virtual machine or a container (a tun/tap device, or a name
 * starting with vnet, tap or veth); other ports (a bond, a VLAN) are
 * neither. A bridge with a physical port puts its guests on the network
 * directly. nf is bridge-nf-call-iptables: 1 the bridged traffic passes
 * the firewall's forward rules, 0 it does not (also when the setting is
 * not there, since the module is not loaded), 2 not readable. forward is
 * ip_forward and IPv6's forwarding for all interfaces: 1 the computer
 * routes between networks, which Docker and libvirt switch on. Read as
 * the user from /sys and /proc only.
 *
 * A port (John, 2026-12-07) is a TCP port in LISTEN off loopback, each
 * once. own: a socket on it belongs to the user. program: what the user's
 * own process holding it is called (its comm), "" when none was found, and
 * only the user's processes can be looked into; service: the name the port
 * usually has in /etc/services, "" when it has none, a convention and not
 * proof of what listens. Both are plain names (letters, digits and
 * ._+:-, at most 31 bytes).
 *
 * Places (John, 2026-12-07; "Places", AGENTS.md): on, the function is
 * switched on (/etc/gaudit/places.public is there, root's); battery, the
 * computer has a battery of its own (a laptop, where it matters most);
 * state, gaudit-netguard's state file could be read; ok, open, pending and
 * place (gaudit_place_state: 0 unsure, 1 unknown, 2 known, 3 lookalike) and
 * id are what it last decided. A place is a line of the public list, never
 * the root-only one: no router, address, range or SSID ever reaches the
 * user's side; here, it is the known place the computer is at now (never a
 * lookalike's, whose id names the place it resembles); days, since it was
 * added. */
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    GAUDIT_FW_UFW = 0,
    GAUDIT_FW_FIREWALLD,
    GAUDIT_FW_NFTABLES,
    GAUDIT_FW_PROGRAM_COUNT
} gaudit_fw_program_id;

/* "ufw", "firewalld", "nftables"; NULL for anything else. */
const char *gaudit_fw_program_name(int id);
/* The id for a name, or -1. */
int gaudit_fw_program_find(const char *name);

typedef struct {
    int id;          /* gaudit_fw_program_id */
    int installed;
    int on;          /* 0, 1, 2 */
    int ipv6;        /* 0, 1, 2 */
    /* ufw's service starts with the computer (John, 2026-11-30): 1 wanted
     * by a target and not masked, 0 not, 2 not ufw. ufw's own setting can
     * say on while its service is off, and then nothing loads its rules. */
    int unit;
} gaudit_fw_program;

typedef struct {
    int status;      /* 0 known, 1 unknown */
    unsigned services;
    unsigned own;
    int ssh;
} gaudit_fw_listening;

/* The ids a tool and a service may have; NULL for anything else. */
const char *gaudit_fw_tool_name(int i);
const char *gaudit_fw_service_name(int i);
#define GAUDIT_FW_TOOL_COUNT    3
#define GAUDIT_FW_SERVICE_COUNT 4

/* (fw-tool (id ...)), (fw-service (id ...)) and (fw-lan (net ...)): the
 * kind is the line's head. id must be in its table, net plain (lan.h). */
int gaudit_fw_format_item(const char *head, const char *value, char *buf, size_t len);
/* The head ("fw-tool", "fw-service", "fw-lan") of such a line, its value
 * in value (len bytes); NULL when it is none of them. */
const char *gaudit_fw_parse_item(const char *line, char *value, size_t len);

typedef struct {
    unsigned programs;
    int ipv6_used;
} gaudit_fw_end;

#define GAUDIT_FW_BRIDGE_MAX 8
#define GAUDIT_FW_IFACE_MAX  16  /* a network device's name, with its end */

typedef struct {
    char name[GAUDIT_FW_IFACE_MAX];
    unsigned physical;
    unsigned guests;
    int nf;  /* 0, 1, 2 */
} gaudit_fw_bridge;

typedef struct {
    int v4;  /* 0, 1, 2 */
    int v6;
} gaudit_fw_forward;

/* Whether name can be a network device's: letters, digits, '.', '_', '-',
 * 1 to 15 bytes, not starting with a dot. */
int gaudit_fw_iface_plain(const char *name);
int gaudit_fw_format_bridge(const gaudit_fw_bridge *b, char *buf, size_t len);
int gaudit_fw_parse_bridge(const char *line, gaudit_fw_bridge *out);
int gaudit_fw_format_forward(const gaudit_fw_forward *f, char *buf, size_t len);
int gaudit_fw_parse_forward(const char *line, gaudit_fw_forward *out);

#define GAUDIT_FW_PORT_MAX 32
#define GAUDIT_FW_NAME_MAX 32

typedef struct {
    unsigned port;
    int own;
    char program[GAUDIT_FW_NAME_MAX];
    char service[GAUDIT_FW_NAME_MAX];
} gaudit_fw_port;

/* A name in a port line: empty, or plain (see above). */
int gaudit_fw_name_plain(const char *name);
int gaudit_fw_format_port(const gaudit_fw_port *p, char *buf, size_t len);
int gaudit_fw_parse_port(const char *line, gaudit_fw_port *out);

typedef struct {
    int on, battery, state, ok, open, pending, place;
    char id[9];
    int undo;  /* off, and the places as they were can be put back */
} gaudit_fw_netguard;

typedef struct {
    char id[9];
    int home, open, medium, here;
    long long days;
    char name[65];   /* the user's; "" for none, else as gaudit_place_name_ok */
    char ssid[65];   /* the network's over the air, where known; the same rules */
} gaudit_fw_place;

#define GAUDIT_FW_PLACE_MAX 16

int gaudit_fw_format_netguard(const gaudit_fw_netguard *g, char *buf, size_t len);
int gaudit_fw_parse_netguard(const char *line, gaudit_fw_netguard *out);
int gaudit_fw_format_place(const gaudit_fw_place *p, char *buf, size_t len);
int gaudit_fw_parse_place(const char *line, gaudit_fw_place *out);

/* One line each, with its newline; 0, or -1 when out of range or it does
 * not fit. */
int gaudit_fw_format_program(const gaudit_fw_program *p, char *buf, size_t len);
int gaudit_fw_format_listening(const gaudit_fw_listening *l, char *buf, size_t len);
int gaudit_fw_format_end(const gaudit_fw_end *e, char *buf, size_t len);

/* Strict: 0 when line is exactly that kind of line, -1 otherwise. */
int gaudit_fw_parse_program(const char *line, gaudit_fw_program *out);
int gaudit_fw_parse_listening(const char *line, gaudit_fw_listening *out);
int gaudit_fw_parse_end(const char *line, gaudit_fw_end *out);

#ifdef __cplusplus
}
#endif
