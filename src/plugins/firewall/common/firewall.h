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
 * when ufw's IPv6 setting is on. */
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
