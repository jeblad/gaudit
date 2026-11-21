/* SPDX-License-Identifier: GPL-3.0-only */
/* The local networks this computer is on, from the kernel's routes: what
 * a service is let in from on the Firewall's setup page, never from
 * anywhere (John, 2026-11-21). Plain C, no dependencies: compiled into the
 * helper (which works them out itself and accepts only one of them), the
 * orchestrator and the GUI.
 *
 * The networks are those reached directly (no gateway) on an interface
 * that carries a default route, so a computer's own LAN, not every bridge
 * a container or virtual machine set up: IPv4 from /proc/net/route, IPv6
 * from /proc/net/ipv6_route (on-link prefixes, without multicast and host
 * routes), and fe80::/10, link-local, on such an interface with IPv6. */
#pragma once

#include <stddef.h>

#define GAUDIT_LAN_NET_MAX 48   /* "ffff:ffff:...:ffff/128" fits */
#define GAUDIT_LAN_MAX     8

/* The networks into nets (each "192.168.1.0/24" or "fd00:1:2::/64"), at
 * most max; proc is "/proc" outside tests. The number found, 0 when the
 * computer is on no network with a way out. IPv6 only when ipv6. */
int gaudit_lan_nets(const char *proc, int ipv6, char nets[][GAUDIT_LAN_NET_MAX], int max);

/* Whether net is written as gaudit_lan_nets writes them: an address in
 * its usual form and a prefix length, nothing else. 1 yes, 0 no. */
int gaudit_lan_plain_net(const char *net);
