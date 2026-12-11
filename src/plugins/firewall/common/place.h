/* SPDX-License-Identifier: GPL-3.0-only */
/* Which network the computer is on, as a fingerprint, and the list of
 * places the user has chosen to know (John, 2026-12-07; the readable part
 * of "Places", AGENTS.md). Plain C, no dependencies, so the root program
 * that closes the network and the user's side can share it. Everything is
 * read from /proc and /sys (the root is "" outside tests), never by running
 * a tool, and nothing is changed.
 *
 * The identity of a place is the router's MAC, the router's address and the
 * address range: the same on cable and wifi, tried on a real machine
 * (2026-12-07). The SSID, the DHCP domain and the access point's address are
 * not part of it: the access point changes with the mesh node, a wired
 * network has no SSID, and a name can be sent out by anyone. The SSID is
 * kept as a name to compare, when something else can read it (/proc and /sys
 * do not hold it), and "recognized" is never "proved": the bundle holds
 * against chance, not against someone who copies the router.
 *
 * Where each part comes from: the gateway from the IPv4 default route (the
 * one with the lowest metric), else the IPv6 default route; its MAC from
 * /proc/net/arp for IPv4, else from the router's IPv6 link-local address
 * when that holds the MAC in the usual way (EUI-64: ff:fe in the middle),
 * which is only a fact about the address and said so (mac_source); the
 * range from the connected route that holds the gateway. A part that cannot
 * be found is empty, never guessed, and the place then cannot be told from
 * another with certainty. */
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GAUDIT_PLACE_IFACE_MAX  16
#define GAUDIT_PLACE_ADDR_MAX   48   /* an IPv6 address or "a.b.c.d" */
#define GAUDIT_PLACE_MAC_MAX    18   /* "aa:bb:cc:dd:ee:ff" */
#define GAUDIT_PLACE_RANGE_MAX  48
#define GAUDIT_PLACE_SSID_MAX   33   /* 32 bytes and the end */
#define GAUDIT_PLACE_ID_MAX     9    /* 8 hex digits and the end */
#define GAUDIT_PLACE_LIST_MAX   16

typedef enum { GAUDIT_MEDIUM_OTHER = 0, GAUDIT_MEDIUM_WIRED, GAUDIT_MEDIUM_WIRELESS } gaudit_medium;
/* ASKED: the router answered an ARP request of gaudit-netguard's own just
 * now (netguard.c); never set by gaudit_place_read. */
typedef enum { GAUDIT_MAC_NONE = 0, GAUDIT_MAC_NEIGHBOR, GAUDIT_MAC_FROM_ADDRESS, GAUDIT_MAC_ASKED } gaudit_mac_source;

typedef struct {
    int found;                          /* a default route was found */
    char iface[GAUDIT_PLACE_IFACE_MAX];
    int medium;                         /* gaudit_medium */
    char gateway[GAUDIT_PLACE_ADDR_MAX];
    char mac[GAUDIT_PLACE_MAC_MAX];     /* lower case, "" when not found */
    int mac_source;                     /* gaudit_mac_source */
    char range[GAUDIT_PLACE_RANGE_MAX]; /* "10.0.0.0/24", "" when not found */
    char ssid[GAUDIT_PLACE_SSID_MAX];   /* "" when not read (not from /proc or /sys) */
} gaudit_place;

/* Reads the place the computer is on; 0 on success, also with nothing found
 * (out->found 0), -1 only on bad arguments. The SSID is asked of the kernel
 * only when root is "" (the real system) and the default route's interface
 * is wireless; a test tree has none. */
int gaudit_place_read(const char *root, gaudit_place *out);

/* --- The SSID, over nl80211 ---------------------------------------------
 * Not in /proc or /sys, so asked of the kernel over generic netlink (what
 * iw does), as an ordinary user, with no library and no NetworkManager:
 * the kernel lists the wireless interfaces and the SSID each is
 * associated with (tried on a real machine, 2026-12-07: "home net" while
 * connected; no SSID with wifi off, and no error). Only the SSID of the
 * interface that holds the default route is taken, so a wifi connection
 * that is not the one in use never gives a wired place a name. An SSID
 * with a quote, a backslash or a control byte cannot be kept in the list
 * (see the line format), so it is left empty, as one that was not read. */
#define GAUDIT_SSID_IFACE_MAX 16

typedef struct {
    char iface[GAUDIT_SSID_IFACE_MAX];  /* the interface asked about */
    int found;                          /* it was in the list */
    int has_ssid;                       /* ... and associated */
    unsigned char ssid[32];
    size_t ssid_len;
} gaudit_ssid_scan;

/* Feeds one received buffer of the reply to NL80211_CMD_GET_INTERFACE (a
 * dump) with sequence number seq. 1 when the dump is done, 0 when more is
 * to come, -1 on an error reply or malformed data. scan->iface is set by
 * the caller. Exposed for tests. */
int gaudit_ssid_feed(gaudit_ssid_scan *scan, const void *buf, size_t len, unsigned seq);

/* The same for the reply to NL80211_CMD_GET_SCAN: the name the access point
 * the interface is connected to sends out. Asked when the interface itself
 * says none: seen with a phone's hotspot, connected and working, whose name
 * was not in the interface's answer (2026-12-11). A hidden name (none, or
 * only zero bytes) is no name. Only has_ssid, ssid and ssid_len are set. */
int gaudit_ssid_bss_feed(gaudit_ssid_scan *scan, const void *buf, size_t len, unsigned seq);

/* Asks the kernel; ssid gets the SSID of iface, "" when it has none or the
 * text cannot be kept. 0 when the kernel answered (also for no SSID), -1
 * when it could not be asked (no wireless support, no socket). */
int gaudit_ssid_read(const char *iface, char ssid[GAUDIT_PLACE_SSID_MAX]);

/* Whether the identity is whole: gateway, MAC and range all found. */
int gaudit_place_complete(const gaudit_place *p);

/* --- The list of places the user knows ------------------------------------ */

typedef struct {
    char id[GAUDIT_PLACE_ID_MAX];       /* random, made when added: says nothing of the place */
    int home;                           /* 1 home, 0 another known place */
    int open;                           /* 1 open for what the firewall's rules say, 0 closed */
    int medium;                         /* gaudit_medium, as read when added */
    long long added;                    /* when it was added, seconds since 1970 */
    char gateway[GAUDIT_PLACE_ADDR_MAX];
    char mac[GAUDIT_PLACE_MAC_MAX];
    char range[GAUDIT_PLACE_RANGE_MAX];
    char ssid[GAUDIT_PLACE_SSID_MAX];
} gaudit_known_place;

/* Two files, both written only by root (John, 2026-12-07):
 *
 *   /etc/gaudit/places         0600, root only: the whole fingerprint, the
 *                              only file gaudit-netguard decides by
 *     (place (id "a3f9c2d1") (home 1) (open 1) (medium 2) (added 1796641782)
 *            (gateway "10.0.0.138") (mac "00:00:5e:00:53:27") (range "10.0.0.0/24")
 *            (ssid "home net"))
 *
 *   /etc/gaudit/places.public  0644, for the page: what it needs to show and
 *                              choose a place: the network's name over the
 *                              air (John, 2026-12-11), so every account
 *                              can read those, but no router, address or
 *                              range; made from the first, never read to
 *                              decide anything
 *     (place (id "a3f9c2d1") (home 1) (open 1) (medium 2) (added 1796641782)
 *            (ssid "home net"))
 *
 * One line each, with its newline. The id is 8 lower-case hex digits; an
 * SSID is text without quote, backslash or control bytes, in valid UTF-8;
 * the rest are plain addresses and numbers. 0, or -1 when something is out
 * of range or does not fit. */
int gaudit_known_place_format(const gaudit_known_place *k, char *buf, size_t len);
int gaudit_known_place_parse(const char *line, gaudit_known_place *out);
/* The public line; parsing fills id, home, open, medium, added and
 * ssid only. */
int gaudit_public_place_format(const gaudit_known_place *k, char *buf, size_t len);
int gaudit_public_place_parse(const char *line, gaudit_known_place *out);
/* Whether an id is 8 lower-case hex digits. */
int gaudit_place_id_plain(const char *id);

/* Whether the place now is one of the known (see gaudit_place_classify). */
typedef enum {
    GAUDIT_PLACE_UNSURE = 0,   /* the identity could not be read whole: treated as unknown */
    GAUDIT_PLACE_UNKNOWN,      /* not on the list; with GAUDIT_DIFF_SSID, its router is */
    GAUDIT_PLACE_KNOWN,        /* the same router, reached the same way, as a place on the list */
    GAUDIT_PLACE_LOOKALIKE     /* resembles one on the list but something does not add up */
} gaudit_place_state;

/* What differs between the place now and a known one. */
#define GAUDIT_DIFF_MAC     1
#define GAUDIT_DIFF_GATEWAY 2
#define GAUDIT_DIFF_RANGE   4
#define GAUDIT_DIFF_SSID    8   /* another name, or cable against wireless */

typedef struct {
    int state;                 /* gaudit_place_state */
    int index;                 /* the place on the list, -1 for none */
    unsigned diff;             /* GAUDIT_DIFF_*, for a lookalike; GAUDIT_DIFF_SSID alone, with UNKNOWN,
                                * when the router is on the list but not reached this way */
} gaudit_place_match;

/* Classifies. An incomplete identity is UNSURE, whatever the list says. A
 * place is a router and the way it is reached (John, 2026-12-11): KNOWN
 * when MAC, gateway and range are equal and it is the same SSID, or cable
 * both times. So two networks from one box are two places, and a place
 * added by cable never opens for a wireless network that copies the
 * router's MAC. A router on the list reached another way is UNKNOWN with
 * GAUDIT_DIFF_SSID, so the user can be told which it is. Wireless with the
 * name not readable now, at a router whose networks have names on the list,
 * is UNSURE, and a wireless network without a readable name is never KNOWN. It is a LOOKALIKE when the SSID is equal and
 * known on both sides but the identity differs (the false hotspot), or when
 * the router's MAC is equal but the address or range is not (the same
 * router set up differently). The range and gateway address alone are
 * never taken as resemblance: 10.0.0.0/24 behind 10.0.0.1 is what many
 * strangers' routers hand out, so a place that only shares those is
 * UNKNOWN. A replaced router at a place without a readable SSID is
 * UNKNOWN too, and the user is asked.
 * A place on the list whose gateway is of another address family than the
 * one read now (IPv4 against IPv6) is not compared; with nothing else
 * matching, the answer is then UNSURE, not UNKNOWN.
 * Several matches: the first KNOWN, else the first LOOKALIKE by its name,
 * else the router reached another way, else the first other LOOKALIKE. */
gaudit_place_match gaudit_place_classify(const gaudit_place *now, const gaudit_known_place *list, int n);

/* Whether the router is reached the same way: by cable both times, or by the
 * same SSID. Two names that could not be read are not the same name. */
int gaudit_place_same_way(const gaudit_place *now, const gaudit_known_place *k);

/* The checks the lines and the reader use. */
int gaudit_place_mac_plain(const char *mac);   /* "aa:bb:cc:dd:ee:ff", lower case */
int gaudit_place_text_plain(const char *s, size_t max);  /* see above; max bytes, without the end */

#ifdef __cplusplus
}
#endif
