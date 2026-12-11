/* SPDX-License-Identifier: GPL-3.0-only */
/* What gaudit-netguard decides at each event, and the nftables table it
 * puts in place (John, 2026-12-07; "Places", AGENTS.md). Plain C, no
 * dependencies, so the root program, the setup page (which shows the table
 * before anything is written) and the tests share one text.
 *
 * Closed means a table of the program's own, `inet gaudit_netguard`, that
 * drops new connections coming in on the physical network interfaces: those
 * there now, and every name the usual patterns give (en*, eth*, wl*, ww*;
 * wl* covers wlan*), so an adapter plugged in later is closed from its
 * first packet.
 * Bridges for containers and virtual machines are left alone. Replies to
 * what the computer started, DHCP and DHCPv6 replies and IPv6 neighbor
 * discovery still come in. Open means the table is gone, and the
 * firewall's own rules decide. The table only ever tightens: a drop in it
 * is final whatever ufw says, and it touches nothing of ufw's (tried with
 * ufw on iptables-nft and on iptables-legacy, 2026-12-07).
 *
 * When to open: only at NetworkManager's `up`, and only when the place read
 * from the kernel is whole, known, and set to open. Every other event keeps
 * it open only while it already is and the place is still known and open;
 * otherwise it closes. Boot and sleep always close. A connection can fail
 * after `pre-up` without any `down` (seen on a real machine), so `pre-up`
 * never opens. */
#pragma once

#include <stddef.h>

#include "place.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GAUDIT_NG_TABLE "gaudit_netguard"

typedef enum {
    GAUDIT_NG_EV_BOOT = 0,      /* at boot, before the network */
    GAUDIT_NG_EV_SLEEP,         /* before suspend or hibernate */
    GAUDIT_NG_EV_UP,            /* NetworkManager: the connection is active */
    GAUDIT_NG_EV_PRE_UP,
    GAUDIT_NG_EV_DOWN,
    GAUDIT_NG_EV_PRE_DOWN,
    GAUDIT_NG_EV_DHCP4,
    GAUDIT_NG_EV_DHCP6,
    GAUDIT_NG_EV_CONNECTIVITY,
    GAUDIT_NG_EV_WAKE,          /* after suspend or hibernate */
    GAUDIT_NG_EV_CHECK,         /* after the list changed: decided as a wake */
    GAUDIT_NG_EV_COUNT
} gaudit_ng_event;

/* The event by the name NetworkManager's dispatcher gives ("up",
 * "pre-up", "dhcp4-change", ...), or "boot", "sleep" and "wake"; -1 for any other
 * name, which the program ignores. */
int gaudit_ng_event_parse(const char *name);
const char *gaudit_ng_event_name(int event);

typedef struct {
    int open;            /* 1: the table is to be gone, 0: in place */
    int known_open;      /* the place is known and set to open on the list */
    gaudit_place_match match;
} gaudit_ng_decision;

/* Decides. now is the place read at this event, list the known places,
 * was_open whether the table was gone before this event, router_fresh
 * whether the router answered an ARP request of the program's own just now
 * from the MAC in now (gaudit_ng_router_answers). A wake opens only with
 * router_fresh: the neighbor table is kept through a sleep, so what it says
 * right after a wake may be the network the computer fell asleep on. */
gaudit_ng_decision gaudit_ng_decide(int event, const gaudit_place *now,
                                    const gaudit_known_place *list, int n,
                                    int was_open, int router_fresh);

/* --- Asking the router itself, after a wake ------------------------------
 * One ARP request for the gateway on iface, sent from the interface's own
 * address, again every half second until an answer or timeout_ms. 1 when
 * the gateway answers from mac ("aa:bb:cc:dd:ee:ff"), 0 when it answers from
 * another MAC or not at all, -1 when it cannot be asked (an IPv6 gateway, no
 * IPv4 address on the interface, no rights). Root only (a packet socket). */
int gaudit_ng_router_answers(const char *iface, const char *gateway, const char *mac,
                             int timeout_ms);

/* The same request, but taking the first answer as it is: 1 with the MAC
 * the gateway answered from in mac_out (lower case), 0 for no answer, -1
 * when it cannot be asked. Used at up and wake to put a fresh answer in
 * the place's identity in place of what the kernel remembers. */
int gaudit_ng_router_mac(const char *iface, const char *gateway,
                         char mac_out[GAUDIT_PLACE_MAC_MAX], int timeout_ms);

/* Reads one ARP packet as a packet socket of type SOCK_DGRAM gives it (no
 * Ethernet header): 1 when it is a reply for Ethernet and IPv4 whose sender
 * is gateway (4 bytes, network order) and whose target is me, with the
 * sender's MAC in mac_out; 0 otherwise. Exposed for tests. */
int gaudit_ng_arp_reply(const unsigned char *pkt, size_t len, const unsigned char gateway[4],
                        const unsigned char me[4], unsigned char mac_out[6]);

/* Whether a name is one nft can be given as an interface: 1 to 15 bytes of
 * letters, digits, '-', '_' and '.', not starting with '.' or '-'. */
int gaudit_ng_iface_plain(const char *name);

/* Whether a usual pattern (en*, eth*, wl*, ww*) covers the name. */
int gaudit_ng_iface_covered(const char *name);

/* The text for `nft -f -` that puts the closed table in place, atomically
 * replacing one already there. extra holds the physical interfaces the
 * patterns do not cover (each checked with gaudit_ng_iface_plain; one that
 * is not plain makes it fail). The length written, or -1 when it does not
 * fit or a name is not plain. */
int gaudit_ng_close_text(const char *const *extra, int n_extra, char *buf, size_t len);

/* The text that removes the table, whether it is there or not. */
const char *gaudit_ng_open_text(void);

/* The physical interfaces under root/sys/class/net (those with a device
 * link) that the patterns do not cover, plain names only, at most max;
 * the number found. */
int gaudit_ng_physical_extra(const char *root, char names[][GAUDIT_PLACE_IFACE_MAX], int max);

/* --- How the system starts it ---------------------------------------------
 * Two system units and the dispatcher's links, written only when the user
 * switches the function on, and removed again when it is switched off.
 * program is the absolute path of gaudit-netguard (root's, never in a
 * build tree once installed). */
#define GAUDIT_NG_UNIT_BOOT   "gaudit-netguard-boot.service"
#define GAUDIT_NG_UNIT_SLEEP  "gaudit-netguard-sleep.service"
#define GAUDIT_NG_UNIT_WAKE   "gaudit-netguard-wake.service"
#define GAUDIT_NG_DISPATCHER  "90-gaudit-netguard"   /* in dispatcher.d, pre-up.d, pre-down.d */

/* At boot, before the network: like nftables.service, early and before
 * network-pre.target, so the table is in place before NetworkManager. */
int gaudit_ng_unit_boot_text(const char *program, char *buf, size_t len);
/* Before every sleep: sleep.target waits for it (tried on a real machine,
 * 2026-12-07); a oneshot that does not remain, so it runs again each time. */
int gaudit_ng_unit_sleep_text(const char *program, char *buf, size_t len);
/* After every sleep: after suspend.target and its kin, the usual way to run
 * something on resume; looks at the place again and may open it, but only
 * when the router answers anew. */
int gaudit_ng_unit_wake_text(const char *program, char *buf, size_t len);

/* --- The helper's commands for the list ---------------------------------
 *   netguard-place-add home|known open|closed
 *   netguard-place-remove <id>
 *   netguard-place-set <id> open|closed
 * The helper runs the installed gaudit-netguard with place:add, place:remove
 * or place:set and these arguments; the program reads the place itself.
 * Checked the same way by the orchestrator and the helper. */
int gaudit_ng_place_args_ok(const char *command, const char *const *args, size_t n);
/* The program's word for a command ("place:add"), and the action said in
 * the (conf ...) line ("add", "remove", "set"); NULL for any other. */
const char *gaudit_ng_place_program_op(const char *command);
const char *gaudit_ng_place_action(const char *command);

/* The list of known places, as the helper writes it to /etc/gaudit/places:
 * one place line each (gaudit_known_place_format), empty lines allowed.
 * Strict: any other line, more than max places, or a byte that ends the
 * text early makes the whole list -1, and the program then treats every
 * place as unknown. The number of places otherwise. */
int gaudit_ng_list_parse(const char *text, size_t len, gaudit_known_place *list, int max);

/* --- A connection waiting for its identity -------------------------------
 * After a wake NetworkManager may say a connection is up before DHCP for
 * IPv4 is done (seen on a real machine: up with only the IPv6 router, the
 * IPv4 address two seconds later at dhcp4-change), so the place cannot be
 * told at up. Such a connection is pending: up or wake ended closed with
 * the place unsure, or known and set to open (the router did not answer
 * anew). While it is pending, dhcp4-change, dhcp6-change
 * and connectivity-change are decided as a wake (the router asked anew, and
 * only its answer opens); down, pre-down, sleep and boot end it. */

/* The event to decide by. */
int gaudit_ng_effective_event(int event, int pending);
/* Whether the connection is pending after this event and decision. */
int gaudit_ng_pending_after(int event, int pending, const gaudit_ng_decision *d);

/* The state file under /run/gaudit, one line:
 *   (netguard (ok 0|1) (open 0|1) (pending 0|1) (event "up")
 *             (place "unsure"|"unknown"|"known"|"lookalike") (index N) (id "a3f9c2d1")
 *             (diff N) (time N))
 * for the companion that tells the user and for the page, which marks the
 * place the computer is at by its id (from the public list; "" when the
 * place is none on the list); ok 0 when the table could not be put in place
 * or removed as decided (nft missing or refusing), and open then says what
 * was meant. The length, or -1. */
int gaudit_ng_state_format(const gaudit_ng_decision *d, int ok, int pending, int event,
                           const char *id, long long time, char *buf, size_t len);

/* The state line read back, strictly (the Firewall collection reads it as
 * the user). 0, or -1 when the line is not exactly such a line. */
typedef struct {
    int ok, open, pending;
    int event;                     /* gaudit_ng_event */
    int place;                     /* gaudit_place_state */
    int index;
    char id[GAUDIT_PLACE_ID_MAX];  /* "" for none */
    unsigned diff;
    long long time;
} gaudit_ng_state;
int gaudit_ng_state_parse(const char *line, gaudit_ng_state *out);

#ifdef __cplusplus
}
#endif
