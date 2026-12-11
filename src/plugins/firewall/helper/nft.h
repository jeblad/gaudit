/* SPDX-License-Identifier: GPL-3.0-only */
/* The nftables ruleset as the kernel holds it, read over netlink
 * (NETLINK_NETFILTER) without libnftnl, so the helper stays minimal. Needs
 * CAP_NET_ADMIN: the kernel refuses even reading the ruleset without it. */
#pragma once

#include <stddef.h>

typedef struct {
    unsigned tables;
    unsigned chains;
    unsigned input_chains;  /* base chains of type filter on the input hook (ip, ip6, inet) */
    unsigned input_drop;    /* ... of those, with policy drop */
    unsigned input_rules;   /* rules in those chains */
    unsigned rules;         /* rules in every chain */
    /* Whether incoming traffic of each family meets a chain that turns away
     * what no rule lets in (see gaudit_nft_finish), and how many input
     * chains were beyond what is remembered, so could not be judged. */
    unsigned ipv4;          /* 1 when filtered */
    unsigned ipv6;          /* 1 when filtered */
    unsigned unread;
    unsigned dnat;          /* rules that rewrite the destination (ip, ip6, inet), in any chain */
} gaudit_nft_summary;

/* 0 on success, -1 if the ruleset could not be read. */
int gaudit_nft_read(gaudit_nft_summary *out);

/* --- Parsing, exposed for tests ------------------------------------------ */

#define GAUDIT_NFT_MAX_INPUT 64
#define GAUDIT_NFT_NAME_MAX  256  /* NFT_NAME_MAXLEN */

typedef struct {
    gaudit_nft_summary sum;
    unsigned n_input;  /* input chains remembered, to count their rules */
    struct {
        unsigned char family;
        char table[GAUDIT_NFT_NAME_MAX];
        char chain[GAUDIT_NFT_NAME_MAX];
        unsigned char policy_drop;  /* the chain's policy is drop */
        unsigned char decided;      /* 0, or the first unconditional verdict: GAUDIT_NFT_DROP, _ACCEPT */
    } input[GAUDIT_NFT_MAX_INPUT];
} gaudit_nft_collect;

/* Feeds one received buffer of a dump reply for request type msg
 * (NFT_MSG_GETTABLE, _GETCHAIN or _GETRULE, dumped in that order) with
 * sequence number seq. 1 when the dump is done, 0 when more is to come,
 * -1 on an error reply or malformed data. */
int gaudit_nft_feed(gaudit_nft_collect *c, int msg, const void *buf, size_t len, unsigned seq);

#define GAUDIT_NFT_DROP   1  /* drop or reject: turned away */
#define GAUDIT_NFT_ACCEPT 2

/* After the rule dump: which families are filtered. A packet passes the
 * input hook only if every base chain on it lets it pass, so one chain
 * that turns away what no rule lets in covers its family (inet covers
 * both). Such a chain decides by its first unconditional verdict (drop,
 * reject or accept; a rule that only counts or logs on the way is still
 * unconditional), and by its policy when it has none: firewalld ends with
 * an unconditional reject under an accept policy, ufw has a drop policy,
 * and `-A INPUT -j ACCEPT` opens a chain whatever its policy. */
void gaudit_nft_finish(gaudit_nft_collect *c);
