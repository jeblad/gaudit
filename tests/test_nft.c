/* SPDX-License-Identifier: GPL-3.0-only */
/* The helper's nftables reader: dump replies built by hand, as the kernel
 * sends them, and that reading the real ruleset fails closed without
 * CAP_NET_ADMIN. */
#include "nft.h"

#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <string.h>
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

/* A reply buffer being built: messages appended one after another. */
static char buf[8192] __attribute__((aligned(4)));
static size_t used;
static struct nlmsghdr *cur;

static void msg_begin(int type, int family, unsigned seq)
{
    cur = (struct nlmsghdr *)(buf + used);
    memset(cur, 0, NLMSG_LENGTH(sizeof(struct nfgenmsg)));
    cur->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    cur->nlmsg_type = (uint16_t)type;
    cur->nlmsg_seq = seq;
    struct nfgenmsg *g = NLMSG_DATA(cur);
    g->nfgen_family = (uint8_t)family;
    g->version = NFNETLINK_V0;
}

static struct nlattr *attr(int type, const void *data, size_t len)
{
    struct nlattr *a = (struct nlattr *)((char *)cur + NLMSG_ALIGN(cur->nlmsg_len));
    a->nla_type = (uint16_t)type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len > 0)
        memcpy((char *)a + NLA_HDRLEN, data, len);
    memset((char *)a + NLA_HDRLEN + len, 0, NLA_ALIGN(a->nla_len) - a->nla_len);
    cur->nlmsg_len = NLMSG_ALIGN(cur->nlmsg_len) + NLA_ALIGN(a->nla_len);
    return a;
}

static void attr_str(int type, const char *s)
{
    attr(type, s, strlen(s) + 1);
}

static void attr_u32(int type, unsigned v)
{
    uint32_t be = htonl(v);
    attr(type, &be, 4);
}

static void msg_end(void)
{
    used += NLMSG_ALIGN(cur->nlmsg_len);
}

static void done(unsigned seq)
{
    cur = (struct nlmsghdr *)(buf + used);
    memset(cur, 0, NLMSG_LENGTH(4));
    cur->nlmsg_len = NLMSG_LENGTH(4);
    cur->nlmsg_type = NLMSG_DONE;
    cur->nlmsg_seq = seq;
    used += NLMSG_ALIGN(cur->nlmsg_len);
}

#define NFT(t) ((NFNL_SUBSYS_NFTABLES << 8) | (t))

static void chain(int family, const char *table, const char *name, const char *type,
                  int hook, int policy, unsigned seq)
{
    msg_begin(NFT(NFT_MSG_NEWCHAIN), family, seq);
    attr_str(NFTA_CHAIN_TABLE, table);
    attr_str(NFTA_CHAIN_NAME, name);
    if (hook >= 0) {
        /* Nested: NFTA_CHAIN_HOOK holding NFTA_HOOK_HOOKNUM and _PRIORITY. */
        struct nlattr *h = attr(NFTA_CHAIN_HOOK | NLA_F_NESTED, NULL, 0);
        size_t start = cur->nlmsg_len;
        attr_u32(NFTA_HOOK_HOOKNUM, (unsigned)hook);
        attr_u32(NFTA_HOOK_PRIORITY, 0);
        h->nla_len = (uint16_t)(NLA_HDRLEN + (cur->nlmsg_len - start));
        attr_str(NFTA_CHAIN_TYPE, type);
    }
    if (policy >= 0)
        attr_u32(NFTA_CHAIN_POLICY, (unsigned)policy);
    msg_end();
}

/* Begins a nested attribute; nest_end closes it. */
static struct nlattr *nest(int type, size_t *start)
{
    struct nlattr *a = attr(type | NLA_F_NESTED, NULL, 0);
    *start = cur->nlmsg_len;
    return a;
}

static void nest_end(struct nlattr *a, size_t start)
{
    a->nla_len = (uint16_t)(NLA_HDRLEN + (cur->nlmsg_len - start));
}

/* Expressions as nft sends them: a list of elements, each with its name
 * and, for immediate, the verdict in a nested data attribute. */
enum { E_MATCH, E_COUNTER, E_ACCEPT, E_DROP, E_REJECT, E_JUMP, E_RETURN, E_DNAT, E_SNAT };

static void expr(int kind)
{
    static const char *const names[] = { "meta", "counter", "immediate", "immediate",
                                         "reject", "immediate", "immediate", "nat", "nat" };
    size_t s_elem, s_data;
    struct nlattr *elem = nest(NFTA_LIST_ELEM, &s_elem);
    attr_str(NFTA_EXPR_NAME, names[kind]);
    struct nlattr *data = nest(NFTA_EXPR_DATA, &s_data);
    if (kind == E_ACCEPT || kind == E_DROP || kind == E_JUMP || kind == E_RETURN) {
        size_t s_imm, s_verdict;
        attr_u32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        struct nlattr *imm = nest(NFTA_IMMEDIATE_DATA, &s_imm);
        struct nlattr *v = nest(NFTA_DATA_VERDICT, &s_verdict);
        int code = kind == E_ACCEPT ? NF_ACCEPT : kind == E_DROP ? NF_DROP
                 : kind == E_JUMP ? NFT_JUMP : NFT_RETURN;
        attr_u32(NFTA_VERDICT_CODE, (unsigned)code);
        if (kind == E_JUMP)
            attr_str(NFTA_VERDICT_CHAIN, "elsewhere");
        nest_end(v, s_verdict);
        nest_end(imm, s_imm);
    } else if (kind == E_DNAT || kind == E_SNAT) {
        attr_u32(NFTA_NAT_TYPE, kind == E_DNAT ? NFT_NAT_DNAT : NFT_NAT_SNAT);
        attr_u32(NFTA_NAT_FAMILY, NFPROTO_IPV4);
    } else if (kind == E_MATCH) {
        attr_u32(NFTA_META_KEY, NFT_META_IIF);
        attr_u32(NFTA_META_DREG, NFT_REG_1);
    }
    nest_end(data, s_data);
    nest_end(elem, s_elem);
}

/* A rule with up to three expressions (-1 ends the list). */
static void rule_x(int family, const char *table, const char *chain_name, unsigned seq,
                   int e1, int e2, int e3)
{
    msg_begin(NFT(NFT_MSG_NEWRULE), family, seq);
    attr_str(NFTA_RULE_TABLE, table);
    attr_str(NFTA_RULE_CHAIN, chain_name);
    if (e1 >= 0) {
        size_t start;
        struct nlattr *list = nest(NFTA_RULE_EXPRESSIONS, &start);
        expr(e1);
        if (e2 >= 0)
            expr(e2);
        if (e3 >= 0)
            expr(e3);
        nest_end(list, start);
    }
    msg_end();
}

static void rule(int family, const char *table, const char *chain_name, unsigned seq)
{
    rule_x(family, table, chain_name, seq, -1, -1, -1);
}

/* One ruleset from scratch: the input chains given, then their rules. */
static gaudit_nft_collect cov;

static void cov_begin(void)
{
    memset(&cov, 0, sizeof cov);
    used = 0;
}

static void cov_chains(void)
{
    done(2);
    CHECK(gaudit_nft_feed(&cov, NFT_MSG_GETCHAIN, buf, used, 2) == 1);
    used = 0;
}

static void cov_rules(void)
{
    done(3);
    CHECK(gaudit_nft_feed(&cov, NFT_MSG_GETRULE, buf, used, 3) == 1);
    gaudit_nft_finish(&cov);
}

int main(void)
{
    static gaudit_nft_collect c;
    memset(&c, 0, sizeof c);

    /* Tables. */
    used = 0;
    msg_begin(NFT(NFT_MSG_NEWTABLE), NFPROTO_IPV4, 1);
    attr_str(NFTA_TABLE_NAME, "filter");
    msg_end();
    msg_begin(NFT(NFT_MSG_NEWTABLE), NFPROTO_INET, 1);
    attr_str(NFTA_TABLE_NAME, "firewalld");
    msg_end();
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETTABLE, buf, used, 1) == 0);  /* more to come */
    used = 0;
    done(1);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETTABLE, buf, used, 1) == 1);
    CHECK(c.sum.tables == 2);

    /* Chains: what ufw (iptables-nft) and firewalld set up, plus some that
     * are not input filters. */
    used = 0;
    chain(NFPROTO_IPV4, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);     /* input, drop */
    chain(NFPROTO_INET, "firewalld", "filter_INPUT", "filter", NF_INET_LOCAL_IN, NF_ACCEPT, 2);
    chain(NFPROTO_IPV4, "filter", "FORWARD", "filter", NF_INET_FORWARD, NF_DROP, 2);
    chain(NFPROTO_IPV4, "nat", "INPUT", "nat", NF_INET_LOCAL_IN, NF_ACCEPT, 2);         /* nat, not filter */
    chain(NFPROTO_BRIDGE, "br", "in", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);          /* not ip */
    chain(NFPROTO_IPV4, "filter", "ufw-user-input", "", -1, -1, 2);                     /* regular chain */
    done(2);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETCHAIN, buf, used, 2) == 1);
    CHECK(c.sum.chains == 6);
    CHECK(c.sum.input_chains == 2);
    CHECK(c.sum.input_drop == 1);

    /* Rules: counted in every chain, and separately in the input chains. */
    used = 0;
    rule(NFPROTO_IPV4, "filter", "INPUT", 3);
    rule(NFPROTO_IPV4, "filter", "INPUT", 3);
    rule(NFPROTO_INET, "firewalld", "filter_INPUT", 3);
    rule(NFPROTO_IPV4, "filter", "ufw-user-input", 3);
    rule(NFPROTO_IPV6, "filter", "INPUT", 3);   /* other family: not the ip INPUT chain */
    done(3);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETRULE, buf, used, 3) == 1);
    CHECK(c.sum.rules == 5);
    CHECK(c.sum.input_rules == 3);

    /* Published ports: rules that rewrite the destination, in any chain of
     * ip, ip6 and inet; a source rewrite (masquerade) is not one. */
    used = 0;
    rule_x(NFPROTO_IPV4, "nat", "DOCKER", 3, E_MATCH, E_DNAT, -1);
    rule_x(NFPROTO_IPV6, "nat", "DOCKER", 3, E_COUNTER, E_DNAT, -1);
    rule_x(NFPROTO_INET, "t", "prerouting", 3, E_DNAT, -1, -1);
    rule_x(NFPROTO_IPV4, "nat", "POSTROUTING", 3, E_MATCH, E_SNAT, -1);
    rule_x(NFPROTO_IPV4, "nat", "DOCKER", 3, E_MATCH, -1, -1);
    done(3);
    {
        gaudit_nft_collect d;
        memset(&d, 0, sizeof d);
        CHECK(gaudit_nft_feed(&d, NFT_MSG_GETRULE, buf, used, 3) == 1);
        CHECK(d.sum.rules == 5);
        CHECK(d.sum.dnat == 3);
    }

    /* Malformed or unexpected replies are errors, never partial counts. */
    used = 0;
    rule(NFPROTO_IPV4, "filter", "INPUT", 9);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETRULE, buf, used, 3) == -1);     /* wrong sequence */
    used = 0;
    chain(NFPROTO_IPV4, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_DROP, 3);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETRULE, buf, used, 3) == -1);     /* chain in a rule dump */
    used = 0;
    rule(NFPROTO_IPV4, "filter", "INPUT", 3);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETRULE, buf, used - 1, 3) == -1); /* cut short */
    used = 0;
    msg_begin(NFT(NFT_MSG_NEWRULE), NFPROTO_IPV4, 3);
    attr(NFTA_RULE_TABLE, "filter", 6);                                  /* no terminating NUL */
    msg_end();
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETRULE, buf, used, 3) == -1);
    used = 0;
    cur = (struct nlmsghdr *)buf;
    memset(cur, 0, NLMSG_LENGTH(sizeof(struct nlmsgerr)));
    cur->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
    cur->nlmsg_type = NLMSG_ERROR;
    cur->nlmsg_seq = 3;
    ((struct nlmsgerr *)NLMSG_DATA(cur))->error = -1;                    /* -EPERM */
    used = NLMSG_ALIGN(cur->nlmsg_len);
    CHECK(gaudit_nft_feed(&c, NFT_MSG_GETRULE, buf, used, 3) == -1);
    CHECK(gaudit_nft_feed(&c, 12345, buf, used, 3) == -1);               /* unknown request */

    /* Coverage, each family for itself. ufw (iptables-nft): ip and ip6
     * INPUT with policy drop, rules that only jump. */
    cov_begin();
    chain(NFPROTO_IPV4, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);
    chain(NFPROTO_IPV6, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);
    cov_chains();
    rule_x(NFPROTO_IPV4, "filter", "INPUT", 3, E_JUMP, -1, -1);
    rule_x(NFPROTO_IPV6, "filter", "INPUT", 3, E_COUNTER, E_JUMP, -1);
    cov_rules();
    CHECK(cov.sum.ipv4 == 1 && cov.sum.ipv6 == 1 && cov.sum.unread == 0);

    /* ufw with IPv6 switched off in its own setting: only ip drops. */
    cov_begin();
    chain(NFPROTO_IPV4, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);
    chain(NFPROTO_IPV6, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_ACCEPT, 2);
    cov_chains();
    cov_rules();
    CHECK(cov.sum.ipv4 == 1 && cov.sum.ipv6 == 0);

    /* firewalld: inet, policy accept, conditional accepts, a jump, and an
     * unconditional reject last. */
    cov_begin();
    chain(NFPROTO_INET, "firewalld", "filter_INPUT", "filter", NF_INET_LOCAL_IN, NF_ACCEPT, 2);
    cov_chains();
    rule_x(NFPROTO_INET, "firewalld", "filter_INPUT", 3, E_MATCH, E_ACCEPT, -1);
    rule_x(NFPROTO_INET, "firewalld", "filter_INPUT", 3, E_MATCH, E_DROP, -1);
    rule_x(NFPROTO_INET, "firewalld", "filter_INPUT", 3, E_JUMP, -1, -1);
    rule_x(NFPROTO_INET, "firewalld", "filter_INPUT", 3, E_REJECT, -1, -1);
    cov_rules();
    CHECK(cov.sum.ipv4 == 1 && cov.sum.ipv6 == 1);

    /* Tailscale or Docker under iptables-nft, nothing else: an ip INPUT
     * chain with accept policy and a few rules is no firewall. */
    cov_begin();
    chain(NFPROTO_IPV4, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_ACCEPT, 2);
    cov_chains();
    rule_x(NFPROTO_IPV4, "filter", "INPUT", 3, E_JUMP, -1, -1);
    rule_x(NFPROTO_IPV4, "filter", "INPUT", 3, E_MATCH, E_DROP, -1);   /* one port closed */
    cov_rules();
    CHECK(cov.sum.ipv4 == 0 && cov.sum.ipv6 == 0);

    /* ... but beside ufw it takes nothing away: ufw's chain still drops. */
    cov_begin();
    chain(NFPROTO_IPV4, "filter", "INPUT", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);
    chain(NFPROTO_INET, "tailscale", "input", "filter", NF_INET_LOCAL_IN, NF_ACCEPT, 2);
    cov_chains();
    rule_x(NFPROTO_INET, "tailscale", "input", 3, E_COUNTER, E_ACCEPT, -1);
    cov_rules();
    CHECK(cov.sum.ipv4 == 1 && cov.sum.ipv6 == 0);

    /* Policy drop opened by an unconditional accept (`-A INPUT -j ACCEPT`),
     * and a drop after it is never reached. */
    cov_begin();
    chain(NFPROTO_INET, "filter", "input", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);
    cov_chains();
    rule_x(NFPROTO_INET, "filter", "input", 3, E_MATCH, E_ACCEPT, -1);
    rule_x(NFPROTO_INET, "filter", "input", 3, E_ACCEPT, -1, -1);
    rule_x(NFPROTO_INET, "filter", "input", 3, E_DROP, -1, -1);
    cov_rules();
    CHECK(cov.sum.ipv4 == 0 && cov.sum.ipv6 == 0);

    /* An unconditional return leaves it to the policy. */
    cov_begin();
    chain(NFPROTO_IPV6, "filter", "input", "filter", NF_INET_LOCAL_IN, NF_DROP, 2);
    cov_chains();
    rule_x(NFPROTO_IPV6, "filter", "input", 3, E_RETURN, -1, -1);
    rule_x(NFPROTO_IPV6, "filter", "input", 3, E_ACCEPT, -1, -1);
    cov_rules();
    CHECK(cov.sum.ipv4 == 0 && cov.sum.ipv6 == 1);

    /* Input chains beyond what is remembered are counted, not judged. */
    cov_begin();
    for (unsigned i = 0; i < GAUDIT_NFT_MAX_INPUT + 2; i++) {
        char name[16];
        snprintf(name, sizeof name, "in%u", i);
        chain(NFPROTO_IPV4, "t", name, "filter", NF_INET_LOCAL_IN, NF_ACCEPT, 2);
        if (used > sizeof buf - 512) {
            CHECK(gaudit_nft_feed(&cov, NFT_MSG_GETCHAIN, buf, used, 2) == 0);
            used = 0;
        }
    }
    cov_chains();
    cov_rules();
    CHECK(cov.sum.unread == 2 && cov.sum.input_chains == GAUDIT_NFT_MAX_INPUT + 2);

    /* Without CAP_NET_ADMIN the kernel refuses, and the reader says so. */
    if (geteuid() != 0) {
        gaudit_nft_summary s;
        CHECK(gaudit_nft_read(&s) == -1);
    }

    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
