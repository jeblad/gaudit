/* SPDX-License-Identifier: GPL-3.0-only */
#include "nft.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RECV_BUF (64 * 1024)

/* Attribute iteration over [p, end). */
#define ATTR_OK(a, end) \
    ((const char *)(a) + sizeof(struct nlattr) <= (end) && (a)->nla_len >= sizeof(struct nlattr) \
     && (const char *)(a) + (a)->nla_len <= (end))
#define ATTR_NEXT(a) \
    ((const struct nlattr *)((const char *)(a) + NLA_ALIGN((a)->nla_len)))
#define ATTR_DATA(a)  ((const char *)(a) + NLA_HDRLEN)
#define ATTR_LEN(a)   ((size_t)(a)->nla_len - NLA_HDRLEN)
#define ATTR_TYPE(a)  ((a)->nla_type & NLA_TYPE_MASK)

static int attr_u32(const struct nlattr *a, unsigned *out)
{
    if (ATTR_LEN(a) != 4)
        return -1;
    uint32_t v;
    memcpy(&v, ATTR_DATA(a), 4);
    *out = ntohl(v);
    return 0;
}

/* A NUL-terminated string attribute, copied into out. */
static int attr_str(const struct nlattr *a, char *out, size_t len)
{
    size_t n = ATTR_LEN(a);
    if (n == 0 || n > len || ATTR_DATA(a)[n - 1] != '\0')
        return -1;
    memcpy(out, ATTR_DATA(a), n);
    return 0;
}

static int is_inet_family(unsigned family)
{
    return family == NFPROTO_IPV4 || family == NFPROTO_IPV6 || family == NFPROTO_INET;
}

static int on_chain(gaudit_nft_collect *c, unsigned family, const char *p, const char *end)
{
    char table[GAUDIT_NFT_NAME_MAX] = "", name[GAUDIT_NFT_NAME_MAX] = "", type[32] = "";
    int has_hook = 0, has_policy = 0;
    unsigned hooknum = 0, policy = 0;
    for (const struct nlattr *a = (const struct nlattr *)p; ATTR_OK(a, end); a = ATTR_NEXT(a)) {
        switch (ATTR_TYPE(a)) {
        case NFTA_CHAIN_TABLE:
            if (attr_str(a, table, sizeof table) != 0)
                return -1;
            break;
        case NFTA_CHAIN_NAME:
            if (attr_str(a, name, sizeof name) != 0)
                return -1;
            break;
        case NFTA_CHAIN_TYPE:
            if (attr_str(a, type, sizeof type) != 0)
                return -1;
            break;
        case NFTA_CHAIN_POLICY:
            if (attr_u32(a, &policy) != 0)
                return -1;
            has_policy = 1;
            break;
        case NFTA_CHAIN_HOOK: {
            const char *hend = (const char *)a + a->nla_len;
            for (const struct nlattr *h = (const struct nlattr *)ATTR_DATA(a); ATTR_OK(h, hend);
                 h = ATTR_NEXT(h))
                if (ATTR_TYPE(h) == NFTA_HOOK_HOOKNUM) {
                    if (attr_u32(h, &hooknum) != 0)
                        return -1;
                    has_hook = 1;
                }
            break;
        }
        default:
            break;
        }
    }
    c->sum.chains++;
    if (!has_hook || !is_inet_family(family) || hooknum != NF_INET_LOCAL_IN
        || strcmp(type, "filter") != 0)
        return 0;
    c->sum.input_chains++;
    if (has_policy && policy == NF_DROP)
        c->sum.input_drop++;
    if (c->n_input < GAUDIT_NFT_MAX_INPUT) {
        c->input[c->n_input].family = (unsigned char)family;
        c->input[c->n_input].policy_drop = has_policy && policy == NF_DROP;
        c->input[c->n_input].decided = 0;
        memcpy(c->input[c->n_input].table, table, sizeof table);
        memcpy(c->input[c->n_input].chain, name, sizeof name);
        c->n_input++;
    } else {
        c->sum.unread++;
    }
    return 0;
}

/* The verdict of an immediate expression, or -1 when it sets a data
 * register or a verdict other than accept, drop or return. */
static int immediate_verdict(const char *p, const char *end)
{
    unsigned dreg = 1;
    int code = -1, have_code = 0;
    for (const struct nlattr *a = (const struct nlattr *)p; ATTR_OK(a, end); a = ATTR_NEXT(a)) {
        if (ATTR_TYPE(a) == NFTA_IMMEDIATE_DREG) {
            if (attr_u32(a, &dreg) != 0)
                return -1;
        } else if (ATTR_TYPE(a) == NFTA_IMMEDIATE_DATA) {
            const char *dend = (const char *)a + a->nla_len;
            for (const struct nlattr *d = (const struct nlattr *)ATTR_DATA(a); ATTR_OK(d, dend);
                 d = ATTR_NEXT(d)) {
                if (ATTR_TYPE(d) != NFTA_DATA_VERDICT)
                    continue;
                const char *vend = (const char *)d + d->nla_len;
                for (const struct nlattr *v = (const struct nlattr *)ATTR_DATA(d); ATTR_OK(v, vend);
                     v = ATTR_NEXT(v))
                    if (ATTR_TYPE(v) == NFTA_VERDICT_CODE) {
                        unsigned u;
                        if (attr_u32(v, &u) != 0)
                            return -1;
                        code = (int)u;
                        have_code = 1;
                    }
            }
        }
    }
    if (dreg != NFT_REG_VERDICT || !have_code)
        return -1;
    return code == NF_DROP || code == NF_ACCEPT || code == NFT_RETURN ? code : -1;
}

/* What a rule decides whatever the packet: GAUDIT_NFT_DROP or _ACCEPT,
 * 3 for an unconditional return (the policy decides), 0 when it depends on
 * the packet or does something else (a jump comes back; an expression not
 * known here is taken as a match). */
static int rule_decides(const char *p, const char *end)
{
    int decided = 0;
    for (const struct nlattr *e = (const struct nlattr *)p; ATTR_OK(e, end); e = ATTR_NEXT(e)) {
        if (ATTR_TYPE(e) != NFTA_LIST_ELEM || decided != 0)
            return 0;  /* anything after a verdict: not a plain rule */
        char name[32] = "";
        const char *data = NULL, *dend = NULL;
        const char *eend = (const char *)e + e->nla_len;
        for (const struct nlattr *a = (const struct nlattr *)ATTR_DATA(e); ATTR_OK(a, eend);
             a = ATTR_NEXT(a)) {
            if (ATTR_TYPE(a) == NFTA_EXPR_NAME && attr_str(a, name, sizeof name) != 0)
                return 0;
            if (ATTR_TYPE(a) == NFTA_EXPR_DATA) {
                data = ATTR_DATA(a);
                dend = (const char *)a + a->nla_len;
            }
        }
        if (strcmp(name, "counter") == 0 || strcmp(name, "log") == 0)
            continue;
        if (strcmp(name, "reject") == 0) {
            decided = GAUDIT_NFT_DROP;
            continue;
        }
        if (strcmp(name, "immediate") == 0 && data != NULL) {
            int v = immediate_verdict(data, dend);
            if (v == NF_DROP)
                decided = GAUDIT_NFT_DROP;
            else if (v == NF_ACCEPT)
                decided = GAUDIT_NFT_ACCEPT;
            else if (v == NFT_RETURN)
                decided = 3;
            else
                return 0;
            continue;
        }
        return 0;
    }
    return decided;
}

/* Whether a rule rewrites the destination (a nat expression of type
 * DNAT): what Docker and other container programs set up to publish a
 * port, and what never passes the input hook. */
static int rule_dnat(const char *p, const char *end)
{
    for (const struct nlattr *e = (const struct nlattr *)p; ATTR_OK(e, end); e = ATTR_NEXT(e)) {
        if (ATTR_TYPE(e) != NFTA_LIST_ELEM)
            continue;
        char name[32] = "";
        const char *data = NULL, *dend = NULL;
        const char *eend = (const char *)e + e->nla_len;
        for (const struct nlattr *a = (const struct nlattr *)ATTR_DATA(e); ATTR_OK(a, eend);
             a = ATTR_NEXT(a)) {
            if (ATTR_TYPE(a) == NFTA_EXPR_NAME && attr_str(a, name, sizeof name) != 0)
                return 0;
            if (ATTR_TYPE(a) == NFTA_EXPR_DATA) {
                data = ATTR_DATA(a);
                dend = (const char *)a + a->nla_len;
            }
        }
        if (strcmp(name, "nat") != 0 || data == NULL)
            continue;
        for (const struct nlattr *a = (const struct nlattr *)data; ATTR_OK(a, dend); a = ATTR_NEXT(a)) {
            unsigned t;
            if (ATTR_TYPE(a) == NFTA_NAT_TYPE && attr_u32(a, &t) == 0 && t == NFT_NAT_DNAT)
                return 1;
        }
    }
    return 0;
}

static int on_rule(gaudit_nft_collect *c, unsigned family, const char *p, const char *end)
{
    char table[GAUDIT_NFT_NAME_MAX] = "", chain[GAUDIT_NFT_NAME_MAX] = "";
    const char *exprs = NULL, *eend = NULL;
    for (const struct nlattr *a = (const struct nlattr *)p; ATTR_OK(a, end); a = ATTR_NEXT(a)) {
        if (ATTR_TYPE(a) == NFTA_RULE_TABLE && attr_str(a, table, sizeof table) != 0)
            return -1;
        if (ATTR_TYPE(a) == NFTA_RULE_CHAIN && attr_str(a, chain, sizeof chain) != 0)
            return -1;
        if (ATTR_TYPE(a) == NFTA_RULE_EXPRESSIONS) {
            exprs = ATTR_DATA(a);
            eend = (const char *)a + a->nla_len;
        }
    }
    c->sum.rules++;
    if ((family == NFPROTO_IPV4 || family == NFPROTO_IPV6 || family == NFPROTO_INET) && exprs != NULL
        && rule_dnat(exprs, eend))
        c->sum.dnat++;
    for (unsigned i = 0; i < c->n_input; i++)
        if (c->input[i].family == family && strcmp(c->input[i].table, table) == 0
            && strcmp(c->input[i].chain, chain) == 0) {
            c->sum.input_rules++;
            /* The kernel dumps a chain's rules in order, so the first
             * unconditional verdict is the one every packet left meets. */
            if (c->input[i].decided == 0 && exprs != NULL) {
                int d = rule_decides(exprs, eend);
                if (d == 3)
                    d = c->input[i].policy_drop ? GAUDIT_NFT_DROP : GAUDIT_NFT_ACCEPT;
                c->input[i].decided = (unsigned char)d;
            }
            break;
        }
    return 0;
}

void gaudit_nft_finish(gaudit_nft_collect *c)
{
    c->sum.ipv4 = c->sum.ipv6 = 0;
    for (unsigned i = 0; i < c->n_input; i++) {
        int turns_away = c->input[i].decided != 0 ? c->input[i].decided == GAUDIT_NFT_DROP
                                                   : c->input[i].policy_drop;
        if (!turns_away)
            continue;
        if (c->input[i].family == NFPROTO_IPV4 || c->input[i].family == NFPROTO_INET)
            c->sum.ipv4 = 1;
        if (c->input[i].family == NFPROTO_IPV6 || c->input[i].family == NFPROTO_INET)
            c->sum.ipv6 = 1;
    }
}

int gaudit_nft_feed(gaudit_nft_collect *c, int msg, const void *buf, size_t len, unsigned seq)
{
    int reply = msg == NFT_MSG_GETTABLE ? NFT_MSG_NEWTABLE
              : msg == NFT_MSG_GETCHAIN ? NFT_MSG_NEWCHAIN
              : msg == NFT_MSG_GETRULE  ? NFT_MSG_NEWRULE : -1;
    if (c == NULL || buf == NULL || reply < 0)
        return -1;
    const struct nlmsghdr *nh = buf;
    size_t left = len;
    for (; NLMSG_OK(nh, left); nh = NLMSG_NEXT(nh, left)) {
        if (nh->nlmsg_seq != seq)
            return -1;
        if (nh->nlmsg_type == NLMSG_DONE)
            return 1;
        if (nh->nlmsg_type == NLMSG_ERROR) {
            const struct nlmsgerr *err = NLMSG_DATA(nh);
            if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *err) || err->error != 0)
                return -1;
            continue;  /* an acknowledgement */
        }
        if (nh->nlmsg_type != ((NFNL_SUBSYS_NFTABLES << 8) | reply)
            || nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg)))
            return -1;
        const struct nfgenmsg *g = NLMSG_DATA(nh);
        const char *p = (const char *)g + NLMSG_ALIGN(sizeof *g);
        const char *end = (const char *)nh + nh->nlmsg_len;
        int r = 0;
        if (reply == NFT_MSG_NEWTABLE)
            c->sum.tables++;
        else if (reply == NFT_MSG_NEWCHAIN)
            r = on_chain(c, g->nfgen_family, p, end);
        else
            r = on_rule(c, g->nfgen_family, p, end);
        if (r != 0)
            return -1;
    }
    return left == 0 ? 0 : -1;  /* trailing bytes: malformed */
}

static int dump(int fd, gaudit_nft_collect *c, int msg, unsigned seq)
{
    struct {
        struct nlmsghdr nh;
        struct nfgenmsg g;
    } req;
    memset(&req, 0, sizeof req);
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof req.g);
    req.nh.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | msg;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = seq;
    req.g.nfgen_family = NFPROTO_UNSPEC;
    req.g.version = NFNETLINK_V0;

    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    if (sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof kernel) < 0)
        return -1;

    static char buf[RECV_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
    for (int rounds = 0; rounds < 100000; rounds++) {
        struct sockaddr_nl from;
        socklen_t fromlen = sizeof from;
        ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0 || fromlen != sizeof from || from.nl_pid != 0)
            return -1;  /* error, or not from the kernel */
        int r = gaudit_nft_feed(c, msg, buf, (size_t)n, seq);
        if (r != 0)
            return r > 0 ? 0 : -1;
    }
    return -1;
}

int gaudit_nft_read(gaudit_nft_summary *out)
{
    if (out == NULL)
        return -1;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return -1;
    static gaudit_nft_collect c;
    memset(&c, 0, sizeof c);
    /* Chains before rules, so rules can be matched to the input chains. */
    int ok = dump(fd, &c, NFT_MSG_GETTABLE, 1) == 0
          && dump(fd, &c, NFT_MSG_GETCHAIN, 2) == 0
          && dump(fd, &c, NFT_MSG_GETRULE, 3) == 0;
    close(fd);
    if (!ok)
        return -1;
    gaudit_nft_finish(&c);
    *out = c.sum;
    return 0;
}
