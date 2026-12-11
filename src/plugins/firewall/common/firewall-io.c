/* SPDX-License-Identifier: GPL-3.0-only */
#include "firewall.h"

#include "collector.h"
#include "lan.h"
#include "place-names.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 512

static const char *const names[GAUDIT_FW_PROGRAM_COUNT] = { "ufw", "firewalld", "nftables" };

const char *gaudit_fw_program_name(int id)
{
    return id >= 0 && id < GAUDIT_FW_PROGRAM_COUNT ? names[id] : NULL;
}

int gaudit_fw_program_find(const char *name)
{
    for (int i = 0; name != NULL && i < GAUDIT_FW_PROGRAM_COUNT; i++)
        if (strcmp(names[i], name) == 0)
            return i;
    return -1;
}

static const char *const tools[GAUDIT_FW_TOOL_COUNT] = { "gufw", "firewall-config", "plasma-firewall" };
static const char *const service_ids[GAUDIT_FW_SERVICE_COUNT] = { "ssh", "kdeconnect", "gsconnect", "syncthing" };

const char *gaudit_fw_tool_name(int i)
{
    return i >= 0 && i < GAUDIT_FW_TOOL_COUNT ? tools[i] : NULL;
}

const char *gaudit_fw_service_name(int i)
{
    return i >= 0 && i < GAUDIT_FW_SERVICE_COUNT ? service_ids[i] : NULL;
}

static int in_table(const char *const *t, int n, const char *v)
{
    for (int i = 0; i < n; i++)
        if (strcmp(t[i], v) == 0)
            return 1;
    return 0;
}

/* Whether value may follow head. */
static int item_ok(const char *head, const char *value)
{
    if (strcmp(head, "fw-tool") == 0)
        return in_table(tools, GAUDIT_FW_TOOL_COUNT, value);
    if (strcmp(head, "fw-service") == 0)
        return in_table(service_ids, GAUDIT_FW_SERVICE_COUNT, value);
    if (strcmp(head, "fw-lan") == 0)
        return gaudit_lan_plain_net(value);
    return 0;
}

static int done(int n, size_t len)
{
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_fw_format_program(const gaudit_fw_program *p, char *buf, size_t len)
{
    const char *name = gaudit_fw_program_name(p->id);
    if (name == NULL || p->on < 0 || p->on > 2 || p->ipv6 < 0 || p->ipv6 > 2 || p->unit < 0 || p->unit > 2)
        return -1;
    return done(snprintf(buf, len, "(fw-program (id \"%s\") (installed %d) (on %d) (ipv6 %d) (unit %d))\n",
                         name, p->installed ? 1 : 0, p->on, p->ipv6, p->unit), len);
}

int gaudit_fw_format_listening(const gaudit_fw_listening *l, char *buf, size_t len)
{
    if (l->status < 0 || l->status > 1)
        return -1;
    return done(snprintf(buf, len, "(fw-listening (status %d) (services %u) (own %u) (ssh %d))\n",
                         l->status, l->services, l->own, l->ssh ? 1 : 0), len);
}

int gaudit_fw_format_end(const gaudit_fw_end *e, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(fw-end (programs %u) (ipv6-used %d))\n", e->programs,
                         e->ipv6_used ? 1 : 0), len);
}

/* The line without its newline, in copy; -1 when it is not one line. */
static int one_line(const char *line, char *copy)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    return 0;
}

int gaudit_fw_parse_program(const char *line, gaudit_fw_program *out)
{
    char copy[MAX_LINE], id[16];
    long long installed, on, ipv6, unit;
    const gaudit_sexpr_field f[] = {
        { .key = "id",        .text = id, .text_len = sizeof id },
        { .key = "installed", .value = &installed, .max = 1 },
        { .key = "on",        .value = &on,        .max = 2 },
        { .key = "ipv6",      .value = &ipv6,      .max = 2 },
        { .key = "unit",      .value = &unit,      .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-program", f, 5) != 0)
        return -1;
    int which = gaudit_fw_program_find(id);
    if (which < 0)
        return -1;
    *out = (gaudit_fw_program){ .id = which, .installed = (int)installed, .on = (int)on,
                                .ipv6 = (int)ipv6, .unit = (int)unit };
    return 0;
}

int gaudit_fw_parse_listening(const char *line, gaudit_fw_listening *out)
{
    char copy[MAX_LINE];
    long long status, services, own, ssh;
    const gaudit_sexpr_field f[] = {
        { .key = "status",   .value = &status,   .max = 1 },
        { .key = "services", .value = &services, .max = 65536 },
        { .key = "own",      .value = &own,      .max = 65536 },
        { .key = "ssh",      .value = &ssh,      .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-listening", f, 4) != 0
        || own > services)
        return -1;
    *out = (gaudit_fw_listening){ .status = (int)status, .services = (unsigned)services,
                                  .own = (unsigned)own, .ssh = (int)ssh };
    return 0;
}

int gaudit_fw_parse_end(const char *line, gaudit_fw_end *out)
{
    char copy[MAX_LINE];
    long long programs, used;
    const gaudit_sexpr_field f[] = {
        { .key = "programs",  .value = &programs, .max = GAUDIT_FW_PROGRAM_COUNT },
        { .key = "ipv6-used", .value = &used,     .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-end", f, 2) != 0)
        return -1;
    *out = (gaudit_fw_end){ .programs = (unsigned)programs, .ipv6_used = (int)used };
    return 0;
}

int gaudit_fw_iface_plain(const char *name)
{
    if (name == NULL || name[0] == '\0' || name[0] == '.' || strlen(name) >= GAUDIT_FW_IFACE_MAX)
        return 0;
    for (const char *s = name; *s != '\0'; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9')
              || *s == '.' || *s == '_' || *s == '-'))
            return 0;
    return 1;
}

int gaudit_fw_format_bridge(const gaudit_fw_bridge *b, char *buf, size_t len)
{
    if (!gaudit_fw_iface_plain(b->name) || b->physical > 64 || b->guests > 64 || b->nf < 0 || b->nf > 2)
        return -1;
    return done(snprintf(buf, len, "(fw-bridge (name \"%s\") (physical %u) (guests %u) (nf %d))\n", b->name,
                         b->physical, b->guests, b->nf), len);
}

int gaudit_fw_parse_bridge(const char *line, gaudit_fw_bridge *out)
{
    char copy[MAX_LINE], name[GAUDIT_FW_IFACE_MAX];
    long long physical, guests, nf;
    const gaudit_sexpr_field f[] = {
        { .key = "name",     .text = name, .text_len = sizeof name },
        { .key = "physical", .value = &physical, .max = 64 },
        { .key = "guests",   .value = &guests,   .max = 64 },
        { .key = "nf",       .value = &nf,       .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-bridge", f, 4) != 0
        || !gaudit_fw_iface_plain(name))
        return -1;
    *out = (gaudit_fw_bridge){ .physical = (unsigned)physical, .guests = (unsigned)guests, .nf = (int)nf };
    snprintf(out->name, sizeof out->name, "%s", name);
    return 0;
}

int gaudit_fw_format_forward(const gaudit_fw_forward *f, char *buf, size_t len)
{
    if (f->v4 < 0 || f->v4 > 2 || f->v6 < 0 || f->v6 > 2)
        return -1;
    return done(snprintf(buf, len, "(fw-forward (v4 %d) (v6 %d))\n", f->v4, f->v6), len);
}

int gaudit_fw_parse_forward(const char *line, gaudit_fw_forward *out)
{
    char copy[MAX_LINE];
    long long v4, v6;
    const gaudit_sexpr_field f[] = {
        { .key = "v4", .value = &v4, .max = 2 },
        { .key = "v6", .value = &v6, .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-forward", f, 2) != 0)
        return -1;
    *out = (gaudit_fw_forward){ .v4 = (int)v4, .v6 = (int)v6 };
    return 0;
}

int gaudit_fw_name_plain(const char *name)
{
    if (name == NULL || strlen(name) >= GAUDIT_FW_NAME_MAX)
        return 0;
    for (const char *s = name; *s != '\0'; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9')
              || *s == '.' || *s == '_' || *s == '+' || *s == ':' || *s == '-'))
            return 0;
    return 1;
}

int gaudit_fw_format_port(const gaudit_fw_port *p, char *buf, size_t len)
{
    if (p->port == 0 || p->port > 65535 || !gaudit_fw_name_plain(p->program)
        || !gaudit_fw_name_plain(p->service))
        return -1;
    return done(snprintf(buf, len, "(fw-port (port %u) (own %d) (program \"%s\") (service \"%s\"))\n", p->port,
                         p->own ? 1 : 0, p->program, p->service), len);
}

int gaudit_fw_parse_port(const char *line, gaudit_fw_port *out)
{
    char copy[MAX_LINE], program[GAUDIT_FW_NAME_MAX], service[GAUDIT_FW_NAME_MAX];
    long long port, own;
    const gaudit_sexpr_field f[] = {
        { .key = "port",    .value = &port, .max = 65535 },
        { .key = "own",     .value = &own,  .max = 1 },
        { .key = "program", .text = program, .text_len = sizeof program },
        { .key = "service", .text = service, .text_len = sizeof service },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-port", f, 4) != 0 || port < 1
        || !gaudit_fw_name_plain(program) || !gaudit_fw_name_plain(service))
        return -1;
    *out = (gaudit_fw_port){ .port = (unsigned)port, .own = (int)own };
    snprintf(out->program, sizeof out->program, "%s", program);
    snprintf(out->service, sizeof out->service, "%s", service);
    return 0;
}

int gaudit_fw_format_item(const char *head, const char *value, char *buf, size_t len)
{
    if (head == NULL || value == NULL || !item_ok(head, value))
        return -1;
    /* Plain values only: nothing in them needs quoting. */
    return done(snprintf(buf, len, "(%s (%s \"%s\"))\n", head,
                         strcmp(head, "fw-lan") == 0 ? "net" : "id", value), len);
}

const char *gaudit_fw_parse_item(const char *line, char *value, size_t len)
{
    static const char *const heads[] = { "fw-tool", "fw-service", "fw-lan" };
    char copy[MAX_LINE], v[GAUDIT_LAN_NET_MAX];
    if (one_line(line, copy) != 0 || value == NULL || len == 0)
        return NULL;
    for (size_t i = 0; i < sizeof heads / sizeof heads[0]; i++) {
        const gaudit_sexpr_field f[] = {
            { .key = i == 2 ? "net" : "id", .text = v, .text_len = sizeof v },
        };
        if (gaudit_sexpr_parse(copy, heads[i], f, 1) == 0 && item_ok(heads[i], v)
            && strlen(v) < len) {
            snprintf(value, len, "%s", v);
            return heads[i];
        }
    }
    return NULL;
}

/* --- Places ------------------------------------------------------------------ */

/* An id: 8 lower-case hex digits, or "" where empty is allowed. */
static int id_ok(const char *id, int empty_ok)
{
    size_t n = strlen(id);
    if (n == 0)
        return empty_ok;
    if (n != 8)
        return 0;
    for (const char *c = id; *c != '\0'; c++)
        if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f')))
            return 0;
    return 1;
}

static int bit(int v)
{
    return v == 0 || v == 1;
}

int gaudit_fw_format_netguard(const gaudit_fw_netguard *g, char *buf, size_t len)
{
    if (!bit(g->on) || !bit(g->battery) || !bit(g->state) || !bit(g->ok) || !bit(g->open)
        || !bit(g->pending) || !bit(g->undo) || g->place < 0 || g->place > 3 || !id_ok(g->id, 1))
        return -1;
    return done(snprintf(buf, len,
                         "(fw-netguard (on %d) (battery %d) (state %d) (ok %d) (open %d) (pending %d)"
                         " (place %d) (id \"%s\") (undo %d))\n",
                         g->on, g->battery, g->state, g->ok, g->open, g->pending, g->place, g->id,
                         g->undo),
                len);
}

int gaudit_fw_parse_netguard(const char *line, gaudit_fw_netguard *out)
{
    char copy[MAX_LINE];
    gaudit_fw_netguard g;
    memset(&g, 0, sizeof g);
    long long on, battery, state, ok, open, pending, place, undo;
    const gaudit_sexpr_field f[] = {
        { .key = "on",      .value = &on,      .max = 1 },
        { .key = "battery", .value = &battery, .max = 1 },
        { .key = "state",   .value = &state,   .max = 1 },
        { .key = "ok",      .value = &ok,      .max = 1 },
        { .key = "open",    .value = &open,    .max = 1 },
        { .key = "pending", .value = &pending, .max = 1 },
        { .key = "place",   .value = &place,   .max = 3 },
        { .key = "id",      .text = g.id,      .text_len = sizeof g.id },
        { .key = "undo",    .value = &undo,    .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-netguard", f, 9) != 0
        || !id_ok(g.id, 1))
        return -1;
    g.on = (int)on;
    g.battery = (int)battery;
    g.state = (int)state;
    g.ok = (int)ok;
    g.open = (int)open;
    g.pending = (int)pending;
    g.place = (int)place;
    g.undo = (int)undo;
    *out = g;
    return 0;
}

#define DAYS_MAX 1000000LL

int gaudit_fw_format_place(const gaudit_fw_place *p, char *buf, size_t len)
{
    if (!id_ok(p->id, 0) || !bit(p->home) || !bit(p->open) || p->medium < 0 || p->medium > 2
        || !bit(p->here) || p->days < 0 || p->days > DAYS_MAX
        || (p->name[0] != '\0' && !gaudit_place_name_ok(p->name))
        || (p->ssid[0] != '\0' && !gaudit_place_name_ok(p->ssid)))
        return -1;
    return done(snprintf(buf, len,
                         "(fw-place (id \"%s\") (home %d) (open %d) (medium %d) (here %d) (days %lld)"
                         " (name \"%s\") (ssid \"%s\"))\n",
                         p->id, p->home, p->open, p->medium, p->here, p->days, p->name, p->ssid),
                len);
}

int gaudit_fw_parse_place(const char *line, gaudit_fw_place *out)
{
    char copy[MAX_LINE];
    gaudit_fw_place p;
    memset(&p, 0, sizeof p);
    long long home, open, medium, here, days;
    const gaudit_sexpr_field f[] = {
        { .key = "id",     .text = p.id,     .text_len = sizeof p.id },
        { .key = "home",   .value = &home,   .max = 1 },
        { .key = "open",   .value = &open,   .max = 1 },
        { .key = "medium", .value = &medium, .max = 2 },
        { .key = "here",   .value = &here,   .max = 1 },
        { .key = "days",   .value = &days,   .max = DAYS_MAX },
        { .key = "name",   .text = p.name,   .text_len = sizeof p.name },
        { .key = "ssid",   .text = p.ssid,   .text_len = sizeof p.ssid },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "fw-place", f, 8) != 0
        || !id_ok(p.id, 0) || (p.name[0] != '\0' && !gaudit_place_name_ok(p.name))
        || (p.ssid[0] != '\0' && !gaudit_place_name_ok(p.ssid)))
        return -1;
    p.home = (int)home;
    p.open = (int)open;
    p.medium = (int)medium;
    p.here = (int)here;
    p.days = days;
    *out = p;
    return 0;
}
