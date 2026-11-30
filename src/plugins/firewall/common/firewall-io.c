/* SPDX-License-Identifier: GPL-3.0-only */
#include "firewall.h"

#include "collector.h"
#include "lan.h"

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
