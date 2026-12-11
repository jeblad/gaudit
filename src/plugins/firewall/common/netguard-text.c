/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-netguard's texts: the nftables table and the units. Apart from
 * netguard.c so the helper, which writes the units and takes the table
 * away, can have them without the place reader and the backend. */
#include "netguard.h"

#include <stdio.h>
#include <string.h>

int gaudit_ng_iface_plain(const char *name)
{
    if (!name)
        return 0;
    size_t len = strlen(name);
    if (len == 0 || len >= GAUDIT_PLACE_IFACE_MAX)
        return 0;
    if (name[0] == '.' || name[0] == '-')
        return 0;
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
              || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return 1;
}

/* The patterns of the usual names: systemd's predictable names (en, wl, ww)
 * and the kernel's own (eth, wlan). */
static const char *const patterns[] = { "en", "eth", "wl", "ww" };   /* wl covers wlan */
#define N_PATTERNS (sizeof patterns / sizeof patterns[0])

int gaudit_ng_iface_covered(const char *name)
{
    if (!name)
        return 0;
    for (size_t i = 0; i < N_PATTERNS; i++)
        if (strncmp(name, patterns[i], strlen(patterns[i])) == 0)
            return 1;
    return 0;
}

#define APPEND(...)                                                        \
    do {                                                                   \
        int w_ = snprintf(buf + used, len - used, __VA_ARGS__);            \
        if (w_ < 0 || (size_t)w_ >= len - used)                            \
            return -1;                                                     \
        used += (size_t)w_;                                                \
    } while (0)

int gaudit_ng_close_text(const char *const *extra, int n_extra, char *buf, size_t len)
{
    if (!buf || len == 0 || n_extra < 0 || (n_extra > 0 && !extra))
        return -1;
    for (int i = 0; i < n_extra; i++)
        if (!gaudit_ng_iface_plain(extra[i]))
            return -1;
    size_t used = 0;
    buf[0] = '\0';
    /* Adding an empty table and deleting it first makes the whole file
     * one replacement, whether the table was there or not. */
    APPEND("table inet " GAUDIT_NG_TABLE "\n"
           "delete table inet " GAUDIT_NG_TABLE "\n"
           "table inet " GAUDIT_NG_TABLE " {\n"
           "\tchain input {\n"
           "\t\ttype filter hook input priority filter - 10; policy accept;\n"
           "\t\tct state established,related accept\n"
           "\t\tudp sport 67 udp dport 68 accept\n"
           "\t\tudp sport 547 udp dport 546 accept\n"
           "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept\n");
    for (size_t i = 0; i < N_PATTERNS; i++)
        APPEND("\t\tiifname \"%s*\" ct state new drop\n", patterns[i]);
    for (int i = 0; i < n_extra; i++)
        APPEND("\t\tiifname \"%s\" ct state new drop\n", extra[i]);
    APPEND("\t}\n}\n");
    return (int)used;
}

const char *gaudit_ng_open_text(void)
{
    return "table inet " GAUDIT_NG_TABLE "\n"
           "delete table inet " GAUDIT_NG_TABLE "\n";
}

/* An absolute path the units can carry as it is. */
static int program_plain(const char *p)
{
    if (!p || p[0] != '/' || strlen(p) > 200)
        return 0;
    for (const char *s = p; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
              || c == '/' || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return strstr(p, "/../") == NULL && strstr(p, "//") == NULL;
}

int gaudit_ng_unit_boot_text(const char *program, char *buf, size_t len)
{
    if (!program_plain(program) || !buf || len == 0)
        return -1;
    int w = snprintf(buf, len,
        "# Written by gAudit. Closes the local network to new connections at boot,\n"
        "# before the network comes up, until the computer is at a place you know\n"
        "# and have opened. Removed again when you switch the function off.\n"
        "[Unit]\n"
        "Description=gAudit: close the local network until the place is known\n"
        "DefaultDependencies=no\n"
        "Wants=network-pre.target\n"
        "Before=network-pre.target shutdown.target\n"
        "Conflicts=shutdown.target\n"
        "RequiresMountsFor=/etc/gaudit\n"
        "ConditionPathExists=/etc/gaudit/places\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        "ExecStart=%s boot\n"
        "\n"
        "[Install]\n"
        "WantedBy=sysinit.target\n", program);
    return w < 0 || (size_t)w >= len ? -1 : w;
}

int gaudit_ng_unit_sleep_text(const char *program, char *buf, size_t len)
{
    if (!program_plain(program) || !buf || len == 0)
        return -1;
    int w = snprintf(buf, len,
        "# Written by gAudit. Closes the local network to new connections before\n"
        "# the computer sleeps, so it wakes closed, wherever it wakes. Removed\n"
        "# again when you switch the function off.\n"
        "[Unit]\n"
        "Description=gAudit: close the local network before sleep\n"
        "Before=sleep.target\n"
        "ConditionPathExists=/etc/gaudit/places\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=%s sleep\n"
        "\n"
        "[Install]\n"
        "WantedBy=sleep.target\n", program);
    return w < 0 || (size_t)w >= len ? -1 : w;
}

int gaudit_ng_unit_wake_text(const char *program, char *buf, size_t len)
{
    if (!program_plain(program) || !buf || len == 0)
        return -1;
    int w = snprintf(buf, len,
        "# Written by gAudit. After the computer wakes, looks at where it is again\n"
        "# and opens the local network only at a place you know and have opened,\n"
        "# and only when that place's router answers anew. Removed again when you\n"
        "# switch the function off.\n"
        "[Unit]\n"
        "Description=gAudit: look at the place again after sleep\n"
        "After=suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target\n"
        "ConditionPathExists=/etc/gaudit/places\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=%s wake\n"
        "\n"
        "[Install]\n"
        "WantedBy=suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target\n",
        program);
    return w < 0 || (size_t)w >= len ? -1 : w;
}


/* --- The helper's commands for the list ------------------------------------ */

/* Here rather than in place.c, so the helper has it without the place reader. */
int gaudit_place_id_plain(const char *id)
{
    if (id == NULL || strlen(id) != GAUDIT_PLACE_ID_MAX - 1)
        return 0;
    for (const char *c = id; *c != '\0'; c++)
        if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f')))
            return 0;
    return 1;
}


static const struct {
    const char *command, *program_op, *action;
} place_commands[] = {
    { "netguard-place-add", "place:add", "add" },
    { "netguard-place-remove", "place:remove", "remove" },
    { "netguard-place-set", "place:set", "set" },
};
#define N_PLACE_COMMANDS (sizeof place_commands / sizeof place_commands[0])

static int find_place_command(const char *command)
{
    for (size_t i = 0; command != NULL && i < N_PLACE_COMMANDS; i++)
        if (strcmp(command, place_commands[i].command) == 0)
            return (int)i;
    return -1;
}

const char *gaudit_ng_place_program_op(const char *command)
{
    int i = find_place_command(command);
    return i < 0 ? NULL : place_commands[i].program_op;
}

const char *gaudit_ng_place_action(const char *command)
{
    int i = find_place_command(command);
    return i < 0 ? NULL : place_commands[i].action;
}

static int one_of(const char *s, const char *a, const char *b)
{
    return s != NULL && (strcmp(s, a) == 0 || strcmp(s, b) == 0);
}

int gaudit_ng_place_args_ok(const char *command, const char *const *args, size_t n)
{
    int i = find_place_command(command);
    if (i < 0 || (n > 0 && args == NULL))
        return 0;
    switch (i) {
    case 0:
        return n == 2 && one_of(args[0], "home", "known") && one_of(args[1], "open", "closed");
    case 1:
        return n == 1 && gaudit_place_id_plain(args[0]);
    default:
        return n == 2 && gaudit_place_id_plain(args[0]) && one_of(args[1], "open", "closed");
    }
}
