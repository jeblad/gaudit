/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "firewall-mode.h"

#include "firewall.h"
#include "gaudit/backend.h"
#include "lan.h"
#include "listening.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static void under(const char *root, const char *path, char *out, size_t len)
{
    snprintf(out, len, "%s%s", root, path);
}

static int exists(const char *root, const char *path)
{
    char p[512];
    struct stat st;
    under(root, path, p, sizeof p);
    return lstat(p, &st) == 0;
}

/* KEY=value in a shell-style settings file, as ufw writes its own: the
 * last definition counts, quotes around the value are taken off, and the
 * comparison ignores ASCII case. 1 for yes, 0 for no, 2 when the file
 * cannot be read, or the key is missing or neither. */
static int yes_no(const char *root, const char *path, const char *key)
{
    char p[512];
    under(root, path, p, sizeof p);
    FILE *f = fopen(p, "re");
    if (f == NULL)
        return 2;
    char line[512];
    int value = 2;
    size_t klen = strlen(key);
    while (fgets(line, sizeof line, f) != NULL) {
        char *s = line;
        while (*s == ' ' || *s == '\t')
            s++;
        if (strncmp(s, key, klen) != 0 || s[klen] != '=')
            continue;
        char *v = s + klen + 1;
        v[strcspn(v, "\r\n#")] = '\0';
        size_t n = strlen(v);
        while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t'))
            v[--n] = '\0';
        if (n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n - 1] == v[0]) {
            v[n - 1] = '\0';
            v++;
        }
        value = strcasecmp(v, "yes") == 0 ? 1 : strcasecmp(v, "no") == 0 ? 0 : 2;
    }
    fclose(f);
    return value;
}

/* A unit enabled for start-up: its link in a target's wants folder in
 * /etc, where systemctl enable puts it. */
/* unit masked: its file in /etc/systemd/system a link to /dev/null. */
static int unit_masked(const char *root, const char *unit)
{
    char p[512], rel[256], target[64];
    snprintf(rel, sizeof rel, "/etc/systemd/system/%s", unit);
    under(root, rel, p, sizeof p);
    ssize_t n = readlink(p, target, sizeof target - 1);
    if (n < 0)
        return 0;
    target[n] = '\0';
    return strcmp(target, "/dev/null") == 0;
}

static int unit_wanted(const char *root, const char *unit);

/* Started with the computer: wanted by a target, and not masked. */
static int unit_enabled(const char *root, const char *unit)
{
    return unit_wanted(root, unit) && !unit_masked(root, unit);
}

static int unit_wanted(const char *root, const char *unit)
{
    static const char *const targets[] = { "multi-user.target", "sysinit.target",
                                           "basic.target", "network-pre.target" };
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        char p[256];
        snprintf(p, sizeof p, "/etc/systemd/system/%s.wants/%s", targets[i], unit);
        if (exists(root, p))
            return 1;
    }
    return 0;
}

/* Whether the computer has an IPv6 address besides loopback (a link-local
 * one is enough on the local network). Read to its end: files in /proc
 * give no size. */
static int ipv6_used(const char *root)
{
    char p[512];
    under(root, "/proc/net/if_inet6", p, sizeof p);
    FILE *f = fopen(p, "re");
    if (f == NULL)
        return 0;  /* no IPv6 in the kernel */
    char line[256];
    int used = 0;
    while (!used && fgets(line, sizeof line, f) != NULL) {
        char addr[64], name[64];
        unsigned idx, plen, scope, flags;
        if (sscanf(line, "%63s %x %x %x %x %63s", addr, &idx, &plen, &scope, &flags, name) == 6
            && strcmp(name, "lo") != 0)
            used = 1;
    }
    fclose(f);
    return used;
}

/* Owned by root, as a package installs it: never the user's own. */
static int root_owned(const char *root, const char *path)
{
    char p[512];
    struct stat st;
    under(root, path, p, sizeof p);
    return lstat(p, &st) == 0 && st.st_uid == 0 && !S_ISLNK(st.st_mode);
}

/* The graphical firewall programs, by their desktop files (gaudit_fw_tool_name order). */
static const char *const tool_files[GAUDIT_FW_TOOL_COUNT] = {
    "/usr/share/applications/gufw.desktop",
    "/usr/share/applications/firewall-config.desktop",
    "/usr/share/applications/kcm_firewall.desktop",
};

/* The services, by what their packages install (gaudit_fw_service_name order). */
static const char *const service_files[GAUDIT_FW_SERVICE_COUNT] = {
    "/etc/ufw/applications.d/openssh-server",
    "/etc/ufw/applications.d/kdeconnect",
    "/usr/share/gnome-shell/extensions/gsconnect@andyholmes.github.io",
    "/etc/ufw/applications.d/syncthing",
};

/* SSH counts only when its server starts: the service, or the socket that
 * starts it on demand (Ubuntu's default since 22.10). */
static int ssh_enabled(const char *root)
{
    static const char *const links[] = {
        "/etc/systemd/system/multi-user.target.wants/ssh.service",
        "/etc/systemd/system/multi-user.target.wants/sshd.service",
        "/etc/systemd/system/sockets.target.wants/ssh.socket",
        "/etc/systemd/system/sockets.target.wants/sshd.socket",
    };
    for (size_t i = 0; i < sizeof links / sizeof links[0]; i++)
        if (exists(root, links[i]))
            return 1;
    return 0;
}

static int emit_item(FILE *out, const char *head, const char *value)
{
    char buf[256];
    return gaudit_fw_format_item(head, value, buf, sizeof buf) == 0 && fputs(buf, out) >= 0 ? 0 : -1;
}

/* The programs' own files, as the backends' tables have them. */
static const char *const program_files[GAUDIT_FW_PROGRAM_COUNT] = {
    "/usr/sbin/ufw", "/usr/sbin/firewalld", "/usr/sbin/nft",
};

int gaudit_firewall_collect(const char *root, const int *installed, uid_t uid, FILE *out)
{
    char buf[512];
    unsigned programs = 0;
    int ufw_ipv6 = 0;
    for (int id = 0; id < GAUDIT_FW_PROGRAM_COUNT; id++) {
        gaudit_fw_program p = { .id = id, .ipv6 = 2, .unit = 2 };
        p.installed = installed != NULL ? installed[id] : exists(root, program_files[id]);
        switch (id) {
        case GAUDIT_FW_UFW:
            p.on = p.installed ? yes_no(root, "/etc/ufw/ufw.conf", "ENABLED") : 0;
            if (p.installed) {
                p.ipv6 = yes_no(root, "/etc/default/ufw", "IPV6");
                p.unit = unit_enabled(root, "ufw.service");
            }
            ufw_ipv6 = p.ipv6 == 1;
            break;
        case GAUDIT_FW_FIREWALLD:
            p.on = unit_enabled(root, "firewalld.service");
            break;
        default:
            p.on = unit_enabled(root, "nftables.service");
            break;
        }
        /* nft comes along on most systems; nftables counts only when its
         * service loads rules at start-up. */
        if (!p.installed || (id == GAUDIT_FW_NFTABLES && !p.on))
            continue;
        if (gaudit_fw_format_program(&p, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
            return 1;
        programs++;
    }

    for (int i = 0; i < GAUDIT_FW_TOOL_COUNT; i++)
        if (root_owned(root, tool_files[i]) && emit_item(out, "fw-tool", gaudit_fw_tool_name(i)) != 0)
            return 1;
    for (int i = 0; i < GAUDIT_FW_SERVICE_COUNT; i++)
        if (root_owned(root, service_files[i]) && (i != 0 || ssh_enabled(root))
            && emit_item(out, "fw-service", gaudit_fw_service_name(i)) != 0)
            return 1;
    char proc[512], nets[GAUDIT_LAN_MAX][GAUDIT_LAN_NET_MAX];
    under(root, "/proc", proc, sizeof proc);
    int n_nets = gaudit_lan_nets(proc, ufw_ipv6, nets, GAUDIT_LAN_MAX);
    for (int i = 0; i < n_nets; i++)
        if (emit_item(out, "fw-lan", nets[i]) != 0)
            return 1;

    char tcp[512], tcp6[512];
    under(root, "/proc/net/tcp", tcp, sizeof tcp);
    under(root, "/proc/net/tcp6", tcp6, sizeof tcp6);
    gaudit_listening ls = { 0 };
    gaudit_fw_listening l = { .status = 1 };
    if (gaudit_listening_read(tcp, tcp6, uid, &ls) == 0)
        l = (gaudit_fw_listening){ .status = 0, .services = ls.services, .own = ls.own,
                                   .ssh = ls.ssh };
    gaudit_fw_end e = { .programs = programs, .ipv6_used = ipv6_used(root) };
    if (gaudit_fw_format_listening(&l, buf, sizeof buf) != 0 || fputs(buf, out) < 0
        || gaudit_fw_format_end(&e, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_firewall_mode(int argc, char *argv[])
{
    if (argc != 3 || strcmp(argv[2], "quick") != 0)
        return 2;
    /* Installed as the backend knows it, as the page for choosing one does;
     * nftables has no capability, so its file. */
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    static const char *const caps[GAUDIT_FW_PROGRAM_COUNT] = { "ufw", "firewalld", NULL };
    int installed[GAUDIT_FW_PROGRAM_COUNT];
    for (int id = 0; id < GAUDIT_FW_PROGRAM_COUNT; id++) {
        struct stat st;
        installed[id] = caps[id] != NULL
                            ? pkg != NULL && pkg->capability != NULL
                                  && gaudit_capability_present(pkg->capability(caps[id]))
                            : stat(program_files[id], &st) == 0;
    }
    return gaudit_firewall_collect("", installed, getuid(), stdout);
}
