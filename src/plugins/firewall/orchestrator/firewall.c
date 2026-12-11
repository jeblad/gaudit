/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "firewall-mode.h"

#include "config.h"

#include "firewall.h"
#include "gaudit/backend.h"
#include "lan.h"
#include "listening.h"
#include "netguard.h"
#include "ng-notify.h"
#include "place.h"
#include "place-names.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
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

/* --- Bridges and forwarding (John, 2026-12-07) ------------------------------ */

/* "0" or "1" in a /proc setting: 0, 1, or 2 when it cannot be read.
 * absent_is: what a file that is not there means, 2 or 0. */
static int proc_flag(const char *root, const char *path, int absent_is)
{
    char p[512], line[16];
    under(root, path, p, sizeof p);
    FILE *f = fopen(p, "re");
    if (f == NULL)
        return errno == ENOENT ? absent_is : 2;
    int v = 2;
    if (fgets(line, sizeof line, f) != NULL && (line[0] == '0' || line[0] == '1')
        && (line[1] == '\n' || line[1] == '\0'))
        v = line[0] - '0';
    fclose(f);
    return v;
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(a, b);
}

/* Whether a port is one made for a virtual machine or a container: a
 * tun/tap device (it has a tun_flags file), or named as the tools name
 * theirs. */
static int guest_port(const char *root, const char *port)
{
    char rel[256];
    snprintf(rel, sizeof rel, "/sys/class/net/%s/tun_flags", port);
    return exists(root, rel) || strncmp(port, "vnet", 4) == 0 || strncmp(port, "tap", 3) == 0
           || strncmp(port, "veth", 4) == 0;
}

/* One line per bridge, by name, at most GAUDIT_FW_BRIDGE_MAX. */
static int emit_bridges(const char *root, FILE *out)
{
    char dir[512];
    under(root, "/sys/class/net", dir, sizeof dir);
    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;
    char names[64][GAUDIT_FW_IFACE_MAX];
    int n = 0;
    for (struct dirent *e; (e = readdir(d)) != NULL && n < 64;) {
        char rel[256];
        if (!gaudit_fw_iface_plain(e->d_name))
            continue;
        snprintf(rel, sizeof rel, "/sys/class/net/%.15s/bridge", e->d_name);
        if (exists(root, rel))
            snprintf(names[n++], sizeof names[0], "%.15s", e->d_name);
    }
    closedir(d);
    qsort(names, (size_t)n, sizeof names[0], name_cmp);
    int nf = proc_flag(root, "/proc/sys/net/bridge/bridge-nf-call-iptables", 0);
    for (int i = 0; i < n && i < GAUDIT_FW_BRIDGE_MAX; i++) {
        gaudit_fw_bridge b = { .nf = nf };
        snprintf(b.name, sizeof b.name, "%s", names[i]);
        char ports[512];
        snprintf(ports, sizeof ports, "/sys/class/net/%s/brif", names[i]);
        char full[512];
        under(root, ports, full, sizeof full);
        DIR *pd = opendir(full);
        for (struct dirent *e; pd != NULL && (e = readdir(pd)) != NULL;) {
            char rel[320];
            if (!gaudit_fw_iface_plain(e->d_name))
                continue;
            snprintf(rel, sizeof rel, "/sys/class/net/%s/device", e->d_name);
            if (exists(root, rel))
                b.physical += b.physical < 64;
            else if (guest_port(root, e->d_name))
                b.guests += b.guests < 64;
        }
        if (pd != NULL)
            closedir(pd);
        char buf[160];
        if (gaudit_fw_format_bridge(&b, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
            return -1;
    }
    return 0;
}

/* Whether the computer routes between networks, when either can be read. */
static int emit_forward(const char *root, FILE *out)
{
    gaudit_fw_forward fw = {
        .v4 = proc_flag(root, "/proc/sys/net/ipv4/ip_forward", 2),
        .v6 = proc_flag(root, "/proc/sys/net/ipv6/conf/all/forwarding", 2),
    };
    char buf[64];
    if (fw.v4 == 2 && fw.v6 == 2)
        return 0;
    return gaudit_fw_format_forward(&fw, buf, sizeof buf) == 0 && fputs(buf, out) >= 0 ? 0 : -1;
}

/* One line per listening port, with the program when it is the user's own
 * and the name the port usually has. */
static int emit_ports(const char *root, uid_t uid, FILE *out)
{
    char proc[512], tcp[512], tcp6[512], services[512];
    under(root, "/proc", proc, sizeof proc);
    under(root, "/proc/net/tcp", tcp, sizeof tcp);
    under(root, "/proc/net/tcp6", tcp6, sizeof tcp6);
    under(root, "/etc/services", services, sizeof services);
    gaudit_listen_port ports[GAUDIT_FW_PORT_MAX];
    int n = gaudit_listening_ports(tcp, tcp6, uid, ports, GAUDIT_FW_PORT_MAX);
    for (int i = 0; i < n; i++) {
        gaudit_fw_port p = { .port = ports[i].port, .own = ports[i].own };
        if (ports[i].own && ports[i].inode != 0)
            (void)gaudit_listening_program(proc, uid, ports[i].inode, p.program, sizeof p.program);
        (void)gaudit_service_name(services, ports[i].port, p.service, sizeof p.service);
        char buf[160];
        if (gaudit_fw_format_port(&p, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
            return -1;
    }
    return 0;
}

/* --- Places (gaudit-netguard) ------------------------------------------ */

/* A whole small file of root's, never through a link: 1 read, 0 not there,
 * -1 not root's, not a regular file, or too large. */
static int read_root_file(const char *root, const char *path, char *buf, size_t cap, size_t *len)
{
    char p[512];
    under(root, path, p, sizeof p);
    FILE *f = fopen(p, "re");
    if (f == NULL)
        return errno == ENOENT ? 0 : -1;
    struct stat st, lst;
    int ok = lstat(p, &lst) == 0 && S_ISREG(lst.st_mode) && fstat(fileno(f), &st) == 0
             && S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & 022) == 0
             && st.st_ino == lst.st_ino && st.st_size >= 0 && (size_t)st.st_size < cap;
    size_t n = ok ? fread(buf, 1, cap - 1, f) : 0;
    if (ok && ferror(f))
        ok = 0;
    fclose(f);
    if (!ok)
        return -1;
    buf[n] = '\0';
    *len = n;
    return 1;
}

/* A battery of the computer's own (a laptop), not a mouse's or a phone's. */
static int has_battery(const char *root)
{
    char dir[512];
    under(root, "/sys/class/power_supply", dir, sizeof dir);
    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;
    int found = 0;
    struct dirent *e;
    while (!found && (e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.' || strlen(e->d_name) > 64)
            continue;
        char rel[320], type[32] = "", scope[32] = "";
        snprintf(rel, sizeof rel, "/sys/class/power_supply/%s/type", e->d_name);
        char p[512];
        under(root, rel, p, sizeof p);
        FILE *f = fopen(p, "re");
        if (f != NULL) {
            if (fgets(type, sizeof type, f) == NULL)
                type[0] = '\0';
            fclose(f);
        }
        snprintf(rel, sizeof rel, "/sys/class/power_supply/%s/scope", e->d_name);
        under(root, rel, p, sizeof p);
        f = fopen(p, "re");
        if (f != NULL) {
            if (fgets(scope, sizeof scope, f) == NULL)
                scope[0] = '\0';
            fclose(f);
        }
        found = strncmp(type, "Battery", 7) == 0 && strncmp(scope, "Device", 6) != 0;
    }
    closedir(d);
    return found;
}

int gaudit_firewall_places_emit(const char *pub, const char *state_line, int battery, int undo,
                                const char *names, const char *here_ssid, long long now, FILE *out)
{
    gaudit_fw_netguard g = { .ok = 1, .place = GAUDIT_PLACE_UNSURE };
    g.on = pub != NULL;
    g.battery = battery ? 1 : 0;
    g.undo = !g.on && undo;
    gaudit_ng_state st;
    if (g.on && state_line != NULL && gaudit_ng_state_parse(state_line, &st) == 0) {
        g.state = 1;
        g.ok = st.ok;
        g.open = st.open;
        g.pending = st.pending;
        g.place = st.place;
        snprintf(g.id, sizeof g.id, "%s", st.id);
    }
    char buf[256];
    if (gaudit_fw_format_netguard(&g, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return -1;
    if (!g.on)
        return 0;

    /* Strict: a line that is not a public place line spoils the whole list. */
    gaudit_known_place list[GAUDIT_FW_PLACE_MAX];
    int n = 0;
    for (const char *line = pub; *line != '\0';) {
        const char *nl = strchr(line, '\n');
        size_t ll = nl != NULL ? (size_t)(nl - line) : strlen(line);
        if (ll > 0) {
            char one[512];
            if (ll >= sizeof one || n >= GAUDIT_FW_PLACE_MAX)
                return 0;
            memcpy(one, line, ll);
            one[ll] = '\0';
            if (gaudit_public_place_parse(one, &list[n]) != 0)
                return 0;
            n++;
        }
        line += ll + (nl != NULL ? 1 : 0);
    }
    static gaudit_place_name named[GAUDIT_PLACE_NAMES_MAX];
    int n_named = gaudit_place_names_parse(names, named, GAUDIT_PLACE_NAMES_MAX);
    for (int i = 0; i < n; i++) {
        gaudit_fw_place p = {
            .home = list[i].home, .open = list[i].open, .medium = list[i].medium,
            /* Here only at a known place: a lookalike is not that place. */
            .here = g.place == GAUDIT_PLACE_KNOWN && g.id[0] != '\0' && strcmp(g.id, list[i].id) == 0,
            .days = list[i].added <= now ? (now - list[i].added) / 86400 : 0,
        };
        snprintf(p.id, sizeof p.id, "%s", list[i].id);
        /* The user's name for it, and the network's own: as read now where
         * the computer is, else as it was when the place was added. */
        const char *name = gaudit_place_name_for(named, n_named, p.id);
        const char *ssid = p.here && here_ssid != NULL && gaudit_place_name_ok(here_ssid)
                               ? here_ssid : list[i].ssid;
        snprintf(p.name, sizeof p.name, "%s", name != NULL ? name : "");
        snprintf(p.ssid, sizeof p.ssid, "%s", gaudit_place_name_ok(ssid) ? ssid : "");
        if (gaudit_fw_format_place(&p, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
            return -1;
    }
    return 0;
}

/* The function's state and the public list of places, as root wrote them,
 * never the root-only list: nothing of where the computer has been
 * reaches this side. */
static int emit_places(const char *root, uid_t uid, FILE *out)
{
    static char pub[16384];
    size_t len = 0;
    int on = read_root_file(root, "/etc/gaudit/places.public", pub, sizeof pub, &len) == 1;
    char sl[400];
    size_t sn = 0;
    int have_state = on && read_root_file(root, "/run/gaudit/netguard", sl, sizeof sl, &sn) == 1;
    /* The user's own names, and the network's name over the air, on the
     * real system only (a test's tree has neither). */
    char *names = NULL;
    gaudit_place now;
    memset(&now, 0, sizeof now);
    if (on && root[0] == '\0') {
        const struct passwd *pw = getpwuid(uid);
        (void)gaudit_place_read("", &now);
        names = pw != NULL ? gaudit_place_names_load(pw->pw_dir) : NULL;
    }
    /* Switched off, with the places set aside for undoing it: only that they
     * are there can be seen from here (netguard-set.h). */
    char aside[512];
    struct stat ust;
    under(root, "/run/gaudit-undo", aside, sizeof aside);
    int undo = !on && lstat(aside, &ust) == 0 && S_ISDIR(ust.st_mode);
    int r = gaudit_firewall_places_emit(on ? pub : NULL, have_state ? sl : NULL, has_battery(root), undo, names,
                                        now.ssid, (long long)time(NULL), out);
    free(names);
    return r;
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

    if (emit_bridges(root, out) != 0 || emit_forward(root, out) != 0 || emit_ports(root, uid, out) != 0
        || emit_places(root, uid, out) != 0)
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

/* systemctl --user, with a fixed argv and an environment of its own (the
 * runtime folder worked out from the uid, never taken from the caller). */
static int user_systemctl(const char *home, unsigned uid, const char *verb, int now, const char *unit)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char env_home[1100], env_run[64];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        snprintf(env_run, sizeof env_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
        char *const env[] = { env_home, (char *)"LC_ALL=C", env_run, NULL };
        char *argv[6];
        size_t n = 0;
        argv[n++] = (char *)"/usr/bin/systemctl";
        argv[n++] = (char *)"--user";
        argv[n++] = (char *)verb;
        if (now)
            argv[n++] = (char *)"--now";
        if (unit != NULL)
            argv[n++] = (char *)unit;
        argv[n] = NULL;
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* gaudit-orchestrator firewall notify on|off: the units that start the
 * companion when gaudit-netguard decides, written and the path unit switched
 * on, or switched off and removed; only the program's own files. */
static int notify_user(int on, int restore)
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 2;
    const char *home = pw->pw_dir;
    unsigned uid = (unsigned)getuid();
    char result[16];
    if (!on)
        (void)user_systemctl(home, uid, "disable", 1, GAUDIT_NG_NOTIFY_PATH);
    int r = gaudit_ng_notify_files(home, GAUDIT_PLACES_NOTIFY_PATH, on, result, sizeof result);
    if (r == 0 && (user_systemctl(home, uid, "daemon-reload", 0, NULL) != 0
                   || (on && user_systemctl(home, uid, "enable", 1, GAUDIT_NG_NOTIFY_PATH) != 0)))
        snprintf(result, sizeof result, "error");
    /* Switched off: the places are forgotten, so their names are too. */
    if (!on)
        (void)gaudit_place_names_set_aside(home);
    else
        (void)gaudit_place_names_return(home, restore);
    printf("(fw-notify-done (result \"%s\"))\n", result);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* gaudit-orchestrator firewall place-name <id> [name]: the user's own name
 * for a place, kept in the user's area (place-names.h); without a name it
 * is removed, and the network's own is shown again. */
static int place_name_user(const char *id, const char *name)
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 2;
    int r = gaudit_place_name_set(pw->pw_dir, id, name);
    printf("(fw-place-name-done (result \"%s\"))\n", r == 0 ? "written" : "error");
    return fflush(stdout) == 0 ? 0 : 1;
}

int gaudit_firewall_mode(int argc, char *argv[])
{
    if ((argc == 4 || argc == 5) && strcmp(argv[2], "place-name") == 0) {
        const char *name = argc == 5 ? argv[4] : "";
        if (name[0] != '\0' && !gaudit_place_name_ok(name))
            return 2;
        return place_name_user(argv[3], name);
    }
    /* The places alone, for a report that follows them (gaudit-places-follow.c). */
    if (argc == 3 && strcmp(argv[2], "places") == 0)
        return emit_places("", getuid(), stdout) == 0 && puts("(fw-places-end)") >= 0 && fflush(stdout) == 0
                   ? 0 : 1;
    if (argc == 4 && strcmp(argv[2], "notify") == 0
        && (strcmp(argv[3], "on") == 0 || strcmp(argv[3], "off") == 0 || strcmp(argv[3], "restore") == 0))
        return notify_user(strcmp(argv[3], "off") != 0, strcmp(argv[3], "restore") == 0);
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
