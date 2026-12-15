/* SPDX-License-Identifier: GPL-3.0-only */
#include "apt-ops.h"

#include "lan.h"

#include <stdio.h>
#include <string.h>

/* Changed settings files are kept, without a question: nothing could
 * answer one when it runs from the page. */
#define APT_GET "/usr/bin/apt-get", "-y", \
    "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"

static const char *const update_argv[] = { "/usr/bin/apt-get", "update", NULL };
static const char *const upgrade_argv[] = { APT_GET, "--with-new-pkgs", "upgrade", NULL };
/* apt 2.7.0 and newer: the lists first, in the same command. */
static const char *const upgrade_update_argv[] = { APT_GET, "--with-new-pkgs", "upgrade", "--update", NULL };
static const char *const timers_argv[] = {
    "/usr/bin/systemctl", "enable", "--now", "apt-daily.timer", "apt-daily-upgrade.timer", NULL,
};
static const char *const reinstall_argv[] = { APT_GET, "install", "--reinstall", NULL };
/* Sets the PPA up for the release running, with its signing key from
 * Launchpad, and fetches the lists; -y: nothing could answer its question. */
static const char *const add_ppa_argv[] = { "/usr/bin/add-apt-repository", "-y", NULL };

/* The Firewall's (core.firewall): switching the program on, and letting a
 * service in from one local network the computer is on (lan.h), each only
 * when the user chooses it. --force: ufw otherwise asks whether to go on,
 * since it can cut an SSH session, and nothing could answer it from the
 * page; the page says so instead. The services by the ufw profiles their
 * own packages ship (checked in Ubuntu 26.04's packages, 2026-11-21:
 * openssh-server's OpenSSH, kdeconnect's KDEConnect, syncthing's
 * syncthing); GSConnect ships none, so its ports, those of KDE Connect,
 * whose protocol it speaks. */
static const char *const ufw_allow_from_argv[] = { "/usr/sbin/ufw", "allow", "from", NULL };
static const char *const tail_ssh[] = { "to", "any", "app", "OpenSSH", NULL };
static const char *const tail_kdeconnect[] = { "to", "any", "app", "KDEConnect", NULL };
static const char *const tail_syncthing[] = { "to", "any", "app", "syncthing", NULL };
static const char *const tail_gsconnect_tcp[] = { "to", "any", "port", "1714:1764", "proto", "tcp", NULL };
static const char *const tail_gsconnect_udp[] = { "to", "any", "port", "1714:1764", "proto", "udp", NULL };
/* A graphical program for the firewall, recommended when none is there:
 * the package from the archive, as any apt step. */
static const char *const install_gufw_argv[] = { APT_GET, "install", "gufw", NULL };
static const char *const install_fwconfig_argv[] = { APT_GET, "install", "firewall-config", NULL };
/* Antivirus's (core.antivirus): freshclam's service
 * switched on, and ClamTk, a program to scan with, from the archive. */
static const char *const freshclam_enable_argv[] = {
    "/usr/bin/systemctl", "enable", "--now", "clamav-freshclam.service", NULL,
};
static const char *const install_clamtk_argv[] = { APT_GET, "install", "clamtk", NULL };
/* Set up from a plugin's page when what is essential is missing:
 * ClamAV with freshclam, and a firewall, from the archive. */
static const char *const install_clamav_argv[] = { APT_GET, "install", "clamav", "clamav-freshclam", NULL };
static const char *const install_ufw_argv[] = { APT_GET, "install", "ufw", NULL };
/* ufw's service started with the computer again: its own
 * setting on, its service switched off, so nothing loads its rules. */
static const char *const ufw_unit_enable_argv[] = {
    "/usr/bin/systemctl", "enable", "--now", "ufw.service", NULL,
};
static const char *const install_firewalld_argv[] = { APT_GET, "install", "firewalld", NULL };
/* Backup's Set Up: Vorta, a graphical program for Borg;
 * Déjà Dup, which brings restic with it; restic alone; duplicity, alone or
 * with Déjà Dup (which only suggests it now). Checked in Ubuntu 26.10's
 * archive, 2026-11-29: Pika Backup is a Flatpak only. */
static const char *const install_vorta_argv[] = { APT_GET, "install", "vorta", NULL };
static const char *const install_deja_dup_argv[] = { APT_GET, "install", "deja-dup", NULL };
static const char *const install_restic_argv[] = { APT_GET, "install", "restic", NULL };
static const char *const install_duplicity_argv[] = { APT_GET, "install", "duplicity", NULL };
static const char *const install_deja_dup_duplicity_argv[] = { APT_GET, "install", "deja-dup", "duplicity", NULL };
/* ClamAV's service, for the program's own scan with clamdscan: installed
 * from the archive (its package switches the service on by itself,
 * checked in Ubuntu 26.04, 2026-11-23), or switched on. */
static const char *const install_clamd_argv[] = { APT_GET, "install", "clamav-daemon", NULL };
/* Backup's (core.backup): Borg, and secret-tool, which
 * keeps the program's backup's passphrase in GNOME Keyring. */
static const char *const install_borg_argv[] = { APT_GET, "install", "borgbackup", "libsecret-tools", NULL };
/* The secondary copies kept by root: archivemount, which mounts their
 * container for the uploader and for a restore. */
static const char *const install_archivemount_argv[] = { APT_GET, "install", "archivemount", NULL };
static const char *const clamd_enable_argv[] = {
    "/usr/bin/systemctl", "enable", "--now", "clamav-daemon.service", NULL,
};
/* Shared Folder's (core.shared-folder): MiniDLNA, a system service,
 * locked until it is needed, or unlocked. */
static const char *const minidlna_lock_argv[] = { "/usr/bin/systemctl", "mask", "--now", "minidlna.service", NULL };
static const char *const minidlna_unlock_argv[] = { "/usr/bin/systemctl", "unmask", "minidlna.service", NULL };
static const char *const nfs_lock_argv[] = { "/usr/bin/systemctl", "mask", "--now", "nfs-server.service", NULL };
static const char *const nfs_unlock_argv[] = { "/usr/bin/systemctl", "unmask", "nfs-server.service", NULL };
static const char *const vsftpd_lock_argv[] = { "/usr/bin/systemctl", "mask", "--now", "vsftpd.service", NULL };
static const char *const vsftpd_unlock_argv[] = { "/usr/bin/systemctl", "unmask", "vsftpd.service", NULL };
static const char *const proftpd_lock_argv[] = { "/usr/bin/systemctl", "mask", "--now", "proftpd.service", NULL };
static const char *const proftpd_unlock_argv[] = { "/usr/bin/systemctl", "unmask", "proftpd.service", NULL };
static const char *const pureftpd_lock_argv[] = { "/usr/bin/systemctl", "mask", "--now", "pure-ftpd.service", NULL };
static const char *const pureftpd_unlock_argv[] = { "/usr/bin/systemctl", "unmask", "pure-ftpd.service", NULL };
/* Any of the servers below, locked until needed or unlocked: the unit is
 * the argument, checked against this list on every side. */
static const char *const service_lock_argv[] = { "/usr/bin/systemctl", "mask", "--now", NULL };
static const char *const service_unlock_argv[] = { "/usr/bin/systemctl", "unmask", NULL };
static const char *const lockable_units[] = {
    "ksmbd.service", "rsync.service", "netatalk.service",
    "apache2.service", "nginx.service", "lighttpd.service",
    "gnome-remote-desktop.service",   /* remote login, the system's */
};

int gaudit_apt_lockable_unit(const char *unit)
{
    for (size_t i = 0; unit != NULL && i < sizeof lockable_units / sizeof lockable_units[0]; i++)
        if (strcmp(unit, lockable_units[i]) == 0)
            return 1;
    return 0;
}

static const char *const snap_disconnect_argv[] = { "/usr/bin/snap", "disconnect", NULL };

static int snap_name(const char *s, size_t n)
{
    if (n == 0 || n > 63 || s[0] == '-' || s[n - 1] == '-')
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-'))
            return 0;
    return 1;
}

int gaudit_apt_plain_snap_plug(const char *ref)
{
    const char *colon = ref != NULL ? strchr(ref, ':') : NULL;
    return colon != NULL && snap_name(ref, (size_t)(colon - ref)) && snap_name(colon + 1, strlen(colon + 1));
}

static const char *const ufw_enable_argv[] = { "/usr/sbin/ufw", "--force", "enable", NULL };
static const char *const firewalld_enable_argv[] = {
    "/usr/bin/systemctl", "enable", "--now", "firewalld.service", NULL,
};

static const gaudit_apt_op ops[] = {
    { "apt-update",         update_argv,         GAUDIT_APT_ARGS_NONE, NULL },
    { "apt-upgrade",        upgrade_argv,        GAUDIT_APT_ARGS_NONE, NULL },
    { "apt-upgrade-update", upgrade_update_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "enable-apt-timers",  timers_argv,         GAUDIT_APT_ARGS_NONE, NULL },
    { "reinstall",          reinstall_argv,      GAUDIT_APT_ARGS_PACKAGES, NULL },
    { "add-ppa",            add_ppa_argv,        GAUDIT_APT_ARGS_PPA, NULL },
    { "ufw-allow-ssh",      ufw_allow_from_argv, GAUDIT_APT_ARGS_NET, tail_ssh },
    { "ufw-allow-kdeconnect", ufw_allow_from_argv, GAUDIT_APT_ARGS_NET, tail_kdeconnect },
    { "ufw-allow-syncthing", ufw_allow_from_argv, GAUDIT_APT_ARGS_NET, tail_syncthing },
    { "ufw-allow-gsconnect-tcp", ufw_allow_from_argv, GAUDIT_APT_ARGS_NET, tail_gsconnect_tcp },
    { "ufw-allow-gsconnect-udp", ufw_allow_from_argv, GAUDIT_APT_ARGS_NET, tail_gsconnect_udp },
    { "ufw-enable",         ufw_enable_argv,     GAUDIT_APT_ARGS_NONE, NULL },
    { "firewalld-enable",   firewalld_enable_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-gufw",       install_gufw_argv,   GAUDIT_APT_ARGS_NONE, NULL },
    { "minidlna-lock",      minidlna_lock_argv,  GAUDIT_APT_ARGS_NONE, NULL },
    { "minidlna-unlock",    minidlna_unlock_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "nfs-lock",           nfs_lock_argv,       GAUDIT_APT_ARGS_NONE, NULL },
    { "nfs-unlock",         nfs_unlock_argv,     GAUDIT_APT_ARGS_NONE, NULL },
    { "vsftpd-lock",        vsftpd_lock_argv,    GAUDIT_APT_ARGS_NONE, NULL },
    { "vsftpd-unlock",      vsftpd_unlock_argv,  GAUDIT_APT_ARGS_NONE, NULL },
    { "proftpd-lock",       proftpd_lock_argv,   GAUDIT_APT_ARGS_NONE, NULL },
    { "proftpd-unlock",     proftpd_unlock_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "pure-ftpd-lock",     pureftpd_lock_argv,  GAUDIT_APT_ARGS_NONE, NULL },
    { "pure-ftpd-unlock",   pureftpd_unlock_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "service-lock",       service_lock_argv,   GAUDIT_APT_ARGS_UNIT, NULL },
    { "service-unlock",     service_unlock_argv, GAUDIT_APT_ARGS_UNIT, NULL },
    { "install-firewall-config", install_fwconfig_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "snap-disconnect",    snap_disconnect_argv, GAUDIT_APT_ARGS_SNAP_PLUG, NULL },
    { "freshclam-enable",   freshclam_enable_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-clamtk",     install_clamtk_argv,  GAUDIT_APT_ARGS_NONE, NULL },
    { "install-clamav-daemon", install_clamd_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "clamd-enable",       clamd_enable_argv,    GAUDIT_APT_ARGS_NONE, NULL },
    { "install-borgbackup", install_borg_argv,    GAUDIT_APT_ARGS_NONE, NULL },
    { "install-archivemount", install_archivemount_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-clamav",     install_clamav_argv,  GAUDIT_APT_ARGS_NONE, NULL },
    { "install-ufw",        install_ufw_argv,     GAUDIT_APT_ARGS_NONE, NULL },
    { "ufw-unit-enable",    ufw_unit_enable_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-firewalld",  install_firewalld_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-vorta", install_vorta_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-deja-dup", install_deja_dup_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-restic", install_restic_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-duplicity", install_duplicity_argv, GAUDIT_APT_ARGS_NONE, NULL },
    { "install-deja-dup-duplicity", install_deja_dup_duplicity_argv, GAUDIT_APT_ARGS_NONE, NULL },
};

const gaudit_apt_op *gaudit_apt_op_find(const char *name)
{
    for (size_t i = 0; name != NULL && i < sizeof ops / sizeof ops[0]; i++)
        if (strcmp(ops[i].name, name) == 0)
            return &ops[i];
    return NULL;
}

static int append(char *buf, size_t len, size_t *used, const char *word)
{
    int n = snprintf(buf + *used, len - *used, "%s%s", *used > 0 ? " " : "", word);
    if (n < 0 || (size_t)n >= len - *used)
        return -1;
    *used += (size_t)n;
    return 0;
}

int gaudit_apt_op_args_ok(const gaudit_apt_op *op, const char *const *args, size_t n_args)
{
    if (op == NULL || (n_args > 0 && args == NULL))
        return 0;
    switch (op->args) {
    case GAUDIT_APT_ARGS_NONE:
        return n_args == 0;
    case GAUDIT_APT_ARGS_PACKAGES:
        if (n_args == 0 || n_args > GAUDIT_APT_MAX_PACKAGES)
            return 0;
        for (size_t i = 0; i < n_args; i++)
            if (!gaudit_apt_plain_package(args[i]))
                return 0;
        return 1;
    case GAUDIT_APT_ARGS_PPA:
        return n_args == 1 && gaudit_apt_plain_ppa(args[0]);
    case GAUDIT_APT_ARGS_NET:
        return n_args == 1 && gaudit_lan_plain_net(args[0]);
    case GAUDIT_APT_ARGS_UNIT:
        return n_args == 1 && gaudit_apt_lockable_unit(args[0]);
    case GAUDIT_APT_ARGS_SNAP_PLUG:
        return n_args == 1 && gaudit_apt_plain_snap_plug(args[0]);
    }
    return 0;
}

int gaudit_apt_op_shown(const gaudit_apt_op *op, const char *const *args, size_t n_args,
                        char *buf, size_t len)
{
    if (buf == NULL || len == 0 || !gaudit_apt_op_args_ok(op, args, n_args))
        return -1;
    size_t used = 0;
    buf[0] = '\0';
    const char *program = strrchr(op->argv[0], '/');
    if (append(buf, len, &used, "sudo") != 0
        || append(buf, len, &used, program != NULL ? program + 1 : op->argv[0]) != 0)
        return -1;
    for (size_t i = 1; op->argv[i] != NULL; i++)
        if (append(buf, len, &used, op->argv[i]) != 0)
            return -1;
    for (size_t i = 0; i < n_args; i++)
        if (append(buf, len, &used, args[i]) != 0)
            return -1;
    for (size_t i = 0; op->tail != NULL && op->tail[i] != NULL; i++)
        if (append(buf, len, &used, op->tail[i]) != 0)
            return -1;
    return 0;
}

int gaudit_apt_plain_package(const char *name)
{
    if (name == NULL)
        return 0;
    const char *colon = strchr(name, ':');
    size_t len = colon != NULL ? (size_t)(colon - name) : strlen(name);
    if (len < 2 || len > 100 || !((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= '0' && name[0] <= '9')))
        return 0;
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-'))
            return 0;
    }
    if (colon == NULL)
        return 1;
    if (colon[1] == '\0' || strlen(colon + 1) > 32)
        return 0;
    for (const char *c = colon + 1; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-'))
            return 0;
    return 1;
}

/* Launchpad's names: lower-case letters, digits, "+", "." and "-". */
static int plain_launchpad_name(const char *s, size_t len)
{
    if (len == 0 || len > 64 || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9')))
        return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-'))
            return 0;
    }
    return 1;
}

int gaudit_apt_plain_ppa(const char *ppa)
{
    if (ppa == NULL || strncmp(ppa, "ppa:", 4) != 0)
        return 0;
    const char *owner = ppa + 4, *slash = strchr(owner, '/');
    return slash != NULL && plain_launchpad_name(owner, (size_t)(slash - owner))
           && plain_launchpad_name(slash + 1, strlen(slash + 1));
}
