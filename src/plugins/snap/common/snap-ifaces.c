/* SPDX-License-Identifier: GPL-3.0-only */
#include "snap-ifaces.h"

#include <string.h>

/* Decided with John, 2026-11-22. */
static const char *const escape[] = {
    "snapd-control",                                          /* installs and changes snaps */
    "docker-support", "lxd-support", "multipass-support",     /* start containers: root in practice */
    "kubernetes-support", "greengrass-support",
    "kernel-module-control", "kernel-module-load",            /* straight into the kernel */
    "mount-control", "block-devices", "raw-volume",           /* or the disks */
    "physical-memory-control", "io-ports-control",
    "desktop-launch",                                         /* starts programs outside the sandbox */
};

static const char *const wide[] = {
    "home", "removable-media",                                /* files */
    "ssh-keys", "gpg-keys", "password-manager-service",       /* secrets */
    "x11",                                                    /* keys typed elsewhere */
    "camera", "audio-record", "raw-usb",                      /* devices */
    "network-control", "firewall-control", "system-observe",  /* the system */
    "process-control", "login-session-control",
};

static int in(const char *const *list, size_t n, const char *name)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(list[i], name) == 0)
            return 1;
    return 0;
}

int gaudit_sn_iface_has_write(const char *iface)
{
    return iface != NULL && (strcmp(iface, "personal-files") == 0 || strcmp(iface, "system-files") == 0);
}

gaudit_sn_iface_kind gaudit_sn_iface_kind_of(const char *iface, int write)
{
    if (iface == NULL)
        return GAUDIT_SN_IFACE_NONE;
    if (gaudit_sn_iface_has_write(iface))
        return write ? GAUDIT_SN_IFACE_ESCAPE : GAUDIT_SN_IFACE_WIDE;
    if (in(escape, sizeof escape / sizeof escape[0], iface))
        return GAUDIT_SN_IFACE_ESCAPE;
    if (in(wide, sizeof wide / sizeof wide[0], iface))
        return GAUDIT_SN_IFACE_WIDE;
    return GAUDIT_SN_IFACE_NONE;
}
