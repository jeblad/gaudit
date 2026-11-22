/* SPDX-License-Identifier: GPL-3.0-only */
/* The system tools' operations a fix page can run (Updates' apt and
 * systemctl ones, and the Firewall's ufw and firewalld ones), in one
 * table both sides use: the helper runs argv, the GUI shows the same argv
 * as the command to copy, so what is shown is what runs. The run button
 * sends the operation's name only, never the text. Plain C, no
 * dependencies: it is compiled into the helper and into the GUI. */
#pragma once

#include <stddef.h>

#define GAUDIT_APT_MAX_PACKAGES 40

/* What may follow an operation's fixed argv. */
typedef enum {
    GAUDIT_APT_ARGS_NONE = 0,
    GAUDIT_APT_ARGS_PACKAGES,  /* one or more plain package names (reinstall) */
    GAUDIT_APT_ARGS_PPA,       /* exactly one "ppa:owner/name" (add-ppa) */
    GAUDIT_APT_ARGS_NET,       /* exactly one local network, "192.168.1.0/24" (the Firewall's) */
    GAUDIT_APT_ARGS_UNIT,      /* exactly one unit from the fixed list (Shared Folder's locks) */
    GAUDIT_APT_ARGS_SNAP_PLUG, /* exactly one "<snap>:<plug>" (the Snap plugin's disconnect) */
} gaudit_apt_args;

typedef struct {
    const char *name;          /* e.g. "apt-upgrade-update" */
    const char *const *argv;   /* absolute path first, NULL-terminated */
    gaudit_apt_args args;
    const char *const *tail;   /* fixed words after the arguments, or NULL */
} gaudit_apt_op;

/* The operation with this name, or NULL. */
const gaudit_apt_op *gaudit_apt_op_find(const char *name);

/* The command as the page shows it and the user copies it: "sudo", then
 * argv with the program's own name instead of its path, then the
 * arguments, each checked for the operation's kind (and their number),
 * then the tail.
 * 0 on success, -1 if one is refused or it does not fit. */
int gaudit_apt_op_shown(const gaudit_apt_op *op, const char *const *args, size_t n_args,
                        char *buf, size_t len);

/* Whether args (n_args of them) may follow op: the right number, and each
 * plain for its kind. Says nothing about whether they exist here. */
int gaudit_apt_op_args_ok(const gaudit_apt_op *op, const char *const *args, size_t n_args);

/* A package name that may go into the command: [a-z0-9][a-z0-9+.-]+,
 * optionally ":arch". 1 yes, 0 no. */
int gaudit_apt_plain_package(const char *name);

/* A Launchpad PPA that may go into the command: "ppa:" then owner and
 * name, each [a-z0-9][a-z0-9+.-]*, at most 64 characters, "/" between.
 * 1 yes, 0 no. */
int gaudit_apt_plain_ppa(const char *ppa);

/* A system unit Shared Folder may lock or unlock: one of a fixed list of
 * servers that share files (ksmbd, rsync, netatalk, Apache, nginx,
 * lighttpd). 1 yes, 0 no. */
int gaudit_apt_lockable_unit(const char *unit);

/* A snap's plug that may be disconnected: "<snap>:<plug>", each a name as
 * snapd allows them ([a-z0-9-], not starting or ending with '-', at most
 * 63). Disconnecting only takes access away; connecting again is the
 * user's own command, shown on the page. 1 yes, 0 no. */
int gaudit_apt_plain_snap_plug(const char *ref);
