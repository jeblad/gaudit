/* SPDX-License-Identifier: GPL-3.0-only */
/* Slowing down repeated failed SSH logins: the program's own drop-in for
 * the SSH server, one of two fixed profiles, never a setting to tune
 * (John, 2026-12-05). The same text is shown on the page, written by the
 * helper and recognized again in the collection, so the three cannot drift
 * apart. Plain C, no GLib; built into the collection and the helper.
 *
 * It uses PerSourcePenalties, new in OpenSSH 9.8 (an older sshd would
 * refuse the file and not start), and MaxAuthTries. The file is read
 * where sshd_config's Include puts it: sshd takes the first value it
 * meets, and the drop-in's name sorts before most others, so it wins over
 * a later setting in the main file. The collection reads the effective
 * value again afterwards, never taking the file as proof. */
#pragma once

#include <stddef.h>

typedef enum {
    GAUDIT_SSH_BRAKE_STANDARD,  /* OpenSSH's own values, spelled out */
    GAUDIT_SSH_BRAKE_STRICT,    /* a source is held longer, and fewer tries per connection */
    GAUDIT_SSH_BRAKE_N,
} gaudit_ssh_brake_profile;

#define GAUDIT_SSH_BRAKE_PATH     "etc/ssh/sshd_config.d/10-gaudit-brake.conf"
#define GAUDIT_SSH_BRAKE_TEMPLATE "core.remote-access.ssh-brake"

/* The first OpenSSH release with PerSourcePenalties, as major * 100 + minor. */
#define GAUDIT_SSH_BRAKE_MIN_VERSION 908

/* "standard", "strict"; NULL out of range. */
const char *gaudit_ssh_brake_id(int profile);
/* The profile named id, or -1. */
int gaudit_ssh_brake_from_id(const char *id);
/* The file's text, with a comment in English (the helper never translates). */
const char *gaudit_ssh_brake_text(int profile);

/* Which profile's file is in place under root ("" or NULL: the real tree):
 * -1 none, otherwise the profile; -2 a file of that name that is not
 * exactly one of the program's. The file must be a regular file of root's
 * (any owner when a prefix is given, for tests). */
int gaudit_ssh_brake_find(const char *root);

/* The version of the SSH server package, as major * 100 + minor (OpenSSH
 * 9.8 is 908, 10.0 is 1000), 0 when not known. Read from the package
 * database (dpkg only for now), never by running sshd. */
unsigned gaudit_ssh_version(const char *root);
