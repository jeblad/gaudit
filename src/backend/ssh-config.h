/* SPDX-License-Identifier: GPL-3.0-only */
/* How the SSH server is set up and who may log in to the user's own
 * account, read from files as an ordinary user (John, 2026-12-05):
 * /etc/ssh/sshd_config with its Include files, the units that start the
 * server, and ~/.ssh/authorized_keys. Never by asking the server. Plain C,
 * no GLib.
 *
 * Only what the program judges is read. OpenSSH takes the first value it
 * meets for most settings, so the first one wins here too, and a setting
 * not given has OpenSSH's own default. A Match block gives exceptions for
 * some users or addresses; they are not read, and `match` says that there
 * are some, so the caller does not claim more than the global part
 * allows. A file or an Include that cannot be read, or is nested too deep,
 * sets `incomplete`: what is read is then not the whole answer. The
 * defaults are OpenSSH's upstream ones and are to be checked against the
 * release a distribution ships. */
#pragma once

#include <stddef.h>

typedef struct {
    int read;        /* the main file was read */
    int incomplete;  /* an Include could not be read or was too deep */
    int match;       /* a Match block was seen: exceptions that are not read */
    int password;    /* PasswordAuthentication */
    int kbd;         /* KbdInteractiveAuthentication (and ChallengeResponseAuthentication) */
    int pam;         /* UsePAM */
    int pubkey;      /* PubkeyAuthentication */
    int empty;       /* PermitEmptyPasswords */
    int root;        /* PermitRootLogin: 0 no, 1 only with a key, 2 only forced commands, 3 yes */
    /* AuthenticationMethods: 0 not set (one method is enough), 1 every way in
     * needs two or more, 2 a key alone is enough, 3 another single method is,
     * 4 not understood, or names "none" */
    int methods;
    int sk_only;     /* only security keys (sk-*) are accepted as keys */
    int verify;      /* PubkeyAuthOptions has verify-required */
    int penalties;   /* PerSourcePenalties: 1 on (OpenSSH 9.8 and newer, by default), 0 switched off with "no" */
    unsigned port;   /* 22 unless set; 0 when more than one Port line */
} gaudit_ssh_config;

/* root: "" or NULL for the real tree; a prefix for tests, put before
 * /etc/ssh/... and the other paths. 0 when the main file was read, -1 not. */
int gaudit_ssh_config_read(const char *root, gaudit_ssh_config *out);

/* Whether a password can log in: PasswordAuthentication, or the password
 * asked for through the system's login modules (PAM) as keyboard input. */
int gaudit_ssh_password_possible(const gaudit_ssh_config *c);

/* Server installed (sshd root's), and started with the computer by
 * ssh.service, sshd.service or ssh.socket (enabled, not masked). */
typedef struct {
    int installed;
    int enabled;
} gaudit_ssh_units;

void gaudit_ssh_units_find(const char *root, gaudit_ssh_units *out);

/* The keys in an authorized_keys file, counted, never shown. */
typedef struct {
    int read;           /* 1 read, 0 no such file, 2 not readable or not trusted */
    unsigned security;  /* sk-* keys: kept on a security key */
    unsigned verify;    /* ... of those, with verify-required (a PIN or a fingerprint) */
    unsigned files;     /* other keys: a file that can be copied */
    unsigned unknown;   /* lines not understood */
} gaudit_ssh_keys;

/* The user's own file; refuses a link, a file not the user's, or one over 1 MiB. */
void gaudit_ssh_keys_read(const char *path, gaudit_ssh_keys *out);

/* Whether the server refuses an address that keeps failing (PerSourcePenalties,
 * new in OpenSSH 9.8 and on by default): 1 yes, 0 no (older, or switched
 * off), -1 not known. */
int gaudit_ssh_slows_guessing(const gaudit_ssh_config *c, unsigned version);
