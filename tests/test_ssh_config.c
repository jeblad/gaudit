/* SPDX-License-Identifier: GPL-3.0-only */
/* How the SSH server's setup, its units and authorized_keys are read, on a
 * tree the test builds (never the real one): first value wins, Include,
 * Match, defaults, links refused, and the keys told apart. */
#define _GNU_SOURCE
#include "ssh-config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static char root[1024];

static void put(const char *rel, const char *text)
{
    char p[1400];
    snprintf(p, sizeof p, "%s/%s", root, rel);
    FILE *f = fopen(p, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static void dir(const char *rel)
{
    char p[1400];
    snprintf(p, sizeof p, "%s/%s", root, rel);
    mkdir(p, 0755);
}

int main(void)
{
    snprintf(root, sizeof root, "/tmp/gaudit-ssh-XXXXXX");
    if (mkdtemp(root) == NULL)
        return 1;
    dir("etc");
    dir("etc/ssh");
    dir("etc/ssh/sshd_config.d");
    dir("usr");
    dir("usr/sbin");
    dir("etc/systemd");
    dir("etc/systemd/system");
    dir("etc/systemd/system/multi-user.target.wants");

    gaudit_ssh_config c;
    CHECK(gaudit_ssh_config_read(root, &c) == -1 && c.read == 0);

    /* Defaults, and the first value wins; an Include is read where it stands. */
    put("etc/ssh/sshd_config",
        "# comment\nInclude /etc/ssh/sshd_config.d/*.conf\n"
        "PasswordAuthentication yes\nPort 2222\nUsePAM yes\n");
    put("etc/ssh/sshd_config.d/10-gaudit.conf",
        "PasswordAuthentication no\nAuthenticationMethods publickey,password\nPubkeyAuthOptions verify-required\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.read == 1 && c.incomplete == 0 && c.match == 0);
    CHECK(c.password == 0 && c.kbd == 1 && c.pam == 1 && c.pubkey == 1 && c.empty == 0);
    CHECK(c.root == 1 && c.methods == 1 && c.verify == 1 && c.port == 2222);
    CHECK(gaudit_ssh_password_possible(&c) == 1);  /* keyboard input through PAM */

    /* Keys only, security keys only; keyword case and "=" do not matter. */
    put("etc/ssh/sshd_config.d/10-gaudit.conf", "");
    put("etc/ssh/sshd_config",
        "passwordauthentication=no\nKbdInteractiveAuthentication no\nPermitRootLogin yes\n"
        "PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com\n"
        "AuthenticationMethods publickey\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.password == 0 && c.kbd == 0);
    CHECK(gaudit_ssh_password_possible(&c) == 0 && c.root == 3 && c.sk_only == 1 && c.methods == 2);

    /* Empty passwords, an addition to the algorithms is not "only"; more Port lines. */
    put("etc/ssh/sshd_config",
        "PermitEmptyPasswords yes\nPubkeyAcceptedAlgorithms +ssh-rsa\nPort 22\nPort 2022\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.empty == 1 && c.sk_only == 0 && c.port == 0);

    /* Match ends what is read; exceptions are said, not read. */
    put("etc/ssh/sshd_config", "PasswordAuthentication no\nMatch User bob\n  PasswordAuthentication yes\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.match == 1 && c.password == 0);

    /* Something not understood, or an include too deep, is incomplete or unclear. */
    put("etc/ssh/sshd_config", "PasswordAuthentication maybe\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.incomplete == 1);
    put("etc/ssh/sshd_config", "AuthenticationMethods none\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.methods == 4);
    put("etc/ssh/sshd_config", "Include sshd_config\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.incomplete == 1);

    /* PerSourcePenalties: on unless switched off with "no". */
    put("etc/ssh/sshd_config", "Port 22\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.penalties == 1);
    put("etc/ssh/sshd_config", "PerSourcePenalties authfail:10 max:5m\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.penalties == 1);
    put("etc/ssh/sshd_config", "PerSourcePenalties no\n");
    CHECK(gaudit_ssh_config_read(root, &c) == 0 && c.penalties == 0);
    CHECK(gaudit_ssh_slows_guessing(&c, 1000) == 0);
    c.penalties = 1;
    CHECK(gaudit_ssh_slows_guessing(&c, 1000) == 1 && gaudit_ssh_slows_guessing(&c, 908) == 1
          && gaudit_ssh_slows_guessing(&c, 907) == 0 && gaudit_ssh_slows_guessing(&c, 0) == -1);

    /* The units. */
    gaudit_ssh_units u;
    gaudit_ssh_units_find(root, &u);
    CHECK(u.installed == 0 && u.enabled == 0);
    put("usr/sbin/sshd", "");
    char p[1400];
    snprintf(p, sizeof p, "%s/etc/systemd/system/multi-user.target.wants/ssh.service", root);
    CHECK(symlink("/usr/lib/systemd/system/ssh.service", p) == 0);
    gaudit_ssh_units_find(root, &u);
    CHECK(u.installed == 1 && u.enabled == 1);
    snprintf(p, sizeof p, "%s/etc/systemd/system/ssh.service", root);
    CHECK(symlink("/dev/null", p) == 0);
    gaudit_ssh_units_find(root, &u);
    CHECK(u.enabled == 0);

    /* The keys: security keys told from key files, never shown. */
    gaudit_ssh_keys k;
    snprintf(p, sizeof p, "%s/authorized_keys", root);
    gaudit_ssh_keys_read(p, &k);
    CHECK(k.read == 0);
    put("authorized_keys",
        "# a comment\n\n"
        "sk-ssh-ed25519@openssh.com AAAA one\n"
        "verify-required,from=\"10.0.0.0/8\" sk-ecdsa-sha2-nistp256@openssh.com AAAA two\n"
        "ssh-ed25519 AAAA three\n"
        "no-pty,command=\"echo a b\" ssh-rsa AAAA four\n"
        "this is not a key\n");
    gaudit_ssh_keys_read(p, &k);
    CHECK(k.read == 1 && k.security == 2 && k.verify == 1 && k.files == 2 && k.unknown == 1);

    /* A link is refused, not followed. */
    char q[1400];
    snprintf(q, sizeof q, "%s/linked_keys", root);
    CHECK(symlink(p, q) == 0);
    gaudit_ssh_keys_read(q, &k);
    CHECK(k.read == 2);

    snprintf(p, sizeof p, "rm -rf -- '%s'", root);
    if (system(p) != 0)
        failures++;
    if (failures == 0)
        puts("ssh-config: all checks passed");
    return failures == 0 ? 0 : 1;
}
