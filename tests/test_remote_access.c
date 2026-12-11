/* SPDX-License-Identifier: GPL-3.0-only */
/* Remote Access: its line format round-trips and refuses what it should,
 * and the collection, on a tree the test builds (never the real one),
 * gives lines the GUI accepts: GNOME's remote desktop from a dconf
 * database dconf compiled, its two locks, and the end. */
#define _GNU_SOURCE
#include "remote-access.h"
#include "remote-mode.h"
#include "user-lock.h"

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

int main(void)
{
    char buf[512];
    gaudit_ra_desktop d = { .read = 1, .rdp = 1, .control = 1, .networks = 2, .login_on = 1 }, d2;
    CHECK(gaudit_ra_format_desktop(&d, buf, sizeof buf) == 0 && gaudit_ra_parse_desktop(buf, &d2) == 0
          && d2.rdp == 1 && d2.vnc == 0 && d2.control == 1 && d2.networks == 2 && d2.login_on == 1);
    CHECK(gaudit_ra_parse_desktop("(ra-desktop (read 1) (rdp 2) (vnc 0) (control 0) (prompt 0) (networks 0)"
                                  " (desktop-on 0) (login-on 0))", NULL) == -1);
    gaudit_ra_lock l = { .id = "remote-login", .locked = 2 }, l2;
    CHECK(gaudit_ra_format_lock(&l, buf, sizeof buf) == 0 && gaudit_ra_parse_lock(buf, &l2) == 0
          && strcmp(l2.id, "remote-login") == 0 && l2.locked == 2);
    /* Only its own services. */
    CHECK(gaudit_ra_parse_lock("(ra-lock (id \"rygel\") (locked 0))", NULL) == -1);
    snprintf(l.id, sizeof l.id, "rygel");
    CHECK(gaudit_ra_format_lock(&l, buf, sizeof buf) == -1);
    int desktop = 0;
    CHECK(gaudit_ra_format_end(1, buf, sizeof buf) == 0 && gaudit_ra_parse_end(buf, &desktop) == 0 && desktop == 1);
    CHECK(gaudit_ra_parse_end("(ra-end (desktop 1) (more 0))", NULL) == -1);

    gaudit_ra_ssh sh = { .installed = 1, .enabled = 1, .read = 1, .password = 1, .pubkey = 1, .root = 3,
                         .methods = 1, .penalties = 1, .version = 1000, .port = 2222 }, sh2;
    CHECK(gaudit_ra_format_ssh(&sh, buf, sizeof buf) == 0 && gaudit_ra_parse_ssh(buf, &sh2) == 0
          && sh2.root == 3 && sh2.methods == 1 && sh2.port == 2222 && sh2.password == 1 && sh2.kbd == 0 && sh2.penalties == 1 && sh2.version == 1000);
    sh.root = 4;
    CHECK(gaudit_ra_format_ssh(&sh, buf, sizeof buf) == -1);
    CHECK(gaudit_ra_parse_ssh("(ra-ssh (installed 1) (enabled 1) (read 1) (incomplete 0) (match 0) (password 1)"
                              " (kbd 0) (pam 0) (pubkey 1) (empty 0) (root 1) (methods 0) (sk-only 0) (verify 0)"
                              " (penalties 1) (version 1000) (port 70000))", NULL) == -1);
    gaudit_ra_ssh_keys ky = { .read = 1, .security = 2, .verify = 1, .files = 3 }, ky2;
    CHECK(gaudit_ra_format_ssh_keys(&ky, buf, sizeof buf) == 0 && gaudit_ra_parse_ssh_keys(buf, &ky2) == 0
          && ky2.security == 2 && ky2.verify == 1 && ky2.files == 3);
    ky.verify = 3;  /* more than there are security keys */
    CHECK(gaudit_ra_format_ssh_keys(&ky, buf, sizeof buf) == -1);

    char dir[] = "/tmp/gaudit-ra-XXXXXX";
    if (mkdtemp(dir) == NULL)
        return 1;
    char p[1400], etc[1200];
    snprintf(etc, sizeof etc, "%s/r", dir);

    /* Without GNOME's remote desktop: only the end. */
    {
        char *out = NULL;
        size_t len = 0;
        FILE *f = open_memstream(&out, &len);
        CHECK(f != NULL && gaudit_remote_collect(dir, (unsigned)getuid(), etc, "/nonexistent/user", f) == 0);
        if (f != NULL)
            fclose(f);
        CHECK(out != NULL && strcmp(out, "(ra-end (desktop 0))\n") == 0);
        free(out);
    }

    const char *mk[] = { "/r", "/r/usr", "/r/usr/libexec" };
    for (size_t i = 0; i < sizeof mk / sizeof mk[0]; i++) {
        snprintf(p, sizeof p, "%s%s", dir, mk[i]);
        mkdir(p, 0755);
    }
    snprintf(p, sizeof p, "%s/usr/libexec/gnome-remote-desktop-daemon", etc);
    FILE *x = fopen(p, "w");
    if (x != NULL)
        fclose(x);
    {
        char *out = NULL;
        size_t len = 0;
        FILE *f = open_memstream(&out, &len);
        CHECK(f != NULL && gaudit_remote_collect(dir, (unsigned)getuid(), etc, DCONF_USER_2, f) == 0);
        if (f != NULL)
            fclose(f);
        int desktops = 0, locks = 0, ends = 0, bad = 0;
        for (char *line = out, *next; line != NULL && *line != '\0'; line = next) {
            next = strchr(line, '\n');
            if (next != NULL)
                *next++ = '\0';
            gaudit_ra_desktop dd;
            gaudit_ra_lock ll;
            int e;
            if (gaudit_ra_parse_desktop(line, &dd) == 0)
                desktops += dd.read && dd.rdp && dd.control && dd.networks == 1 && !dd.login_on;
            else if (gaudit_ra_parse_lock(line, &ll) == 0)
                locks += ll.locked == 0;
            else if (gaudit_ra_parse_end(line, &e) == 0)
                ends += e == 1;
            else {
                fprintf(stderr, "refused: %s\n", line);
                bad++;
            }
        }
        CHECK(desktops == 1 && locks == 2 && ends == 1 && bad == 0);
        free(out);
    }

    /* The mode locks Remote Desktop only, never another plugin's service. */
    CHECK(gaudit_user_lock_service(dir, (unsigned)getuid(), "lock", "sshd", "/nonexistent", "/nonexistent",
                                   etc) == 2);

    snprintf(p, sizeof p, "rm -rf -- '%s'", dir);
    if (system(p) != 0)
        failures++;
    if (failures == 0)
        puts("remote-access: all checks passed");
    return failures == 0 ? 0 : 1;
}
