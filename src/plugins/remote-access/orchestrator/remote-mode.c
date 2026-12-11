/* SPDX-License-Identifier: GPL-3.0-only */
/* Remote Access's collection, as the user, from files only: GNOME's remote
 * desktop as the backend reads it (public-share.c), never by asking it. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "remote-mode.h"

#include "public-share.h"
#include "remote-access.h"
#include "ssh-brake.h"
#include "ssh-config.h"
#include "user-lock.h"

#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int emit(FILE *out, int r, const char *buf)
{
    return r == 0 && fputs(buf, out) >= 0 ? 0 : -1;
}

int gaudit_remote_collect(const char *home, unsigned uid, const char *etc, const char *dconf, FILE *out)
{
    gaudit_share_where w = { .home = home, .uid = uid, .etc = etc, .dconf_user = dconf };
    static gaudit_share_services sv;
    gaudit_share_remote_find(&w, &sv);
    char buf[512];
    if (sv.rd_installed) {
        gaudit_ra_desktop d = { .read = sv.rd_read, .rdp = sv.rd_rdp, .vnc = sv.rd_vnc,
                                .control = sv.rd_control, .prompt = sv.rd_prompt,
                                .networks = (unsigned)sv.rd_networks, .desktop_on = sv.rd_desktop_on,
                                .login_on = sv.rd_login_on };
        if (emit(out, gaudit_ra_format_desktop(&d, buf, sizeof buf), buf) != 0)
            return 1;
        const int ids[] = { GAUDIT_LOCK_REMOTE, GAUDIT_LOCK_REMOTE_LOGIN };
        for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) {
            gaudit_ra_lock l = { .locked = sv.locked[ids[i]] };
            snprintf(l.id, sizeof l.id, "%s", gaudit_share_lock_id(ids[i]));
            if (emit(out, gaudit_ra_format_lock(&l, buf, sizeof buf), buf) != 0)
                return 1;
        }
    }
    /* SSH: the server's setup from its files, and who may log in to this account. */
    {
        const char *root = etc != NULL ? etc : "";
        gaudit_ssh_units u;
        gaudit_ssh_units_find(root, &u);
        if (u.installed) {
            gaudit_ssh_config c;
            int got = gaudit_ssh_config_read(root, &c);
            gaudit_ra_ssh s = { .installed = 1, .enabled = u.enabled, .read = got == 0,
                                .incomplete = c.incomplete, .match = c.match, .password = c.password,
                                .kbd = c.kbd, .pam = c.pam, .pubkey = c.pubkey, .empty = c.empty,
                                .root = c.root, .methods = c.methods, .sk_only = c.sk_only,
                                .verify = c.verify, .penalties = c.penalties,
                                .version = gaudit_ssh_version(root),
                                .own = gaudit_ssh_brake_find(root), .port = c.port };
            if (emit(out, gaudit_ra_format_ssh(&s, buf, sizeof buf), buf) != 0)
                return 1;
            char path[4200];
            snprintf(path, sizeof path, "%s/.ssh/authorized_keys", home);
            gaudit_ssh_keys k;
            gaudit_ssh_keys_read(path, &k);
            gaudit_ra_ssh_keys rk = { .read = k.read, .security = k.security, .verify = k.verify,
                                      .files = k.files, .unknown = k.unknown };
            if (emit(out, gaudit_ra_format_ssh_keys(&rk, buf, sizeof buf), buf) != 0)
                return 1;
        }
    }
    if (emit(out, gaudit_ra_format_end(sv.rd_installed, buf, sizeof buf), buf) != 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_remote_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 1;
    const char *home = pw->pw_dir;
    if (argc == 3 && (strcmp(argv[2], "quick") == 0 || strcmp(argv[2], "full") == 0))
        return gaudit_remote_collect(home, (unsigned)getuid(), NULL, NULL, stdout);
    if (argc == 4 && (strcmp(argv[2], "lock") == 0 || strcmp(argv[2], "unlock") == 0)) {
        /* Remote Desktop is the user's own; Remote Login goes through the helper. */
        int r = strcmp(argv[3], "remote-desktop") == 0
                    ? gaudit_user_lock_service(home, (unsigned)getuid(), argv[2], argv[3], NULL, NULL, NULL)
                    : 2;
        printf("(ra-locked (result \"%s\"))\n", r == 0 ? "done" : r == 1 ? "failed" : "refused");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    return 2;
}
