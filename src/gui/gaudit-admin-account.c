/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "gaudit-admin-account.h"

#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>

int gaudit_admin_group(const char *name)
{
    static const char *const groups[] = { "sudo", "admin", "wheel" };
    if (name == NULL)
        return 0;
    for (size_t i = 0; i < sizeof groups / sizeof groups[0]; i++)
        if (strcmp(name, groups[i]) == 0)
            return 1;
    return 0;
}

gaudit_admin_kind gaudit_admin_account(uid_t uid)
{
    if (uid == 0)
        return GAUDIT_ADMIN_YES;
    struct passwd pwb, *pw = NULL;
    char buf[4096];
    if (getpwuid_r(uid, &pwb, buf, sizeof buf, &pw) != 0 || pw == NULL)
        return GAUDIT_ADMIN_UNKNOWN;
    int n = 64;
    gid_t *gids = NULL;
    /* getgrouplist says how many there are when the array is too small. */
    for (int tries = 0; tries < 4; tries++) {
        gid_t *more = realloc(gids, (size_t)n * sizeof *gids);
        if (more == NULL) {
            free(gids);
            return GAUDIT_ADMIN_UNKNOWN;
        }
        gids = more;
        int got = n;
        if (getgrouplist(pw->pw_name, pw->pw_gid, gids, &got) >= 0) {
            n = got;
            break;
        }
        if (got <= n || tries == 3) {
            free(gids);
            return GAUDIT_ADMIN_UNKNOWN;
        }
        n = got;
    }
    gaudit_admin_kind kind = GAUDIT_ADMIN_NO;
    for (int i = 0; i < n && kind == GAUDIT_ADMIN_NO; i++) {
        struct group grb, *gr = NULL;
        char gbuf[16384];
        if (getgrgid_r(gids[i], &grb, gbuf, sizeof gbuf, &gr) != 0) {
            kind = GAUDIT_ADMIN_UNKNOWN;
            break;
        }
        if (gr != NULL && gaudit_admin_group(gr->gr_name))
            kind = GAUDIT_ADMIN_YES;
    }
    free(gids);
    return kind;
}
