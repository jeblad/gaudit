/* SPDX-License-Identifier: GPL-3.0-only */
/* Whether an account can become administrator through polkit, by the
 * groups polkit's own default rules name: sudo (and the older admin) in
 * the Debian family, wheel in Fedora, Arch and SUSE. A local rule may
 * name others; such an account is then taken as not an administrator,
 * and the switch is not shown, which is the safe side for a password
 * dialog. When the groups cannot be read the answer is unknown, and the
 * switch is shown, so nothing is hidden by a failure. Plain C, no GLib. */
#pragma once

#include <sys/types.h>

typedef enum {
    GAUDIT_ADMIN_NO = 0,
    GAUDIT_ADMIN_YES = 1,
    GAUDIT_ADMIN_UNKNOWN = -1,
} gaudit_admin_kind;

/* Whether name is a group polkit takes as administrators by default. */
int gaudit_admin_group(const char *name);

/* For the account uid: root is always one. */
gaudit_admin_kind gaudit_admin_account(uid_t uid);
