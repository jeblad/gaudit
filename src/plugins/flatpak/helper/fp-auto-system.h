/* SPDX-License-Identifier: GPL-3.0-only */
/* Every account's Flatpak apps updated automatically: gAudit's own timer
 * and service in /etc/systemd/system, written through conf-write.h (only
 * files gAudit wrote are replaced or removed), then switched on or off
 * with systemctl, a fixed argv. The text is common/flatpak-auto.h's. */
#pragma once

#include "conf-write.h"

/* profile from flatpak-auto.h, or -1 to switch it off and remove the
 * files. systemctl (an absolute path) is run only when it is not NULL, so
 * tests can write a tree of their own. The result is the first that did
 * not go well, or what writing or removing did. */
gaudit_conf_result gaudit_fp_auto_system_set(const gaudit_conf_env *env, int profile,
                                             const char *systemctl);
