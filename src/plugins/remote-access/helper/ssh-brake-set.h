/* SPDX-License-Identifier: GPL-3.0-only */
/* The SSH brake as root: gAudit's own drop-in for sshd, written through
 * conf-write.h (only a file gAudit wrote is replaced or removed), then the
 * server asked to read it again with systemctl, a fixed argv. Needs OpenSSH
 * 9.8 or newer by the package database, since an older sshd refuses a
 * file with PerSourcePenalties and may then not start. */
#pragma once

#include "conf-write.h"

/* profile from ssh-brake.h, or -1 to remove the file. systemctl (an
 * absolute path) is run only when it is not NULL, so tests can write a
 * tree of their own. A version that is not known, or too old, gives
 * GAUDIT_CONF_PRECONDITION and nothing is written; removing needs no
 * version. */
gaudit_conf_result gaudit_ssh_brake_set(const gaudit_conf_env *env, int profile,
                                        const char *systemctl);
