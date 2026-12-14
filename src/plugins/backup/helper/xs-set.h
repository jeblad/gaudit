/* SPDX-License-Identifier: GPL-3.0-only */
/* The disks for secondary copies, kept from the account: in the helper.
 * Everything is written through conf-write.h's register, so taking the last
 * step back removes exactly what was written, and only while it is still as
 * written:
 *
 *   etc/gaudit/xs-disks                          root's list: the account, the disks
 *   etc/polkit-1/rules.d/49-gaudit-xs.rules      udisks refuses every action on them
 *   etc/udev/rules.d/90-gaudit-xs.rules          file managers neither show nor mount them
 *   etc/systemd/system/gaudit-xs-writer.socket   the writer's socket, the account's alone
 *   etc/systemd/system/gaudit-xs-writer@.service the writer, one per connection
 *
 * The polkit rule is what keeps the account out: udisks passes the
 * filesystem's UUID to polkit (id.uuid), and the rule answers no to every
 * org.freedesktop.udisks2 action on a disk on the list, whoever asks. The
 * udev rule's hints only keep the disks out of sight. A disk mounted for
 * the account when it is added stays mounted until it is taken out; the
 * writer refuses a disk mounted anywhere.
 *
 * Adding the first disk switches it all on, for the account that asked;
 * another account cannot add a disk while one has the list. Removing the
 * last disk leaves the writer in place with an empty list; off takes it
 * all away. */
#pragma once

#include "conf-write.h"

#include <stddef.h>
#include <sys/types.h>

#define GAUDIT_XS_TEMPLATE       "core.backup.xs"
#define GAUDIT_XS_POLKIT_PATH    "etc/polkit-1/rules.d/49-gaudit-xs.rules"
#define GAUDIT_XS_UDEV_PATH      "etc/udev/rules.d/90-gaudit-xs.rules"
#define GAUDIT_XS_SOCKET         "gaudit-xs-writer.socket"
#define GAUDIT_XS_SERVICE        "gaudit-xs-writer@.service"
#define GAUDIT_XS_SOCKET_PATH    "/run/gaudit-xs-writer.sock"

typedef enum {
    GAUDIT_XS_SET_ADD,
    GAUDIT_XS_SET_REMOVE,
    GAUDIT_XS_SET_OFF,
} gaudit_xs_set_op;

/* The texts, into buf: their length, or -1 when they do not fit or an
 * argument is not as it must be. */
int gaudit_xs_polkit_text(const char *const *uuids, size_t n, char *buf, size_t size);
int gaudit_xs_udev_text(const char *const *uuids, size_t n, char *buf, size_t size);
int gaudit_xs_socket_text(uid_t uid, char *buf, size_t size);
int gaudit_xs_service_text(const char *program, char *buf, size_t size);

/* uid: the account that asked, from the kernel, never from what it says;
 * uuid: for add and remove. program, systemctl and udevadm: absolute paths,
 * or NULL for the last two (tests) to run nothing. */
gaudit_conf_result gaudit_xs_set(const gaudit_conf_env *env, gaudit_xs_set_op op, uid_t uid, const char *uuid,
                                 const char *program, const char *systemctl, const char *udevadm);

/* Deletes the program's copies on a disk on the list, for the account that
 * asked, by running program (gaudit-xs-writer) with --wipe: the disk
 * mounted where only it sees it. Before the disk is taken off the list.
 * removed: done; not-there: the disk is not plugged in; precondition: it
 * is in use or mounted elsewhere; error: anything else. */
gaudit_conf_result gaudit_xs_wipe(uid_t uid, const char *uuid, const char *program);
