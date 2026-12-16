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
/* box: the container's folder (absolute) when the copies for the cloud are
 * kept by root, NULL for none: the writer may then write there and to the
 * folder open to all, and set the container's append-only mark. */
int gaudit_xs_service_text(const char *program, const char *box, char *buf, size_t size);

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

/* The copies for the cloud kept by root (AGENTS.md, "Kept by root"), on
 * with keep (1 to 4) copies and remote (xs_upload_remote_ok), or off with
 * keep 0. On: the container's line on root's list, its folder
 * (/var/backups/gaudit, root's alone) and the folder open to all for the
 * statuses, the writer able to write there, and gaudit-xs-upload's setup
 * and units, through the register. Off: all of that taken away but the
 * folder and the container, whose copies are never deleted by the program;
 * with no disk left, the writer too. program and uploader: absolute; sctl
 * NULL in the tests. */
#define GAUDIT_XS_BOX_DIR "var/backups/gaudit"
gaudit_conf_result gaudit_xs_box(const gaudit_conf_env *env, uid_t uid, unsigned keep, const char *remote,
                                 const char *program, const char *uploader, const char *sctl);

/* The pool of the copies kept by root changed at the user's word, with the
 * password, so it looks and works as a cloud folder's: keep the number of
 * copies root keeps (1 to 4: the user's positions not taken out); mark a
 * copy (folder) to go when the next copy is whole, before the oldest;
 * unmark takes that back; delete takes it out of the container now, and
 * the uploader then removes it at the remote. Each sets keep too. Only for
 * the account whose copies they are. program: the writer, for its unit. */
typedef enum { GAUDIT_XS_POOL_KEEP, GAUDIT_XS_POOL_MARK, GAUDIT_XS_POOL_UNMARK, GAUDIT_XS_POOL_DELETE } gaudit_xs_pool_op;
gaudit_conf_result gaudit_xs_box_pool(const gaudit_conf_env *env, uid_t uid, gaudit_xs_pool_op op, const char *folder,
                                      unsigned keep, const char *program);
/* Root's pool put in line with the user's, when the two differ: keep, and
 * exactly the copies to go at the next (n at most XS_BOX_KEEP_MAX). */
gaudit_conf_result gaudit_xs_box_pool_set(const gaudit_conf_env *env, uid_t uid, unsigned keep,
                                          const char *const *drops, size_t n, const char *program);

/* The uploader, while the copies are moved to a cloud folder: paused, so
 * it removes nothing at the service as the container empties; started
 * again; or, once the user has confirmed the copies are at the service,
 * every copy of its own there removed (uploader --purge-own). Only for the
 * account whose copies they are. uploader and sctl: absolute, or NULL
 * (tests) to run nothing. written: done; error: it could not be. */
typedef enum { GAUDIT_XS_UPLOAD_PAUSE, GAUDIT_XS_UPLOAD_RESUME, GAUDIT_XS_UPLOAD_PURGE } gaudit_xs_upload_op;
gaudit_conf_result gaudit_xs_box_upload(const gaudit_conf_env *env, uid_t uid, gaudit_xs_upload_op op,
                                        const char *uploader, const char *sctl);
