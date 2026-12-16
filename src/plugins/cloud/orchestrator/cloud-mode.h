/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "cloud" mode (see cloud.c), as the user:
 *
 *   cloud quick|full              the collection; full also searches the cloud
 *                                 folders kept on this computer for secrets
 *   cloud names <remote>          on a click only: the names at the remote,
 *                                 outside its encrypted folder, that look like
 *                                 secrets (network)
 *   cloud switch on|off <unit>    on a click only: systemctl --user enable or
 *                                 disable --now, for an rclone-*.service of
 *                                 the user's own in ~/.config/systemd/user
 *   cloud plain <remote>          on a click only: how many files and folders
 *                                 the remote has outside its encrypted folder,
 *                                 asked of the service with rclone (network)
 *   cloud unit <service> <disk> <remote> <gathering> <lang>
 *                                 writes the systemd user unit that mounts it:
 *                                 disk private|shared, gathering a known
 *                                 gathering folder's name, lang the language
 *                                 of the disks' words (cloud-folders.h)
 *
 * The collection only finds out. The unit is written only on the user's
 * informed choice: the page shows the very text first (common/cloud.h). */
#pragma once

#include <stdio.h>

int gaudit_cloud_mode(int argc, char *argv[]);

/* The collection for home, written to out; for tests, the mount list and
 * a prefix for /usr/bin may be given (NULL for the usual ones). full: also
 * the search for secrets in the cloud folders kept on this computer. 0 on
 * success. */
int gaudit_cloud_collect(const char *home, const char *mounts, const char *root, int full,
                         FILE *out);

/* The unit for service, disk and remote under home; result: written,
 * unchanged, foreign (another file of that name), refused, error. 0 when
 * in place. */
int gaudit_cloud_write_unit(const char *home, const char *service, const char *disk,
                            const char *remote, const char *gathering, const char *lang,
                            char *result, size_t len);

/* Looks at remote's top level outside its encrypted folder, with the
 * rclone program at rclone (NULL: /usr/bin/rclone), and writes one
 * (cloud-plain ...) line. Only a remote the collection finds, with an
 * encryption over it. 0 when the line was written. */
int gaudit_cloud_plain(const char *home, const char *mounts, const char *remote,
                       const char *rclone, FILE *out);

/* The names at remote, outside its encrypted folder, that look like
 * secrets, with the rclone program at rclone (NULL: /usr/bin/rclone): a
 * (cloud-secret ...) line each, at most GAUDIT_CLOUD_SECRETS_MAX, then one
 * (cloud-names ...). Only a remote the collection finds. 0 when written. */
int gaudit_cloud_names(const char *home, const char *mounts, const char *remote,
                       const char *rclone, FILE *out);

/* A unit's file name the plugin works on: rclone-[a-z0-9-]+.service, at
 * most 64 bytes. */
int gaudit_cloud_plain_unit(const char *file);

/* Switches the unit file in home's ~/.config/systemd/user on ("on") or off
 * ("off"), now and at login, or mounts ("mount") or unmounts ("unmount") it
 * now only, with the systemctl at systemctl (NULL:
 * /usr/bin/systemctl) as the user; result: done, failed, refused. Only a
 * plain name, a regular file of uid's own. 0 when done. */
int gaudit_cloud_switch(const char *home, unsigned uid, const char *how, const char *file,
                        const char *systemctl, char *result, size_t len);

/* Removes the unit file in home's ~/.config/systemd/user, the folder it
 * mounts (only while empty) and the rclone remotes only it uses, with
 * rclone's own "config delete" (gaudit_cloud_remove_plan). Only while the
 * folder is mounted and empty. Not doing: writes the plan, (cloud-remove-plan
 * (result "ok|refused|not-mounted|not-empty|unreadable") (path "~/...")
 * (remotes "a b")); doing: (cloud-removed (result
 * "done|partly|busy|failed|refused|not-mounted|not-empty|unreadable")).
 * mounts, systemctl, rclone may be given for tests (NULL: the system's).
 * 0 when it went as asked. */
int gaudit_cloud_remove(const char *home, unsigned uid, int doing, const char *file, const char *mounts,
                        const char *systemctl, const char *rclone, FILE *out);
