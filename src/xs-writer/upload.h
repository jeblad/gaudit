/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-upload: the copies kept by root, uploaded by root (AGENTS.md,
 * "Kept by root"). Started by its path unit when the writer has changed
 * the container (its status, box.h), never by the account; the only part
 * of the secondary copies with the network, so the writer keeps none.
 *
 * It mounts the container read-only with archivemount where nothing else
 * sees it (a mount namespace of its own), copies what is in it to the
 * remote with rclone copy, never sync, and removes at the remote, by
 * rclone purge, a copy's folder the container no longer has. rclone runs
 * with a setup of root's own, never the user's:
 *
 *   /etc/gaudit/xs-upload       root's, 0600:
 *     gaudit-xs-upload 1
 *     remote jotta:gaudit-extstore
 *   /etc/gaudit/rclone.conf     root's, 0600: the remote's login, made by
 *                               the user with sudo rclone config
 *
 * What it did is left for the report, readable by all:
 *   /var/lib/gaudit-xs-public/upload
 *     gaudit-xs-upload 1
 *     ended <seconds> ok|failed|nothing
 *     copy <folder>                  one per copy at the remote after it
 *
 * This part is the plain logic, tested without root. */
#pragma once

#include "box.h"

#include <stddef.h>

#define XS_UPLOAD_SETUP_PATH "etc/gaudit/xs-upload"
#define XS_UPLOAD_RCLONE_PATH "etc/gaudit/rclone.conf"
#define XS_UPLOAD_STATUS_PATH "var/lib/gaudit-xs-public/upload"
#define XS_UPLOAD_REMOTE_MAX 200
#define XS_UPLOAD_SERVICE "gaudit-xs-upload.service"
#define XS_UPLOAD_PATH_UNIT "gaudit-xs-upload.path"

/* An rclone remote and folder: <name>:<path>, the name letters, digits and
 * _-, the path letters, digits and ._-/ with no part "." or "..", and
 * never the remote's root (a folder of its own is needed, so a purge can
 * never reach anything else). */
int xs_upload_remote_ok(const char *s);

/* The setup file's text: 0 and the remote, or -1. */
int xs_upload_parse(const char *text, size_t len, char *remote, size_t size);

/* Of the folders at the remote, those to remove: ones this program put
 * there (in prev, the copies its last status says were there), named as a
 * copy's folder, and no longer in the container. Never anything else in
 * that folder at the remote, whatever its name; none at all while the
 * container has no whole copy, so a container lost or emptied never
 * empties the remote. Returns how many were put in out (pointers into
 * remote). */
size_t xs_upload_to_purge(const char *const *remote, size_t n_remote, const char *const *prev, size_t n_prev,
                          const xs_box_copy *local, size_t n_local, const char **out, size_t max);

/* The copies the last status says were at the remote: how many were put in
 * out (pointers into text, which is changed), or 0. */
size_t xs_upload_status_copies(char *text, const char **out, size_t max);

/* The units' text, for the helper to write (gaudit-xs-upload.service and
 * .path): program absolute. The service runs once, with the network, on
 * mains power or not; the path unit starts it when the writer's status
 * changes. Their length, or -1. */
int xs_upload_service_text(const char *program, char *buf, size_t size);
int xs_upload_path_text(char *buf, size_t size);
