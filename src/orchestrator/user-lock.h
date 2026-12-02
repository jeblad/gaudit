/* SPDX-License-Identifier: GPL-3.0-only */
/* Locking one of the user's own services until it is needed (John,
 * 2026-11-21): systemctl --user mask --now, so nothing starts it, not
 * Settings nor a program over D-Bus; then anything still running its
 * program as the user is stopped. Unlocking is unmask, and starts
 * nothing. Shared by Shared Folders (Rygel, GNOME Sharing) and Remote
 * Access (Remote Desktop); each mode says which of them it takes. The
 * system's services go through the helper. */
#pragma once

/* id: "rygel", "webdav" or "remote-desktop"; how: "lock" or "unlock".
 * 0 done, 1 failed (or still running after it was locked), 2 refused.
 * systemctl, proc and etc may be given for tests (NULL for the usual
 * ones). */
int gaudit_user_lock_service(const char *home, unsigned uid, const char *how, const char *id,
                             const char *systemctl, const char *proc, const char *etc);
