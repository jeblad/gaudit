/* SPDX-License-Identifier: GPL-3.0-only */
/* Whether a process runs in a local session or one for remote
 * administration, from logind's own records. Plain C, no GLib: compiled
 * into the GUI and into the helper (which checks its caller with it).
 *
 * The session is the kernel's audit session of the process
 * (/proc/<pid>/sessionid), never an environment variable, looked up in
 * logind's /run/systemd/sessions/<id>. A program started from the desktop
 * often runs under the user's service manager instead, whose audit
 * session logind has no record of, or one of class "manager", which is
 * always local and says nothing about where the user sits; then the
 * user's graphical session is the one that counts (DISPLAY= in
 * /run/systemd/users/<uid>). */
#pragma once

#include <sys/types.h>

typedef enum {
    GAUDIT_SESSION_LOCAL = 0,
    GAUDIT_SESSION_REMOTE = 1,    /* logind says REMOTE=1 */
    GAUDIT_SESSION_UNKNOWN = -1,  /* no record to go by */
} gaudit_session_kind;

/* For process pid of user uid. proc and run are "/proc" and "/run"
 * outside tests. */
gaudit_session_kind gaudit_session_kind_of(const char *proc, const char *run, pid_t pid, uid_t uid);
