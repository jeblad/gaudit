/* SPDX-License-Identifier: GPL-3.0-only */
/* Telling the user what gaudit-netguard decided (John, 2026-12-10; "Places",
 * AGENTS.md). gaudit-netguard runs as root and only writes its state file,
 * /run/gaudit/netguard. A user path unit watches that file and starts the
 * companion, gaudit-places-notify, which reads the file, sends or withdraws
 * one notification with a fixed id, and exits: nothing of the program's own
 * runs meanwhile. The two units are written under the user's own unit folder
 * when Places is switched on from the page, and removed when it is switched
 * off; only files that are exactly the program's own. Plain C, no GLib. */
#pragma once

#include <stddef.h>

#include "netguard.h"

#define GAUDIT_NG_NOTIFY_NAME    "gaudit-places-notify"
#define GAUDIT_NG_NOTIFY_PATH    GAUDIT_NG_NOTIFY_NAME ".path"
#define GAUDIT_NG_NOTIFY_SERVICE GAUDIT_NG_NOTIFY_NAME ".service"
#define GAUDIT_NG_STATE_FILE     "/run/gaudit/netguard"

/* The two units' text, for the companion at exe (absolute and plain). The
 * path unit and the service both have StartLimitIntervalSec=0: with
 * systemd's default, a burst of changes made the path unit fail and see
 * nothing more (tried on a real machine, 2026-12-07). 0, or -1. */
int gaudit_ng_notify_path_text(char *buf, size_t len);
int gaudit_ng_notify_service_text(const char *exe, char *buf, size_t len);

/* What the user's unit folder holds: 0 none, 1 the program's and switched on
 * (default.target wants the path unit), 2 the program's and not, 3 a file
 * of that name not the program's. */
int gaudit_ng_notify_find(const char *dir, const char *exe);

/* Writes both units under home/.config/systemd/user (on), or removes them,
 * only files that are the program's own, never through a link. result:
 * "written", "unchanged", "removed", "not-there", "foreign" or "error".
 * 0, or 1. */
int gaudit_ng_notify_files(const char *home, const char *exe, int on, char *result, size_t len);

/* What to tell the user about a state: */
typedef enum {
    GAUDIT_NG_NOTICE_KEEP = 0,  /* nothing new: leave what is shown as it is */
    GAUDIT_NG_NOTICE_NONE,      /* at a place on the list: withdraw what is shown */
    GAUDIT_NG_NOTICE_UNKNOWN,   /* a network not on the list, kept closed */
    GAUDIT_NG_NOTICE_LOOKALIKE, /* looks like a place on the list, does not add up */
    GAUDIT_NG_NOTICE_FAILED,    /* the local network could not be closed */
} gaudit_ng_notice;

/* The notice for a state. A connection on its way (pending, or an event
 * that comes before the place can be told) is KEEP, so the user is told
 * once the program has decided, never in between. */
gaudit_ng_notice gaudit_ng_notice_for(const gaudit_ng_state *s);

/* The text kept between runs to tell a new notice from one already shown
 * (the same notice on the same network is not sent again, so reconnecting
 * to it says nothing). net is which network it is, as the caller tells
 * them apart: the state names no network that is not on the list, so
 * without it two such networks in a row looked like one and the second was
 * never told of (John, 2026-12-11). NULL for none. 0, or -1. */
int gaudit_ng_notice_key(gaudit_ng_notice n, const gaudit_ng_state *s, const char *net, char *buf, size_t len);
