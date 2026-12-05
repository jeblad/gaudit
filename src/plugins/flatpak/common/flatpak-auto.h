/* SPDX-License-Identifier: GPL-3.0-only */
/* Flatpak apps updated automatically, by a systemd timer of gAudit's own
 * (John, 2026-11-22): one profile of a few, as Software Updater offers for
 * apt, never a free setting. The same text is shown on the page, written
 * by the orchestrator (the user's own apps) or the helper (every
 * account's), and recognized again in the collection, so the three cannot
 * drift apart. Plain C, no GLib.
 *
 * Flatpak has no timer of its own, and polkit lets a user update the
 * system installation without a password only in an active session, so
 * every account's apps need a timer of the system's, as root. An update
 * that gives an app new permissions is installed all the same:
 * "flatpak update --noninteractive" takes it silently (checked in a
 * container, 2026-11-22), and Flatpak has no way to hold it back. */
#pragma once

#include <stddef.h>

typedef enum {
    GAUDIT_FP_AUTO_DAILY,
    GAUDIT_FP_AUTO_2DAYS,
    GAUDIT_FP_AUTO_WEEKLY,
    GAUDIT_FP_AUTO_2WEEKS,
    GAUDIT_FP_AUTO_N,
} gaudit_fp_auto_profile;

#define GAUDIT_FP_AUTO_NAME     "gaudit-flatpak-update"
#define GAUDIT_FP_AUTO_SERVICE  GAUDIT_FP_AUTO_NAME ".service"
#define GAUDIT_FP_AUTO_TIMER    GAUDIT_FP_AUTO_NAME ".timer"
#define GAUDIT_FP_AUTO_TEMPLATE "core.flatpak.auto"

/* "daily", "2days", "weekly", "2weeks"; NULL out of range. */
const char *gaudit_fp_auto_id(int profile);
/* The profile named id, or -1. */
int gaudit_fp_auto_from_id(const char *id);
/* systemd's OnCalendar= for it. */
const char *gaudit_fp_auto_calendar(int profile);

/* The service, for every account's apps (system 1) or the user's own (0). */
const char *gaudit_fp_auto_service_text(int system);
/* The timer for profile into buf; 0, or -1. */
int gaudit_fp_auto_timer_text(int profile, char *buf, size_t len);
/* Which profile text is the timer of, or -1 when it is none of gAudit's. */
int gaudit_fp_auto_timer_profile(const char *text);

/* What updates the Flatpak apps (flatpak-lines.h's fp-auto), from files
 * only: gAudit's own timers, by their exact text and whether timers.target
 * wants them; any other unit whose ExecStart= runs flatpak update; GNOME
 * Software's or Discover's Flatpak plugin. root is "" on a real system,
 * a test tree otherwise; home the user's home folder. */
int gaudit_fp_auto_find(const char *root, const char *home, void *out_line);

/* Writes or removes the user's own timer under home/.config/systemd/user
 * (profile -1: off): only files that are gAudit's text, a new file or
 * replaced, never through a link, never another file of that name. The
 * result into result: written, unchanged, removed, not-there, foreign or
 * error. systemctl is not run here. */
int gaudit_fp_auto_user_files(const char *home, int profile, char *result, size_t len);
