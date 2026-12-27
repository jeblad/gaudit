/* SPDX-License-Identifier: GPL-3.0-only */
/* Private Files' search on a schedule (AGENTS.md, "A search on a
 * schedule"): a user timer of the program's own, on one of a few profiles,
 * never a free setting, starting gaudit-pf-schedule, a background program
 * with no window. The same text is shown on the page, written by the
 * orchestrator as the user, and recognized again in the collection, so the
 * three cannot drift apart. Plain C, no GLib. */
#pragma once

#include <stddef.h>

typedef enum {
    GAUDIT_PF_SCHED_WEEKLY,
    GAUDIT_PF_SCHED_2WEEKS,
    GAUDIT_PF_SCHED_MONTHLY,
    GAUDIT_PF_SCHED_N,
} gaudit_pf_sched_profile;

#define GAUDIT_PF_SCHED_NAME    "gaudit-pf-schedule"
#define GAUDIT_PF_SCHED_SERVICE GAUDIT_PF_SCHED_NAME ".service"
#define GAUDIT_PF_SCHED_TIMER   GAUDIT_PF_SCHED_NAME ".timer"
/* The fingerprints of the last run, under the home folder. */
#define GAUDIT_PF_SCHED_STATE_DIR ".local/state/gaudit"
#define GAUDIT_PF_SCHED_PRINTS    GAUDIT_PF_SCHED_STATE_DIR "/private-files.prints"

/* "weekly", "2weeks", "monthly"; NULL out of range. */
const char *gaudit_pf_sched_id(int profile);
/* The profile named id, or -1. */
int gaudit_pf_sched_from_id(const char *id);

/* The service starting program (absolute), and the timer for profile,
 * into buf; 0, or -1. */
int gaudit_pf_sched_service_text(const char *program, char *buf, size_t len);
int gaudit_pf_sched_timer_text(int profile, char *buf, size_t len);

/* The program's timer in the user's unit folder dir: 0 none, 1 the
 * program's and wanted by timers.target, 2 the program's and not, 3 a file
 * of that name that is not the program's; the profile's id into profile
 * ("" for 0 and 3). program: the one its service must start. */
int gaudit_pf_sched_own(const char *dir, const char *program, char *profile, size_t len);

/* The user's own files written for profile, or removed (profile < 0), in
 * home's unit folder; only files that are the program's own text are
 * replaced or removed. result: "written", "unchanged", "removed",
 * "not-there", "foreign" or "error". 0, or 1. */
int gaudit_pf_sched_user_files(const char *home, const char *program, int profile, char *result, size_t len);
