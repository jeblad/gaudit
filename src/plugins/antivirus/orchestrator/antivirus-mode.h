/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "antivirus" mode (see antivirus-mode.c). */
#pragma once

#include <stdio.h>

int gaudit_antivirus_mode(int argc, char *argv[]);

/* The user's own crontab, through /usr/bin/crontab -l (John, 2026-11-30:
 * when reading the files ourselves does not reach, other programs'
 * output). Called before the orchestrator confines itself: crontab is
 * setgid crontab to reach /var/spool/cron/crontabs, which no_new_privs
 * would undo. Only crontab runs unconfined, with a fixed argv, an empty
 * environment but HOME and LC_ALL, a time limit and an output limit; the
 * collection then takes its text. */
void gaudit_antivirus_read_crontab(const char *home);

/* The collection; root "" on a real system, a test tree otherwise;
 * pretend the capability ids taken as not installed (developer builds),
 * or NULL. */
int gaudit_antivirus_collect(const char *root, const char *home, const char *user, long long now,
                             const char *pretend, FILE *out);

/* The program's own scan written (method, profile) or removed (profile -1),
 * then systemctl --user unless it is NULL; one "(av-scan-done ...)" line. */
int gaudit_antivirus_scan_user(const char *home, unsigned uid, int method, int profile, const char *systemctl,
                               FILE *out);
