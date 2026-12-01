/* SPDX-License-Identifier: GPL-3.0-only */
/* Vorta's backup profiles, as the Vorta collector reads them from Vorta's
 * own database and the orchestrator takes them in (John, 2026-11-30):
 *
 *   (vorta-profile (app "native"|"flatpak") (name "...") (repo "...")
 *                  (encryption "...") (mode "...") (count N) (unit "...")
 *                  (last N) (ran 0|1) (rc N))               one per profile, at most 16
 *   (vorta-source (profile N) (path "..."))      after its profile: a folder it backs up,
 *                                                each text at most 255 bytes
 *   (vorta-exclude (profile N) (pattern "..."))  after its profile: what it leaves out,
 *                                                as Borg reads it (pp:, fm:, sh:, re:, or none)
 *   (vorta-end (profiles N))                                last
 * N in the two above: the profile's position among those sent, from 0
 * (John, 2026-12-01: to see the cloud folders a profile takes in).
 *
 * Read from settings.db (SQLite; Vorta's store in borgbase/vorta, schema 23,
 * read on 2026-11-30): backupprofilemodel (name, repo, schedule_mode,
 * schedule_interval_count, schedule_interval_unit), repomodel (url,
 * encryption), eventlogmodel (subcommand "create", end_time, returncode,
 * profile, repo_url) and archivemodel (time). last: seconds since 1970 of
 * the newest backup made (a create that ended with 0 or 1, or the newest
 * archive), 0 for none; ran: a create has run; rc: the newest create's return
 * code (-1 in the struct for none).
 * Vorta keeps local times without a zone, read here as UTC: off by the
 * zone's hours, which the report's days do not feel. */
#pragma once

#include <stddef.h>

#define GAUDIT_BK_VORTA_MAX 16

typedef struct {
    char app[8];
    char name[128];
    char repo[256];
    char encryption[32];
    char mode[16];
    unsigned count;
    char unit[16];
    long long last;
    int rc;
} gaudit_bk_vorta;

int gaudit_bk_format_vorta(const gaudit_bk_vorta *v, char *buf, size_t len);
int gaudit_bk_parse_vorta(const char *line, gaudit_bk_vorta *out);
#define GAUDIT_BK_VORTA_PATHS_MAX 64   /* sources and excludes, each, per profile */

/* exclude: 0 a source (path), 1 an exclusion (pattern). */
int gaudit_bk_format_vorta_path(int exclude, unsigned profile, const char *text, char *buf, size_t len);
int gaudit_bk_parse_vorta_path(const char *line, int *exclude, unsigned *profile, char *text, size_t len);

int gaudit_bk_format_vorta_end(unsigned profiles, char *buf, size_t len);
int gaudit_bk_parse_vorta_end(const char *line, unsigned *profiles);
