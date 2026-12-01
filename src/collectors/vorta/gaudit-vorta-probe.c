/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-vorta-probe: Vorta's backup profiles, from Vorta's own database
 * (John, 2026-11-30), for the Backup plugin; vorta-lines.h has the lines.
 *
 * Runs as the user, with an empty environment but HOME (the shared runner),
 * and opens settings.db read-only, natively (~/.local/share/Vorta) and as
 * Vorta's Flatpak (~/.var/app/com.borgbase.Vorta/data/Vorta). It reads; it
 * never writes there. The only part of gAudit linked against libsqlite3.
 * Any failure exits with 1, and the Backup report then says Vorta's
 * backups could not be read. */
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "vorta-lines.h"

/* path as a file: URI, every byte outside a plain set escaped. */
static int uri_of(const char *path, char *out, size_t len)
{
    size_t o = 0;
    const char *head = "file:";
    for (const char *h = head; *h != '\0'; h++)
        if (o + 1 < len)
            out[o++] = *h;
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '/'
            || *p == '.' || *p == '-' || *p == '_') {
            if (o + 1 >= len)
                return -1;
            out[o++] = (char)*p;
        } else {
            if (o + 3 >= len)
                return -1;
            o += (size_t)snprintf(out + o, len - o, "%%%02X", *p);
        }
    }
    const char *tail = "?mode=ro";
    for (const char *t = tail; *t != '\0'; t++) {
        if (o + 1 >= len)
            return -1;
        out[o++] = *t;
    }
    out[o] = '\0';
    return 0;
}

/* "YYYY-MM-DD HH:MM:SS[.ffffff]", as Vorta's store keeps a time, as UTC. */
static long long epoch_of(const unsigned char *text)
{
    struct tm tm = { 0 };
    if (text == NULL
        || sscanf((const char *)text, "%4d-%2d-%2d %2d:%2d:%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour,
                  &tm.tm_min, &tm.tm_sec) != 6)
        return 0;
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    time_t t = timegm(&tm);
    return t > 0 ? (long long)t : 0;
}

static void text_of(sqlite3_stmt *st, int col, char *out, size_t len)
{
    const unsigned char *t = sqlite3_column_text(st, col);
    snprintf(out, len, "%s", t != NULL ? (const char *)t : "");
}

static const char query[] =
    "SELECT p.id, p.name, r.url, r.encryption, p.schedule_mode, p.schedule_interval_count,"
    " p.schedule_interval_unit,"
    " (SELECT e.returncode FROM eventlogmodel e WHERE e.subcommand = 'create'"
    "   AND (e.profile = CAST(p.id AS TEXT) OR e.profile = p.name) ORDER BY e.end_time DESC LIMIT 1),"
    " (SELECT max(e.end_time) FROM eventlogmodel e WHERE e.subcommand = 'create' AND e.returncode IN (0, 1)"
    "   AND (e.profile = CAST(p.id AS TEXT) OR e.profile = p.name)),"
    " (SELECT max(a.time) FROM archivemodel a WHERE a.repo_id = r.id)"
    " FROM backupprofilemodel p LEFT JOIN repomodel r ON p.repo_id = r.id ORDER BY p.id LIMIT 16";

/* The profiles in one database; -1 when it cannot be read. */
/* A profile's folders and what it leaves out, as lines after its own
 * (John, 2026-12-01). An older schema without these tables gives none,
 * never a failure: what is not known stays out. */
static void put_paths(sqlite3 *db, long long id, unsigned index)
{
    static const char *const q[] = {
        "SELECT dir FROM sourcedirmodel WHERE profile_id = ?",
        "SELECT name FROM exclusionmodel WHERE profile_id = ? AND enabled = 1 AND source = 'custom'",
        "SELECT exclude_patterns FROM backupprofilemodel WHERE id = ?",
    };
    unsigned put[2] = { 0, 0 };
    for (size_t k = 0; k < sizeof q / sizeof q[0]; k++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, q[k], -1, &st, NULL) != SQLITE_OK) {
            sqlite3_finalize(st);
            continue;
        }
        sqlite3_bind_int64(st, 1, id);
        int ex = k > 0;
        while (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *t = sqlite3_column_text(st, 0);
            if (t == NULL)
                continue;
            /* The old field: patterns a line, '#' a comment. */
            const char *p = (const char *)t;
            while (*p) {
                size_t n = k == 2 ? strcspn(p, "\n") : strlen(p);
                char one[512];
                if (n > 0 && n < sizeof one && put[ex] < GAUDIT_BK_VORTA_PATHS_MAX && (k != 2 || p[0] != '#')) {
                    memcpy(one, p, n);
                    one[n] = '\0';
                    char buf[1200];
                    if (gaudit_bk_format_vorta_path(ex, index, one, buf, sizeof buf) == 0) {
                        fputs(buf, stdout);
                        put[ex]++;
                    }
                }
                p += n;
                if (*p == '\n')
                    p++;
            }
        }
        sqlite3_finalize(st);
    }
}

static int read_db(const char *path, const char *app, unsigned *count)
{
    char uri[2048];
    if (uri_of(path, uri, sizeof uri) != 0)
        return -1;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 1000);
    sqlite3_stmt *st = NULL;
    int r = 0;
    if (sqlite3_prepare_v2(db, query, -1, &st, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int step;
    while ((step = sqlite3_step(st)) == SQLITE_ROW && *count < GAUDIT_BK_VORTA_MAX) {
        gaudit_bk_vorta v = { 0 };
        snprintf(v.app, sizeof v.app, "%s", app);
        text_of(st, 1, v.name, sizeof v.name);
        text_of(st, 2, v.repo, sizeof v.repo);
        text_of(st, 3, v.encryption, sizeof v.encryption);
        text_of(st, 4, v.mode, sizeof v.mode);
        long long n = sqlite3_column_int64(st, 5);
        v.count = n > 0 && n <= 100000 ? (unsigned)n : 0;
        text_of(st, 6, v.unit, sizeof v.unit);
        v.rc = sqlite3_column_type(st, 7) == SQLITE_NULL ? -1 : (int)sqlite3_column_int64(st, 7);
        if (v.rc < -1 || v.rc > 255)
            v.rc = 255;
        long long made = epoch_of(sqlite3_column_text(st, 8));
        long long archive = epoch_of(sqlite3_column_text(st, 9));
        v.last = made > archive ? made : archive;
        char buf[1200];
        if (gaudit_bk_format_vorta(&v, buf, sizeof buf) == 0) {
            fputs(buf, stdout);
            put_paths(db, sqlite3_column_int64(st, 0), *count);
            (*count)++;
        }
    }
    if (step != SQLITE_ROW && step != SQLITE_DONE)
        r = -1;
    sqlite3_finalize(st);
    sqlite3_close(db);
    return r;
}

int main(int argc, char *argv[])
{
    (void)argv;
    if (argc != 1)
        return 1;
    const char *home = getenv("HOME");
    if (home == NULL || home[0] != '/')
        return 1;
    static const struct {
        const char *rel, *app;
    } places[] = {
        { "/.local/share/Vorta/settings.db", "native" },
        { "/.var/app/com.borgbase.Vorta/data/Vorta/settings.db", "flatpak" },
    };
    unsigned count = 0;
    for (size_t i = 0; i < sizeof places / sizeof places[0]; i++) {
        char path[1100];
        snprintf(path, sizeof path, "%s%s", home, places[i].rel);
        if (access(path, R_OK) != 0)
            continue;
        if (read_db(path, places[i].app, &count) != 0)
            return 1;
    }
    char buf[64];
    if (gaudit_bk_format_vorta_end(count, buf, sizeof buf) != 0 || fputs(buf, stdout) < 0)
        return 1;
    return fflush(stdout) == 0 ? 0 : 1;
}
