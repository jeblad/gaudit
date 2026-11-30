/* SPDX-License-Identifier: GPL-3.0-only */
/* The Vorta collector, against a settings.db made here in Vorta's own shape
 * (its store, schema 23): each profile's line, and that line as a backup
 * like any other; and the lines refused off their format. */
#define _GNU_SOURCE
#include "backup.h"
#include "vorta-lines.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static void mkdirs(const char *path)
{
    char p[1024];
    snprintf(p, sizeof p, "%s", path);
    for (char *c = p + 1; *c != '\0'; c++)
        if (*c == '/') {
            *c = '\0';
            mkdir(p, 0755);
            *c = '/';
        }
    mkdir(p, 0755);
}

int main(int argc, char *argv[])
{
    if (argc != 2)
        return 2;
    char cwd[512], home[1024], dir[1100], db_path[1200];
    snprintf(home, sizeof home, "%s/gaudit-vorta-XXXXXX", getcwd(cwd, sizeof cwd) != NULL ? cwd : ".");
    if (mkdtemp(home) == NULL)
        return 1;
    snprintf(dir, sizeof dir, "%s/.local/share/Vorta", home);
    mkdirs(dir);
    snprintf(db_path, sizeof db_path, "%s/settings.db", dir);

    /* Two profiles: one to a disk, every 6 hours, its last create two days
     * ago and fine; one to a server, off, its last create failed. */
    time_t now = time(NULL);
    char made[32], failed[32], sql[4096];
    strftime(made, sizeof made, "%Y-%m-%d %H:%M:%S.123456", gmtime(&(time_t){ now - 2 * 86400 - 60 }));
    strftime(failed, sizeof failed, "%Y-%m-%d %H:%M:%S", gmtime(&(time_t){ now - 86400 }));
    snprintf(sql, sizeof sql,
             "CREATE TABLE repomodel (id INTEGER PRIMARY KEY, url VARCHAR, encryption VARCHAR);"
             "CREATE TABLE backupprofilemodel (id INTEGER PRIMARY KEY, name VARCHAR, repo_id INTEGER,"
             " schedule_mode VARCHAR, schedule_interval_count INTEGER, schedule_interval_unit VARCHAR);"
             "CREATE TABLE eventlogmodel (id INTEGER PRIMARY KEY, start_time DATETIME, end_time DATETIME,"
             " category VARCHAR, subcommand VARCHAR, message VARCHAR, returncode INTEGER, params TEXT,"
             " profile VARCHAR, repo_url VARCHAR);"
             "CREATE TABLE archivemodel (id INTEGER PRIMARY KEY, snapshot_id VARCHAR, name VARCHAR,"
             " repo_id INTEGER, time DATETIME);"
             "INSERT INTO repomodel VALUES (1, '/media/u/disk/vorta', 'repokey-blake2');"
             "INSERT INTO repomodel VALUES (2, 'ssh://me@backup.example/./repo', 'none');"
             "INSERT INTO backupprofilemodel VALUES (1, 'Home', 1, 'interval', 6, 'hours');"
             "INSERT INTO backupprofilemodel VALUES (2, 'Server', 2, 'off', 3, 'hours');"
             "INSERT INTO eventlogmodel VALUES (1, '%s', '%s', 'scheduled', 'create', '', 0, NULL, '1', NULL);"
             "INSERT INTO eventlogmodel VALUES (2, '%s', '%s', 'user', 'create', '', 2, NULL, '2', NULL);",
             made, made, failed, failed);
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(db_path, &db) == SQLITE_OK && sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_close(db);

    /* The collector, with only HOME, as the shared runner starts it. */
    char cmd[2600];
    snprintf(cmd, sizeof cmd, "env -i HOME='%s' '%s'", home, argv[1]);
    FILE *p = popen(cmd, "r");
    char lines[4][1200] = { { 0 } };
    int n = 0;
    while (p != NULL && n < 4 && fgets(lines[n], sizeof lines[n], p) != NULL)
        n++;
    CHECK(p != NULL && pclose(p) == 0);
    CHECK(n == 3);
    gaudit_bk_vorta v1, v2;
    unsigned profiles = 99;
    CHECK(gaudit_bk_parse_vorta(lines[0], &v1) == 0 && strcmp(v1.name, "Home") == 0 && strcmp(v1.app, "native") == 0
          && strcmp(v1.mode, "interval") == 0 && v1.count == 6 && strcmp(v1.unit, "hours") == 0 && v1.rc == 0
          && v1.last > now - 3 * 86400 && v1.last < now - 2 * 86400);
    CHECK(gaudit_bk_parse_vorta(lines[1], &v2) == 0 && strcmp(v2.name, "Server") == 0 && v2.rc == 2 && v2.last == 0);
    CHECK(gaudit_bk_parse_vorta_end(lines[2], &profiles) == 0 && profiles == 2);

    /* As backups: every 6 hours is hourly, two days old, completed and
     * encrypted; the server's off, never made, failed, not encrypted. */
    gaudit_bk_set s;
    CHECK(gaudit_bk_set_from_vorta(&v1, "", home, (long long)now, &s) == 0 && strcmp(s.tool, "vorta") == 0
          && strcmp(s.app, "package") == 0 && strcmp(s.engine, "borg") == 0 && s.scheduled == 1
          && strcmp(s.every, "hourly") == 0 && s.last == 1 && s.last_days == 2 && strcmp(s.outcome, "completed") == 0
          && s.encrypted == 1 && strcmp(s.where, "/media/u/disk/vorta") == 0);
    CHECK(gaudit_bk_set_from_vorta(&v2, "", home, (long long)now, &s) == 0 && s.scheduled == 0 && s.last == 0
          && strcmp(s.outcome, "failed") == 0 && s.encrypted == 0 && s.disk == 0
          && strstr(s.where, "me@") == NULL);
    v1.count = 2;
    snprintf(v1.unit, sizeof v1.unit, "days");
    CHECK(gaudit_bk_set_from_vorta(&v1, "", home, (long long)now, &s) == 0 && strcmp(s.every, "days") == 0
          && s.every_days == 2);

    /* Off the format. */
    CHECK(gaudit_bk_parse_vorta("(vorta-profile (app \"snap\") (name \"x\") (repo \"\") (encryption \"\") (mode \"\")"
                                " (count 0) (unit \"\") (last 0) (ran 0) (rc 0))", NULL) == -1);
    CHECK(gaudit_bk_parse_vorta("(vorta-profile (app \"native\") (name \"x\") (repo \"\") (encryption \"\") (mode \"\")"
                                " (count 0) (unit \"\") (last 0) (ran 0) (rc 2))", NULL) == -1);

    /* No database: no profiles, and still a good answer. */
    unlink(db_path);
    p = popen(cmd, "r");
    n = 0;
    while (p != NULL && n < 4 && fgets(lines[n], sizeof lines[n], p) != NULL)
        n++;
    CHECK(p != NULL && pclose(p) == 0 && n == 1 && gaudit_bk_parse_vorta_end(lines[0], &profiles) == 0
          && profiles == 0);

    snprintf(cmd, sizeof cmd, "rm -rf '%s'", home);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
