/* SPDX-License-Identifier: GPL-3.0-only */
/* The strict JSON reader: what it reads, in the shape Pika Backup writes,
 * and what it refuses. */
#include "json-read.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static int parses(const char *text)
{
    gaudit_json *j = gaudit_json_parse(text, strlen(text));
    gaudit_json_free(j);
    return j != NULL;
}

int main(void)
{
    /* As Pika's backup.json and history.json have it. */
    const char *backup =
        "[ { \"config_version\": 2, \"id\": \"cab43c2e\", \"repo_id\": \"b163\",\n"
        "    \"repo\": { \"type\": \"Local\", \"path\": \"pika\", \"mount_path\": \"/media/u/backup\", \"removable\": false,\n"
        "              \"drive_name\": null },\n"
        "    \"exclude\": [ { \"Fnmatch\": \"*.bak\" }, \"Caches\" ],\n"
        "    \"schedule\": { \"enabled\": true, \"settings\": { \"run_on_battery\": false },\n"
        "                  \"frequency\": { \"Daily\": { \"preferred_time\": \"04:00:00\" } } } } ]";
    gaudit_json *j = gaudit_json_parse(backup, strlen(backup));
    CHECK(j != NULL);
    int root = gaudit_json_root(j);
    CHECK(gaudit_json_kind_of(j, root) == GAUDIT_JSON_ARRAY && gaudit_json_count(j, root) == 1);
    int c = gaudit_json_at(j, root, 0);
    CHECK(strcmp(gaudit_json_string(j, gaudit_json_get(j, c, "id")), "cab43c2e") == 0);
    int repo = gaudit_json_get(j, c, "repo");
    CHECK(strcmp(gaudit_json_string(j, gaudit_json_get(j, repo, "mount_path")), "/media/u/backup") == 0);
    CHECK(gaudit_json_bool(j, gaudit_json_get(j, repo, "removable")) == 0);
    CHECK(gaudit_json_kind_of(j, gaudit_json_get(j, repo, "drive_name")) == GAUDIT_JSON_NULL);
    int sch = gaudit_json_get(j, c, "schedule");
    CHECK(gaudit_json_bool(j, gaudit_json_get(j, sch, "enabled")) == 1);
    CHECK(gaudit_json_bool(j, gaudit_json_get(j, gaudit_json_get(j, sch, "settings"), "run_on_battery")) == 0);
    int freq = gaudit_json_get(j, sch, "frequency");
    CHECK(strcmp(gaudit_json_key_at(j, freq, 0), "Daily") == 0 && gaudit_json_key_at(j, freq, 1) == NULL);
    long long v = 0;
    CHECK(gaudit_json_int(j, gaudit_json_get(j, c, "config_version"), 0, 100, &v) == 0 && v == 2);
    CHECK(gaudit_json_int(j, gaudit_json_get(j, c, "config_version"), 3, 100, &v) == -1);
    /* Lookups chain through a missing member without failing. */
    CHECK(gaudit_json_string(j, gaudit_json_get(j, gaudit_json_get(j, c, "nothing"), "x")) == NULL);
    CHECK(gaudit_json_get(j, root, "id") == -1 && gaudit_json_at(j, root, 1) == -1);
    gaudit_json_free(j);

    /* Escapes: \u to UTF-8, surrogate pairs. */
    const char *esc = "{\"a\": \"\\u00e6\\ud83d\\ude00\\n\\\"\"}";
    j = gaudit_json_parse(esc, strlen(esc));
    CHECK(j != NULL && strcmp(gaudit_json_string(j, gaudit_json_get(j, 0, "a")), "\xc3\xa6\xf0\x9f\x98\x80\n\"") == 0);
    gaudit_json_free(j);
    CHECK(parses("{\"a\": \"blåbær\"}"));
    CHECK(parses("  [1, -2.5e3, true, null, {}] "));

    /* Refused: not JSON, or not to be trusted. */
    CHECK(!parses(""));
    CHECK(!parses("[1, 2,]"));
    CHECK(!parses("{\"a\": 1,}"));
    CHECK(!parses("{\"a\": 1} x"));
    CHECK(!parses("{\"a\": 1, \"a\": 2}"));          /* a key given twice */
    CHECK(!parses("[01]"));
    CHECK(!parses("[NaN]"));
    CHECK(!parses("// c\n[1]"));
    CHECK(!parses("[\"\\ud800\"]"));                  /* a lone surrogate */
    CHECK(!parses("[\"\\u0000\"]"));
    CHECK(!parses("[\"a\tb\"]"));                      /* a control byte as is */
    CHECK(!parses("[\"\xc3\x28\"]"));                  /* not UTF-8 */
    CHECK(!parses("[\"\xc0\xaf\"]"));                  /* overlong */
    CHECK(!parses("[\"\\x\"]"));
    char deep[200];
    memset(deep, '[', 40);
    memset(deep + 40, ']', 40);
    deep[80] = '\0';
    CHECK(!parses(deep));                              /* deeper than 32 */
    deep[33] = '\0';
    memset(deep, '[', 33);
    memset(deep + 33, ']', 33);
    deep[66] = '\0';
    CHECK(parses(deep));

    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
