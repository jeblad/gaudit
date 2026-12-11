/* SPDX-License-Identifier: GPL-3.0-only */
/* The companion that tells what Places decided: when it says something, and
 * its two user units, written and removed in a home folder of the test's own
 * (never the real one). */
#define _GNU_SOURCE
#include "ng-notify.h"
#include "place-names.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

#define EXE "/usr/libexec/gaudit/gaudit-places-notify"

static gaudit_ng_state state(int ok, int pending, int event, int place, const char *id)
{
    gaudit_ng_state s;
    memset(&s, 0, sizeof s);
    s.ok = ok;
    s.pending = pending;
    s.event = event;
    s.place = place;
    snprintf(s.id, sizeof s.id, "%s", id);
    return s;
}

static void notices(void)
{
    gaudit_ng_state s;
    /* At a place on the list: withdrawn. */
    s = state(1, 0, GAUDIT_NG_EV_UP, GAUDIT_PLACE_KNOWN, "a3f9c2d1");
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_NONE);
    /* A network not on the list, once it is up: told. */
    s = state(1, 0, GAUDIT_NG_EV_UP, GAUDIT_PLACE_UNKNOWN, "");
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_UNKNOWN);
    s.event = GAUDIT_NG_EV_WAKE;
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_UNKNOWN);
    /* On its way: nothing yet. */
    s.event = GAUDIT_NG_EV_PRE_UP;
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_KEEP);
    s.event = GAUDIT_NG_EV_BOOT;
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_KEEP);
    s = state(1, 0, GAUDIT_NG_EV_DOWN, GAUDIT_PLACE_UNSURE, "");
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_KEEP);
    s = state(1, 1, GAUDIT_NG_EV_UP, GAUDIT_PLACE_UNSURE, "");
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_KEEP);
    /* Does not add up: told, whatever the event. */
    s = state(1, 0, GAUDIT_NG_EV_PRE_UP, GAUDIT_PLACE_LOOKALIKE, "a3f9c2d1");
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_LOOKALIKE);
    /* Could not close: told, also while pending. */
    s = state(0, 1, GAUDIT_NG_EV_BOOT, GAUDIT_PLACE_UNSURE, "");
    CHECK(gaudit_ng_notice_for(&s) == GAUDIT_NG_NOTICE_FAILED);
    CHECK(gaudit_ng_notice_for(NULL) == GAUDIT_NG_NOTICE_KEEP);

    /* The same notice at the same place has the same key; another differs. */
    char a[64], b[64];
    s = state(1, 0, GAUDIT_NG_EV_UP, GAUDIT_PLACE_UNKNOWN, "");
    CHECK(gaudit_ng_notice_key(GAUDIT_NG_NOTICE_UNKNOWN, &s, NULL, a, sizeof a) == 0);
    s.event = GAUDIT_NG_EV_DHCP4;
    CHECK(gaudit_ng_notice_key(GAUDIT_NG_NOTICE_UNKNOWN, &s, NULL, b, sizeof b) == 0);
    CHECK(strcmp(a, b) == 0);
    s = state(1, 0, GAUDIT_NG_EV_UP, GAUDIT_PLACE_LOOKALIKE, "a3f9c2d1");
    /* Two networks not on the list, one after the other: two notices; the
     * same one again: none. */
    char c[128], d[128];
    CHECK(gaudit_ng_notice_key(GAUDIT_NG_NOTICE_UNKNOWN, &s, "guest net", c, sizeof c) == 0);
    CHECK(gaudit_ng_notice_key(GAUDIT_NG_NOTICE_UNKNOWN, &s, "iot net", d, sizeof d) == 0);
    CHECK(strcmp(c, d) != 0);
    CHECK(gaudit_ng_notice_key(GAUDIT_NG_NOTICE_UNKNOWN, &s, "guest net", d, sizeof d) == 0);
    CHECK(strcmp(c, d) == 0);
    CHECK(gaudit_ng_notice_key(GAUDIT_NG_NOTICE_LOOKALIKE, &s, NULL, b, sizeof b) == 0);
    CHECK(strcmp(a, b) != 0);
}

static void put(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static void units(void)
{
    char buf[1024];
    CHECK(gaudit_ng_notify_path_text(buf, sizeof buf) == 0);
    CHECK(strstr(buf, "PathChanged=" GAUDIT_NG_STATE_FILE "\n") != NULL);
    CHECK(strstr(buf, "StartLimitIntervalSec=0\n") != NULL);
    CHECK(strstr(buf, "WantedBy=default.target\n") != NULL);
    CHECK(gaudit_ng_notify_service_text(EXE, buf, sizeof buf) == 0);
    CHECK(strstr(buf, "ExecStart=" EXE " check\n") != NULL);
    CHECK(strstr(buf, "StartLimitIntervalSec=0\n") != NULL);
    /* Only a plain absolute path. */
    CHECK(gaudit_ng_notify_service_text("gaudit-places-notify", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_notify_service_text("/usr/lib/x y", buf, sizeof buf) == -1);
    CHECK(gaudit_ng_notify_service_text("/usr/lib/%h", buf, sizeof buf) == -1);

    char home[] = "/tmp/gaudit-ng-notify-XXXXXX";
    if (mkdtemp(home) == NULL) {
        failures++;
        return;
    }
    char dir[256], r[16];
    snprintf(dir, sizeof dir, "%s/.config/systemd/user", home);
    CHECK(gaudit_ng_notify_find(dir, EXE) == 0);
    CHECK(gaudit_ng_notify_files(home, EXE, 1, r, sizeof r) == 0 && strcmp(r, "written") == 0);
    CHECK(gaudit_ng_notify_find(dir, EXE) == 2);   /* not enabled: systemctl does that */
    CHECK(gaudit_ng_notify_files(home, EXE, 1, r, sizeof r) == 0 && strcmp(r, "unchanged") == 0);
    CHECK(gaudit_ng_notify_files(home, EXE, 0, r, sizeof r) == 0 && strcmp(r, "removed") == 0);
    CHECK(gaudit_ng_notify_find(dir, EXE) == 0);
    CHECK(gaudit_ng_notify_files(home, EXE, 0, r, sizeof r) == 0 && strcmp(r, "not-there") == 0);

    /* A file of that name not the program's is left alone. */
    char p[512];
    snprintf(p, sizeof p, "%s/" GAUDIT_NG_NOTIFY_SERVICE, dir);
    put(p, "[Service]\nExecStart=/bin/true\n");
    CHECK(gaudit_ng_notify_find(dir, EXE) == 3);
    CHECK(gaudit_ng_notify_files(home, EXE, 1, r, sizeof r) == 1 && strcmp(r, "foreign") == 0);
    CHECK(gaudit_ng_notify_files(home, EXE, 0, r, sizeof r) == 1 && strcmp(r, "foreign") == 0);
    struct stat st;
    CHECK(stat(p, &st) == 0);
    unlink(p);

    /* Never through a link. */
    snprintf(p, sizeof p, "%s/" GAUDIT_NG_NOTIFY_PATH, dir);
    CHECK(symlink("/dev/null", p) == 0);
    CHECK(gaudit_ng_notify_files(home, EXE, 1, r, sizeof r) == 1);
    unlink(p);

    char cmd[512];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", home);
    CHECK(system(cmd) == 0);
}

/* The user's names for places: what may be kept, and the file, written and
 * read in a home folder of the test's own. */
static void names(void)
{
    CHECK(gaudit_place_name_ok("Kontoret på Ås"));
    CHECK(gaudit_place_name_ok("home net"));
    CHECK(!gaudit_place_name_ok(""));
    CHECK(!gaudit_place_name_ok(" padded"));
    CHECK(!gaudit_place_name_ok("padded "));
    CHECK(!gaudit_place_name_ok("a\"b"));
    CHECK(!gaudit_place_name_ok("a\\b"));
    CHECK(!gaudit_place_name_ok("a\nb"));
    CHECK(!gaudit_place_name_ok("\xc3"));         /* cut UTF-8 */
    CHECK(!gaudit_place_name_ok("\xc0\xaf"));     /* overlong */
    char long_name[80];
    memset(long_name, 'x', sizeof long_name - 1);
    long_name[sizeof long_name - 1] = '\0';
    CHECK(!gaudit_place_name_ok(long_name));

    gaudit_place_name n[4];
    CHECK(gaudit_place_names_parse("a3f9c2d1 Hjemme\nnot-an-id Bad\n1cfe7d1d \n1cfe7d1d home net\n"
                                   "a3f9c2d1 Twice\n", n, 4) == 2);
    CHECK(strcmp(gaudit_place_name_for(n, 2, "a3f9c2d1"), "Hjemme") == 0);
    CHECK(strcmp(gaudit_place_name_for(n, 2, "1cfe7d1d"), "home net") == 0);
    CHECK(gaudit_place_name_for(n, 2, "00000000") == NULL);

    char home[] = "/tmp/gaudit-place-names-XXXXXX";
    if (mkdtemp(home) == NULL) {
        failures++;
        return;
    }
    CHECK(gaudit_place_names_load(home) == NULL);
    CHECK(gaudit_place_name_set(home, "a3f9c2d1", "Hjemme") == 0);
    CHECK(gaudit_place_name_set(home, "1cfe7d1d", "Kontoret") == 0);
    CHECK(gaudit_place_name_set(home, "a3f9c2d1", "Huset") == 0);
    CHECK(gaudit_place_name_set(home, "XYZ", "Bad") == -1);
    CHECK(gaudit_place_name_set(home, "1cfe7d1d", "a\"b") == -1);
    char *text = gaudit_place_names_load(home);
    CHECK(text != NULL && strcmp(text, "a3f9c2d1 Huset\n1cfe7d1d Kontoret\n") == 0);
    free(text);
    CHECK(gaudit_place_name_set(home, "a3f9c2d1", "") == 0);
    CHECK(gaudit_place_name_set(home, "a3f9c2d1", "") == 0);  /* none to remove */
    text = gaudit_place_names_load(home);
    CHECK(text != NULL && strcmp(text, "1cfe7d1d Kontoret\n") == 0);
    free(text);
    /* Set aside, and given back when that is undone. */
    CHECK(gaudit_place_names_set_aside(home) == 0 && gaudit_place_names_load(home) == NULL);
    CHECK(gaudit_place_names_return(home, 1) == 0);
    text = gaudit_place_names_load(home);
    CHECK(text != NULL && strcmp(text, "1cfe7d1d Kontoret\n") == 0);
    free(text);
    CHECK(gaudit_place_names_set_aside(home) == 0);
    CHECK(gaudit_place_names_return(home, 0) == 0);     /* switched on anew: dropped */
    CHECK(gaudit_place_names_return(home, 1) == 0 && gaudit_place_names_load(home) == NULL);
    char cmd[512];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", home);
    CHECK(system(cmd) == 0);
}

int main(void)
{
    notices();
    units();
    names();
    if (failures)
        fprintf(stderr, "%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
