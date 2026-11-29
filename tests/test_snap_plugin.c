/* SPDX-License-Identifier: GPL-3.0-only */
/* The Snap plugin: its lines round-trip and refuse what they should, the
 * interface table sorts as decided, and the orchestrator checks the
 * collector's lines (a collector of the test's own). */
#include "snap-ifaces.h"
#include "snap-lines.h"
#include "snap-mode.h"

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

static void put(const char *path, const char *text, mode_t mode)
{
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
        chmod(path, mode);
    }
}

static char *collect(const char *bin, const char *probe)
{
    char *text = NULL;
    size_t len = 0;
    FILE *out = open_memstream(&text, &len);
    if (out == NULL)
        return NULL;
    gaudit_snap_collect(bin, probe, out);
    fclose(out);
    return text;
}

int main(void)
{
    /* Names as snapd allows them. */
    CHECK(gaudit_sn_plain_name("firefox") && gaudit_sn_plain_name("gnome-42-2204"));
    CHECK(!gaudit_sn_plain_name("-x") && !gaudit_sn_plain_name("x-") && !gaudit_sn_plain_name("Firefox")
          && !gaudit_sn_plain_name("a:b") && !gaudit_sn_plain_name(""));

    /* The table, as decided: escape, wide, and the write attribute. */
    CHECK(gaudit_sn_iface_kind_of("snapd-control", 0) == GAUDIT_SN_IFACE_ESCAPE);
    CHECK(gaudit_sn_iface_kind_of("docker-support", 0) == GAUDIT_SN_IFACE_ESCAPE);
    CHECK(gaudit_sn_iface_kind_of("home", 0) == GAUDIT_SN_IFACE_WIDE);
    CHECK(gaudit_sn_iface_kind_of("x11", 0) == GAUDIT_SN_IFACE_WIDE);
    CHECK(gaudit_sn_iface_kind_of("personal-files", 0) == GAUDIT_SN_IFACE_WIDE);
    CHECK(gaudit_sn_iface_kind_of("personal-files", 1) == GAUDIT_SN_IFACE_ESCAPE);
    CHECK(gaudit_sn_iface_kind_of("system-files", 1) == GAUDIT_SN_IFACE_ESCAPE);
    CHECK(gaudit_sn_iface_kind_of("network", 0) == GAUDIT_SN_IFACE_NONE);
    CHECK(gaudit_sn_iface_kind_of("opengl", 0) == GAUDIT_SN_IFACE_NONE);

    /* The lines. */
    char buf[1024], st[32];
    gaudit_sn_app a = { .name = "firefox", .title = "Firefox \"Web\"", .type = "app", .publisher = "Mozilla",
                        .verified = 1, .confinement = "strict", .held = 2, .base = "core22", .inhibit = 1764000000 }, b;
    CHECK(gaudit_sn_format_app(&a, buf, sizeof buf) == 0 && gaudit_sn_parse_app(buf, &b) == 0
          && strcmp(b.title, a.title) == 0 && b.held == 2 && b.inhibit == a.inhibit && b.verified == 1);
    snprintf(a.confinement, sizeof a.confinement, "loose");
    CHECK(gaudit_sn_format_app(&a, buf, sizeof buf) == -1);
    snprintf(a.confinement, sizeof a.confinement, "strict");
    snprintf(a.name, sizeof a.name, "../x");
    CHECK(gaudit_sn_format_app(&a, buf, sizeof buf) == -1);
    gaudit_sn_conn c = { .snap = "firefox", .plug = "dot-config", .iface = "personal-files", .write = 1 }, d;
    CHECK(gaudit_sn_format_conn(&c, buf, sizeof buf) == 0 && gaudit_sn_parse_conn(buf, &d) == 0 && d.write == 1
          && strcmp(d.plug, "dot-config") == 0);
    CHECK(gaudit_sn_parse_conn("(sn-conn (snap \"a\") (plug \"b c\") (interface \"home\") (manual 0) (write 0))", NULL) == -1);
    /* snapd's own refreshes: round trip, and nothing beyond ten years. */
    gaudit_sn_refresh rf = { .known = 1, .age = 3600, .hold = 0 }, rf2;
    CHECK(gaudit_sn_format_refresh(&rf, buf, sizeof buf) == 0 && gaudit_sn_parse_refresh(buf, &rf2) == 0
          && rf2.known == 1 && rf2.age == 3600 && rf2.hold == 0);
    rf.hold = 20LL * 366 * 86400;
    CHECK(gaudit_sn_format_refresh(&rf, buf, sizeof buf) == -1);
    CHECK(gaudit_sn_parse_refresh("(sn-refresh (known 2) (age 1) (hold 0))", NULL) == -1);
    CHECK(gaudit_sn_parse_refresh("(sn-refresh (known 1) (age -1) (hold 0))", NULL) == -1);
    gaudit_sn_left l = { .name = "core18", .kind = "base" }, l2;
    CHECK(gaudit_sn_format_left(&l, buf, sizeof buf) == 0 && gaudit_sn_parse_left(buf, &l2) == 0);
    snprintf(l.kind, sizeof l.kind, "theme");
    CHECK(gaudit_sn_format_left(&l, buf, sizeof buf) == -1);
    CHECK(gaudit_sn_format_state("not-running", buf, sizeof buf) == 0 && gaudit_sn_parse_state(buf, st, sizeof st) == 0
          && strcmp(st, "not-running") == 0);
    CHECK(gaudit_sn_parse_state("(sn-state (status \"maybe\"))", st, sizeof st) == -1);

    /* The orchestrator's collection, with a collector of the test's own. */
    char dir[] = "gaudit-sn-XXXXXX";
    if (mkdtemp(dir) == NULL)
        return 1;
    char bin[128], probe[128];
    snprintf(bin, sizeof bin, "%s/snap", dir);
    snprintf(probe, sizeof probe, "%s/probe", dir);
    char *text = collect(bin, probe);
    CHECK(text != NULL && strcmp(text, "(sn-state (status \"none\"))\n") == 0);
    free(text);
    put(bin, "#!/bin/sh\n", 0755);
    put(probe, "#!/bin/sh\n"
               "echo '(sn-app (name \"calc\") (title \"Calculator\") (type \"app\") (publisher \"Canonical\") (verified 1)"
               " (confinement \"strict\") (local 0) (held 0) (base \"core22\") (inhibit 0))'\n"
               "echo '(sn-conn (snap \"calc\") (plug \"home\") (interface \"home\") (manual 0) (write 0))'\n"
               "echo '(sn-left (name \"core18\") (kind \"base\"))'\n"
               "echo '(sn-end (snaps 1) (more 0))'\n", 0755);
    text = collect(bin, probe);
    CHECK(text != NULL && strncmp(text, "(sn-state (status \"ok\"))\n", 25) == 0
          && strstr(text, "(sn-conn (snap \"calc\")") != NULL && strstr(text, "(sn-end (snaps 1)") != NULL);
    free(text);
    put(probe, "#!/bin/sh\necho '(sn-state (status \"not-running\"))'\n", 0755);
    text = collect(bin, probe);
    CHECK(text != NULL && strcmp(text, "(sn-state (status \"not-running\"))\n") == 0);
    free(text);
    put(probe, "#!/bin/sh\necho '(sn-app (name \"bad name\"))'\n", 0755);
    text = collect(bin, probe);
    CHECK(text != NULL && strcmp(text, "(sn-state (status \"error\"))\n") == 0);
    free(text);

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
