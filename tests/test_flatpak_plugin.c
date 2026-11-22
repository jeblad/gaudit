/* SPDX-License-Identifier: GPL-3.0-only */
/* Flatpak: what an app may reach, merged from its metadata and the
 * overrides as Flatpak merges them; the collection's lines; and the
 * orchestrator's collection with a collector of the test's own. */
#define _GNU_SOURCE
#include "flatpak-lines.h"
#include "flatpak-mode.h"
#include "flatpak-perms.h"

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
    /* The state goes to stdout; the lines after it to out. */
    if (out == NULL)
        return NULL;
    fflush(stdout);
    gaudit_flatpak_collect(bin, probe, out);
    fclose(out);
    return text;
}

int main(void)
{
    gaudit_fp_perms p;

    /* Zoom as Flathub ships it: every device, X11 beside Wayland, extra data. */
    const char *zoom = "[Application]\nname=us.zoom.Zoom\n\n[Context]\nshared=ipc;network;\n"
                       "sockets=pulseaudio;wayland;x11;\ndevices=all;\nfilesystems=xdg-documents/Zoom:create;\n\n"
                       "[Session Bus Policy]\norg.kde.*=own\n\n[Extra Data]\nname=zoom.tar.xz\n";
    gaudit_fp_perms_read(zoom, NULL, 0, &p);
    CHECK(p.devall && !p.x11 && p.extra && !p.home && !p.host && !p.bus && !p.escape);

    /* X11 alone, the home folder read-only, a way out of the sandbox. */
    const char *old = "[Context]\nsockets=x11;\nfilesystems=home:ro;\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n";
    gaudit_fp_perms_read(old, NULL, 0, &p);
    CHECK(p.x11 && p.home == 1 && p.escape && !p.extra);  /* home:ro: to read only */

    /* Overrides: the system's global gives the host, the user's takes it
     * and the device access away, the user's for the app adds the bus. */
    const char *ov[4] = { "[Context]\nfilesystems=host;\n", NULL, "[Context]\nfilesystems=!host;\ndevices=!all;\n",
                          "[Context]\nsockets=session-bus;\n[Session Bus Policy]\norg.freedesktop.Flatpak=none\n" };
    gaudit_fp_perms_read(zoom, ov, 4, &p);
    CHECK(!p.host && !p.devall && p.bus && !p.escape);
    gaudit_fp_perms_read(old, ov + 3, 1, &p);
    CHECK(!p.escape && p.bus && p.home == 1);
    /* Full rights, then kept to reading by an override. */
    const char *full = "[Context]\nfilesystems=host;home;\n";
    gaudit_fp_perms_read(full, NULL, 0, &p);
    CHECK(p.host == 2 && p.home == 2);
    const char *ro[1] = { "[Context]\nfilesystems=host:ro;\n" };
    gaudit_fp_perms_read(full, ro, 1, &p);
    CHECK(p.host == 1 && p.home == 2);
    const char *wl[1] = { "[Context]\nsockets=wayland;\n" };
    gaudit_fp_perms_read(old, wl, 1, &p);
    CHECK(!p.x11);  /* given Wayland, X11 is not the only way */

    /* The lines. */
    gaudit_fp_app a = { .id = "us.zoom.Zoom", .name = "Zoom \"Workplace\"", .where = "system", .devall = 1,
                        .extra = 1, .verified = 0, .deployed = 1763700000, .offered = 0, .flathub = 1 }, b;
    char buf[1024];
    CHECK(gaudit_fp_format_app(&a, buf, sizeof buf) == 0);
    CHECK(gaudit_fp_parse_app(buf, &b) == 0 && strcmp(b.name, a.name) == 0 && b.devall && b.extra
          && b.verified == 0 && b.deployed == a.deployed && b.offered == 0 && b.flathub == 1);
    snprintf(a.id, sizeof a.id, "../evil");
    CHECK(gaudit_fp_format_app(&a, buf, sizeof buf) == -1);
    CHECK(gaudit_fp_parse_app("(fp-app (id \"x/y\") (name \"n\") (where \"system\") (eol 0) (home 0) (host 0)"
                              " (x11 0) (devall 0) (bus 0) (escape 0) (extra 0) (verified 2) (deployed 0))", &b) == -1);
    char st[32];
    CHECK(gaudit_fp_format_state("missing-library", buf, sizeof buf) == 0 && gaudit_fp_parse_state(buf, st, sizeof st) == 0
          && strcmp(st, "missing-library") == 0);
    CHECK(gaudit_fp_parse_state("(fp-state (status \"maybe\"))", st, sizeof st) == -1);
    gaudit_fp_end e = { .apps = 3, .eol_apps = 1 }, e2;
    CHECK(gaudit_fp_format_end(&e, buf, sizeof buf) == 0 && gaudit_fp_parse_end(buf, &e2) == 0 && e2.apps == 3);
    CHECK(gaudit_fp_parse_end("(fp-end (apps 1) (eol-apps 2) (eol-unused 0) (eol-pinned 0) (more 0))", &e2) == -1);

    /* What no installed app runs on: round-trips; only known kinds, plain
     * names, and built only for a base app. */
    gaudit_fp_left l = { .id = "org.electronjs.Electron2.BaseApp", .arch = "x86_64", .branch = "24.08",
                         .where = "user", .kind = "base", .built = 2 }, l2;
    CHECK(gaudit_fp_format_left(&l, buf, sizeof buf) == 0 && gaudit_fp_parse_left(buf, &l2) == 0
          && strcmp(l2.branch, "24.08") == 0 && l2.built == 2 && gaudit_fp_left_is_app(&l2));
    snprintf(l.kind, sizeof l.kind, "sdk");
    CHECK(gaudit_fp_format_left(&l, buf, sizeof buf) == -1);  /* built, but not a base app */
    l.built = 0;
    CHECK(gaudit_fp_format_left(&l, buf, sizeof buf) == 0 && gaudit_fp_parse_left(buf, &l2) == 0
          && !gaudit_fp_left_is_app(&l2));
    snprintf(l.branch, sizeof l.branch, "24.08; rm");
    CHECK(gaudit_fp_format_left(&l, buf, sizeof buf) == -1);
    CHECK(gaudit_fp_parse_left("(fp-left (id \"org.x.Sdk\") (arch \"x86_64\") (branch \"1\") (where \"user\")"
                               " (kind \"theme\") (eol 0) (built 0))", NULL) == -1);
    CHECK(gaudit_fp_parse_left("(fp-left (id \"org.x.Sdk\") (arch \"x86/64\") (branch \"1\") (where \"user\")"
                               " (kind \"sdk\") (eol 0) (built 0))", NULL) == -1);

    /* A runtime its source no longer offers: round-trips; another source
     * never the origin itself, names plain. */
    gaudit_fp_stale sl = { .id = "org.freedesktop.Platform.GL.default", .arch = "x86_64", .branch = "25.08",
                           .where = "user", .origin = "gnome-nightly", .other = "flathub", .used = 1 }, sl2;
    CHECK(gaudit_fp_format_stale(&sl, buf, sizeof buf) == 0 && gaudit_fp_parse_stale(buf, &sl2) == 0
          && strcmp(sl2.other, "flathub") == 0 && sl2.used);
    sl.other[0] = '\0';
    CHECK(gaudit_fp_format_stale(&sl, buf, sizeof buf) == 0 && gaudit_fp_parse_stale(buf, &sl2) == 0
          && sl2.other[0] == '\0');
    snprintf(sl.other, sizeof sl.other, "gnome-nightly");
    CHECK(gaudit_fp_format_stale(&sl, buf, sizeof buf) == -1);
    snprintf(sl.other, sizeof sl.other, "flat hub");
    CHECK(gaudit_fp_format_stale(&sl, buf, sizeof buf) == -1);

    /* The orchestrator's collection, with a collector of the test's own:
     * Flatpak missing; the collector's lines checked; a bad line refused. */
    char dir[] = "gaudit-fp-XXXXXX";
    if (mkdtemp(dir) == NULL)
        return 1;
    char bin[128], probe[128];
    snprintf(bin, sizeof bin, "%s/flatpak", dir);
    snprintf(probe, sizeof probe, "%s/probe", dir);
    char *text = collect(bin, probe);
    CHECK(text != NULL && text[0] == '\0');  /* only the state, on stdout: none */
    free(text);
    put(bin, "#!/bin/sh\n", 0755);
    put(probe, "#!/bin/sh\n"
               "echo '(fp-app (id \"org.example.App\") (name \"App\") (where \"user\") (eol 0) (home 1) (host 0)"
               " (x11 0) (devall 0) (bus 0) (escape 0) (extra 0) (verified 1) (deployed 1) (offered 1) (flathub 1))'\n"
               "echo '(fp-left (id \"org.freedesktop.Sdk\") (arch \"x86_64\") (branch \"25.08\") (where \"user\")"
               " (kind \"sdk\") (eol 0) (built 0))'\n"
               "echo '(fp-stale (id \"org.freedesktop.Platform.GL.default\") (arch \"x86_64\") (branch \"25.08\")"
               " (where \"user\") (origin \"gnome-nightly\") (other \"flathub\") (used 1))'\n"
               "echo '(fp-end (apps 1) (eol-apps 0) (eol-unused 0) (eol-pinned 0) (more 0))'\n", 0755);
    text = collect(bin, probe);
    CHECK(text != NULL && strstr(text, "(fp-left (id \"org.freedesktop.Sdk\")") != NULL);
    CHECK(text != NULL && strstr(text, "(fp-stale (id \"org.freedesktop.Platform.GL.default\")") != NULL);
    CHECK(text != NULL && strstr(text, "(fp-app (id \"org.example.App\")") != NULL
          && strstr(text, "(fp-end (apps 1)") != NULL);
    free(text);
    put(probe, "#!/bin/sh\necho '(fp-app (id \"bad id\"))'\n", 0755);
    text = collect(bin, probe);
    CHECK(text != NULL && text[0] == '\0');  /* refused: only the state, error */
    free(text);

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
