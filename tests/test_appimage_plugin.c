/* SPDX-License-Identifier: GPL-3.0-only */
/* The AppImages plugin: its lines round-trip and refuse what they should,
 * the orchestrator checks the collector's lines (a collector of the test's
 * own), and the collector itself finds the AppImages in a home folder made
 * here and nothing else: by the file's own marks, never through a link. */
#include "appimage-image.h"
#include "appimage-lines.h"
#include "appimage-mode.h"

#include <ftw.h>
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

static void put(const char *path, const void *data, size_t len, mode_t mode)
{
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fwrite(data, 1, len, f);
        fclose(f);
        chmod(path, mode);
    }
}

static char *collect(const char *probe)
{
    char *text = NULL;
    size_t len = 0;
    FILE *out = open_memstream(&text, &len);
    if (out == NULL)
        return NULL;
    gaudit_appimage_collect(probe, out);
    fclose(out);
    return text;
}

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st; (void)flag; (void)ftw;
    return remove(path);
}

static gaudit_ai_file sample(void)
{
    gaudit_ai_file f;
    memset(&f, 0, sizeof f);
    snprintf(f.where, sizeof f.where, "~/Downloads");
    snprintf(f.name, sizeof f.name, "Tool-1.2.AppImage");
    f.type = 2;
    f.size = 12345678;
    f.touched = 1793926047;
    f.built = 1723076337;
    f.built_status = 0;
    f.compression = 6;
    f.update_state = 1;
    snprintf(f.update, sizeof f.update, "gh-releases-zsync|Owner|Repo|latest|Tool-*x86_64.AppImage.zsync");
    snprintf(f.update_kind, sizeof f.update_kind, "gh-releases-zsync");
    f.signed_ = 0;
    f.key = 0;
    return f;
}

int main(int argc, char *argv[])
{
    const char *probe = argc > 1 ? argv[1] : NULL;
    char line[4096];

    /* The lines round-trip. */
    {
        gaudit_ai_file f = sample(), g;
        CHECK(gaudit_ail_format_file(&f, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_file(line, &g) == 0);
        CHECK(strcmp(g.where, f.where) == 0 && strcmp(g.name, f.name) == 0 && g.built == f.built
              && g.size == f.size && strcmp(g.update, f.update) == 0 && g.update_state == 1);
        f.built = -1;
        f.built_status = 2;
        f.update_state = 0;
        f.update[0] = '\0';
        f.update_kind[0] = '\0';
        CHECK(gaudit_ail_format_file(&f, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_file(line, &g) == 0 && g.built == -1 && g.built_status == 2);
        gaudit_ai_end e = { .files = 3, .skipped = 1, .more = 0, .now = 1796000000 }, e2;
        CHECK(gaudit_ail_format_end(&e, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_end(line, &e2) == 0 && e2.files == 3 && e2.skipped == 1 && e2.now == 1796000000);
        char st[32];
        CHECK(gaudit_ail_format_state("ok", line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_state(line, st, sizeof st) == 0 && strcmp(st, "ok") == 0);
        CHECK(gaudit_ail_format_state("fine", line, sizeof line) != 0);
    }
    /* The stem: what changes from one copy to the next is left out, the program's name is not. */
    {
        const struct { const char *name, *stem; } cases[] = {
            { "appimagetool-x86_64.1.9.0.AppImage", "appimagetool" },
            { "appimagetool-x86_64.1.9.1.AppImage", "appimagetool" },
            { "appimagetool-x86_64.AppImage", "appimagetool" },
            { "Tool-1.2.AppImage", "tool" },
            { "Kdenlive-25.04.1-x86_64.AppImage", "kdenlive" },
            { "My App v2.0 (amd64).AppImage", "my-app" },
            { "app-1a2b3c4d.AppImage", "app" },
            { "Firefox-Nightly-latest.AppImage", "firefox-nightly" },
            { "tool-pro-1.2.AppImage", "tool-pro" },
            { "noext", "noext" },
            { "12345.AppImage", "" },
            { "x86_64.AppImage", "" },
            { "Krita-5.2.2-x86_64.appimage", "krita" },
            { "dead-beef.AppImage", "dead-beef" },        /* no digit: a word, not a hash */
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            char out[128];
            gaudit_ail_stem(cases[i].name, out, sizeof out);
            if (strcmp(out, cases[i].stem) != 0)
                fprintf(stderr, "stem of %s: got \"%s\", wanted \"%s\"\n", cases[i].name, out, cases[i].stem);
            CHECK(strcmp(out, cases[i].stem) == 0);
        }
        char tiny[6];
        gaudit_ail_stem("appimagetool-x86_64.1.9.1.AppImage", tiny, sizeof tiny);   /* too small: cut, never over */
        CHECK(strlen(tiny) < sizeof tiny);
        gaudit_ai_file f = sample(), g;
        snprintf(f.stem, sizeof f.stem, "tool");
        CHECK(gaudit_ail_format_file(&f, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_file(line, &g) == 0 && strcmp(g.stem, "tool") == 0);
    }
    /* The kind of an update information: the specification's names, anything else "other". */
    CHECK(strcmp(gaudit_ail_update_kind("zsync|https://x/y.zsync"), "zsync") == 0);
    CHECK(strcmp(gaudit_ail_update_kind("gh-releases-zsync|a|b|latest|c*"), "gh-releases-zsync") == 0);
    CHECK(strcmp(gaudit_ail_update_kind("pling-v1-zsync|1623134|*-x86_64.AppImage"), "pling-v1-zsync") == 0);
    CHECK(strcmp(gaudit_ail_update_kind("bintray-zsync|a|b|c|d"), "other") == 0);
    CHECK(strcmp(gaudit_ail_update_kind("zsyncx|a"), "other") == 0);
    CHECK(strcmp(gaudit_ail_update_kind("zsync"), "zsync") == 0);
    CHECK(strcmp(gaudit_ail_update_kind(""), "") == 0);
    /* What the files inside say: the fields round-trip, and values that are no plain address or name are refused. */
    {
        gaudit_ai_file f = sample(), g;
        snprintf(f.app_name, sizeof f.app_name, "Servicebus Browser");
        snprintf(f.app_version, sizeof f.app_version, "1.3.1");
        snprintf(f.homepage, sizeof f.homepage, "https://github.com/AppImage/AppImageKit");
        snprintf(f.gh_owner, sizeof f.gh_owner, "mligtenberg");
        snprintf(f.gh_repo, sizeof f.gh_repo, "ServicebusBrowser");
        CHECK(gaudit_ail_format_file(&f, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_file(line, &g) == 0 && strcmp(g.app_name, "Servicebus Browser") == 0
              && strcmp(g.app_version, "1.3.1") == 0 && strcmp(g.homepage, f.homepage) == 0
              && strcmp(g.gh_owner, "mligtenberg") == 0 && strcmp(g.gh_repo, "ServicebusBrowser") == 0);
        gaudit_ai_file b;
        b = f; snprintf(b.homepage, sizeof b.homepage, "javascript:alert(1)");        CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; snprintf(b.homepage, sizeof b.homepage, "https://a b");                CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; snprintf(b.homepage, sizeof b.homepage, "https://x/\"y");              CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; snprintf(b.homepage, sizeof b.homepage, "ftp://example.org/x");        CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; b.gh_repo[0] = '\0';                                                   CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);  /* owner alone */
        b = f; snprintf(b.gh_owner, sizeof b.gh_owner, "a/b");                        CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; snprintf(b.gh_repo, sizeof b.gh_repo, "r r");                          CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; snprintf(b.app_name, sizeof b.app_name, "bad\nname");                  CHECK(gaudit_ail_format_file(&b, line, sizeof line) != 0);
        b = f; b.homepage[0] = '\0'; b.gh_owner[0] = '\0'; b.gh_repo[0] = '\0';
        CHECK(gaudit_ail_format_file(&b, line, sizeof line) == 0);
    }
    /* The signature check's line: round trip, and what does not hold together is refused. */
    {
        gaudit_ai_verify v, g;
        memset(&v, 0, sizeof v);
        snprintf(v.status, sizeof v.status, "valid");
        snprintf(v.fingerprint, sizeof v.fingerprint, "6C680CA82BD8DF86D0D0F0F43FF72C32CFCF2DC3");
        snprintf(v.digest, sizeof v.digest, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        v.expected = 1;
        CHECK(gaudit_ail_format_verify(&v, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_verify(line, &g) == 0 && strcmp(g.status, "valid") == 0 && g.expected == 1
              && strcmp(g.fingerprint, v.fingerprint) == 0);
        gaudit_ai_verify b;
        b = v; b.fingerprint[0] = '\0';                         CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);  /* valid, no key */
        b = v; snprintf(b.status, sizeof b.status, "invalid");  CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);  /* a key, not valid */
        b = v; b.fingerprint[3] = 'z';                          CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);
        b = v; b.fingerprint[0] = 'a';                          CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);  /* lower case */
        b = v; b.digest[2] = 'G';                               CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);
        b = v; snprintf(b.status, sizeof b.status, "fine");     CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);
        b = v; b.expected = 4;                                  CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);
        memset(&b, 0, sizeof b); snprintf(b.status, sizeof b.status, "no-key"); b.expected = 0;
                                                                CHECK(gaudit_ail_format_verify(&b, line, sizeof line) != 0);  /* equal or not, with no key */
        b.expected = 2;                                         CHECK(gaudit_ail_format_verify(&b, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_verify("(ai-verify (status \"valid\"))", NULL) != 0);
    }
    /* What does not hold together is refused, formatting and parsing alike. */
    {
        gaudit_ai_file f;
        f = sample(); f.type = 3;                         CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); f.built_status = 1;                 CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);  /* a time, but no time said */
        f = sample(); f.built = -1;                       CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);  /* no time, but status known */
        f = sample(); f.update[0] = '\0';                 CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);  /* text said, none given */
        f = sample(); f.update_state = 0;                 CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);  /* text given, none said */
        f = sample(); snprintf(f.name, sizeof f.name, "a/b"); CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); snprintf(f.name, sizeof f.name, ".."); CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); snprintf(f.name, sizeof f.name, "a\nb"); CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); snprintf(f.where, sizeof f.where, "~/../x"); CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); snprintf(f.where, sizeof f.where, "Downloads"); CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); snprintf(f.where, sizeof f.where, "~x"); CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); f.key = 3;                          CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);
        f = sample(); f.key = 2; f.signed_ = 2;           CHECK(gaudit_ail_format_file(&f, line, sizeof line) == 0);   /* not known: allowed */
        f = sample(); f.update_kind[0] = '\0';            CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);   /* text, but no kind */
        f = sample(); snprintf(f.update_kind, sizeof f.update_kind, "zsync");
                                                           CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);   /* kind not the text's */
        f = sample(); f.update_state = 0; f.update[0] = '\0';
                                                           CHECK(gaudit_ail_format_file(&f, line, sizeof line) != 0);   /* a kind, but no text */
        f = sample();
        CHECK(gaudit_ail_format_file(&f, line, sizeof line) == 0);
        CHECK(gaudit_ail_parse_file("(ai-file (where \"~/x\"))", NULL) != 0);
        CHECK(gaudit_ail_parse_file("(ai-file)", NULL) != 0);
        CHECK(gaudit_ail_parse_file("(ai-end (files 1))", NULL) != 0);
        CHECK(gaudit_ail_parse_end("(ai-end (files 1) (skipped 0) (more 2) (now 1))", NULL) != 0);
        CHECK(gaudit_ail_parse_end("(ai-end (files 1) (skipped 0) (more 0) (now 1)) (x)", NULL) != 0);
        CHECK(gaudit_ail_parse_state("(ai-state (status \"maybe\"))", NULL, 0) != 0);
        /* the same line with an extra field */
        char bad[4096];
        snprintf(bad, sizeof bad, "%.*s (extra 1))", (int)strlen(line) - 2, line);
        CHECK(gaudit_ail_parse_file(bad, NULL) != 0);
    }

    /* The orchestrator checks what the collector says: a collector of the test's own. */
    char dir[] = "/tmp/gaudit-ai-plugin-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    {
        char path[512];
        gaudit_ai_file f = sample();
        gaudit_ai_end e = { .files = 1, .skipped = 0, .more = 0, .now = 1796000000 };
        char file_line[2048], end_line[256];
        CHECK(gaudit_ail_format_file(&f, file_line, sizeof file_line) == 0);
        CHECK(gaudit_ail_format_end(&e, end_line, sizeof end_line) == 0);
        const struct { const char *name, *body, *want; } cases[] = {
            { "good",     "printf '%s' '@F@@E@'",                       "ok" },
            { "none",     "printf '%s' '@E0@'",                         "ok" },
            { "badline",  "printf '%s\\nnot a line\\n' '@F@@E@'",       "error" },
            { "noend",    "printf '%s' '@F@'",                          "error" },
            { "count",    "printf '%s' '@F@@F@@E@'",                    "error" },
            { "afterend", "printf '%s%s' '@E@@F@'",                     "error" },
            { "empty",    "true",                                       "error" },
            { "missing",  "exit 127",                                   "missing-library" },
            { "fails",    "exit 1",                                     "error" },
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            /* expand the placeholders into a script */
            char body[8192] = "";
            const char *p = cases[i].body;
            while (*p != '\0') {
                if (strncmp(p, "@F@", 3) == 0) { strcat(body, file_line); p += 3; }
                else if (strncmp(p, "@E0@", 4) == 0) { strcat(body, "(ai-end (files 0) (skipped 0) (more 0) (now 1796000000))\n"); p += 4; }
                else if (strncmp(p, "@E@", 3) == 0) { strcat(body, end_line); p += 3; }
                else { strncat(body, p, 1); p++; }
            }
            snprintf(path, sizeof path, "%s/%s.sh", dir, cases[i].name);
            char script[10000];
            /* the lines in the script are the printf's argument, already newline ended */
            snprintf(script, sizeof script, "#!/bin/sh\n%s\n", body);
            put(path, script, strlen(script), 0755);
            char *text = collect(path);
            char want[64];
            snprintf(want, sizeof want, "(ai-state (status \"%s\"))", cases[i].want);
            CHECK(text != NULL && strncmp(text, want, strlen(want)) == 0);
            if (strcmp(cases[i].want, "ok") != 0)
                CHECK(text != NULL && strchr(text, '\n') == text + strlen(want));
            free(text);
        }
        char *text = collect("/nonexistent/gaudit-appimage-probe");
        CHECK(text != NULL && strncmp(text, "(ai-state (status \"not-built\"))", 31) == 0);
        free(text);
    }

    /* The signature check through the orchestrator: what the collector says is checked, and anything but a
     * line of its kind, or a path that is not plain, gives "unreadable". */
    {
        char path[512];
        char okline[512];
        gaudit_ai_verify v;
        memset(&v, 0, sizeof v);
        snprintf(v.status, sizeof v.status, "no-signature");
        v.expected = 2;
        CHECK(gaudit_ail_format_verify(&v, okline, sizeof okline) == 0);
        const struct { const char *name, *body, *path, *want; } cases[] = {
            { "vgood",  "printf '%s' '@L@'", "/tmp/x.AppImage", "no-signature" },
            { "vbad",   "printf 'nonsense\\n'", "/tmp/x.AppImage", "unreadable" },
            { "vtwo",   "printf '%s%s' '@L@' '@L@'", "/tmp/x.AppImage", "unreadable" },
            { "vfail",  "exit 1", "/tmp/x.AppImage", "unreadable" },
            { "vrel",   "printf '%s' '@L@'", "relative/x.AppImage", "unreadable" },
            { "vctl",   "printf '%s' '@L@'", "/tmp/x\x01.AppImage", "unreadable" },
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            char body[2048] = "";
            const char *p = cases[i].body;
            while (*p != '\0') {
                if (strncmp(p, "@L@", 3) == 0) { strcat(body, okline); p += 3; }
                else { strncat(body, p, 1); p++; }
            }
            snprintf(path, sizeof path, "%s/%s.sh", dir, cases[i].name);
            char script[4096];
            snprintf(script, sizeof script, "#!/bin/sh\n%s\n", body);
            put(path, script, strlen(script), 0755);
            char *text = NULL;
            size_t tl = 0;
            FILE *o = open_memstream(&text, &tl);
            CHECK(gaudit_appimage_verify(path, cases[i].path, NULL, o) == 0);
            fclose(o);
            gaudit_ai_verify got;
            CHECK(text != NULL && gaudit_ail_parse_verify(text, &got) == 0 && strcmp(got.status, cases[i].want) == 0);
            free(text);
        }
        /* An argument the collector gets is passed as it is: the fingerprint is the third. */
        snprintf(path, sizeof path, "%s/varg.sh", dir);
        FILE *wf = fopen(path, "w");
        fputs("#!/bin/sh\n[ \"$1\" = verify ] && [ \"$2\" = /tmp/a.AppImage ] && [ \"$3\" = \"AB CD\" ] && "
              "printf '(ai-verify (status \"no-key\") (fingerprint \"\") (digest \"\") (expected 2))\\n'\n", wf);
        fclose(wf);
        chmod(path, 0755);
        char *text = NULL;
        size_t tl = 0;
        FILE *o = open_memstream(&text, &tl);
        CHECK(gaudit_appimage_verify(path, "/tmp/a.AppImage", "AB CD", o) == 0);
        fclose(o);
        gaudit_ai_verify got;
        CHECK(text != NULL && gaudit_ail_parse_verify(text, &got) == 0 && strcmp(got.status, "no-key") == 0);
        free(text);
    }

    /* The collector, on a home folder made here. */
    if (probe != NULL) {
        char home[512];
        snprintf(home, sizeof home, "%s/home", dir);
        char p[1024];
        mkdir(home, 0755);
        const char *subs[] = { "Applications", "Downloads", ".local", ".local/bin", "Elsewhere" };
        for (size_t i = 0; i < sizeof subs / sizeof subs[0]; i++) {
            snprintf(p, sizeof p, "%s/%s", home, subs[i]);
            mkdir(p, 0755);
        }
        static unsigned char image[16384];
        Spec s = { .comp = 6, .mtime = 1793926047u, .inode_type = 1, .ai_type = 2 };
        s.upd = "gh-releases-zsync|Owner|Repo|latest|Tool-*x86_64.AppImage.zsync";
        size_t n = build(image, sizeof image, &s);
        snprintf(p, sizeof p, "%s/Applications/Tool.AppImage", home);
        put(p, image, n, 0644);
        s.upd = NULL; s.comp = 1; s.mtime = 1723076337u;
        n = build(image, sizeof image, &s);
        snprintf(p, sizeof p, "%s/Downloads/noext", home);              /* run, no suffix */
        put(p, image, n, 0755);
        snprintf(p, sizeof p, "%s/Downloads/plain-image", home);        /* neither: never opened */
        put(p, image, n, 0644);
        snprintf(p, sizeof p, "%s/Elsewhere/Else.AppImage", home);      /* not a known place */
        put(p, image, n, 0755);
        {
            char target[1024];
            snprintf(target, sizeof target, "%s/Applications/Tool.AppImage", home);
            snprintf(p, sizeof p, "%s/Downloads/link.AppImage", home);   /* a link: not followed */
            CHECK(symlink(target, p) == 0);
        }
        char junk[300];
        memset(junk, 'x', sizeof junk);
        snprintf(p, sizeof p, "%s/Applications/not-one.AppImage", home);
        put(p, junk, sizeof junk, 0755);
        snprintf(p, sizeof p, "%s/.local/bin/bad\x01name.AppImage", home);  /* a name that cannot be shown */
        put(p, image, n, 0755);
        unsigned char broken[16384];
        memcpy(broken, image, n);
        put16(broken + 0x3C, 60000);                                    /* the mark, but no structure */
        snprintf(p, sizeof p, "%s/.local/bin/broken.AppImage", home);
        put(p, broken, n, 0755);

        char cmd[2048];
        snprintf(cmd, sizeof cmd, "env -i HOME='%s' '%s' apps", home, probe);
        FILE *pf = popen(cmd, "r");
        CHECK(pf != NULL);
        int seen_tool = 0, seen_noext = 0, others = 0, ended = 0;
        gaudit_ai_end end = { 0 };
        char l[4096];
        while (pf != NULL && fgets(l, sizeof l, pf) != NULL) {
            gaudit_ai_file f;
            if (gaudit_ail_parse_file(l, &f) == 0) {
                if (strncmp(f.where, "~", 1) != 0)
                    continue;           /* /opt is the machine's own */
                if (strcmp(f.where, "~/Applications") == 0 && strcmp(f.name, "Tool.AppImage") == 0) {
                    seen_tool++;
                    CHECK(f.built == 1793926047LL && f.compression == 6 && f.update_state == 1);
                    CHECK(strcmp(f.stem, "tool") == 0 && strcmp(f.update_kind, "gh-releases-zsync") == 0);
                    CHECK(strcmp(f.update, "gh-releases-zsync|Owner|Repo|latest|Tool-*x86_64.AppImage.zsync") == 0);
                } else if (strcmp(f.where, "~/Downloads") == 0 && strcmp(f.name, "noext") == 0) {
                    seen_noext++;
                    CHECK(f.built == 1723076337LL && f.compression == 1 && f.update_state == 0);
                } else {
                    others++;
                }
            } else if (gaudit_ail_parse_end(l, &end) == 0) {
                ended = 1;
            } else {
                others++;
            }
        }
        if (pf != NULL)
            CHECK(pclose(pf) == 0);
        CHECK(seen_tool == 1 && seen_noext == 1 && others == 0 && ended);
        CHECK(end.skipped >= 2);        /* the name that cannot be shown, and the broken one */
        CHECK(end.files >= 2);
    }

    nftw(dir, rm_one, 16, FTW_DEPTH | FTW_PHYS);
    if (failures == 0)
        printf("appimage plugin: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
