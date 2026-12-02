/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared Folders: its line format round-trips and refuses what it should,
 * and the collection, on a home folder the test builds (never the real
 * one), gives lines the GUI accepts: the folder in use, a duplicate, and
 * the services from a smb.conf and usershares of the test's own. */
#define _GNU_SOURCE
#include "shared-folder.h"
#include "shared-mode.h"
#include "user-lock.h"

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

static void put(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

int main(void)
{
    /* A web server's line round-trips; the program's name stays plain. */
    {
        gaudit_shared_web w = { .program = "Vite", .port = 5173 }, w2;
        char wb[256];
        CHECK(gaudit_shared_format_web(&w, wb, sizeof wb) == 0 && gaudit_shared_parse_web(wb, &w2) == 0
              && strcmp(w2.program, "Vite") == 0 && w2.port == 5173);
        snprintf(w.program, sizeof w.program, "evil\"x");
        CHECK(gaudit_shared_format_web(&w, wb, sizeof wb) == -1);
        CHECK(gaudit_shared_parse_web("(shared-web (program \"Vite\") (port 0))", NULL) == -1);
    }

    /* Round trips, with a name in UTF-8 and a quote. */
    char buf[2048];
    gaudit_shared_folder f = { .lang = "de", .current = 1, .entries = 12 }, f2;
    snprintf(f.name, sizeof f.name, "Öffentlich \"x\"");
    CHECK(gaudit_shared_format_folder(&f, buf, sizeof buf) == 0);
    CHECK(gaudit_shared_parse_line(buf, NULL, &f2, NULL, NULL) == GAUDIT_SHARED_LINE_FOLDER
          && strcmp(f2.name, f.name) == 0 && f2.entries == 12 && f2.current == 1);
    gaudit_shared_config c = { .state = 1, .standard = "~/Offentlig", .exists = 1, .locale = "nb_NO" }, c2;
    CHECK(gaudit_shared_format_config(&c, buf, sizeof buf) == 0
          && gaudit_shared_parse_line(buf, &c2, NULL, NULL, NULL) == GAUDIT_SHARED_LINE_CONFIG
          && strcmp(c2.standard, "~/Offentlig") == 0);
    gaudit_shared_service s = { .kind = "samba-user", .name = "Bilder", .path = "/home/u/Bilder",
                                .guest = 1, .write = 2, .outside = 1 }, s2;
    CHECK(gaudit_shared_format_service(&s, buf, sizeof buf) == 0
          && gaudit_shared_parse_line(buf, NULL, NULL, &s2, NULL) == GAUDIT_SHARED_LINE_SERVICE
          && strcmp(s2.path, s.path) == 0 && s2.guest == 1 && s2.write == 2 && s2.outside == 1);
    CHECK(gaudit_shared_parse_line("(shared-service (kind \"samba\") (name \"x\") (path \"/x\") (guest 3) (write 0) (outside 1))",
                                   NULL, NULL, NULL, NULL) == -1);
    gaudit_shared_gnome gn = { .password = "on_write", .networks = 2, .read = 1 }, gn2;
    CHECK(gaudit_shared_format_gnome(&gn, buf, sizeof buf) == 0 && gaudit_shared_parse_gnome(buf, &gn2) == 0
          && strcmp(gn2.password, "on_write") == 0 && gn2.networks == 2 && gn2.read == 1);
    CHECK(gaudit_shared_parse_gnome("(shared-gnome (password \"sometimes\") (networks 1) (read 1))", &gn2) == -1);
    gaudit_shared_media md = { .rygel = 1, .rygel_networks = 3, .rygel_read = 1, .minidlna = 1 }, md2;
    CHECK(gaudit_shared_format_media(&md, buf, sizeof buf) == 0 && gaudit_shared_parse_media(buf, &md2) == 0
          && md2.rygel == 1 && md2.rygel_networks == 3 && md2.minidlna == 1 && md2.minidlna_on == 0);
    gaudit_shared_lock lk = { .id = "webdav", .locked = 2 }, lk2;
    CHECK(gaudit_shared_format_lock(&lk, buf, sizeof buf) == 0 && gaudit_shared_parse_lock(buf, &lk2) == 0
          && strcmp(lk2.id, "webdav") == 0 && lk2.locked == 2);
    CHECK(gaudit_shared_parse_lock("(shared-lock (id \"sshd\") (locked 1))", &lk2) == -1);
    /* Remote Desktop's lock is Remote Access' now. */
    CHECK(gaudit_shared_parse_lock("(shared-lock (id \"remote-desktop\") (locked 0))", &lk2) == -1);
    gaudit_shared_samba sb = { .smb1 = 1 }, sb2;
    CHECK(gaudit_shared_format_samba(&sb, buf, sizeof buf) == 0 && gaudit_shared_parse_samba(buf, &sb2) == 0
          && sb2.smb1 == 1 && sb2.includes == 0);
    /* Refused: a name with a folder in it, an unknown kind, a relative
     * share, a standard that is neither ~/ nor absolute. */
    CHECK(gaudit_shared_parse_line("(shared-folder (name \"a/b\") (lang \"\") (machine 0) (current 0)"
                                   " (standard 0) (link 0) (target \"\") (case 0) (entries 0))",
                                   NULL, NULL, NULL, NULL) == -1);
    CHECK(gaudit_shared_parse_line("(shared-folder (name \"..\") (lang \"\") (machine 0) (current 0)"
                                   " (standard 0) (link 0) (target \"\") (case 0) (entries 0))",
                                   NULL, NULL, NULL, NULL) == -1);
    CHECK(gaudit_shared_parse_line("(shared-service (kind \"ftp\") (name \"x\") (path \"/x\"))",
                                   NULL, NULL, NULL, NULL) == -1);
    CHECK(gaudit_shared_parse_line("(shared-service (kind \"samba\") (name \"x\") (path \"x\"))",
                                   NULL, NULL, NULL, NULL) == -1);
    CHECK(gaudit_shared_parse_line("(shared-config (state 1) (standard \"Public\") (exists 1) (locale \"\")"
                                   " (default \"\") (names 1))", NULL, NULL, NULL, NULL) == -1);
    /* A mount is marked, not counted: -2 is taken, nothing lower. */
    CHECK(gaudit_shared_parse_line("(shared-folder (name \"Public\") (lang \"\") (machine 0) (current 1)"
                                   " (standard 0) (link 0) (target \"\") (case 0) (entries -2))",
                                   NULL, NULL, NULL, NULL) == GAUDIT_SHARED_LINE_FOLDER);
    CHECK(gaudit_shared_parse_line("(shared-folder (name \"Public\") (lang \"\") (machine 0) (current 1)"
                                   " (standard 0) (link 0) (target \"\") (case 0) (entries -3))",
                                   NULL, NULL, NULL, NULL) == -1);
    char clash[256];
    gaudit_shared_moves m;
    CHECK(gaudit_shared_parse_tidy("(shared-clash (name \"a.txt\"))", clash, sizeof clash, &m) == 1
          && strcmp(clash, "a.txt") == 0);
    CHECK(gaudit_shared_parse_tidy("(shared-moves (result 1) (moved 2) (clashes 1) (other-disk 0) (failed 0))",
                                   clash, sizeof clash, &m) == 2 && m.result == 1 && m.moved == 2);
    CHECK(gaudit_shared_parse_tidy("(shared-removed (result 3))", clash, sizeof clash, &m) == -1);

    /* The collection on a home folder of the test's own. */
    char dir[] = "/tmp/gaudit-shared-XXXXXX";
    if (mkdtemp(dir) == NULL)
        return 1;
    char p[2600], conf[1200], us[1200], proc[1200], locales[1200];
    const char *mk[] = { "Offentlig", "Public", ".config", "usershares", "proc", "locale" };
    for (size_t i = 0; i < sizeof mk / sizeof mk[0]; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, mk[i]);
        mkdir(p, 0755);
    }
    snprintf(p, sizeof p, "%s/Public/note.txt", dir);
    put(p, "x");
    /* Secrets: one where Samba shares it, one in the folder for sharing
     * that nothing shares; a note is no secret. */
    snprintf(p, sizeof p, "%s/Public/.netrc", dir);
    put(p, "machine example.com login a password b\n");
    snprintf(p, sizeof p, "%s/Offentlig/vault.kdbx", dir);
    put(p, "x");
    snprintf(p, sizeof p, "%s/.config/user-dirs.dirs", dir);
    put(p, "XDG_PUBLICSHARE_DIR=\"$HOME/Offentlig\"\n");
    snprintf(us, sizeof us, "%s/usershares", dir);
    snprintf(conf, sizeof conf, "%s/smb.conf", dir);
    char text[1600];
    /* Samba's [global] sets defaults for every share; [media] is open to
     * guests and writable by its own settings, the usershare by its own
     * guest_ok (allowed here) and its ACL for everyone. */
    snprintf(text, sizeof text, "[global]\n  usershare path = %s\n  usershare allow guests = yes\n"
                                "  server min protocol = NT1\n  read only = no\n[printers]\n path = /var/spool\n"
                                "[media]\n Path = /srv/media\n  public = yes\n"
                                "[docs]\n path = /srv/docs\n writable = no\n", us);
    put(conf, text);
    snprintf(p, sizeof p, "%s/bilder", us);
    snprintf(text, sizeof text, "#VERSION 2\npath=%s/Public\ncomment=\nusershare_acl=S-1-1-0:F,\n"
                                "guest_ok=y\nsharename=Bilder\n", dir);
    put(p, text);
    snprintf(proc, sizeof proc, "%s/proc", dir);
    snprintf(locales, sizeof locales, "%s/locale", dir);
    const char *ld[] = { locales, NULL };

    char *out = NULL;
    size_t len = 0;
    FILE *mem = open_memstream(&out, &len);
    CHECK(gaudit_shared_collect(dir, (unsigned)getuid(), ld, conf, proc, 0, mem) == 0);
    fclose(mem);
    int config = 0, folders = 0, standard = 0, services = 0, end = 0, bad = 0;
    int netrc = 0, kdbx = 0, scans = 0, samba = 0, media = 0, docs = 0, bilder = 0;
    for (char *line = strtok(out, "\n"); line != NULL; line = strtok(NULL, "\n")) {
        gaudit_shared_folder ff;
        gaudit_shared_service ss;
        gaudit_shared_end ee;
        gaudit_shared_config cc;
        gaudit_shared_secret sec;
        gaudit_shared_secret_scan scan;
        if (gaudit_shared_parse_secret(line, &sec) == 0) {
            netrc += strcmp(sec.path, "~/Public/.netrc") == 0 && strcmp(sec.by, "samba-user") == 0
                     && strcmp(sec.reason, "netrc") == 0;
            kdbx += strcmp(sec.path, "~/Offentlig/vault.kdbx") == 0 && sec.by[0] == '\0';
            bad += strstr(line, "password b") != NULL;  /* never content */
            continue;
        }
        /* Which sharing servers are installed is the host's own. */
        if (gaudit_shared_parse_media(line, NULL) == 0 || gaudit_shared_parse_lock(line, NULL) == 0
            || gaudit_shared_parse_server(line, NULL) == 0 || gaudit_shared_parse_ftp(line, NULL) == 0
            || gaudit_shared_parse_nfs_server(line, NULL, NULL) == 0 || gaudit_shared_parse_nfs(line, NULL) == 0
            || gaudit_shared_parse_bluetooth(line, NULL) == 0
            || gaudit_shared_parse_web(line, NULL) == 0)
            continue;
        gaudit_shared_samba sm;
        if (gaudit_shared_parse_samba(line, &sm) == 0) {
            samba += sm.smb1 == 1 && sm.includes == 0;
            continue;
        }
        if (gaudit_shared_parse_secret_scan(line, &scan) == 0) {
            scans += scan.folders == 2 && scan.found == 2 && !scan.more;
            continue;
        }
        switch (gaudit_shared_parse_line(line, &cc, &ff, &ss, &ee)) {
        case GAUDIT_SHARED_LINE_CONFIG: config += cc.state == 1 && strcmp(cc.standard, "~/Offentlig") == 0; break;
        case GAUDIT_SHARED_LINE_FOLDER: folders++; standard += ff.standard; break;
        case GAUDIT_SHARED_LINE_SERVICE:
            services++;
            media += strcmp(ss.name, "media") == 0 && ss.guest == 1 && ss.write == 1;
            docs += strcmp(ss.name, "docs") == 0 && ss.guest == 0 && ss.write == 0;
            bilder += strcmp(ss.name, "Bilder") == 0 && ss.guest == 1 && ss.write == 1
                      && ss.outside == 1;  /* ~/Public, while ~/Offentlig is the one in use */
            break;
        case GAUDIT_SHARED_LINE_END: end += ee.folders == 2 && ee.services == 3; break;
        default: fprintf(stderr, "refused: %s\n", line); bad++;
        }
    }
    free(out);
    /* Offentlig and Public; the usershare, [media] and [docs] (not [printers]). */
    CHECK(config == 1 && folders == 2 && standard == 1 && services == 3 && end == 1 && bad == 0);
    CHECK(samba == 1 && media == 1 && docs == 1 && bilder == 1);
    CHECK(netrc == 1 && kdbx == 1 && scans == 1);

    /* Locking a sharing service: a systemctl of the test's own writes down
     * what it was asked and masks as systemctl does; nothing in this /proc
     * runs Rygel, so nothing is signalled. */
    {
        char etc[1200], home[1200], fproc[1200], sctl[1200], log[1200];
        snprintf(etc, sizeof etc, "%s/lk", dir);
        snprintf(home, sizeof home, "%s/lkhome", dir);
        snprintf(fproc, sizeof fproc, "%s/lkproc", dir);
        const char *lkmk[] = { "/lk", "/lk/usr", "/lk/usr/bin", "/lkhome", "/lkhome/.config",
                             "/lkhome/.config/systemd", "/lkhome/.config/systemd/user", "/lkproc" };
        for (size_t i = 0; i < sizeof lkmk / sizeof lkmk[0]; i++) {
            snprintf(p, sizeof p, "%s%s", dir, lkmk[i]);
            mkdir(p, 0755);
        }
        snprintf(p, sizeof p, "%s/usr/bin/rygel", etc);
        put(p, "x");
        snprintf(log, sizeof log, "%s/lk/calls", dir);
        snprintf(sctl, sizeof sctl, "%s/lk/systemctl", dir);
        char script[3000];
        snprintf(script, sizeof script,
                 "#!/bin/sh\necho \"$* $XDG_RUNTIME_DIR\" >> '%s'\n"
                 "u=\"$HOME/.config/systemd/user/rygel.service\"\n"
                 "case \"$2\" in mask) ln -s /dev/null \"$u\";; unmask) rm -f \"$u\";; esac\n", log);
        put(sctl, script);
        chmod(sctl, 0755);
        unsigned uid = (unsigned)getuid();
        CHECK(gaudit_user_lock_service(home, uid, "lock", "rygel", sctl, fproc, etc) == 0);
        CHECK(gaudit_user_lock_service(home, uid, "lock", "rygel", sctl, fproc, etc) == 2);  /* locked */
        CHECK(gaudit_user_lock_service(home, uid, "unlock", "rygel", sctl, fproc, etc) == 0);
        CHECK(gaudit_user_lock_service(home, uid, "unlock", "rygel", sctl, fproc, etc) == 2); /* not locked */
        CHECK(gaudit_user_lock_service(home, uid, "lock", "minidlna", sctl, fproc, etc) == 2); /* the system's */
        CHECK(gaudit_user_lock_service(home, uid, "lock", "sshd", sctl, fproc, etc) == 2);
        CHECK(gaudit_user_lock_service(home, uid, "lock", "webdav", sctl, fproc, etc) == 2);   /* not installed */
        CHECK(gaudit_user_lock_service(home, uid, "stop", "rygel", sctl, fproc, etc) == 2);
        char want[256], got[2048] = "";
        FILE *lf = fopen(log, "r");
        if (lf != NULL) {
            size_t n = fread(got, 1, sizeof got - 1, lf);
            got[n] = '\0';
            fclose(lf);
        }
        snprintf(want, sizeof want, "--user mask --now rygel.service /run/user/%u\n"
                                    "--user unmask rygel.service /run/user/%u\n", uid, uid);
        CHECK(strcmp(got, want) == 0);
    }

    snprintf(p, sizeof p, "rm -rf -- '%s'", dir);
    if (system(p) != 0)
        failures++;
    if (failures == 0)
        puts("shared-folder: all checks passed");
    return failures == 0 ? 0 : 1;
}
