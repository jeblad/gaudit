/* SPDX-License-Identifier: GPL-3.0-only */
/* The public share folder: user-dirs.dirs read strictly, a .mo catalog
 * read strictly, and on a home folder the test builds (never the real
 * one) the standard folder and every other folder with a name it could
 * have had: from the project's table, from a catalog on the machine, the
 * system's default, a link, a name in another case. */
#define _GNU_SOURCE
#include "public-share.h"

#include <stdint.h>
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

static void put(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f != NULL) {
        fwrite(data, 1, len, f);
        fclose(f);
    }
}

static void le32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

/* A little-endian .mo with the given pairs, sorted as given. */
static size_t make_mo(unsigned char *buf, const char *const *pairs, uint32_t n)
{
    uint32_t orig = 28, trans = orig + 8 * n, strings = trans + 8 * n;
    memset(buf, 0, strings);
    le32(buf, 0x950412de);
    le32(buf + 8, n);
    le32(buf + 12, orig);
    le32(buf + 16, trans);
    uint32_t at = strings;
    for (uint32_t t = 0; t < 2; t++)
        for (uint32_t i = 0; i < n; i++) {
            const char *s = pairs[2 * i + t];
            uint32_t l = (uint32_t)strlen(s);
            le32(buf + (t ? trans : orig) + 8 * i, l);
            le32(buf + (t ? trans : orig) + 8 * i + 4, at);
            memcpy(buf + at, s, l + 1);
            at += l + 1;
        }
    return at;
}

static const gaudit_public_folder *found(const gaudit_public_share *s, const char *name)
{
    for (unsigned i = 0; i < s->n_found; i++)
        if (strcmp(s->found[i].name, name) == 0)
            return &s->found[i];
    return NULL;
}

int main(void)
{
    /* user-dirs.dirs as xdg-user-dirs writes it, and nothing else. */
    char out[512];
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$HOME/Offentlig\"\n", "/home/u", out,
                                        sizeof out) == GAUDIT_PUBLIC_CONFIG_SET
          && strcmp(out, "/home/u/Offentlig") == 0);
    CHECK(gaudit_public_parse_user_dirs("# c\nXDG_PUBLICSHARE_DIR=\"/srv/share/\"\n", "/home/u", out,
                                        sizeof out) == GAUDIT_PUBLIC_CONFIG_SET
          && strcmp(out, "/srv/share") == 0);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$HOME/My \\\"Share\\\"\"\n", "/home/u",
                                        out, sizeof out) == GAUDIT_PUBLIC_CONFIG_SET
          && strcmp(out, "/home/u/My \"Share\"") == 0);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$HOME/\"\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_DISABLED);
    CHECK(gaudit_public_parse_user_dirs("XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_NONE);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$XDG_X/a\"\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_UNKNOWN);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$(id)\"\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_UNKNOWN);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"relative\"\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_UNKNOWN);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$HOME/a\" ; rm\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_UNKNOWN);
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$HOME/../x\"\n", "/home/u", out, sizeof out)
          == GAUDIT_PUBLIC_CONFIG_UNKNOWN);
    /* The last definition counts. */
    CHECK(gaudit_public_parse_user_dirs("XDG_PUBLICSHARE_DIR=\"$HOME/A\"\nXDG_PUBLICSHARE_DIR=\"$HOME/B\"\n",
                                        "/home/u", out, sizeof out) == GAUDIT_PUBLIC_CONFIG_SET
          && strcmp(out, "/home/u/B") == 0);

    /* A catalog: found, absent, damaged. */
    unsigned char mo[1024];
    const char *pairs[] = { "", "Content-Type: text/plain; charset=UTF-8\n", "Desktop", "Skrivebord",
                            "Public", "Allmenn" };
    size_t mlen = make_mo(mo, pairs, 3);
    char name[256];
    CHECK(gaudit_mo_lookup(mo, mlen, "Public", name, sizeof name) == 0 && strcmp(name, "Allmenn") == 0);
    CHECK(gaudit_mo_lookup(mo, mlen, "Music", name, sizeof name) == -1);
    CHECK(gaudit_mo_lookup(mo, 20, "Public", name, sizeof name) == -1);
    unsigned char bad[1024];
    memcpy(bad, mo, mlen);
    le32(bad + 28 + 8 * 2 + 4, 100000);  /* "Public" pointing outside the file */
    CHECK(gaudit_mo_lookup(bad, mlen, "Public", name, sizeof name) == -1);

    /* A home folder of the test's own. */
    char dir[] = "/tmp/gaudit-public-XXXXXX";
    if (mkdtemp(dir) == NULL)
        return 1;
    char p[2200];
    const char *folders[] = { "Offentlig", "Public", "Delat", "PUBLIKT", "Allmenn", "Documents", "Standard" };
    for (size_t i = 0; i < sizeof folders / sizeof folders[0]; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, folders[i]);
        mkdir(p, 0755);
    }
    snprintf(p, sizeof p, "%s/Offentleg", dir);
    CHECK(symlink("Offentlig", p) == 0);
    snprintf(p, sizeof p, "%s/.config", dir);
    mkdir(p, 0700);
    char dirs_file[1024], locale_file[1024], defaults[1024], locales[1024];
    snprintf(dirs_file, sizeof dirs_file, "%s/.config/user-dirs.dirs", dir);
    snprintf(locale_file, sizeof locale_file, "%s/.config/user-dirs.locale", dir);
    snprintf(defaults, sizeof defaults, "%s/user-dirs.defaults", dir);
    const char *d1 = "XDG_DESKTOP_DIR=\"$HOME/Skrivebord\"\nXDG_PUBLICSHARE_DIR=\"$HOME/Offentlig\"\n";
    put(dirs_file, d1, strlen(d1));
    put(locale_file, "nb_NO\n", 6);
    const char *d2 = "DESKTOP=Desktop\nPUBLICSHARE=Standard\n";
    put(defaults, d2, strlen(d2));
    snprintf(locales, sizeof locales, "%s/locale", dir);
    mkdir(locales, 0755);
    snprintf(p, sizeof p, "%s/xx", locales);
    mkdir(p, 0755);
    snprintf(p, sizeof p, "%s/xx/LC_MESSAGES", locales);
    mkdir(p, 0755);
    snprintf(p, sizeof p, "%s/xx/LC_MESSAGES/xdg-user-dirs.mo", locales);
    put(p, mo, mlen);

    const char *ld[] = { locales, NULL };
    gaudit_public_where w = { .home = dir, .user_dirs = dirs_file, .user_locale = locale_file,
                              .system_defaults = defaults, .locale_dirs = ld };
    gaudit_public_share s;
    CHECK(gaudit_public_share_find(&w, &s) == 0);
    CHECK(s.config == GAUDIT_PUBLIC_CONFIG_SET && s.standard_exists);
    CHECK(strcmp(s.locale, "nb_NO") == 0 && strcmp(s.system_default, "Standard") == 0);
    const gaudit_public_folder *f;
    CHECK((f = found(&s, "Offentlig")) != NULL && f->is_standard && strcmp(f->lang, "nb") == 0);
    CHECK((f = found(&s, "Public")) != NULL && !f->is_standard);
    CHECK((f = found(&s, "Delat")) != NULL && !f->current_name && strcmp(f->lang, "sv") == 0);
    CHECK((f = found(&s, "PUBLIKT")) != NULL && f->case_differs);
    CHECK((f = found(&s, "Allmenn")) != NULL && f->from_machine && strcmp(f->lang, "xx") == 0);
    CHECK((f = found(&s, "Standard")) != NULL);          /* the system's own default */
    CHECK((f = found(&s, "Offentleg")) != NULL && f->symlink && strcmp(f->link_target, "Offentlig") == 0);
    CHECK(found(&s, "Documents") == NULL);
    CHECK(s.n_found == 7 && !s.more);

    /* Switched off, and no settings at all. */
    const char *d3 = "XDG_PUBLICSHARE_DIR=\"$HOME/\"\n";
    put(dirs_file, d3, strlen(d3));
    CHECK(gaudit_public_share_find(&w, &s) == 0 && s.config == GAUDIT_PUBLIC_CONFIG_DISABLED
          && found(&s, "Offentlig") != NULL && !found(&s, "Offentlig")->is_standard);
    unlink(dirs_file);
    CHECK(gaudit_public_share_find(&w, &s) == 0 && s.config == GAUDIT_PUBLIC_CONFIG_NONE);

    /* Tidying up: Public into Offentlig, never overwriting; a folder only
     * removed when empty; never through a link. */
    char q[2200];
    snprintf(q, sizeof q, "%s/Offentlig/a.txt", dir);
    put(q, "in use", 6);
    snprintf(q, sizeof q, "%s/Public/a.txt", dir);
    put(q, "other", 5);
    snprintf(q, sizeof q, "%s/Public/b.txt", dir);
    put(q, "b", 1);
    snprintf(q, sizeof q, "%s/Public/sub", dir);
    mkdir(q, 0755);
    gaudit_public_merge_result r;
    /* Checked first: a.txt is in both, b.txt and sub could go. */
    CHECK(gaudit_public_merge_check(dir, "Public", "Offentlig", &r) == 1 && r.moved == 2
          && r.clashes == 1 && strcmp(r.clash[0], "a.txt") == 0);
    /* With a clash, nothing moves at all: never half a merge. */
    CHECK(gaudit_public_merge(dir, "Public", "Offentlig", &r) == 1 && r.moved == 0 && r.clashes == 1);
    snprintf(q, sizeof q, "%s/Public/b.txt", dir);
    struct stat sb;
    CHECK(stat(q, &sb) == 0);  /* still where it was */
    /* The user renames the clash themselves; then everything goes. */
    char renamed[2200];
    snprintf(q, sizeof q, "%s/Public/a.txt", dir);
    snprintf(renamed, sizeof renamed, "%s/Public/a (from Public).txt", dir);
    CHECK(rename(q, renamed) == 0);
    CHECK(gaudit_public_merge_check(dir, "Public", "Offentlig", &r) == 0 && r.moved == 3);
    CHECK(gaudit_public_merge(dir, "Public", "Offentlig", &r) == 0 && r.moved == 3);
    snprintf(q, sizeof q, "%s/Offentlig/a.txt", dir);
    FILE *kept = fopen(q, "r");
    char what[16] = "";
    if (kept != NULL) {
        if (fgets(what, sizeof what, kept) == NULL)
            what[0] = '\0';
        fclose(kept);
    }
    CHECK(strcmp(what, "in use") == 0);  /* not replaced */
    snprintf(q, sizeof q, "%s/Offentlig/sub", dir);
    CHECK(stat(q, &sb) == 0 && S_ISDIR(sb.st_mode));
    snprintf(q, sizeof q, "%s/Public/keep", dir);
    put(q, "k", 1);
    CHECK(gaudit_public_remove_empty(dir, "Public") == 1);  /* not empty: left as it is */
    unlink(q);  /* the user's own choice, never the program's */
    CHECK(gaudit_public_remove_empty(dir, "Public") == 0);
    snprintf(q, sizeof q, "%s/Public", dir);
    CHECK(stat(q, &sb) != 0);
    /* Refused: a link, the same folder, a path, a folder that is not there. */
    CHECK(gaudit_public_merge(dir, "Offentleg", "Offentlig", &r) == -1);
    CHECK(gaudit_public_remove_empty(dir, "Offentleg") == -1);
    CHECK(gaudit_public_merge(dir, "Offentlig", "Offentlig", &r) == -1);
    CHECK(gaudit_public_merge(dir, "../x", "Offentlig", &r) == -1);
    CHECK(gaudit_public_remove_empty(dir, "Delat/..") == -1);
    CHECK(gaudit_public_remove_empty(dir, "Nowhere") == -1);
    CHECK(gaudit_public_remove_empty(dir, "Delat") == 0);  /* empty: removed */

    /* The language the folders are named in, from their names: all three
     * agreeing, whatever user-dirs.locale says; mixed says nothing; a name
     * of the user's own is left out. */
    {
        unsigned char nbmo[1024];
        const char *nbp[] = { "", "Content-Type: text/plain; charset=UTF-8\n",
                              "Documents", "Dokumenter", "Downloads", "Nedlastinger",
                              "Public", "Offentlig" };
        size_t nblen = make_mo(nbmo, nbp, 4);
        char nbdir[1100];
        snprintf(nbdir, sizeof nbdir, "%s/loc2", dir);
        mkdir(nbdir, 0755);
        snprintf(p, sizeof p, "%s/nb", nbdir);
        mkdir(p, 0755);
        snprintf(p, sizeof p, "%s/nb/LC_MESSAGES", nbdir);
        mkdir(p, 0755);
        snprintf(p, sizeof p, "%s/nb/LC_MESSAGES/xdg-user-dirs.mo", nbdir);
        put(p, nbmo, nblen);
        const char *ld2[] = { nbdir, NULL };
        gaudit_public_where lw = { .home = dir, .user_dirs = dirs_file, .user_locale = locale_file,
                                   .locale_dirs = ld2 };
        char lang[32];
        const char *en = "XDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\nXDG_DOCUMENTS_DIR=\"$HOME/Documents\"\n"
                         "XDG_PUBLICSHARE_DIR=\"$HOME/Public\"\n";
        put(dirs_file, en, strlen(en));   /* user-dirs.locale says nb_NO */
        CHECK(gaudit_user_dirs_language(&lw, lang, sizeof lang) == 3 && strcmp(lang, "en") == 0);
        const char *nb = "XDG_DOWNLOAD_DIR=\"$HOME/Nedlastinger\"\nXDG_DOCUMENTS_DIR=\"$HOME/Dokumenter\"\n"
                         "XDG_PUBLICSHARE_DIR=\"$HOME/Offentlig\"\n";
        put(dirs_file, nb, strlen(nb));
        CHECK(gaudit_user_dirs_language(&lw, lang, sizeof lang) == 3 && strcmp(lang, "nb") == 0);
        const char *mixed = "XDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\nXDG_PUBLICSHARE_DIR=\"$HOME/Offentlig\"\n";
        put(dirs_file, mixed, strlen(mixed));
        CHECK(gaudit_user_dirs_language(&lw, lang, sizeof lang) == 2 && lang[0] == '\0');
        const char *own = "XDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\nXDG_PUBLICSHARE_DIR=\"$HOME/Delt\"\n"
                          "XDG_DOCUMENTS_DIR=\"/srv/docs\"\n";
        put(dirs_file, own, strlen(own));
        CHECK(gaudit_user_dirs_language(&lw, lang, sizeof lang) == 1 && strcmp(lang, "en") == 0);
    }

    /* GNOME Sharing's settings, from a dconf database dconf itself
     * compiled: a password only for changes, switched on for two networks.
     * Not installed, nothing is read; installed with no settings file, the
     * defaults (no password, no network). */
    {
        char program[1200];
        snprintf(program, sizeof program, "%s/gnome-user-share-webdav", dir);
        gaudit_share_where gw = { .home = dir, .smb_conf = "/nonexistent", .proc = "/nonexistent",
                                  .dconf_user = DCONF_USER_1, .gnome_share = program };
        gaudit_share_services sv;
        gaudit_share_services_find(&gw, &sv);
        CHECK(!sv.gnome_installed);
        put(program, "#!/bin/sh\n", 10);
        gaudit_share_services_find(&gw, &sv);
        CHECK(sv.gnome_installed && sv.gnome_read && strcmp(sv.gnome_password, "on_write") == 0
              && sv.gnome_networks == 2);
        gw.dconf_user = "/nonexistent/user";
        gaudit_share_services_find(&gw, &sv);
        CHECK(sv.gnome_installed && sv.gnome_read && strcmp(sv.gnome_password, "never") == 0
              && sv.gnome_networks == 0);
    }

    /* Media sharing: Rygel running, its folders from the user's rygel.conf
     * (@MUSIC@ through user-dirs.dirs, a file:// URI, and one that is not
     * a folder), switched on for one network; MiniDLNA on at start-up with
     * a typed media_dir. */
    {
        char mp[1400];
        const char *mk[] = { "/m", "/m/usr", "/m/usr/bin", "/m/usr/sbin", "/m/etc", "/m/etc/systemd",
                             "/m/etc/systemd/system", "/m/etc/systemd/system/multi-user.target.wants",
                             "/m/proc", "/m/proc/42", "/mh", "/mh/.config" };
        for (size_t i = 0; i < sizeof mk / sizeof mk[0]; i++) {
            snprintf(mp, sizeof mp, "%s%s", dir, mk[i]);
            mkdir(mp, 0755);
        }
        char etc[1200], home[1200], proc[1200];
        snprintf(etc, sizeof etc, "%s/m", dir);
        snprintf(home, sizeof home, "%s/mh", dir);
        snprintf(proc, sizeof proc, "%s/m/proc", dir);
        snprintf(mp, sizeof mp, "%s/usr/bin/rygel", etc);
        put(mp, "x", 1);
        snprintf(mp, sizeof mp, "%s/usr/sbin/minidlnad", etc);
        put(mp, "x", 1);
        snprintf(mp, sizeof mp, "%s/etc/systemd/system/multi-user.target.wants/minidlna.service", etc);
        put(mp, "", 0);
        const char *mconf = "#media_dir=/old\nmedia_dir=V,/srv/video\nport=8200\n";
        snprintf(mp, sizeof mp, "%s/etc/minidlna.conf", etc);
        put(mp, mconf, strlen(mconf));
        const char *sysconf = "[MediaExport]\nenabled=true\nuris=@PICTURES@\n";
        snprintf(mp, sizeof mp, "%s/etc/rygel.conf", etc);
        put(mp, sysconf, strlen(sysconf));
        const char *userconf = "[general]\nport=0\n[MediaExport]\nuris=@MUSIC@;file:///srv/media;smb://x/y\n";
        snprintf(mp, sizeof mp, "%s/.config/rygel.conf", home);
        put(mp, userconf, strlen(userconf));
        const char *udirs = "XDG_MUSIC_DIR=\"$HOME/Musikk\"\n";
        snprintf(mp, sizeof mp, "%s/.config/user-dirs.dirs", home);
        put(mp, udirs, strlen(udirs));
        char status[64];
        snprintf(status, sizeof status, "Name:\trygel\nUid:\t%u\t%u\t%u\t%u\n", 1000u, 1000u, 1000u, 1000u);
        snprintf(mp, sizeof mp, "%s/42/status", proc);
        put(mp, status, strlen(status));
        snprintf(mp, sizeof mp, "%s/42/exe", proc);
        if (symlink("/usr/bin/rygel", mp) != 0)
            failures++;
        gaudit_share_where mw = { .home = home, .smb_conf = "/nonexistent", .proc = proc, .uid = 1000,
                                  .dconf_user = DCONF_USER_1, .gnome_share = "/nonexistent", .etc = etc };
        gaudit_share_services sv;
        gaudit_share_services_find(&mw, &sv);
        CHECK(sv.rygel_installed && sv.rygel_running && sv.rygel_read && sv.rygel_networks == 0);
        CHECK(sv.minidlna_installed && sv.minidlna_on);
        int music = 0, media = 0, video = 0, other = 0;
        char want[1300];
        snprintf(want, sizeof want, "%s/Musikk", home);
        for (unsigned i = 0; i < sv.n; i++) {
            const gaudit_share_service *x = &sv.s[i];
            CHECK(x->guest == 1 && x->writable == 0);
            if (x->kind == GAUDIT_SHARE_RYGEL && strcmp(x->path, want) == 0) music++;
            else if (x->kind == GAUDIT_SHARE_RYGEL && strcmp(x->path, "/srv/media") == 0) media++;
            else if (x->kind == GAUDIT_SHARE_MINIDLNA && strcmp(x->path, "/srv/video") == 0) video++;
            else other++;
        }
        CHECK(music == 1 && media == 1 && video == 1 && other == 0);
        CHECK(sv.locked[GAUDIT_LOCK_RYGEL] == 0 && sv.locked[GAUDIT_LOCK_MINIDLNA] == 0);
        /* Locked: Rygel by the user, MiniDLNA in /etc; masked, MiniDLNA's
         * enabled link starts nothing, and its folders are not shared. */
        snprintf(mp, sizeof mp, "%s/.config/systemd", home);
        mkdir(mp, 0755);
        snprintf(mp, sizeof mp, "%s/.config/systemd/user", home);
        mkdir(mp, 0755);
        snprintf(mp, sizeof mp, "%s/.config/systemd/user/rygel.service", home);
        CHECK(symlink("/dev/null", mp) == 0);
        snprintf(mp, sizeof mp, "%s/etc/systemd/system/minidlna.service", etc);
        CHECK(symlink("/dev/null", mp) == 0);
        gaudit_share_services_find(&mw, &sv);
        CHECK(sv.locked[GAUDIT_LOCK_RYGEL] == 1 && sv.locked[GAUDIT_LOCK_MINIDLNA] == 1 && !sv.minidlna_on);
        for (unsigned i = 0; i < sv.n; i++)
            CHECK(sv.s[i].kind != GAUDIT_SHARE_MINIDLNA);
        /* Masked for every account: the administrator's. */
        snprintf(mp, sizeof mp, "%s/etc/systemd/user", etc);
        mkdir(mp, 0755);
        snprintf(mp, sizeof mp, "%s/etc/systemd/user/rygel.service", etc);
        CHECK(symlink("/dev/null", mp) == 0);
        gaudit_share_services_find(&mw, &sv);
        CHECK(sv.locked[GAUDIT_LOCK_RYGEL] == 2);
    }

    /* NFS: the exports as /etc/exports and exports.d write them. */
    {
        char np[1400], etc[1200];
        snprintf(etc, sizeof etc, "%s/n", dir);
        const char *nmk[] = { "/n", "/n/usr", "/n/usr/sbin", "/n/etc", "/n/etc/exports.d", "/n/etc/systemd",
                              "/n/etc/systemd/system", "/n/etc/systemd/system/multi-user.target.wants" };
        for (size_t i = 0; i < sizeof nmk / sizeof nmk[0]; i++) {
            snprintf(np, sizeof np, "%s%s", dir, nmk[i]);
            mkdir(np, 0755);
        }
        snprintf(np, sizeof np, "%s/usr/sbin/rpc.nfsd", etc);
        put(np, "x", 1);
        const char *ex = "# comment\n/srv/backup  *(rw,no_root_squash)\n"
                         "\"/srv/my files\" 192.168.1.0/24(sec=krb5p) 10.0.0.0/8(sec=krb5)\n"
                         "/srv/old \\\n   host.example(ro,insecure)\n"
                         "/srv/def -rw\n";
        snprintf(np, sizeof np, "%s/etc/exports", etc);
        put(np, ex, strlen(ex));
        const char *ex2 = "/srv/x 0.0.0.0/0(ro)\n";
        snprintf(np, sizeof np, "%s/etc/exports.d/x.exports", etc);
        put(np, ex2, strlen(ex2));
        gaudit_share_where nw = { .home = dir, .smb_conf = "/nonexistent", .proc = "/nonexistent",
                                  .dconf_user = "/nonexistent", .gnome_share = "/nonexistent", .etc = etc };
        gaudit_share_services sv;
        gaudit_share_services_find(&nw, &sv);
        CHECK(sv.nfs_installed && !sv.nfs_on && sv.n_nfs == 5);
        for (unsigned i = 0; i < sv.n; i++)
            CHECK(sv.s[i].kind != GAUDIT_SHARE_NFS);  /* it does not start: nothing shared */
        if (sv.n_nfs == 5) {
            CHECK(strcmp(sv.nfs[0].path, "/srv/backup") == 0 && sv.nfs[0].everyone && sv.nfs[0].rw
                  && sv.nfs[0].root && !sv.nfs[0].krb);
            CHECK(strcmp(sv.nfs[1].path, "/srv/my files") == 0 && !sv.nfs[1].everyone && !sv.nfs[1].rw
                  && sv.nfs[1].krb);
            CHECK(strcmp(sv.nfs[2].path, "/srv/old") == 0 && sv.nfs[2].insecure && !sv.nfs[2].rw
                  && strcmp(sv.nfs[2].clients, "host.example") == 0);
            CHECK(strcmp(sv.nfs[3].path, "/srv/def") == 0 && sv.nfs[3].everyone && sv.nfs[3].rw);
            CHECK(strcmp(sv.nfs[4].path, "/srv/x") == 0 && sv.nfs[4].everyone && !sv.nfs[4].rw);
        }
        snprintf(np, sizeof np, "%s/etc/systemd/system/multi-user.target.wants/nfs-server.service", etc);
        put(np, "", 0);
        gaudit_share_services_find(&nw, &sv);
        unsigned shared = 0, krb = 0;
        for (unsigned i = 0; i < sv.n; i++) {
            shared += sv.s[i].kind == GAUDIT_SHARE_NFS;
            krb += sv.s[i].kind == GAUDIT_SHARE_NFS && sv.s[i].guest == 0;  /* only Kerberos asks who */
        }
        CHECK(sv.nfs_on && shared == 5 && krb == 1);
        snprintf(np, sizeof np, "%s/etc/systemd/system/nfs-server.service", etc);
        CHECK(symlink("/dev/null", np) == 0);
        gaudit_share_services_find(&nw, &sv);
        CHECK(!sv.nfs_on && sv.locked[GAUDIT_LOCK_NFS] == 1);
    }

    /* FTP: vsftpd as Ubuntu ships it (passwords in clear), then with a
     * key missing (its own default: anonymous on), and pure-ftpd's files. */
    {
        char fp[1400], etc[1200];
        snprintf(etc, sizeof etc, "%s/f", dir);
        const char *fmk[] = { "/f", "/f/usr", "/f/usr/sbin", "/f/etc", "/f/etc/pure-ftpd", "/f/etc/pure-ftpd/conf",
                              "/f/etc/systemd", "/f/etc/systemd/system", "/f/etc/systemd/system/multi-user.target.wants" };
        for (size_t i = 0; i < sizeof fmk / sizeof fmk[0]; i++) {
            snprintf(fp, sizeof fp, "%s%s", dir, fmk[i]);
            mkdir(fp, 0755);
        }
        snprintf(fp, sizeof fp, "%s/usr/sbin/vsftpd", etc);
        put(fp, "x", 1);
        snprintf(fp, sizeof fp, "%s/etc/systemd/system/multi-user.target.wants/vsftpd.service", etc);
        put(fp, "", 0);
        const char *conf = "listen=NO\nanonymous_enable=NO\nlocal_enable=YES\nssl_enable=NO\n";
        snprintf(fp, sizeof fp, "%s/etc/vsftpd.conf", etc);
        put(fp, conf, strlen(conf));
        snprintf(fp, sizeof fp, "%s/usr/sbin/pure-ftpd", etc);
        put(fp, "x", 1);
        snprintf(fp, sizeof fp, "%s/etc/pure-ftpd/conf/NoAnonymous", etc);
        put(fp, "yes\n", 4);
        snprintf(fp, sizeof fp, "%s/etc/pure-ftpd/conf/PAMAuthentication", etc);
        put(fp, "yes\n", 4);
        snprintf(fp, sizeof fp, "%s/etc/pure-ftpd/conf/TLS", etc);
        put(fp, "2\n", 2);
        gaudit_share_where fw = { .home = dir, .smb_conf = "/nonexistent", .proc = "/nonexistent",
                                  .dconf_user = "/nonexistent", .gnome_share = "/nonexistent", .etc = etc };
        gaudit_share_services sv;
        gaudit_share_services_find(&fw, &sv);
        CHECK(sv.ftp[0].installed && sv.ftp[0].on && sv.ftp[0].anonymous == 0 && sv.ftp[0].local == 1
              && sv.ftp[0].tls == 0);
        CHECK(!sv.ftp[1].installed);
        CHECK(sv.ftp[2].installed && sv.ftp[2].anonymous == 0 && sv.ftp[2].local == 1 && sv.ftp[2].tls == 1);
        const char *bare = "local_enable=YES\n";
        snprintf(fp, sizeof fp, "%s/etc/vsftpd.conf", etc);
        put(fp, bare, strlen(bare));
        gaudit_share_services_find(&fw, &sv);
        CHECK(sv.ftp[0].anonymous == 1 && sv.ftp[0].anon_write == 0);
        snprintf(fp, sizeof fp, "%s/etc/systemd/system/vsftpd.service", etc);
        CHECK(symlink("/dev/null", fp) == 0);
        gaudit_share_services_find(&fw, &sv);
        CHECK(!sv.ftp[0].on && sv.locked[GAUDIT_LOCK_VSFTPD] == 1);
    }

    /* The other servers: rsync enabled but without its settings file does
     * not start; Apache on with userdir. */
    {
        char op[1400], etc[1200];
        snprintf(etc, sizeof etc, "%s/o", dir);
        const char *omk[] = { "/o", "/o/usr", "/o/usr/lib", "/o/usr/lib/systemd", "/o/usr/lib/systemd/system",
                              "/o/etc", "/o/etc/apache2", "/o/etc/apache2/mods-enabled", "/o/etc/systemd",
                              "/o/etc/systemd/system", "/o/etc/systemd/system/multi-user.target.wants" };
        for (size_t i = 0; i < sizeof omk / sizeof omk[0]; i++) {
            snprintf(op, sizeof op, "%s%s", dir, omk[i]);
            mkdir(op, 0755);
        }
        const char *files[] = { "/usr/lib/systemd/system/rsync.service", "/usr/lib/systemd/system/apache2.service",
                                "/etc/systemd/system/multi-user.target.wants/rsync.service",
                                "/etc/systemd/system/multi-user.target.wants/apache2.service",
                                "/etc/apache2/mods-enabled/userdir.load" };
        for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
            snprintf(op, sizeof op, "%s%s", etc, files[i]);
            put(op, "", 0);
        }
        gaudit_share_where ow = { .home = dir, .smb_conf = "/nonexistent", .proc = "/nonexistent",
                                  .dconf_user = "/nonexistent", .gnome_share = "/nonexistent", .etc = etc };
        gaudit_share_services sv;
        gaudit_share_services_find(&ow, &sv);
        int rsync = GAUDIT_LOCK_RSYNC - GAUDIT_LOCK_KSMBD, apache = GAUDIT_LOCK_APACHE - GAUDIT_LOCK_KSMBD;
        CHECK(sv.other[rsync].installed && !sv.other[rsync].on);
        CHECK(sv.other[apache].installed && sv.other[apache].on && sv.other[apache].userdir);
        CHECK(!sv.other[0].installed);
        /* rsync's modules, the global part their defaults; Netatalk's
         * volumes, guests from its uam list; this user's public_html. */
        const char *rconf = "read only = no\n[open]\n path = /srv/open\n"
                            "[closed]\n path = /srv/closed\n auth users = backup\n read only = yes\n";
        snprintf(op, sizeof op, "%s/etc/rsyncd.conf", etc);
        put(op, rconf, strlen(rconf));
        snprintf(op, sizeof op, "%s/usr/lib/systemd/system/netatalk.service", etc);
        put(op, "", 0);
        snprintf(op, sizeof op, "%s/etc/systemd/system/multi-user.target.wants/netatalk.service", etc);
        put(op, "", 0);
        snprintf(op, sizeof op, "%s/etc/netatalk", etc);
        mkdir(op, 0755);
        const char *aconf = "[Global]\n uam list = uams_dhx2.so uams_guest.so\n[Homes]\n basedir regex = /home\n"
                            "[Time Machine]\n path = /srv/tm\n";
        snprintf(op, sizeof op, "%s/etc/netatalk/afp.conf", etc);
        put(op, aconf, strlen(aconf));
        snprintf(op, sizeof op, "%s/public_html", dir);
        mkdir(op, 0755);
        gaudit_share_services_find(&ow, &sv);
        CHECK(sv.other[rsync].on);
        int open_ok = 0, closed_ok = 0, tm_ok = 0, html_ok = 0;
        for (unsigned i = 0; i < sv.n; i++) {
            const gaudit_share_service *x = &sv.s[i];
            open_ok += x->kind == GAUDIT_SHARE_RSYNC && strcmp(x->path, "/srv/open") == 0 && x->guest == 1
                       && x->writable == 1;
            closed_ok += x->kind == GAUDIT_SHARE_RSYNC && strcmp(x->path, "/srv/closed") == 0 && x->guest == 0
                         && x->writable == 0;
            tm_ok += x->kind == GAUDIT_SHARE_AFP && strcmp(x->path, "/srv/tm") == 0 && x->guest == 1;
            html_ok += x->kind == GAUDIT_SHARE_APACHE && strcmp(x->path, op) == 0;
        }
        CHECK(open_ok == 1 && closed_ok == 1 && tm_ok == 1 && html_ok == 1);
    }

    /* Remote desktop, from a dconf database dconf compiled: RDP on with
     * control, VNC off but set to a password, one network. */
    {
        char rp[1400], etc[1200];
        snprintf(etc, sizeof etc, "%s/r", dir);
        const char *rmk[] = { "/r", "/r/usr", "/r/usr/libexec" };
        for (size_t i = 0; i < sizeof rmk / sizeof rmk[0]; i++) {
            snprintf(rp, sizeof rp, "%s%s", dir, rmk[i]);
            mkdir(rp, 0755);
        }
        snprintf(rp, sizeof rp, "%s/usr/libexec/gnome-remote-desktop-daemon", etc);
        put(rp, "x", 1);
        gaudit_share_where rw = { .home = dir, .smb_conf = "/nonexistent", .proc = "/nonexistent",
                                  .dconf_user = DCONF_USER_2, .gnome_share = "/nonexistent", .etc = etc };
        gaudit_share_services sv;
        gaudit_share_services_find(&rw, &sv);
        CHECK(sv.rd_installed && sv.rd_read && sv.rd_rdp && !sv.rd_vnc && sv.rd_control && !sv.rd_prompt
              && sv.rd_networks == 1 && !sv.rd_login_on);
        rw.dconf_user = "/nonexistent/user";  /* the defaults: off, view-only, asks */
        gaudit_share_services_find(&rw, &sv);
        CHECK(sv.rd_read && !sv.rd_rdp && !sv.rd_vnc && !sv.rd_control && sv.rd_prompt && sv.rd_networks == 0);
    }

    /* Web servers the user started (John, 2026-11-22): what each is, from
     * its arguments, and the user's own listening socket joined to its
     * process; loopback is not sharing. */
    {
        char prog[32], d[512];
        static const char py[] = "python3\0-m\0http.server\0-d\0site\0" "8000";
        CHECK(gaudit_web_server_kind(py, sizeof py, prog, sizeof prog, d, sizeof d) == 2
              && strcmp(prog, "python http.server") == 0 && strcmp(d, "site") == 0);
        static const char php[] = "php\0-S\0" "0.0.0.0:8080\0-t\0/srv/www";
        CHECK(gaudit_web_server_kind(php, sizeof php, prog, sizeof prog, d, sizeof d) == 2 && strcmp(d, "/srv/www") == 0);
        static const char vite[] = "node\0/home/u/app/node_modules/.bin/vite\0--host";
        CHECK(gaudit_web_server_kind(vite, sizeof vite, prog, sizeof prog, d, sizeof d) == 1 && strcmp(prog, "Vite") == 0);
        static const char dj[] = "python3\0manage.py\0runserver\0" "0.0.0.0:8000";
        CHECK(gaudit_web_server_kind(dj, sizeof dj, prog, sizeof prog, d, sizeof d) == 1 && strcmp(prog, "Django") == 0);
        static const char hs[] = "node\0/usr/lib/node_modules/http-server/bin/http-server\0public\0-p\0" "8081";
        CHECK(gaudit_web_server_kind(hs, sizeof hs, prog, sizeof prog, d, sizeof d) == 2 && strcmp(d, "public") == 0);
        static const char spot[] = "/usr/share/spotify/spotify";
        CHECK(gaudit_web_server_kind(spot, sizeof spot, prog, sizeof prog, d, sizeof d) == 0);
        static const char hugo[] = "hugo\0version";
        CHECK(gaudit_web_server_kind(hugo, sizeof hugo, prog, sizeof prog, d, sizeof d) == 0);

        char wproc[1100], wp[1300], site[1200];
        snprintf(wproc, sizeof wproc, "%s/webproc", dir);
        snprintf(site, sizeof site, "%s/site", dir);
        mkdir(wproc, 0755);
        mkdir(site, 0755);
        snprintf(wp, sizeof wp, "%s/net", wproc);
        mkdir(wp, 0755);
        /* Port 8000 (0x1F40) on every address, inode 4242; port 5173 on loopback, inode 4343. */
        const char *tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                          "   0: 00000000:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n"
                          "   1: 0100007F:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4343 1\n";
        snprintf(wp, sizeof wp, "%s/net/tcp", wproc);
        put(wp, tcp, strlen(tcp));
        /* Process 77 holds 4242 and serves ./site; process 78 holds 4343 (loopback). */
        const char *pids[] = { "77", "78" };
        const char *inodes[] = { "socket:[4242]", "socket:[4343]" };
        for (int i = 0; i < 2; i++) {
            snprintf(wp, sizeof wp, "%s/%s", wproc, pids[i]);
            mkdir(wp, 0755);
            snprintf(wp, sizeof wp, "%s/%s/fd", wproc, pids[i]);
            mkdir(wp, 0755);
            snprintf(wp, sizeof wp, "%s/%s/fd/3", wproc, pids[i]);
            if (symlink(inodes[i], wp) != 0)
                failures++;
            char st[64];
            snprintf(st, sizeof st, "Name:\tx\nUid:\t1000\t1000\t1000\t1000\n");
            snprintf(wp, sizeof wp, "%s/%s/status", wproc, pids[i]);
            put(wp, st, strlen(st));
            snprintf(wp, sizeof wp, "%s/%s/cmdline", wproc, pids[i]);
            if (i == 0)
                put(wp, "python3\0-m\0http.server\0-d\0site", 31);
            else
                put(wp, "node\0vite", 9);
            snprintf(wp, sizeof wp, "%s/%s/cwd", wproc, pids[i]);
            if (symlink(dir, wp) != 0)
                failures++;
        }
        gaudit_share_where ww = { .home = dir, .smb_conf = "/nonexistent", .proc = wproc, .uid = 1000,
                                  .dconf_user = "/nonexistent/user", .gnome_share = "/nonexistent", .etc = "/nonexistent" };
        gaudit_share_services sv;
        gaudit_share_services_find(&ww, &sv);
        CHECK(sv.n_web == 1 && sv.web[0].port == 8000 && sv.web[0].file
              && strcmp(sv.web[0].program, "python http.server") == 0);
        int served = 0;
        for (unsigned i = 0; i < sv.n; i++)
            served += sv.s[i].kind == GAUDIT_SHARE_WEB && strcmp(sv.s[i].path, site) == 0 && sv.s[i].guest == 1;
        CHECK(served == 1);
    }

    char cmd[1200];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    if (system(cmd) != 0)
        failures++;
    if (failures == 0)
        puts("public-share: all checks passed");
    return failures == 0 ? 0 : 1;
}
