/* SPDX-License-Identifier: GPL-3.0-only */
/* Backup: what is found on a tree of the test's own, in the forms Pika
 * Backup and Deja Dup leave as Flatpaks (taken from a real install,
 * 2026-11-23), the times they write, and the collection's lines. */
#define _GNU_SOURCE
#include "backup.h"
#include "backup-mode.h"
#include "bk-choice.h"
#include "bk-own.h"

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

static char base[1100];

static void put(const char *rel, const char *text)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", base, rel);
    for (char *p = path + strlen(base) + 1; (p = strchr(p, '/')) != NULL; p++) {
        *p = '\0';
        mkdir(path, 0755);
        *p = '/';
    }
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static const gaudit_bk_set *by_tool(const gaudit_bk_set *s, unsigned n, const char *tool)
{
    for (unsigned i = 0; i < n; i++)
        if (strcmp(s[i].tool, tool) == 0)
            return &s[i];
    return NULL;
}

int main(void)
{
    char cwd[1024];
    snprintf(base, sizeof base, "%s/gaudit-bk-XXXXXX", getcwd(cwd, sizeof cwd) != NULL ? cwd : ".");
    if (mkdtemp(base) == NULL)
        return 1;
    char home[1200];
    snprintf(home, sizeof home, "%s/home", base);
    mkdir(home, 0755);

    /* Choosing a program or a solution: the other changes only when the
     * two do not go together, and what comes out always does. */
    CHECK(gaudit_bk_engine_for(GAUDIT_BK_FRONT_DEJADUP, GAUDIT_BK_ENGINE_BORG) == GAUDIT_BK_ENGINE_RESTIC);
    CHECK(gaudit_bk_engine_for(GAUDIT_BK_FRONT_DEJADUP, GAUDIT_BK_ENGINE_DUPLICITY) == GAUDIT_BK_ENGINE_DUPLICITY);
    CHECK(gaudit_bk_engine_for(GAUDIT_BK_FRONT_NONE, GAUDIT_BK_ENGINE_RESTIC) == GAUDIT_BK_ENGINE_BORG);
    CHECK(gaudit_bk_front_for(GAUDIT_BK_ENGINE_BORG, GAUDIT_BK_FRONT_DEJADUP) == GAUDIT_BK_FRONT_PIKA);
    CHECK(gaudit_bk_front_for(GAUDIT_BK_ENGINE_BORG, GAUDIT_BK_FRONT_VORTA) == GAUDIT_BK_FRONT_VORTA);
    for (int f = 0; f < GAUDIT_BK_FRONT_N; f++)
        for (int e = 0; e < GAUDIT_BK_ENGINE_N; e++) {
            CHECK(gaudit_bk_front_for(gaudit_bk_engine_for(f, e), f) == (gaudit_bk_front)f);
            CHECK(gaudit_bk_engine_for(gaudit_bk_front_for(e, f), e) == (gaudit_bk_engine)e);
        }

    /* Times as the programs write them. */
    CHECK(gaudit_bk_time("2026-11-23T04:01:31.4+01:00") == gaudit_bk_time("2026-11-23T03:01:31Z"));
    CHECK(gaudit_bk_time("2026-10-19T10:29:51.601339+02") == gaudit_bk_time("2026-10-19T08:29:51Z"));
    CHECK(gaudit_bk_time("2026-11-23T03:01:31Z") > 0);
    CHECK(gaudit_bk_time("2026-11-23 03:01:31Z") == -1 && gaudit_bk_time("") == -1
          && gaudit_bk_time("2026-11-23T03:01:31+1") == -1 && gaudit_bk_time("2026-13-01T00:00:00Z") == -1);
    long long now = gaudit_bk_time("2026-11-23T05:00:00Z");

    /* Nothing installed: no backups, no programs. */
    gaudit_bk_where w = { .root = base, .home = home, .now = now };
    gaudit_bk_set sets[GAUDIT_BK_SETS_MAX];
    gaudit_bk_tool tools[8];
    unsigned n = 9, nt = 9;
    int more = 9;
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == 0 && nt == 0 && !more);

    /* Pika Backup as a Flatpak: one backup set up, history for it and for
     * one no longer set up (left out); the repository on the same tree, so
     * on the same disk as the home folder. */
    put("home/.local/share/flatpak/app/org.gnome.World.PikaBackup/x", "");
    put("media/u/backup/pika/x", "");
    put("home/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json",
        "[{\"config_version\":2,\"id\":\"cab4\",\"repo_id\":\"b163\",\"repo\":{\"type\":\"Local\",\"path\":\"pika\","
        "\"mount_path\":\"/media/u/backup\",\"uri\":\"file:///media/u/backup/pika\",\"removable\":false},"
        "\"encrypted\":true,\"schedule\":{\"enabled\":true,\"settings\":{\"run_on_battery\":false},"
        "\"frequency\":{\"Daily\":{\"preferred_time\":\"04:00:00\"}}}},"
        " {\"config_version\":2,\"id\":\"rem1\",\"repo\":{\"type\":\"Remote\",\"uri\":\"ssh://u:secret@host.example:22/~/repo\"},"
        "\"encrypted\":false,\"schedule\":{\"enabled\":false,\"settings\":{\"run_on_battery\":true},\"frequency\":\"Hourly\"}}]");
    put("home/.var/app/org.gnome.World.PikaBackup/config/pika-backup/history.json",
        "{\"cab4\":{\"config_version\":2,\"run\":["
        "{\"end\":\"2026-11-23T04:01:31.4+01:00\",\"outcome\":\"Completed\"},"
        "{\"end\":\"2026-11-22T06:38:03+01:00\",\"outcome\":{\"Completed\":{\"stats\":{}}}}]},"
        " \"a184\":{\"config_version\":2,\"run\":[{\"end\":\"2026-10-21T16:53:17+02:00\",\"outcome\":{\"Failed\":{}}}]},"
        " \"rem1\":{\"config_version\":2,\"run\":[{\"end\":\"2026-11-20T10:00:00Z\",\"outcome\":{\"Aborted\":\"User\"}},"
        "{\"end\":\"2026-11-10T10:00:00Z\",\"outcome\":\"Completed\"}]}}");
    /* Deja Dup as a Flatpak, run by hand to a local folder. */
    put("home/.local/share/flatpak/app/org.gnome.DejaDup/x", "");
    put("home/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile",
        "[org/gnome/deja-dup]\nbackend='local'\ntool='duplicity'\nperiodic=false\nperiodic-period=7\n"
        "last-backup='2026-10-19T10:29:51.601339+02'\n\n[org/gnome/deja-dup/drive]\nname='Transcend'\n\n"
        "[org/gnome/deja-dup/local]\nfolder='/media/u/backup/deja'\n");
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == 3 && nt == 2 && !more);
    const gaudit_bk_set *p = by_tool(sets, n, "pika");
    CHECK(p != NULL && strcmp(p->where, "/media/u/backup/pika") == 0 && p->disk == 1 && p->scheduled == 1
          && strcmp(p->every, "daily") == 0 && p->battery == 0 && p->encrypted == 1 && p->last == 1
          && p->last_days == 0 && strcmp(p->outcome, "completed") == 0 && strcmp(p->app, "flatpak") == 0);
    /* The remote one: no credentials shown, the newest run aborted, the last success before it. */
    const gaudit_bk_set *r = p != NULL ? p + 1 : NULL;
    CHECK(r != NULL && strcmp(r->tool, "pika") == 0 && strcmp(r->where, "ssh://host.example:22/~/repo") == 0
          && r->disk == 0 && r->scheduled == 0 && strcmp(r->every, "hourly") == 0 && r->battery == 1
          && strcmp(r->outcome, "aborted") == 0 && r->last == 1 && r->last_days == 12);
    const gaudit_bk_set *d = by_tool(sets, n, "dejadup");
    CHECK(d != NULL && strcmp(d->where, "/media/u/backup/deja") == 0 && strcmp(d->engine, "duplicity") == 0
          && d->scheduled == 0 && d->last == 1 && d->last_days == 34 && d->outcome[0] == '\0');
    /* The folder not there: which disk it is on is not known. */
    CHECK(d != NULL && d->disk == 2);

    /* Cloud folders a backup takes in: none known, none taken in. */
    CHECK(p != NULL && p->n_cloud == 0 && d != NULL && d->n_cloud == 0);
    char cloud[2][512];
    snprintf(cloud[0], sizeof cloud[0], "%.500s/Cloud", home);
    snprintf(cloud[1], sizeof cloud[1], "%.500s/Dropbox", home);
    w.cloud_dirs = cloud;
    w.n_cloud_dirs = 2;
    /* Pika: the whole home folder, Dropbox left out by PathPrefix; Deja
     * Dup: its default $HOME, Cloud left out. */
    put("home/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json",
        "[{\"config_version\":2,\"id\":\"cab4\",\"repo\":{\"type\":\"Local\",\"path\":\"pika\","
        "\"mount_path\":\"/media/u/backup\"},\"encrypted\":true,\"include\":[\"\"],"
        "\"exclude\":[{\"Fnmatch\":\"*.iso\"},{\"PathPrefix\":\"Dropbox\"},\"Caches\",\"Trash\"],"
        "\"schedule\":{\"enabled\":true,\"frequency\":\"Hourly\"}}]");
    put("home/.local/share/flatpak/app/org.gnome.DejaDup/x", "");
    put("home/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile",
        "[org/gnome/deja-dup]\nbackend='local'\ntool='restic'\nperiodic=true\nperiodic-period=1\n"
        "last-backup='2026-11-22T10:29:51Z'\nexclude-list=['$TRASH', '$HOME/Cloud', \"$DOWNLOAD\"]\n\n"
        "[org/gnome/deja-dup/local]\nfolder='/media/u/backup/deja'\n");
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == 2);
    p = by_tool(sets, n, "pika");
    d = by_tool(sets, n, "dejadup");
    CHECK(p != NULL && p->n_cloud == 1 && strcmp(p->cloud[0], "~/Cloud") == 0);
    CHECK(d != NULL && d->n_cloud == 1 && strcmp(d->cloud[0], "~/Dropbox") == 0);
    /* Pika with only Documents: no cloud folder in it. */
    put("home/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json",
        "[{\"id\":\"cab4\",\"repo\":{\"type\":\"Local\",\"path\":\"pika\",\"mount_path\":\"/media/u/backup\"},"
        "\"include\":[\"Documents\"],\"exclude\":[],\"schedule\":{\"enabled\":true}}]");
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0);
    p = by_tool(sets, n, "pika");
    CHECK(p != NULL && p->n_cloud == 0);
    /* The lines. */
    char line[512], path[192];
    unsigned set;
    CHECK(gaudit_bk_format_cloud(2, "~/Cloud", line, sizeof line) == 0
          && strcmp(line, "(bk-cloud (set 2) (path \"~/Cloud\"))\n") == 0);
    line[strlen(line) - 1] = '\0';
    CHECK(gaudit_bk_parse_cloud(line, &set, path, sizeof path) == 0 && set == 2 && strcmp(path, "~/Cloud") == 0);
    CHECK(gaudit_bk_parse_cloud("(bk-cloud (set 16) (path \"~/C\"))", NULL, NULL, 0) == -1);
    CHECK(gaudit_bk_parse_cloud("(bk-cloud (set 1) (path \"C\"))", NULL, NULL, 0) == -1);
    CHECK(gaudit_bk_format_cloud(1, "~/a\"b", line, sizeof line) == -1);
    /* Borg's patterns, as Vorta's are read: fm: against the path without
     * its leading '/', matching the folder or what is under it. */
    {
        gaudit_bk_set vs = { 0 };
        char vinc[1][512], vexc[1][512], vpat[2][256];
        snprintf(vinc[0], sizeof vinc[0], "%.500s", home);
        snprintf(vpat[0], sizeof vpat[0], "*/Dropbox");
        gaudit_bk_cloud_cover(&w, &vs, vinc, 1, vexc, 0, vpat, 1, 0);
        CHECK(vs.n_cloud == 1 && strcmp(vs.cloud[0], "~/Cloud") == 0);
        memset(&vs, 0, sizeof vs);
        snprintf(vpat[0], sizeof vpat[0], "%.240s/Cloud/*", home + 1);
        snprintf(vpat[1], sizeof vpat[1], "*/Dropbox");
        gaudit_bk_cloud_cover(&w, &vs, vinc, 1, vexc, 0, vpat, 2, 0);
        CHECK(vs.n_cloud == 0);
        memset(&vs, 0, sizeof vs);
        snprintf(vexc[0], sizeof vexc[0], "%.500s/Cloud", home);
        gaudit_bk_cloud_cover(&w, &vs, vinc, 1, vexc, 1, NULL, 0, 0);
        CHECK(vs.n_cloud == 1 && strcmp(vs.cloud[0], "~/Dropbox") == 0);
    }
    /* What is mounted in the home folder: by type, only
     * strictly under home, mount points with their escapes undone. */
    {
        char mi[2048], mpath[1400];
        snprintf(mpath, sizeof mpath, "%s/mountinfo", base);
        snprintf(mi, sizeof mi,
                 "1 0 0:1 / / rw - zfs rpool/ROOT rw\n"
                 "2 1 0:2 / %.300s rw - zfs rpool/USERDATA/u rw\n"
                 "3 2 0:3 / %.300s/nas rw - nfs4 srv:/x rw\n"
                 "4 2 0:4 / %.300s/My\\040Data rw - ext4 /dev/sdb1 rw\n"
                 "5 2 0:5 / %.300s/Cloud/Jottacloud rw - fuse.rclone jotta: rw\n"
                 "6 2 0:6 / %.300s/snap/x rw - squashfs /dev/loop0 ro\n"
                 "7 1 0:7 / /media/u/disk rw - ext4 /dev/sdc1 rw\n",
                 home, home, home, home, home);
        put("mountinfo", mi);
        char mnet[4][512], mdisk[4][512];
        unsigned mnn = 9, mnd = 9;
        gaudit_bk_home_mounts(home, mpath, mnet, &mnn, mdisk, &mnd, 4);
        char want_net[1400], want_disk[1400];
        snprintf(want_net, sizeof want_net, "%s/nas", home);
        snprintf(want_disk, sizeof want_disk, "%s/My Data", home);
        CHECK(mnn == 1 && strcmp(mnet[0], want_net) == 0);
        CHECK(mnd == 1 && strcmp(mdisk[0], want_disk) == 0);
        /* Taken in by a backup of the home folder; for one that stays in a
         * filesystem, the network one not, the local one skipped. */
        w.net_dirs = mnet;
        w.n_net_dirs = mnn;
        w.disk_dirs = mdisk;
        w.n_disk_dirs = mnd;
        gaudit_bk_set ms = { 0 };
        char minc[1][512];
        snprintf(minc[0], sizeof minc[0], "%.500s", home);
        gaudit_bk_cloud_cover(&w, &ms, minc, 1, NULL, 0, NULL, 0, 0);
        CHECK(ms.n_net == 1 && strcmp(ms.net[0], "~/nas") == 0 && ms.n_skipped == 0);
        memset(&ms, 0, sizeof ms);
        gaudit_bk_cloud_cover(&w, &ms, minc, 1, NULL, 0, NULL, 0, 1);
        CHECK(ms.n_net == 0 && ms.n_skipped == 1 && strcmp(ms.skipped[0], "~/My Data") == 0);
        w.n_net_dirs = w.n_disk_dirs = 0;
        char ml[512], mp[192];
        unsigned mset;
        int msk;
        CHECK(gaudit_bk_format_mount(1, "~/My Data", 1, ml, sizeof ml) == 0
              && strcmp(ml, "(bk-mount (set 1) (path \"~/My Data\") (kind \"skipped\"))\n") == 0);
        ml[strlen(ml) - 1] = '\0';
        CHECK(gaudit_bk_parse_mount(ml, &mset, mp, sizeof mp, &msk) == 0 && mset == 1 && msk == 1
              && strcmp(mp, "~/My Data") == 0);
        CHECK(gaudit_bk_parse_mount("(bk-mount (set 1) (path \"~/x\") (kind \"disk\"))", NULL, NULL, 0, NULL) == -1);
    }
    w.cloud_dirs = NULL;
    w.n_cloud_dirs = 0;
    put("home/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json",
        "[{\"config_version\":2,\"id\":\"cab4\",\"repo_id\":\"b163\",\"repo\":{\"type\":\"Local\",\"path\":\"pika\","
        "\"mount_path\":\"/media/u/backup\",\"uri\":\"file:///media/u/backup/pika\",\"removable\":false},"
        "\"encrypted\":true,\"schedule\":{\"enabled\":true,\"settings\":{\"run_on_battery\":false},"
        "\"frequency\":{\"Daily\":{\"preferred_time\":\"04:00:00\"}}}},"
        " {\"config_version\":2,\"id\":\"rem1\",\"repo\":{\"type\":\"Remote\",\"uri\":\"ssh://u:secret@host.example:22/~/repo\"},"
        "\"encrypted\":false,\"schedule\":{\"enabled\":false,\"settings\":{\"run_on_battery\":true},\"frequency\":\"Hourly\"}}]");
    put("home/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile",
        "[org/gnome/deja-dup]\nbackend='local'\ntool='duplicity'\nperiodic=false\nperiodic-period=7\n"
        "last-backup='2026-10-19T10:29:51.601339+02'\n\n[org/gnome/deja-dup/drive]\nname='Transcend'\n\n"
        "[org/gnome/deja-dup/local]\nfolder='/media/u/backup/deja'\n");

    /* Leaving cloud folders out of Deja Dup: added once,
     * taken out again to the very text it was, the rest untouched. */
    {
        static char out[16384], back[16384];
        const char *kf = "[org/gnome/deja-dup]\nbackend='local'\nexclude-list=['$TRASH', '$DOWNLOAD']\nperiodic=true\n"
                         "\n[org/gnome/deja-dup/local]\nfolder='/media/u/backup/deja'\n";
        const char *rels[] = { "Cloud", "Dropbox (shared folder)" };
        CHECK(gaudit_bk_deja_exclude(kf, rels, 2, 1, out, sizeof out) == 2);
        CHECK(strstr(out, "exclude-list=['$TRASH', '$DOWNLOAD', '$HOME/Cloud', '$HOME/Dropbox (shared folder)']\n") != NULL);
        CHECK(strstr(out, "periodic=true\n\n[org/gnome/deja-dup/local]\nfolder='/media/u/backup/deja'\n") != NULL);
        CHECK(gaudit_bk_deja_exclude(out, rels, 2, 1, back, sizeof back) == 0 && strcmp(back, out) == 0);
        CHECK(gaudit_bk_deja_exclude(out, rels, 2, 0, back, sizeof back) == 2);
        CHECK(strstr(back, "exclude-list=['$TRASH', '$DOWNLOAD']\n") != NULL);
        /* Undo when one was taken out by hand since: the other only. */
        const char *one[] = { "Cloud" };
        CHECK(gaudit_bk_deja_exclude(kf, one, 1, 1, out, sizeof out) == 1);
        CHECK(gaudit_bk_deja_exclude(out, rels, 2, 0, back, sizeof back) == 1);
        /* No key: Deja Dup's default, then the folder, in the group. */
        const char *nokey = "[org/gnome/deja-dup]\nbackend='local'\n\n[org/gnome/deja-dup/local]\nfolder='/x'\n";
        CHECK(gaudit_bk_deja_exclude(nokey, one, 1, 1, out, sizeof out) == 1);
        CHECK(strstr(out, "exclude-list=['$TRASH', '$DOWNLOAD', '$HOME/Cloud']\n[org/gnome/deja-dup/local]") != NULL);
        /* A quote in a name escaped; no group, a path out of home: refused. */
        const char *q[] = { "it's" };
        CHECK(gaudit_bk_deja_exclude(kf, q, 1, 1, out, sizeof out) == 1 && strstr(out, "'$HOME/it\\'s'") != NULL);
        CHECK(gaudit_bk_deja_exclude("[other]\nx=1\n", one, 1, 1, out, sizeof out) == -1);
        const char *bad[] = { "../etc" };
        CHECK(gaudit_bk_deja_exclude(kf, bad, 1, 1, out, sizeof out) == -1);
    }

    /* Leaving cloud folders out of Pika: added indented
     * as Pika writes, taken out again to the very text it was. */
    {
        static char out[16384], back[16384];
        const char *pj = "[\n  {\n    \"id\": \"a\",\n    \"include\": [\n      \"\"\n    ],\n    \"exclude\": [\n"
                         "      {\n        \"Fnmatch\": \"*.iso\"\n      },\n      \"Caches\"\n    ],\n"
                         "    \"schedule\": {\n      \"enabled\": true\n    }\n  },\n  {\n    \"id\": \"b\",\n"
                         "    \"exclude\": []\n  }\n]";
        const char *rels[] = { "Cloud", "Dropbox \"x\"" };
        CHECK(gaudit_bk_pika_exclude(pj, rels, 2, 1, out, sizeof out) == 4);
        CHECK(strstr(out, "      \"Caches\",\n      {\n        \"PathPrefix\": \"Cloud\"\n      },\n      {\n"
                          "        \"PathPrefix\": \"Dropbox \\\"x\\\"\"\n      }\n    ],\n    \"schedule\"") != NULL);
        CHECK(gaudit_bk_pika_exclude(out, rels, 2, 1, back, sizeof back) == 0);
        CHECK(gaudit_bk_pika_exclude(out, rels, 2, 0, back, sizeof back) == 4);
        CHECK(strstr(back, "      \"Caches\"\n    ],\n    \"schedule\": {\n      \"enabled\": true\n    }") != NULL);
        CHECK(strstr(back, "\"id\": \"b\",\n    \"exclude\": []\n") != NULL);
        /* Undo leaves an entry the user made the same way by hand: it is
         * the same entry, so it goes too; one in another form stays. */
        const char *other = "[{\"id\":\"a\",\"exclude\":[{\"PathPrefix\":\"Cloud/\"}]}]";
        CHECK(gaudit_bk_pika_exclude(other, rels, 1, 0, back, sizeof back) == 0 && strcmp(back, other) == 0);
        CHECK(gaudit_bk_pika_exclude("{\"id\":\"a\"}", rels, 1, 1, back, sizeof back) == -1);
        CHECK(gaudit_bk_pika_exclude("[{\"exclude\":[}]", rels, 1, 1, back, sizeof back) == -1);
        const char *bad[] = { "../x" };
        CHECK(gaudit_bk_pika_exclude(pj, bad, 1, 1, back, sizeof back) == -1);
    }

    /* The front end removed: what it set up is not counted. */
    char app[2048];
    snprintf(app, sizeof app, "rm -rf -- '%s/home/.local/share/flatpak/app/org.gnome.DejaDup'", base);
    CHECK(system(app) == 0);
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == 2 && nt == 1
          && by_tool(sets, n, "dejadup") == NULL);
    /* Every ln the collection writes is one the GUI takes: a kind added
     * to the collection and not to gaudit_bk_line would have the whole
     * collection refused. Pika's backups, its monitor, Deja Dup, the
     * program's own backup, the end, here on the tree. */
    {
        char *text = NULL;
        size_t size = 0;
        FILE *mem = open_memstream(&text, &size);
        CHECK(mem != NULL && gaudit_backup_collect(base, home, now, NULL, mem) == 0);
        if (mem != NULL)
            fclose(mem);
        int lines = 0, ends = 0, after_end = 0, monitors = 0, sets_seen = 0;
        for (char *ln = text, *next; ln != NULL && *ln != '\0'; ln = next) {
            next = strchr(ln, '\n');
            if (next != NULL)
                *next++ = '\0';
            int last = 0;
            if (gaudit_bk_line(ln, &last) != 0)
                printf("not taken: %s\n", ln);
            CHECK(gaudit_bk_line(ln, &last) == 0);
            after_end += ends > 0;
            ends += last;
            monitors += strncmp(ln, "(bk-monitor ", 12) == 0;
            sets_seen += strncmp(ln, "(bk-set ", 8) == 0;
            lines++;
        }
        CHECK(lines > 3 && ends == 1 && after_end == 0 && monitors == 1 && sets_seen >= 2);
        free(text);
        CHECK(gaudit_bk_line("(bk-unknown (x 1))", NULL) == -1);
    }

    /* A backup.json that is not JSON: nothing from it. */
    put("home/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json", "[{\"id\": \"x\",}]");
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == 0 && nt == 1);

    /* The developer switch: Pika taken as not installed, by itself or by
     * its group; the solutions' group leaves it alone. */
    w.pretend = "ufw,pika";
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == 0 && nt == 0);
    w.pretend = "backup-frontends";
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && nt == 0);
    w.pretend = "backup";
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && nt == 0);
    w.pretend = "backup-engines";
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && nt == 1);
    w.pretend = NULL;

    /* Back In Time, installed from the software sources, is found by its
     * program; its backups are not read, so it brings no set. The page
     * then shows the report, never the setup: what it has set up is not
     * known. */
    {
        unsigned before_sets = 0, before_tools = 0;
        CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &before_sets, &more, tools, &before_tools) == 0);
        put("usr/bin/backintime-qt", "");
        CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == before_sets
              && nt == before_tools + 1 && strcmp(tools[nt - 1].id, "backintime") == 0
              && strcmp(tools[nt - 1].how, "package") == 0);
        char tbuf[96];
        gaudit_bk_tool bt;
        CHECK(gaudit_bk_format_tool(&tools[nt - 1], tbuf, sizeof tbuf) == 0
              && strcmp(tbuf, "(bk-tool (id \"backintime\") (how \"package\"))\n") == 0
              && gaudit_bk_parse_tool(tbuf, &bt) == 0 && strcmp(bt.id, "backintime") == 0);
        w.pretend = "backup-frontends";
        CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && nt == 0);
        w.pretend = NULL;
        /* luckyBackup and Timeshift, by their programs, likewise with no set. */
        put("usr/bin/luckybackup", "");
        put("usr/bin/timeshift", "");
        CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0 && n == before_sets
              && nt == before_tools + 3 && strcmp(tools[nt - 2].id, "luckybackup") == 0
              && strcmp(tools[nt - 1].id, "timeshift") == 0);
        CHECK(gaudit_bk_format_tool(&tools[nt - 1], tbuf, sizeof tbuf) == 0 && gaudit_bk_parse_tool(tbuf, &bt) == 0
              && strcmp(bt.id, "timeshift") == 0);
        char rm[3600];
        snprintf(rm, sizeof rm, "rm -f -- '%s/usr/bin/backintime-qt' '%s/usr/bin/luckybackup' '%s/usr/bin/timeshift'",
                 base, base, base);
        CHECK(system(rm) == 0);
    }
    {
        const char *own = "(bk-own (state 0) (repo \"\") (every \"\") (keep \"\") (borg 0) (keyring 0))";
        const char *end = "(bk-end (sets 0) (more 0))";
        const char *bit = "(bk-tool (id \"backintime\") (how \"package\"))";
        const char *vorta = "(bk-tool (id \"vorta\") (how \"flatpak\"))";
        const char *pika = "(bk-tool (id \"pika\") (how \"flatpak\"))";
        const char *pset = "(bk-set (tool \"pika\") (app \"flatpak\") (engine \"borg\") (where \"/m\") (drive \"\") "
                          "(disk 0) (scheduled 1) (every \"daily\") (every-days 0) (battery 0) (encrypted 1) (last 1) "
                          "(last-days 0) (outcome \"completed\"))";
        const char *nothing[] = { own, end };
        const char *with_bit[] = { bit, own, end };
        const char *with_vorta[] = { vorta, own, end };
        const char *with_pika[] = { pika, own, end };
        const char *with_set[] = { pset, pika, own, end };
        const char *with_lucky[] = { "(bk-tool (id \"luckybackup\") (how \"package\"))", own, end };
        const char *with_timeshift[] = { "(bk-tool (id \"timeshift\") (how \"package\"))", own, end };
        CHECK(gaudit_bk_setup_first(with_lucky, 3) == 0);
        /* Vorta whose database was read, with no backup: the setup. */
        const char *with_vorta_read[] = { vorta, "(bk-read (tool \"vorta\"))", own, end };
        CHECK(gaudit_bk_setup_first(with_vorta_read, 4) == 1);
        CHECK(gaudit_bk_setup_first(with_timeshift, 3) == 1);
        CHECK(gaudit_bk_setup_first(nothing, 2) == 1);
        CHECK(gaudit_bk_setup_first(with_bit, 3) == 0);
        CHECK(gaudit_bk_setup_first(with_vorta, 3) == 0);
        CHECK(gaudit_bk_setup_first(with_pika, 3) == 1);
        CHECK(gaudit_bk_setup_first(with_set, 4) == 0);
    }

    /* The solutions installed on the system, each by itself or by group. */
    {
        gaudit_bk_engine_line eng[GAUDIT_BK_ENGINES_MAX], e2;
        unsigned ne = 9;
        CHECK(gaudit_bk_engines(&w, eng, &ne) == 0 && ne == 0);
        put("usr/bin/borg", "");
        put("usr/bin/duplicity", "");
        CHECK(gaudit_bk_engines(&w, eng, &ne) == 0 && ne == 2 && strcmp(eng[0].id, "borg") == 0
              && strcmp(eng[1].id, "duplicity") == 0);
        w.pretend = "borg";
        CHECK(gaudit_bk_engines(&w, eng, &ne) == 0 && ne == 1 && strcmp(eng[0].id, "duplicity") == 0);
        w.pretend = "backup-engines";
        CHECK(gaudit_bk_engines(&w, eng, &ne) == 0 && ne == 0);
        w.pretend = "backup";
        CHECK(gaudit_bk_engines(&w, eng, &ne) == 0 && ne == 0);
        w.pretend = "backup-frontends";
        CHECK(gaudit_bk_engines(&w, eng, &ne) == 0 && ne == 2);
        w.pretend = NULL;
        char ebuf[64];
        CHECK(gaudit_bk_format_engine(&eng[1], ebuf, sizeof ebuf) == 0
              && strcmp(ebuf, "(bk-engine (id \"duplicity\"))\n") == 0 && gaudit_bk_parse_engine(ebuf, &e2) == 0
              && strcmp(e2.id, "duplicity") == 0);
        CHECK(gaudit_bk_parse_engine("(bk-engine (id \"rsync\"))", NULL) == -1);
        CHECK(gaudit_bk_parse_engine("(bk-engine (id \"\"))", NULL) == -1);
        char rm[2400];
        snprintf(rm, sizeof rm, "rm -f -- '%s/usr/bin/borg' '%s/usr/bin/duplicity'", base, base);
        CHECK(system(rm) == 0);
    }

    /* What runs Pika's schedule at login. As a Flatpak, the background
     * portal's entry, only when it runs the monitor and is not switched
     * off; none means nothing starts it. Natively, the system's entry,
     * unless the user's own switches it off. */
    {
        const char *user = "home/.config/autostart/org.gnome.World.PikaBackup.desktop";
        CHECK(gaudit_bk_pika_login(&w, "flatpak") == 0);
        put(user, "[Desktop Entry]\nType=Application\nExec=flatpak run --command=pika-backup-monitor "
                  "org.gnome.World.PikaBackup\nX-Flatpak=org.gnome.World.PikaBackup\n");
        CHECK(gaudit_bk_pika_login(&w, "flatpak") == 1);
        put(user, "[Desktop Entry]\nExec=flatpak run --command=pika-backup-monitor x\nHidden=true\n");
        CHECK(gaudit_bk_pika_login(&w, "flatpak") == 0);
        put(user, "[Desktop Entry]\nExec=flatpak run org.gnome.World.PikaBackup\n");
        CHECK(gaudit_bk_pika_login(&w, "flatpak") == 2);
        CHECK(gaudit_bk_pika_login(&w, "package") == 2);
        put("etc/xdg/autostart/org.gnome.World.PikaBackup.Monitor.desktop",
            "[Desktop Entry]\nExec=pika-backup-monitor\nDBusActivatable=true\n");
        CHECK(gaudit_bk_pika_login(&w, "package") == 1);
        put("home/.config/autostart/org.gnome.World.PikaBackup.Monitor.desktop",
            "[Desktop Entry]\nExec=pika-backup-monitor\nX-GNOME-Autostart-enabled=false\n");
        CHECK(gaudit_bk_pika_login(&w, "package") == 0);
        CHECK(gaudit_bk_pika_login(&w, "snap") == 2);
        char mbuf[96], mapp[10], mtool[8];
        int login = 9;
        CHECK(gaudit_bk_format_monitor("pika", "flatpak", 0, mbuf, sizeof mbuf) == 0
              && strcmp(mbuf, "(bk-monitor (tool \"pika\") (app \"flatpak\") (login 0))\n") == 0
              && gaudit_bk_parse_monitor(mbuf, mtool, sizeof mtool, mapp, sizeof mapp, &login) == 0
              && strcmp(mtool, "pika") == 0 && strcmp(mapp, "flatpak") == 0 && login == 0);
        CHECK(gaudit_bk_format_monitor("pika", "snap", 1, mbuf, sizeof mbuf) == -1);
        CHECK(gaudit_bk_format_monitor("gaudit", "flatpak", 1, mbuf, sizeof mbuf) == -1);
        CHECK(gaudit_bk_format_monitor("dejadup", "flatpak", 1, mbuf, sizeof mbuf) == 0);
        CHECK(gaudit_bk_parse_monitor("(bk-monitor (tool \"vorta\") (app \"package\") (login 1))", mtool, sizeof mtool,
                                      mapp, sizeof mapp, &login) == 0
              && strcmp(mtool, "vorta") == 0 && login == 1);
        CHECK(gaudit_bk_parse_monitor("(bk-monitor (tool \"pika\") (app \"flatpak\") (login 3))", mtool, sizeof mtool,
                                      mapp, sizeof mapp, &login) == -1);
        /* Vorta: the entry it writes itself, natively or as a Flatpak;
         * none means it does not start. */
        const char *vuser = "home/.config/autostart/vorta.desktop";
        CHECK(gaudit_bk_vorta_login(&w) == 0);
        put(vuser, "[Desktop Entry]\nName=Vorta\nExec=vorta --daemonize\nX-GNOME-Autostart-enabled=true\n");
        CHECK(gaudit_bk_vorta_login(&w) == 1);
        put(vuser, "[Desktop Entry]\nExec=flatpak run com.borgbase.Vorta --daemonize\n");
        CHECK(gaudit_bk_vorta_login(&w) == 1);
        put(vuser, "[Desktop Entry]\nExec=vorta --daemonize\nHidden=true\n");
        CHECK(gaudit_bk_vorta_login(&w) == 0);
        put(vuser, "[Desktop Entry]\nExec=something-else\n");
        CHECK(gaudit_bk_vorta_login(&w) == 2);
        /* Deja Dup, as Pika: the portal's entry as a Flatpak, the system's
         * natively unless the user's own switches it off. */
        const char *duser = "home/.config/autostart/org.gnome.DejaDup.desktop";
        CHECK(gaudit_bk_dejadup_login(&w, "flatpak") == 0);
        put(duser, "[Desktop Entry]\nExec=flatpak run --command=/app/libexec/deja-dup/deja-dup-monitor "
                   "org.gnome.DejaDup\nX-Flatpak=org.gnome.DejaDup\n");
        CHECK(gaudit_bk_dejadup_login(&w, "flatpak") == 1);
        put(duser, "[Desktop Entry]\nExec=flatpak run org.gnome.DejaDup\n");
        CHECK(gaudit_bk_dejadup_login(&w, "flatpak") == 2);
        CHECK(gaudit_bk_dejadup_login(&w, "package") == 2);
        put("etc/xdg/autostart/org.gnome.DejaDup.Monitor.desktop",
            "[Desktop Entry]\nExec=/usr/libexec/deja-dup/deja-dup-monitor\nNoDisplay=true\n");
        CHECK(gaudit_bk_dejadup_login(&w, "package") == 1);
        put("home/.config/autostart/org.gnome.DejaDup.Monitor.desktop",
            "[Desktop Entry]\nExec=/usr/libexec/deja-dup/deja-dup-monitor\nHidden=true\n");
        CHECK(gaudit_bk_dejadup_login(&w, "package") == 0);
        char rbuf[48], rtool[8];
        CHECK(gaudit_bk_format_read("vorta", rbuf, sizeof rbuf) == 0 && strcmp(rbuf, "(bk-read (tool \"vorta\"))\n") == 0
              && gaudit_bk_parse_read(rbuf, rtool, sizeof rtool) == 0 && strcmp(rtool, "vorta") == 0);
        CHECK(gaudit_bk_format_read("pika", rbuf, sizeof rbuf) == -1);
        CHECK(gaudit_bk_parse_read("(bk-read (tool \"pika\"))", rtool, sizeof rtool) == -1);
        CHECK(gaudit_bk_line("(bk-read (tool \"vorta\"))", NULL) == 0);
        char rm[2400];
        snprintf(rm, sizeof rm, "rm -rf -- '%s/home/.config/autostart' '%s/etc/xdg'", base, base);
        CHECK(system(rm) == 0);
    }

    /* The program's own backup: its texts, written, recognized, read. */
    const char *token = "0123456789abcdef0123456789abcdef";
    char repo[1300];
    snprintf(repo, sizeof repo, "/media/u/My Disk/gaudit-borg");  /* within the tree, as Pika's mount_path */
    CHECK(gaudit_bk_plain_path(repo) && !gaudit_bk_plain_path("/a/b%c") && !gaudit_bk_plain_path("/a/../b")
          && !gaudit_bk_plain_path("relative") && !gaudit_bk_plain_path("/a/\"b\""));
    CHECK(gaudit_bk_plain_token(token) && !gaudit_bk_plain_token("0123") && !gaudit_bk_plain_token("0123456789ABCDEF0123456789abcdef"));
    char text[4096];
    CHECK(gaudit_bk_own_service_text(repo, token, GAUDIT_BK_KEEP_NORMAL, text, sizeof text) == 0
          && strstr(text, "Environment=\"BORG_REPO=") != NULL && strstr(text, "{now:%%Y-") != NULL
          && strstr(text, "--keep-hourly 24") != NULL && strstr(text, "ConditionACPower=true") != NULL);
    CHECK(gaudit_bk_own_service_text("/a/b%c", token, 0, text, sizeof text) == -1);
    char result[16];
    gaudit_bk_own o;
    char units[1300];
    snprintf(units, sizeof units, "%s/.config/systemd/user", home);
    CHECK(gaudit_bk_own_find(units, &o) == 0 && o.state == 0);
    CHECK(gaudit_bk_own_files(home, repo, token, GAUDIT_BK_EVERY_DAY, GAUDIT_BK_KEEP_MANY, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    CHECK(gaudit_bk_own_find(units, &o) == 0 && o.state == 2 && strcmp(o.repo, repo) == 0
          && strcmp(o.token, token) == 0 && o.every == GAUDIT_BK_EVERY_DAY && o.keep == GAUDIT_BK_KEEP_MANY);
    CHECK(gaudit_bk_own_files(home, repo, token, GAUDIT_BK_EVERY_DAY, GAUDIT_BK_KEEP_MANY, result, sizeof result) == 0
          && strcmp(result, "unchanged") == 0);
    CHECK(gaudit_bk_own_files(home, repo, token, GAUDIT_BK_EVERY_HOUR, GAUDIT_BK_KEEP_FEW, result, sizeof result) == 0
          && strcmp(result, "written") == 0);
    char wants[1500];
    snprintf(wants, sizeof wants, "%s/timers.target.wants", units);
    mkdir(wants, 0755);
    snprintf(wants, sizeof wants, "%s/timers.target.wants/" GAUDIT_BK_OWN_TIMER, units);
    CHECK(symlink("../" GAUDIT_BK_OWN_TIMER, wants) == 0);
    CHECK(gaudit_bk_own_find(units, &o) == 0 && o.state == 1 && o.every == GAUDIT_BK_EVERY_HOUR);
    /* Its exclusion file: read by the service written
     * now, made there empty; a service written before it is still the
     * program's, without it, and is written anew on the next Apply. */
    CHECK(o.exclude_file == 1);
    char xf[1400];
    snprintf(xf, sizeof xf, "%s/" GAUDIT_BK_OWN_EXCLUDE, home);
    struct stat xst;
    CHECK(stat(xf, &xst) == 0 && xst.st_size == 0 && (xst.st_mode & 0777) == 0600);
    {
        char v2[4096], v1[4096];
        CHECK(gaudit_bk_own_service_text(repo, token, GAUDIT_BK_KEEP_FEW, v2, sizeof v2) == 0);
        CHECK(strstr(v2, " --exclude-from %h/" GAUDIT_BK_OWN_EXCLUDE " ") != NULL
              && strstr(v2, "ExecStartPre=/usr/bin/touch %h/" GAUDIT_BK_OWN_EXCLUDE "\n") != NULL);
        /* The text as it was before: without those parts. */
        size_t o1 = 0;
        for (const char *ln = v2; *ln;) {
            const char *end = strchr(ln, '\n');
            size_t ll = end ? (size_t)(end - ln) + 1 : strlen(ln);
            if (strncmp(ln, "ExecStartPre=/usr/bin/mkdir", 27) != 0 && strncmp(ln, "ExecStartPre=/usr/bin/touch", 27) != 0) {
                memcpy(v1 + o1, ln, ll);
                o1 += ll;
            }
            ln += ll;
        }
        v1[o1] = '\0';
        char *x = strstr(v1, " --exclude-from %h/" GAUDIT_BK_OWN_EXCLUDE);
        CHECK(x != NULL);
        if (x != NULL)
            memmove(x, x + strlen(" --exclude-from %h/" GAUDIT_BK_OWN_EXCLUDE),
                    strlen(x + strlen(" --exclude-from %h/" GAUDIT_BK_OWN_EXCLUDE)) + 1);
        char sp[2048];
        snprintf(sp, sizeof sp, "home/.config/systemd/user/" GAUDIT_BK_OWN_SERVICE);
        put(sp, v1);
        CHECK(gaudit_bk_own_find(units, &o) == 0 && o.state == 1 && o.exclude_file == 0 && o.keep == GAUDIT_BK_KEEP_FEW);
        CHECK(gaudit_bk_own_files(home, repo, token, GAUDIT_BK_EVERY_HOUR, GAUDIT_BK_KEEP_FEW, result, sizeof result) == 0
              && strcmp(result, "written") == 0);
        CHECK(gaudit_bk_own_find(units, &o) == 0 && o.exclude_file == 1);
        /* Its lines: added once, taken out exactly, others kept. */
        static char xo[8192], xb[8192];
        const char *xr[] = { "Cloud", "Dropbox" };
        CHECK(gaudit_bk_own_exclude("pp:/home/u/Mine\n", "/home/u", xr, 2, 1, xo, sizeof xo) == 2
              && strcmp(xo, "pp:/home/u/Mine\npp:/home/u/Cloud\npp:/home/u/Dropbox\n") == 0);
        CHECK(gaudit_bk_own_exclude(xo, "/home/u", xr, 2, 1, xb, sizeof xb) == 0 && strcmp(xb, xo) == 0);
        CHECK(gaudit_bk_own_exclude(xo, "/home/u", xr, 2, 0, xb, sizeof xb) == 2 && strcmp(xb, "pp:/home/u/Mine\n") == 0);
        CHECK(gaudit_bk_own_exclude("", "/home/u", xr, 1, 0, xb, sizeof xb) == 0 && xb[0] == '\0');
        const char *xbad[] = { "../x" };
        CHECK(gaudit_bk_own_exclude("", "/home/u", xbad, 1, 1, xb, sizeof xb) == -1);
    }
    /* Its last backup and outcome, as Borg and the log leave them. */
    put("media/u/My Disk/gaudit-borg/config", "[repository]\n");
    char sec[2048];
    snprintf(sec, sizeof sec, "home/.config/borg/security/aa11/location");
    put(sec, repo);
    put("home/.config/borg/security/aa11/manifest-timestamp", "2026-11-22T03:01:27.422800");
    put("home/.config/borg/security/bb22/location", "/media/u/old/elsewhere");
    put("home/.config/borg/security/bb22/manifest-timestamp", "2026-11-23T04:00:00.000000");
    CHECK(gaudit_bk_own_last(home, repo) == gaudit_bk_time("2026-11-22T03:01:27Z"));
    char outcome[12];
    gaudit_bk_own_outcome(home, outcome, sizeof outcome);
    CHECK(outcome[0] == '\0');
    put("home/" GAUDIT_BK_OWN_LOG, "terminating with success status, rc 0\nterminating with warning status, rc 1\n"
                                   "terminating with success status, rc 0\n");
    gaudit_bk_own_outcome(home, outcome, sizeof outcome);
    CHECK(strcmp(outcome, "completed") == 0);
    put("home/" GAUDIT_BK_OWN_LOG, "Passphrase ... is incorrect.\nterminating with error status, rc 2\n");
    gaudit_bk_own_outcome(home, outcome, sizeof outcome);
    CHECK(strcmp(outcome, "failed") == 0);
    put("home/" GAUDIT_BK_OWN_LOG, "terminating with success status, rc 0\n");  /* under way */
    gaudit_bk_own_outcome(home, outcome, sizeof outcome);
    CHECK(outcome[0] == '\0');
    /* In the collection: a backup like any other, and its line for the page. */
    CHECK(gaudit_bk_find(&w, sets, GAUDIT_BK_SETS_MAX, &n, &more, tools, &nt) == 0);
    const gaudit_bk_set *g = by_tool(sets, n, "gaudit");
    CHECK(g != NULL && g->scheduled == 1 && strcmp(g->every, "hourly") == 0 && g->battery == 0 && g->last == 1
          && g->last_days == 1 && g->disk == 1);
    gaudit_bk_own_line ol, ol2;
    gaudit_bk_own_state(&w, &ol);
    CHECK(ol.state == 1 && strcmp(ol.repo, repo) == 0 && strcmp(ol.every, "hourly") == 0 && strcmp(ol.keep, "few") == 0);
    char obuf[1600];
    CHECK(gaudit_bk_format_own(&ol, obuf, sizeof obuf) == 0 && gaudit_bk_parse_own(obuf, &ol2) == 0
          && strcmp(ol2.repo, repo) == 0 && ol2.state == 1);
    CHECK(gaudit_bk_parse_own("(bk-own (state 0) (repo \"/x\") (every \"\") (keep \"\") (borg 1) (keyring 1))", NULL) == -1);
    /* Changed by hand: no longer the program's, left alone. */
    snprintf(sec, sizeof sec, "home/.config/systemd/user/" GAUDIT_BK_OWN_SERVICE);
    put(sec, "[Service]\nExecStart=/bin/true\n");
    CHECK(gaudit_bk_own_find(units, &o) == 0 && o.state == 3 && o.repo[0] == '\0');
    CHECK(gaudit_bk_own_files(home, NULL, NULL, -1, -1, result, sizeof result) == 1 && strcmp(result, "foreign") == 0);
    CHECK(gaudit_bk_own_service_text(repo, token, GAUDIT_BK_KEEP_FEW, text, sizeof text) == 0);
    put(sec, text);
    CHECK(gaudit_bk_own_files(home, NULL, NULL, -1, -1, result, sizeof result) == 0 && strcmp(result, "removed") == 0);
    CHECK(gaudit_bk_own_files(home, NULL, NULL, -1, -1, result, sizeof result) == 0 && strcmp(result, "not-there") == 0);
    gaudit_bk_target tg;
    CHECK(gaudit_bk_parse_target("(bk-target (path \"/media/u/My Disk\") (name \"My Disk\") (free-mb 12000) (disk 0) (writable 1))", &tg) == 0
          && tg.free_mb == 12000 && strcmp(tg.name, "My Disk") == 0);
    CHECK(gaudit_bk_parse_target("(bk-target (path \"/a%b\") (name \"x\") (free-mb 1) (disk 0) (writable 1))", NULL) == -1);

    /* The lines. */
    char buf[1600];
    gaudit_bk_set s2;
    gaudit_bk_set s = { .tool = "pika", .app = "flatpak", .engine = "borg", .where = "/media/u/a \"b\"",
                        .disk = 0, .scheduled = 1, .every = "daily", .battery = 0, .encrypted = 1, .last = 1,
                        .last_days = 3, .outcome = "completed" };
    CHECK(gaudit_bk_format_set(&s, buf, sizeof buf) == 0 && gaudit_bk_parse_set(buf, &s2) == 0
          && strcmp(s2.where, s.where) == 0 && s2.last_days == 3 && strcmp(s2.every, "daily") == 0);
    snprintf(s.engine, sizeof s.engine, "tar");
    CHECK(gaudit_bk_format_set(&s, buf, sizeof buf) == -1);
    gaudit_bk_tool t = { .id = "vorta", .how = "package" }, t2;
    CHECK(gaudit_bk_format_tool(&t, buf, sizeof buf) == 0 && gaudit_bk_parse_tool(buf, &t2) == 0
          && strcmp(t2.id, "vorta") == 0);
    CHECK(gaudit_bk_parse_tool("(bk-tool (id \"rsync\") (how \"package\"))", NULL) == -1);
    unsigned sets_n;
    CHECK(gaudit_bk_format_end(2, 1, buf, sizeof buf) == 0 && gaudit_bk_parse_end(buf, &sets_n, &more) == 0
          && sets_n == 2 && more == 1);

    char cmd[1200];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", base);
    if (system(cmd) != 0)
        failures++;
    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    /* The primary backup, for the secondary copies: Pika's schedule to the
     * repository the copies come from, its newest success, when it is
     * next due, and when a copy gives way to it. */
    {
        const char *cfgj =
            "[{\"id\":\"a\",\"repo\":{\"type\":\"Local\",\"path\":\"pika\",\"mount_path\":\"/media/u/backup\"},"
            "\"schedule\":{\"enabled\":true,\"frequency\":{\"Daily\":{\"preferred_time\":\"04:00:00\"}}}},"
            " {\"id\":\"b\",\"repo\":{\"type\":\"Local\",\"path\":\"other\",\"mount_path\":\"/media/u/backup\"},"
            "\"schedule\":{\"enabled\":true,\"frequency\":\"Hourly\"}},"
            " {\"id\":\"c\",\"repo\":{\"type\":\"Local\",\"path\":\"off\",\"mount_path\":\"/media/u/backup\"},"
            "\"schedule\":{\"enabled\":false,\"frequency\":\"Hourly\"}}]";
        const char *histj =
            "{\"a\":{\"run\":[{\"end\":\"2026-12-22T09:00:00Z\",\"outcome\":{\"Failed\":{}}},"
            "{\"end\":\"2026-12-21T09:06:08Z\",\"outcome\":\"Completed\"}]}}";
        gaudit_bk_primary pr;
        memset(&pr, 0, sizeof pr);
        CHECK(gaudit_bk_primary_from_pika(cfgj, strlen(cfgj), histj, strlen(histj), "/media/u/backup/pika/", &pr) == 0);
        long long last = gaudit_bk_time("2026-12-21T09:06:08Z");
        /* The failed run does not count; the trailing slash does not matter. */
        CHECK(pr.found == 1 && pr.interval == 86400 && pr.last == last && pr.due == last + 86400);
        /* Daily: from 3 h 15 min before it is due until an hour after. */
        CHECK(!gaudit_bk_primary_near(&pr, pr.due - 4 * 3600));
        CHECK(gaudit_bk_primary_near(&pr, pr.due - 3 * 3600));
        CHECK(gaudit_bk_primary_near(&pr, pr.due + 3000));
        CHECK(!gaudit_bk_primary_near(&pr, pr.due + 2 * 3600));
        /* Another repository, or one whose schedule is off: nothing to wait for. */
        memset(&pr, 0, sizeof pr);
        CHECK(gaudit_bk_primary_from_pika(cfgj, strlen(cfgj), histj, strlen(histj), "/media/u/backup/off", &pr) == 0
              && pr.found == 0 && !gaudit_bk_primary_near(&pr, last));
        memset(&pr, 0, sizeof pr);
        CHECK(gaudit_bk_primary_from_pika(cfgj, strlen(cfgj), histj, strlen(histj), "/srv/elsewhere", &pr) == 0
              && pr.found == 0);
        /* Hourly with no success yet: due now, but never one that has not
         * run is waited for. */
        memset(&pr, 0, sizeof pr);
        CHECK(gaudit_bk_primary_from_pika(cfgj, strlen(cfgj), NULL, 0, "/media/u/backup/other", &pr) == 0
              && pr.found == 1 && pr.interval == 3600 && pr.due == 0 && !gaudit_bk_primary_near(&pr, last));
        /* Not JSON: refused. */
        CHECK(gaudit_bk_primary_from_pika("[", 1, NULL, 0, "/media/u/backup/pika", &pr) == -1);
    }

    return failures ? 1 : 0;
}
