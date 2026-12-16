/* SPDX-License-Identifier: GPL-3.0-only */
/* Cloud folders, on a home folder the test builds (never the real one),
 * each client's files as its documentation describes them: Dropbox's
 * info.json, Nextcloud's .cfg (also the Flatpak's), the onedrive client's
 * config, Insync's folders, rclone's remotes (names and types only, a
 * crypt over one, a mount), pCloud's mount, MEGAsync's default folder,
 * Tresorit and jotta-cli installed, and the gathering folder. */
#define _GNU_SOURCE
#include "cloud-folders.h"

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

static char dir[] = "/tmp/gaudit-cloud-XXXXXX";

static void mk(const char *rel)
{
    char p[2048];
    snprintf(p, sizeof p, "mkdir -p -- '%s/%s'", dir, rel);
    if (system(p) != 0)
        failures++;
}

static void put(const char *rel, const char *text)
{
    char p[2048];
    snprintf(p, sizeof p, "%s/%s", dir, rel);
    FILE *f = fopen(p, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static const gaudit_cloud_finding *find(const gaudit_cloud_findings *s, const char *client,
                                        const char *service)
{
    for (unsigned i = 0; i < s->n; i++)
        if (strcmp(s->f[i].client, client) == 0 && strcmp(s->f[i].service, service) == 0)
            return &s->f[i];
    return NULL;
}

int main(void)
{
    /* info.json: two accounts, an escape, and one not taken (\u). */
    char out[4][512];
    CHECK(gaudit_cloud_dropbox_paths("{\"personal\": {\"path\": \"/home/u/Dropbox\", \"host\": 1},"
                                     " \"business\": {\"path\": \"/home/u/Dropbox (Firma)\"}}",
                                     out, 4) == 2
          && strcmp(out[1], "/home/u/Dropbox (Firma)") == 0);
    CHECK(gaudit_cloud_dropbox_paths("{\"personal\": {\"path\": \"/home/u/\\u0044ropbox\"}}", out, 4) == 0);
    CHECK(gaudit_cloud_dropbox_paths("{\"personal\": {\"path\": \"relative\"}}", out, 4) == 0);

    /* A file in /proc says its size is 0 and has text all the same: read to
     * its end (the mount list is such a file). The test's own status. */
    char *proc = gaudit_cloud_read_text("/proc/self/status");
    CHECK(proc != NULL && strstr(proc, "Name:") != NULL);
    free(proc);

    if (mkdtemp(dir) == NULL)
        return 1;
    char home[1024], root[1024], mounts[1024], text[8192];
    snprintf(home, sizeof home, "%s/home", dir);
    snprintf(root, sizeof root, "%s/root", dir);
    snprintf(mounts, sizeof mounts, "%s/mounts", dir);
    mk("home/.dropbox");
    mk("home/Cloud/Dropbox");
    snprintf(text, sizeof text, "{\"personal\": {\"path\": \"%s/Cloud/Dropbox\"}}", home);
    put("home/.dropbox/info.json", text);
    mk("home/.var/app/com.nextcloud.desktopclient.nextcloud/config/Nextcloud");
    snprintf(text, sizeof text, "[Accounts]\n0\\Folders\\1\\localPath=%s/Nextcloud/\n"
                                "0\\Folders\\1\\paused=false\n", home);
    put("home/.var/app/com.nextcloud.desktopclient.nextcloud/config/Nextcloud/nextcloud.cfg", text);
    mk("home/.config/onedrive");
    put("home/.config/onedrive/config", "# sync_dir = \"~/Old\"\nsync_dir = \"~/OneDrive Jobb\"\n");
    mk("home/Insync/me@example.com/Google Drive");
    mk("home/MEGA");
    mk("home/.local/share/tresorit");
    mk("home/.config/rclone");
    put("home/.config/rclone/rclone.conf",
        "[gdrive]\ntype = drive\ntoken = {\"access_token\":\"SECRET\"}\n\n"
        "[secret]\ntype = crypt\nremote = gdrive:vault\npassword = XXXX\n\n"
        "[backup]\ntype = s3\nsecret_access_key = YYY\n\n"
        "[jotta]\ntype = jottacloud\n");
    mk("home/pCloudDrive");
    snprintf(text, sizeof text,
             "/dev/sda1 / ext4 rw 0 0\n"
             "pCloud.fs %s/pCloudDrive fuse.pCloud.fs rw 0 0\n"
             "jotta: %s/Cloud/Jotta fuse.rclone rw 0 0\n"
             "secret: %s/Cloud/Google\\040(privat) fuse.rclone rw 0 0\n"
             "gdrive: %s/Cloud/Google\\040(delt\\040mappe) fuse.rclone rw 0 0\n",
             home, home, home, home);
    put("mounts", text);
    mk("root/usr/bin");
    put("root/usr/bin/jotta-cli", "");

    gaudit_cloud_where w = { .home = home, .mounts = mounts, .root = root };
    gaudit_cloud_findings s;
    CHECK(gaudit_cloud_find(&w, &s) == 0);
    const gaudit_cloud_finding *f;
    char want[1200];
    snprintf(want, sizeof want, "%s/Cloud/Dropbox", home);
    CHECK((f = find(&s, "dropbox", "dropbox")) != NULL && f->how == GAUDIT_CLOUD_FOLDER
          && strcmp(f->path, want) == 0 && f->gathered);
    snprintf(want, sizeof want, "%s/Nextcloud", home);
    CHECK((f = find(&s, "nextcloud", "nextcloud")) != NULL && strcmp(f->path, want) == 0 && !f->gathered);
    snprintf(want, sizeof want, "%s/OneDrive Jobb", home);
    CHECK((f = find(&s, "onedrive", "onedrive")) != NULL && strcmp(f->path, want) == 0);
    CHECK((f = find(&s, "insync", "google-drive")) != NULL && strcmp(f->name, "me@example.com") == 0);
    CHECK((f = find(&s, "megasync", "mega")) != NULL && f->how == GAUDIT_CLOUD_DEFAULT);
    CHECK((f = find(&s, "tresorit", "tresorit")) != NULL && f->how == GAUDIT_CLOUD_INSTALLED);
    CHECK((f = find(&s, "pcloud", "pcloud")) != NULL && f->how == GAUDIT_CLOUD_MOUNT);
    /* rclone: drive covered by the crypt, with both its disks mounted, a
     * finding each, judged for itself: the crypt remote mounted is the
     * private disk, the remote itself the plain one (the mount list's \040
     * is a space); s3 left out; jottacloud mounted itself, plain. */
    int gd_private = 0, gd_plain = 0;
    char want_plain[1200];
    snprintf(want, sizeof want, "%s/Cloud/Google (privat)", home);
    snprintf(want_plain, sizeof want_plain, "%s/Cloud/Google (delt mappe)", home);
    for (unsigned i = 0; i < s.n; i++) {
        const gaudit_cloud_finding *g = &s.f[i];
        if (strcmp(g->client, "rclone") != 0 || strcmp(g->service, "google-drive") != 0)
            continue;
        int common = g->how == GAUDIT_CLOUD_MOUNT && g->encrypted && strcmp(g->name, "gdrive") == 0
                     && strcmp(g->via, "secret") == 0 && strcmp(g->under, "vault") == 0;
        gd_private += common && strcmp(g->disk, "private") == 0 && strcmp(g->path, want) == 0;
        gd_plain += common && strcmp(g->disk, "plain") == 0 && strcmp(g->path, want_plain) == 0;
    }
    CHECK(gd_private == 1 && gd_plain == 1);
    CHECK((f = find(&s, "rclone", "jottacloud")) != NULL && f->how == GAUDIT_CLOUD_MOUNT && f->gathered
          && !f->encrypted && f->via[0] == '\0' && strcmp(f->disk, "plain") == 0);
    for (unsigned i = 0; i < s.n; i++)
        CHECK(strstr(s.f[i].name, "SECRET") == NULL && strstr(s.f[i].path, "SECRET") == NULL);
    CHECK(find(&s, "jotta-cli", "jottacloud") != NULL);
    CHECK(s.gathering_count == 1 && s.gathering[0] != '\0' && !s.rclone_unreadable);
    unsigned rclone_found = 0;
    for (unsigned i = 0; i < s.n; i++)
        rclone_found += strcmp(s.f[i].client, "rclone") == 0;
    CHECK(rclone_found == 3);  /* drive's two disks and jotta; not s3, not the crypt itself */

    /* An encrypted rclone file: nothing read, said so. A second gathering
     * folder: counted. */
    put("home/.config/rclone/rclone.conf", "# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\nabc\n");
    mk("home/SkyTjenester");
    CHECK(gaudit_cloud_find(&w, &s) == 0 && s.rclone_unreadable && s.gathering_count == 2
          && find(&s, "rclone", "google-drive") == NULL);

    /* Where new cloud folders go: the language of user-dirs.locale, unless
     * there is exactly one gathering folder already. */
    const gaudit_cloud_language *lang;
    char g[64];
    CHECK(strcmp(gaudit_cloud_language_for("no_NO")->lang, "nb") == 0);
    CHECK(strcmp(gaudit_cloud_language_for("sv_SE.UTF-8")->gathering, "Molntjänster") == 0);
    CHECK(strcmp(gaudit_cloud_language_for("de_DE")->lang, "en") == 0);
    CHECK(strcmp(gaudit_cloud_language_for(NULL)->lang, "en") == 0);
    CHECK(gaudit_cloud_gathering_known("SkyTjenester") && gaudit_cloud_gathering_known("Skytenester")
          && !gaudit_cloud_gathering_known("Sky") && !gaudit_cloud_gathering_known(".."));
    gaudit_cloud_choose(home, g, sizeof g, &lang);   /* two there, no locale file */
    CHECK(strcmp(g, "Cloud") == 0 && strcmp(lang->lang, "en") == 0);
    put("home/.config/user-dirs.locale", "nb_NO\n");
    gaudit_cloud_choose(home, g, sizeof g, &lang);
    CHECK(strcmp(g, "Skytjenester") == 0 && strcmp(lang->lang, "nb") == 0);
    char cmd[1200];
    snprintf(cmd, sizeof cmd, "rmdir -- '%s/home/SkyTjenester'", dir);
    if (system(cmd) != 0)
        failures++;
    gaudit_cloud_choose(home, g, sizeof g, &lang);   /* one there: that one */
    CHECK(strcmp(g, "Cloud") == 0 && strcmp(lang->lang, "nb") == 0);
    /* The language on the disk wins over user-dirs.locale: a disk's words
     * first, then the language the user's folders are named in. */
    const gaudit_cloud_language *nb = gaudit_cloud_language_by_code("nb");
    const char *disks[] = { "~/Cloud/Dropbox (private)" };
    CHECK(strcmp(gaudit_cloud_language_in_use(disks, 1, "nb", nb)->lang, "en") == 0);
    const char *disks_sv[] = { "/h/Molntjänster/Dropbox (delad)" };
    CHECK(strcmp(gaudit_cloud_language_in_use(disks_sv, 1, NULL, nb)->lang, "sv") == 0);
    /* A disk named with the earlier word is still recognized. */
    const char *disks_sv_before[] = { "/h/Molntjänster/Dropbox (delad mapp)" };
    CHECK(strcmp(gaudit_cloud_language_in_use(disks_sv_before, 1, NULL, nb)->lang, "sv") == 0);
    const char *disks_en_before[] = { "~/Cloud/Dropbox (shared folder)" };
    CHECK(strcmp(gaudit_cloud_language_in_use(disks_en_before, 1, "nb", nb)->lang, "en") == 0);
    CHECK(strcmp(gaudit_cloud_language_in_use(NULL, 0, "en", nb)->lang, "en") == 0);
    CHECK(strcmp(gaudit_cloud_language_in_use(NULL, 0, "nn_NO", nb)->lang, "nn") == 0);
    CHECK(strcmp(gaudit_cloud_language_in_use(NULL, 0, "", nb)->lang, "nb") == 0);
    CHECK(strcmp(gaudit_cloud_language_in_use(NULL, 0, "de", nb)->lang, "en") == 0);
    const char *plain_names[] = { "~/Cloud/Jottacloud" };
    CHECK(gaudit_cloud_language_in_use(plain_names, 1, NULL, nb) == nb);

    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    if (system(cmd) != 0)
        failures++;
    if (failures == 0)
        puts("cloud-folders: all checks passed");
    return failures == 0 ? 0 : 1;
}
