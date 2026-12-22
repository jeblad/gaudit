/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "backup.h"

#include "bk-own.h"
#include "cloud-folders.h"

#include "collector.h"
#include "dconf-read.h"
#include "extstore.h"
#include "json-read.h"
#include "probe-quote.h"
#include "vorta-lines.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#define MAX_LINE 1600
#define MAX_JSON (4u * 1024 * 1024)
#define MAX_KEYFILE (256 * 1024)

/* --- Small readers ------------------------------------------------------------ */

static int exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

/* A regular file's text, never through a link, at most max bytes. */
static char *read_file(const char *path, size_t max, size_t *len)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    char *t = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (size_t)st.st_size <= max
        && (t = malloc((size_t)st.st_size + 1)) != NULL) {
        ssize_t n = read(fd, t, (size_t)st.st_size);
        if (n != st.st_size) {
            free(t);
            t = NULL;
        } else {
            t[n] = '\0';
            if (len != NULL)
                *len = (size_t)n;
        }
    }
    close(fd);
    return t;
}

long long gaudit_bk_time(const char *s)
{
    int y, mo, d, h, mi, se, n = 0;
    if (s == NULL || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &se, &n) != 6 || n != 19)
        return -1;
    if (y < 1970 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60)
        return -1;
    const char *p = s + 19;
    if (*p == '.')
        for (p++; *p >= '0' && *p <= '9'; p++)
            ;
    struct tm tm = { .tm_year = y - 1900, .tm_mon = mo - 1, .tm_mday = d, .tm_hour = h, .tm_min = mi, .tm_sec = se };
    if (*p == '\0') {
        tm.tm_isdst = -1;
        time_t t = mktime(&tm);
        return t == (time_t)-1 ? -1 : (long long)t;
    }
    long long t = (long long)timegm(&tm);
    if (*p == 'Z')
        return p[1] == '\0' ? t : -1;
    if (*p != '+' && *p != '-')
        return -1;
    int sign = *p == '+' ? 1 : -1, oh = 0, om = 0;
    if (!(p[1] >= '0' && p[1] <= '9' && p[2] >= '0' && p[2] <= '9'))
        return -1;
    oh = (p[1] - '0') * 10 + (p[2] - '0');
    p += 3;
    if (*p == ':')
        p++;
    if (*p != '\0') {
        if (!(p[0] >= '0' && p[0] <= '9' && p[1] >= '0' && p[1] <= '9') || p[2] != '\0')
            return -1;
        om = (p[0] - '0') * 10 + (p[1] - '0');
    }
    if (oh > 14 || om > 59)
        return -1;
    return t - sign * (oh * 3600LL + om * 60LL);
}

static unsigned days_since(long long now, long long t)
{
    return t > 0 && now > t ? (unsigned)((now - t) / 86400) : 0;
}

/* A path in the home folder as "~/...", anything else as it is; 0, or -1
 * when it is not a plain absolute path that fits. */
static int show_path(const char *home, const char *path, char *out, size_t len)
{
    if (path == NULL || path[0] != '/')
        return -1;
    for (const unsigned char *c = (const unsigned char *)path; *c != '\0'; c++)
        if (*c < 0x20 || *c == 0x7f)
            return -1;
    size_t h = strlen(home);
    int n = strncmp(path, home, h) == 0 && (path[h] == '/' || path[h] == '\0')
                ? snprintf(out, len, "~%s", path + h)
                : snprintf(out, len, "%s", path);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* A remote address with no user or password: scheme://host[:port]/path. */
static int show_uri(const char *uri, char *out, size_t len)
{
    const char *sep = uri != NULL ? strstr(uri, "://") : NULL;
    if (sep == NULL)
        return -1;
    const char *auth = sep + 3;
    const char *slash = strchr(auth, '/');
    const char *at = memchr(auth, '@', slash != NULL ? (size_t)(slash - auth) : strlen(auth));
    const char *host = at != NULL ? at + 1 : auth;
    int n = snprintf(out, len, "%.*s://%s", (int)(sep - uri), uri, host);
    for (const unsigned char *c = (const unsigned char *)out; n > 0 && *c != '\0'; c++)
        if (*c < 0x20 || *c == 0x7f)
            return -1;
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* --- The same disk ----------------------------------------------------------------- */

/* The filesystem's type and source from mountinfo for device dev. */
static int mount_of(const char *root, dev_t dev, char *type, size_t tlen, char *source, size_t slen)
{
    char path[1200];
    snprintf(path, sizeof path, "%s/proc/self/mountinfo", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return -1;
    char line[4096];
    int found = -1;
    while (found < 0 && fgets(line, sizeof line, f) != NULL) {
        unsigned ma, mi;
        char *dash = strstr(line, " - ");
        if (dash == NULL || sscanf(line, "%*s %*s %u:%u", &ma, &mi) != 2 || makedev(ma, mi) != dev)
            continue;
        char t[64], s[1024];
        if (sscanf(dash + 3, "%63s %1023s", t, s) == 2) {
            snprintf(type, tlen, "%s", t);
            snprintf(source, slen, "%s", s);
            found = 0;
        }
    }
    fclose(f);
    return found;
}

/* The disk a block device is on: its sysfs name, through partitions and
 * device-mapper (LUKS, LVM) to what lies beneath. 0, or -1. */
static int disk_of(const char *root, unsigned ma, unsigned mi, char *out, size_t len, int depth)
{
    if (depth > 4)
        return -1;
    char link[1200], real[PATH_MAX];
    snprintf(link, sizeof link, "%s/sys/dev/block/%u:%u", root, ma, mi);
    if (realpath(link, real) == NULL)
        return -1;
    const char *name = strrchr(real, '/');
    if (name == NULL)
        return -1;
    name++;
    /* Device-mapper: the one device beneath it, or not known. */
    char slaves[PATH_MAX + 16];
    snprintf(slaves, sizeof slaves, "%s/slaves", real);
    int nslaves = 0;
    char only[256] = "";
    struct stat st;
    if (stat(slaves, &st) == 0 && S_ISDIR(st.st_mode)) {
        char pattern[PATH_MAX + 32];
        snprintf(pattern, sizeof pattern, "%s/*", slaves);
        glob_t g;
        if (glob(pattern, 0, NULL, &g) == 0) {
            nslaves = (int)g.gl_pathc;
            if (nslaves == 1) {
                char dev[PATH_MAX + 32];
                snprintf(dev, sizeof dev, "%s/dev", g.gl_pathv[0]);
                size_t n;
                char *t = read_file(dev, 64, &n);
                unsigned a, b;
                if (t != NULL && sscanf(t, "%u:%u", &a, &b) == 2)
                    snprintf(only, sizeof only, "%u:%u", a, b);
                free(t);
            }
        }
        globfree(&g);
    }
    if (nslaves > 1)
        return -1;
    if (nslaves == 1) {
        unsigned a, b;
        return sscanf(only, "%u:%u", &a, &b) == 2 ? disk_of(root, a, b, out, len, depth + 1) : -1;
    }
    /* A partition: the disk is the folder above it. */
    char part[PATH_MAX + 16];
    snprintf(part, sizeof part, "%s/partition", real);
    if (exists(part)) {
        char *slash = strrchr(real, '/');
        *slash = '\0';
        const char *disk = strrchr(real, '/');
        if (disk == NULL)
            return -1;
        snprintf(out, len, "%s", disk + 1);
        return 0;
    }
    snprintf(out, len, "%s", name);
    return 0;
}

/* What the filesystem at dev lies on: "zfs:<pool>" or "disk:<name>". */
static int lies_on(const char *root, dev_t dev, char *out, size_t len)
{
    char type[64], source[1024];
    if (mount_of(root, dev, type, sizeof type, source, sizeof source) != 0)
        return -1;
    if (strcmp(type, "zfs") == 0) {
        char *slash = strchr(source, '/');
        if (slash != NULL)
            *slash = '\0';
        snprintf(out, len, "zfs:%s", source);
        return 0;
    }
    if (strncmp(source, "/dev/", 5) != 0)
        return -1;
    char devpath[1200];
    snprintf(devpath, sizeof devpath, "%s%s", root, source);
    struct stat st;
    char disk[256];
    if (stat(devpath, &st) != 0 || !S_ISBLK(st.st_mode)
        || disk_of(root, major(st.st_rdev), minor(st.st_rdev), disk, sizeof disk, 0) != 0)
        return -1;
    snprintf(out, len, "disk:%s", disk);
    return 0;
}

int gaudit_bk_same_disk(const char *root, const char *home, const char *path)
{
    struct stat a, b;
    if (root == NULL || home == NULL || path == NULL || stat(home, &a) != 0 || stat(path, &b) != 0)
        return 2;
    if (a.st_dev == b.st_dev)
        return 1;
    char on_a[300], on_b[300];
    if (lies_on(root, a.st_dev, on_a, sizeof on_a) != 0 || lies_on(root, b.st_dev, on_b, sizeof on_b) != 0)
        return 2;
    return strcmp(on_a, on_b) == 0 ? 1 : 0;
}

/* --- Pika Backup ------------------------------------------------------------------ */

/* A tagged value as serde writes it: a string ("Hourly"), or an object
 * whose one key is the tag ({"Daily": {...}}). */
static const char *tag_of(const gaudit_json *j, int v)
{
    if (gaudit_json_kind_of(j, v) == GAUDIT_JSON_STRING)
        return gaudit_json_string(j, v);
    return gaudit_json_count(j, v) == 1 ? gaudit_json_key_at(j, v, 0) : NULL;
}


static void pika(const char *dir, const char *app, const gaudit_bk_where *w, gaudit_bk_set *sets, unsigned max,
                 unsigned *n, int *more)
{
    char path[1300];
    size_t len = 0;
    snprintf(path, sizeof path, "%s/backup.json", dir);
    char *text = read_file(path, MAX_JSON, &len);
    gaudit_json *cfg = text != NULL ? gaudit_json_parse(text, len) : NULL;
    free(text);
    if (cfg == NULL)
        return;
    snprintf(path, sizeof path, "%s/history.json", dir);
    text = read_file(path, MAX_JSON, &len);
    gaudit_json *hist = text != NULL ? gaudit_json_parse(text, len) : NULL;
    free(text);
    int root = gaudit_json_root(cfg);
    for (size_t i = 0; i < gaudit_json_count(cfg, root); i++) {
        int c = gaudit_json_at(cfg, root, i);
        const char *id = gaudit_json_string(cfg, gaudit_json_get(cfg, c, "id"));
        int repo = gaudit_json_get(cfg, c, "repo");
        const char *type = gaudit_json_string(cfg, gaudit_json_get(cfg, repo, "type"));
        if (id == NULL || type == NULL)
            continue;
        if (*n >= max) {
            *more = 1;
            break;
        }
        gaudit_bk_set *s = &sets[*n];
        memset(s, 0, sizeof *s);
        snprintf(s->tool, sizeof s->tool, "pika");
        snprintf(s->app, sizeof s->app, "%s", app);
        snprintf(s->engine, sizeof s->engine, "borg");
        s->disk = 2;
        if (strcmp(type, "Local") == 0) {
            const char *mount = gaudit_json_string(cfg, gaudit_json_get(cfg, repo, "mount_path"));
            const char *rel = gaudit_json_string(cfg, gaudit_json_get(cfg, repo, "path"));
            char full[1100];
            if (mount != NULL && rel != NULL
                && snprintf(full, sizeof full, "%s/%s", mount, rel) < (int)sizeof full && rel[0] != '/'
                && strstr(rel, "..") == NULL && show_path(w->home, full, s->where, sizeof s->where) == 0) {
                char real[1200];
                snprintf(real, sizeof real, "%s%s", w->root, full);
                s->disk = gaudit_bk_same_disk(w->root, w->home, real);
            }
        } else {
            const char *uri = gaudit_json_string(cfg, gaudit_json_get(cfg, repo, "uri"));
            if (show_uri(uri, s->where, sizeof s->where) != 0)
                s->where[0] = '\0';
            s->disk = 0;  /* another computer */
        }
        int enc = gaudit_json_bool(cfg, gaudit_json_get(cfg, c, "encrypted"));
        s->encrypted = enc < 0 ? 2 : enc;
        int sch = gaudit_json_get(cfg, c, "schedule");
        int on = gaudit_json_bool(cfg, gaudit_json_get(cfg, sch, "enabled"));
        s->scheduled = on < 0 ? 2 : on;
        const char *f = tag_of(cfg, gaudit_json_get(cfg, sch, "frequency"));
        snprintf(s->every, sizeof s->every, "%s",
                 f == NULL                    ? ""
                 : strcmp(f, "Hourly") == 0   ? "hourly"
                 : strcmp(f, "Daily") == 0    ? "daily"
                 : strcmp(f, "Weekly") == 0   ? "weekly"
                 : strcmp(f, "Monthly") == 0  ? "monthly"
                                              : "");
        int bat = gaudit_json_bool(cfg, gaudit_json_get(cfg, gaudit_json_get(cfg, sch, "settings"), "run_on_battery"));
        s->battery = bat < 0 ? 2 : bat;
        /* What it takes in: include, paths from home ("" the home folder
         * itself); exclude, PathPrefix from home and Fnmatch patterns
         * (Pika's own names, "Caches" and the like, say nothing of cloud
         * folders). */
        static char inc[8][512], exc[16][512], pat[16][256];
        unsigned ni = 0, ne = 0, np = 0;
        int ia = gaudit_json_get(cfg, c, "include");
        for (size_t k = 0; k < gaudit_json_count(cfg, ia) && ni < 8; k++) {
            const char *rel = gaudit_json_string(cfg, gaudit_json_at(cfg, ia, k));
            if (rel != NULL && strstr(rel, "..") == NULL
                && snprintf(inc[ni], sizeof inc[0], "%s%s%s", rel[0] == '/' ? "" : w->home,
                            rel[0] == '/' || rel[0] == '\0' ? "" : "/", rel) < (int)sizeof inc[0])
                ni++;
        }
        int ea = gaudit_json_get(cfg, c, "exclude");
        for (size_t k = 0; k < gaudit_json_count(cfg, ea); k++) {
            int e = gaudit_json_at(cfg, ea, k);
            const char *pp = gaudit_json_string(cfg, gaudit_json_get(cfg, e, "PathPrefix"));
            const char *fm = gaudit_json_string(cfg, gaudit_json_get(cfg, e, "Fnmatch"));
            if (pp != NULL && ne < 16 && strstr(pp, "..") == NULL
                && snprintf(exc[ne], sizeof exc[0], "%s%s%s", pp[0] == '/' ? "" : w->home, pp[0] == '/' ? "" : "/",
                            pp) < (int)sizeof exc[0])
                ne++;
            else if (fm != NULL && np < 16 && snprintf(pat[np], sizeof pat[0], "%s", fm) < (int)sizeof pat[0])
                np++;
        }
        gaudit_bk_cloud_cover(w, s, inc, ni, exc, ne, pat, np, 0);
        /* The runs, newest first: the newest one's outcome, the newest success. */
        int runs = gaudit_json_get(hist, gaudit_json_get(hist, gaudit_json_root(hist), id), "run");
        for (size_t r = 0; r < gaudit_json_count(hist, runs); r++) {
            int run = gaudit_json_at(hist, runs, r);
            const char *o = tag_of(hist, gaudit_json_get(hist, run, "outcome"));
            if (o == NULL)
                continue;
            if (s->outcome[0] == '\0')
                snprintf(s->outcome, sizeof s->outcome, "%s",
                         strcmp(o, "Completed") == 0 ? "completed"
                         : strcmp(o, "Failed") == 0  ? "failed"
                         : strcmp(o, "Aborted") == 0 ? "aborted"
                                                     : "");
            long long t = gaudit_bk_time(gaudit_json_string(hist, gaudit_json_get(hist, run, "end")));
            if (strcmp(o, "Completed") == 0 && t > 0) {
                s->last = 1;
                s->last_days = days_since(w->now, t);
                break;
            }
        }
        (*n)++;
    }
    gaudit_json_free(cfg);
    gaudit_json_free(hist);
}

/* --- The primary backup, for the secondary copies ---------------------------------- */

static int same_path(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    while (la > 1 && a[la - 1] == '/')
        la--;
    while (lb > 1 && b[lb - 1] == '/')
        lb--;
    return la == lb && strncmp(a, b, la) == 0;
}

int gaudit_bk_primary_from_pika(const char *backup_json, size_t blen, const char *history_json, size_t hlen,
                                const char *repo, gaudit_bk_primary *p)
{
    gaudit_json *cfg = backup_json != NULL ? gaudit_json_parse(backup_json, blen) : NULL;
    if (cfg == NULL)
        return -1;
    gaudit_json *hist = history_json != NULL ? gaudit_json_parse(history_json, hlen) : NULL;
    int root = gaudit_json_root(cfg);
    for (size_t i = 0; i < gaudit_json_count(cfg, root); i++) {
        int c = gaudit_json_at(cfg, root, i);
        const char *id = gaudit_json_string(cfg, gaudit_json_get(cfg, c, "id"));
        int r = gaudit_json_get(cfg, c, "repo");
        const char *type = gaudit_json_string(cfg, gaudit_json_get(cfg, r, "type"));
        const char *mount = gaudit_json_string(cfg, gaudit_json_get(cfg, r, "mount_path"));
        const char *rel = gaudit_json_string(cfg, gaudit_json_get(cfg, r, "path"));
        char full[1100];
        if (id == NULL || type == NULL || strcmp(type, "Local") != 0 || mount == NULL || rel == NULL
            || snprintf(full, sizeof full, "%s/%s", mount, rel) >= (int)sizeof full || !same_path(full, repo))
            continue;
        int sch = gaudit_json_get(cfg, c, "schedule");
        if (gaudit_json_bool(cfg, gaudit_json_get(cfg, sch, "enabled")) != 1)
            continue;
        const char *f = tag_of(cfg, gaudit_json_get(cfg, sch, "frequency"));
        long long every = f == NULL                   ? 0
                          : strcmp(f, "Hourly") == 0  ? 3600LL
                          : strcmp(f, "Daily") == 0   ? 86400LL
                          : strcmp(f, "Weekly") == 0  ? 7 * 86400LL
                          : strcmp(f, "Monthly") == 0 ? 30 * 86400LL
                                                      : 0;
        if (every == 0)
            continue;
        long long last = 0;
        int runs = gaudit_json_get(hist, gaudit_json_get(hist, gaudit_json_root(hist), id), "run");
        for (size_t k = 0; k < gaudit_json_count(hist, runs); k++) {
            int run = gaudit_json_at(hist, runs, k);
            const char *o = tag_of(hist, gaudit_json_get(hist, run, "outcome"));
            long long t = gaudit_bk_time(gaudit_json_string(hist, gaudit_json_get(hist, run, "end")));
            if (o != NULL && strcmp(o, "Completed") == 0 && t > last)
                last = t;
        }
        /* With two schedules to the one repository, the one due first. */
        long long due = last > 0 ? last + every : 0;
        if (!p->found || due < p->due) {
            p->found = 1;
            p->last = last;
            p->interval = every;
            p->due = due;
        }
    }
    gaudit_json_free(cfg);
    gaudit_json_free(hist);
    return 0;
}

int gaudit_bk_primary_for(const char *home, const char *repo, gaudit_bk_primary *p)
{
    memset(p, 0, sizeof *p);
    if (home == NULL || repo == NULL || repo[0] != '/')
        return -1;
    static const char *const dirs[] = { ".var/app/org.gnome.World.PikaBackup/config/pika-backup",
                                        ".config/pika-backup" };
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        char dir[1100], path[1200];
        snprintf(dir, sizeof dir, "%s/%s", home, dirs[i]);
        size_t blen = 0, hlen = 0;
        snprintf(path, sizeof path, "%s/backup.json", dir);
        char *b = read_file(path, MAX_JSON, &blen);
        if (b == NULL)
            continue;
        snprintf(path, sizeof path, "%s/history.json", dir);
        char *h = read_file(path, MAX_JSON, &hlen);
        (void)gaudit_bk_primary_from_pika(b, blen, h, hlen, repo, p);
        free(b);
        free(h);
    }
    return 0;
}

int gaudit_bk_primary_near(const gaudit_bk_primary *p, long long now)
{
    if (!p->found)
        return 0;
    /* Pika runs a daily or weekly backup at a time of day, not exactly an
     * interval after the last, so the margin before grows with it: a
     * quarter of an hour, and an eighth of the interval besides. */
    long long before = 15 * 60 + p->interval / 8;
    long long after = 60 * 60;
    return now >= p->due - before && now <= p->due + after;
}

/* --- Cloud folders in a backup ------------------------------------ */

unsigned gaudit_bk_cloud_dirs(const char *home, char dirs[][512], unsigned max)
{
    static gaudit_cloud_findings f;
    gaudit_cloud_where cw = { .home = home, .mounts = NULL, .root = "" };
    unsigned n = 0;
    if (gaudit_cloud_find(&cw, &f) != 0)
        return 0;
    size_t hl = strlen(home);
    /* The gathering folder first: what lies in it is covered by it. */
    const char *cand[GAUDIT_CLOUD_MAX + 1];
    unsigned nc = 0;
    if (f.gathering[0] == '/')
        cand[nc++] = f.gathering;
    for (unsigned i = 0; i < f.n && nc < GAUDIT_CLOUD_MAX + 1; i++)
        if (f.f[i].path[0] == '/')
            cand[nc++] = f.f[i].path;
    for (unsigned i = 0; i < nc && n < max; i++) {
        const char *p = cand[i];
        size_t pl = strlen(p);
        if (pl <= hl + 1 || strncmp(p, home, hl) != 0 || p[hl] != '/' || pl >= 512)
            continue;
        int inside = 0;
        for (unsigned k = 0; k < n && !inside; k++) {
            size_t kl = strlen(dirs[k]);
            inside = strncmp(p, dirs[k], kl) == 0 && (p[kl] == '/' || p[kl] == '\0');
        }
        if (!inside)
            memcpy(dirs[n++], p, pl + 1);
    }
    return n;
}

/* Whether path is a, or lies under b. */
static int under(const char *path, const char *b)
{
    size_t bl = strlen(b);
    while (bl > 1 && b[bl - 1] == '/')
        bl--;
    return strncmp(path, b, bl) == 0 && (path[bl] == '\0' || path[bl] == '/');
}

/* The cloud folders a backup takes in: under one of its sources, not
 * under one it leaves out, not matched by one of its patterns (against
 * the path from home, and the folder's own name); with skip_mounts, not
 * on another filesystem than home (borg --one-file-system). */
void gaudit_bk_cloud_cover(const gaudit_bk_where *w, gaudit_bk_set *s, char inc[][512], unsigned n_inc,
                           char exc[][512], unsigned n_exc, char pat[][256], unsigned n_pat, int skip_mounts)
{
    struct stat hs;
    int have_home = skip_mounts && stat(w->home, &hs) == 0;
    for (unsigned i = 0; i < w->n_cloud_dirs && s->n_cloud < GAUDIT_BK_CLOUD_MAX; i++) {
        const char *d = w->cloud_dirs[i];
        int in = 0, out = 0;
        for (unsigned k = 0; k < n_inc && !in; k++)
            in = under(d, inc[k]);
        for (unsigned k = 0; k < n_exc && !out; k++)
            out = under(d, exc[k]);
        const char *rel = d + strlen(w->home) + (d[strlen(w->home)] == '/' ? 1 : 0);
        const char *base = strrchr(d, '/') ? strrchr(d, '/') + 1 : d;
        char under_it[520];
        snprintf(under_it, sizeof under_it, "%s/x", d + 1);
        for (unsigned k = 0; k < n_pat && !out; k++)
            out = fnmatch(pat[k], rel, 0) == 0 || fnmatch(pat[k], base, 0) == 0 || fnmatch(pat[k], d + 1, 0) == 0
                  || fnmatch(pat[k], under_it, 0) == 0;
        if (in && !out && have_home) {
            struct stat ds;
            out = stat(d, &ds) != 0 || ds.st_dev != hs.st_dev;
        }
        if (in && !out && show_path(w->home, d, s->cloud[s->n_cloud], sizeof s->cloud[0]) == 0)
            s->n_cloud++;
    }
    /* Mounts: a network one taken in; a local one skipped by a backup that
     * stays within a filesystem. */
    for (int kind = 0; kind < 2; kind++) {
        unsigned nd = kind == 0 ? w->n_net_dirs : w->n_disk_dirs;
        for (unsigned i = 0; i < nd; i++) {
            const char *d = kind == 0 ? w->net_dirs[i] : w->disk_dirs[i];
            int in = 0, out = 0;
            for (unsigned k = 0; k < n_inc && !in; k++)
                in = under(d, inc[k]);
            for (unsigned k = 0; k < n_exc && !out; k++)
                out = under(d, exc[k]);
            const char *rel = d + strlen(w->home) + (d[strlen(w->home)] == '/' ? 1 : 0);
            const char *base = strrchr(d, '/') ? strrchr(d, '/') + 1 : d;
            char under_it[520];
            snprintf(under_it, sizeof under_it, "%s/x", d + 1);
            for (unsigned k = 0; k < n_pat && !out; k++)
                out = fnmatch(pat[k], rel, 0) == 0 || fnmatch(pat[k], base, 0) == 0 || fnmatch(pat[k], d + 1, 0) == 0
                      || fnmatch(pat[k], under_it, 0) == 0;
            if (!in || out)
                continue;
            if (kind == 0 && !skip_mounts && s->n_net < GAUDIT_BK_CLOUD_MAX
                && show_path(w->home, d, s->net[s->n_net], sizeof s->net[0]) == 0)
                s->n_net++;
            else if (kind == 1 && skip_mounts && s->n_skipped < GAUDIT_BK_CLOUD_MAX
                     && show_path(w->home, d, s->skipped[s->n_skipped], sizeof s->skipped[0]) == 0)
                s->n_skipped++;
        }
    }
}

static void octal_unescape(char *s)
{
    char *w = s;
    for (char *r = s; *r; r++) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '3' && r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 3;
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
}

static int one_of_types(const char *t, const char *const *list)
{
    for (; *list; list++)
        if (strcmp(t, *list) == 0)
            return 1;
    return 0;
}

void gaudit_bk_home_mounts(const char *home, const char *mountinfo, char net[][512], unsigned *n_net,
                           char disk[][512], unsigned *n_disk, unsigned max)
{
    static const char *const net_types[] = { "nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "sshfs", "davfs",
                                              "fuse.davfs2", "fuse.s3fs", "fuse.gcsfuse", "9p", "glusterfs",
                                              "fuse.glusterfs", "ceph", "afs", NULL };
    static const char *const disk_types[] = { "ext2", "ext3", "ext4", "btrfs", "xfs", "zfs", "f2fs", "jfs", "reiserfs",
                                               "vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk", "hfsplus",
                                               "udf", "bcachefs", NULL };
    *n_net = *n_disk = 0;
    size_t len = 0;
    char *text = read_file(mountinfo ? mountinfo : "/proc/self/mountinfo", 1 << 20, &len);
    if (text == NULL)
        return;
    size_t hl = strlen(home);
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *sep = strstr(line, " - ");
        if (sep == NULL)
            continue;
        *sep = '\0';
        char *f[6] = { 0 }, *fs = NULL;
        int i = 0;
        for (char *t = strtok_r(line, " ", &fs); t && i < 6; t = strtok_r(NULL, " ", &fs))
            f[i++] = t;
        char *ts = NULL, *type = strtok_r(sep + 3, " ", &ts);
        if (i < 5 || type == NULL)
            continue;
        char *mp = f[4];
        octal_unescape(mp);
        size_t ml = strlen(mp);
        if (ml <= hl + 1 || ml >= 512 || strncmp(mp, home, hl) != 0 || mp[hl] != '/')
            continue;
        if (one_of_types(type, net_types) && *n_net < max)
            memcpy(net[(*n_net)++], mp, ml + 1);
        else if (one_of_types(type, disk_types) && *n_disk < max)
            memcpy(disk[(*n_disk)++], mp, ml + 1);
    }
    free(text);
}

int gaudit_bk_format_mount(unsigned set, const char *path, int skipped, char *buf, size_t len)
{
    if (set >= GAUDIT_BK_SETS_MAX || path == NULL || path[0] == '\0' || strchr(path, '"') || strchr(path, '\\')
        || strchr(path, '\n'))
        return -1;
    int n = snprintf(buf, len, "(bk-mount (set %u) (path \"%s\") (kind \"%s\"))\n", set, path,
                     skipped ? "skipped" : "net");
    return n < 0 || (size_t)n >= len ? -1 : 0;
}

int gaudit_bk_parse_mount(const char *line, unsigned *set, char *path, size_t len, int *skipped)
{
    unsigned s;
    char p[192], k[10];
    int used = 0;
    if (sscanf(line, "(bk-mount (set %u) (path \"%191[^\"\\]\") (kind \"%9[a-z]\"))%n", &s, p, k, &used) != 3
        || line[used] != '\0' || s >= GAUDIT_BK_SETS_MAX || (p[0] != '~' && p[0] != '/')
        || (strcmp(k, "net") != 0 && strcmp(k, "skipped") != 0))
        return -1;
    for (const unsigned char *c = (const unsigned char *)p; *c; c++)
        if (*c < 0x20)
            return -1;
    if (set)
        *set = s;
    if (skipped)
        *skipped = strcmp(k, "skipped") == 0;
    if (path && snprintf(path, len, "%s", p) >= (int)len)
        return -1;
    return 0;
}

int gaudit_bk_format_cloud(unsigned set, const char *path, char *buf, size_t len)
{
    if (set >= GAUDIT_BK_SETS_MAX || path == NULL || path[0] == '\0' || strchr(path, '"') || strchr(path, '\\')
        || strchr(path, '\n'))
        return -1;
    int n = snprintf(buf, len, "(bk-cloud (set %u) (path \"%s\"))\n", set, path);
    return n < 0 || (size_t)n >= len ? -1 : 0;
}

int gaudit_bk_parse_cloud(const char *line, unsigned *set, char *path, size_t len)
{
    unsigned s;
    char p[192];
    int used = 0;
    if (sscanf(line, "(bk-cloud (set %u) (path \"%191[^\"\\]\"))%n", &s, p, &used) != 2 || line[used] != '\0'
        || s >= GAUDIT_BK_SETS_MAX || (p[0] != '~' && p[0] != '/'))
        return -1;
    for (const unsigned char *c = (const unsigned char *)p; *c; c++)
        if (*c < 0x20)
            return -1;
    if (set)
        *set = s;
    if (path && snprintf(path, len, "%s", p) >= (int)len)
        return -1;
    return 0;
}

/* --- Deja Dup ----------------------------------------------------------------------- */

/* A key's value in a GLib keyfile's group, as written: 0, or -1. */
static int keyfile_get(const char *text, const char *group, const char *key, char *out, size_t len)
{
    int in = 0;
    size_t kl = strlen(key);
    for (const char *line = text; line != NULL && *line != '\0';) {
        const char *end = strchr(line, '\n');
        size_t n = end != NULL ? (size_t)(end - line) : strlen(line);
        if (n > 0 && line[0] == '[')
            in = n == strlen(group) + 2 && strncmp(line + 1, group, n - 2) == 0 && line[n - 1] == ']';
        else if (in && n > kl && strncmp(line, key, kl) == 0 && line[kl] == '=') {
            int r = snprintf(out, len, "%.*s", (int)(n - kl - 1), line + kl + 1);
            return r >= 0 && (size_t)r < len ? 0 : -1;
        }
        line = end != NULL ? end + 1 : line + n;
    }
    return -1;
}

/* A GVariant text string ('...' or "...", with \ escapes) into out. */
static int gv_string(const char *v, char *out, size_t len)
{
    char q = v[0];
    if (q != '\'' && q != '"')
        return -1;
    size_t o = 0;
    const char *p = v + 1;
    for (; *p != '\0' && *p != q; p++) {
        char c = *p;
        if (c == '\\') {
            p++;
            if (*p == '\0')
                return -1;
            c = *p == 'n' ? '\n' : *p == 't' ? '\t' : *p;
        }
        if (o + 1 >= len)
            return -1;
        out[o++] = c;
    }
    if (*p != q || p[1] != '\0')
        return -1;
    out[o] = '\0';
    return 0;
}

typedef struct {
    char backend[16], tool[16], last[64], folder[1024], drive[64];
    int periodic, period;
    char include[1100], exclude[1100];   /* GVariant text of string arrays; "" not read */
} deja_settings;

/* A GVariant text array of strings, "['$HOME', '/x']", each one as a
 * path: $HOME (and $HOME/...) and ~/... under home, absolute as it is,
 * relative from home; Deja Dup's other words ($TRASH, $DOWNLOAD ...) are
 * left out, since they are never a cloud folder. Their number. */
static unsigned gv_paths(const char *text, const char *home, char out[][512], unsigned max)
{
    unsigned n = 0;
    for (const char *p = text; *p && n < max;) {
        if (*p != '\'' && *p != '"') {
            p++;
            continue;
        }
        char q = *p++, v[512];
        size_t o = 0;
        while (*p && *p != q) {
            if (*p == '\\' && p[1])
                p++;
            if (o + 1 < sizeof v)
                v[o++] = *p;
            p++;
        }
        v[o] = '\0';
        if (*p == q)
            p++;
        const char *rest = NULL;
        if (strncmp(v, "$HOME", 5) == 0 && (v[5] == '\0' || v[5] == '/'))
            rest = v + 5;
        else if (v[0] == '~' && (v[1] == '\0' || v[1] == '/'))
            rest = v + 1;
        int r;
        if (rest != NULL)
            r = snprintf(out[n], 512, "%s%s", home, rest);
        else if (v[0] == '/')
            r = snprintf(out[n], 512, "%s", v);
        else if (v[0] != '$' && v[0] != '\0')
            r = snprintf(out[n], 512, "%s/%s", home, v);
        else
            continue;
        if (r > 0 && r < 512 && strstr(out[n], "..") == NULL)
            n++;
    }
    return n;
}

static void deja_set(const deja_settings *d, const char *app, const gaudit_bk_where *w, gaudit_bk_set *sets,
                     unsigned max, unsigned *n, int *more)
{
    /* Never set up: no backup made and no schedule. */
    if (d->last[0] == '\0' && !d->periodic)
        return;
    if (*n >= max) {
        *more = 1;
        return;
    }
    gaudit_bk_set *s = &sets[*n];
    memset(s, 0, sizeof *s);
    snprintf(s->tool, sizeof s->tool, "dejadup");
    snprintf(s->app, sizeof s->app, "%s", app);
    snprintf(s->engine, sizeof s->engine, "%s",
             strcmp(d->tool, "duplicity") == 0 ? "duplicity" : strcmp(d->tool, "restic") == 0 ? "restic" : "");
    s->disk = 2;
    if (strcmp(d->backend, "local") == 0) {
        if (show_path(w->home, d->folder, s->where, sizeof s->where) == 0) {
            char real[1200];
            snprintf(real, sizeof real, "%s%s", w->root, d->folder);
            s->disk = gaudit_bk_same_disk(w->root, w->home, real);
        }
    } else if (strcmp(d->backend, "drive") == 0) {
        snprintf(s->drive, sizeof s->drive, "%s", d->drive);
        s->disk = 0;  /* a removable drive */
    } else if (strcmp(d->backend, "remote") == 0 || strcmp(d->backend, "google") == 0
               || strcmp(d->backend, "microsoft") == 0 || strcmp(d->backend, "rclone") == 0) {
        s->disk = 0;  /* another computer, or a cloud service */
        snprintf(s->where, sizeof s->where, "%s", d->backend);
    }
    s->scheduled = d->periodic ? 1 : 0;
    if (d->periodic) {
        snprintf(s->every, sizeof s->every, "days");
        s->every_days = d->period > 0 && d->period < 1000 ? (unsigned)d->period : 7;
    }
    s->battery = 2;
    s->encrypted = 2;
    if (d->include[0] != '\0') {
        static char inc[8][512], exc[16][512];
        unsigned ni = gv_paths(d->include, w->home, inc, 8);
        unsigned ne = gv_paths(d->exclude, w->home, exc, 16);
        gaudit_bk_cloud_cover(w, s, inc, ni, exc, ne, NULL, 0, 0);
    }
    long long t = gaudit_bk_time(d->last);
    if (t > 0) {
        s->last = 1;
        s->last_days = days_since(w->now, t);
    }
    (*n)++;
}

static void deja_keyfile(const char *path, const gaudit_bk_where *w, gaudit_bk_set *sets, unsigned max,
                         unsigned *n, int *more)
{
    char *text = read_file(path, MAX_KEYFILE, NULL);
    if (text == NULL)
        return;
    /* Deja Dup's defaults where the key is not set. */
    deja_settings d = { "auto", "unset", "", "", "", 0, 7, "['$HOME']", "['$TRASH', '$DOWNLOAD']" };
    char raw[1100];
    if (keyfile_get(text, "org/gnome/deja-dup", "include-list", raw, sizeof raw) == 0)
        snprintf(d.include, sizeof d.include, "%s", raw);
    if (keyfile_get(text, "org/gnome/deja-dup", "exclude-list", raw, sizeof raw) == 0)
        snprintf(d.exclude, sizeof d.exclude, "%s", raw);
    if (keyfile_get(text, "org/gnome/deja-dup", "backend", raw, sizeof raw) == 0)
        gv_string(raw, d.backend, sizeof d.backend);
    if (keyfile_get(text, "org/gnome/deja-dup", "tool", raw, sizeof raw) == 0)
        gv_string(raw, d.tool, sizeof d.tool);
    if (keyfile_get(text, "org/gnome/deja-dup", "last-backup", raw, sizeof raw) == 0)
        gv_string(raw, d.last, sizeof d.last);
    if (keyfile_get(text, "org/gnome/deja-dup", "periodic", raw, sizeof raw) == 0)
        d.periodic = strcmp(raw, "true") == 0;
    if (keyfile_get(text, "org/gnome/deja-dup", "periodic-period", raw, sizeof raw) == 0)
        d.period = atoi(raw);
    if (keyfile_get(text, "org/gnome/deja-dup/local", "folder", raw, sizeof raw) == 0)
        gv_string(raw, d.folder, sizeof d.folder);
    if (keyfile_get(text, "org/gnome/deja-dup/drive", "name", raw, sizeof raw) == 0)
        gv_string(raw, d.drive, sizeof d.drive);
    free(text);
    deja_set(&d, "flatpak", w, sets, max, n, more);
}

static void deja_dconf(const char *path, const gaudit_bk_where *w, gaudit_bk_set *sets, unsigned max,
                       unsigned *n, int *more)
{
    /* The lists are arrays, which the dconf reader does not read: their
     * cloud folders are not known, include "" leaves them out. */
    deja_settings d = { "auto", "unset", "", "", "", 0, 7, "", "" };
    if (gaudit_dconf_string(path, "/org/gnome/deja-dup/backend", d.backend, sizeof d.backend) == GAUDIT_DCONF_BAD
        || gaudit_dconf_string(path, "/org/gnome/deja-dup/tool", d.tool, sizeof d.tool) == GAUDIT_DCONF_BAD
        || gaudit_dconf_string(path, "/org/gnome/deja-dup/last-backup", d.last, sizeof d.last) == GAUDIT_DCONF_BAD
        || gaudit_dconf_bool(path, "/org/gnome/deja-dup/periodic", &d.periodic) == GAUDIT_DCONF_BAD
        || gaudit_dconf_int32(path, "/org/gnome/deja-dup/periodic-period", &d.period) == GAUDIT_DCONF_BAD
        || gaudit_dconf_string(path, "/org/gnome/deja-dup/local/folder", d.folder, sizeof d.folder) == GAUDIT_DCONF_BAD
        || gaudit_dconf_string(path, "/org/gnome/deja-dup/drive/name", d.drive, sizeof d.drive) == GAUDIT_DCONF_BAD)
        return;
    deja_set(&d, "package", w, sets, max, n, more);
}

/* --- The program's own -------------------------------------------------------------- */

static int pretended(const gaudit_bk_where *w, const char *id);

static void own_set(const gaudit_bk_where *w, gaudit_bk_set *sets, unsigned max, unsigned *n, int *more)
{
    /* With the graphical programs pretended away, the program's own
     * backup goes too: it is the fourth choice beside them. */
    if (pretended(w, "gaudit"))
        return;
    char dir[1300];
    snprintf(dir, sizeof dir, "%s/.config/systemd/user", w->home);
    gaudit_bk_own o;
    if (gaudit_bk_own_find(dir, &o) != 0 || (o.state != 1 && o.state != 2))
        return;
    if (*n >= max) {
        *more = 1;
        return;
    }
    gaudit_bk_set *s = &sets[*n];
    memset(s, 0, sizeof *s);
    snprintf(s->tool, sizeof s->tool, "gaudit");
    snprintf(s->app, sizeof s->app, "gaudit");
    snprintf(s->engine, sizeof s->engine, "borg");
    if (show_path(w->home, o.repo, s->where, sizeof s->where) != 0)
        s->where[0] = '\0';
    char real[1200];
    snprintf(real, sizeof real, "%s%s", w->root, o.repo);
    s->disk = gaudit_bk_same_disk(w->root, w->home, real);
    s->scheduled = o.state == 1 ? 1 : 0;
    snprintf(s->every, sizeof s->every, "%s", gaudit_bk_every_id(o.every));
    s->battery = 0;   /* ConditionACPower */
    s->encrypted = 1;
    long long t = gaudit_bk_own_last(w->home, o.repo);
    if (t > 0) {
        s->last = 1;
        s->last_days = days_since(w->now, t);
    }
    gaudit_bk_own_outcome(w->home, s->outcome, sizeof s->outcome);
    /* The home folder, within its own filesystem (--one-file-system), less
     * what its exclusion file leaves out (pp: lines). */
    static char inc[1][512], exc[32][512];
    unsigned ne = 0;
    snprintf(inc[0], sizeof inc[0], "%s", w->home);
    char xpath[1300];
    snprintf(xpath, sizeof xpath, "%s/" GAUDIT_BK_OWN_EXCLUDE, w->home);
    char *xtext = o.exclude_file ? read_file(xpath, 65536, NULL) : NULL;
    for (char *line = xtext; line != NULL && *line && ne < 32;) {
        char *end = strchr(line, '\n');
        size_t ll = end ? (size_t)(end - line) : strlen(line);
        if (ll > 4 && ll < 512 && strncmp(line, "pp:/", 4) == 0) {
            memcpy(exc[ne], line + 3, ll - 3);
            exc[ne++][ll - 3] = '\0';
        }
        line = end ? end + 1 : line + ll;
    }
    free(xtext);
    gaudit_bk_cloud_cover(w, s, inc, 1, exc, ne, NULL, 0, 1);
    (*n)++;
}

void gaudit_bk_own_state(const gaudit_bk_where *w, gaudit_bk_own_line *out)
{
    memset(out, 0, sizeof *out);
    char dir[1300];
    snprintf(dir, sizeof dir, "%s/.config/systemd/user", w->home);
    gaudit_bk_own o;
    if (gaudit_bk_own_find(dir, &o) == 0) {
        out->state = o.state;
        if (o.state == 1 || o.state == 2) {
            snprintf(out->repo, sizeof out->repo, "%s", o.repo);
            snprintf(out->every, sizeof out->every, "%s", gaudit_bk_every_id(o.every));
            snprintf(out->keep, sizeof out->keep, "%s", gaudit_bk_keep_id(o.keep));
        }
    }
    snprintf(dir, sizeof dir, "%s/usr/bin/borg", w->root);
    out->borg = exists(dir) && !pretended(w, "borg");
    snprintf(dir, sizeof dir, "%s/usr/bin/secret-tool", w->root);
    out->keyring = exists(dir);
}

/* --- Together ---------------------------------------------------------------------- */

static const struct {
    const char *id, *flatpak, *bin;
} known_tools[] = {
    { "pika", "org.gnome.World.PikaBackup", "/usr/bin/pika-backup" },
    { "dejadup", "org.gnome.DejaDup", "/usr/bin/deja-dup" },
    { "vorta", "com.borgbase.Vorta", "/usr/bin/vorta" },
    { "backintime", NULL, "/usr/bin/backintime-qt" },
    /* Both with rsync. luckyBackup's backups are not read, as Back In
     * Time's are not. Timeshift saves the system and leaves the home folder
     * out unless set to take it in: never counted as a backup of the files. */
    { "luckybackup", NULL, "/usr/bin/luckybackup" },
    { "timeshift", NULL, "/usr/bin/timeshift" },
};

/* The backup solutions, by the program they run. */
static const struct {
    const char *id, *bin;
} known_engines[] = {
    { "borg", "/usr/bin/borg" },
    { "restic", "/usr/bin/restic" },
    { "duplicity", "/usr/bin/duplicity" },
};

static int listed(const char *list, const char *id)
{
    size_t n = strlen(id);
    for (const char *p = list; p != NULL && *p != '\0';) {
        const char *end = strchr(p, ',');
        size_t len = end != NULL ? (size_t)(end - p) : strlen(p);
        if (len == n && strncmp(p, id, n) == 0)
            return 1;
        p = end != NULL ? end + 1 : p + len;
    }
    return 0;
}

/* Developer builds: an id taken as not installed, by itself or by its
 * group: backup-frontends (the graphical programs and the program's own
 * backup, "gaudit"), backup-engines (the solutions), backup (both). */
static int pretended(const gaudit_bk_where *w, const char *id)
{
    if (w->pretend == NULL || w->pretend[0] == '\0')
        return 0;
    if (listed(w->pretend, id) || listed(w->pretend, "backup"))
        return 1;
    for (size_t i = 0; i < sizeof known_engines / sizeof known_engines[0]; i++)
        if (strcmp(id, known_engines[i].id) == 0)
            return listed(w->pretend, "backup-engines");
    return listed(w->pretend, "backup-frontends");
}

/* 1 Flatpak, 2 package, 0 not installed. */
static int installed(const gaudit_bk_where *w, size_t i)
{
    char path[1300];
    if (pretended(w, known_tools[i].id))
        return 0;
    if (known_tools[i].flatpak != NULL) {
        snprintf(path, sizeof path, "%s/var/lib/flatpak/app/%s", w->root, known_tools[i].flatpak);
        if (exists(path))
            return 1;
        snprintf(path, sizeof path, "%s/.local/share/flatpak/app/%s", w->home, known_tools[i].flatpak);
        if (exists(path))
            return 1;
    }
    snprintf(path, sizeof path, "%s%s", w->root, known_tools[i].bin);
    return exists(path) ? 2 : 0;
}

int gaudit_bk_find(const gaudit_bk_where *w, gaudit_bk_set *sets, unsigned max, unsigned *n_sets, int *more,
                   gaudit_bk_tool *tools, unsigned *n_tools)
{
    if (w == NULL || w->root == NULL || w->home == NULL || w->home[0] != '/' || n_sets == NULL || more == NULL
        || n_tools == NULL)
        return -1;
    *n_sets = 0;
    *more = 0;
    *n_tools = 0;
    int how[sizeof known_tools / sizeof known_tools[0]];
    for (size_t i = 0; i < sizeof known_tools / sizeof known_tools[0]; i++) {
        how[i] = installed(w, i);
        if (how[i] != 0 && *n_tools < 8) {
            snprintf(tools[*n_tools].id, sizeof tools[*n_tools].id, "%s", known_tools[i].id);
            snprintf(tools[*n_tools].how, sizeof tools[*n_tools].how, "%s", how[i] == 1 ? "flatpak" : "package");
            (*n_tools)++;
        }
    }
    char dir[1300];
    /* Only what is set up for a front end that is installed: settings left
     * from one removed are not a backup the user has now. */
    if (how[0] != 0) {
        snprintf(dir, sizeof dir, "%s/.var/app/org.gnome.World.PikaBackup/config/pika-backup", w->home);
        pika(dir, "flatpak", w, sets, max, n_sets, more);
        snprintf(dir, sizeof dir, "%s/.config/pika-backup", w->home);
        pika(dir, "package", w, sets, max, n_sets, more);
    }
    if (how[1] != 0) {
        snprintf(dir, sizeof dir, "%s/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile", w->home);
        deja_keyfile(dir, w, sets, max, n_sets, more);
        char bin[1300];
        snprintf(bin, sizeof bin, "%s%s", w->root, known_tools[1].bin);
        if (exists(bin) && how[1] == 2) {
            snprintf(dir, sizeof dir, "%s/.config/dconf/user", w->home);
            deja_dconf(dir, w, sets, max, n_sets, more);
        }
    }
    own_set(w, sets, max, n_sets, more);
    return 0;
}

int gaudit_bk_engines(const gaudit_bk_where *w, gaudit_bk_engine_line *out, unsigned *n)
{
    if (w == NULL || w->root == NULL || n == NULL)
        return -1;
    *n = 0;
    for (size_t i = 0; i < sizeof known_engines / sizeof known_engines[0]; i++) {
        char path[1300];
        snprintf(path, sizeof path, "%s%s", w->root, known_engines[i].bin);
        if (!pretended(w, known_engines[i].id) && exists(path) && *n < GAUDIT_BK_ENGINES_MAX)
            snprintf(out[(*n)++].id, sizeof out[0].id, "%s", known_engines[i].id);
    }
    return 0;
}

/* --- The lines ------------------------------------------------------------------------- */

static int done(int n, size_t len)
{
    return n > 0 && (size_t)n < len ? 0 : -1;
}

static int one_line(const char *line, char *copy)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    return 0;
}

static int one_of(const char *s, const char *const *words)
{
    for (; *words != NULL; words++)
        if (strcmp(s, *words) == 0)
            return 1;
    return 0;
}

static const char *const tools_ok[] = { "pika", "dejadup", "vorta", "gaudit", NULL };
static const char *const apps_ok[] = { "flatpak", "package", "gaudit", NULL };
static const char *const front_apps_ok[] = { "flatpak", "package", NULL };
static const char *const engines_ok[] = { "borg", "duplicity", "restic", "", NULL };
static const char *const every_ok[] = { "hourly", "daily", "weekly", "monthly", "days", "", NULL };
static const char *const outcomes_ok[] = { "completed", "failed", "aborted", "", NULL };
static const char *const front_ok[] = { "pika", "dejadup", "vorta", "backintime", "luckybackup", "timeshift", NULL };

static int plain(const char *s)
{
    for (const unsigned char *c = (const unsigned char *)s; *c != '\0'; c++)
        if (*c < 0x20 || *c == 0x7f)
            return 0;
    return 1;
}

static int set_ok(const gaudit_bk_set *s)
{
    return one_of(s->tool, tools_ok) && one_of(s->app, apps_ok) && one_of(s->engine, engines_ok)
           && one_of(s->every, every_ok) && one_of(s->outcome, outcomes_ok) && plain(s->where) && plain(s->drive)
           && s->disk >= 0 && s->disk <= 2 && s->scheduled >= 0 && s->scheduled <= 2 && s->battery >= 0
           && s->battery <= 2 && s->encrypted >= 0 && s->encrypted <= 2 && (s->last == 0 || s->last == 1)
           && s->last_days <= 100000 && s->every_days <= 1000;
}

int gaudit_bk_format_set(const gaudit_bk_set *s, char *buf, size_t len)
{
    char where[sizeof s->where * 2 + 3], drive[sizeof s->drive * 2 + 3];
    if (!set_ok(s) || gaudit_probe_quote(where, sizeof where, s->where) != 0
        || gaudit_probe_quote(drive, sizeof drive, s->drive) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(bk-set (tool \"%s\") (app \"%s\") (engine \"%s\") (where %s) (drive %s) (disk %d)"
                         " (scheduled %d) (every \"%s\") (every-days %u) (battery %d) (encrypted %d) (last %d)"
                         " (last-days %u) (outcome \"%s\"))\n",
                         s->tool, s->app, s->engine, where, drive, s->disk, s->scheduled, s->every, s->every_days,
                         s->battery, s->encrypted, s->last, s->last_days, s->outcome),
                len);
}

int gaudit_bk_parse_set(const char *line, gaudit_bk_set *out)
{
    char copy[MAX_LINE];
    gaudit_bk_set s = { 0 };
    long long v[8];
    const gaudit_sexpr_field f[] = {
        { .key = "tool", .text = s.tool, .text_len = sizeof s.tool },
        { .key = "app", .text = s.app, .text_len = sizeof s.app },
        { .key = "engine", .text = s.engine, .text_len = sizeof s.engine },
        { .key = "where", .text = s.where, .text_len = sizeof s.where },
        { .key = "drive", .text = s.drive, .text_len = sizeof s.drive },
        { .key = "disk", .value = &v[0], .max = 2 },
        { .key = "scheduled", .value = &v[1], .max = 2 },
        { .key = "every", .text = s.every, .text_len = sizeof s.every },
        { .key = "every-days", .value = &v[2], .max = 1000 },
        { .key = "battery", .value = &v[3], .max = 2 },
        { .key = "encrypted", .value = &v[4], .max = 2 },
        { .key = "last", .value = &v[5], .max = 1 },
        { .key = "last-days", .value = &v[6], .max = 100000 },
        { .key = "outcome", .text = s.outcome, .text_len = sizeof s.outcome },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-set", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    s.disk = (int)v[0];
    s.scheduled = (int)v[1];
    s.every_days = (unsigned)v[2];
    s.battery = (int)v[3];
    s.encrypted = (int)v[4];
    s.last = (int)v[5];
    s.last_days = (unsigned)v[6];
    if (!set_ok(&s))
        return -1;
    if (out != NULL)
        *out = s;
    return 0;
}

int gaudit_bk_format_tool(const gaudit_bk_tool *t, char *buf, size_t len)
{
    if (!one_of(t->id, front_ok) || !one_of(t->how, front_apps_ok))
        return -1;
    return done(snprintf(buf, len, "(bk-tool (id \"%s\") (how \"%s\"))\n", t->id, t->how), len);
}

int gaudit_bk_parse_tool(const char *line, gaudit_bk_tool *out)
{
    char copy[MAX_LINE];
    gaudit_bk_tool t = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = t.id, .text_len = sizeof t.id },
        { .key = "how", .text = t.how, .text_len = sizeof t.how },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-tool", f, 2) != 0 || !one_of(t.id, front_ok)
        || !one_of(t.how, front_apps_ok))
        return -1;
    if (out != NULL)
        *out = t;
    return 0;
}

static const char *const installed_engines_ok[] = { "borg", "duplicity", "restic", NULL };

int gaudit_bk_format_engine(const gaudit_bk_engine_line *e, char *buf, size_t len)
{
    if (!one_of(e->id, installed_engines_ok))
        return -1;
    return done(snprintf(buf, len, "(bk-engine (id \"%s\"))\n", e->id), len);
}

int gaudit_bk_parse_engine(const char *line, gaudit_bk_engine_line *out)
{
    char copy[MAX_LINE];
    gaudit_bk_engine_line e = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = e.id, .text_len = sizeof e.id },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-engine", f, 1) != 0
        || !one_of(e.id, installed_engines_ok))
        return -1;
    if (out != NULL)
        *out = e;
    return 0;
}

/* An autostart entry: 1 it starts and its Exec runs want, 0 it is
 * switched off (Hidden, X-GNOME-Autostart-enabled=false), 2 another
 * program or not read; -1 there is none. */
static int autostart(const char *path, const char *want)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return errno == ENOENT ? -1 : 2;
    size_t len = 0;
    char *text = read_file(path, 65536, &len);
    if (text == NULL)
        return 2;
    int runs = 0, off = 0;
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        size_t n = strlen(line);
        if (n > 0 && line[n - 1] == '\r')
            line[n - 1] = '\0';
        if (strncmp(line, "Exec=", 5) == 0)
            runs = strstr(line + 5, want) != NULL;
        else if (strcmp(line, "Hidden=true") == 0 || strcmp(line, "X-GNOME-Autostart-enabled=false") == 0)
            off = 1;
    }
    free(text);
    return off ? 0 : runs ? 1 : 2;
}

int gaudit_bk_pika_login(const gaudit_bk_where *w, const char *app)
{
    char path[1300];
    if (w == NULL || w->root == NULL || w->home == NULL || app == NULL)
        return 2;
    if (strcmp(app, "flatpak") == 0) {
        snprintf(path, sizeof path, "%s/.config/autostart/org.gnome.World.PikaBackup.desktop", w->home);
        int a = autostart(path, "pika-backup-monitor");
        return a < 0 ? 0 : a;
    }
    if (strcmp(app, "package") != 0)
        return 2;
    snprintf(path, sizeof path, "%s/.config/autostart/org.gnome.World.PikaBackup.Monitor.desktop", w->home);
    if (autostart(path, "pika-backup-monitor") == 0)
        return 0;
    snprintf(path, sizeof path, "%s/etc/xdg/autostart/org.gnome.World.PikaBackup.Monitor.desktop", w->root);
    int a = autostart(path, "pika-backup-monitor");
    return a == 1 ? 1 : a == 0 ? 0 : 2;
}

int gaudit_bk_vorta_login(const gaudit_bk_where *w)
{
    char path[1300];
    if (w == NULL || w->home == NULL)
        return 2;
    snprintf(path, sizeof path, "%s/.config/autostart/vorta.desktop", w->home);
    int a = autostart(path, "vorta");
    if (a == 2)
        a = autostart(path, "com.borgbase.Vorta");
    return a < 0 ? 0 : a;
}

int gaudit_bk_dejadup_login(const gaudit_bk_where *w, const char *app)
{
    char path[1300];
    if (w == NULL || w->root == NULL || w->home == NULL || app == NULL)
        return 2;
    if (strcmp(app, "flatpak") == 0) {
        snprintf(path, sizeof path, "%s/.config/autostart/org.gnome.DejaDup.desktop", w->home);
        int a = autostart(path, "deja-dup-monitor");
        return a < 0 ? 0 : a;
    }
    if (strcmp(app, "package") != 0)
        return 2;
    snprintf(path, sizeof path, "%s/.config/autostart/org.gnome.DejaDup.Monitor.desktop", w->home);
    if (autostart(path, "deja-dup-monitor") == 0)
        return 0;
    snprintf(path, sizeof path, "%s/etc/xdg/autostart/org.gnome.DejaDup.Monitor.desktop", w->root);
    int a = autostart(path, "deja-dup-monitor");
    return a == 1 ? 1 : a == 0 ? 0 : 2;
}

static const char *const monitor_apps_ok[] = { "flatpak", "package", NULL };
static const char *const monitor_tools_ok[] = { "pika", "vorta", "dejadup", NULL };
static const char *const read_tools_ok[] = { "vorta", NULL };

int gaudit_bk_format_monitor(const char *tool, const char *app, int login, char *buf, size_t len)
{
    if (tool == NULL || app == NULL || !one_of(tool, monitor_tools_ok) || !one_of(app, monitor_apps_ok) || login < 0
        || login > 2)
        return -1;
    return done(snprintf(buf, len, "(bk-monitor (tool \"%s\") (app \"%s\") (login %d))\n", tool, app, login), len);
}

int gaudit_bk_parse_monitor(const char *line, char *tool, size_t tool_len, char *app, size_t app_len, int *login)
{
    char copy[MAX_LINE], t[8] = "", a[10] = "";
    long long v = 0;
    const gaudit_sexpr_field f[] = {
        { .key = "tool", .text = t, .text_len = sizeof t },
        { .key = "app", .text = a, .text_len = sizeof a },
        { .key = "login", .value = &v, .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-monitor", f, 3) != 0 || !one_of(t, monitor_tools_ok)
        || !one_of(a, monitor_apps_ok) || strlen(t) >= tool_len || strlen(a) >= app_len)
        return -1;
    snprintf(tool, tool_len, "%s", t);
    snprintf(app, app_len, "%s", a);
    if (login != NULL)
        *login = (int)v;
    return 0;
}

int gaudit_bk_format_read(const char *tool, char *buf, size_t len)
{
    if (tool == NULL || !one_of(tool, read_tools_ok))
        return -1;
    return done(snprintf(buf, len, "(bk-read (tool \"%s\"))\n", tool), len);
}

int gaudit_bk_parse_read(const char *line, char *tool, size_t tool_len)
{
    char copy[MAX_LINE], t[8] = "";
    const gaudit_sexpr_field f[] = {
        { .key = "tool", .text = t, .text_len = sizeof t },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-read", f, 1) != 0 || !one_of(t, read_tools_ok)
        || strlen(t) >= tool_len)
        return -1;
    snprintf(tool, tool_len, "%s", t);
    return 0;
}

static int own_ok(const gaudit_bk_own_line *o)
{
    int set_up = o->state == 1 || o->state == 2;
    return o->state >= 0 && o->state <= 3 && (o->borg == 0 || o->borg == 1) && (o->keyring == 0 || o->keyring == 1)
           && (set_up ? gaudit_bk_plain_path(o->repo) && gaudit_bk_every_from_id(o->every) >= 0
                            && gaudit_bk_keep_from_id(o->keep) >= 0
                      : o->repo[0] == '\0' && o->every[0] == '\0' && o->keep[0] == '\0');
}

int gaudit_bk_format_own(const gaudit_bk_own_line *o, char *buf, size_t len)
{
    char repo[sizeof o->repo * 2 + 3];
    if (!own_ok(o) || gaudit_probe_quote(repo, sizeof repo, o->repo) != 0)
        return -1;
    return done(snprintf(buf, len, "(bk-own (state %d) (repo %s) (every \"%s\") (keep \"%s\") (borg %d) (keyring %d))\n",
                         o->state, repo, o->every, o->keep, o->borg, o->keyring), len);
}

int gaudit_bk_parse_own(const char *line, gaudit_bk_own_line *out)
{
    char copy[MAX_LINE];
    gaudit_bk_own_line o = { 0 };
    long long v[3];
    const gaudit_sexpr_field f[] = {
        { .key = "state", .value = &v[0], .max = 3 },
        { .key = "repo", .text = o.repo, .text_len = sizeof o.repo },
        { .key = "every", .text = o.every, .text_len = sizeof o.every },
        { .key = "keep", .text = o.keep, .text_len = sizeof o.keep },
        { .key = "borg", .value = &v[1], .max = 1 },
        { .key = "keyring", .value = &v[2], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-own", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    o.state = (int)v[0];
    o.borg = (int)v[1];
    o.keyring = (int)v[2];
    if (!own_ok(&o))
        return -1;
    if (out != NULL)
        *out = o;
    return 0;
}

int gaudit_bk_parse_target(const char *line, gaudit_bk_target *out)
{
    char copy[MAX_LINE];
    gaudit_bk_target t = { 0 };
    long long v[3];
    const gaudit_sexpr_field f[] = {
        { .key = "path", .text = t.path, .text_len = sizeof t.path },
        { .key = "name", .text = t.name, .text_len = sizeof t.name },
        { .key = "free-mb", .value = &v[0], .max = 1000000000000LL },
        { .key = "disk", .value = &v[1], .max = 2 },
        { .key = "writable", .value = &v[2], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-target", f, sizeof f / sizeof f[0]) != 0
        || !gaudit_bk_plain_path(t.path) || !plain(t.name))
        return -1;
    t.free_mb = (unsigned long long)v[0];
    t.disk = (int)v[1];
    t.writable = (int)v[2];
    if (out != NULL)
        *out = t;
    return 0;
}

int gaudit_bk_format_end(unsigned sets, int more, char *buf, size_t len)
{
    if (sets > GAUDIT_BK_SETS_MAX || (more != 0 && more != 1))
        return -1;
    return done(snprintf(buf, len, "(bk-end (sets %u) (more %d))\n", sets, more), len);
}

int gaudit_bk_parse_end(const char *line, unsigned *sets, int *more)
{
    char copy[MAX_LINE];
    long long v[2];
    const gaudit_sexpr_field f[] = {
        { .key = "sets", .value = &v[0], .max = GAUDIT_BK_SETS_MAX },
        { .key = "more", .value = &v[1], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "bk-end", f, 2) != 0)
        return -1;
    if (sets != NULL)
        *sets = (unsigned)v[0];
    if (more != NULL)
        *more = (int)v[1];
    return 0;
}

/* --- Vorta's profiles ---------------------------------------- */

int gaudit_bk_set_from_vorta(const gaudit_bk_vorta *v, const char *root, const char *home, long long now,
                             gaudit_bk_set *s)
{
    memset(s, 0, sizeof *s);
    snprintf(s->tool, sizeof s->tool, "vorta");
    snprintf(s->app, sizeof s->app, "%s", strcmp(v->app, "flatpak") == 0 ? "flatpak" : "package");
    snprintf(s->engine, sizeof s->engine, "borg");
    s->disk = 2;
    if (v->repo[0] == '/') {
        if (show_path(home, v->repo, s->where, sizeof s->where) == 0) {
            char real[1200];
            snprintf(real, sizeof real, "%s%s", root, v->repo);
            s->disk = gaudit_bk_same_disk(root, home, real);
        }
    } else {
        /* ssh://user@host/path, or Borg's own user@host:path: shown without the user. */
        if (show_uri(v->repo, s->where, sizeof s->where) != 0) {
            const char *at = strchr(v->repo, '@');
            const char *rest = at != NULL ? at + 1 : v->repo;
            snprintf(s->where, sizeof s->where, "%s", plain(rest) ? rest : "");
        }
        s->disk = 0;  /* another computer */
    }
    s->encrypted = v->encryption[0] == '\0' ? 2 : strcmp(v->encryption, "none") == 0 ? 0 : 1;
    /* Vorta's schedule: off, at an interval, or at a fixed time each day. */
    s->scheduled = v->mode[0] == '\0' || strcmp(v->mode, "off") == 0 ? 0 : 1;
    if (strcmp(v->mode, "fixed") == 0) {
        snprintf(s->every, sizeof s->every, "daily");
    } else if (strcmp(v->mode, "interval") == 0) {
        unsigned n = v->count > 0 ? v->count : 1;
        unsigned hours = strcmp(v->unit, "minutes") == 0 ? 1
                       : strcmp(v->unit, "hours") == 0 ? n
                       : strcmp(v->unit, "days") == 0 ? n * 24
                       : strcmp(v->unit, "weeks") == 0 ? n * 24 * 7 : 0;
        if (hours == 0)
            s->every[0] = '\0';
        else if (hours < 24)
            snprintf(s->every, sizeof s->every, "hourly");
        else if (hours == 24)
            snprintf(s->every, sizeof s->every, "daily");
        else if (hours == 24 * 7)
            snprintf(s->every, sizeof s->every, "weekly");
        else {
            snprintf(s->every, sizeof s->every, "days");
            s->every_days = (hours + 23) / 24 <= 1000 ? (hours + 23) / 24 : 1000;
        }
    }
    s->battery = 2;  /* Vorta keeps no such setting */
    s->last = v->last > 0;
    s->last_days = v->last > 0 && now > v->last ? (unsigned)((now - v->last) / 86400) : 0;
    snprintf(s->outcome, sizeof s->outcome, "%s",
             v->rc < 0 ? "" : v->rc == 0 || v->rc == 1 ? "completed" : "failed");
    return set_ok(s) ? 0 : -1;
}

/* --- Leaving cloud folders out of Deja Dup's backup -------------------------------- */

/* The strings of a GVariant text array, at most max, each below 512. */
static unsigned gv_list(const char *v, char items[][512], unsigned max)
{
    unsigned n = 0;
    for (const char *p = v; *p && n < max;) {
        if (*p != '\'' && *p != '"') {
            p++;
            continue;
        }
        char q = *p++;
        size_t o = 0;
        while (*p && *p != q) {
            if (*p == '\\' && p[1])
                p++;
            if (o + 1 < 512)
                items[n][o++] = *p;
            p++;
        }
        items[n][o] = '\0';
        if (*p == q)
            p++;
        n++;
    }
    return n;
}

/* A GVariant text array of strings, in single quotes. */
static int gv_format(char items[][512], unsigned n, char *out, size_t size)
{
    size_t o = 0;
    if (size < 3)
        return -1;
    out[o++] = '[';
    for (unsigned i = 0; i < n; i++) {
        if (i > 0) {
            if (o + 2 >= size)
                return -1;
            out[o++] = ',';
            out[o++] = ' ';
        }
        if (o + 1 >= size)
            return -1;
        out[o++] = '\'';
        for (const char *c = items[i]; *c; c++) {
            if (*c == '\'' || *c == '\\') {
                if (o + 1 >= size)
                    return -1;
                out[o++] = '\\';
            }
            if (o + 1 >= size)
                return -1;
            out[o++] = *c;
        }
        if (o + 1 >= size)
            return -1;
        out[o++] = '\'';
    }
    if (o + 2 > size)
        return -1;
    out[o++] = ']';
    out[o] = '\0';
    return 0;
}

int gaudit_bk_deja_exclude(const char *text, const char *const *rels, unsigned n, int add, char *out, size_t size)
{
    static const char group[] = "[org/gnome/deja-dup]";
    size_t len = strlen(text);
    if (len + 4096 > size)
        return -1;
    /* Find the group, and the key's line within it. */
    const char *g = NULL, *key = NULL, *key_end = NULL, *group_end = NULL;
    for (const char *line = text; *line;) {
        const char *end = strchr(line, '\n');
        size_t ll = end ? (size_t)(end - line) : strlen(line);
        if (ll > 0 && line[0] == '[') {
            if (g != NULL && group_end == NULL)
                group_end = line;
            if (ll == sizeof group - 1 && strncmp(line, group, ll) == 0)
                g = line;
        } else if (g != NULL && group_end == NULL && ll > 13 && strncmp(line, "exclude-list=", 13) == 0) {
            key = line;
            key_end = line + ll;
        }
        line = end ? end + 1 : line + ll;
    }
    if (g == NULL)
        return -1;
    static char items[64][512];
    unsigned ni;
    if (key != NULL) {
        char v[8192];
        size_t vl = (size_t)(key_end - key) - 13;
        if (vl >= sizeof v)
            return -1;
        memcpy(v, key + 13, vl);
        v[vl] = '\0';
        ni = gv_list(v, items, 64);
    } else {   /* Deja Dup's default */
        snprintf(items[0], 512, "$TRASH");
        snprintf(items[1], 512, "$DOWNLOAD");
        ni = 2;
    }
    int changed = 0;
    for (unsigned k = 0; k < n; k++) {
        char want[512];
        if (rels[k] == NULL || rels[k][0] == '\0' || rels[k][0] == '/' || strstr(rels[k], "..") != NULL
            || snprintf(want, sizeof want, "$HOME/%s", rels[k]) >= (int)sizeof want)
            return -1;
        int at = -1;
        for (unsigned i = 0; i < ni && at < 0; i++)
            if (strcmp(items[i], want) == 0)
                at = (int)i;
        if (add && at < 0 && ni < 64) {
            memcpy(items[ni++], want, strlen(want) + 1);
            changed++;
        } else if (!add && at >= 0) {
            memmove(items[at], items[at + 1], (size_t)(ni - (unsigned)at - 1) * sizeof items[0]);
            ni--;
            changed++;
        }
    }
    if (changed == 0) {
        memcpy(out, text, len + 1);
        return 0;
    }
    char list[8192];
    if (gv_format(items, ni, list, sizeof list) != 0)
        return -1;
    size_t o = 0;
    if (key != NULL) {
        /* The key's line replaced, the rest as it was. */
        size_t before = (size_t)(key - text);
        int w = snprintf(out, size, "%.*sexclude-list=%s%s", (int)before, text, list, key_end);
        return w < 0 || (size_t)w >= size ? -1 : changed;
    }
    /* No such key yet: added as the group's last line. */
    const char *at = group_end != NULL ? group_end : text + len;
    size_t before = (size_t)(at - text);
    int need_nl = before > 0 && text[before - 1] != '\n';
    int w = snprintf(out + o, size - o, "%.*s%sexclude-list=%s\n%s", (int)before, text, need_nl ? "\n" : "", list,
                     at);
    return w < 0 || (size_t)w >= size ? -1 : changed;
}

/* --- Leaving cloud folders out of Pika Backup's backups ---------------------------- */

static const char *js_ws(const char *p)
{
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')
        p++;
    return p;
}

/* The end of a JSON string starting at p ('"'), or NULL. */
static const char *js_string(const char *p)
{
    if (*p != '"')
        return NULL;
    for (p++; *p; p++) {
        if (*p == '\\') {
            if (*++p == '\0')
                return NULL;
        } else if (*p == '"') {
            return p + 1;
        }
    }
    return NULL;
}

/* The end of the JSON value at p, or NULL. */
static const char *js_value(const char *p, int depth)
{
    if (depth > 32)
        return NULL;
    p = js_ws(p);
    if (*p == '"')
        return js_string(p);
    if (*p == '[' || *p == '{') {
        char close = *p == '[' ? ']' : '}';
        int obj = *p == '{';
        p = js_ws(p + 1);
        if (*p == close)
            return p + 1;
        for (;;) {
            if (obj) {
                p = js_string(js_ws(p));
                if (p == NULL || *(p = js_ws(p)) != ':')
                    return NULL;
                p++;
            }
            p = js_value(p, depth + 1);
            if (p == NULL)
                return NULL;
            p = js_ws(p);
            if (*p == close)
                return p + 1;
            if (*p != ',')
                return NULL;
            p++;
        }
    }
    const char *start = p;
    while (*p && (isalnum((unsigned char)*p) || *p == '-' || *p == '+' || *p == '.'))
        p++;
    return p > start ? p : NULL;
}

/* A JSON value's text without the white space outside strings. */
static void js_compact(const char *a, const char *b, char *out, size_t size)
{
    size_t o = 0;
    int in = 0;
    for (const char *p = a; p < b && o + 1 < size; p++) {
        if (in) {
            out[o++] = *p;
            if (*p == '\\' && p + 1 < b && o + 1 < size)
                out[o++] = *++p;
            else if (*p == '"')
                in = 0;
        } else if (*p == '"') {
            in = 1;
            out[o++] = *p;
        } else if (*p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') {
            out[o++] = *p;
        }
    }
    out[o] = '\0';
}

/* {"PathPrefix":"<rel>"} as a JSON string, escaped. */
static int pika_entry(const char *rel, char *out, size_t size, int compact, const char *indent)
{
    char esc[1100];
    size_t o = 0;
    for (const char *c = rel; *c; c++) {
        if ((unsigned char)*c < 0x20 || o + 3 >= sizeof esc)
            return -1;
        if (*c == '"' || *c == '\\')
            esc[o++] = '\\';
        esc[o++] = *c;
    }
    esc[o] = '\0';
    int n = compact ? snprintf(out, size, "{\"PathPrefix\":\"%s\"}", esc)
                    : snprintf(out, size, "{\n%s  \"PathPrefix\": \"%s\"\n%s}", indent, esc, indent);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_bk_pika_exclude(const char *text, const char *const *rels, unsigned n, int add, char *out, size_t size)
{
    for (unsigned k = 0; k < n; k++)
        if (rels[k] == NULL || rels[k][0] == '\0' || rels[k][0] == '/' || strstr(rels[k], "..") != NULL)
            return -1;
    size_t o = 0, len = strlen(text);
    if (len + 4096 * (size_t)(n + 1) > size)
        return -1;
#define EMIT(a, b)                                                                                                     \
    do {                                                                                                               \
        size_t l_ = (size_t)((b) - (a));                                                                               \
        if (o + l_ + 1 > size)                                                                                         \
            return -1;                                                                                                 \
        memcpy(out + o, (a), l_);                                                                                      \
        o += l_;                                                                                                       \
    } while (0)
    const char *copied = text;
    int changed = 0;
    const char *p = js_ws(text);
    if (*p != '[')
        return -1;
    p = js_ws(p + 1);
    while (*p != ']') {
        if (*p != '{')
            return -1;
        /* One backup: its keys, looking for "exclude". */
        p = js_ws(p + 1);
        while (*p != '}') {
            const char *key = p, *kend = js_string(p);
            if (kend == NULL || *(p = js_ws(kend)) != ':')
                return -1;
            const char *val = js_ws(p + 1), *vend = js_value(val, 0);
            if (vend == NULL)
                return -1;
            if ((size_t)(kend - key) == 9 && strncmp(key, "\"exclude\"", 9) == 0) {
                if (*val != '[')
                    return -1;
                /* Its entries, and the indent of the first. */
                const char *ents[256], *eends[256];
                unsigned ne = 0;
                const char *q = js_ws(val + 1);
                char indent[64] = "      ";
                if (*q != ']') {
                    const char *ls = q;
                    while (ls > val && ls[-1] != '\n')
                        ls--;
                    size_t il = (size_t)(q - ls);
                    if (ls > val && il < sizeof indent && strspn(ls, " ") >= il) {
                        memcpy(indent, ls, il);
                        indent[il] = '\0';
                    }
                }
                while (*q != ']') {
                    const char *e = js_value(q, 0);
                    if (e == NULL || ne >= 256)
                        return -1;
                    ents[ne] = q;
                    eends[ne++] = e;
                    q = js_ws(e);
                    if (*q == ',')
                        q = js_ws(q + 1);
                    else if (*q != ']')
                        return -1;
                }
                /* Which to keep, which to add. */
                int keep[256];
                int adds[64];
                unsigned na = 0;
                int here = 0;
                for (unsigned i = 0; i < ne; i++)
                    keep[i] = 1;
                for (unsigned k = 0; k < n && k < 64; k++) {
                    char want[1200], have[1200];
                    if (pika_entry(rels[k], want, sizeof want, 1, "") != 0)
                        return -1;
                    int found = -1;
                    for (unsigned i = 0; i < ne && found < 0; i++) {
                        js_compact(ents[i], eends[i], have, sizeof have);
                        if (strcmp(have, want) == 0)
                            found = (int)i;
                    }
                    if (add && found < 0)
                        adds[na++] = (int)k;
                    else if (!add && found >= 0 && keep[found]) {
                        keep[found] = 0;
                        here++;
                    }
                }
                if (na > 0 || here > 0) {
                    /* The array written anew, its kept entries as they were. */
                    EMIT(copied, val);
                    char outer[64];
                    size_t ol = strlen(indent) >= 2 ? strlen(indent) - 2 : 0;
                    memcpy(outer, indent, ol);
                    outer[ol] = '\0';
                    unsigned written = 0;
                    EMIT("[", "[" + 1);
                    for (unsigned i = 0; i < ne; i++)
                        if (keep[i]) {
                            EMIT(written ? ",\n" : "\n", (written ? ",\n" : "\n") + strlen(written ? ",\n" : "\n"));
                            EMIT(indent, indent + strlen(indent));
                            EMIT(ents[i], eends[i]);
                            written++;
                        }
                    for (unsigned a = 0; a < na; a++) {
                        char ent[1200];
                        if (pika_entry(rels[adds[a]], ent, sizeof ent, 0, indent) != 0)
                            return -1;
                        EMIT(written ? ",\n" : "\n", (written ? ",\n" : "\n") + strlen(written ? ",\n" : "\n"));
                        EMIT(indent, indent + strlen(indent));
                        EMIT(ent, ent + strlen(ent));
                        written++;
                    }
                    if (written) {
                        EMIT("\n", "\n" + 1);
                        EMIT(outer, outer + strlen(outer));
                    }
                    EMIT("]", "]" + 1);
                    copied = vend;
                    changed += (int)na + here;
                }
            }
            p = js_ws(vend);
            if (*p == ',')
                p = js_ws(p + 1);
            else if (*p != '}')
                return -1;
        }
        p = js_ws(p + 1);
        if (*p == ',')
            p = js_ws(p + 1);
        else if (*p != ']')
            return -1;
    }
    EMIT(copied, text + len);
    out[o] = '\0';
#undef EMIT
    return changed;
}

int gaudit_bk_line(const char *line, int *last)
{
    char app[10], tool[8], path[256];
    unsigned set;
    int is_last = gaudit_bk_parse_end(line, NULL, NULL) == 0;
    if (last != NULL)
        *last = is_last;
    return is_last || gaudit_bk_parse_set(line, NULL) == 0 || gaudit_bk_parse_tool(line, NULL) == 0
                   || gaudit_bk_parse_engine(line, NULL) == 0
                   || gaudit_bk_parse_monitor(line, tool, sizeof tool, app, sizeof app, NULL) == 0
                   || gaudit_bk_parse_read(line, tool, sizeof tool) == 0
                   || gaudit_bk_parse_own(line, NULL) == 0 || gaudit_xs_parse_summary(line, NULL) == 0
                   || gaudit_xs_parse_disk_line(line, NULL) == 0
                   || gaudit_xs_parse_folder_line(line, NULL, NULL, NULL, 0) == 0
                   || gaudit_xs_parse_cloud_line(line, NULL) == 0
                   || gaudit_xs_parse_slot_line(line, NULL) == 0
                   || gaudit_xs_parse_old_line(line, NULL) == 0
                   || gaudit_xs_parse_box_line(line, NULL) == 0
                   || gaudit_xs_parse_box_copy_line(line, NULL) == 0
                   || gaudit_xs_parse_move_line(line, NULL) == 0
                   || gaudit_bk_parse_cloud(line, &set, path, sizeof path) == 0
                   || gaudit_bk_parse_mount(line, &set, path, sizeof path, NULL) == 0
               ? 0
               : -1;
}
