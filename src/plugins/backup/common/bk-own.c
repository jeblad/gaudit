/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "bk-own.h"

#include "backup.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_UNIT 65536

static const char *const every_ids[GAUDIT_BK_EVERY_N] = { "hourly", "daily", "weekly" };
static const char *const keep_ids[GAUDIT_BK_KEEP_N] = { "few", "normal", "many" };

/* Every hour has a short random delay, so a backup is not missed; the
 * others an hour's, so it does not start the moment the computer does. */
static const struct {
    const char *calendar, *delay, *what;
} every[GAUDIT_BK_EVERY_N] = {
    { "hourly", "5min", "every hour" },
    { "daily", "1h", "every day" },
    { "weekly", "1h", "every week" },
};

/* Few, Normal (suggested), Many (John, 2026-11-23). */
static const char *const keep_args[GAUDIT_BK_KEEP_N] = {
    "--keep-daily 7 --keep-weekly 4 --keep-monthly 3",
    "--keep-hourly 24 --keep-daily 7 --keep-weekly 4 --keep-monthly 12",
    "--keep-hourly 48 --keep-daily 14 --keep-weekly 8 --keep-monthly 24 --keep-yearly 5",
};

const char *gaudit_bk_every_id(int e)
{
    return e >= 0 && e < GAUDIT_BK_EVERY_N ? every_ids[e] : NULL;
}

int gaudit_bk_every_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_BK_EVERY_N; i++)
        if (strcmp(id, every_ids[i]) == 0)
            return i;
    return -1;
}

const char *gaudit_bk_keep_id(int k)
{
    return k >= 0 && k < GAUDIT_BK_KEEP_N ? keep_ids[k] : NULL;
}

int gaudit_bk_keep_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_BK_KEEP_N; i++)
        if (strcmp(id, keep_ids[i]) == 0)
            return i;
    return -1;
}

int gaudit_bk_plain_path(const char *p)
{
    size_t n = p != NULL ? strlen(p) : 0;
    if (n < 2 || n > 200 || p[0] != '/' || p[n - 1] == ' ' || p[n - 1] == '/' || strstr(p, "..") != NULL
        || strstr(p, "//") != NULL)
        return 0;
    for (const unsigned char *c = (const unsigned char *)p; *c != '\0'; c++)
        if (*c < 0x20 || *c == 0x7f || *c == '"' || *c == '\\' || *c == '%' || *c == '$' || *c == '`')
            return 0;
    return 1;
}

int gaudit_bk_plain_token(const char *t)
{
    if (t == NULL || strlen(t) != GAUDIT_BK_TOKEN_LEN)
        return 0;
    for (; *t != '\0'; t++)
        if (!((*t >= '0' && *t <= '9') || (*t >= 'a' && *t <= 'f')))
            return 0;
    return 1;
}

/* v2 reads the exclusion file (John, 2026-12-01); v1, the text written
 * before it, is still recognized as the program's own. */
static int service_text(const char *repo, const char *token, int keep, int v2, char *buf, size_t len);

int gaudit_bk_own_service_text(const char *repo, const char *token, int keep, char *buf, size_t len)
{
    return service_text(repo, token, keep, 1, buf, len);
}

static int service_text(const char *repo, const char *token, int keep, int v2, char *buf, size_t len)
{
    if (!gaudit_bk_plain_path(repo) || !gaudit_bk_plain_token(token) || keep < 0 || keep >= GAUDIT_BK_KEEP_N
        || buf == NULL)
        return -1;
    /* English, since the files are not translated. The repository itself is
     * left out too, for a target in the home folder's own filesystem. */
    int n = snprintf(buf, len,
                     "# Written by gAudit: your home folder backed up with Borg.\n"
                     "# The passphrase is in your keyring (secret-tool lookup gaudit-borg %s);\n"
                     "# without it and the repository's key, nothing can be restored.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Backup page.\n"
                     "[Unit]\n"
                     "Description=Back up your home folder with Borg (set up by gAudit)\n"
                     "ConditionACPower=true\n"
                     "ConditionPathIsDirectory=%s\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "Environment=\"BORG_REPO=%s\"\n"
                     "Environment=\"BORG_PASSCOMMAND=/usr/bin/secret-tool lookup gaudit-borg %s\"\n"
                     "ExecStartPre=/usr/bin/truncate --size=0 %%h/" GAUDIT_BK_OWN_LOG "\n"
                     "%s"
                     "ExecStart=/usr/bin/borg --show-rc create --one-file-system --exclude-caches"
                     " --compression zstd,3 --exclude pp:%%h/.cache --exclude sh:%%h/.var/app/*/cache"
                     " --exclude pp:%%h/.local/share/Trash --exclude pp:%%h/.local/share/flatpak"
                     " --exclude pp:%%h/.local/share/containers --exclude pp:%%h/.local/share/gnome-boxes"
                     " --exclude pp:%%h/.local/share/libvirt%s --exclude \"pp:%s\""
                     " ::{hostname}-{now:%%%%Y-%%%%m-%%%%dT%%%%H:%%%%M:%%%%S} %%h\n"
                     "ExecStart=/usr/bin/borg --show-rc prune --glob-archives {hostname}-* %s\n"
                     "ExecStart=/usr/bin/borg --show-rc compact\n"
                     "SuccessExitStatus=1\n"
                     "StandardOutput=append:%%h/" GAUDIT_BK_OWN_LOG "\n"
                     "StandardError=append:%%h/" GAUDIT_BK_OWN_LOG "\n"
                     "Nice=19\n"
                     "IOSchedulingClass=idle\n",
                     token, repo, repo, token,
                     v2 ? "ExecStartPre=/usr/bin/mkdir -p %h/.config/gaudit\n"
                          "ExecStartPre=/usr/bin/touch %h/" GAUDIT_BK_OWN_EXCLUDE "\n"
                        : "",
                     v2 ? " --exclude-from %h/" GAUDIT_BK_OWN_EXCLUDE : "", repo, keep_args[keep]);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_bk_own_timer_text(int e, char *buf, size_t len)
{
    if (e < 0 || e >= GAUDIT_BK_EVERY_N || buf == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "# Written by gAudit: your home folder backed up %s.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Backup page.\n"
                     "[Unit]\n"
                     "Description=Back up your home folder %s (set up by gAudit)\n"
                     "\n"
                     "[Timer]\n"
                     "OnCalendar=%s\n"
                     "Persistent=true\n"
                     "RandomizedDelaySec=%s\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=timers.target\n",
                     every[e].what, every[e].what, every[e].calendar, every[e].delay);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* The text of name in dir (no link), NULL when not there; *there set when
 * something of that name is there at all. */
static char *read_at(int dir, const char *name, int *there)
{
    struct stat st;
    *there = fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < MAX_UNIT
        && (text = malloc((size_t)st.st_size + 1)) != NULL) {
        ssize_t n = read(fd, text, (size_t)st.st_size);
        if (n != st.st_size) {
            free(text);
            text = NULL;
        } else {
            text[n] = '\0';
        }
    }
    close(fd);
    return text;
}

/* The repository and token a service text names, and the keep profile it
 * is exactly the text of; 0, or -1 when it is not the program's. */
static int service_parts(const char *text, char *repo, size_t rlen, char *token, int *keep, int *v2)
{
    static const char repo_key[] = "\nEnvironment=\"BORG_REPO=";
    static const char token_key[] = "secret-tool lookup gaudit-borg ";
    const char *r = text != NULL ? strstr(text, repo_key) : NULL;
    const char *t = text != NULL ? strstr(text, token_key) : NULL;
    if (r == NULL || t == NULL)
        return -1;
    r += sizeof repo_key - 1;
    const char *end = strchr(r, '"');
    if (end == NULL || (size_t)(end - r) >= rlen)
        return -1;
    memcpy(repo, r, (size_t)(end - r));
    repo[end - r] = '\0';
    t += sizeof token_key - 1;
    if (strlen(t) < GAUDIT_BK_TOKEN_LEN)
        return -1;
    memcpy(token, t, GAUDIT_BK_TOKEN_LEN);
    token[GAUDIT_BK_TOKEN_LEN] = '\0';
    char buf[4096];
    for (int v = 1; v >= 0; v--)
        for (int k = 0; k < GAUDIT_BK_KEEP_N; k++)
            if (service_text(repo, token, k, v, buf, sizeof buf) == 0 && strcmp(buf, text) == 0) {
                *keep = k;
                if (v2 != NULL)
                    *v2 = v;
                return 0;
            }
    return -1;
}

static int timer_every(const char *text)
{
    char buf[1024];
    for (int e = 0; text != NULL && e < GAUDIT_BK_EVERY_N; e++)
        if (gaudit_bk_own_timer_text(e, buf, sizeof buf) == 0 && strcmp(buf, text) == 0)
            return e;
    return -1;
}

int gaudit_bk_own_find(const char *dir_path, gaudit_bk_own *out)
{
    memset(out, 0, sizeof *out);
    out->every = out->keep = -1;
    int dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int t_there, s_there;
    char *timer = read_at(dir, GAUDIT_BK_OWN_TIMER, &t_there);
    char *service = read_at(dir, GAUDIT_BK_OWN_SERVICE, &s_there);
    struct stat st;
    int wanted = fstatat(dir, "timers.target.wants/" GAUDIT_BK_OWN_TIMER, &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dir);
    int keep = -1, v2 = 0;
    int e = timer_every(timer);
    int mine = e >= 0 && service_parts(service, out->repo, sizeof out->repo, out->token, &keep, &v2) == 0;
    free(timer);
    free(service);
    if (!t_there && !s_there) {
        out->state = 0;
    } else if (!mine) {
        out->state = 3;
        out->repo[0] = out->token[0] = '\0';
    } else {
        out->state = wanted ? 1 : 2;
        out->every = e;
        out->keep = keep;
        out->exclude_file = v2;
    }
    return 0;
}

void gaudit_bk_own_outcome(const char *home, char *out, size_t len)
{
    snprintf(out, len, "%s", "");
    char path[1200];
    snprintf(path, sizeof path, "%s/" GAUDIT_BK_OWN_LOG, home);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    char text[65536];
    struct stat st;
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? pread(fd, text, sizeof text - 1,
                                                                    st.st_size > (off_t)sizeof text - 1
                                                                        ? st.st_size - (off_t)(sizeof text - 1)
                                                                        : 0)
                                                           : -1;
    close(fd);
    if (n <= 0)
        return;
    text[n] = '\0';
    /* Three steps, each ending with its status line; an error in any fails it. */
    unsigned good = 0, bad = 0;
    for (char *line = text, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        if (strncmp(line, "terminating with success status, rc ", 36) == 0
            || strncmp(line, "terminating with warning status, rc ", 36) == 0)
            good++;
        else if (strncmp(line, "terminating with error status, rc ", 34) == 0)
            bad++;
    }
    if (bad > 0)
        snprintf(out, len, "failed");
    else if (good >= 3)
        snprintf(out, len, "completed");
}

long long gaudit_bk_own_last(const char *home, const char *repo)
{
    char dir_path[1200];
    snprintf(dir_path, sizeof dir_path, "%s/.config/borg/security", home);
    DIR *d = opendir(dir_path);
    if (d == NULL)
        return -1;
    long long best = -1;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char path[1500], buf[512];
        snprintf(path, sizeof path, "%s/%s/location", dir_path, e->d_name);
        FILE *f = fopen(path, "re");
        size_t n = f != NULL ? fread(buf, 1, sizeof buf - 1, f) : 0;
        if (f != NULL)
            fclose(f);
        buf[n] = '\0';
        if (strcmp(buf, repo) != 0)
            continue;
        snprintf(path, sizeof path, "%s/%s/manifest-timestamp", dir_path, e->d_name);
        f = fopen(path, "re");
        n = f != NULL ? fread(buf, 1, sizeof buf - 2, f) : 0;
        if (f != NULL)
            fclose(f);
        buf[n] = '\0';
        /* Borg writes it in UTC, with no zone. */
        if (n > 0 && n < 40) {
            strcat(buf, "Z");
            long long t = gaudit_bk_time(buf);
            if (t > best)
                best = t;
        }
    }
    closedir(d);
    return best;
}

/* --- Written or removed ---------------------------------------------------------- */

static int dir_beneath(const char *home, const char *const *parts, size_t n, mode_t mode)
{
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (size_t i = 0; dir >= 0 && i < n; i++) {
        if (mkdirat(dir, parts[i], mode) != 0 && errno != EEXIST) {
            close(dir);
            return -1;
        }
        int next = openat(dir, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = next;
    }
    return dir;
}

static int write_at(int dir, const char *name, const char *text)
{
    char tmp[128];
    snprintf(tmp, sizeof tmp, ".%s.gaudit-new", name);
    unlinkat(dir, tmp, 0);
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t want = strlen(text);
    int ok = write(fd, text, want) == (ssize_t)want && fsync(fd) == 0;
    close(fd);
    if (!ok || renameat(dir, tmp, dir, name) != 0) {
        unlinkat(dir, tmp, 0);
        return -1;
    }
    return 0;
}

int gaudit_bk_own_files(const char *home, const char *repo, const char *token, int e, int keep, char *result,
                        size_t len)
{
    char service[4096], timer[1024];
    if (home == NULL || home[0] != '/'
        || (e >= 0 && (gaudit_bk_own_service_text(repo, token, keep, service, sizeof service) != 0
                       || gaudit_bk_own_timer_text(e, timer, sizeof timer) != 0))) {
        snprintf(result, len, "error");
        return 1;
    }
    static const char *const units[] = { ".config", "systemd", "user" };
    int dir = dir_beneath(home, units, 3, 0755);
    if (dir < 0) {
        snprintf(result, len, "error");
        return 1;
    }
    int t_there, s_there;
    char *have_t = read_at(dir, GAUDIT_BK_OWN_TIMER, &t_there);
    char *have_s = read_at(dir, GAUDIT_BK_OWN_SERVICE, &s_there);
    char r2[256], t2[GAUDIT_BK_TOKEN_LEN + 1];
    int k2;
    int t_mine = !t_there || timer_every(have_t) >= 0;
    int s_mine = !s_there || service_parts(have_s, r2, sizeof r2, t2, &k2, NULL) == 0;
    int same = e >= 0 && t_there && s_there && have_t != NULL && strcmp(have_t, timer) == 0 && have_s != NULL
               && strcmp(have_s, service) == 0;
    free(have_t);
    free(have_s);
    int r = 0;
    if (!t_mine || !s_mine) {
        snprintf(result, len, "foreign");
        r = 1;
    } else if (e < 0) {
        int gone = (t_there && unlinkat(dir, GAUDIT_BK_OWN_TIMER, 0) == 0)
                 | (s_there && unlinkat(dir, GAUDIT_BK_OWN_SERVICE, 0) == 0);
        snprintf(result, len, "%s", gone ? "removed" : "not-there");
    } else {
        static const char *const state[] = { ".local", "state", "gaudit" };
        int log_dir = dir_beneath(home, state, 3, 0700);
        if (log_dir < 0) {
            snprintf(result, len, "error");
            r = 1;
        } else {
            close(log_dir);
            /* The exclusion file the service reads, there and empty, so
             * Borg never stops at it missing. */
            static const char *const cfg[] = { ".config", "gaudit" };
            int cdir = dir_beneath(home, cfg, 2, 0700);
            if (cdir >= 0) {
                int fd = openat(cdir, "borg-exclude", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd >= 0)
                    close(fd);
                close(cdir);
            }
            if (same)
                snprintf(result, len, "unchanged");
            else if (write_at(dir, GAUDIT_BK_OWN_SERVICE, service) != 0 || write_at(dir, GAUDIT_BK_OWN_TIMER, timer) != 0) {
                snprintf(result, len, "error");
                r = 1;
            } else {
                snprintf(result, len, "written");
            }
        }
    }
    close(dir);
    return r;
}

int gaudit_bk_own_exclude(const char *text, const char *home, const char *const *rels, unsigned n, int add,
                          char *out, size_t size)
{
    size_t len = strlen(text);
    if (home == NULL || home[0] != '/' || len + 1 + (size_t)n * 1100 > size)
        return -1;
    memcpy(out, text, len + 1);
    int changed = 0;
    for (unsigned k = 0; k < n; k++) {
        char want[1100];
        if (rels[k] == NULL || rels[k][0] == '\0' || rels[k][0] == '/' || strstr(rels[k], "..") != NULL
            || strchr(rels[k], '\n') != NULL || snprintf(want, sizeof want, "pp:%s/%s", home, rels[k]) >= (int)sizeof want)
            return -1;
        /* Each line of out: is it want? */
        size_t wl = strlen(want);
        char *at = NULL;
        for (char *line = out; *line;) {
            char *end = strchr(line, '\n');
            size_t ll = end ? (size_t)(end - line) : strlen(line);
            if (ll == wl && strncmp(line, want, wl) == 0) {
                at = line;
                break;
            }
            line = end ? end + 1 : line + ll;
        }
        if (add && at == NULL) {
            size_t ol = strlen(out);
            int nl = ol > 0 && out[ol - 1] != '\n';
            snprintf(out + ol, size - ol, "%s%s\n", nl ? "\n" : "", want);
            changed++;
        } else if (!add && at != NULL) {
            char *end = at + wl;
            if (*end == '\n')
                end++;
            memmove(at, end, strlen(end) + 1);
            changed++;
        }
    }
    return changed;
}
