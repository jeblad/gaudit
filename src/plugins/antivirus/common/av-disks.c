/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in: its units and their line. See av-disks.h. */
#define _GNU_SOURCE
#include "av-disks.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const again_ids[GAUDIT_AV_AGAIN_N] = { "1h", "4h", "8h", "1d", "4d", "1w" };
static const long long again_secs[GAUDIT_AV_AGAIN_N] = { 3600, 4 * 3600, 8 * 3600, 86400, 4 * 86400, 7 * 86400 };

const char *gaudit_av_again_id(int again)
{
    return again >= 0 && again < GAUDIT_AV_AGAIN_N ? again_ids[again] : NULL;
}

int gaudit_av_again_from_id(const char *id)
{
    for (int i = 0; id != NULL && i < GAUDIT_AV_AGAIN_N; i++)
        if (strcmp(id, again_ids[i]) == 0)
            return i;
    return -1;
}

long long gaudit_av_again_seconds(int again)
{
    return again >= 0 && again < GAUDIT_AV_AGAIN_N ? again_secs[again] : -1;
}

/* Where disks are mounted: /run/media/<user> (udisks on most systems) and
 * /media/<user> (on some). systemd watches them, so nothing of the
 * program's own runs meanwhile; it starts the service not once per
 * change and sometimes before the mount, which gaudit-disks allows for. */
int gaudit_av_disks_path_text(char *buf, size_t len)
{
    int n = snprintf(buf, len,
                     "# Written by gAudit: a scan is offered when a disk is put in.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Antivirus page.\n"
                     "[Unit]\n"
                     "Description=Offer a scan of a disk put in (set up by gAudit)\n"
                     "\n"
                     "[Path]\n"
                     "PathChanged=/run/media/%%u\n"
                     "PathChanged=/media/%%u\n"
                     "Unit=" GAUDIT_AV_DISKS_SERVICE "\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=default.target\n");
    return n > 0 && (size_t)n < len ? 0 : -1;
}

static int plain_exe(const char *p)
{
    if (p == NULL || p[0] != '/' || strstr(p, "/..") != NULL)
        return 0;
    for (const char *c = p; *c; c++)
        if (*c <= ' ' || strchr("\"'%$\\`;", *c) != NULL)
            return 0;
    return 1;
}

int gaudit_av_disks_service_text(const char *exe, int again, char *buf, size_t len)
{
    const char *id = gaudit_av_again_id(again);
    if (!plain_exe(exe) || id == NULL)
        return -1;
    int n = snprintf(buf, len,
                     "# Written by gAudit: a scan is offered when a disk is put in.\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Antivirus page.\n"
                     "[Unit]\n"
                     "Description=Offer a scan of a disk put in (set up by gAudit)\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "ExecStart=%s mounted --again %s\n",
                     exe, id);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* A file's text under dir, never through a link: NULL and *there 0 when
 * it is not there, NULL and *there 1 when it cannot be read. */
static char *read_at(int dir, const char *name, int *there)
{
    *there = 0;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        *there = errno != ENOENT;
        return NULL;
    }
    *there = 1;
    struct stat st;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < 8192) {
        text = malloc((size_t)st.st_size + 1);
        ssize_t n = text ? read(fd, text, (size_t)st.st_size) : -1;
        if (n == st.st_size)
            text[n] = '\0';
        else {
            free(text);
            text = NULL;
        }
    }
    close(fd);
    return text;
}

static int write_at(int dir, const char *name, const char *text)
{
    char tmp[128];
    snprintf(tmp, sizeof tmp, "%s.gaudit", name);
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t len = strlen(text);
    int ok = write(fd, text, len) == (ssize_t)len && fsync(fd) == 0;
    close(fd);
    if (!ok || renameat(dir, tmp, dir, name) != 0) {
        unlinkat(dir, tmp, 0);
        return -1;
    }
    return 0;
}

/* The limit the service's text names, or -1 when it is not the program's. */
static int service_again(const char *text, const char *exe)
{
    char buf[1024];
    for (int a = 0; text != NULL && a < GAUDIT_AV_AGAIN_N; a++)
        if (gaudit_av_disks_service_text(exe, a, buf, sizeof buf) == 0 && strcmp(buf, text) == 0)
            return a;
    return -1;
}

int gaudit_av_disks_find(const char *dir_path, const char *exe, int *again)
{
    *again = -1;
    int dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int p_there, s_there;
    char *path = read_at(dir, GAUDIT_AV_DISKS_PATH, &p_there);
    char *service = read_at(dir, GAUDIT_AV_DISKS_SERVICE, &s_there);
    struct stat st;
    int wanted = fstatat(dir, "default.target.wants/" GAUDIT_AV_DISKS_PATH, &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dir);
    char want[1024];
    int path_mine = path != NULL && gaudit_av_disks_path_text(want, sizeof want) == 0 && strcmp(path, want) == 0;
    int a = service_again(service, exe);
    free(path);
    free(service);
    if (!p_there && !s_there)
        return 0;
    if (!path_mine || a < 0)
        return 3;
    *again = a;
    return wanted ? 1 : 2;
}

/* The user's unit folder, made where it is not there, never through a link. */
static int unit_dir(const char *home)
{
    static const char *const parts[] = { ".config", "systemd", "user" };
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    for (size_t i = 0; dir >= 0 && i < sizeof parts / sizeof parts[0]; i++) {
        if (mkdirat(dir, parts[i], 0755) != 0 && errno != EEXIST) {
            close(dir);
            return -1;
        }
        int next = openat(dir, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = next;
    }
    return dir;
}

int gaudit_av_disks_files(const char *home, const char *exe, int again, char *result, size_t len)
{
    char path[1024], service[1024];
    if (home == NULL || home[0] != '/' || gaudit_av_disks_path_text(path, sizeof path) != 0
        || (again >= 0 && gaudit_av_disks_service_text(exe, again, service, sizeof service) != 0)) {
        snprintf(result, len, "error");
        return 1;
    }
    int dir = unit_dir(home);
    if (dir < 0) {
        snprintf(result, len, "error");
        return 1;
    }
    int p_there, s_there;
    char *have_p = read_at(dir, GAUDIT_AV_DISKS_PATH, &p_there);
    char *have_s = read_at(dir, GAUDIT_AV_DISKS_SERVICE, &s_there);
    int p_mine = !p_there || (have_p != NULL && strcmp(have_p, path) == 0);
    int s_mine = !s_there || service_again(have_s, exe) >= 0;
    int same = again >= 0 && p_there && s_there && have_s != NULL && strcmp(have_s, service) == 0 && p_mine;
    free(have_p);
    free(have_s);
    int r = 0;
    if (!p_mine || !s_mine) {
        snprintf(result, len, "foreign");
        r = 1;
    } else if (again < 0) {
        int gone = (p_there && unlinkat(dir, GAUDIT_AV_DISKS_PATH, 0) == 0)
                 | (s_there && unlinkat(dir, GAUDIT_AV_DISKS_SERVICE, 0) == 0);
        snprintf(result, len, "%s", gone ? "removed" : "not-there");
    } else if (same) {
        snprintf(result, len, "unchanged");
    } else if (write_at(dir, GAUDIT_AV_DISKS_SERVICE, service) != 0 || write_at(dir, GAUDIT_AV_DISKS_PATH, path) != 0) {
        snprintf(result, len, "error");
        r = 1;
    } else {
        snprintf(result, len, "written");
    }
    close(dir);
    return r;
}

int gaudit_av_format_disks(int state, int again, char *buf, size_t len)
{
    const char *id = gaudit_av_again_id(again);
    if (state < 0 || state > 3 || ((state == 1 || state == 2) != (id != NULL)))
        return -1;
    int n = snprintf(buf, len, "(av-disks (state %d) (again \"%s\"))\n", state, id ? id : "");
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_av_parse_disks(const char *line, int *state, int *again)
{
    int s, used = 0;
    char id[8] = "";
    if (sscanf(line, "(av-disks (state %d) (again \"%7[0-9a-z]\"))%n", &s, id, &used) != 2) {
        used = 0;
        if (sscanf(line, "(av-disks (state %d) (again \"\"))%n", &s, &used) != 1)
            return -1;
        id[0] = '\0';
    }
    int a = id[0] ? gaudit_av_again_from_id(id) : -1;
    size_t ll = strlen(line);
    if (ll > 0 && line[ll - 1] == '\n')
        ll--;
    if ((size_t)used != ll || s < 0 || s > 3 || ((s == 1 || s == 2) != (a >= 0)) || (id[0] && a < 0))
        return -1;
    if (state)
        *state = s;
    if (again)
        *again = a;
    return 0;
}

/* --- What the disks' scans found ---------------------------------------------- */

#include <dirent.h>

static int plain_name(const char *s)
{
    if (s == NULL || s[0] == '\0' || strlen(s) >= 128)
        return 0;
    for (const unsigned char *c = (const unsigned char *)s; *c; c++)
        if (*c < 0x20 || *c == '"' || *c == '\\' || *c == 0x7f)
            return 0;
    return 1;
}

/* A note's text: its name, when scanned (0 none), how many found. */
static void read_note(int dir, const char *file, char *name, size_t nlen, long long *scanned, unsigned *found,
                      int *how)
{
    int t;
    char *text = read_at(dir, file, &t);
    for (char *line = text; line != NULL && *line;) {
        char *end = strchr(line, '\n');
        if (end != NULL)
            *end = '\0';
        if (strncmp(line, "name ", 5) == 0 && plain_name(line + 5))
            snprintf(name, nlen, "%s", line + 5);
        else if (strncmp(line, "scanned ", 8) == 0)
            *scanned = atoll(line + 8);
        else if (strncmp(line, "how ", 4) == 0 && (line[4] == '1' || line[4] == '2') && line[5] == '\0')
            *how = line[4] - '0';
        else if (strncmp(line, "file ", 5) == 0)
            (*found)++;
        line = end != NULL ? end + 1 : line + strlen(line);
    }
    free(text);
}

unsigned gaudit_av_disk_notes(const char *home, long long now, gaudit_av_disk *out, unsigned max)
{
    char path[1100];
    snprintf(path, sizeof path, "%s/.local/state/gaudit/disk-scan", home);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return 0;
    DIR *d = fdopendir(dup(dir));
    unsigned n = 0;
    struct dirent *e;
    while (d != NULL && (e = readdir(d)) != NULL && n < max) {
        /* One disk per note without a suffix: <uuid>. */
        if (e->d_name[0] == '.' || strchr(e->d_name, '.') != NULL || !gaudit_av_uuid_ok(e->d_name))
            continue;
        gaudit_av_disk a = { .days = -1 };
        snprintf(a.uuid, sizeof a.uuid, "%.39s", e->d_name);
        long long scanned = 0, ignored = 0;
        unsigned found = 0, pfound = 0;
        int phow = 0;
        read_note(dir, e->d_name, a.name, sizeof a.name, &scanned, &found, &a.how);
        char prog[300];
        snprintf(prog, sizeof prog, "%s.progress", e->d_name);
        struct stat st;
        a.unfinished = fstatat(dir, prog, &st, AT_SYMLINK_NOFOLLOW) == 0;
        if (a.unfinished)
            read_note(dir, prog, a.name, sizeof a.name, &ignored, &pfound, &phow);
        (void)phow;
        a.days = scanned > 0 ? (now > scanned ? (now - scanned) / 86400 : 0) : -1;
        a.found = a.unfinished && pfound > found ? pfound : found;
        out[n++] = a;
    }
    /* Progress notes of disks never scanned in full. */
    if (d != NULL)
        rewinddir(d);
    while (d != NULL && (e = readdir(d)) != NULL && n < max) {
        size_t l = strlen(e->d_name);
        if (l < 10 || strcmp(e->d_name + l - 9, ".progress") != 0)
            continue;
        char base[300];
        snprintf(base, sizeof base, "%.*s", (int)(l - 9), e->d_name);
        struct stat st;
        if (!gaudit_av_uuid_ok(base) || fstatat(dir, base, &st, AT_SYMLINK_NOFOLLOW) == 0)
            continue;
        gaudit_av_disk a = { .days = -1, .unfinished = 1 };
        snprintf(a.uuid, sizeof a.uuid, "%.39s", base);
        long long ignored = 0;
        int phow = 0;
        read_note(dir, e->d_name, a.name, sizeof a.name, &ignored, &a.found, &phow);
        (void)phow;
        out[n++] = a;
    }
    if (d != NULL)
        closedir(d);
    close(dir);
    return n;
}

int gaudit_av_format_disk(const gaudit_av_disk *d, char *buf, size_t len)
{
    if (!gaudit_av_uuid_ok(d->uuid) || (d->name[0] != '\0' && !plain_name(d->name)) || d->days < -1
        || d->found > 1000 || (d->unfinished != 0 && d->unfinished != 1))
        return -1;
    if (d->how < 0 || d->how > 2)
        return -1;
    int n = snprintf(buf, len,
                     "(av-disk (uuid \"%s\") (name \"%s\") (days %lld) (how %d) (found %u) (unfinished %d))\n",
                     d->uuid, d->name, d->days, d->how, d->found, d->unfinished);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_av_parse_disk(const char *line, gaudit_av_disk *out)
{
    gaudit_av_disk d = { 0 };
    int used = 0;
    /* The name may be empty, which %[ does not take, so two forms. */
    if (sscanf(line,
               "(av-disk (uuid \"%39[0-9a-fA-F-]\") (name \"\") (days %lld) (how %d) (found %u) (unfinished %d))%n",
               d.uuid, &d.days, &d.how, &d.found, &d.unfinished, &used) != 5
        || used == 0) {
        used = 0;
        if (sscanf(line,
                   "(av-disk (uuid \"%39[0-9a-fA-F-]\") (name \"%127[^\"\\]\") (days %lld) (how %d) (found %u) "
                   "(unfinished %d))%n",
                   d.uuid, d.name, &d.days, &d.how, &d.found, &d.unfinished, &used) != 6)
            return -1;
    }
    size_t ll = strlen(line);
    if (ll > 0 && line[ll - 1] == '\n')
        ll--;
    if ((size_t)used != ll || !gaudit_av_uuid_ok(d.uuid) || (d.name[0] != '\0' && !plain_name(d.name))
        || d.days < -1 || d.how < 0 || d.how > 2 || d.found > 1000 || d.unfinished < 0 || d.unfinished > 1)
        return -1;
    if (out)
        *out = d;
    return 0;
}

/* --- The exceptions ------------------------------------------------------------ */

int gaudit_av_uuid_ok(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > 36 || s[0] == '-' || s[n - 1] == '-')
        return 0;
    for (const char *c = s; *c; c++)
        if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f') || (*c >= 'A' && *c <= 'F') || *c == '-'))
            return 0;
    return 1;
}

static int except_dir(const char *home)
{
    int dir = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    static const char *const parts[] = { ".config", "gaudit" };
    for (size_t i = 0; dir >= 0 && i < 2; i++) {
        if (mkdirat(dir, parts[i], 0700) != 0 && errno != EEXIST) {
            close(dir);
            return -1;
        }
        int next = openat(dir, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = next;
    }
    return dir;
}

int gaudit_av_label_ok(const char *s)
{
    if (s == NULL || strlen(s) >= 128)
        return 0;
    for (const unsigned char *c = (const unsigned char *)s; *c; c++)
        if (*c < 0x20 || *c == '"' || *c == '\\' || *c == 0x7f)
            return 0;
    return 1;
}

unsigned gaudit_av_exceptions(const char *home, gaudit_av_except_entry *out, unsigned max)
{
    char path[1100];
    snprintf(path, sizeof path, "%s/.config/gaudit", home);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int there;
    char *text = read_at(dir, "disk-scan-exceptions", &there);
    close(dir);
    unsigned n = 0;
    for (char *line = text; line != NULL && *line && n < max;) {
        char *end = strchr(line, '\n');
        if (end != NULL)
            *end = '\0';
        char *next = end != NULL ? end + 1 : line + strlen(line);
        while (*line == ' ' || *line == '\t')
            line++;
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == ' ' || line[l - 1] == '\t' || line[l - 1] == '\r'))
            line[--l] = '\0';
        if (line[0] != '#' && line[0] != '\0') {
            size_t w = strcspn(line, " \t");
            char *label = line + w;
            if (*label != '\0') {
                *label++ = '\0';
                while (*label == ' ' || *label == '\t')
                    label++;
            }
            if (gaudit_av_uuid_ok(line)) {
                snprintf(out[n].uuid, sizeof out[n].uuid, "%s", line);
                snprintf(out[n].label, sizeof out[n].label, "%s", gaudit_av_label_ok(label) ? label : "");
                n++;
            }
        }
        line = next;
    }
    free(text);
    return n;
}

int gaudit_av_except(const char *home, const char *uuid, const char *label, int add)
{
    if (!gaudit_av_uuid_ok(uuid) || (add && !gaudit_av_label_ok(label)))
        return -1;
    gaudit_av_except_entry list[GAUDIT_AV_EXCEPT_MAX];
    unsigned n = gaudit_av_exceptions(home, list, GAUDIT_AV_EXCEPT_MAX);
    int at = -1;
    for (unsigned i = 0; i < n && at < 0; i++)
        if (strcasecmp(list[i].uuid, uuid) == 0)
            at = (int)i;
    if (add && at >= 0 && (label[0] == '\0' || strcmp(list[at].label, label) == 0))
        return 1;
    if (!add && at < 0)
        return 1;
    if (add && at < 0 && n >= GAUDIT_AV_EXCEPT_MAX)
        return -1;
    if (add && at >= 0)
        snprintf(list[at].label, sizeof list[at].label, "%s", label);
    else if (add) {
        snprintf(list[n].uuid, sizeof list[n].uuid, "%s", uuid);
        snprintf(list[n].label, sizeof list[n].label, "%s", label);
        n++;
    } else {
        memmove(&list[at], &list[at + 1], (size_t)(n - (unsigned)at - 1) * sizeof list[0]);
        n--;
    }
    char text[GAUDIT_AV_EXCEPT_MAX * 170 + 128];
    size_t o = (size_t)snprintf(text, sizeof text,
                                "# Disks never asked about a scan: a UUID, then its name (gAudit).\n");
    for (unsigned i = 0; i < n; i++)
        o += (size_t)snprintf(text + o, sizeof text - o, list[i].label[0] ? "%s %s\n" : "%s\n", list[i].uuid,
                              list[i].label);
    int dir = except_dir(home);
    if (dir < 0)
        return -1;
    int fd = openat(dir, "disk-scan-exceptions.gaudit", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    int ok = fd >= 0 && write(fd, text, o) == (ssize_t)o && fsync(fd) == 0;
    if (fd >= 0)
        close(fd);
    if (!ok || renameat(dir, "disk-scan-exceptions.gaudit", dir, "disk-scan-exceptions") != 0) {
        unlinkat(dir, "disk-scan-exceptions.gaudit", 0);
        close(dir);
        return -1;
    }
    close(dir);
    return 0;
}

int gaudit_av_disk_note(const char *home, const char *uuid, char *name, size_t len, long long *scanned, int *how)
{
    *how = 0;
    if (len > 0)
        name[0] = '\0';
    *scanned = 0;
    if (!gaudit_av_uuid_ok(uuid))
        return -1;
    char path[1100];
    snprintf(path, sizeof path, "%s/.local/state/gaudit/disk-scan", home);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return -1;
    char nm[128] = "", prog[64];
    long long when = 0, ignored = 0;
    unsigned found = 0;
    read_note(dir, uuid, nm, sizeof nm, &when, &found, how);
    if (nm[0] == '\0') {
        snprintf(prog, sizeof prog, "%s.progress", uuid);
        int phow = 0;
        read_note(dir, prog, nm, sizeof nm, &ignored, &found, &phow);
        (void)phow;
    }
    close(dir);
    *scanned = when > 0 ? when : 0;
    if (nm[0] == '\0' && when <= 0)
        return -1;
    snprintf(name, len, "%s", nm);
    return 0;
}

int gaudit_av_format_except(const char *uuid, const char *name, long long scanned, int how, char *buf, size_t len)
{
    if (!gaudit_av_uuid_ok(uuid) || !gaudit_av_label_ok(name) || scanned < 0 || how < 0 || how > 2)
        return -1;
    int n = snprintf(buf, len, "(av-except (uuid \"%s\") (name \"%s\") (scanned %lld) (how %d))\n", uuid, name,
                     scanned, how);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_av_parse_except(const char *line, char uuid[40], char name[128], long long *scanned, int *how)
{
    char u[40] = "", nm[128] = "";
    long long when = -1;
    int h = -1, used = 0;
    /* The name may be empty, which %[ does not take, so two forms. */
    if (sscanf(line, "(av-except (uuid \"%39[0-9a-fA-F-]\") (name \"\") (scanned %lld) (how %d))%n", u, &when, &h,
               &used) != 3
        || used == 0) {
        used = 0;
        if (sscanf(line, "(av-except (uuid \"%39[0-9a-fA-F-]\") (name \"%127[^\"\\]\") (scanned %lld) (how %d))%n", u,
                   nm, &when, &h, &used) != 4)
            return -1;
    }
    size_t ll = strlen(line);
    if (ll > 0 && line[ll - 1] == '\n')
        ll--;
    if ((size_t)used != ll || !gaudit_av_uuid_ok(u) || !gaudit_av_label_ok(nm) || when < 0 || h < 0 || h > 2)
        return -1;
    if (uuid)
        memcpy(uuid, u, 40);
    if (name)
        memcpy(name, nm, 128);
    if (scanned)
        *scanned = when;
    if (how)
        *how = h;
    return 0;
}

/* --- A disk named by its size -------------------------------------------- */

static long long read_sectors(const char *dir)
{
    char path[PATH_MAX + 16], text[32] = "";
    snprintf(path, sizeof path, "%s/size", dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0)
        return -1;
    text[n] = '\0';
    char *end;
    long long v = strtoll(text, &end, 10);
    return end != text && (*end == '\n' || *end == '\0') && v > 0 && v < (1LL << 52) ? v : -1;
}

long long gaudit_av_device_size(const char *name)
{
    if (name == NULL || name[0] == '\0' || strchr(name, '/') != NULL || name[0] == '.')
        return -1;
    char sys[PATH_MAX], real[PATH_MAX], probe[PATH_MAX + 16];
    snprintf(sys, sizeof sys, "/sys/class/block/%s", name);
    if (realpath(sys, real) == NULL)
        return -1;
    /* A partition has a file "partition"; its disk is the folder above. */
    snprintf(probe, sizeof probe, "%s/partition", real);
    if (access(probe, F_OK) == 0) {
        char *slash = strrchr(real, '/');
        if (slash == NULL || slash == real)
            return -1;
        *slash = '\0';
    }
    long long sectors = read_sectors(real);
    return sectors > 0 ? sectors * 512 : -1;
}

int gaudit_av_size_name(long long bytes, char *out, size_t len)
{
    static const char *const units[] = { "B", "kB", "MB", "GB", "TB", "PB" };
    if (bytes <= 0)
        return -1;
    long long div = 1;
    size_t u = 0;
    while (u + 1 < sizeof units / sizeof units[0] && bytes / (div * 1000) >= 10) {
        div *= 1000;
        u++;
    }
    long long whole = (bytes + div / 2) / div;
    int n = snprintf(out, len, "%lld %s", whole, units[u]);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_av_except_rename(const char *home, const char *uuid, const char *label)
{
    if (!gaudit_av_uuid_ok(uuid) || !gaudit_av_label_ok(label) || label[0] == '\0')
        return -1;
    gaudit_av_except_entry list[GAUDIT_AV_EXCEPT_MAX];
    unsigned n = gaudit_av_exceptions(home, list, GAUDIT_AV_EXCEPT_MAX);
    for (unsigned i = 0; i < n; i++)
        if (strcasecmp(list[i].uuid, uuid) == 0)
            return strcmp(list[i].label, label) == 0 ? 1 : gaudit_av_except(home, list[i].uuid, label, 1);
    return 1;
}
