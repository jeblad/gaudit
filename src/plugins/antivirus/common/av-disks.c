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
 * change and sometimes before the mount, which gaudit-disk-scan allows for. */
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
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < 16384) {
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

int gaudit_av_format_disks(int state, int again, int undo, char *buf, size_t len)
{
    const char *id = gaudit_av_again_id(again);
    if (state < 0 || state > 3 || ((state == 1 || state == 2) != (id != NULL)) || (undo != 0 && undo != 1))
        return -1;
    int n = snprintf(buf, len, "(av-disks (state %d) (again \"%s\") (undo %d))\n", state, id ? id : "", undo);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_av_parse_disks(const char *line, int *state, int *again, int *undo)
{
    int s, u, used = 0;
    char id[8] = "";
    if (sscanf(line, "(av-disks (state %d) (again \"%7[0-9a-z]\") (undo %d))%n", &s, id, &u, &used) != 3) {
        used = 0;
        if (sscanf(line, "(av-disks (state %d) (again \"\") (undo %d))%n", &s, &u, &used) != 2)
            return -1;
        id[0] = '\0';
    }
    int a = id[0] ? gaudit_av_again_from_id(id) : -1;
    size_t ll = strlen(line);
    if (ll > 0 && line[ll - 1] == '\n')
        ll--;
    if ((size_t)used != ll || s < 0 || s > 3 || ((s == 1 || s == 2) != (a >= 0)) || (id[0] && a < 0) || u < 0 || u > 1)
        return -1;
    if (undo)
        *undo = u;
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
        gaudit_av_disk a = { .days = -1, .again = -1 };
        snprintf(a.uuid, sizeof a.uuid, "%.39s", e->d_name);
        long long scanned = 0, ignored = 0;
        unsigned found = 0, pfound = 0;
        int phow = 0;
        read_note(dir, e->d_name, a.volume, sizeof a.volume, &scanned, &found, &a.how);
        char prog[300];
        snprintf(prog, sizeof prog, "%s.progress", e->d_name);
        struct stat st;
        a.unfinished = fstatat(dir, prog, &st, AT_SYMLINK_NOFOLLOW) == 0;
        if (a.unfinished)
            read_note(dir, prog, a.volume, sizeof a.volume, &ignored, &pfound, &phow);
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
        gaudit_av_disk a = { .days = -1, .again = -1, .unfinished = 1 };
        snprintf(a.uuid, sizeof a.uuid, "%.39s", base);
        long long ignored = 0;
        int phow = 0;
        read_note(dir, e->d_name, a.volume, sizeof a.volume, &ignored, &a.found, &phow);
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
    const char *again = gaudit_av_again_id(d->again);
    if (!gaudit_av_uuid_ok(d->uuid) || !gaudit_av_label_ok(d->name) || !gaudit_av_label_ok(d->volume)
        || (d->never != 0 && d->never != 1) || (d->here != 0 && d->here != 1)
        || d->days < -1 || d->how < 0 || d->how > 2 || d->found > 1000
        || (d->unfinished != 0 && d->unfinished != 1))
        return -1;
    int n = snprintf(buf, len,
                     "(av-disk (uuid \"%s\") (name \"%s\") (volume \"%s\") (sized %d) (never %d) (again \"%s\") (here %d) "
                     "(days %lld) (how %d) (found %u) (unfinished %d))\n",
                     d->uuid, d->name, d->volume, gaudit_av_is_size(d->volume), d->never, again ? again : "", d->here, d->days, d->how,
                     d->found, d->unfinished);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* The text of *at up to the next quote into out; *at then after it. */
static int take_text(const char **at, const char *before, char *out, size_t len)
{
    size_t b = strlen(before);
    if (strncmp(*at, before, b) != 0)
        return -1;
    size_t n = strcspn(*at + b, "\"");
    if (n >= len || (*at)[b + n] != '"')
        return -1;
    memcpy(out, *at + b, n);
    out[n] = '\0';
    *at += b + n + 1;
    return 0;
}

int gaudit_av_parse_disk(const char *line, gaudit_av_disk *out)
{
    gaudit_av_disk d = { 0 };
    int sized, used = 0;
    const char *at = line;
    if (take_text(&at, "(av-disk (uuid \"", d.uuid, sizeof d.uuid) != 0
        || take_text(&at, ") (name \"", d.name, sizeof d.name) != 0
        || take_text(&at, ") (volume \"", d.volume, sizeof d.volume) != 0
        || sscanf(at, ") (sized %d) (never %d)%n", &sized, &d.never, &used) != 2 || used == 0)
        return -1;
    at += used;
    used = 0;
    char again[8];
    if (take_text(&at, " (again \"", again, sizeof again) != 0
        || sscanf(at, ") (here %d) (days %lld) (how %d) (found %u) (unfinished %d))%n", &d.here, &d.days, &d.how,
                  &d.found, &d.unfinished, &used) != 5
        || used == 0 || (strcmp(at + used, "") != 0 && strcmp(at + used, "\n") != 0))
        return -1;
    d.again = gaudit_av_again_from_id(again);
    /* What it would be written as is the only form taken. */
    char form[640];
    size_t n = strlen(line);
    if (gaudit_av_format_disk(&d, form, sizeof form) != 0
        || strncmp(form, line, n) != 0 || strlen(form) - n > 1)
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

/* --- The names, and all the disks as one list ----------------------------------- */

unsigned gaudit_av_known_disks(const char *home, gaudit_av_known *out, unsigned max)
{
    char path[1100];
    snprintf(path, sizeof path, "%s/.config/gaudit", home);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return 0;
    int there;
    char *text = read_at(dir, "disk-names", &there);
    close(dir);
    unsigned n = 0;
    for (char *line = text; line != NULL && *line && n < max;) {
        char *end = strchr(line, '\n');
        char *next = end != NULL ? end + 1 : line + strlen(line);
        if (end != NULL)
            *end = '\0';
        char *volume = strchr(line, '\t'), *name = volume != NULL ? strchr(volume + 1, '\t') : NULL;
        if (name != NULL) {
            *volume++ = '\0';
            *name++ = '\0';
            char *again = strchr(name, '\t');
            if (again != NULL)
                *again++ = '\0';
            if (gaudit_av_uuid_ok(line) && gaudit_av_label_ok(volume) && gaudit_av_label_ok(name)) {
                snprintf(out[n].uuid, sizeof out[n].uuid, "%s", line);
                snprintf(out[n].volume, sizeof out[n].volume, "%s", volume);
                snprintf(out[n].name, sizeof out[n].name, "%s", name);
                out[n].again = gaudit_av_again_from_id(again);
                n++;
            }
        }
        line = next;
    }
    free(text);
    return n;
}

static int known_write(const char *home, const gaudit_av_known *list, unsigned n)
{
    char text[GAUDIT_AV_DISKS_MAX * 300 + 1];
    size_t o = 0;
    text[0] = '\0';
    for (unsigned i = 0; i < n; i++)
        o += (size_t)snprintf(text + o, sizeof text - o, "%s\t%s\t%s\t%s\n", list[i].uuid, list[i].volume,
                              list[i].name, list[i].again >= 0 ? gaudit_av_again_id(list[i].again) : "");
    int dir = except_dir(home);
    if (dir < 0)
        return -1;
    int r = write_at(dir, "disk-names", text);
    close(dir);
    return r;
}

static int known_at(const gaudit_av_known *list, unsigned n, const char *uuid)
{
    for (unsigned i = 0; i < n; i++)
        if (strcasecmp(list[i].uuid, uuid) == 0)
            return (int)i;
    return -1;
}

int gaudit_av_known_set(const char *home, const char *uuid, const char *volume, const char *name, int add)
{
    if (!gaudit_av_uuid_ok(uuid) || (volume != NULL && !gaudit_av_label_ok(volume))
        || (name != NULL && !gaudit_av_label_ok(name)))
        return -1;
    gaudit_av_known list[GAUDIT_AV_DISKS_MAX];
    unsigned n = gaudit_av_known_disks(home, list, GAUDIT_AV_DISKS_MAX);
    int at = known_at(list, n, uuid), changed = 0;
    if (at < 0 && !add)
        return 1;
    if (at < 0) {
        if (n >= GAUDIT_AV_DISKS_MAX)
            return -1;
        at = (int)n;
        memset(&list[n], 0, sizeof list[n]);
        list[n].again = -1;
        snprintf(list[n].uuid, sizeof list[n].uuid, "%s", uuid);
        gaudit_av_disk all[GAUDIT_AV_DISKS_MAX];
        unsigned k = gaudit_av_disk_list(home, 0, all, GAUDIT_AV_DISKS_MAX);
        for (unsigned i = 0; i < k; i++)
            if (strcasecmp(all[i].uuid, uuid) == 0)
                snprintf(list[n].volume, sizeof list[n].volume, "%s", all[i].volume);
        n++;
        changed = 1;
    }
    if (volume != NULL && strcmp(list[at].volume, volume) != 0) {
        snprintf(list[at].volume, sizeof list[at].volume, "%s", volume);
        changed = 1;
    }
    if (name != NULL && strcmp(list[at].name, name) != 0) {
        snprintf(list[at].name, sizeof list[at].name, "%s", name);
        changed = 1;
    }
    return changed ? known_write(home, list, n) : 1;
}

int gaudit_av_disk_again(const char *home, const char *uuid, int again)
{
    if (again >= GAUDIT_AV_AGAIN_N)
        return -1;
    if (gaudit_av_known_set(home, uuid, NULL, NULL, 1) < 0)
        return -1;
    gaudit_av_known list[GAUDIT_AV_DISKS_MAX];
    unsigned n = gaudit_av_known_disks(home, list, GAUDIT_AV_DISKS_MAX);
    int at = known_at(list, n, uuid), changed = 0;
    if (at < 0)
        return -1;
    if (again >= 0 && list[at].again != again) {
        list[at].again = again;
        if (known_write(home, list, n) != 0)
            return -1;
        changed = 1;
    }
    int r = gaudit_av_except(home, uuid, list[at].volume, again < 0);
    return r < 0 ? -1 : changed || r == 0 ? 0 : 1;
}

int gaudit_av_again_for(const char *home, const char *uuid, int otherwise)
{
    gaudit_av_known list[GAUDIT_AV_DISKS_MAX];
    unsigned n = gaudit_av_known_disks(home, list, GAUDIT_AV_DISKS_MAX);
    int at = known_at(list, n, uuid);
    return at >= 0 && list[at].again >= 0 ? list[at].again : otherwise;
}

/* --- The list set aside --------------------------------------------------------- */

/* home's folder of that name, never through a link at its end, or -1. */
static int home_dir_at(const char *home, const char *rest)
{
    char path[1100];
    snprintf(path, sizeof path, "%s/%s", home, rest);
    return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

#define CONF_DIR  ".config/gaudit"
#define STATE_DIR ".local/state/gaudit"
#define MARK      "disk-list.undo"   /* the limit that was set, and that the rest is whole */
static const char *const list_files[] = { "disk-names", "disk-scan-exceptions" };

/* A folder of notes emptied and removed: only files, never through a link. */
static void drop_notes(int state, const char *name)
{
    int fd = openat(state, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    struct dirent *e;
    while (d != NULL && (e = readdir(d)) != NULL)
        if (e->d_name[0] != '.')
            (void)unlinkat(dirfd(d), e->d_name, 0);
    if (d != NULL)
        closedir(d);
    (void)unlinkat(state, name, AT_REMOVEDIR);
}

void gaudit_av_list_drop(const char *home)
{
    int conf = home_dir_at(home, CONF_DIR), state = home_dir_at(home, STATE_DIR);
    char aside[64];
    /* The mark first: without it the rest is nothing to give back. */
    if (conf >= 0)
        (void)unlinkat(conf, MARK, 0);
    for (size_t i = 0; conf >= 0 && i < sizeof list_files / sizeof list_files[0]; i++) {
        snprintf(aside, sizeof aside, "%s.undo", list_files[i]);
        (void)unlinkat(conf, aside, 0);
    }
    if (state >= 0) {
        drop_notes(state, "disk-scan.undo");
        close(state);
    }
    if (conf >= 0)
        close(conf);
}

int gaudit_av_list_set_aside(const char *home, int again)
{
    const char *id = gaudit_av_again_id(again);
    if (id == NULL)
        return -1;
    gaudit_av_list_drop(home);
    int conf = except_dir(home), state = home_dir_at(home, STATE_DIR);
    int moved = 0, ok = conf >= 0;
    char aside[64];
    if (ok && state >= 0)
        ok = renameat(state, "disk-scan", state, "disk-scan.undo") == 0 || errno == ENOENT;
    for (size_t i = 0; ok && i < sizeof list_files / sizeof list_files[0]; i++) {
        snprintf(aside, sizeof aside, "%s.undo", list_files[i]);
        ok = renameat(conf, list_files[i], conf, aside) == 0 || errno == ENOENT;
        moved += ok;
    }
    if (ok)
        ok = write_at(conf, MARK, id) == 0;
    if (!ok && conf >= 0) {
        /* As it was. */
        for (int i = 0; i < moved; i++) {
            snprintf(aside, sizeof aside, "%s.undo", list_files[i]);
            (void)renameat(conf, aside, conf, list_files[i]);
        }
        if (state >= 0)
            (void)renameat(state, "disk-scan.undo", state, "disk-scan");
    }
    if (conf >= 0)
        close(conf);
    if (state >= 0)
        close(state);
    return ok ? 0 : -1;
}

int gaudit_av_list_aside(const char *home)
{
    int conf = home_dir_at(home, CONF_DIR), there;
    if (conf < 0)
        return -1;
    char *id = read_at(conf, MARK, &there);
    close(conf);
    int again = gaudit_av_again_from_id(id);
    free(id);
    return again;
}

int gaudit_av_list_restore(const char *home)
{
    if (gaudit_av_list_aside(home) < 0)
        return -1;
    int conf = home_dir_at(home, CONF_DIR), state = home_dir_at(home, STATE_DIR);
    int ok = conf >= 0;
    char aside[64];
    for (size_t i = 0; ok && i < sizeof list_files / sizeof list_files[0]; i++) {
        snprintf(aside, sizeof aside, "%s.undo", list_files[i]);
        ok = renameat(conf, aside, conf, list_files[i]) == 0 || errno == ENOENT;
    }
    /* The notes one by one: a scan that ended meanwhile has made a newer. */
    int fd = state >= 0 ? openat(state, "disk-scan.undo", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (ok && fd >= 0) {
        ok = mkdirat(state, "disk-scan", 0700) == 0 || errno == EEXIST;
        int to = ok ? openat(state, "disk-scan", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
        DIR *d = to >= 0 ? fdopendir(fd) : NULL;
        struct dirent *e;
        struct stat st;
        ok = d != NULL;
        while (d != NULL && (e = readdir(d)) != NULL)
            if (e->d_name[0] != '.' && fstatat(to, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0
                && renameat(dirfd(d), e->d_name, to, e->d_name) != 0)
                ok = 0;
        if (d != NULL)
            closedir(d);
        else
            close(fd);
        if (to >= 0)
            close(to);
    } else if (fd >= 0) {
        close(fd);
    }
    if (conf >= 0)
        close(conf);
    if (state >= 0)
        close(state);
    if (ok)
        gaudit_av_list_drop(home);
    return ok ? 0 : -1;
}

int gaudit_av_disk_forget(const char *home, const char *uuid)
{
    if (!gaudit_av_uuid_ok(uuid))
        return -1;
    int changed = 0;
    gaudit_av_known list[GAUDIT_AV_DISKS_MAX];
    unsigned n = gaudit_av_known_disks(home, list, GAUDIT_AV_DISKS_MAX);
    int at = known_at(list, n, uuid);
    if (at >= 0) {
        memmove(&list[at], &list[at + 1], (size_t)(n - (unsigned)at - 1) * sizeof list[0]);
        if (known_write(home, list, n - 1) != 0)
            return -1;
        changed = 1;
    }
    int r = gaudit_av_except(home, uuid, "", 0);
    if (r < 0)
        return -1;
    changed |= r == 0;
    /* Its notes, the one that it has been asked about left: it is plugged
     * in now, and is not to be asked about again at once. */
    char path[1100];
    snprintf(path, sizeof path, "%s/.local/state/gaudit/disk-scan", home);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = dir >= 0 ? fdopendir(dir) : NULL;
    if (d == NULL) {
        if (dir >= 0)
            close(dir);
        return changed ? 0 : 1;
    }
    size_t l = strlen(uuid);
    struct dirent *e;
    int failed = 0;
    while ((e = readdir(d)) != NULL) {
        if (strncasecmp(e->d_name, uuid, l) != 0
            || (strcmp(e->d_name + l, "") != 0 && strcmp(e->d_name + l, ".progress") != 0))
            continue;
        if (unlinkat(dirfd(d), e->d_name, 0) == 0)
            changed = 1;
        else
            failed = 1;
    }
    closedir(d);
    return failed ? -1 : changed ? 0 : 1;
}

static int by_volume(const void *a, const void *b)
{
    const gaudit_av_disk *x = a, *y = b;
    int c = strcasecmp(x->volume, y->volume);
    return c != 0 ? c : strcasecmp(x->uuid, y->uuid);
}

/* The entry for uuid, made when it is not there; NULL when there is no room. */
static gaudit_av_disk *disk_for(gaudit_av_disk *out, unsigned *n, unsigned max, const char *uuid)
{
    for (unsigned i = 0; i < *n; i++)
        if (strcasecmp(out[i].uuid, uuid) == 0)
            return &out[i];
    if (*n >= max)
        return NULL;
    gaudit_av_disk *d = &out[(*n)++];
    memset(d, 0, sizeof *d);
    d->days = -1;
    d->again = -1;
    snprintf(d->uuid, sizeof d->uuid, "%s", uuid);
    return d;
}

unsigned gaudit_av_disk_list(const char *home, long long now, gaudit_av_disk *out, unsigned max)
{
    unsigned n = gaudit_av_disk_notes(home, now, out, max);
    gaudit_av_except_entry never[GAUDIT_AV_EXCEPT_MAX];
    unsigned ne = gaudit_av_exceptions(home, never, GAUDIT_AV_EXCEPT_MAX);
    for (unsigned i = 0; i < ne; i++) {
        gaudit_av_disk *d = disk_for(out, &n, max, never[i].uuid);
        if (d == NULL)
            continue;
        d->never = 1;
        if (never[i].label[0] != '\0')
            memcpy(d->volume, never[i].label, sizeof d->volume);
    }
    gaudit_av_known known[GAUDIT_AV_DISKS_MAX];
    unsigned nk = gaudit_av_known_disks(home, known, GAUDIT_AV_DISKS_MAX);
    for (unsigned i = 0; i < nk; i++) {
        gaudit_av_disk *d = disk_for(out, &n, max, known[i].uuid);
        if (d == NULL)
            continue;
        memcpy(d->name, known[i].name, sizeof d->name);
        d->again = known[i].again;
        if (known[i].volume[0] != '\0')
            memcpy(d->volume, known[i].volume, sizeof d->volume);
    }
    qsort(out, n, sizeof out[0], by_volume);
    return n;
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

int gaudit_av_parse_written(const char *stat, const char *inflight, unsigned long long *sectors,
                            unsigned *under_way)
{
    /* stat: reads, merged, sectors, ms, then the same for writes. */
    unsigned reads, writes;
    if (sscanf(stat, " %*u %*u %*u %*u %*u %*u %llu", sectors) != 1
        || sscanf(inflight, " %u %u", &reads, &writes) != 2)
        return -1;
    *under_way = writes;
    return 0;
}

static int read_small(const char *path, char *text, size_t len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, text, len - 1) : -1;
    if (fd >= 0)
        close(fd);
    text[n > 0 ? n : 0] = '\0';
    return n > 0 ? 0 : -1;
}

int gaudit_av_written(const char *uuid, unsigned long long *sectors, unsigned *under_way)
{
    char link[96], dev[PATH_MAX], path[PATH_MAX + 64], stat[256], inflight[64];
    if (!gaudit_av_uuid_ok(uuid))
        return -1;
    snprintf(link, sizeof link, "/dev/disk/by-uuid/%s", uuid);
    if (realpath(link, dev) == NULL)
        return -1;
    const char *name = strrchr(dev, '/') + 1;
    snprintf(path, sizeof path, "/sys/class/block/%s/stat", name);
    if (read_small(path, stat, sizeof stat) != 0)
        return -1;
    snprintf(path, sizeof path, "/sys/class/block/%s/inflight", name);
    if (read_small(path, inflight, sizeof inflight) != 0)
        return -1;
    return gaudit_av_parse_written(stat, inflight, sectors, under_way);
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

int gaudit_av_is_size(const char *name)
{
    size_t n = strspn(name, "0123456789");
    static const char *const units[] = { " B", " kB", " MB", " GB", " TB", " PB" };
    for (size_t i = 0; n > 0 && i < sizeof units / sizeof units[0]; i++)
        if (strcmp(name + n, units[i]) == 0)
            return 1;
    return 0;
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
