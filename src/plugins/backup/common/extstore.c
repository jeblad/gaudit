/* SPDX-License-Identifier: GPL-3.0-only */
/* A secondary copy on external disks, in rotation: the setup file, the
 * rotation and the device unit's name. See extstore.h. */
#define _POSIX_C_SOURCE 200809L
#include "extstore.h"

#include "av-disks.h"
#include "collector.h"
#include "probe-quote.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define TEXT_MAX (64 * 1024)

static int is_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int gaudit_xs_uuid_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > GAUDIT_XS_UUID_MAX || s[0] == '-' || s[n - 1] == '-')
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!is_hex(s[i]) && s[i] != '-')
            return 0;
    return 1;
}

/* A label as the user may give it: letters, digits, '_' and '-', and
 * spaces inside, never at either end. Kept to ASCII, since FAT stores a
 * label in a code page. */
int gaudit_xs_name_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > GAUDIT_XS_NAME_MAX || s[0] == ' ' || s[n - 1] == ' ')
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == ' '))
            return 0;
    }
    return 1;
}

int gaudit_xs_recipient_ok(const char *s)
{
    static const char bech32[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if (strlen(s) != GAUDIT_XS_RECIPIENT_LEN || strncmp(s, "age1", 4) != 0)
        return 0;
    for (const char *p = s + 4; *p; p++)
        if (!strchr(bech32, *p))
            return 0;
    return 1;
}

/* Absolute, no "." or ".." part, no empty part, no control byte. */
/* One UTF-8 character at s: its code point and length, or 0 when it is
 * not well-formed (overlong, a surrogate, past U+10FFFF, cut short). */
static size_t utf8_char(const unsigned char *s, unsigned long *cp)
{
    if (s[0] < 0x80) {
        *cp = s[0];
        return 1;
    }
    size_t len = (s[0] & 0xe0) == 0xc0 ? 2 : (s[0] & 0xf0) == 0xe0 ? 3 : (s[0] & 0xf8) == 0xf0 ? 4 : 0;
    if (len == 0)
        return 0;
    unsigned long v = s[0] & (0x7f >> len);
    for (size_t i = 1; i < len; i++) {
        if ((s[i] & 0xc0) != 0x80)
            return 0;
        v = (v << 6) | (s[i] & 0x3f);
    }
    static const unsigned long least[] = { 0, 0, 0x80, 0x800, 0x10000 };
    if (v < least[len] || v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff))
        return 0;
    *cp = v;
    return len;
}

/* A path is any the user may have, in a form that cannot be taken for
 * something else: absolute, its parts neither empty, "." nor "..", valid
 * UTF-8, and nothing that hides or turns what is shown (control
 * characters, zero-width ones, the marks that change the direction of
 * text), so the path on the page is the path used. It need not be on
 * this computer: the copies take it as it is in the backup. Borg is given
 * it with pp:, so it is always a path, never a pattern or an option. */
int gaudit_xs_path_ok(const char *s)
{
    size_t n = strlen(s);
    if (n < 2 || n >= GAUDIT_XS_PATH_MAX || s[0] != '/' || s[n - 1] == '/')
        return 0;
    for (size_t i = 0; i < n;) {
        unsigned long cp;
        size_t len = utf8_char((const unsigned char *)s + i, &cp);
        if (len == 0 || cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0x200b && cp <= 0x200f)
            || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2069) || cp == 0xfeff)
            return 0;
        if (len > 1) {
            i += len;
            continue;
        }
        unsigned char c = (unsigned char)s[i];
        if (c == '/') {
            const char *part = s + i + 1;
            size_t plen = strcspn(part, "/");
            if (plen == 0 || (plen == 1 && part[0] == '.') ||
                (plen == 2 && part[0] == '.' && part[1] == '.'))
                return 0;
        }
        i++;
    }
    return 1;
}

/* The keyring token: lower-case hex, so Borg's shell-like split of
 * BORG_PASSCOMMAND leaves it whole. */
int gaudit_xs_secret_ok(const char *s)
{
    if (strlen(s) != GAUDIT_XS_SECRET_LEN)
        return 0;
    for (const char *p = s; *p; p++)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
            return 0;
    return 1;
}

/* Copies the rest of a line after its keyword into out, checked for size. */
static int take(const char *line, const char *key, char *out, size_t size)
{
    size_t k = strlen(key);
    if (strncmp(line, key, k) != 0 || line[k] != ' ')
        return 0;
    const char *v = line + k + 1;
    size_t n = strlen(v);
    if (n == 0 || n >= size)
        return 0;
    memcpy(out, v, n + 1);
    return 1;
}

static int parse_keep(const char *s, unsigned *out)
{
    if (!*s || strlen(s) > 4)
        return 0;
    unsigned v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9')
            return 0;
        v = v * 10 + (unsigned)(*p - '0');
    }
    if ((s[0] == '0' && s[1]) || v > GAUDIT_XS_KEEP_MAX)
        return 0;
    *out = v;
    return 1;
}

/* Adds a checked path to a list, never twice. */
static int add_path(char list[][GAUDIT_XS_PATH_MAX], size_t *n, const char *value)
{
    if (*n == GAUDIT_XS_FOLDERS_MAX || !gaudit_xs_path_ok(value))
        return -1;
    for (size_t i = 0; i < *n; i++)
        if (strcmp(list[i], value) == 0)
            return -1;
    memcpy(list[(*n)++], value, strlen(value) + 1);
    return 0;
}

int gaudit_xs_parse(const char *text, size_t len, gaudit_xs_config *cfg, unsigned *bad_line)
{
    *bad_line = 0;
    memset(cfg, 0, sizeof *cfg);
    if (len == 0 || len > TEXT_MAX || text[len - 1] != '\n' || memchr(text, '\0', len))
        return -1;

    enum { HEADER, PERIOD, KEEP, RECIPIENT, REPO, SECRET, REST } want = HEADER;
    char line[GAUDIT_XS_PATH_MAX + 16];
    unsigned no = 0;
    const char *p = text, *end = text + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t n = (size_t)(nl - p);
        no++;
        *bad_line = no;
        if (n == 0 || n >= sizeof line)
            return -1;
        memcpy(line, p, n);
        line[n] = '\0';
        p = nl + 1;

        char value[GAUDIT_XS_PATH_MAX];
        switch (want) {
        case HEADER:
            if (strcmp(line, "gaudit-extstore 1") != 0)
                return -1;
            want = PERIOD;
            break;
        case PERIOD:
            if (strcmp(line, "period day") == 0)
                cfg->period = GAUDIT_XS_DAY;
            else if (strcmp(line, "period week") == 0)
                cfg->period = GAUDIT_XS_WEEK;
            else
                return -1;
            want = KEEP;
            break;
        case KEEP:
            if (!take(line, "keep", value, sizeof value) || !parse_keep(value, &cfg->keep))
                return -1;
            want = RECIPIENT;
            break;
        case RECIPIENT:
            if (!take(line, "recipient", cfg->recipient, sizeof cfg->recipient) ||
                !gaudit_xs_recipient_ok(cfg->recipient))
                return -1;
            want = REPO;
            break;
        case REPO:
            if (!take(line, "repo", cfg->repo, sizeof cfg->repo) || !gaudit_xs_path_ok(cfg->repo))
                return -1;
            want = SECRET;
            break;
        case SECRET:
            if (!take(line, "secret", cfg->secret, sizeof cfg->secret) ||
                !gaudit_xs_secret_ok(cfg->secret))
                return -1;
            want = REST;
            break;
        case REST:
            if (take(line, "include", value, sizeof value)) {
                /* Includes first, then excludes, then the disks. */
                if (cfg->n_excludes > 0 || cfg->n_disks > 0 ||
                    add_path(cfg->includes, &cfg->n_includes, value) != 0)
                    return -1;
            } else if (take(line, "exclude", value, sizeof value)) {
                if (cfg->n_disks > 0 || add_path(cfg->excludes, &cfg->n_excludes, value) != 0)
                    return -1;
            } else if (take(line, "disk", value, sizeof value)) {
                char *sp = strchr(value, ' ');
                if (!sp || cfg->n_disks == GAUDIT_XS_DISKS_MAX)
                    return -1;
                *sp = '\0';
                const char *uuid = value, *name = sp + 1;
                if (!gaudit_xs_uuid_ok(uuid) || !gaudit_xs_name_ok(name))
                    return -1;
                for (size_t i = 0; i < cfg->n_disks; i++)
                    if (strcmp(cfg->disks[i].uuid, uuid) == 0 || strcmp(cfg->disks[i].name, name) == 0)
                        return -1;
                gaudit_xs_disk *d = &cfg->disks[cfg->n_disks++];
                memcpy(d->uuid, uuid, strlen(uuid) + 1);
                memcpy(d->name, name, strlen(name) + 1);
            } else {
                return -1;
            }
            break;
        }
    }
    *bad_line = 0;
    return cfg->n_disks > 0 ? 0 : -1;
}

int gaudit_xs_format(const gaudit_xs_config *cfg, char *buf, size_t size)
{
    if (cfg->n_disks == 0 || cfg->n_disks > GAUDIT_XS_DISKS_MAX ||
        cfg->n_includes > GAUDIT_XS_FOLDERS_MAX || cfg->n_excludes > GAUDIT_XS_FOLDERS_MAX ||
        cfg->keep > GAUDIT_XS_KEEP_MAX ||
        !gaudit_xs_recipient_ok(cfg->recipient) || !gaudit_xs_path_ok(cfg->repo) ||
        !gaudit_xs_secret_ok(cfg->secret))
        return -1;
    size_t at = 0;
    int w = snprintf(buf, size,
                     "gaudit-extstore 1\nperiod %s\nkeep %u\nrecipient %s\nrepo %s\nsecret %s\n",
                     cfg->period == GAUDIT_XS_WEEK ? "week" : "day", cfg->keep, cfg->recipient,
                     cfg->repo, cfg->secret);
    if (w < 0 || (size_t)w >= size)
        return -1;
    at = (size_t)w;
    for (int list = 0; list < 2; list++) {
        size_t n = list ? cfg->n_excludes : cfg->n_includes;
        for (size_t i = 0; i < n; i++) {
            const char *path = list ? cfg->excludes[i] : cfg->includes[i];
            if (!gaudit_xs_path_ok(path))
                return -1;
            w = snprintf(buf + at, size - at, "%s %s\n", list ? "exclude" : "include", path);
            if (w < 0 || (size_t)w >= size - at)
                return -1;
            at += (size_t)w;
        }
    }
    for (size_t i = 0; i < cfg->n_disks; i++) {
        if (!gaudit_xs_uuid_ok(cfg->disks[i].uuid) || !gaudit_xs_name_ok(cfg->disks[i].name))
            return -1;
        w = snprintf(buf + at, size - at, "disk %s %s\n", cfg->disks[i].uuid, cfg->disks[i].name);
        if (w < 0 || (size_t)w >= size - at)
            return -1;
        at += (size_t)w;
    }
    /* What is written must read back as the same. */
    gaudit_xs_config check;
    unsigned bad;
    if (gaudit_xs_parse(buf, at, &check, &bad) != 0)
        return -1;
    return (int)at;
}

/* Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm). */
static long days_from_civil(long y, unsigned m, unsigned d)
{
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? (unsigned)-3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long)doe - 719468;
}

long gaudit_xs_local_day(time_t t)
{
    struct tm tm;
    if (!localtime_r(&t, &tm))
        return 0;
    return days_from_civil((long)tm.tm_year + 1900, (unsigned)tm.tm_mon + 1, (unsigned)tm.tm_mday);
}

static long floor_div(long a, long b)
{
    long q = a / b;
    return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q;
}

long gaudit_xs_period_of(gaudit_xs_period_kind kind, long day)
{
    return kind == GAUDIT_XS_WEEK ? floor_div(day - 4, 7) : day;
}

size_t gaudit_xs_owner(const gaudit_xs_config *cfg, long period)
{
    if (cfg->n_disks == 0)
        return 0;
    long n = (long)cfg->n_disks;
    long r = period % n;
    return (size_t)(r < 0 ? r + n : r);
}

int gaudit_xs_find(const gaudit_xs_config *cfg, const char *uuid)
{
    for (size_t i = 0; i < cfg->n_disks; i++)
        if (strcmp(cfg->disks[i].uuid, uuid) == 0)
            return (int)i;
    return -1;
}

int gaudit_xs_device_unit(const char *uuid, char *buf, size_t size)
{
    if (!gaudit_xs_uuid_ok(uuid))
        return -1;
    char path[64];
    snprintf(path, sizeof path, "dev/disk/by-uuid/%s", uuid);
    size_t at = 0;
    for (const char *p = path; *p; p++) {
        char c = *p;
        char esc[5];
        const char *out;
        if (c == '/')
            out = "-";
        else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == ':' || c == '_' || (c == '.' && p != path)) {
            esc[0] = c;
            esc[1] = '\0';
            out = esc;
        } else {
            snprintf(esc, sizeof esc, "\\x%02x", (unsigned char)c);
            out = esc;
        }
        size_t n = strlen(out);
        if (at + n >= size)
            return -1;
        memcpy(buf + at, out, n);
        at += n;
    }
    if (at + 7 >= size)
        return -1;
    memcpy(buf + at, ".device", 8);
    return (int)(at + 7);
}

int gaudit_xs_unit_name(const char *uuid, char *buf, size_t size)
{
    if (!gaudit_xs_uuid_ok(uuid))
        return -1;
    int n = snprintf(buf, size, "gaudit-extstore-%s.service", uuid);
    return n < 0 || (size_t)n >= size ? -1 : n;
}

static int exe_ok(const char *exe)
{
    if (!gaudit_xs_path_ok(exe))
        return 0;
    return strpbrk(exe, " \t\"'%$\\`;") == NULL;
}

int gaudit_xs_unit_text(const char *uuid, const char *exe, char *buf, size_t size)
{
    char dev[128];
    if (gaudit_xs_device_unit(uuid, dev, sizeof dev) < 0 || !exe_ok(exe))
        return -1;
    int n = snprintf(buf, size,
                     "# Written by gAudit: a copy to this disk is offered when it is put in.\n"
                     "[Unit]\n"
                     "Description=gAudit: offer a copy to the disk %s\n"
                     "BindsTo=%s\n"
                     "After=%s\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "RemainAfterExit=yes\n"
                     "ExecStart=%s inserted %s\n"
                     "ExecStop=%s removed %s\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=%s\n",
                     uuid, dev, dev, exe, uuid, exe, uuid, dev);
    return n < 0 || (size_t)n >= size ? -1 : n;
}

int gaudit_xs_config_path(const char *home, char *buf, size_t size)
{
    if (!gaudit_xs_path_ok(home))
        return -1;
    int n = snprintf(buf, size, "%s/.config/gaudit/extstore.conf", home);
    return n < 0 || (size_t)n >= size ? -1 : n;
}

int gaudit_xs_secret_key_ok(const char *s)
{
    static const char bech32[] = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
    if (strlen(s) != GAUDIT_XS_SECRET_KEY_LEN || strncmp(s, "AGE-SECRET-KEY-1", 16) != 0)
        return 0;
    for (const char *p = s + 16; *p; p++)
        if (!strchr(bech32, *p))
            return 0;
    return 1;
}

int gaudit_xs_keygen_parse(const char *text, char recipient[GAUDIT_XS_RECIPIENT_LEN + 1],
                           char secret[GAUDIT_XS_SECRET_KEY_LEN + 1])
{
    int have_public = 0, have_secret = 0;
    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        char line[256];
        if (n >= sizeof line)
            return -1;
        memcpy(line, p, n);
        line[n] = '\0';
        p += n + (nl ? 1 : 0);
        if (strncmp(line, "# created: ", 11) == 0)
            continue;
        if (strncmp(line, "# public key: ", 14) == 0) {
            if (have_public || !gaudit_xs_recipient_ok(line + 14))
                return -1;
            memcpy(recipient, line + 14, GAUDIT_XS_RECIPIENT_LEN + 1);
            have_public = 1;
        } else if (strncmp(line, "AGE-SECRET-KEY-1", 16) == 0) {
            if (have_secret || !gaudit_xs_secret_key_ok(line))
                return -1;
            memcpy(secret, line, GAUDIT_XS_SECRET_KEY_LEN + 1);
            have_secret = 1;
        } else if (line[0] != '\0') {
            return -1;
        }
    }
    return have_public && have_secret ? 0 : -1;
}

int gaudit_xs_minutes_left(unsigned long long done, unsigned long long total, unsigned long long run,
                           long long seconds)
{
    if (total <= done || run < 1000000 || seconds < 30)
        return -1;
    double minutes = (double)(total - done) * (double)seconds / (double)run / 60.0;
    if (minutes > 48 * 60)
        return -1;
    if (minutes < 5)
        return 0;
    int step = minutes < 55 ? 5 : 10, m = (int)minutes;
    return (m + (minutes > m) + step - 1) / step * step;
}

/* --- What the report knows of the copies ------------------------------- */

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static int state_path(const char *home, const char *uuid, char *buf, size_t size, int dir_only)
{
    if (!gaudit_xs_path_ok(home) || !gaudit_xs_uuid_ok(uuid))
        return -1;
    int n = dir_only ? snprintf(buf, size, "%s/.local/state/gaudit/extstore", home)
                     : snprintf(buf, size, "%s/.local/state/gaudit/extstore/%s", home, uuid);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

/* mkdir -p for the folders below home, each 0700, never through a link. */
static int make_dirs(const char *home, const char *rel)
{
    char path[GAUDIT_XS_PATH_MAX + 64];
    int n = snprintf(path, sizeof path, "%s/", home);
    if (n < 0 || (size_t)n >= sizeof path)
        return -1;
    const char *p = rel;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if ((size_t)n + len + 2 >= sizeof path)
            return -1;
        memcpy(path + n, p, len);
        n += (int)len;
        path[n] = '\0';
        struct stat st;
        if (mkdir(path, 0700) != 0 && errno != EEXIST)
            return -1;
        if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode))
            return -1;
        path[n++] = '/';
        path[n] = '\0';
        p += len + (slash ? 1 : 0);
    }
    return 0;
}

int gaudit_xs_state_write(const char *home, const char *uuid, long long made, long long written)
{
    char path[GAUDIT_XS_PATH_MAX + 64], tmp[GAUDIT_XS_PATH_MAX + 80], text[128];
    if (state_path(home, uuid, path, sizeof path, 0) != 0 || made < 0 || written < 0 ||
        make_dirs(home, ".local/state/gaudit/extstore") != 0)
        return -1;
    int len = snprintf(text, sizeof text, "gaudit-extstore-state 1\nmade %lld\nwritten %lld\n", made, written);
    snprintf(tmp, sizeof tmp, "%s.partial", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, (size_t)len) == len && fsync(fd) == 0;
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int gaudit_xs_state_read(const char *home, const char *uuid, long long *made, long long *written)
{
    char path[GAUDIT_XS_PATH_MAX + 64], text[129];
    *made = *written = 0;
    if (state_path(home, uuid, path, sizeof path, 0) != 0)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0)
        return -1;
    text[n] = '\0';
    long long m, w;
    char end;
    if (sscanf(text, "gaudit-extstore-state 1\nmade %lld\nwritten %lld%c", &m, &w, &end) != 3 || end != '\n' ||
        m < 0 || w < 0 || (size_t)n != strlen(text))
        return -1;
    *made = m;
    *written = w;
    return 0;
}

int gaudit_xs_format_summary(const gaudit_xs_summary *s, char *buf, size_t size)
{
    int n = s->configured
                ? snprintf(buf, size, "(bk-xs (configured 1) (period \"%s\") (disks %u))\n",
                           s->period == GAUDIT_XS_WEEK ? "week" : "day", s->disks)
                : snprintf(buf, size, "(bk-xs (configured 0) (period \"\") (disks 0))\n");
    return n < 0 || (size_t)n >= size || s->disks > GAUDIT_XS_DISKS_MAX ? -1 : 0;
}

int gaudit_xs_parse_summary(const char *line, gaudit_xs_summary *out)
{
    gaudit_xs_summary s = { 0 };
    char period[8] = "";
    int used = 0;
    if (sscanf(line, "(bk-xs (configured %d) (period \"%7[a-z]\") (disks %u))%n", &s.configured, period,
               &s.disks, &used) != 3) {
        used = 0;
        if (sscanf(line, "(bk-xs (configured %d) (period \"\") (disks %u))%n", &s.configured, &s.disks,
                   &used) != 2)
            return -1;
    }
    if (line[used] != '\0' || s.configured < 0 || s.configured > 1 || s.disks > GAUDIT_XS_DISKS_MAX)
        return -1;
    if (s.configured) {
        if (strcmp(period, "week") == 0)
            s.period = GAUDIT_XS_WEEK;
        else if (strcmp(period, "day") == 0)
            s.period = GAUDIT_XS_DAY;
        else
            return -1;
    } else if (period[0] != '\0' || s.disks != 0) {
        return -1;
    }
    if (out)
        *out = s;
    return 0;
}

static int disk_line_ok(const gaudit_xs_disk_line *d)
{
    return gaudit_xs_uuid_ok(d->uuid) && gaudit_xs_name_ok(d->volume) && gaudit_av_label_ok(d->name)
           && d->written >= 0 && d->made >= 0 && d->days >= -1 && (d->kept == 0 || d->kept == 1);
}

int gaudit_xs_format_disk_line(const gaudit_xs_disk_line *d, char *buf, size_t size)
{
    char name[sizeof d->name * 2 + 3];
    if (!disk_line_ok(d) || gaudit_probe_quote(name, sizeof name, d->name) != 0)
        return -1;
    int n = snprintf(buf, size, "(bk-xs-disk (uuid \"%s\") (volume \"%s\") (name %s) (written %lld) (made %lld) (days %lld) (kept %d))\n",
                     d->uuid, d->volume, name, d->written, d->made, d->days, d->kept);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_disk_line(const char *line, gaudit_xs_disk_line *out)
{
    gaudit_xs_disk_line d = { 0 };
    char copy[1024];
    long long v[4];
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "uuid", .text = d.uuid, .text_len = sizeof d.uuid },
        { .key = "volume", .text = d.volume, .text_len = sizeof d.volume },
        { .key = "name", .text = d.name, .text_len = sizeof d.name },
        { .key = "written", .value = &v[0], .max = 100000000000LL },
        { .key = "made", .value = &v[1], .max = 100000000000LL },
        { .key = "days", .value = &v[2], .min = -1, .max = 10000000 },
        { .key = "kept", .value = &v[3], .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-disk", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    d.written = v[0];
    d.made = v[1];
    d.days = v[2];
    d.kept = (int)v[3];
    if (!disk_line_ok(&d))
        return -1;
    if (out)
        *out = d;
    return 0;
}

int gaudit_xs_format_folder_line(int exclude, int here, const char *path, char *buf, size_t size)
{
    char quoted[GAUDIT_XS_PATH_MAX * 2 + 3];
    if (path == NULL || !gaudit_xs_path_ok(path) || (here != 0 && here != 1)
        || gaudit_probe_quote(quoted, sizeof quoted, path) != 0)
        return -1;
    int n = snprintf(buf, size, "(bk-xs-folder (kind \"%s\") (here %d) (path %s))\n", exclude ? "exclude" : "include",
                     here, quoted);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

/* Read by hand, strictly: a path may be longer than the shared parser's
 * text fields take. Only \" and \\ are escapes. */
int gaudit_xs_parse_folder_line(const char *line, int *exclude, int *here, char *path, size_t size)
{
    static const char inc[] = "(bk-xs-folder (kind \"include\") (here ";
    static const char exc[] = "(bk-xs-folder (kind \"exclude\") (here ";
    static const char tail[] = ") (path \"";
    char p[GAUDIT_XS_PATH_MAX];
    int ex, h;
    const char *c;
    if (strncmp(line, inc, sizeof inc - 1) == 0) {
        ex = 0;
        c = line + sizeof inc - 1;
    } else if (strncmp(line, exc, sizeof exc - 1) == 0) {
        ex = 1;
        c = line + sizeof exc - 1;
    } else {
        return -1;
    }
    if ((*c != '0' && *c != '1') || strncmp(c + 1, tail, sizeof tail - 1) != 0)
        return -1;
    h = *c - '0';
    c += 1 + sizeof tail - 1;
    size_t n = 0;
    for (; *c != '"'; c++) {
        unsigned char ch = (unsigned char)*c;
        if (ch == '\\') {
            ch = (unsigned char)*++c;
            if (ch != '"' && ch != '\\')
                return -1;
        } else if (ch < 0x20 || ch == 0x7f) {
            return -1;
        }
        if (n + 1 >= sizeof p)
            return -1;
        p[n++] = (char)ch;
    }
    p[n] = '\0';
    if (strcmp(c, "\"))") != 0 && strcmp(c, "\"))\n") != 0)
        return -1;
    if (!gaudit_xs_path_ok(p))
        return -1;
    if (exclude != NULL)
        *exclude = ex;
    if (here != NULL)
        *here = h;
    if (path != NULL && snprintf(path, size, "%s", p) >= (int)size)
        return -1;
    return 0;
}

/* A folder at that path on this computer now, as the user sees it; a
 * link to a folder counts, since the path is there. */
static int is_dir(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int gaudit_xs_kept(const char *root, const char *uuid)
{
    char path[512];
    struct stat st;
    if (!gaudit_xs_uuid_ok(uuid))
        return 0;
    snprintf(path, sizeof path, "%s/etc/systemd/system/gaudit-xs-writer.socket", root);
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return 0;
    snprintf(path, sizeof path, "%s/etc/udev/rules.d/90-gaudit-xs.rules", root);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    static char text[16 * 1024 + 1];
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0)
        return 0;
    text[n] = '\0';
    char want[128];
    snprintf(want, sizeof want, "ENV{ID_FS_UUID}==\"%s\",", uuid);
    for (char *l = text; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
        if (strncmp(l, "SUBSYSTEM==\"block\", ", 20) == 0 && strncmp(l + 20, want, strlen(want)) == 0)
            return 1;
    return 0;
}

int gaudit_xs_collect(const char *home, const char *root, long long now, FILE *out)
{
    char path[GAUDIT_XS_PATH_MAX + 64], buf[512];
    static char text[64 * 1024 + 1];
    gaudit_xs_config cfg;
    gaudit_xs_summary sum = { 0 };
    unsigned bad;
    size_t len = 0;
    int fd = gaudit_xs_config_path(home, path, sizeof path) > 0 ? open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (fd >= 0) {
        ssize_t n;
        while (len < sizeof text - 1 && (n = read(fd, text + len, sizeof text - 1 - len)) > 0)
            len += (size_t)n;
        close(fd);
        sum.configured = len < sizeof text - 1 && gaudit_xs_parse(text, len, &cfg, &bad) == 0;
    }
    if (sum.configured) {
        sum.period = cfg.period;
        sum.disks = (unsigned)cfg.n_disks;
    }
    if (gaudit_xs_format_summary(&sum, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return -1;
    static gaudit_av_known known[64];
    unsigned nk = sum.configured ? gaudit_av_known_disks(home, known, sizeof known / sizeof known[0]) : 0;
    for (size_t i = 0; sum.configured && i < cfg.n_disks; i++) {
        gaudit_xs_disk_line d = { 0 };
        memcpy(d.uuid, cfg.disks[i].uuid, sizeof d.uuid);
        memcpy(d.volume, cfg.disks[i].name, sizeof d.volume);
        /* The user's own name, shared with Antivirus' disks. */
        for (unsigned k = 0; k < nk; k++)
            if (strcasecmp(known[k].uuid, d.uuid) == 0 && gaudit_av_label_ok(known[k].name))
                snprintf(d.name, sizeof d.name, "%s", known[k].name);
        gaudit_xs_state_read(home, cfg.disks[i].uuid, &d.made, &d.written);
        d.days = d.written > 0 ? (now > d.written ? (now - d.written) / 86400 : 0) : -1;
        d.kept = gaudit_xs_kept(root, d.uuid);
        if (gaudit_xs_format_disk_line(&d, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
            return -1;
    }
    /* Within the longest line the GUI takes (2048); a path that would not
     * fit, quoted, is left out of the list rather than the collection. */
    static char fbuf[2000];
    for (size_t i = 0; sum.configured && i < cfg.n_includes; i++)
        if (gaudit_xs_format_folder_line(0, is_dir(cfg.includes[i]), cfg.includes[i], fbuf, sizeof fbuf) == 0
            && fputs(fbuf, out) < 0)
            return -1;
    for (size_t i = 0; sum.configured && i < cfg.n_excludes; i++)
        if (gaudit_xs_format_folder_line(1, is_dir(cfg.excludes[i]), cfg.excludes[i], fbuf, sizeof fbuf) == 0
            && fputs(fbuf, out) < 0)
            return -1;
    return 0;
}
