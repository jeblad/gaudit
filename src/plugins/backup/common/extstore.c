/* SPDX-License-Identifier: GPL-3.0-only */
/* A secondary copy on external disks, in rotation: the setup file, the
 * rotation and the device unit's name. See extstore.h. */
#define _POSIX_C_SOURCE 200809L
#include "extstore.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
int gaudit_xs_path_ok(const char *s)
{
    size_t n = strlen(s);
    if (n < 2 || n >= GAUDIT_XS_PATH_MAX || s[0] != '/' || s[n - 1] == '/')
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f)
            return 0;
        if (c == '/') {
            const char *part = s + i + 1;
            size_t len = strcspn(part, "/");
            if (len == 0 || (len == 1 && part[0] == '.') ||
                (len == 2 && part[0] == '.' && part[1] == '.'))
                return 0;
        }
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
                     "ExecStart=%s inserted %s\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=%s\n",
                     uuid, dev, dev, exe, uuid, dev);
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
