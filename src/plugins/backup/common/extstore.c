/* SPDX-License-Identifier: GPL-3.0-only */
/* A secondary copy on external disks, in rotation: the setup file, the
 * rotation and the device unit's name. See extstore.h. */
#define _DEFAULT_SOURCE   /* realpath, besides POSIX 2008 */
#define _POSIX_C_SOURCE 200809L
#include "extstore.h"

#include "av-disks.h"
#include "cloud-folders.h"
#include "collector.h"
#include "probe-quote.h"
#include "../../../helper/sha256.h"   /* the fingerprint of what the copies take */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int service_ok(const char *s);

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
int gaudit_xs_repo_in_use(const char *repo)
{
    if (repo == NULL || repo[0] != '/')
        return -1;
    int dir = open(repo, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return -1;
    struct stat st;
    int used = fstatat(dir, "lock.exclusive", &st, AT_SYMLINK_NOFOLLOW) == 0
               || fstatat(dir, "lock.roster", &st, AT_SYMLINK_NOFOLLOW) == 0;
    close(dir);
    return used;
}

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

int gaudit_xs_slot_name_ok(const char *s)
{
    size_t n = strlen(s);
    if (n > GAUDIT_XS_SLOT_NAME_MAX || (n > 0 && (s[0] == ' ' || s[n - 1] == ' ')))
        return 0;
    for (size_t i = 0; i < n;) {
        unsigned long cp;
        size_t len = utf8_char((const unsigned char *)s + i, &cp);
        if (len == 0 || cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0x200b && cp <= 0x200f)
            || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2069) || cp == 0xfeff || cp == '"'
            || cp == '\\')
            return 0;
        i += len;
    }
    return 1;
}

unsigned gaudit_xs_cloud_kept(const gaudit_xs_config *cfg)
{
    unsigned n = 0;
    for (size_t i = 0; i < cfg->n_slots; i++)
        n += !cfg->slots[i].marked;
    return n;
}

void gaudit_xs_selection(const gaudit_xs_config *cfg, char out[65])
{
    gaudit_sha256 ctx;
    unsigned char d[32];
    gaudit_sha256_init(&ctx);
    if (cfg->n_includes == 0)
        gaudit_sha256_update(&ctx, "all\n", 4);
    for (size_t i = 0; i < cfg->n_includes; i++) {
        gaudit_sha256_update(&ctx, "include ", 8);
        gaudit_sha256_update(&ctx, cfg->includes[i], strlen(cfg->includes[i]));
        gaudit_sha256_update(&ctx, "\n", 1);
    }
    for (size_t i = 0; i < cfg->n_excludes; i++) {
        gaudit_sha256_update(&ctx, "exclude ", 8);
        gaudit_sha256_update(&ctx, cfg->excludes[i], strlen(cfg->excludes[i]));
        gaudit_sha256_update(&ctx, "\n", 1);
    }
    gaudit_sha256_final(&ctx, d);
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", d[i]);
}

void gaudit_xs_selection_fill(const char base[65], unsigned id, char out[65])
{
    char text[96];
    int n = snprintf(text, sizeof text, "fill %.64s %u\n", base, id);
    gaudit_sha256_hex(text, (size_t)n, out);
}

int gaudit_xs_selection_is(const char *sel, const char base[65])
{
    if (sel == NULL || strlen(sel) != 64)
        return 0;
    if (strcmp(sel, base) == 0)
        return 1;
    char f[65];
    for (unsigned id = 1; id <= GAUDIT_XS_SLOT_ID_MAX; id++) {
        gaudit_xs_selection_fill(base, id, f);
        if (strcmp(sel, f) == 0)
            return 1;
    }
    return 0;
}

static int sel_ok(const char *s)
{
    if (s == NULL || strlen(s) != 64)
        return 0;
    for (; *s; s++)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f')))
            return 0;
    return 1;
}

/* One slot line's value ("ID -|x [NAME]") into position i, checked. */
static int parse_slot(const char *v, gaudit_xs_config *cfg)
{
    unsigned id = 0;
    const char *p = v;
    if (*p < '1' || *p > '9')
        return -1;
    while (*p >= '0' && *p <= '9' && id <= GAUDIT_XS_SLOT_ID_MAX)
        id = id * 10 + (unsigned)(*p++ - '0');
    if (id > GAUDIT_XS_SLOT_ID_MAX || *p++ != ' ' || (*p != '-' && *p != 'x'))
        return -1;
    int marked = *p++ == 'x';
    if (*p != '\0' && (*p != ' ' || p[1] == '\0'))
        return -1;
    const char *name = *p ? p + 1 : "";
    if (!gaudit_xs_slot_name_ok(name) || cfg->n_slots >= cfg->cloud_keep)
        return -1;
    for (size_t i = 0; i < cfg->n_slots; i++)
        if (cfg->slots[i].id == id)
            return -1;
    cfg->slots[cfg->n_slots].id = id;
    cfg->slots[cfg->n_slots].marked = marked;
    snprintf(cfg->slots[cfg->n_slots].name, sizeof cfg->slots[0].name, "%s", name);
    cfg->n_slots++;
    return 0;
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
            if (take(line, "slot", value, sizeof value)) {
                if (!cfg->cloud[0] || parse_slot(value, cfg) != 0)
                    return -1;
            } else if (take(line, "include", value, sizeof value)) {
                /* Includes first, then excludes, then the disks. */
                if (cfg->n_excludes > 0 || cfg->n_disks > 0 ||
                    add_path(cfg->includes, &cfg->n_includes, value) != 0)
                    return -1;
            } else if (take(line, "exclude", value, sizeof value)) {
                if (cfg->n_disks > 0 || cfg->cloud[0] || add_path(cfg->excludes, &cfg->n_excludes, value) != 0)
                    return -1;
            } else if (take(line, "cloud", value, sizeof value)) {
                /* The last line, at most once. */
                char keep[4], profile[12];
                int at = 0;
                if (cfg->cloud[0] || sscanf(value, "%3[0-9] %11[a-z] %n", keep, profile, &at) != 2 || at == 0)
                    return -1;
                if (strlen(keep) != 1 || keep[0] < '1' || keep[0] > '0' + GAUDIT_XS_CLOUD_KEEP_MAX)
                    return -1;
                cfg->cloud_keep = (unsigned)(keep[0] - '0');
                if (strcmp(profile, "week") == 0)
                    cfg->cloud_profile = GAUDIT_XS_CLOUD_WEEK;
                else if (strcmp(profile, "fortnight") == 0)
                    cfg->cloud_profile = GAUDIT_XS_CLOUD_FORTNIGHT;
                else if (strcmp(profile, "month") == 0)
                    cfg->cloud_profile = GAUDIT_XS_CLOUD_MONTH;
                else
                    return -1;
                /* Exactly as written: one space between each. */
                char head[20];
                int hn = snprintf(head, sizeof head, "%s %s ", keep, profile);
                if (hn != at || strncmp(value, head, (size_t)hn) != 0)
                    return -1;
                /* Kept by root: the container's folder after "root", and
                 * the service before it when known. */
                const char *path = value + at;
                if (strncmp(path, "root ", 5) == 0) {
                    cfg->cloud_root = 1;
                    path += 5;
                    if (*path != '/') {
                        size_t sl = strcspn(path, " ");
                        if (sl == 0 || sl >= sizeof cfg->cloud_service || path[sl] != ' ')
                            return -1;
                        memcpy(cfg->cloud_service, path, sl);
                        cfg->cloud_service[sl] = '\0';
                        if (!service_ok(cfg->cloud_service))
                            return -1;
                        path += sl + 1;
                    }
                }
                if (!gaudit_xs_path_ok(path))
                    return -1;
                snprintf(cfg->cloud, sizeof cfg->cloud, "%s", path);
            } else if (take(line, "disk", value, sizeof value)) {
                char *sp = strchr(value, ' ');
                if (!sp || cfg->n_disks == GAUDIT_XS_DISKS_MAX || cfg->cloud[0])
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
    /* Without slot lines, positions 1 to N; with some, exactly N; and one
     * at least not marked, since the writer keeps one. */
    if (cfg->cloud[0] && cfg->n_slots == 0) {
        for (unsigned i = 0; i < cfg->cloud_keep; i++)
            cfg->slots[i].id = i + 1;
        cfg->n_slots = cfg->cloud_keep;
    }
    if (cfg->cloud[0] && (cfg->n_slots != cfg->cloud_keep || gaudit_xs_cloud_kept(cfg) == 0))
        return -1;
    return cfg->n_disks > 0 || cfg->cloud[0] ? 0 : -1;
}

int gaudit_xs_format(const gaudit_xs_config *cfg, char *buf, size_t size)
{
    if ((cfg->n_disks == 0 && !cfg->cloud[0]) || cfg->n_disks > GAUDIT_XS_DISKS_MAX ||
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
    if (cfg->cloud[0]) {
        static const char *const profiles[] = { "week", "fortnight", "month" };
        if (cfg->cloud_keep < 1 || cfg->cloud_keep > GAUDIT_XS_CLOUD_KEEP_MAX ||
            (unsigned)cfg->cloud_profile > GAUDIT_XS_CLOUD_MONTH || !gaudit_xs_path_ok(cfg->cloud))
            return -1;
        if (cfg->cloud_service[0] && (!cfg->cloud_root || !service_ok(cfg->cloud_service)))
            return -1;
        w = snprintf(buf + at, size - at, "cloud %u %s %s%s%s%s\n", cfg->cloud_keep, profiles[cfg->cloud_profile],
                     cfg->cloud_root ? "root " : "", cfg->cloud_service, cfg->cloud_service[0] ? " " : "",
                     cfg->cloud);
        if (w < 0 || (size_t)w >= size - at)
            return -1;
        at += (size_t)w;
        if (cfg->n_slots != 0 && cfg->n_slots != cfg->cloud_keep)
            return -1;
        unsigned kept = 0;
        for (unsigned i = 0; i < cfg->cloud_keep; i++) {
            unsigned id = cfg->n_slots ? cfg->slots[i].id : i + 1;
            int marked = cfg->n_slots ? cfg->slots[i].marked : 0;
            const char *name = cfg->n_slots ? cfg->slots[i].name : "";
            if (id < 1 || id > GAUDIT_XS_SLOT_ID_MAX || !gaudit_xs_slot_name_ok(name))
                return -1;
            for (unsigned k = 0; k < i && cfg->n_slots; k++)
                if (cfg->slots[k].id == id)
                    return -1;
            kept += !marked;
            w = snprintf(buf + at, size - at, "slot %u %c%s%s\n", id, marked ? 'x' : '-', name[0] ? " " : "", name);
            if (w < 0 || (size_t)w >= size - at)
                return -1;
            at += (size_t)w;
        }
        if (kept == 0)
            return -1;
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

int gaudit_xs_cloud_service_text(const char *exe, char *buf, size_t size)
{
    if (!exe_ok(exe))
        return -1;
    int n = snprintf(buf, size,
                     GAUDIT_XS_CLOUD_MARK "\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Backup page.\n"
                     "[Unit]\n"
                     "Description=gAudit: write a copy to the cloud folder when one is due\n"
                     "ConditionACPower=true\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "ExecStart=%s cloud\n"
                     "TimeoutStartSec=infinity\n"
                     "Nice=19\n"
                     "IOSchedulingClass=idle\n",
                     exe);
    return n < 0 || (size_t)n >= size ? -1 : n;
}

int gaudit_xs_cloud_timer_text(char *buf, size_t size)
{
    int n = snprintf(buf, size,
                     GAUDIT_XS_CLOUD_MARK "\n"
                     "# gAudit replaces or removes this file only while it is exactly as\n"
                     "# written. To change it, use gAudit's Backup page.\n"
                     "[Unit]\n"
                     "Description=gAudit: look each day whether a copy to the cloud folder is due\n"
                     "\n"
                     "[Timer]\n"
                     "OnCalendar=daily\n"
                     "Persistent=true\n"
                     "RandomizedDelaySec=1h\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=timers.target\n");
    return n < 0 || (size_t)n >= size ? -1 : n;
}

unsigned gaudit_xs_cloud_days(gaudit_xs_cloud_profile profile)
{
    switch (profile) {
    case GAUDIT_XS_CLOUD_WEEK:
        return 7;
    case GAUDIT_XS_CLOUD_FORTNIGHT:
        return 14;
    case GAUDIT_XS_CLOUD_MONTH:
        return 30;
    }
    return 0;
}

int gaudit_xs_cloud_due(gaudit_xs_cloud_profile profile, long long written, long long now)
{
    unsigned days = gaudit_xs_cloud_days(profile);
    if (days == 0)
        return 0;
    if (written <= 0 || written > now)
        return 1;   /* never, or a clock set back: better a copy too many */
    return now - written >= (long long)days * 86400 - 43200;
}

/* An archive's name as the writer takes it: letters, digits and ._:+-,
 * at most 100, not starting with a dot. */
static int archive_name_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 100 || s[0] == '.')
        return 0;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              strchr("._:+-", *p)))
            return 0;
    return 1;
}

/* The first number under key after "archives", or -1. */
long long gaudit_xs_info_number(const char *json, const char *key)
{
    char quoted[64];
    if (key == NULL || snprintf(quoted, sizeof quoted, "\"%s\"", key) >= (int)sizeof quoted)
        return -1;
    const char *a = json != NULL ? strstr(json, "\"archives\"") : NULL;
    const char *k = a != NULL ? strstr(a, quoted) : NULL;
    if (k == NULL)
        return -1;
    k += strlen(quoted);
    while (*k == ' ' || *k == '\t' || *k == '\n' || *k == '\r')
        k++;
    if (*k++ != ':')
        return -1;
    while (*k == ' ' || *k == '\t' || *k == '\n' || *k == '\r')
        k++;
    if (*k < '0' || *k > '9')
        return -1;
    long long v = 0;
    for (; *k >= '0' && *k <= '9'; k++) {
        if (v > 100000000000000000LL)
            return -1;
        v = v * 10 + (*k - '0');
    }
    return v;
}

long long gaudit_xs_info_size(const char *json)
{
    return gaudit_xs_info_number(json, "compressed_size");
}

int gaudit_xs_info_name(const char *json, char *buf, size_t size)
{
    const char *a = json != NULL ? strstr(json, "\"archives\"") : NULL;
    const char *k = a != NULL ? strstr(a, "\"name\"") : NULL;
    if (k == NULL || size == 0)
        return -1;
    k += strlen("\"name\"");
    while (*k == ' ' || *k == '\t' || *k == '\n' || *k == '\r')
        k++;
    if (*k++ != ':')
        return -1;
    while (*k == ' ' || *k == '\t' || *k == '\n' || *k == '\r')
        k++;
    if (*k++ != '"')
        return -1;
    size_t n = 0;
    for (; *k != '"'; k++) {
        if (*k == '\0' || *k == '\\' || n + 1 >= size)
            return -1;
        buf[n++] = *k;
    }
    buf[n] = '\0';
    return archive_name_ok(buf) ? 0 : -1;
}

int gaudit_xs_config_path(const char *home, char *buf, size_t size)
{
    if (!gaudit_xs_path_ok(home))
        return -1;
    int n = snprintf(buf, size, "%s/.config/gaudit/extstore.conf", home);
    return n < 0 || (size_t)n >= size ? -1 : n;
}

int gaudit_xs_config_write(const char *home, const gaudit_xs_config *cfg)
{
    static char text[TEXT_MAX];
    char path[GAUDIT_XS_PATH_MAX + 64], tmp[GAUDIT_XS_PATH_MAX + 80];
    int len = gaudit_xs_format(cfg, text, sizeof text);
    if (len < 0 || gaudit_xs_config_path(home, path, sizeof path) < 0)
        return -1;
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

int gaudit_xs_state_write_sel(const char *home, const char *uuid, long long made, long long written,
                              const char *sel)
{
    char path[GAUDIT_XS_PATH_MAX + 64], tmp[GAUDIT_XS_PATH_MAX + 80], text[192];
    if (state_path(home, uuid, path, sizeof path, 0) != 0 || made < 0 || written < 0 ||
        (sel != NULL && !sel_ok(sel)) || make_dirs(home, ".local/state/gaudit/extstore") != 0)
        return -1;
    int len = sel != NULL
                  ? snprintf(text, sizeof text, "gaudit-extstore-state 2\nmade %lld\nwritten %lld\nselection %s\n", made,
                             written, sel)
                  : snprintf(text, sizeof text, "gaudit-extstore-state 1\nmade %lld\nwritten %lld\n", made, written);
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

int gaudit_xs_state_write(const char *home, const char *uuid, long long made, long long written)
{
    return gaudit_xs_state_write_sel(home, uuid, made, written, NULL);
}

int gaudit_xs_state_read_sel(const char *home, const char *uuid, long long *made, long long *written, char sel[65])
{
    char path[GAUDIT_XS_PATH_MAX + 64], text[193];
    *made = *written = 0;
    if (sel != NULL)
        sel[0] = '\0';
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
    char end, s[65];
    int used = 0;
    if ((size_t)n != strlen(text))
        return -1;
    if (sscanf(text, "gaudit-extstore-state 1\nmade %lld\nwritten %lld%c%n", &m, &w, &end, &used) == 3 && end == '\n'
        && (size_t)used == (size_t)n) {
        s[0] = '\0';
    } else if (sscanf(text, "gaudit-extstore-state 2\nmade %lld\nwritten %lld\nselection %64s%c%n", &m, &w, s, &end,
                      &used) == 4
               && end == '\n' && (size_t)used == (size_t)n && sel_ok(s)) {
    } else {
        return -1;
    }
    if (m < 0 || w < 0)
        return -1;
    *made = m;
    *written = w;
    if (sel != NULL)
        memcpy(sel, s, 65);
    return 0;
}

int gaudit_xs_state_read(const char *home, const char *uuid, long long *made, long long *written)
{
    return gaudit_xs_state_read_sel(home, uuid, made, written, NULL);
}

static int writing_path(const char *key, char *buf, size_t size, int dir_only)
{
    if (strcmp(key, "cloud") != 0 && !gaudit_xs_uuid_ok(key))
        return -1;
    unsigned uid = (unsigned)getuid();
    int n = dir_only ? snprintf(buf, size, "/run/user/%u/gaudit", uid)
                     : snprintf(buf, size, "/run/user/%u/gaudit/writing-%s", uid, key);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_writing_set(const char *key, int on)
{
    char dir[96], path[160], tmp[176];
    if (writing_path(key, dir, sizeof dir, 1) != 0 || writing_path(key, path, sizeof path, 0) != 0)
        return -1;
    if (!on)
        return unlink(path) == 0 || errno == ENOENT ? 0 : -1;
    struct stat st;
    if ((mkdir(dir, 0700) != 0 && errno != EEXIST) || lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)
        || st.st_uid != getuid())
        return -1;
    char text[32];
    int len = snprintf(text, sizeof text, "%ld\n", (long)getpid());
    snprintf(tmp, sizeof tmp, "%s.partial", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, (size_t)len) == len;
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int gaudit_xs_writing_result_set(const char *key, const char *code, const char *message)
{
    char dir[96], path[160], tmp[176];
    if (writing_path(key, dir, sizeof dir, 1) != 0 || code == NULL
        || (strcmp(code, "ok") != 0 && strcmp(code, "already") != 0 && strcmp(code, "failed") != 0
            && strcmp(code, "kept") != 0))
        return -1;
    int n = snprintf(path, sizeof path, "%s/done-%s", dir, key);
    if (n < 0 || (size_t)n >= sizeof path)
        return -1;
    struct stat st;
    if ((mkdir(dir, 0700) != 0 && errno != EEXIST) || lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)
        || st.st_uid != getuid())
        return -1;
    /* One line: the message's own line breaks and controls made spaces. */
    char text[600];
    int len = snprintf(text, sizeof text, "%s\n%.500s\n", code, message != NULL ? message : "");
    if (len < 0 || (size_t)len >= sizeof text)
        return -1;
    size_t at = strlen(code) + 1;
    for (int i = (int)at; i < len - 1; i++)
        if ((unsigned char)text[i] < 0x20)
            text[i] = ' ';
    snprintf(tmp, sizeof tmp, "%s.partial", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, (size_t)len) == len;
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int gaudit_xs_writing_result_take(const char *key, char *code, size_t code_size, char *message, size_t message_size)
{
    char dir[96], path[160], text[600];
    if (writing_path(key, dir, sizeof dir, 1) != 0)
        return -1;
    int n = snprintf(path, sizeof path, "%s/done-%s", dir, key);
    if (n < 0 || (size_t)n >= sizeof path)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t len = read(fd, text, sizeof text - 1);
    close(fd);
    unlink(path);
    if (len <= 0)
        return -1;
    text[len] = '\0';
    char *nl = strchr(text, '\n');
    char *nl2 = nl != NULL ? strchr(nl + 1, '\n') : NULL;
    if (nl == NULL || nl2 == NULL || nl2[1] != '\0')
        return -1;
    *nl = *nl2 = '\0';
    if (strcmp(text, "ok") != 0 && strcmp(text, "already") != 0 && strcmp(text, "failed") != 0
        && strcmp(text, "kept") != 0)
        return -1;
    snprintf(code, code_size, "%s", text);
    snprintf(message, message_size, "%s", nl + 1);
    return 0;
}

int gaudit_xs_writing_under_way(const char *key, const char *program)
{
    char path[160], text[32];
    if (program == NULL || program[0] != '/' || writing_path(key, path, sizeof path, 0) != 0)
        return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0)
        return 0;
    text[n] = '\0';
    char *end;
    long pid = strtol(text, &end, 10);
    if (pid <= 1 || *end != '\n')
        return 0;
    /* A mark left by a process that is gone says nothing, nor one whose
     * process id now belongs to another program: only one running
     * program, told by what it runs, never by its name, which a program
     * that starts itself again through /proc/self/exe does not keep. */
    char exe_link[48], exe[PATH_MAX], want[PATH_MAX];
    snprintf(exe_link, sizeof exe_link, "/proc/%ld/exe", pid);
    ssize_t len = readlink(exe_link, exe, sizeof exe - 1);
    if (len <= 0 || realpath(program, want) == NULL)
        return 0;
    exe[len] = '\0';
    /* A program replaced while it runs (an upgrade, a new build) is shown
     * with " (deleted)" after its path: still the same program. */
    static const char gone[] = " (deleted)";
    size_t el = strlen(exe), gl = sizeof gone - 1;
    if (el > gl && strcmp(exe + el - gl, gone) == 0)
        exe[el - gl] = '\0';
    return strcmp(exe, want) == 0;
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
    int n = snprintf(buf, size,
                     "(bk-xs-disk (uuid \"%s\") (volume \"%s\") (name %s) (written %lld) (made %lld) (days %lld) (kept %d) "
                     "(changes %d))\n",
                     d->uuid, d->volume, name, d->written, d->made, d->days, d->kept, d->changes ? 1 : 0);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_disk_line(const char *line, gaudit_xs_disk_line *out)
{
    gaudit_xs_disk_line d = { 0 };
    char copy[1024];
    long long v[5];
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
        { .key = "changes", .value = &v[4], .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-disk", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    d.written = v[0];
    d.made = v[1];
    d.days = v[2];
    d.kept = (int)v[3];
    d.changes = (int)v[4];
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

static const char *const cloud_every[] = { "week", "fortnight", "month" };

static int service_ok(const char *s)
{
    size_t n = strlen(s);
    if (n >= 16)
        return 0;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || *s == '-'))
            return 0;
    return 1;
}

static int cloud_line_ok(const gaudit_xs_cloud_line *c)
{
    return service_ok(c->service) && (c->changes == 0 || c->changes == 1) && gaudit_xs_path_ok(c->path) && c->keep >= 1 && c->keep <= GAUDIT_XS_CLOUD_KEEP_MAX
           && (unsigned)c->profile <= GAUDIT_XS_CLOUD_MONTH && (c->here == 0 || c->here == 1)
           && c->read >= 0 && c->read <= 2 && (c->unfinished == 0 || c->unfinished == 1) && c->written >= 0
           && c->made >= 0 && c->days >= -1 && c->last_bytes >= 0 && c->bytes >= c->last_bytes
           && c->copies <= 100000 && (c->read || (c->copies == 0 && c->bytes == 0 && !c->unfinished));
}

int gaudit_xs_format_cloud_line(const gaudit_xs_cloud_line *c, char *buf, size_t size)
{
    char quoted[GAUDIT_XS_PATH_MAX * 2 + 3];
    if (!cloud_line_ok(c) || gaudit_probe_quote(quoted, sizeof quoted, c->path) != 0)
        return -1;
    int n = snprintf(buf, size,
                     "(bk-xs-cloud (keep %u) (every \"%s\") (here %d) (written %lld) (made %lld) (days %lld) "
                     "(read %d) (copies %u) (last-bytes %lld) (bytes %lld) (unfinished %d) (changes %d) (service \"%s\") "
                     "(path %s))\n",
                     c->keep, cloud_every[c->profile], c->here, c->written, c->made, c->days, c->read, c->copies,
                     c->last_bytes, c->bytes, c->unfinished, c->changes, c->service, quoted);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_cloud_line(const char *line, gaudit_xs_cloud_line *out)
{
    static gaudit_xs_cloud_line c;
    static char copy[GAUDIT_XS_PATH_MAX * 2 + 512];
    char every[16];
    long long v[11];
    memset(&c, 0, sizeof c);
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    /* The path last, read by hand: it may be longer than the shared
     * parser's text fields take. Only \" and \\ are escapes. */
    static const char key[] = " (path \"";
    char *at = strstr(copy, key);
    if (at == NULL || strstr(at + 1, key) != NULL)
        return -1;
    const char *c2 = at + sizeof key - 1;
    size_t n = 0;
    for (; *c2 != '"'; c2++) {
        unsigned char ch = (unsigned char)*c2;
        if (ch == '\\') {
            ch = (unsigned char)*++c2;
            if (ch != '"' && ch != '\\')
                return -1;
        } else if (ch < 0x20 || ch == 0x7f) {
            return -1;
        }
        if (n + 1 >= sizeof c.path)
            return -1;
        c.path[n++] = (char)ch;
    }
    c.path[n] = '\0';
    if (strcmp(c2, "\"))") != 0)
        return -1;
    at[0] = ')';
    at[1] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "keep", .value = &v[0], .min = 1, .max = GAUDIT_XS_CLOUD_KEEP_MAX },
        { .key = "every", .text = every, .text_len = sizeof every },
        { .key = "here", .value = &v[1], .max = 1 },
        { .key = "written", .value = &v[2], .max = 100000000000LL },
        { .key = "made", .value = &v[3], .max = 100000000000LL },
        { .key = "days", .value = &v[4], .min = -1, .max = 10000000 },
        { .key = "read", .value = &v[5], .max = 2 },
        { .key = "copies", .value = &v[6], .max = 100000 },
        { .key = "last-bytes", .value = &v[7], .max = 100000000000000000LL },
        { .key = "bytes", .value = &v[8], .max = 100000000000000000LL },
        { .key = "unfinished", .value = &v[9], .max = 1 },
        { .key = "changes", .value = &v[10], .max = 1 },
        { .key = "service", .text = c.service, .text_len = sizeof c.service },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-cloud", f, sizeof f / sizeof f[0]) != 0)
        return -1;
    int p = -1;
    for (int i = 0; i < 3; i++)
        if (strcmp(every, cloud_every[i]) == 0)
            p = i;
    if (p < 0)
        return -1;
    c.keep = (unsigned)v[0];
    c.profile = (gaudit_xs_cloud_profile)p;
    c.here = (int)v[1];
    c.written = v[2];
    c.made = v[3];
    c.days = v[4];
    c.read = (int)v[5];
    c.copies = (unsigned)v[6];
    c.last_bytes = v[7];
    c.bytes = v[8];
    c.unfinished = (int)v[9];
    c.changes = (int)v[10];
    if (!cloud_line_ok(&c))
        return -1;
    if (out)
        *out = c;
    return 0;
}

/* A copy's folder name as the writer makes it (xs_folder_name). */
static int copy_name_ok(const char *s);
int gaudit_xs_copy_name_ok(const char *s)
{
    return copy_name_ok(s);
}

static int copy_name_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > GAUDIT_XS_COPY_NAME_MAX || s[0] == '.')
        return 0;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') ||
              strchr("._:+-", *s)))
            return 0;
    return 1;
}

/* The fingerprint of a copy's folders, from the head of its notes (the
 * manifest, or the progress file while it is written): "selection <hex>". */
static int sel_ok(const char *s);
static void notes_sel(int dirfd, const char *name, char out[65])
{
    char head[1024];
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, head, sizeof head - 1) : -1;
    if (fd >= 0)
        close(fd);
    if (n <= 0)
        return;
    head[n] = '\0';
    static const char key[] = "\nselection ";
    const char *at = strstr(head, key);
    size_t k = sizeof key - 1;
    if (at != NULL && strlen(at) > k + 64 && at[k + 64] == '\n') {
        char sel[65];
        memcpy(sel, at + k, 64);
        sel[64] = '\0';
        if (sel_ok(sel))
            memcpy(out, sel, 65);
    }
}

static int copy_newer(const void *a, const void *b)
{
    const gaudit_xs_cloud_copy *x = a, *y = b;
    return x->written < y->written ? 1 : x->written > y->written ? -1 : 0;
}

int gaudit_xs_cloud_list(const char *folder, gaudit_xs_cloud_copy *out, unsigned max)
{
    int top = open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (top < 0)
        return -1;
    int xs = openat(top, "gaudit-extstore", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int gone = xs < 0 && errno == ENOENT;
    close(top);
    DIR *d = xs >= 0 ? fdopendir(xs) : NULL;
    if (d == NULL) {
        if (xs >= 0)
            close(xs);
        /* No copy written there yet is none, not unknown. */
        return gone ? 0 : -1;
    }
    unsigned n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL && n < max) {
        if (e->d_name[0] == '.')
            continue;
        int sub = openat(dirfd(d), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *sd = sub >= 0 ? fdopendir(sub) : NULL;
        if (sd == NULL) {
            if (sub >= 0)
                close(sub);
            continue;
        }
        if (!copy_name_ok(e->d_name)) {
            closedir(sd);
            continue;
        }
        gaudit_xs_cloud_copy c = { .state = GAUDIT_XS_COPY_OTHER };
        memcpy(c.name, e->d_name, strlen(e->d_name) + 1);   /* copy_name_ok: it fits */
        int finished = 0, progress = 0;
        long long manifest = 0;
        struct dirent *f;
        while ((f = readdir(sd)) != NULL) {
            struct stat st;
            if (f->d_name[0] == '.' || fstatat(dirfd(sd), f->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0
                || !S_ISREG(st.st_mode))
                continue;
            c.bytes += st.st_size;
            if (strcmp(f->d_name, "manifest") == 0) {
                finished = 1;
                manifest = st.st_mtim.tv_sec;
            } else {
                progress |= strcmp(f->d_name, "progress") == 0;
                if (st.st_mtim.tv_sec > c.written)
                    c.written = st.st_mtim.tv_sec;
            }
        }
        closedir(sd);
        /* The manifest is written last: its time is when the copy was whole. */
        if (finished && !progress) {
            c.written = manifest;
            c.state = GAUDIT_XS_COPY_WHOLE;
        } else if (progress) {
            c.state = GAUDIT_XS_COPY_UNFINISHED;
        }
        {
            int cd = openat(dirfd(d), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (cd >= 0) {
                notes_sel(cd, c.state == GAUDIT_XS_COPY_WHOLE ? "manifest" : "progress", c.sel);
                close(cd);
            }
        }
        if (c.written < 0)
            c.written = 0;
        out[n++] = c;
    }
    closedir(d);
    qsort(out, n, sizeof out[0], copy_newer);
    return (int)n;
}

void gaudit_xs_cloud_sum(const gaudit_xs_cloud_copy *copies, unsigned n, gaudit_xs_cloud_line *c)
{
    c->copies = 0;
    c->last_bytes = c->bytes = 0;
    c->unfinished = 0;
    for (unsigned i = 0; i < n; i++) {
        c->bytes += copies[i].bytes;
        if (copies[i].state == GAUDIT_XS_COPY_UNFINISHED)
            c->unfinished = 1;
        if (copies[i].state == GAUDIT_XS_COPY_WHOLE && c->copies++ == 0)
            c->last_bytes = copies[i].bytes;   /* newest first */
    }
}

void gaudit_xs_cloud_copies(const char *folder, gaudit_xs_cloud_line *c)
{
    static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = gaudit_xs_cloud_list(folder, copies, GAUDIT_XS_CLOUD_COPIES_MAX);
    gaudit_xs_cloud_sum(copies, n > 0 ? (unsigned)n : 0, c);
}

/* --- The program's own record of the copies in the cloud folder ------------------ */

#define CLOUD_RECORD "cloud-copies"
#define CLOUD_RECORD_HEAD "gaudit-xs-cloud-copies 3\n"

static int cloud_record_path(const char *home, char *buf, size_t size)
{
    char dir[GAUDIT_XS_PATH_MAX + 64];
    if (state_path(home, GAUDIT_XS_CLOUD_STATE, dir, sizeof dir, 1) != 0)
        return -1;
    int n = snprintf(buf, size, "%s/" CLOUD_RECORD, dir);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

static int copy_ok(const gaudit_xs_cloud_copy *c)
{
    return copy_name_ok(c->name) && (c->sel[0] == '\0' || sel_ok(c->sel)) && c->written >= 0 && c->written <= 100000000000LL && c->bytes >= 0
           && c->bytes <= 100000000000000000LL && c->state >= GAUDIT_XS_COPY_WHOLE && c->state <= GAUDIT_XS_COPY_OTHER;
}

int gaudit_xs_cloud_record_write(const char *home, const gaudit_xs_cloud_copy *copies, unsigned n)
{
    char path[GAUDIT_XS_PATH_MAX + 96], tmp[GAUDIT_XS_PATH_MAX + 112];
    char text[sizeof CLOUD_RECORD_HEAD + GAUDIT_XS_CLOUD_COPIES_MAX * 256];
    if (n > GAUDIT_XS_CLOUD_COPIES_MAX || cloud_record_path(home, path, sizeof path) != 0
        || make_dirs(home, ".local/state/gaudit/extstore") != 0)
        return -1;
    size_t len = (size_t)snprintf(text, sizeof text, "%s", CLOUD_RECORD_HEAD);
    for (unsigned i = 0; i < n; i++) {
        if (!copy_ok(&copies[i]))
            return -1;
        int k = snprintf(text + len, sizeof text - len, "copy %lld %lld %d %u %s %s\n", copies[i].written,
                         copies[i].bytes, (int)copies[i].state, copies[i].slot,
                         copies[i].sel[0] ? copies[i].sel : "-", copies[i].name);
        if (k < 0 || (size_t)k >= sizeof text - len)
            return -1;
        len += (size_t)k;
    }
    snprintf(tmp, sizeof tmp, "%s.partial", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, len) == (ssize_t)len && fsync(fd) == 0;
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int gaudit_xs_cloud_record_read(const char *home, gaudit_xs_cloud_copy *copies, unsigned max)
{
    char path[GAUDIT_XS_PATH_MAX + 96];
    char text[sizeof CLOUD_RECORD_HEAD + GAUDIT_XS_CLOUD_COPIES_MAX * 256 + 1];
    if (cloud_record_path(home, path, sizeof path) != 0)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t len = read(fd, text, sizeof text - 1);
    close(fd);
    if (len <= 0 || (size_t)len >= sizeof text - 1)
        return -1;
    text[len] = '\0';
    if (strlen(text) != (size_t)len || strncmp(text, CLOUD_RECORD_HEAD, sizeof CLOUD_RECORD_HEAD - 1) != 0)
        return -1;
    unsigned n = 0;
    for (char *p = text + sizeof CLOUD_RECORD_HEAD - 1; *p; ) {
        char *nl = strchr(p, '\n');
        if (nl == NULL || n >= max)
            return -1;
        *nl = '\0';
        gaudit_xs_cloud_copy c = { 0 };
        int state, used = -1;
        char sel[65];
        if (sscanf(p, "copy %lld %lld %d %u %64s %n", &c.written, &c.bytes, &state, &c.slot, sel, &used) != 5
            || used < 0 || p[used - 1] != ' ' || strlen(p + used) >= sizeof c.name || c.slot > GAUDIT_XS_SLOT_ID_MAX
            || (strcmp(sel, "-") != 0 && !sel_ok(sel)))
            return -1;
        if (strcmp(sel, "-") != 0)
            memcpy(c.sel, sel, 65);
        snprintf(c.name, sizeof c.name, "%s", p + used);
        c.state = (gaudit_xs_copy_state)state;
        if (!copy_ok(&c))
            return -1;
        copies[n++] = c;
        p = nl + 1;
    }
    qsort(copies, n, sizeof copies[0], copy_newer);
    return (int)n;
}

void gaudit_xs_cloud_assign(const gaudit_xs_config *cfg, gaudit_xs_cloud_copy *copies, unsigned n,
                            const gaudit_xs_cloud_copy *before, unsigned n_before)
{
    /* Positions the record gave, while they are there and not taken twice. */
    for (unsigned i = 0; i < n; i++) {
        copies[i].slot = 0;
        if (copies[i].state == GAUDIT_XS_COPY_OTHER)
            continue;
        for (unsigned b = 0; b < n_before; b++) {
            if (strcmp(before[b].name, copies[i].name) != 0 || before[b].slot == 0)
                continue;
            int there = 0, taken = 0;
            for (size_t k = 0; k < cfg->n_slots; k++)
                there |= cfg->slots[k].id == before[b].slot;
            for (unsigned k = 0; k < i; k++)
                taken |= copies[k].slot == before[b].slot;
            if (there && !taken)
                copies[i].slot = before[b].slot;
            break;
        }
    }
    /* The new ones, oldest first (the list is newest first). */
    for (unsigned i = n; i-- > 0;) {
        if (copies[i].slot != 0 || copies[i].state == GAUDIT_XS_COPY_OTHER)
            continue;
        unsigned pick = 0;
        long long oldest = 0;
        int pick_holder = -1;
        for (size_t k = 0; k < cfg->n_slots && pick == 0; k++) {
            if (cfg->slots[k].marked)
                continue;
            int held = 0;
            for (unsigned c = 0; c < n; c++)
                held |= copies[c].slot == cfg->slots[k].id;
            if (!held)
                pick = cfg->slots[k].id;
        }
        for (size_t k = 0; k < cfg->n_slots && pick == 0; k++) {
            if (cfg->slots[k].marked)
                continue;
            for (unsigned c = 0; c < n; c++)
                if (c != i && copies[c].slot == cfg->slots[k].id && (pick_holder < 0 || copies[c].written < oldest)
                    && copies[c].written <= copies[i].written) {
                    pick_holder = (int)c;
                    oldest = copies[c].written;
                }
        }
        if (pick == 0 && pick_holder >= 0) {
            pick = copies[pick_holder].slot;
            copies[pick_holder].slot = 0;
        }
        copies[i].slot = pick;
    }
}

int gaudit_xs_cloud_remove(const char *folder, const char *name)
{
    if (!copy_name_ok(name))
        return -1;
    int top = open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int xs = top >= 0 ? openat(top, "gaudit-extstore", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (top >= 0)
        close(top);
    int sub = xs >= 0 ? openat(xs, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    DIR *d = sub >= 0 ? fdopendir(sub) : NULL;
    if (d == NULL) {
        if (sub >= 0)
            close(sub);
        if (xs >= 0)
            close(xs);
        return -1;
    }
    int rc = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        struct stat st;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        /* Only files: a folder or link of anyone else's inside is left. */
        if (fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)
            || unlinkat(dirfd(d), e->d_name, 0) != 0)
            rc = -1;
    }
    closedir(d);
    if (rc == 0 && unlinkat(xs, name, AT_REMOVEDIR) != 0)
        rc = -1;
    close(xs);
    return rc;
}

int gaudit_xs_format_old_line(const gaudit_xs_old_line *l, char *buf, size_t size)
{
    if (l->of > GAUDIT_XS_SLOT_ID_MAX || l->days < -1 || l->bytes < 0 || !copy_name_ok(l->copy))
        return -1;
    int n = snprintf(buf, size, "(bk-xs-cloud-old (of %u) (days %lld) (bytes %lld) (copy \"%s\"))\n", l->of, l->days,
                     l->bytes, l->copy);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_old_line(const char *line, gaudit_xs_old_line *out)
{
    char copy[512], name[GAUDIT_XS_COPY_NAME_MAX + 1];
    long long v[3];
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "of", .value = &v[0], .max = GAUDIT_XS_SLOT_ID_MAX },
        { .key = "days", .value = &v[1], .min = -1, .max = 10000000 },
        { .key = "bytes", .value = &v[2], .max = 100000000000000000LL },
        { .key = "copy", .text = name, .text_len = sizeof name },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-cloud-old", f, sizeof f / sizeof f[0]) != 0 || !copy_name_ok(name))
        return -1;
    if (out) {
        snprintf(out->copy, sizeof out->copy, "%s", name);
        out->of = (unsigned)v[0];
        out->days = v[1];
        out->bytes = v[2];
    }
    return 0;
}

/* --- Kept by root -------------------------------------------------------- */

static const char *const upload_results[] = { "ok", "failed", "nothing", "none" };

static int upload_result_ok(const char *s)
{
    for (size_t i = 0; i < sizeof upload_results / sizeof upload_results[0]; i++)
        if (strcmp(s, upload_results[i]) == 0)
            return 1;
    return 0;
}

int gaudit_xs_format_box_line(const gaudit_xs_box_line *b, char *buf, size_t size)
{
    if (b->keep < 1 || b->keep > GAUDIT_XS_CLOUD_KEEP_MAX || (unsigned)b->profile > GAUDIT_XS_CLOUD_MONTH
        || (b->read != 0 && b->read != 1) || b->days < -1 || b->upload_days < -1 || !upload_result_ok(b->upload)
        || (b->changes != 0 && b->changes != 1) || b->pool < 0 || b->pool > 2)
        return -1;
    int n = snprintf(buf, size,
                     "(bk-xs-box (keep %u) (every \"%s\") (read %d) (days %lld) (upload \"%s\") (upload-days %lld) "
                     "(changes %d) (pool %d))\n",
                     b->keep, cloud_every[b->profile], b->read, b->days, b->upload, b->upload_days, b->changes,
                     b->pool);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_box_line(const char *line, gaudit_xs_box_line *out)
{
    char copy[512], every[16], upload[16];
    long long v[6];
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "keep", .value = &v[0], .min = 1, .max = GAUDIT_XS_CLOUD_KEEP_MAX },
        { .key = "every", .text = every, .text_len = sizeof every },
        { .key = "read", .value = &v[1], .max = 1 },
        { .key = "days", .value = &v[2], .min = -1, .max = 10000000 },
        { .key = "upload", .text = upload, .text_len = sizeof upload },
        { .key = "upload-days", .value = &v[3], .min = -1, .max = 10000000 },
        { .key = "changes", .value = &v[4], .max = 1 },
        { .key = "pool", .value = &v[5], .max = 2 },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-box", f, sizeof f / sizeof f[0]) != 0 || !upload_result_ok(upload))
        return -1;
    int profile = -1;
    for (int i = 0; i <= (int)GAUDIT_XS_CLOUD_MONTH; i++)
        if (strcmp(every, cloud_every[i]) == 0)
            profile = i;
    if (profile < 0)
        return -1;
    if (out) {
        out->keep = (unsigned)v[0];
        out->profile = (gaudit_xs_cloud_profile)profile;
        out->read = (int)v[1];
        out->days = v[2];
        memcpy(out->upload, upload, strlen(upload) + 1);   /* upload_result_ok: at most 7 */
        out->upload_days = v[3];
        out->changes = (int)v[4];
        out->pool = (int)v[5];
    }
    return 0;
}

int gaudit_xs_format_box_copy_line(const gaudit_xs_box_copy_line *c, char *buf, size_t size)
{
    if (c->days < -1 || c->bytes < 0 || (c->uploaded != 0 && c->uploaded != 1) || !copy_name_ok(c->copy))
        return -1;
    int n = snprintf(buf, size, "(bk-xs-box-copy (days %lld) (bytes %lld) (uploaded %d) (copy \"%s\"))\n", c->days,
                     c->bytes, c->uploaded, c->copy);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_box_copy_line(const char *line, gaudit_xs_box_copy_line *out)
{
    char copy[512], name[GAUDIT_XS_COPY_NAME_MAX + 1];
    long long v[3];
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "days", .value = &v[0], .min = -1, .max = 10000000 },
        { .key = "bytes", .value = &v[1], .max = 100000000000000000LL },
        { .key = "uploaded", .value = &v[2], .max = 1 },
        { .key = "copy", .text = name, .text_len = sizeof name },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-box-copy", f, sizeof f / sizeof f[0]) != 0 || !copy_name_ok(name))
        return -1;
    if (out) {
        out->days = v[0];
        out->bytes = v[1];
        out->uploaded = (int)v[2];
        snprintf(out->copy, sizeof out->copy, "%s", name);
    }
    return 0;
}

/* The next line of text, cut at its newline; NULL at the end. */
static char *next_line(char **at)
{
    char *l = *at;
    if (l == NULL || *l == '\0')
        return NULL;
    char *nl = strchr(l, '\n');
    if (nl == NULL)
        return NULL;   /* a line without its newline: not whole */
    *nl = '\0';
    *at = nl + 1;
    return l;
}

int gaudit_xs_box_status_parse(const char *text, gaudit_xs_box_entry *out, int max)
{
    char *copy = strdup(text), *at = copy;
    if (copy == NULL)
        return -1;
    char *l = next_line(&at);
    int n = 0;
    if (l == NULL || strcmp(l, "gaudit-xs-box 1") != 0)
        n = -1;
    while (n >= 0 && (l = next_line(&at)) != NULL) {
        char name[GAUDIT_XS_COPY_NAME_MAX + 2], tail;
        long long written, bytes;
        if (n >= max || sscanf(l, "copy %110s %lld %lld%c", name, &written, &bytes, &tail) != 3
            || !copy_name_ok(name) || written < 0 || bytes < 0) {
            n = -1;
            break;
        }
        memcpy(out[n].copy, name, strlen(name) + 1);   /* copy_name_ok: within it */
        out[n].written = written;
        out[n].bytes = bytes;
        n++;
    }
    if (n >= 0 && *at != '\0')
        n = -1;
    free(copy);
    return n;
}

int gaudit_xs_upload_status_parse(const char *text, long long *ended, char result[8],
                                  char (*names)[GAUDIT_XS_COPY_NAME_MAX + 1], int max, int *n)
{
    char *copy = strdup(text), *at = copy;
    if (copy == NULL)
        return -1;
    int rc = 0;
    char *l = next_line(&at);
    if (l == NULL || strcmp(l, "gaudit-xs-upload 1") != 0)
        rc = -1;
    char res[16], tail;
    l = rc == 0 ? next_line(&at) : NULL;
    if (rc == 0 && (l == NULL || sscanf(l, "ended %lld %15s%c", ended, res, &tail) != 2 || *ended < 0
                    || strcmp(res, "none") == 0 || !upload_result_ok(res)))
        rc = -1;
    *n = 0;
    while (rc == 0 && (l = next_line(&at)) != NULL) {
        char name[GAUDIT_XS_COPY_NAME_MAX + 2];
        if (*n >= max || sscanf(l, "copy %110s%c", name, &tail) != 1 || !copy_name_ok(name)) {
            rc = -1;
            break;
        }
        memcpy(names[*n], name, strlen(name) + 1);
        (*n)++;
    }
    if (rc == 0 && *at != '\0')
        rc = -1;
    if (rc == 0)
        memcpy(result, res, strlen(res) + 1);
    free(copy);
    return rc;
}

/* A status file readable by all, read whole (never through a link); NULL
 * when it is not there or too large. */
static char *read_status(const char *root, const char *path)
{
    char full[4096];
    snprintf(full, sizeof full, "%s/%s", root, path);
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    char *buf = malloc(65536);
    size_t len = 0;
    ssize_t r;
    while (buf != NULL && len < 65535 && (r = read(fd, buf + len, 65535 - len)) > 0)
        len += (size_t)r;
    close(fd);
    if (buf == NULL || len >= 65535 || memchr(buf, '\0', len) != NULL) {
        free(buf);
        return NULL;
    }
    buf[len] = '\0';
    return buf;
}

int gaudit_xs_box_list(const char *root, gaudit_xs_cloud_copy *out, unsigned max)
{
    static gaudit_xs_box_entry e[GAUDIT_XS_BOX_COPIES_MAX];
    char *text = read_status(root, "var/lib/gaudit-xs-public/box");
    int n = text != NULL ? gaudit_xs_box_status_parse(text, e, GAUDIT_XS_BOX_COPIES_MAX) : -1;
    free(text);
    if (n < 0)
        return -1;
    unsigned k = 0;
    for (int i = n - 1; i >= 0 && k < max; i--, k++) {
        memset(&out[k], 0, sizeof out[k]);
        memcpy(out[k].name, e[i].copy, strlen(e[i].copy) + 1);
        out[k].written = e[i].written;
        out[k].bytes = e[i].bytes;
        out[k].state = GAUDIT_XS_COPY_WHOLE;
    }
    return (int)k;
}

int gaudit_xs_upload_after(const char *root, const char *copy, long long since)
{
    static char names[64][GAUDIT_XS_COPY_NAME_MAX + 1];
    long long ended = 0;
    char result[8];
    int n = 0;
    char *text = read_status(root, "var/lib/gaudit-xs-public/upload");
    int ok = text != NULL && gaudit_xs_upload_status_parse(text, &ended, result, names, 64, &n) == 0;
    free(text);
    if (!ok || ended < since)
        return 0;
    if (strcmp(result, "failed") == 0)
        return -1;
    for (int i = 0; i < n; i++)
        if (strcmp(names[i], copy) == 0)
            return 1;
    return 0;
}

/* An rclone remote and folder, as the uploader takes it (upload.h):
 * <name>:<path>, the name [A-Za-z0-9_-], the path [A-Za-z0-9._-/] with no
 * part "." or "..", never the remote's root. */
static int remote_ok(const char *s)
{
    size_t n = strlen(s);
    const char *colon = strchr(s, ':');
    if (n == 0 || n > 200 || colon == NULL || colon == s || colon[1] == '\0' || colon[1] == '/' || s[n - 1] == '/')
        return 0;
    for (const char *p = s; p < colon; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '-'))
            return 0;
    for (const char *p = colon + 1; *p;) {
        size_t l = strcspn(p, "/");
        if (l == 0 || (l == 1 && p[0] == '.') || (l == 2 && p[0] == '.' && p[1] == '.'))
            return 0;
        for (size_t i = 0; i < l; i++)
            if (!((p[i] >= 'a' && p[i] <= 'z') || (p[i] >= 'A' && p[i] <= 'Z') || (p[i] >= '0' && p[i] <= '9')
                  || strchr("._-", p[i])))
                return 0;
        p += l;
        if (*p == '/')
            p++;
    }
    return 1;
}

int gaudit_xs_pool_remote(const char *root, char *out, size_t size)
{
    char *text = read_status(root, "var/lib/gaudit-xs-public/pool");
    if (text == NULL)
        return -1;
    int rc = -1;
    char *at = text, *l;
    while ((l = next_line(&at)) != NULL)
        if (strncmp(l, "remote ", 7) == 0 && remote_ok(l + 7) && strlen(l + 7) < size) {
            memcpy(out, l + 7, strlen(l + 7) + 1);
            rc = 0;
        }
    free(text);
    return rc;
}

int gaudit_xs_pool_read(const char *root, unsigned *keep, char (*drops)[GAUDIT_XS_COPY_NAME_MAX + 1], unsigned *n)
{
    char *text = read_status(root, "var/lib/gaudit-xs-public/pool");
    if (text == NULL)
        return -1;
    int rc = 0;
    *n = 0;
    *keep = 0;
    char *at = text, *l = next_line(&at);
    if (l == NULL || strcmp(l, "gaudit-xs-pool 1") != 0)
        rc = -1;
    l = rc == 0 ? next_line(&at) : NULL;
    char tail;
    if (rc == 0 && (l == NULL || sscanf(l, "keep %u%c", keep, &tail) != 1 || *keep < 1 || *keep > GAUDIT_XS_CLOUD_KEEP_MAX))
        rc = -1;
    while (rc == 0 && (l = next_line(&at)) != NULL) {
        char name[GAUDIT_XS_COPY_NAME_MAX + 2];
        /* Where root uploads them: the last line, read by gaudit_xs_pool_remote. */
        if (strncmp(l, "remote ", 7) == 0 && remote_ok(l + 7))
            continue;
        if (*n >= GAUDIT_XS_CLOUD_KEEP_MAX || sscanf(l, "drop %110s%c", name, &tail) != 1 || !copy_name_ok(name))
            rc = -1;
        else
            memcpy(drops[(*n)++], name, strlen(name) + 1);
    }
    if (rc == 0 && *at != '\0')
        rc = -1;
    free(text);
    return rc;
}

static int collect_box(const gaudit_xs_config *cfg, const char *home, const char *root, long long now, FILE *out,
                       int pool)
{
    static gaudit_xs_box_entry copies[GAUDIT_XS_BOX_COPIES_MAX];
    static char at_remote[64][GAUDIT_XS_COPY_NAME_MAX + 1];
    char buf[512];
    gaudit_xs_box_line b = { .keep = cfg->cloud_keep, .profile = cfg->cloud_profile, .days = -1, .upload_days = -1 };
    snprintf(b.upload, sizeof b.upload, "none");
    char *text = read_status(root, "var/lib/gaudit-xs-public/box");
    int n = text != NULL ? gaudit_xs_box_status_parse(text, copies, GAUDIT_XS_BOX_COPIES_MAX) : -1;
    free(text);
    b.read = n >= 0;
    if (n < 0)
        n = 0;
    for (int i = 0; i < n; i++) {
        long long d = now > copies[i].written ? (now - copies[i].written) / 86400 : 0;
        if (b.days < 0 || d < b.days)
            b.days = d;
    }
    long long ended = 0;
    char result[8];
    int nr = 0;
    text = read_status(root, "var/lib/gaudit-xs-public/upload");
    if (text != NULL && gaudit_xs_upload_status_parse(text, &ended, result, at_remote, 64, &nr) == 0) {
        snprintf(b.upload, sizeof b.upload, "%s", result);
        b.upload_days = now > ended ? (now - ended) / 86400 : 0;
    } else {
        nr = 0;
    }
    free(text);
    /* Whether a copy now would differ, as for a disk: none noted, or one
     * made with other folders. */
    {
        char noted[65], plain[65];
        long long made, written;
        gaudit_xs_selection(cfg, plain);
        b.changes = n == 0 || gaudit_xs_state_read_sel(home, GAUDIT_XS_CLOUD_STATE, &made, &written, noted) != 0
                    || !gaudit_xs_selection_is(noted, plain);
    }
    b.pool = pool;
    if (gaudit_xs_format_box_line(&b, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return -1;
    for (int i = n - 1; i >= 0; i--) {
        gaudit_xs_box_copy_line c = { .bytes = copies[i].bytes };
        c.days = now > copies[i].written ? (now - copies[i].written) / 86400 : 0;
        snprintf(c.copy, sizeof c.copy, "%s", copies[i].copy);
        for (int k = 0; k < nr; k++)
            c.uploaded |= strcmp(at_remote[k], c.copy) == 0;
        if (gaudit_xs_format_box_copy_line(&c, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
            return -1;
    }
    return 0;
}

static const char *const slot_states[] = { "empty", "whole", "unfinished", "unknown" };

int gaudit_xs_format_slot_line(const gaudit_xs_slot_line *l, char *buf, size_t size)
{
    char quoted[GAUDIT_XS_SLOT_NAME_MAX * 2 + 3];
    if (l->id < 1 || l->id > GAUDIT_XS_SLOT_ID_MAX || (unsigned)l->state > GAUDIT_XS_SLOT_UNKNOWN || l->days < -1
        || l->bytes < 0 || !gaudit_xs_slot_name_ok(l->name) || gaudit_probe_quote(quoted, sizeof quoted, l->name) != 0)
        return -1;
    if (l->copy[0] && !copy_name_ok(l->copy))
        return -1;
    int n = snprintf(buf, size,
                     "(bk-xs-cloud-slot (id %u) (marked %d) (state \"%s\") (days %lld) (bytes %lld) (copy \"%s\") (name %s))\n",
                     l->id, l->marked ? 1 : 0, slot_states[l->state], l->days, l->bytes, l->copy, quoted);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_slot_line(const char *line, gaudit_xs_slot_line *out)
{
    gaudit_xs_slot_line l = { 0 };
    char state[16], copy[512];
    long long v[4];
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "id", .value = &v[0], .min = 1, .max = GAUDIT_XS_SLOT_ID_MAX },
        { .key = "marked", .value = &v[1], .max = 1 },
        { .key = "state", .text = state, .text_len = sizeof state },
        { .key = "days", .value = &v[2], .min = -1, .max = 10000000 },
        { .key = "bytes", .value = &v[3], .max = 100000000000000000LL },
        { .key = "copy", .text = l.copy, .text_len = sizeof l.copy },
        { .key = "name", .text = l.name, .text_len = sizeof l.name },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-cloud-slot", f, sizeof f / sizeof f[0]) != 0 || !gaudit_xs_slot_name_ok(l.name)
        || (l.copy[0] && !copy_name_ok(l.copy)))
        return -1;
    int st = -1;
    for (int i = 0; i < 4; i++)
        if (strcmp(state, slot_states[i]) == 0)
            st = i;
    if (st < 0 || v[0] < 1)
        return -1;
    l.id = (unsigned)v[0];
    l.marked = (int)v[1];
    l.state = (gaudit_xs_slot_state)st;
    l.days = v[2];
    l.bytes = v[3];
    if (out)
        *out = l;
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
        char dsel[65], plain[65];
        gaudit_xs_selection(&cfg, plain);
        /* Whether a copy written to it now would differ, as the writer
         * decides: none noted, or one made with other folders. A new backup
         * is not seen here; the disk is offered a copy when it is plugged in. */
        d.changes = gaudit_xs_state_read_sel(home, cfg.disks[i].uuid, &d.made, &d.written, dsel) != 0
                    || !gaudit_xs_selection_is(dsel, plain);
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
    if (sum.configured && cfg.cloud[0]) {
        static gaudit_xs_cloud_line c;
        static char cbuf[GAUDIT_XS_PATH_MAX * 2 + 512];
        memset(&c, 0, sizeof c);
        snprintf(c.path, sizeof c.path, "%s", cfg.cloud);
        c.keep = cfg.cloud_keep;
        c.profile = cfg.cloud_profile;
        /* Kept by root, under root, as the writer's status is read. */
        if (cfg.cloud_root) {
            char rp[PATH_MAX];
            snprintf(rp, sizeof rp, "%s%s", root, cfg.cloud);
            c.here = is_dir(rp);
        } else {
            c.here = is_dir(cfg.cloud);
        }
        /* Whose folder it is: the Cloud Services finding it is, or lies
         * under, the nearest. */
        static gaudit_cloud_findings found;
        gaudit_cloud_where cw = { .home = home, .mounts = NULL, .root = root };
        size_t best = 0;
        /* Kept by root: the service the setup names. */
        if (cfg.cloud_root)
            snprintf(c.service, sizeof c.service, "%s", cfg.cloud_service);
        else if (gaudit_cloud_find(&cw, &found) == 0)
            for (unsigned i = 0; i < found.n; i++) {
                size_t pl = strlen(found.f[i].path);
                while (pl > 1 && found.f[i].path[pl - 1] == '/')
                    pl--;
                if (pl > best && found.f[i].path[0] == '/' && strncmp(cfg.cloud, found.f[i].path, pl) == 0
                    && (cfg.cloud[pl] == '\0' || cfg.cloud[pl] == '/') && service_ok(found.f[i].service)) {
                    snprintf(c.service, sizeof c.service, "%s", found.f[i].service);
                    best = pl;
                }
            }
        gaudit_xs_state_read(home, GAUDIT_XS_CLOUD_STATE, &c.made, &c.written);
        c.days = c.written > 0 ? (now > c.written ? (now - c.written) / 86400 : 0) : -1;
        /* Listing a mount (rclone and the like) would fetch it over the
         * network: read only on the home folder's own filesystem. */
        struct stat hs, cs;
        c.read = !cfg.cloud_root && c.here && stat(home, &hs) == 0 && stat(cfg.cloud, &cs) == 0 && hs.st_dev == cs.st_dev;
        /* Otherwise from the program's own record, made each time a copy
         * was written there (gaudit-copies cloud). Either way, which position
         * each copy is in comes from the record. */
        static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX], before[GAUDIT_XS_CLOUD_COPIES_MAX];
        int nb = gaudit_xs_cloud_record_read(home, before, GAUDIT_XS_CLOUD_COPIES_MAX);
        /* Kept by root: the container's copies, from the writer's status
         * readable by all; the positions as for a cloud folder. */
        int n = cfg.cloud_root ? gaudit_xs_box_list(root, copies, GAUDIT_XS_CLOUD_COPIES_MAX)
                : c.read       ? gaudit_xs_cloud_list(cfg.cloud, copies, GAUDIT_XS_CLOUD_COPIES_MAX)
                               : -1;
        if (cfg.cloud_root && n >= 0)
            c.read = 1;
        if (n < 0) {
            c.read = 0;
            /* Kept by root, the cloud folder's record says nothing of it. */
            if (nb >= 0 && !cfg.cloud_root) {
                memcpy(copies, before, (size_t)nb * sizeof copies[0]);
                n = nb;
                c.read = 2;
            }
        }
        if (n > 0) {
            gaudit_xs_cloud_sum(copies, (unsigned)n, &c);
            gaudit_xs_cloud_assign(&cfg, copies, (unsigned)n, before, nb > 0 ? (unsigned)nb : 0);
        }
        /* Whether a copy written now would change something: a position
         * marked or with no copy, or the newest whole copy made with other
         * folders than the setup has now. Not known: said as a change. */
        {
            char plain[65];
            gaudit_xs_selection(&cfg, plain);
            /* As the writer decides: the same folders are there when a whole
             * copy has them, whichever copy is newest. */
            int held[GAUDIT_XS_CLOUD_KEEP_MAX] = { 0 };
            int same = 0;
            for (int i = 0; i < n; i++) {
                for (size_t k = 0; k < cfg.n_slots; k++)
                    held[k] |= copies[i].slot == cfg.slots[k].id && copies[i].state != GAUDIT_XS_COPY_OTHER;
                same |= copies[i].state == GAUDIT_XS_COPY_WHOLE && gaudit_xs_selection_is(copies[i].sel, plain);
            }
            c.changes = c.read == 0 || !same;
            for (size_t k = 0; k < cfg.n_slots; k++)
                c.changes |= cfg.slots[k].marked || !held[k];
            /* Kept by root, a copy's folders are not seen from here: the
             * companion's note of the last says them, as for a disk. A place
             * with no copy is not filled, since the container keeps each
             * copy once. */
            if (cfg.cloud_root) {
                char noted[65];
                long long nm, nw;
                c.changes = n <= 0 || gaudit_xs_state_read_sel(home, GAUDIT_XS_CLOUD_STATE, &nm, &nw, noted) != 0
                            || !gaudit_xs_selection_is(noted, plain);
            }
        }
        /* Within the longest line the GUI takes, as for the folders. */
        if (gaudit_xs_format_cloud_line(&c, cbuf, sizeof cbuf) == 0 && strlen(cbuf) < 2000) {
            if (fputs(cbuf, out) < 0)
                return -1;
            for (size_t k = 0; k < cfg.n_slots; k++) {
                gaudit_xs_slot_line l = { .id = cfg.slots[k].id, .marked = cfg.slots[k].marked, .days = -1 };
                snprintf(l.name, sizeof l.name, "%s", cfg.slots[k].name);
                /* Not known: a mount and no record, while a copy was written. */
                l.state = c.read == 0 && c.written > 0 ? GAUDIT_XS_SLOT_UNKNOWN : GAUDIT_XS_SLOT_EMPTY;
                for (int i = 0; i < n; i++)
                    if (copies[i].slot == l.id) {
                        l.state = copies[i].state == GAUDIT_XS_COPY_WHOLE ? GAUDIT_XS_SLOT_WHOLE : GAUDIT_XS_SLOT_UNFINISHED;
                        l.days = copies[i].written > 0 ? (now > copies[i].written ? (now - copies[i].written) / 86400 : 0) : -1;
                        l.bytes = copies[i].bytes;
                        snprintf(l.copy, sizeof l.copy, "%s", copies[i].name);
                    }
                if (gaudit_xs_format_slot_line(&l, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                    return -1;
            }
            /* Whole copies in no position: the one before, kept until the
             * new one is whole. Of the position with the newest copy. */
            unsigned newest_slot = 0;
            long long newest = -1;
            for (int i = 0; i < n; i++)
                if (copies[i].slot != 0 && copies[i].state == GAUDIT_XS_COPY_WHOLE && copies[i].written > newest) {
                    newest = copies[i].written;
                    newest_slot = copies[i].slot;
                }
            for (int i = 0; i < n; i++) {
                if (copies[i].slot != 0 || copies[i].state != GAUDIT_XS_COPY_WHOLE)
                    continue;
                gaudit_xs_old_line o = { .of = newest_slot, .bytes = copies[i].bytes };
                snprintf(o.copy, sizeof o.copy, "%s", copies[i].name);
                o.days = copies[i].written > 0 ? (now > copies[i].written ? (now - copies[i].written) / 86400 : 0) : -1;
                if (gaudit_xs_format_old_line(&o, buf, sizeof buf) == 0 && fputs(buf, out) < 0)
                    return -1;
            }
            /* Kept by root: also what root uploaded, per copy, and whether
             * root's pool is the user's: as many kept as positions not
             * marked, and to go exactly the copies of the marked ones
             * (one root's list names that is gone already counts not). */
            /* A move between the two ways under way, or to be confirmed. */
            {
                static gaudit_xs_move mv;
                if (gaudit_xs_move_read(home, &mv) == 0 && gaudit_xs_format_move_line(&mv, buf, sizeof buf) == 0
                    && fputs(buf, out) < 0)
                    return -1;
            }
            if (cfg.cloud_root) {
                static char drops[GAUDIT_XS_CLOUD_KEEP_MAX][GAUDIT_XS_COPY_NAME_MAX + 1];
                unsigned keep, nd;
                int pool = 0;
                if (gaudit_xs_pool_read(root, &keep, drops, &nd) == 0) {
                    int same = keep == gaudit_xs_cloud_kept(&cfg);
                    for (int i = 0; same && i < n; i++) {
                        int marked = 0, listed = 0;
                        for (size_t k = 0; k < cfg.n_slots; k++)
                            marked |= copies[i].slot == cfg.slots[k].id && cfg.slots[k].marked;
                        for (unsigned d = 0; d < nd; d++)
                            listed |= strcmp(drops[d], copies[i].name) == 0;
                        same = marked == listed;
                    }
                    pool = same ? 1 : 2;
                }
                if (collect_box(&cfg, home, root, now, out, pool) != 0)
                    return -1;
            }
        }
    }
    return 0;
}

/* --- Moving the copies between the two ways ---------------------------------------- */

static const char *const move_states[] = { "ready", "running", "stopped", "moved", "failed" };

static int move_path(const char *home, char *buf, size_t size)
{
    int n = snprintf(buf, size, "%s/.local/state/gaudit/extstore/move", home);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_move_write(const char *home, const gaudit_xs_move *m)
{
    char path[GAUDIT_XS_PATH_MAX + 96], tmp[GAUDIT_XS_PATH_MAX + 112];
    static char text[GAUDIT_XS_PATH_MAX + 128 + GAUDIT_XS_MOVE_MAX * (GAUDIT_XS_COPY_NAME_MAX + 8)];
    if (m->n > GAUDIT_XS_MOVE_MAX || (unsigned)m->state > GAUDIT_XS_MOVE_FAILED || !gaudit_xs_path_ok(m->folder)
        || move_path(home, path, sizeof path) != 0 || make_dirs(home, ".local/state/gaudit/extstore") != 0)
        return -1;
    int len = snprintf(text, sizeof text, "gaudit-xs-move 1\nto %s\nstate %s\nfolder %s\n", m->to_root ? "root" : "folder",
                       move_states[m->state], m->folder);
    for (unsigned i = 0; len > 0 && (size_t)len < sizeof text && i < m->n; i++) {
        if (!copy_name_ok(m->copies[i].name))
            return -1;
        len += snprintf(text + len, sizeof text - (size_t)len, "copy %d %s\n", m->copies[i].moved ? 1 : 0,
                        m->copies[i].name);
    }
    if (len < 0 || (size_t)len >= sizeof text)
        return -1;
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

int gaudit_xs_move_read(const char *home, gaudit_xs_move *m)
{
    char path[GAUDIT_XS_PATH_MAX + 96];
    memset(m, 0, sizeof *m);
    if (move_path(home, path, sizeof path) != 0)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    static char text[GAUDIT_XS_PATH_MAX + 128 + GAUDIT_XS_MOVE_MAX * (GAUDIT_XS_COPY_NAME_MAX + 8) + 1];
    ssize_t len = read(fd, text, sizeof text - 1);
    close(fd);
    if (len <= 0 || (size_t)len >= sizeof text - 1 || memchr(text, '\0', (size_t)len) != NULL)
        return -1;
    text[len] = '\0';
    char *at = text, *l;
    int line = 0, rc = 0;
    while (rc == 0 && (l = next_line(&at)) != NULL) {
        if (line == 0)
            rc = strcmp(l, "gaudit-xs-move 1") == 0 ? 0 : -1;
        else if (line == 1)
            rc = strcmp(l, "to root") == 0 ? (m->to_root = 1, 0) : strcmp(l, "to folder") == 0 ? 0 : -1;
        else if (line == 2) {
            rc = -1;
            for (int s = 0; s <= (int)GAUDIT_XS_MOVE_FAILED; s++)
                if (strncmp(l, "state ", 6) == 0 && strcmp(l + 6, move_states[s]) == 0) {
                    m->state = (gaudit_xs_move_state)s;
                    rc = 0;
                }
        } else if (line == 3) {
            rc = strncmp(l, "folder ", 7) == 0 && gaudit_xs_path_ok(l + 7) ? 0 : -1;
            if (rc == 0)
                snprintf(m->folder, sizeof m->folder, "%s", l + 7);
        } else {
            rc = m->n < GAUDIT_XS_MOVE_MAX && (strncmp(l, "copy 0 ", 7) == 0 || strncmp(l, "copy 1 ", 7) == 0)
                         && copy_name_ok(l + 7)
                     ? 0
                     : -1;
            if (rc == 0) {
                m->copies[m->n].moved = l[5] == '1';
                snprintf(m->copies[m->n++].name, sizeof m->copies[0].name, "%s", l + 7);
            }
        }
        line++;
    }
    if (rc == 0 && (line < 4 || *at != '\0'))
        rc = -1;
    return rc;
}

int gaudit_xs_move_remove(const char *home)
{
    char path[GAUDIT_XS_PATH_MAX + 96];
    if (move_path(home, path, sizeof path) != 0)
        return -1;
    return unlink(path) == 0 || errno == ENOENT ? 0 : -1;
}

int gaudit_xs_format_move_line(const gaudit_xs_move *m, char *buf, size_t size)
{
    unsigned moved = 0;
    for (unsigned i = 0; i < m->n; i++)
        moved += m->copies[i].moved != 0;
    if ((unsigned)m->state > GAUDIT_XS_MOVE_FAILED || m->n > GAUDIT_XS_MOVE_MAX)
        return -1;
    int n = snprintf(buf, size, "(bk-xs-move (to \"%s\") (state \"%s\") (copies %u) (moved %u))\n",
                     m->to_root ? "root" : "folder", move_states[m->state], m->n, moved);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

int gaudit_xs_parse_move_line(const char *line, gaudit_xs_move *out)
{
    char copy[256], to[16], state[16];
    long long v[2];
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= sizeof copy || memchr(line, '\n', len) != NULL)
        return -1;
    memcpy(copy, line, len);
    copy[len] = '\0';
    const gaudit_sexpr_field f[] = {
        { .key = "to", .text = to, .text_len = sizeof to },
        { .key = "state", .text = state, .text_len = sizeof state },
        { .key = "copies", .value = &v[0], .max = GAUDIT_XS_MOVE_MAX },
        { .key = "moved", .value = &v[1], .max = GAUDIT_XS_MOVE_MAX },
    };
    if (gaudit_sexpr_parse(copy, "bk-xs-move", f, sizeof f / sizeof f[0]) != 0 || v[1] > v[0]
        || (strcmp(to, "root") != 0 && strcmp(to, "folder") != 0))
        return -1;
    int s = -1;
    for (int i = 0; i <= (int)GAUDIT_XS_MOVE_FAILED; i++)
        if (strcmp(state, move_states[i]) == 0)
            s = i;
    if (s < 0)
        return -1;
    if (out) {
        memset(out, 0, sizeof *out);
        out->to_root = strcmp(to, "root") == 0;
        out->state = (gaudit_xs_move_state)s;
        out->n = (unsigned)v[0];
        for (unsigned i = 0; i < (unsigned)v[1]; i++)
            out->copies[i].moved = 1;
    }
    return 0;
}
