/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cloud.h"

#include "collector.h"
#include "probe-quote.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_LINE 2048

/* A client or service id: [a-z-], not empty. */
static int plain_id(const char *s)
{
    if (*s == '\0')
        return 0;
    for (const char *c = s; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || *c == '-'))
            return 0;
    return 1;
}

/* "", "plain" or "private". */
static int plain_disk(const char *d)
{
    return d[0] == '\0' || strcmp(d, "plain") == 0 || strcmp(d, "private") == 0;
}

/* "", "~/..." or absolute. */
static int plain_where(const char *s)
{
    return s[0] == '\0' || s[0] == '/' || strncmp(s, "~/", 2) == 0;
}

int gaudit_cloud_format_folder(const gaudit_cloud_line *f, char *buf, size_t len)
{
    char path[sizeof f->path * 2 + 3], name[sizeof f->name * 2 + 3], via[sizeof f->via * 2 + 3],
        label[sizeof f->label * 2 + 3];
    if ((f->label[0] != '\0' && !gaudit_cloud_label_ok(f->label))
        || gaudit_probe_quote(label, sizeof label, f->label) != 0 || !plain_id(f->client) || !plain_id(f->service) || f->how < 0 || f->how > 4
        || !plain_where(f->path) || gaudit_probe_quote(path, sizeof path, f->path) != 0
        || gaudit_probe_quote(name, sizeof name, f->name) != 0
        || gaudit_probe_quote(via, sizeof via, f->via) != 0 || !plain_disk(f->disk))
        return -1;
    int n = snprintf(buf, len,
                     "(cloud-folder (client \"%s\") (service \"%s\") (how %d) (path %s) (name %s)"
                     " (encrypted %d) (via %s) (disk \"%s\") (gathered %d) (label %s))\n",
                     f->client, f->service, f->how, path, name, f->encrypted ? 1 : 0, via,
                     f->disk, f->gathered ? 1 : 0, label);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_cloud_format_end(const gaudit_cloud_end *e, char *buf, size_t len)
{
    char g[sizeof e->gathering * 2 + 3];
    if (!plain_where(e->gathering) || gaudit_probe_quote(g, sizeof g, e->gathering) != 0)
        return -1;
    int n = snprintf(buf, len,
                     "(cloud-end (count %u) (more %d) (gathering %s) (gatherings %u)"
                     " (rclone-unreadable %d))\n",
                     e->count, e->more ? 1 : 0, g, e->gatherings, e->rclone_unreadable ? 1 : 0);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_cloud_parse_line(const char *line, gaudit_cloud_line *f, gaudit_cloud_end *e)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    char copy[MAX_LINE];
    memcpy(copy, line, len);
    copy[len] = '\0';
    long long how, enc, gath, count, more, gs, unread;
    gaudit_cloud_line ff = { 0 };
    const gaudit_sexpr_field folder[] = {
        { .key = "client", .text = ff.client, .text_len = sizeof ff.client },
        { .key = "service", .text = ff.service, .text_len = sizeof ff.service },
        { .key = "how", .value = &how, .max = 4 },
        { .key = "path", .text = ff.path, .text_len = sizeof ff.path },
        { .key = "name", .text = ff.name, .text_len = sizeof ff.name },
        { .key = "encrypted", .value = &enc, .max = 1 },
        { .key = "via", .text = ff.via, .text_len = sizeof ff.via },
        { .key = "disk", .text = ff.disk, .text_len = sizeof ff.disk },
        { .key = "gathered", .value = &gath, .max = 1 },
        { .key = "label", .text = ff.label, .text_len = sizeof ff.label },
    };
    if (gaudit_sexpr_parse(copy, "cloud-folder", folder, 10) == 0) {
        if (!plain_id(ff.client) || !plain_id(ff.service) || !plain_where(ff.path)
            || !plain_disk(ff.disk) || (ff.label[0] != '\0' && !gaudit_cloud_label_ok(ff.label)))
            return -1;
        ff.how = (int)how;
        ff.encrypted = (int)enc;
        ff.gathered = (int)gath;
        if (f != NULL)
            *f = ff;
        return 1;
    }
    gaudit_cloud_end ee = { 0 };
    const gaudit_sexpr_field end[] = {
        { .key = "count", .value = &count, .max = 1000 },
        { .key = "more", .value = &more, .max = 1 },
        { .key = "gathering", .text = ee.gathering, .text_len = sizeof ee.gathering },
        { .key = "gatherings", .value = &gs, .max = 100 },
        { .key = "rclone-unreadable", .value = &unread, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "cloud-end", end, 5) == 0) {
        if (!plain_where(ee.gathering))
            return -1;
        ee.count = (unsigned)count;
        ee.more = (int)more;
        ee.gatherings = (unsigned)gs;
        ee.rclone_unreadable = (int)unread;
        if (e != NULL)
            *e = ee;
        return 2;
    }
    return -1;
}

int gaudit_cloud_format_unit(const gaudit_cloud_unit_line *u, char *buf, size_t len)
{
    char file[sizeof u->file * 2 + 3], path[sizeof u->path * 2 + 3], label[sizeof u->label * 2 + 3];
    if (!plain_where(u->path) || gaudit_probe_quote(file, sizeof file, u->file) != 0
        || gaudit_probe_quote(path, sizeof path, u->path) != 0
        || (u->label[0] != '\0' && !gaudit_cloud_label_ok(u->label))
        || gaudit_probe_quote(label, sizeof label, u->label) != 0)
        return -1;
    int n = snprintf(buf, len, "(cloud-unit (file %s) (path %s) (enabled %d) (mounted %d) (label %s))\n",
                     file, path, u->enabled ? 1 : 0, u->mounted ? 1 : 0, label);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_cloud_format_plain(const gaudit_cloud_plain_line *p, char *buf, size_t len)
{
    char remote[sizeof p->remote * 2 + 3];
    if (!gaudit_cloud_plain_remote(p->remote) || p->status < 0 || p->status > 2
        || p->count > GAUDIT_CLOUD_PLAIN_MAX
        || gaudit_probe_quote(remote, sizeof remote, p->remote) != 0)
        return -1;
    int n = snprintf(buf, len, "(cloud-plain (remote %s) (status %d) (count %u) (more %d))\n",
                     remote, p->status, p->count, p->more ? 1 : 0);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_cloud_parse_plain(const char *line, gaudit_cloud_plain_line *p)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    char copy[MAX_LINE];
    memcpy(copy, line, len);
    copy[len] = '\0';
    long long st, co, mo;
    gaudit_cloud_plain_line pp = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "remote", .text = pp.remote, .text_len = sizeof pp.remote },
        { .key = "status", .value = &st, .max = 2 },
        { .key = "count", .value = &co, .max = GAUDIT_CLOUD_PLAIN_MAX },
        { .key = "more", .value = &mo, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "cloud-plain", f, 4) != 0 || !gaudit_cloud_plain_remote(pp.remote))
        return -1;
    pp.status = (int)st;
    pp.count = (unsigned)co;
    pp.more = (int)mo;
    if (p != NULL)
        *p = pp;
    return 0;
}

int gaudit_cloud_parse_unit(const char *line, gaudit_cloud_unit_line *u)
{
    if (line == NULL)
        return -1;
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        len--;
    if (len == 0 || len >= MAX_LINE || memchr(line, '\n', len) != NULL)
        return -1;
    char copy[MAX_LINE];
    memcpy(copy, line, len);
    copy[len] = '\0';
    long long en, mo;
    gaudit_cloud_unit_line uu = { 0 };
    const gaudit_sexpr_field unit[] = {
        { .key = "file", .text = uu.file, .text_len = sizeof uu.file },
        { .key = "path", .text = uu.path, .text_len = sizeof uu.path },
        { .key = "enabled", .value = &en, .max = 1 },
        { .key = "mounted", .value = &mo, .max = 1 },
        { .key = "label", .text = uu.label, .text_len = sizeof uu.label },
    };
    if (gaudit_sexpr_parse(copy, "cloud-unit", unit, 5) != 0 || strncmp(uu.file, "rclone-", 7) != 0
        || strchr(uu.file, '/') != NULL || !plain_where(uu.path)
        || (uu.label[0] != '\0' && !gaudit_cloud_label_ok(uu.label)))
        return -1;
    uu.enabled = (int)en;
    uu.mounted = (int)mo;
    if (u != NULL)
        *u = uu;
    return 3;
}

/* --- The services the rclone page can set up -------------------------------- */

const gaudit_cloud_setup_service gaudit_cloud_setup_services[] = {
    /* rclone.org/jottacloud (2026-11-19): a single-use personal login token,
     * traded by rclone config; rclone authorize is not supported. */
    { "jottacloud", "Jottacloud", "jottacloud", "https://www.jottacloud.com/web/secure", "jotta" },
    /* rclone.org/dropbox (2026-11-19): logs in through the browser, Dropbox
     * sending the answer back to rclone at 127.0.0.1:53682; rclone's own
     * app key, shared by everyone who uses rclone. */
    { "dropbox", "Dropbox", "dropbox", NULL, "dropbox" },
};
const unsigned gaudit_cloud_setup_services_count =
    sizeof gaudit_cloud_setup_services / sizeof gaudit_cloud_setup_services[0];

const gaudit_cloud_setup_service *gaudit_cloud_setup_find(const char *id)
{
    for (unsigned i = 0; id != NULL && i < gaudit_cloud_setup_services_count; i++)
        if (strcmp(gaudit_cloud_setup_services[i].id, id) == 0)
            return &gaudit_cloud_setup_services[i];
    return NULL;
}

int gaudit_cloud_plain_remote(const char *name)
{
    size_t n = name != NULL ? strlen(name) : 0;
    if (n == 0 || n > 64 || name[0] == '-' || name[0] == '.')
        return 0;
    for (const char *c = name; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9')
              || *c == '_' || *c == '-' || *c == '.'))
            return 0;
    return 1;
}

const char *gaudit_cloud_disk_word(gaudit_cloud_disk disk)
{
    return disk == GAUDIT_CLOUD_DISK_SHARED ? "shared" : "private";
}

int gaudit_cloud_disk_parse(const char *word)
{
    for (int d = GAUDIT_CLOUD_DISK_PRIVATE; word != NULL && d <= GAUDIT_CLOUD_DISK_SHARED; d++)
        if (strcmp(word, gaudit_cloud_disk_word((gaudit_cloud_disk)d)) == 0)
            return d;
    return -1;
}

void gaudit_cloud_unit_name(const gaudit_cloud_setup_service *s, gaudit_cloud_disk disk,
                            char *out, size_t len)
{
    snprintf(out, len, "rclone-%s-%s.service", s->id, gaudit_cloud_disk_word(disk));
}

void gaudit_cloud_folder_name(const gaudit_cloud_setup_service *s, gaudit_cloud_disk disk,
                              const char *private_word, const char *shared_word, char *out,
                              size_t len)
{
    snprintf(out, len, "%s (%s)", s->name,
             disk == GAUDIT_CLOUD_DISK_PRIVATE ? private_word : shared_word);
}

int gaudit_cloud_plain_folder(const char *name)
{
    size_t n = name != NULL ? strlen(name) : 0;
    if (n == 0 || n > 64 || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    for (const unsigned char *c = (const unsigned char *)name; *c != '\0'; c++)
        if (*c < 0x20 || *c == 0x7f || *c == '/' || *c == '"' || *c == '\\' || *c == '%'
            || *c == '\'')
            return 0;
    return 1;
}

int gaudit_cloud_unit_text(const gaudit_cloud_setup_service *s, gaudit_cloud_disk disk,
                           const char *remote, const char *gathering, const char *folder,
                           char *out, size_t len)
{
    if (s == NULL || !gaudit_cloud_plain_remote(remote) || !gaudit_cloud_plain_folder(gathering)
        || !gaudit_cloud_plain_folder(folder))
        return -1;
    const char *fusermount = access("/usr/bin/fusermount3", X_OK) == 0 ? "/usr/bin/fusermount3"
                                                                        : "/usr/bin/fusermount";
    char unit[96], at[160];
    gaudit_cloud_unit_name(s, disk, unit, sizeof unit);
    /* Quoted, for a name with spaces; systemd takes the quotes away. */
    snprintf(at, sizeof at, "\"%%h/%s/%s\"", gathering, folder);
    const char *what = disk == GAUDIT_CLOUD_DISK_PRIVATE
                           ? "# The private disk: encrypted before anything leaves the computer.\n"
                           : "# The shareable disk: the account as it is, without the encrypted\n"
                             "# folder, which the private disk shows.\n";
    int n = snprintf(out, len,
                     "# Made by gAudit: mounts %s at each login. Remove it with\n"
                     "# systemctl --user disable --now %s, then delete this file.\n"
                     "%s"
                     "[Unit]\n"
                     "Description=rclone mount of %s at ~/%s/%s\n"
                     "\n"
                     "[Service]\n"
                     "Type=notify\n"
                     "# A mount left behind with nothing behind it is cleared first.\n"
                     "ExecStartPre=-%s -uz %s\n"
                     "ExecStartPre=/usr/bin/mkdir -p %s\n"
                     "ExecStartPre=/usr/bin/chmod 0700 %s\n"
                     "ExecStart=/usr/bin/rclone mount %s: %s --umask 077 "
                     "--vfs-cache-mode full --dir-cache-time 1h%s\n"
                     "ExecStop=%s -u %s\n"
                     "# If the folder was in use, the mount is detached once nothing uses it,\n"
                     "# so none is left behind.\n"
                     "ExecStopPost=-%s -uz %s\n"
                     "# Read-only whenever nothing is mounted, so nothing is saved there by mistake.\n"
                     "ExecStopPost=-/usr/bin/chmod 0500 %s\n"
                     "Restart=on-failure\n"
                     "RestartSec=30\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=default.target\n",
                     folder, unit, what, folder, gathering, folder, fusermount, at, at, at, remote,
                     at, disk == GAUDIT_CLOUD_DISK_SHARED ? " --exclude /Encrypted/**" : "",
                     fusermount, at, fusermount, at, at);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* --- Secrets in cloud folders --------------------------------------------------- */

/* A reason id: [a-z0-9-], not empty. */
static int plain_reason(const char *s)
{
    if (*s == '\0')
        return 0;
    for (const char *c = s; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-'))
            return 0;
    return 1;
}

/* One line, copied without its newline; -1 when it is not one. */
static int one_line(const char *line, char copy[MAX_LINE])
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

int gaudit_cloud_format_secret(const gaudit_cloud_secret_line *l, char *buf, size_t len)
{
    char service[sizeof l->service * 2 + 3], remote[sizeof l->remote * 2 + 3],
        path[sizeof l->path * 2 + 3], reason[sizeof l->reason * 2 + 3];
    int local = l->remote[0] == '\0';
    if (!plain_id(l->service) || !plain_reason(l->reason) || l->path[0] == '\0'
        || (local ? !plain_where(l->path) : !gaudit_cloud_plain_remote(l->remote))
        || gaudit_probe_quote(service, sizeof service, l->service) != 0
        || gaudit_probe_quote(remote, sizeof remote, l->remote) != 0
        || gaudit_probe_quote(path, sizeof path, l->path) != 0
        || gaudit_probe_quote(reason, sizeof reason, l->reason) != 0)
        return -1;
    int n = snprintf(buf, len,
                     "(cloud-secret (service %s) (remote %s) (path %s) (reason %s) (by-name %d))\n",
                     service, remote, path, reason, l->by_name ? 1 : 0);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_cloud_parse_secret(const char *line, gaudit_cloud_secret_line *l)
{
    char copy[MAX_LINE];
    if (one_line(line, copy) != 0)
        return -1;
    long long bn;
    gaudit_cloud_secret_line ll = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "service", .text = ll.service, .text_len = sizeof ll.service },
        { .key = "remote", .text = ll.remote, .text_len = sizeof ll.remote },
        { .key = "path", .text = ll.path, .text_len = sizeof ll.path },
        { .key = "reason", .text = ll.reason, .text_len = sizeof ll.reason },
        { .key = "by-name", .value = &bn, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "cloud-secret", f, 5) != 0 || !plain_id(ll.service)
        || !plain_reason(ll.reason) || ll.path[0] == '\0'
        || (ll.remote[0] == '\0' ? !plain_where(ll.path) : !gaudit_cloud_plain_remote(ll.remote)))
        return -1;
    ll.by_name = (int)bn;
    if (l != NULL)
        *l = ll;
    return 0;
}

int gaudit_cloud_format_secret_scan(const gaudit_cloud_secret_scan_line *l, char *buf, size_t len)
{
    int n = snprintf(buf, len, "(cloud-secret-scan (folders %u) (found %u) (more %d) (truncated %d))\n",
                     l->folders, l->found, l->more ? 1 : 0, l->truncated ? 1 : 0);
    return n > 0 && (size_t)n < len && l->folders <= 100 && l->found <= 1000000 ? 0 : -1;
}

int gaudit_cloud_parse_secret_scan(const char *line, gaudit_cloud_secret_scan_line *l)
{
    char copy[MAX_LINE];
    if (one_line(line, copy) != 0)
        return -1;
    long long fo, fd, mo, tr;
    const gaudit_sexpr_field f[] = {
        { .key = "folders", .value = &fo, .max = 100 },
        { .key = "found", .value = &fd, .max = 1000000 },
        { .key = "more", .value = &mo, .max = 1 },
        { .key = "truncated", .value = &tr, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "cloud-secret-scan", f, 4) != 0)
        return -1;
    if (l != NULL)
        *l = (gaudit_cloud_secret_scan_line){ (unsigned)fo, (unsigned)fd, (int)mo, (int)tr };
    return 0;
}

int gaudit_cloud_format_names(const gaudit_cloud_names_line *l, char *buf, size_t len)
{
    char remote[sizeof l->remote * 2 + 3];
    if (!gaudit_cloud_plain_remote(l->remote) || l->status < 0 || l->status > 1
        || l->looked > GAUDIT_CLOUD_NAMES_MAX || l->found > GAUDIT_CLOUD_NAMES_MAX
        || gaudit_probe_quote(remote, sizeof remote, l->remote) != 0)
        return -1;
    int n = snprintf(buf, len,
                     "(cloud-names (remote %s) (status %d) (looked %u) (found %u) (more %d) "
                     "(truncated %d))\n",
                     remote, l->status, l->looked, l->found, l->more ? 1 : 0, l->truncated ? 1 : 0);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_cloud_parse_names(const char *line, gaudit_cloud_names_line *l)
{
    char copy[MAX_LINE];
    if (one_line(line, copy) != 0)
        return -1;
    long long st, lo, fd, mo, tr;
    gaudit_cloud_names_line ll = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "remote", .text = ll.remote, .text_len = sizeof ll.remote },
        { .key = "status", .value = &st, .max = 1 },
        { .key = "looked", .value = &lo, .max = GAUDIT_CLOUD_NAMES_MAX },
        { .key = "found", .value = &fd, .max = GAUDIT_CLOUD_NAMES_MAX },
        { .key = "more", .value = &mo, .max = 1 },
        { .key = "truncated", .value = &tr, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "cloud-names", f, 6) != 0 || !gaudit_cloud_plain_remote(ll.remote))
        return -1;
    ll.status = (int)st;
    ll.looked = (unsigned)lo;
    ll.found = (unsigned)fd;
    ll.more = (int)mo;
    ll.truncated = (int)tr;
    if (l != NULL)
        *l = ll;
    return 0;
}

/* --- Display names --------------------------------------------------------------- */

/* Valid UTF-8, strictly (no overlong forms, no surrogates), and nothing
 * that turns or hides the text (the bidirectional marks and isolates). */
static int label_utf8_ok(const unsigned char *s)
{
    while (*s) {
        unsigned c = *s;
        int n = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
        if (n < 0 || (n == 1 && c < 0xC2) || (n == 3 && c > 0xF4))
            return 0;
        unsigned cp = n == 0 ? c : c & (0x3F >> n);
        for (int i = 1; i <= n; i++) {
            if ((s[i] & 0xC0) != 0x80)
                return 0;
            cp = (cp << 6) | (s[i] & 0x3F);
        }
        if ((n == 2 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) || (n == 3 && (cp < 0x10000 || cp > 0x10FFFF)))
            return 0;
        if (cp == 0x200E || cp == 0x200F || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)
            || (cp >= 0x80 && cp < 0xA0))
            return 0;
        s += n + 1;
    }
    return 1;
}

int gaudit_cloud_label_ok(const char *label)
{
    size_t len = label != NULL ? strlen(label) : 0;
    if (len == 0 || len >= GAUDIT_CLOUD_LABEL_MAX || label[0] == ' ' || label[len - 1] == ' ')
        return 0;
    for (const unsigned char *c = (const unsigned char *)label; *c; c++)
        if (*c < 0x20 || *c == 0x7F || *c == '"' || *c == '\\')
            return 0;
    return label_utf8_ok((const unsigned char *)label);
}

#define LABELS_MAX (32 * 1024)

/* The file's text, or NULL when there is none; never through a link. */
static char *labels_read(const char *home)
{
    char p[1100];
    snprintf(p, sizeof p, "%s/.config/gaudit/folder-names", home);
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    char *text = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < LABELS_MAX
        && (text = malloc((size_t)st.st_size + 1)) != NULL) {
        ssize_t n = read(fd, text, (size_t)st.st_size);
        if (n < 0)
            n = 0;
        text[n] = '\0';
    }
    close(fd);
    return text;
}

int gaudit_cloud_label_get(const char *home, const char *path, char *out, size_t len)
{
    out[0] = '\0';
    char *text = home != NULL && path != NULL && path[0] == '/' ? labels_read(home) : NULL;
    size_t pl = path != NULL ? strlen(path) : 0;
    for (char *line = text; line != NULL && *line != '\0';) {
        char *nl = strchr(line, '\n');
        if (nl != NULL)
            *nl = '\0';
        char *tab = strchr(line, '\t');
        if (tab != NULL && (size_t)(tab - line) == pl && strncmp(line, path, pl) == 0
            && gaudit_cloud_label_ok(tab + 1) && strlen(tab + 1) < len)
            snprintf(out, len, "%s", tab + 1);
        line = nl != NULL ? nl + 1 : NULL;
    }
    free(text);
    return out[0] != '\0';
}

int gaudit_cloud_label_set(const char *home, const char *path, const char *label)
{
    if (home == NULL || path == NULL || path[0] != '/' || strchr(path, '\t') != NULL || strchr(path, '\n') != NULL
        || strlen(path) >= 1024 || (label != NULL && label[0] != '\0' && !gaudit_cloud_label_ok(label)))
        return -1;
    char was[GAUDIT_CLOUD_LABEL_MAX];
    gaudit_cloud_label_get(home, path, was, sizeof was);
    if (strcmp(was, label != NULL ? label : "") == 0)
        return 1;
    char dir[1100], tmp[1200], dst[1200];
    snprintf(dir, sizeof dir, "%s/.config/gaudit", home);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid())
        return -1;
    snprintf(dst, sizeof dst, "%s/folder-names", dir);
    snprintf(tmp, sizeof tmp, "%s/.folder-names.new", dir);
    char *text = labels_read(home);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        free(text);
        return -1;
    }
    FILE *f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        free(text);
        unlink(tmp);
        return -1;
    }
    size_t pl = strlen(path);
    /* Every other line as it is; this folder's taken out, then put last. */
    for (char *line = text; line != NULL && *line != '\0';) {
        char *nl = strchr(line, '\n');
        if (nl != NULL)
            *nl = '\0';
        char *tab = strchr(line, '\t');
        int mine = tab != NULL && (size_t)(tab - line) == pl && strncmp(line, path, pl) == 0;
        if (!mine && line[0] != '\0')
            fprintf(f, "%s\n", line);
        line = nl != NULL ? nl + 1 : NULL;
    }
    if (label != NULL && label[0] != '\0')
        fprintf(f, "%s\t%s\n", path, label);
    free(text);
    int bad = fflush(f) != 0 || fsync(fileno(f)) != 0;
    bad |= fclose(f) != 0;
    if (bad || rename(tmp, dst) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}
