/* SPDX-License-Identifier: GPL-3.0-only */
#include "shared-folder.h"

#include "collector.h"
#include "probe-quote.h"

#include <stdio.h>
#include <string.h>

#define MAX_LINE 2048

static int done(int n, size_t len)
{
    return n > 0 && (size_t)n < len ? 0 : -1;
}

int gaudit_shared_format_config(const gaudit_shared_config *c, char *buf, size_t len)
{
    char standard[sizeof c->standard * 2 + 3], locale[sizeof c->locale * 2 + 3],
        def[sizeof c->default_name * 2 + 3];
    if (c->state < 0 || c->state > 3 || gaudit_probe_quote(standard, sizeof standard, c->standard) != 0
        || gaudit_probe_quote(locale, sizeof locale, c->locale) != 0
        || gaudit_probe_quote(def, sizeof def, c->default_name) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-config (state %d) (standard %s) (exists %d) (locale %s) (default %s)"
                         " (names %u))\n",
                         c->state, standard, c->exists ? 1 : 0, locale, def, c->names), len);
}

int gaudit_shared_format_folder(const gaudit_shared_folder *f, char *buf, size_t len)
{
    char name[sizeof f->name * 2 + 3], lang[sizeof f->lang * 2 + 3], target[sizeof f->target * 2 + 3];
    if (f->name[0] == '\0' || strchr(f->name, '/') != NULL || f->entries < -2 || f->entries > 1000
        || gaudit_probe_quote(name, sizeof name, f->name) != 0
        || gaudit_probe_quote(lang, sizeof lang, f->lang) != 0
        || gaudit_probe_quote(target, sizeof target, f->target) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-folder (name %s) (lang %s) (machine %d) (current %d) (standard %d)"
                         " (link %d) (target %s) (case %d) (entries %ld))\n",
                         name, lang, f->machine ? 1 : 0, f->current ? 1 : 0, f->standard ? 1 : 0,
                         f->link ? 1 : 0, target, f->case_differs ? 1 : 0, f->entries), len);
}

static int known_kind(const char *k)
{
    static const char *const kinds[] = { "samba", "samba-user", "gnome", "rygel", "minidlna", "nfs",
                                         "rsync", "afp", "apache", "web" };
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
        if (strcmp(k, kinds[i]) == 0)
            return 1;
    return 0;
}

int gaudit_shared_format_service(const gaudit_shared_service *s, char *buf, size_t len)
{
    char name[sizeof s->name * 2 + 3], path[sizeof s->path * 2 + 3];
    if (!known_kind(s->kind) || s->path[0] != '/' || gaudit_probe_quote(name, sizeof name, s->name) != 0
        || gaudit_probe_quote(path, sizeof path, s->path) != 0 || s->guest < 0 || s->guest > 2
        || s->write < 0 || s->write > 2)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-service (kind \"%s\") (name %s) (path %s) (guest %d) (write %d) (outside %d))\n",
                         s->kind, name, path, s->guest, s->write, s->outside ? 1 : 0), len);
}

int gaudit_shared_format_end(const gaudit_shared_end *e, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(shared-end (folders %u) (services %u) (more %d) (usershares %d))\n",
                         e->folders, e->services, e->more ? 1 : 0, e->usershares ? 1 : 0), len);
}

/* The line without its newline, in copy; -1 when it is not one line. */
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

int gaudit_shared_parse_line(const char *line, gaudit_shared_config *c, gaudit_shared_folder *f,
                             gaudit_shared_service *s, gaudit_shared_end *e)
{
    char copy[MAX_LINE];
    if (one_line(line, copy) != 0)
        return -1;
    long long a, b, d, g, h, i, j, k;
    gaudit_shared_config cc = { 0 };
    const gaudit_sexpr_field config[] = {
        { .key = "state", .value = &a, .max = 3 },
        { .key = "standard", .text = cc.standard, .text_len = sizeof cc.standard },
        { .key = "exists", .value = &b, .max = 1 },
        { .key = "locale", .text = cc.locale, .text_len = sizeof cc.locale },
        { .key = "default", .text = cc.default_name, .text_len = sizeof cc.default_name },
        { .key = "names", .value = &d, .max = 100000 },
    };
    if (gaudit_sexpr_parse(copy, "shared-config", config, 6) == 0) {
        cc.state = (int)a;
        cc.exists = (int)b;
        cc.names = (unsigned)d;
        if (cc.state == 1 && cc.standard[0] != '/' && strncmp(cc.standard, "~/", 2) != 0)
            return -1;
        if (c != NULL)
            *c = cc;
        return GAUDIT_SHARED_LINE_CONFIG;
    }
    gaudit_shared_folder ff = { 0 };
    const gaudit_sexpr_field folder[] = {
        { .key = "name", .text = ff.name, .text_len = sizeof ff.name },
        { .key = "lang", .text = ff.lang, .text_len = sizeof ff.lang },
        { .key = "machine", .value = &a, .max = 1 },
        { .key = "current", .value = &b, .max = 1 },
        { .key = "standard", .value = &d, .max = 1 },
        { .key = "link", .value = &g, .max = 1 },
        { .key = "target", .text = ff.target, .text_len = sizeof ff.target },
        { .key = "case", .value = &h, .max = 1 },
        { .key = "entries", .value = &i, .min = -2, .max = 1000 },
    };
    if (gaudit_sexpr_parse(copy, "shared-folder", folder, 9) == 0) {
        if (ff.name[0] == '\0' || strchr(ff.name, '/') != NULL || strcmp(ff.name, ".") == 0
            || strcmp(ff.name, "..") == 0)
            return -1;
        ff.machine = (int)a;
        ff.current = (int)b;
        ff.standard = (int)d;
        ff.link = (int)g;
        ff.case_differs = (int)h;
        ff.entries = (long)i;
        if (f != NULL)
            *f = ff;
        return GAUDIT_SHARED_LINE_FOLDER;
    }
    gaudit_shared_service ss = { 0 };
    const gaudit_sexpr_field service[] = {
        { .key = "kind", .text = ss.kind, .text_len = sizeof ss.kind },
        { .key = "name", .text = ss.name, .text_len = sizeof ss.name },
        { .key = "path", .text = ss.path, .text_len = sizeof ss.path },
        { .key = "guest", .value = &a, .max = 2 },
        { .key = "write", .value = &b, .max = 2 },
        { .key = "outside", .value = &d, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "shared-service", service, 6) == 0) {
        if (!known_kind(ss.kind) || ss.path[0] != '/')
            return -1;
        ss.guest = (int)a;
        ss.write = (int)b;
        ss.outside = (int)d;
        if (s != NULL)
            *s = ss;
        return GAUDIT_SHARED_LINE_SERVICE;
    }
    const gaudit_sexpr_field end[] = {
        { .key = "folders", .value = &j, .max = 1000 },
        { .key = "services", .value = &k, .max = 1000 },
        { .key = "more", .value = &a, .max = 1 },
        { .key = "usershares", .value = &b, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "shared-end", end, 4) == 0) {
        if (e != NULL)
            *e = (gaudit_shared_end){ .folders = (unsigned)j, .services = (unsigned)k,
                                      .more = (int)a, .usershares = (int)b };
        return GAUDIT_SHARED_LINE_END;
    }
    return -1;
}

int gaudit_shared_parse_tidy(const char *line, char *clash, size_t clash_len,
                             gaudit_shared_moves *moves)
{
    char copy[MAX_LINE];
    if (one_line(line, copy) != 0)
        return -1;
    char name[256];
    const gaudit_sexpr_field c[] = { { .key = "name", .text = name, .text_len = sizeof name } };
    if (gaudit_sexpr_parse(copy, "shared-clash", c, 1) == 0) {
        if (name[0] == '\0' || strchr(name, '/') != NULL)
            return -1;
        if (clash != NULL)
            snprintf(clash, clash_len, "%s", name);
        return 1;
    }
    long long r, m, k, o, f;
    const gaudit_sexpr_field mv[] = {
        { .key = "result", .value = &r, .max = 2 },
        { .key = "moved", .value = &m, .max = 1000000 },
        { .key = "clashes", .value = &k, .max = 1000000 },
        { .key = "other-disk", .value = &o, .max = 1000000 },
        { .key = "failed", .value = &f, .max = 1000000 },
    };
    if (gaudit_sexpr_parse(copy, "shared-moves", mv, 5) == 0) {
        if (moves != NULL)
            *moves = (gaudit_shared_moves){ .result = (int)r, .moved = (unsigned)m,
                                            .clashes = (unsigned)k, .other_disk = (unsigned)o,
                                            .failed = (unsigned)f };
        return 2;
    }
    const gaudit_sexpr_field rm[] = { { .key = "result", .value = &r, .max = 2 } };
    if (gaudit_sexpr_parse(copy, "shared-removed", rm, 1) == 0) {
        if (moves != NULL)
            *moves = (gaudit_shared_moves){ .result = (int)r };
        return 3;
    }
    return -1;
}

/* --- Secrets in folders for sharing ------------------------------------------- */

static int plain_word(const char *s, int empty_ok)
{
    if (*s == '\0')
        return empty_ok;
    for (const char *c = s; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-'))
            return 0;
    return 1;
}

static int plain_path(const char *p)
{
    return p[0] == '/' || strncmp(p, "~/", 2) == 0;
}

static int copy_line(const char *line, char copy[MAX_LINE])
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

int gaudit_shared_format_secret(const gaudit_shared_secret *s, char *buf, size_t len)
{
    char path[sizeof s->path * 2 + 3], reason[sizeof s->reason * 2 + 3], by[sizeof s->by * 2 + 3];
    if (!plain_path(s->path) || !plain_word(s->reason, 0) || !plain_word(s->by, 1)
        || gaudit_probe_quote(path, sizeof path, s->path) != 0
        || gaudit_probe_quote(reason, sizeof reason, s->reason) != 0
        || gaudit_probe_quote(by, sizeof by, s->by) != 0)
        return -1;
    return done(snprintf(buf, len, "(shared-secret (path %s) (reason %s) (by %s))\n", path, reason,
                         by), len);
}

int gaudit_shared_parse_secret(const char *line, gaudit_shared_secret *s)
{
    char copy[MAX_LINE];
    if (copy_line(line, copy) != 0)
        return -1;
    gaudit_shared_secret ss = { 0 };
    const gaudit_sexpr_field f[] = {
        { .key = "path", .text = ss.path, .text_len = sizeof ss.path },
        { .key = "reason", .text = ss.reason, .text_len = sizeof ss.reason },
        { .key = "by", .text = ss.by, .text_len = sizeof ss.by },
    };
    if (gaudit_sexpr_parse(copy, "shared-secret", f, 3) != 0 || !plain_path(ss.path)
        || !plain_word(ss.reason, 0) || !plain_word(ss.by, 1))
        return -1;
    if (s != NULL)
        *s = ss;
    return 0;
}

int gaudit_shared_format_secret_scan(const gaudit_shared_secret_scan *s, char *buf, size_t len)
{
    if (s->folders > 100 || s->skipped > 100 || s->found > 1000000)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-secret-scan (folders %u) (skipped %u) (found %u) (more %d) "
                         "(truncated %d))\n",
                         s->folders, s->skipped, s->found, s->more ? 1 : 0, s->truncated ? 1 : 0),
                len);
}

int gaudit_shared_parse_secret_scan(const char *line, gaudit_shared_secret_scan *s)
{
    char copy[MAX_LINE];
    if (copy_line(line, copy) != 0)
        return -1;
    long long fo, sk, fd, mo, tr;
    const gaudit_sexpr_field f[] = {
        { .key = "folders", .value = &fo, .max = 100 },
        { .key = "skipped", .value = &sk, .max = 100 },
        { .key = "found", .value = &fd, .max = 1000000 },
        { .key = "more", .value = &mo, .max = 1 },
        { .key = "truncated", .value = &tr, .max = 1 },
    };
    if (gaudit_sexpr_parse(copy, "shared-secret-scan", f, 5) != 0)
        return -1;
    if (s != NULL)
        *s = (gaudit_shared_secret_scan){ (unsigned)fo, (unsigned)sk, (unsigned)fd, (int)mo, (int)tr };
    return 0;
}

int gaudit_shared_format_samba(const gaudit_shared_samba *s, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(shared-samba (smb1 %d) (includes %d))\n", s->smb1 ? 1 : 0,
                         s->includes ? 1 : 0), len);
}

int gaudit_shared_parse_samba(const char *line, gaudit_shared_samba *out)
{
    char copy[MAX_LINE];
    long long a, b;
    const gaudit_sexpr_field f[] = {
        { .key = "smb1", .value = &a, .max = 1 },
        { .key = "includes", .value = &b, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-samba", f, 2) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_shared_samba){ .smb1 = (int)a, .includes = (int)b };
    return 0;
}

static int known_password(const char *p)
{
    return strcmp(p, "never") == 0 || strcmp(p, "on_write") == 0 || strcmp(p, "always") == 0;
}

int gaudit_shared_format_gnome(const gaudit_shared_gnome *g, char *buf, size_t len)
{
    if (!known_password(g->password) || g->networks > 1000)
        return -1;
    return done(snprintf(buf, len, "(shared-gnome (password \"%s\") (networks %u) (read %d))\n",
                         g->password, g->networks, g->read ? 1 : 0), len);
}

int gaudit_shared_parse_gnome(const char *line, gaudit_shared_gnome *out)
{
    char copy[MAX_LINE];
    gaudit_shared_gnome g = { 0 };
    long long a, b;
    const gaudit_sexpr_field f[] = {
        { .key = "password", .text = g.password, .text_len = sizeof g.password },
        { .key = "networks", .value = &a, .max = 1000 },
        { .key = "read", .value = &b, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-gnome", f, 3) != 0
        || !known_password(g.password))
        return -1;
    g.networks = (unsigned)a;
    g.read = (int)b;
    if (out != NULL)
        *out = g;
    return 0;
}

int gaudit_shared_format_media(const gaudit_shared_media *m, char *buf, size_t len)
{
    if (m->rygel_networks > 1000)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-media (rygel %d) (rygel-networks %u) (rygel-read %d) (rygel-running %d)"
                         " (minidlna %d) (minidlna-on %d))\n",
                         m->rygel ? 1 : 0, m->rygel_networks, m->rygel_read ? 1 : 0,
                         m->rygel_running ? 1 : 0, m->minidlna ? 1 : 0, m->minidlna_on ? 1 : 0), len);
}

int gaudit_shared_parse_media(const char *line, gaudit_shared_media *out)
{
    char copy[MAX_LINE];
    long long a, b, c, d, e, f;
    const gaudit_sexpr_field fl[] = {
        { .key = "rygel", .value = &a, .max = 1 },
        { .key = "rygel-networks", .value = &b, .max = 1000 },
        { .key = "rygel-read", .value = &c, .max = 1 },
        { .key = "rygel-running", .value = &d, .max = 1 },
        { .key = "minidlna", .value = &e, .max = 1 },
        { .key = "minidlna-on", .value = &f, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-media", fl, 6) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_shared_media){ .rygel = (int)a, .rygel_networks = (unsigned)b, .rygel_read = (int)c,
                                      .rygel_running = (int)d, .minidlna = (int)e, .minidlna_on = (int)f };
    return 0;
}

static int known_lock(const char *id)
{
    return strcmp(id, "rygel") == 0 || strcmp(id, "webdav") == 0 || strcmp(id, "minidlna") == 0
           || strcmp(id, "nfs") == 0 || strcmp(id, "vsftpd") == 0 || strcmp(id, "proftpd") == 0
           || strcmp(id, "pure-ftpd") == 0 || strcmp(id, "ksmbd") == 0 || strcmp(id, "rsync") == 0
           || strcmp(id, "netatalk") == 0 || strcmp(id, "apache2") == 0 || strcmp(id, "nginx") == 0
           || strcmp(id, "lighttpd") == 0 || strcmp(id, "remote-desktop") == 0
           || strcmp(id, "remote-login") == 0;
}

int gaudit_shared_format_lock(const gaudit_shared_lock *l, char *buf, size_t len)
{
    if (!known_lock(l->id) || l->locked < 0 || l->locked > 2)
        return -1;
    return done(snprintf(buf, len, "(shared-lock (id \"%s\") (locked %d))\n", l->id, l->locked), len);
}

int gaudit_shared_parse_lock(const char *line, gaudit_shared_lock *out)
{
    char copy[MAX_LINE];
    gaudit_shared_lock l = { 0 };
    long long a;
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = l.id, .text_len = sizeof l.id },
        { .key = "locked", .value = &a, .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-lock", f, 2) != 0 || !known_lock(l.id))
        return -1;
    l.locked = (int)a;
    if (out != NULL)
        *out = l;
    return 0;
}

int gaudit_shared_format_nfs(const gaudit_shared_nfs *n, char *buf, size_t len)
{
    char path[sizeof n->path * 2 + 3], clients[sizeof n->clients * 2 + 3];
    if (n->path[0] != '/' || gaudit_probe_quote(path, sizeof path, n->path) != 0
        || gaudit_probe_quote(clients, sizeof clients, n->clients) != 0)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-nfs (path %s) (clients %s) (everyone %d) (rw %d) (root %d) (insecure %d)"
                         " (krb %d))\n",
                         path, clients, n->everyone ? 1 : 0, n->rw ? 1 : 0, n->root ? 1 : 0,
                         n->insecure ? 1 : 0, n->krb ? 1 : 0), len);
}

int gaudit_shared_parse_nfs(const char *line, gaudit_shared_nfs *out)
{
    char copy[MAX_LINE];
    gaudit_shared_nfs n = { 0 };
    long long a, b, c, d, e;
    const gaudit_sexpr_field f[] = {
        { .key = "path", .text = n.path, .text_len = sizeof n.path },
        { .key = "clients", .text = n.clients, .text_len = sizeof n.clients },
        { .key = "everyone", .value = &a, .max = 1 },
        { .key = "rw", .value = &b, .max = 1 },
        { .key = "root", .value = &c, .max = 1 },
        { .key = "insecure", .value = &d, .max = 1 },
        { .key = "krb", .value = &e, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-nfs", f, 7) != 0 || n.path[0] != '/')
        return -1;
    n.everyone = (int)a;
    n.rw = (int)b;
    n.root = (int)c;
    n.insecure = (int)d;
    n.krb = (int)e;
    if (out != NULL)
        *out = n;
    return 0;
}

int gaudit_shared_format_nfs_server(int on, unsigned exports, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(shared-nfs-server (on %d) (exports %u))\n", on ? 1 : 0, exports), len);
}

int gaudit_shared_parse_nfs_server(const char *line, int *on, unsigned *exports)
{
    char copy[MAX_LINE];
    long long a, b;
    const gaudit_sexpr_field f[] = {
        { .key = "on", .value = &a, .max = 1 },
        { .key = "exports", .value = &b, .max = 1000 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-nfs-server", f, 2) != 0)
        return -1;
    if (on != NULL)
        *on = (int)a;
    if (exports != NULL)
        *exports = (unsigned)b;
    return 0;
}

static int known_ftp(const char *id)
{
    return strcmp(id, "vsftpd") == 0 || strcmp(id, "proftpd") == 0 || strcmp(id, "pure-ftpd") == 0;
}

int gaudit_shared_format_ftp(const gaudit_shared_ftp *f, char *buf, size_t len)
{
    const int v[] = { f->anonymous, f->anon_write, f->local, f->tls };
    for (size_t i = 0; i < 4; i++)
        if (v[i] < 0 || v[i] > 2)
            return -1;
    if (!known_ftp(f->id))
        return -1;
    return done(snprintf(buf, len,
                         "(shared-ftp (id \"%s\") (on %d) (anonymous %d) (anon-write %d) (local %d) (tls %d))\n",
                         f->id, f->on ? 1 : 0, f->anonymous, f->anon_write, f->local, f->tls), len);
}

int gaudit_shared_parse_ftp(const char *line, gaudit_shared_ftp *out)
{
    char copy[MAX_LINE];
    gaudit_shared_ftp f = { 0 };
    long long a, b, c, d, e;
    const gaudit_sexpr_field fl[] = {
        { .key = "id", .text = f.id, .text_len = sizeof f.id },
        { .key = "on", .value = &a, .max = 1 },
        { .key = "anonymous", .value = &b, .max = 2 },
        { .key = "anon-write", .value = &c, .max = 2 },
        { .key = "local", .value = &d, .max = 2 },
        { .key = "tls", .value = &e, .max = 2 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-ftp", fl, 6) != 0 || !known_ftp(f.id))
        return -1;
    f.on = (int)a;
    f.anonymous = (int)b;
    f.anon_write = (int)c;
    f.local = (int)d;
    f.tls = (int)e;
    if (out != NULL)
        *out = f;
    return 0;
}

static int known_server(const char *id)
{
    static const char *const ids[] = { "ksmbd", "rsync", "netatalk", "apache2", "nginx", "lighttpd" };
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++)
        if (strcmp(id, ids[i]) == 0)
            return 1;
    return 0;
}

int gaudit_shared_format_server(const gaudit_shared_server *v, char *buf, size_t len)
{
    if (!known_server(v->id))
        return -1;
    return done(snprintf(buf, len, "(shared-server (id \"%s\") (on %d) (userdir %d))\n", v->id,
                         v->on ? 1 : 0, v->userdir ? 1 : 0), len);
}

int gaudit_shared_parse_server(const char *line, gaudit_shared_server *out)
{
    char copy[MAX_LINE];
    gaudit_shared_server v = { 0 };
    long long a, b;
    const gaudit_sexpr_field f[] = {
        { .key = "id", .text = v.id, .text_len = sizeof v.id },
        { .key = "on", .value = &a, .max = 1 },
        { .key = "userdir", .value = &b, .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-server", f, 3) != 0 || !known_server(v.id))
        return -1;
    v.on = (int)a;
    v.userdir = (int)b;
    if (out != NULL)
        *out = v;
    return 0;
}

int gaudit_shared_format_remote(const gaudit_shared_remote *r, char *buf, size_t len)
{
    if (r->networks > 1000)
        return -1;
    return done(snprintf(buf, len,
                         "(shared-remote (read %d) (rdp %d) (vnc %d) (control %d) (prompt %d) (networks %u)"
                         " (desktop-on %d) (login-on %d))\n",
                         r->read ? 1 : 0, r->rdp ? 1 : 0, r->vnc ? 1 : 0, r->control ? 1 : 0,
                         r->prompt ? 1 : 0, r->networks, r->desktop_on ? 1 : 0, r->login_on ? 1 : 0), len);
}

int gaudit_shared_parse_remote(const char *line, gaudit_shared_remote *out)
{
    char copy[MAX_LINE];
    long long v[8];
    const gaudit_sexpr_field f[] = {
        { .key = "read", .value = &v[0], .max = 1 },
        { .key = "rdp", .value = &v[1], .max = 1 },
        { .key = "vnc", .value = &v[2], .max = 1 },
        { .key = "control", .value = &v[3], .max = 1 },
        { .key = "prompt", .value = &v[4], .max = 1 },
        { .key = "networks", .value = &v[5], .max = 1000 },
        { .key = "desktop-on", .value = &v[6], .max = 1 },
        { .key = "login-on", .value = &v[7], .max = 1 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-remote", f, 8) != 0)
        return -1;
    if (out != NULL)
        *out = (gaudit_shared_remote){ .read = (int)v[0], .rdp = (int)v[1], .vnc = (int)v[2],
                                       .control = (int)v[3], .prompt = (int)v[4], .networks = (unsigned)v[5],
                                       .desktop_on = (int)v[6], .login_on = (int)v[7] };
    return 0;
}

/* A program's name from the backend's table: letters, digits, space, '.' and '-'. */
static int plain_program(const char *p)
{
    if (p == NULL || p[0] == '\0')
        return 0;
    for (const char *c = p; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == ' '
              || *c == '.' || *c == '-'))
            return 0;
    return 1;
}

int gaudit_shared_format_web(const gaudit_shared_web *w, char *buf, size_t len)
{
    if (!plain_program(w->program) || w->port == 0 || w->port > 65535)
        return -1;
    return done(snprintf(buf, len, "(shared-web (program \"%s\") (port %u))\n", w->program, w->port), len);
}

int gaudit_shared_parse_web(const char *line, gaudit_shared_web *out)
{
    char copy[MAX_LINE];
    gaudit_shared_web w = { 0 };
    long long port;
    const gaudit_sexpr_field f[] = {
        { .key = "program", .text = w.program, .text_len = sizeof w.program },
        { .key = "port", .value = &port, .max = 65535 },
    };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-web", f, 2) != 0 || port == 0
        || !plain_program(w.program))
        return -1;
    w.port = (unsigned)port;
    if (out != NULL)
        *out = w;
    return 0;
}

int gaudit_shared_format_bluetooth(int blueman, char *buf, size_t len)
{
    return done(snprintf(buf, len, "(shared-bluetooth (blueman %d))\n", blueman ? 1 : 0), len);
}

int gaudit_shared_parse_bluetooth(const char *line, int *blueman)
{
    char copy[MAX_LINE];
    long long a;
    const gaudit_sexpr_field f[] = { { .key = "blueman", .value = &a, .max = 1 } };
    if (one_line(line, copy) != 0 || gaudit_sexpr_parse(copy, "shared-bluetooth", f, 1) != 0)
        return -1;
    if (blueman != NULL)
        *blueman = (int)a;
    return 0;
}
