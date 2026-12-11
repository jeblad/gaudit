/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ssh-config.h"

#include <ctype.h>
#include <fcntl.h>
#include <glob.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_CONFIG (256 * 1024)
#define MAX_KEYS (1024 * 1024)
#define MAX_DEPTH 8

/* A file read whole, or NULL: a regular file, not a link, at most max bytes. */
static char *slurp(const char *path, size_t max, int own, size_t *len_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (size_t)st.st_size > max
        || (own && st.st_uid != geteuid())) {
        close(fd);
        return NULL;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (buf == NULL) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    if (memchr(buf, '\0', got) != NULL) {
        free(buf);
        return NULL;
    }
    if (len_out != NULL)
        *len_out = got;
    return buf;
}

/* --- sshd_config ---------------------------------------------------------- */

enum {
    B_PASSWORD = 1 << 0, B_KBD = 1 << 1, B_PAM = 1 << 2, B_PUBKEY = 1 << 3, B_EMPTY = 1 << 4,
    B_ROOT = 1 << 5, B_METHODS = 1 << 6, B_ALGS = 1 << 7, B_OPTS = 1 << 8, B_PEN = 1 << 9,
};

typedef struct {
    gaudit_ssh_config *c;
    const char *root;
    unsigned seen;
    unsigned ports;
} state;

/* The next word of s, with quotes taken off; *next after it. NULL at the end. */
static char *word(char *s, char **next)
{
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == '\0')
        return NULL;
    char *out = s;
    if (*s == '"') {
        s++;
        out = s;
        while (*s != '\0' && *s != '"')
            s++;
        if (*s == '"')
            *s++ = '\0';
    } else {
        while (*s != '\0' && *s != ' ' && *s != '\t')
            s++;
        if (*s != '\0')
            *s++ = '\0';
    }
    *next = s;
    return out;
}

static int yesno(const char *v)
{
    if (v == NULL)
        return -1;
    if (strcasecmp(v, "yes") == 0)
        return 1;
    if (strcasecmp(v, "no") == 0)
        return 0;
    return -1;
}

static int has_item(const char *list, const char *item)
{
    char copy[1024];
    snprintf(copy, sizeof copy, "%s", list);
    for (char *save = NULL, *t = strtok_r(copy, ",", &save); t != NULL; t = strtok_r(NULL, ",", &save))
        if (strcasecmp(t, item) == 0)
            return 1;
    return 0;
}

static void methods_of(state *s, char *args)
{
    int alternatives = 0, all_many = 1, key_alone = 0, odd = 0, any = 0;
    char *next;
    for (char *w = word(args, &next); w != NULL; w = word(next, &next)) {
        alternatives++;
        if (strcasecmp(w, "any") == 0)
            any = 1;
        int n = 0;
        char copy[256];
        snprintf(copy, sizeof copy, "%s", w);
        for (char *save = NULL, *t = strtok_r(copy, ",", &save); t != NULL; t = strtok_r(NULL, ",", &save)) {
            n++;
            if (strcasecmp(t, "none") == 0 || t[0] == '#')
                odd = 1;
        }
        if (n < 2)
            all_many = 0;
        if (strcasecmp(w, "publickey") == 0)
            key_alone = 1;
    }
    s->c->methods = alternatives == 0 || odd ? 4 : any ? 0 : all_many ? 1 : key_alone ? 2 : 3;
}

static void parse_text(state *s, char *text, int depth);

static void include(state *s, char *args, int depth)
{
    if (depth >= MAX_DEPTH) {
        s->c->incomplete = 1;
        return;
    }
    char *next;
    for (char *w = word(args, &next); w != NULL; w = word(next, &next)) {
        char pat[1100];
        snprintf(pat, sizeof pat, "%s%s%s", s->root, w[0] == '/' ? "" : "/etc/ssh/", w);
        glob_t g;
        memset(&g, 0, sizeof g);
        int r = glob(pat, 0, NULL, &g);
        if (r == GLOB_NOMATCH) {
            globfree(&g);
            continue;
        }
        if (r != 0) {
            s->c->incomplete = 1;
            globfree(&g);
            continue;
        }
        for (size_t i = 0; i < g.gl_pathc && i < 64; i++) {
            char *t = slurp(g.gl_pathv[i], MAX_CONFIG, 0, NULL);
            if (t == NULL) {
                s->c->incomplete = 1;
                continue;
            }
            parse_text(s, t, depth + 1);
            free(t);
        }
        globfree(&g);
    }
}

static void parse_text(state *s, char *text, int depth)
{
    gaudit_ssh_config *c = s->c;
    for (char *line = text, *nl; line != NULL && *line != '\0'; line = nl) {
        nl = strchr(line, '\n');
        if (nl != NULL)
            *nl++ = '\0';
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t' || line[n - 1] == '\f'))
            line[--n] = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '#')
            continue;
        char *key = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '=')
            p++;
        int had_sep = *p != '\0';
        if (had_sep)
            *p++ = '\0';
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '=')
            p++;
        while (*p == ' ' || *p == '\t')
            p++;
        char *args = p;

        if (strcasecmp(key, "match") == 0) {
            /* Exceptions for some users or addresses; they end with this file. */
            c->match = 1;
            return;
        }
        if (strcasecmp(key, "include") == 0) {
            include(s, args, depth);
            continue;
        }
        char *next = NULL;
        char first[1024];
        char *w = word(args, &next);
        snprintf(first, sizeof first, "%s", w != NULL ? w : "");
        if (strcasecmp(key, "port") == 0) {
            char *end;
            long v = strtol(first, &end, 10);
            if (first[0] == '\0' || *end != '\0' || v < 1 || v > 65535)
                c->incomplete = 1;
            else if (s->ports++ == 0)
                c->port = (unsigned)v;
        } else if (strcasecmp(key, "passwordauthentication") == 0 && !(s->seen & B_PASSWORD)) {
            s->seen |= B_PASSWORD;
            if (yesno(first) < 0)
                c->incomplete = 1;
            else
                c->password = yesno(first);
        } else if ((strcasecmp(key, "kbdinteractiveauthentication") == 0
                    || strcasecmp(key, "challengeresponseauthentication") == 0)
                   && !(s->seen & B_KBD)) {
            s->seen |= B_KBD;
            if (yesno(first) < 0)
                c->incomplete = 1;
            else
                c->kbd = yesno(first);
        } else if (strcasecmp(key, "usepam") == 0 && !(s->seen & B_PAM)) {
            s->seen |= B_PAM;
            if (yesno(first) < 0)
                c->incomplete = 1;
            else
                c->pam = yesno(first);
        } else if (strcasecmp(key, "pubkeyauthentication") == 0 && !(s->seen & B_PUBKEY)) {
            s->seen |= B_PUBKEY;
            /* "sign" and "verify" (OpenSSH 9.x) are not a plain yes or no. */
            if (yesno(first) < 0)
                c->incomplete = 1;
            else
                c->pubkey = yesno(first);
        } else if (strcasecmp(key, "permitemptypasswords") == 0 && !(s->seen & B_EMPTY)) {
            s->seen |= B_EMPTY;
            if (yesno(first) < 0)
                c->incomplete = 1;
            else
                c->empty = yesno(first);
        } else if (strcasecmp(key, "permitrootlogin") == 0 && !(s->seen & B_ROOT)) {
            s->seen |= B_ROOT;
            if (yesno(first) == 1)
                c->root = 3;
            else if (yesno(first) == 0)
                c->root = 0;
            else if (strcasecmp(first, "prohibit-password") == 0 || strcasecmp(first, "without-password") == 0)
                c->root = 1;
            else if (strcasecmp(first, "forced-commands-only") == 0)
                c->root = 2;
            else
                c->incomplete = 1;
        } else if (strcasecmp(key, "authenticationmethods") == 0 && !(s->seen & B_METHODS)) {
            s->seen |= B_METHODS;
            methods_of(s, args);
        } else if ((strcasecmp(key, "pubkeyacceptedalgorithms") == 0 || strcasecmp(key, "pubkeyacceptedkeytypes") == 0)
                   && !(s->seen & B_ALGS)) {
            s->seen |= B_ALGS;
            int only = first[0] != '\0' && first[0] != '+' && first[0] != '-' && first[0] != '^';
            char copy[1024];
            snprintf(copy, sizeof copy, "%s", first);
            for (char *save = NULL, *t = strtok_r(copy, ",", &save); only && t != NULL;
                 t = strtok_r(NULL, ",", &save))
                if (strncmp(t, "sk-", 3) != 0)
                    only = 0;
            c->sk_only = only;
        } else if (strcasecmp(key, "persourcepenalties") == 0 && !(s->seen & B_PEN)) {
            s->seen |= B_PEN;
            /* Sub-options tune it; the keyword "no" switches it off. */
            int off = 0;
            char *n2;
            for (char *a = word(args, &n2); a != NULL; a = word(n2, &n2))
                if (strcasecmp(a, "no") == 0)
                    off = 1;
            c->penalties = off ? 0 : 1;
        } else if (strcasecmp(key, "pubkeyauthoptions") == 0 && !(s->seen & B_OPTS)) {
            s->seen |= B_OPTS;
            c->verify = has_item(first, "verify-required");
        }
    }
}

int gaudit_ssh_config_read(const char *root, gaudit_ssh_config *out)
{
    if (root == NULL)
        root = "";
    gaudit_ssh_config c;
    memset(&c, 0, sizeof c);
    /* OpenSSH's own defaults, for what the files do not say. */
    c.password = 1;
    c.kbd = 1;
    c.pam = 0;
    c.pubkey = 1;
    c.empty = 0;
    c.root = 1;
    c.methods = 0;
    c.penalties = 1;
    c.port = 22;
    char path[1100];
    snprintf(path, sizeof path, "%s/etc/ssh/sshd_config", root);
    char *text = slurp(path, MAX_CONFIG, 0, NULL);
    if (text == NULL) {
        *out = c;
        return -1;
    }
    c.read = 1;
    state s = { .c = &c, .root = root };
    parse_text(&s, text, 0);
    free(text);
    if (s.ports > 1)
        c.port = 0;
    *out = c;
    return 0;
}

int gaudit_ssh_password_possible(const gaudit_ssh_config *c)
{
    return c->password == 1 || (c->kbd == 1 && c->pam == 1);
}

/* --- The units --------------------------------------------------------------- */

static int masked(const char *path)
{
    char target[64];
    ssize_t n = readlink(path, target, sizeof target - 1);
    if (n <= 0)
        return 0;
    target[n] = '\0';
    return strcmp(target, "/dev/null") == 0;
}

void gaudit_ssh_units_find(const char *root, gaudit_ssh_units *out)
{
    if (root == NULL)
        root = "";
    memset(out, 0, sizeof *out);
    char p[1100];
    struct stat st;
    snprintf(p, sizeof p, "%s/usr/sbin/sshd", root);
    out->installed = lstat(p, &st) == 0 && S_ISREG(st.st_mode) && (root[0] != '\0' || st.st_uid == 0);
    static const struct {
        const char *unit, *wants;
    } units[] = {
        { "ssh.service", "multi-user.target.wants" },
        { "sshd.service", "multi-user.target.wants" },
        { "ssh.socket", "sockets.target.wants" },
    };
    for (size_t i = 0; i < sizeof units / sizeof units[0]; i++) {
        snprintf(p, sizeof p, "%s/etc/systemd/system/%s", root, units[i].unit);
        if (masked(p))
            continue;
        snprintf(p, sizeof p, "%s/etc/systemd/system/%s/%s", root, units[i].wants, units[i].unit);
        if (lstat(p, &st) == 0)
            out->enabled = 1;
    }
}

/* --- authorized_keys ------------------------------------------------------------ */

static const char *const key_types[] = {
    "ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
};

static int is_key_type(const char *s, size_t len)
{
    for (size_t i = 0; i < sizeof key_types / sizeof key_types[0]; i++)
        if (strlen(key_types[i]) == len && strncmp(s, key_types[i], len) == 0)
            return 1;
    return 0;
}

/* One field of an authorized_keys line: up to a space outside quotes. */
static const char *field_end(const char *s)
{
    int quoted = 0;
    for (; *s != '\0'; s++) {
        if (*s == '"')
            quoted = !quoted;
        else if (!quoted && (*s == ' ' || *s == '\t'))
            break;
    }
    return s;
}

static int options_have(const char *s, size_t len, const char *name)
{
    int quoted = 0;
    size_t start = 0, nlen = strlen(name);
    for (size_t i = 0; i <= len; i++) {
        if (i < len && s[i] == '"')
            quoted = !quoted;
        if (i == len || (!quoted && s[i] == ',')) {
            if (i - start == nlen && strncasecmp(s + start, name, nlen) == 0)
                return 1;
            start = i + 1;
        }
    }
    return 0;
}

void gaudit_ssh_keys_read(const char *path, gaudit_ssh_keys *out)
{
    memset(out, 0, sizeof *out);
    struct stat st;
    if (lstat(path, &st) != 0) {
        out->read = 0;
        return;
    }
    char *text = slurp(path, MAX_KEYS, 1, NULL);
    if (text == NULL) {
        out->read = 2;
        return;
    }
    out->read = 1;
    for (char *line = text, *nl; line != NULL && *line != '\0'; line = nl) {
        nl = strchr(line, '\n');
        if (nl != NULL)
            *nl++ = '\0';
        const char *p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r')
            p++;
        if (*p == '\0' || *p == '#')
            continue;
        const char *e = field_end(p);
        const char *opts = NULL;
        size_t opts_len = 0;
        if (!is_key_type(p, (size_t)(e - p))) {
            opts = p;
            opts_len = (size_t)(e - p);
            p = e;
            while (*p == ' ' || *p == '\t')
                p++;
            e = field_end(p);
            if (!is_key_type(p, (size_t)(e - p))) {
                out->unknown++;
                continue;
            }
        }
        if (strncmp(p, "sk-", 3) == 0) {
            out->security++;
            if (opts != NULL && options_have(opts, opts_len, "verify-required"))
                out->verify++;
        } else {
            out->files++;
        }
    }
    free(text);
}

int gaudit_ssh_slows_guessing(const gaudit_ssh_config *c, unsigned version)
{
    if (c->penalties == 0)
        return 0;
    if (version == 0)
        return -1;
    return version >= 908;
}
