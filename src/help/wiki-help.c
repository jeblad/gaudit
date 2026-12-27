/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-wiki-help: the wiki's pages, normalized when the program is built
 * into the line format the help pages are read from (gaudit-help.c), so
 * the program never parses Markdown itself. Run by the build only, never
 * installed.
 *
 * It takes the part of Markdown the wiki uses: headings, paragraphs,
 * lists in two levels, numbered lists, tables, fenced code, bold, italic,
 * code, links to wiki pages ([[Text|Page]]) and links out. Anything else
 * is kept as plain text and warned about, so nothing new in the wiki is
 * lost without a word. It stops the build on a link to a wiki page that
 * is not there, a link out that is not http or https, or a page of a
 * plugin that cannot be reached by links from the plugin's own page.
 *
 * Usage: gaudit-wiki-help WIKI-DIR OUT-DIR LANG COMMIT DATE DIGESTS-C [--plugin PAGE]...
 * It writes OUT-DIR/LANG/<Page>.help and OUT-DIR/LANG/version, installed
 * as files, and DIGESTS-C, each file's SHA-256 as a table compiled into the
 * GUI, which checks a file against it before it reads it: the text stays
 * out of the program, and what it reads is bound to the program that is
 * signed. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <glib.h>

#define MAX_PAGES 256
#define MAX_LINKS 128
/* A run's text is split here: the strict reader takes a text of at most
 * 255 bytes (src/backend/collector.c). A code line, a link's text and its
 * address cannot be split, so a longer one stops the build. */
#define RUN_MAX 240
#define TEXT_MAX 255

typedef struct {
    char *name;          /* the file's name without .md */
    char *text;
    char *links[MAX_PAGES];  /* the wiki pages it links to */
    int n_links;
} Page;

static Page pages[MAX_PAGES];
static int n_pages;
static int errors, warnings;
static const char *current;  /* the page being read, for messages */
static int line_no;

static void err(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "gaudit-wiki-help: error: %s.md:%d: ", current != NULL ? current : "?", line_no);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    errors++;
}

static void warn(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "gaudit-wiki-help: warning: %s.md:%d: ", current != NULL ? current : "?", line_no);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    warnings++;
}

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    size_t cap = 4096, n = 0;
    char *buf = malloc(cap);
    size_t got;
    while (buf != NULL && (got = fread(buf + n, 1, cap - n - 1, f)) > 0) {
        n += got;
        if (cap - n < 2) {
            cap *= 2;
            buf = realloc(buf, cap);
        }
    }
    fclose(f);
    if (buf != NULL)
        buf[n] = '\0';
    return buf;
}

static int page_index(const char *name)
{
    for (int i = 0; i < n_pages; i++)
        if (strcmp(pages[i].name, name) == 0)
            return i;
    return -1;
}

/* A page's name as the help knows it: [A-Za-z0-9-], as the GUI checks. */
static int plain_name(const char *s)
{
    if (s[0] == '\0' || strlen(s) > 80 || s[0] == '-')
        return 0;
    for (const char *c = s; *c; c++)
        if (!(isalnum((unsigned char)*c) || *c == '-'))
            return 0;
    return 1;
}

/* --- Writing a line ------------------------------------------------------- */

static FILE *out;

/* A quoted string: \" and \\ escaped, tabs as spaces, other control
 * characters dropped, so the strict reader takes it. */
static void put_q(const char *s, size_t n)
{
    fputc('"', out);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            fputc('\\', out);
            fputc(c, out);
        } else if (c == '\t') {
            fputc(' ', out);
        } else if (c >= 0x20 && c != 0x7f) {
            fputc(c, out);
        }
    }
    fputc('"', out);
}

static int block_count;

static void block(const char *kind, int depth, int n)
{
    fprintf(out, "(block (kind \"%s\") (depth %d) (n %d))\n", kind, depth, n);
    block_count++;
}

static void run_out(const char *kind, const char *text, size_t len, const char *to, int ref)
{
    /* Long text in pieces of whole UTF-8 characters. */
    while (len > 0) {
        size_t n = len > RUN_MAX ? RUN_MAX : len;
        while (n < len && n > 0 && ((unsigned char)text[n] & 0xC0) == 0x80)
            n--;
        fprintf(out, "(run (kind \"%s\") (text ", kind);
        put_q(text, n);
        fprintf(out, ") (to \"%s\") (ref %d))\n", to != NULL ? to : "", ref);
        text += n;
        len -= n;
    }
}

/* --- Links out, for the block at the page's end --------------------------- */

static char *ext_url[MAX_LINKS], *ext_text[MAX_LINKS];
static int n_ext;

static int ext_ref(const char *url, const char *text)
{
    for (int i = 0; i < n_ext; i++)
        if (strcmp(ext_url[i], url) == 0)
            return i + 1;
    if (strlen(url) > TEXT_MAX || strlen(text) > TEXT_MAX)
        err("a link out, or its text, longer than %d bytes", TEXT_MAX);
    if (n_ext >= MAX_LINKS) {
        err("more than %d links out", MAX_LINKS);
        return 0;
    }
    ext_url[n_ext] = strdup(url);
    ext_text[n_ext] = strdup(text);
    return ++n_ext;
}

/* --- Inline text ------------------------------------------------------------ */

#define WIKI_URL "https://github.com/jeblad/gaudit/wiki/"

static Page *page_now;
static const char *wiki_dir;  /* where the wiki's pages, and its pictures, are */
static const char *out_dir;   /* where the help is made; its pictures go in images/ */
#define MAX_PICTURES 64
static char pictures[MAX_PICTURES][64];  /* the pictures' names, each copied once */
static int n_pictures;

/* A picture's name as the help keeps it: images/<[a-z0-9-]+>.jpg or .png.
 * Its name, without images/, goes into *name. */
static int picture_name(const char *target, char *name, size_t len)
{
    if (strncmp(target, "images/", 7) != 0)
        return 0;
    const char *n = target + 7;
    const char *dot = strrchr(n, '.');
    if (dot == NULL || dot == n || (strcmp(dot, ".jpg") != 0 && strcmp(dot, ".png") != 0))
        return 0;
    for (const char *c = n; c < dot; c++)
        if (!(islower((unsigned char)*c) || isdigit((unsigned char)*c) || *c == '-'))
            return 0;
    if (strlen(n) >= len)
        return 0;
    strcpy(name, n);
    return 1;
}

/* The picture copied beside the pages, once; 0 when it could not be. */
static int copy_picture(const char *from, const char *name)
{
    for (int i = 0; i < n_pictures; i++)
        if (strcmp(pictures[i], name) == 0)
            return 1;
    if (n_pictures == MAX_PICTURES)
        return 0;
    gchar *bytes = NULL;
    gsize len = 0;
    if (!g_file_get_contents(from, &bytes, &len, NULL))
        return 0;
    char dir[4096], to[4200];
    snprintf(dir, sizeof dir, "%s/images", out_dir);
    mkdir(dir, 0755);
    snprintf(to, sizeof to, "%s/%s", dir, name);
    gboolean ok = g_file_set_contents(to, bytes, (gssize)len, NULL);
    g_free(bytes);
    if (!ok)
        return 0;
    snprintf(pictures[n_pictures++], sizeof pictures[0], "%s", name);
    return 1;
}

typedef struct {
    int line;
    char key[64];
} TermMark;

static char glossary_keys[256][64];
static int n_glossary_keys;

static int has_glossary_key(const char *key)
{
    for (int i = 0; i < n_glossary_keys; i++)
        if (strcmp(glossary_keys[i], key) == 0)
            return 1;
    return 0;
}

static void add_page_link(const char *to)
{
    for (int i = 0; i < page_now->n_links; i++)
        if (strcmp(page_now->links[i], to) == 0)
            return;
    if (page_now->n_links < MAX_PAGES)
        page_now->links[page_now->n_links++] = strdup(to);
}

static void emit_wiki_link(const char *raw_to, const char *label)
{
    char to[128], frag[128];
    snprintf(to, sizeof to, "%s", raw_to);
    frag[0] = '\0';
    char *hash = strchr(to, '#');
    if (hash != NULL) {
        *hash = '\0';
        snprintf(frag, sizeof frag, "%s", hash + 1);
    }
    if (!plain_name(to) || page_index(to) < 0) {
        err("a link to the wiki page \"%s\", which is not there", to);
        return;
    }
    add_page_link(to);
    if (strcmp(to, "Glossary") == 0 && frag[0] != '\0') {
        if (!has_glossary_key(frag))
            err("a link to the glossary term \"%s\", which is not there", frag);
        run_out("term", label, strlen(label), frag, 0);
    } else {
        run_out("page", label, strlen(label), to, 0);
    }
}

/* [[Text|Page]] or [[Page]]: a page name, with spaces as hyphens as the
 * wiki makes them. */
static void wiki_target(const char *in, size_t n, char *to, size_t len)
{
    size_t k = 0;
    for (size_t i = 0; i < n && k + 1 < len; i++)
        to[k++] = in[i] == ' ' ? '-' : in[i];
    to[k] = '\0';
}

/* Text between markers, with ** and * left out: a link's text. */
static char *strip_marks(const char *s, size_t n)
{
    char *t = malloc(n + 1);
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] != '*' && s[i] != '`')
            t[k++] = s[i];
    t[k] = '\0';
    return t;
}

static void inline_text(const char *s)
{
    int bold = 0, italic = 0;
    size_t n = strlen(s), start = 0, i = 0;
    char buf[8192];
    size_t b = 0;
#define FLUSH()                                                                      \
    do {                                                                             \
        if (b > 0)                                                                   \
            run_out(bold && italic ? "bi" : bold ? "b" : italic ? "i" : "t", buf, b, "", 0); \
        b = 0;                                                                       \
    } while (0)
    (void)start;
    while (i < n) {
        char c = s[i];
        if (c == '\\' && i + 1 < n && strchr("\\`*_[]()#|!<>", s[i + 1]) != NULL) {
            if (b + 1 < sizeof buf)
                buf[b++] = s[i + 1];
            i += 2;
            continue;
        }
        if (c == '`') {
            const char *e = strchr(s + i + 1, '`');
            if (e == NULL) {
                warn("a code span that does not end; kept as text");
                if (b + 1 < sizeof buf)
                    buf[b++] = c;
                i++;
                continue;
            }
            FLUSH();
            run_out("c", s + i + 1, (size_t)(e - s - i - 1), "", 0);
            i = (size_t)(e - s) + 1;
            continue;
        }
        if (c == '[' && i + 1 < n && s[i + 1] == '[') {
            const char *e = strstr(s + i + 2, "]]");
            if (e == NULL) {
                err("a wiki link that does not end");
                i += 2;
                continue;
            }
            const char *in = s + i + 2;
            size_t len = (size_t)(e - in);
            const char *bar = memchr(in, '|', len);
            char to[128];
            char *label;
            if (bar != NULL) {
                label = strip_marks(in, (size_t)(bar - in));
                wiki_target(bar + 1, len - (size_t)(bar - in) - 1, to, sizeof to);
            } else {
                label = strip_marks(in, len);
                wiki_target(in, len, to, sizeof to);
            }
            FLUSH();
            emit_wiki_link(to, label);
            free(label);
            i = (size_t)(e - s) + 2;
            continue;
        }
        if (c == '[') {
            /* [text](url), the brackets balanced. */
            int depth = 0;
            size_t j = i;
            for (; j < n; j++) {
                if (s[j] == '[')
                    depth++;
                else if (s[j] == ']' && --depth == 0)
                    break;
            }
            if (j < n && j + 1 < n && s[j + 1] == '(') {
                const char *close = strchr(s + j + 2, ')');
                if (close != NULL) {
                    size_t ulen = (size_t)(close - s - j - 2);
                    char *url = strndup(s + j + 2, ulen);
                    /* A title after the address ("…" or '…') is not part of it. */
                    url[strcspn(url, " \t")] = '\0';
                    char *label = strip_marks(s + i + 1, j - i - 1);
                    FLUSH();
                    if (strncmp(url, WIKI_URL, strlen(WIKI_URL)) == 0) {
                        emit_wiki_link(url + strlen(WIKI_URL), label);
                    } else if (strncmp(url, "http", 4) != 0 && url[0] != '#' && strchr(url, ':') == NULL) {
                        emit_wiki_link(url, label);
                    } else if (url[0] == '#') {
                        /* A place on the same page: the help does not jump
                         * within a page, so its text only. */
                        run_out(bold ? "b" : italic ? "i" : "t", label, strlen(label), "", 0);
                    } else if (strncmp(url, "https://", 8) == 0 || strncmp(url, "http://", 7) == 0) {
                        int ref = ext_ref(url, label);
                        run_out("ext", label, strlen(label), "", ref);
                    } else {
                        err("a link out to \"%s\", which is not http or https", url);
                    }
                    free(url);
                    free(label);
                    i = (size_t)(close - s) + 1;
                    continue;
                }
            }
        }
        if (c == '*' && i + 1 < n && s[i + 1] == '*') {
            FLUSH();
            bold = !bold;
            i += 2;
            continue;
        }
        if (c == '*') {
            /* Opening before a word, closing after one; a lone star is text. */
            int opens = !italic && i + 1 < n && !isspace((unsigned char)s[i + 1]);
            int closes = italic && i > 0 && !isspace((unsigned char)s[i - 1]);
            if (opens || closes) {
                FLUSH();
                italic = !italic;
                i++;
                continue;
            }
        }
        if (c == '<' && i + 1 < n && isalpha((unsigned char)s[i + 1]))
            warn("something that looks like HTML outside code; kept as text");
        if (c == '!' && i + 1 < n && s[i + 1] == '[')
            warn("an image, which the help does not show; kept as text");
        if (b + 1 < sizeof buf)
            buf[b++] = c;
        i++;
    }
    FLUSH();
    if (bold || italic)
        warn("bold or italic that does not end");
#undef FLUSH
}

/* --- Blocks ----------------------------------------------------------------- */

static char *trim(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
    return s;
}

/* A list item's marker: its depth (1, 2) and number (0 for a bullet), and
 * where its text starts; 0 when the line is no item. */
static int list_item(const char *line, int *depth, int *number, const char **text)
{
    int indent = 0;
    while (line[indent] == ' ')
        indent++;
    const char *p = line + indent;
    int num = 0;
    if ((*p == '-' || *p == '*' || *p == '+') && p[1] == ' ') {
        p += 2;
    } else if (isdigit((unsigned char)*p)) {
        while (isdigit((unsigned char)*p))
            num = num * 10 + (*p++ - '0');
        if ((*p != '.' && *p != ')') || p[1] != ' ')
            return 0;
        p += 2;
    } else {
        return 0;
    }
    *depth = indent >= 2 ? 2 : 1;
    if (indent >= 4)
        warn("a list deeper than two levels; taken as the second");
    *number = num;
    *text = p;
    return 1;
}

/* A table row's cells, split at | outside code. */
static int cells(char *line, char **out_cells, int max)
{
    char *p = trim(line);
    if (*p == '|')
        p++;
    size_t n = strlen(p);
    if (n > 0 && p[n - 1] == '|')
        p[--n] = '\0';
    int count = 0, code = 0;
    char *start = p;
    for (char *c = p;; c++) {
        if (*c == '`')
            code = !code;
        if ((*c == '|' && !code && (c == p || c[-1] != '\\')) || *c == '\0') {
            int end = *c == '\0';
            *c = '\0';
            if (count < max)
                out_cells[count++] = trim(start);
            if (end)
                break;
            start = c + 1;
        }
    }
    return count;
}

static int separator_row(const char *line)
{
    int dashes = 0;
    for (const char *c = line; *c; c++) {
        if (*c == '-')
            dashes++;
        else if (*c != '|' && *c != ':' && *c != ' ')
            return 0;
    }
    return dashes >= 3;
}

static void page_title(const char *name, char *title, size_t len)
{
    size_t k = 0;
    for (const char *c = name; *c && k + 1 < len; c++)
        title[k++] = *c == '-' ? ' ' : *c;
    title[k] = '\0';
}

static int parse_term_key(const char *body, const char *end, char *key, size_t cap)
{
    while (*body == ' ')
        body++;
    if (strncmp(body, "term:", 5) != 0)
        return 0;
    const char *k = body + 5;
    while (*k == ' ')
        k++;
    /* The key runs to the comment's end, without spaces. */
    size_t kn = 0;
    while (k + kn < end && k[kn] != ' ')
        kn++;
    if (kn == 0 || kn >= cap)
        return -1;
    snprintf(key, cap, "%.*s", (int)kn, k);
    for (const char *c = key; *c; c++)
        if (!(islower((unsigned char)*c) || isdigit((unsigned char)*c) || *c == '-'))
            return -2;
    return 1;
}

static void collect_glossary_keys(const char *text)
{
    n_glossary_keys = 0;
    for (const char *p = text; *p != '\0'; p++) {
        if (strncmp(p, "<!--", 4) != 0)
            continue;
        const char *end = strstr(p + 4, "-->");
        if (end == NULL)
            return;
        char key[64];
        if (parse_term_key(p + 4, end, key, sizeof key) == 1 && !has_glossary_key(key)
            && n_glossary_keys < 256)
            snprintf(glossary_keys[n_glossary_keys++], sizeof glossary_keys[0], "%s", key);
        p = end + 2;
    }
}

/* HTML comments are for those who write the pages, never shown: a term's
 * key in the glossary (<!-- term: plugged-in -->), the same in every
 * language, so an entry is the same one whatever it is called, and notes
 * to translators. They are taken out of the text, kept as blank, so the
 * line numbers stay; a term's key must be plain and not used twice. */
static void strip_comments(char *text, TermMark *marks, int *n_marks, int max_marks)
{
    char keys[256][64];
    int n_keys = 0;
    line_no = 1;
    for (char *p = text; *p != '\0'; p++) {
        if (*p == '\n')
            line_no++;
        if (strncmp(p, "<!--", 4) != 0)
            continue;
        char *end = strstr(p + 4, "-->");
        if (end == NULL) {
            err("a comment that does not end");
            return;
        }
        char key[64];
        int rc = parse_term_key(p + 4, end, key, sizeof key);
        if (rc == -1)
            err("a term without a key, or one too long");
        else if (rc == -2)
            err("the term's key \"%s\" is not of a-z, 0-9 and -", key);
        else if (rc == 1) {
            for (int i = 0; i < n_keys; i++)
                if (strcmp(keys[i], key) == 0)
                    err("the term's key \"%s\" is used twice", key);
            if (n_keys < 256)
                snprintf(keys[n_keys++], sizeof keys[0], "%s", key);
            if (marks != NULL && n_marks != NULL && *n_marks < max_marks) {
                marks[*n_marks].line = line_no;
                snprintf(marks[*n_marks].key, sizeof marks[*n_marks].key, "%s", key);
                (*n_marks)++;
            }
        }
        for (char *c = p; c < end + 3; c++)
            if (*c != '\n')
                *c = ' ';
            else
                line_no++;
        p = end + 2;
    }
}

static void convert(Page *pg, const char *dir)
{
    current = pg->name;
    page_now = pg;
    n_ext = 0;
    block_count = 0;
    char path[4096];
    snprintf(path, sizeof path, "%s/%s.help", dir, pg->name);
    out = fopen(path, "w");
    if (out == NULL) {
        fprintf(stderr, "gaudit-wiki-help: %s: %s\n", path, strerror(errno));
        errors++;
        return;
    }
    char title[256];
    page_title(pg->name, title, sizeof title);
    fprintf(out, "(help-page (name \"%s\") (title ", pg->name);
    put_q(title, strlen(title));
    fprintf(out, "))\n");

    char *text = strdup(pg->text);
    TermMark marks[256];
    int n_marks = 0, next_mark = 0;
    int is_glossary = strcmp(pg->name, "Glossary") == 0;
    strip_comments(text, is_glossary ? marks : NULL, is_glossary ? &n_marks : NULL, 256);
    char *saveptr = NULL;
    /* Lines kept, so a paragraph's lines are joined and code is not. */
    char **lines = NULL;
    int n_lines = 0, cap = 0;
    for (char *l = text, *next; l != NULL; l = next) {
        next = strchr(l, '\n');
        if (next != NULL)
            *next++ = '\0';
        size_t ln = strlen(l);
        if (ln > 0 && l[ln - 1] == '\r')
            l[ln - 1] = '\0';
        if (n_lines == cap) {
            cap = cap ? cap * 2 : 256;
            lines = realloc(lines, sizeof *lines * (size_t)cap);
        }
        lines[n_lines++] = l;
    }
    (void)saveptr;

    char para[16384];
    size_t plen = 0;
    int para_kind = 0;   /* 0 none, 1 paragraph, 2 list item */
    int li_depth = 0, li_num = 0;
#define END_PARA()                                                               \
    do {                                                                         \
        if (para_kind != 0) {                                                    \
            if (para_kind == 1)                                                  \
                block("p", 0, 0);                                                \
            else                                                                 \
                block(li_num > 0 ? "ol" : "li", li_depth, li_num);               \
            para[plen] = '\0';                                                   \
            inline_text(para);                                                   \
        }                                                                        \
        para_kind = 0;                                                           \
        plen = 0;                                                                \
    } while (0)
#define ADD_PARA(s)                                                              \
    do {                                                                         \
        size_t _n = strlen(s);                                                   \
        if (plen > 0 && plen + 1 < sizeof para)                                  \
            para[plen++] = ' ';                                                  \
        if (plen + _n < sizeof para) {                                           \
            memcpy(para + plen, s, _n);                                          \
            plen += _n;                                                          \
        } else {                                                                 \
            err("a paragraph longer than %zu bytes", sizeof para);               \
        }                                                                        \
    } while (0)

    for (int i = 0; i < n_lines; i++) {
        line_no = i + 1;
        while (next_mark < n_marks && marks[next_mark].line == line_no) {
            END_PARA();
            fprintf(out, "(term (key ");
            put_q(marks[next_mark].key, strlen(marks[next_mark].key));
            fprintf(out, "))\n");
            next_mark++;
        }
        char *l = lines[i];
        char *t_own = strdup(l);
        char *t = trim(t_own);
        /* A line that is only a picture, "![what it shows](images/x.jpg)":
         * copied beside the pages, its digest compiled in as theirs, and
         * shown where it stands, what it shows as its text. The picture
         * must be a file of the wiki's own, in its images/ folder. */
        if (t[0] == '!' && t[1] == '[') {
            const char *close = strstr(t, "](");
            size_t tl = strlen(t);
            if (close != NULL && tl > 0 && t[tl - 1] == ')' && strchr(close + 2, ' ') == NULL) {
                END_PARA();
                char target[512];
                size_t n = (size_t)(t + tl - 1 - (close + 2));
                if (n == 0 || n >= sizeof target) {
                    err("a picture with no file or too long a name");
                } else {
                    memcpy(target, close + 2, n);
                    target[n] = '\0';
                    char pic[1024], name[64];
                    snprintf(pic, sizeof pic, "%s/%s", wiki_dir, target);
                    const char *alt = t + 2;
                    size_t alt_n = (size_t)(close - alt);
                    if (!picture_name(target, name, sizeof name))
                        err("a picture that is not images/<a-z0-9->.jpg or .png of the wiki's own: %s", target);
                    else if (access(pic, R_OK) != 0)
                        err("a picture that is not there: %s", target);
                    else if (alt_n == 0 || alt_n > 255)
                        err("a picture whose text is empty or longer than 255 bytes: %s", target);
                    else if (!copy_picture(pic, name))
                        err("a picture that could not be copied: %s", target);
                    else {
                        fprintf(out, "(picture (file ");
                        put_q(name, strlen(name));
                        fprintf(out, ") (alt ");
                        put_q(alt, alt_n);
                        fprintf(out, "))\n");
                    }
                }
                free(t_own);
                continue;
            }
        }
        if (strncmp(t, "```", 3) == 0) {
            END_PARA();
            block("code", 0, 0);
            int closed = 0;
            for (i++; i < n_lines; i++) {
                line_no = i + 1;
                char *c = lines[i];
                char *ct_own = strdup(c);
                char *ct = trim(ct_own);
                int fence = strncmp(ct, "```", 3) == 0;
                free(ct_own);
                if (fence) {
                    closed = 1;
                    break;
                }
                if (strlen(c) > TEXT_MAX)
                    err("a line of code longer than %d bytes", TEXT_MAX);
                fprintf(out, "(code (text ");
                put_q(c, strlen(c));
                fprintf(out, "))\n");
            }
            if (!closed)
                err("a code block that does not end");
            free(t_own);
            continue;
        }
        if (t[0] == '\0') {
            END_PARA();
            free(t_own);
            continue;
        }
        if (t[0] == '#') {
            END_PARA();
            int level = 0;
            while (t[level] == '#')
                level++;
            if (t[level] != ' ') {
                warn("a heading without a space after its marks; kept as text");
            } else {
                if (level > 3)
                    warn("a heading below the third level; taken as the third");
                block(level <= 2 ? "h2" : "h3", 0, 0);
                inline_text(trim(t + level));
                free(t_own);
                continue;
            }
        }
        if (t[0] == '|') {
            END_PARA();
            int header = 0;
            if (i + 1 < n_lines) {
                char *next_own = strdup(lines[i + 1]);
                header = separator_row(trim(next_own));
                free(next_own);
            }
            if (!header)
                warn("a table without a header row");
            int columns = 0;
            for (; i < n_lines; i++) {
                line_no = i + 1;
                char *row_own = strdup(lines[i]);
                char *row = trim(row_own);
                if (row[0] != '|') {
                    free(row_own);
                    i--;
                    break;
                }
                if (separator_row(row)) {
                    free(row_own);
                    continue;
                }
                char *cs[32];
                int nc = cells(row, cs, 32);
                if (columns == 0)
                    columns = nc;
                else if (nc != columns)
                    warn("a table row with %d cells, not %d", nc, columns);
                block(header ? "head" : "row", 0, nc);
                header = 0;
                for (int k = 0; k < nc; k++) {
                    fprintf(out, "(cell (n %d))\n", k);
                    inline_text(cs[k]);
                }
                free(row_own);
            }
            free(t_own);
            continue;
        }
        if (strcmp(t, "---") == 0 || strcmp(t, "***") == 0) {
            END_PARA();
            free(t_own);
            continue;  /* a rule: the help's spacing does it */
        }
        if (t[0] == '>')
            warn("a quote, which the help shows as a paragraph");
        int depth, number;
        const char *item_text;
        if (list_item(l, &depth, &number, &item_text)) {
            END_PARA();
            para_kind = 2;
            li_depth = depth;
            li_num = number;
            ADD_PARA(item_text);
            free(t_own);
            continue;
        }
        if (para_kind == 0)
            para_kind = 1;
        ADD_PARA(t);
        free(t_own);
    }
    line_no = n_lines;
    END_PARA();
    for (int k = 0; k < n_ext; k++) {
        fprintf(out, "(link (ref %d) (text ", k + 1);
        put_q(ext_text[k], strlen(ext_text[k]));
        fprintf(out, ") (url ");
        put_q(ext_url[k], strlen(ext_url[k]));
        fprintf(out, "))\n");
        free(ext_url[k]);
        free(ext_text[k]);
    }
    fprintf(out, "(help-end (blocks %d) (links %d))\n", block_count, n_ext);
    if (fclose(out) != 0)
        errors++;
    free(lines);
    free(text);
#undef END_PARA
#undef ADD_PARA
}

/* --- Reaching the pages ------------------------------------------------------ */

static void reach(int from, int *seen)
{
    if (seen[from])
        return;
    seen[from] = 1;
    for (int k = 0; k < pages[from].n_links; k++) {
        int to = page_index(pages[from].links[k]);
        if (to >= 0)
            reach(to, seen);
    }
}

static int by_name(const void *a, const void *b)
{
    return strcmp(((const Page *)a)->name, ((const Page *)b)->name);
}

int main(int argc, char **argv)
{
    if (argc < 7) {
        fprintf(stderr, "usage: gaudit-wiki-help WIKI-DIR OUT-DIR LANG COMMIT DATE DIGESTS-C [--plugin PAGE]...\n");
        return 2;
    }
    const char *wiki = wiki_dir = argv[1], *outdir = out_dir = argv[2], *lang = argv[3], *commit = argv[4], *date = argv[5],
               *digests = argv[6];
    if (!plain_name(lang)) {
        fprintf(stderr, "gaudit-wiki-help: a language code of letters only\n");
        return 2;
    }
    DIR *d = opendir(wiki);
    if (d == NULL) {
        fprintf(stderr, "gaudit-wiki-help: %s: %s\n", wiki, strerror(errno));
        return 1;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t n = strlen(de->d_name);
        /* The wiki's own sidebar and footer are not pages of the help. */
        if (n < 4 || strcmp(de->d_name + n - 3, ".md") != 0 || de->d_name[0] == '_' || de->d_name[0] == '.')
            continue;
        if (n_pages >= MAX_PAGES) {
            fprintf(stderr, "gaudit-wiki-help: more than %d pages\n", MAX_PAGES);
            return 1;
        }
        char *name = strndup(de->d_name, n - 3);
        if (!plain_name(name)) {
            fprintf(stderr, "gaudit-wiki-help: %s: a page name of letters, digits and hyphens only\n",
                    de->d_name);
            errors++;
            free(name);
            continue;
        }
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", wiki, de->d_name);
        pages[n_pages].name = name;
        pages[n_pages].text = read_file(path);
        if (pages[n_pages].text == NULL) {
            fprintf(stderr, "gaudit-wiki-help: %s: %s\n", path, strerror(errno));
            return 1;
        }
        n_pages++;
    }
    closedir(d);
    qsort(pages, (size_t)n_pages, sizeof pages[0], by_name);
    if (page_index("Home") < 0) {
        fprintf(stderr, "gaudit-wiki-help: the wiki has no Home page\n");
        return 1;
    }
    int glossary_idx = page_index("Glossary");
    if (glossary_idx >= 0)
        collect_glossary_keys(pages[glossary_idx].text);

    char dir[4096];
    snprintf(dir, sizeof dir, "%s/%s", outdir, lang);
    mkdir(outdir, 0755);
    mkdir(dir, 0755);
    for (int i = 0; i < n_pages; i++)
        convert(&pages[i], dir);
    current = NULL;
    line_no = 0;

    /* Every page of a plugin, named after its own, can be reached from it. */
    int seen[MAX_PAGES];
    for (int a = 7; a + 1 < argc; a += 2) {
        if (strcmp(argv[a], "--plugin") != 0)
            continue;
        const char *top = argv[a + 1];
        int at = page_index(top);
        if (at < 0) {
            fprintf(stderr, "gaudit-wiki-help: error: the plugin's page %s is not in the wiki\n", top);
            errors++;
            continue;
        }
        memset(seen, 0, sizeof seen);
        reach(at, seen);
        size_t tl = strlen(top);
        for (int i = 0; i < n_pages; i++)
            if (strncmp(pages[i].name, top, tl) == 0 && pages[i].name[tl] == '-' && !seen[i]) {
                fprintf(stderr, "gaudit-wiki-help: error: %s cannot be reached by links from %s\n",
                        pages[i].name, top);
                errors++;
            }
    }
    /* Every page from Home: a warning, since a page may stand alone. */
    memset(seen, 0, sizeof seen);
    reach(page_index("Home"), seen);
    for (int i = 0; i < n_pages; i++)
        if (!seen[i]) {
            fprintf(stderr, "gaudit-wiki-help: warning: %s cannot be reached by links from Home\n",
                    pages[i].name);
            warnings++;
        }

    /* Which version of the wiki this is. */
    char path[8192];
    snprintf(path, sizeof path, "%s/version", dir);
    out = fopen(path, "w");
    if (out == NULL)
        return 1;
    fprintf(out, "(help-version (lang \"%s\") (commit ", lang);
    put_q(commit, strlen(commit));
    fprintf(out, ") (date ");
    put_q(date, strlen(date));
    fprintf(out, ") (pages %d))\n", n_pages);
    fclose(out);

    /* Each file's digest, for the GUI to check before it reads one. */
    FILE *c = fopen(digests, "w");
    if (c == NULL)
        return 1;
    fprintf(c, "/* SPDX-License-Identifier: GPL-3.0-only */\n"
               "/* Made by gaudit-wiki-help from the wiki; not to be edited. */\n"
               "#include \"gaudit-help.h\"\n\n"
               "const GauditHelpDigest gaudit_help_digests[] = {\n");
    for (int i = -1; i < n_pages; i++) {
        char file[512];
        snprintf(file, sizeof file, "%s/%s", lang, i < 0 ? "version" : pages[i].name);
        if (i >= 0)
            strcat(file, ".help");
        snprintf(path, sizeof path, "%s/%s", outdir, file);
        gchar *bytes = NULL;
        gsize len = 0;
        if (!g_file_get_contents(path, &bytes, &len, NULL)) {
            fprintf(stderr, "gaudit-wiki-help: %s: not readable\n", path);
            return 1;
        }
        gchar *sum = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guchar *)bytes, len);
        fprintf(c, "    { \"%s\", \"%s\" },\n", file, sum);
        g_free(sum);
        g_free(bytes);
    }
    for (int i = 0; i < n_pictures; i++) {
        char file[128];
        snprintf(file, sizeof file, "images/%s", pictures[i]);
        snprintf(path, sizeof path, "%s/%s", outdir, file);
        gchar *bytes = NULL;
        gsize len = 0;
        if (!g_file_get_contents(path, &bytes, &len, NULL)) {
            fprintf(stderr, "gaudit-wiki-help: %s: not readable\n", path);
            return 1;
        }
        gchar *sum = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guchar *)bytes, len);
        fprintf(c, "    { \"%s\", \"%s\" },\n", file, sum);
        g_free(sum);
        g_free(bytes);
    }
    fprintf(c, "    { NULL, NULL },\n};\n\n"
               "const char gaudit_help_lang[] = \"%s\";\n", lang);
    if (fclose(c) != 0)
        return 1;
    if (warnings > 0)
        fprintf(stderr, "gaudit-wiki-help: %d warning(s)\n", warnings);
    return errors > 0 ? 1 : 0;
}
