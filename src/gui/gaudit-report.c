/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n.h>
#include <string.h>

#include "gaudit-report.h"
#include "gaudit-task-page.h"

/* --- A strict reader for one line --------------------------------------- */

#define MAX_DEPTH  8
#define MAX_NODES  256
#define MAX_TEXT   1024
#define MAX_LINES  512

typedef enum { SX_LIST, SX_STRING, SX_INT, SX_SYMBOL } SxKind;

typedef struct Sx {
    SxKind kind;
    char *text;        /* string or symbol */
    gint64 num;
    GPtrArray *items;  /* list: Sx* */
} Sx;

static void sx_free(gpointer p)
{
    Sx *sx = p;
    if (sx == NULL)
        return;
    g_free(sx->text);
    if (sx->items != NULL)
        g_ptr_array_unref(sx->items);
    g_free(sx);
}

typedef struct {
    const char *p;
    int nodes;
} Reader;

static Sx *read_sx(Reader *r, int depth);

static Sx *read_list(Reader *r, int depth)
{
    if (depth > MAX_DEPTH)
        return NULL;
    Sx *sx = g_new0(Sx, 1);
    sx->kind = SX_LIST;
    sx->items = g_ptr_array_new_with_free_func(sx_free);
    r->p++;  /* '(' */
    for (;;) {
        while (*r->p == ' ')
            r->p++;
        if (*r->p == ')') {
            r->p++;
            return sx;
        }
        Sx *item = read_sx(r, depth + 1);
        if (item == NULL) {
            sx_free(sx);
            return NULL;
        }
        g_ptr_array_add(sx->items, item);
    }
}

/* "..." with \" and \\ only; printable bytes (UTF-8 passes, checked after). */
static Sx *read_string(Reader *r)
{
    GString *s = g_string_new(NULL);
    r->p++;
    for (;;) {
        unsigned char c = (unsigned char)*r->p;
        if (c == '"')
            break;
        if (c == '\\') {
            char e = r->p[1];
            if (e != '"' && e != '\\')
                goto bad;
            g_string_append_c(s, e);
            r->p += 2;
        } else if (c < 0x20 || c == 0x7f) {
            goto bad;  /* also the end of the line */
        } else {
            g_string_append_c(s, (char)c);
            r->p++;
        }
        if (s->len > MAX_TEXT)
            goto bad;
    }
    r->p++;
    if (!g_utf8_validate(s->str, (gssize)s->len, NULL))
        goto bad;
    Sx *sx = g_new0(Sx, 1);
    sx->kind = SX_STRING;
    sx->text = g_string_free(s, FALSE);
    return sx;
bad:
    g_string_free(s, TRUE);
    return NULL;
}

static Sx *read_atom(Reader *r)
{
    const char *start = r->p;
    if (*r->p == '-' && g_ascii_isdigit(r->p[1]))
        r->p++;
    if (g_ascii_isdigit(*r->p)) {
        while (g_ascii_isdigit(*r->p))
            r->p++;
        if (r->p - start > 12 || (*r->p != ' ' && *r->p != ')'))
            return NULL;
        Sx *sx = g_new0(Sx, 1);
        sx->kind = SX_INT;
        sx->num = g_ascii_strtoll(start, NULL, 10);
        return sx;
    }
    while (g_ascii_islower(*r->p) || g_ascii_isdigit(*r->p) || *r->p == '-')
        r->p++;
    if (r->p == start || r->p - start > 64 || (*r->p != ' ' && *r->p != ')'))
        return NULL;
    Sx *sx = g_new0(Sx, 1);
    sx->kind = SX_SYMBOL;
    sx->text = g_strndup(start, (gsize)(r->p - start));
    return sx;
}

static Sx *read_sx(Reader *r, int depth)
{
    if (++r->nodes > MAX_NODES)
        return NULL;
    if (*r->p == '(')
        return read_list(r, depth);
    if (*r->p == '"')
        return read_string(r);
    return read_atom(r);
}

static Sx *parse_line(const char *line)
{
    if (line == NULL || line[0] != '(' || strlen(line) > 4 * MAX_TEXT)
        return NULL;
    Reader r = { .p = line };
    Sx *sx = read_sx(&r, 0);
    if (sx == NULL || *r.p != '\0') {
        sx_free(sx);
        return NULL;
    }
    return sx;
}

/* --- Checking the shape ------------------------------------------------- */

static Sx *item(const Sx *list, guint i)
{
    return i < list->items->len ? g_ptr_array_index(list->items, i) : NULL;
}

static gboolean is_symbol(const Sx *sx, const char *name)
{
    return sx != NULL && sx->kind == SX_SYMBOL && (name == NULL || strcmp(sx->text, name) == 0);
}

/* (name ...) */
static gboolean headed(const Sx *sx, const char *name)
{
    return sx != NULL && sx->kind == SX_LIST && sx->items->len > 0 && is_symbol(item(sx, 0), name);
}

static gboolean valid_msg(const Sx *sx, int depth);

/* (key VALUE) pairs from index first on. */
static gboolean valid_args(const Sx *sx, guint first, int depth)
{
    for (guint i = first; i < sx->items->len; i++) {
        const Sx *a = item(sx, i);
        if (a->kind != SX_LIST || a->items->len != 2 || !is_symbol(item(a, 0), NULL))
            return FALSE;
        const Sx *v = item(a, 1);
        if (v->kind != SX_STRING && v->kind != SX_INT && !valid_msg(v, depth + 1))
            return FALSE;
    }
    return TRUE;
}

/* The most messages one (join ...) holds. */
#define JOIN_MAX 24

static gboolean valid_msg(const Sx *sx, int depth)
{
    if (depth > 3 || sx == NULL || sx->kind != SX_LIST)
        return FALSE;
    if (headed(sx, "text"))
        return sx->items->len == 2 && item(sx, 1)->kind == SX_STRING;
    /* (upcase MSG): the message, then its first letter in capitals. */
    if (headed(sx, "upcase"))
        return sx->items->len == 2 && valid_msg(item(sx, 1), depth + 1);
    /* (join MSG ...): the messages one after the other with the list
     * separator between, flat however many there are (John, 2026-12-02). */
    if (headed(sx, "join")) {
        if (sx->items->len < 2 || sx->items->len > 1 + JOIN_MAX)
            return FALSE;
        for (guint i = 1; i < sx->items->len; i++)
            if (!valid_msg(item(sx, i), depth + 1))
                return FALSE;
        return TRUE;
    }
    if (headed(sx, "msg"))
        return sx->items->len >= 2 && item(sx, 1)->kind == SX_STRING && valid_args(sx, 2, depth);
    if (headed(sx, "msgn"))
        return sx->items->len >= 4 && item(sx, 1)->kind == SX_STRING
               && item(sx, 2)->kind == SX_STRING && item(sx, 3)->kind == SX_INT
               && item(sx, 3)->num >= 0 && valid_args(sx, 4, depth);
    return FALSE;
}

/* The fields of (head (key value) ...): each key in keys exactly once (the
 * first n_required must be there, the rest may be missing), nothing else.
 * Fills out[] by key. A field may be a bare (key), a flag. */
static gboolean fields(const Sx *sx, const char *const *keys, guint n_required, Sx **out)
{
    guint n = g_strv_length((char **)keys);
    for (guint k = 0; k < n; k++)
        out[k] = NULL;
    for (guint i = 1; i < sx->items->len; i++) {
        const Sx *f = item(sx, i);
        if (f->kind != SX_LIST || f->items->len < 1 || !is_symbol(item(f, 0), NULL))
            return FALSE;
        guint k = 0;
        while (k < n && strcmp(keys[k], item(f, 0)->text) != 0)
            k++;
        if (k == n || out[k] != NULL)
            return FALSE;
        out[k] = (Sx *)f;
    }
    for (guint k = 0; k < n; k++)
        if (out[k] == NULL && k < n_required)
            return FALSE;
    return TRUE;
}

/* A wiki page's name a rule may give: [A-Za-z0-9-], 1 to 80. The address is
 * built here from the program's own, fixed wiki address, so a rule never
 * gives an address of its own. */
static gboolean wiki_page_name(const char *s)
{
    size_t n = s != NULL ? strlen(s) : 0;
    if (n == 0 || n > 80 || s[0] == '-')
        return FALSE;
    for (const char *c = s; *c != '\0'; c++)
        if (!g_ascii_isalnum(*c) && *c != '-')
            return FALSE;
    return TRUE;
}

static gboolean verdict_of(const Sx *field, gaudit_verdict *out)
{
    if (field->items->len != 2 || !is_symbol(item(field, 1), NULL))
        return FALSE;
    const char *v = item(field, 1)->text;
    *out = strcmp(v, "ok") == 0 ? GAUDIT_VERDICT_OK
         : strcmp(v, "warning") == 0 ? GAUDIT_VERDICT_WARNING
         : strcmp(v, "critical") == 0 ? GAUDIT_VERDICT_CRITICAL
         : strcmp(v, "unknown") == 0 ? GAUDIT_VERDICT_UNKNOWN : (gaudit_verdict)-1;
    return (int)*out >= 0;
}

/* A row may also be advice: a recommendation, not a finding. It counts as
 * fine, so it never makes the verdict worse and never reaches Home. */
static gboolean is_advice(const Sx *field)
{
    return field != NULL && field->items->len == 2 && is_symbol(item(field, 1), NULL)
           && strcmp(item(field, 1)->text, "advice") == 0;
}

/* (key MSG) */
static gboolean msg_field(const Sx *field)
{
    return field->items->len == 2 && valid_msg(item(field, 1), 0);
}

struct _GauditReport {
    gaudit_verdict verdict;
    gboolean applies;
    Sx *head;
    GPtrArray *elements;  /* Sx*: section, row, note */
};

void gaudit_report_free(GauditReport *report)
{
    if (report == NULL)
        return;
    sx_free(report->head);
    if (report->elements != NULL)
        g_ptr_array_unref(report->elements);
    g_free(report);
}

GauditReport *gaudit_report_parse(const char *const *lines, gsize n_lines)
{
    if (lines == NULL || n_lines == 0 || n_lines > MAX_LINES)
        return NULL;
    g_autoptr(GauditReport) r = g_new0(GauditReport, 1);
    r->elements = g_ptr_array_new_with_free_func(sx_free);
    for (gsize i = 0; i < n_lines; i++) {
        Sx *sx = parse_line(lines[i]);
        if (sx == NULL)
            return NULL;
        Sx *f[4];
        gboolean ok = FALSE;
        if (i == 0) {
            /* [(applies 0)]: nothing to report here (Flatpak not
             * installed), so the plugin has no group on Home. */
            static const char *const keys[] = { "verdict", "title", "description", "applies", NULL };
            ok = headed(sx, "report") && fields(sx, keys, 3, f) && verdict_of(f[0], &r->verdict)
                 && msg_field(f[1]) && msg_field(f[2])
                 && (f[3] == NULL || (f[3]->items->len == 2 && item(f[3], 1)->kind == SX_INT
                                      && item(f[3], 1)->num == 0));
            r->applies = ok && f[3] == NULL;
            if (ok)
                r->head = sx;
        } else if (headed(sx, "section")) {
            /* (section (title MSG) (description MSG) [(summary MSG)] [(info)]):
             * summary is Home's subtitle while all in it is fine; info, a
             * group of facts only, never a row on Home. */
            /* [(fix ID (item N))]: one chevron in the group's header, for a
             * group whose rows share one setup (John, 2026-12-01). */
            static const char *const keys[] = { "title", "description", "summary", "info", "fix", "more", NULL };
            Sx *h[6];
            ok = fields(sx, keys, 2, h) && msg_field(h[0]) && msg_field(h[1])
                 && (h[2] == NULL || msg_field(h[2])) && (h[3] == NULL || h[3]->items->len == 1)
                 && (h[5] == NULL
                     || (h[5]->items->len == 2 && item(h[5], 1)->kind == SX_STRING
                         && wiki_page_name(item(h[5], 1)->text)));
            if (ok && h[4] != NULL) {
                const Sx *at = item(h[4], 2);
                ok = h[4]->items->len == 3 && is_symbol(item(h[4], 1), NULL) && headed(at, "item")
                     && at->items->len == 2 && item(at, 1)->kind == SX_INT
                     && item(at, 1)->num >= 0 && item(at, 1)->num < 100000;
            }
        } else if (headed(sx, "row")) {
            /* [(short MSG)]: the row as a few words, for its group's row on
             * Home; without it, the title. */
            static const char *const keys[] = { "verdict", "title", "subtitle", "fix", "short", NULL };
            Sx *g[5];
            gaudit_verdict v;
            ok = fields(sx, keys, 3, g) && (verdict_of(g[0], &v) || is_advice(g[0]))
                 && msg_field(g[1]) && msg_field(g[2]) && (g[4] == NULL || msg_field(g[4]));
            f[3] = g[3];
            /* (fix ID (item N)) */
            if (ok && f[3] != NULL) {
                const Sx *at = item(f[3], 2);
                ok = f[3]->items->len == 3 && is_symbol(item(f[3], 1), NULL) && headed(at, "item")
                     && at->items->len == 2 && item(at, 1)->kind == SX_INT
                     && item(at, 1)->num >= 0 && item(at, 1)->num < 100000;
            }
        } else if (headed(sx, "note")) {
            /* (note MSG [(more "Page-Name")]): more names a wiki page. */
            const Sx *more = sx->items->len == 3 ? item(sx, 2) : NULL;
            ok = (sx->items->len == 2 || sx->items->len == 3) && valid_msg(item(sx, 1), 0)
                 && (more == NULL
                     || (headed(more, "more") && more->items->len == 2
                         && item(more, 1)->kind == SX_STRING && wiki_page_name(item(more, 1)->text)));
        }
        if (!ok) {
            sx_free(sx);
            return NULL;
        }
        if (i > 0)
            g_ptr_array_add(r->elements, sx);
    }
    return g_steal_pointer(&r);
}

gaudit_verdict gaudit_report_verdict(const GauditReport *report)
{
    return report != NULL ? report->verdict : GAUDIT_VERDICT_UNKNOWN;
}

/* --- Texts ------------------------------------------------------------- */

static char *msg_text(const Sx *msg, const char *domain);

/* The value of {key} in msg's arguments, from index first on; NULL if none. */
static char *arg_text(const Sx *msg, guint first, const char *key, gsize key_len, const char *domain)
{
    for (guint i = first; i < msg->items->len; i++) {
        const Sx *a = item(msg, i);
        const char *name = item(a, 0)->text;
        if (strlen(name) != key_len || strncmp(name, key, key_len) != 0)
            continue;
        const Sx *v = item(a, 1);
        if (v->kind == SX_STRING)
            return g_strdup(v->text);
        if (v->kind == SX_INT)
            return g_strdup_printf("%" G_GINT64_FORMAT, v->num);
        return msg_text(v, domain);
    }
    return NULL;
}

/* The text with its first letter in capitals: done after the translation
 * and the filling in, so a fragment is kept once, in lower case, and gets
 * its capital only where it starts a sentence (John, 2026-12-02). The rule
 * never gives a fragment that starts with a name that has its own spelling
 * (gAudit, ufw, rclone). Anything else is left as it is. */
static char *upcase_first(char *text)
{
    if (text[0] == '\0')
        return text;
    gunichar c = g_utf8_get_char_validated(text, -1);
    if (c == (gunichar)-1 || c == (gunichar)-2)
        return text;
    gunichar up = g_unichar_toupper(c);
    if (up == c)
        return text;
    char buf[8];
    int n = g_unichar_to_utf8(up, buf);
    buf[n] = '\0';
    char *rest = g_utf8_next_char(text);
    char *out = g_strconcat(buf, rest, NULL);
    g_free(text);
    return out;
}

/* The translated text with its {key} placeholders filled in; an unknown
 * placeholder stays as it is. Plain text throughout. */
static char *msg_text(const Sx *msg, const char *domain)
{
    const char *kind = item(msg, 0)->text;
    if (strcmp(kind, "text") == 0)
        return g_strdup(item(msg, 1)->text);
    if (strcmp(kind, "upcase") == 0)
        return upcase_first(msg_text(item(msg, 1), domain));
    if (strcmp(kind, "join") == 0) {
        GString *all = g_string_new(NULL);
        for (guint i = 1; i < msg->items->len; i++) {
            g_autofree char *one = msg_text(item(msg, i), domain);
            if (i > 1)
                g_string_append(all, _(" · "));
            g_string_append(all, one);
        }
        return g_string_free(all, FALSE);
    }
    const char *text;
    guint first;
    if (strcmp(kind, "msgn") == 0) {
        gint64 n = item(msg, 3)->num;
        text = g_dngettext(domain, item(msg, 1)->text, item(msg, 2)->text, (gulong)n);
        first = 4;
    } else {
        text = g_dgettext(domain, item(msg, 1)->text);
        first = 2;
    }
    GString *out = g_string_new(NULL);
    for (const char *p = text; *p != '\0';) {
        const char *open = strchr(p, '{');
        const char *close = open != NULL ? strchr(open, '}') : NULL;
        if (open == NULL || close == NULL) {
            g_string_append(out, p);
            break;
        }
        g_string_append_len(out, p, open - p);
        g_autofree char *value = arg_text(msg, first, open + 1, (gsize)(close - open - 1), domain);
        if (value != NULL)
            g_string_append(out, value);
        else
            g_string_append_len(out, open, close - open + 1);
        p = close + 1;
    }
    return g_string_free(out, FALSE);
}

/* The MSG of field key in element sx. */
static char *field_text(const Sx *sx, const char *key, const char *domain)
{
    for (guint i = 1; i < sx->items->len; i++) {
        const Sx *f = item(sx, i);
        if (strcmp(item(f, 0)->text, key) == 0)
            return msg_text(item(f, 1), domain);
    }
    return NULL;
}

static const Sx *field(const Sx *sx, const char *key)
{
    for (guint i = 1; i < sx->items->len; i++) {
        const Sx *f = item(sx, i);
        if (strcmp(item(f, 0)->text, key) == 0)
            return f;
    }
    return NULL;
}

char *gaudit_report_title(const GauditReport *report, const char *domain)
{
    return field_text(report->head, "title", domain);
}

static void home_row_free(gpointer p)
{
    GauditHomeRow *r = p;
    g_free(r->title);
    g_free(r->subtitle);
    g_free(r);
}

/* How bad a row's verdict is, for its group's row: advice above fine (it
 * is something to say), below everything that is not. */
static int rank(const Sx *row)
{
    const Sx *vf = field(row, "verdict");
    if (is_advice(vf))
        return 1;
    gaudit_verdict v = GAUDIT_VERDICT_UNKNOWN;
    verdict_of(vf, &v);
    return v == GAUDIT_VERDICT_OK ? 0 : v == GAUDIT_VERDICT_UNKNOWN ? 2
         : v == GAUDIT_VERDICT_WARNING ? 3 : 4;
}

/* The few words of a row: its short, or its title. */
static char *row_short(const Sx *row, const char *domain)
{
    return field(row, "short") != NULL ? field_text(row, "short", domain) : field_text(row, "title", domain);
}

/* Most short titles a group's row on Home lists before "and N more". */
#define HOME_SHORTS 3

/* One of Home's rows for the group that starts at elements[first] (John,
 * 2026-11-29): the group's own title, so a row on Home and the group it
 * stands for are one to one; its verdict the worst of the group's rows;
 * its subtitle the short titles of the rows that give that verdict, or,
 * when all is fine, the group's summary. NULL for a group of facts
 * (info) or one without rows. */
static GauditHomeRow *group_home_row(const GauditReport *report, guint first, const char *domain)
{
    const Sx *sec = g_ptr_array_index(report->elements, first);
    if (field(sec, "info") != NULL)
        return NULL;
    int worst = -1, n_rows = 0;
    const Sx *only = NULL;
    for (guint i = first + 1; i < report->elements->len; i++) {
        const Sx *e = g_ptr_array_index(report->elements, i);
        if (!headed(e, "row"))
            break;
        worst = MAX(worst, rank(e));
        only = e;
        n_rows++;
    }
    if (n_rows == 0)
        return NULL;
    GauditHomeRow *r = g_new0(GauditHomeRow, 1);
    r->title = field_text(sec, "title", domain);
    r->advice = worst == 1;
    r->verdict = worst <= 1 ? GAUDIT_VERDICT_OK : worst == 2 ? GAUDIT_VERDICT_UNKNOWN
               : worst == 3 ? GAUDIT_VERDICT_WARNING : GAUDIT_VERDICT_CRITICAL;
    if (worst == 0) {
        if (field(sec, "summary") != NULL)
            r->subtitle = field_text(sec, "summary", domain);
        else
            r->subtitle = n_rows == 1 ? row_short(only, domain) : g_strdup("");
        return r;
    }
    GString *sub = g_string_new(NULL);
    g_autoptr(GPtrArray) said = g_ptr_array_new_with_free_func(g_free);
    int shown = 0, more = 0;
    for (guint i = first + 1; i < report->elements->len; i++) {
        const Sx *e = g_ptr_array_index(report->elements, i);
        if (!headed(e, "row"))
            break;
        if (rank(e) != worst)
            continue;
        g_autofree char *t = row_short(e, domain);
        if (t == NULL || t[0] == '\0')
            continue;  /* a row of detail: counted, not listed */
        gboolean again = FALSE;
        for (guint k = 0; k < said->len && !again; k++)
            again = strcmp(g_ptr_array_index(said, k), t) == 0;
        if (again)
            continue;  /* the same words once */
        g_ptr_array_add(said, g_strdup(t));
        if (shown == HOME_SHORTS) {
            more++;
            continue;
        }
        if (shown++ > 0)
            /* Translators: between the short titles on a row on Home. */
            g_string_append(sub, _(" · "));
        g_string_append(sub, t);
    }
    if (more > 0) {
        /* Translators: after the short titles on a row on Home. */
        g_autofree char *m = g_strdup_printf(ngettext(" · and %d more",
                                                          " · and %d more", (gulong)more), more);
        g_string_append(sub, m);
    }
    r->subtitle = g_string_free(sub, FALSE);
    return r;
}

GPtrArray *gaudit_report_home_rows(const GauditReport *report, const char *domain)
{
    GPtrArray *rows = g_ptr_array_new_with_free_func(home_row_free);
    if (report == NULL || !report->applies)
        return rows;  /* none: the plugin has no group on Home */
    /* One row per group (John, 2026-11-29). */
    for (guint i = 0; i < report->elements->len; i++) {
        if (!headed(g_ptr_array_index(report->elements, i), "section"))
            continue;
        GauditHomeRow *r = group_home_row(report, i, domain);
        if (r != NULL)
            g_ptr_array_add(rows, r);
    }
    if (rows->len == 0) {
        /* A report without groups: its own verdict and title. */
        GauditHomeRow *r = g_new0(GauditHomeRow, 1);
        r->verdict = report->verdict;
        r->title = field_text(report->head, "title", domain);
        r->subtitle = g_strdup("");
        g_ptr_array_add(rows, r);
    }
    return rows;
}

/* --- Showing it --------------------------------------------------------- */

typedef struct {
    GauditReportFixFn fn;
    gpointer data;
    GDestroyNotify free;
    int refs;
} FixCtx;

static void fix_ctx_unref(gpointer p)
{
    FixCtx *c = p;
    if (--c->refs > 0)
        return;
    if (c->free != NULL)
        c->free(c->data);
    g_free(c);
}

static void on_row_activated(AdwActionRow *row, gpointer user_data)
{
    FixCtx *c = user_data;
    const char *fix_id = g_object_get_data(G_OBJECT(row), "gaudit-fix");
    guint at = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "gaudit-item"));
    GtkWidget *nav = gtk_widget_get_ancestor(GTK_WIDGET(row), ADW_TYPE_NAVIGATION_VIEW);
    AdwNavigationPage *page = fix_id != NULL && nav != NULL ? c->fn(fix_id, at, c->data) : NULL;
    if (page != NULL)
        adw_navigation_view_push(ADW_NAVIGATION_VIEW(nav), page);
}

/* The chevron in a group's header: the same as a row's, for the group. */
static void on_header_clicked(GtkButton *button, gpointer user_data)
{
    FixCtx *c = user_data;
    const char *fix_id = g_object_get_data(G_OBJECT(button), "gaudit-fix");
    guint at = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "gaudit-item"));
    GtkWidget *nav = gtk_widget_get_ancestor(GTK_WIDGET(button), ADW_TYPE_NAVIGATION_VIEW);
    AdwNavigationPage *page = fix_id != NULL && nav != NULL ? c->fn(fix_id, at, c->data) : NULL;
    if (page != NULL)
        adw_navigation_view_push(ADW_NAVIGATION_VIEW(nav), page);
}

/* The text escaped, then "Read more" as a link to the wiki page: the
 * address is the program's own, the page a plain name (John, 2026-12-02). */
char *gaudit_wiki_link_markup(const char *text, const char *page)
{
    g_autofree char *uri = g_strdup_printf("%s/wiki/%s", GAUDIT_WEBSITE, page);
    g_autofree char *esc = g_markup_escape_text(text != NULL ? text : "", -1);
    g_autofree char *read = g_markup_escape_text(_("Read more"), -1);
    return g_strdup_printf("%s%s<a href=\"%s\">%s</a>", esc, esc[0] != '\0' ? " " : "", uri, read);
}

static GtkWidget *small_note(const char *text)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_widget_add_css_class(label, "dim-label");
    gtk_widget_add_css_class(label, "caption");
    return label;
}

void gaudit_report_show(AdwStatusPage *status, const GauditReport *report, const char *domain,
                        const char *page_title, GauditReportFixFn fix_fn, gpointer fix_data, GDestroyNotify fix_data_free)
{
    const char *icon = report->verdict == GAUDIT_VERDICT_OK ? "gaudit-status-high-symbolic"
                     : report->verdict == GAUDIT_VERDICT_WARNING ? "gaudit-status-medium-symbolic"
                     : report->verdict == GAUDIT_VERDICT_CRITICAL ? "gaudit-status-low-symbolic"
                     : "gaudit-status-unknown-symbolic";
    g_autofree char *title = field_text(report->head, "title", domain);
    g_autofree char *description = field_text(report->head, "description", domain);
    adw_status_page_set_paintable(status, NULL);
    adw_status_page_set_icon_name(status, icon);
    /* The page is named for what it is, never for its main finding, which
     * would frighten before anything is read; the finding stands under the
     * title, and the report's own description is an ordinary paragraph
     * (John, 2026-12-02). */
    adw_status_page_set_title(status, page_title != NULL ? page_title : title);
    adw_status_page_set_description(status, page_title != NULL ? title : description);
    GtkWidget *intro = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gboolean started = FALSE;  /* a section or row has been seen */
    if (page_title != NULL && description != NULL && description[0] != '\0') {
        GtkWidget *para = gtk_label_new(description);
        gtk_label_set_wrap(GTK_LABEL(para), TRUE);
        gtk_label_set_xalign(GTK_LABEL(para), 0.0f);
        gtk_box_append(GTK_BOX(intro), para);
    }

    FixCtx *ctx = g_new0(FixCtx, 1);
    ctx->fn = fix_fn;
    ctx->data = fix_data;
    ctx->free = fix_data_free;
    ctx->refs = 1;

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    AdwPreferencesGroup *group = NULL;
    for (guint i = 0; i < report->elements->len; i++) {
        const Sx *e = g_ptr_array_index(report->elements, i);
        if (headed(e, "section") || headed(e, "row"))
            started = TRUE;
        if (headed(e, "section")) {
            group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
            g_autofree char *t = field_text(e, "title", domain);
            g_autofree char *d = field_text(e, "description", domain);
            adw_preferences_group_set_title(group, t);
            const Sx *gmore = field(e, "more");
            if (gmore != NULL) {
                g_autofree char *md = gaudit_wiki_link_markup(d, item(gmore, 1)->text);
                adw_preferences_group_set_description(group, md);
            } else {
                adw_preferences_group_set_description(group, d);
            }
            const Sx *gfix = field(e, "fix");
            if (gfix != NULL && fix_fn != NULL) {
                GtkWidget *go = gtk_button_new_from_icon_name("go-next-symbolic");
                gtk_widget_add_css_class(go, "flat");
                gtk_widget_set_valign(go, GTK_ALIGN_CENTER);
                gtk_widget_set_tooltip_text(go, t);
                g_object_set_data_full(G_OBJECT(go), "gaudit-fix", g_strdup(item(gfix, 1)->text), g_free);
                g_object_set_data(G_OBJECT(go), "gaudit-item",
                                  GUINT_TO_POINTER((guint)item(item(gfix, 2), 1)->num));
                ctx->refs++;
                g_signal_connect_data(go, "clicked", G_CALLBACK(on_header_clicked), ctx,
                                      (GClosureNotify)(void (*)(void))fix_ctx_unref, 0);
                adw_preferences_group_set_header_suffix(group, go);
            }
            gtk_box_append(GTK_BOX(box), GTK_WIDGET(group));
        } else if (headed(e, "row")) {
            if (group == NULL) {
                group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
                gtk_box_append(GTK_BOX(box), GTK_WIDGET(group));
            }
            gaudit_verdict v = GAUDIT_VERDICT_UNKNOWN;
            gboolean advice = is_advice(field(e, "verdict"));
            if (!advice)
                verdict_of(field(e, "verdict"), &v);
            g_autofree char *t = field_text(e, "title", domain);
            g_autofree char *st = field_text(e, "subtitle", domain);
            AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
            /* Report texts and data from the system: plain text only. */
            adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), t);
            adw_action_row_set_subtitle(row, st);
            if (advice) {
                /* gAudit's own name: the meaning matters, so no theme replaces it. */
                GtkWidget *image = gtk_image_new_from_icon_name("gaudit-information-symbolic");
                gtk_widget_add_css_class(image, "accent");
                gtk_widget_set_tooltip_text(image, _("Recommendation"));
                gtk_accessible_update_property(GTK_ACCESSIBLE(image), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                               _("Recommendation"), -1);
                adw_action_row_add_prefix(row, image);
            } else {
                adw_action_row_add_prefix(row, gaudit_verdict_icon_new(v));
            }
            const Sx *fix = field(e, "fix");
            /* What Set Up above does already: the row says it, without a
             * second way to the same (John, 2026-11-29). */
            const char *const *covered = g_object_get_data(G_OBJECT(status), "gaudit-setup-fixes");
            if (fix != NULL && covered != NULL && g_strv_contains(covered, item(fix, 1)->text))
                fix = NULL;
            if (fix != NULL && fix_fn != NULL) {
                g_object_set_data_full(G_OBJECT(row), "gaudit-fix", g_strdup(item(fix, 1)->text), g_free);
                g_object_set_data(G_OBJECT(row), "gaudit-item",
                                  GUINT_TO_POINTER((guint)item(item(fix, 2), 1)->num));
                adw_action_row_add_suffix(row, gtk_image_new_from_icon_name("go-next-symbolic"));
                gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
                ctx->refs++;
                g_signal_connect_data(row, "activated", G_CALLBACK(on_row_activated), ctx,
                                      (GClosureNotify)(void (*)(void))fix_ctx_unref, 0);
            } else {
                adw_preferences_row_set_title_selectable(ADW_PREFERENCES_ROW(row), TRUE);
            }
            adw_preferences_group_add(group, GTK_WIDGET(row));
        } else if (headed(e, "note")) {
            g_autofree char *t = msg_text(item(e, 1), domain);
            GtkWidget *note = small_note(t);
            if (e->items->len == 3) {
                /* Read more, a link at the end of the note's text (John,
                 * 2026-11-20): the rule's text escaped, the address the
                 * program's own fixed one with a plain page name, opened in
                 * the browser on a click. */
                g_autofree char *markup = gaudit_wiki_link_markup(t, item(item(e, 2), 1)->text);
                gtk_label_set_markup(GTK_LABEL(note), markup);
                gtk_widget_set_tooltip_text(note, _("Read more: on the program's wiki, in your "
                                                    "browser"));
            }
            if (!started) {
                /* The note before the first group belongs to the intro. */
                gtk_widget_remove_css_class(note, "dim-label");
                gtk_widget_remove_css_class(note, "caption");
                gtk_box_append(GTK_BOX(intro), note);
            } else {
                gtk_box_append(GTK_BOX(box), note);
            }
            group = NULL;
        }
    }
    fix_ctx_unref(ctx);
    /* The shield, then the sections (John, 2026-11-29): Set Up, when
     * something essential is missing; Parameters, for a plugin with some;
     * then Report, which says why when it lists nothing. */
    GtkWidget *setup = g_object_get_data(G_OBJECT(status), "gaudit-setup");
    GtkWidget *top = g_object_get_data(G_OBJECT(status), "gaudit-top");
    GtkWidget *actions = g_object_get_data(G_OBJECT(status), "gaudit-actions");
    if (setup != NULL || top != NULL || actions != NULL) {
        GtkWidget *section = gaudit_section_title_new(_("Report"));
        if (section != NULL) {
            gtk_widget_set_margin_top(section, 12);
            if (gtk_widget_get_first_child(box) == NULL)
                gtk_box_append(GTK_BOX(box),
                               small_note(_("Nothing to list: nothing was found that the report "
                                            "would show. The note at the top says what the report "
                                            "is based on.")));
            gtk_box_prepend(GTK_BOX(box), section);
        }
        GtkWidget *parts[] = { top, setup, actions };  /* prepended: what starts at once ends first */
        for (gsize k = 0; k < G_N_ELEMENTS(parts); k++) {
            if (parts[k] == NULL)
                continue;
            GtkWidget *parent = gtk_widget_get_parent(parts[k]);
            if (parent != NULL)
                gtk_box_remove(GTK_BOX(parent), parts[k]);
            gtk_box_prepend(GTK_BOX(box), parts[k]);
        }
    }
    if (gtk_widget_get_first_child(intro) != NULL) {
        gtk_box_prepend(GTK_BOX(box), intro);
    } else {
        g_object_ref_sink(intro);
        g_object_unref(intro);
    }
    if (gtk_widget_get_first_child(box) == NULL) {
        g_object_ref_sink(box);
        g_object_unref(box);
        return;
    }
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    adw_status_page_set_child(status, clamp);
}
