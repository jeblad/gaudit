/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "config.h"

#include "gaudit-help.h"

#include "collector.h"
#include "gaudit-task-page.h"
#include "gaudit-window.h"

#include <errno.h>
#include <fcntl.h>
#include <glib/gi18n.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HELP_MAX (512 * 1024)
#define LINE_MAX_LEN 4096
#define HELP_SCHEME "gaudit-help:"

/* A page's name as the help knows it: [A-Za-z0-9-], 1 to 80. */
static gboolean plain_name(const char *s)
{
    size_t n = s != NULL ? strlen(s) : 0;
    if (n == 0 || n > 80 || s[0] == '-')
        return FALSE;
    for (const char *c = s; *c; c++)
        if (!g_ascii_isalnum(*c) && *c != '-')
            return FALSE;
    return TRUE;
}

/* The file for page in the first language the user reads that the help
 * has, else the one it was built in; NULL when it has none. */
static const GauditHelpDigest *digest_for(const char *page)
{
    if (!plain_name(page))
        return NULL;
    const char *const *langs = g_get_language_names();
    for (gsize k = 0; langs[k] != NULL; k++) {
        if (strchr(langs[k], '.') != NULL || strchr(langs[k], '@') != NULL || strcmp(langs[k], "C") == 0)
            continue;
        g_autofree char *file = g_strdup_printf("%s/%s.help", langs[k], page);
        for (const GauditHelpDigest *d = gaudit_help_digests; d->file != NULL; d++)
            if (strcmp(d->file, file) == 0)
                return d;
    }
    g_autofree char *file = g_strdup_printf("%s/%s.help", gaudit_help_lang, page);
    for (const GauditHelpDigest *d = gaudit_help_digests; d->file != NULL; d++)
        if (strcmp(d->file, file) == 0)
            return d;
    return NULL;
}

gboolean gaudit_help_has(const char *page)
{
    return digest_for(page) != NULL;
}

/* A file of the help, checked: not through a link, a regular file, and
 * outside developer builds root's and written by root only, as is the
 * folder it is in; then its bytes must have the digest the build made.
 * NULL otherwise. */
static char *read_checked(const GauditHelpDigest *d, gsize max, gsize *len)
{
    g_autofree char *path = g_build_filename(GAUDIT_HELP_DIR, d->file, NULL);
#if !GAUDIT_DEVELOPER_BUILD
    g_autofree char *dir = g_path_get_dirname(path);
    struct stat ds;
    if (lstat(dir, &ds) != 0 || !S_ISDIR(ds.st_mode) || ds.st_uid != 0 || (ds.st_mode & 022) != 0) {
        g_debug("help: %s: the folder is missing, or not root's alone", dir);
        return NULL;
    }
#endif
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        g_debug("help: %s: %s", path, g_strerror(errno));
        return NULL;
    }
    struct stat st;
    char *bytes = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && (gsize)st.st_size <= max
#if !GAUDIT_DEVELOPER_BUILD
        && st.st_uid == 0 && (st.st_mode & 022) == 0
#endif
    ) {
        bytes = g_malloc((gsize)st.st_size + 1);
        gsize got = 0;
        while (got < (gsize)st.st_size) {
            ssize_t n = read(fd, bytes + got, (gsize)st.st_size - got);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            got += (gsize)n;
        }
        bytes[got] = '\0';
        g_autofree char *sum = got == (gsize)st.st_size
            ? g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guchar *)bytes, got) : NULL;
        if (sum == NULL || strcmp(sum, d->sha256) != 0) {
            g_debug("help: %s: not as the program was built with", path);
            g_free(bytes);
            bytes = NULL;
        } else {
            *len = got;
        }
    }
    close(fd);
    return bytes;
}

/* A picture of the help, images/<name>: its digest, or NULL. */
static const GauditHelpDigest *picture_digest(const char *name)
{
    size_t n = strlen(name);
    if (n == 0 || n > 60 || !(g_str_has_suffix(name, ".jpg") || g_str_has_suffix(name, ".png")))
        return NULL;
    for (const char *c = name; c < name + n - 4; c++)
        if (!g_ascii_islower(*c) && !g_ascii_isdigit(*c) && *c != '-')
            return NULL;
    g_autofree char *file = g_strdup_printf("images/%s", name);
    for (const GauditHelpDigest *d = gaudit_help_digests; d->file != NULL; d++)
        if (strcmp(d->file, file) == 0)
            return d;
    return NULL;
}

/* --- Opening a link ------------------------------------------------------------ */

static void launch(GtkWidget *from, const char *uri)
{
    GtkUriLauncher *launcher = gtk_uri_launcher_new(uri);
    GtkRoot *root = gtk_widget_get_root(from);
    gtk_uri_launcher_launch(launcher, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL, NULL, NULL);
    g_object_unref(launcher);
}

/* A page of the help as the next step; the browser when the help does not
 * have it, or it is not as built. */
static void open_page(GtkWidget *from, const char *page)
{
    AdwNavigationPage *p = gaudit_help_page_new(page);
    if (p != NULL) {
        gaudit_window_open_page(from, p);
        return;
    }
    g_autofree char *uri = g_strdup_printf("%s/wiki/%s", GAUDIT_WEBSITE, page);
    launch(from, uri);
}

static gboolean on_activate_link(GtkLabel *label, const char *uri, gpointer data)
{
    (void)data;
    if (g_str_has_prefix(uri, HELP_SCHEME)) {
        open_page(GTK_WIDGET(label), uri + strlen(HELP_SCHEME));
        return TRUE;
    }
    g_autofree char *wiki = g_strdup_printf("%s/wiki/", GAUDIT_WEBSITE);
    if (g_str_has_prefix(uri, wiki) && gaudit_help_has(uri + strlen(wiki))) {
        open_page(GTK_WIDGET(label), uri + strlen(wiki));
        return TRUE;
    }
    return FALSE;  /* anything else: the browser, as GTK does it */
}

void gaudit_help_links(GtkWidget *widget)
{
    if (widget == NULL)
        return;
    if (GTK_IS_LABEL(widget) && g_object_get_data(G_OBJECT(widget), "gaudit-help-links") == NULL) {
        g_object_set_data(G_OBJECT(widget), "gaudit-help-links", GINT_TO_POINTER(1));
        g_signal_connect(widget, "activate-link", G_CALLBACK(on_activate_link), NULL);
    }
    for (GtkWidget *c = gtk_widget_get_first_child(widget); c != NULL; c = gtk_widget_get_next_sibling(c))
        gaudit_help_links(c);
}

/* --- Glossary term lookup and inline popovers ------------------------------ */

static gboolean valid_text(const char *s)
{
    return g_utf8_validate(s, -1, NULL);
}

typedef struct {
    char *title;
    char *markup;
} GlossaryEntry;

static void glossary_entry_free(gpointer p)
{
    GlossaryEntry *e = p;
    if (e == NULL)
        return;
    g_free(e->title);
    g_free(e->markup);
    g_free(e);
}

static void flush_glossary_entry(GHashTable *tbl, GString *key, GString *title, GString *body)
{
    if (key->len > 0 && title->len > 0 && body->len > 0) {
        GlossaryEntry *e = g_new0(GlossaryEntry, 1);
        e->title = g_strdup(title->str);
        e->markup = g_strdup(body->str);
        g_hash_table_replace(tbl, g_strdup(key->str), e);
    }
    g_string_set_size(key, 0);
    g_string_set_size(title, 0);
    g_string_set_size(body, 0);
}

/* Extracts each "<!-- term: key -->" section from Glossary.help once, verified
 * against the build digest just like any help page. */
static GHashTable *glossary_table(void)
{
    static gboolean loaded = FALSE;
    static GHashTable *table = NULL;
    if (loaded)
        return table;
    loaded = TRUE;

    const GauditHelpDigest *d = digest_for("Glossary");
    gsize len = 0;
    g_autofree char *raw = d != NULL ? read_checked(d, HELP_MAX, &len) : NULL;
    if (raw == NULL)
        return NULL;

    GHashTable *tbl = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, glossary_entry_free);
    g_autoptr(GString) cur_key = g_string_new(NULL);
    g_autoptr(GString) cur_title = g_string_new(NULL);
    g_autoptr(GString) cur_body = g_string_new(NULL);
    gboolean in_title = FALSE, in_body = FALSE, ended = FALSE;

    for (char *line = raw, *next; line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        if (strlen(line) >= LINE_MAX_LEN)
            break;

        char key_buf[96], kind[8], text_buf[256], to_buf[96];
        long long depth = 0, n = 0, ref = 0, blocks = 0, links = 0;
        const gaudit_sexpr_field term_f[] = { { .key = "key", .text = key_buf, .text_len = sizeof key_buf } };
        const gaudit_sexpr_field block_f[] = {
            { .key = "kind", .text = kind, .text_len = sizeof kind },
            { .key = "depth", .value = &depth, .max = 3 },
            { .key = "n", .value = &n, .max = 100000 },
        };
        const gaudit_sexpr_field run_f[] = {
            { .key = "kind", .text = kind, .text_len = sizeof kind },
            { .key = "text", .text = text_buf, .text_len = sizeof text_buf },
            { .key = "to", .text = to_buf, .text_len = sizeof to_buf },
            { .key = "ref", .value = &ref, .max = 1000 },
        };
        const gaudit_sexpr_field end_f[] = {
            { .key = "blocks", .value = &blocks, .max = 100000 },
            { .key = "links", .value = &links, .max = 1000 },
        };

        if (gaudit_sexpr_parse(line, "term", term_f, 1) == 0 && plain_name(key_buf)) {
            flush_glossary_entry(tbl, cur_key, cur_title, cur_body);
            g_string_assign(cur_key, key_buf);
            in_title = in_body = FALSE;
        } else if (gaudit_sexpr_parse(line, "block", block_f, 3) == 0) {
            if (strcmp(kind, "h2") == 0) {
                flush_glossary_entry(tbl, cur_key, cur_title, cur_body);
                in_title = in_body = FALSE;
            } else if (cur_key->len > 0 && strcmp(kind, "h3") == 0 && cur_title->len == 0) {
                in_title = TRUE;
                in_body = FALSE;
            } else if (cur_key->len > 0
                       && (strcmp(kind, "p") == 0 || strcmp(kind, "li") == 0 || strcmp(kind, "ol") == 0)) {
                in_title = FALSE;
                in_body = TRUE;
                if (cur_body->len > 0)
                    g_string_append(cur_body, strcmp(kind, "p") == 0 ? "\n\n" : "\n");
                if (strcmp(kind, "li") == 0)
                    g_string_append(cur_body, "• ");
                else if (strcmp(kind, "ol") == 0)
                    g_string_append_printf(cur_body, "%lld. ", n);
            } else {
                in_title = in_body = FALSE;
            }
        } else if (gaudit_sexpr_parse(line, "run", run_f, 4) == 0 && valid_text(text_buf)) {
            if (in_title) {
                g_string_append(cur_title, text_buf);
            } else if (in_body) {
                g_autofree char *esc = g_markup_escape_text(text_buf, -1);
                if (strcmp(kind, "b") == 0)
                    g_string_append_printf(cur_body, "<b>%s</b>", esc);
                else if (strcmp(kind, "i") == 0)
                    g_string_append_printf(cur_body, "<i>%s</i>", esc);
                else if (strcmp(kind, "bi") == 0)
                    g_string_append_printf(cur_body, "<b><i>%s</i></b>", esc);
                else if (strcmp(kind, "c") == 0)
                    g_string_append_printf(cur_body, "<tt>%s</tt>", esc);
                else
                    g_string_append(cur_body, esc);
            }
        } else if (gaudit_sexpr_parse(line, "help-end", end_f, 2) == 0) {
            flush_glossary_entry(tbl, cur_key, cur_title, cur_body);
            ended = TRUE;
            break;
        }
    }
    if (!ended) {
        g_hash_table_unref(tbl);
        return NULL;
    }
    table = tbl;
    return table;
}

static const GlossaryEntry *glossary_lookup(const char *key)
{
    if (!plain_name(key))
        return NULL;
    GHashTable *tbl = glossary_table();
    return tbl != NULL ? g_hash_table_lookup(tbl, key) : NULL;
}

#define TERM_HOVER_MS 350
#define TERM_CLOSE_MS 180

typedef struct {
    gsize start;
    gsize end;
    char *key;
} TermSpan;

static void term_span_clear(gpointer p)
{
    TermSpan *sp = p;
    g_free(sp->key);
}

typedef struct {
    GtkWidget *label;
    GtkWidget *draw;
    GArray *spans;
    char *markup_template;
    GtkWidget *popover;
    GtkWidget *pop_title;
    GtkWidget *pop_body;
    guint hover_timer;
    guint close_timer;
    gboolean over_term;
    gboolean pointer_in_pop;
    gboolean pinned;
    int active_idx;
    int shown_idx;
} TermWidget;

static void clear_timer(guint *id)
{
    if (*id != 0) {
        g_source_remove(*id);
        *id = 0;
    }
}

static void term_widget_free(gpointer p)
{
    TermWidget *tw = p;
    clear_timer(&tw->hover_timer);
    clear_timer(&tw->close_timer);
    if (tw->draw != NULL) {
        gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(tw->draw), NULL, NULL, NULL);
        g_signal_handlers_disconnect_by_data(tw->draw, tw);
        g_object_remove_weak_pointer(G_OBJECT(tw->draw), (gpointer *)&tw->draw);
        tw->draw = NULL;
    }
    if (tw->popover != NULL) {
        gtk_widget_unparent(tw->popover);
        tw->popover = NULL;
    }
    g_free(tw->markup_template);
    if (tw->spans != NULL)
        g_array_unref(tw->spans);
    g_free(tw);
}

static int term_at_xy(TermWidget *tw, double x, double y)
{
    if (tw->label == NULL || tw->spans == NULL)
        return -1;
    PangoLayout *layout = gtk_label_get_layout(GTK_LABEL(tw->label));
    int ox = 0, oy = 0;
    gtk_label_get_layout_offsets(GTK_LABEL(tw->label), &ox, &oy);
    int px = (int)((x - ox) * PANGO_SCALE);
    int py = (int)((y - oy) * PANGO_SCALE);
    int idx = 0, trailing = 0;
    if (!pango_layout_xy_to_index(layout, px, py, &idx, &trailing))
        return -1;
    for (guint m = 0; m < tw->spans->len; m++) {
        const TermSpan *sp = &g_array_index(tw->spans, TermSpan, m);
        if ((gsize)idx >= sp->start && (gsize)idx < sp->end)
            return (int)m;
    }
    return -1;
}

static void term_rect(TermWidget *tw, int span_idx, GdkRectangle *rect)
{
    const TermSpan *sp = &g_array_index(tw->spans, TermSpan, (guint)span_idx);
    PangoLayout *layout = gtk_label_get_layout(GTK_LABEL(tw->label));
    int ox = 0, oy = 0;
    gtk_label_get_layout_offsets(GTK_LABEL(tw->label), &ox, &oy);
    PangoRectangle r0 = { 0 }, r1 = { 0 };
    pango_layout_index_to_pos(layout, (int)sp->start, &r0);
    int last = sp->end > sp->start ? (int)sp->end - 1 : (int)sp->start;
    const char *txt = pango_layout_get_text(layout);
    while (last > (int)sp->start && ((unsigned char)txt[last] & 0xC0) == 0x80)
        last--;
    pango_layout_index_to_pos(layout, last, &r1);
    int x0 = r0.x;
    int x1 = r0.y == r1.y ? r1.x + r1.width : r0.x + r0.width;
    if (x1 < x0) {
        int tmp = x0;
        x0 = x1;
        x1 = tmp;
    }
    rect->x = ox + x0 / PANGO_SCALE;
    rect->y = oy + r0.y / PANGO_SCALE;
    rect->width = MAX(1, (x1 - x0) / PANGO_SCALE);
    rect->height = MAX(1, r0.height / PANGO_SCALE);
}

static void on_draw_terms(GtkDrawingArea *area, cairo_t *cr, int width, int height, gpointer data)
{
    (void)width;
    (void)height;
    TermWidget *tw = data;
    if (tw->label == NULL || tw->spans == NULL || tw->spans->len == 0
        || !gtk_widget_get_mapped(tw->label) || !gtk_widget_get_visible(tw->label))
        return;
    graphene_point_t zero = GRAPHENE_POINT_INIT(0.0f, 0.0f);
    graphene_point_t pt = GRAPHENE_POINT_INIT(0.0f, 0.0f);
    if (!gtk_widget_compute_point(tw->label, GTK_WIDGET(area), &zero, &pt))
        return;
    PangoLayout *layout = gtk_label_get_layout(GTK_LABEL(tw->label));
    int ox = 0, oy = 0;
    gtk_label_get_layout_offsets(GTK_LABEL(tw->label), &ox, &oy);
    double base_x = (double)pt.x + ox;
    double base_y = (double)pt.y + oy;

    GdkRGBA rgba;
    gtk_widget_get_color(GTK_WIDGET(area), &rgba);
    rgba.alpha *= 0.9f;
    cairo_set_source_rgba(cr, rgba.red, rgba.green, rgba.blue, rgba.alpha);
    static const double dashes[] = { 2.0, 2.0 };
    cairo_set_dash(cr, dashes, 2, 0.0);
    cairo_set_line_width(cr, 1.3);

    PangoLayoutIter *it = pango_layout_get_iter(layout);
    do {
        PangoLayoutLine *line = pango_layout_iter_get_line_readonly(it);
        int ls = line->start_index;
        int le = ls + line->length;
        double baseline = (double)pango_layout_iter_get_baseline(it) / PANGO_SCALE;
        double line_y = base_y + baseline + 2.5;
        for (guint m = 0; m < tw->spans->len; m++) {
            const TermSpan *sp = &g_array_index(tw->spans, TermSpan, m);
            int a = MAX((int)sp->start, ls);
            int b = MIN((int)sp->end, le);
            if (a >= b)
                continue;
            int x0 = 0, x1 = 0;
            pango_layout_line_index_to_x(line, a, FALSE, &x0);
            pango_layout_line_index_to_x(line, b, FALSE, &x1);
            double dx0 = base_x + (double)MIN(x0, x1) / PANGO_SCALE;
            double dx1 = base_x + (double)MAX(x0, x1) / PANGO_SCALE;
            cairo_move_to(cr, dx0, line_y);
            cairo_line_to(cr, dx1, line_y);
            cairo_stroke(cr);
        }
    } while (pango_layout_iter_next_line(it));
    pango_layout_iter_free(it);
}

static gboolean on_close_timeout(gpointer data)
{
    TermWidget *tw = data;
    tw->close_timer = 0;
    if (tw->popover != NULL && !tw->pinned && !tw->pointer_in_pop)
        gtk_popover_popdown(GTK_POPOVER(tw->popover));
    return G_SOURCE_REMOVE;
}

static void schedule_close(TermWidget *tw)
{
    if (tw->popover != NULL && tw->shown_idx >= 0 && !tw->pinned && !tw->pointer_in_pop
        && tw->close_timer == 0)
        tw->close_timer = g_timeout_add(TERM_CLOSE_MS, on_close_timeout, tw);
}

static void on_pop_enter(GtkEventControllerMotion *ctrl, double x, double y, gpointer data)
{
    (void)ctrl;
    (void)x;
    (void)y;
    TermWidget *tw = data;
    tw->pointer_in_pop = TRUE;
    clear_timer(&tw->close_timer);
}

static void on_pop_leave(GtkEventControllerMotion *ctrl, gpointer data)
{
    (void)ctrl;
    TermWidget *tw = data;
    tw->pointer_in_pop = FALSE;
    schedule_close(tw);
}

static void on_pop_closed(GtkPopover *pop, gpointer data)
{
    (void)pop;
    TermWidget *tw = data;
    tw->shown_idx = -1;
    tw->pinned = FALSE;
    tw->pointer_in_pop = FALSE;
}

static void on_label_unrealize(GtkWidget *w, gpointer data)
{
    (void)w;
    TermWidget *tw = data;
    clear_timer(&tw->hover_timer);
    clear_timer(&tw->close_timer);
    if (tw->popover != NULL) {
        gtk_widget_unparent(tw->popover);
        tw->popover = NULL;
        tw->pop_title = NULL;
        tw->pop_body = NULL;
        tw->shown_idx = -1;
        tw->pinned = FALSE;
    }
}

static void ensure_popover(TermWidget *tw)
{
    if (tw->popover != NULL)
        return;
    tw->popover = gtk_popover_new();
    gtk_widget_set_parent(tw->popover, tw->label);
    gtk_popover_set_position(GTK_POPOVER(tw->popover), GTK_POS_BOTTOM);
    gtk_popover_set_has_arrow(GTK_POPOVER(tw->popover), TRUE);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top(box, 10);
    gtk_widget_set_margin_bottom(box, 10);
    gtk_widget_set_margin_start(box, 12);
    gtk_widget_set_margin_end(box, 12);

    tw->pop_title = gtk_label_new(NULL);
    gtk_widget_add_css_class(tw->pop_title, "heading");
    gtk_label_set_xalign(GTK_LABEL(tw->pop_title), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(tw->pop_title), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(tw->pop_title), 42);
    gtk_box_append(GTK_BOX(box), tw->pop_title);

    tw->pop_body = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(tw->pop_body), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(tw->pop_body), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(tw->pop_body), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(tw->pop_body), 42);
    gtk_label_set_selectable(GTK_LABEL(tw->pop_body), TRUE);
    gtk_box_append(GTK_BOX(box), tw->pop_body);

    gtk_popover_set_child(GTK_POPOVER(tw->popover), box);

    GtkEventController *pm = gtk_event_controller_motion_new();
    g_signal_connect(pm, "enter", G_CALLBACK(on_pop_enter), tw);
    g_signal_connect(pm, "leave", G_CALLBACK(on_pop_leave), tw);
    gtk_widget_add_controller(tw->popover, pm);
    g_signal_connect(tw->popover, "closed", G_CALLBACK(on_pop_closed), tw);
}

static void show_term_popover(TermWidget *tw, int span_idx)
{
    if (span_idx < 0 || (guint)span_idx >= tw->spans->len)
        return;
    const TermSpan *sp = &g_array_index(tw->spans, TermSpan, (guint)span_idx);
    const GlossaryEntry *entry = glossary_lookup(sp->key);
    if (entry == NULL)
        return;
    ensure_popover(tw);
    gtk_label_set_text(GTK_LABEL(tw->pop_title), entry->title);
    gtk_label_set_markup(GTK_LABEL(tw->pop_body), entry->markup);
    GdkRectangle rect;
    term_rect(tw, span_idx, &rect);
    gtk_popover_set_pointing_to(GTK_POPOVER(tw->popover), &rect);
    gtk_popover_set_autohide(GTK_POPOVER(tw->popover), tw->pinned);
    tw->shown_idx = span_idx;
    gtk_popover_popup(GTK_POPOVER(tw->popover));
}

static gboolean on_hover_timeout(gpointer data)
{
    TermWidget *tw = data;
    tw->hover_timer = 0;
    if (tw->active_idx >= 0 && !tw->pinned)
        show_term_popover(tw, tw->active_idx);
    return G_SOURCE_REMOVE;
}

static void on_term_motion(GtkEventControllerMotion *ctrl, double x, double y, gpointer data)
{
    (void)ctrl;
    TermWidget *tw = data;
    int span_idx = term_at_xy(tw, x, y);
    gboolean over = span_idx >= 0;
    if (over != tw->over_term) {
        tw->over_term = over;
        gtk_widget_set_cursor_from_name(tw->label, over ? "pointer" : NULL);
    }
    if (span_idx >= 0) {
        if (span_idx == tw->shown_idx)
            clear_timer(&tw->close_timer);
        if (span_idx != tw->active_idx) {
            clear_timer(&tw->hover_timer);
            tw->active_idx = span_idx;
            if (!tw->pinned)
                tw->hover_timer = g_timeout_add(TERM_HOVER_MS, on_hover_timeout, tw);
        }
    } else {
        clear_timer(&tw->hover_timer);
        tw->active_idx = -1;
        schedule_close(tw);
    }
}

static void on_term_leave(GtkEventControllerMotion *ctrl, gpointer data)
{
    (void)ctrl;
    TermWidget *tw = data;
    if (tw->over_term) {
        tw->over_term = FALSE;
        gtk_widget_set_cursor_from_name(tw->label, NULL);
    }
    clear_timer(&tw->hover_timer);
    tw->active_idx = -1;
    schedule_close(tw);
}

static void on_term_click(GtkGestureClick *gesture, int n_press, double x, double y, gpointer data)
{
    (void)gesture;
    TermWidget *tw = data;
    if (n_press != 1)
        return;
    int sel_start = 0, sel_end = 0;
    if (gtk_label_get_selection_bounds(GTK_LABEL(tw->label), &sel_start, &sel_end))
        return;
    int span_idx = term_at_xy(tw, x, y);
    if (span_idx < 0)
        return;
    clear_timer(&tw->hover_timer);
    clear_timer(&tw->close_timer);
    tw->active_idx = span_idx;
    tw->pinned = TRUE;
    show_term_popover(tw, span_idx);
}

static void apply_term_color(TermWidget *tw)
{
    if (tw == NULL || tw->label == NULL || tw->markup_template == NULL)
        return;
    g_autoptr(GString) s = g_string_new(tw->markup_template);
    if (strstr(tw->markup_template, "<span foreground=\"@GAUDIT_TERM_COLOR@\">") != NULL) {
        g_autofree char *rep = NULL;
        if (tw->draw != NULL && gtk_widget_get_mapped(tw->draw)) {
            GdkRGBA rgba;
            gtk_widget_get_color(tw->draw, &rgba);
            unsigned red = (unsigned)CLAMP((int)(rgba.red * 255.0f + 0.5f), 0, 255);
            unsigned green = (unsigned)CLAMP((int)(rgba.green * 255.0f + 0.5f), 0, 255);
            unsigned blue = (unsigned)CLAMP((int)(rgba.blue * 255.0f + 0.5f), 0, 255);
            rep = g_strdup_printf("<span foreground=\"#%02x%02x%02x\">", red, green, blue);
        } else {
            rep = g_strdup("<span foreground=\"#3584e4\">");
        }
        g_string_replace(s, "<span foreground=\"@GAUDIT_TERM_COLOR@\">", rep, 0);
    }
    gtk_label_set_markup(GTK_LABEL(tw->label), s->str);
    if (tw->draw != NULL)
        gtk_widget_queue_draw(tw->draw);
}

static void on_draw_map(GtkWidget *draw, gpointer data)
{
    (void)draw;
    apply_term_color((TermWidget *)data);
}

static void on_theme_changed(GtkWidget *label)
{
    TermWidget *tw = g_object_get_data(G_OBJECT(label), "gaudit-terms");
    apply_term_color(tw);
}

static void attach_term_widget(GtkWidget *label, GtkWidget *overlay, GArray *spans,
                               const char *markup_template)
{
    TermWidget *tw = g_object_get_data(G_OBJECT(label), "gaudit-terms");
    if (tw == NULL) {
        tw = g_new0(TermWidget, 1);
        tw->label = label;
        tw->active_idx = -1;
        tw->shown_idx = -1;
        g_object_set_data_full(G_OBJECT(label), "gaudit-terms", tw, term_widget_free);
        g_signal_connect(label, "unrealize", G_CALLBACK(on_label_unrealize), tw);
        gtk_widget_set_can_target(label, TRUE);

        GtkEventController *motion = gtk_event_controller_motion_new();
        g_signal_connect(motion, "motion", G_CALLBACK(on_term_motion), tw);
        g_signal_connect(motion, "leave", G_CALLBACK(on_term_leave), tw);
        gtk_widget_add_controller(label, motion);

        GtkGesture *click = gtk_gesture_click_new();
        gtk_gesture_single_set_button(GTK_GESTURE_SINGLE(click), GDK_BUTTON_PRIMARY);
        g_signal_connect(click, "released", G_CALLBACK(on_term_click), tw);
        gtk_widget_add_controller(label, GTK_EVENT_CONTROLLER(click));

        GtkWidget *draw = gtk_drawing_area_new();
        tw->draw = draw;
        g_object_add_weak_pointer(G_OBJECT(draw), (gpointer *)&tw->draw);
        gtk_widget_add_css_class(draw, "accent");
        gtk_widget_set_can_target(draw, FALSE);
        gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(draw), on_draw_terms, tw, NULL);
        g_signal_connect(draw, "map", G_CALLBACK(on_draw_map), tw);
        AdwStyleManager *sm = adw_style_manager_get_default();
        g_signal_connect_object(sm, "notify::dark", G_CALLBACK(on_theme_changed), label,
                                G_CONNECT_SWAPPED);
        g_signal_connect_object(sm, "notify::high-contrast", G_CALLBACK(on_theme_changed), label,
                                G_CONNECT_SWAPPED);
#if ADW_CHECK_VERSION(1, 6, 0)
        g_signal_connect_object(sm, "notify::accent-color", G_CALLBACK(on_theme_changed), label,
                                G_CONNECT_SWAPPED);
#endif
        gtk_overlay_add_overlay(GTK_OVERLAY(overlay), draw);
    } else {
        clear_timer(&tw->hover_timer);
        clear_timer(&tw->close_timer);
        if (tw->popover != NULL)
            gtk_popover_popdown(GTK_POPOVER(tw->popover));
        tw->active_idx = -1;
        tw->shown_idx = -1;
        tw->pinned = FALSE;
        if (tw->over_term) {
            tw->over_term = FALSE;
            gtk_widget_set_cursor_from_name(label, NULL);
        }
    }
    g_clear_pointer(&tw->spans, g_array_unref);
    if (spans != NULL && spans->len > 0)
        tw->spans = g_array_ref(spans);
    g_free(tw->markup_template);
    tw->markup_template = g_strdup(markup_template);
    apply_term_color(tw);
}

static GtkWidget *wrap_term_label(GtkWidget *label, GArray *spans, const char *markup_template)
{
    GtkWidget *overlay = gtk_overlay_new();
    g_object_set_data(G_OBJECT(overlay), "gaudit-term-overlay", GINT_TO_POINTER(1));
    gtk_overlay_set_child(GTK_OVERLAY(overlay), label);
    attach_term_widget(label, overlay, spans, markup_template);
    return overlay;
}

static gboolean valid_term_key(const char *s, gsize len)
{
    if (len == 0)
        return FALSE;
    for (gsize i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return FALSE;
    }
    return TRUE;
}

static gboolean match_term_marker(const char *start, const char **out_label_end, char **out_key,
                                  const char **out_after)
{
    const char *label = start + 2;
    const char *sep = strstr(label, "|Glossary#");
    if (sep == NULL || sep == label)
        return FALSE;
    for (const char *q = label; q < sep; q++) {
        if (*q == '\n' || *q == '\r')
            return FALSE;
        if (q[0] == ']' && q[1] == ']')
            return FALSE;
    }
    const char *key = sep + strlen("|Glossary#");
    const char *close = strstr(key, "]]");
    if (close == NULL)
        return FALSE;
    gsize key_len = (gsize)(close - key);
    if (!valid_term_key(key, key_len))
        return FALSE;
    if (!g_utf8_validate(label, (gssize)(sep - label), NULL))
        return FALSE;
    *out_label_end = sep;
    *out_key = g_strndup(key, key_len);
    *out_after = close + 2;
    return TRUE;
}

static void parse_term_text(const char *text, const char *suffix_markup, GArray *spans,
                            GString *markup, GString *plain)
{
    const char *p = text != NULL ? text : "";
    while (*p != '\0') {
        const char *open = strstr(p, "[[");
        if (open == NULL) {
            g_autofree char *esc = g_markup_escape_text(p, -1);
            g_string_append(markup, esc);
            g_string_append(plain, p);
            break;
        }
        if (open > p) {
            g_autofree char *esc = g_markup_escape_text(p, (gssize)(open - p));
            g_string_append(markup, esc);
            g_string_append_len(plain, p, (gssize)(open - p));
        }
        const char *label_end = NULL, *after = NULL;
        g_autofree char *key = NULL;
        if (!match_term_marker(open, &label_end, &key, &after)) {
            g_autofree char *esc = g_markup_escape_text(open, 2);
            g_string_append(markup, esc);
            g_string_append_len(plain, open, 2);
            p = open + 2;
            continue;
        }
        const char *label = open + 2;
        gsize label_len = (gsize)(label_end - label);
        g_autofree char *esc = g_markup_escape_text(label, (gssize)label_len);
        const GlossaryEntry *entry = spans != NULL ? glossary_lookup(key) : NULL;
        if (entry != NULL) {
            TermSpan sp = {
                .start = plain->len,
                .end = plain->len + label_len,
                .key = g_steal_pointer(&key),
            };
            g_array_append_val(spans, sp);
            g_string_append(markup, "<span foreground=\"@GAUDIT_TERM_COLOR@\">");
            g_string_append(markup, esc);
            g_string_append(markup, "</span>");
        } else {
            g_string_append(markup, esc);
        }
        g_string_append_len(plain, label, (gssize)label_len);
        p = after;
    }
    if (suffix_markup != NULL && suffix_markup[0] != '\0') {
        if (plain->len > 0)
            g_string_append_c(markup, ' ');
        g_string_append(markup, suffix_markup);
    }
}

static GtkWidget *find_label_with_text(GtkWidget *w, const char *text)
{
    if (w == NULL || GTK_IS_LIST_BOX(w) || GTK_IS_BUTTON(w))
        return NULL;
    if (GTK_IS_LABEL(w) && g_strcmp0(gtk_label_get_text(GTK_LABEL(w)), text) == 0)
        return w;
    for (GtkWidget *c = gtk_widget_get_first_child(w); c != NULL; c = gtk_widget_get_next_sibling(c)) {
        GtkWidget *found = find_label_with_text(c, text);
        if (found != NULL)
            return found;
    }
    return NULL;
}

static GtkWidget *find_group_desc_label(AdwPreferencesGroup *group, const char *restore_markup)
{
    GtkWidget *desc = g_object_get_data(G_OBJECT(group), "gaudit-desc-label");
    if (desc != NULL)
        return desc;
    static const char *const probe = "__gaudit_desc_probe__";
    adw_preferences_group_set_description(group, probe);
    desc = find_label_with_text(GTK_WIDGET(group), probe);
    adw_preferences_group_set_description(group, restore_markup);
    if (desc != NULL)
        g_object_set_data(G_OBJECT(group), "gaudit-desc-label", desc);
    return desc;
}

static GtkWidget *ensure_term_overlay(GtkWidget *container)
{
    GtkWidget *parent = gtk_widget_get_parent(container);
    if (parent != NULL && GTK_IS_OVERLAY(parent)
        && g_object_get_data(G_OBJECT(parent), "gaudit-term-overlay") != NULL)
        return parent;
    if (parent == NULL || !GTK_IS_BOX(parent))
        return NULL;
    GtkWidget *prev = gtk_widget_get_prev_sibling(container);
    GtkWidget *overlay = gtk_overlay_new();
    g_object_set_data(G_OBJECT(overlay), "gaudit-term-overlay", GINT_TO_POINTER(1));
    g_object_ref(container);
    gtk_box_remove(GTK_BOX(parent), container);
    gtk_overlay_set_child(GTK_OVERLAY(overlay), container);
    g_object_unref(container);
    gtk_box_insert_child_after(GTK_BOX(parent), overlay, prev);
    return overlay;
}

void gaudit_help_set_terms(GtkWidget *target, const char *text, const char *suffix_markup)
{
    if (target == NULL || (!GTK_IS_LABEL(target) && !ADW_IS_PREFERENCES_GROUP(target)))
        return;
    g_autoptr(GArray) spans = g_array_new(FALSE, FALSE, sizeof(TermSpan));
    g_array_set_clear_func(spans, term_span_clear);
    g_autoptr(GString) markup = g_string_new(NULL);
    g_autoptr(GString) plain = g_string_new(NULL);
    parse_term_text(text, suffix_markup, spans, markup, plain);

    gboolean has_suffix = suffix_markup != NULL && suffix_markup[0] != '\0';
    g_autoptr(GString) init_m = g_string_new(markup->str);
    if (spans->len > 0)
        g_string_replace(init_m, "<span foreground=\"@GAUDIT_TERM_COLOR@\">",
                         "<span foreground=\"#3584e4\">", 0);

    if (ADW_IS_PREFERENCES_GROUP(target)) {
        AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(target);
        adw_preferences_group_set_description(group, init_m->str);
        GtkWidget *existing_desc = g_object_get_data(G_OBJECT(group), "gaudit-desc-label");
        if (spans->len == 0 && existing_desc == NULL)
            return;
        GtkWidget *desc = find_group_desc_label(group, init_m->str);
        if (desc == NULL)
            return;
        TermWidget *old_tw = g_object_get_data(G_OBJECT(desc), "gaudit-terms");
        if (spans->len == 0 && old_tw == NULL)
            return;
        GtkWidget *overlay = ensure_term_overlay(target);
        if (overlay != NULL)
            attach_term_widget(desc, overlay, spans, markup->str);
        return;
    }

    TermWidget *old_tw = g_object_get_data(G_OBJECT(target), "gaudit-terms");
    if (spans->len == 0 && old_tw == NULL) {
        if (has_suffix)
            gtk_label_set_markup(GTK_LABEL(target), markup->str);
        else
            gtk_label_set_text(GTK_LABEL(target), plain->str);
        return;
    }
    GtkWidget *overlay = ensure_term_overlay(target);
    if (overlay != NULL)
        attach_term_widget(target, overlay, spans, markup->str);
    else
        gtk_label_set_markup(GTK_LABEL(target), init_m->str);
}

/* --- Reading a page ------------------------------------------------------------- */

typedef struct {
    GtkWidget *box;          /* the page's blocks */
    GString *markup;         /* the block being made */
    GString *plain;          /* plain text matching markup, for term byte offsets */
    GArray *terms;           /* TermSpan in the current block */
    GtkWidget *grid;         /* the table being made, or NULL */
    int row, col;
    gboolean head;
    char kind[8];
    int depth, n;
    GString *code;           /* a code block's lines */
    AdwPreferencesGroup *links;
    char title[256];
    int blocks, n_links, got_blocks, got_links;
} Reader;

static GtkWidget *text_label(const char *markup)
{
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(label), markup);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    g_signal_connect(label, "activate-link", G_CALLBACK(on_activate_link), NULL);
    g_object_set_data(G_OBJECT(label), "gaudit-help-links", GINT_TO_POINTER(1));
    return label;
}

/* The block made so far, as a widget. */
static void flush(Reader *r)
{
    if (r->code != NULL) {
        GtkWidget *label = gtk_label_new(r->code->str);
        gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
        gtk_label_set_selectable(GTK_LABEL(label), TRUE);
        gtk_label_set_wrap(GTK_LABEL(label), TRUE);
        gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_CHAR);
        gtk_widget_add_css_class(label, "monospace");
        /* Commands read left to right in every language. */
        gtk_widget_set_direction(label, GTK_TEXT_DIR_LTR);
        GtkWidget *frame = gtk_frame_new(NULL);
        gtk_widget_add_css_class(frame, "view");
        gtk_widget_set_margin_top(label, 6);
        gtk_widget_set_margin_bottom(label, 6);
        gtk_widget_set_margin_start(label, 9);
        gtk_widget_set_margin_end(label, 9);
        gtk_frame_set_child(GTK_FRAME(frame), label);
        gtk_box_append(GTK_BOX(r->box), frame);
        g_string_free(r->code, TRUE);
        r->code = NULL;
        return;
    }
    if (r->markup == NULL)
        return;
    GtkWidget *text_w;
    if (r->terms != NULL && r->terms->len > 0) {
        g_autoptr(GString) init_m = g_string_new(r->markup->str);
        g_string_replace(init_m, "<span foreground=\"@GAUDIT_TERM_COLOR@\">",
                         "<span foreground=\"#3584e4\">", 0);
        text_w = wrap_term_label(text_label(init_m->str), r->terms, r->markup->str);
    } else {
        text_w = text_label(r->markup->str);
    }
    if (r->grid != NULL) {
        if (r->head)
            gtk_widget_add_css_class(text_w, "heading");
        gtk_grid_attach(GTK_GRID(r->grid), text_w, r->col, r->row, 1, 1);
    } else if (strcmp(r->kind, "h2") == 0 || strcmp(r->kind, "h3") == 0) {
        gtk_widget_add_css_class(text_w, strcmp(r->kind, "h2") == 0 ? "title-3" : "heading");
        gtk_widget_set_margin_top(text_w, 12);
        gtk_box_append(GTK_BOX(r->box), text_w);
    } else if (strcmp(r->kind, "li") == 0 || strcmp(r->kind, "ol") == 0) {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_widget_set_margin_start(row, 12 + 18 * (r->depth > 1 ? 1 : 0));
        g_autofree char *mark = strcmp(r->kind, "ol") == 0 ? g_strdup_printf("%d.", r->n) : g_strdup("•");
        GtkWidget *bullet = gtk_label_new(mark);
        gtk_widget_set_valign(bullet, GTK_ALIGN_START);
        gtk_box_append(GTK_BOX(row), bullet);
        gtk_widget_set_hexpand(text_w, TRUE);
        gtk_box_append(GTK_BOX(row), text_w);
        gtk_box_append(GTK_BOX(r->box), row);
    } else {
        gtk_box_append(GTK_BOX(r->box), text_w);
    }
    g_string_free(r->markup, TRUE);
    r->markup = NULL;
    if (r->plain != NULL) {
        g_string_free(r->plain, TRUE);
        r->plain = NULL;
    }
    g_clear_pointer(&r->terms, g_array_unref);
}

/* One run of text, escaped, in markup. */
static gboolean add_run(Reader *r, const char *kind, const char *text, const char *to, long long ref)
{
    if (r->markup == NULL || r->plain == NULL || !valid_text(text))
        return FALSE;
    gsize start = r->plain->len;
    g_string_append(r->plain, text);
    g_autofree char *t = g_markup_escape_text(text, -1);
    if (strcmp(kind, "t") == 0)
        g_string_append(r->markup, t);
    else if (strcmp(kind, "b") == 0)
        g_string_append_printf(r->markup, "<b>%s</b>", t);
    else if (strcmp(kind, "i") == 0)
        g_string_append_printf(r->markup, "<i>%s</i>", t);
    else if (strcmp(kind, "bi") == 0)
        g_string_append_printf(r->markup, "<b><i>%s</i></b>", t);
    else if (strcmp(kind, "c") == 0)
        g_string_append_printf(r->markup, "<tt>%s</tt>", t);
    else if (strcmp(kind, "page") == 0) {
        if (!plain_name(to))
            return FALSE;
        /* A page the help does not have is plain text, never a dead link. */
        if (gaudit_help_has(to))
            g_string_append_printf(r->markup, "<a href=\"" HELP_SCHEME "%s\">%s</a>", to, t);
        else
            g_string_append(r->markup, t);
    } else if (strcmp(kind, "term") == 0) {
        if (!plain_name(to))
            return FALSE;
        if (glossary_lookup(to) != NULL && r->plain->len > start) {
            g_string_append_printf(r->markup,
                                   "<span foreground=\"@GAUDIT_TERM_COLOR@\">%s</span>", t);
            if (r->terms == NULL) {
                r->terms = g_array_new(FALSE, FALSE, sizeof(TermSpan));
                g_array_set_clear_func(r->terms, term_span_clear);
            }
            if (r->terms->len > 0) {
                TermSpan *prev = &g_array_index(r->terms, TermSpan, r->terms->len - 1);
                if (prev->end == start && strcmp(prev->key, to) == 0) {
                    prev->end = r->plain->len;
                    return TRUE;
                }
            }
            TermSpan sp = { .start = start, .end = r->plain->len, .key = g_strdup(to) };
            g_array_append_val(r->terms, sp);
        } else {
            g_string_append(r->markup, t);
        }
    } else if (strcmp(kind, "ext") == 0) {
        if (ref < 1)
            return FALSE;
        /* The link itself is in the block at the page's end. */
        g_string_append_printf(r->plain, "[%lld]", ref);
        g_string_append_printf(r->markup, "%s<sup>[%lld]</sup>", t, ref);
    } else {
        return FALSE;
    }
    return TRUE;
}

static void on_link_row(AdwActionRow *row, gpointer data)
{
    (void)data;
    const char *uri = g_object_get_data(G_OBJECT(row), "gaudit-uri");
    if (uri != NULL)
        launch(GTK_WIDGET(row), uri);
}

static gboolean add_link(Reader *r, long long ref, const char *text, const char *url)
{
    if (!valid_text(text) || !valid_text(url)
        || !(g_str_has_prefix(url, "https://") || g_str_has_prefix(url, "http://")))
        return FALSE;
    if (r->links == NULL) {
        r->links = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
        adw_preferences_group_set_title(r->links, _("Links Out of the Help"));
        adw_preferences_group_set_description(r->links, _("These open in your browser."));
    }
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    g_autofree char *title = g_strdup_printf("[%lld] %s", ref, text);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    g_autoptr(GUri) uri = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), uri != NULL && g_uri_get_host(uri) != NULL
                                                         ? g_uri_get_host(uri) : url);
    GtkWidget *icon = gtk_image_new_from_icon_name(gtk_widget_get_default_direction() == GTK_TEXT_DIR_RTL
                                                       ? "gaudit-external-link-rtl-symbolic"
                                                       : "gaudit-external-link-symbolic");
    gtk_widget_set_tooltip_text(icon, _("Opens in your browser"));
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), icon);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
    g_object_set_data_full(G_OBJECT(row), "gaudit-uri", g_strdup(url), g_free);
    gtk_widget_set_tooltip_text(row, url);
    g_signal_connect(row, "activated", G_CALLBACK(on_link_row), NULL);
    adw_preferences_group_add(r->links, row);
    r->got_links++;
    return TRUE;
}

/* One line, strictly; FALSE stops the page. */
/* A picture where the wiki has it, checked as the pages are, what it
 * shows as its text for a screen reader. One that is not as the program
 * was built with is left out, and the page shown without it. */
#define PICTURE_MAX (4 * 1024 * 1024)

static GtkSizeRequestMode picture_request_mode(GtkWidget *widget)
{
    (void)widget;
    return GTK_SIZE_REQUEST_HEIGHT_FOR_WIDTH;
}

/* As wide as the space it gets, at most the picture's own width; as high
 * as its shape takes at that width. */
static void picture_measure(GtkWidget *widget, GtkOrientation orientation, int for_size, int *minimum,
                            int *natural, int *minimum_baseline, int *natural_baseline)
{
    int ratio = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(widget), "gaudit-ratio"));
    int width = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(widget), "gaudit-width"));
    *minimum_baseline = *natural_baseline = -1;
    if (orientation == GTK_ORIENTATION_HORIZONTAL) {
        *minimum = 0;
        *natural = width;
    } else {
        int w = for_size >= 0 ? MIN(for_size, width) : width;
        *minimum = *natural = (int)((gint64)w * ratio / 10000);
    }
}

static void picture_allocate(GtkWidget *widget, int width, int height, int baseline)
{
    GtkWidget *child = gtk_widget_get_first_child(widget);
    if (child != NULL)
        gtk_widget_allocate(child, width, height, baseline, NULL);
}
static void add_picture(Reader *r, const char *name, const char *alt)
{
    const GauditHelpDigest *d = picture_digest(name);
    gsize len = 0;
    char *bytes = d != NULL ? read_checked(d, PICTURE_MAX, &len) : NULL;
    if (bytes == NULL)
        return;
    g_autoptr(GBytes) data = g_bytes_new_take(bytes, len);
    g_autoptr(GError) error = NULL;
    g_autoptr(GdkTexture) texture = gdk_texture_new_from_bytes(data, &error);
    if (texture == NULL) {
        g_debug("help: images/%s: %s", name, error != NULL ? error->message : "not a picture");
        return;
    }
    GtkWidget *picture = gtk_picture_new_for_paintable(GDK_PAINTABLE(texture));
    gtk_picture_set_can_shrink(GTK_PICTURE(picture), TRUE);
    gtk_picture_set_content_fit(GTK_PICTURE(picture), GTK_CONTENT_FIT_CONTAIN);
    gtk_picture_set_alternative_text(GTK_PICTURE(picture), alt);
    /* A scrolled page gives its content no more than its least height, and
     * a picture that may shrink asks for none: so the frame asks for the
     * height the picture's shape takes at the width it gets. */
    GtkWidget *frame = adw_bin_new();
    gtk_widget_set_layout_manager(frame, gtk_custom_layout_new(picture_request_mode, picture_measure,
                                                               picture_allocate));
    g_object_set_data(G_OBJECT(frame), "gaudit-ratio",
                      GINT_TO_POINTER(gdk_texture_get_height(texture) * 10000 / MAX(1, gdk_texture_get_width(texture))));
    g_object_set_data(G_OBJECT(frame), "gaudit-width", GINT_TO_POINTER(gdk_texture_get_width(texture)));
    adw_bin_set_child(ADW_BIN(frame), picture);
    gtk_widget_add_css_class(frame, "card");
    gtk_widget_set_overflow(frame, GTK_OVERFLOW_HIDDEN);
    gtk_box_append(GTK_BOX(r->box), frame);
}

static gboolean read_line(Reader *r, const char *line)
{
    long long depth, n, ref, blocks, links;
    /* Texts at most as long as the strict reader takes (255 bytes). */
    char key[96], kind[8], text[256], to[96], url[256], name[96], title[256];
    const gaudit_sexpr_field page_f[] = {
        { .key = "name", .text = name, .text_len = sizeof name },
        { .key = "title", .text = title, .text_len = sizeof title },
    };
    const gaudit_sexpr_field term_f[] = { { .key = "key", .text = key, .text_len = sizeof key } };
    const gaudit_sexpr_field block_f[] = {
        { .key = "kind", .text = kind, .text_len = sizeof kind },
        { .key = "depth", .value = &depth, .max = 3 },
        { .key = "n", .value = &n, .max = 100000 },
    };
    const gaudit_sexpr_field run_f[] = {
        { .key = "kind", .text = kind, .text_len = sizeof kind },
        { .key = "text", .text = text, .text_len = sizeof text },
        { .key = "to", .text = to, .text_len = sizeof to },
        { .key = "ref", .value = &ref, .max = 1000 },
    };
    const gaudit_sexpr_field cell_f[] = { { .key = "n", .value = &n, .max = 31 } };
    const gaudit_sexpr_field code_f[] = { { .key = "text", .text = text, .text_len = sizeof text } };
    const gaudit_sexpr_field link_f[] = {
        { .key = "ref", .value = &ref, .max = 1000 },
        { .key = "text", .text = text, .text_len = sizeof text },
        { .key = "url", .text = url, .text_len = sizeof url },
    };
    char file[64];
    const gaudit_sexpr_field picture_f[] = {
        { .key = "file", .text = file, .text_len = sizeof file },
        { .key = "alt", .text = text, .text_len = sizeof text },
    };
    const gaudit_sexpr_field end_f[] = {
        { .key = "blocks", .value = &blocks, .max = 100000 },
        { .key = "links", .value = &links, .max = 1000 },
    };
    if (gaudit_sexpr_parse(line, "help-page", page_f, 2) == 0) {
        if (r->title[0] != '\0' || !valid_text(title))
            return FALSE;
        g_strlcpy(r->title, title, sizeof r->title);
        return TRUE;
    }
    if (r->title[0] == '\0')
        return FALSE;  /* the head comes first */
    if (gaudit_sexpr_parse(line, "term", term_f, 1) == 0)
        return plain_name(key);
    if (gaudit_sexpr_parse(line, "block", block_f, 3) == 0) {
        static const char *const kinds[] = { "h2", "h3", "p", "li", "ol", "code", "head", "row", NULL };
        if (!g_strv_contains(kinds, kind))
            return FALSE;
        flush(r);
        gboolean table = strcmp(kind, "head") == 0 || strcmp(kind, "row") == 0;
        if (table) {
            if (r->grid == NULL) {
                r->grid = gtk_grid_new();
                gtk_grid_set_column_spacing(GTK_GRID(r->grid), 18);
                gtk_grid_set_row_spacing(GTK_GRID(r->grid), 6);
                GtkWidget *scroll = gtk_scrolled_window_new();
                gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_AUTOMATIC, GTK_POLICY_NEVER);
                gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll), TRUE);
                gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), r->grid);
                gtk_box_append(GTK_BOX(r->box), scroll);
                r->row = -1;
            }
            r->row++;
            r->col = -1;
            r->head = strcmp(kind, "head") == 0;
        } else {
            r->grid = NULL;
        }
        g_strlcpy(r->kind, kind, sizeof r->kind);
        r->depth = (int)depth;
        r->n = (int)n;
        if (strcmp(kind, "code") == 0) {
            r->code = g_string_new(NULL);
        } else if (!table) {
            r->markup = g_string_new(NULL);
            r->plain = g_string_new(NULL);
        }
        r->got_blocks++;
        return TRUE;
    }
    if (gaudit_sexpr_parse(line, "cell", cell_f, 1) == 0) {
        if (r->grid == NULL)
            return FALSE;
        flush(r);
        r->col = (int)n;
        r->markup = g_string_new(NULL);
        r->plain = g_string_new(NULL);
        return TRUE;
    }
    if (gaudit_sexpr_parse(line, "run", run_f, 4) == 0)
        return add_run(r, kind, text, to, ref);
    if (gaudit_sexpr_parse(line, "code", code_f, 1) == 0) {
        if (r->code == NULL || !valid_text(text))
            return FALSE;
        if (r->code->len > 0)
            g_string_append_c(r->code, '\n');
        g_string_append(r->code, text);
        return TRUE;
    }
    if (gaudit_sexpr_parse(line, "link", link_f, 3) == 0) {
        flush(r);
        r->grid = NULL;
        return add_link(r, ref, text, url);
    }
    if (gaudit_sexpr_parse(line, "picture", picture_f, 2) == 0) {
        if (!valid_text(text))
            return FALSE;
        flush(r);
        r->grid = NULL;
        add_picture(r, file, text);
        return TRUE;
    }
    if (gaudit_sexpr_parse(line, "help-end", end_f, 2) == 0) {
        flush(r);
        r->blocks = (int)blocks;
        r->n_links = (int)links;
        return r->got_blocks == r->blocks && r->got_links == r->n_links;
    }
    return FALSE;
}

/* The version line: which version of the wiki the help is, and a link to
 * the page on the wiki, where the newest is. */
static GtkWidget *version_line(const char *page)
{
    const GauditHelpDigest *v = NULL;
    g_autofree char *want = g_strdup_printf("%s/version", gaudit_help_lang);
    for (const GauditHelpDigest *d = gaudit_help_digests; d->file != NULL; d++)
        if (strcmp(d->file, want) == 0)
            v = d;
    gsize len = 0;
    g_autofree char *text = v != NULL ? read_checked(v, HELP_MAX, &len) : NULL;
    char lang[16], commit[64], date[32];
    long long pages;
    const gaudit_sexpr_field f[] = {
        { .key = "lang", .text = lang, .text_len = sizeof lang },
        { .key = "commit", .text = commit, .text_len = sizeof commit },
        { .key = "date", .text = date, .text_len = sizeof date },
        { .key = "pages", .value = &pages, .max = 1000 },
    };
    g_autofree char *said = NULL;
    if (text != NULL) {
        char *nl = strchr(text, '\n');
        if (nl != NULL)
            *nl = '\0';
    }
    if (text != NULL && gaudit_sexpr_parse(text, "help-version", f, 4) == 0 && valid_text(commit)
        && valid_text(date) && commit[0] != '\0')
        /* Translators: %s is a date (2026-12-16), %s a version of the wiki (57cdcb7). */
        said = g_strdup_printf(_("This help is the wiki as of %s (%s)."), date, commit);
    else
        /* Translators: %s is the program's version, e.g. 0.1.0. */
        said = g_strdup_printf(_("This help is the wiki as it was for version %s."), GAUDIT_VERSION);
    g_autofree char *uri = g_strdup_printf("%s/wiki/%s", GAUDIT_WEBSITE, page);
    g_autofree char *esc = g_markup_escape_text(said, -1);
    g_autofree char *more = g_markup_escape_text(_("The newest is on the wiki"), -1);
    g_autofree char *markup = NULL;
    /* Then the Glossary and the Principles, each where the help has it and
     * it is not the page itself. */
    GString *line = g_string_new(NULL);
    g_string_append_printf(line, "%s <a href=\"%s\">%s</a>", esc, uri, more);
    static const struct { const char *page, *title; } also[] = {
        { "Glossary", N_("Glossary") },
        { "Principles", N_("Principles") },
    };
    for (gsize k = 0; k < G_N_ELEMENTS(also); k++)
        if (strcmp(page, also[k].page) != 0 && gaudit_help_has(also[k].page)) {
            g_autofree char *t = g_markup_escape_text(_(also[k].title), -1);
            g_string_append_printf(line, " · <a href=\"" HELP_SCHEME "%s\">%s</a>", also[k].page, t);
        }
    markup = g_string_free(line, FALSE);
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(label), markup);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_widget_add_css_class(label, "dim-label");
    gtk_widget_add_css_class(label, "caption");
    gtk_widget_set_tooltip_text(label, _("The wiki opens in your browser"));
    g_signal_connect(label, "activate-link", G_CALLBACK(on_activate_link), NULL);
    return label;
}

AdwNavigationPage *gaudit_help_page_new(const char *page)
{
    const GauditHelpDigest *d = digest_for(page);
    if (d == NULL)
        g_debug("help: no page %s", page != NULL ? page : "(none)");
    gsize len = 0;
    g_autofree char *text = d != NULL ? read_checked(d, HELP_MAX, &len) : NULL;
    if (text == NULL)
        return NULL;
    Reader r = { 0 };
    r.box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    g_object_ref_sink(r.box);
    gboolean ok = TRUE, ended = FALSE;
    int at = 0;
    for (char *line = text, *next; ok && line != NULL && *line != '\0'; line = next) {
        next = strchr(line, '\n');
        if (next != NULL)
            *next++ = '\0';
        at++;
        if (ended || strlen(line) >= LINE_MAX_LEN) {
            ok = FALSE;
            break;
        }
        ok = read_line(&r, line);
        ended = g_str_has_prefix(line, "(help-end ");
    }
    if (!ok || !ended) {
        g_debug("help: %s: not read, at line %d, which is not as it should be", page, at);
        flush(&r);
        if (r.links != NULL)
            g_object_unref(g_object_ref_sink(r.links));
        g_object_unref(r.box);
        return NULL;
    }
    /* As every page of the program: a status page from the top, the
     * shield and the title as a report's have them, so neither moves when
     * the user goes between them. The shield is the help's own, the
     * exclamation mark, so it is plain the page only explains and changes
     * nothing. */
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    adw_status_page_set_icon_name(status, "gaudit-status-info-symbolic");
    adw_status_page_set_title(status, r.title);
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    gtk_box_append(GTK_BOX(content), r.box);
    g_object_unref(r.box);
    if (r.links != NULL)
        gtk_box_append(GTK_BOX(content), GTK_WIDGET(r.links));
    gtk_box_append(GTK_BOX(content), version_line(page));
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), content);
    adw_status_page_set_child(status, clamp);
    GtkWidget *scroll = GTK_WIDGET(status);
    /* Translators: the content's title on a page of the help, "Help › <page>". */
    g_autofree char *title = g_strdup_printf(_("%s › %s"), _("Help"), r.title);
    AdwNavigationPage *nav = gaudit_page_wrap(scroll, title, "help");
    g_object_set_data(G_OBJECT(nav), "gaudit-titled", GINT_TO_POINTER(1));
    gaudit_window_page_from_help(nav, page);
    return nav;
}
