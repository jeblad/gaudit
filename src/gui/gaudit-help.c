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
static char *read_checked(const GauditHelpDigest *d, gsize *len)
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
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= HELP_MAX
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

/* --- Reading a page ------------------------------------------------------------- */

typedef struct {
    GtkWidget *box;          /* the page's blocks */
    GString *markup;         /* the block being made */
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
    if (r->grid != NULL) {
        GtkWidget *cell = text_label(r->markup->str);
        if (r->head)
            gtk_widget_add_css_class(cell, "heading");
        gtk_grid_attach(GTK_GRID(r->grid), cell, r->col, r->row, 1, 1);
    } else if (strcmp(r->kind, "h2") == 0 || strcmp(r->kind, "h3") == 0) {
        GtkWidget *label = text_label(r->markup->str);
        gtk_widget_add_css_class(label, strcmp(r->kind, "h2") == 0 ? "title-3" : "heading");
        gtk_widget_set_margin_top(label, 12);
        gtk_box_append(GTK_BOX(r->box), label);
    } else if (strcmp(r->kind, "li") == 0 || strcmp(r->kind, "ol") == 0) {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_widget_set_margin_start(row, 12 + 18 * (r->depth > 1 ? 1 : 0));
        g_autofree char *mark = strcmp(r->kind, "ol") == 0 ? g_strdup_printf("%d.", r->n) : g_strdup("•");
        GtkWidget *bullet = gtk_label_new(mark);
        gtk_widget_set_valign(bullet, GTK_ALIGN_START);
        gtk_box_append(GTK_BOX(row), bullet);
        GtkWidget *label = text_label(r->markup->str);
        gtk_widget_set_hexpand(label, TRUE);
        gtk_box_append(GTK_BOX(row), label);
        gtk_box_append(GTK_BOX(r->box), row);
    } else {
        gtk_box_append(GTK_BOX(r->box), text_label(r->markup->str));
    }
    g_string_free(r->markup, TRUE);
    r->markup = NULL;
}

static gboolean valid_text(const char *s)
{
    return g_utf8_validate(s, -1, NULL);
}

/* One run of text, escaped, in markup. */
static gboolean add_run(Reader *r, const char *kind, const char *text, const char *to, long long ref)
{
    if (r->markup == NULL || !valid_text(text))
        return FALSE;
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
    } else if (strcmp(kind, "ext") == 0) {
        if (ref < 1)
            return FALSE;
        /* The link itself is in the block at the page's end. */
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
static gboolean read_line(Reader *r, const char *line)
{
    long long depth, n, ref, blocks, links;
    /* Texts at most as long as the strict reader takes (255 bytes). */
    char kind[8], text[256], to[96], url[256], name[96], title[256];
    const gaudit_sexpr_field page_f[] = {
        { .key = "name", .text = name, .text_len = sizeof name },
        { .key = "title", .text = title, .text_len = sizeof title },
    };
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
        if (strcmp(kind, "code") == 0)
            r->code = g_string_new(NULL);
        else if (!table)
            r->markup = g_string_new(NULL);
        r->got_blocks++;
        return TRUE;
    }
    if (gaudit_sexpr_parse(line, "cell", cell_f, 1) == 0) {
        if (r->grid == NULL)
            return FALSE;
        flush(r);
        r->col = (int)n;
        r->markup = g_string_new(NULL);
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
    g_autofree char *text = v != NULL ? read_checked(v, &len) : NULL;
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
    g_autofree char *markup = g_strdup_printf("%s <a href=\"%s\">%s</a>", esc, uri, more);
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(label), markup);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_widget_add_css_class(label, "dim-label");
    gtk_widget_add_css_class(label, "caption");
    gtk_widget_set_tooltip_text(label, _("The wiki opens in your browser"));
    return label;
}

AdwNavigationPage *gaudit_help_page_new(const char *page)
{
    const GauditHelpDigest *d = digest_for(page);
    if (d == NULL)
        g_debug("help: no page %s", page != NULL ? page : "(none)");
    gsize len = 0;
    g_autofree char *text = d != NULL ? read_checked(d, &len) : NULL;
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
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    gtk_widget_set_margin_top(content, 24);
    gtk_widget_set_margin_bottom(content, 24);
    gtk_widget_set_margin_start(content, 12);
    gtk_widget_set_margin_end(content, 12);
    GtkWidget *heading = gtk_label_new(r.title);
    gtk_label_set_wrap(GTK_LABEL(heading), TRUE);
    gtk_label_set_xalign(GTK_LABEL(heading), 0.0f);
    gtk_widget_add_css_class(heading, "title-1");
    gtk_box_append(GTK_BOX(content), heading);
    gtk_box_append(GTK_BOX(content), r.box);
    g_object_unref(r.box);
    if (r.links != NULL)
        gtk_box_append(GTK_BOX(content), GTK_WIDGET(r.links));
    gtk_box_append(GTK_BOX(content), version_line(page));
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp), 760);
    adw_clamp_set_child(ADW_CLAMP(clamp), content);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), clamp);
    /* Translators: the content's title on a page of the help, "Help › <page>". */
    g_autofree char *title = g_strdup_printf(_("%s › %s"), _("Help"), r.title);
    AdwNavigationPage *nav = gaudit_page_wrap(scroll, title, "help");
    g_object_set_data(G_OBJECT(nav), "gaudit-titled", GINT_TO_POINTER(1));
    gaudit_window_page_from_help(nav, page);
    return nav;
}
