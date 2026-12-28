/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n.h>
#include <string.h>

#include "gaudit-folders.h"
#include "gaudit-look-for.h"
#include "gaudit-orchestrator.h"
#include "gaudit-run-page.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-report.h"
#include "gaudit-window.h"
#include "gaudit-help.h"

/* The first vertical box under w that AdwStatusPage centers. */
static GtkWidget *centred_box(GtkWidget *w, int depth)
{
    if (w == NULL || depth > 8)
        return NULL;
    if (GTK_IS_BOX(w) && gtk_orientable_get_orientation(GTK_ORIENTABLE(w)) == GTK_ORIENTATION_VERTICAL
        && gtk_widget_get_valign(w) == GTK_ALIGN_CENTER)
        return w;
    for (GtkWidget *c = gtk_widget_get_first_child(w); c != NULL; c = gtk_widget_get_next_sibling(c)) {
        GtkWidget *found = centred_box(c, depth + 1);
        if (found != NULL)
            return found;
    }
    return NULL;
}

void gaudit_status_page_top(AdwStatusPage *status)
{
    GtkWidget *box = centred_box(GTK_WIDGET(status), 0);
    if (box != NULL)
        gtk_widget_set_valign(box, GTK_ALIGN_START);
}

typedef struct {
    const GauditSetupChoice *choices;
    gsize n;
    guint product, frontend;
    AdwComboRow *front_row;  /* weak */
    GtkWidget *front_group;  /* weak */
    GtkWidget *about;        /* weak */
    GtkWidget *front_about;  /* weak */
    GtkWidget *steps;        /* weak */
    GtkWidget *front_steps;  /* weak */
} Setup;

static void setup_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void setup_free(gpointer p)
{
    Setup *s = p;
    GtkWidget **slots[] = { &s->front_group, &s->about, &s->front_about, &s->steps, &s->front_steps };
    for (gsize k = 0; k < G_N_ELEMENTS(slots); k++)
        if (*slots[k] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*slots[k]), (gpointer *)slots[k]);
    if (s->front_row != NULL)
        g_object_remove_weak_pointer(G_OBJECT(s->front_row), (gpointer *)&s->front_row);
    g_free(s);
}

static GtkWidget *wrapped_label(const char *text);

/* A page of the program's own, from a Set Up step (its own scan, its own
 * backup), pushed on top of the plugin's page. */
static void on_setup_open(GtkButton *button, gpointer user_data)
{
    (void)user_data;
    AdwNavigationPage *(*open)(gpointer) = g_object_get_data(G_OBJECT(button), "gaudit-open");
    AdwNavigationPage *page = open != NULL ? open(g_object_get_data(G_OBJECT(button), "gaudit-open-data")) : NULL;
    if (page != NULL)
        gaudit_window_open_page(GTK_WIDGET(button), page);
}

/* How many steps an option shows: its own, and one for what is left. */
static gsize option_steps(const GauditSetupOption *o)
{
    return o == NULL ? 0 : o->n_steps + (o->then != NULL || (o->open != NULL && o->open_label != NULL) ? 1 : 0);
}

/* An option's steps into box, numbered from first of total. */
static void setup_steps(GtkWidget *box, const GauditSetupOption *o, gsize first, gsize total)
{
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(box)) != NULL)
        gtk_box_remove(GTK_BOX(box), child);
    for (gsize k = 0; o != NULL && k < o->n_steps; k++) {
        GtkWidget *step = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        /* Translators: "Step 1 of 2: Install ClamAV". */
        g_autofree char *heading = g_strdup_printf(_("Step %u of %u: %s"), (unsigned)(first + k + 1),
                                                   (unsigned)total,
                                                   o->step_titles != NULL ? o->step_titles[k] : "");
        GtkWidget *h = wrapped_label(heading);
        gtk_widget_add_css_class(h, "heading");
        gtk_box_append(GTK_BOX(step), h);
        gtk_box_append(GTK_BOX(step), gaudit_command_field_new_step(o->steps[k].command, o->steps[k].run_args,
                                                                   o->steps[k].failed));
        for (const char *const *e = o->steps[k].explain; e != NULL && *e != NULL; e++) {
            g_autofree char *line = g_strdup_printf("• %s", *e);
            GtkWidget *l = wrapped_label(line);
            gtk_widget_add_css_class(l, "caption");
            gtk_box_append(GTK_BOX(step), l);
        }
        gtk_box_append(GTK_BOX(box), step);
    }
    /* What is left: a step in the program itself, or a page of our own. */
    gboolean more = o != NULL && (o->then != NULL || (o->open != NULL && o->open_label != NULL));
    if (more) {
        GtkWidget *step = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        g_autofree char *heading = g_strdup_printf(_("Step %u of %u: %s"), (unsigned)(first + o->n_steps + 1),
                                                   (unsigned)total, o->then != NULL ? o->then : o->open_label);
        GtkWidget *h = wrapped_label(heading);
        gtk_widget_add_css_class(h, "heading");
        gtk_box_append(GTK_BOX(step), h);
        if (o->open != NULL && o->open_label != NULL) {
            GtkWidget *button = gaudit_action_button_new(o->open_label, TRUE, FALSE);
            gtk_widget_set_halign(button, GTK_ALIGN_START);
            g_object_set_data(G_OBJECT(button), "gaudit-open", (gpointer)o->open);
            g_object_set_data(G_OBJECT(button), "gaudit-open-data", o->open_data);
            g_signal_connect(button, "clicked", G_CALLBACK(on_setup_open), NULL);
            gtk_box_append(GTK_BOX(step), button);
        }
        gtk_box_append(GTK_BOX(box), step);
    }
    gtk_widget_set_visible(box, o != NULL && (o->n_steps > 0 || more));
}

/* What is chosen now: texts and steps. */
static void setup_show(Setup *s)
{
    if (s->product >= s->n || s->about == NULL || s->steps == NULL)
        return;
    const GauditSetupChoice *c = &s->choices[s->product];
    const GauditSetupOption *f = s->frontend < c->n_frontends ? &c->frontends[s->frontend] : NULL;
    gsize total = option_steps(&c->product) + option_steps(f);
    gtk_label_set_text(GTK_LABEL(s->about), c->product.about != NULL ? c->product.about : "");
    setup_steps(s->steps, &c->product, 0, total);
    if (s->front_group != NULL)
        gtk_widget_set_visible(s->front_group, c->n_frontends > 0);
    if (s->front_about != NULL) {
        gtk_label_set_text(GTK_LABEL(s->front_about), f != NULL && f->about != NULL ? f->about : "");
        gtk_widget_set_visible(s->front_about, f != NULL);
    }
    if (s->front_steps != NULL)
        setup_steps(s->front_steps, f, option_steps(&c->product), total);
}

static void on_setup_product(GObject *row, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec;
    Setup *s = user_data;
    s->product = adw_combo_row_get_selected(ADW_COMBO_ROW(row));
    /* The graphical programs are the new product's. */
    if (s->front_row != NULL && s->product < s->n) {
        const GauditSetupChoice *c = &s->choices[s->product];
        GtkStringList *names = gtk_string_list_new(NULL);
        for (gsize i = 0; i < c->n_frontends; i++)
            gtk_string_list_append(names, c->frontends[i].title);
        s->frontend = c->frontend_selected < c->n_frontends ? c->frontend_selected : 0;
        adw_combo_row_set_model(s->front_row, G_LIST_MODEL(names));
        g_object_unref(names);
        adw_combo_row_set_selected(s->front_row, s->frontend);
    }
    setup_show(s);
}

static void on_setup_frontend(GObject *row, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec;
    Setup *s = user_data;
    s->frontend = adw_combo_row_get_selected(ADW_COMBO_ROW(row));
    setup_show(s);
}

static void on_setup_check(GtkButton *button, gpointer user_data)
{
    (void)user_data;
    /* The window makes the report again: what is missing may be in place. */
    gtk_widget_activate_action(GTK_WIDGET(button), "win.start", NULL);
}

static AdwComboRow *setup_row(const char *title)
{
    AdwComboRow *row = ADW_COMBO_ROW(adw_combo_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    return row;
}

GtkWidget *gaudit_setup_new(const char *intro, const GauditSetupChoice *choices, gsize n_choices,
                            guint selected, gpointer owner, GDestroyNotify owner_free)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
    if (owner_free != NULL)
        g_object_set_data_full(G_OBJECT(box), "gaudit-setup-owner", owner, owner_free);
    Setup *s = g_new0(Setup, 1);
    s->choices = choices;
    s->n = n_choices;
    s->product = selected < n_choices ? selected : 0;
    g_object_set_data_full(G_OBJECT(box), "gaudit-setup", s, setup_free);
    if (intro != NULL) {
        GtkWidget *intro_label = wrapped_label("");
        gtk_box_append(GTK_BOX(box), intro_label);
        gaudit_help_set_terms(intro_label, intro, NULL);
    }

    /* The product. Choices, not groups to tell apart: no hover. */
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    gtk_widget_add_css_class(GTK_WIDGET(group), "gaudit-no-hover");
    GtkStringList *names = gtk_string_list_new(NULL);
    for (gsize i = 0; i < n_choices; i++)
        gtk_string_list_append(names, choices[i].product.title);
    AdwComboRow *row = setup_row(_("Program"));
    adw_combo_row_set_model(row, G_LIST_MODEL(names));
    g_object_unref(names);
    adw_combo_row_set_selected(row, s->product);
    gtk_widget_set_sensitive(GTK_WIDGET(row), n_choices > 1);
    adw_preferences_group_add(group, GTK_WIDGET(row));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(group));
    GtkWidget *about = wrapped_label("");
    gtk_widget_add_css_class(about, "dim-label");
    setup_weak(&s->about, about);
    gtk_box_append(GTK_BOX(box), about);
    GtkWidget *steps = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
    setup_weak(&s->steps, steps);
    gtk_box_append(GTK_BOX(box), steps);

    /* Its graphical program, or none. */
    AdwPreferencesGroup *front = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    gtk_widget_add_css_class(GTK_WIDGET(front), "gaudit-no-hover");
    AdwComboRow *front_row = setup_row(_("Graphical Program"));
    s->front_row = front_row;
    g_object_add_weak_pointer(G_OBJECT(front_row), (gpointer *)&s->front_row);
    adw_preferences_group_add(front, GTK_WIDGET(front_row));
    setup_weak(&s->front_group, GTK_WIDGET(front));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(front));
    GtkWidget *front_about = wrapped_label("");
    gtk_widget_add_css_class(front_about, "dim-label");
    setup_weak(&s->front_about, front_about);
    gtk_box_append(GTK_BOX(box), front_about);
    GtkWidget *front_steps = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
    setup_weak(&s->front_steps, front_steps);
    gtk_box_append(GTK_BOX(box), front_steps);

    /* The sequence's last button: the default. */
    GtkWidget *check = gaudit_action_button_new(_("Check Again"), FALSE, TRUE);
    gtk_widget_set_halign(check, GTK_ALIGN_END);
    gtk_widget_set_tooltip_text(check, _("Look again once the steps are done"));
    g_signal_connect(check, "clicked", G_CALLBACK(on_setup_check), NULL);
    gtk_box_append(GTK_BOX(box), check);

    on_setup_product(G_OBJECT(row), NULL, s);
    g_signal_connect(row, "notify::selected", G_CALLBACK(on_setup_product), s);
    g_signal_connect(front_row, "notify::selected", G_CALLBACK(on_setup_frontend), s);
    return box;
}

static void show_toast(GtkWidget *widget, const char *text);

typedef struct {
    GtkWidget *button;  /* weak */
    char *started;
    char result[16];
} RunNow;

static void run_now_free(RunNow *r)
{
    if (r->button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->button), (gpointer *)&r->button);
    g_free(r->started);
    g_free(r);
}

static gboolean on_run_now_line(const char *line, gpointer data)
{
    RunNow *r = data;
    const char *k = strstr(line, "(result \"");
    if (k != NULL) {
        k += strlen("(result \"");
        size_t n = strcspn(k, "\"");
        if (n < sizeof r->result) {
            memcpy(r->result, k, n);
            r->result[n] = '\0';
        }
    }
    return TRUE;
}

static void on_run_now_done(gboolean broken, gpointer data)
{
    RunNow *r = data;
    if (r->button != NULL) {
        gtk_widget_set_sensitive(r->button, TRUE);
        const char *text = !broken && strcmp(r->result, "started") == 0 ? r->started
                         : !broken && strcmp(r->result, "none") == 0
                             ? _("The program's own job is not set up, so nothing was started")
                             : _("It could not be started");
        show_toast(r->button, text);
    }
    run_now_free(r);
}

static void on_run_now(GtkButton *button, gpointer user_data)
{
    (void)user_data;
    const char *const *args = g_object_get_data(G_OBJECT(button), "gaudit-args");
    RunNow *r = g_new0(RunNow, 1);
    r->button = GTK_WIDGET(button);
    g_object_add_weak_pointer(G_OBJECT(button), (gpointer *)&r->button);
    r->started = g_strdup(g_object_get_data(G_OBJECT(button), "gaudit-started"));
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    gaudit_orchestrator_start(args, 60, FALSE, on_run_now_line, on_run_now_done, r);
}

GtkWidget *gaudit_run_now_button_new(const char *label, const char *const *args, const char *started)
{
    GtkWidget *button = gaudit_action_button_new(label, FALSE, FALSE);
    gtk_widget_set_halign(button, GTK_ALIGN_CENTER);
    g_object_set_data_full(G_OBJECT(button), "gaudit-args", g_strdupv((char **)args), (GDestroyNotify)g_strfreev);
    g_object_set_data_full(G_OBJECT(button), "gaudit-started", g_strdup(started), g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(on_run_now), NULL);
    return button;
}

GtkWidget *gaudit_section_title_new(const char *text)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_widget_add_css_class(label, "title-2");
    gtk_accessible_update_property(GTK_ACCESSIBLE(label), GTK_ACCESSIBLE_PROPERTY_LEVEL, 1, -1);
    return label;
}

AdwNavigationPage *gaudit_page_wrap(GtkWidget *content, const char *title, const char *tag)
{
    AdwToolbarView *toolbar = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
    GtkWidget *header = adw_header_bar_new();
    adw_toolbar_view_add_top_bar(toolbar, header);
    adw_toolbar_view_set_content(toolbar, content);

    AdwNavigationPage *page = adw_navigation_page_new(GTK_WIDGET(toolbar), title);
    /* The window puts the page's Reload and context menu in it. */
    g_object_set_data(G_OBJECT(page), "gaudit-header", header);
    if (tag != NULL)
        adw_navigation_page_set_tag(page, tag);
    return page;
}

static void show_toast(GtkWidget *widget, const char *text)
{
    GtkWidget *overlay = gtk_widget_get_ancestor(widget, ADW_TYPE_TOAST_OVERLAY);
    if (overlay != NULL)
        adw_toast_overlay_add_toast(ADW_TOAST_OVERLAY(overlay), adw_toast_new(text));
}

static GtkWidget *wrapped_label(const char *text)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    return label;
}

/* --- Shared pieces --------------------------------------------------------- */

GtkWidget *gaudit_verdict_icon_new(gaudit_verdict verdict)
{
    const char *icon, *label;

    /* Each icon carries its own colors, a translucent fill by the theme's
     * role and the outline and mark in the foreground, so no style class
     * colors the whole of it. */
    switch (verdict) {
    case GAUDIT_VERDICT_OK:
        icon = "gaudit-row-ok-symbolic";       label = _("OK");
        break;
    case GAUDIT_VERDICT_WARNING:
        icon = "gaudit-row-warning-symbolic";  label = _("Needs attention");
        break;
    case GAUDIT_VERDICT_CRITICAL:
        icon = "gaudit-row-error-symbolic";    label = _("Serious");
        break;
    case GAUDIT_VERDICT_UNKNOWN:
    default:
        icon = "gaudit-row-question-symbolic"; label = _("Unknown");
        break;
    }

    GtkWidget *image = gtk_image_new_from_icon_name(icon);
    gtk_image_set_pixel_size(GTK_IMAGE(image), GAUDIT_ROW_ICON_SIZE);
    gtk_widget_set_tooltip_text(image, label);
    gtk_accessible_update_property(GTK_ACCESSIBLE(image),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, label, -1);
    return image;
}

AdwNavigationPage *gaudit_fix_page_new(const char *title, const char *problem, const char *how,
                                       const char *command, const char *note,
                                       const char *const *run_args, GauditFixedFn on_fixed,
                                       gpointer data, GDestroyNotify data_free)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(box, 24);
    gtk_widget_set_margin_bottom(box, 24);
    gtk_widget_set_margin_start(box, 12);
    gtk_widget_set_margin_end(box, 12);
    /* The shield at the top, as on every page: the
     * question mark, since the page asks something and the user is to
     * answer it. Drawn as a status page draws its icon, so the two look
     * the same. */
    GtkWidget *shield = gtk_image_new_from_icon_name("gaudit-status-unknown-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(shield), 128);
    gtk_widget_add_css_class(shield, "dim-label");
    gtk_widget_set_halign(shield, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_bottom(shield, 12);
    gtk_accessible_update_property(GTK_ACCESSIBLE(shield), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("A question for you"), -1);
    gtk_box_append(GTK_BOX(box), shield);
    /* The page's own title under the shield, as a status page has it; what
     * is wrong is its lead, ordinary text. */
    GtkWidget *heading = wrapped_label(title);
    gtk_widget_add_css_class(heading, "title-1");
    gtk_label_set_justify(GTK_LABEL(heading), GTK_JUSTIFY_CENTER);
    gtk_label_set_xalign(GTK_LABEL(heading), 0.5f);
    gtk_box_append(GTK_BOX(box), heading);
    GtkWidget *what = wrapped_label("");
    gtk_box_append(GTK_BOX(box), what);
    g_object_set_data_full(G_OBJECT(what), "gaudit-term-raw", g_strdup(problem), g_free);
    gaudit_help_set_terms(what, problem, NULL);
    GtkWidget *how_label = wrapped_label("");
    gtk_box_append(GTK_BOX(box), how_label);
    gaudit_help_set_terms(how_label, how, NULL);
    /* The note right after what to do, before anything to press: the page
     * then grows only downwards as results appear. A dimmed note pushed
     * down left its old pixels on screen (GTK, both renderers). */
    GtkWidget *anchor = gtk_widget_get_parent(how_label) == box
                      ? how_label : gtk_widget_get_parent(how_label);
    if (note != NULL) {
        GtkWidget *small = wrapped_label("");
        gtk_widget_add_css_class(small, "dim-label");
        gtk_widget_add_css_class(small, "caption");
        gtk_box_append(GTK_BOX(box), small);
        gaudit_help_set_terms(small, note, NULL);
        anchor = gtk_widget_get_parent(small) == box
               ? small : gtk_widget_get_parent(small);
    }
    if (command != NULL) {
        GtkWidget *field = gaudit_command_field_new_run(command, run_args);
        /* The run button, if any, carries what to do after a fix. */
        GtkWidget *run = NULL;
        for (GtkWidget *c = gtk_widget_get_first_child(field); c != NULL && run == NULL;
             c = gtk_widget_get_next_sibling(c))
            for (GtkWidget *d = gtk_widget_get_first_child(c); d != NULL; d = gtk_widget_get_next_sibling(d))
                if (g_object_get_data(G_OBJECT(d), "gaudit-run") != NULL)
                    run = d;
        if (run != NULL && on_fixed != NULL) {
            g_object_set_data(G_OBJECT(run), "gaudit-fixed", (gpointer)on_fixed);
            g_object_set_data_full(G_OBJECT(run), "gaudit-fixed-data", data, data_free);
            data_free = NULL;
        }
        gtk_box_append(GTK_BOX(box), field);
    }
    if (data_free != NULL && data != NULL)
        data_free(data);
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    GtkWidget *scroller = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroller), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroller), clamp);
    AdwNavigationPage *page = gaudit_page_wrap(scroller, title, "fix");
    /* For pages that add their own steps or buttons: after how and the
     * note, so they come last. */
    g_object_set_data(G_OBJECT(page), "gaudit-fix-what", what);
    g_object_set_data(G_OBJECT(page), "gaudit-fix-box", box);
    g_object_set_data(G_OBJECT(page), "gaudit-fix-how", anchor);
    return page;
}

void gaudit_fix_page_set_more(AdwNavigationPage *page, const char *wiki_page)
{
    GtkWidget *what = page != NULL ? g_object_get_data(G_OBJECT(page), "gaudit-fix-what") : NULL;
    if (what == NULL || wiki_page == NULL)
        return;
    const char *raw = g_object_get_data(G_OBJECT(what), "gaudit-term-raw");
    if (raw == NULL)
        raw = gtk_label_get_text(GTK_LABEL(what));
    g_autofree char *more = gaudit_wiki_link_markup("", wiki_page);
    gaudit_help_set_terms(what, raw, more);
    gaudit_help_links(what);
}

static void on_fix_link(AdwActionRow *row, gpointer user_data)
{
    (void)user_data;
    const char *uri = g_object_get_data(G_OBJECT(row), "gaudit-uri");
    if (uri == NULL)
        return;
    GtkUriLauncher *launcher = gtk_uri_launcher_new(uri);
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(row));
    gtk_uri_launcher_launch(launcher, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL, NULL, NULL);
    g_object_unref(launcher);
}

void gaudit_fix_page_add_link(AdwNavigationPage *page, const char *title, const char *subtitle,
                              const char *uri)
{
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL || uri == NULL)
        return;
    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    if (subtitle != NULL)
        adw_action_row_set_subtitle(row, subtitle);
    GtkWidget *icon = gtk_image_new_from_icon_name("gaudit-external-link-symbolic");
    gtk_accessible_update_property(GTK_ACCESSIBLE(icon), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Opens in your browser"), -1);
    adw_action_row_add_suffix(row, icon);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
    g_object_set_data_full(G_OBJECT(row), "gaudit-uri", g_strdup(uri), g_free);
    g_signal_connect(row, "activated", G_CALLBACK(on_fix_link), NULL);
    gtk_list_box_append(GTK_LIST_BOX(list), GTK_WIDGET(row));
    gtk_widget_set_margin_top(list, 12);
    gtk_box_append(GTK_BOX(box), list);
}

/* --- A fix in steps ------------------------------------------------------- */

AdwNavigationPage *gaudit_fix_page_new_steps(const char *title, const char *problem,
                                             const char *how, const GauditFixStep *steps,
                                             gsize n_steps, const char *note,
                                             GauditFixedFn on_fixed, gpointer data,
                                             GDestroyNotify data_free)
{
    return gaudit_fix_page_new_steps_titled(title, problem, how, steps, NULL, n_steps, note, on_fixed,
                                            data, data_free);
}

AdwNavigationPage *gaudit_fix_page_new_steps_titled(const char *title, const char *problem,
                                                    const char *how, const GauditFixStep *steps,
                                                    const char *const *titles, gsize n_steps,
                                                    const char *note, GauditFixedFn on_fixed,
                                                    gpointer data, GDestroyNotify data_free)
{
    AdwNavigationPage *page = gaudit_fix_page_new(title, problem, how, NULL, note, NULL,
                                                  NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *after = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    /* The page holds what the steps call back with. */
    if (data_free != NULL)
        g_object_set_data_full(G_OBJECT(page), "gaudit-fixed-data", data, data_free);
    /* Every step the same: one row that does it, not several that do the same. */
    gboolean all_same = n_steps > 1;
    for (gsize i = 1; all_same && i < n_steps; i++)
        all_same = g_strcmp0(steps[i].command, steps[0].command) == 0
                   && (steps[i].run_args == NULL) == (steps[0].run_args == NULL)
                   && (steps[i].run_args == NULL
                       || g_strv_equal((const char *const *)steps[i].run_args,
                                       (const char *const *)steps[0].run_args));
    if (all_same)
        n_steps = 1;
    g_autoptr(GPtrArray) runs = g_ptr_array_new();  /* each step's run button, or NULL */
    for (gsize i = 0; i < n_steps; i++) {
        GtkWidget *step = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        if (n_steps > 1) {
            /* Translators: "Step 1 of 2". */
            g_autofree char *heading =
                titles != NULL && titles[i] != NULL
                    /* Translators: "Step 1 of 3: Local network with IPv4". */
                    ? g_strdup_printf(_("Step %u of %u: %s"), (unsigned)i + 1, (unsigned)n_steps,
                                      titles[i])
                    : g_strdup_printf(_("Step %u of %u"), (unsigned)i + 1, (unsigned)n_steps);
            GtkWidget *h = wrapped_label(heading);
            gtk_widget_add_css_class(h, "heading");
            gtk_box_append(GTK_BOX(step), h);
        }
        GtkWidget *field = gaudit_command_field_new_step(steps[i].command, steps[i].run_args,
                                                         steps[i].failed);
        for (GtkWidget *c = gtk_widget_get_first_child(field); c != NULL; c = gtk_widget_get_next_sibling(c))
            for (GtkWidget *d = gtk_widget_get_first_child(c); d != NULL; d = gtk_widget_get_next_sibling(d))
                if (g_object_get_data(G_OBJECT(d), "gaudit-run") != NULL) {
                    g_ptr_array_add(runs, d);
                    if (on_fixed != NULL) {
                        g_object_set_data(G_OBJECT(d), "gaudit-fixed", (gpointer)on_fixed);
                        g_object_set_data(G_OBJECT(d), "gaudit-fixed-data", data);
                    }
                }
        gtk_box_append(GTK_BOX(step), field);
        /* What each part does, so pressing or copying is an informed choice. */
        for (const char *const *e = steps[i].explain; e != NULL && *e != NULL; e++) {
            g_autofree char *line = g_strdup_printf("• %s", *e);
            GtkWidget *l = wrapped_label(line);
            gtk_widget_add_css_class(l, "caption");
            gtk_box_append(GTK_BOX(step), l);
        }
        gtk_box_insert_child_after(GTK_BOX(box), step, after);
        after = step;
    }
    /* Run buttons that do the very same thing (the same arguments, not
     * just the same words) know each other: once one has run, the others
     * go gray too, so the same operation is never run twice from one page
     * and left in a state that conflicts. */
    for (guint i = 0; i < runs->len; i++) {
        GtkWidget *b = g_ptr_array_index(runs, i);
        if (g_object_get_data(G_OBJECT(b), "gaudit-run-peers") != NULL)
            continue;
        const char *const *args = g_object_get_data(G_OBJECT(b), "gaudit-run");
        GPtrArray *peers = g_ptr_array_new();
        for (guint j = i; j < runs->len; j++) {
            GtkWidget *o = g_ptr_array_index(runs, j);
            if (g_strv_equal(args, g_object_get_data(G_OBJECT(o), "gaudit-run")))
                g_ptr_array_add(peers, o);
        }
        if (peers->len < 2) {
            g_ptr_array_unref(peers);
            continue;
        }
        for (guint j = 0; j < peers->len; j++)
            g_object_set_data_full(G_OBJECT(g_ptr_array_index(peers, j)), "gaudit-run-peers",
                                   g_ptr_array_ref(peers), (GDestroyNotify)g_ptr_array_unref);
        g_ptr_array_unref(peers);
    }
    return page;
}

/* Back again, with those that do the very same: for a run that never started. */
static void ungrey_run(GtkWidget *button)
{
    gtk_widget_set_sensitive(button, TRUE);
    GPtrArray *peers = g_object_get_data(G_OBJECT(button), "gaudit-run-peers");
    for (guint i = 0; peers != NULL && i < peers->len; i++)
        gtk_widget_set_sensitive(g_ptr_array_index(peers, i), TRUE);
}

/* Grays a run button whose run is over, and those that do the very same. */
static void grey_run(GtkWidget *button)
{
    if (button == NULL)
        return;
    gtk_widget_set_sensitive(button, FALSE);
    GPtrArray *peers = g_object_get_data(G_OBJECT(button), "gaudit-run-peers");
    for (guint i = 0; peers != NULL && i < peers->len; i++)
        gtk_widget_set_sensitive(g_ptr_array_index(peers, i), FALSE);
}

/* --- Changing configuration ------------------------------------------------ */

typedef struct {
    GtkWidget *result;     /* weak: says what happened */
    GtkWidget *buttons;    /* weak: insensitive while a run is under way */
    GtkWidget *apply_button, *undo_button;  /* weak: one shown at a time */
    GauditConfAction apply, undo;
    GauditFixedFn after;
    gpointer data;
    GDestroyNotify data_free;
    int refs;
} ConfPage;

static void conf_page_unref(gpointer p)
{
    ConfPage *c = p;
    if (--c->refs > 0)
        return;
    if (c->result != NULL)
        g_object_remove_weak_pointer(G_OBJECT(c->result), (gpointer *)&c->result);
    if (c->buttons != NULL)
        g_object_remove_weak_pointer(G_OBJECT(c->buttons), (gpointer *)&c->buttons);
    if (c->apply_button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(c->apply_button), (gpointer *)&c->apply_button);
    if (c->undo_button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(c->undo_button), (gpointer *)&c->undo_button);
    if (c->data_free != NULL && c->data != NULL)
        c->data_free(c->data);
    g_free(c);
}

/* What the helper's result means, in gAudit's own words. */
static const char *conf_result_text(const char *result)
{
    static const struct { const char *name, *text; } texts[] = {
        { "written",      N_("Done. The setting is saved, and the program checks it again now.") },
        { "unchanged",    N_("It was already set up this way, so nothing was changed.") },
        { "removed",      N_("Done. The setting is removed, and the program checks it again now.") },
        { "not-there",    N_("The program had no setting there to remove.") },
        { "foreign",      N_("A file with that name already exists, and the program did not write "
                             "it, so nothing was changed.") },
        { "edited",       N_("The program's file has been changed since it was written, so it was left as it is.") },
        { "precondition", N_("Something the program needs is missing or not as expected, so "
                             "nothing was written.") },
        { "unsafe",       N_("A folder on the path can be changed by others, so nothing was "
                             "written.") },
    };
    for (gsize i = 0; i < G_N_ELEMENTS(texts); i++)
        if (g_strcmp0(result, texts[i].name) == 0)
            return _(texts[i].text);
    return _("It could not be done, so nothing was changed.");
}

/* Both always in view, apart, so undoing takes moving the pointer, and
 * Undo being there promises that it can be undone; each grayed out while
 * there is nothing for it to do: apply once it is in place, undo until
 * then and again once it has been undone. */
static void conf_show(ConfPage *c, gboolean applied)
{
    gboolean both = c->apply_button != NULL && c->undo_button != NULL;
    if (c->apply_button != NULL)
        gtk_widget_set_sensitive(c->apply_button, !both || !applied);
    if (c->undo_button != NULL)
        gtk_widget_set_sensitive(c->undo_button, !both || applied);
}

static void conf_say(ConfPage *c, const char *text)
{
    if (c->result == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(c->result), text);
    gtk_widget_set_visible(c->result, TRUE);
}

static void on_conf_done(gaudit_run_status status, const GauditRunResult *result, gpointer user_data)
{
    ConfPage *c = user_data;
    if (c->buttons != NULL)
        gtk_widget_set_sensitive(c->buttons, TRUE);
    if (status == GAUDIT_RUN_CANCELLED)
        conf_say(c, _("Canceled, so nothing was changed."));
    else if (status == GAUDIT_RUN_DENIED)
        conf_say(c, gaudit_session_can_elevate()
                        ? _("The password was not accepted, so nothing was changed.")
                        : _("It needs an administrator's account, so nothing was changed."));
    else if (status != GAUDIT_RUN_OK || result == NULL || result->kind != GAUDIT_RESULT_CONF)
        conf_say(c, _("It could not be done, so nothing was changed."));
    else {
        conf_say(c, conf_result_text(result->conf.result));
        const char *r = result->conf.result;
        if (g_strcmp0(r, "written") == 0 || g_strcmp0(r, "unchanged") == 0)
            conf_show(c, TRUE);
        else if (g_strcmp0(r, "removed") == 0 || g_strcmp0(r, "not-there") == 0)
            conf_show(c, FALSE);
        if ((g_strcmp0(result->conf.result, "written") == 0
             || g_strcmp0(result->conf.result, "removed") == 0) && c->after != NULL)
            c->after(c->data);
    }
    conf_page_unref(c);
}

typedef struct {
    ConfPage *page;
    const GauditConfAction *action;
} ConfAsk;

static void on_conf_answer(AdwAlertDialog *dialog, const char *response, gpointer user_data)
{
    (void)dialog;
    ConfAsk *ask = user_data;
    ConfPage *c = ask->page;
    if (g_strcmp0(response, "apply") == 0) {
        c->refs++;
        if (c->buttons != NULL)
            gtk_widget_set_sensitive(c->buttons, FALSE);
        conf_say(c, _("In progress. It needs administrator rights: use the switch in the header "
                      "bar if asked."));
        if (!gaudit_session_run(ask->action->command, NULL, on_conf_done, c)) {
            if (c->buttons != NULL)
                gtk_widget_set_sensitive(c->buttons, TRUE);
            conf_say(c, _("It is already in progress."));
            conf_page_unref(c);
        }
    }
    conf_page_unref(c);
    g_free(ask);
}

/* Confirmed first, with what it does in plain language. */
static void on_conf_clicked(GtkButton *button, gpointer user_data)
{
    ConfPage *c = user_data;
    const GauditConfAction *action = g_object_get_data(G_OBJECT(button), "gaudit-action");
    gboolean undo = g_object_get_data(G_OBJECT(button), "gaudit-undo") != NULL;
    /* The heading says in full what happens; the button as on the page. */
    AdwDialog *dialog = adw_alert_dialog_new(action->label, action->summary);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", _("_Cancel"),
                                   "apply", undo ? _("Undo") : action->label, NULL);
    if (!undo)
        adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "apply",
                                                 ADW_RESPONSE_SUGGESTED);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    ConfAsk *ask = g_new0(ConfAsk, 1);
    ask->page = c;
    ask->action = action;
    c->refs++;
    g_signal_connect(dialog, "response", G_CALLBACK(on_conf_answer), ask);
    adw_dialog_present(dialog, GTK_WIDGET(button));
}

AdwNavigationPage *gaudit_fix_page_new_conf(const char *title, const char *problem,
                                            const char *how, const char *note,
                                            const GauditConfAction *apply,
                                            const GauditConfAction *undo, gboolean applied,
                                            GauditFixedFn after, gpointer data,
                                            GDestroyNotify data_free)
{
    AdwNavigationPage *page = gaudit_fix_page_new(title, problem, how, NULL, note, NULL,
                                                  NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *how_label = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    ConfPage *c = g_new0(ConfPage, 1);
    c->refs = 1;
    c->after = after;
    c->data = data;
    c->data_free = data_free;
    if (apply != NULL)
        c->apply = *apply;
    if (undo != NULL)
        c->undo = *undo;

    /* Undo at the far left, the action at the far right:
     * undoing takes moving the pointer. */
    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    const GauditConfAction *which[] = { undo != NULL ? &c->undo : NULL,
                                        apply != NULL ? &c->apply : NULL };
    for (gsize i = 0; i < G_N_ELEMENTS(which); i++) {
        if (which[i] == NULL)
            continue;
        /* Apply carries its own label and the accent; undo is a plain
         * "Undo", never the default, with what it undoes as its tooltip:
         * short labels get read, long ones avoided. */
        GtkWidget *b = gtk_button_new_with_label(i == 1 ? which[i]->label : _("Undo"));
        if (i == 1) {
            gtk_widget_add_css_class(b, "suggested-action");
            gtk_widget_set_hexpand(b, TRUE);
            gtk_widget_set_halign(b, GTK_ALIGN_END);
        } else {
            gtk_widget_set_tooltip_text(b, which[i]->label);
            gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                           which[i]->label, -1);
        }
        gtk_widget_add_css_class(b, "pill");
        g_object_set_data(G_OBJECT(b), "gaudit-undo", GINT_TO_POINTER(i == 0));
        g_object_set_data(G_OBJECT(b), "gaudit-action", (gpointer)which[i]);
        c->refs++;
        g_signal_connect_data(b, "clicked", G_CALLBACK(on_conf_clicked), c,
                              (GClosureNotify)(void (*)(void))conf_page_unref, 0);
        gtk_box_append(GTK_BOX(buttons), b);
        GtkWidget **slot = i == 1 ? &c->apply_button : &c->undo_button;
        *slot = b;
        g_object_add_weak_pointer(G_OBJECT(b), (gpointer *)slot);
    }
    conf_show(c, applied);
    GtkWidget *result = wrapped_label("");
    gtk_widget_set_visible(result, FALSE);
    c->buttons = buttons;
    c->result = result;
    g_object_add_weak_pointer(G_OBJECT(buttons), (gpointer *)&c->buttons);
    g_object_add_weak_pointer(G_OBJECT(result), (gpointer *)&c->result);
    /* After the explanation, before the note. */
    gtk_box_insert_child_after(GTK_BOX(box), buttons, how_label);
    gtk_box_insert_child_after(GTK_BOX(box), result, buttons);
    conf_page_unref(c);  /* the buttons hold it now */
    return page;
}

static void on_teaser_expanded(GObject *object, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec; (void)user_data;
    AdwExpanderRow *row = ADW_EXPANDER_ROW(object);
    gboolean open = adw_expander_row_get_expanded(row);
    /* The row centers its arrow, so it moves down as the text grows.
     * Accepted: pinning it reached into libadwaita and looked odd. */
    /* Closed: one line of the first paragraph, ending in "…". Open: the
     * whole text in place, so the reader goes on from where it was cut. */
    const char *text = g_object_get_data(object, "gaudit-text");
    if (open) {
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), text);
    } else {
        const char *nl = strchr(text, '\n');
        g_autofree char *first = nl != NULL ? g_strndup(text, (gsize)(nl - text)) : g_strdup(text);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), first);
    }
    adw_expander_row_set_title_lines(row, open ? 0 : 1);
}

GtkWidget *gaudit_teaser_row_new(const char *text)
{
    AdwExpanderRow *row = ADW_EXPANDER_ROW(adw_expander_row_new());
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    g_object_set_data_full(G_OBJECT(row), "gaudit-text", g_strdup(text), g_free);
    g_signal_connect(row, "notify::expanded", G_CALLBACK(on_teaser_expanded), NULL);
    on_teaser_expanded(G_OBJECT(row), NULL, NULL);
    return GTK_WIDGET(row);
}

gboolean gaudit_page_replace(GtkWidget *old, AdwNavigationPage *fresh)
{
    GtkWidget *view = old != NULL ? gtk_widget_get_ancestor(old, ADW_TYPE_NAVIGATION_VIEW) : NULL;
    if (view == NULL) {
        g_object_unref(g_object_ref_sink(fresh));
        return FALSE;
    }
    GListModel *stack = adw_navigation_view_get_navigation_stack(ADW_NAVIGATION_VIEW(view));
    guint n = g_list_model_get_n_items(stack);
    g_autofree AdwNavigationPage **pages = g_new0(AdwNavigationPage *, n + 1);
    for (guint i = 0; i < n; i++) {
        g_autoptr(AdwNavigationPage) p = g_list_model_get_item(stack, i);
        pages[i] = GTK_WIDGET(p) == old ? fresh : p;
    }
    g_object_unref(stack);
    adw_navigation_view_replace(ADW_NAVIGATION_VIEW(view), pages, (int)n);
    return TRUE;
}

static gboolean on_list_escape(GtkEventControllerKey *key, guint keyval, guint keycode, GdkModifierType state,
                               gpointer data)
{
    (void)keycode;
    (void)data;
    if (keyval != GDK_KEY_Escape || (state & gtk_accelerator_get_default_mod_mask()) != 0)
        return FALSE;
    GtkListBox *list = GTK_LIST_BOX(gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(key)));
    GtkListBoxRow *row = gtk_list_box_get_selected_row(list);
    if (row == NULL)
        return FALSE;
    gtk_list_box_unselect_all(list);
    gtk_widget_grab_focus(GTK_WIDGET(row));
    return TRUE;
}

void gaudit_list_escape_unselects(GtkWidget *list)
{
    if (list == NULL || !GTK_IS_LIST_BOX(list) || g_object_get_data(G_OBJECT(list), "gaudit-escape") != NULL)
        return;
    GtkEventController *key = gtk_event_controller_key_new();
    gtk_event_controller_set_propagation_phase(key, GTK_PHASE_CAPTURE);
    g_signal_connect(key, "key-pressed", G_CALLBACK(on_list_escape), NULL);
    gtk_widget_add_controller(list, key);
    g_object_set_data(G_OBJECT(list), "gaudit-escape", GINT_TO_POINTER(1));
}

GtkWidget *gaudit_action_button_new(const char *label, gboolean opens_page, gboolean is_default)
{
    GtkWidget *button = gtk_button_new();
    /* Label, then the chevron, in reading order: the box and the icon
     * (go-next has an -rtl variant) mirror themselves in right-to-left. */
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_halign(content, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(content), gtk_label_new(label));
    if (opens_page) {
        GtkWidget *chevron = gtk_image_new_from_icon_name("go-next-symbolic");
        gtk_accessible_update_property(GTK_ACCESSIBLE(chevron),
                                       GTK_ACCESSIBLE_PROPERTY_LABEL, _("Opens a new page"), -1);
        gtk_box_append(GTK_BOX(content), chevron);
    }
    gtk_button_set_child(GTK_BUTTON(button), content);
    gtk_widget_add_css_class(button, "pill");
    if (is_default)
        gtk_widget_add_css_class(button, "suggested-action");
    /* At the end, where "forward" is (right in left-to-right, left in
     * right-to-left); Undo, going back, will sit at the start. */
    gtk_widget_set_halign(button, GTK_ALIGN_END);
    return button;
}

/* --- Page 2: run ---------------------------------------------------------- */

static void on_start_clicked(GtkButton *button, gpointer user_data)
{
    const GauditTaskInfo *task = user_data;
    GtkWidget *nav = gtk_widget_get_ancestor(GTK_WIDGET(button), ADW_TYPE_NAVIGATION_VIEW);
    g_return_if_fail(nav != NULL);

    /* In the window, the report takes the page's place (it has its own
     * sidebar entry); pushed only where there is no window to ask. */
    if (gtk_widget_activate_action(GTK_WIDGET(button), "win.start", NULL))
        return;
    adw_navigation_view_push(ADW_NAVIGATION_VIEW(nav), gaudit_run_page_new(task));
}

/* --- Page 1: how much of each file is read -------------------------------- */

static void on_read_limit(GObject *row, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec;
    static const guint sizes[] = GAUDIT_TASK_READ_LIMITS;
    guint i = adw_combo_row_get_selected(ADW_COMBO_ROW(row));
    if (i < G_N_ELEMENTS(sizes))
        gaudit_task_set_read_limit(user_data, sizes[i]);
}

static void on_show_up_to(GObject *row, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec;
    gaudit_task_set_show_up_to(user_data, (guint)adw_spin_row_get_value(ADW_SPIN_ROW(row)));
}

static void on_caches(GObject *row, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec;
    gaudit_task_set_with_caches(user_data, adw_switch_row_get_active(ADW_SWITCH_ROW(row)));
}

/* Smaller is faster on large, slow disks; the smallest still holds every
 * real key file, so the search never misses one by its size. Shown only
 * where it is used: Quick reads nothing. Caches are left out unless asked
 * for: rebuildable, seldom a key, but a known list is also where something
 * could hide one. */
static AdwPreferencesGroup *read_limit_group(const GauditTaskInfo *task, gboolean reads)
{
    static const guint sizes[] = GAUDIT_TASK_READ_LIMITS;
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(group, _("Limits"));
    /* Quick reads nothing, so there only the report's limit is shown. */
    adw_preferences_group_set_description(group, task->param_read_limit && reads
        ? _("How much of each file the search reads, and how many findings the report shows.")
        : _("How many findings the report shows."));
    if (task->param_read_limit && reads) {
        GtkStringList *names = gtk_string_list_new(NULL);
        guint now = gaudit_task_read_limit(task), selected = 0;
        for (guint i = 0; i < G_N_ELEMENTS(sizes); i++) {
            g_autofree char *name = sizes[i] == GAUDIT_TASK_READ_ALL ? g_strdup(_("All"))
                : sizes[i] >= 1048576 ? g_strdup_printf(_("%u MiB"), sizes[i] / 1048576)
                : g_strdup_printf(_("%u KiB"), sizes[i] / 1024);
            gtk_string_list_append(names, name);
            if (sizes[i] == now)
                selected = i;
        }
        AdwComboRow *row = ADW_COMBO_ROW(adw_combo_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), _("Read Files Up To"));
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),
            _("A lower limit is faster on large disks. Files above it are recognized by name only; "
              "All reads every file in full."));
        adw_combo_row_set_model(row, G_LIST_MODEL(names));
        g_object_unref(names);
        adw_combo_row_set_selected(row, selected);
        g_signal_connect(row, "notify::selected", G_CALLBACK(on_read_limit), (gpointer)task);
        adw_preferences_group_add(group, GTK_WIDGET(row));
    }
    if (task->param_caches) {
        AdwSwitchRow *caches = ADW_SWITCH_ROW(adw_switch_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(caches), _("Search Caches Too"));
        adw_action_row_set_subtitle(ADW_ACTION_ROW(caches),
            _("Caches are rebuilt by programs and seldom hold secrets, but searching them takes "
              "long on large disks."));
        adw_switch_row_set_active(caches, gaudit_task_with_caches(task));
        g_signal_connect(caches, "notify::active", G_CALLBACK(on_caches), (gpointer)task);
        adw_preferences_group_add(group, GTK_WIDGET(caches));
    }
    if (task->param_look_for) {
        AdwSpinRow *up = ADW_SPIN_ROW(adw_spin_row_new_with_range(1, GAUDIT_TASK_SHOW_UP_TO_MAX, 10));
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(up), _("Show Up To"));
        adw_action_row_set_subtitle(ADW_ACTION_ROW(up),
            _("How many files found by your own list the report shows. The rest are on a page of "
              "their own."));
        adw_spin_row_set_value(up, gaudit_task_show_up_to(task));
        g_signal_connect(up, "notify::value", G_CALLBACK(on_show_up_to), (gpointer)task);
        adw_preferences_group_add(group, GTK_WIDGET(up));
    }
    return group;
}

/* --- The parameters on the plugin's page ------------------------------------
 *
 * Above the report they make: edited in place, each change kept in the
 * plugin's settings at once, only those used at the level chosen shown.
 * Search makes the report again with them at that level; it is gray until
 * a parameter differs from what the report below was made with, and a
 * search under way is started again with the new ones. Cancel stops a
 * search under way. Undo, at the far left, puts back what the report
 * below was made with, in one step. */

typedef struct {
    const GauditTaskInfo *task;
    GSettings *settings;      /* NULL when the schema is missing */
    guint level;              /* the level the page is at */
    GtkWidget *groups;        /* weak: the parameters' groups */
    GtkWidget *undo, *cancel, *search;  /* weak */
    guint tick;               /* watching whether a search is under way */
    GStrv folders, removed;   /* what the report below was made with */
    GStrv look_for;
    guint read_limit, show_up_to;
    gboolean caches;
} Params;

static void params_free(gpointer p)
{
    Params *ps = p;
    if (ps->tick != 0)
        g_source_remove(ps->tick);
    if (ps->settings != NULL) {
        g_signal_handlers_disconnect_by_data(ps->settings, ps);
        g_object_unref(ps->settings);
    }
    g_strfreev(ps->folders);
    g_strfreev(ps->removed);
    g_strfreev(ps->look_for);
    g_free(ps);
}

static void params_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static gboolean params_changed(Params *ps)
{
    if (ps->settings == NULL)
        return FALSE;
    g_auto(GStrv) folders = g_settings_get_strv(ps->settings, "folders");
    g_auto(GStrv) removed = g_settings_get_strv(ps->settings, "removed-places");
    g_auto(GStrv) look_for = g_settings_get_strv(ps->settings, "look-for");
    return !g_strv_equal((const char *const *)folders, (const char *const *)ps->folders)
           || !g_strv_equal((const char *const *)removed, (const char *const *)ps->removed)
           || !g_strv_equal((const char *const *)look_for, (const char *const *)ps->look_for)
           || g_settings_get_uint(ps->settings, "show-up-to") != ps->show_up_to
           || g_settings_get_uint(ps->settings, "read-limit") != ps->read_limit
           || g_settings_get_boolean(ps->settings, "with-caches") != ps->caches;
}

/* The command the page's level runs, or NULL. */
static const char *params_command(Params *ps)
{
    return gaudit_task_home_command(ps->task, ps->level);
}

static void params_buttons(Params *ps)
{
    gboolean changed = params_changed(ps);
    const char *command = params_command(ps);
    gboolean running = command != NULL && gaudit_session_running_for(command) != NULL;
    if (ps->undo != NULL)
        gtk_widget_set_sensitive(ps->undo, changed);
    /* A run by hand, at any time; while one goes on, only with other
     * parameters, which starts it again with them. */
    if (ps->search != NULL)
        gtk_widget_set_sensitive(ps->search, command != NULL && (!running || changed));
    if (ps->cancel != NULL)
        gtk_widget_set_sensitive(ps->cancel, running);
}

static gboolean on_params_tick(gpointer user_data)
{
    Params *ps = user_data;
    if (ps->search == NULL) {
        ps->tick = 0;
        return G_SOURCE_REMOVE;
    }
    params_buttons(ps);
    return G_SOURCE_CONTINUE;
}

static void on_params_setting(GSettings *settings, const char *key, gpointer user_data)
{
    (void)settings;
    (void)key;
    params_buttons(user_data);
}

static void params_fill(Params *ps)
{
    if (ps->groups == NULL)
        return;
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(ps->groups)) != NULL)
        gtk_box_remove(GTK_BOX(ps->groups), child);
    if (ps->task->param_folders)
        gtk_box_append(GTK_BOX(ps->groups), gaudit_folders_group_new(ps->task));
    if (ps->task->param_look_for)
        gtk_box_append(GTK_BOX(ps->groups), gaudit_look_for_group_new(ps->task));
    if (ps->task->param_read_limit || ps->task->param_caches || ps->task->param_look_for)
        gtk_box_append(GTK_BOX(ps->groups),
                       GTK_WIDGET(read_limit_group(ps->task, ps->level != GAUDIT_LEVEL_QUICK)));
}

static void on_params_undo(GtkButton *button, gpointer user_data)
{
    (void)button;
    Params *ps = user_data;
    if (ps->settings == NULL)
        return;
    g_settings_set_strv(ps->settings, "folders", (const char *const *)ps->folders);
    g_settings_set_strv(ps->settings, "removed-places", (const char *const *)ps->removed);
    g_settings_set_strv(ps->settings, "look-for", (const char *const *)ps->look_for);
    g_settings_set_uint(ps->settings, "show-up-to", ps->show_up_to);
    g_settings_set_uint(ps->settings, "read-limit", ps->read_limit);
    g_settings_set_boolean(ps->settings, "with-caches", ps->caches);
    params_fill(ps);
    params_buttons(ps);
}

static void on_params_cancel(GtkButton *button, gpointer user_data)
{
    Params *ps = user_data;
    const char *command = params_command(ps);
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    if (command != NULL)
        gaudit_session_cancel_for(command);  /* the page says it was stopped */
}

static void on_params_search(GtkButton *button, gpointer user_data)
{
    (void)user_data;
    /* The window makes the report again at the level chosen, starting a
     * search under way again with these parameters. */
    gtk_widget_activate_action(GTK_WIDGET(button), "win.search", NULL);
}

GtkWidget *gaudit_task_params_new(const GauditTaskInfo *task)
{
    Params *ps = g_new0(Params, 1);
    ps->task = task;
    ps->level = gaudit_task_level();
    ps->settings = gaudit_task_settings(task);
    if (ps->settings != NULL) {
        ps->folders = g_settings_get_strv(ps->settings, "folders");
        ps->removed = g_settings_get_strv(ps->settings, "removed-places");
        ps->look_for = g_settings_get_strv(ps->settings, "look-for");
        ps->show_up_to = g_settings_get_uint(ps->settings, "show-up-to");
        ps->read_limit = g_settings_get_uint(ps->settings, "read-limit");
        ps->caches = g_settings_get_boolean(ps->settings, "with-caches");
        g_signal_connect(ps->settings, "changed", G_CALLBACK(on_params_setting), ps);
    }
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    g_object_set_data_full(G_OBJECT(box), "gaudit-params", ps, params_free);
    GtkWidget *groups = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    params_weak(&ps->groups, groups);
    gtk_box_append(GTK_BOX(box), groups);
    params_fill(ps);

    /* Undo at the far left, with what it puts back; Cancel and Run at the
     * right, neither the default: a run by hand, at the level chosen, with
     * the configuration above. Kept apart, so a second click cannot undo
     * what was just set off. */
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gtk_button_new_with_mnemonic(_("_Undo"));
    gtk_widget_set_tooltip_text(undo, _("Restore the configuration the report below was made with"));
    g_signal_connect(undo, "clicked", G_CALLBACK(on_params_undo), ps);
    gtk_box_append(GTK_BOX(row), undo);
    GtkWidget *gap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(gap, TRUE);
    gtk_box_append(GTK_BOX(row), gap);
    GtkWidget *cancel = gtk_button_new_with_mnemonic(_("_Cancel"));
    gtk_widget_set_tooltip_text(cancel, _("Stop the run under way"));
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_params_cancel), ps);
    gtk_box_append(GTK_BOX(row), cancel);
    GtkWidget *run = gtk_button_new_with_mnemonic(_("_Run"));
    gtk_widget_set_tooltip_text(run, _("Run it now, at the level chosen, with the configuration above"));
    g_signal_connect(run, "clicked", G_CALLBACK(on_params_search), ps);
    gtk_box_append(GTK_BOX(row), run);
    gtk_box_append(GTK_BOX(box), row);
    params_weak(&ps->undo, undo);
    params_weak(&ps->cancel, cancel);
    params_weak(&ps->search, run);
    params_buttons(ps);
    /* Whether a run is under way changes without a signal here. */
    ps->tick = g_timeout_add_seconds(1, on_params_tick, ps);
    return box;
}

/* --- Page 0: about the plugin ---------------------------------------------- */

static void add_text(AdwPreferencesGroup *group, const char *text)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_use_markup(GTK_LABEL(label), FALSE);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    adw_preferences_group_add(group, label);
}

/* A block about the page page 0 was opened from: concretely what those
 * parameters, or that report, are. */
static void add_from(AdwPreferencesPage *page, const GauditTaskInfo *task, GauditInfoFrom from)
{
    const char *text = from == GAUDIT_INFO_PARAMETERS ? task->about_parameters
                     : from == GAUDIT_INFO_PLAIN ? NULL : task->about_report;
    gboolean home = from == GAUDIT_INFO_HOME;
    if (from == GAUDIT_INFO_PLAIN || (text == NULL && from == GAUDIT_INFO_PARAMETERS))
        return;
    /* Set apart as a card with the page's own icon, as in the sidebar: it
     * is about where the user came from. No accent: that marks a page's
     * default action. */
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    gboolean params = from == GAUDIT_INFO_PARAMETERS;
    adw_preferences_group_set_title(group, params ? _("How: the Parameters")
                                           : home ? _("How: Home") : _("How: This Report"));
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(card, "card");
    GtkWidget *icon = gtk_image_new_from_icon_name(params ? "preferences-system-symbolic"
                                                   : home ? "gaudit-page-home-symbolic"
                                                          : "gaudit-documents-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 32);
    gtk_widget_set_valign(icon, GTK_ALIGN_START);
    gtk_widget_set_margin_top(icon, 12);
    gtk_widget_set_margin_start(icon, 12);
    gtk_widget_add_css_class(icon, "dim-label");
    gtk_box_append(GTK_BOX(card), icon);
    GtkWidget *texts = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_hexpand(texts, TRUE);
    gtk_widget_set_margin_top(texts, 12);
    gtk_widget_set_margin_bottom(texts, 12);
    gtk_widget_set_margin_end(texts, 12);
    const char *kind = from == GAUDIT_INFO_SIMPLIFIED
        ? _("This is the report at the level chosen in the header bar, the same as Home shows.")
        : from == GAUDIT_INFO_REPORT
        ? _("This is the report at the level chosen in the header bar, the same as Home shows, "
            "made with the parameters above it. Each change to them is kept at once. Update makes "
            "the report again with them, and Undo restores what it was made with.")
        : NULL;
    const char *about_params = from == GAUDIT_INFO_REPORT ? task->about_parameters : NULL;
    for (int i = 0; i < 3; i++) {
        const char *t = i == 0 ? kind : i == 1 ? (text != NULL ? _(text) : NULL)
                                               : (about_params != NULL ? _(about_params) : NULL);
        if (t == NULL)
            continue;
        GtkWidget *label = gtk_label_new(t);
        gtk_label_set_use_markup(GTK_LABEL(label), FALSE);
        gtk_label_set_wrap(GTK_LABEL(label), TRUE);
        gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
        gtk_box_append(GTK_BOX(texts), label);
    }
    gtk_box_append(GTK_BOX(card), texts);
    adw_preferences_group_add(group, card);
    adw_preferences_page_add(page, group);
}

AdwNavigationPage *gaudit_plugin_about_page_new(const GauditTaskInfo *task, GauditInfoFrom from)
{
    AdwPreferencesPage *page = ADW_PREFERENCES_PAGE(adw_preferences_page_new());
    /* A header: the plugin's own icon, as in the sidebar, and its name. */
    AdwPreferencesGroup *head = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
    GtkWidget *icon = gtk_image_new_from_icon_name(task->icon);
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 64);
    gtk_widget_add_css_class(icon, "dim-label");
    gtk_box_append(GTK_BOX(box), icon);
    GtkWidget *name = gtk_label_new(_(task->title));
    gtk_label_set_use_markup(GTK_LABEL(name), FALSE);
    gtk_label_set_wrap(GTK_LABEL(name), TRUE);
    gtk_label_set_justify(GTK_LABEL(name), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(name, "title-1");
    gtk_box_append(GTK_BOX(box), name);
    /* The short description under the name, as an About dialog has it. */
    GtkWidget *summary = gtk_label_new(_(task->summary));
    gtk_label_set_use_markup(GTK_LABEL(summary), FALSE);
    gtk_label_set_wrap(GTK_LABEL(summary), TRUE);
    gtk_label_set_justify(GTK_LABEL(summary), GTK_JUSTIFY_CENTER);
    gtk_label_set_max_width_chars(GTK_LABEL(summary), 50);
    gtk_widget_add_css_class(summary, "dim-label");
    gtk_box_append(GTK_BOX(box), summary);
    adw_preferences_group_add(head, box);
    adw_preferences_page_add(page, head);

    /* The main point here: what the plugin does, in full. */
    AdwPreferencesGroup *what = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(what, _("What It Does"));
    GtkWidget *details = gtk_label_new(_(task->details));
    gtk_label_set_use_markup(GTK_LABEL(details), FALSE);
    gtk_label_set_wrap(GTK_LABEL(details), TRUE);
    gtk_label_set_xalign(GTK_LABEL(details), 0.0f);
    adw_preferences_group_add(what, details);
    adw_preferences_page_add(page, what);

    /* Why it matters, then how, for the page the user came from. */
    if (task->why != NULL) {
        AdwPreferencesGroup *why = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
        adw_preferences_group_set_title(why, _("Why It Matters"));
        add_text(why, _(task->why));
        adw_preferences_page_add(page, why);
    }
    add_from(page, task, from);

    /* Inside the plugin the content's title becomes "<plugin> › Information". */
    return gaudit_page_wrap(GTK_WIDGET(page), _("Information"), "about");
}

AdwNavigationPage *gaudit_home_info_page_new(void)
{
    /* Home is not a plugin, but its page reads the same way: Home's own
     * texts in the shape of a plugin's description. */
    static const GauditTaskInfo home = {
        .id = "home",
        .title = N_("Home"),
        .summary = N_("Overall status"),
        .icon = "gaudit-page-home-symbolic",
        .details = N_("Home shows the state of this computer at a glance. At the top, which "
                      "computer this is and how the program checks it. Below, one group for each "
                      "check, with a short summary of what it found: a check mark when all is "
                      "well, a warning where something needs your attention. The shield at the top "
                      "sums them all up."),
        .why = N_("Security problems are easy to miss when they are spread over many places: an "
                  "update that never ran, a firewall that is off, a key others can read. One "
                  "page shows whether the basics are in place, without you having to know where "
                  "to look. A check mark means no signs of trouble were found, not that the "
                  "computer is proven safe."),
        .about_report = N_("Report Level, in the header bar, decides how thorough the reports "
                           "are, here and on each check's own page: Quick is fast and runs every "
                           "time the program opens; higher levels look further and take longer. "
                           "Picking a level again shows what was found at it before, until Reload "
                           "checks again.\n\nThe arrow in a group's title leads to that check's "
                           "report. Checks that need administrator rights wait until you switch "
                           "to administrator with the switch in the header bar; Home never asks "
                           "for the password when it opens."),
    };
    AdwNavigationPage *page = gaudit_plugin_about_page_new(&home, GAUDIT_INFO_HOME);
    return page;
}

void gaudit_plugin_about_dialog(const GauditTaskInfo *task, GtkWidget *parent)
{
    /* As gAudit's own About dialog. The built-in plugins are part of gAudit:
     * its owner, license and source. A plugin from another owner gives its
     * own, and says it is not reviewed by gAudit, once such plugins exist. */
    AdwDialog *about = adw_about_dialog_new();
    AdwAboutDialog *a = ADW_ABOUT_DIALOG(about);
    adw_about_dialog_set_application_name(a, _(task->title));
    adw_about_dialog_set_application_icon(a, task->icon);
    adw_about_dialog_set_comments(a, _(task->summary));
    adw_about_dialog_set_version(a, GAUDIT_VERSION);
    adw_about_dialog_set_developer_name(a, GAUDIT_DEVELOPER);
    adw_about_dialog_set_license_type(a, GTK_LICENSE_GPL_3_0_ONLY);
    adw_about_dialog_set_website(a, GAUDIT_WEBSITE);
    adw_dialog_present(about, parent);
}

/* --- Page 1: settings ----------------------------------------------------- */

static GtkWidget *build_settings(const GauditTaskInfo *task)
{
    AdwPreferencesPage *page = ADW_PREFERENCES_PAGE(adw_preferences_page_new());

    AdwPreferencesGroup *about = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_description(about, _(task->summary));
    adw_preferences_group_add(about, gaudit_teaser_row_new(_(task->details)));
    adw_preferences_page_add(page, about);

    AdwPreferencesGroup *params = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(params, _("What to check"));
    for (gsize i = 0; i < task->n_params; i++) {
        const GauditTaskParam *p = &task->params[i];
        AdwSwitchRow *row = ADW_SWITCH_ROW(adw_switch_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), _(p->title));
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), _(p->subtitle));
        adw_switch_row_set_active(row, p->default_value);
        g_object_set_data(G_OBJECT(row), "gaudit-param", (gpointer)p->id);
        adw_preferences_group_add(params, GTK_WIDGET(row));
    }
    if (task->n_params > 0)
        adw_preferences_page_add(page, params);
    else
        g_object_unref(g_object_ref_sink(params));  /* nothing to set */
    if (task->param_folders)
        adw_preferences_page_add(page, ADW_PREFERENCES_GROUP(gaudit_folders_group_new(task)));
    if (task->param_read_limit)
        adw_preferences_page_add(page, read_limit_group(task, TRUE));

    AdwPreferencesGroup *actions = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    /* Opens page 2; the page's one action, so the default. */
    GtkWidget *start = gaudit_action_button_new(_("Start"), TRUE, TRUE);
    g_signal_connect(start, "clicked", G_CALLBACK(on_start_clicked), (gpointer)task);
    if (task->n_params > 0 || task->param_folders || task->param_read_limit || task->param_caches) {
        /* Home runs without parameters, every time the same. */
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        GtkWidget *note = gtk_label_new(_("Applies to the full report only, not to Home"));
        gtk_label_set_wrap(GTK_LABEL(note), TRUE);
        gtk_label_set_xalign(GTK_LABEL(note), 1.0f);
        gtk_widget_set_hexpand(note, TRUE);
        gtk_widget_add_css_class(note, "dim-label");
        gtk_widget_add_css_class(note, "caption");
        gtk_box_append(GTK_BOX(row), note);
        gtk_box_append(GTK_BOX(row), start);
        adw_preferences_group_add(actions, row);
    } else {
        adw_preferences_group_add(actions, start);
    }
    adw_preferences_page_add(page, actions);

    return GTK_WIDGET(page);
}

/* --- Missing software ----------------------------------------------------- */

/* What is copied is the text in the field, as the user sees it, never
 * data kept beside it: changing what gets copied then means changing what
 * is shown. It is also compared with the command the field was made from,
 * and a difference means something has changed the field: nothing is
 * copied then. */
static void on_copy_clicked(GtkButton *button, gpointer user_data)
{
    GtkLabel *label = GTK_LABEL(user_data);
    const char *shown = gtk_label_get_text(label);
    const char *expected = g_object_get_data(G_OBJECT(button), "gaudit-command");
    gboolean file = g_object_get_data(G_OBJECT(button), "gaudit-file") != NULL;
    if (shown == NULL || g_strcmp0(shown, expected) != 0) {
        g_warning("gaudit: the command field no longer shows its command; not copied");
        show_toast(GTK_WIDGET(button), file ? _("The text shown has changed, so it was not copied")
                                            : _("The command shown has changed, so it was not copied"));
        return;
    }
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(button)), shown);
    show_toast(GTK_WIDGET(button), file ? _("Text copied") : _("Command copied"));
}

/* --- Running a fix ---------------------------------------------------------
 *
 * The button beside the copy button runs the fix the command shows, after
 * the same check as copying: the field must still show the command it was
 * made from. What runs is never that text: it is a fixed operation of the
 * plugin's (its arguments built from the cached collection), done by the
 * orchestrator as the user. */

typedef struct {
    GtkWidget *button;   /* weak */
    GtkWidget *result;   /* weak: the line under the field */
    gboolean fixed;
    guint mode;
    GauditFixedFn on_fixed;
    gpointer data;       /* the page's, held by the button */
    const char *failed;  /* the step's own text for an error, held by the button */
} FixRun;

static void fix_run_free(FixRun *r)
{
    if (r->button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->button), (gpointer *)&r->button);
    if (r->result != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->result), (gpointer *)&r->result);
    g_free(r);
}

static gboolean on_fix_line(const char *line, gpointer user_data)
{
    FixRun *r = user_data;
    unsigned mode;
    char end;
    if (r->fixed || sscanf(line, "(fixed (mode %u)%c", &mode, &end) != 2 || end != ')'
        || mode > 07777)
        return FALSE;
    r->fixed = TRUE;
    r->mode = mode;
    return TRUE;
}

static void on_fix_done(gboolean broken, gpointer user_data)
{
    FixRun *r = user_data;
    if (r->result != NULL) {
        g_autofree char *text = NULL;
        if (!broken && r->fixed)
            /* Translators: %04o is the new permissions, e.g. 0600. */
            text = g_strdup_printf(_("Done: the permissions are now %04o."), r->mode);
        gtk_label_set_text(GTK_LABEL(r->result),
                           text != NULL ? text : _("It could not be changed. Nothing was done."));
        gtk_widget_set_visible(r->result, TRUE);
    }
    /* The step is over, whatever came of it: gray until the page is opened again. */
    grey_run(r->button);
    if (!broken && r->fixed && r->on_fixed != NULL && r->button != NULL)
        r->on_fixed(r->data);
    fix_run_free(r);
}

static void on_session_fix_done(gaudit_run_status status, const GauditRunResult *result,
                                gpointer user_data)
{
    FixRun *r = user_data;
    gboolean done = status == GAUDIT_RUN_OK && result != NULL
                    && result->kind == GAUDIT_RESULT_EXEC && result->exec.status == 0;
    if (r->result != NULL) {
        g_autofree char *text = NULL;
        if (done)
            text = g_strdup(_("Done. It is checked again now."));
        else if (status == GAUDIT_RUN_CANCELLED)
            text = g_strdup(_("Canceled, so nothing was run."));
        else if (status == GAUDIT_RUN_DENIED)
            text = g_strdup(gaudit_session_can_elevate()
                                ? _("The password was not accepted, so nothing was run.")
                                : _("It needs an administrator's account, so nothing was run."));
        else if (status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_EXEC
                 && r->failed != NULL)
            /* Translators: %d is a program's exit code, then the step's
             * own explanation of what it most likely means. */
            text = g_strdup_printf(_("It stopped with an error (exit code %d). %s"),
                                   result->exec.status, r->failed);
        else if (status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_EXEC)
            /* Translators: %d is a program's exit code. Unsigned packages,
             * for one, stop apt: it never installs them from here. */
            text = g_strdup_printf(_("It stopped with an error (exit code %d). Run the command in a "
                                     "terminal to see what it says; apt stops, for one, rather than "
                                     "install packages that are not signed."), result->exec.status);
        else
            text = g_strdup(_("It could not be run."));
        gtk_label_set_text(GTK_LABEL(r->result), text);
        gtk_widget_set_visible(r->result, TRUE);
    }
    /* The step is over, whatever came of it: gray until the page is opened again. */
    grey_run(r->button);
    if (done && r->on_fixed != NULL && r->button != NULL)
        r->on_fixed(r->data);
    fix_run_free(r);
}

static void on_run_clicked(GtkButton *button, gpointer user_data)
{
    GtkLabel *label = GTK_LABEL(user_data);
    const char *shown = gtk_label_get_text(label);
    const char *expected = g_object_get_data(G_OBJECT(button), "gaudit-command");
    if (shown == NULL || g_strcmp0(shown, expected) != 0) {
        g_warning("gaudit: the command field no longer shows its command; not run");
        show_toast(GTK_WIDGET(button), _("The command shown has changed, so it was not run"));
        return;
    }
    const char *const *args = g_object_get_data(G_OBJECT(button), "gaudit-run");
    FixRun *r = g_new0(FixRun, 1);
    r->button = GTK_WIDGET(button);
    g_object_add_weak_pointer(G_OBJECT(button), (gpointer *)&r->button);
    r->result = g_object_get_data(G_OBJECT(button), "gaudit-result");
    r->on_fixed = (GauditFixedFn)g_object_get_data(G_OBJECT(button), "gaudit-fixed");
    r->data = g_object_get_data(G_OBJECT(button), "gaudit-fixed-data");
    r->failed = g_object_get_data(G_OBJECT(button), "gaudit-failed");
    if (r->result != NULL)
        g_object_add_weak_pointer(G_OBJECT(r->result), (gpointer *)&r->result);
    grey_run(GTK_WIDGET(button));  /* and those that do the same, while it runs */
    if (args[0] != NULL && strcmp(args[0], "session") == 0) {
        /* A system tool as root: through the session, waiting for the
         * switch like any other run. Only the operation's name goes. */
        g_autofree char *command = g_strjoinv(" ", (char **)args + 1);
        if (r->result != NULL) {
            gtk_label_set_text(GTK_LABEL(r->result),
                _("In progress. It needs administrator rights: use the switch in the header bar "
                  "if asked."));
            gtk_widget_set_visible(r->result, TRUE);
        }
        if (!gaudit_session_run(command, NULL, on_session_fix_done, r)) {
            if (r->result != NULL)
                gtk_label_set_text(GTK_LABEL(r->result), _("It is already in progress."));
            ungrey_run(GTK_WIDGET(button));  /* it never started */
            fix_run_free(r);
        }
        return;
    }
    gaudit_orchestrator_start(args, 30, FALSE, on_fix_line, on_fix_done, r);
}

GtkWidget *gaudit_command_field_new(const char *command_text)
{
    return gaudit_command_field_new_run(command_text, NULL);
}

GtkWidget *gaudit_file_field_new(const char *text)
{
    GtkWidget *field = gaudit_command_field_new_step(text, NULL, NULL);
    GtkWidget *copy = gtk_widget_get_last_child(field);
    gtk_widget_set_valign(copy, GTK_ALIGN_START);
    gtk_widget_set_margin_top(copy, 6);
    g_object_set_data(G_OBJECT(copy), "gaudit-file", GINT_TO_POINTER(1));
    gtk_widget_set_tooltip_text(copy, _("Copy the text"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(copy),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, _("Copy the text"), -1);
    return field;
}

GtkWidget *gaudit_command_field_new_run(const char *command_text, const char *const *run_args)
{
    return gaudit_command_field_new_step(command_text, run_args, NULL);
}

GtkWidget *gaudit_command_field_new_step(const char *command_text, const char *const *run_args,
                                         const char *failed)
{
    char *command = g_strdup(command_text);
    /* The command field: read-only, selectable, always left-to-right.
     * Plain text: never markup, so what is shown is the command itself. */
    GtkWidget *field = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(field, "card");
    gtk_widget_set_direction(field, GTK_TEXT_DIR_LTR);
    GtkWidget *cmd_label = gtk_label_new(command);
    gtk_label_set_use_markup(GTK_LABEL(cmd_label), FALSE);
    gtk_label_set_use_underline(GTK_LABEL(cmd_label), FALSE);
    gtk_label_set_selectable(GTK_LABEL(cmd_label), TRUE);
    gtk_label_set_wrap(GTK_LABEL(cmd_label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(cmd_label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(cmd_label), 0.0f);
    gtk_widget_add_css_class(cmd_label, "monospace");
    gtk_widget_set_hexpand(cmd_label, TRUE);
    gtk_widget_set_margin_top(cmd_label, 12);
    gtk_widget_set_margin_bottom(cmd_label, 12);
    gtk_widget_set_margin_start(cmd_label, 12);
    gtk_box_append(GTK_BOX(field), cmd_label);

    GtkWidget *copy = gtk_button_new_from_icon_name("edit-copy-symbolic");
    gtk_widget_add_css_class(copy, "flat");
    gtk_widget_set_valign(copy, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_end(copy, 6);
    gtk_widget_set_tooltip_text(copy, _("Copy command"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(copy),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, _("Copy command"), -1);
    g_object_set_data_full(G_OBJECT(copy), "gaudit-command", command, g_free);
    /* The label lives as long as the button: both are children of field. */
    g_signal_connect(copy, "clicked", G_CALLBACK(on_copy_clicked), cmd_label);
    gtk_box_append(GTK_BOX(field), copy);
    if (run_args == NULL)
        return field;

    GtkWidget *run = gtk_button_new_from_icon_name("gaudit-run-symbolic");
    gtk_widget_add_css_class(run, "flat");
    gtk_widget_set_valign(run, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_end(run, 6);
    gtk_widget_set_tooltip_text(run, _("Run this command"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(run),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, _("Run this command"), -1);
    g_object_set_data_full(G_OBJECT(run), "gaudit-command", g_strdup(command_text), g_free);
    g_object_set_data_full(G_OBJECT(run), "gaudit-run", g_strdupv((char **)run_args),
                           (GDestroyNotify)g_strfreev);
    if (failed != NULL)
        g_object_set_data_full(G_OBJECT(run), "gaudit-failed", g_strdup(failed), g_free);
    g_signal_connect(run, "clicked", G_CALLBACK(on_run_clicked), cmd_label);
    gtk_box_append(GTK_BOX(field), run);

    /* The field and, under it, what running it did. */
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(box), field);
    /* Shown from the start, empty, so the line it takes is there already:
     * a short result then moves nothing below it. */
    GtkWidget *result = wrapped_label("");
    gtk_widget_add_css_class(result, "dim-label");
    gtk_box_append(GTK_BOX(box), result);
    g_object_set_data(G_OBJECT(run), "gaudit-result", result);
    return box;
}


static void on_install_clicked(GtkButton *button, gpointer user_data)
{
    (void)user_data;
    /* TODO: install via PackageKit (D-Bus). Fallback: pkexec with the
     * backend's fixed argv, and say clearly in the UI that it is a fallback.
     * As with copying: before installing, the field's shown text must equal
     * the command built from the backend's fixed table; if not, install
     * nothing. The packages come from the table, never parsed from the field. */
    show_toast(GTK_WIDGET(button), _("Installing is not implemented yet."));
}

static GtkWidget *build_missing(const gaudit_pkg_backend *pkg, GPtrArray *missing)
{
    g_ptr_array_add(missing, NULL);  /* NULL-terminate for g_strjoinv */
    g_autofree char *list = g_strjoinv(", ", (char **)missing->pdata);
    g_autofree char *names = g_strjoinv(" ", (char **)missing->pdata);
    g_autofree char *command = g_strjoin(" ", pkg->manual_install_command, names, NULL);

    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());

    gaudit_status_page_top(status);
    /* The question mark, as on every page that asks something of the user. */
    adw_status_page_set_icon_name(status, "gaudit-status-unknown-symbolic");
    adw_status_page_set_title(status, _("Software is missing"));
    /* Translators: %s is a comma-separated list of package names. */
    g_autofree char *description =
        g_strdup_printf(_("This check needs software that is not installed: %s."), list);
    adw_status_page_set_description(status, description);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);

    gtk_box_append(GTK_BOX(box),
                   wrapped_label(_("You can install it with the button below, or copy "
                                   "this command and run it in a terminal yourself:")));

    gtk_box_append(GTK_BOX(box), gaudit_command_field_new(command));

    GtkWidget *install = gtk_button_new_with_label(_("Install"));
    gtk_widget_add_css_class(install, "pill");
    gtk_widget_add_css_class(install, "suggested-action");
    gtk_widget_set_halign(install, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_top(install, 12);
    g_signal_connect(install, "clicked", G_CALLBACK(on_install_clicked), NULL);
    gtk_box_append(GTK_BOX(box), install);

    GtkWidget *note = wrapped_label(_("Installing uses the system's software service "
                                      "and asks for your password."));
    gtk_label_set_xalign(GTK_LABEL(note), 0.5f);
    gtk_label_set_justify(GTK_LABEL(note), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(note, "dim-label");
    gtk_widget_add_css_class(note, "caption");
    gtk_box_append(GTK_BOX(box), note);

    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    adw_status_page_set_child(status, clamp);
    return GTK_WIDGET(status);
}

static GtkWidget *build_unsupported(void)
{
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    /* The cross: nothing here can be checked or done. */
    adw_status_page_set_icon_name(status, "gaudit-status-unavailable-symbolic");
    adw_status_page_set_title(status, _("Not available on this system"));
    adw_status_page_set_description(status,
        _("This check is not supported on this operating system yet."));
    return GTK_WIDGET(status);
}

AdwNavigationPage *gaudit_missing_software_page_new(const gaudit_pkg_backend *pkg,
                                                    const char *title,
                                                    const char *const *packages)
{
    g_autoptr(GPtrArray) missing = g_ptr_array_new();
    for (const char *const *p = packages; p != NULL && *p != NULL; p++)
        g_ptr_array_add(missing, (gpointer)*p);
    return gaudit_page_wrap(build_missing(pkg, missing), title, "missing-software");
}

AdwNavigationPage *gaudit_task_page_new(const GauditTaskInfo *task,
                                       const gaudit_pkg_backend *pkg)
{
    g_autoptr(GPtrArray) missing = gaudit_task_missing_packages(task, pkg);
    GtkWidget *content;

    if (missing == NULL)
        content = build_unsupported();
    else if (missing->len > 0)
        content = build_missing(pkg, missing);
    else
        content = build_settings(task);

    return gaudit_page_wrap(content, _(task->title), task->id);
}

/* --- Answers to a program that asks one thing at a time ------------------- */

static GtkWidget *answer_label(const char *text, gboolean literal, gboolean strong)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_use_markup(GTK_LABEL(l), FALSE);
    gtk_label_set_use_underline(GTK_LABEL(l), FALSE);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(l), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_widget_set_valign(l, GTK_ALIGN_BASELINE_FILL);
    if (literal) {
        gtk_widget_add_css_class(l, "monospace");
        gtk_widget_set_direction(l, GTK_TEXT_DIR_LTR);
        gtk_label_set_selectable(GTK_LABEL(l), TRUE);
    }
    if (strong) {
        PangoAttrList *attrs = pango_attr_list_new();
        pango_attr_list_insert(attrs, pango_attr_weight_new(PANGO_WEIGHT_BOLD));
        gtk_label_set_attributes(GTK_LABEL(l), attrs);
        pango_attr_list_unref(attrs);
    }
    return l;
}

GtkWidget *gaudit_answers_new(const char *ask_heading, const char *type_heading, const GauditAnswer *a, size_t n)
{
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_column_spacing(GTK_GRID(grid), 18);
    gtk_grid_set_row_spacing(GTK_GRID(grid), 4);
    GtkWidget *head_ask = answer_label(ask_heading, FALSE, FALSE);
    GtkWidget *head_type = answer_label(type_heading, FALSE, FALSE);
    gtk_widget_add_css_class(head_ask, "caption-heading");
    gtk_widget_add_css_class(head_type, "caption-heading");
    gtk_grid_attach(GTK_GRID(grid), head_ask, 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), head_type, 1, 0, 1, 1);
    int row = 1;
    for (size_t i = 0; i < n; i++) {
        GtkWidget *ask = answer_label(a[i].ask, a[i].literal, FALSE);
        gtk_widget_set_hexpand(ask, TRUE);
        if (i > 0)
            gtk_widget_set_margin_top(ask, 8);
        gtk_grid_attach(GTK_GRID(grid), ask, 0, row, 1, 1);
        GtkWidget *type;
        if (a[i].type == NULL) {
            type = gtk_shortcut_label_new("Return");
            gtk_widget_set_halign(type, GTK_ALIGN_START);
            gtk_widget_set_valign(type, GTK_ALIGN_CENTER);
        } else {
            type = answer_label(a[i].type, a[i].typed, a[i].typed);
        }
        if (i > 0)
            gtk_widget_set_margin_top(type, 8);
        gtk_grid_attach(GTK_GRID(grid), type, 1, row, 1, 1);
        row++;
        if (a[i].note != NULL) {
            GtkWidget *note = answer_label(a[i].note, FALSE, FALSE);
            gtk_widget_add_css_class(note, "dim-label");
            gtk_widget_add_css_class(note, "caption");
            gtk_grid_attach(GTK_GRID(grid), note, 0, row, 2, 1);
            row++;
        }
    }
    /* In a card, with margins inside it. */
    GtkWidget *pad = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(pad, "card");
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);
    gtk_box_append(GTK_BOX(pad), grid);
    return pad;
}
