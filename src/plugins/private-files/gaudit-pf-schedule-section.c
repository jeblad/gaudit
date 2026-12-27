/* SPDX-License-Identifier: GPL-3.0-only */
/* The Schedule section of Private Files' page (AGENTS.md, "A search on a
 * schedule"): how often the search runs by itself, as a conf page has it.
 * The choice on the right, Apply the default; Undo at the far left puts
 * back what the page opened with. The orchestrator writes the user's timer
 * as the user ("secrets schedule"); what is set up is read again from the
 * timer's own files, never assumed. */
#include "config.h"

#include <glib/gi18n-lib.h>
#include <string.h>

#include "gaudit-private-files.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"
#include "gaudit-window.h"
#include "pf-schedule.h"

#define P_(s) g_dgettext(GAUDIT_PRIVATE_FILES_DOMAIN, s)

/* The choices: Never first, then the profiles. */
#define CHOICE_NEVER 0

typedef struct {
    GtkWidget *combo, *undo, *apply;  /* weak */
    int open;       /* the profile the page opened with, -1 never */
    int now;        /* the profile set up now, -1 never; -2 not the program's files */
    int target;
    char result[16];
    gboolean undoing, busy;
    int refs;
} Sched;

static void sched_unref(Sched *u)
{
    if (--u->refs == 0)
        g_free(u);
}

static void weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

/* What is set up now, read from the user's own unit files. */
static int read_now(void)
{
    g_autofree char *units = g_build_filename(g_get_home_dir(), ".config", "systemd", "user", NULL);
    char id[16];
    int state = gaudit_pf_sched_own(units, GAUDIT_PF_SCHEDULE_PATH, id, sizeof id);
    if (state == 3)
        return -2;
    return state == 1 || state == 2 ? gaudit_pf_sched_from_id(id) : -1;
}

static int chosen(Sched *u)
{
    guint i = u->combo != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->combo)) : CHOICE_NEVER;
    return i == CHOICE_NEVER ? -1 : (int)i - 1;
}

static void buttons(Sched *u)
{
    gboolean mine = u->now != -2;
    if (u->combo != NULL)
        gtk_widget_set_sensitive(u->combo, mine && !u->busy);
    if (u->apply != NULL)
        gtk_widget_set_sensitive(u->apply, mine && !u->busy && chosen(u) != u->now);
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, mine && !u->busy && u->now != u->open);
}

static void say(Sched *u, const char *text, gboolean warning)
{
    GtkRoot *root = u->apply != NULL ? gtk_widget_get_root(u->apply) : NULL;
    if (root == NULL || !GAUDIT_IS_WINDOW(root) || text == NULL)
        return;
    if (warning)
        gaudit_window_toast_warning(GAUDIT_WINDOW(root), text);
    else
        gaudit_window_toast(GAUDIT_WINDOW(root), text);
}

static gboolean on_line(const char *line, gpointer data)
{
    Sched *u = data;
    return u->result[0] == '\0' && sscanf(line, "(pf-schedule-done (result \"%15[a-z-]\"))", u->result) == 1;
}

static void on_done(gboolean broken, gpointer data)
{
    Sched *u = data;
    const char *r = broken || u->result[0] == '\0' ? "error" : u->result;
    u->busy = FALSE;
    u->now = read_now();   /* what is set up, read again */
    if (strcmp(r, "foreign") == 0)
        say(u, P_("Files of that name not written by the program are there, so nothing was changed."), TRUE);
    else if (strcmp(r, "error") == 0)
        say(u, P_("The schedule could not be changed."), TRUE);
    else
        say(u, u->now < 0 ? P_("The search no longer runs by itself.") : P_("The search runs by itself now."), FALSE);
    if (u->undoing && u->combo != NULL && u->now >= -1)
        adw_combo_row_set_selected(ADW_COMBO_ROW(u->combo), u->now >= 0 ? (guint)u->now + 1 : CHOICE_NEVER);
    buttons(u);
    sched_unref(u);
}

static void write_it(Sched *u, int target, gboolean undoing)
{
    u->target = target;
    u->undoing = undoing;
    u->busy = TRUE;
    u->result[0] = '\0';
    u->refs++;
    buttons(u);
    const char *args[] = { "secrets", "schedule", target < 0 ? "off" : gaudit_pf_sched_id(target), NULL };
    gaudit_orchestrator_start(args, 90, FALSE, on_line, on_done, u);
}

static void on_apply(GtkButton *b, gpointer data)
{
    (void)b;
    Sched *u = data;
    write_it(u, chosen(u), FALSE);
}

static void on_undo(GtkButton *b, gpointer data)
{
    (void)b;
    Sched *u = data;
    write_it(u, u->open, TRUE);
}

static void on_choice(GObject *o, GParamSpec *p, gpointer data)
{
    (void)o;
    (void)p;
    buttons(data);
}

static void sched_free(gpointer p)
{
    sched_unref(p);
}

GtkWidget *gaudit_private_files_schedule(void)
{
    Sched *u = g_new0(Sched, 1);
    u->refs = 1;
    u->now = u->open = read_now();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    g_object_set_data_full(G_OBJECT(box), "gaudit-schedule", u, sched_free);

    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    GtkStringList *names = gtk_string_list_new(NULL);
    gtk_string_list_append(names, P_("Never"));
    gtk_string_list_append(names, P_("Every week"));
    gtk_string_list_append(names, P_("About every two weeks"));
    gtk_string_list_append(names, P_("Every month"));
    AdwComboRow *row = ADW_COMBO_ROW(adw_combo_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), P_("Search Automatically"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row),
        u->now == -2 ? P_("Files of that name not written by the program are there; change them by hand")
                     : P_("At the Normal level, at the lowest priority, and only on mains power"));
    adw_combo_row_set_model(row, G_LIST_MODEL(names));
    g_object_unref(names);
    adw_combo_row_set_selected(row, u->now >= 0 ? (guint)u->now + 1 : CHOICE_NEVER);
    adw_preferences_group_add(group, GTK_WIDGET(row));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(group));
    weak(&u->combo, GTK_WIDGET(row));

    /* Undo at the far left, Apply at the right, the default. */
    GtkWidget *line = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gtk_button_new_with_mnemonic(P_("_Undo"));
    gtk_widget_set_tooltip_text(undo, P_("Put back the schedule the page opened with"));
    gtk_box_append(GTK_BOX(line), undo);
    GtkWidget *gap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(gap, TRUE);
    gtk_box_append(GTK_BOX(line), gap);
    GtkWidget *apply = gtk_button_new_with_mnemonic(P_("_Apply"));
    gtk_widget_add_css_class(apply, "suggested-action");
    gtk_box_append(GTK_BOX(line), apply);
    gtk_box_append(GTK_BOX(box), line);
    weak(&u->undo, undo);
    weak(&u->apply, apply);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_undo), u);
    g_signal_connect(apply, "clicked", G_CALLBACK(on_apply), u);
    g_signal_connect(row, "notify::selected", G_CALLBACK(on_choice), u);
    buttons(u);
    return box;
}
