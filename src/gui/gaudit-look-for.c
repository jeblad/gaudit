/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-look-for.h"
#include "gaudit-task-page.h"
#include "gaudit-window.h"
#include "look-for.h"

#include <glib/gi18n.h>
#include <string.h>

/* The user's own list of file names Private Files also looks for
 * (AGENTS.md, "The user's own list"), edited in place: a row is only
 * selected; the last row is a plus sign, or the selected entry in a field
 * saved with Enter, and a bin. Only names, never paths or content, as the
 * group's description says. Each row says how its entry is used. */
typedef struct {
    const GauditTaskInfo *task;
    AdwPreferencesGroup *group;  /* weak; the widgets below are in it */
    GtkWidget *list, *add, *add_row, *entry;
    GPtrArray *rows;
    char *selected;              /* the selected entry, or NULL */
    gboolean adding;             /* the field is for a new entry */
    gboolean filling;
    gboolean fresh;
} LookFor;

static void look_for_free(gpointer p)
{
    LookFor *f = p;
    if (f->group != NULL)
        g_object_remove_weak_pointer(G_OBJECT(f->group), (gpointer *)&f->group);
    g_ptr_array_unref(f->rows);
    g_free(f->selected);
    g_free(f);
}

/* What a change came to, as a toast (a warning stays until closed). */
static void toast(LookFor *f, const char *text, gboolean warning)
{
    GtkRoot *root = text != NULL && f->group != NULL ? gtk_widget_get_root(GTK_WIDGET(f->group)) : NULL;
    if (root == NULL || !GAUDIT_IS_WINDOW(root))
        return;
    if (warning)
        gaudit_window_toast_warning(GAUDIT_WINDOW(root), text);
    else
        gaudit_window_toast(GAUDIT_WINDOW(root), text);
}

/* How the entry is used: one line of facts. */
static char *how_used(const char *text, const char **icon)
{
    gaudit_lf_entry e;
    *icon = "gaudit-documents-symbolic";
    gaudit_lf_check c = gaudit_lf_parse(text, &e);
    if (c == GAUDIT_LF_PATH_GIVEN)
        return g_strdup(_("Not used: only names are looked for, without “/”"));
    if (c != GAUDIT_LF_OK)
        return g_strdup(_("Not used: not read as a name"));
    g_autoptr(GPtrArray) parts = g_ptr_array_new_with_free_func(g_free);
    if (e.kind == GAUDIT_LF_NAME) {
        g_ptr_array_add(parts, g_strdup(_("Name")));
        g_ptr_array_add(parts, g_strdup(_("looked for at every level")));
    } else {
        g_ptr_array_add(parts, g_strdup(_("Pattern")));
        g_ptr_array_add(parts, g_strdup(_("names like this, at every level")));
    }
    if (e.broad)
        g_ptr_array_add(parts, g_strdup(_("matches many files, so the report can be long")));
    g_ptr_array_add(parts, NULL);
    /* Translators: the separator between the facts on a row. */
    return g_strjoinv(_(" · "), (char **)parts->pdata);
}

static void on_row_activated(AdwActionRow *row, gpointer data);

static GtkWidget *entry_row(LookFor *f)
{
    GtkWidget *row = adw_action_row_new();
    /* The user's own text: plain, never markup. */
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    GtkWidget *icon = gtk_image_new();
    adw_action_row_add_prefix(ADW_ACTION_ROW(row), icon);
    g_object_set_data(G_OBJECT(row), "gaudit-icon", icon);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
    g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), f);
    return row;
}

/* The last row as the state has it: the plus sign, or the field. */
static void fill_last(LookFor *f)
{
    gboolean field = f->selected != NULL || f->adding;
    gtk_widget_set_visible(f->add_row, !field);
    gtk_widget_set_visible(f->entry, field);
    const char *want = f->selected != NULL ? f->selected : "";
    if (field && !f->adding && strcmp(gtk_editable_get_text(GTK_EDITABLE(f->entry)), want) != 0)
        gtk_editable_set_text(GTK_EDITABLE(f->entry), want);
}

static void fill(LookFor *f)
{
    g_auto(GStrv) list = gaudit_task_look_for_kept(f->task);
    guint n = g_strv_length(list);
    GtkListBoxRow *chosen = NULL;
    f->filling = TRUE;
    while (f->rows->len > n) {
        adw_preferences_group_remove(f->group, g_ptr_array_index(f->rows, f->rows->len - 1));
        g_ptr_array_remove_index(f->rows, f->rows->len - 1);
    }
    for (guint i = 0; i < n; i++) {
        if (i == f->rows->len) {
            GtkWidget *row = entry_row(f);
            gtk_list_box_insert(GTK_LIST_BOX(f->list), row, (int)i);
            g_ptr_array_add(f->rows, row);
        }
        GtkWidget *row = g_ptr_array_index(f->rows, i);
        const char *icon;
        g_autofree char *how = how_used(list[i], &icon);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), list[i]);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), how);
        gtk_image_set_from_icon_name(g_object_get_data(G_OBJECT(row), "gaudit-icon"), icon);
        g_object_set_data_full(G_OBJECT(row), "gaudit-entry", g_strdup(list[i]), g_free);
        if (g_strcmp0(list[i], f->selected) == 0)
            chosen = GTK_LIST_BOX_ROW(row);
    }
    if (chosen == NULL) {
        g_clear_pointer(&f->selected, g_free);
        gtk_list_box_unselect_all(GTK_LIST_BOX(f->list));
    } else if (gtk_list_box_get_selected_row(GTK_LIST_BOX(f->list)) != chosen) {
        gtk_list_box_select_row(GTK_LIST_BOX(f->list), chosen);
    }
    f->fresh = FALSE;
    f->filling = FALSE;
    fill_last(f);
}

static const char *refused_text(GauditLookForResult r)
{
    switch (r) {
    case GAUDIT_LOOK_FOR_OK:
        return NULL;
    case GAUDIT_LOOK_FOR_EMPTY:
        return _("Write a name or a pattern.");
    case GAUDIT_LOOK_FOR_PATH:
        return _("Write a file name without “/”, such as id_rsa or *.env.");
    case GAUDIT_LOOK_FOR_TOO_WIDE:
        return _("That would take in every file. Write a narrower name.");
    case GAUDIT_LOOK_FOR_LISTED:
        return _("That is already on the list.");
    case GAUDIT_LOOK_FOR_NOT_PLAIN:
        break;
    }
    return _("Use plain characters only, without “..” or “\\”, at most 255 bytes.");
}

/* text saved: added, or the selected entry changed. */
static void save(LookFor *f, const char *text)
{
    g_autofree char *kept = NULL;
    GauditLookForResult r = gaudit_task_set_look_for(f->task, f->adding ? NULL : f->selected, text, &kept);
    if (r != GAUDIT_LOOK_FOR_OK) {
        toast(f, refused_text(r), TRUE);
        return;
    }
    f->adding = FALSE;
    g_free(f->selected);
    f->selected = g_steal_pointer(&kept);
    fill(f);
    gaudit_lf_entry e;
    if (gaudit_lf_parse(f->selected, &e) == GAUDIT_LF_OK && e.broad)
        toast(f, _("This matches many files, so the report can be long."), TRUE);
}

static void on_enter(GtkWidget *entry, gpointer data)
{
    LookFor *f = data;
    if (f->selected != NULL || f->adding)
        save(f, gtk_editable_get_text(GTK_EDITABLE(entry)));
}

/* The plus sign: an empty field for a new entry. */
static void on_add(GtkButton *button, gpointer data)
{
    (void)button;
    LookFor *f = data;
    gtk_list_box_unselect_all(GTK_LIST_BOX(f->list));
    g_clear_pointer(&f->selected, g_free);
    f->adding = TRUE;
    gtk_editable_set_text(GTK_EDITABLE(f->entry), "");
    fill_last(f);
    gtk_widget_grab_focus(f->entry);
}

/* Not asked first: nothing is deleted, and Undo puts it back. A new
 * entry not saved is dropped. */
static void on_bin(GtkButton *button, gpointer data)
{
    (void)button;
    LookFor *f = data;
    if (f->selected != NULL)
        gaudit_task_remove_look_for(f->task, f->selected);
    g_clear_pointer(&f->selected, g_free);
    f->adding = FALSE;
    fill(f);
}

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    (void)list;
    LookFor *f = data;
    if (f->filling || f->group == NULL)
        return;
    g_free(f->selected);
    f->selected = row != NULL ? g_strdup(g_object_get_data(G_OBJECT(row), "gaudit-entry")) : NULL;
    f->fresh = f->selected != NULL;
    if (f->selected != NULL)
        f->adding = FALSE;
    fill_last(f);
}

/* A click on the selected row lets go of it, so the plus sign is back. */
static void on_row_activated(AdwActionRow *row, gpointer data)
{
    (void)row;
    LookFor *f = data;
    if (f->fresh) {
        f->fresh = FALSE;
        return;
    }
    gtk_list_box_unselect_all(GTK_LIST_BOX(f->list));
}

/* Esc lets go of a new entry too, as of a selected one. */
static gboolean on_key(GtkEventControllerKey *key, guint keyval, guint keycode, GdkModifierType state, gpointer data)
{
    (void)key;
    (void)keycode;
    LookFor *f = data;
    if (keyval != GDK_KEY_Escape || (state & gtk_accelerator_get_default_mod_mask()) != 0 || !f->adding)
        return FALSE;
    f->adding = FALSE;
    fill_last(f);
    return TRUE;
}

static GtkWidget *plain_row(GtkWidget *child)
{
    GtkWidget *row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), child);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    return row;
}

static GtkWidget *suffix_button(const char *icon, const char *label)
{
    GtkWidget *b = gtk_button_new_from_icon_name(icon);
    gtk_widget_add_css_class(b, "flat");
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(b, label);
    gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL, label, -1);
    return b;
}

GtkWidget *gaudit_look_for_group_new(const GauditTaskInfo *task)
{
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(group, _("Also Look For"));
    adw_preferences_group_set_description(group,
        _("File names the program also looks for, besides its own, wherever the level searches. "
          "They are found by name only: their content is never read for it."));

    LookFor *f = g_new0(LookFor, 1);
    f->task = task;
    f->group = group;
    f->rows = g_ptr_array_new();
    g_object_add_weak_pointer(G_OBJECT(group), (gpointer *)&f->group);
    g_object_set_data_full(G_OBJECT(group), "gaudit-look-for", f, look_for_free);

    f->add = gtk_button_new_from_icon_name("list-add-symbolic");
    gtk_widget_add_css_class(f->add, "flat");
    gtk_widget_set_halign(f->add, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(f->add, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(f->add, _("Add a Name"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(f->add), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Add a Name"), -1);
    f->add_row = plain_row(f->add);
    gtk_widget_set_size_request(f->add_row, -1, 50);
    adw_preferences_group_add(group, f->add_row);

    f->entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(f->entry), _("Name or pattern"));
    gtk_widget_set_tooltip_text(f->entry, _("Press Enter to save"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(f->entry), FALSE);
    GtkWidget *bin = suffix_button("gaudit-trash-symbolic", _("Remove from the List"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(f->entry), bin);
    adw_preferences_group_add(group, f->entry);

    f->list = gtk_widget_get_ancestor(f->entry, GTK_TYPE_LIST_BOX);
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(f->list), GTK_SELECTION_SINGLE);
    g_signal_connect(f->list, "row-selected", G_CALLBACK(on_row_selected), f);
    gaudit_list_escape_unselects(f->list);
    GtkEventController *key = gtk_event_controller_key_new();
    g_signal_connect(key, "key-pressed", G_CALLBACK(on_key), f);
    gtk_widget_add_controller(f->entry, key);
    g_signal_connect(f->add, "clicked", G_CALLBACK(on_add), f);
    g_signal_connect(f->entry, "entry-activated", G_CALLBACK(on_enter), f);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), f);
    fill(f);
    return GTK_WIDGET(group);
}
