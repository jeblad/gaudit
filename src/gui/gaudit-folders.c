/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-folders.h"
#include "gaudit-task-page.h"
#include "gaudit-window.h"

#include <glib/gi18n.h>
#include <string.h>

/* Include only, as Pika Backup lists what to back up: the home folder is
 * always the root and cannot be removed; the user may add folders
 * elsewhere, on this computer or a network, and the whole tree under each
 * is searched. Kept in the plugin's settings, read back checked.
 *
 * A row is only selected, as in the firewall's Places. The last row changes
 * the selected one: its path, saved with Enter, and a bin; with none
 * selected it is a plus sign that adds a folder. The rows are changed where
 * they stand, so nothing moves and the path being typed keeps its cursor. */
typedef struct {
    const GauditTaskInfo *task;
    AdwPreferencesGroup *group;  /* weak; the widgets below are in it */
    GtkWidget *list, *add, *add_row, *entry;
    GPtrArray *rows;             /* the folders' rows, after the home folder's */
    char *selected;              /* the selected folder, or NULL */
    gboolean filling;            /* the widgets are being filled, not changed by the user */
    gboolean fresh;              /* the row was selected by this very click */
} Folders;

static void folders_free(gpointer p)
{
    Folders *f = p;
    if (f->group != NULL)
        g_object_remove_weak_pointer(G_OBJECT(f->group), (gpointer *)&f->group);
    g_ptr_array_unref(f->rows);
    g_free(f->selected);
    g_free(f);
}

/* What a change came to, as a toast: the group itself only has rows. A
 * warning (not done, refused, a typing error) stays until it is closed;
 * what went as asked goes by itself. */
static void toast(Folders *f, const char *text, gboolean warning)
{
    GtkRoot *root = text != NULL && f->group != NULL ? gtk_widget_get_root(GTK_WIDGET(f->group)) : NULL;
    if (root == NULL || !GAUDIT_IS_WINDOW(root))
        return;
    if (warning)
        gaudit_window_toast_warning(GAUDIT_WINDOW(root), text);
    else
        gaudit_window_toast(GAUDIT_WINDOW(root), text);
}

static void say(Folders *f, const char *text)
{
    toast(f, text, TRUE);
}

static void info(Folders *f, const char *text)
{
    toast(f, text, FALSE);
}

static void on_row_activated(AdwActionRow *row, gpointer data);

static GtkWidget *folder_row(Folders *f)
{
    GtkWidget *row = adw_action_row_new();
    /* A path from the user: plain text, never markup. */
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_action_row_add_prefix(ADW_ACTION_ROW(row), gtk_image_new_from_icon_name("folder-symbolic"));
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
    g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), f);
    return row;
}

/* The last row as the state has it: the plus sign, or the selected folder. */
static void fill_last(Folders *f)
{
    gboolean one = f->selected != NULL, full = f->rows->len >= GAUDIT_TASK_MAX_FOLDERS;
    gtk_widget_set_visible(f->add_row, !one);
    gtk_widget_set_visible(f->entry, one);
    gtk_widget_set_sensitive(f->add, !full);
    const char *tip = full ? _("No more folders can be added") : _("Add a Folder to Search");
    /* On the row, so it is shown while the button is gray too. */
    gtk_widget_set_tooltip_text(f->add_row, tip);
    gtk_accessible_update_property(GTK_ACCESSIBLE(f->add), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    if (one && strcmp(gtk_editable_get_text(GTK_EDITABLE(f->entry)), f->selected) != 0)
        gtk_editable_set_text(GTK_EDITABLE(f->entry), f->selected);
}

/* The rows as the settings have them, the selected one still selected. */
static void fill(Folders *f)
{
    g_auto(GStrv) places = NULL;
    g_auto(GStrv) folders = gaudit_task_folders_split(f->task, &places);
    GtkListBoxRow *chosen = NULL;
    guint n = g_strv_length(folders);
    f->filling = TRUE;
    while (f->rows->len > n) {
        adw_preferences_group_remove(f->group, g_ptr_array_index(f->rows, f->rows->len - 1));
        g_ptr_array_remove_index(f->rows, f->rows->len - 1);
    }
    for (guint i = 0; i < n; i++) {
        if (i == f->rows->len) {
            /* A group only takes rows at its end: the list itself takes
             * them before the last one. The home folder is the first. */
            GtkWidget *row = folder_row(f);
            gtk_list_box_insert(GTK_LIST_BOX(f->list), row, (int)i + 1);
            g_ptr_array_add(f->rows, row);
        }
        GtkWidget *row = g_ptr_array_index(f->rows, i);
        gboolean place = g_strv_contains((const char *const *)places, folders[i]);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), folders[i]);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), place ? _("From the file manager") : "");
        g_object_set_data_full(G_OBJECT(row), "gaudit-folder", g_strdup(folders[i]), g_free);
        if (g_strcmp0(folders[i], f->selected) == 0)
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

/* Why a folder was not taken, or NULL when it was. */
static const char *refused_text(GauditFolderResult r)
{
    switch (r) {
    case GAUDIT_FOLDER_OK:
        return NULL;
    case GAUDIT_FOLDER_UNDER_HOME:
        return _("That folder is in your home folder, which is always searched.");
    case GAUDIT_FOLDER_LISTED:
        return _("That folder is already on the list.");
    case GAUDIT_FOLDER_FULL:
        return _("No more folders can be added");
    case GAUDIT_FOLDER_NOT_PLAIN:
        break;
    }
    return _("Write the whole path to the folder, starting with “/” and without “..”.");
}

/* A folder was added or changed: it is the selected one now. */
static void taken(Folders *f, GauditFolderResult r, const char *kept)
{
    if (r == GAUDIT_FOLDER_OK) {
        g_free(f->selected);
        f->selected = g_strdup(kept);
        fill(f);
    }
    /* A disk that is not plugged in is a good reason, a typing error is
     * not: said either way, and the folder kept. */
    if (r == GAUDIT_FOLDER_OK && !g_file_test(kept, G_FILE_TEST_IS_DIR))
        info(f, _("Not there now: it is searched once its disk is plugged in"));
    else
        say(f, refused_text(r));
}

/* --- Adding ------------------------------------------------------------------ */

/* user_data: the group, held while the dialog is open. */
static void on_folder_chosen(GObject *source, GAsyncResult *res, gpointer user_data)
{
    g_autoptr(GObject) group = user_data;
    Folders *f = g_object_get_data(group, "gaudit-folders");
    g_autoptr(GFile) file = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(source), res, NULL);
    g_autofree char *path = file != NULL ? g_file_get_path(file) : NULL;
    if (path == NULL || f == NULL)
        return;
    g_autofree char *kept = NULL;
    GauditFolderResult r = gaudit_task_add_folder(f->task, path, &kept);
    taken(f, r, kept);
}

static void on_add(GtkButton *button, gpointer data)
{
    Folders *f = data;
    GtkFileDialog *dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, _("Add a Folder to Search"));
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(button));
    say(f, NULL);
    gtk_file_dialog_select_folder(dialog, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL,
                                  on_folder_chosen, g_object_ref(f->group));
    g_object_unref(dialog);
}

/* --- The selected folder ------------------------------------------------------ */

/* Enter saves the path. */
static void on_path_enter(GtkWidget *entry, gpointer data)
{
    Folders *f = data;
    if (f->selected == NULL)
        return;
    g_autofree char *kept = NULL;
    g_autofree char *old = g_strdup(f->selected);
    GauditFolderResult r =
        gaudit_task_change_folder(f->task, old, gtk_editable_get_text(GTK_EDITABLE(entry)), &kept);
    taken(f, r, kept);
}

/* Not asked first: nothing is deleted, and Undo puts it back. */
static void on_bin(GtkButton *button, gpointer data)
{
    (void)button;
    Folders *f = data;
    if (f->selected == NULL)
        return;
    gaudit_task_remove_folder(f->task, f->selected);
    g_clear_pointer(&f->selected, g_free);
    say(f, NULL);
    fill(f);
}

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    (void)list;
    Folders *f = data;
    if (f->filling || f->group == NULL)
        return;
    g_free(f->selected);
    f->selected = row != NULL ? g_strdup(g_object_get_data(G_OBJECT(row), "gaudit-folder")) : NULL;
    f->fresh = f->selected != NULL;
    say(f, NULL);
    fill_last(f);
}

/* A click on the selected row lets go of it, so the plus sign is back. */
static void on_row_activated(AdwActionRow *row, gpointer data)
{
    (void)row;
    Folders *f = data;
    if (f->fresh) {
        f->fresh = FALSE;
        return;
    }
    gtk_list_box_unselect_all(GTK_LIST_BOX(f->list));
}

/* A row of the group that is neither selected nor clicked as a whole. */
static GtkWidget *plain_row(GtkWidget *child)
{
    GtkWidget *row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), child);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    return row;
}

GtkWidget *gaudit_folders_group_new(const GauditTaskInfo *task)
{
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(group, _("Folders to Search"));
    adw_preferences_group_set_description(group,
        _("Everything under each folder is searched, within its own disk."));

    /* The home folder is the root, always searched. */
    GtkWidget *home = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(home), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(home), _("Your Home Folder"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(home), _("Always searched"));
    adw_action_row_add_prefix(ADW_ACTION_ROW(home), gtk_image_new_from_icon_name("gaudit-page-home-symbolic"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(home), FALSE);
    adw_preferences_group_add(group, home);

    Folders *f = g_new0(Folders, 1);
    f->task = task;
    f->group = group;
    f->rows = g_ptr_array_new();
    g_object_add_weak_pointer(G_OBJECT(group), (gpointer *)&f->group);
    g_object_set_data_full(G_OBJECT(group), "gaudit-folders", f, folders_free);

    f->add = gtk_button_new_from_icon_name("list-add-symbolic");
    gtk_widget_add_css_class(f->add, "flat");
    gtk_widget_set_halign(f->add, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(f->add, GTK_ALIGN_CENTER);
    f->add_row = plain_row(f->add);
    /* As high as the row that takes its place. */
    gtk_widget_set_size_request(f->add_row, -1, 50);
    adw_preferences_group_add(group, f->add_row);

    f->entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(f->entry), _("Folder"));
    gtk_widget_set_tooltip_text(f->entry, _("Press Enter to save the path"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(f->entry), FALSE);
    GtkWidget *bin = gtk_button_new_from_icon_name("gaudit-trash-symbolic");
    gtk_widget_add_css_class(bin, "flat");
    gtk_widget_set_valign(bin, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(bin, _("Remove from the List"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(bin), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Remove from the List"), -1);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(f->entry), bin);
    adw_preferences_group_add(group, f->entry);

    f->list = gtk_widget_get_ancestor(f->entry, GTK_TYPE_LIST_BOX);
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(f->list), GTK_SELECTION_SINGLE);
    g_signal_connect(f->list, "row-selected", G_CALLBACK(on_row_selected), f);
    gaudit_list_escape_unselects(f->list);
    g_signal_connect(f->add, "clicked", G_CALLBACK(on_add), f);
    g_signal_connect(f->entry, "entry-activated", G_CALLBACK(on_path_enter), f);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), f);
    fill(f);
    return GTK_WIDGET(group);
}
