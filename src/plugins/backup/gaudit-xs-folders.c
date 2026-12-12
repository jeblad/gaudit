/* SPDX-License-Identifier: GPL-3.0-only */
/* The folders the secondary copies take only, or leave out, changed in the
 * report's own groups, as the disks are: a row is only selected, and the
 * group's last row changes the selected one (its path, saved with Enter,
 * and a bin), or is a plus sign that opens a folder chooser while none is.
 * A path need not be on this computer (the copies take it as it is in the
 * backup), but must have a form that cannot be taken for something else
 * (gaudit_xs_path_ok). Removing is not asked about: it deletes nothing. Written by the
 * orchestrator, as the user (extstore folder …), the setup file only. */
#include "config.h"

#include "gaudit-backup.h"

#include "extstore.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

typedef struct {
    int refs;
    gboolean exclude;
    char *selected;           /* the selected folder, or NULL */
    char *draft;              /* a path typed and not saved yet */
    char *said;
    gboolean busy, filling, fresh;
    GObject *keep;
    void (*recollect)(gpointer);
    /* weak */
    AdwPreferencesGroup *group;
    GtkWidget *list, *add_row, *entry, *note, *note_row;
} Edit;

static void bind(GtkWidget **slot, GtkWidget *w)
{
    if (*slot != NULL)
        g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
    *slot = w;
    if (w != NULL)
        g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void edit_unref(gpointer p)
{
    Edit *e = p;
    if (--e->refs > 0)
        return;
    GtkWidget **slots[] = { &e->list, &e->add_row, &e->entry, &e->note, &e->note_row, (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    g_free(e->selected);
    g_free(e->draft);
    g_free(e->said);
    g_free(e);
}

static void page_gone(gpointer p)
{
    Edit *e = p;
    e->keep = NULL;
    edit_unref(e);
}

static void say(Edit *e, const char *text)
{
    g_free(e->said);
    e->said = g_strdup(text);
    if (e->note != NULL) {
        gtk_label_set_text(GTK_LABEL(e->note), text != NULL ? text : "");
        gtk_widget_set_visible(e->note_row, text != NULL);
    }
}

static void fill(Edit *e)
{
    gboolean one = e->selected != NULL;
    e->filling = TRUE;
    if (e->add_row != NULL)
        gtk_widget_set_visible(e->add_row, !one);
    if (e->entry != NULL) {
        gtk_widget_set_visible(e->entry, one);
        gtk_widget_set_sensitive(e->entry, !e->busy);
        const char *path = e->draft != NULL ? e->draft : one ? e->selected : "";
        if (one && strcmp(gtk_editable_get_text(GTK_EDITABLE(e->entry)), path) != 0)
            gtk_editable_set_text(GTK_EDITABLE(e->entry), path);
    }
    e->filling = FALSE;
}

/* --- A change, written by the orchestrator ---------------------------------------- */

typedef enum { ACT_ADD, ACT_REMOVE, ACT_REPLACE } Act;

typedef struct {
    Edit *e;
    Act act;
    char *path, *with;
    char result[16];
} Run;

static gboolean on_line(const char *line, gpointer data)
{
    Run *r = data;
    const char *p = g_str_has_prefix(line, "(xs-disk-done (result \"") ? line + 23 : NULL;
    size_t n = p != NULL ? strcspn(p, "\"") : 0;
    if (p == NULL || n == 0 || n >= sizeof r->result || strcmp(p + n, "\"))") != 0)
        return FALSE;
    memcpy(r->result, p, n);
    r->result[n] = '\0';
    return TRUE;
}

static void on_done(gboolean broken, gpointer data)
{
    Run *r = data;
    Edit *e = r->e;
    const char *res = broken ? "" : r->result;
    gboolean good = strcmp(res, "ok") == 0 || strcmp(res, "unchanged") == 0;
    e->busy = FALSE;
    say(e, good ? NULL
           : strcmp(res, "full") == 0 ? P_("The list is full: it takes at most 16 folders.")

                                      : P_("It could not be changed."));
    if (good) {
        g_clear_pointer(&e->draft, g_free);
        g_free(e->selected);
        /* What is so now: the folder added or renamed stays selected, so it
         * can be changed at once; one removed lets go. */
        e->selected = r->act == ACT_REMOVE ? NULL : g_strdup(r->act == ACT_REPLACE ? r->with : r->path);
    }
    fill(e);
    if (good)
        e->recollect(NULL);
    edit_unref(e);
    g_free(r->path);
    g_free(r->with);
    g_free(r);
}

static void start(Edit *e, Act act, const char *path, const char *with)
{
    static const char *const names[] = { "add", "remove", "replace" };
    if (e->busy || !gaudit_xs_path_ok(path) || (with != NULL && !gaudit_xs_path_ok(with)))
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = act;
    r->path = g_strdup(path);
    r->with = g_strdup(with);
    e->busy = TRUE;
    e->refs++;
    fill(e);
    const char *args[] = { "extstore", "folder", names[act], e->exclude ? "exclude" : "include", r->path, r->with, NULL };
    gaudit_orchestrator_start(args, 30, FALSE, on_line, on_done, r);
}

/* Enter saves the path: the folder is replaced by the one typed. */
static void on_path_enter(GtkWidget *entry, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected == NULL)
        return;
    g_autofree char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(entry))));
    if (strcmp(text, e->selected) == 0)
        return;
    if (!gaudit_xs_path_ok(text)) {
        say(e, P_("A folder is written as its full path, starting with /, without parts that are . or .., and "
                  "without characters that are not shown."));
        return;
    }
    start(e, ACT_REPLACE, e->selected, text);
}

static void on_path_changed(GtkEditable *entry, gpointer data)
{
    Edit *e = data;
    if (e->filling || e->selected == NULL || GTK_WIDGET(entry) != e->entry)
        return;
    g_free(e->draft);
    e->draft = g_strdup(gtk_editable_get_text(entry));
}

static void on_bin(GtkButton *b, gpointer data)
{
    (void)b;
    Edit *e = data;
    if (e->selected != NULL)
        start(e, ACT_REMOVE, e->selected, NULL);
}

static void on_folder_chosen(GObject *source, GAsyncResult *res, gpointer data)
{
    Edit *e = data;
    g_autoptr(GFile) dir = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(source), res, NULL);
    g_autofree char *path = dir != NULL ? g_file_get_path(dir) : NULL;
    if (path != NULL && e->keep != NULL) {
        if (gaudit_xs_path_ok(path))
            start(e, ACT_ADD, path, NULL);
        else
            say(e, P_("That folder cannot be written in the setup."));
    }
    edit_unref(e);
}

static void on_add(GtkButton *b, gpointer data)
{
    Edit *e = data;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, e->exclude ? P_("A Folder to Leave Out") : P_("A Folder to Include"));
    g_autoptr(GFile) home = g_file_new_for_path(g_get_home_dir());
    gtk_file_dialog_set_initial_folder(d, home);
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(b));
    e->refs++;
    gtk_file_dialog_select_folder(d, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL, on_folder_chosen, e);
    g_object_unref(d);
}

/* --- Selecting a row ----------------------------------------------------------- */

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    if (GTK_WIDGET(list) != e->list || e->filling || e->keep == NULL
        || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    const char *path = row != NULL ? g_object_get_data(G_OBJECT(row), "gaudit-xs-folder") : NULL;
    g_clear_pointer(&e->draft, g_free);
    g_free(e->selected);
    e->selected = g_strdup(path);
    e->fresh = path != NULL;
    if (!e->busy)
        say(e, NULL);
    fill(e);
}

static void on_row_activated(AdwActionRow *row, gpointer data)
{
    Edit *e = data;
    if (e->list == NULL || !gtk_widget_is_ancestor(GTK_WIDGET(row), e->list))
        return;
    if (e->fresh) {
        e->fresh = FALSE;
        return;
    }
    gtk_list_box_unselect_all(GTK_LIST_BOX(e->list));
}

static void on_entry_map(GtkWidget *entry, gpointer data)
{
    (void)data;
    g_signal_handlers_disconnect_by_func(entry, G_CALLBACK(on_entry_map), data);
    adw_entry_row_grab_focus_without_selecting(ADW_ENTRY_ROW(entry));
    gtk_editable_set_position(GTK_EDITABLE(entry), -1);
}

static gboolean has_focus(GtkWidget *w)
{
    GtkRoot *root = w != NULL ? gtk_widget_get_root(w) : NULL;
    GtkWidget *f = root != NULL ? gtk_root_get_focus(root) : NULL;
    return f != NULL && (f == w || gtk_widget_is_ancestor(f, w));
}

/* --- The group's last rows ------------------------------------------------------ */

static GtkWidget *plain_row(GtkWidget *child)
{
    GtkWidget *row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), child);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    return row;
}

static GtkWidget *flat_button(const char *icon, const char *tip)
{
    GtkWidget *b = gtk_button_new_from_icon_name(icon);
    gtk_widget_add_css_class(b, "flat");
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(b, tip);
    gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    return b;
}

static void build(Edit *e, AdwPreferencesGroup *group)
{
    GtkWidget *add = flat_button("list-add-symbolic",
                                 e->exclude ? P_("Add a Folder to Leave Out") : P_("Add a Folder to Include"));
    gtk_widget_set_halign(add, GTK_ALIGN_CENTER);
    GtkWidget *add_row = plain_row(add);
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Folder"));
    gtk_widget_set_tooltip_text(entry, P_("Press Enter to save the path"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(entry), FALSE);
    GtkWidget *bin = flat_button("gaudit-trash-symbolic", P_("Remove From the List"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), bin);
    adw_preferences_group_add(group, entry);

    GtkWidget *note = gtk_label_new(e->said);
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_widget_set_margin_top(note, 12);
    gtk_widget_set_margin_bottom(note, 12);
    gtk_widget_set_margin_start(note, 12);
    gtk_widget_set_margin_end(note, 12);
    GtkWidget *note_row = plain_row(note);
    gtk_widget_set_visible(note_row, e->said != NULL);
    adw_preferences_group_add(group, note_row);

    bind((GtkWidget **)&e->group, GTK_WIDGET(group));
    bind(&e->add_row, add_row);
    bind(&e->entry, entry);
    bind(&e->note, note);
    bind(&e->note_row, note_row);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(entry, "changed", G_CALLBACK(on_path_changed), e);
    g_signal_connect(entry, "entry-activated", G_CALLBACK(on_path_enter), e);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);

    GtkWidget *list = gtk_widget_get_ancestor(entry, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

GtkWidget *gaudit_backup_xs_folders_edit(gboolean exclude, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                         AdwPreferencesGroup *group, void (*recollect)(gpointer))
{
    const char *key = exclude ? "gaudit-xs-exclude-edit" : "gaudit-xs-include-edit";
    Edit *e = g_object_get_data(keep, key);
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        e->exclude = exclude;
        e->recollect = recollect;
        e->keep = keep;
        g_object_set_data_full(keep, key, e, page_gone);
    }
    gboolean fresh = e->group != group, typing = fresh && has_focus(e->entry);
    if (fresh)
        build(e, group);

    GtkListBoxRow *chosen = NULL;
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        gpointer at = g_object_get_data(G_OBJECT(row), "gaudit-item");
        guint item = GPOINTER_TO_UINT(at);
        char path[GAUDIT_XS_PATH_MAX];
        int ex;
        /* The row for the whole backup, or for nothing left out, has no item. */
        if (at == NULL || item >= lines->len
            || gaudit_xs_parse_folder_line(g_ptr_array_index(lines, item), &ex, NULL, path, sizeof path) != 0
            || ex != exclude) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
            continue;
        }
        if (g_object_get_data(G_OBJECT(row), "gaudit-xs-folder") == NULL)
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
        g_object_set_data_full(G_OBJECT(row), "gaudit-xs-folder", g_strdup(path), g_free);
        if (e->selected != NULL && strcmp(path, e->selected) == 0)
            chosen = GTK_LIST_BOX_ROW(row);
    }
    if (chosen == NULL) {
        g_clear_pointer(&e->selected, g_free);
        g_clear_pointer(&e->draft, g_free);
    }
    e->fresh = FALSE;
    if (e->list != NULL) {
        e->filling = TRUE;
        if (chosen == NULL)
            gtk_list_box_unselect_all(GTK_LIST_BOX(e->list));
        else if (gtk_list_box_get_selected_row(GTK_LIST_BOX(e->list)) != chosen)
            gtk_list_box_select_row(GTK_LIST_BOX(e->list), chosen);
        e->filling = FALSE;
    }
    fill(e);
    if (typing && chosen != NULL)
        g_signal_connect(e->entry, "map", G_CALLBACK(on_entry_map), NULL);
    return e->entry;
}
