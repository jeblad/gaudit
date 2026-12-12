/* SPDX-License-Identifier: GPL-3.0-only */
/* The disks of the secondary copies, changed in the report's own group, as
 * Antivirus' User-Mounted Disks are: a row is only selected, and the group's
 * last row changes the selected one (its name, and a bin), or is a plus
 * sign that adds a disk plugged in now while none is. A disk is known by its
 * UUID; the name is the user's own, shared with Antivirus' list. The rotation
 * follows the number of disks by itself, so nothing else is set per disk.
 * The last disk cannot be taken out: switching the copies off is the setup
 * page's. Written by the orchestrator, as the user (extstore disk …). */
#include "config.h"

#include "gaudit-backup.h"

#include "av-disks.h"
#include "extstore.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

typedef struct {
    int refs;
    char selected[GAUDIT_XS_UUID_MAX + 1];   /* "" for none */
    char *draft;                             /* a name typed and not saved yet */
    char *said;                              /* what the last change said */
    gboolean busy, filling, fresh;
    guint n_disks;                           /* on the list now */
    GHashTable *listed;                      /* UUIDs on the list, lower case */
    GObject *keep;
    void (*recollect)(gpointer);
    gaudit_xs_disk_line disk;                /* the selected one */
    /* weak */
    AdwPreferencesGroup *group;
    GtkWidget *list, *add_row, *entry, *bin, *note, *note_row;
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
    GtkWidget **slots[] = { &e->list, &e->add_row, &e->entry, &e->bin, &e->note, &e->note_row,
                            (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    g_hash_table_unref(e->listed);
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

static const char *shown_name(const gaudit_xs_disk_line *d)
{
    return d->name[0] != '\0' ? d->name : d->volume;
}

static void fill(Edit *e)
{
    gboolean one = e->selected[0] != '\0';
    e->filling = TRUE;
    if (e->add_row != NULL)
        gtk_widget_set_visible(e->add_row, !one);
    if (e->entry != NULL) {
        gtk_widget_set_visible(e->entry, one);
        gtk_widget_set_sensitive(e->entry, !e->busy);
        const char *name = e->draft != NULL ? e->draft : shown_name(&e->disk);
        if (one && strcmp(gtk_editable_get_text(GTK_EDITABLE(e->entry)), name) != 0)
            gtk_editable_set_text(GTK_EDITABLE(e->entry), name);
    }
    /* A gray button gets no pointer, so its holder says why. */
    if (e->bin != NULL) {
        gboolean last = e->n_disks <= 1;
        gtk_widget_set_sensitive(e->bin, !last && !e->busy);
        gtk_widget_set_tooltip_text(gtk_widget_get_parent(e->bin),
                                    last ? P_("The last disk cannot be taken out: switch the copies off on their "
                                              "page instead")
                                         : P_("Take Out of the Rotation"));
    }
    e->filling = FALSE;
}

/* --- A change, written by the orchestrator ---------------------------------------- */

typedef enum { ACT_ADD, ACT_NAME, ACT_REMOVE } Act;

typedef struct {
    Edit *e;
    Act act;
    char uuid[GAUDIT_XS_UUID_MAX + 1];
    char text[128];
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
    gboolean good = strcmp(res, "ok") == 0 || strcmp(res, "unchanged") == 0 || strcmp(res, "foreign") == 0;
    e->busy = FALSE;
    say(e, good && strcmp(res, "foreign") != 0 ? NULL
           : strcmp(res, "foreign") == 0
           ? P_("Changed, but a unit of the same name that is not the program's was left alone, so a disk may not be "
                "offered a copy when it is plugged in.")
           : strcmp(res, "last") == 0 ? P_("The last disk cannot be taken out.")
           : strcmp(res, "full") == 0 ? P_("There are as many disks as the copies can take.")
                                      : P_("It could not be changed."));
    if (good && r->act == ACT_NAME && strcmp(e->selected, r->uuid) == 0) {
        g_clear_pointer(&e->draft, g_free);
        g_strlcpy(e->disk.name, r->text, sizeof e->disk.name);
    } else if (good && r->act == ACT_REMOVE && strcmp(e->selected, r->uuid) == 0) {
        g_clear_pointer(&e->draft, g_free);
        e->selected[0] = '\0';
    } else if (good && r->act == ACT_ADD) {
        /* Selected once it is listed, so it can be named at once. */
        g_clear_pointer(&e->draft, g_free);
        g_strlcpy(e->selected, r->uuid, sizeof e->selected);
        memset(&e->disk, 0, sizeof e->disk);
        g_strlcpy(e->disk.uuid, r->uuid, sizeof e->disk.uuid);
        g_strlcpy(e->disk.volume, r->text, sizeof e->disk.volume);
    }
    fill(e);
    if (good)
        e->recollect(NULL);
    edit_unref(e);
    g_free(r);
}

static void start(Edit *e, Act act, const char *uuid, const char *text)
{
    static const char *const names[] = { "add", "name", "remove" };
    if (e->busy || !gaudit_xs_uuid_ok(uuid))
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = act;
    g_strlcpy(r->uuid, uuid, sizeof r->uuid);
    g_strlcpy(r->text, text, sizeof r->text);
    e->busy = TRUE;
    e->refs++;
    fill(e);
    const char *args[] = { "extstore", "disk", names[act], r->uuid, text[0] != '\0' ? r->text : NULL, NULL };
    gaudit_orchestrator_start(args, 60, FALSE, on_line, on_done, r);
}

/* Enter saves the name. */
static void on_name_enter(GtkWidget *entry, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0')
        return;
    g_autofree char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(entry))));
    if (!gaudit_av_label_ok(text)) {
        say(e, P_("A name can be up to 127 bytes long, without quotation marks or backslashes."));
        return;
    }
    /* The disk's own volume name is no name of the user's. */
    start(e, ACT_NAME, e->selected, strcmp(text, e->disk.volume) == 0 ? "" : text);
}

static void on_name_changed(GtkEditable *entry, gpointer data)
{
    Edit *e = data;
    if (e->filling || e->selected[0] == '\0' || GTK_WIDGET(entry) != e->entry)
        return;
    g_free(e->draft);
    e->draft = g_strdup(gtk_editable_get_text(entry));
}

/* Taken out of the rotation only: the copies on it stay. Asked first,
 * since it changes which disk's turn each period is. */
static void on_remove_response(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    if (strcmp(response, "remove") == 0)
        start(data, ACT_REMOVE, g_object_get_data(G_OBJECT(dialog), "gaudit-uuid"), "");
}

static void on_bin(GtkButton *b, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0' || e->n_disks <= 1)
        return;
    g_autofree char *title = g_strdup_printf(P_("Take “%s” Out of the Rotation?"), shown_name(&e->disk));
    AdwDialog *dialog = adw_alert_dialog_new(
        title, P_("The other disks take turns without it, so which disk's turn each period is changes. The copies "
                  "already on it stay there; the program never deletes them."));
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "remove", P_("_Take Out"), NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "remove", ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    g_object_set_data_full(G_OBJECT(dialog), "gaudit-uuid", g_strdup(e->selected), g_free);
    e->refs++;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_remove_response), e,
                          (GClosureNotify)(void (*)(void))edit_unref, 0);
    adw_dialog_present(dialog, GTK_WIDGET(b));
}

/* --- Adding a disk: the disks plugged in now, those not on the list ----------------- */

typedef struct {
    Edit *e;
    GPtrArray *lines;
    GtkWidget *group, *waiting;   /* weak */
} Look;

static char *line_field(const char *line, const char *key)
{
    g_autofree char *open = g_strdup_printf("(%s \"", key);
    const char *p = strstr(line, open);
    if (p == NULL)
        return NULL;
    p += strlen(open);
    GString *v = g_string_new(NULL);
    for (; *p && *p != '"'; p++) {
        if (*p == '\\' && p[1] != '\0')
            p++;
        g_string_append_c(v, *p);
    }
    if (*p != '"' || !g_utf8_validate(v->str, -1, NULL)) {
        g_string_free(v, TRUE);
        return NULL;
    }
    return g_string_free(v, FALSE);
}

static long long line_number(const char *line, const char *key)
{
    g_autofree char *open = g_strdup_printf("(%s ", key);
    const char *p = strstr(line, open);
    return p != NULL ? g_ascii_strtoll(p + strlen(open), NULL, 10) : 0;
}

static void on_pick(AdwActionRow *row, gpointer data)
{
    Edit *e = data;
    if (e->busy)
        return;
    start(e, ACT_ADD, g_object_get_data(G_OBJECT(row), "gaudit-uuid"), g_object_get_data(G_OBJECT(row), "gaudit-volume"));
    GtkWidget *dialog = gtk_widget_get_ancestor(GTK_WIDGET(row), ADW_TYPE_DIALOG);
    if (dialog != NULL)
        adw_dialog_close(ADW_DIALOG(dialog));
}

static GtkWidget *pick_row(Edit *e, const char *uuid, const char *title, const char *volume)
{
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    /* TRANSLATORS: %s is the disk's filesystem UUID. */
    g_autofree char *sub = g_strdup_printf(P_("ID %s"), uuid);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), gtk_image_new_from_icon_name("list-add-symbolic"));
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
    g_object_set_data_full(G_OBJECT(row), "gaudit-uuid", g_strdup(uuid), g_free);
    g_object_set_data_full(G_OBJECT(row), "gaudit-volume", g_strdup(volume), g_free);
    e->refs++;
    g_signal_connect_data(row, "activated", G_CALLBACK(on_pick), e, (GClosureNotify)(void (*)(void))edit_unref, 0);
    return row;
}

static gboolean look_line(const char *line, gpointer data)
{
    Look *l = data;
    if (l->lines->len >= 32 || !g_str_has_prefix(line, "(xs-disk"))
        return FALSE;
    g_ptr_array_add(l->lines, g_strdup(line));
    return TRUE;
}

static void look_done(gboolean broken, gpointer data)
{
    Look *k = data;
    Edit *e = k->e;
    if (k->group != NULL) {
        AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(k->group);
        if (k->waiting != NULL)
            adw_preferences_group_remove(group, k->waiting);
        guint added = 0;
        for (guint i = 0; !broken && i < k->lines->len; i++) {
            const char *l = g_ptr_array_index(k->lines, i);
            if (!g_str_has_prefix(l, "(xs-disk "))
                continue;
            g_autofree char *uuid = line_field(l, "uuid");
            g_autofree char *label = line_field(l, "label");
            if (uuid == NULL || !gaudit_xs_uuid_ok(uuid))
                continue;
            g_autofree char *key = g_ascii_strdown(uuid, -1);
            if (g_hash_table_contains(e->listed, key))
                continue;
            /* No volume name: shown by its size; the setup gives it a name of
             * its own, which the user can change. */
            char by_size[32] = "";
            if (label == NULL || label[0] == '\0')
                gaudit_av_size_name(line_number(l, "device-size"), by_size, sizeof by_size);
            const char *title = label != NULL && label[0] != '\0' ? label : by_size;
            adw_preferences_group_add(group, pick_row(e, uuid, title[0] != '\0' ? title : P_("A disk without a name"),
                                                      label != NULL ? label : ""));
            added++;
        }
        if (added == 0) {
            GtkWidget *row = adw_action_row_new();
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), broken ? P_("The disks could not be listed")
                                                                          : P_("No other disk is plugged in"));
            adw_action_row_set_subtitle(ADW_ACTION_ROW(row),
                                        P_("Plug the disk in, wait until Files shows it, and open this again."));
            adw_preferences_group_add(group, row);
        }
    }
    bind(&k->group, NULL);
    bind(&k->waiting, NULL);
    g_ptr_array_unref(k->lines);
    edit_unref(e);
    g_free(k);
}

static void on_add(GtkButton *b, gpointer data)
{
    Edit *e = data;
    AdwDialog *dialog = adw_dialog_new();
    adw_dialog_set_title(dialog, P_("Add a Disk"));
    adw_dialog_set_content_width(dialog, 480);
    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group), P_("Disks Plugged In"));
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),
                                          P_("Those that take turns already are not shown. A disk added takes its "
                                             "turn after the others."));
    GtkWidget *waiting = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(waiting), P_("Looking for disks…"));
    adw_action_row_add_suffix(ADW_ACTION_ROW(waiting), adw_spinner_new());
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), waiting);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(group));
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    adw_dialog_set_child(dialog, view);

    Look *l = g_new0(Look, 1);
    l->e = e;
    e->refs++;
    l->lines = g_ptr_array_new_with_free_func(g_free);
    bind(&l->group, group);
    bind(&l->waiting, waiting);
    adw_dialog_present(dialog, GTK_WIDGET(b));
    const char *args[] = { "extstore", "disks", NULL };
    gaudit_orchestrator_start(args, 30, FALSE, look_line, look_done, l);
}

/* --- Selecting a row ----------------------------------------------------------- */

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    if (GTK_WIDGET(list) != e->list || e->filling || e->keep == NULL
        || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    const gaudit_xs_disk_line *d = row != NULL ? g_object_get_data(G_OBJECT(row), "gaudit-xs-disk") : NULL;
    g_clear_pointer(&e->draft, g_free);
    e->selected[0] = '\0';
    if (d != NULL) {
        e->disk = *d;
        g_strlcpy(e->selected, d->uuid, sizeof e->selected);
        e->fresh = TRUE;
    }
    if (!e->busy)
        say(e, NULL);
    fill(e);
}

/* A click on the selected row lets go of it, so the plus sign is back. */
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
    gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    return b;
}

static void build(Edit *e, AdwPreferencesGroup *group)
{
    GtkWidget *add = flat_button("list-add-symbolic", P_("Add a Disk"));
    gtk_widget_set_tooltip_text(add, P_("Add a Disk"));
    gtk_widget_set_halign(add, GTK_ALIGN_CENTER);
    GtkWidget *add_row = plain_row(add);
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Name"));
    gtk_widget_set_tooltip_text(entry, P_("Press Enter to save the name"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(entry), FALSE);
    GtkWidget *bin = flat_button("gaudit-trash-symbolic", P_("Take Out of the Rotation"));
    GtkWidget *holder = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_append(GTK_BOX(holder), bin);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), holder);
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
    bind(&e->bin, bin);
    bind(&e->note, note);
    bind(&e->note_row, note_row);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(entry, "changed", G_CALLBACK(on_name_changed), e);
    g_signal_connect(entry, "entry-activated", G_CALLBACK(on_name_enter), e);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);

    GtkWidget *list = gtk_widget_get_ancestor(entry, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

GtkWidget *gaudit_backup_xs_disks_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep, AdwPreferencesGroup *group,
                                       void (*recollect)(gpointer))
{
    Edit *e = g_object_get_data(keep, "gaudit-xs-disks-edit");
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        e->listed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        e->recollect = recollect;
        e->keep = keep;
        g_object_set_data_full(keep, "gaudit-xs-disks-edit", e, page_gone);
    }
    gboolean fresh = e->group != group, typing = fresh && has_focus(e->entry);
    if (fresh)
        build(e, group);

    GtkListBoxRow *chosen = NULL;
    g_hash_table_remove_all(e->listed);
    e->n_disks = 0;
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        guint item = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "gaudit-item"));
        gaudit_xs_disk_line d;
        if (item >= lines->len || gaudit_xs_parse_disk_line(g_ptr_array_index(lines, item), &d) != 0) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            continue;
        }
        e->n_disks++;
        g_hash_table_add(e->listed, g_ascii_strdown(d.uuid, -1));
        if (g_object_get_data(G_OBJECT(row), "gaudit-xs-disk") == NULL)
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
        g_object_set_data_full(G_OBJECT(row), "gaudit-xs-disk", g_memdup2(&d, sizeof d), g_free);
        if (g_ascii_strcasecmp(d.uuid, e->selected) == 0) {
            chosen = GTK_LIST_BOX_ROW(row);
            e->disk = d;
        }
    }
    if (chosen == NULL) {
        e->selected[0] = '\0';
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
