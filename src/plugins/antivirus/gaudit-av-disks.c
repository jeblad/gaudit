/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-av-disks.h"

#include "av-disks.h"
#include "gaudit-antivirus.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_ANTIVIRUS_DOMAIN, s)

/* Built as the firewall's Places: a row is only selected, and the group's
 * last row changes the selected one, or is a plus sign that adds a disk
 * while none is. The state is kept on the page (keep), so it is there when
 * the report is made again; the rows are changed where they stand. */
typedef struct {
    int refs;
    char selected[40];      /* the disk's UUID, "" for none */
    char *draft;            /* a name typed and not saved yet, or NULL */
    char *said;             /* what the last change said, or NULL */
    char asked_scan[40];    /* the disk a scan was just asked for, or "" */
    gboolean busy;          /* a change is under way */
    gboolean filling;       /* the widgets are being filled, not changed by the user */
    gboolean fresh;         /* the row was selected by this very click */
    GHashTable *listed;     /* UUIDs on the list, lower case */
    GObject *keep;          /* the page, which keeps this */
    void (*recollect)(gpointer);
    gaudit_av_disk disk;    /* the selected one, as the collection has it */
    GFileMonitor *notes;
    GVolumeMonitor *mounts;
    guint due;              /* a collection is to start, or 0 */
    guint look;             /* looking at what is written to the selected disk, or 0 */
    unsigned long long written;  /* sectors, at the last look */
    guint quiet;            /* looks since anything was written */
    guint ejecting;         /* looks left before Eject may be pressed again */
    /* weak: the latest widgets */
    AdwPreferencesGroup *group;
    GtkWidget *list, *add_row, *entry, *ask, *scan, *eject, *note, *note_row;
} Edit;

/* A disk is taken as written to until it has been quiet this long: the
 * kernel writes in bursts, some seconds apart, while a copy goes on. */
#define QUIET_SECONDS 6
#define EJECT_SECONDS 5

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
    GtkWidget **slots[] = { &e->list, &e->add_row, &e->entry, &e->ask, &e->scan, &e->eject, &e->note, &e->note_row,
                            (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    g_hash_table_unref(e->listed);
    g_free(e->draft);
    g_free(e->said);
    g_free(e);
}

/* The page is going: nothing is followed any more. A change under way
 * still holds the state until it is done. */
static void page_gone(gpointer p)
{
    Edit *e = p;
    if (e->due != 0)
        g_source_remove(e->due);
    e->due = 0;
    if (e->look != 0)
        g_source_remove(e->look);
    e->look = 0;
    if (e->notes != NULL) {
        g_signal_handlers_disconnect_by_data(e->notes, e);
        g_file_monitor_cancel(e->notes);
        g_clear_object(&e->notes);
    }
    if (e->mounts != NULL) {
        g_signal_handlers_disconnect_by_data(e->mounts, e);
        g_clear_object(&e->mounts);
    }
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

/* The disk's own name stands in the field until the user gives another. */
static const char *shown_name(const gaudit_av_disk *d)
{
    return d->name[0] != '\0' ? d->name : d->volume;
}

/* A button that is gray gets no pointer, so its tooltip, which then says
 * why, is its holder's. */
static void button_state(GtkWidget *button, gboolean on, const char *tip)
{
    gtk_widget_set_sensitive(button, on);
    gtk_widget_set_tooltip_text(gtk_widget_get_parent(button), tip);
}

static void show_eject(Edit *e)
{
    gboolean writing = e->quiet < QUIET_SECONDS;
    if (e->eject != NULL)
        button_state(e->eject, e->disk.here && !writing && e->ejecting == 0,
                     !e->disk.here ? P_("The disk is not plugged in")
                     : writing     ? P_("The disk is being written to")
                                   : P_("Eject"));
}

/* Each second while a disk that is plugged in is selected, by anyone's
 * writing: also what is still on its way after a copy looks done. */
static gboolean on_look(gpointer data)
{
    Edit *e = data;
    unsigned long long now = 0;
    unsigned under_way = 0;
    if (e->selected[0] == '\0' || !e->disk.here) {
        e->look = 0;
        return G_SOURCE_REMOVE;
    }
    if (e->entry == NULL || !gtk_widget_get_mapped(e->entry))
        return G_SOURCE_CONTINUE;
    if (e->ejecting > 0)
        e->ejecting--;
    if (gaudit_av_written(e->selected, &now, &under_way) == 0) {
        if (now != e->written || under_way > 0)
            e->quiet = 0;
        else if (e->quiet < QUIET_SECONDS)
            e->quiet++;
        e->written = now;
    }
    show_eject(e);
    return G_SOURCE_CONTINUE;
}

/* Another disk is selected: nothing is known to be written to it until a
 * look says so. */
static void look_at(Edit *e)
{
    unsigned under_way = 0;
    e->written = 0;
    e->ejecting = 0;
    e->quiet = QUIET_SECONDS;
    if (e->selected[0] != '\0' && e->disk.here
        && gaudit_av_written(e->selected, &e->written, &under_way) == 0 && under_way > 0)
        e->quiet = 0;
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
        /* Only when it is another: the cursor stays where it is. */
        if (one && strcmp(gtk_editable_get_text(GTK_EDITABLE(e->entry)), name) != 0)
            gtk_editable_set_text(GTK_EDITABLE(e->entry), name);
    }
    if (one && e->ask != NULL)
        gtk_drop_down_set_selected(GTK_DROP_DOWN(e->ask), e->disk.never ? 0 : (guint)e->disk.again + 1);
    if (one && e->scan != NULL) {
        button_state(e->scan, e->disk.here && strcmp(e->asked_scan, e->selected) != 0,
                     e->disk.here ? P_("Scan Now") : P_("Plug the disk in to scan it"));
    }
    if (one)
        show_eject(e);
    if (one && e->disk.here && e->look == 0 && e->keep != NULL)
        e->look = g_timeout_add_seconds(1, on_look, e);
    e->filling = FALSE;
}

/* --- What is kept about a disk: the orchestrator writes it, as the user ------- */

typedef enum { ACT_ADD, ACT_NAME, ACT_NEVER, ACT_AGAIN, ACT_FORGET } Act;

typedef struct {
    Edit *e;
    Act act;
    char uuid[40];
    char text[128];
    gboolean done;
} Run;

static gboolean on_line(const char *line, gpointer data)
{
    Run *r = data;
    if (strcmp(line, "(av-disk-done (result \"ok\"))") == 0
        || strcmp(line, "(av-disk-done (result \"unchanged\"))") == 0)
        r->done = TRUE;
    return TRUE;
}

static void on_done(gboolean broken, gpointer data)
{
    Run *r = data;
    Edit *e = r->e;
    gboolean good = !broken && r->done, same = strcmp(e->selected, r->uuid) == 0;
    e->busy = FALSE;
    say(e, good ? NULL : P_("It could not be changed."));
    if (good && same) {
        /* What is so now, also before the report has been made again. */
        if (r->act == ACT_NAME) {
            g_clear_pointer(&e->draft, g_free);
            g_strlcpy(e->disk.name, r->text, sizeof e->disk.name);
        } else if (r->act == ACT_NEVER) {
            e->disk.never = 1;
        } else if (r->act == ACT_AGAIN) {
            e->disk.never = 0;
            e->disk.again = gaudit_av_again_from_id(r->text);
        } else if (r->act == ACT_FORGET) {
            g_clear_pointer(&e->draft, g_free);
            e->selected[0] = '\0';
        }
    }
    /* Selected once it is listed, so it can be named at once. */
    if (good && r->act == ACT_ADD) {
        g_clear_pointer(&e->draft, g_free);
        g_strlcpy(e->selected, r->uuid, sizeof e->selected);
        memset(&e->disk, 0, sizeof e->disk);
        g_strlcpy(e->disk.uuid, r->uuid, sizeof e->disk.uuid);
        g_strlcpy(e->disk.volume, r->text, sizeof e->disk.volume);
        e->disk.again = GAUDIT_AV_AGAIN_1D;
        e->disk.here = 1;
    }
    fill(e);
    if (good)
        e->recollect(NULL);
    edit_unref(e);
    g_free(r);
}

static void start(Edit *e, Act act, const char *uuid, const char *text)
{
    static const char *const names[] = { "add", "name", "never", "again", "forget" };
    if (e->busy || !gaudit_av_uuid_ok(uuid))
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = act;
    g_strlcpy(r->uuid, uuid, sizeof r->uuid);
    g_strlcpy(r->text, text, sizeof r->text);
    e->busy = TRUE;
    e->refs++;
    const char *args[] = { "antivirus", "disk", names[act], r->uuid, text[0] != '\0' ? r->text : NULL, NULL };
    gaudit_orchestrator_start(args, 30, FALSE, on_line, on_done, r);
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
    /* The disk's own name is no name of the user's. */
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

static void on_ask(GtkDropDown *dd, GParamSpec *pspec, gpointer data)
{
    (void)pspec;
    Edit *e = data;
    if (e->filling || e->busy || e->selected[0] == '\0' || GTK_WIDGET(dd) != e->ask)
        return;
    guint i = gtk_drop_down_get_selected(dd);
    if (i == 0 ? !e->disk.never : i <= GAUDIT_AV_AGAIN_N && (e->disk.never || (int)i - 1 != e->disk.again))
        start(e, i == 0 ? ACT_NEVER : ACT_AGAIN, e->selected, i == 0 ? "" : gaudit_av_again_id((int)i - 1));
}

static void on_forget_response(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    if (strcmp(response, "remove") == 0)
        start(data, ACT_FORGET, g_object_get_data(G_OBJECT(dialog), "gaudit-uuid"), "");
}

/* Asked first only when something was found on it: the finding goes too. */
static void on_bin(GtkButton *b, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0')
        return;
    if (e->disk.found == 0) {
        start(e, ACT_FORGET, e->selected, "");
        return;
    }
    const char *name = shown_name(&e->disk);
    g_autofree char *title = g_strdup_printf(P_("Remove “%s”?"), name[0] != '\0' ? name : e->selected);
    AdwDialog *dialog = adw_alert_dialog_new(
        title, P_("ClamAV found something on this disk. Removed from the list, the program no longer says so. The "
                  "file is still on the disk."));
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "remove", P_("_Remove"), NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "remove", ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    g_object_set_data_full(G_OBJECT(dialog), "gaudit-uuid", g_strdup(e->selected), g_free);
    e->refs++;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_forget_response), e,
                          (GClosureNotify)(void (*)(void))edit_unref, 0);
    adw_dialog_present(dialog, GTK_WIDGET(b));
}

/* --- A scan now, and Eject ---------------------------------------------------------
 *
 * The same as in the notification: gaudit-disks' actions, over D-Bus
 * (org.freedesktop.Application), which starts it when it is not running. It
 * says in its own notifications how it goes. */

static void scan_called(GObject *source, GAsyncResult *res, gpointer data)
{
    Edit *e = data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (v == NULL)
        e->asked_scan[0] = '\0';
    say(e, v != NULL ? P_("Scan started: a notification says how it goes") : P_("The scan could not be started"));
    fill(e);
    edit_unref(e);
}

static void eject_called(GObject *source, GAsyncResult *res, gpointer data)
{
    Edit *e = data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (v == NULL)
        e->ejecting = 0;
    say(e, v != NULL ? P_("Wait for the notification that says the disk can be taken out")
                     : P_("The disk could not be ejected"));
    fill(e);
    edit_unref(e);
}

static gboolean ask_companion(Edit *e, const char *action, GAsyncReadyCallback done)
{
    GApplication *app = g_application_get_default();
    GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
    if (bus == NULL || !gaudit_av_uuid_ok(e->selected))
        return FALSE;
    const char *name = GAUDIT_APP_ID ".Disks";
    g_autofree char *path = g_strconcat("/", name, NULL);
    g_strdelimit(path, ".", '/');
    g_strdelimit(path, "-", '_');
    GVariant *arg = g_variant_new_variant(g_variant_new_string(e->selected));
    GVariant *params = g_variant_new("(s@av@a{sv})", action,
                                     g_variant_new_array(G_VARIANT_TYPE_VARIANT, &arg, 1),
                                     g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
    e->refs++;
    g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                           G_DBUS_CALL_FLAGS_NONE, 10000, NULL, done, e);
    return TRUE;
}

static void on_scan(GtkButton *b, gpointer data)
{
    (void)b;
    Edit *e = data;
    /* scan-by-hand: noted in the disk's notes as started by hand. */
    if (ask_companion(e, "scan-by-hand", scan_called))
        g_strlcpy(e->asked_scan, e->selected, sizeof e->asked_scan);
    fill(e);
}

/* Unmounts, which writes out what is left, and refuses while a file on the
 * disk is in use: the gray button is a help, not what makes it safe. */
static void on_eject(GtkButton *b, gpointer data)
{
    (void)b;
    Edit *e = data;
    if (ask_companion(e, "eject", eject_called))
        e->ejecting = EJECT_SECONDS;
    fill(e);
}

/* --- Adding a disk: a dialog built anew each time it opens -----------------------
 *
 * It looks for the disks plugged in each time, since the user may have
 * changed what is plugged in, and lists those not on the list. */

typedef struct {
    Edit *e;
    GPtrArray *lines;
    GtkWidget *group;    /* the dialog's group (weak) */
    GtkWidget *waiting;  /* its row while it looks (weak) */
} Look;

/* The value of (key "...") in a line, its escapes undone; NULL when none. */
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
    start(e, ACT_ADD, g_object_get_data(G_OBJECT(row), "gaudit-uuid"),
          g_object_get_data(G_OBJECT(row), "gaudit-volume"));
    GtkWidget *dialog = gtk_widget_get_ancestor(GTK_WIDGET(row), ADW_TYPE_DIALOG);
    if (dialog != NULL)
        adw_dialog_close(ADW_DIALOG(dialog));
}

static GtkWidget *pick_row(Edit *e, const char *uuid, const char *volume)
{
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), volume[0] != '\0' ? volume : P_("A disk without a name"));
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
            if (uuid == NULL || !gaudit_av_uuid_ok(uuid))
                continue;
            g_autofree char *key = g_ascii_strdown(uuid, -1);
            if (g_hash_table_contains(e->listed, key))
                continue;
            /* No volume name: named by the device's own size; a label the
             * list cannot keep is left out, never the disk. */
            char by_size[32] = "";
            if (label == NULL || label[0] == '\0')
                gaudit_av_size_name(line_number(l, "device-size"), by_size, sizeof by_size);
            adw_preferences_group_add(group, pick_row(e, uuid, label == NULL || label[0] == '\0' ? by_size
                                                               : gaudit_av_label_ok(label)       ? label
                                                                                                 : ""));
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
                                          P_("Those on the list already are not shown."));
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

/* --- Selecting a row -------------------------------------------------------------- */

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    /* A list that has been replaced says its row is gone as it goes. */
    if (GTK_WIDGET(list) != e->list || e->filling || e->keep == NULL
        || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    const gaudit_av_disk *d = row != NULL ? g_object_get_data(G_OBJECT(row), "gaudit-disk") : NULL;
    g_clear_pointer(&e->draft, g_free);
    e->selected[0] = '\0';
    if (d != NULL) {
        e->disk = *d;
        g_strlcpy(e->selected, d->uuid, sizeof e->selected);
        e->fresh = TRUE;
    }
    look_at(e);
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

/* The whole report was built anew while the name was being typed: the new
 * field takes the place of the old one. */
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

/* --- Following what happens while the page is there -------------------------------
 *
 * gaudit-disks writes a disk's note when a scan is done, and a disk may be
 * plugged in or taken out; then it is collected anew. The notes of a scan
 * going on are passed over. */

static gboolean follow_fire(gpointer data)
{
    Edit *e = data;
    e->due = 0;
    e->asked_scan[0] = '\0';
    e->recollect(NULL);
    return G_SOURCE_REMOVE;
}

static void follow_soon(Edit *e)
{
    if (e->due == 0)
        e->due = g_timeout_add_seconds(1, follow_fire, e);
}

static void on_notes(GFileMonitor *m, GFile *file, GFile *other, GFileMonitorEvent ev, gpointer data)
{
    (void)m;
    if (ev != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT && ev != G_FILE_MONITOR_EVENT_CREATED
        && ev != G_FILE_MONITOR_EVENT_RENAMED && ev != G_FILE_MONITOR_EVENT_MOVED_IN)
        return;
    g_autofree char *base = g_file_get_basename(ev == G_FILE_MONITOR_EVENT_RENAMED && other != NULL ? other : file);
    /* Only a disk's finished note, <uuid>: never .progress or .asked. */
    if (base != NULL && gaudit_av_uuid_ok(base))
        follow_soon(data);
}

static void on_mounts(GVolumeMonitor *m, GMount *mount, gpointer data)
{
    (void)m; (void)mount;
    follow_soon(data);
}

/* The folder of notes, anew with the group: it is moved when the list is
 * switched off, and is another when it is put back. */
static void follow_notes(Edit *e)
{
    if (e->notes != NULL) {
        g_signal_handlers_disconnect_by_data(e->notes, e);
        g_file_monitor_cancel(e->notes);
        g_clear_object(&e->notes);
    }
    g_autofree char *dir = g_build_filename(g_get_home_dir(), ".local", "state", "gaudit", "disk-scan", NULL);
    g_autoptr(GFile) file = g_file_new_for_path(dir);
    e->notes = g_file_monitor_directory(file, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (e->notes != NULL)
        g_signal_connect(e->notes, "changed", G_CALLBACK(on_notes), e);
}

static void follow_mounts(Edit *e)
{
    e->mounts = g_volume_monitor_get();
    g_signal_connect(e->mounts, "mount-added", G_CALLBACK(on_mounts), e);
    g_signal_connect(e->mounts, "mount-removed", G_CALLBACK(on_mounts), e);
}

/* --- The group's last rows ----------------------------------------------------------- */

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

static GtkWidget *held(GtkWidget *button)
{
    GtkWidget *holder = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_tooltip_text(button, NULL);
    gtk_box_append(GTK_BOX(holder), button);
    return holder;
}

static void build(Edit *e, AdwPreferencesGroup *group)
{
    GtkWidget *add = flat_button("list-add-symbolic", P_("Add a Disk"));
    gtk_widget_set_halign(add, GTK_ALIGN_CENTER);
    GtkWidget *add_row = plain_row(add);
    /* As high as the row that takes its place. */
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Name"));
    gtk_widget_set_tooltip_text(entry, P_("Press Enter to save the name"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(entry), FALSE);
    /* In the order of gaudit_av_again, after Never. */
    const char *items[] = { P_("Never Ask"), P_("Again after an hour"), P_("Again after 4 hours"),
                            P_("Again after 8 hours"), P_("Again after a day"), P_("Again after 4 days"),
                            P_("Again after a week"), NULL };
    GtkWidget *ask = gtk_drop_down_new_from_strings(items);
    gtk_widget_set_valign(ask, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(ask, P_("How long after a scan the program asks again when the disk is plugged in. "
                                        "Never is for a disk that never leaves the computer: one that is lent out may "
                                        "come back with more on it."));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), ask);
    GtkWidget *scan = flat_button("gaudit-reload-symbolic", P_("Scan Now"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), held(scan));
    GtkWidget *eject = flat_button("media-eject-symbolic", P_("Eject"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), held(eject));
    GtkWidget *bin = flat_button("gaudit-trash-symbolic", P_("Remove from the List"));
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
    bind(&e->ask, ask);
    bind(&e->scan, scan);
    bind(&e->eject, eject);
    bind(&e->note, note);
    bind(&e->note_row, note_row);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(entry, "changed", G_CALLBACK(on_name_changed), e);
    g_signal_connect(entry, "entry-activated", G_CALLBACK(on_name_enter), e);
    g_signal_connect(ask, "notify::selected", G_CALLBACK(on_ask), e);
    g_signal_connect(scan, "clicked", G_CALLBACK(on_scan), e);
    g_signal_connect(eject, "clicked", G_CALLBACK(on_eject), e);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);

    GtkWidget *list = gtk_widget_get_ancestor(entry, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

GtkWidget *gaudit_av_disks_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                AdwPreferencesGroup *group, void (*recollect)(gpointer))
{
    Edit *e = g_object_get_data(keep, "gaudit-av-disks-edit");
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        e->listed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        e->recollect = recollect;
        e->keep = keep;
        follow_mounts(e);
        g_object_set_data_full(keep, "gaudit-av-disks-edit", e, page_gone);
    }
    gboolean fresh = e->group != group, typing = fresh && has_focus(e->entry);
    if (fresh) {
        build(e, group);
        follow_notes(e);
    }

    GtkListBoxRow *chosen = NULL;
    gboolean was_here = e->disk.here;
    g_hash_table_remove_all(e->listed);
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        guint item = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "gaudit-item"));
        gaudit_av_disk d;
        if (item >= lines->len || gaudit_av_parse_disk(g_ptr_array_index(lines, item), &d) != 0) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            continue;
        }
        g_hash_table_add(e->listed, g_ascii_strdown(d.uuid, -1));
        if (g_object_get_data(G_OBJECT(row), "gaudit-disk") == NULL)
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
        g_object_set_data_full(G_OBJECT(row), "gaudit-disk", g_memdup2(&d, sizeof d), g_free);
        if (g_ascii_strcasecmp(d.uuid, e->selected) == 0) {
            chosen = GTK_LIST_BOX_ROW(row);
            e->disk = d;
        }
    }
    if (chosen != NULL) {
        g_strlcpy(e->selected, e->disk.uuid, sizeof e->selected);
        if (e->disk.here != was_here)
            look_at(e);
    } else {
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
