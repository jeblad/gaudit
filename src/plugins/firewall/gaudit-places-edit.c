/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-places.h"

#include "gaudit-firewall.h"

#include "firewall.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"
#include "gaudit-report.h"
#include "gaudit-report-run.h"
#include "gaudit-session.h"
#include "gaudit/run.h"
#include "place-names.h"

#include <stdio.h>
#include <string.h>

#define P_(s) g_dgettext(GAUDIT_FIREWALL_DOMAIN, s)

/* The last row of the Places group (an attempt at
 * changing things on page 2 itself, where no steps and no Undo are needed):
 * with no place selected, a plus sign that adds the network the computer
 * is on; with one selected, a row with its name, whether it is trusted, and
 * a bin. When the collection changes, the rows and this are changed where
 * they stand, so nothing moves and the name being typed keeps its cursor.
 * Where the whole report is built anew (its groups are others), the
 * selected place, a name half typed, what was said and a change under way
 * are kept on the page. */
typedef struct {
    int refs;
    char selected[9];       /* the place's id, "" for none */
    char *draft;            /* a name typed and not saved yet, or NULL */
    char *said;             /* what the last change said, or NULL */
    gboolean busy;          /* a change is under way */
    char waits[9];          /* the place whose change waits for administrator rights, or "" */
    gboolean waits_gone;    /* ... to be removed, else to be changed */
    gboolean pick_here;     /* a place was just added: select it once it is listed */
    gboolean filling;       /* the widgets are being filled, not changed by the user */
    gboolean fresh;         /* the row was selected by this very click */
    gboolean can_add;       /* the network now is not on the list */
    GObject *keep;          /* the page, which keeps this */
    void (*recollect)(gpointer);
    gaudit_fw_place place;  /* the selected one, as the collection has it */
    /* weak: the latest widgets */
    AdwPreferencesGroup *group;                        /* the rows below are in it */
    GtkWidget *list, *add, *add_row, *entry, *trust, *bin, *note, *note_row;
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
    GtkWidget **slots[] = { &e->list, &e->add, &e->add_row, &e->entry,
                            &e->trust, &e->bin, &e->note, &e->note_row, (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    g_free(e->draft);
    g_free(e->said);
    g_free(e);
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

/* The network's own name stands in the field until the user gives another. */
static const char *shown_name(const gaudit_fw_place *p)
{
    return p->name[0] != '\0' ? p->name : p->ssid;
}

/* The widgets as the state has it: the plus sign, or the selected place. */
static void fill(Edit *e)
{
    gboolean one = e->selected[0] != '\0';
    e->filling = TRUE;
    if (e->add_row != NULL)
        gtk_widget_set_visible(e->add_row, !one);
    if (e->entry != NULL)
        gtk_widget_set_visible(e->entry, one);
    if (e->add != NULL)
        gtk_widget_set_sensitive(e->add, e->can_add && !e->busy);
    if (one && e->entry != NULL) {
        /* Only when it is another: the cursor stays where it is. */
        const char *name = e->draft != NULL ? e->draft : shown_name(&e->place);
        if (strcmp(gtk_editable_get_text(GTK_EDITABLE(e->entry)), name) != 0)
            gtk_editable_set_text(GTK_EDITABLE(e->entry), name);
    }
    if (one && e->trust != NULL)
        gtk_drop_down_set_selected(GTK_DROP_DOWN(e->trust), e->place.open ? 0 : 1);
    if (e->entry != NULL)
        gtk_widget_set_sensitive(e->entry, !e->busy);
    e->filling = FALSE;
}

/* The place whose change waits says so in its own row: the list is as it was
 * until the rights are given. */
static void show_waiting(Edit *e)
{
    for (GtkWidget *r = e->list != NULL ? gtk_widget_get_first_child(e->list) : NULL; r != NULL;
         r = gtk_widget_get_next_sibling(r)) {
        const gaudit_fw_place *p = g_object_get_data(G_OBJECT(r), "gaudit-place");
        if (p != NULL)
            gaudit_report_row_wait(r, e->waits[0] == '\0' || strcmp(p->id, e->waits) != 0 ? NULL
                                      : e->waits_gone ? P_("Removed once administrator rights are given")
                                                      : P_("Changed once administrator rights are given"));
    }
}

/* --- The cached collection, changed as what was just done made it ----------
 *
 * So the row says it at once; the collection made anew afterwards says what
 * is so on the system. */

static void patch(const char *id, const char *name, int open, gboolean gone)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.firewall");
    GPtrArray *lines = task != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    if (lines == NULL)
        return;
    g_autoptr(GPtrArray) next = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; i < lines->len; i++) {
        const char *line = g_ptr_array_index(lines, i);
        gaudit_fw_place p;
        char buf[512];
        if (gaudit_fw_parse_place(line, &p) == 0 && strcmp(p.id, id) == 0) {
            if (gone)
                continue;
            if (name != NULL)
                g_strlcpy(p.name, name, sizeof p.name);
            if (open >= 0)
                p.open = open;
            if (gaudit_fw_format_place(&p, buf, sizeof buf) == 0) {
                buf[strcspn(buf, "\n")] = '\0';
                line = buf;
            }
        }
        g_ptr_array_add(next, g_strdup(line));
    }
    g_autofree char *command = g_strdup(gaudit_cache_command(task));
    g_auto(GStrv) args = gaudit_cache_args(task) != NULL ? g_strdupv((char **)gaudit_cache_args(task)) : NULL;
    gaudit_cache_store(task, command, next, gaudit_cache_full(task), (const char *const *)args);
    gaudit_cache_changed(task);
}

/* --- The name: the user's own, so no password ------------------------------- */

typedef struct {
    Edit *e;
    char id[9];
    char name[GAUDIT_PLACE_NAME_MAX];
    gboolean done;
    gboolean quiet;  /* the place is gone: its name goes with it */
} Rename;

static gboolean on_rename_line(const char *line, gpointer data)
{
    Rename *r = data;
    if (strcmp(line, "(fw-place-name-done (result \"written\"))") == 0)
        r->done = TRUE;
    return TRUE;
}

static void on_rename_done(gboolean broken, gpointer data)
{
    Rename *r = data;
    Edit *e = r->e;
    if (!r->quiet) {
        gboolean good = !broken && r->done;
        e->busy = FALSE;
        if (good) {
            g_clear_pointer(&e->draft, g_free);
            /* What is saved is what it is called now, also before the
             * report has been made again. */
            if (strcmp(e->selected, r->id) == 0)
                g_strlcpy(e->place.name, r->name, sizeof e->place.name);
            say(e, NULL);
        } else {
            say(e, P_("The name could not be saved."));
        }
        fill(e);
        if (good)
            patch(r->id, r->name, -1, FALSE);
    }
    edit_unref(e);
    g_free(r);
}

static void save_name(Edit *e, const char *id, const char *name, gboolean quiet)
{
    Rename *r = g_new0(Rename, 1);
    r->e = e;
    r->quiet = quiet;
    g_strlcpy(r->id, id, sizeof r->id);
    g_strlcpy(r->name, name, sizeof r->name);
    e->refs++;
    const char *args[] = { "firewall", "place-name", r->id, name[0] != '\0' ? r->name : NULL, NULL };
    gaudit_orchestrator_start(args, 30, FALSE, on_rename_line, on_rename_done, r);
}

/* Enter saves the name. */
static void on_name_enter(GtkWidget *entry, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0')
        return;
    g_autofree char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(entry))));
    if (text[0] != '\0' && !gaudit_place_name_ok(text)) {
        say(e, P_("A name can be up to 64 bytes long, without quotation marks or backslashes."));
        return;
    }
    /* The network's own name is no name of the user's. */
    const char *name = strcmp(text, e->place.ssid) == 0 ? "" : text;
    e->busy = TRUE;
    save_name(e, e->selected, name, FALSE);
}

static void on_name_changed(GtkEditable *entry, gpointer data)
{
    Edit *e = data;
    if (e->filling || e->selected[0] == '\0' || GTK_WIDGET(entry) != e->entry)
        return;
    g_free(e->draft);
    e->draft = g_strdup(gtk_editable_get_text(entry));
}

/* --- The list: through the helper, with the password ------------------------- */

typedef enum { ACT_ADD, ACT_TRUST, ACT_REMOVE } Act;

typedef struct {
    Edit *e;
    Act act;
    char id[9];
    int open;
} Run;

static void on_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Run *run = data;
    Edit *e = run->e;
    const char *r = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF
                        ? result->conf.result : "error";
    gboolean good = gaudit_places_result_good(r);
    e->busy = FALSE;
    e->waits[0] = '\0';
    show_waiting(e);
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        say(e, P_("Nothing was changed, since the administrator password was not given."));
    else if (good)
        say(e, run->act == ACT_ADD
                   ? P_("Added, and not trusted until you say so. Give it a name of your own if you like.")
                   : NULL);
    else if (run->act == ACT_ADD && strcmp(r, "precondition") == 0)
        say(e, P_("Not added: the router did not answer, or the network could not be recognized "
                  "fully. Try again once the network has settled."));
    else
        say(e, gaudit_places_failed_text(r));
    if (good && run->act == ACT_ADD)
        e->pick_here = TRUE;
    if (good && run->act == ACT_REMOVE) {
        if (strcmp(e->selected, run->id) == 0)
            e->selected[0] = '\0';
        save_name(e, run->id, "", TRUE);
    }
    /* What was chosen and not done goes back to what is so. */
    if (good && run->act == ACT_TRUST && strcmp(e->selected, run->id) == 0)
        e->place.open = run->open;
    fill(e);
    if (good && run->act != ACT_ADD)
        patch(run->id, NULL, run->act == ACT_TRUST ? run->open : -1, run->act == ACT_REMOVE);
    if (good && e->recollect != NULL)
        e->recollect(NULL);
    edit_unref(e);
    g_free(run);
}

static void start(Edit *e, Act act, const char *id, int open, const char *command)
{
    if (e->busy)
        return;
    Run *run = g_new0(Run, 1);
    run->e = e;
    run->act = act;
    run->open = open;
    g_strlcpy(run->id, id, sizeof run->id);
    e->busy = TRUE;
    e->refs++;
    /* The row keeps saying what is so until the change is made. */
    say(e, gaudit_session_elevated()
               ? NULL
               : P_("Waiting for administrator rights. Use the switch in the header bar; the program then "
                    "goes on by itself."));
    if (e->entry != NULL)
        gtk_widget_set_sensitive(e->entry, FALSE);
    if (e->add != NULL)
        gtk_widget_set_sensitive(e->add, FALSE);
    if (!gaudit_session_elevated() && act != ACT_ADD) {
        g_strlcpy(e->waits, id, sizeof e->waits);
        e->waits_gone = act == ACT_REMOVE;
        show_waiting(e);
    }
    if (!gaudit_session_run(command, NULL, on_done, run)) {
        e->busy = FALSE;
        e->waits[0] = '\0';
        show_waiting(e);
        say(e, gaudit_places_failed_text("error"));
        fill(e);
        edit_unref(e);
        g_free(run);
    }
}

static void on_add(GtkButton *b, gpointer data)
{
    (void)b;
    start(data, ACT_ADD, "", 0, "run netguard-place-add known closed");
}

static void on_trust(GtkDropDown *dd, GParamSpec *pspec, gpointer data)
{
    (void)pspec;
    Edit *e = data;
    if (e->filling || e->busy || e->selected[0] == '\0' || GTK_WIDGET(dd) != e->trust)
        return;
    int open = gtk_drop_down_get_selected(dd) == 0;
    if (open == e->place.open)
        return;
    g_autofree char *cmd = g_strdup_printf("run netguard-place-set %s %s", e->selected, open ? "open" : "closed");
    start(e, ACT_TRUST, e->selected, open, cmd);
}

static void on_remove_response(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    const char *id = g_object_get_data(G_OBJECT(dialog), "gaudit-place-id");
    if (strcmp(response, "remove") != 0)
        return;
    g_autofree char *cmd = g_strdup_printf("run netguard-place-remove %s", id);
    start(data, ACT_REMOVE, id, 0, cmd);
}

/* Asked first: a place can only be added again by being there. */
static void on_bin(GtkButton *b, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0')
        return;
    const char *name = shown_name(&e->place);
    g_autofree char *title = name[0] != '\0' ? g_strdup_printf(P_("Remove “%s”?"), name)
                                             : g_strdup(P_("Remove the Place?"));
    AdwDialog *dialog = adw_alert_dialog_new(
        title, P_("The network is then kept closed, as any unknown one. You can add the place again only "
                  "while the computer is there."));
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "remove", P_("_Remove"),
                                   NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "remove", ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    g_object_set_data_full(G_OBJECT(dialog), "gaudit-place-id", g_strdup(e->selected), g_free);
    e->refs++;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_remove_response), e,
                          (GClosureNotify)(void (*)(void))edit_unref, 0);
    adw_dialog_present(dialog, GTK_WIDGET(b));
}

/* --- Selecting a row ------------------------------------------------------------ */

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    /* A list that has been replaced says its row is gone as it goes. */
    if (GTK_WIDGET(list) != e->list || e->filling || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    const gaudit_fw_place *p = row != NULL ? g_object_get_data(G_OBJECT(row), "gaudit-place") : NULL;
    g_clear_pointer(&e->draft, g_free);
    e->pick_here = FALSE;
    e->selected[0] = '\0';
    if (p != NULL) {
        e->place = *p;
        g_strlcpy(e->selected, p->id, sizeof e->selected);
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

/* A row of the group that is neither selected nor clicked as a whole. */
static GtkWidget *plain_row(GtkWidget *child)
{
    GtkWidget *row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), child);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    return row;
}

/* The rows at the end of the group, once: the plus sign or the selected
 * place, in the same spot, and what is said. The state fills them. */
static void build(Edit *e, AdwPreferencesGroup *group)
{
    GtkWidget *add = gtk_button_new_from_icon_name("list-add-symbolic");
    gtk_widget_add_css_class(add, "flat");
    gtk_widget_set_halign(add, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(add, GTK_ALIGN_CENTER);
    GtkWidget *add_row = plain_row(add);
    /* As high as the row that takes its place. */
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Name"));
    gtk_widget_set_tooltip_text(entry, P_("Press Enter to save the name"));
    const char *items[] = { P_("Trusted"), P_("Not Trusted"), NULL };
    GtkWidget *trust = gtk_drop_down_new_from_strings(items);
    gtk_widget_set_valign(trust, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(trust, P_("Trusted: the firewall's own rules decide here. Not trusted: kept "
                                          "closed, as an unknown network."));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), trust);
    GtkWidget *bin = gtk_button_new_from_icon_name("gaudit-trash-symbolic");
    gtk_widget_add_css_class(bin, "flat");
    gtk_widget_set_valign(bin, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(bin, P_("Remove From the List"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(bin), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   P_("Remove From the List"), -1);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), bin);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(entry), FALSE);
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
    bind(&e->add, add);
    bind(&e->add_row, add_row);
    bind(&e->note_row, note_row);
    bind(&e->entry, entry);
    bind(&e->trust, trust);
    bind(&e->bin, bin);
    bind(&e->note, note);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(entry, "changed", G_CALLBACK(on_name_changed), e);
    g_signal_connect(entry, "entry-activated", G_CALLBACK(on_name_enter), e);
    g_signal_connect(trust, "notify::selected", G_CALLBACK(on_trust), e);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);

    GtkWidget *list = gtk_widget_get_ancestor(entry, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

GtkWidget *gaudit_places_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep,
                              AdwPreferencesGroup *group, void (*recollect)(gpointer))
{
    gaudit_fw_netguard g;
    guint at = 0;
    while (at < lines->len && gaudit_fw_parse_netguard(g_ptr_array_index(lines, at), &g) != 0)
        at++;
    if (at == lines->len || !g.on)
        return NULL;
    Edit *e = g_object_get_data(keep, "gaudit-places-edit");
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        g_object_set_data_full(keep, "gaudit-places-edit", e, edit_unref);
    }
    e->keep = keep;
    e->recollect = recollect;
    e->can_add = g.place != 2;
    gboolean fresh = e->group != group, typing = fresh && has_focus(e->entry);
    if (fresh)
        build(e, group);

    const char *tip = e->can_add ? P_("Add the Network the Computer Is On Now")
                                 : P_("The network the computer is on now is already on the list");
    /* On the row, so it is shown while the button is gray too. */
    gtk_widget_set_tooltip_text(e->add_row, tip);
    gtk_accessible_update_property(GTK_ACCESSIBLE(e->add), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);

    /* The place selected before, as it is now; or the one just added. */
    GtkListBoxRow *chosen = NULL;
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        guint item = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "gaudit-item"));
        gaudit_fw_place p;
        if (item >= lines->len || gaudit_fw_parse_place(g_ptr_array_index(lines, item), &p) != 0) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            continue;
        }
        if (g_object_get_data(G_OBJECT(row), "gaudit-place") == NULL)
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
        g_object_set_data_full(G_OBJECT(row), "gaudit-place", g_memdup2(&p, sizeof p), g_free);
        if (e->pick_here ? p.here : strcmp(p.id, e->selected) == 0) {
            chosen = GTK_LIST_BOX_ROW(row);
            e->place = p;
        }
    }
    if (chosen != NULL) {
        g_strlcpy(e->selected, e->place.id, sizeof e->selected);
        e->pick_here = FALSE;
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
    show_waiting(e);
    if (typing && chosen != NULL)
        g_signal_connect(e->entry, "map", G_CALLBACK(on_entry_map), NULL);
    return e->entry;
}
