/* SPDX-License-Identifier: GPL-3.0-only */
/* The cloud folder's pool of positions, changed in the report's own group,
 * as the disks are: a row per position is only selected, and the group's
 * last row is a plus sign that adds a position while none is, or, with one
 * selected, its name, saved with Enter (empty for the default), and a bin
 * that takes it out of the pool. A marked position goes, with its copy, when
 * the next copy is written; until then the bin's place has a button that
 * keeps it after all. A copy is deleted only when the user says so, one
 * at a time and asked first: a position with a copy asks whether to delete
 * it now, which frees the room at the service, or keep it until the next
 * copy; the copy before, and a marked position's copy, can be selected and
 * deleted. On the last position kept, while a disk takes the copies, the
 * bin stops the copies to the cloud folder instead, asked first; the copies
 * there stay. Deleting is done by the orchestrator, as the user (extstore
 * copy delete), in the cloud folder, which is an ordinary folder of the
 * user's own.
 * Written by the orchestrator, as the user (extstore slot …), the setup
 * file only. How many positions there are is set first on the setup page,
 * which offers it only while no cloud folder is chosen. */
#include "config.h"

#include "gaudit-backup.h"

#include "extstore.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"
#include "gaudit-window.h"

#include <string.h>
#include <unistd.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

typedef struct {
    int refs;
    unsigned selected;        /* the selected position's id, 0 for none */
    int selected_marked;
    gboolean selected_old;    /* the copy before is selected: no position */
    gboolean selected_whole;  /* what is selected has a whole copy */
    gboolean selected_empty;  /* a position known to have no copy */
    char *selected_copy;      /* its copy's folder name, or NULL */
    char *selected_name;      /* its name as the report has it */
    char *draft;              /* a name typed and not saved yet */
    unsigned n_slots, n_kept, n_disks;
    gboolean changes;         /* a copy written now would change something */
    gboolean root;            /* kept by root: changes to the pool go through the helper */
    gboolean apart;           /* kept by root, root's pool not the user's: an error to put right first */
    gint64 asked_at;          /* when a run was asked for, until gaudit-copies marks it under way */
    gboolean was_writing;     /* a copy was under way at the last look */
    gboolean ran;             /* started here: how it ended is said here too */
    gboolean awaiting;        /* a copy is done, the report not made again yet */
    guint watch;              /* while one is under way: looked at every two seconds */
    GFileMonitor *marks;      /* gaudit-copies's marks: a copy begun by the timer or a notification */
    GFileMonitor *moves;      /* the move's state file: each step of a move between the two ways */
    gboolean moving;          /* a move between the two ways is open: the pool waits for it */
    int move_state, move_moved;   /* as the report said last, -1 none: what changed is a toast */
    gboolean busy, filling, fresh;
    GObject *keep;
    void (*recollect)(gpointer);
    /* weak */
    AdwPreferencesGroup *group;
    GtkWidget *list, *add_row, *add, *write, *entry, *bin, *unmark;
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
    GtkWidget **slots[] = { &e->list, &e->add_row, &e->add, &e->write, &e->entry, &e->bin, &e->unmark,
                            (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    if (e->watch != 0)
        g_source_remove(e->watch);
    if (e->marks != NULL) {
        g_signal_handlers_disconnect_by_data(e->marks, e);
        g_file_monitor_cancel(e->marks);
        g_clear_object(&e->marks);
    }
    if (e->moves != NULL) {
        g_signal_handlers_disconnect_by_data(e->moves, e);
        g_file_monitor_cancel(e->moves);
        g_clear_object(&e->moves);
    }
    g_free(e->selected_name);
    g_free(e->selected_copy);
    g_free(e->draft);
    g_free(e);
}

static void page_gone(gpointer p)
{
    Edit *e = p;
    e->keep = NULL;
    edit_unref(e);
}

/* What a change came to, as a toast: the group itself only has rows. A
 * warning (not done, refused, a typing error) stays until it is closed;
 * what went as asked goes by itself. */
static void toast(Edit *e, const char *text, gboolean warning)
{
    GtkRoot *root = text != NULL && e->group != NULL ? gtk_widget_get_root(GTK_WIDGET(e->group)) : NULL;
    if (root == NULL || !GAUDIT_IS_WINDOW(root))
        return;
    if (warning)
        gaudit_window_toast_warning(GAUDIT_WINDOW(root), text);
    else
        gaudit_window_toast(GAUDIT_WINDOW(root), text);
}

static void say(Edit *e, const char *text)
{
    toast(e, text, TRUE);
}

static void info(Edit *e, const char *text)
{
    toast(e, text, FALSE);
}

/* A copy to the cloud folder under way: gaudit-copies's mark, or a run just
 * asked for that it has not marked yet. */
static gboolean writing_now(Edit *e)
{
    if (gaudit_xs_writing_under_way("cloud", GAUDIT_COPIES_PATH))
        return TRUE;
    return e->asked_at != 0 && g_get_monotonic_time() - e->asked_at < 15 * G_USEC_PER_SEC;
}

static void fill_write(Edit *e)
{
    if (e->write == NULL)
        return;
    gboolean busy = writing_now(e);
    /* Done, and the report not made again yet: what it says is from
     * before the copy, so nothing is offered until the new one is in. */
    gtk_widget_set_visible(e->write, !e->awaiting && (e->changes || busy));
    gtk_widget_set_sensitive(e->write, !e->busy && !busy);
    gtk_widget_set_tooltip_text(e->write, busy ? (e->root ? P_("A copy is being written or uploaded")
                                                          : P_("A copy is being written"))
                                               : P_("Write a Copy Now"));
}

/* How a run started here ended, as a toast where it was started: the
 * notifications may not be shown at all, and the run button is then the
 * user's one way in. Taken either way, so an old one is never said later. */
static void say_result(Edit *e)
{
    char code[16], message[512];
    if (gaudit_xs_writing_result_take("cloud", code, sizeof code, message, sizeof message) != 0 || !e->ran)
        return;
    e->ran = FALSE;
    if (strcmp(code, "ok") == 0)
        info(e, e->root ? P_("The copy is at the service") : P_("The copy is written to the cloud folder"));
    else if (strcmp(code, "kept") == 0)
        info(e, P_("Root keeps the copy; it is not at the service yet"));
    else if (strcmp(code, "already") == 0)
        info(e, e->root ? P_("Root keeps the newest copy already") : P_("The cloud folder has the newest copy already"));
    else if (message[0])
        say(e, message);
    else
        say(e, P_("The copy to the cloud folder failed"));
}

/* While a copy is under way: the button follows it, and when it is done the
 * report is made again, so the rows say what was written. */
static gboolean watch_write(gpointer data)
{
    Edit *e = data;
    if (e->keep == NULL || e->group == NULL) {
        e->watch = 0;
        return G_SOURCE_REMOVE;
    }
    gboolean busy = writing_now(e);
    fill_write(e);
    if (busy) {
        e->was_writing = TRUE;
        return G_SOURCE_CONTINUE;
    }
    e->watch = 0;
    e->asked_at = 0;
    if (e->was_writing) {
        e->was_writing = FALSE;
        say_result(e);
        e->awaiting = TRUE;
        fill_write(e);
        e->recollect(NULL);
    }
    return G_SOURCE_REMOVE;
}

static void follow_write(Edit *e)
{
    if (e->watch == 0 && writing_now(e))
        e->watch = g_timeout_add_seconds(2, watch_write, e);
}

/* A copy begun elsewhere (the timer, the notification) is seen when its
 * mark appears, and followed until it is done, as one begun here. */
static void on_mark(G_GNUC_UNUSED GFileMonitor *m, GFile *file, GFile *other, GFileMonitorEvent ev,
                    gpointer data)
{
    Edit *e = data;
    /* The mark is written beside, then renamed into place. */
    if (ev == G_FILE_MONITOR_EVENT_RENAMED && other != NULL) {
        file = other;
        ev = G_FILE_MONITOR_EVENT_CREATED;
    }
    g_autofree char *base = g_file_get_basename(file);
    if (e->keep == NULL || g_strcmp0(base, "writing-cloud") != 0
        || (ev != G_FILE_MONITOR_EVENT_CREATED && ev != G_FILE_MONITOR_EVENT_MOVED_IN
            && ev != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT))
        return;
    fill_write(e);
    follow_write(e);
}

static void watch_marks(Edit *e)
{
    if (e->marks != NULL)
        return;
    g_autofree char *dir = g_strdup_printf("/run/user/%u/gaudit", (unsigned)getuid());
    if (g_mkdir_with_parents(dir, 0700) != 0)
        return;
    g_autoptr(GFile) f = g_file_new_for_path(dir);
    e->marks = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (e->marks != NULL)
        g_signal_connect(e->marks, "changed", G_CALLBACK(on_mark), e);
}

/* The plus sign while no row is selected, the name and the bin while one
 * is; each gray while it has nothing to do, its tooltip saying why. */
static void fill(Edit *e)
{
    gboolean held = e->apart || e->moving;
    gboolean one = !held && (e->selected != 0 || e->selected_old);
    e->filling = TRUE;
    /* Root's pool apart from the user's, or a move open: nothing to add,
     * run or change until it is done; its row is the group's last
     * meanwhile. */
    if (e->add_row != NULL)
        gtk_widget_set_visible(e->add_row, !one && !held);
    if (e->add != NULL) {
        gboolean room = e->n_slots < GAUDIT_XS_CLOUD_KEEP_MAX;
        gtk_widget_set_sensitive(e->add, !e->busy && room);
        gtk_widget_set_tooltip_text(e->add, room ? P_("Add a Copy to the Pool")
                                                 : P_("The pool takes at most 4 copies"));
    }
    /* Only when a run would change something: a position marked or with
     * no copy, or other folders chosen than the newest copy has. */
    fill_write(e);
    if (e->entry != NULL) {
        gtk_widget_set_visible(e->entry, one);
        gtk_widget_set_sensitive(e->entry, !e->busy);
        /* The copy before has no name of its own. */
        gtk_editable_set_editable(GTK_EDITABLE(e->entry), !e->selected_old);
        const char *name = e->draft != NULL ? e->draft : one && e->selected_name ? e->selected_name : "";
        if (one && strcmp(gtk_editable_get_text(GTK_EDITABLE(e->entry)), name) != 0)
            gtk_editable_set_text(GTK_EDITABLE(e->entry), name);
    }
    /* A marked position: a button that keeps it, in the bin's place. */
    if (e->unmark != NULL) {
        gtk_widget_set_visible(e->unmark, e->selected_marked);
        gtk_widget_set_sensitive(e->unmark, !e->busy);
    }
    if (e->bin != NULL) {
        /* The copy before, or a marked position's copy: deleted now, asked
         * first. The last position kept: the copies to the cloud folder
         * stop, while a disk takes the copies; with none, the secondary
         * copies would stop altogether, which is the setup page's. */
        gboolean more = e->n_kept > 1, off = !more && e->n_disks > 0;
        if (e->selected_old || e->selected_marked) {
            gtk_widget_set_visible(e->bin, e->selected_whole);
            gtk_widget_set_tooltip_text(e->bin, P_("Delete This Copy"));
            gtk_widget_set_sensitive(e->bin, !e->busy);
        } else {
            gtk_widget_set_visible(e->bin, TRUE);
            gtk_widget_set_tooltip_text(e->bin, more ? P_("Take It Out of the Pool")
                                        : off    ? P_("Stop the Copies to the Cloud Folder")
                                                 : P_("At least one copy is kept while no disk takes the copies"));
            gtk_widget_set_sensitive(e->bin, !e->busy && (more || off));
        }
    }
    e->filling = FALSE;
}

/* --- A change, written by the orchestrator ---------------------------------------- */

typedef enum { ACT_ADD, ACT_NAME, ACT_MARK, ACT_UNMARK, ACT_OFF, ACT_REMOVE, ACT_DELETE } Act;

typedef struct {
    Edit *e;
    Act act;
    unsigned slot;     /* the position it concerns, 0 for none */
    gboolean deleted;  /* kept by root: its copy taken out by the helper, the position to go */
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
    /* foreign: stopped all the same, a timer not the program's left alone. */
    gboolean good = strcmp(res, "ok") == 0 || strcmp(res, "unchanged") == 0 || strcmp(res, "foreign") == 0;
    e->busy = FALSE;
    if (strcmp(res, "foreign") == 0) {
        say(e, P_("Stopped, but another program's timer of the same name was left alone"));
    } else if (good) {
        g_clear_pointer(&e->draft, g_free);
        info(e, r->deleted             ? P_("Deleted, here and at the service")
                : r->act == ACT_MARK   ? P_("Marked for removal: it goes when the next copy is written")
                : r->act == ACT_OFF    ? P_("The copies to the cloud folder are stopped")
                : r->act == ACT_DELETE ? P_("Deleted: the service deletes it at its end too")
                                       : NULL);
    } else {
        say(e, strcmp(res, "full") == 0   ? P_("The pool takes at most 4 copies.")
               : strcmp(res, "last") == 0 ? P_("At least one copy is kept.")
               : strcmp(res, "busy") == 0 ? P_("Not deleted: a copy is being written there")
                                          : P_("It could not be changed."));
    }
    fill(e);
    if (good)
        e->recollect(NULL);
    edit_unref(e);
    g_free(r);
}

static const char *const act_names[] = { "add", "name", "mark", "unmark", "off", "remove", "delete" };

/* The user's side of a change: the setup's positions, through the
 * orchestrator. Kept by root, after the helper's part. */
static void start_orchestrator(Run *r, unsigned id, const char *name, const char *copy)
{
    g_autofree char *ids = g_strdup_printf("%u", id);
    const char *slot_args[] = { "extstore", "slot", act_names[r->act],
                                r->act == ACT_ADD || r->act == ACT_OFF ? NULL : ids,
                                r->act == ACT_NAME && name != NULL && name[0] ? name : NULL, NULL };
    const char *copy_args[] = { "extstore", "copy", "delete", copy, NULL };
    gaudit_orchestrator_start(r->act == ACT_DELETE ? copy_args : slot_args, 30, FALSE, on_line, on_done, r);
}

/* Kept by root: the helper's part done, with the password. Then the
 * position on the user's side; a copy taken out of no position is all. */
static void root_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Run *r = data;
    Edit *e = r->e;
    const char *res = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF
                          ? result->conf.result
                          : "error";
    gboolean good = strcmp(res, "written") == 0 || strcmp(res, "unchanged") == 0 || strcmp(res, "removed") == 0
                    || (r->act == ACT_OFF && strcmp(res, "not-there") == 0);
    if (good && e->keep != NULL && (r->act != ACT_DELETE || r->slot != 0)) {
        if (r->act == ACT_DELETE) {
            r->act = ACT_REMOVE;   /* its copy gone, the position goes */
            r->deleted = TRUE;
        }
        start_orchestrator(r, r->slot, NULL, NULL);
        return;
    }
    e->busy = FALSE;
    if (good)
        info(e, P_("Deleted, here and at the service"));
    else if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        say(e, P_("Nothing changed: the administrator password was not given"));
    else
        say(e, P_("It could not be changed."));
    fill(e);
    if (good)
        e->recollect(NULL);
    edit_unref(e);
    g_free(r);
}

/* Kept by root, the pool is root's: how many it keeps, and which copy
 * goes, are changed through the helper with the password, then the
 * positions as for a cloud folder. keep: the positions not taken out once
 * the change is made. */
static gboolean start_root(Run *r)
{
    Edit *e = r->e;
    const char *copy = e->selected_whole ? e->selected_copy : NULL;
    unsigned keep = e->n_kept;
    g_autofree char *cmd = NULL;
    switch (r->act) {
    case ACT_ADD:
        cmd = g_strdup_printf("run xs-box-pool keep %u", keep + 1);
        break;
    case ACT_REMOVE:
        cmd = g_strdup_printf("run xs-box-pool keep %u", e->selected_marked ? keep : keep - 1);
        break;
    case ACT_MARK:
        cmd = copy != NULL ? g_strdup_printf("run xs-box-pool mark %s %u", copy, keep - 1)
                           : g_strdup_printf("run xs-box-pool keep %u", keep - 1);
        break;
    case ACT_UNMARK:
        cmd = copy != NULL ? g_strdup_printf("run xs-box-pool unmark %s %u", copy, keep + 1)
                           : g_strdup_printf("run xs-box-pool keep %u", keep + 1);
        break;
    case ACT_DELETE:
        if (e->selected_copy == NULL)
            return FALSE;
        cmd = g_strdup_printf("run xs-box-pool delete %s %u", e->selected_copy,
                              e->selected != 0 && !e->selected_marked ? keep - 1 : keep);
        break;
    case ACT_OFF:
        cmd = g_strdup("run xs-box-off");
        break;
    default:
        return FALSE;
    }
    return gaudit_session_run(cmd, NULL, root_done, r);
}

static void start(Edit *e, Act act, const char *name)
{
    if (e->busy || (act != ACT_ADD && act != ACT_OFF && act != ACT_DELETE && e->selected == 0)
        || (act == ACT_DELETE && e->selected_copy == NULL))
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = act;
    r->slot = e->selected;
    e->busy = TRUE;
    e->refs++;
    fill(e);
    if (e->root && act != ACT_NAME) {
        if (!start_root(r)) {
            e->busy = FALSE;
            say(e, P_("It could not be changed."));
            fill(e);
            edit_unref(e);
            g_free(r);
        }
        return;
    }
    start_orchestrator(r, e->selected, name, e->selected_copy);
}

static void on_add(G_GNUC_UNUSED GtkButton *b, gpointer data)
{
    start(data, ACT_ADD, NULL);
}

static void write_called(GObject *source, GAsyncResult *res, gpointer data)
{
    Edit *e = data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (v != NULL) {
        info(e, P_("Writing a copy: a notification says when it is done"));
    } else {
        e->asked_at = 0;
        e->ran = FALSE;
        say(e, P_("The copy could not be started"));
    }
    fill_write(e);
    edit_unref(e);
}

/* A copy to the cloud folder now, the same as the timer writes, whether
 * one is due or not: asked of the companion (gaudit-copies), which writes it
 * as the user and says in a notification how it ended. */
static void on_write(G_GNUC_UNUSED GtkButton *b, gpointer data)
{
    Edit *e = data;
    GApplication *app = g_application_get_default();
    GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
    if (bus == NULL) {
        say(e, P_("The copy could not be started"));
        return;
    }
    const char *name = GAUDIT_APP_ID ".Copies";
    g_autofree char *path = g_strconcat("/", name, NULL);
    g_strdelimit(path, ".", '/');
    g_strdelimit(path, "-", '_');
    GVariant *params = g_variant_new("(s@av@a{sv})", "cloud-now", g_variant_new_array(G_VARIANT_TYPE_VARIANT, NULL, 0),
                                     g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
    e->asked_at = g_get_monotonic_time();
    e->was_writing = TRUE;
    e->ran = TRUE;
    /* An old ending, of a copy begun elsewhere, is not this one's. */
    {
        char code[16], message[512];
        (void)gaudit_xs_writing_result_take("cloud", code, sizeof code, message, sizeof message);
    }
    fill_write(e);
    follow_write(e);
    e->refs++;
    g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                           G_DBUS_CALL_FLAGS_NONE, 10000, NULL, write_called, e);
}

static void on_bin_response(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    (void)dialog;
    Edit *e = data;
    if (e->keep == NULL)
        return;
    if (strcmp(response, "off") == 0)
        start(e, ACT_OFF, NULL);
    else if (strcmp(response, "mark") == 0)
        start(e, ACT_MARK, NULL);
    else if (strcmp(response, "delete") == 0)
        start(e, ACT_DELETE, NULL);
}

static void ask(Edit *e, GtkWidget *from, AdwDialog *dialog)
{
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    e->refs++;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_bin_response), e,
                          (GClosureNotify)(void (*)(void))edit_unref, 0);
    adw_dialog_present(dialog, from);
}

/* The bin. A copy is deleted only when the user says so, one at a time:
 * the copy before, or a marked position's copy, at once, asked first. A
 * position with a whole copy asks whether to delete it now, which frees
 * the room at the service, or keep it until the next copy is written; one
 * with no copy goes at once; one being written is marked. On the last one
 * kept, while a disk takes the copies, it stops the copies to the cloud
 * folder, asked first, and the copies there stay. */
static void on_bin(GtkButton *b, gpointer data)
{
    Edit *e = data;
    if (e->busy || (e->selected == 0 && !e->selected_old))
        return;
    const char *title = e->selected_name != NULL ? e->selected_name : "";
    if (e->selected_old || e->selected_marked) {
        if (!e->selected_whole)
            return;
        g_autofree char *heading = g_strdup_printf(P_("Delete “%s”?"), title);
        AdwDialog *dialog = adw_alert_dialog_new(
            heading, e->root ? P_("Root deletes it now, here and at the service, which frees the room it takes there. "
                                  "It cannot be brought back. It asks for the administrator password.")
                             : P_("It is deleted from the cloud folder now, and the service deletes it at its end too, "
                                  "which frees the room it takes there. It cannot be brought back."));
        adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "delete", P_("_Delete"),
                                       NULL);
        adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "delete", ADW_RESPONSE_DESTRUCTIVE);
        ask(e, GTK_WIDGET(b), dialog);
        return;
    }
    if (e->n_kept > 1) {
        /* No copy: it goes at once. One being written, or not known:
         * marked, as nothing can be deleted yet. */
        if (e->selected_empty) {
            start(e, ACT_REMOVE, NULL);
            return;
        }
        if (!e->selected_whole || e->selected_copy == NULL) {
            start(e, ACT_MARK, NULL);
            return;
        }
        g_autofree char *heading = g_strdup_printf(P_("Take “%s” Out of the Pool?"), title);
        AdwDialog *dialog = adw_alert_dialog_new(
            heading, e->root ? P_("Delete Now has root delete its copy, here and at the service, which frees the room. "
                                  "Keep It Until Then leaves the copy until the next copy is written. Either asks for "
                                  "the administrator password.")
                             : P_("Delete Now deletes its copy from the cloud folder, and the service deletes it at its "
                                  "end too, which frees the room. Keep It Until Then leaves the copy there until the "
                                  "next copy is written."));
        adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "mark",
                                       P_("_Keep It Until Then"), "delete", P_("_Delete Now"), NULL);
        adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "delete", ADW_RESPONSE_DESTRUCTIVE);
        ask(e, GTK_WIDGET(b), dialog);
        return;
    }
    if (e->n_disks == 0)
        return;
    AdwDialog *dialog = e->root
        ? adw_alert_dialog_new(P_("Stop the Copies to the Cloud?"),
                               P_("No more copies are kept by root. The copies here and at the service stay; to free "
                                  "the room, delete them one by one in the report first. The disks go on taking the "
                                  "copies. It asks for the administrator password."))
        : adw_alert_dialog_new(
              P_("Stop the Copies to the Cloud Folder?"),
              P_("No more copies are written to the cloud folder. The copies there stay; to free the room, delete "
                 "them one by one in the report first. The disks go on taking the copies."));
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "off", P_("_Stop"), NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "off", ADW_RESPONSE_DESTRUCTIVE);
    ask(e, GTK_WIDGET(b), dialog);
}

static void on_unmark(G_GNUC_UNUSED GtkButton *b, gpointer data)
{
    start(data, ACT_UNMARK, NULL);
}

/* Enter saves the title as the name; one left as it is changes nothing,
 * and an empty one gives the default back. */
static void on_name_enter(GtkWidget *entry, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected == 0)
        return;
    g_autofree char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(entry))));
    if (g_strcmp0(text, e->selected_name) == 0)
        return;
    if (!gaudit_xs_slot_name_ok(text)) {
        say(e, P_("At most 64 bytes, without quotation marks or backslashes"));
        return;
    }
    start(e, ACT_NAME, text);
}

static void on_name_changed(GtkEditable *entry, gpointer data)
{
    Edit *e = data;
    if (e->filling || e->selected == 0 || GTK_WIDGET(entry) != e->entry)
        return;
    g_free(e->draft);
    e->draft = g_strdup(gtk_editable_get_text(entry));
}

/* --- Selecting a row ----------------------------------------------------------- */

static void take_row(Edit *e, GtkListBoxRow *row)
{
    g_clear_pointer(&e->selected_name, g_free);
    g_clear_pointer(&e->selected_copy, g_free);
    GObject *o = row != NULL ? G_OBJECT(row) : NULL;
    e->selected = o != NULL ? GPOINTER_TO_UINT(g_object_get_data(o, "gaudit-xs-slot")) : 0;
    e->selected_old = o != NULL && g_object_get_data(o, "gaudit-xs-old") != NULL;
    e->selected_marked = o != NULL && g_object_get_data(o, "gaudit-xs-slot-marked") != NULL;
    e->selected_whole = o != NULL && g_object_get_data(o, "gaudit-xs-whole") != NULL;
    e->selected_empty = o != NULL && g_object_get_data(o, "gaudit-xs-empty") != NULL;
    const char *copy = o != NULL ? g_object_get_data(o, "gaudit-xs-copy") : NULL;
    if (copy != NULL && copy[0])
        e->selected_copy = g_strdup(copy);
    /* The title as the row shows it, the default one too, so it is what
     * is changed. */
    if (e->selected != 0 || e->selected_old)
        e->selected_name = g_strdup(adw_preferences_row_get_title(ADW_PREFERENCES_ROW(row)));
}

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    if (GTK_WIDGET(list) != e->list || e->filling || e->keep == NULL
        || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    g_clear_pointer(&e->draft, g_free);
    take_row(e, row);
    e->fresh = e->selected != 0 || e->selected_old;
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

/* The move's state file changed: the report made again, so the group
 * says each step. */
static void on_move_file(G_GNUC_UNUSED GFileMonitor *m, GFile *file, GFile *other, GFileMonitorEvent ev, gpointer data)
{
    Edit *e = data;
    if (ev == G_FILE_MONITOR_EVENT_RENAMED && other != NULL)
        file = other;
    g_autofree char *base = g_file_get_basename(file);
    if (e->keep == NULL || g_strcmp0(base, "move") != 0
        || (ev != G_FILE_MONITOR_EVENT_RENAMED && ev != G_FILE_MONITOR_EVENT_CREATED
            && ev != G_FILE_MONITOR_EVENT_MOVED_IN && ev != G_FILE_MONITOR_EVENT_DELETED
            && ev != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT))
        return;
    e->recollect(NULL);
}

static void watch_moves(Edit *e)
{
    if (e->moves != NULL)
        return;
    g_autofree char *dir = g_build_filename(g_get_home_dir(), ".local", "state", "gaudit", "extstore", NULL);
    if (g_mkdir_with_parents(dir, 0700) != 0)
        return;
    g_autoptr(GFile) f = g_file_new_for_path(dir);
    e->moves = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (e->moves != NULL)
        g_signal_connect(e->moves, "changed", G_CALLBACK(on_move_file), e);
}

/* Asks the companion for an action of its own, by D-Bus, as the run icon
 * does. FALSE when it could not be asked. */
static gboolean companion_action(Edit *e, const char *action, GAsyncReadyCallback done)
{
    GApplication *app = g_application_get_default();
    GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
    if (bus == NULL)
        return FALSE;
    const char *name = GAUDIT_APP_ID ".Copies";
    g_autofree char *path = g_strconcat("/", name, NULL);
    g_strdelimit(path, ".", '/');
    g_strdelimit(path, "-", '_');
    GVariant *params = g_variant_new("(s@av@a{sv})", action, g_variant_new_array(G_VARIANT_TYPE_VARIANT, NULL, 0),
                                     g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
    g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                           G_DBUS_CALL_FLAGS_NONE, 10000, NULL, done, e);
    (void)e;
    return TRUE;
}

static void on_move_abort(GtkButton *b, gpointer data)
{
    Edit *e = data;
    gtk_widget_set_sensitive(GTK_WIDGET(b), FALSE);
    if (!companion_action(e, "move-stop", NULL))
        say(e, P_("The move could not be stopped"));
}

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
    /* The plus sign in the middle, as in the other groups; writing a copy
     * now at the end, as an icon apart from the rest: it is not a change to
 * the pool, but brings the pool up to date, so it is there only while
 * something is to be brought up to date. */
    GtkWidget *add = flat_button("list-add-symbolic", P_("Add a Copy to the Pool"));
    /* The run icon: the timer's turn, run before its time. */
    GtkWidget *write = flat_button("gaudit-run-symbolic", P_("Write a Copy Now"));
    GtkWidget *bar = gtk_center_box_new();
    gtk_widget_set_margin_end(bar, 12);
    gtk_center_box_set_center_widget(GTK_CENTER_BOX(bar), add);
    gtk_center_box_set_end_widget(GTK_CENTER_BOX(bar), write);
    GtkWidget *add_row = plain_row(bar);
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Name"));
    gtk_widget_set_tooltip_text(entry, P_("Press Enter to save the name"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(entry), FALSE);
    GtkWidget *bin = flat_button("gaudit-trash-symbolic", P_("Mark for Removal"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), bin);
    GtkWidget *unmark = gtk_button_new_with_label(P_("Keep It"));
    gtk_widget_set_valign(unmark, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(unmark, P_("Keep it in the pool after all"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), unmark);
    adw_preferences_group_add(group, entry);

    bind((GtkWidget **)&e->group, GTK_WIDGET(group));
    bind(&e->add_row, add_row);
    bind(&e->add, add);
    bind(&e->write, write);
    bind(&e->entry, entry);
    bind(&e->bin, bin);
    bind(&e->unmark, unmark);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(write, "clicked", G_CALLBACK(on_write), e);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);
    g_signal_connect(unmark, "clicked", G_CALLBACK(on_unmark), e);
    g_signal_connect(entry, "changed", G_CALLBACK(on_name_changed), e);
    g_signal_connect(entry, "entry-activated", G_CALLBACK(on_name_enter), e);

    GtkWidget *list = gtk_widget_get_ancestor(add_row, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

GtkWidget *gaudit_backup_xs_cloud_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep, AdwPreferencesGroup *group,
                                       void (*recollect)(gpointer))
{
    Edit *e = g_object_get_data(keep, "gaudit-xs-cloud-edit");
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        e->recollect = recollect;
        e->keep = keep;
        g_object_set_data_full(keep, "gaudit-xs-cloud-edit", e, page_gone);
    }
    gboolean fresh = e->group != group, typing = fresh && has_focus(e->entry);
    if (fresh)
        build(e, group);

    /* How many positions, and how many kept, from the collection the
     * report was made from. */
    e->n_slots = e->n_kept = e->n_disks = 0;
    e->changes = FALSE;
    e->root = FALSE;
    e->apart = FALSE;
    gboolean was_moving = e->moving;
    int was_state = e->move_state, was_moved = e->move_moved;
    e->moving = FALSE;
    e->move_state = -1;
    e->move_moved = 0;
    /* A report made again: what it says is now. */
    e->awaiting = FALSE;
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        gaudit_xs_slot_line l;
        gaudit_xs_summary sum;
        static gaudit_xs_cloud_line cl;
        gaudit_xs_box_line bl;
        static gaudit_xs_move mv;
        if (gaudit_xs_parse_summary(g_ptr_array_index(lines, i), &sum) == 0)
            e->n_disks = sum.disks;
        else if (gaudit_xs_parse_cloud_line(g_ptr_array_index(lines, i), &cl) == 0)
            e->changes = cl.changes && cl.here;
        else if (gaudit_xs_parse_move_line(g_ptr_array_index(lines, i), &mv) == 0) {
            e->moving = TRUE;
            e->move_state = (int)mv.state;
            for (unsigned k = 0; k < mv.n; k++)
                e->move_moved += mv.copies[k].moved != 0;
        } else if (gaudit_xs_parse_box_line(g_ptr_array_index(lines, i), &bl) == 0) {
            e->root = TRUE;
            e->changes = bl.changes;
            e->apart = bl.pool == 2;
        }
        else if (gaudit_xs_parse_slot_line(g_ptr_array_index(lines, i), &l) == 0) {
            e->n_slots++;
            e->n_kept += !l.marked;
        }
    }

    /* A row per position, and one per copy before: each has its line as
     * its item. */
    GtkListBoxRow *chosen = NULL;
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        GObject *o = G_OBJECT(row);
        gpointer at = g_object_get_data(o, "gaudit-item");
        guint item = GPOINTER_TO_UINT(at);
        const char *line = at != NULL && lines != NULL && item < lines->len ? g_ptr_array_index(lines, item) : NULL;
        gaudit_xs_slot_line l;
        gaudit_xs_old_line old;
        gboolean is_slot = line != NULL && gaudit_xs_parse_slot_line(line, &l) == 0;
        gboolean is_old = !is_slot && line != NULL && gaudit_xs_parse_old_line(line, &old) == 0;
        if (!is_slot && !is_old) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
            /* The move under way: a spinner and Abort on its row. */
            static gaudit_xs_move rm;
            if (line != NULL && gaudit_xs_parse_move_line(line, &rm) == 0
                && (rm.state == GAUDIT_XS_MOVE_READY || rm.state == GAUDIT_XS_MOVE_RUNNING) && ADW_IS_ACTION_ROW(row)
                && g_object_get_data(o, "gaudit-xs-move") == NULL) {
                GtkWidget *spinner = adw_spinner_new();
                adw_action_row_add_prefix(ADW_ACTION_ROW(row), spinner);
                GtkWidget *abort_button = gtk_button_new_with_label(P_("Abort"));
                gtk_widget_set_valign(abort_button, GTK_ALIGN_CENTER);
                gtk_widget_set_tooltip_text(abort_button, P_("Stop the move; what is moved so far stays"));
                adw_action_row_add_suffix(ADW_ACTION_ROW(row), abort_button);
                g_signal_connect(abort_button, "clicked", G_CALLBACK(on_move_abort), e);
                g_object_set_data(o, "gaudit-xs-move", GINT_TO_POINTER(1));
            }
            continue;
        }
        /* While root's pool is apart, or a move is open, the positions wait. */
        gtk_widget_set_sensitive(row, !e->apart && !e->moving);
        if (g_object_get_data(o, "gaudit-xs-row") == NULL) {
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
            g_object_set_data(o, "gaudit-xs-row", GINT_TO_POINTER(1));
        }
        g_object_set_data(o, "gaudit-xs-slot", GUINT_TO_POINTER(is_slot ? l.id : 0));
        g_object_set_data(o, "gaudit-xs-old", is_old ? GINT_TO_POINTER(1) : NULL);
        g_object_set_data(o, "gaudit-xs-slot-marked", is_slot && l.marked ? GINT_TO_POINTER(1) : NULL);
        g_object_set_data(o, "gaudit-xs-whole",
                          is_old || l.state == GAUDIT_XS_SLOT_WHOLE ? GINT_TO_POINTER(1) : NULL);
        g_object_set_data(o, "gaudit-xs-empty", is_slot && l.state == GAUDIT_XS_SLOT_EMPTY ? GINT_TO_POINTER(1) : NULL);
        g_object_set_data_full(o, "gaudit-xs-copy", g_strdup(is_old ? old.copy : l.copy), g_free);
        if ((is_slot && e->selected != 0 && l.id == e->selected)
            || (is_old && e->selected_old && g_strcmp0(old.copy, e->selected_copy) == 0))
            chosen = GTK_LIST_BOX_ROW(row);
    }
    if (e->apart || e->moving)
        chosen = NULL;
    take_row(e, chosen);
    if (chosen == NULL)
        g_clear_pointer(&e->draft, g_free);
    e->fresh = FALSE;
    if (e->list != NULL) {
        e->filling = TRUE;
        if (chosen == NULL)
            gtk_list_box_unselect_all(GTK_LIST_BOX(e->list));
        else if (gtk_list_box_get_selected_row(GTK_LIST_BOX(e->list)) != chosen)
            gtk_list_box_select_row(GTK_LIST_BOX(e->list), chosen);
        e->filling = FALSE;
    }
    /* Each step of a move, as a toast: what the report says now against
     * what it said last. */
    if (was_moving && e->moving && e->move_moved > was_moved && e->move_state == GAUDIT_XS_MOVE_RUNNING)
        info(e, P_("A copy is moved; the next is under way"));
    else if (was_moving && e->moving && was_state != e->move_state) {
        if (e->move_state == GAUDIT_XS_MOVE_MOVED)
            info(e, P_("The copies are moved; confirm them below"));
        else if (e->move_state == GAUDIT_XS_MOVE_STOPPED)
            say(e, P_("The move was stopped"));
        else if (e->move_state == GAUDIT_XS_MOVE_FAILED)
            say(e, P_("A copy could not be moved"));
    } else if (!was_moving && e->moving && e->move_state == GAUDIT_XS_MOVE_RUNNING)
        info(e, P_("Moving the copies; it can take long"));
    fill(e);
    follow_write(e);
    watch_marks(e);
    watch_moves(e);
    if (typing && chosen != NULL)
        g_signal_connect(e->entry, "map", G_CALLBACK(on_entry_map), NULL);
    return e->entry;
}
