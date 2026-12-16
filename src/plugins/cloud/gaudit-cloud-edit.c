/* SPDX-License-Identifier: GPL-3.0-only */
/* rclone's group in Cloud Services' report, changed in the group itself
 * (AGENTS.md, *Changed on the page itself*): a row is only selected, and
 * the group's last row acts on the selected one, or is a plus sign that
 * sets up a service with rclone while none is. On a folder the program
 * mounts at login: mount or unmount it now, and its page, Mount at Each
 * Login. On a service nothing mounts at login: the setup page, which goes
 * straight to mounting it. The bin undoes what the plus sign set up: a
 * mount and the setup only it uses, asked first, and only while the folder is mounted and empty, so
 * nothing at the service is lost from sight. Everything here runs as the
 * user, without a password, and only on the program's own units. */
#include "config.h"

#include <glib/gi18n-lib.h>
#include <string.h>

#include "cloud.h"
#include "gaudit-cloud.h"
#include "gaudit-orchestrator.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "gaudit-window.h"

#define P_(s) g_dgettext(GAUDIT_CLOUD_DOMAIN, s)

typedef enum { PICK_NONE, PICK_UNIT, PICK_FOLDER } Pick;

/* Kept on the page (keep), so it is there when the report is made again;
 * the rows are changed where they stand. */
typedef struct {
    int refs;
    GObject *keep;          /* the page, which keeps this; NULL once it is gone */
    char selected[400];     /* the selected row's key, "" for none */
    Pick kind;
    char line[1024];        /* its collection line, for its page */
    gaudit_cloud_unit_line unit;
    gaudit_cloud_line folder;
    gboolean busy;          /* a mount or unmount is under way */
    char busy_file[64];     /* the unit it is for */
    gboolean was_up;        /* whether that unit was mounted when it started */
    gboolean filling;       /* the widgets are being filled, not changed by the user */
    gboolean fresh;         /* the row was selected by this very click */
    char *draft;            /* a name typed and not saved yet, or NULL */
    gboolean naming;        /* a name is being saved */
    char named[16];         /* what saving it came to */
    char name_saved[GAUDIT_CLOUD_LABEL_MAX];
    char result[16];
    /* Whether the selected unit's folder is empty: looked at when it is
     * selected, and again when the report is made again. */
    enum { EMPTY_UNKNOWN, EMPTY_LOOKING, EMPTY_YES, EMPTY_NO } empty;
    char empty_for[64];     /* the unit it was looked at for */
    GCancellable *looking;
    char plan[16];          /* what the plan for removing came to */
    char plan_path[512];
    char plan_remotes[300];
    /* weak: the latest widgets */
    AdwPreferencesGroup *group;
    GtkWidget *list, *add_row, *row, *mount, *mount_holder, *config, *bin, *bin_holder, *chosen;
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
    GtkWidget **slots[] = { &e->list, &e->add_row, &e->row, &e->mount, &e->mount_holder, &e->config,
                            &e->bin, &e->bin_holder, &e->chosen, (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    g_free(e->draft);
    g_free(e);
}

static void page_gone(gpointer p)
{
    Edit *e = p;
    e->keep = NULL;
    if (e->looking != NULL)
        g_cancellable_cancel(e->looking);
    g_clear_object(&e->looking);
    edit_unref(e);
}

/* What a change came to, as a toast: the group itself only has rows. A
 * warning stays until it is closed; what went as asked goes by itself. */
static void toast(Edit *e, const char *text, gboolean warning)
{
    GtkRoot *root = e->group != NULL ? gtk_widget_get_root(GTK_WIDGET(e->group)) : NULL;
    if (root == NULL || !GAUDIT_IS_WINDOW(root))
        return;
    if (warning)
        gaudit_window_toast_warning(GAUDIT_WINDOW(root), text);
    else
        gaudit_window_toast(GAUDIT_WINDOW(root), text);
}

/* A row's key: a unit by its file, a service by what names it. */
static void key_of(Pick kind, const gaudit_cloud_unit_line *u, const gaudit_cloud_line *f, char *buf,
                   size_t len)
{
    if (kind == PICK_UNIT)
        g_snprintf(buf, len, "u:%s", u->file);
    else
        g_snprintf(buf, len, "f:%s:%s:%s", f->service, f->name, f->path);
}

/* The selected folder's path as the collection shows it, "" for none. */
static const char *picked_path(const Edit *e)
{
    return e->kind == PICK_UNIT ? e->unit.path : e->kind == PICK_FOLDER ? e->folder.path : "";
}

static const char *base_of(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash != NULL && slash[1] != '\0' ? slash + 1 : path;
}

/* The user's own name, else the folder's own, as the row's title. */
static char *display_name(const Edit *e)
{
    const char *label = e->kind == PICK_UNIT ? e->unit.label : e->folder.label;
    return g_strdup(label[0] != '\0' ? label : base_of(picked_path(e)));
}

static void fill(Edit *e)
{
    if (e->row == NULL || e->add_row == NULL)
        return;
    gboolean picked = e->selected[0] != '\0';
    gtk_widget_set_visible(e->add_row, !picked);
    gtk_widget_set_visible(e->row, picked);
    if (!picked)
        return;
    /* The name: what is typed and not saved yet, else the display name. A
     * service with no folder has no name to give. */
    const char *path = picked_path(e);
    g_autofree char *shown = path[0] != '\0' ? display_name(e) : g_strdup_printf("%s:", e->folder.name);
    const char *text = e->draft != NULL ? e->draft : shown;
    if (strcmp(gtk_editable_get_text(GTK_EDITABLE(e->row)), text) != 0) {
        gboolean was = e->filling;
        e->filling = TRUE;
        gtk_editable_set_text(GTK_EDITABLE(e->row), text);
        e->filling = was;
    }
    gtk_editable_set_editable(GTK_EDITABLE(e->row), path[0] != '\0' && !e->naming);
    if (e->mount != NULL) {
        gboolean unit = e->kind == PICK_UNIT;
        gboolean up = unit && e->unit.mounted;
        const char *tip = !unit ? P_("Only a folder the program mounts at login is mounted here")
                        : up ? P_("Unmount Now") : P_("Mount Now");
        gtk_button_set_icon_name(GTK_BUTTON(e->mount), up ? "media-eject-symbolic" : "folder-remote-symbolic");
        gtk_widget_set_sensitive(e->mount, unit && !e->busy);
        /* A gray button shows no tooltip of its own: its holder does. */
        if (e->mount_holder != NULL)
            gtk_widget_set_tooltip_text(e->mount_holder, tip);
        gtk_accessible_update_property(GTK_ACCESSIBLE(e->mount), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    }
    if (e->bin != NULL) {
        gboolean unit = e->kind == PICK_UNIT;
        gboolean here = unit && strcmp(e->empty_for, e->unit.file) == 0;
        const char *tip = !unit ? P_("Only a folder the program mounts at login is removed here")
                        : !e->unit.mounted ? P_("Only a mounted folder can be seen to be empty")
                        : !here || e->empty == EMPTY_LOOKING || e->empty == EMPTY_UNKNOWN
                            ? P_("Looking whether the folder is empty…")
                        : e->empty == EMPTY_NO ? P_("Only an empty folder is removed")
                        : P_("Remove");
        gtk_widget_set_sensitive(e->bin, unit && e->unit.mounted && here && e->empty == EMPTY_YES && !e->busy);
        if (e->bin_holder != NULL)
            gtk_widget_set_tooltip_text(e->bin_holder, tip);
        gtk_accessible_update_property(GTK_ACCESSIBLE(e->bin), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    }
    if (e->config != NULL) {
        const char *tip = e->kind == PICK_UNIT ? P_("Mount at Each Login") : P_("Set Up With rclone");
        gtk_widget_set_tooltip_text(e->config, tip);
        gtk_accessible_update_property(GTK_ACCESSIBLE(e->config), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    }
}

/* --- Mounting now ------------------------------------------------------------------ */

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static gboolean on_mount_line(const char *line, gpointer data)
{
    Edit *e = data;
    return e->result[0] == '\0' && sscanf(line, "(cloud-switched (result \"%15[a-z]\"))", e->result) == 1;
}

static void on_mounted(gboolean broken, gpointer data)
{
    Edit *e = data;
    gboolean ok = !broken && strcmp(e->result, "done") == 0;
    gboolean was_up = e->was_up;
    e->busy = FALSE;
    if (ok)
        toast(e, was_up ? P_("Unmounted") : P_("Mounted"), FALSE);
    else if (strcmp(e->result, "refused") == 0)
        toast(e, P_("The program does not mount this file: it is not one of its own"), TRUE);
    else
        toast(e, was_up ? P_("Not unmounted: close what uses the folder, and try again")
                        : P_("Not mounted: systemctl --user status says why"), TRUE);
    fill(e);
    /* The report says what is so now. */
    const GauditTaskInfo *task = gaudit_task_by_id("core.cloud");
    if (task != NULL && e->keep != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
    edit_unref(e);
}

static void on_mount(GtkButton *b, gpointer data)
{
    (void)b;
    Edit *e = data;
    if (e->busy || e->kind != PICK_UNIT || !gaudit_cloud_plain_remote(e->unit.file))
        return;
    e->busy = TRUE;
    e->was_up = e->unit.mounted;
    g_strlcpy(e->busy_file, e->unit.file, sizeof e->busy_file);
    e->result[0] = '\0';
    e->refs++;
    fill(e);
    const char *args[] = { "cloud", "switch", e->unit.mounted ? "unmount" : "mount", e->unit.file, NULL };
    gaudit_orchestrator_start(args, 90, FALSE, on_mount_line, on_mounted, e);
}

/* --- Whether the folder is empty ----------------------------------------------------
 *
 * Its top level only, without following a link: for a mounted folder that
 * is what the service has there, asked of it once. Out of the way of the
 * window, so a slow service never holds it up. The orchestrator looks
 * again before it removes anything. */

typedef struct {
    Edit *e;
    char file[64];
    GCancellable *cancel;
} Peek;

static void peek_end(Peek *k, int empty)
{
    Edit *e = k->e;
    if (!g_cancellable_is_cancelled(k->cancel) && strcmp(e->empty_for, k->file) == 0) {
        e->empty = empty;
        fill(e);
    }
    g_object_unref(k->cancel);
    edit_unref(e);
    g_free(k);
}

static void on_peek_next(GObject *source, GAsyncResult *res, gpointer data)
{
    g_autoptr(GError) error = NULL;
    GList *got = g_file_enumerator_next_files_finish(G_FILE_ENUMERATOR(source), res, &error);
    int empty = error != NULL ? EMPTY_UNKNOWN : got == NULL ? EMPTY_YES : EMPTY_NO;
    g_list_free_full(got, g_object_unref);
    g_file_enumerator_close_async(G_FILE_ENUMERATOR(source), G_PRIORITY_DEFAULT, NULL, NULL, NULL);
    peek_end(data, empty);
}

static void on_peek_open(GObject *source, GAsyncResult *res, gpointer data)
{
    Peek *k = data;
    g_autoptr(GError) error = NULL;
    GFileEnumerator *en = g_file_enumerate_children_finish(G_FILE(source), res, &error);
    if (en == NULL) {
        peek_end(k, EMPTY_UNKNOWN);
        return;
    }
    g_file_enumerator_next_files_async(en, 1, G_PRIORITY_DEFAULT, k->cancel, on_peek_next, k);
    g_object_unref(en);
}

/* Looks again for the selected unit, while it is mounted. */
static void peek(Edit *e)
{
    if (e->looking != NULL)
        g_cancellable_cancel(e->looking);
    g_clear_object(&e->looking);
    e->empty = EMPTY_UNKNOWN;
    e->empty_for[0] = '\0';
    if (e->kind != PICK_UNIT || !e->unit.mounted || strncmp(e->unit.path, "~/", 2) != 0)
        return;
    g_strlcpy(e->empty_for, e->unit.file, sizeof e->empty_for);
    e->empty = EMPTY_LOOKING;
    e->looking = g_cancellable_new();
    Peek *k = g_new0(Peek, 1);
    k->e = e;
    e->refs++;
    g_strlcpy(k->file, e->unit.file, sizeof k->file);
    k->cancel = g_object_ref(e->looking);
    g_autofree char *path = g_build_filename(g_get_home_dir(), e->unit.path + 2, NULL);
    g_autoptr(GFile) dir = g_file_new_for_path(path);
    g_file_enumerate_children_async(dir, G_FILE_ATTRIBUTE_STANDARD_NAME, G_FILE_QUERY_INFO_NOFOLLOW_SYMLINKS,
                                    G_PRIORITY_DEFAULT, k->cancel, on_peek_open, k);
}

/* --- Removing ------------------------------------------------------------------------- */

static void recollect(Edit *e)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.cloud");
    if (task != NULL && e->keep != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

/* What did not go through, said as what is so now. */
static const char *not_removed(const char *result)
{
    if (strcmp(result, "not-empty") == 0)
        return P_("Not removed: the folder is not empty");
    if (strcmp(result, "not-mounted") == 0)
        return P_("Not removed: the folder is not mounted, so it cannot be seen");
    if (strcmp(result, "unreadable") == 0)
        return P_("Not removed: rclone's settings could not be read");
    if (strcmp(result, "refused") == 0)
        return P_("The program does not remove this file: it is not one of its own");
    if (strcmp(result, "busy") == 0)
        return P_("Not removed: close what uses the folder, and try again");
    return P_("Not removed: systemctl --user status says why");
}

static gboolean on_removed_line(const char *line, gpointer data)
{
    Edit *e = data;
    return e->result[0] == '\0' && sscanf(line, "(cloud-removed (result \"%15[a-z-]\"))", e->result) == 1;
}

static void on_removed(gboolean broken, gpointer data)
{
    Edit *e = data;
    e->busy = FALSE;
    if (!broken && strcmp(e->result, "done") == 0)
        toast(e, P_("Removed"), FALSE);
    else if (!broken && strcmp(e->result, "partly") == 0)
        toast(e, P_("Removed, but rclone or systemctl did not do all of it"), TRUE);
    else
        toast(e, not_removed(e->result), TRUE);
    if (e->list != NULL)
        gtk_list_box_unselect_all(GTK_LIST_BOX(e->list));
    fill(e);
    recollect(e);
    edit_unref(e);
}

static void on_remove_response(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    (void)dialog;
    Edit *e = data;
    if (strcmp(response, "remove") == 0 && !e->busy && e->kind == PICK_UNIT) {
        e->busy = TRUE;
        e->result[0] = '\0';
        e->refs++;
        fill(e);
        const char *args[] = { "cloud", "remove", "do", e->unit.file, NULL };
        gaudit_orchestrator_start(args, 180, FALSE, on_removed_line, on_removed, e);
    }
}

static gboolean on_plan_line(const char *line, gpointer data)
{
    Edit *e = data;
    return e->plan[0] == '\0'
           && sscanf(line, "(cloud-remove-plan (result \"%15[a-z-]\") (path \"%511[^\"]\") (remotes \"%299[^\"]\"))",
                     e->plan, e->plan_path, e->plan_remotes) >= 1;
}

static void on_plan(gboolean broken, gpointer data)
{
    Edit *e = data;
    e->busy = FALSE;
    fill(e);
    if (broken || strcmp(e->plan, "ok") != 0 || e->group == NULL) {
        toast(e, not_removed(e->plan), TRUE);
        recollect(e);
        edit_unref(e);
        return;
    }
    /* Translators: %s is a folder, e.g. "~/Cloud/Dropbox (private)". */
    g_autofree char *heading = g_strdup_printf(P_("Remove %s?"), e->plan_path);
    g_autoptr(GString) body = g_string_new(P_("This undoes what was set up for the folder: it is "
                                              "unmounted and removed, with the file that mounts it at "
                                              "each login."));
    g_string_append_c(body, ' ');
    if (e->plan_remotes[0] != '\0') {
        g_autofree char *list = g_strdup(e->plan_remotes);
        g_strdelimit(list, " ", ',');
        g_autofree char *spaced = NULL;
        {
            g_auto(GStrv) parts = g_strsplit(list, ",", -1);
            spaced = g_strjoinv(", ", parts);
        }
        /* Translators: %s is one or more names of rclone remotes, e.g. "dropbox, dropbox-crypt". */
        g_string_append_printf(body, P_("rclone deletes its settings for %s, so this computer no longer "
                                        "reaches the service through them. What is at the service stays "
                                        "there."),
                               spaced);
    } else {
        g_string_append(body, P_("rclone's settings stay, since another folder uses them."));
    }
    g_string_append_c(body, ' ');
    g_string_append(body, P_("It cannot be undone: to use the folder again, it is set up again from the "
                             "start, with a new login."));
    AdwDialog *dialog = adw_alert_dialog_new(heading, body->str);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("Cancel"), "remove", P_("Remove"),
                                   NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "remove", ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    e->refs++;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_remove_response), e,
                          (GClosureNotify)(void (*)(void))edit_unref, 0);
    adw_dialog_present(dialog, GTK_WIDGET(e->group));
    edit_unref(e);
}

/* The plan first, from the orchestrator, so the dialog says exactly what
 * goes; nothing is removed before the user answers it. */
static void on_bin(GtkButton *b, gpointer data)
{
    (void)b;
    Edit *e = data;
    if (e->busy || e->kind != PICK_UNIT || !gaudit_cloud_plain_remote(e->unit.file))
        return;
    e->busy = TRUE;
    e->plan[0] = e->plan_path[0] = e->plan_remotes[0] = '\0';
    e->refs++;
    fill(e);
    const char *args[] = { "cloud", "remove", "plan", e->unit.file, NULL };
    gaudit_orchestrator_start(args, 60, FALSE, on_plan_line, on_plan, e);
}

/* --- The name ------------------------------------------------------------------------ */

static gboolean on_named_line(const char *line, gpointer data)
{
    Edit *e = data;
    return e->named[0] == '\0' && sscanf(line, "(cloud-named (result \"%15[a-z]\"))", e->named) == 1;
}

static void on_named(gboolean broken, gpointer data)
{
    Edit *e = data;
    e->naming = FALSE;
    if (!broken && (strcmp(e->named, "done") == 0 || strcmp(e->named, "unchanged") == 0)) {
        /* The row says it at once; the report follows. */
        g_clear_pointer(&e->draft, g_free);
        if (e->chosen != NULL)
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(e->chosen), e->name_saved);
        recollect(e);
    } else {
        toast(e, P_("The name could not be saved"), TRUE);
    }
    fill(e);
    edit_unref(e);
}

/* Enter saves the name. The folder's own name, or nothing, takes the
 * user's away, so the folder's own is used again. */
static void on_name_enter(GtkWidget *entry, gpointer data)
{
    (void)entry;
    Edit *e = data;
    const char *path = picked_path(e);
    if (e->naming || path[0] == '\0' || e->row == NULL)
        return;
    g_autofree char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(e->row))));
    gboolean own = text[0] == '\0' || strcmp(text, base_of(path)) == 0;
    if (!own && !gaudit_cloud_label_ok(text)) {
        toast(e, P_("A name has no quotes or backslashes, and is at most 64 bytes"), TRUE);
        return;
    }
    g_strlcpy(e->name_saved, own ? base_of(path) : text, sizeof e->name_saved);
    e->naming = TRUE;
    e->named[0] = '\0';
    e->refs++;
    fill(e);
    const char *args[] = { "cloud", "name", path, own ? NULL : text, NULL };
    gaudit_orchestrator_start(args, 30, FALSE, on_named_line, on_named, e);
}

static void on_name_changed(GtkEditable *entry, gpointer data)
{
    (void)entry;
    Edit *e = data;
    if (e->filling || e->row == NULL)
        return;
    g_free(e->draft);
    e->draft = g_strdup(gtk_editable_get_text(GTK_EDITABLE(e->row)));
}

/* --- The pages ------------------------------------------------------------------------ */

static void push(GtkWidget *from, AdwNavigationPage *page)
{
    GtkWidget *nav = gtk_widget_get_ancestor(from, ADW_TYPE_NAVIGATION_VIEW);
    if (page == NULL)
        return;
    if (nav == NULL) {
        g_object_ref_sink(page);
        g_object_unref(page);
        return;
    }
    adw_navigation_view_push(ADW_NAVIGATION_VIEW(nav), page);
}

static void on_config(GtkButton *b, gpointer data)
{
    Edit *e = data;
    if (e->kind == PICK_UNIT) {
        /* Its page from its own line, as the collection had it. */
        g_autoptr(GPtrArray) one = g_ptr_array_new();
        g_ptr_array_add(one, e->line);
        push(GTK_WIDGET(b), gaudit_cloud_fix_page("unit", one, 0));
    } else if (e->kind == PICK_FOLDER) {
        push(GTK_WIDGET(b), gaudit_cloud_fix_page("rclone", NULL, 0));
    }
}

static void on_add(GtkButton *b, gpointer data)
{
    (void)data;
    push(GTK_WIDGET(b), gaudit_cloud_fix_page("rclone", NULL, 0));
}

/* --- Selecting a row --------------------------------------------------------------- */

/* What the row stands for, from its collection line, set on it. */
typedef struct {
    Pick kind;
    char line[1024];
    gaudit_cloud_unit_line unit;
    gaudit_cloud_line folder;
} Picked;

static void take(Edit *e, const Picked *p)
{
    e->kind = p->kind;
    g_strlcpy(e->line, p->line, sizeof e->line);
    e->unit = p->unit;
    e->folder = p->folder;
    key_of(p->kind, &p->unit, &p->folder, e->selected, sizeof e->selected);
}

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    /* A list that has been replaced says its row is gone as it goes. */
    if (GTK_WIDGET(list) != e->list || e->filling || e->keep == NULL
        || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    const Picked *p = row != NULL ? g_object_get_data(G_OBJECT(row), "gaudit-cloud-picked") : NULL;
    g_clear_pointer(&e->draft, g_free);
    bind(&e->chosen, p != NULL ? GTK_WIDGET(row) : NULL);
    e->selected[0] = '\0';
    e->kind = PICK_NONE;
    if (p != NULL) {
        take(e, p);
        e->fresh = TRUE;
    }
    peek(e);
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

/* --- The group's last rows ------------------------------------------------------------ */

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
    GtkWidget *add = flat_button("list-add-symbolic", P_("Set Up a Cloud Service With rclone"));
    gtk_widget_set_halign(add, GTK_ALIGN_CENTER);
    GtkWidget *add_row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(add_row), add);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(add_row), FALSE);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(add_row), FALSE);
    /* As high as the row that takes its place. */
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *row = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), P_("Name"));
    gtk_widget_set_tooltip_text(row, P_("Press Enter to save the name"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
    GtkWidget *mount = flat_button("folder-remote-symbolic", P_("Mount Now"));
    gtk_widget_set_tooltip_text(mount, NULL);
    GtkWidget *holder = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_valign(holder, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(holder), mount);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(row), holder);
    GtkWidget *config = flat_button("preferences-system-symbolic", P_("Mount at Each Login"));
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(row), config);
    GtkWidget *bin = flat_button("gaudit-trash-symbolic", P_("Remove"));
    gtk_widget_set_tooltip_text(bin, NULL);
    GtkWidget *bin_holder = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_valign(bin_holder, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(bin_holder), bin);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(row), bin_holder);
    adw_preferences_group_add(group, row);

    bind((GtkWidget **)&e->group, GTK_WIDGET(group));
    bind(&e->add_row, add_row);
    bind(&e->row, row);
    bind(&e->mount, mount);
    bind(&e->mount_holder, holder);
    bind(&e->config, config);
    bind(&e->bin, bin);
    bind(&e->bin_holder, bin_holder);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(mount, "clicked", G_CALLBACK(on_mount), e);
    g_signal_connect(config, "clicked", G_CALLBACK(on_config), e);
    g_signal_connect(row, "changed", G_CALLBACK(on_name_changed), e);
    g_signal_connect(row, "entry-activated", G_CALLBACK(on_name_enter), e);

    GtkWidget *list = gtk_widget_get_ancestor(row, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

GtkWidget *gaudit_cloud_group_edit(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                   AdwPreferencesGroup *group)
{
    if (edit_id == NULL || strcmp(edit_id, "rclone") != 0 || lines == NULL)
        return NULL;
    Edit *e = g_object_get_data(keep, "gaudit-cloud-edit");
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        e->keep = keep;
        g_object_set_data_full(keep, "gaudit-cloud-edit", e, page_gone);
    }
    if (e->group != group)
        build(e, group);

    GtkListBoxRow *chosen = NULL;
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        guint item = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "gaudit-item"));
        Picked p = { 0 };
        const char *line = item < lines->len ? g_ptr_array_index(lines, item) : NULL;
        if (line != NULL && strlen(line) < sizeof p.line && gaudit_cloud_parse_unit(line, &p.unit) == 3)
            p.kind = PICK_UNIT;
        else if (line != NULL && strlen(line) < sizeof p.line
                 && gaudit_cloud_parse_line(line, &p.folder, NULL) == 1 && strcmp(p.folder.client, "rclone") == 0)
            p.kind = PICK_FOLDER;
        if (p.kind == PICK_NONE) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            continue;
        }
        g_strlcpy(p.line, line, sizeof p.line);
        if (g_object_get_data(G_OBJECT(row), "gaudit-cloud-picked") == NULL)
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
        g_object_set_data_full(G_OBJECT(row), "gaudit-cloud-picked", g_memdup2(&p, sizeof p), g_free);
        char key[sizeof e->selected];
        key_of(p.kind, &p.unit, &p.folder, key, sizeof key);
        if (e->selected[0] != '\0' && strcmp(key, e->selected) == 0) {
            chosen = GTK_LIST_BOX_ROW(row);
            bind(&e->chosen, row);
            take(e, &p);
        }
    }
    if (chosen == NULL) {
        e->selected[0] = '\0';
        e->kind = PICK_NONE;
        g_clear_pointer(&e->draft, g_free);
        bind(&e->chosen, NULL);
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
    /* Made again: what was in the folder may have changed. */
    if (!e->busy)
        peek(e);
    fill(e);
    return e->row;
}
