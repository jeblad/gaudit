/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-backup.h"

#include "backup.h"
#include "bk-own.h"
#include "extstore.h"
#include "apt-ops.h"
#include "gaudit-orchestrator.h"
#include "gaudit-session.h"
#include "gaudit-task.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

gboolean gaudit_backup_line(const char *line, gboolean *last)
{
    int l = 0;
    gboolean ok = gaudit_bk_line(line, &l) == 0;
    *last = l;
    return ok;
}

const char *gaudit_backup_tool_name(const char *id)
{
    return strcmp(id, "pika") == 0 ? "Pika Backup" : strcmp(id, "dejadup") == 0 ? "Déjà Dup"
         : strcmp(id, "vorta") == 0 ? "Vorta" : strcmp(id, "backintime") == 0 ? "Back In Time"
         : strcmp(id, "luckybackup") == 0 ? "luckyBackup" : strcmp(id, "timeshift") == 0 ? "Timeshift" : id;
}

/* No program for backups, or no backup: the programs, never one chosen for
 * the user. */
static AdwNavigationPage *program_page(gboolean none_set_up)
{
    return gaudit_fix_page_new(
        P_("A Program for Backups"),
        none_set_up ? P_("Nothing the program knows of copies your files elsewhere, so what is lost or broken on this "
                         "computer cannot be brought back.")
                    : P_("No program for backups is installed."),
        /* Translators: "Backups" is the name Déjà Dup has in the list of apps in
           English. Use the name its own translation gives it in your language;
           where that is "Déjà Dup" (as in nb), leave the name out. */
        P_("Pika Backup makes its copies with Borg: after the first, a backup takes little time, so it can run every "
           "day, or every hour. Déjà Dup, called Backups in the list of apps, makes them with duplicity or restic. Both "
           "set up a schedule, keep older copies, and can encrypt them. Put the copies on another disk than your "
           "files: one in the computer, one you plug in, or another computer."),
        "flatpak install flathub org.gnome.World.PikaBackup",
        P_("The command installs Pika Backup from Flathub. Déjà Dup is org.gnome.DejaDup there, or the package "
           "deja-dup in your software sources."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *set_page(const gaudit_bk_set *s)
{
    const char *tool = gaudit_backup_tool_name(s->tool);
    g_autofree char *where = s->where[0] != '\0' ? g_strdup(s->where)
                           : s->drive[0] != '\0' ? g_strdup(s->drive)
                                                 : g_strdup(P_("a place not known"));
    if (s->disk == 1) {
        g_autofree char *problem = g_strdup_printf(
            P_("%s backs up to %s, which is on the same disk as your files."), tool, where);
        return gaudit_fix_page_new(
            P_("A Backup on the Same Disk"), problem,
            P_("When that disk fails, the files and their copies are lost together. Choose another disk in the "
               "program: one in the computer, one you plug in, or another computer. A folder on another partition "
               "of the same disk does not count."),
            NULL, P_("The program tells disks apart by the devices beneath them; a ZFS pool counts as one disk."),
            NULL, NULL, NULL, NULL);
    }
    if (strcmp(s->outcome, "failed") == 0) {
        g_autofree char *problem = g_strdup_printf(P_("The last time %s ran its backup to %s, it failed."), tool, where);
        return gaudit_fix_page_new(
            P_("A Backup That Failed"), problem,
            P_("Open the program: it says why. Often the disk was not there, or was full, or the "
               "password was not given. Until a run succeeds, the newest copy grows older."),
            NULL, NULL, NULL, NULL, NULL, NULL);
    }
    g_autofree char *problem =
        s->last ? g_strdup_printf(P_("%s is set to back up to %s on a schedule, but the last backup was %u days ago."),
                                  tool, where, s->last_days)
                : g_strdup_printf(P_("%s is set to back up to %s on a schedule, but no backup has been made yet."),
                                  tool, where);
    return gaudit_fix_page_new(
        P_("A Backup That Is Overdue"), problem,
        P_("Open the program and see whether its schedule is on, and whether the disk the copies go to is there. "
           "A schedule runs only while the computer is on and you are logged in."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

/* A backup in Pika or Vorta whose schedule is switched on while nothing
 * starts the program that runs it at login (bk-monitor). Pika: as a
 * Flatpak, the background portal sets its monitor to start only when the
 * schedule is switched on in Pika and Pika may run in the background;
 * installed natively, the system starts it unless the user's own autostart
 * entry switches it off. Vorta runs its schedule itself, so it must be
 * running: it starts at login once that is switched on in its settings.
 * Deja Dup is as Pika: its monitor, set to start through the background
 * portal as a Flatpak, by the system natively. */
static AdwNavigationPage *start_page(const gaudit_bk_set *s)
{
    if (strcmp(s->tool, "dejadup") == 0) {
        g_autofree char *where = s->where[0] != '\0' ? g_strdup(s->where)
                               : s->drive[0] != '\0' ? g_strdup(s->drive)
                                                     : g_strdup(P_("a place not known"));
        g_autofree char *problem = g_strdup_printf(
            P_("Déjà Dup is set to back up to %s on a schedule, but nothing starts the program that runs the "
               "schedule, so no backup is made by itself."),
            where);
        const char *how = strcmp(s->app, "flatpak") == 0
            /* Translators: "Back Up Automatically" is the switch in Déjà Dup; use the name its
               own translation gives it (nb: "Sikkerhetskopier automatisk"). */
            ? P_("Déjà Dup runs its schedule with a program of its own in the background. It is set to start at login "
                 "when Back Up Automatically is switched on in Déjà Dup and Déjà Dup may run in the background. Open "
                 "Déjà Dup, switch Back Up Automatically off and on again, and allow it to run in the background when "
                 "it asks. If it does not ask, allow it in the system's settings, under Apps, Déjà Dup.")
            : P_("Déjà Dup runs its schedule with a program of its own in the background. The system starts it at "
                 "login, but a file in your own folder for programs started at login switches it off: "
                 "~/.config/autostart/org.gnome.DejaDup.Monitor.desktop. Remove the file, or the line in it that "
                 "switches it off, then log out and in again.");
        return gaudit_fix_page_new(
            P_("A Schedule That Never Runs"), problem, how, NULL,
            /* Translators: "Back Up Automatically" is the switch in Déjà Dup; use the name its
               own translation gives it (nb: "Sikkerhetskopier automatisk"). */
            P_("If another program backs up your files by itself, and Déjà Dup is only for backups you take by hand, "
               "switch Back Up Automatically off in Déjà Dup instead."),
            NULL, NULL, NULL, NULL);
    }
    if (strcmp(s->tool, "vorta") == 0) {
        g_autofree char *where = s->where[0] != '\0' ? g_strdup(s->where) : g_strdup(P_("a place not known"));
        g_autofree char *problem = g_strdup_printf(
            P_("Vorta is set to back up to %s on a schedule, but Vorta does not start at login. It makes backups "
               "only while it runs, so no backup is made by itself."),
            where);
        return gaudit_fix_page_new(
            P_("A Schedule That Never Runs"), problem,
            P_("Open Vorta, and under Settings switch on Automatically start Vorta at login. Vorta then starts in the "
               "background each time you log in, and runs its schedule."),
            NULL,
            P_("If another program backs up your files by itself, and Vorta is only for backups you take by hand, "
               "switch Vorta's schedule off instead."),
            NULL, NULL, NULL, NULL);
    }
    g_autofree char *where = s->where[0] != '\0' ? g_strdup(s->where)
                           : s->drive[0] != '\0' ? g_strdup(s->drive)
                                                 : g_strdup(P_("a place not known"));
    g_autofree char *problem = g_strdup_printf(
        P_("Pika Backup is set to back up to %s on a schedule, but nothing starts the program that runs the schedule, "
           "so no backup is made by itself."),
        where);
    const char *how = strcmp(s->app, "flatpak") == 0
        ? P_("Pika Backup runs its schedule with a program of its own in the background, Pika Backup Monitor. It is "
             "set to start at login when the schedule is switched on in Pika and Pika may run in the background. Open "
             "Pika, switch the schedule off and on again under Schedule, and allow it to run in the background when it "
             "asks. If it does not ask, allow it in the system's settings, under Apps, Pika Backup.")
        : P_("Pika Backup runs its schedule with a program of its own in the background, Pika Backup Monitor. The "
             "system starts it at login, but a file in your own folder for programs started at login switches it off: "
             "~/.config/autostart/org.gnome.World.PikaBackup.Monitor.desktop. Remove the file, or the line in it that "
             "switches it off, then log out and in again.");
    return gaudit_fix_page_new(
        P_("A Schedule That Never Runs"), problem, how, NULL,
        P_("If another program backs up your files by itself, and Pika is only for backups you take by hand, switch "
           "Pika's schedule off instead."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *battery_page(const gaudit_bk_set *s)
{
    g_autofree char *problem = g_strdup_printf(P_("%s also makes its backups while the computer runs on battery."),
                                               gaudit_backup_tool_name(s->tool));
    return gaudit_fix_page_new(
        P_("A Backup on Battery"), problem,
        P_("A backup reads every file that changed, which drains the battery. In the program's schedule, the backup "
           "can be set to wait until the computer is plugged in, and then catch up."),
        NULL, P_("This is a recommendation: keep it as it is if it is so on purpose."), NULL, NULL, NULL, NULL);
}

/* --- The program's own backup -----------------------------
 *
 * For a user who does not choose a front end: the home folder with Borg, to
 * a target the user chooses, how often and how many to keep in dropdowns,
 * Never first; Apply to the right, in the accent color; Undo, to the far
 * left, puts back what the page opened with. A target on the home folder's
 * disk is allowed, since it is sometimes the only way while work goes on,
 * but with a warning under it and a confirmation on Apply. Written by the
 * orchestrator as the user, no password; Borg and secret-tool installed
 * first through the helper. Then the collection runs again. */

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static void recollect(gpointer data)
{
    (void)data;
    const GauditTaskInfo *task = gaudit_task_by_id("core.backup");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

#define CHOICE_NEVER 0

typedef struct {
    int refs;
    int open_every, open_keep, now_every, now_keep;   /* -1 none */
    char open_target[256], now_target[256];          /* the target, the repository's folder */
    char target[256];                                /* chosen on the page */
    int target_disk;
    int target_every, target_keep;
    char target_dir[256];
    gboolean undoing, did_apply;
    gboolean pick, picked;                           /* only where: a program of its own does the rest */
    void (*changed)(gpointer data);
    gpointer changed_data;
    char result[16];
    GPtrArray *paths;                                /* the rows' targets, in their order */
    GtkWidget *box, *last, *undo, *act, *every, *keep, *list, *warn, *timer, *first;  /* weak */
} OwnUi;

static void own_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void own_unref(gpointer p)
{
    OwnUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->box, &u->last, &u->undo, &u->act, &u->every, &u->keep,
                           &u->list, &u->warn, &u->timer, &u->first };
    for (size_t i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_ptr_array_unref(u->paths);
    g_free(u);
}

static void own_say(OwnUi *u, const char *text)
{
    if (u->box == NULL || u->last == NULL)
        return;
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_insert_child_after(GTK_BOX(u->box), l, u->last);
    g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    own_weak(&u->last, l);
}

static int every_chosen(OwnUi *u)
{
    if (u->pick)
        return GAUDIT_BK_EVERY_DAY;
    guint i = u->every != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->every)) : CHOICE_NEVER;
    return i == CHOICE_NEVER || i == GTK_INVALID_LIST_POSITION ? -1 : (int)i - 1;
}

static int keep_chosen(OwnUi *u)
{
    guint i = u->keep != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->keep)) : GAUDIT_BK_KEEP_NORMAL;
    return i < GAUDIT_BK_KEEP_N ? (int)i : GAUDIT_BK_KEEP_NORMAL;
}

static gboolean own_changes(OwnUi *u)
{
    int e = every_chosen(u);
    if (e < 0)
        return u->now_every >= 0;
    return u->target[0] != '\0'
           && (e != u->now_every || keep_chosen(u) != u->now_keep || strcmp(u->target, u->now_target) != 0);
}

static void own_buttons(OwnUi *u, gboolean busy)
{
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, !busy && own_changes(u));
    /* Back only to what can be put back: the same repository, or none. */
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, !busy && u->did_apply
                                              && (u->open_every < 0 || strcmp(u->open_target, u->now_target) == 0));
    if (u->every != NULL)
        gtk_widget_set_sensitive(u->every, !busy);
    if (u->keep != NULL)
        gtk_widget_set_sensitive(u->keep, !busy && every_chosen(u) >= 0);
    if (u->list != NULL)
        gtk_widget_set_sensitive(u->list, !busy && !u->picked && every_chosen(u) >= 0);
}

static void own_show(OwnUi *u)
{
    if (u->warn != NULL)
        gtk_widget_set_visible(u->warn, every_chosen(u) >= 0 && u->target[0] != '\0' && u->target_disk == 1);
    if (u->timer == NULL)
        return;
    int e = every_chosen(u);
    if (e < 0) {
        gtk_label_set_text(GTK_LABEL(u->timer),
                           u->now_every >= 0
                               ? P_("Removed: the program's timer and its service. The repository with your backups, "
                                    "and its passphrase in your keyring, are kept.")
                               : P_("Nothing is written: there is no backup of the program's to remove."));
        return;
    }
    if (u->target[0] == '\0') {
        gtk_label_set_text(GTK_LABEL(u->timer), P_("Choose where the backups are to go."));
        return;
    }
    char repo[300], service[4096], timer[1024];
    static const char zero[] = "00000000000000000000000000000000";
    if (snprintf(repo, sizeof repo, "%s/" GAUDIT_BK_OWN_REPO, u->target) >= (int)sizeof repo
        || gaudit_bk_own_service_text(repo, zero, keep_chosen(u), service, sizeof service) != 0
        || gaudit_bk_own_timer_text(e, timer, sizeof timer) != 0) {
        gtk_label_set_text(GTK_LABEL(u->timer), "");
        return;
    }
    /* The token is made when it is set up; shown as such. */
    g_autoptr(GString) text = g_string_new(service);
    g_string_replace(text, zero, P_("<made when set up>"), 0);
    g_string_append_c(text, '\n');
    g_string_append(text, timer);
    gtk_label_set_text(GTK_LABEL(u->timer), text->str);
}

static void own_refresh(OwnUi *u)
{
    own_show(u);
    own_buttons(u, FALSE);
    if (u->changed != NULL && !u->picked)
        u->changed(u->changed_data);
}

static void on_own_choice(GObject *o, GParamSpec *pspec, gpointer data)
{
    (void)o;
    (void)pspec;
    own_refresh(data);
}

static void on_target_toggled(GtkCheckButton *b, gpointer data)
{
    OwnUi *u = data;
    if (!gtk_check_button_get_active(b))
        return;
    const char *path = g_object_get_data(G_OBJECT(b), "gaudit-path");
    snprintf(u->target, sizeof u->target, "%s", path != NULL ? path : "");
    u->target_disk = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(b), "gaudit-disk"));
    own_refresh(u);
}

/* A row for a target, selected when it is the one in place or just chosen. */
static void add_target(OwnUi *u, const gaudit_bk_target *t, gboolean select)
{
    if (u->list == NULL)
        return;
    for (guint i = 0; i < u->paths->len; i++)
        if (strcmp(g_ptr_array_index(u->paths, i), t->path) == 0)
            return;
    g_ptr_array_add(u->paths, g_strdup(t->path));
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), t->name);
    g_autofree char *free_text = t->free_mb >= 10240 ? g_strdup_printf(P_("%llu GB free"), t->free_mb / 1024)
                                                     : g_strdup_printf(P_("%llu MB free"), t->free_mb);
    g_autofree char *sub = g_strdup_printf("%s · %s%s%s", t->path, free_text,
                                           t->disk == 1 ? " · " : "",
                                           t->disk == 1 ? P_("on the same disk as your files") : "");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);
    GtkWidget *check = gtk_check_button_new();
    gtk_widget_set_valign(check, GTK_ALIGN_CENTER);
    if (u->first != NULL)
        gtk_check_button_set_group(GTK_CHECK_BUTTON(check), GTK_CHECK_BUTTON(u->first));
    else
        own_weak(&u->first, check);
    g_object_set_data_full(G_OBJECT(check), "gaudit-path", g_strdup(t->path), g_free);
    g_object_set_data(G_OBJECT(check), "gaudit-disk", GINT_TO_POINTER(t->disk));
    gtk_widget_set_sensitive(row, t->writable);
    adw_action_row_add_prefix(ADW_ACTION_ROW(row), check);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(row), check);
    g_signal_connect(check, "toggled", G_CALLBACK(on_target_toggled), u);
    gtk_list_box_append(GTK_LIST_BOX(u->list), row);
    if (select && t->writable)
        gtk_check_button_set_active(GTK_CHECK_BUTTON(check), TRUE);
}

typedef struct {
    OwnUi *u;
    gboolean chosen;   /* a folder chosen in the file dialog: selected */
} TargetRun;

static gboolean on_target_line(const char *line, gpointer data)
{
    TargetRun *r = data;
    gaudit_bk_target t;
    if (gaudit_bk_parse_target(line, &t) == 0)
        add_target(r->u, &t, r->chosen || strcmp(t.path, r->u->now_target) == 0);
    return TRUE;
}

static void on_targets_done(gboolean broken, gpointer data)
{
    (void)broken;
    TargetRun *r = data;
    /* The target in place, kept on the list even when it is not mounted now. */
    if (!r->chosen && r->u->now_target[0] != '\0') {
        gaudit_bk_target t = { .disk = 2, .writable = 1 };
        snprintf(t.path, sizeof t.path, "%s", r->u->now_target);
        snprintf(t.name, sizeof t.name, "%s", strrchr(r->u->now_target, '/') + 1);
        add_target(r->u, &t, TRUE);
    }
    own_refresh(r->u);
    own_unref(r->u);
    g_free(r);
}

static void look_for_targets(OwnUi *u, const char *folder)
{
    TargetRun *r = g_new0(TargetRun, 1);
    r->u = u;
    r->chosen = folder != NULL;
    u->refs++;
    const char *list[] = { "backup", "targets", NULL };
    const char *check[] = { "backup", "check", folder, NULL };
    gaudit_orchestrator_start(folder != NULL ? check : list, 30, FALSE, on_target_line, on_targets_done, r);
}

static void on_folder_chosen(GObject *source, GAsyncResult *res, gpointer data)
{
    OwnUi *u = data;
    g_autoptr(GFile) file = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(source), res, NULL);
    g_autofree char *path = file != NULL ? g_file_get_path(file) : NULL;
    if (path != NULL && !gaudit_bk_plain_path(path))
        own_say(u, P_("That folder's name has characters the timer cannot carry (\" \\ % $ `). Choose another."));
    else if (path != NULL)
        look_for_targets(u, path);
    own_unref(u);
}

static void on_choose_folder(GtkButton *b, gpointer data)
{
    OwnUi *u = data;
    GtkFileDialog *dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, P_("Choose Where the Backups Go"));
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(b));
    u->refs++;
    gtk_file_dialog_select_folder(dialog, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL, on_folder_chosen, u);
    g_object_unref(dialog);
}

static const char *own_result_text(const char *r)
{
    if (strcmp(r, "made") == 0)
        return P_("The repository is made, its passphrase kept in your keyring, and the timer is in place. The first "
                  "backup runs at the next time set.");
    if (strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0)
        return P_("The timer is in place.");
    if (strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0)
        return P_("The timer is removed. The repository and its passphrase are kept.");
    if (strcmp(r, "foreign") == 0)
        return P_("A file of the same name is there that the program did not write, so nothing was changed.");
    if (strcmp(r, "exists") == 0)
        return P_("A folder named gaudit-borg is there already, and the program does not know it, so nothing was "
                  "changed: it never writes over what may be someone's backups.");
    if (strcmp(r, "no-keyring") == 0)
        return P_("The passphrase could not be kept in your keyring, so nothing was set up. Is the keyring unlocked?");
    if (strcmp(r, "init-failed") == 0)
        return P_("Borg could not make the repository there. The passphrase is in your keyring, but nothing else "
                  "was set up.");
    if (strcmp(r, "no-borg") == 0)
        return P_("Borg or secret-tool is not installed.");
    if (strcmp(r, "bad-target") == 0)
        return P_("The program cannot write to that folder.");
    return P_("It did not work.");
}

static gboolean on_own_line(const char *line, gpointer data)
{
    OwnUi *u = data;
    return u->result[0] == '\0' && sscanf(line, "(bk-own-done (result \"%15[a-z-]\"))", u->result) == 1;
}

static void on_own_done(gboolean broken, gpointer data)
{
    OwnUi *u = data;
    const char *r = broken || u->result[0] == '\0' ? "error" : u->result;
    own_say(u, own_result_text(r));
    gboolean good = strcmp(r, "made") == 0 || strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0
                    || strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0;
    if (good) {
        u->now_every = u->target_every;
        u->now_keep = u->target_keep;
        snprintf(u->now_target, sizeof u->now_target, "%s", u->target_every >= 0 ? u->target_dir : "");
    }
    u->did_apply = u->now_every != u->open_every || u->now_keep != u->open_keep
                   || strcmp(u->now_target, u->open_target) != 0;
    if (good && u->undoing) {
        if (u->every != NULL)
            adw_combo_row_set_selected(ADW_COMBO_ROW(u->every),
                                       u->open_every >= 0 ? (guint)u->open_every + 1 : CHOICE_NEVER);
        if (u->keep != NULL && u->open_keep >= 0)
            adw_combo_row_set_selected(ADW_COMBO_ROW(u->keep), (guint)u->open_keep);
    }
    recollect(NULL);
    own_refresh(u);
    own_unref(u);
}

static void own_run(OwnUi *u)
{
    u->result[0] = '\0';
    u->refs++;
    own_buttons(u, TRUE);
    const char *off[] = { "backup", "own", "off", NULL };
    const char *on[] = { "backup", "own", gaudit_bk_every_id(u->target_every), gaudit_bk_keep_id(u->target_keep),
                         u->target_dir, NULL };
    gaudit_orchestrator_start(u->target_every < 0 ? off : on, 120, FALSE, on_own_line, on_own_done, u);
}

static void on_same_disk_answer(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    (void)dialog;
    OwnUi *u = data;
    if (g_strcmp0(response, "apply") == 0)
        own_run(u);
    own_unref(u);
}

static void own_start(OwnUi *u, gboolean undoing, GtkWidget *from)
{
    u->undoing = undoing;
    u->target_every = undoing ? u->open_every : every_chosen(u);
    u->target_keep = undoing ? u->open_keep : keep_chosen(u);
    snprintf(u->target_dir, sizeof u->target_dir, "%s", undoing ? u->open_target : u->target);
    /* The same disk is allowed, but never without a deliberate second click. */
    if (!undoing && u->target_every >= 0 && u->target_disk == 1) {
        AdwDialog *dialog = adw_alert_dialog_new(
            P_("Back Up to the Same Disk?"),
            P_("The backups would be on the same disk as your files. They help when a file is "
               "deleted or overwritten by mistake, but they are lost with the disk: when it "
               "fails, when the computer is stolen or lost, and when the disk is wiped. A "
               "reinstall, a new partitioning or another disk cloned onto it wipes the disk, and "
               "that is just when a backup is needed."));
        adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "apply",
                                       P_("Back Up to the Same Disk"), NULL);
        adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "apply", ADW_RESPONSE_DESTRUCTIVE);
        adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
        adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
        u->refs++;
        g_signal_connect(dialog, "response", G_CALLBACK(on_same_disk_answer), u);
        adw_dialog_present(dialog, from);
        return;
    }
    own_run(u);
}

static void on_own_act(GtkButton *b, gpointer data)
{
    own_start(data, FALSE, GTK_WIDGET(b));
}

static void on_own_undo(GtkButton *b, gpointer data)
{
    own_start(data, TRUE, GTK_WIDGET(b));
}

static GtkWidget *mono_label(void)
{
    GtkWidget *l = gtk_label_new(NULL);
    gtk_label_set_selectable(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_widget_add_css_class(l, "monospace");
    gtk_widget_add_css_class(l, "card");
    gtk_widget_set_margin_top(l, 6);
    return l;
}

/* Where: the disks mounted now, and any folder. Returns the button. */
static GtkWidget *where_append(OwnUi *u, GtkWidget *box)
{
    GtkWidget *targets = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(targets), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(targets, "boxed-list");
    gtk_box_append(GTK_BOX(box), targets);
    own_weak(&u->list, targets);
    GtkWidget *choose = gtk_button_new_with_mnemonic(P_("_Choose a Folder…"));
    gtk_widget_set_halign(choose, GTK_ALIGN_START);
    g_signal_connect(choose, "clicked", G_CALLBACK(on_choose_folder), u);
    gtk_box_append(GTK_BOX(box), choose);
    GtkWidget *warn = gtk_label_new(
        P_("This is on the same disk as your files. The backups help when a file is deleted or "
           "overwritten by mistake, but they are lost with the disk: when it fails, when the "
           "computer is stolen or lost, and when the disk is wiped. A reinstall, a new "
           "partitioning or another disk cloned onto it wipes the disk."));
    gtk_label_set_wrap(GTK_LABEL(warn), TRUE);
    gtk_label_set_xalign(GTK_LABEL(warn), 0.0f);
    gtk_widget_add_css_class(warn, "warning");
    gtk_widget_set_visible(warn, FALSE);
    gtk_box_append(GTK_BOX(box), warn);
    own_weak(&u->warn, warn);
    return choose;
}

const char *gaudit_backup_own_how(void)
{
    return P_("Choose where the backups go, how often, and how many to keep. The program then makes "
              "a Borg repository there, encrypted with a passphrase it makes and keeps in your "
              "keyring, and writes a timer of its own. The home folder is backed up without caches, "
              "the Trash, installed Flatpak apps, containers and virtual machines. Nothing on "
              "another disk is backed up, such as a cloud or network folder. A run waits until the "
              "computer is plugged in, and is skipped while the disk is not there.");
}

const char *gaudit_backup_own_note(void)
{
    return P_("Without the passphrase and the repository's key nothing can be restored, so keep a copy of both "
              "elsewhere: secret-tool lookup gaudit-borg <token> shows the passphrase (the token is in the service "
              "file, and in Passwords and Keys), and borg key export <repository> the key. Never and Undo remove only "
              "the timer: the program never deletes backups.");
}

/* Its controls, appended to box: how often, how many, where, what is
 * written, then Undo and Apply. */
void gaudit_backup_own_append(GtkWidget *box, const gaudit_bk_own_line *o)
{
    int open_every = o->state == 1 ? gaudit_bk_every_from_id(o->every) : -1;
    OwnUi *u = g_new0(OwnUi, 1);
    u->refs = 1;
    u->paths = g_ptr_array_new_with_free_func(g_free);
    u->open_every = u->now_every = open_every;
    u->open_keep = u->now_keep = open_every >= 0 ? gaudit_bk_keep_from_id(o->keep) : -1;
    if (open_every >= 0) {
        /* The target is the repository's folder without its own name. */
        snprintf(u->open_target, sizeof u->open_target, "%s", o->repo);
        char *slash = strrchr(u->open_target, '/');
        if (slash != NULL && strcmp(slash + 1, GAUDIT_BK_OWN_REPO) == 0)
            *slash = '\0';
        snprintf(u->now_target, sizeof u->now_target, "%s", u->open_target);
    }
    own_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(box), "gaudit-backup-own", u, own_unref);

    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    const char *everies[] = { P_("Never"), P_("Every hour"), P_("Every day"), P_("Every week"), NULL };
    GtkStringList *m = gtk_string_list_new(everies);
    GtkWidget *every = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(every), P_("Back Up"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(every), P_("How often"));
    adw_combo_row_set_model(ADW_COMBO_ROW(every), G_LIST_MODEL(m));
    g_object_unref(m);
    /* Off: every day suggested. */
    adw_combo_row_set_selected(ADW_COMBO_ROW(every), open_every >= 0 ? (guint)open_every + 1 : GAUDIT_BK_EVERY_DAY + 1);
    gtk_list_box_append(GTK_LIST_BOX(list), every);
    own_weak(&u->every, every);
    const char *keeps[] = { P_("Few"), P_("Normal"), P_("Many"), NULL };
    m = gtk_string_list_new(keeps);
    GtkWidget *keep = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(keep), P_("Keep"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(keep),
                                P_("Few: 7 daily, 4 weekly and 3 monthly. Normal: also 24 hourly "
                                   "and 12 monthly. Many: 48 hourly, 14 daily, 8 weekly, 24 "
                                   "monthly and 5 yearly."));
    adw_combo_row_set_model(ADW_COMBO_ROW(keep), G_LIST_MODEL(m));
    g_object_unref(m);
    adw_combo_row_set_selected(ADW_COMBO_ROW(keep), u->open_keep >= 0 ? (guint)u->open_keep : GAUDIT_BK_KEEP_NORMAL);
    gtk_list_box_append(GTK_LIST_BOX(list), keep);
    own_weak(&u->keep, keep);
    gtk_box_append(GTK_BOX(box), list);

    GtkWidget *where_title = gtk_label_new(P_("Where the backups go"));
    gtk_label_set_xalign(GTK_LABEL(where_title), 0.0f);
    gtk_widget_add_css_class(where_title, "heading");
    gtk_widget_set_margin_top(where_title, 12);
    gtk_box_append(GTK_BOX(box), where_title);
    (void)where_append(u, box);

    g_autofree char *written_text = g_strdup_printf(
        P_("When you press Apply, two files of the program's own are written: %s and %s. They start the backup "
           "at its time. The backups go in a folder named %s, on the disk chosen above."),
        "~/.config/systemd/user/" GAUDIT_BK_OWN_SERVICE, "~/.config/systemd/user/" GAUDIT_BK_OWN_TIMER,
        GAUDIT_BK_OWN_REPO);
    GtkWidget *written = gtk_label_new(written_text);
    gtk_label_set_wrap(GTK_LABEL(written), TRUE);
    gtk_label_set_xalign(GTK_LABEL(written), 0.0f);
    gtk_widget_set_margin_top(written, 12);
    gtk_box_append(GTK_BOX(box), written);
    GtkWidget *timer = mono_label();
    gtk_box_append(GTK_BOX(box), timer);
    own_weak(&u->timer, timer);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, P_("Restore the Previous State"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    GtkWidget *act = gaudit_action_button_new(P_("Apply"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_own_undo), u);
    g_signal_connect(act, "clicked", G_CALLBACK(on_own_act), u);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), act);
    gtk_box_append(GTK_BOX(box), row);
    own_weak(&u->undo, undo);
    own_weak(&u->act, act);
    own_weak(&u->last, row);
    g_signal_connect(every, "notify::selected", G_CALLBACK(on_own_choice), u);
    g_signal_connect(keep, "notify::selected", G_CALLBACK(on_own_choice), u);
    own_refresh(u);
    look_for_targets(u, NULL);
}

/* The same choice of a place alone, for a program that sets up the rest
 * itself: no timer, nothing written. */
void gaudit_backup_place_append(GtkWidget *box, void (*changed)(gpointer data), gpointer data)
{
    OwnUi *u = g_new0(OwnUi, 1);
    u->refs = 1;
    u->paths = g_ptr_array_new_with_free_func(g_free);
    u->open_every = u->now_every = u->open_keep = u->now_keep = -1;
    u->pick = TRUE;
    own_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(box), "gaudit-backup-own", u, own_unref);
    GtkWidget *choose = where_append(u, box);
    g_object_set_data(G_OBJECT(box), "gaudit-backup-choose", choose);
    own_weak(&u->last, u->warn);
    u->changed = changed;
    u->changed_data = data;
    own_refresh(u);
    look_for_targets(u, NULL);
}

const char *gaudit_backup_place(GtkWidget *box)
{
    OwnUi *u = g_object_get_data(G_OBJECT(box), "gaudit-backup-own");
    return u != NULL ? u->target : "";
}

void gaudit_backup_place_done(GtkWidget *box)
{
    OwnUi *u = g_object_get_data(G_OBJECT(box), "gaudit-backup-own");
    GtkWidget *choose = g_object_get_data(G_OBJECT(box), "gaudit-backup-choose");
    if (u == NULL)
        return;
    u->picked = TRUE;
    u->changed = NULL;
    own_buttons(u, FALSE);
    if (choose != NULL)
        gtk_widget_set_sensitive(choose, FALSE);
}

static AdwNavigationPage *own_page(const gaudit_bk_own_line *o)
{
    const char *title = P_("Back Up Your Home Folder");
    /* Borg first, unless its schedule is there already: then the page as it
     * is, so it can be switched off (Borg removed). */
    if ((!o->borg || !o->keyring) && o->state != 1 && o->state != 2) {
        const gaudit_apt_op *op = gaudit_apt_op_find("install-borgbackup");
        static char shown[256];
        static char *run[] = { "session", "run", "install-borgbackup", NULL };
        static const char *explain[5];
        explain[0] = P_("borgbackup: Borg, which makes the copies. libsecret-tools: secret-tool, which keeps the "
                        "passphrase in your keyring.");
        explain[1] = P_("install installs them from your software sources, with what they need.");
        explain[2] = P_("-y answers yes on your behalf, so it does not stop to ask.");
        explain[3] = P_("sudo runs it with administrator rights. From this page, the switch in the header bar asks "
                        "for the password.");
        explain[4] = NULL;
        if (op != NULL && gaudit_apt_op_shown(op, NULL, 0, shown, sizeof shown) == 0) {
            GauditFixStep step = { shown, (const char *const *)run, explain, NULL };
            return gaudit_fix_page_new_steps(
                title, P_("Borg, and the tool that keeps its passphrase in your keyring, are not installed."),
                P_("The program's own backup makes its copies with Borg. Once they are installed, open this page "
                   "again to choose where the backups go and how often."),
                &step, 1, NULL, recollect, NULL, NULL);
        }
        return gaudit_fix_page_new(title, P_("Borg is not installed."), NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    }
    const char *problem =
        o->state == 1 ? P_("The program's timer backs up your home folder with Borg.")
        : o->state == 2 ? P_("The program's timer is there, but nothing starts it, so nothing is backed up.")
        : o->state == 3 ? P_("A timer of the same name is there that the program did not write. The program leaves it "
                             "alone, and cannot set up its own beside it.")
                        : P_("Nothing the program knows of backs up your files. It can set up a minimum backup of your "
                             "home folder with Borg itself.");
    AdwNavigationPage *page = gaudit_fix_page_new(
        title, problem, gaudit_backup_own_how(), o->state == 1 || o->state == 2 ? "systemctl --user start " GAUDIT_BK_OWN_SERVICE : NULL,
        gaudit_backup_own_note(), NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box != NULL && o->state != 3)
        gaudit_backup_own_append(box, o);
    return page;
}

/* Cloud folders in a backup: what the problem is and
 * why first, then the folders, then where in the program that makes the
 * backup they are left out. Deja Dup as a Flatpak: the program writes it
 * there, after the user confirms, with Undo taking away exactly what it
 * added (gaudit-orchestrator backup cloud-out). */

typedef struct {
    int refs;
    GPtrArray *rels;      /* paths from home, "Cloud" */
    gboolean pika;        /* Pika Backup's file */
    gboolean own;         /* the program's own backup's exclusion file */
    GtkWidget *apply;     /* weak */
    GtkWidget *undo;      /* weak */
    GtkWidget *result;    /* weak: what came of it */
    int adding;
} CloudOut;

static CloudOut *cloud_out_ref(CloudOut *c)
{
    c->refs++;
    return c;
}

static void cloud_out_unref(gpointer p)
{
    CloudOut *c = p;
    if (--c->refs > 0)
        return;
    GtkWidget **weak[] = { &c->apply, &c->undo, &c->result };
    for (gsize i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_ptr_array_unref(c->rels);
    g_free(c);
}

static void cloud_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

typedef struct {
    CloudOut *c;
    char result[24];
} CloudRun;

static gboolean cloud_line(const char *line, gpointer data)
{
    CloudRun *r = data;
    const char *p = strstr(line, "(bk-out (result \"");
    if (p == NULL)
        return FALSE;
    p += strlen("(bk-out (result \"");
    size_t n = strcspn(p, "\"");
    if (n >= sizeof r->result)
        return FALSE;
    memcpy(r->result, p, n);
    r->result[n] = '\0';
    return TRUE;
}

static void cloud_done(gboolean broken, gpointer data)
{
    CloudRun *r = data;
    CloudOut *c = r->c;
    const char *res = broken ? "" : r->result;
    gboolean ok = strcmp(res, "ok") == 0;
    const char *text = ok ? (c->adding ? P_("Left out. The next backup does not fetch them.")
                                       : P_("Restored: the folders are in the backup again."))
                     : strcmp(res, "old-unit") == 0
                         ? P_("The program's own backup was set up before it could leave folders out. Open its "
                              "page and press Apply once, then come back here.")
                     : strcmp(res, "running") == 0
                         ? (c->pika ? P_("Pika Backup is open. Close it, then press again: its settings are not "
                                         "changed while it runs.")
                                    : P_("Déjà Dup is open. Close it, then press again: its settings are not changed "
                                         "while it runs."))
                     : strcmp(res, "changed") == 0
                         ? (c->pika ? P_("Nothing to undo: the folders were taken out of the list since, in Pika "
                                         "Backup.")
                                    : P_("Nothing to undo: the folders were taken out of the list since, in Déjà Dup."))
                     : strcmp(res, "missing") == 0
                         ? (c->pika ? P_("Pika Backup's settings could not be found. Nothing was changed.")
                                    : P_("Déjà Dup's settings could not be found. Nothing was changed."))
                         : P_("The settings could not be changed. Nothing was changed.");
    if (c->result != NULL)
        gtk_label_set_text(GTK_LABEL(c->result), text);
    /* The one just used goes gray, the other can be used. A run that did
     * not go through leaves both as they were. */
    if (ok && c->apply != NULL && c->undo != NULL) {
        gtk_widget_set_sensitive(c->apply, !c->adding);
        gtk_widget_set_sensitive(c->undo, c->adding);
        recollect(NULL);
    } else if (c->apply != NULL && c->undo != NULL) {
        gtk_widget_set_sensitive(c->apply, c->adding);
        gtk_widget_set_sensitive(c->undo, !c->adding);
    }
    cloud_out_unref(c);
    g_free(r);
}

static void cloud_run(CloudOut *c, gboolean add)
{
    c->adding = add;
    if (c->apply != NULL)
        gtk_widget_set_sensitive(c->apply, FALSE);
    if (c->undo != NULL)
        gtk_widget_set_sensitive(c->undo, FALSE);
    GPtrArray *args = g_ptr_array_new();
    g_ptr_array_add(args, (gpointer) "backup");
    g_ptr_array_add(args, (gpointer) "cloud-out");
    g_ptr_array_add(args, (gpointer)(c->own ? "own" : c->pika ? "pika" : "dejadup"));
    g_ptr_array_add(args, (gpointer)(add ? "add" : "remove"));
    for (guint i = 0; i < c->rels->len; i++)
        g_ptr_array_add(args, g_ptr_array_index(c->rels, i));
    g_ptr_array_add(args, NULL);
    CloudRun *r = g_new0(CloudRun, 1);
    r->c = cloud_out_ref(c);
    gaudit_orchestrator_start((const char *const *)args->pdata, 30, FALSE, cloud_line, cloud_done, r);
    g_ptr_array_unref(args);
}

static void on_cloud_confirm(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    (void)dialog;
    if (strcmp(response, "apply") == 0)
        cloud_run(data, TRUE);
}

static void on_cloud_apply(GtkButton *b, gpointer data)
{
    CloudOut *c = data;
    GString *list = g_string_new(NULL);
    for (guint i = 0; i < c->rels->len; i++)
        g_string_append_printf(list, "\n~/%s", (const char *)g_ptr_array_index(c->rels, i));
    /* The sentence ends with a colon, and the list of folders, one per line,
     * follows it: the list is never part of the translated text. */
    g_autofree char *intro = NULL;
    if (c->own)
        intro = g_strdup(P_("These folders are added to what the program's own backup leaves out "
                            "(~/.config/gaudit/borg-exclude); the backup reads it each time it runs:"));
    else if (c->pika)
        intro = g_strjoin(
            " ", P_("These folders are added to what Pika Backup leaves out, in each of its backups."),
            P_("This is Pika's own file "
               "(~/.var/app/org.gnome.World.PikaBackup/config/pika-backup/backup.json). Only its "
               "lists of what is left out are changed. A copy of it is kept beside it first, and "
               "you can take them out again in Pika."),
            P_("Pika must be closed:"), NULL);
    else
        intro = g_strdup(P_("These folders are added to Folders to Ignore in Déjà Dup's settings "
                            "(~/.var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile); "
                            "nothing else there is changed:"));
    g_autofree char *body = g_strconcat(intro, list->str, NULL);
    g_string_free(list, TRUE);
    AdwDialog *dialog = adw_alert_dialog_new(P_("Leave the Folders Out?"), body);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "apply", P_("_Leave Them Out"),
                                   NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "apply", ADW_RESPONSE_SUGGESTED);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "apply");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_cloud_confirm), cloud_out_ref(c),
                          (GClosureNotify)(void (*)(void))cloud_out_unref, 0);
    adw_dialog_present(dialog, GTK_WIDGET(b));
}

static void on_cloud_undo(GtkButton *b, gpointer data)
{
    (void)b;
    cloud_run(data, FALSE);
}

/* A local filesystem mounted in the home folder that the program's own
 * backup skips, since it stays within one: a warning,
 * since it looks as if it were backed up. */
/* --- Root's pool put in line with the user's ------------------------------ */

typedef struct {
    int refs;                     /* the page's, and a run's while it is under way */
    GtkWidget *button, *result;   /* weak */
    char *command;
} PoolFix;

static void pool_fix_free(gpointer p)
{
    PoolFix *f = p;
    if (--f->refs > 0)
        return;
    if (f->button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(f->button), (gpointer *)&f->button);
    if (f->result != NULL)
        g_object_remove_weak_pointer(G_OBJECT(f->result), (gpointer *)&f->result);
    g_free(f->command);
    g_free(f);
}

static void pool_fix_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    PoolFix *f = data;
    const char *res = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF
                          ? result->conf.result
                          : "error";
    gboolean good = strcmp(res, "written") == 0 || strcmp(res, "unchanged") == 0;
    /* The group under it made anew, so it is as it should be on the way
     * back: the positions and the plus sign again. */
    if (good)
        recollect(NULL);
    if (f->result != NULL)
        gtk_label_set_text(GTK_LABEL(f->result),
                           good ? P_("Done. Root's list is now as the report shows.")
                           : status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED
                               ? P_("Nothing changed: the administrator password was not given.")
                               : P_("It could not be changed."));
    /* Once done it stays gray; refused, it may be tried again. */
    if (f->button != NULL && !good)
        gtk_widget_set_sensitive(f->button, TRUE);
    pool_fix_free(f);
}

static void on_pool_fix(GtkButton *b, PoolFix *f)
{
    gtk_widget_set_sensitive(GTK_WIDGET(b), FALSE);
    if (f->result != NULL)
        gtk_label_set_text(GTK_LABEL(f->result), gaudit_session_elevated()
                                                     ? ""
                                                     : P_("Waiting for administrator rights. Use the switch in the "
                                                          "header bar; the program then goes on by itself."));
    f->refs++;
    if (!gaudit_session_run(f->command, NULL, pool_fix_done, f)) {
        f->refs--;
        gtk_widget_set_sensitive(GTK_WIDGET(b), TRUE);
        if (f->result != NULL)
            gtk_label_set_text(GTK_LABEL(f->result), P_("It is already in progress."));
    }
}

/* What root keeps put in line with the pool the report shows: as many as
 * positions not marked, and to go at the next exactly the copies of the
 * marked ones. The user's pool is what the user sees and changed; root's
 * list is what the writer follows. */
static AdwNavigationPage *pool_page(GPtrArray *lines)
{
    unsigned keep = 0;
    g_autoptr(GString) cmd = g_string_new(NULL);
    g_autoptr(GString) drops = g_string_new(NULL);
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        gaudit_xs_slot_line l;
        if (gaudit_xs_parse_slot_line(g_ptr_array_index(lines, i), &l) != 0)
            continue;
        if (!l.marked)
            keep++;
        else if (l.state == GAUDIT_XS_SLOT_WHOLE && l.copy[0])
            g_string_append_printf(drops, " %s", l.copy);
    }
    AdwNavigationPage *page = gaudit_fix_page_new(
        P_("Root Keeps Other Copies"),
        P_("Root keeps the copies by a list of its own, which says how many it keeps and which go at the next copy. "
           "A change you made did not reach it, so it keeps other copies than the report shows."),
        P_("Put root's list in line with the report: as many kept as positions not marked for removal, and at the "
           "next copy, the copies of the marked ones go. It asks for the administrator password."),
        NULL, NULL, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL || keep < 1 || keep > GAUDIT_XS_CLOUD_KEEP_MAX)
        return page;
    g_string_printf(cmd, "run xs-box-pool set %u%s", keep, drops->str);
    PoolFix *f = g_new0(PoolFix, 1);
    f->refs = 1;
    f->command = g_strdup(cmd->str);
    GtkWidget *button = gaudit_action_button_new(P_("Put It in Line"), FALSE, TRUE);
    gtk_widget_set_halign(button, GTK_ALIGN_END);
    GtkWidget *result = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(result), TRUE);
    gtk_label_set_xalign(GTK_LABEL(result), 0.0f);
    gtk_box_append(GTK_BOX(box), button);
    gtk_box_append(GTK_BOX(box), result);
    f->button = button;
    f->result = result;
    g_object_add_weak_pointer(G_OBJECT(button), (gpointer *)&f->button);
    g_object_add_weak_pointer(G_OBJECT(result), (gpointer *)&f->result);
    g_object_set_data_full(G_OBJECT(page), "gaudit-pool-fix", f, pool_fix_free);
    g_signal_connect(button, "clicked", G_CALLBACK(on_pool_fix), f);
    return page;
}

/* --- A move between the two ways: go on, go back, or confirm ---------------- */

/* Its steps, one after another: "s:" a run through the helper (with the
 * password), "l:" one done here as the user, "c:" an action of the
 * companion's. A step that fails stops the rest. */
typedef struct {
    int refs;
    GtkWidget *result;            /* weak */
    GPtrArray *buttons;           /* weak, grayed while it runs */
    GPtrArray *steps;
    guint at;
    gaudit_xs_move plan;
    const char *done_text;
    unsigned keep;                /* how many root keeps, read when the user confirms */
} MoveFix;

static void move_fix_unref(gpointer p)
{
    MoveFix *f = p;
    if (--f->refs > 0)
        return;
    if (f->result != NULL)
        g_object_remove_weak_pointer(G_OBJECT(f->result), (gpointer *)&f->result);
    for (guint i = 0; i < f->buttons->len; i++) {
        GtkWidget **slot = g_ptr_array_index(f->buttons, i);
        if (*slot != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
        g_free(slot);
    }
    g_ptr_array_unref(f->buttons);
    if (f->steps)
        g_ptr_array_unref(f->steps);
    g_free(f);
}

static void move_fix_say(MoveFix *f, const char *text)
{
    if (f->result != NULL)
        gtk_label_set_text(GTK_LABEL(f->result), text);
}

static void move_fix_buttons(MoveFix *f, gboolean on)
{
    for (guint i = 0; i < f->buttons->len; i++) {
        GtkWidget **slot = g_ptr_array_index(f->buttons, i);
        if (*slot != NULL)
            gtk_widget_set_sensitive(*slot, on);
    }
}

/* The setup's cloud line for the way the copies are moved to. */
static gboolean move_fix_setup(const MoveFix *f)
{
    const char *home = g_get_home_dir();
    g_autofree char *path = g_build_filename(home, ".config", "gaudit", "extstore.conf", NULL);
    g_autofree char *text = NULL;
    gsize len = 0;
    unsigned bad;
    gaudit_xs_config cfg;
    if (!g_file_get_contents(path, &text, &len, NULL) || gaudit_xs_parse(text, len, &cfg, &bad) != 0)
        return FALSE;
    /* As many as root keeps, so its pool and the user's agree. */
    unsigned n = f->keep;
    if (f->plan.to_root) {
        g_strlcpy(cfg.cloud, "/var/backups/gaudit", sizeof cfg.cloud);
        cfg.cloud_root = 1;
        g_strlcpy(cfg.cloud_service, "jottacloud", sizeof cfg.cloud_service);
    } else {
        g_strlcpy(cfg.cloud, f->plan.folder, sizeof cfg.cloud);
        cfg.cloud_root = 0;
        cfg.cloud_service[0] = '\0';
    }
    /* The pool's positions, with their names, stay while the number is the
     * same: a copy moved keeps its name, so its position too. */
    if (cfg.cloud_keep != n || cfg.n_slots != n) {
        cfg.cloud_keep = n;
        cfg.n_slots = 0;
    }
    return gaudit_xs_config_write(home, &cfg) == 0;
}

static void move_fix_next(MoveFix *f);

static void move_fix_ran(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    MoveFix *f = data;
    const char *res = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF
                          ? result->conf.result
                          : "error";
    if (strcmp(res, "written") == 0 || strcmp(res, "unchanged") == 0 || strcmp(res, "removed") == 0
        || strcmp(res, "not-there") == 0) {
        f->at++;
        move_fix_next(f);
    } else {
        move_fix_say(f, status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED
                            ? P_("Stopped: the administrator password was not given. Nothing more was changed.")
                            : P_("A step could not be done, so the rest was not. Try again."));
        move_fix_buttons(f, TRUE);
        recollect(NULL);
    }
    move_fix_unref(f);
}

static void move_fix_called(GObject *source, GAsyncResult *res, gpointer data)
{
    MoveFix *f = data;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, NULL);
    if (v != NULL) {
        f->at++;
        move_fix_next(f);
    } else {
        move_fix_say(f, P_("The program that moves the copies could not be reached."));
        move_fix_buttons(f, TRUE);
    }
    move_fix_unref(f);
}

static void move_fix_next(MoveFix *f)
{
    if (f->at >= f->steps->len) {
        move_fix_say(f, f->done_text);
        recollect(NULL);
        return;
    }
    const char *step = g_ptr_array_index(f->steps, f->at);
    if (g_str_has_prefix(step, "s:")) {
        f->refs++;
        if (!gaudit_session_run(step + 2, NULL, move_fix_ran, f)) {
            f->refs--;
            move_fix_say(f, P_("It is already in progress."));
            move_fix_buttons(f, TRUE);
        }
        return;
    }
    if (g_str_has_prefix(step, "c:")) {
        GApplication *app = g_application_get_default();
        GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
        if (bus == NULL) {
            move_fix_say(f, P_("The program that moves the copies could not be reached."));
            move_fix_buttons(f, TRUE);
            return;
        }
        const char *name = GAUDIT_APP_ID ".Copies";
        g_autofree char *path = g_strconcat("/", name, NULL);
        g_strdelimit(path, ".", '/');
        g_strdelimit(path, "-", '_');
        GVariant *params = g_variant_new("(s@av@a{sv})", step + 2, g_variant_new_array(G_VARIANT_TYPE_VARIANT, NULL, 0),
                                         g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
        f->refs++;
        g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                               G_DBUS_CALL_FLAGS_NONE, 10000, NULL, move_fix_called, f);
        return;
    }
    /* Here, as the user. */
    gboolean ok = TRUE;
    if (g_str_has_prefix(step, "l:remove ")) {
        int r = gaudit_xs_cloud_remove(f->plan.folder, step + 9);
        ok = r == 0 || !g_file_test(f->plan.folder, G_FILE_TEST_IS_DIR);
    } else if (strcmp(step, "l:setup") == 0) {
        ok = move_fix_setup(f);
    } else if (strcmp(step, "l:forget") == 0) {
        ok = gaudit_xs_move_remove(g_get_home_dir()) == 0;
    }
    if (!ok) {
        move_fix_say(f, P_("A step could not be done, so the rest was not. Try again."));
        move_fix_buttons(f, TRUE);
        recollect(NULL);
        return;
    }
    f->at++;
    move_fix_next(f);
}

static void move_fix_start(MoveFix *f, GPtrArray *steps, const char *done_text)
{
    if (f->steps)
        g_ptr_array_unref(f->steps);
    f->steps = steps;
    f->at = 0;
    f->done_text = done_text;
    move_fix_buttons(f, FALSE);
    move_fix_say(f, gaudit_session_elevated() ? "" : P_("It may ask for the administrator password: use the switch in the header bar."));
    move_fix_next(f);
}

/* How many root keeps now, for the helper's steps that take copies out. */
static unsigned move_fix_keep(void)
{
    unsigned keep = 1, nd;
    static char drops[GAUDIT_XS_CLOUD_KEEP_MAX][GAUDIT_XS_COPY_NAME_MAX + 1];
    if (gaudit_xs_pool_read("", &keep, drops, &nd) != 0 || keep < 1 || keep > GAUDIT_XS_CLOUD_KEEP_MAX)
        keep = 1;
    return keep;
}

static void on_move_go_on(G_GNUC_UNUSED GtkButton *b, MoveFix *f)
{
    GPtrArray *s = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(s, g_strdup("c:move"));
    move_fix_start(f, s, P_("The move goes on; the report says how far it has come."));
}

/* Back to the old way: the new copies made so far taken away, and the way
 * set up for the move switched off. The old ones are as they were. */
static void on_move_go_back(G_GNUC_UNUSED GtkButton *b, MoveFix *f)
{
    GPtrArray *s = g_ptr_array_new_with_free_func(g_free);
    unsigned keep = move_fix_keep();
    for (unsigned i = 0; i < f->plan.n; i++) {
        if (!f->plan.copies[i].moved)
            continue;
        if (f->plan.to_root)
            g_ptr_array_add(s, g_strdup_printf("s:run xs-box-pool delete %s %u", f->plan.copies[i].name, keep));
        else
            g_ptr_array_add(s, g_strdup_printf("l:remove %s", f->plan.copies[i].name));
    }
    if (f->plan.to_root)
        g_ptr_array_add(s, g_strdup("s:run xs-box-off"));
    g_ptr_array_add(s, g_strdup("l:forget"));
    move_fix_start(f, s, P_("Back as it was: the new copies are taken away, the old ones are where they were."));
}

/* Confirmed at the service: the old copies freed, here and there, and the
 * setup switched to the new way. */
static void on_move_confirm(G_GNUC_UNUSED GtkButton *b, MoveFix *f)
{
    GPtrArray *s = g_ptr_array_new_with_free_func(g_free);
    f->keep = move_fix_keep();
    if (f->plan.to_root) {
        /* The cloud folder's copies: deleted here, and the service deletes
         * them at its end too. */
        for (unsigned i = 0; i < f->plan.n; i++)
            g_ptr_array_add(s, g_strdup_printf("l:remove %s", f->plan.copies[i].name));
    } else {
        /* Root's: the uploader paused first, so taking them out here does
         * not start it uploading the rest again; then at the service, by the
         * uploader, then here, then its way switched off. */
        unsigned keep = move_fix_keep();
        g_ptr_array_add(s, g_strdup("s:run xs-box-upload pause"));
        g_ptr_array_add(s, g_strdup("s:run xs-box-upload purge"));
        for (unsigned i = 0; i < f->plan.n; i++)
            g_ptr_array_add(s, g_strdup_printf("s:run xs-box-pool delete %s %u", f->plan.copies[i].name, keep));
        g_ptr_array_add(s, g_strdup("s:run xs-box-off"));
    }
    g_ptr_array_add(s, g_strdup("l:setup"));
    g_ptr_array_add(s, g_strdup("l:forget"));
    move_fix_start(f, s, P_("Done: the old copies are freed, and new copies go the new way."));
}

static GtkWidget *move_fix_button(MoveFix *f, GtkWidget *box, const char *label, gboolean is_default, GCallback cb)
{
    GtkWidget *b = gaudit_action_button_new(label, FALSE, is_default);
    gtk_widget_set_halign(b, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), b);
    GtkWidget **slot = g_new0(GtkWidget *, 1);
    *slot = b;
    g_object_add_weak_pointer(G_OBJECT(b), (gpointer *)slot);
    g_ptr_array_add(f->buttons, slot);
    g_signal_connect(b, "clicked", cb, f);
    return b;
}

/* The rclone remote a folder is mounted from, with the folder's path in
 * it ("jotta-crypt:" and "" for the mount's top), from the kernel's list
 * of mounts; NULL when it is not an rclone mount. */
static char *rclone_remote_of(const char *folder)
{
    g_autofree char *mounts = NULL;
    if (!g_file_get_contents("/proc/self/mounts", &mounts, NULL, NULL))
        return NULL;
    char *best = NULL;
    size_t best_len = 0;
    g_auto(GStrv) lines = g_strsplit(mounts, "\n", -1);
    for (guint i = 0; lines[i] != NULL; i++) {
        g_auto(GStrv) f = g_strsplit(lines[i], " ", 4);
        if (g_strv_length(f) < 3 || strcmp(f[2], "fuse.rclone") != 0)
            continue;
        /* The mount point, its spaces written \040. */
        GString *at = g_string_new(NULL);
        for (const char *p = f[1]; *p; p++) {
            if (p[0] == '\\' && g_ascii_isdigit(p[1]) && g_ascii_isdigit(p[2]) && g_ascii_isdigit(p[3])) {
                g_string_append_c(at, (char)((p[1] - '0') * 64 + (p[2] - '0') * 8 + (p[3] - '0')));
                p += 3;
            } else {
                g_string_append_c(at, *p);
            }
        }
        size_t n = at->len;
        if (n > best_len && strncmp(folder, at->str, n) == 0 && (folder[n] == '\0' || folder[n] == '/')) {
            g_free(best);
            const char *rest = folder[n] == '/' ? folder + n + 1 : "";
            const char *src = f[0];
            gboolean colon = src[strlen(src) - 1] == ':';
            best = rest[0] ? g_strdup_printf("%s%s%s", src, colon ? "" : "/", rest) : g_strdup(src);
            best_len = n;
        }
        g_string_free(at, TRUE);
    }
    return best;
}

/* What to look for: each copy at its new place, by name and size, and for
 * an rclone mount the command that lists them as they are at the service. */
static void move_list(GtkWidget *box, const gaudit_xs_move *plan)
{
    static gaudit_xs_cloud_copy now[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = plan->to_root ? gaudit_xs_box_list("", now, GAUDIT_XS_CLOUD_COPIES_MAX)
                          : gaudit_xs_cloud_list(plan->folder, now, GAUDIT_XS_CLOUD_COPIES_MAX);
    /* What is at the new place now, by its own names there: a copy moved
     * keeps its name where it is free, but may have had another. */
    g_autoptr(GString) list = g_string_new(P_("The copies at the new place, each with its manifest and its parts:"));
    for (int k = n - 1; k >= 0; k--) {
        if (now[k].state != GAUDIT_XS_COPY_WHOLE)
            continue;
        /* Its exact number of bytes too, as the command below sums them. */
        g_autofree char *size = g_format_size((guint64)now[k].bytes);
        g_string_append_printf(list, "\n• %s · %s (%" G_GUINT64_FORMAT ")", now[k].name, size, (guint64)now[k].bytes);
    }
    GtkWidget *l = gtk_label_new(list->str);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_label_set_selectable(GTK_LABEL(l), TRUE);
    gtk_box_append(GTK_BOX(box), l);
    /* Each copy's files summed, as the list above has them. */
    static const char sum[] = " | awk '{split($4,p,\"/\"); s[p[1]]+=$1} END {for (c in s) print s[c], c}'";
    if (plan->to_root) {
        /* Root's place at the service, by root's own login. */
        char remote[256];
        if (gaudit_xs_pool_remote("", remote, sizeof remote) != 0)
            return;
        GtkWidget *how = gtk_label_new(P_("Root has its own login at the service. This sums each copy's files as they "
                                          "are there:"));
        gtk_label_set_wrap(GTK_LABEL(how), TRUE);
        gtk_label_set_xalign(GTK_LABEL(how), 0.0f);
        gtk_box_append(GTK_BOX(box), how);
        g_autofree char *quoted = g_shell_quote(remote);
        g_autofree char *command = g_strdup_printf("sudo rclone --config /etc/gaudit/rclone.conf lsl %s%s", quoted, sum);
        gtk_box_append(GTK_BOX(box), gaudit_command_field_new(command));
        return;
    }
    g_autofree char *remote = rclone_remote_of(plan->folder);
    if (remote == NULL) {
        GtkWidget *how = gtk_label_new(P_("Look for them in gaudit-extstore, in the service's own program or on its web "
                                          "page."));
        gtk_label_set_wrap(GTK_LABEL(how), TRUE);
        gtk_label_set_xalign(GTK_LABEL(how), 0.0f);
        gtk_box_append(GTK_BOX(box), how);
        return;
    }
    GtkWidget *how = gtk_label_new(P_("The folder is mounted with rclone, which may encrypt the names at the service. "
                                      "This sums each copy's files as they are there:"));
    gtk_label_set_wrap(GTK_LABEL(how), TRUE);
    gtk_label_set_xalign(GTK_LABEL(how), 0.0f);
    gtk_box_append(GTK_BOX(box), how);
    gboolean colon = remote[strlen(remote) - 1] == ':';
    g_autofree char *target = g_strdup_printf("%s%sgaudit-extstore", remote, colon ? "" : "/");
    g_autofree char *quoted = g_shell_quote(target);
    g_autofree char *command = g_strdup_printf("rclone lsl %s%s", quoted, sum);
    gtk_box_append(GTK_BOX(box), gaudit_command_field_new(command));
}

static AdwNavigationPage *move_page(void)
{
    MoveFix *f = g_new0(MoveFix, 1);
    f->refs = 1;
    f->buttons = g_ptr_array_new();
    if (gaudit_xs_move_read(g_get_home_dir(), &f->plan) != 0) {
        move_fix_unref(f);
        return NULL;
    }
    gboolean moved = f->plan.state == GAUDIT_XS_MOVE_MOVED;
    const char *where = f->plan.to_root ? P_("to root") : P_("to the cloud folder");
    g_autofree char *problem = moved
        ? g_strdup_printf(P_("The copies are moved %s here. Each is whole at its new place; the old ones are where "
                             "they were, here and at the service."), where)
        : g_strdup_printf(P_("The move of the copies %s is not done. The copies moved so far are whole at their new "
                             "place, and the old ones are all where they were."), where);
    const char *how = moved
        ? (f->plan.to_root
               ? P_("Root uploads them by itself; the report says when each is at the service. Once they are, confirm "
                    "it here: the copies in the cloud folder are then deleted, here and at the service, and new "
                    "copies are kept by root. It asks for the administrator password.")
               : P_("The service's own program uploads them; the program cannot see when it is done. Look in the "
                    "service's own program or web page that they are there. Then confirm it here: root's copies are "
                    "removed at the service and here, and new copies go to the cloud folder. It asks for the "
                    "administrator password."))
        : P_("Go on from where it stopped, or go back to the old way: the new copies made so far are then taken away, "
             "and the old ones are as they were.");
    AdwNavigationPage *page = gaudit_fix_page_new(moved ? P_("Confirm the Move") : P_("The Move Is Not Done"), problem,
                                                  how, NULL, NULL, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL) {
        move_fix_unref(f);
        return page;
    }
    if (moved) {
        move_list(box, &f->plan);
        move_fix_button(f, box, P_("The Copies Are at the Service"), TRUE, G_CALLBACK(on_move_confirm));
    } else {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        GtkWidget *back = move_fix_button(f, row, P_("Go Back to the Old Way"), FALSE, G_CALLBACK(on_move_go_back));
        gtk_widget_set_hexpand(back, TRUE);
        gtk_widget_set_halign(back, GTK_ALIGN_START);
        move_fix_button(f, row, P_("Go On"), TRUE, G_CALLBACK(on_move_go_on));
        gtk_box_append(GTK_BOX(box), row);
    }
    GtkWidget *result = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(result), TRUE);
    gtk_label_set_xalign(GTK_LABEL(result), 0.0f);
    gtk_box_append(GTK_BOX(box), result);
    f->result = result;
    g_object_add_weak_pointer(G_OBJECT(result), (gpointer *)&f->result);
    g_object_set_data_full(G_OBJECT(page), "gaudit-move-fix", f, move_fix_unref);
    return page;
}

static AdwNavigationPage *skipped_page(GPtrArray *lines, guint item)
{
    unsigned set, n;
    int skipped = 0;
    char path[192];
    if (gaudit_bk_parse_mount(g_ptr_array_index(lines, item), &set, NULL, 0, &skipped) != 0 || !skipped)
        return NULL;
    GString *folders = g_string_new(NULL);
    for (guint i = 0; i < lines->len; i++)
        if (gaudit_bk_parse_mount(g_ptr_array_index(lines, i), &n, path, sizeof path, &skipped) == 0 && skipped
            && n == set)
            g_string_append_printf(folders, "%s%s", folders->len ? "\n" : "", path);
    g_autofree char *how = g_strdup_printf(
        "%s\n\n%s",
        P_("The program's own backup stays within the filesystem your home folder is on, so that a disk or a network "
           "folder mounted inside it is not fetched by mistake. What is below is another filesystem: another disk, a "
           "partition, or a ZFS or btrfs dataset of its own. Back it up with a backup of its own, in Pika Backup or "
           "Déjà Dup, which take in what is mounted, or keep what is to be backed up in your home folder itself."),
        folders->str);
    g_string_free(folders, TRUE);
    return gaudit_fix_page_new(
        P_("A Folder Left Out of the Backup"),
        P_("Something mounted in your home folder is not in the program's own backup. It looks as if it were, since "
           "it is in your home folder, but nothing on it is backed up."),
        how, NULL,
        P_("Nothing is changed by this page."),
        NULL, NULL, NULL, NULL);
}

/* mount: the network folders mounted in the home folder that a backup
 * takes in, left out the same way as cloud folders. */
static AdwNavigationPage *cloud_page(GPtrArray *lines, guint item, gboolean mount)
{
    unsigned set;
    int skipped = 0;
    if (mount ? gaudit_bk_parse_mount(g_ptr_array_index(lines, item), &set, NULL, 0, &skipped) != 0 || skipped
              : gaudit_bk_parse_cloud(g_ptr_array_index(lines, item), &set, NULL, 0) != 0)
        return NULL;
    /* The set it belongs to, by its position among the sets sent, and
     * every cloud folder of it. */
    gaudit_bk_set s = { 0 };
    gboolean found = FALSE;
    unsigned at = 0;
    GString *folders = g_string_new(NULL);
    GPtrArray *rels = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; i < lines->len; i++) {
        const char *l = g_ptr_array_index(lines, i);
        unsigned n;
        char path[192];
        if (gaudit_bk_parse_set(l, NULL) == 0) {
            if (at == set && gaudit_bk_parse_set(l, &s) == 0)
                found = TRUE;
            at++;
        } else if ((mount ? gaudit_bk_parse_mount(l, &n, path, sizeof path, &skipped) == 0 && !skipped
                          : gaudit_bk_parse_cloud(l, &n, path, sizeof path) == 0)
                   && n == set) {
            g_string_append_printf(folders, "%s%s", folders->len ? "\n" : "", path);
            if (path[0] == '~' && path[1] == '/' && path[2] != '\0')
                g_ptr_array_add(rels, g_strdup(path + 2));
        }
    }
    if (!found || folders->len == 0) {
        g_string_free(folders, TRUE);
        g_ptr_array_unref(rels);
        return NULL;
    }
    gboolean deja_writable = strcmp(s.tool, "dejadup") == 0 && strcmp(s.app, "flatpak") == 0 && rels->len > 0;
    gboolean pika_writable = strcmp(s.tool, "pika") == 0 && rels->len > 0;
    gboolean own_writable = strcmp(s.tool, "gaudit") == 0 && rels->len > 0;
    const char *how = pika_writable
        ? P_("The program can leave them out of Pika Backup's backups for you: it adds them to what Pika leaves "
             "out, once you have confirmed and while Pika is closed. Or do it yourself in Pika: open the backup, "
             "go to its setup, where it lists what is left out, and add each folder below.")
        : deja_writable
        ? P_("The program can leave them out of Déjà Dup's backup for you: it adds them to Folders to Ignore in "
             "Déjà Dup's settings, once you have confirmed. Or do it yourself in Déjà Dup: Preferences, Folders "
             "to Ignore.")
        : strcmp(s.tool, "dejadup") == 0
        ? P_("In Déjà Dup: open Preferences, then Folders to Ignore, and add each folder below.")
        : own_writable
        ? P_("The program can leave them out of its own backup: it adds them to what that backup leaves out, once "
             "you have confirmed.")
        : strcmp(s.tool, "vorta") == 0
        ? P_("In Vorta: open this backup's profile, and add each folder below to what it leaves out. The program "
             "does not change Vorta's settings: they are in its own database.")
        : P_("Leave the folders below out of the backup in the program that makes it.");
    g_autofree char *text = g_strdup_printf("%s\n\n%s", how, folders->str);
    g_string_free(folders, TRUE);
    AdwNavigationPage *page = gaudit_fix_page_new(
        mount ? P_("Network Folders in a Backup") : P_("Cloud Folders in a Backup"),
        mount ? P_("This backup takes in folders mounted from another computer over the network. Each backup "
                   "fetches all their files again: the backup gets very slow, and fails where the connection does. "
                   "They are best backed up on the computer they are on.")
              : P_("This backup takes in cloud folders. Their files are kept by the cloud service "
                   "already. Where a folder is fetched over the network, each backup fetches them "
                   "all again. The backup gets very slow, and fails where the connection does."),
        text,
        NULL,
        P_("Leaving them out changes nothing at the cloud service: the files stay there, and on this computer."),
        NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if ((!deja_writable && !pika_writable && !own_writable) || box == NULL) {
        g_ptr_array_unref(rels);
        return page;
    }
    CloudOut *c = g_new0(CloudOut, 1);
    c->refs = 1;
    c->rels = rels;
    c->pika = pika_writable;
    c->own = own_writable;
    /* Undo at the far left, the action at the right, the default. */
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, P_("Put the Folders Back in the Backup"));
    gtk_widget_set_sensitive(undo, FALSE);
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    GtkWidget *apply = gaudit_action_button_new(P_("Leave Them Out"), FALSE, TRUE);
    g_signal_connect_data(apply, "clicked", G_CALLBACK(on_cloud_apply), cloud_out_ref(c),
                          (GClosureNotify)(void (*)(void))cloud_out_unref, 0);
    g_signal_connect_data(undo, "clicked", G_CALLBACK(on_cloud_undo), cloud_out_ref(c),
                          (GClosureNotify)(void (*)(void))cloud_out_unref, 0);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), spacer);
    gtk_box_append(GTK_BOX(row), apply);
    gtk_box_append(GTK_BOX(box), row);
    GtkWidget *result = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(result), TRUE);
    gtk_label_set_xalign(GTK_LABEL(result), 0.0f);
    gtk_box_append(GTK_BOX(box), result);
    cloud_weak(&c->apply, apply);
    cloud_weak(&c->undo, undo);
    cloud_weak(&c->result, result);
    g_object_set_data_full(G_OBJECT(page), "gaudit-cloud-out", c, cloud_out_unref);
    return page;
}

GtkWidget *gaudit_backup_group_edit(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                    AdwPreferencesGroup *group)
{
    if (strcmp(edit_id, "xs-disks") == 0)
        return gaudit_backup_xs_disks_edit(lines, rows, keep, group, recollect);
    if (strcmp(edit_id, "xs-cloud") == 0)
        return gaudit_backup_xs_cloud_edit(lines, rows, keep, group, recollect);
    if (strcmp(edit_id, "xs-include") == 0 || strcmp(edit_id, "xs-exclude") == 0)
        return gaudit_backup_xs_folders_edit(strcmp(edit_id, "xs-exclude") == 0, lines, rows, keep, group, recollect);
    return NULL;
}

AdwNavigationPage *gaudit_backup_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    if (strcmp(fix_id, "own") == 0) {
        gaudit_bk_own_line o;
        return gaudit_bk_parse_own(g_ptr_array_index(lines, item), &o) == 0 ? own_page(&o) : NULL;
    }
    if (strcmp(fix_id, "none") == 0 || strcmp(fix_id, "program") == 0)
        return program_page(strcmp(fix_id, "none") == 0);
    /* The secondary copies' group: its chevron, in the header, to their
     * setup. */
    if (strcmp(fix_id, "cloud") == 0)
        return cloud_page(lines, item, FALSE);
    if (strcmp(fix_id, "mount") == 0)
        return cloud_page(lines, item, TRUE);
    if (strcmp(fix_id, "skipped") == 0)
        return skipped_page(lines, item);
    if (strcmp(fix_id, "xs-move") == 0)
        return gaudit_xs_parse_move_line(g_ptr_array_index(lines, item), NULL) == 0 ? move_page() : NULL;
    if (strcmp(fix_id, "xs-pool") == 0)
        return gaudit_xs_parse_box_line(g_ptr_array_index(lines, item), NULL) == 0 ? pool_page(lines) : NULL;
    if (strcmp(fix_id, "extstore") == 0 || strcmp(fix_id, "extstore-cloud") == 0)
        return gaudit_xs_parse_summary(g_ptr_array_index(lines, item), NULL) == 0
                   ? gaudit_backup_extstore_page(strcmp(fix_id, "extstore-cloud") == 0)
                   : NULL;
    gaudit_bk_set s;
    if (gaudit_bk_parse_set(g_ptr_array_index(lines, item), &s) != 0)
        return NULL;
    if (strcmp(fix_id, "set") == 0)
        return set_page(&s);
    if (strcmp(fix_id, "start") == 0
        && (strcmp(s.tool, "pika") == 0 || strcmp(s.tool, "vorta") == 0 || strcmp(s.tool, "dejadup") == 0))
        return start_page(&s);
    if (strcmp(fix_id, "battery") == 0 && s.battery == 1)
        return battery_page(&s);
    return NULL;
}

/* Back Up Now: when the program's own backup is set up
 * and no graphical program for backups is there, it can be started at once. */
GtkWidget *gaudit_backup_actions(GPtrArray *lines)
{
    gboolean tool = FALSE;
    gaudit_bk_own_line own = { 0 };
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        const char *line = g_ptr_array_index(lines, i);
        gaudit_bk_tool t;
        if (gaudit_bk_parse_tool(line, &t) == 0)
            tool = TRUE;
        else
            (void)gaudit_bk_parse_own(line, &own);
    }
    if (tool || (own.state != 1 && own.state != 2))
        return NULL;
    static const char *const args[] = { "backup", "now", NULL };
    return gaudit_run_now_button_new(P_("Back Up Now"), args,
                                     P_("The backup has started. It goes on by itself; check again later to see "
                                        "it done."));
}
