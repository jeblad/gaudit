/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-antivirus.h"

#include "antivirus.h"
#include "apt-ops.h"
#include "av-scan.h"
#include "av-disks.h"
#include "gaudit-category.h"
#include "gaudit-orchestrator.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "gaudit/backend.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_ANTIVIRUS_DOMAIN, s)
#define PN_(one, many, n) g_dngettext(GAUDIT_ANTIVIRUS_DOMAIN, one, many, n)

gboolean gaudit_antivirus_line(const char *line, gboolean *last)
{
    *last = gaudit_av_parse_end(line, NULL) == 0;
    return *last || gaudit_av_parse_clamav(line, NULL) == 0 || gaudit_av_parse_found(line, NULL) == 0
           || gaudit_av_parse_disks(line, NULL, NULL) == 0 || gaudit_av_parse_disk(line, NULL) == 0
           || gaudit_av_parse_except(line, NULL, NULL, NULL, NULL) == 0;
}

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

/* Looked at again, so the report says what is so now. */
static void recollect(gpointer data)
{
    (void)data;
    const GauditTaskInfo *task = gaudit_task_by_id("core.antivirus");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

/* One step of the shared table (Updates' common/apt-ops.h): the command as
 * it runs, copy and run through the helper. */
typedef struct {
    char shown[256];
    char *run[4];
    const char *explain[5];
    GauditFixStep step;
} AvStep;

static gboolean av_step(AvStep *a, const char *op)
{
    const gaudit_apt_op *o = gaudit_apt_op_find(op);
    if (o == NULL || gaudit_apt_op_shown(o, NULL, 0, a->shown, sizeof a->shown) != 0)
        return FALSE;
    a->run[0] = (char *)"session";
    a->run[1] = (char *)"run";
    a->run[2] = (char *)o->name;
    a->run[3] = NULL;
    gsize n = 0;
    if (strcmp(op, "freshclam-enable") == 0) {
        a->explain[n++] = P_("enable --now switches freshclam's service on now, and at every start. It "
                             "looks for new signatures every hour.");
    } else if (strcmp(op, "clamd-enable") == 0) {
        a->explain[n++] = P_("enable --now switches ClamAV's service on now, and at every start.");
    } else if (strcmp(op, "install-clamav-daemon") == 0) {
        a->explain[n++] = P_("clamav-daemon: ClamAV's service. Its package switches it on by itself, now and at "
                             "every start.");
        a->explain[n++] = P_("install installs it from your software sources, with what it needs.");
        a->explain[n++] = P_("-y answers yes on your behalf, so it does not stop to ask.");
    } else {
        a->explain[n++] = P_("ClamTk: a program to scan files and folders, and to set up scheduled scans, "
                             "without commands.");
        a->explain[n++] = P_("install installs it from your software sources, with what it needs.");
        a->explain[n++] = P_("-y answers yes on your behalf, so it does not stop to ask.");
    }
    a->explain[n++] = P_("sudo runs it with administrator rights. From this page, the switch in the header bar "
                         "asks for the password.");
    a->explain[n] = NULL;
    a->step = (GauditFixStep){ a->shown, (const char *const *)a->run, a->explain, NULL };
    return TRUE;
}

static AdwNavigationPage *freshclam_page(const gaudit_av_clamav *c)
{
    const char *problem = !c->signatures ? P_("ClamAV has no virus signatures, so it cannot find anything.")
                        : strcmp(c->updater, "none") == 0
                            ? P_("Nothing keeps ClamAV's virus signatures up to date, so it does not know of new "
                                 "threats.")
                            : P_("ClamAV's virus signatures have not changed for more than a week, though new "
                                 "ones come several times a day.");
    AvStep st = { 0 };
    if (strcmp(c->updater, "none") == 0 && av_step(&st, "freshclam-enable"))
        return gaudit_fix_page_new_steps(
            P_("Keep the Signatures Up to Date"), problem,
            P_("freshclam fetches new signatures. Switched on, its service does it by itself. Afterwards, "
               "the program looks again."),
            &st.step, 1, P_("The first fetch can take some minutes; then the signatures are there."),
            recollect, NULL, NULL);
    return gaudit_fix_page_new(
        P_("Keep the Signatures Up to Date"), problem,
        P_("freshclam is set up, but the signatures do not change. Its status says why, often that it "
           "cannot reach the network or has been refused for asking too often."),
        "systemctl status clamav-freshclam.service",
        P_("This only shows its status; it changes nothing."), NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *gui_page(void)
{
    const char *title = P_("A Program to Scan With");
    const char *problem = P_("No program for scanning files and folders is installed, so they can only be "
                             "scanned with commands.");
    const char *how = P_("ClamTk scans files and folders, and sets up scheduled scans, without commands. "
                         "ClamUI, a Flatpak, does the same. The program goes on only checking.");
    const char *note = P_("This is a recommendation: ClamAV works as well without it.");
    AvStep st = { 0 };
    if (av_step(&st, "install-clamtk"))
        return gaudit_fix_page_new_steps(title, problem, how, &st.step, 1, note, recollect, NULL, NULL);
    return gaudit_fix_page_new(title, problem, how, NULL, note, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *scan_page(const gaudit_av_clamav *c)
{
    return gaudit_fix_page_new(
        P_("A Scheduled Scan"),
        P_("No scheduled scan was found, so files are scanned only when you ask."),
        c->clamtk ? P_("In ClamTk, Scheduler sets up a scan of your home folder at a time each day.")
        : c->clamui ? P_("In ClamUI, its scheduled scans set up a scan at a time each day or week.")
                    : P_("A program to scan with, such as ClamTk or ClamUI, sets up scheduled scans without "
                         "commands."),
        NULL,
        c->crontab == 2 ? P_("A schedule kept in your own crontab, as ClamTk keeps it, cannot be read from here, "
                             "so one may be set up all the same.")
                        : P_("This is a recommendation: scanning when you ask is a choice too."),
        NULL, NULL, NULL, NULL);
}

/* ClamAV's service not running (John, 2026-11-23): a recommendation to
 * start it, installed first when it is not there. */
static AdwNavigationPage *daemon_page(const gaudit_av_clamav *c)
{
    AvStep st = { 0 };
    const char *op = c->daemon == 0 ? "install-clamav-daemon" : "clamd-enable";
    const char *problem = c->daemon == 0 ? P_("ClamAV's service is not installed, so nothing of ClamAV runs all the time.")
                                         : P_("ClamAV's service is installed, but does not start with the computer.");
    const char *how =
        P_("ClamAV's service keeps the virus signatures in memory, so a scan does not have to "
           "load them first. Programs can ask it to scan: the program's own scan with ClamAV's "
           "service, and scanning files as they are opened. It holds about 1 GB of memory all the "
           "time. Afterwards, the program looks again.");
    const char *note = P_("This is a recommendation: on a computer with little memory, scans with clamscan on a "
                          "schedule are a choice too.");
    if (av_step(&st, op))
        return gaudit_fix_page_new_steps(P_("Start ClamAV's Service"), problem, how, &st.step, 1, note, recollect,
                                         NULL, NULL);
    return gaudit_fix_page_new(P_("Start ClamAV's Service"), problem, how, NULL, note, NULL, NULL, NULL, NULL);
}

/* --- The program's own scan (John, 2026-11-23) -------------------------------
 *
 * ClamTk is no longer kept up and ClamUI is being left by its developer, so
 * the program sets up the one scan that matters itself, not a front end
 * for ClamAV: the home folder, by one of two methods (clamscan, the
 * default, or ClamAV's service), on one of a few profiles, in dropdowns,
 * how often with Never first; Apply to the right, in the accent colour;
 * Undo, to the far left, puts back what the page opened with. The timer
 * is written by the orchestrator as the user, no password; ClamAV's
 * service, when the method needs it and it does not start, is installed or
 * switched on first through the helper and the switch. Then the collection
 * runs again. */

#define CHOICE_NEVER 0

typedef struct {
    int refs;
    int open, now;          /* the profile when the page opened, and in place now; -1 none */
    int open_m, now_m;      /* the method likewise */
    gboolean open_on, on;   /* whether timers.target wants it, then and now */
    int daemon;             /* ClamAV's service: 0 not installed, 1 off, 2 starts with the computer */
    int target, target_m;
    gboolean undoing, did_apply;
    char result[16];
    GtkWidget *box, *last, *undo, *act, *combo, *method, *timer;  /* weak */
} ScanUi;

static void scan_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void scan_unref(gpointer p)
{
    ScanUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->box, &u->last, &u->undo, &u->act, &u->combo, &u->method, &u->timer };
    for (size_t i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_free(u);
}

static void scan_say(ScanUi *u, const char *text)
{
    if (u->box == NULL || u->last == NULL)
        return;
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_insert_child_after(GTK_BOX(u->box), l, u->last);
    g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    scan_weak(&u->last, l);
}

static int scan_chosen(ScanUi *u)
{
    guint i = u->combo != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->combo)) : CHOICE_NEVER;
    return i == CHOICE_NEVER || i == GTK_INVALID_LIST_POSITION ? -1 : (int)i - 1;
}

static int method_chosen(ScanUi *u)
{
    guint i = u->method != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->method)) : 0;
    return i < GAUDIT_AV_METHOD_N ? (int)i : GAUDIT_AV_METHOD_CLAMSCAN;
}

static gboolean scan_changes(ScanUi *u)
{
    int p = scan_chosen(u);
    /* Also a timer there but switched off: Never removes it, its own
     * profile switches it on again (John, 2026-11-23). */
    return u->now != p || (p >= 0 && u->now_m != method_chosen(u)) || (u->now >= 0 && !u->on);
}

static void scan_buttons(ScanUi *u, gboolean busy)
{
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, !busy && scan_changes(u));
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, !busy && u->did_apply);
    if (u->combo != NULL)
        gtk_widget_set_sensitive(u->combo, !busy);
    if (u->method != NULL)
        gtk_widget_set_sensitive(u->method, !busy && scan_chosen(u) >= 0);
}

static void scan_show_timer(ScanUi *u)
{
    if (u->timer == NULL)
        return;
    int p = scan_chosen(u);
    char text[1024];
    if (p < 0)
        gtk_label_set_text(GTK_LABEL(u->timer),
                           u->now >= 0 ? P_("Removed: the program's timer and its service, the files listed above. "
                                            "The last scan's result stays until you remove it.")
                                       : P_("Nothing is written: there is no timer of the program's to remove."));
    else if (gaudit_av_scan_timer_text(p, text, sizeof text) != 0)
        gtk_label_set_text(GTK_LABEL(u->timer), "");
    else {
        g_autofree char *both = g_strconcat(gaudit_av_scan_service_text(method_chosen(u)), "\n", text, NULL);
        gtk_label_set_text(GTK_LABEL(u->timer), both);
    }
}

static void on_scan_choice(GObject *combo, GParamSpec *pspec, gpointer data)
{
    (void)combo;
    (void)pspec;
    ScanUi *u = data;
    scan_show_timer(u);
    scan_buttons(u, FALSE);
}

static const char *scan_result_text(const char *r)
{
    if (strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0)
        return P_("The timer is in place. The first scan runs at the next time set.");
    if (strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0)
        return P_("The timer is removed.");
    if (strcmp(r, "foreign") == 0)
        return P_("A file of the same name is there that the program did not write, so nothing was changed.");
    return P_("It did not work.");
}

static void scan_finish(ScanUi *u)
{
    u->did_apply = u->now != u->open || u->on != u->open_on || (u->now >= 0 && u->now_m != u->open_m);
    recollect(NULL);
    scan_show_timer(u);
    scan_buttons(u, FALSE);
    scan_unref(u);
}

static gboolean on_scan_line(const char *line, gpointer data)
{
    ScanUi *u = data;
    return u->result[0] == '\0' && sscanf(line, "(av-scan-done (result \"%15[a-z-]\"))", u->result) == 1;
}

static void on_scan_done(gboolean broken, gpointer data)
{
    ScanUi *u = data;
    const char *r = broken || u->result[0] == '\0' ? "error" : u->result;
    scan_say(u, scan_result_text(r));
    gboolean good = strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0 || strcmp(r, "removed") == 0
                    || strcmp(r, "not-there") == 0;
    if (good) {
        u->now = u->target;
        u->now_m = u->target_m;
        u->on = u->target >= 0;
    }
    if (good && u->undoing) {
        if (u->combo != NULL)
            adw_combo_row_set_selected(ADW_COMBO_ROW(u->combo), u->open >= 0 ? (guint)u->open + 1 : CHOICE_NEVER);
        if (u->method != NULL && u->open >= 0)
            adw_combo_row_set_selected(ADW_COMBO_ROW(u->method), (guint)u->open_m);
    }
    scan_finish(u);
}

static void scan_write(ScanUi *u)
{
    u->result[0] = '\0';
    const char *off[] = { "antivirus", "scan", "off", NULL };
    const char *on[] = { "antivirus", "scan", gaudit_av_method_id(u->target_m), gaudit_av_scan_id(u->target), NULL };
    gaudit_orchestrator_start(u->target < 0 ? off : on, 90, FALSE, on_scan_line, on_scan_done, u);
}

/* ClamAV's service installed or switched on, through the helper. */
static void on_daemon_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    ScanUi *u = data;
    if (status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_EXEC && result->exec.status == 0) {
        u->daemon = 2;
        scan_say(u, P_("ClamAV's service is installed and starts with the computer."));
        scan_write(u);
        return;
    }
    scan_say(u, status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED
                    ? P_("Nothing was changed, since the administrator password was not given.")
                    : P_("ClamAV's service could not be set up, so the timer was not written."));
    scan_finish(u);
}

static void scan_run(ScanUi *u, gboolean undoing)
{
    u->undoing = undoing;
    u->target = undoing ? u->open : scan_chosen(u);
    u->target_m = undoing ? u->open_m : method_chosen(u);
    u->refs++;
    scan_buttons(u, TRUE);
    /* The service first, when the method needs it and it does not start;
     * never taken away again here, since other programs may use it. */
    if (u->target >= 0 && u->target_m == GAUDIT_AV_METHOD_CLAMD && u->daemon != 2) {
        if (!gaudit_session_elevated())
            scan_say(u, P_("Waiting for administrator rights to set up ClamAV's service. Use the switch in the header "
                           "bar; the program then goes on by itself."));
        const char *cmd = u->daemon == 0 ? "run install-clamav-daemon" : "run clamd-enable";
        if (!gaudit_session_run(cmd, NULL, on_daemon_done, u)) {
            scan_say(u, P_("ClamAV's service could not be set up, so the timer was not written."));
            scan_finish(u);
        }
        return;
    }
    scan_write(u);
}

static void on_scan_act(GtkButton *b, gpointer data)
{
    (void)b;
    scan_run(data, FALSE);
}

static void on_scan_undo(GtkButton *b, gpointer data)
{
    (void)b;
    scan_run(data, TRUE);
}

static AdwNavigationPage *own_page(const gaudit_av_clamav *c)
{
    /* Its files there, switched on or not: Never removes them. */
    int open = c->own == 1 || c->own == 2 ? gaudit_av_scan_from_id(c->own_profile) : -1;
    int open_m = open >= 0 ? gaudit_av_method_from_id(c->own_method) : GAUDIT_AV_METHOD_CLAMSCAN;
    if (open_m < 0)
        open_m = GAUDIT_AV_METHOD_CLAMSCAN;
    const char *problem =
        c->own == 1 && open_m == GAUDIT_AV_METHOD_CLAMD && c->daemon != 2
                      ? P_("The program's timer asks ClamAV's service to scan your home folder, but the service does not "
                           "start with the computer, so the scan cannot run.")
        : c->own == 1 ? P_("The program's timer scans your home folder for known harmful files.")
        : c->own == 2 ? P_("The program's timer is there, but nothing starts it, so your home folder is not scanned.")
        : c->own == 3 ? P_("A timer of the same name is there that the program did not write. The program leaves it "
                           "alone, and cannot set up its own beside it.")
                      : P_("Nothing scans your files on a schedule, so ClamAV finds something only when you ask it to.");
    /* Three paragraphs, each made of whole sentences. */
    g_autofree char *how_clamscan_service = g_strjoin(
        " ",
        P_("With clamscan, all of ClamAV's signatures, about 1 GB, are loaded at each scan and "
           "released afterwards, so the computer can be slow while it runs, and nothing runs in "
           "between."),
        P_("With ClamAV's service, the service holds the same 1 GB all the time, and a scan is "
           "quicker and lighter."),
        P_("The program installs or switches on the service when it does not start with the "
           "computer, which takes the administrator password."), NULL);
    g_autofree char *how = g_strjoin(
        "\n\n",
        P_("Choose how, and how often. The program then writes a timer of its own that scans your "
           "home folder, at the lowest priority, and the computer catches up a scan it missed while "
           "it was off."),
        how_clamscan_service,
        P_("This is the minimum scan: the program sets up this one, not everything ClamAV can do. "
           "It only scans and reports what it finds; it moves and removes nothing."), NULL);
    const char *note =
        P_("A large home folder can take an hour or more. With clamscan, folders mounted from a network or a cloud "
           "service are not scanned; with ClamAV's service, its own settings decide. Undo and Never change only the "
           "timer: ClamAV's service stays as it is, since other programs may use it. The result of the last scan is "
           "kept in ~/.local/state/gaudit/clamav-scan.log, and the report shows it. To scan now, once the timer is in "
           "place, run the command above.");
    AdwNavigationPage *page =
        gaudit_fix_page_new(P_("Scan Your Home Folder"), problem, how,
                            c->own == 1 || c->own == 2 ? "systemctl --user start " GAUDIT_AV_SCAN_SERVICE : NULL,
                            note, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL || c->own == 3)
        return page;
    ScanUi *u = g_new0(ScanUi, 1);
    u->refs = 1;
    u->open = open;
    u->now = open;
    u->open_m = open_m;
    u->now_m = open_m;
    u->open_on = c->own == 1;
    u->on = u->open_on;
    u->daemon = c->daemon;
    scan_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(page), "gaudit-antivirus-scan", u, scan_unref);

    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    const char *choices[] = { P_("Never"), P_("Every day"), P_("About every two days"), P_("Every week"),
                              P_("About every two weeks"), NULL };
    GtkStringList *model = gtk_string_list_new(choices);
    GtkWidget *combo = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(combo), P_("Scan Your Home Folder"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(combo), P_("How often"));
    adw_combo_row_set_model(ADW_COMBO_ROW(combo), G_LIST_MODEL(model));
    g_object_unref(model);
    /* Off: every week suggested. */
    adw_combo_row_set_selected(ADW_COMBO_ROW(combo), open >= 0 ? (guint)open + 1 : GAUDIT_AV_SCAN_WEEKLY + 1);
    gtk_list_box_append(GTK_LIST_BOX(list), combo);
    scan_weak(&u->combo, combo);
    /* The method, in gaudit_av_scan_method's order; clamscan the default. */
    const char *methods[] = { P_("With clamscan"), P_("With ClamAV's service"), NULL };
    GtkStringList *mmodel = gtk_string_list_new(methods);
    GtkWidget *method = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(method), P_("Method"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(method),
                                c->daemon == 2 ? P_("ClamAV's service starts with the computer")
                                : c->daemon == 1 ? P_("ClamAV's service is installed, but does not start with the computer")
                                                 : P_("ClamAV's service is not installed"));
    adw_combo_row_set_model(ADW_COMBO_ROW(method), G_LIST_MODEL(mmodel));
    g_object_unref(mmodel);
    adw_combo_row_set_selected(ADW_COMBO_ROW(method), (guint)open_m);
    gtk_list_box_append(GTK_LIST_BOX(list), method);
    gtk_box_append(GTK_BOX(box), list);
    scan_weak(&u->method, method);

    /* What is written where, shown before anything is pressed. */
    g_autofree char *where_text = g_strconcat(P_("Written, as the program's own files:"),
                                              "\n~/.config/systemd/user/" GAUDIT_AV_SCAN_SERVICE
                                              "\n~/.config/systemd/user/" GAUDIT_AV_SCAN_TIMER, NULL);
    GtkWidget *where = gtk_label_new(where_text);
    gtk_label_set_wrap(GTK_LABEL(where), TRUE);
    gtk_label_set_xalign(GTK_LABEL(where), 0.0f);
    gtk_box_append(GTK_BOX(box), where);
    GtkWidget *timer = gtk_label_new(NULL);
    gtk_label_set_selectable(GTK_LABEL(timer), TRUE);
    gtk_label_set_xalign(GTK_LABEL(timer), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(timer), TRUE);
    gtk_widget_add_css_class(timer, "monospace");
    gtk_widget_add_css_class(timer, "card");
    gtk_widget_set_margin_top(timer, 6);
    gtk_box_append(GTK_BOX(box), timer);
    scan_weak(&u->timer, timer);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, P_("Restore the Previous State"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    GtkWidget *act = gaudit_action_button_new(P_("Apply"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_scan_undo), u);
    g_signal_connect(act, "clicked", G_CALLBACK(on_scan_act), u);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), act);
    gtk_box_append(GTK_BOX(box), row);
    scan_weak(&u->undo, undo);
    scan_weak(&u->act, act);
    scan_weak(&u->last, row);
    g_signal_connect(combo, "notify::selected", G_CALLBACK(on_scan_choice), u);
    g_signal_connect(method, "notify::selected", G_CALLBACK(on_scan_choice), u);
    scan_show_timer(u);
    scan_buttons(u, FALSE);
    return page;
}

/* What the last scan found: where to see it, never advice to delete. */
static AdwNavigationPage *found_page(const gaudit_av_clamav *c)
{
    g_autofree char *problem = g_strdup_printf(
        PN_("In its last scan, ClamAV flagged %u file in your home folder as a known harmful file.",
                    "In its last scan, ClamAV flagged %u files in your home folder as known "
                    "harmful files.",
                    c->infected),
        c->infected);
    return gaudit_fix_page_new(
        P_("Files Found in the Last Scan"), problem,
        P_("The command shows each file and what ClamAV flagged it as. Look at what each one is "
           "before you do anything: a file you know, such as one you made yourself, can be a "
           "false alarm. One you do not know, downloaded or received by email, is best not "
           "opened. The program moves and removes nothing."),
        "grep FOUND ~/" GAUDIT_AV_SCAN_LOG,
        c->own == 1 || c->own == 2
            ? P_("After you have dealt with them, scan again with systemctl --user start gaudit-clamav-scan.service, "
                 "and the report follows.")
            : P_("After you have dealt with them, scan again with clamscan --recursive --infected ~ to see that they "
                 "are gone."),
        NULL, NULL, NULL, NULL);
}

/* One file the last scan found, from its av-found line: what it was taken
 * for, and to look at it before doing anything. */
static AdwNavigationPage *file_page(const gaudit_av_found *f)
{
    g_autofree char *problem =
        g_strdup_printf(P_("In its last scan, ClamAV flagged %s as %s, a known harmful file."), f->path, f->signature);
    return gaudit_fix_page_new(
        P_("A File Found in the Last Scan"), problem,
        P_("Look at what the file is before you do anything: a file you know, such as one you "
           "made yourself, can be a false alarm, and the signature's name often says what ClamAV "
           "flagged it as. One you do not know, downloaded or received by email, is best not "
           "opened. The program moves and removes nothing."),
        "grep FOUND ~/" GAUDIT_AV_SCAN_LOG,
        P_("The command shows every file the last scan found. After you have dealt with them, the next scan "
           "shows whether they are gone."),
        NULL, NULL, NULL, NULL);
}

/* Disks put in (John, 2026-12-01): scanning them switched on or off, and
 * the time limit, in one dropdown, Off first; Apply to the right, the
 * default; Undo at the far left, putting back what the page opened with.
 * Written by the orchestrator as the user (antivirus disks <limit>|off). */

typedef struct {
    int refs;
    int opened, now;          /* -1 off, else a limit */
    GtkWidget *dropdown;      /* weak */
    GtkWidget *apply;         /* weak */
    GtkWidget *undo;          /* weak */
    GtkWidget *result;        /* weak */
} DisksUi;

static DisksUi *disks_ref(DisksUi *u)
{
    u->refs++;
    return u;
}

static void disks_unref(gpointer p)
{
    DisksUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->dropdown, &u->apply, &u->undo, &u->result };
    for (gsize i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_free(u);
}

static void disks_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

/* The dropdown's position for a setting: 0 off, then the limits. */
static int disks_chosen(DisksUi *u)
{
    guint i = u->dropdown ? gtk_drop_down_get_selected(GTK_DROP_DOWN(u->dropdown)) : 0;
    return i == 0 ? -1 : (int)i - 1;
}

static void disks_refresh(DisksUi *u)
{
    if (u->apply != NULL)
        gtk_widget_set_sensitive(u->apply, disks_chosen(u) != u->now);
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, u->now != u->opened);
}

typedef struct {
    DisksUi *u;
    int target;
    char result[16];
} DisksRun;

static gboolean disks_line(const char *line, gpointer data)
{
    DisksRun *r = data;
    const char *p = strstr(line, "(av-disks-done (result \"");
    if (p == NULL)
        return FALSE;
    p += strlen("(av-disks-done (result \"");
    size_t n = strcspn(p, "\"");
    if (n >= sizeof r->result)
        return FALSE;
    memcpy(r->result, p, n);
    r->result[n] = '\0';
    return TRUE;
}

static void disks_done(gboolean broken, gpointer data)
{
    DisksRun *r = data;
    DisksUi *u = r->u;
    const char *res = broken ? "" : r->result;
    gboolean ok = strcmp(res, "written") == 0 || strcmp(res, "unchanged") == 0 || strcmp(res, "removed") == 0
                  || strcmp(res, "not-there") == 0;
    if (ok)
        u->now = r->target;
    if (u->result != NULL)
        gtk_label_set_text(GTK_LABEL(u->result),
                           ok ? (r->target < 0 ? P_("Switched off. No scan is offered when a disk is plugged in.")
                                               : P_("Switched on. A scan is offered the next time a disk is plugged in."))
                              : strcmp(res, "foreign") == 0
                                  ? P_("The files there are not the program's own: they were changed by hand, and are "
                                       "left as they are.")
                                  : P_("It could not be changed."));
    if (ok)
        recollect(NULL);
    disks_refresh(u);
    disks_unref(u);
    g_free(r);
}

static void disks_run(DisksUi *u, int target)
{
    if (u->apply != NULL)
        gtk_widget_set_sensitive(u->apply, FALSE);
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, FALSE);
    DisksRun *r = g_new0(DisksRun, 1);
    r->u = disks_ref(u);
    r->target = target;
    const char *id = target < 0 ? "off" : gaudit_av_again_id(target);
    const char *args[] = { "antivirus", "disks", id, NULL };
    gaudit_orchestrator_start(args, 30, FALSE, disks_line, disks_done, r);
}

static void on_disks_apply(GtkButton *b, gpointer data)
{
    (void)b;
    DisksUi *u = data;
    disks_run(u, disks_chosen(u));
}

static void on_disks_undo(GtkButton *b, gpointer data)
{
    (void)b;
    DisksUi *u = data;
    if (u->dropdown != NULL)
        gtk_drop_down_set_selected(GTK_DROP_DOWN(u->dropdown), (guint)(u->opened + 1));
    disks_run(u, u->opened);
}

static void on_disks_choice(GObject *dd, GParamSpec *ps, gpointer data)
{
    (void)dd;
    (void)ps;
    disks_refresh(data);
}

/* --- The disks never asked about (John, 2026-12-01) --------------------------
 *
 * Edited here only, never from the notification, so it never becomes
 * "always trust this disk" for one that is lent out. Disks are added from
 * those in now, each by its UUID. */

typedef struct {
    int refs;
    GtkWidget *list;     /* the group of disks on the list (weak) */
    GtkWidget *empty;    /* its row while it is empty (weak) */
    GHashTable *listed;  /* UUIDs on the list */
    GHashTable *rows;    /* UUID (lower case) -> its row on the list, while the list lives */
} ExceptUi;

static ExceptUi *except_ref(ExceptUi *u)
{
    u->refs++;
    return u;
}

static void except_unref(gpointer p)
{
    ExceptUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->list, &u->empty };
    for (gsize i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_hash_table_unref(u->listed);
    g_hash_table_unref(u->rows);
    g_free(u);
}

static void except_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

typedef struct {
    ExceptUi *u;
    int add;
    char uuid[40];
    char *label;
    GtkWidget *row;      /* the row pressed (weak) */
    GtkWidget *button;   /* its button (weak) */
    char result[16];
    long long scanned;   /* from the line the orchestrator gives back on adding */
    int how;
} ExceptRun;

static void except_run_free(ExceptRun *r)
{
    if (r->row != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->row), (gpointer *)&r->row);
    if (r->button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->button), (gpointer *)&r->button);
    except_unref(r->u);
    g_free(r->label);
    g_free(r);
}

static void except_start(ExceptUi *u, int add, const char *uuid, const char *label, GtkWidget *row,
                         GtkWidget *button);

static void on_except_button(GtkButton *b, gpointer data)
{
    ExceptUi *u = data;
    GtkWidget *row = g_object_get_data(G_OBJECT(b), "gaudit-row");
    const char *uuid = g_object_get_data(G_OBJECT(b), "gaudit-uuid");
    const char *label = g_object_get_data(G_OBJECT(b), "gaudit-label");
    int add = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(b), "gaudit-add"));
    if (uuid != NULL)
        except_start(u, add, uuid, label != NULL ? label : "", row, GTK_WIDGET(b));
}

/* --- A scan started from the page ------------------------------------------
 *
 * The same as Scan in the notification: gaudit-disks' action scan, over
 * D-Bus (org.freedesktop.Application), which starts it when it is not
 * running. It says in its own notifications how it goes, also when the
 * disk is not plugged in. */

static void scan_called(GObject *source, GAsyncResult *res, gpointer data)
{
    GtkWidget *row = data;   /* a reference */
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    GtkWidget *button = g_object_get_data(G_OBJECT(row), "gaudit-scan-button");
    if (v != NULL)
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), P_("Scan started: a notification says how it goes"));
    else {
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), P_("The scan could not be started"));
        if (button != NULL)
            gtk_widget_set_sensitive(button, TRUE);
    }
    g_object_unref(row);
}

static void on_scan_disk(GtkButton *b, gpointer data)
{
    (void)data;
    const char *uuid = g_object_get_data(G_OBJECT(b), "gaudit-uuid");
    GtkWidget *row = g_object_get_data(G_OBJECT(b), "gaudit-row");
    GApplication *app = g_application_get_default();
    GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
    if (uuid == NULL || row == NULL || bus == NULL || !gaudit_av_uuid_ok(uuid))
        return;
    gtk_widget_set_sensitive(GTK_WIDGET(b), FALSE);
    const char *name = GAUDIT_APP_ID ".Disks";
    g_autofree char *path = g_strconcat("/", name, NULL);
    g_strdelimit(path, ".", '/');
    g_strdelimit(path, "-", '_');
    GVariant *arg = g_variant_new_variant(g_variant_new_string(uuid));
    /* scan-by-hand: noted in the disk's notes as started by hand. */
    GVariant *params = g_variant_new("(s@av@a{sv})", "scan-by-hand",
                                     g_variant_new_array(G_VARIANT_TYPE_VARIANT, &arg, 1),
                                     g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
    g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                           G_DBUS_CALL_FLAGS_NONE, 10000, NULL, scan_called, g_object_ref(row));
}

/* "LABEL (UUID)", or the UUID alone when it has no name. */
static char *except_title(const char *uuid, const char *label)
{
    /* TRANSLATORS: a disk: its volume name, then its UUID in parentheses. */
    return label != NULL && label[0] != '\0' ? g_strdup_printf(P_("%s (%s)"), label, uuid) : g_strdup(uuid);
}

/* When it was last scanned, and how that scan was started (John,
 * 2026-12-01): by hand, from Scan Now here; when plugged in, from the
 * question; not known for a scan before this was noted. */
static char *except_scanned(long long scanned, int how)
{
    if (scanned <= 0)
        return g_strdup(P_("Not scanned yet"));
    g_autoptr(GDateTime) dt = g_date_time_new_from_unix_local(scanned);
    g_autofree char *when = dt != NULL ? g_date_time_format(dt, "%x, %H:%M") : NULL;
    if (when == NULL)
        return g_strdup(P_("Not scanned yet"));
    /* TRANSLATORS: %s is a date and time. */
    return how == 1   ? g_strdup_printf(P_("Scanned by hand, %s"), when)
           : how == 2 ? g_strdup_printf(P_("Scanned when plugged in, %s"), when)
                      : g_strdup_printf(P_("Scanned %s"), when);
}

static GtkWidget *row_button(GtkWidget *row, const char *icon, const char *tip, const char *uuid, const char *label)
{
    GtkWidget *b = gtk_button_new_from_icon_name(icon);
    gtk_widget_add_css_class(b, "flat");
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(b, tip);
    gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    g_object_set_data(G_OBJECT(b), "gaudit-row", row);
    g_object_set_data_full(G_OBJECT(b), "gaudit-uuid", g_strdup(uuid), g_free);
    g_object_set_data_full(G_OBJECT(b), "gaudit-label", g_strdup(label), g_free);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), b);
    return b;
}

/* A row for a disk, its title and subtitle plain text. On the list: a
 * button that scans it now and one that takes it off; plugged in now: one
 * that adds it. */
static GtkWidget *except_row(ExceptUi *u, const char *uuid, const char *label, long long scanned, int how, int add)
{
    AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    g_autofree char *title = except_title(uuid, label);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    g_autofree char *sub = add ? g_strdup(P_("Plugged in now")) : except_scanned(scanned, how);
    adw_action_row_set_subtitle(row, sub);
    if (!add) {
        GtkWidget *scan = row_button(GTK_WIDGET(row), "gaudit-reload-symbolic", P_("Scan Now"), uuid, label);
        g_signal_connect(scan, "clicked", G_CALLBACK(on_scan_disk), NULL);
        g_object_set_data(G_OBJECT(row), "gaudit-scan-button", scan);
    }
    /* An x, not a bin: the disk leaves the list, nothing is deleted. */
    GtkWidget *b = row_button(GTK_WIDGET(row), add ? "list-add-symbolic" : "gaudit-remove-symbolic",
                              add ? P_("Never Ask About This Disk") : P_("Remove from the List"), uuid, label);
    g_object_set_data(G_OBJECT(b), "gaudit-add", GINT_TO_POINTER(add));
    g_signal_connect_data(b, "clicked", G_CALLBACK(on_except_button), except_ref(u),
                          (GClosureNotify)(void (*)(void))except_unref, 0);
    return GTK_WIDGET(row);
}

static void except_empty(ExceptUi *u)
{
    if (u->list == NULL)
        return;
    if (g_hash_table_size(u->listed) == 0 && u->empty == NULL) {
        AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), P_("No disk is on the list"));
        adw_action_row_set_subtitle(row, P_("Only the disks inside the computer are never asked about."));
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(u->list), GTK_WIDGET(row));
        except_weak(&u->empty, GTK_WIDGET(row));
    } else if (g_hash_table_size(u->listed) > 0 && u->empty != NULL) {
        adw_preferences_group_remove(ADW_PREFERENCES_GROUP(u->list), u->empty);
    }
}

static void except_add_listed(ExceptUi *u, const char *uuid, const char *label, long long scanned, int how)
{
    g_hash_table_add(u->listed, g_ascii_strdown(uuid, -1));
    if (u->list != NULL) {
        GtkWidget *row = except_row(u, uuid, label, scanned, how, 0);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(u->list), row);
        g_hash_table_insert(u->rows, g_ascii_strdown(uuid, -1), row);
    }
    except_empty(u);
}

static gboolean except_line(const char *line, gpointer data)
{
    ExceptRun *r = data;
    long long scanned;
    int how;
    if (gaudit_av_parse_except(line, NULL, NULL, &scanned, &how) == 0) {
        r->scanned = scanned;
        r->how = how;
        return TRUE;
    }
    const char *p = strstr(line, "(av-except-done (result \"");
    if (p == NULL)
        return FALSE;
    p += strlen("(av-except-done (result \"");
    size_t n = strcspn(p, "\"");
    if (n >= sizeof r->result)
        return FALSE;
    memcpy(r->result, p, n);
    r->result[n] = '\0';
    return TRUE;
}

static void except_done(gboolean broken, gpointer data)
{
    ExceptRun *r = data;
    ExceptUi *u = r->u;
    gboolean ok = !broken && (strcmp(r->result, "ok") == 0 || strcmp(r->result, "unchanged") == 0);
    if (!ok) {
        if (r->button != NULL) {
            gtk_widget_set_sensitive(r->button, TRUE);
            gtk_widget_set_tooltip_text(r->button, P_("It could not be changed."));
        }
    } else if (r->add) {
        /* Out of the dialog, into the list. */
        GtkWidget *group = r->row != NULL ? gtk_widget_get_ancestor(r->row, ADW_TYPE_PREFERENCES_GROUP) : NULL;
        if (group != NULL)
            adw_preferences_group_remove(ADW_PREFERENCES_GROUP(group), r->row);
        g_autofree char *key = g_ascii_strdown(r->uuid, -1);
        if (!g_hash_table_contains(u->listed, key))
            except_add_listed(u, r->uuid, r->label, r->scanned, r->how);
    } else {
        g_autofree char *key = g_ascii_strdown(r->uuid, -1);
        g_hash_table_remove(u->listed, key);
        g_hash_table_remove(u->rows, key);
        if (r->row != NULL && u->list != NULL)
            adw_preferences_group_remove(ADW_PREFERENCES_GROUP(u->list), r->row);
        except_empty(u);
    }
    if (ok && strcmp(r->result, "ok") == 0)
        recollect(NULL);
    except_run_free(r);
}

static void except_start(ExceptUi *u, int add, const char *uuid, const char *label, GtkWidget *row,
                         GtkWidget *button)
{
    if (!gaudit_av_uuid_ok(uuid) || !gaudit_av_label_ok(label))
        return;
    gtk_widget_set_sensitive(button, FALSE);
    ExceptRun *r = g_new0(ExceptRun, 1);
    r->u = except_ref(u);
    r->add = add;
    g_strlcpy(r->uuid, uuid, sizeof r->uuid);
    r->label = g_strdup(label);
    r->row = row;
    g_object_add_weak_pointer(G_OBJECT(row), (gpointer *)&r->row);
    r->button = button;
    g_object_add_weak_pointer(G_OBJECT(button), (gpointer *)&r->button);
    const char *args[] = { "antivirus", "except", add ? "add" : "remove", r->uuid,
                           add && r->label[0] != '\0' ? r->label : NULL, NULL };
    gaudit_orchestrator_start(args, 30, FALSE, except_line, except_done, r);
}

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

/* --- Adding a disk: a dialog built anew each time it opens -----------------
 *
 * Opened by the + in the group's header (John, 2026-12-01). It looks for
 * the disks plugged in each time, since the user may have changed what is
 * plugged in, and lists those not on the list; there may be more than
 * one, some plugged in for good. It stays open, so more can be added. */

typedef struct {
    ExceptUi *u;
    GPtrArray *lines;
    GtkWidget *group;    /* the dialog's group (weak) */
    GtkWidget *waiting;  /* its row while it looks (weak) */
} LookRun;

static gboolean look_line(const char *line, gpointer data)
{
    LookRun *r = data;
    if (r->lines->len >= 32 || !g_str_has_prefix(line, "(xs-disk"))
        return FALSE;
    g_ptr_array_add(r->lines, g_strdup(line));
    return TRUE;
}

static void look_done(gboolean broken, gpointer data)
{
    LookRun *r = data;
    ExceptUi *u = r->u;
    if (r->group != NULL) {
        AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(r->group);
        if (r->waiting != NULL)
            adw_preferences_group_remove(group, r->waiting);
        guint added = 0;
        for (guint i = 0; !broken && i < r->lines->len; i++) {
            const char *l = g_ptr_array_index(r->lines, i);
            if (!g_str_has_prefix(l, "(xs-disk "))
                continue;
            g_autofree char *uuid = line_field(l, "uuid");
            g_autofree char *label = line_field(l, "label");
            if (uuid == NULL || !gaudit_av_uuid_ok(uuid))
                continue;
            g_autofree char *key = g_ascii_strdown(uuid, -1);
            if (g_hash_table_contains(u->listed, key))
                continue;
            /* No volume name: named by the device's own size (John,
             * 2026-12-01); a label the list cannot keep is left out,
             * never the disk. */
            char by_size[32] = "";
            if (label == NULL || label[0] == '\0')
                gaudit_av_size_name(line_number(l, "device-size"), by_size, sizeof by_size);
            const char *keep = label != NULL && label[0] != '\0' ? (gaudit_av_label_ok(label) ? label : "") : by_size;
            adw_preferences_group_add(group, except_row(u, uuid, keep, 0, 0, 1));
            added++;
        }
        if (added == 0) {
            AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),
                                          broken ? P_("The disks could not be listed")
                                                 : P_("No other disk is plugged in"));
            adw_action_row_set_subtitle(row, P_("Plug the disk in, wait until Files shows it, and open this again."));
            adw_preferences_group_add(group, GTK_WIDGET(row));
        }
    }
    if (r->group != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->group), (gpointer *)&r->group);
    if (r->waiting != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->waiting), (gpointer *)&r->waiting);
    g_ptr_array_unref(r->lines);
    except_unref(u);
    g_free(r);
}

static void on_add_disk(GtkButton *b, gpointer data)
{
    ExceptUi *u = data;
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
    AdwActionRow *waiting = ADW_ACTION_ROW(adw_action_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(waiting), P_("Looking for disks…"));
    adw_action_row_add_suffix(waiting, adw_spinner_new());
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), GTK_WIDGET(waiting));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(group));
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    adw_dialog_set_child(dialog, view);

    LookRun *r = g_new0(LookRun, 1);
    r->u = except_ref(u);
    r->lines = g_ptr_array_new_with_free_func(g_free);
    r->group = group;
    g_object_add_weak_pointer(G_OBJECT(group), (gpointer *)&r->group);
    r->waiting = GTK_WIDGET(waiting);
    g_object_add_weak_pointer(G_OBJECT(waiting), (gpointer *)&r->waiting);
    adw_dialog_present(dialog, GTK_WIDGET(b));
    const char *args[] = { "extstore", "disks", NULL };
    gaudit_orchestrator_start(args, 30, FALSE, look_line, look_done, r);
}

/* --- Following the scans while the page is open (John, 2026-12-01) ---------
 *
 * When a scan finishes, gaudit-disks writes the disk's note,
 * ~/.local/state/gaudit/disk-scan/<uuid>; the page watches that folder
 * while it is open, and then collects anew, so each row says when it was
 * last scanned without leaving the page. The progress notes, written
 * while a scan goes on, are passed over. */

typedef struct {
    ExceptUi *u;
    GFileMonitor *monitor;
    guint timeout;
} Follow;

static void follow_free(gpointer p)
{
    Follow *f = p;
    if (f->timeout != 0)
        g_source_remove(f->timeout);
    if (f->monitor != NULL) {
        g_file_monitor_cancel(f->monitor);
        g_object_unref(f->monitor);
    }
    except_unref(f->u);
    g_free(f);
}

typedef struct {
    ExceptUi *u;
} Refresh;

static gboolean refresh_line(const char *line, gpointer data)
{
    Refresh *r = data;
    ExceptUi *u = r->u;
    char uuid[40], name[128];
    long long scanned;
    int how;
    if (gaudit_av_parse_except(line, uuid, name, &scanned, &how) != 0)
        return TRUE;   /* the collection's other lines: not this page's */
    if (u->list == NULL)
        return TRUE;
    g_autofree char *key = g_ascii_strdown(uuid, -1);
    GtkWidget *row = g_hash_table_lookup(u->rows, key);
    if (row == NULL)
        return TRUE;
    g_autofree char *title = except_title(uuid, name);
    g_autofree char *sub = except_scanned(scanned, how);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);
    GtkWidget *scan = g_object_get_data(G_OBJECT(row), "gaudit-scan-button");
    if (scan != NULL)
        gtk_widget_set_sensitive(scan, TRUE);
    return TRUE;
}

static void refresh_done(gboolean broken, gpointer data)
{
    (void)broken;
    Refresh *r = data;
    except_unref(r->u);
    g_free(r);
}

static gboolean follow_fire(gpointer data)
{
    Follow *f = data;
    f->timeout = 0;
    Refresh *r = g_new0(Refresh, 1);
    r->u = except_ref(f->u);
    const char *args[] = { "antivirus", "quick", NULL };
    gaudit_orchestrator_start(args, 60, FALSE, refresh_line, refresh_done, r);
    recollect(NULL);   /* and the report, from the same */
    return G_SOURCE_REMOVE;
}

static void on_notes_changed(GFileMonitor *m, GFile *file, GFile *other, GFileMonitorEvent ev, gpointer data)
{
    (void)m;
    (void)other;
    Follow *f = data;
    if (ev != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT && ev != G_FILE_MONITOR_EVENT_CREATED
        && ev != G_FILE_MONITOR_EVENT_RENAMED && ev != G_FILE_MONITOR_EVENT_MOVED_IN)
        return;
    g_autofree char *base = g_file_get_basename(ev == G_FILE_MONITOR_EVENT_RENAMED && other != NULL ? other : file);
    /* Only a disk's finished note, <uuid>: never .progress or .asked. */
    if (base == NULL || !gaudit_av_uuid_ok(base))
        return;
    if (f->timeout == 0)
        f->timeout = g_timeout_add_seconds(1, follow_fire, f);
}

static void except_follow(ExceptUi *u, GtkWidget *page)
{
    const char *home = g_get_home_dir();
    if (home == NULL)
        return;
    g_autofree char *dir = g_build_filename(home, ".local", "state", "gaudit", "disk-scan", NULL);
    g_autoptr(GFile) file = g_file_new_for_path(dir);
    GFileMonitor *monitor = g_file_monitor_directory(file, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (monitor == NULL)
        return;
    Follow *f = g_new0(Follow, 1);
    f->u = except_ref(u);
    f->monitor = monitor;
    g_signal_connect(monitor, "changed", G_CALLBACK(on_notes_changed), f);
    g_object_set_data_full(G_OBJECT(page), "gaudit-except-follow", f, follow_free);
}

static void except_groups(GtkWidget *box, GtkWidget *page, GPtrArray *lines)
{
    ExceptUi *u = g_new0(ExceptUi, 1);
    u->refs = 1;
    u->listed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    u->rows = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    GtkWidget *list = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(list), P_("Never Asked About"));
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(list),
        P_("Besides the disks inside the computer, those that never leave it. A disk that is lent "
           "out, or taken elsewhere, does not belong here: it may come back with more on it."));
    GtkWidget *add = gtk_button_new_from_icon_name("list-add-symbolic");
    gtk_widget_add_css_class(add, "flat");
    gtk_widget_set_valign(add, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(add, P_("Add a Disk"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(add), GTK_ACCESSIBLE_PROPERTY_LABEL, P_("Add a Disk"), -1);
    g_signal_connect_data(add, "clicked", G_CALLBACK(on_add_disk), except_ref(u),
                          (GClosureNotify)(void (*)(void))except_unref, 0);
    adw_preferences_group_set_header_suffix(ADW_PREFERENCES_GROUP(list), add);
    gtk_widget_set_margin_top(list, 12);
    gtk_box_append(GTK_BOX(box), list);
    except_weak(&u->list, list);
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        char uuid[40], name[128];
        long long scanned;
        int how;
        if (gaudit_av_parse_except(g_ptr_array_index(lines, i), uuid, name, &scanned, &how) != 0)
            continue;
        g_autofree char *key = g_ascii_strdown(uuid, -1);
        if (!g_hash_table_contains(u->listed, key))
            except_add_listed(u, uuid, name, scanned, how);
    }
    except_empty(u);
    except_follow(u, page);
    g_object_set_data_full(G_OBJECT(page), "gaudit-except-ui", u, except_unref);
}

static AdwNavigationPage *disks_page(int state, int again, GPtrArray *lines)
{
    AdwNavigationPage *page = gaudit_fix_page_new(
        P_("Scanning User-Mounted Disks"),
        P_("A disk or USB stick that has been elsewhere, lent out or brought by someone, may come back with more on it "
           "than you put there."),
        P_("Switched on, the program asks whether to scan a disk when it is plugged in, unless it was scanned within the "
           "time chosen below, and scans only if you say so. The disks inside the computer are never asked about. "
           "Nothing runs between times: the system tells the program when a disk is plugged in."),
        NULL,
        state == 3 ? P_("Its files were changed by hand, so the program leaves them as they are.") : NULL,
        NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL || state == 3)
        return page;
    DisksUi *u = g_new0(DisksUi, 1);
    u->refs = 1;
    u->opened = u->now = state == 1 ? again : -1;
    const char *items[] = { P_("Off"), P_("Again after an hour"), P_("Again after 4 hours"),
                            P_("Again after 8 hours"), P_("Again after a day"), P_("Again after 4 days"),
                            P_("Again after a week"), NULL };
    GtkWidget *dd = gtk_drop_down_new_from_strings(items);
    gtk_widget_set_halign(dd, GTK_ALIGN_START);
    /* Off: a day suggested (John, 2026-12-01), so Apply switches it on
     * with it; on: the limit in place. */
    gtk_drop_down_set_selected(GTK_DROP_DOWN(dd), (guint)((u->opened < 0 ? GAUDIT_AV_AGAIN_1D : u->opened) + 1));
    gtk_box_append(GTK_BOX(box), dd);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, P_("Restore What the Page Opened With"));
    GtkWidget *spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    GtkWidget *apply = gaudit_action_button_new(P_("Apply"), FALSE, TRUE);
    g_signal_connect_data(apply, "clicked", G_CALLBACK(on_disks_apply), disks_ref(u),
                          (GClosureNotify)(void (*)(void))disks_unref, 0);
    g_signal_connect_data(undo, "clicked", G_CALLBACK(on_disks_undo), disks_ref(u),
                          (GClosureNotify)(void (*)(void))disks_unref, 0);
    g_signal_connect_data(dd, "notify::selected", G_CALLBACK(on_disks_choice), disks_ref(u),
                          (GClosureNotify)(void (*)(void))disks_unref, 0);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), spacer);
    gtk_box_append(GTK_BOX(row), apply);
    gtk_box_append(GTK_BOX(box), row);
    GtkWidget *result = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(result), TRUE);
    gtk_label_set_xalign(GTK_LABEL(result), 0.0f);
    gtk_box_append(GTK_BOX(box), result);
    disks_weak(&u->dropdown, dd);
    disks_weak(&u->apply, apply);
    disks_weak(&u->undo, undo);
    disks_weak(&u->result, result);
    disks_refresh(u);
    g_object_set_data_full(G_OBJECT(page), "gaudit-disks-ui", u, disks_unref);
    except_groups(box, GTK_WIDGET(page), lines);
    return page;
}

AdwNavigationPage *gaudit_antivirus_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    if (strcmp(fix_id, "disks") == 0) {
        int state, again;
        return gaudit_av_parse_disks(g_ptr_array_index(lines, item), &state, &again) == 0 ? disks_page(state, again, lines)
                                                                                           : NULL;
    }
    if (strcmp(fix_id, "file") == 0) {
        gaudit_av_found f;
        return gaudit_av_parse_found(g_ptr_array_index(lines, item), &f) == 0 ? file_page(&f) : NULL;
    }
    gaudit_av_clamav c;
    if (gaudit_av_parse_clamav(g_ptr_array_index(lines, item), &c) != 0)
        return NULL;
    if (strcmp(fix_id, "choose") == 0) {
        const GauditCategory *av = gaudit_category_for_probe("status.antivirus");
        return av != NULL ? gaudit_category_page_new(av, gaudit_pkg_backend_default()) : NULL;
    }
    if (strcmp(fix_id, "freshclam") == 0 && c.installed)
        return freshclam_page(&c);
    if (strcmp(fix_id, "gui") == 0 && c.installed)
        return gui_page();
    if (strcmp(fix_id, "scan") == 0 && c.installed)
        return scan_page(&c);
    if (strcmp(fix_id, "daemon") == 0 && c.installed && c.daemon != 2)
        return daemon_page(&c);
    /* Also with ClamAV gone: its schedule left, to be switched off. */
    if (strcmp(fix_id, "own") == 0 && (c.installed || c.own == 1))
        return own_page(&c);
    if (strcmp(fix_id, "found") == 0 && c.last == 1 && c.infected > 0)
        return found_page(&c);
    return NULL;
}

/* --- Set Up, until it is set up and works (John, 2026-11-29) ----------------
 *
 * Set up and working: ClamAV installed, its signatures kept up to date,
 * and a scan on a schedule. Until then Set Up shows what is left: ClamAV
 * installed and freshclam switched on, then a graphical program to set up
 * a scheduled scan in, ClamUI first (kept up; ClamTk has not been for
 * years), or none, and then the program's own scan. What is installed is
 * chosen already, and its step left out. On Debian and Ubuntu each step
 * runs through the helper; elsewhere, and for a Flatpak, its command is to
 * copy. */

typedef struct {
    AvStep steps[3];
    GauditFixStep fix[4];
    char shown[4][256];
    const char *titles[4][1];
    gsize n_product;
    GauditSetupOption fronts[3];
    GauditSetupChoice choice;
    gaudit_av_clamav c;
} AvSetup;

/* A step to copy only: the backend's own install command for capability. */
static gboolean copy_step(AvSetup *a, int k, const char *capability)
{
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    const gaudit_capability *cap = pkg != NULL && pkg->capability != NULL ? pkg->capability(capability) : NULL;
    if (cap == NULL || cap->packages == NULL || cap->packages[0] == NULL || pkg->manual_install_command == NULL)
        return FALSE;
    g_autofree char *names = g_strjoinv(" ", (char **)cap->packages);
    g_snprintf(a->shown[k], sizeof a->shown[k], "%s %s", pkg->manual_install_command, names);
    a->fix[k] = (GauditFixStep){ a->shown[k], NULL, NULL, NULL };
    return TRUE;
}

static AdwNavigationPage *open_own(gpointer data)
{
    return own_page(&((AvSetup *)data)->c);
}

/* Set up and working. */
static gboolean av_working(const gaudit_av_clamav *c)
{
    return c->installed && strcmp(c->updater, "none") != 0 && (c->own == 1 || c->scans > 0);
}

const char *const gaudit_antivirus_setup_fixes[] = { "choose", "freshclam", "gui", "scan", "own", NULL };

GtkWidget *gaudit_antivirus_setup(GPtrArray *lines)
{
    gaudit_av_clamav c;
    gboolean found = FALSE;
    for (guint i = 0; lines != NULL && i < lines->len && !found; i++)
        found = gaudit_av_parse_clamav(g_ptr_array_index(lines, i), &c) == 0;
    if (!found || av_working(&c))
        return NULL;
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    gboolean debian = pkg != NULL && g_strcmp0(pkg->name, "debian") == 0;
    AvSetup *a = g_new0(AvSetup, 1);
    a->c = c;
    gsize n = 0;
    /* ClamAV itself, and its signatures kept up to date. */
    if (!c.installed) {
        if (debian && av_step(&a->steps[0], "install-clamav")) {
            a->steps[0].explain[0] = P_("clamav: the scanner; clamav-freshclam: what fetches new virus "
                                        "signatures, switched on by its package, now and at every start.");
            a->fix[n] = a->steps[0].step;
        } else if (!copy_step(a, (int)n, "clamav")) {
            g_free(a);
            return NULL;
        }
        a->titles[n++][0] = P_("Install ClamAV");
    } else if (strcmp(c.updater, "none") == 0) {
        if (debian && av_step(&a->steps[0], "freshclam-enable"))
            a->fix[n] = a->steps[0].step;
        else {
            g_snprintf(a->shown[n], sizeof a->shown[n], "sudo systemctl enable --now clamav-freshclam.service");
            a->fix[n] = (GauditFixStep){ a->shown[n], NULL, NULL, NULL };
        }
        a->titles[n++][0] = P_("Keep the signatures up to date");
    }
    a->n_product = n;
    gboolean scheduled = c.own == 1 || c.scans > 0;
    /* The graphical programs, ClamUI first, or none. */
    gsize nf = 0, pick = 0;
    gsize k = n;
    GauditFixStep *clamui = NULL;
    if (!c.clamui) {
        g_snprintf(a->shown[k], sizeof a->shown[k], "flatpak install flathub io.github.linx_systems.ClamUI");
        a->fix[k] = (GauditFixStep){ a->shown[k], NULL, NULL, NULL };
        a->titles[k][0] = P_("Install ClamUI");
        clamui = &a->fix[k++];
    }
    a->fronts[nf++] = (GauditSetupOption){
        .title = "ClamUI",
        .about = P_("Scans files and folders and sets up scheduled scans. It is a Flatpak from "
                    "Flathub, which keeps it up to date. It is being rewritten and is under "
                    "active development."),
        .steps = clamui, .step_titles = clamui != NULL ? a->titles[clamui - a->fix] : NULL,
        .n_steps = clamui != NULL ? 1 : 0,
        .then = scheduled ? NULL : P_("Set up a scheduled scan in ClamUI") };
    GauditFixStep *clamtk = NULL;
    gboolean have_clamtk = c.clamtk;
    if (!c.clamtk && (debian ? av_step(&a->steps[1], "install-clamtk") : copy_step(a, (int)k, "clamtk"))) {
        if (debian)
            a->fix[k] = a->steps[1].step;
        a->titles[k][0] = P_("Install ClamTk");
        clamtk = &a->fix[k++];
        have_clamtk = TRUE;
    }
    if (have_clamtk) {
        if (c.clamtk)
            pick = nf;
        a->fronts[nf++] = (GauditSetupOption){
            .title = "ClamTk",
            .about = P_("Scans files and folders and sets up a scan at a time each day. It comes "
                        "from the software sources, so the system keeps it up to date. It has not "
                        "been maintained for years."),
            .steps = clamtk, .step_titles = clamtk != NULL ? a->titles[clamtk - a->fix] : NULL,
            .n_steps = clamtk != NULL ? 1 : 0,
            .then = scheduled ? NULL : P_("Set up a scheduled scan in ClamTk's Scheduler") };
    }
    if (c.clamui)
        pick = 0;
    else if (!c.clamtk && c.own != 0)
        pick = nf;  /* the program's own scan is there */
    a->fronts[nf++] = (GauditSetupOption){
        .title = P_("No graphical program"),
        .about = P_("ClamAV is used with commands. The program can scan your home folder itself, on a "
                    "schedule, with nothing else installed."),
        .open_label = scheduled || !c.installed ? NULL : P_("Set Up the Program's Own Scan"),
        .open = scheduled || !c.installed ? NULL : open_own, .open_data = a,
        .then = !c.installed ? P_("Set up the program's own scan, from here once ClamAV is installed")
                             : NULL };
    a->choice = (GauditSetupChoice){
        { .title = "ClamAV",
          .about = P_("An open-source virus scanner that the distributions ship, so the system keeps it up to "
                      "date. It finds known malware by its signatures, which freshclam fetches several times a "
                      "day, also malware for other systems in files you pass on. It finds only what it knows: "
                      "nothing is a guarantee. Scanning loads the signatures, about 1 GB of memory, while it "
                      "runs."),
          .steps = n > 0 ? a->fix : NULL, .step_titles = n > 0 ? a->titles[0] : NULL, .n_steps = n },
        a->fronts, nf, (guint)pick };
    return gaudit_setup_new(c.installed
                                ? P_("ClamAV is installed, but not yet set up to work by itself. The steps below "
                                     "are what is left.")
                                : P_("No antivirus program was found. ClamAV can be set up here, and a graphical "
                                     "program for it, if you want one."),
                            &a->choice, 1, 0, a, g_free);
}

/* Scan Now (John, 2026-11-29): when the program's own scan is set up and no
 * graphical program is there to scan with, it can be started at once. */
GtkWidget *gaudit_antivirus_actions(GPtrArray *lines)
{
    gaudit_av_clamav c;
    gboolean found = FALSE;
    for (guint i = 0; lines != NULL && i < lines->len && !found; i++)
        found = gaudit_av_parse_clamav(g_ptr_array_index(lines, i), &c) == 0;
    if (!found || !c.installed || (c.own != 1 && c.own != 2) || c.clamui || c.clamtk)
        return NULL;
    static const char *const args[] = { "antivirus", "scan-now", NULL };
    return gaudit_run_now_button_new(P_("Scan Now"), args,
                                     P_("The scan has started. It goes on by itself; check again later to see "
                                        "what it found."));
}
