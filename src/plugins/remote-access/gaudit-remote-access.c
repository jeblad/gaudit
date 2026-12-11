/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n-lib.h>
#include <string.h>

#include "gaudit-lock-page.h"
#include "gaudit-remote-access.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "remote-access.h"
#include "ssh-brake.h"

/* The plugin's own texts. */
#define P_(s) g_dgettext(GAUDIT_REMOTE_ACCESS_DOMAIN, s)

gboolean gaudit_remote_access_line(const char *line, gboolean *last)
{
    *last = gaudit_ra_parse_end(line, NULL) == 0;
    return *last || gaudit_ra_parse_desktop(line, NULL) == 0 || gaudit_ra_parse_lock(line, NULL) == 0
           || gaudit_ra_parse_ssh(line, NULL) == 0 || gaudit_ra_parse_ssh_keys(line, NULL) == 0;
}

/* --- Locked until needed (John, 2026-11-21) ----------------------------------
 *
 * The shared page (gaudit-lock-page.c), with this plugin's texts. Remote
 * Desktop is the user's own, by the orchestrator, no password; Remote
 * Login the system's, through the helper and the switch. */

static AdwNavigationPage *lock_page(GPtrArray *lines, guint item)
{
    gaudit_ra_lock l;
    if (lines == NULL || item >= lines->len || gaudit_ra_parse_lock(g_ptr_array_index(lines, item), &l) != 0
        || l.locked == 2)
        return NULL;
    gboolean locked = l.locked == 1;
    gboolean login = strcmp(l.id, "remote-login") == 0;
    const char *what =
        !login ? (locked ? P_("Remote Desktop shares the session you are already logged in to. It is "
                              "locked: nothing can start it, not Settings nor another program, so no one "
                              "can see or control this desktop from elsewhere.")
                         : P_("Remote Desktop shares the session you are already logged in to. "
                              "Another computer sees what is on your screen. Where it is allowed, "
                              "it also controls it as you, with everything you are logged in to."))
               : (locked ? P_("Remote Login makes a new session for whoever logs in from the network. It "
                              "is locked: no one can log in to this computer that way.")
                         : P_("Remote Login makes a new session for whoever logs in from the network: "
                              "someone gives a user name and password, and gets a desktop of their own "
                              "on this computer, one that does not show on your screen. This program is "
                              "for the computer in front of you, not one run from elsewhere."));
    const char *how =
        locked ? P_("Unlocking lets Settings and other programs start it again; it starts nothing by "
                    "itself.")
               : P_("Locking it until you have a clear need for it is recommended: it is then "
                    "stopped, and nothing can start it, until it is unlocked here. Nothing else is "
                    "changed.");
    const char *note =
        login ? P_("It is the system's service, so the switch in the header bar asks for the "
                   "administrator password.")
              : P_("The program runs systemctl --user for this service only, as you and with no "
                   "password. It also stops the service if it was started some other way. Run by "
                   "hand, its program can still be started.");
    GauditLockSpec spec = {
        .task_id = "core.remote-access", .locked = locked, .unit = "gnome-remote-desktop.service",
        .helper_lock = login ? "run service-lock gnome-remote-desktop.service" : NULL,
        .helper_unlock = login ? "run service-unlock gnome-remote-desktop.service" : NULL,
        .mode = "remote", .id = l.id,
        .title = login ? P_("Lock Remote Login") : P_("Lock Remote Desktop"),
        .what = what, .how = how, .note = note,
    };
    return gaudit_lock_page_new(&spec);
}

/* --- Slowing repeated SSH logins (John, 2026-12-05) ---------------------------
 *
 * A fixed profile of the program's own, written as a drop-in for the SSH
 * server through the helper (so the switch in the header bar asks for the
 * password), with Undo. Only where the server has PerSourcePenalties
 * (OpenSSH 9.8); an older one would refuse the file. */

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static void recollect(void)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.remote-access");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

/* The dropdown's choices: Off (the program's file taken away), then the profiles. */
#define CHOICE_OFF 0

typedef struct {
    int refs;
    int open_profile;   /* the profile in place when the page opened, -1 none */
    int now;            /* the profile in place now, as the page made it */
    int target;         /* the profile being applied, -1 off */
    gboolean undoing, did_apply;
    GtkWidget *box, *last, *undo, *act, *combo, *text;  /* weak */
} BrakeUi;

static void brake_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void brake_unref(gpointer p)
{
    BrakeUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->box, &u->last, &u->undo, &u->act, &u->combo, &u->text };
    for (size_t i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_free(u);
}

static void brake_say(BrakeUi *u, const char *text)
{
    if (u->box == NULL || u->last == NULL)
        return;
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_insert_child_after(GTK_BOX(u->box), l, u->last);
    g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    brake_weak(&u->last, l);
}

static int brake_chosen(BrakeUi *u)
{
    guint i = u->combo != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->combo)) : CHOICE_OFF;
    return i == CHOICE_OFF || i == GTK_INVALID_LIST_POSITION ? -1 : (int)i - 1;
}

static void brake_buttons(BrakeUi *u, gboolean busy)
{
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, !busy && u->now != brake_chosen(u));
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, !busy && u->did_apply);
    if (u->combo != NULL)
        gtk_widget_set_sensitive(u->combo, !busy);
}

static void brake_show(BrakeUi *u)
{
    if (u->text == NULL)
        return;
    int p = brake_chosen(u);
    if (p < 0)
        gtk_label_set_text(GTK_LABEL(u->text),
                           u->now >= 0 ? P_("Removed: the program's file, shown above. Nothing else is changed.")
                                       : P_("Nothing is written: there is no file of the program's to remove."));
    else
        gtk_label_set_text(GTK_LABEL(u->text), gaudit_ssh_brake_text(p));
}

static void on_brake_choice(GObject *combo, GParamSpec *pspec, gpointer data)
{
    (void)combo;
    (void)pspec;
    BrakeUi *u = data;
    brake_show(u);
    brake_buttons(u, FALSE);
}

static const char *brake_result_text(const char *r)
{
    if (strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0)
        return P_("The setting is in place, and the server has been asked to read it. People already logged in "
                  "stay logged in.");
    if (strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0)
        return P_("The program's setting is removed, and the server has been asked to read its settings again.");
    if (strcmp(r, "foreign") == 0)
        return P_("A file of the same name is there that the program did not write, so nothing was changed.");
    if (strcmp(r, "edited") == 0)
        return P_("The program's file has been changed since it wrote it, so nothing was changed.");
    if (strcmp(r, "precondition") == 0)
        return P_("The version of the SSH server is too old or not known, so nothing was written.");
    if (strcmp(r, "unsafe") == 0)
        return P_("A folder on the way is missing or not the administrator's alone, so nothing was written.");
    return P_("It did not work, and nothing was changed.");
}

static void brake_finish(BrakeUi *u, gboolean ok)
{
    u->did_apply = u->now != u->open_profile;
    if (ok && u->undoing && u->combo != NULL)
        adw_combo_row_set_selected(ADW_COMBO_ROW(u->combo),
                                   u->open_profile >= 0 ? (guint)u->open_profile + 1 : CHOICE_OFF);
    recollect();
    brake_show(u);
    brake_buttons(u, FALSE);
    brake_unref(u);
}

static void on_brake_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    BrakeUi *u = data;
    gboolean ok = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF;
    const char *r = ok ? result->conf.result : "error";
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        brake_say(u, P_("Nothing was changed, since the administrator password was not given."));
    else
        brake_say(u, brake_result_text(r));
    gboolean good = ok && (strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0
                           || strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0);
    if (good)
        u->now = u->undoing ? u->open_profile : u->target;
    brake_finish(u, good);
}

static void brake_run(BrakeUi *u, gboolean undoing)
{
    u->undoing = undoing;
    u->target = brake_chosen(u);
    u->refs++;
    brake_buttons(u, TRUE);
    int p = undoing ? u->open_profile : u->target;
    if (!gaudit_session_elevated())
        brake_say(u, P_("Waiting for administrator rights. Use the switch in the header bar; the program then "
                        "goes on by itself."));
    g_autofree char *cmd = g_strdup_printf("run ssh-brake-%s", p < 0 ? "off" : gaudit_ssh_brake_id(p));
    if (!gaudit_session_run(cmd, NULL, on_brake_done, u)) {
        brake_say(u, brake_result_text("error"));
        brake_finish(u, FALSE);
    }
}

static void on_brake_act(GtkButton *b, gpointer data)
{
    (void)b;
    brake_run(data, FALSE);
}

static void on_brake_undo(GtkButton *b, gpointer data)
{
    (void)b;
    brake_run(data, TRUE);
}

static AdwNavigationPage *brake_page(GPtrArray *lines, guint item)
{
    gaudit_ra_ssh s;
    if (lines == NULL || item >= lines->len || gaudit_ra_parse_ssh(g_ptr_array_index(lines, item), &s) != 0)
        return NULL;
    const char *title = P_("Slow Down Repeated SSH Logins");
    if (s.version < GAUDIT_SSH_BRAKE_MIN_VERSION) {
        /* An older server refuses the setting and may not start: nothing to offer. */
        const char *problem =
            s.version == 0
                ? P_("The program could not tell which version of the SSH server is installed, so it does not "
                     "know whether the server refuses an address that keeps failing.")
                : P_("This SSH server does not refuse an address that keeps failing. That came in OpenSSH 9.8, "
                     "and this one is older.");
        const char *how =
            P_("The program does not write the setting here: an older server refuses it, and may then not "
               "start. Updating the SSH server is the way. Another program, such as fail2ban, can also do it; "
               "the program does not set that up. Letting only keys in, with passwords switched off, leaves "
               "nothing to guess.");
        return gaudit_fix_page_new(title, problem, how, NULL, NULL, NULL, NULL, NULL, NULL);
    }
    const char *problem =
        s.own >= 0 ? P_("The SSH server makes a computer wait after it has failed to log in several times, as the "
                        "program has set it up.")
        : s.penalties ? P_("The SSH server makes a computer wait after it has failed to log in several times. "
                           "That is OpenSSH's own setting since version 9.8.")
                      : P_("The SSH server lets a computer try password after password with no wait, as fast as "
                           "the server answers.");
    const char *how =
        P_("Someone who can reach this computer can guess at passwords again and again. This setting makes the "
           "SSH server turn a computer away for a while after it has failed to log in several times. With "
           "Standard, three failed logins give a wait of about 15 seconds, growing with each further failure "
           "up to 10 minutes. With Strict, one failed login gives 30 seconds, growing up to an hour, and each "
           "connection gets 3 tries at the password instead of 6. Someone who mistypes their own password "
           "may have to wait too. Off removes the program's file. People who are already logged in stay "
           "logged in.");
    const char *note =
        P_("Changing this needs administrator rights, so use the switch in the header bar. The file below is "
           "written as /etc/ssh/sshd_config.d/10-gaudit-brake.conf; the lines that start with # are only "
           "comments. The SSH server reads its settings again afterwards. Another setting that the server "
           "reads first can still override the file; the report then says so.");
    AdwNavigationPage *page = gaudit_fix_page_new(title, problem, how, NULL, note, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL)
        return page;
    BrakeUi *u = g_new0(BrakeUi, 1);
    u->refs = 1;
    u->open_profile = s.own >= 0 ? s.own : -1;
    u->now = u->open_profile;
    brake_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(page), "gaudit-ssh-brake", u, brake_unref);

    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    const char *choices[] = { P_("Off"), P_("Standard"), P_("Strict"), NULL };
    GtkStringList *model = gtk_string_list_new(choices);
    GtkWidget *combo = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(combo), P_("Wait After Failed Logins"));
    adw_combo_row_set_model(ADW_COMBO_ROW(combo), G_LIST_MODEL(model));
    g_object_unref(model);
    /* Off: Standard suggested. */
    adw_combo_row_set_selected(ADW_COMBO_ROW(combo),
                               u->open_profile >= 0 ? (guint)u->open_profile + 1 : GAUDIT_SSH_BRAKE_STANDARD + 1);
    gtk_list_box_append(GTK_LIST_BOX(list), combo);
    gtk_box_append(GTK_BOX(box), list);
    brake_weak(&u->combo, combo);

    GtkWidget *text = gtk_label_new(NULL);
    gtk_label_set_selectable(GTK_LABEL(text), TRUE);
    gtk_label_set_xalign(GTK_LABEL(text), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(text), TRUE);
    gtk_widget_add_css_class(text, "monospace");
    gtk_widget_add_css_class(text, "card");
    gtk_widget_set_margin_top(text, 6);
    gtk_box_append(GTK_BOX(box), text);
    brake_weak(&u->text, text);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, P_("Restore the Previous State"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    GtkWidget *act = gaudit_action_button_new(P_("Apply"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_brake_undo), u);
    g_signal_connect(act, "clicked", G_CALLBACK(on_brake_act), u);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), act);
    gtk_box_append(GTK_BOX(box), row);
    brake_weak(&u->undo, undo);
    brake_weak(&u->act, act);
    brake_weak(&u->last, row);
    g_signal_connect(combo, "notify::selected", G_CALLBACK(on_brake_choice), u);
    brake_show(u);
    brake_buttons(u, FALSE);
    return page;
}

AdwNavigationPage *gaudit_remote_access_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id != NULL && strcmp(fix_id, "lock") == 0)
        return lock_page(lines, item);
    if (fix_id != NULL && strcmp(fix_id, "brake") == 0)
        return brake_page(lines, item);
    return NULL;
}
