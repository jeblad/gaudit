/* SPDX-License-Identifier: GPL-3.0-only */
/* A service locked until it is needed. See gaudit-lock-page.h. */
#include "config.h"

#include "gaudit-lock-page.h"

#include <glib/gi18n.h>
#include <stdio.h>
#include <string.h>

#include "gaudit-orchestrator.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"

typedef struct {
    int refs;
    char *task_id, *mode, *id, *helper_lock, *helper_unlock;
    gboolean was_locked;
    gboolean undoing;
    GtkWidget *box, *last, *undo, *act;  /* weak */
    char result[16];
} LockUi;

static void lock_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void lock_unref(gpointer p)
{
    LockUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->box, &u->last, &u->undo, &u->act };
    for (size_t i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_free(u->task_id);
    g_free(u->mode);
    g_free(u->id);
    g_free(u->helper_lock);
    g_free(u->helper_unlock);
    g_free(u);
}

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static void recollect(const char *task_id)
{
    const GauditTaskInfo *task = gaudit_task_by_id(task_id);
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected,
                           NULL);
}

static void lock_say(LockUi *u, const char *text)
{
    if (u->box == NULL || u->last == NULL)
        return;
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_insert_child_after(GTK_BOX(u->box), l, u->last);
    g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    lock_weak(&u->last, l);
}

static void lock_finished(LockUi *u, gboolean ok, gboolean refused)
{
    if (ok) {
        lock_say(u, u->undoing ? _("Undone. The report is made again from a new look at the computer.")
                               : _("Done. The report is made again from a new look at the computer."));
        recollect(u->task_id);
    } else if (refused) {
        lock_say(u, _("The program does not do this here: the service is not as the report found "
                      "it. Open the report again."));
    } else {
        lock_say(u, _("It did not work. Running the command in a terminal shows why."));
    }
    gboolean act_done = u->undoing ? !ok : ok;
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, !act_done);
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, act_done);
    lock_unref(u);
}

/* "(<word>-locked (result \"done\"))", the mode's own word first. */
static gboolean on_lock_line(const char *line, gpointer data)
{
    LockUi *u = data;
    char word[16];
    return u->result[0] == '\0'
           && sscanf(line, "(%15[a-z]-locked (result \"%15[a-z]\"))", word, u->result) == 2;
}

static void on_lock_done(gboolean broken, gpointer data)
{
    LockUi *u = data;
    lock_finished(u, !broken && strcmp(u->result, "done") == 0, strcmp(u->result, "refused") == 0);
}

static void on_lock_session(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    gboolean ok = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_EXEC
                  && result->exec.status == 0;
    lock_finished(data, ok, FALSE);
}

static void lock_run(LockUi *u, gboolean undoing)
{
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, FALSE);
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, FALSE);
    u->undoing = undoing;
    u->result[0] = '\0';
    u->refs++;
    /* The action changes the state the page opened with; Undo puts it back. */
    gboolean to_lock = undoing ? u->was_locked : !u->was_locked;
    if (u->helper_lock != NULL) {
        if (!gaudit_session_run(to_lock ? u->helper_lock : u->helper_unlock, NULL, on_lock_session, u))
            lock_finished(u, FALSE, FALSE);
        return;
    }
    const char *args[] = { u->mode, to_lock ? "lock" : "unlock", u->id, NULL };
    gaudit_orchestrator_start(args, 90, FALSE, on_lock_line, on_lock_done, u);
}

static void on_lock_act(GtkButton *b, gpointer data)
{
    (void)b;
    lock_run(data, FALSE);
}

static void on_lock_undo(GtkButton *b, gpointer data)
{
    (void)b;
    lock_run(data, TRUE);
}

AdwNavigationPage *gaudit_lock_page_new(const GauditLockSpec *s)
{
    gboolean system = s->helper_lock != NULL;
    if (s->task_id == NULL || s->unit == NULL || (system && s->helper_unlock == NULL)
        || (!system && (s->mode == NULL || s->id == NULL)))
        return NULL;
    AdwNavigationPage *page = gaudit_fix_page_new(s->title, s->what, s->how, NULL, s->note, NULL, NULL,
                                                  NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *anchor = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    if (box == NULL || anchor == NULL)
        return page;
    LockUi *u = g_new0(LockUi, 1);
    u->refs = 1;
    u->was_locked = s->locked;
    u->task_id = g_strdup(s->task_id);
    u->mode = g_strdup(s->mode);
    u->id = g_strdup(s->id);
    u->helper_lock = g_strdup(s->helper_lock);
    u->helper_unlock = g_strdup(s->helper_unlock);
    lock_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(page), "gaudit-lock", u, lock_unref);
    /* The command the action runs, as it is run. */
    g_autofree char *cmd = g_strdup_printf("%ssystemctl %s%s %s", system ? "sudo " : "",
                                           system ? "" : "--user ",
                                           s->locked ? "unmask" : "mask --now", s->unit);
    GtkWidget *field = gaudit_command_field_new(cmd);
    gtk_box_insert_child_after(GTK_BOX(box), field, anchor);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, s->locked ? _("Lock Again") : _("Unlock Again"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    gtk_widget_set_sensitive(undo, FALSE);
    GtkWidget *act = gaudit_action_button_new(s->locked ? _("Unlock") : _("Lock"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_lock_undo), u);
    g_signal_connect(act, "clicked", G_CALLBACK(on_lock_act), u);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), act);
    gtk_box_insert_child_after(GTK_BOX(box), row, field);
    lock_weak(&u->undo, undo);
    lock_weak(&u->act, act);
    lock_weak(&u->last, row);
    return page;
}
