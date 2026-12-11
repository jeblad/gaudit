/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-av-disks.h"

#include "av-disks.h"
#include "gaudit-antivirus.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_ANTIVIRUS_DOMAIN, s)

/* Offering a scan of a disk plugged in, switched on and off: built as the
 * firewall's Places. Switching off takes the list of disks with it, set
 * aside for Undo, which belongs to the change, not to the page: it is there
 * until the next change. That a switching off can be undone is said by the
 * collection, also after gAudit was closed; that the last change was
 * switching on, only here. */
static gboolean last_was_on;

typedef enum { ACT_ON, ACT_OFF, ACT_RESTORE } Act;

/* The page's state. Widgets are weak: the page may be closed meanwhile. */
typedef struct {
    int refs;
    gboolean on;
    void (*recollect)(gpointer);
    GtkWidget *page, *undo, *act, *result;
    Act running;
    gboolean by_undo;       /* running is an undoing */
    char said[16];          /* the result the orchestrator gave */
    guint watch;            /* waiting for the new collection, or 0 */
    char *text;             /* what the change said, for the page made again */
} Ui;

static void bind(GtkWidget **slot, GtkWidget *w)
{
    if (*slot != NULL)
        g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
    *slot = w;
    if (w != NULL)
        g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void ui_unref(gpointer p)
{
    Ui *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **slots[] = { &u->page, &u->undo, &u->act, &u->result };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    if (u->watch != 0)
        gaudit_cache_unwatch(u->watch);
    g_free(u->text);
    g_free(u);
}

static void say(Ui *u, const char *text)
{
    g_free(u->text);
    u->text = g_strdup(text);
    if (u->result != NULL)
        gtk_label_set_text(GTK_LABEL(u->result), text);
}

static const char *result_text(Act act, const char *r)
{
    if (strcmp(r, "foreign") == 0)
        return P_("The files there are not the program's own: they were changed by hand, and are left as they are.");
    if (strcmp(r, "kept") == 0)
        return P_("Switched off, but the list of disks could not be removed.");
    if (strcmp(r, "gone") == 0)
        return P_("Not undone: what was set aside for it is gone. You can switch it on anew.");
    if (strcmp(r, "written") != 0 && strcmp(r, "unchanged") != 0 && strcmp(r, "removed") != 0
        && strcmp(r, "not-there") != 0)
        return P_("It could not be changed.");
    return act == ACT_RESTORE ? P_("Switched on again, with the list of disks as it was.")
         : act == ACT_ON      ? P_("Switched on. A scan is offered the next time a disk is plugged in.")
                              : P_("Switched off. No scan is offered when a disk is plugged in. The list of disks is "
                                   "removed, but you can undo this.");
}

static AdwNavigationPage *disks_page(GPtrArray *lines, guint item, void (*recollect)(gpointer), const char *said);

/* The page is made from the collection, so after a change it is made again
 * from the new one, where it stood. */
static void on_cache_changed(const GauditTaskInfo *task, gpointer data)
{
    Ui *u = data;
    if (task == NULL || strcmp(task->id, "core.antivirus") != 0 || u->watch == 0)
        return;
    gaudit_cache_unwatch(u->watch);
    u->watch = 0;
    GPtrArray *lines = gaudit_cache_lines(task, NULL);
    for (guint i = 0; lines != NULL && u->page != NULL && i < lines->len; i++)
        if (g_str_has_prefix(g_ptr_array_index(lines, i), "(av-disks ")) {
            AdwNavigationPage *fresh = disks_page(lines, i, u->recollect, u->text);
            if (fresh != NULL)
                gaudit_page_replace(u->page, fresh);
            break;
        }
    ui_unref(u);
}

static gboolean on_line(const char *line, gpointer data)
{
    Ui *u = data;
    const char *p = strstr(line, "(av-disks-done (result \"");
    if (p == NULL)
        return FALSE;
    p += strlen("(av-disks-done (result \"");
    size_t n = strcspn(p, "\"");
    if (n >= sizeof u->said)
        return FALSE;
    memcpy(u->said, p, n);
    u->said[n] = '\0';
    return TRUE;
}

static void on_done(gboolean broken, gpointer data)
{
    Ui *u = data;
    const char *r = broken ? "" : u->said;
    gboolean good = strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0 || strcmp(r, "removed") == 0
                    || strcmp(r, "not-there") == 0 || strcmp(r, "kept") == 0;
    say(u, result_text(u->running, r));
    if (good) {
        last_was_on = u->running == ACT_ON;
        /* The buttons stay gray until the page is made again; the watch
         * holds the reference. */
        u->watch = gaudit_cache_watch(on_cache_changed, u);
        u->recollect(NULL);
        return;
    }
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, TRUE);
    if (u->undo != NULL && u->by_undo)
        gtk_widget_set_sensitive(u->undo, TRUE);
    ui_unref(u);
}

static void start(Ui *u, Act act, gboolean by_undo)
{
    static const char *const names[] = { "on", "off", "restore" };
    u->running = act;
    u->by_undo = by_undo;
    u->said[0] = '\0';
    gtk_widget_set_sensitive(u->act, FALSE);
    gtk_widget_set_sensitive(u->undo, FALSE);
    u->refs++;
    const char *args[] = { "antivirus", "disks", names[act], NULL };
    gaudit_orchestrator_start(args, 30, FALSE, on_line, on_done, u);
}

static void on_act(GtkButton *b, gpointer data)
{
    (void)b;
    Ui *u = data;
    start(u, u->on ? ACT_OFF : ACT_ON, FALSE);
}

static void on_undo(GtkButton *b, gpointer data)
{
    (void)b;
    Ui *u = data;
    start(u, u->on ? ACT_OFF : ACT_RESTORE, TRUE);
}

static GtkWidget *text_label(const char *text)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    return l;
}

static AdwNavigationPage *disks_page(GPtrArray *lines, guint item, void (*recollect)(gpointer), const char *said)
{
    int state, undoable;
    if (lines == NULL || item >= lines->len
        || gaudit_av_parse_disks(g_ptr_array_index(lines, item), &state, NULL, &undoable) != 0)
        return NULL;
    gboolean on = state == 1;
    AdwNavigationPage *page = gaudit_fix_page_new(
        P_("Scanning User-Mounted Disks"),
        P_("A disk or USB stick that has been elsewhere, lent out or brought by someone, may come back with more on it "
           "than you put there."),
        on ? P_("The program asks whether to scan a disk when it is plugged in. The disks it knows are listed under "
                "User-Mounted Disks in the report. There you name them, choose how soon the program asks about each "
                "one again, scan one now, and remove it from the list. A disk not on the list is always asked about.")
           : P_("Switched on, the program asks whether to scan a disk when it is plugged in, and scans only if you say "
                "so. Each disk then comes on a list in the report, where you choose how soon the program asks about "
                "it again, or that it never does. The disks inside the computer are never asked about. Nothing runs "
                "between times: the system tells the program when a disk is plugged in."),
        NULL,
        state == 3 ? P_("Its files were changed by hand, so the program leaves them as they are.")
        : on       ? NULL
                   : P_("The program writes two files in .config/systemd/user in your home folder, and Undo removes "
                        "them again:\n"
                        "• gaudit-disks-scan.path, which notices that a disk is plugged in\n"
                        "• gaudit-disks-scan.service, which asks about it"),
        NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL || state == 3)
        return page;
    Ui *u = g_new0(Ui, 1);
    u->refs = 1;
    u->on = on;
    u->recollect = recollect;
    g_object_set_data_full(G_OBJECT(page), "gaudit-av-disks", u, ui_unref);
    if (on) {
        GtkWidget *head = gtk_label_new(P_("Switched On"));
        gtk_widget_add_css_class(head, "heading");
        gtk_label_set_xalign(GTK_LABEL(head), 0.0f);
        gtk_widget_set_margin_top(head, 12);
        gtk_box_append(GTK_BOX(box), head);
        gtk_box_append(GTK_BOX(box),
                       text_label(P_("Switching off removes the program's two files and the list of disks, with their "
                                     "names and what the scans found. Undo puts it all back, until you switch it on "
                                     "anew.")));
    }
    /* Undo at the far left, plain, gray until there is something to undo;
     * the change this page is for at the far right, the default. */
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, on ? P_("Switch Off Again") : P_("Switch On Again, With Your Disks"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    gtk_widget_set_sensitive(undo, on ? last_was_on : undoable);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_undo), u);
    gtk_box_append(GTK_BOX(row), undo);
    GtkWidget *act = gaudit_action_button_new(on ? P_("Switch Off") : P_("Switch On"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(act, "clicked", G_CALLBACK(on_act), u);
    gtk_box_append(GTK_BOX(row), act);
    gtk_box_append(GTK_BOX(box), row);
    GtkWidget *result = text_label(said != NULL ? said : "");
    gtk_box_append(GTK_BOX(box), result);
    bind(&u->page, GTK_WIDGET(page));
    bind(&u->undo, undo);
    bind(&u->act, act);
    bind(&u->result, result);
    return page;
}

AdwNavigationPage *gaudit_av_disks_page_new(GPtrArray *lines, guint item, void (*recollect)(gpointer))
{
    return disks_page(lines, item, recollect, NULL);
}
