/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-places.h"

#include "gaudit-firewall.h"

#include "firewall.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit/run.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_FIREWALL_DOMAIN, s)

/* What Undo on the page takes back: the last change made from it. Once that
 * is undone there is nothing more to undo. It belongs to the change, not to
 * the page: it can be undone until the next one has its own (John,
 * 2026-12-11). */
typedef enum { UNDO_NOTHING, UNDO_ON, UNDO_OFF } Undo;

/* Whether the last change was switching on. That a switching off can be
 * undone is said by the collection, also after gAudit was closed. */
static gboolean last_was_on;

/* The page's state. Widgets are weak: the page may be closed while a run
 * waits for the switch in the header bar. */
typedef struct {
    int refs;
    gboolean on;            /* switched on when the page opened */
    gboolean busy;
    void (*recollect)(gpointer);
    GtkWidget *box, *last;  /* weak: where results are said, after the last */
    GPtrArray *controls;    /* weak pointers' slots, each a GtkWidget ** */
    GtkWidget *page;        /* weak: replaced by a new one once a change is seen */
    GString *said;          /* what the last change said, for the new page */
    guint watch;            /* waiting for the new collection, or 0 */
    int waits;              /* what the new page waits for: the collection, the notifications */
} PlacesUi;

static void ui_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void ui_unref(gpointer p)
{
    PlacesUi *u = p;
    if (--u->refs > 0)
        return;
    if (u->box != NULL)
        g_object_remove_weak_pointer(G_OBJECT(u->box), (gpointer *)&u->box);
    if (u->last != NULL)
        g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    for (guint i = 0; u->controls != NULL && i < u->controls->len; i++) {
        GtkWidget **slot = g_ptr_array_index(u->controls, i);
        if (*slot != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
        g_free(slot);
    }
    if (u->controls != NULL)
        g_ptr_array_free(u->controls, TRUE);
    if (u->page != NULL)
        g_object_remove_weak_pointer(G_OBJECT(u->page), (gpointer *)&u->page);
    if (u->watch != 0)
        gaudit_cache_unwatch(u->watch);
    if (u->said != NULL)
        g_string_free(u->said, TRUE);
    g_free(u);
}

/* A control that goes gray while a run is under way. */
static void ui_control(PlacesUi *u, GtkWidget *w)
{
    GtkWidget **slot = g_new0(GtkWidget *, 1);
    ui_weak(slot, w);
    g_ptr_array_add(u->controls, slot);
}

static void ui_sensitive(PlacesUi *u, gboolean on)
{
    for (guint i = 0; i < u->controls->len; i++) {
        GtkWidget **slot = g_ptr_array_index(u->controls, i);
        if (*slot != NULL)
            gtk_widget_set_sensitive(*slot, on);
    }
}

/* A line of text after the last one, so the page only grows downwards. */
static void ui_say(PlacesUi *u, const char *text)
{
    if (u->said != NULL)
        g_string_append_printf(u->said, "%s\n", text);
    if (u->box == NULL || u->last == NULL)
        return;
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_insert_child_after(GTK_BOX(u->box), l, u->last);
    g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    ui_weak(&u->last, l);
}

/* --- Running a change ------------------------------------------------------- */

typedef enum { ACT_ON, ACT_OFF, ACT_RESTORE } Act;

typedef struct {
    PlacesUi *u;
    Act act;
    Undo then;   /* what can be undone once it is done */
} Run;

gboolean gaudit_places_result_good(const char *r)
{
    return strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0 || strcmp(r, "removed") == 0
           || strcmp(r, "not-there") == 0;
}

const char *gaudit_places_failed_text(const char *r)
{
    if (strcmp(r, "foreign") == 0)
        return P_("A file of the same name is there that the program did not write, so nothing more was "
                  "changed.");
    if (strcmp(r, "edited") == 0)
        return P_("The list has been changed since the program wrote it, so nothing was changed.");
    if (strcmp(r, "unsafe") == 0)
        return P_("A folder on the way is missing or not the administrator's alone, so nothing was written.");
    if (strcmp(r, "precondition") == 0)
        return P_("Not done: something the program needs is missing, such as nft or the program "
                  "itself.");
    return P_("It did not work, and nothing was changed.");
}

static const char *result_text(Act act, const char *r)
{
    if (act == ACT_RESTORE && strcmp(r, "precondition") == 0)
        return P_("Not undone: what was set aside for it is gone, as after a restart. You can switch it on "
                  "and add the places anew.");
    if (!gaudit_places_result_good(r))
        return gaudit_places_failed_text(r);
    if (act == ACT_RESTORE)
        return P_("Switched on again, with your places as they were.");
    return act == ACT_ON
               ? P_("Switched on. Every network is kept closed until you add a place you trust. Add the "
                    "network the computer is on now with the plus sign under Places in the report.")
               : P_("Switched off. The places you had added are removed, but you can undo this. The "
                    "firewall's own rules decide everywhere again.");
}

/* --- After a change: the page made again in place -------------------------------
 *
 * The page is made from the collection, so after a change it is made again
 * from the new one and put where it stood (John, 2026-12-10: the result is
 * to be seen on the page the user is on, never on another). It waits for
 * the new collection and, after switching on or off, for the notifications'
 * units, and carries what the change said over to the new page. */

static AdwNavigationPage *places_page(GPtrArray *lines, guint item, void (*recollect)(gpointer),
                                      const char *said);

static void reload(PlacesUi *u)
{
    if (u->watch != 0) {
        gaudit_cache_unwatch(u->watch);
        u->watch = 0;
    }
    const GauditTaskInfo *task = gaudit_task_by_id("core.firewall");
    GPtrArray *lines = task != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    guint item = 0;
    while (lines != NULL && item < lines->len
           && !g_str_has_prefix(g_ptr_array_index(lines, item), "(fw-netguard "))
        item++;
    GtkWidget *view = u->page != NULL ? gtk_widget_get_ancestor(u->page, ADW_TYPE_NAVIGATION_VIEW) : NULL;
    AdwNavigationPage *fresh = lines != NULL && item < lines->len && view != NULL
                                   ? places_page(lines, item, u->recollect, u->said != NULL ? u->said->str : "")
                                   : NULL;
    if (fresh == NULL) {
        ui_say(u, P_("Go back and open this page again to see it as it is now."));
        return;
    }
    GListModel *stack = adw_navigation_view_get_navigation_stack(ADW_NAVIGATION_VIEW(view));
    guint n = g_list_model_get_n_items(stack);
    g_autofree AdwNavigationPage **pages = g_new0(AdwNavigationPage *, n + 1);
    gsize k = 0;
    for (guint i = 0; i < n; i++) {
        g_autoptr(AdwNavigationPage) p = g_list_model_get_item(stack, i);
        pages[k++] = GTK_WIDGET(p) == u->page ? fresh : p;
    }
    g_object_unref(stack);
    adw_navigation_view_replace(ADW_NAVIGATION_VIEW(view), pages, (int)k);
}

static void waited(PlacesUi *u)
{
    if (u->waits > 0 && --u->waits == 0)
        reload(u);
}

static void on_cache_changed(const GauditTaskInfo *task, gpointer data)
{
    PlacesUi *u = data;
    if (task == NULL || strcmp(task->id, "core.firewall") != 0 || u->watch == 0)
        return;
    gaudit_cache_unwatch(u->watch);
    u->watch = 0;
    waited(u);
}

/* --- The notifications: the user's own units, after the helper's part ------- */

typedef struct {
    PlacesUi *u;
    gboolean on;
    char result[16];
} Notify;

static gboolean on_notify_line(const char *line, gpointer data)
{
    Notify *n = data;
    const char *p = strstr(line, "(fw-notify-done (result \"");
    if (p != NULL) {
        p += strlen("(fw-notify-done (result \"");
        size_t len = strcspn(p, "\"");
        if (len < sizeof n->result) {
            memcpy(n->result, p, len);
            n->result[len] = '\0';
        }
    }
    return TRUE;
}

static void on_notify_done(gboolean broken, gpointer data)
{
    Notify *n = data;
    gboolean ok = !broken && (strcmp(n->result, "written") == 0 || strcmp(n->result, "unchanged") == 0
                              || strcmp(n->result, "removed") == 0 || strcmp(n->result, "not-there") == 0);
    if (!ok)
        ui_say(n->u, n->on ? P_("The program could not set up its notifications, so it will not tell you when "
                                "the computer is on a network not on your list.")
                           : P_("The program could not remove its notifications from your account."));
    else if (n->on)
        ui_say(n->u, P_("The program will tell you when the computer is on a network not on your list."));
    waited(n->u);
    ui_unref(n->u);
    g_free(n);
}

/* Started once the helper has switched the program on or off: the units
 * that start the companion, under this account only. */
static void notify_units(PlacesUi *u, Act act)
{
    gboolean on = act != ACT_OFF;
    Notify *n = g_new0(Notify, 1);
    n->u = u;
    n->on = on;
    u->refs++;
    const char *args[] = { "firewall", "notify", act == ACT_RESTORE ? "restore" : on ? "on" : "off", NULL };
    gaudit_orchestrator_start(args, 60, FALSE, on_notify_line, on_notify_done, n);
}

static void on_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Run *run = data;
    PlacesUi *u = run->u;
    gboolean ok = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF;
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        ui_say(u, P_("Nothing was changed, since the administrator password was not given."));
    else
        ui_say(u, result_text(run->act, ok ? result->conf.result : "error"));
    gboolean good = ok && gaudit_places_result_good(result->conf.result);
    u->busy = FALSE;
    if (good) {
        last_was_on = run->then == UNDO_ON;
        /* Made again in place once the new collection is in (and the
         * notifications' units). */
        u->waits = 2;
        u->watch = gaudit_cache_watch(on_cache_changed, u);
    }
    if (good)
        notify_units(u, run->act);
    if (good) {
        /* The page was made from the collection before the change: what it
         * shows now is old, so its controls stay gray until it is made
         * again from the new one. */
        ui_say(u, P_("The program is looking at the network again…"));
        if (u->recollect != NULL)
            u->recollect(NULL);
    } else {
        ui_sensitive(u, TRUE);
    }
    g_free(run);
    ui_unref(u);
}

static void start(PlacesUi *u, Act act, Undo then)
{
    const char *command = act == ACT_ON ? "run netguard-on" : act == ACT_OFF ? "run netguard-off"
                                                                           : "run netguard-restore";
    if (u->busy)
        return;
    u->busy = TRUE;
    ui_sensitive(u, FALSE);
    g_string_truncate(u->said, 0);   /* the new page says this change only */
    if (!gaudit_session_elevated())
        ui_say(u, P_("Waiting for administrator rights. Use the switch in the header bar; the program then "
                     "goes on by itself."));
    Run *run = g_new0(Run, 1);
    run->u = u;
    run->act = act;
    run->then = then;
    u->refs++;
    if (!gaudit_session_run(command, NULL, on_done, run)) {
        ui_say(u, result_text(act, "error"));
        u->busy = FALSE;
        ui_sensitive(u, TRUE);
        g_free(run);
        ui_unref(u);
    }
}

static void on_switch_on(GtkButton *b, gpointer data)
{
    (void)b;
    start(data, ACT_ON, UNDO_ON);
}

/* Switching off forgets the places, but sets them aside for Undo. */
static void on_switch_off(GtkButton *b, gpointer data)
{
    (void)b;
    start(data, ACT_OFF, UNDO_OFF);
}

/* Exactly what was written is removed again. */
static void on_undo_on(GtkButton *b, gpointer data)
{
    (void)b;
    start(data, ACT_OFF, UNDO_OFF);
}

/* On again, with the places as they were. */
static void on_undo_off(GtkButton *b, gpointer data)
{
    (void)b;
    start(data, ACT_RESTORE, UNDO_NOTHING);
}

/* Undo at the far left, plain and gray until there is something to undo;
 * the change this page is for at the far right, the default. */
static GtkWidget *buttons(PlacesUi *u, gboolean on, Undo can_undo)
{
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, on ? P_("Switch Off Again") : P_("Switch On Again, With Your Places"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    gtk_widget_set_sensitive(undo, can_undo == (on ? UNDO_ON : UNDO_OFF));
    g_signal_connect(undo, "clicked", on ? G_CALLBACK(on_undo_on) : G_CALLBACK(on_undo_off), u);
    gtk_box_append(GTK_BOX(row), undo);
    if (gtk_widget_get_sensitive(undo))
        ui_control(u, undo);
    GtkWidget *act = gaudit_action_button_new(on ? P_("Switch Off") : P_("Switch On"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(act, "clicked", on ? G_CALLBACK(on_switch_off) : G_CALLBACK(on_switch_on), u);
    gtk_box_append(GTK_BOX(row), act);
    ui_control(u, act);
    return row;
}

/* --- The page ------------------------------------------------------------------ */

static const char *now_text(const gaudit_fw_netguard *g)
{
    if (!g->state)
        return P_("The program has not looked at the network yet.");
    if (!g->ok)
        return P_("The program meant to close the local network, but could not.");
    switch (g->place) {
    case 2:
        return g->open ? P_("The computer is at a place on your list that you trust.")
                       : P_("The computer is at a place on your list that you do not trust, so it is kept closed.");
    case 1:
        return P_("The computer is at a place not on your list, so the local network is closed.");
    case 3:
        return P_("The network the computer is on now looks like a place on your list, but does not add up, so it is kept closed.");
    default:
        return P_("The network cannot be recognized right now, so it is kept closed.");
    }
}

/* What the change before said, on the page made again after it. */
static void say_carried(PlacesUi *u, const char *said)
{
    g_auto(GStrv) parts = g_strsplit(said != NULL ? said : "", "\n", -1);
    for (guint i = 0; parts[i] != NULL; i++)
        if (parts[i][0] != '\0')
            ui_say(u, parts[i]);
}

AdwNavigationPage *gaudit_places_page_new(GPtrArray *lines, guint item, void (*recollect)(gpointer))
{
    return places_page(lines, item, recollect, "");
}

static AdwNavigationPage *places_page(GPtrArray *lines, guint item, void (*recollect)(gpointer),
                                      const char *said)
{
    gaudit_fw_netguard g;
    if (lines == NULL || item >= lines->len || gaudit_fw_parse_netguard(g_ptr_array_index(lines, item), &g) != 0)
        return NULL;
    Undo can_undo = g.on ? (last_was_on ? UNDO_ON : UNDO_NOTHING) : g.undo ? UNDO_OFF : UNDO_NOTHING;
    const char *title = P_("Keep Unknown Networks Closed");
    AdwNavigationPage *page;
    if (!g.on) {
        page = gaudit_fix_page_new(
            title,
            P_("Every network this computer joins can reach the services on it, a café's or a hotel's as much "
               "as your home's."),
            P_("Switched on, the program turns away new connections from the local network everywhere, except "
               "at places you have added and trust. What this computer starts itself, such as web pages and "
               "mail, still works everywhere. At first no place is known, so every network is kept closed "
               "until you add one."),
            NULL,
            P_("Switching on needs administrator rights, so use the switch in the header bar. The program "
               "writes these files, and Undo removes them again:\n"
               "• the list of places in /etc/gaudit (two files)\n"
               "• three units in /etc/systemd/system that run it at start-up and around sleep\n"
               "• three links in /etc/NetworkManager/dispatcher.d that run it when the network changes"),
            NULL, NULL, NULL, NULL);
    } else {
        page = gaudit_fix_page_new(
            title, now_text(&g),
            P_("The places are listed under Places in the report, where you add, name, change and remove "
               "them. At a place you trust, the firewall's own rules decide. Anywhere else, new connections from "
               "the local network are turned away, while what this computer starts itself still works. A place you do not trust is only "
               "remembered, and kept closed."),
            NULL,
            P_("A place is recognized by its router and the network's name, or that it is by cable, so add "
               "your home once for each way you connect. That holds against chance, not against someone who "
               "copies them. Networks from the same router can often reach each "
               "other. Not trusting one of them does not keep its devices away while the computer is on another "
               "one you trust. The list is kept in /etc/gaudit. Others who use this computer can read the names of "
               "the networks on it, but not the rest."),
            NULL, NULL, NULL, NULL);
    }
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL)
        return page;
    PlacesUi *u = g_new0(PlacesUi, 1);
    u->refs = 1;
    u->on = g.on;
    u->recollect = recollect;
    u->controls = g_ptr_array_new();
    u->said = g_string_new(NULL);
    ui_weak(&u->box, box);
    ui_weak(&u->page, GTK_WIDGET(page));
    g_object_set_data_full(G_OBJECT(page), "gaudit-places", u, ui_unref);

    if (!g.on) {
        GtkWidget *row = buttons(u, FALSE, can_undo);
        gtk_box_append(GTK_BOX(box), row);
        ui_weak(&u->last, row);
        say_carried(u, said);
        return page;
    }

    /* Switching off, with its heading and what it does, as Set Up Again on
     * Copies to External Disks. */
    GtkWidget *head = gtk_label_new(P_("Switched On"));
    gtk_widget_add_css_class(head, "heading");
    gtk_label_set_xalign(GTK_LABEL(head), 0.0f);
    gtk_widget_set_margin_top(head, 12);
    gtk_box_append(GTK_BOX(box), head);
    GtkWidget *what = gtk_label_new(
        P_("The program runs at start-up, before sleep and when the network changes. Switching off "
           "removes its files and your places, and the firewall's own rules then decide everywhere. Undo "
           "puts the places back, until you switch it on anew or restart the computer."));
    gtk_label_set_wrap(GTK_LABEL(what), TRUE);
    gtk_label_set_xalign(GTK_LABEL(what), 0.0f);
    gtk_box_append(GTK_BOX(box), what);
    GtkWidget *row = buttons(u, TRUE, can_undo);
    gtk_box_append(GTK_BOX(box), row);

    /* Results are said last, so nothing shown moves down. */
    ui_weak(&u->last, row);
    say_carried(u, said);
    return page;
}
