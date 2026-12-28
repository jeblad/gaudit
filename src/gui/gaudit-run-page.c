/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n.h>
#include <string.h>

#include "gaudit-run-page.h"
#include "gaudit-report-run.h"
#include "gaudit-session.h"
#include "gaudit/backend.h"
#include "gaudit-task-page.h"
#include "gaudit/run.h"
#include "gaudit-window.h"

#define RATE_WINDOW 10

typedef struct {
    AdwStatusPage *status;  /* weak: the page may be left while the run goes on */
    const GauditTaskInfo *task;
    char *command;          /* the run's command (the plugin's own, or Home's for a reload) */
    GStrv args;             /* the run's parameters (the plugin's folders); NULL: Home's run */
    guint tick_id;          /* shows the progress of a run as the user */
    gint64 next_ask;        /* when to ask whether to go on (monotonic, µs) */
    GtkWidget *ask;         /* weak: the "keep going?" buttons, while shown */
    guint waiting_id;       /* hears when its run waits for administrator rights */
    gboolean restart;       /* Search: a run under way with other parameters is stopped, not asked about */
    /* How fast the search goes: what was counted at each of the last
     * seconds, oldest first, so the speed is taken over the last ten. */
    guint64 counts[RATE_WINDOW];
    gint64 times[RATE_WINDOW];
    guint n_counts;
} RunJob;

/* While a run goes on, how far it has come: a line at the very end of
 * the page, so its text changing moves nothing above it. */
static GtkWidget *progress_line(AdwStatusPage *status)
{
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_justify(GTK_LABEL(label), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(label, "dim-label");
    gtk_widget_set_visible(label, FALSE);
    g_object_set_data_full(G_OBJECT(status), "gaudit-progress", g_object_ref(label), g_object_unref);
    return label;
}

static void set_progress(AdwStatusPage *status, const char *text)
{
    GtkWidget *label = status != NULL ? g_object_get_data(G_OBJECT(status), "gaudit-progress") : NULL;
    if (label == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(label), text != NULL ? text : "");
    gtk_widget_set_visible(label, text != NULL && text[0] != '\0');
}

/* For a plugin with parameters of its own, the page
 * is the shield at the top, then two sections a level above the groups:
 * Parameters, then Report. child is what the Report section shows now;
 * NULL with busy, a spinner: the report is being made. While busy, the
 * progress line comes last. */
static void set_child(AdwStatusPage *status, GtkWidget *child, gboolean busy)
{
    if (status == NULL)
        return;
    g_object_set_data(G_OBJECT(status), "gaudit-progress", NULL);
    GtkWidget *top = g_object_get_data(G_OBJECT(status), "gaudit-top");
    if (top == NULL) {
        if (!busy) {
            adw_status_page_set_child(status, child);
            return;
        }
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
        if (child != NULL)
            gtk_box_append(GTK_BOX(box), child);
        gtk_box_append(GTK_BOX(box), progress_line(status));
        adw_status_page_set_child(status, box);
        return;
    }
    GtkWidget *parent = gtk_widget_get_parent(top);
    if (parent != NULL)
        gtk_box_remove(GTK_BOX(parent), top);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    gtk_box_append(GTK_BOX(box), top);
    GtkWidget *title = gaudit_section_title_new(_("Report"));
    gtk_widget_set_margin_top(title, 12);
    gtk_box_append(GTK_BOX(box), title);
    if (child == NULL && busy && g_object_get_data(G_OBJECT(status), "gaudit-waiting") != NULL) {
        /* It waits for administrator rights: the spinner, and the text
         * says what is needed. */
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        gtk_widget_set_halign(row, GTK_ALIGN_CENTER);
#if ADW_CHECK_VERSION(1, 6, 0)
        GtkWidget *icon = adw_spinner_new();
#else
        GtkWidget *icon = gtk_spinner_new();
        gtk_spinner_start(GTK_SPINNER(icon));
#endif
        gtk_widget_set_size_request(icon, 32, 32);
        gtk_box_append(GTK_BOX(row), icon);
        GtkWidget *label = gtk_label_new(_("Switch to administrator to run this check"));
        gtk_widget_add_css_class(label, "dim-label");
        gtk_box_append(GTK_BOX(row), label);
        child = row;
    } else if (child == NULL && busy) {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        gtk_widget_set_halign(row, GTK_ALIGN_CENTER);
#if ADW_CHECK_VERSION(1, 6, 0)
        GtkWidget *spinner = adw_spinner_new();
#else
        GtkWidget *spinner = gtk_spinner_new();
        gtk_spinner_start(GTK_SPINNER(spinner));
#endif
        gtk_widget_set_size_request(spinner, 32, 32);
        gtk_box_append(GTK_BOX(row), spinner);
        GtkWidget *label = gtk_label_new(_("Making the report…"));
        gtk_widget_add_css_class(label, "dim-label");
        gtk_box_append(GTK_BOX(row), label);
        child = row;
    }
    if (child != NULL)
        gtk_box_append(GTK_BOX(box), child);
    if (busy)
        gtk_box_append(GTK_BOX(box), progress_line(status));
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    adw_status_page_set_child(status, clamp);
}

/* A report page of task's: with its parameters on it, when it takes some. */
/* A section's heading and its lead, a level above the groups. */
static GtkWidget *section_head(const char *title, const char *lead, gboolean first)
{
    GtkWidget *head = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *t = gaudit_section_title_new(title);
    if (!first)
        gtk_widget_set_margin_top(t, 12);
    gtk_box_append(GTK_BOX(head), t);
    GtkWidget *l = gtk_label_new(lead);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_append(GTK_BOX(head), l);
    return head;
}

/* A report page of task's, when it takes parameters: Configuration (what
 * is searched for, with Undo, Cancel and Run), Schedule (when it runs by
 * itself, where the plugin has one), then the report. */
static void with_parameters(AdwStatusPage *status, const GauditTaskInfo *task)
{
    if (!gaudit_task_has_parameters(task))
        return;
    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    gtk_box_append(GTK_BOX(top), section_head(_("Configuration"),
        _("What the report below is made with. A change is kept at once. Undo puts back what the report was made "
          "with, and Run makes it again at the level chosen in the header bar."), TRUE));
    GtkWidget *params = gaudit_task_params_new(task);
    gtk_box_append(GTK_BOX(top), params);
    if (task->schedule != NULL) {
        gtk_box_append(GTK_BOX(top), section_head(_("Schedule"),
            _("When the search runs by itself, with the configuration above. It runs as you while you are logged "
              "in. It tells you only when files others can read have changed."), FALSE));
        gtk_box_append(GTK_BOX(top), task->schedule());
    }
    g_object_set_data_full(G_OBJECT(status), "gaudit-top", g_object_ref_sink(top), g_object_unref);
    set_child(status, NULL, TRUE);
}

static void show(RunJob *job, const char *icon, const char *title, const char *description)
{
    if (job->status == NULL)
        return;
    g_object_set_data(G_OBJECT(job->status), "gaudit-waiting", NULL);
    set_child(job->status, NULL, FALSE);  /* done: no spinner */
    adw_status_page_set_paintable(job->status, NULL);
    adw_status_page_set_icon_name(job->status, icon);
    adw_status_page_set_title(job->status, title);
    adw_status_page_set_description(job->status, description);
}

char *gaudit_run_result_title(const GauditRunResult *r)
{
    if (r == NULL)
        return g_strdup(_("Unknown"));
    const gaudit_integrity_report *ir = &r->integrity;
    switch (ir->verdict) {
    case GAUDIT_VERDICT_OK:
        return g_strdup(_("No changed package files found"));
    case GAUDIT_VERDICT_WARNING: {
        unsigned long n = ir->changed + ir->missing;
        return g_strdup_printf(ngettext("%lu package file has changed or is missing",
                                        "%lu package files have changed or are missing", n), n);
    }
    default:
        return g_strdup(_("Some package files could not be checked"));
    }
}

/* --- The run ---------------------------------------------------------- */

/* Its run waits for the password, which only the switch gives: say where. */
static void on_waiting(const char *command, gboolean waiting, gboolean first, gpointer user_data)
{
    (void)first;
    RunJob *job = user_data;
    if (job->status == NULL || gaudit_session_running_for(job->command) != command)
        return;
    g_object_set_data(G_OBJECT(job->status), "gaudit-waiting", waiting ? GINT_TO_POINTER(1) : NULL);
    if (job->ask == NULL)
        set_child(job->status, NULL, TRUE);  /* the question mark, or the spinner again */
    if (!waiting) {
        /* Going on: the password dialog comes now (on_progress follows). */
        adw_status_page_set_title(job->status, _("Waiting for the password"));
        adw_status_page_set_description(job->status,
                                        job->task->run_waiting != NULL ? _(job->task->run_waiting) : NULL);
        return;
    }
    adw_status_page_set_title(job->status, _("Waiting for administrator rights"));
    adw_status_page_set_description(job->status,
        _("Use the switch in the header bar to give the password. The check goes on "
          "from there."));
}

static void watch_waiting(RunJob *job)
{
    if (job->waiting_id == 0)
        job->waiting_id = gaudit_session_watch_waiting(on_waiting, job);
    if (gaudit_session_waiting_for(job->command))
        on_waiting(gaudit_session_running_for(job->command), TRUE, FALSE, job);
}

static void on_progress(gpointer user_data)
{
    RunJob *job = user_data;
    if (job->status != NULL) {
        adw_status_page_set_title(job->status, _(job->task->run_running));
        adw_status_page_set_description(job->status, NULL);
    }
}

static void job_free(RunJob *job)
{
    if (job->waiting_id != 0)
        gaudit_session_unwatch_waiting(job->waiting_id);
    if (job->tick_id != 0)
        g_source_remove(job->tick_id);
    if (job->ask != NULL)
        g_object_remove_weak_pointer(G_OBJECT(job->ask), (gpointer *)&job->ask);
    if (job->status != NULL)
        g_object_remove_weak_pointer(G_OBJECT(job->status), (gpointer *)&job->status);
    g_strfreev(job->args);
    g_free(job->command);
    g_free(job);
}

/* A fix the report names, built by the plugin from the collected line. */
typedef struct {
    const GauditTaskInfo *task;
    GPtrArray *lines;
} FixData;

static void fix_data_free(gpointer p)
{
    FixData *d = p;
    g_ptr_array_unref(d->lines);
    g_free(d);
}

static AdwNavigationPage *fix_page(const char *fix_id, guint item, gpointer user_data)
{
    FixData *d = user_data;
    if (d->task->fix_page == NULL || item >= d->lines->len)
        return NULL;
    AdwNavigationPage *page = d->task->fix_page(fix_id, d->lines, item);
    /* Made again from the same line when the history comes back to it,
     * unless the plugin said how itself. */
    if (page != NULL && g_object_get_data(G_OBJECT(page), "gaudit-nav-recipe") == NULL)
        gaudit_window_page_from_fix(page, d->task->id, fix_id, g_ptr_array_index(d->lines, item));
    return page;
}

/* The plugin's own rows in a group it lets be changed on the page. */
static GtkWidget *group_edit(const char *edit_id, GPtrArray *rows, GObject *keep,
                             AdwPreferencesGroup *group, gpointer user_data)
{
    FixData *d = user_data;
    return d->task->group_edit != NULL ? d->task->group_edit(edit_id, d->lines, rows, keep, group) : NULL;
}

typedef struct {
    RunJob *job;
    GPtrArray *lines;
} ReportJob;

/* A report page follows its task's cache: a finding checked again after a
 * fix makes the report again in place, so going back from the fix page
 * shows it as it is now. */
typedef struct {
    AdwStatusPage *status;  /* weak */
    const GauditTaskInfo *task;
    guint watch;
} Follow;

static void follow_free(gpointer p, GObject *gone)
{
    (void)gone;
    Follow *f = p;
    gaudit_cache_unwatch(f->watch);
    g_free(f);
}

static void on_report(GauditReport *report, gpointer user_data);

static void on_cache_changed(const GauditTaskInfo *task, gpointer user_data)
{
    Follow *f = user_data;
    const char *command = gaudit_cache_command(task);
    GPtrArray *lines = gaudit_cache_lines(task, NULL);
    if (task != f->task || f->status == NULL || command == NULL || lines == NULL)
        return;
    RunJob *job = g_new0(RunJob, 1);
    job->status = f->status;
    job->task = task;
    g_object_add_weak_pointer(G_OBJECT(f->status), (gpointer *)&job->status);
    ReportJob *rj = g_new0(ReportJob, 1);
    rj->job = job;
    rj->lines = g_ptr_array_ref(lines);
    gaudit_report_run(task, command, rj->lines, on_report, rj);
}

static void follow(AdwStatusPage *status, const GauditTaskInfo *task)
{
    if (g_object_get_data(G_OBJECT(status), "gaudit-follows") != NULL)
        return;
    Follow *f = g_new0(Follow, 1);
    f->status = status;  /* cleared with the page: follow_free runs first */
    f->task = task;
    f->watch = gaudit_cache_watch(on_cache_changed, f);
    g_object_set_data(G_OBJECT(status), "gaudit-follows", GINT_TO_POINTER(1));
    /* The page gone: so is the watch. */
    g_object_weak_ref(G_OBJECT(status), follow_free, f);
}

static void on_report(GauditReport *report, gpointer user_data)
{
    ReportJob *rj = user_data;
    RunJob *job = rj->job;
    if (job->status != NULL && report != NULL && job->task->first != NULL) {
        /* Nothing set up yet: the setup in place of the report, kept as it
         * is while it is under way. Once it is done, the report. */
        GtkWidget *shown = g_object_get_data(G_OBJECT(job->status), "gaudit-first");
        GtkWidget *wrap = shown != NULL ? gtk_widget_get_parent(shown) : NULL;
        GtkWidget *clamp = wrap != NULL ? gtk_widget_get_parent(wrap) : NULL;
        if (clamp == NULL || adw_status_page_get_child(job->status) != clamp)
            shown = NULL;
        GtkWidget *first = job->task->first(rj->lines, shown);
        if (first != NULL) {
            if (first != shown) {
                g_autofree char *lead = gaudit_report_title(report, job->task->text_domain);
                adw_status_page_set_paintable(job->status, NULL);
                adw_status_page_set_icon_name(job->status, "gaudit-status-unknown-symbolic");
                adw_status_page_set_title(job->status, _(job->task->title));
                adw_status_page_set_description(job->status, lead);
                /* In a box of its own, so its spacing is its own, not the
                 * status page's for what lies directly in the clamp. */
                wrap = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
                gtk_box_append(GTK_BOX(wrap), first);
                clamp = adw_clamp_new();
                adw_clamp_set_child(ADW_CLAMP(clamp), wrap);
                adw_status_page_set_child(job->status, clamp);
                g_object_set_data_full(G_OBJECT(job->status), "gaudit-first", g_object_ref(first), g_object_unref);
                g_object_set_data(G_OBJECT(job->status), "gaudit-shown", NULL);
            }
            follow(job->status, job->task);
            gaudit_report_free(report);
            g_ptr_array_unref(rj->lines);
            g_free(rj);
            job_free(job);
            return;
        }
        g_object_set_data(G_OBJECT(job->status), "gaudit-first", NULL);
    }
    if (job->status != NULL && report != NULL) {
        /* Something essential missing: Set Up under the shield, which is
         * then the question mark, since the user has something to do. */
        GtkWidget *setup = job->task->setup != NULL ? job->task->setup(rj->lines) : NULL;
        if (setup != NULL) {
            GtkWidget *section = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
            gtk_box_append(GTK_BOX(section), gaudit_section_title_new(_("Set Up")));
            gtk_box_append(GTK_BOX(section), setup);
            g_object_set_data_full(G_OBJECT(job->status), "gaudit-setup", g_object_ref_sink(section),
                                   g_object_unref);
            g_object_set_data(G_OBJECT(job->status), "gaudit-setup-fixes", (gpointer)job->task->setup_fixes);
        } else {
            g_object_set_data(G_OBJECT(job->status), "gaudit-setup", NULL);
            g_object_set_data(G_OBJECT(job->status), "gaudit-setup-fixes", NULL);
        }
        GtkWidget *actions = job->task->actions != NULL ? job->task->actions(rj->lines) : NULL;
        if (actions != NULL)
            g_object_set_data_full(G_OBJECT(job->status), "gaudit-actions", g_object_ref_sink(actions),
                                   g_object_unref);
        else
            g_object_set_data(G_OBJECT(job->status), "gaudit-actions", NULL);
        FixData *d = g_new0(FixData, 1);
        d->task = job->task;
        d->lines = g_ptr_array_ref(rj->lines);
        gaudit_report_show(job->status, report, job->task->text_domain, _(job->task->title), fix_page,
                           group_edit, d, fix_data_free);
        if (setup != NULL)
            adw_status_page_set_icon_name(job->status, "gaudit-status-unknown-symbolic");
        follow(job->status, job->task);
    } else if (report == NULL) {
        show(job, "gaudit-status-unknown-symbolic", _("The report could not be made"),
             _("The check ran, but its report could not be put together."));
    }
    gaudit_report_free(report);
    g_ptr_array_unref(rj->lines);
    g_free(rj);
    job_free(job);
}

static void on_run_done(gaudit_run_status status, const GauditRunResult *result,
                        gpointer user_data)
{
    RunJob *job = user_data;
    if (job->tick_id != 0) {
        g_source_remove(job->tick_id);
        job->tick_id = 0;
    }
    if (job->status != NULL && job->ask != NULL)
        set_child(job->status, NULL, TRUE);
    if (status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_COLLECTION) {
        /* The plugin's rule script makes the report from what was collected. */
        if (job->status != NULL) {
            adw_status_page_set_title(job->status, _("Writing the report…"));
            adw_status_page_set_description(job->status, NULL);
        }
        ReportJob *rj = g_new0(ReportJob, 1);
        rj->job = job;
        rj->lines = g_ptr_array_ref(result->lines);
        gaudit_report_run(job->task, job->command, rj->lines, on_report, rj);
        return;
    } else if (status == GAUDIT_RUN_CANCELLED && !gaudit_command_needs_admin(job->command)) {
        show(job, "gaudit-status-unknown-symbolic", _("The search was stopped"),
             _("Nothing is known from this run."));
    } else if (status == GAUDIT_RUN_CANCELLED) {
        show(job, "gaudit-status-unknown-symbolic", _("The check was canceled"),
             _("No password was given, so nothing was checked."));
    } else if (status == GAUDIT_RUN_DENIED) {
        show(job, "gaudit-status-unknown-symbolic", _("Not authorized"),
             gaudit_session_can_elevate()
                 ? _("The password was not accepted, or this account may not run administrator checks.")
                 : _("This check needs administrator rights, and this account cannot get them here."));
    } else {
        show(job, "gaudit-status-unknown-symbolic", _("The check could not be completed"),
             _("Nothing is known from this run."));
    }
    job_free(job);
}

/* --- A long run as the user ---------------------------------------------
 *
 * It reports how far it has come, so the user sees it is alive, and after
 * a while page 2 asks whether to go on: the search goes on meanwhile, and
 * Keep Going asks again later. No hard limit for the full run. */

#define ASK_AFTER_US (10 * 60 * G_USEC_PER_SEC)

static void on_keep_going(GtkButton *button, gpointer user_data)
{
    (void)button;
    RunJob *job = user_data;
    job->next_ask = g_get_monotonic_time() + ASK_AFTER_US;
    if (job->status != NULL) {
        set_child(job->status, NULL, TRUE);
        adw_status_page_set_title(job->status, _(job->task->run_running));  /* searching again */
    }
}

static void on_stop(GtkButton *button, gpointer user_data)
{
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    gaudit_session_cancel_for(((RunJob *)user_data)->command);  /* on_run_done says it was stopped */
}

static gboolean on_tick(gpointer user_data)
{
    RunJob *job = user_data;
    if (job->status == NULL || gaudit_session_running_for(job->command) == NULL) {
        job->tick_id = 0;
        return G_SOURCE_REMOVE;
    }
    const char *where = NULL;
    guint64 n = gaudit_session_progress(job->command, &where);
    /* The count at this second, the oldest of the last ten dropped. */
    if (job->n_counts == RATE_WINDOW) {
        memmove(job->counts, job->counts + 1, (RATE_WINDOW - 1) * sizeof job->counts[0]);
        memmove(job->times, job->times + 1, (RATE_WINDOW - 1) * sizeof job->times[0]);
        job->n_counts--;
    }
    job->counts[job->n_counts] = n;
    job->times[job->n_counts++] = g_get_monotonic_time();
    if (n > 0) {
        /* Translators: %s is a number, e.g. "1 234 567". */
        g_autofree char *count = g_strdup_printf("%'" G_GUINT64_FORMAT, n);
        g_autofree char *shown = where != NULL ? g_utf8_make_valid(where, -1) : NULL;
        /* The progress line is plain text, never markup: the folder comes
         * from the system. */
        const char *safe = shown;
        g_autofree char *text = safe != NULL
            /* Translators: "<count> … · now in <folder>", e.g. "/mnt/backup". */
            ? g_strdup_printf(ngettext("Looked at %s file or folder so far · now in %s",
                                       "Looked at %s files and folders so far · now in %s",
                                       (gulong)n), count, safe)
            : g_strdup_printf(ngettext("Looked at %s file or folder so far.",
                                       "Looked at %s files and folders so far.", (gulong)n), count);
        /* How fast, over the last seconds: once there are a few to go by. */
        gint64 span = job->times[job->n_counts - 1] - job->times[0];
        if (job->n_counts >= 3 && span > 0) {
            guint64 done = n - job->counts[0];
            guint64 rate = done * G_USEC_PER_SEC / (guint64)span;
            g_autofree char *per = g_strdup_printf("%'" G_GUINT64_FORMAT, rate);
            g_autofree char *speed = rate == 0
                ? g_strdup(_("Under one file or folder a second here, so the folder is slow."))
                /* Translators: %s is a number, e.g. "1 234". */
                : g_strdup_printf(ngettext("About %s file or folder a second here.",
                                           "About %s files and folders a second here.", (gulong)rate),
                                  per);
            g_autofree char *both = g_strconcat(text, "\n", speed, NULL);
            set_progress(job->status, both);
        } else {
            set_progress(job->status, text);
        }
    }
    if (job->ask == NULL && g_get_monotonic_time() >= job->next_ask) {
        adw_status_page_set_title(job->status, _("The search is taking a long time. Keep going?"));
        /* Side by side, as a dialog's buttons. */
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
        gtk_box_set_homogeneous(GTK_BOX(box), TRUE);
        GtkWidget *go = gaudit_action_button_new(_("Keep Going"), FALSE, TRUE);
        gtk_widget_set_halign(go, GTK_ALIGN_FILL);
        g_signal_connect(go, "clicked", G_CALLBACK(on_keep_going), job);
        GtkWidget *stop = gaudit_action_button_new(_("Stop"), FALSE, FALSE);
        gtk_widget_add_css_class(stop, "destructive-action");
        gtk_widget_set_halign(stop, GTK_ALIGN_FILL);
        g_signal_connect(stop, "clicked", G_CALLBACK(on_stop), job);
        gtk_box_append(GTK_BOX(box), stop);
        gtk_box_append(GTK_BOX(box), go);
        set_child(job->status, box, TRUE);
        job->ask = box;
        g_object_add_weak_pointer(G_OBJECT(box), (gpointer *)&job->ask);
    }
    return G_SOURCE_CONTINUE;
}

/* While a run as the user goes on: its progress, every second. */
static void watch_progress(RunJob *job)
{
    if (gaudit_command_needs_admin(job->command) || job->tick_id != 0)
        return;
    job->next_ask = g_get_monotonic_time() + ASK_AFTER_US;
    job->tick_id = g_timeout_add_seconds(1, on_tick, job);
}

/* --- A run already under way --------------------------------------------
 *
 * Run while an earlier run is still going (e.g. Home's collection): the
 * same command (the same parameters) waits for that run and shows its
 * result, "In progress…"; a different one asks "Already in progress.
 * Restart it?", so a long run, or one out of control, can be stopped. Either
 * way this page's own run starts once the other has ended. A general
 * method for every plugin. */

static void start_or_ask(RunJob *job);

/* The earlier run has ended (finished, or stopped): now ours. */
static void on_other_done(gaudit_run_status status, const GauditRunResult *result,
                          gpointer user_data)
{
    (void)status;
    (void)result;
    RunJob *job = user_data;
    if (job->status == NULL) {
        job_free(job);  /* the page is gone: nobody asked for it any more */
        return;
    }
    set_child(job->status, NULL, TRUE);
    start_or_ask(job);
}

static void on_restart_clicked(GtkButton *button, gpointer user_data)
{
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    gaudit_session_cancel_for(((RunJob *)user_data)->command);  /* on_other_done starts ours */
}

static void on_wait_clicked(GtkButton *button, gpointer user_data)
{
    RunJob *job = user_data;
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    if (job->status != NULL)
        adw_status_page_set_title(job->status, _("Waiting for the other check to finish…"));
}

static void start_or_ask(RunJob *job)
{
    const char *running = gaudit_session_running_for(job->command);
    if (running == NULL) {
        if (job->status != NULL)
            adw_status_page_set_title(job->status, _(job->task->run_running));
        watch_waiting(job);  /* before it starts: it may wait at once */
        if (!gaudit_session_run_args(job->command, (const char *const *)job->args,
                                     on_progress, on_run_done, job)) {
            show(job, "gaudit-status-unknown-symbolic", _("The check could not be started"), NULL);
            job_free(job);
            return;
        }
        watch_progress(job);
        return;
    }
    if (gaudit_session_running_is(job->command, (const char *const *)job->args)) {
        /* The same parameters: that run is this one. */
        if (job->status != NULL) {
            adw_status_page_set_title(job->status, _("In progress…"));
            adw_status_page_set_description(job->status,
                _("This check was already running. Its result is shown here when it is done."));
        }
        gaudit_session_attach(job->command, NULL, on_run_done, job);
        watch_waiting(job);
        watch_progress(job);
        return;
    }
    if (job->restart) {
        /* Search with new parameters: the user has said what to do. */
        if (job->status != NULL)
            adw_status_page_set_title(job->status, _("Starting the search again…"));
        gaudit_session_attach(job->command, NULL, on_other_done, job);
        job->restart = FALSE;
        gaudit_session_cancel_for(job->command);  /* on_other_done starts ours */
        return;
    }
    if (job->status != NULL) {
        adw_status_page_set_title(job->status, _("Already in progress. Restart it?"));
        adw_status_page_set_description(job->status,
            _("Another check is still running. You can stop it and start this one, or wait: this "
              "one then starts when the other has finished."));
        /* Side by side, as a dialog's buttons. */
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
        gtk_box_set_homogeneous(GTK_BOX(box), TRUE);
        GtkWidget *restart = gaudit_action_button_new(_("Stop and Restart"), FALSE, FALSE);
        gtk_widget_add_css_class(restart, "destructive-action");
        gtk_widget_set_halign(restart, GTK_ALIGN_FILL);
        g_signal_connect(restart, "clicked", G_CALLBACK(on_restart_clicked), job);
        GtkWidget *wait = gaudit_action_button_new(_("Wait"), FALSE, FALSE);
        gtk_widget_set_halign(wait, GTK_ALIGN_FILL);
        g_signal_connect(wait, "clicked", G_CALLBACK(on_wait_clicked), job);
        gtk_box_append(GTK_BOX(box), wait);
        gtk_box_append(GTK_BOX(box), restart);
        set_child(job->status, box, TRUE);
    }
    gaudit_session_attach(job->command, NULL, on_other_done, job);
}

AdwNavigationPage *gaudit_cached_report_page_new(const GauditTaskInfo *task)
{
    const char *command = NULL;
    GPtrArray *lines = gaudit_cache_lines(task, NULL);
    if (lines == NULL || (command = gaudit_cache_command(task)) == NULL)
        return NULL;
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    adw_status_page_set_icon_name(status, "gaudit-status-unknown-symbolic");
    adw_status_page_set_title(status, _("Writing the report…"));
    with_parameters(status, task);
    AdwNavigationPage *page = gaudit_page_wrap(GTK_WIDGET(status), _("Report"), "report");
    RunJob *job = g_new0(RunJob, 1);
    job->status = status;
    job->task = task;
    g_object_add_weak_pointer(G_OBJECT(status), (gpointer *)&job->status);
    ReportJob *rj = g_new0(ReportJob, 1);
    rj->job = job;
    rj->lines = g_ptr_array_ref(lines);
    gaudit_report_run(task, command, rj->lines, on_report, rj);
    return page;
}

static AdwNavigationPage *gaudit_run_page_new_with(const GauditTaskInfo *task, const char *command,
                                                   const char *const *args, gboolean fresh,
                                                   gboolean restart);

AdwNavigationPage *gaudit_run_page_new(const GauditTaskInfo *task)
{
    return gaudit_run_page_new_with(task, task->run_command, NULL, TRUE, FALSE);
}

/* page 2 for command with args (NULL: Home's, simplified); fresh: the
 * plugin's own parameters as they are now. */
static AdwNavigationPage *gaudit_run_page_new_with(const GauditTaskInfo *task, const char *command,
                                                   const char *const *args, gboolean fresh,
                                                   gboolean restart)
{
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    /* Not known yet: the question-mark shield, never a spinner in its place,
     * which also left the status page's picture smaller. */
    adw_status_page_set_icon_name(status, "gaudit-status-unknown-symbolic");
    adw_status_page_set_title(status, _(task->run_running));
    with_parameters(status, task);
    AdwNavigationPage *page = gaudit_page_wrap(GTK_WIDGET(status), _("Report"), "run");

    RunJob *job = g_new0(RunJob, 1);
    job->status = status;
    job->task = task;
    /* The parameters as they are now: changing them later is another run. */
    job->command = g_strdup(command);
    job->args = fresh ? gaudit_task_run_args(task) : args != NULL ? g_strdupv((char **)args) : NULL;
    job->restart = restart;
    g_object_add_weak_pointer(G_OBJECT(status), (gpointer *)&job->status);
    start_or_ask(job);
    return page;
}

/* The command task's report at level comes from: its own at that level or
 * the nearest below, else its lowest, so every plugin has a report. */
static const char *level_command(const GauditTaskInfo *task, guint level)
{
    const char *command = gaudit_task_home_command(task, level);
    if (command == NULL) {
        guint from = gaudit_task_home_from(task);
        command = from < GAUDIT_LEVEL_COUNT ? gaudit_task_home_command(task, from) : NULL;
    }
    return command;
}

AdwNavigationPage *gaudit_level_report_page_new(const GauditTaskInfo *task, guint level)
{
    const char *command = level_command(task, level);
    if (command == NULL)
        return NULL;
    /* Collected before at this level: its report, without collecting again. */
    if (gaudit_cache_select(task, command)) {
        AdwNavigationPage *page = gaudit_cached_report_page_new(task);
        if (page != NULL)
            return page;
    }
    /* Under way (Home's, at this level): follow it; otherwise a new one. */
    g_auto(GStrv) args = gaudit_task_level_args(task, command);
    return gaudit_run_page_new_with(task, command, (const char *const *)args, FALSE, FALSE);
}

AdwNavigationPage *gaudit_level_report_page_fresh(const GauditTaskInfo *task, guint level)
{
    const char *command = level_command(task, level);
    if (command == NULL)
        return NULL;
    g_auto(GStrv) args = gaudit_task_level_args(task, command);
    return gaudit_run_page_new_with(task, command, (const char *const *)args, FALSE, FALSE);
}

AdwNavigationPage *gaudit_level_report_page_search(const GauditTaskInfo *task, guint level)
{
    const char *command = level_command(task, level);
    if (command == NULL)
        return NULL;
    g_auto(GStrv) args = gaudit_task_level_args(task, command);
    return gaudit_run_page_new_with(task, command, (const char *const *)args, FALSE, TRUE);
}

AdwNavigationPage *gaudit_run_page_follow(const GauditTaskInfo *task)
{
    const char *command = gaudit_session_running_for(task->run_command);
    if (command == NULL)
        return NULL;
    return gaudit_run_page_new_with(task, command, gaudit_session_running_args(command), FALSE, FALSE);
}

AdwNavigationPage *gaudit_run_page_again(const GauditTaskInfo *task)
{
    /* The same command again, with the parameters as they are now. */
    const char *command = gaudit_cache_command(task);
    if (command == NULL)
        command = task->run_command;
    g_auto(GStrv) args = gaudit_task_level_args(task, command);
    return gaudit_run_page_new_with(task, command, (const char *const *)args, FALSE, FALSE);
}
