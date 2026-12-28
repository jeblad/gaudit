/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib-unix.h>
#include <glib/gi18n.h>
#include <signal.h>
#include <string.h>

#include "gaudit-shield-color.h"
#include "gaudit-app.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "gaudit-updates.h"
#include "gaudit-run-page.h"
#include "gaudit-self.h"
#include "gaudit-session.h"
#include "gaudit-task.h"
#include "gaudit-window.h"
#include "gaudit/backend.h"
#include "gaudit/model.h"

struct _GauditApp {
    AdwApplication parent_instance;
    gaudit_model *model;
    gboolean self_done;  /* gAudit has checked itself in this session */
    gboolean search_secrets;  /* started from Private Files' notification */
};

G_DEFINE_FINAL_TYPE(GauditApp, gaudit_app, ADW_TYPE_APPLICATION)

/* --- Home's summary ----------------------------------------------------------
 *
 * Every row on Home comes from a plugin's report (the
 * probes moved into their plugins), so the summary is the model's, made
 * up from the reports as they come in. */

static void refresh_status(GauditApp *self, GauditWindow *view)
{
    gaudit_window_begin_status(view);
    gaudit_window_finish_status(view, gaudit_model_summary(self->model));
}

/* Sidebar icons sit on a filled circle. It is gray, like the row
 * highlight, for pages that exist but are not shown, and accent-colored
 * for the page that is open. Row backgrounds (hover, selected) come from
 * the "navigation-sidebar" style. */
static const char app_css[] =
    ".navigation-sidebar row .sidebar-icon {\n"
    "  -gtk-icon-size: 16px;\n"
    "  min-width: 16px;\n"
    "  min-height: 16px;\n"
    "  padding: 8px;\n"
    "  border-radius: 9999px;\n"
    "  background-color: alpha(var(--window-fg-color), 0.1);\n"
    "  color: var(--window-fg-color);\n"
    "}\n"
    ".navigation-sidebar row:selected .sidebar-icon {\n"
    "  background-color: var(--accent-bg-color);\n"
    "  color: var(--accent-fg-color);\n"
    "}\n"
    /* A default button that has nothing to do looks like any button that
     * has nothing to do: the accent says "this is the way on", and a gray
     * one is not. */
    "button.suggested-action:disabled {\n"
    "  background-color: alpha(currentColor, 0.1);\n"
    "  color: inherit;\n"
    "}\n"
    /* A group gets a faint background while the pointer is over it, so it
     * is clear what belongs to it, and on Home which group the chevron
     * leads into. The shadow's spread draws it a little
     * outside the group without moving anything. */
    "preferencesgroup {\n"
    "  border-radius: 12px;\n"
    "  transition: background-color 150ms, box-shadow 150ms;\n"
    "}\n"
    "preferencesgroup:hover {\n"
    "  background-color: alpha(currentColor, 0.04);\n"
    "  box-shadow: 0 0 0 6px alpha(currentColor, 0.04);\n"
    "}\n"
    /* Not on a choice in Set Up: nothing to tell apart. */
    "preferencesgroup.gaudit-no-hover:hover {\n"
    "  background-color: transparent;\n"
    "  box-shadow: none;\n"
    "}\n";

/* --- Home's tasks at the chosen level ---------------------------------------
 *
 * Those that run as the user all start at once, each in
 * its orchestrator, so the quick ones answer soon and the user has
 * something to work with while the heaviest go on. Those that need
 * administrator rights go one after another, started at the same time as
 * the others: the helper takes one at a time, the first waits for the
 * switch, and within the lease one password covers all. A canceled or
 * refused password stops the rest of them: asking again at once would
 * only annoy. Results themselves, from here or from a task's own page,
 * arrive through on_session_result. */

typedef struct {
    GauditApp *app;
    GauditWindow *view;
    guint level;
    gboolean reuse;  /* a level picked: what is kept for that level is used, not collected again */
    GArray *admins;  /* gsize: the task indexes that need the password, in turn */
    guint pos;       /* the next of them */
    gsize current;   /* the one of them under way */
    gboolean admin_busy;
    guint pending;   /* runs as the user still under way */
    gaudit_run_status stopped;  /* why the admins still waiting did not run */
    gboolean again;  /* asked for anew (another level, Reload): start over when done */
} LevelJob;

typedef struct {
    LevelJob *job;
    gsize index;
} LevelRun;

static LevelJob *level_job;  /* the one under way, if any */

static void level_next(LevelJob *job);
static void start_level_job(GauditApp *app, GauditWindow *view, gboolean reuse);

/* The command for an entry of the queue: a task's at the job's level, or
 * gAudit checking itself (GAUDIT_WINDOW_SELF). */
static const char *job_command(const LevelJob *job, gsize index)
{
    if (index == GAUDIT_WINDOW_SELF)
        return GAUDIT_SELF_COMMAND;
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    return index < n_tasks ? gaudit_task_home_command(&tasks[index], job->level) : NULL;
}

/* Once every run is done: those still waiting lose their spinner, with
 * why said. */
static void level_maybe_finish(LevelJob *job)
{
    if (job->pending > 0 || job->admin_busy)
        return;
    for (guint p = job->pos; p < job->admins->len; p++)
        gaudit_window_task_failed(job->view, g_array_index(job->admins, gsize, p), job->stopped);
    gaudit_window_set_worst(job->view, gaudit_model_summary(job->app->model));
    GauditApp *app = job->app;
    GauditWindow *view = job->view;
    gboolean again = job->again, reuse = job->reuse;
    g_array_unref(job->admins);
    g_free(job);
    level_job = NULL;
    if (again)
        start_level_job(app, view, reuse);
    g_object_unref(view);
    g_object_unref(app);
}

/* A result is already in place (on_session_result); only say why nothing
 * came. */
static void say_failed(LevelJob *job, gsize index, gaudit_run_status status, const GauditRunResult *result)
{
    if (status != GAUDIT_RUN_OK || result == NULL)
        gaudit_window_task_failed(job->view, index, status == GAUDIT_RUN_OK ? GAUDIT_RUN_FAILED : status);
}

static void on_user_done(gaudit_run_status status, const GauditRunResult *result, gpointer user_data)
{
    LevelRun *r = user_data;
    LevelJob *job = r->job;
    say_failed(job, r->index, status, result);
    g_free(r);
    job->pending--;
    level_maybe_finish(job);
}

static void on_admin_done(gaudit_run_status status, const GauditRunResult *result, gpointer user_data)
{
    LevelJob *job = user_data;
    say_failed(job, job->current, status, result);
    job->admin_busy = FALSE;
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED) {
        job->stopped = status;  /* the rest stay waiting, said in level_maybe_finish */
        level_maybe_finish(job);
        return;
    }
    level_next(job);
}

/* Starts index's run; FALSE when it is not started (kept from before, or
 * its plugin already at work), and then it is done here. */
static gboolean level_start(LevelJob *job, gsize index, GauditRunDoneFn done, gpointer data)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    /* A level picked again: its collection kept from before makes the report
     * again (on_cache_changed puts it on Home), without collecting. */
    if (job->reuse && index < n_tasks && gaudit_cache_select(&tasks[index], job_command(job, index))) {
        gaudit_cache_changed(&tasks[index]);
        return FALSE;
    }
    /* With the plugin's parameters at the level of its full run (one collection for Home and the plugin's page). */
    g_auto(GStrv) args = index < n_tasks ? gaudit_task_level_args(&tasks[index], job_command(job, index)) : NULL;
    if (!gaudit_session_run_args(job_command(job, index), (const char *const *)args, NULL, done, data)) {
        /* The same plugin is already at work (e.g. from its own page). */
        gaudit_window_task_failed(job->view, index, GAUDIT_RUN_OK);
        return FALSE;
    }
    return TRUE;
}

/* What a check is called on Home, for those waiting behind it. */
static const char *job_title(gsize index)
{
    if (index == GAUDIT_WINDOW_SELF)
        return _("The program's self-check");
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    return index < n_tasks ? _(tasks[index].title) : "";
}

/* The next of those that need the password; those after it wait behind it
 * (no spinner until their own turn). */
static void level_next(LevelJob *job)
{
    while (job->pos < job->admins->len) {
        job->current = g_array_index(job->admins, gsize, job->pos++);
        gaudit_window_task_queued(job->view, job->current, NULL);
        if (level_start(job, job->current, on_admin_done, job)) {
            job->admin_busy = TRUE;
            for (guint p = job->pos; p < job->admins->len; p++)
                gaudit_window_task_queued(job->view, g_array_index(job->admins, gsize, p),
                                          job_title(job->current));
            return;
        }
    }
    level_maybe_finish(job);
}

/* The checks of the level chosen, when the app opens, on Reload and when a
 * level is picked (reuse: what is kept for that level is used). Those that need administrator rights wait for the switch
 * (the password is never asked for otherwise). */
static void start_level_job(GauditApp *app, GauditWindow *view, gboolean reuse)
{
    if (level_job != NULL) {
        /* Asked for anew while one is under way: that one finishes first,
         * then this starts; one that waits for the password would never
         * finish, so it stops now. */
        level_job->again = TRUE;
        level_job->reuse = reuse;
        if (level_job->admin_busy) {
            const char *command = job_command(level_job, level_job->current);
            if (gaudit_session_waiting_for(command))
                gaudit_session_cancel_for(command);
        }
        return;
    }
    guint level = gaudit_window_home_level(view);
    LevelJob *job = g_new0(LevelJob, 1);
    job->app = g_object_ref(app);
    job->view = g_object_ref(view);
    job->level = level;
    job->reuse = reuse;
    job->stopped = GAUDIT_RUN_OK;
    job->admins = g_array_new(FALSE, FALSE, sizeof(gsize));
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    g_autoptr(GArray) users = g_array_new(FALSE, FALSE, sizeof(gsize));
    for (gsize i = 0; i < n_tasks; i++)
        if (gaudit_task_home_command(&tasks[i], level) != NULL)
            g_array_append_val(gaudit_task_home_needs_admin(&tasks[i], level) ? job->admins : users, i);
    if (level >= GAUDIT_LEVEL_THOROUGH && !(reuse && app->self_done)) {
        /* gAudit checking itself, last: it needs the password. */
        gsize self_index = GAUDIT_WINDOW_SELF;
        g_array_append_val(job->admins, self_index);
    }
    level_job = job;
    /* Every task has its spinner from the start, and loses it only when
     * its own run is done. */
    for (guint p = 0; p < users->len; p++)
        gaudit_window_task_running(view, g_array_index(users, gsize, p));
    for (guint p = 0; p < job->admins->len; p++)
        gaudit_window_task_running(view, g_array_index(job->admins, gsize, p));
    /* Held until every user run has been started, so none finishing at once
     * ends the job early. */
    job->pending = 1;
    for (guint p = 0; p < users->len; p++) {
        LevelRun *r = g_new0(LevelRun, 1);
        r->job = job;
        r->index = g_array_index(users, gsize, p);
        if (level_start(job, r->index, on_user_done, r))
            job->pending++;
        else
            g_free(r);
    }
    job->pending--;
    level_next(job);
}

/* Reload on Home: Home's checks again, as when the app opens, and the
 * reports at the chosen level; it is an explicit act, so those that need
 * the password ask for it. */
static void refresh_status(GauditApp *self, GauditWindow *view);

static void on_reload_home(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    GtkWindow *win = gtk_application_get_active_window(GTK_APPLICATION(app));
    if (!GAUDIT_IS_WINDOW(win))
        return;
    refresh_status(GAUDIT_APP(app), GAUDIT_WINDOW(win));
    start_level_job(GAUDIT_APP(app), GAUDIT_WINDOW(win), FALSE);
}

static void on_run_level(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    GtkWindow *win = gtk_application_get_active_window(GTK_APPLICATION(app));
    if (GAUDIT_IS_WINDOW(win))
        start_level_job(GAUDIT_APP(app), GAUDIT_WINDOW(win), TRUE);
}

/* The switch in the header bar, the only thing that asks for the password.
 * Checks waiting for administrator rights go on (the first asks); with
 * none waiting, it only gets the rights, which then cover what comes next
 * within the lease. The switch itself follows the helper
 * (on_elevated_changed), so a canceled or refused password leaves it as
 * it was, and ends the checks that waited. */
static void on_elevate_done(gaudit_run_status status, const GauditRunResult *result,
                            gpointer app)
{
    (void)status;
    (void)result;
    (void)app;
}

static void on_elevate(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    /* The banners go once nothing waits any more (on_waiting). */
    if (gaudit_session_resume() || gaudit_session_elevated())
        return;
    gaudit_session_run("elevate", NULL, on_elevate_done, app);  /* FALSE: already asked for */
}

/* What waits for administrator rights, by the run's command: the title it
 * is said by. */
static GHashTable *wanted;

/* The banner's text: the one that waits by name, several said together. */
static char *wanted_text(void)
{
    guint n = wanted != NULL ? g_hash_table_size(wanted) : 0;
    if (n == 0)
        return NULL;
    if (n > 1)
        return g_strdup(_("Some checks need administrator rights"));
    GHashTableIter it;
    gpointer title;
    g_hash_table_iter_init(&it, wanted);
    g_hash_table_iter_next(&it, NULL, &title);
    /* Translators: %s is a plugin, e.g. "Updates". */
    return title != NULL ? g_strdup_printf(_("%s needs administrator rights"), (const char *)title)
                         : g_strdup(_("A change needs administrator rights"));
}

/* A check waits for administrator rights, or no longer does: every page's
 * banner says what waits, with Unlock…; on Home, the waiting row says so. */
static void on_waiting(const char *command, gboolean waiting, gboolean first, gpointer app)
{
    (void)first;
    gsize index;
    const GauditTaskInfo *task = gaudit_task_for_command(command, &index);
    gboolean is_self = g_strcmp0(command, GAUDIT_SELF_COMMAND) == 0;
    if (wanted == NULL)
        wanted = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    if (waiting)
        g_hash_table_insert(wanted, g_strdup(command),
                            task != NULL ? g_strdup(_(task->title))
                            : is_self ? g_strdup(_("The program's self-check")) : NULL);
    else
        g_hash_table_remove(wanted, command);
    if (!gaudit_session_any_waiting())
        g_hash_table_remove_all(wanted);
    g_autofree char *text = wanted_text();
    for (GList *w = gtk_application_get_windows(GTK_APPLICATION(app)); w != NULL; w = w->next) {
        if (!GAUDIT_IS_WINDOW(w->data))
            continue;
        GauditWindow *view = GAUDIT_WINDOW(w->data);
        gaudit_window_set_wanted(view, text);
        if (task != NULL)
            gaudit_window_task_waiting(view, index, waiting);
        else if (is_self)
            gaudit_window_task_waiting(view, GAUDIT_WINDOW_SELF, waiting);
    }
}

/* --- Actions (primary menu and shortcuts) --------------------------------- */

static GtkWidget *active_window(gpointer app)
{
    return GTK_WIDGET(gtk_application_get_active_window(GTK_APPLICATION(app)));
}

static void on_preferences(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    AdwPreferencesDialog *dialog = ADW_PREFERENCES_DIALOG(adw_preferences_dialog_new());
    AdwPreferencesPage *page = ADW_PREFERENCES_PAGE(adw_preferences_page_new());
    adw_preferences_page_set_title(page, _("General"));
    adw_preferences_page_set_icon_name(page, "preferences-system-symbolic");
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_description(group, _("There is nothing to set yet."));
    adw_preferences_page_add(page, group);
    adw_preferences_dialog_add(dialog, page);
    adw_dialog_present(ADW_DIALOG(dialog), active_window(app));
}

static const struct {
    const char *title;  /* N_() */
    const char *accel;
} shortcuts[] = {
    { N_("Open Main Menu"),     "F10" },
    { N_("Preferences"),        "<Control>comma" },
    { N_("Keyboard Shortcuts"), "<Control>question" },
    { N_("Quit"),               "<Control>q" },
};

static void on_shortcuts(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
#if ADW_CHECK_VERSION(1, 8, 0)
    AdwShortcutsDialog *dialog = ADW_SHORTCUTS_DIALOG(adw_shortcuts_dialog_new());
    AdwShortcutsSection *section = adw_shortcuts_section_new(NULL);
    for (gsize i = 0; i < G_N_ELEMENTS(shortcuts); i++)
        adw_shortcuts_section_add(section,
            adw_shortcuts_item_new(_(shortcuts[i].title), shortcuts[i].accel));
    adw_shortcuts_dialog_add(dialog, section);
    adw_dialog_present(ADW_DIALOG(dialog), active_window(app));
#else
    /* libadwaita < 1.8 (e.g. Debian 13) has no AdwShortcutsDialog; show the
     * same list as rows, avoiding the deprecated GtkShortcutsWindow. */
    AdwPreferencesDialog *dialog = ADW_PREFERENCES_DIALOG(adw_preferences_dialog_new());
    adw_dialog_set_title(ADW_DIALOG(dialog), _("Keyboard Shortcuts"));
    AdwPreferencesPage *page = ADW_PREFERENCES_PAGE(adw_preferences_page_new());
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    for (gsize i = 0; i < G_N_ELEMENTS(shortcuts); i++) {
        AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), _(shortcuts[i].title));
        GtkWidget *label = gtk_shortcut_label_new(shortcuts[i].accel);
        gtk_widget_set_valign(label, GTK_ALIGN_CENTER);
        adw_action_row_add_suffix(row, label);
        adw_preferences_group_add(group, GTK_WIDGET(row));
    }
    adw_preferences_page_add(page, group);
    adw_preferences_dialog_add(dialog, page);
    adw_dialog_present(ADW_DIALOG(dialog), active_window(app));
#endif
}

static void on_about(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    AdwAboutDialog *about = ADW_ABOUT_DIALOG(adw_about_dialog_new());
    adw_about_dialog_set_application_name(about, GAUDIT_APP_NAME);
    adw_about_dialog_set_application_icon(about, GAUDIT_APP_ID);
    adw_about_dialog_set_version(about, GAUDIT_VERSION);
    adw_about_dialog_set_comments(about, _("Check the security status of this computer"));
    adw_about_dialog_set_developer_name(about, GAUDIT_DEVELOPER);
    adw_about_dialog_set_copyright(about, "© 2026 " GAUDIT_DEVELOPER);
    adw_about_dialog_set_license_type(about, GTK_LICENSE_GPL_3_0_ONLY);
    adw_about_dialog_set_website(about, GAUDIT_WEBSITE);
    adw_about_dialog_set_issue_url(about, GAUDIT_WEBSITE "/issues");
    /* Translators: Replace with your names, one per line. */
    const char *credits = _("translator-credits");
    if (g_strcmp0(credits, "translator-credits") != 0)
        adw_about_dialog_set_translator_credits(about, credits);
    adw_dialog_present(ADW_DIALOG(about), active_window(app));
}

static void on_quit(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    /* TODO: ask about running jobs first (see AGENTS.md, User interface). */
    g_application_quit(G_APPLICATION(app));
}

static void on_search_secrets(GSimpleAction *action, GVariant *param, gpointer app);

static const GActionEntry app_actions[] = {
    { .name = "preferences", .activate = on_preferences },
    { .name = "shortcuts",   .activate = on_shortcuts },
    { .name = "about",       .activate = on_about },
    { .name = "quit",        .activate = on_quit },
    { .name = "run-level",    .activate = on_run_level },
    { .name = "reload-home",  .activate = on_reload_home },
    { .name = "elevate",      .activate = on_elevate },
    { .name = "search-secrets", .activate = on_search_secrets },
};

static void set_accel(GApplication *app, const char *action, const char *accel)
{
    const char *accels[] = { accel, NULL };
    gtk_application_set_accels_for_action(GTK_APPLICATION(app), action, accels);
}

/* Every result of a run, whoever started it (Home's button or a task's
 * page 2): into the model under the task's id, replacing an earlier one,
 * and onto Home's row for that task in every window, so the two never
 * disagree. */
/* A task's latest result onto its Home row in every window, and into the
 * model under the task's id, so the summary counts it. */
static void record(GauditApp *self, gsize i, gaudit_verdict verdict, const char *title,
                   GPtrArray *rows)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (gaudit_model_add_finding(self->model, tasks[i].id, verdict) != GAUDIT_OK)
        g_warning("gaudit: could not record finding %s", tasks[i].id);
    gaudit_verdict worst = gaudit_model_summary(self->model);
    for (GList *w = gtk_application_get_windows(GTK_APPLICATION(self)); w != NULL; w = w->next)
        if (GAUDIT_IS_WINDOW(w->data)) {
            gaudit_window_task_report(GAUDIT_WINDOW(w->data), i, verdict, title, rows);
            gaudit_window_set_worst(GAUDIT_WINDOW(w->data), worst);
        }
}

typedef struct {
    GauditApp *app;
    gsize task;
} CachedReport;

/* The report on a new collection: its verdict and title for Home. */
static void on_cached_report(GauditReport *report, gpointer user_data)
{
    CachedReport *c = user_data;
    gsize n_tasks;
    const GauditTaskInfo *task = &gaudit_tasks_get(&n_tasks)[c->task];
    g_autofree char *title = report != NULL ? gaudit_report_title(report, task->text_domain)
                                            : g_strdup(_("The report could not be made"));
    g_autoptr(GPtrArray) rows = report != NULL ? gaudit_report_home_rows(report, task->text_domain)
                                               : NULL;
    record(c->app, c->task, gaudit_report_verdict(report), title, rows);
    gaudit_report_free(report);
    g_object_unref(c->app);
    g_free(c);
}

/* A cached collection changed in place (a finding checked again after a
 * fix): Home's row follows, from the same cache. */
static void on_cache_changed(const GauditTaskInfo *task, gpointer app)
{
    gsize index;
    const char *command = gaudit_cache_command(task);
    GPtrArray *lines = gaudit_cache_lines(task, NULL);
    if (command == NULL || lines == NULL || gaudit_task_for_command(command, &index) != task)
        return;
    CachedReport *c = g_new0(CachedReport, 1);
    c->app = g_object_ref(GAUDIT_APP(app));
    c->task = index;
    gaudit_report_run(task, command, lines, on_cached_report, c);
}

static void on_session_result(const char *command, const GauditRunResult *result,
                              gpointer app)
{
    GauditApp *self = GAUDIT_APP(app);
    if (result->kind == GAUDIT_RESULT_SELF) {
        /* gAudit checking itself: in the model like a task, so a sign that
         * gAudit has been changed makes the summary worse. */
        if (g_strcmp0(command, GAUDIT_SELF_COMMAND) != 0)
            return;
        self->self_done = TRUE;
        /* A developer build has nothing to compare its files with: that
         * does not apply, so it is not counted. */
        if (!gaudit_self_not_applicable(result)
            && gaudit_model_add_finding(self->model, GAUDIT_SELF_ID,
                                        gaudit_self_verdict(&result->self)) != GAUDIT_OK)
            g_warning("gaudit: could not record finding %s", GAUDIT_SELF_ID);
        gaudit_verdict worst = gaudit_model_summary(self->model);
        for (GList *w = gtk_application_get_windows(GTK_APPLICATION(self)); w != NULL; w = w->next)
            if (GAUDIT_IS_WINDOW(w->data)) {
                gaudit_window_self_report(GAUDIT_WINDOW(w->data), result);
                gaudit_window_set_worst(GAUDIT_WINDOW(w->data), worst);
            }
        return;
    }
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    /* Every task has its row in its group on Home: its result is kept for
     * the session, shown there, and counts in the summary. */
    gsize found;
    if (gaudit_task_for_command(command, &found) == NULL)
        return;
    for (gsize i = found; i == found; i++) {
        if (result->kind == GAUDIT_RESULT_COLLECTION) {
            /* Kept for the session; the plugin's report on it decides. Every
             * watcher hears of it: Home makes its rows (on_cache_changed),
             * and a report page open behind a fix page makes itself again,
             * so checking again after a fix shows where it is seen. */
            gaudit_cache_store(&tasks[i], command, result->lines, result->full,
                               (const char *const *)result->args);
            gaudit_cache_changed(&tasks[i]);
            continue;
        }
        g_autofree char *title = gaudit_run_result_title(result);
        record(self, i, gaudit_run_result_verdict(result), title, NULL);
    }
}

/* The user/administrator switch follows the helper in every window. */
static void on_elevated_changed(gboolean on, gpointer app)
{
    for (GList *w = gtk_application_get_windows(GTK_APPLICATION(app)); w != NULL; w = w->next)
        if (GAUDIT_IS_WINDOW(w->data))
            gaudit_window_set_elevated(GAUDIT_WINDOW(w->data), on);
}

/* With the last window gone, so are the elevated rights: nobody would see
 * the switch. (Jobs that go on in the background come later.) */
static void on_window_removed(GtkApplication *app, GtkWindow *window, gpointer user_data)
{
    (void)window;
    (void)user_data;
    /* The last window gone: the app ends. Runs under way stop (the close
     * dialog asked first if one was heavy), and with them the holds they
     * keep on the app. */
    if (gtk_application_get_windows(app) == NULL) {
        gaudit_session_cancel();
        gaudit_session_end();
    }
}

/* Ctrl-C in the terminal, or a plain kill: end at once, no questions. The
 * orchestrators die with the app (PR_SET_PDEATHSIG). */
static gboolean on_quit_signal(gpointer app)
{
    g_application_quit(G_APPLICATION(app));
    return G_SOURCE_CONTINUE;
}

static void gaudit_app_startup(GApplication *app)
{
    G_APPLICATION_CLASS(gaudit_app_parent_class)->startup(app);
    g_unix_signal_add(SIGINT, on_quit_signal, app);
    gaudit_cache_watch(on_cache_changed, app);
    g_unix_signal_add(SIGTERM, on_quit_signal, app);
    gaudit_updates_clean_downloads();  /* nothing left from before */

    /* A selectable label (the command fields) must not select all of its
     * text when it gets focus: the user expects to select it, finds it
     * already selected, and has to undo that first. */
    g_object_set(gtk_settings_get_default(), "gtk-label-select-on-focus", FALSE, NULL);

    gaudit_session_set_elevated_listener(on_elevated_changed, app);
    gaudit_session_watch_waiting(on_waiting, app);
    gaudit_session_set_result_listener(on_session_result, app);
    g_signal_connect(app, "window-removed", G_CALLBACK(on_window_removed), NULL);

    g_action_map_add_action_entries(G_ACTION_MAP(app), app_actions,
                                    G_N_ELEMENTS(app_actions), app);
    /* An account that cannot become administrator has no switch, and the
     * action does nothing either, whatever starts it. */
    if (!gaudit_session_admin_account()) {
        GAction *elevate = g_action_map_lookup_action(G_ACTION_MAP(app), "elevate");
        if (elevate != NULL)
            g_simple_action_set_enabled(G_SIMPLE_ACTION(elevate), FALSE);
    }
    set_accel(app, "app.preferences", "<Control>comma");
    set_accel(app, "app.shortcuts", "<Control>question");
    set_accel(app, "app.quit", "<Control>q");

    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_string(css, app_css);
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),
                                               GTK_STYLE_PROVIDER(css),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);
    gaudit_shield_color_init();
}

/* Private Files' search on a schedule told the user something changed, and
 * the user clicked it (AGENTS.md, "A search on a schedule"): gAudit on
 * Private Files at Normal, the level of that search, searching anew there.
 * Opened for that, no other report runs until the user goes to its page,
 * and Home's when Home is gone to; no password is asked for. */
static void open_search(GauditApp *self, GauditWindow *view, gboolean fresh)
{
    gaudit_window_open_search(view, "core.private-files", GAUDIT_LEVEL_NORMAL, fresh);
    (void)self;
}

static void gaudit_app_activate(GApplication *app)
{
    GauditApp *self = GAUDIT_APP(app);
    GtkWindow *win = gtk_application_get_active_window(GTK_APPLICATION(app));

    if (win == NULL) {
        GauditWindow *view = gaudit_window_new(GTK_APPLICATION(app));
        refresh_status(self, view);
        if (self->search_secrets)
            open_search(self, view, TRUE);
        else
            start_level_job(self, view, FALSE);  /* the password only ever from the switch */
        win = GTK_WINDOW(view);
    }
    self->search_secrets = FALSE;
    gtk_window_present(win);
}

/* The same, asked of gAudit already open: its window goes to the search. */
static void on_search_secrets(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    GtkWindow *win = gtk_application_get_active_window(GTK_APPLICATION(app));
    if (!GAUDIT_IS_WINDOW(win)) {
        GAUDIT_APP(app)->search_secrets = TRUE;
        g_application_activate(G_APPLICATION(app));
        return;
    }
    open_search(GAUDIT_APP(app), GAUDIT_WINDOW(win), FALSE);
    gtk_window_present(win);
}

static void gaudit_app_finalize(GObject *object)
{
    GauditApp *self = GAUDIT_APP(object);

    gaudit_model_free(self->model);
    G_OBJECT_CLASS(gaudit_app_parent_class)->finalize(object);
}

static void gaudit_app_class_init(GauditAppClass *klass)
{
    G_OBJECT_CLASS(klass)->finalize = gaudit_app_finalize;
    G_APPLICATION_CLASS(klass)->startup = gaudit_app_startup;
    G_APPLICATION_CLASS(klass)->activate = gaudit_app_activate;
}

static int on_local_options(GApplication *app, GVariantDict *options, gpointer data)
{
    (void)data;
    /* From Private Files' notification: gAudit already open is told so;
     * otherwise this start opens on the search. */
    if (g_variant_dict_contains(options, "search-secrets")) {
        if (!g_application_register(app, NULL, NULL))
            return 1;
        if (g_application_get_is_remote(app)) {
            g_action_group_activate_action(G_ACTION_GROUP(app), "search-secrets", NULL);
            /* Sent before this start ends. */
            g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
            return 0;
        }
        GAUDIT_APP(app)->search_secrets = TRUE;
    }
#if GAUDIT_DEVELOPER_BUILD
    const char *ids = NULL;
    if (g_variant_dict_lookup(options, "pretend-missing", "&s", &ids)
        && gaudit_capability_pretend_missing(ids) != 0) {
        g_printerr("gaudit: --pretend-missing takes ids like ufw,clamav\n");
        return 2;
    }
    if (g_variant_dict_contains(options, "pretend-not-admin"))
        gaudit_session_pretend_not_admin();
#endif
    return -1;  /* go on */
}

static void gaudit_app_init(GauditApp *self)
{
#if GAUDIT_DEVELOPER_BUILD
    /* Developer builds only: see the pages for missing software. */
    g_application_add_main_option(G_APPLICATION(self), "pretend-missing", 0, G_OPTION_FLAG_NONE,
                                  G_OPTION_ARG_STRING,
                                  "Pretend these tools are not installed (developer builds)",
                                  "ufw,clamav");
    g_application_add_main_option(G_APPLICATION(self), "pretend-not-admin", 0, G_OPTION_FLAG_NONE,
                                  G_OPTION_ARG_NONE,
                                  "Pretend this account cannot become administrator (developer builds)",
                                  NULL);
#endif
    /* Started from Private Files' notification: only opens Private Files and
     * runs its search, so nothing more than a click on the window does. */
    g_application_add_main_option(G_APPLICATION(self), "search-secrets", 0, G_OPTION_FLAG_HIDDEN,
                                  G_OPTION_ARG_NONE, "Open Private Files and search", NULL);
    g_signal_connect(self, "handle-local-options", G_CALLBACK(on_local_options), NULL);
    /* Only fails on out-of-memory, which GLib treats as fatal anyway. */
    if (gaudit_model_new(&self->model) != GAUDIT_OK)
        g_error("gaudit: could not allocate model");
}

GauditApp *gaudit_app_new(void)
{
    return g_object_new(GAUDIT_TYPE_APP,
                        "application-id", GAUDIT_APP_ID,
                        "flags", G_APPLICATION_DEFAULT_FLAGS,
                        NULL);
}
