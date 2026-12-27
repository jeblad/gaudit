/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n.h>
#include <string.h>

#include "gaudit-window.h"
#include "gaudit-environ.h"
#include "gaudit-environ-page.h"
#include "gaudit-help.h"
#include "gaudit-self.h"
#include "gaudit-crossfade.h"
#include "gaudit-category.h"
#include "gaudit-session.h"
#include "gaudit-task.h"
#include "gaudit-task-page.h"
#include "gaudit-run-page.h"
#include "gaudit-report-run.h"
#include "gaudit-report.h"

/* Home's groups: each core plugin's report, under a title of Home's own.
 * The chevron in a group's title leads to the task named by task_id, when
 * this system has it. Titles are N_()-marked. Every row comes from the
 * plugin's report, one per group of it. */
static const struct {
    const char *title;
    const char *task_id;
} home_groups[] = {
    /* Their order on Home is the plugins' list's (gaudit-task.c), as in the
     * sidebar; this table only gives each group its title on Home. */
    { N_("Private Files"), "core.private-files" },
    { N_("Updates"), "core.updates" },
    /* Without Flatpak or Snap their reports do not apply, and the group goes. */
    { N_("Flatpak"), "core.flatpak" },
    { N_("Snap"), "core.snap" },
    { N_("Firewall"), "core.firewall" },
    { N_("Antivirus"), "core.antivirus" },
    { N_("Backup"), "core.backup" },
};
#define N_HOME_GROUPS (sizeof home_groups / sizeof home_groups[0])

/* Home's report levels, as stored in the "home-level" setting. */
static const char *const home_levels[] = { "quick", "normal", "thorough" };
static const char *const home_level_names[] = { N_("Quick"), N_("Normal"), N_("Thorough") };
#define N_HOME_LEVELS (sizeof home_levels / sizeof home_levels[0])

struct _GauditWindow {
    AdwApplicationWindow parent_instance;

    GSettings *settings;  /* NULL when the schema is not installed */
    /* Each page's banner while something waits for administrator rights:
     * what waits, and the button that unlocks it. */
    GPtrArray *banners;
    char *wanted;                /* the banner's text; NULL while nothing waits */
    GPtrArray *warning_toasts;   /* warnings on the page shown now: gone when it is left */
    /* The user/administrator switch, in the content's header bar on every
     * page, left of Reload. GtkBox each, holding "gaudit-as-user" (a button) and
     * "gaudit-elevated" (a menu button); "gaudit-collapsed-only" on the
     * content's. Weak: a page's goes with it. */
    GPtrArray *switches;
    guint progress_id;           /* updates the running rows' counters on Home */

    AdwOverlaySplitView *split;  /* the sidebar beside the content when wide, over it when narrow */
    AdwNavigationView *side_nav;  /* the sidebar: one page, its list */
    GtkListBox *sidebar;          /* the list: Home and the plugins */
    int folder;                   /* the plugin the page shown is within, -1 for Home */
    gboolean syncing;             /* the content is being changed by the window itself */
    GPtrArray *nav;               /* NavEntry: the history of the pages gone to */
    guint nav_at;                 /* the step shown */
    guint nav_watch;              /* told when a collection changes in place */
    gboolean close_confirmed;     /* the user chose to stop a heavy run and close */
    AdwNavigationView *content;

    const gaudit_pkg_backend *pkg;
    gboolean have_status;  /* the summary may be shown */
    gboolean home_deferred;  /* opened on one plugin's search: Home's reports run when Home is gone to */
    int level_restore;       /* the level kept before a search from a notification set its own; -1 none */
    gaudit_verdict worst;

    /* Widgets on the Home page while it exists (weak pointers), so rows
     * can be filled in one by one as their answers arrive. */
    AdwStatusPage *home_status;
    AdwPreferencesGroup *groups[N_HOME_GROUPS];  /* weak */

    /* Results of tasks run from Home (by task index), kept for the
     * session: the latest result of each run, whoever started it. */
    struct {
        gboolean have;
        gaudit_verdict verdict;
        char *title;
        char when[16];
        gboolean running;
        gboolean waiting;  /* its run waits for administrator rights (the switch) */
        char *behind;      /* waits its turn after this check (its title), or NULL */
        const char *note;  /* static, translated: why the last attempt gave nothing */
        GPtrArray *rows;   /* GauditHomeRow: a plugin's condensate of what fails; NULL for a
                              check that gives one result */
    } results[GAUDIT_WINDOW_MAX_TASKS];
    AdwPreferencesGroup *task_groups[GAUDIT_WINDOW_MAX_TASKS];  /* weak: the task's group */
    GPtrArray *more_rows[GAUDIT_WINDOW_MAX_TASKS];  /* its Home rows after the first (owned) */
    AdwActionRow *check_rows[GAUDIT_WINDOW_MAX_TASKS];  /* weak: rows of tasks on Home */
    AdwActionRow *empty_rows[GAUDIT_WINDOW_MAX_TASKS];  /* weak: "no report at this level" */
    GtkWidget *chevrons[GAUDIT_WINDOW_MAX_TASKS];       /* weak: in the plugins' group titles */

    /* gAudit checking itself: its row under "This computer" (weak) and its
     * latest result, kept for the session. */
    AdwActionRow *self_row;
    GauditRunResult *self_result;
    char self_when[16];
    gboolean self_running, self_waiting;
    char *self_behind;      /* waits its turn after this check (its title), or NULL */
    const char *self_note;  /* static, translated: why the last attempt gave nothing */
};

G_DEFINE_FINAL_TYPE(GauditWindow, gaudit_window, ADW_TYPE_APPLICATION_WINDOW)

typedef enum { NAV_HOME, NAV_REPORT, NAV_PAGE } NavKind;
static void nav_go(GauditWindow *self, NavKind kind, int task, AdwNavigationPage *page, gboolean show);

/* --- Home ----------------------------------------------------------------- */

static guint home_level(GauditWindow *self);
static void fill_check_row(GauditWindow *self, gsize i);
static void fill_check_rows(GauditWindow *self);

/* What a check that needs administrator rights says where this account
 * cannot get them: in a remote session, or not an administrator at all. */
static const char *admin_needed_text(void)
{
    return gaudit_session_remote()
        ? _("Not checked: no administrator rights in a remote session")
        : _("Not checked: it needs an administrator's account");
}

/* A run through the helper refused: by the password dialog, or before it
 * where the account cannot get the rights. */
static const char *denied_text(void)
{
    return gaudit_session_can_elevate() ? _("Not checked: the password was not accepted")
                                        : admin_needed_text();
}

/* Whether every check that needs the password at the chosen level has run
 * and passed in this session (the status-ok shield); the others count in
 * the summary as findings. At Quick there are none: the shield stays high. */
static gboolean strict_passed(GauditWindow *self)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    guint level = home_level(self);
    gboolean any = FALSE;
    for (gsize i = 0; i < n_tasks && i < GAUDIT_WINDOW_MAX_TASKS; i++) {
        if (!gaudit_task_home_needs_admin(&tasks[i], level))
            continue;
        if (!self->results[i].have || self->results[i].verdict != GAUDIT_VERDICT_OK)
            return FALSE;
        any = TRUE;
    }
    /* gAudit checking itself needs the password too, at Thorough. */
    if (level >= GAUDIT_LEVEL_THOROUGH) {
        if (self->self_result == NULL)
            return FALSE;
        if (!gaudit_self_not_applicable(self->self_result)) {
            if (gaudit_self_verdict(&self->self_result->self) != GAUDIT_VERDICT_OK)
                return FALSE;
            any = TRUE;
        }
    }
    return any;
}

/* The shields have gAudit's own names, so no icon theme can replace them:
 * their shapes carry the meaning, not only their color (Yaru, for one,
 * draws every level as the same shield in different colors). */
/* The fade is over: the shield it ended on, as a plain icon, unless another
 * status has come since (its own fade then ends the same way). */
static gboolean after_fade(gpointer data)
{
    AdwStatusPage *status = data;
    const char *icon = g_object_get_data(G_OBJECT(status), "gaudit-shield");
    GdkPaintable *now = adw_status_page_get_paintable(status);
    if (icon != NULL && now != NULL && GAUDIT_IS_CROSSFADE(now))
        adw_status_page_set_icon_name(status, icon);
    return G_SOURCE_REMOVE;
}

static void set_summary(AdwStatusPage *status, gboolean have_status, gboolean strict,
                        gaudit_verdict worst)
{
    const char *icon, *title, *description;

    if (!have_status) {
        /* The orchestrator is still working: the question-mark shield, never
         * a spinner in its place, which left Home's shield smaller after it.
         * */
        icon = "gaudit-status-unknown-symbolic";
        title = _("Checking…");
        description = _("Checking the status of this computer.");
    } else {
        switch (worst) {
        case GAUDIT_VERDICT_OK:
            icon = strict ? "gaudit-status-ok-symbolic" : "gaudit-status-high-symbolic";
            title = _("No signs of problems found");
            /* Translators: Keep the meaning: a clean result is not a guarantee. */
            description = _("This does not prove the computer is safe, "
                            "only that the checks found nothing wrong.");
            break;
        case GAUDIT_VERDICT_WARNING:
            icon = "gaudit-status-medium-symbolic";
            title = _("Some things need attention");
            description = NULL;
            break;
        case GAUDIT_VERDICT_CRITICAL:
            icon = "gaudit-status-low-symbolic";
            title = _("Serious problems found");
            description = NULL;
            break;
        case GAUDIT_VERDICT_UNKNOWN:
        default:
            icon = "gaudit-status-unknown-symbolic";
            title = _("Some checks could not be completed");
            description = NULL;
            break;
        }
    }

    /* A shield that changes once the status is in (e.g. from "the simple
     * checks passed" to "every check passed" after the password checks)
     * fades into the new one; the first shield after the spinner just appears. */
    const char *shown = g_object_get_data(G_OBJECT(status), "gaudit-shield");
    if (icon != NULL && shown != NULL && have_status && g_strcmp0(shown, icon) != 0) {
        g_autoptr(GdkPaintable) fade = gaudit_crossfade_new(GTK_WIDGET(status), shown, icon,
                                                            128, 700);
        adw_status_page_set_paintable(status, fade);
        /* Once faded, the plain icon again, as everywhere else. */
        g_timeout_add_full(G_PRIORITY_DEFAULT, 750, after_fade, g_object_ref(status), g_object_unref);
    } else if (icon != NULL) {
        adw_status_page_set_icon_name(status, icon);
    }
    /* The names are static strings. */
    g_object_set_data(G_OBJECT(status), "gaudit-shield", (gpointer)icon);
    adw_status_page_set_title(status, title);
    adw_status_page_set_description(status, description);
}

/* Icon for a verdict. The meaning is also given as an accessible label,
 * so it never depends on color alone. */
static GtkWidget *verdict_icon(gaudit_verdict verdict)
{
    return gaudit_verdict_icon_new(verdict);
}

/* *slot = obj as a weak pointer, letting go of what it pointed to before
 * (a weak pointer is cleared on finalize whatever the slot holds then). */
static void set_weak(gpointer slot, gpointer obj)
{
    GObject **p = slot;
    if (*p != NULL)
        g_object_remove_weak_pointer(*p, (gpointer *)p);
    *p = obj;
    if (obj != NULL)
        g_object_add_weak_pointer(obj, (gpointer *)p);
}

static GtkWidget *row_spinner(void)
{
#if ADW_CHECK_VERSION(1, 6, 0)
    return adw_spinner_new();
#else
    GtkWidget *spinner = gtk_spinner_new();
    gtk_spinner_start(GTK_SPINNER(spinner));
    return spinner;
#endif
}

/* --- Home: report level and groups ------------------------------------------ */

/* A group's chevron: into the plugin, on the report its Home row is a
 * condensate of, made from the cached collection (whatever level that
 * collection is; the full report takes Run). */
static void on_group_chevron_clicked(GtkButton *button, gpointer user_data)
{
    int index = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button), "gaudit-index"));
    if (index > 0)
        nav_go(GAUDIT_WINDOW(user_data), NAV_REPORT, index - 1, NULL, TRUE);
}

/* The level Home runs at; "quick" when unset, unknown or not in the schema. */
static guint home_level(GauditWindow *self)
{
    if (self->settings == NULL)
        return 0;
    g_autoptr(GSettingsSchema) schema = NULL;
    g_object_get(self->settings, "settings-schema", &schema, NULL);
    if (schema == NULL || !g_settings_schema_has_key(schema, "home-level"))
        return 0;
    g_autofree char *level = g_settings_get_string(self->settings, "home-level");
    for (guint i = 0; i < N_HOME_LEVELS; i++)
        if (g_strcmp0(level, home_levels[i]) == 0)
            return i;
    return 0;
}

/* A group: a plugin's report on Home, its rows one per group of the
 * report; the title's chevron leads to the plugin (task index, -1 for
 * none). When nothing of it is shown at the chosen level, a row says so,
 * so no plugin drops out of the list; when its report does not apply here,
 * the group goes. slot: where to keep the group. */
static const GauditTaskInfo *task_at(gsize i);
static void group_text(AdwPreferencesGroup *group, const char *text, const char *more);
static void set_group_when(AdwPreferencesGroup *group, const GauditTaskInfo *task, const char *when,
                           gboolean show);

static GtkWidget *build_group(GauditWindow *self, const char *title, int task, AdwPreferencesGroup **slot)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(group, title);
    if (task >= 0) {
        GtkWidget *chevron = gtk_button_new_from_icon_name("go-next-symbolic");
        gtk_widget_add_css_class(chevron, "flat");
        gtk_widget_set_valign(chevron, GTK_ALIGN_CENTER);
        const char *tip = _(tasks[task].home_tooltip != NULL ? tasks[task].home_tooltip
                                                             : tasks[task].title);
        gtk_widget_set_tooltip_text(chevron, tip);
        gtk_accessible_update_property(GTK_ACCESSIBLE(chevron), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
        g_object_set_data(G_OBJECT(chevron), "gaudit-index", GINT_TO_POINTER(task + 1));
        g_signal_connect(chevron, "clicked", G_CALLBACK(on_group_chevron_clicked), self);
        adw_preferences_group_set_header_suffix(group, chevron);
        /* Always there: with nothing cached yet, the report page follows the
         * run under way or starts one. */
        if (task < GAUDIT_WINDOW_MAX_TASKS)
            set_weak(&self->chevrons[task], chevron);
    }
    if (slot != NULL)
        set_weak(slot, group);
    if (task >= 0)
        set_group_when(group, task_at((gsize)task), NULL, FALSE);
    gboolean with_task = task >= 0 && task < GAUDIT_WINDOW_MAX_TASKS;
    if (!with_task)
        return GTK_WIDGET(group);
    const GauditTaskInfo *info = &tasks[task];
    /* The plugin's task, at the levels that include it. */
    AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),
                                  _(info->home_title != NULL ? info->home_title : info->title));
    /* The prefix holds the task's icon, a spinner or the verdict. */
    GtkWidget *prefix = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    g_object_set_data(G_OBJECT(row), "gaudit-prefix", prefix);
    adw_action_row_add_prefix(row, prefix);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_group_add(group, GTK_WIDGET(row));
    set_weak(&self->check_rows[task], row);
    set_weak(&self->task_groups[task], group);
    {
        AdwActionRow *empty = ADW_ACTION_ROW(adw_action_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(empty), _("No report at this level"));
        adw_action_row_add_prefix(empty, gtk_image_new_from_icon_name(info->icon));
        adw_preferences_group_add(group, GTK_WIDGET(empty));
        set_weak(&self->empty_rows[task], empty);
    }
    fill_check_row(self, (gsize)task);
    return GTK_WIDGET(group);
}

/* --- Home: tasks run at the chosen level ----------------------------------- */

/* A task's row on Home: its state, or once it has run in this session, the
 * verdict and what was found, with the time. In its group it is shown at
 * the levels that include it, and always once it has a result: results do
 * not vanish when the level goes down. */
/* Home's rows after the first, as the last report gave them. */
static void clear_more_rows(GauditWindow *self, gsize i)
{
    if (self->more_rows[i] == NULL)
        return;
    for (guint r = 0; r < self->more_rows[i]->len; r++) {
        GtkWidget *w = g_ptr_array_index(self->more_rows[i], r);
        if (self->task_groups[i] != NULL && gtk_widget_get_parent(w) != NULL)
            adw_preferences_group_remove(self->task_groups[i], w);
    }
    g_clear_pointer(&self->more_rows[i], g_ptr_array_unref);
}

/* A Home row's symbol: its verdict's, or the recommendation's. */
static GtkWidget *home_row_icon(const GauditHomeRow *h)
{
    if (!h->advice)
        return verdict_icon(h->verdict);
    GtkWidget *image = gtk_image_new_from_icon_name("gaudit-information-symbolic");
    gtk_widget_add_css_class(image, "accent");
    gtk_widget_set_tooltip_text(image, _("Recommendation"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(image), GTK_ACCESSIBLE_PROPERTY_LABEL, _("Recommendation"), -1);
    return image;
}

static AdwActionRow *home_row_new(const GauditHomeRow *h)
{
    AdwActionRow *row = ADW_ACTION_ROW(adw_action_row_new());
    /* The rule's texts, filled in with data from the system: plain text. */
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), h->title);
    adw_action_row_set_subtitle(row, h->subtitle);
    adw_action_row_add_prefix(row, home_row_icon(h));
    return row;
}

/* A running row's subtitle: how far it has come, for a run that says so
 * (a counter that moves shows that something happens;
 * no estimate of the time left). */
static void running_subtitle(GauditWindow *self, gsize i)
{
    AdwActionRow *row = self->check_rows[i];
    if (row == NULL)
        return;
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    const char *command = i < n_tasks ? gaudit_session_running_for(tasks[i].run_command) : NULL;
    guint64 n = command != NULL ? gaudit_session_progress(command, NULL) : 0;
    if (n == 0) {
        adw_action_row_set_subtitle(row, _("Checking…"));
        return;
    }
    g_autofree char *count = g_strdup_printf("%'" G_GUINT64_FORMAT, n);
    /* Translators: a check under way on Home, e.g. "Checking… 12 345 files
     * and folders looked at". */
    g_autofree char *text = g_strdup_printf(ngettext("Checking… %s file or folder looked at",
                                                     "Checking… %s files and folders looked at",
                                                     (gulong)n), count);
    adw_action_row_set_subtitle(row, text);
}

static gboolean on_progress_tick(gpointer user_data)
{
    GauditWindow *self = user_data;
    gboolean any = FALSE;
    for (gsize i = 0; i < GAUDIT_WINDOW_MAX_TASKS; i++)
        if (self->results[i].running && !self->results[i].waiting && self->results[i].behind == NULL) {
            running_subtitle(self, i);
            any = TRUE;
        }
    if (!any)
        self->progress_id = 0;
    return any ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

static gboolean task_is_shown(GauditWindow *self, gsize i, const GauditTaskInfo *task)
{
    gboolean shown = gaudit_task_home_command(task, home_level(self)) != NULL
                     || self->results[i].have || self->results[i].running;
    gboolean applies = !(self->results[i].have && self->results[i].rows != NULL
                         && self->results[i].rows->len == 0);
    return shown && applies;
}

/* Show per-group timestamps on Home only when at least one visible check
 * differs from the others; repeating the same time everywhere adds noise. */
static gboolean home_timestamps_differ(GauditWindow *self)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    const char *first = NULL;

    for (gsize i = 0; i < n_tasks && i < GAUDIT_WINDOW_MAX_TASKS; i++) {
        if (!self->results[i].have || self->results[i].running || self->results[i].when[0] == '\0')
            continue;
        if (!task_is_shown(self, i, &tasks[i]))
            continue;
        if (first == NULL)
            first = self->results[i].when;
        else if (strcmp(self->results[i].when, first) != 0)
            return TRUE;
    }
    if (self->self_result != NULL && !self->self_running && self->self_when[0] != '\0') {
        if (first != NULL && strcmp(self->self_when, first) != 0)
            return TRUE;
    }
    return FALSE;
}

/* A group's description on Home, with Read more where it has a page in the
 * help: opened there, or in the browser where the help lacks it. */
static void group_text(AdwPreferencesGroup *group, const char *text, const char *more)
{
    if (text == NULL) {
        adw_preferences_group_set_description(group, NULL);
        return;
    }
    gaudit_help_set_terms(GTK_WIDGET(group), text, more);
    if (more != NULL)
        gaudit_help_links(GTK_WIDGET(group));
}

/* The task at index i, or NULL. */
static const GauditTaskInfo *task_at(gsize i)
{
    gsize n;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n);
    return i < n ? &tasks[i] : NULL;
}

/* A plugin's group on Home is a summary, so its header says in one line
 * what the plugin does; when the checks on Home ran at different times, the
 * time it ran follows. */
static void set_group_when(AdwPreferencesGroup *group, const GauditTaskInfo *task, const char *when,
                           gboolean show)
{
    if (group == NULL)
        return;
    const char *what = task != NULL && task->summary != NULL ? _(task->summary) : NULL;
    g_autofree char *at = NULL, *both = NULL;
    if (show && when != NULL && when[0] != '\0') {
        /* Translators: under a plugin's group on Home, e.g. "Checked at 14:32". */
        at = g_strdup_printf(_("Checked at %s"), when);
        /* Translators: under a plugin's group on Home: what it does, then when
         * it ran, e.g. "Shows what each snap may reach beyond its sandbox. ·
         * Checked at 14:32". */
        both = what != NULL ? g_strdup_printf(_("%s · %s"), what, at) : NULL;
    }
    const char *text = both != NULL ? both : at != NULL ? at : what;
    /* Read more, to the plugin's own page in the help. */
    g_autofree char *more = task != NULL && task->wiki != NULL ? gaudit_wiki_link_markup("", task->wiki) : NULL;
    group_text(group, text, more);
}

static void set_row_title_when(AdwActionRow *row, const char *title, const char *when,
                               gboolean show)
{
    if (row == NULL || title == NULL)
        return;
    if (!show || when == NULL || when[0] == '\0') {
        adw_action_row_set_subtitle(row, title);
        return;
    }
    /* Translators: "<what was found> · checked at <time>", e.g.
     * "No changed package files found · checked at 14:32". */
    g_autofree char *subtitle = g_strdup_printf(_("%s · checked at %s"), title, when);
    adw_action_row_set_subtitle(row, subtitle);
}

static void sync_home_timestamps(GauditWindow *self)
{
    gboolean show = home_timestamps_differ(self);
    gsize n_tasks;
    (void)gaudit_tasks_get(&n_tasks);

    for (gsize i = 0; i < n_tasks && i < GAUDIT_WINDOW_MAX_TASKS; i++) {
        if (!self->results[i].have || self->results[i].running)
            continue;
        if (self->results[i].rows != NULL && self->results[i].rows->len > 0)
            set_group_when(self->task_groups[i], task_at(i), self->results[i].when, show);
        else if (self->results[i].rows == NULL)
            set_row_title_when(self->check_rows[i], self->results[i].title,
                               self->results[i].when, show);
    }
    if (self->self_row != NULL && self->self_result != NULL && !self->self_running) {
        g_autofree char *title = gaudit_self_title(self->self_result);
        set_row_title_when(self->self_row, title, self->self_when, show);
    }
}

static void fill_check_row_inner(GauditWindow *self, gsize i)
{
    AdwActionRow *row = self->check_rows[i];
    if (row == NULL)
        return;
    clear_more_rows(self, i);
    set_group_when(self->task_groups[i], task_at(i), NULL, FALSE);
    GtkWidget *prefix = g_object_get_data(G_OBJECT(row), "gaudit-prefix");
    GtkWidget *old = gtk_widget_get_first_child(prefix);
    if (old != NULL)
        gtk_box_remove(GTK_BOX(prefix), old);

    gsize n_tasks;
    const GauditTaskInfo *task = &gaudit_tasks_get(&n_tasks)[i];
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),
                                  _(task->home_title != NULL ? task->home_title : task->title));
    /* Shown at the levels that include it (none for a task with no Home
     * report), and always once it has a result. */
    gboolean shown = gaudit_task_home_command(task, home_level(self)) != NULL
                     || self->results[i].have || self->results[i].running;
    gtk_widget_set_visible(GTK_WIDGET(row), shown);
    AdwActionRow *empty = self->empty_rows[i];
    if (empty != NULL) {
        gtk_widget_set_visible(GTK_WIDGET(empty), !shown);
        guint from_level = gaudit_task_home_from(task);
        if (from_level < GAUDIT_LEVEL_COUNT) {
            /* Translators: the level a plugin's report on Home first shows
             * at, e.g. "Shown from Thorough". */
            g_autofree char *from = g_strdup_printf(_("Shown from %s"),
                                                    _(home_level_names[from_level]));
            adw_action_row_set_subtitle(empty, from);
        } else {
            adw_action_row_set_subtitle(empty, _("Its check runs on the plugin's own page"));
        }
    }
    if (self->results[i].running && self->results[i].behind != NULL) {
        /* Its turn in the helper's queue has not come: no spinner yet.
         * */
        gtk_box_append(GTK_BOX(prefix), gtk_image_new_from_icon_name("gaudit-exclamationmark-symbolic"));
        /* Translators: a check on Home waiting for another that needs
         * administrator rights too, e.g. "Waiting for Updates to finish:
         * checks with administrator rights run one at a time". */
        g_autofree char *text = g_strdup_printf(_("Waiting for %s to finish: checks with administrator rights run one at a time"), self->results[i].behind);
        adw_action_row_set_subtitle(row, text);
        return;
    }
    if (self->results[i].running && self->results[i].waiting) {
        /* Something must be done: switch to administrator. */
        gtk_box_append(GTK_BOX(prefix), gtk_image_new_from_icon_name("gaudit-questionmark-symbolic"));
        adw_action_row_set_subtitle(row, _("Switch to administrator to run this check"));
        return;
    }
    if (self->results[i].running) {
        gtk_box_append(GTK_BOX(prefix), row_spinner());
        running_subtitle(self, i);
        return;
    }
    AdwPreferencesGroup *tg = self->task_groups[i];
    gboolean applies = !(self->results[i].have && self->results[i].rows != NULL
                         && self->results[i].rows->len == 0);
    if (tg != NULL)
        gtk_widget_set_visible(GTK_WIDGET(tg), applies);
    if (self->results[i].have && self->results[i].rows != NULL && self->results[i].rows->len > 0) {
        /* A plugin's condensate: one row per problem, each a summary, or
         * one saying all is well; the time it was checked under the title. */
        GPtrArray *rows = self->results[i].rows;
        const GauditHomeRow *first = g_ptr_array_index(rows, 0);
        gtk_box_append(GTK_BOX(prefix), home_row_icon(first));
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), first->title);
        adw_action_row_set_subtitle(row, first->subtitle);
        self->more_rows[i] = g_ptr_array_new_with_free_func(g_object_unref);
        for (guint r = 1; r < rows->len && self->task_groups[i] != NULL; r++) {
            AdwActionRow *more = home_row_new(g_ptr_array_index(rows, r));
            g_ptr_array_add(self->more_rows[i], g_object_ref(more));
            adw_preferences_group_add(self->task_groups[i], GTK_WIDGET(more));
            gtk_widget_set_visible(GTK_WIDGET(more), shown);
        }
        set_group_when(self->task_groups[i], task_at(i), self->results[i].when,
                       home_timestamps_differ(self));
        return;
    }
    if (self->results[i].have) {
        gtk_box_append(GTK_BOX(prefix), verdict_icon(self->results[i].verdict));
        set_row_title_when(row, self->results[i].title, self->results[i].when,
                           home_timestamps_differ(self));
        return;
    }
    g_autoptr(GPtrArray) missing = gaudit_task_missing_packages(task, self->pkg);
    gboolean waits_for_admin = missing != NULL && missing->len == 0 && self->results[i].note == NULL
                               && gaudit_task_home_needs_admin(task, home_level(self))
                               && !gaudit_session_elevated() && gaudit_session_can_elevate();
    gboolean needs_admin = missing != NULL && missing->len == 0 && self->results[i].note == NULL
                           && gaudit_task_home_needs_admin(task, home_level(self))
                           && !gaudit_session_can_elevate();
    /* A row that needs the user to switch to administrator gets a question
     * mark: something must be done. Otherwise the plugin's own icon, also
     * where the account cannot become administrator: nothing to be done
     * here. */
    gtk_box_append(GTK_BOX(prefix), gtk_image_new_from_icon_name(
        waits_for_admin ? "gaudit-questionmark-symbolic" : task->icon));
    adw_action_row_set_subtitle(row, missing == NULL ? _("Not available on this system")
                                   : missing->len > 0 ? _("Software is missing")
                                   : self->results[i].note != NULL ? self->results[i].note
                                   : waits_for_admin ? _("Switch to administrator to run this check")
                                   : needs_admin ? admin_needed_text()
                                   : _("Not run yet"));
}

static void fill_check_row(GauditWindow *self, gsize i)
{
    fill_check_row_inner(self, i);
}

/* The self-check's row: shown at Thorough, and always once it has a
 * result or runs. It needs administrator rights, so before it has run it
 * says so with the question mark, as a task's row does. */
static void fill_self_row(GauditWindow *self)
{
    AdwActionRow *row = self->self_row;
    if (row == NULL)
        return;
    gtk_widget_set_visible(GTK_WIDGET(row), home_level(self) >= GAUDIT_LEVEL_THOROUGH
                                            || self->self_result != NULL || self->self_running);
    GtkWidget *prefix = g_object_get_data(G_OBJECT(row), "gaudit-prefix");
    GtkWidget *old = gtk_widget_get_first_child(prefix);
    if (old != NULL)
        gtk_box_remove(GTK_BOX(prefix), old);
    GtkWidget *chevron = g_object_get_data(G_OBJECT(row), "gaudit-chevron");
    gtk_widget_set_visible(chevron, self->self_result != NULL && !self->self_running);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row),
                                     self->self_result != NULL && !self->self_running);
    if (self->self_running && self->self_behind != NULL) {
        gtk_box_append(GTK_BOX(prefix), gtk_image_new_from_icon_name("gaudit-exclamationmark-symbolic"));
        g_autofree char *text = g_strdup_printf(_("Waiting for %s to finish: checks with administrator rights run one at a time"), self->self_behind);
        adw_action_row_set_subtitle(row, text);
        return;
    }
    if (self->self_running && self->self_waiting) {
        gtk_box_append(GTK_BOX(prefix), gtk_image_new_from_icon_name("gaudit-questionmark-symbolic"));
        adw_action_row_set_subtitle(row, _("Switch to administrator to run this check"));
        return;
    }
    if (self->self_running) {
        gtk_box_append(GTK_BOX(prefix), row_spinner());
        adw_action_row_set_subtitle(row, _("Checking…"));
        return;
    }
    if (self->self_result != NULL) {
        gtk_box_append(GTK_BOX(prefix), gaudit_self_not_applicable(self->self_result)
                                        ? gaudit_self_not_applicable_icon_new()
                                        : verdict_icon(gaudit_self_verdict(&self->self_result->self)));
        g_autofree char *title = gaudit_self_title(self->self_result);
        set_row_title_when(row, title, self->self_when, home_timestamps_differ(self));
        return;
    }
    gboolean can = gaudit_session_can_elevate();
    gboolean waits = !gaudit_session_elevated() && can;
    gtk_box_append(GTK_BOX(prefix), gtk_image_new_from_icon_name(
        waits ? "gaudit-questionmark-symbolic" : "gaudit-status-unknown-symbolic"));
    adw_action_row_set_subtitle(row, self->self_note != NULL ? self->self_note
                                   : waits ? _("Switch to administrator to run this check")
                                   : !can ? admin_needed_text()
                                   : _("Not run yet"));
}

static void on_environ_row_activated(AdwActionRow *row, gpointer user_data)
{
    (void)row;
    nav_go(GAUDIT_WINDOW(user_data), NAV_PAGE, -1, gaudit_environ_page_new(), FALSE);
}

static void on_self_row_activated(AdwActionRow *row, gpointer user_data)
{
    (void)row;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    if (self->self_result != NULL && !self->self_running)
        nav_go(self, NAV_PAGE, -1, gaudit_self_page_new(self->self_result, self->self_when), FALSE);
}

static void fill_check_rows(GauditWindow *self)
{
    for (gsize i = 0; i < GAUDIT_WINDOW_MAX_TASKS; i++)
        fill_check_row(self, i);
    fill_self_row(self);
    sync_home_timestamps(self);
}

static GPtrArray *copy_home_rows(GPtrArray *rows)
{
    if (rows == NULL)
        return NULL;
    GPtrArray *copy = g_ptr_array_new_with_free_func(g_free);
    for (guint r = 0; r < rows->len; r++) {
        const GauditHomeRow *h = g_ptr_array_index(rows, r);
        /* One block: the struct, then its two strings. */
        gsize lt = strlen(h->title) + 1, ls = strlen(h->subtitle != NULL ? h->subtitle : "") + 1;
        GauditHomeRow *c = g_malloc(sizeof *c + lt + ls);
        c->verdict = h->verdict;
        c->advice = h->advice;
        c->title = (char *)(c + 1);
        c->subtitle = c->title + lt;
        memcpy(c->title, h->title, lt);
        memcpy(c->subtitle, h->subtitle != NULL ? h->subtitle : "", ls);
        g_ptr_array_add(copy, c);
    }
    return copy;
}

void gaudit_window_task_report(GauditWindow *self, gsize task_index, gaudit_verdict verdict,
                               const char *title, GPtrArray *rows)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self) && title != NULL);
    if (task_index >= GAUDIT_WINDOW_MAX_TASKS)
        return;
    self->results[task_index].have = TRUE;
    g_clear_pointer(&self->results[task_index].behind, g_free);
    self->results[task_index].running = FALSE;
    self->results[task_index].waiting = FALSE;
    self->results[task_index].note = NULL;
    self->results[task_index].verdict = verdict;
    g_free(self->results[task_index].title);
    self->results[task_index].title = g_strdup(title);
    g_clear_pointer(&self->results[task_index].rows, g_ptr_array_unref);
    self->results[task_index].rows = copy_home_rows(rows);
    g_autoptr(GDateTime) now = g_date_time_new_now_local();
    g_autofree char *when = g_date_time_format(now, "%H:%M");
    g_strlcpy(self->results[task_index].when, when != NULL ? when : "",
              sizeof self->results[task_index].when);
    fill_check_row(self, task_index);
    sync_home_timestamps(self);
}

static AdwNavigationPage *build_home(GauditWindow *self)
{
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    set_summary(status, self->have_status, strict_passed(self), self->worst);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    set_weak(&self->home_status, status);

    {
        /* Two paragraphs before the groups, as a plugin's page has: what the
         * program does, then why it matters, with Read more to the help's
         * front page. */
        GtkWidget *intro = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
        GtkWidget *what = gtk_label_new("");
        gtk_label_set_wrap(GTK_LABEL(what), TRUE);
        gtk_label_set_xalign(GTK_LABEL(what), 0.0f);
        gtk_box_append(GTK_BOX(intro), what);
        gaudit_help_set_terms(what,
            _("The program checks that the basics of the computer's security are in place and running: "
              "updates, the firewall, backups, who can read your secrets, and what is shared. It reads, "
              "and changes nothing unless you ask it to."),
            NULL);
        GtkWidget *why = gtk_label_new("");
        gtk_label_set_wrap(GTK_LABEL(why), TRUE);
        gtk_label_set_xalign(GTK_LABEL(why), 0.0f);
        gtk_box_append(GTK_BOX(intro), why);
        g_autofree char *more = gaudit_wiki_link_markup("", "Home");
        gaudit_help_set_terms(why,
            _("Each part left open or out of date is a way in, and they are easy to overlook. "
              "Seeing what needs attention, and why, lets you put it right without having to guess."),
            more);
        gtk_widget_set_tooltip_text(why, _("Read more: in the program's help"));
        gaudit_help_links(why);
        gtk_box_append(GTK_BOX(box), intro);

        /* All that follows is the report on this computer: its heading, and
         * under it what it holds, as on a plugin's page. */
        GtkWidget *head = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        GtkWidget *title = gaudit_section_title_new(_("Report"));
        gtk_widget_set_margin_top(title, 12);
        gtk_box_append(GTK_BOX(head), title);
        GtkWidget *lead = gtk_label_new(_("What each check found, one group each. The arrow beside a group's "
                                          "title opens its whole report."));
        gtk_label_set_wrap(GTK_LABEL(lead), TRUE);
        gtk_label_set_xalign(GTK_LABEL(lead), 0.0f);
        gtk_box_append(GTK_BOX(head), lead);
        gtk_box_append(GTK_BOX(box), head);
    }

    {
        /* Host and distribution come from the system and are shown as
         * plain text, never as markup. */
        char host[256], distro[256], full[256];
        gaudit_system_describe(host, sizeof host, distro, sizeof distro, full, sizeof full);
        /* How gAudit treats the system, i.e. which backend does the checks.
         * Not read from the distribution, so never called its "family". */
        const char *checked = g_strcmp0(self->pkg->name, "debian") == 0 ? _("checked as Debian")
                            : g_strcmp0(self->pkg->name, "fedora") == 0 ? _("checked as Fedora")
                            : g_strcmp0(self->pkg->name, "arch") == 0 ? _("checked as Arch")
                            : _("general checks only");
        /* The version matters (releases go out of support), so the full
         * name is shown when os-release has one. */
        const char *name = full[0] != '\0' ? full : distro[0] != '\0' ? distro : _("Unknown system");
        /* Translators: "<system> · <how gAudit checks it>",
         * e.g. "Ubuntu 26.04 LTS · checked as Debian". */
        g_autofree char *system = g_strdup_printf(_("%s · %s"), name, checked);

        AdwPreferencesGroup *machine = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
        adw_preferences_group_set_title(machine, _("This computer"));
        /* In one line, as the plugins' groups have it. */
        g_autofree char *more = gaudit_wiki_link_markup("", "This-Computer");
        group_text(machine, _("Which computer this is, and whether the program itself can be relied on here."),
                   more);
        AdwActionRow *id_row = ADW_ACTION_ROW(adw_action_row_new());
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(id_row), FALSE);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(id_row),
                                      host[0] != '\0' ? host : _("Unknown host name"));
        adw_action_row_set_subtitle(id_row, system);
        adw_preferences_group_add(machine, GTK_WIDGET(id_row));
        /* The program was started with variables that load other code; it
         * started itself again without them. The row says whether any
         * points to something others than the administrator can change,
         * and leads to a page saying what each was and what to do. */
        const char *removed = gaudit_environ_removed();
        if (removed != NULL) {
            gaudit_verdict env = gaudit_environ_verdict();
            AdwActionRow *env_row = ADW_ACTION_ROW(adw_action_row_new());
            adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(env_row), FALSE);
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(env_row),
                                          _("The program was started with settings that load other code"));
            adw_action_row_set_subtitle(env_row, env == GAUDIT_VERDICT_OK
                ? _("They point only to folders the administrator controls. Removed before the "
                    "program opened.")
                : _("Some point to places that someone other than the administrator can change. "
                    "Removed before the program opened."));
            adw_action_row_set_subtitle_lines(env_row, 0);
            if (env == GAUDIT_VERDICT_OK) {
                /* Nothing on the account can have put code there: a
                 * recommendation to know about, not a finding. */
                GtkWidget *image = gtk_image_new_from_icon_name("gaudit-information-symbolic");
                gtk_widget_add_css_class(image, "accent");
                gtk_widget_set_tooltip_text(image, _("Recommendation"));
                gtk_accessible_update_property(GTK_ACCESSIBLE(image), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                               _("Recommendation"), -1);
                adw_action_row_add_prefix(env_row, image);
            } else {
                adw_action_row_add_prefix(env_row, gaudit_verdict_icon_new(GAUDIT_VERDICT_WARNING));
            }
            adw_action_row_add_suffix(env_row, gtk_image_new_from_icon_name("go-next-symbolic"));
            gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(env_row), TRUE);
            g_signal_connect(env_row, "activated", G_CALLBACK(on_environ_row_activated), self);
            adw_preferences_group_add(machine, GTK_WIDGET(env_row));
        }
        /* A session for remote administration: no administrator rights. */
        if (gaudit_session_remote()) {
            AdwActionRow *remote_row = ADW_ACTION_ROW(adw_action_row_new());
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(remote_row),
                                          _("The program runs in a remote session"));
            adw_action_row_set_subtitle(remote_row,
                _("It checks the computer it runs on, from that computer's own desktop. Here it "
                  "cannot get administrator rights, so checks and changes that need the password "
                  "are not run."));
            adw_action_row_set_subtitle_lines(remote_row, 0);
            adw_action_row_add_prefix(remote_row, gaudit_verdict_icon_new(GAUDIT_VERDICT_WARNING));
            adw_preferences_group_add(machine, GTK_WIDGET(remote_row));
        }
        /* An account that cannot become administrator: a fact, so no
         * verdict, with the switch's own icon of one person. */
        if (!gaudit_session_admin_account()) {
            AdwActionRow *account_row = ADW_ACTION_ROW(adw_action_row_new());
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(account_row),
                                          _("Your account is not an administrator"));
            adw_action_row_set_subtitle(account_row,
                _("Checks and changes that need administrator rights are not run. You can still "
                  "check and fix what is your own. An administrator can run the rest from their own "
                  "account."));
            adw_action_row_set_subtitle_lines(account_row, 0);
            adw_action_row_add_prefix(account_row, gtk_image_new_from_icon_name("gaudit-user-symbolic"));
            adw_preferences_group_add(machine, GTK_WIDGET(account_row));
        }
        /* gAudit checking itself, at Thorough: it needs the password. */
        AdwActionRow *self_row = ADW_ACTION_ROW(adw_action_row_new());
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(self_row), _("The program's self-check"));
        GtkWidget *self_prefix = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
        adw_action_row_add_prefix(self_row, self_prefix);
        g_object_set_data(G_OBJECT(self_row), "gaudit-prefix", self_prefix);
        GtkWidget *self_chevron = gtk_image_new_from_icon_name("go-next-symbolic");
        adw_action_row_add_suffix(self_row, self_chevron);
        g_object_set_data(G_OBJECT(self_row), "gaudit-chevron", self_chevron);
        g_signal_connect(self_row, "activated", G_CALLBACK(on_self_row_activated), self);
        adw_preferences_group_add(machine, GTK_WIDGET(self_row));
        set_weak(&self->self_row, self_row);
        fill_self_row(self);
        gtk_box_append(GTK_BOX(box), GTK_WIDGET(machine));
    }


    /* One group per plugin, in the order of the plugins' list, which the
     * sidebar follows too (the two must follow each
     * other). A core group adds its own rows; every other plugin gets a
     * group of its own. */
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    for (gsize i = 0; i < n_tasks; i++) {
        gsize g = 0;
        while (g < N_HOME_GROUPS && g_strcmp0(home_groups[g].task_id, tasks[i].id) != 0)
            g++;
        if (g < N_HOME_GROUPS)
            gtk_box_append(GTK_BOX(box),
                           build_group(self, _(home_groups[g].title), (int)i, &self->groups[g]));
        else
            gtk_box_append(GTK_BOX(box), build_group(self, _(tasks[i].title), (int)i, NULL));
    }
    sync_home_timestamps(self);

    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    adw_status_page_set_child(status, clamp);

    return gaudit_page_wrap(GTK_WIDGET(status), _("Home"), "home");
}

/* --- Navigation ----------------------------------------------------------- */

/* Inside a plugin, the content's title says where: "<plugin> › <page>"
 * (e.g. "Private Files › Parameters"); each page's own title is the second
 * part. Done once per page. */
static void title_in_folder(GauditWindow *self, AdwNavigationPage *page)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (page == NULL || self->folder < 0 || (gsize)self->folder >= n_tasks
        || g_object_get_data(G_OBJECT(page), "gaudit-titled") != NULL)
        return;
    /* Translators: the content's title inside a plugin, "<plugin> › <page>",
     * e.g. "Private Files › Parameters". Turn the separator around for
     * right-to-left languages if it reads wrong. */
    g_autofree char *title = g_strdup_printf(_("%s › %s"), _(tasks[self->folder].title),
                                             adw_navigation_page_get_title(page));
    adw_navigation_page_set_title(page, title);
    g_object_set_data(G_OBJECT(page), "gaudit-titled", GINT_TO_POINTER(1));
}

/* --- The content's header bar: Reload and the page's context menu ----------
 *
 * At the end of the header bar: the context menu for the page shown (often
 * the same for all of a plugin's pages), and Reload beside it, which starts
 * the page's current process again: Home's checks on Home, the collection
 * behind a report (with the same parameters) on a report or a run. Pages
 * without a process (Parameters, a fix) have no Reload. */

static void show_report(GauditWindow *self);
static void content_set(GauditWindow *self, AdwNavigationPage *page);

static void on_reload_clicked(GtkButton *button, gpointer user_data)
{
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    AdwNavigationPage *page = g_object_get_data(G_OBJECT(button), "gaudit-page");
    const char *tag = page != NULL ? adw_navigation_page_get_tag(page) : NULL;
    if (g_strcmp0(tag, "home") == 0) {
        gtk_widget_activate_action(GTK_WIDGET(button), "app.reload-home", NULL);
        return;
    }
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder < 0 || (gsize)self->folder >= n_tasks)
        return;
    if (g_strcmp0(tag, tasks[self->folder].id) == 0) {
        /* On Parameters, its process is making the parameters: back to the
         * defaults, the generated ones made again, and the page with them. */
        gaudit_task_reset_parameters(&tasks[self->folder]);
        show_report(self);
        GtkWidget *overlay = gtk_widget_get_ancestor(GTK_WIDGET(self->content), ADW_TYPE_TOAST_OVERLAY);
        if (overlay != NULL)
            adw_toast_overlay_add_toast(ADW_TOAST_OVERLAY(overlay),
                                        adw_toast_new(_("The parameters are reset")));
        return;
    }
    AdwNavigationPage *again = gaudit_run_page_again(&tasks[self->folder]);
    title_in_folder(self, again);
    content_set(self, again);
}

/* Home's information page, the next step from Home. */
static void on_home_info(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    /* The help's front page; the program's own page while there is no help. */
    AdwNavigationPage *help = gaudit_help_page_new("Home");
    if (help != NULL) {
        nav_go(self, NAV_PAGE, -1, help, FALSE);
        return;
    }
    AdwNavigationPage *page = gaudit_home_info_page_new();
    /* Translators: the content's title, "<page> › <page>", here "Home › Information". */
    g_autofree char *title = g_strdup_printf(_("%s › %s"), _("Home"), _("Information"));
    adw_navigation_page_set_title(page, title);
    g_object_set_data(G_OBJECT(page), "gaudit-titled", GINT_TO_POINTER(1));
    nav_go(self, NAV_PAGE, -1, page, FALSE);
}

/* The plugin's About dialog. */
static void on_about_plugin(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder >= 0 && (gsize)self->folder < n_tasks)
        gaudit_plugin_about_dialog(&tasks[self->folder], GTK_WIDGET(self));
}

/* Page 0, the next step from the page shown. */
static void on_plugin_info(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder >= 0 && (gsize)self->folder < n_tasks) {
        /* What it was opened from: Parameters, or a report (simplified or full). */
        const GauditTaskInfo *task = &tasks[self->folder];
        /* The plugin's own page of the help; the program's own page while
         * the help does not have one. */
        AdwNavigationPage *help = task->wiki != NULL ? gaudit_help_page_new(task->wiki) : NULL;
        if (help != NULL) {
            nav_go(self, NAV_PAGE, self->folder, help, FALSE);
            return;
        }
        AdwNavigationPage *shown = adw_navigation_view_get_visible_page(self->content);
        const char *tag = shown != NULL ? adw_navigation_page_get_tag(shown) : NULL;
        GauditInfoFrom from = GAUDIT_INFO_PLAIN;
        if (g_strcmp0(tag, task->id) == 0)
            from = GAUDIT_INFO_PARAMETERS;
        else if (g_strcmp0(tag, "report") == 0 || g_strcmp0(tag, "run") == 0)
            /* A report at the level chosen, with the parameters on its page. */
            from = gaudit_task_has_parameters(task) ? GAUDIT_INFO_REPORT : GAUDIT_INFO_SIMPLIFIED;
        nav_go(self, NAV_PAGE, self->folder, gaudit_plugin_about_page_new(task, from), FALSE);
    }
}

static GtkWidget *switch_new(GauditWindow *self, gboolean collapsed_only);
static GtkWidget *titled(GtkWidget *switch_box, const char *text, GtkLabel **label_out);

/* --- The report level, in the content's header bar -------
 *
 * One level for Home and every plugin's report, between Reload and the
 * context menu on every page, grayed where there is nothing to collect (a
 * fix page, information, Parameters), so the level is always in view: it
 * is a setting the account can change. Picking one is an explicit act:
 * Home's reports at that level, and the report shown, are collected, or
 * made again from what was kept for that level before. Every dropdown
 * follows the setting. */

static void on_level_dropdown(GObject *dropdown, GParamSpec *pspec, gpointer user_data);

static void on_level_setting(GSettings *settings, const char *key, gpointer dropdown)
{
    (void)key;
    g_autofree char *level = g_settings_get_string(settings, "home-level");
    for (guint i = 0; i < N_HOME_LEVELS; i++)
        if (g_strcmp0(level, home_levels[i]) == 0
            && gtk_drop_down_get_selected(GTK_DROP_DOWN(dropdown)) != i) {
            g_signal_handlers_block_matched(dropdown, G_SIGNAL_MATCH_FUNC, 0, 0, NULL,
                                            (gpointer)on_level_dropdown, NULL);
            gtk_drop_down_set_selected(GTK_DROP_DOWN(dropdown), i);
            g_signal_handlers_unblock_matched(dropdown, G_SIGNAL_MATCH_FUNC, 0, 0, NULL,
                                              (gpointer)on_level_dropdown, NULL);
        }
}

static void on_level_dropdown(GObject *dropdown, GParamSpec *pspec, gpointer user_data)
{
    (void)pspec;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    guint level = gtk_drop_down_get_selected(GTK_DROP_DOWN(dropdown));
    if (level >= N_HOME_LEVELS || level == home_level(self) || self->settings == NULL)
        return;
    self->level_restore = -1;  /* the user's own choice is kept */
    g_settings_set_string(self->settings, "home-level", home_levels[level]);
    fill_check_rows(self);
    gaudit_window_set_worst(self, self->worst);
    /* On a plugin's report: its report at the new level, kept or collected. */
    AdwNavigationPage *shown = adw_navigation_view_get_visible_page(self->content);
    const char *tag = shown != NULL ? adw_navigation_page_get_tag(shown) : NULL;
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder >= 0 && (gsize)self->folder < n_tasks
        && (g_strcmp0(tag, "report") == 0 || g_strcmp0(tag, "run") == 0)) {
        AdwNavigationPage *page = gaudit_level_report_page_new(&tasks[self->folder], level);
        if (page != NULL) {
            title_in_folder(self, page);
            content_set(self, page);
        }
    }
    /* Home's reports at that level too, those kept for it reused. */
    gtk_widget_activate_action(GTK_WIDGET(dropdown), "app.run-level", NULL);
}

static GtkWidget *level_dropdown(GauditWindow *self, gboolean sensitive)
{
    GtkStringList *names = gtk_string_list_new(NULL);
    for (gsize i = 0; i < N_HOME_LEVELS; i++)
        gtk_string_list_append(names, _(home_level_names[i]));
    GtkWidget *dropdown = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(dropdown), home_level(self));
    gtk_widget_set_sensitive(dropdown, sensitive);
    gtk_widget_set_valign(dropdown, GTK_ALIGN_CENTER);
    const char *tip = sensitive ? _("Report Level: how thorough the reports are")
                                : _("Report Level: this page has no report");
    gtk_widget_set_tooltip_text(dropdown, tip);
    gtk_accessible_update_property(GTK_ACCESSIBLE(dropdown), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Report Level"), -1);
    g_signal_connect(dropdown, "notify::selected", G_CALLBACK(on_level_dropdown), self);
    if (self->settings != NULL)
        g_signal_connect_object(self->settings, "changed::home-level", G_CALLBACK(on_level_setting),
                                dropdown, 0);
    return dropdown;
}

/* The button that shows or hides the sidebar: two of
 * them, at the outer edge of the sidebar's header while it shows and of
 * the content's while it is hidden, so it seems to stay where it is. */
static GtkWidget *sidebar_toggle(GauditWindow *self)
{
    GtkWidget *toggle = gtk_toggle_button_new();
    gtk_button_set_icon_name(GTK_BUTTON(toggle), "sidebar-show-symbolic");
    gtk_widget_set_tooltip_text(toggle, _("Show or Hide the Sidebar"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(toggle), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Show or Hide the Sidebar"), -1);
    /* Bound to the split view; one made before it (the sidebar's root, built
     * first) is bound once it exists. */
    if (self->split != NULL)
        g_object_bind_property(self->split, "show-sidebar", toggle, "active",
                               G_BINDING_BIDIRECTIONAL | G_BINDING_SYNC_CREATE);
    return toggle;
}

/* The content's title: the page's own, with "Audit Center" before it while
 * the sidebar, whose title it is, is hidden: "Audit
 * Center – Snap › Report". */
static void on_content_title(GtkLabel *label)
{
    AdwNavigationPage *page = g_object_get_data(G_OBJECT(label), "gaudit-page");
    GauditWindow *self = g_object_get_data(G_OBJECT(label), "gaudit-window");
    const char *title = page != NULL ? adw_navigation_page_get_title(page) : "";
    if (title == NULL)
        title = "";
    if (self != NULL && self->split != NULL && !adw_overlay_split_view_get_show_sidebar(self->split)) {
        /* Translators: the content's title while the sidebar is hidden,
         * "<the window's title> – <the page's title>", with an en dash. */
        g_autofree char *full = g_strdup_printf(_("%s – %s"), _("Audit Center"), title);
        gtk_label_set_text(label, full);
    } else {
        gtk_label_set_text(label, title);
    }
}

/* --- Unlocking ---------------------------------------------------------------
 *
 * While something waits for administrator rights, a banner under the
 * page's header bar says what, with Unlock… in the accent color: the way on,
 * as in GNOME's Settings. The switch in the header bar stays, plain. Each
 * page has its own banner; the window keeps them alike. */

static void banner_update(GauditWindow *self, AdwBanner *banner)
{
    if (self->wanted != NULL)
        adw_banner_set_title(banner, self->wanted);
    adw_banner_set_revealed(banner, self->wanted != NULL);
}

static void banner_gone(gpointer data, GObject *banner)
{
    GauditWindow *self = data;
    if (self->banners != NULL)
        g_ptr_array_remove(self->banners, banner);
}

static void page_banner(GauditWindow *self, AdwHeaderBar *header)
{
    GtkWidget *toolbar = gtk_widget_get_ancestor(GTK_WIDGET(header), ADW_TYPE_TOOLBAR_VIEW);
    if (toolbar == NULL || !gaudit_session_admin_account())
        return;
    AdwBanner *banner = ADW_BANNER(adw_banner_new(""));
    /* The text is the program's own, never markup. */
    adw_banner_set_use_markup(banner, FALSE);
    adw_banner_set_button_label(banner, _("Unlock…"));
#if ADW_CHECK_VERSION(1, 7, 0)
    adw_banner_set_button_style(banner, ADW_BANNER_BUTTON_SUGGESTED);
#endif
    gtk_actionable_set_action_name(GTK_ACTIONABLE(banner), "app.elevate");
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar), GTK_WIDGET(banner));
    if (self->banners == NULL)
        self->banners = g_ptr_array_new();
    g_ptr_array_add(self->banners, banner);
    g_object_weak_ref(G_OBJECT(banner), banner_gone, self);
    banner_update(self, banner);
}

static void decorate(GauditWindow *self, AdwNavigationPage *page)
{
    AdwHeaderBar *header = page != NULL ? g_object_get_data(G_OBJECT(page), "gaudit-header") : NULL;
    if (header == NULL || g_object_get_data(G_OBJECT(page), "gaudit-decorated") != NULL)
        return;
    g_object_set_data(G_OBJECT(page), "gaudit-decorated", GINT_TO_POINTER(1));
    /* The page's title; the switch is at the end, left of Reload. */
    GtkLabel *title = NULL;
    adw_header_bar_set_title_widget(header, titled(NULL, "", &title));
    /* At the start, only while the sidebar is hidden: the sidebar's own
     * header has its twin while it shows, so the button seems to stay put. */
    GtkWidget *toggle = sidebar_toggle(self);
    g_object_bind_property(self->split, "show-sidebar", toggle, "visible",
                           G_BINDING_INVERT_BOOLEAN | G_BINDING_SYNC_CREATE);
    adw_header_bar_pack_start(header, toggle);
    /* Back and Forward through the history, always in view, gray while
     * there is no step that way, or it would not show what is so now. */
    adw_header_bar_set_show_back_button(header, FALSE);
    static const struct { const char *icon, *action, *tip; } walk[] = {
        { "go-previous-symbolic", "win.nav-back", N_("Back") },
        { "go-next-symbolic", "win.nav-forward", N_("Forward") },
    };
    /* Side by side as one group, as GNOME joins buttons that belong together. */
    GtkWidget *walk_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_add_css_class(walk_box, "linked");
    for (gsize k = 0; k < G_N_ELEMENTS(walk); k++) {
        GtkWidget *b = gtk_button_new_from_icon_name(walk[k].icon);
        gtk_actionable_set_action_name(GTK_ACTIONABLE(b), walk[k].action);
        gtk_widget_set_tooltip_text(b, _(walk[k].tip));
        gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL, _(walk[k].tip), -1);
        gtk_box_append(GTK_BOX(walk_box), b);
    }
    adw_header_bar_pack_start(header, walk_box);
    page_banner(self, header);
    g_object_set_data(G_OBJECT(title), "gaudit-page", page);
    g_object_set_data(G_OBJECT(title), "gaudit-window", self);
    g_signal_connect_object(page, "notify::title", G_CALLBACK(on_content_title), title, G_CONNECT_SWAPPED);
    g_signal_connect_object(self->split, "notify::show-sidebar", G_CALLBACK(on_content_title), title,
                            G_CONNECT_SWAPPED);
    on_content_title(title);
    const char *tag = adw_navigation_page_get_tag(page);
    gboolean home = g_strcmp0(tag, "home") == 0;
    gboolean in_plugin = !home && self->folder >= 0;
    /* At the end: first packed is outermost, so the menu, then Reload. */
    if (home) {
        /* Home's menu: its information page and About gAudit, as a
         * plugin's has its information and its About (no plugin entries). */
        GMenu *menu = g_menu_new();
        g_menu_append(menu, _("Information"), "win.home-info");
        /* Translators: %s is the application name, which is not translated. */
        g_autofree char *about = g_strdup_printf(_("About %s"), GAUDIT_APP_NAME);
        g_menu_append(menu, about, "app.about");
        GtkWidget *button = gtk_menu_button_new();
        gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button), "gaudit-context-menu-symbolic");
        gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(button), G_MENU_MODEL(menu));
        gtk_widget_set_tooltip_text(button, _("Menu for this page"));
        gtk_accessible_update_property(GTK_ACCESSIBLE(button), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                       _("Menu for this page"), -1);
        g_object_unref(menu);
        adw_header_bar_pack_end(header, button);
    }
    if (in_plugin) {
        GMenu *menu = g_menu_new();
        gsize n_tasks;
        const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
        /* Kept simple: the pages are in the sidebar already. */
        g_autofree char *label = g_strdup_printf(_("About %s"), _(tasks[self->folder].title));
        g_menu_append(menu, _("Information"), "win.plugin-info");
        g_menu_append(menu, label, "win.about-plugin");
        GtkWidget *button = gtk_menu_button_new();
        gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button), "gaudit-context-menu-symbolic");
        gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(button), G_MENU_MODEL(menu));
        gtk_widget_set_tooltip_text(button, _("Menu for this page"));
        gtk_accessible_update_property(GTK_ACCESSIBLE(button), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                       _("Menu for this page"), -1);
        g_object_unref(menu);
        adw_header_bar_pack_end(header, button);
    }
    gboolean collecting = home || g_strcmp0(tag, "report") == 0 || g_strcmp0(tag, "run") == 0;
    /* Between the menu (outermost) and Reload. */
    adw_header_bar_pack_end(header, level_dropdown(self, collecting));
    gsize n_tasks;
    const GauditTaskInfo *all = gaudit_tasks_get(&n_tasks);
    gboolean params = in_plugin && (gsize)self->folder < n_tasks
                      && g_strcmp0(tag, all[self->folder].id) == 0
                      && (all[self->folder].param_folders || all[self->folder].param_read_limit
                          || all[self->folder].param_caches);
    if (home || params || g_strcmp0(tag, "report") == 0 || g_strcmp0(tag, "run") == 0) {
        const char *tip = home ? _("Check again")
                        : params ? _("Reset the parameters")
                        : _("Collect again with the same settings");
        GtkWidget *reload = gtk_button_new_from_icon_name("gaudit-reload-symbolic");
        gtk_widget_set_tooltip_text(reload, tip);
        gtk_accessible_update_property(GTK_ACCESSIBLE(reload), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
        g_object_set_data(G_OBJECT(reload), "gaudit-page", page);
        g_signal_connect(reload, "clicked", G_CALLBACK(on_reload_clicked), self);
        adw_header_bar_pack_end(header, reload);
    }
    /* The user/administrator switch, on every page, left of Reload:
     * in the content's header bar, where the page that needs
     * the rights is, not in the sidebar's. */
    adw_header_bar_pack_end(header, switch_new(self, FALSE));
}

static void on_content_page_changed(GObject *nav, GParamSpec *pspec, gpointer data);

/* Pages pushed inside a plugin (a run, a fix) get the plugin in their title. */
static void on_content_pushed(AdwNavigationView *nav, gpointer user_data)
{
    AdwNavigationPage *page = adw_navigation_view_get_visible_page(nav);
    title_in_folder(GAUDIT_WINDOW(user_data), page);
    decorate(GAUDIT_WINDOW(user_data), page);
}

/* The content: one page at a time, the step of the history shown (page;
 * NULL for Home). With nothing under it, no page has a back button of its
 * own: Back and Forward in the header bar walk the history. */
static void content_set(GauditWindow *self, AdwNavigationPage *page)
{
    AdwNavigationPage *root = page != NULL ? page : build_home(self);
    decorate(self, root);
    self->syncing = TRUE;
    adw_navigation_view_replace(self->content, &root, 1);
    self->syncing = FALSE;
}

/* An entry picked: in a narrow window the sidebar, lying over the content,
 * steps aside; in a wide one it stays as the user left it. */
static void show_content(GauditWindow *self)
{
    if (adw_overlay_split_view_get_collapsed(self->split))
        adw_overlay_split_view_set_show_sidebar(self->split, FALSE);
}

static void select_root(GauditWindow *self, int index)
{
    GtkListBoxRow *row = gtk_list_box_get_row_at_index(self->sidebar, index);
    if (row != NULL && gtk_list_box_get_selected_row(self->sidebar) != row)
        gtk_list_box_select_row(self->sidebar, row);
}

/* The plugin's page (self->folder): its report at the level chosen, with
 * its parameters above it, kept from before at that level and with those
 * parameters, under way, or collected now; what is missing when the
 * plugin cannot run. */
static void show_report(GauditWindow *self)
{
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder < 0 || (gsize)self->folder >= n_tasks)
        return;
    const GauditTaskInfo *task = &tasks[self->folder];
    AdwNavigationPage *page = NULL;
    g_autoptr(GPtrArray) missing = gaudit_task_missing_packages(task, self->pkg);
    if (missing == NULL || missing->len == 0)
        page = gaudit_level_report_page_new(task, home_level(self));
    if (page == NULL) {
        page = gaudit_task_page_new(task, self->pkg);
        adw_navigation_page_set_title(page, _("Report"));
    }
    title_in_folder(self, page);
    content_set(self, page);
}

/* --- The history --------------------------------------------------------------
 *
 * As a web browser's: each step is Home, a plugin's page, or a page gone to
 * from one of those. Back and Forward move along it; going to a page takes
 * away the steps forward of the one shown, so there is never more than one
 * way forward. A page that can be made again is made again when the
 * history comes back to it, so it shows what is so now and starts from the
 * beginning; one that cannot is shown as it was left. */

typedef struct {
    int refs;
    char *task_id, *fix_id, *line;          /* a fix for a collection line */
    AdwNavigationPage *(*make)(void);       /* or this */
    char *help;                             /* or a page of the help */
} NavRecipe;

static NavRecipe *recipe_ref(NavRecipe *r)
{
    if (r != NULL)
        r->refs++;
    return r;
}

static void recipe_unref(gpointer p)
{
    NavRecipe *r = p;
    if (r == NULL || --r->refs > 0)
        return;
    g_free(r->task_id);
    g_free(r->fix_id);
    g_free(r->line);
    g_free(r->help);
    g_free(r);
}

static void page_set_recipe(AdwNavigationPage *page, NavRecipe *r)
{
    g_object_set_data_full(G_OBJECT(page), "gaudit-nav-recipe", r, recipe_unref);
}

void gaudit_window_page_from_fix(AdwNavigationPage *page, const char *task_id, const char *fix_id,
                                 const char *line)
{
    g_return_if_fail(page != NULL && task_id != NULL && fix_id != NULL && line != NULL);
    NavRecipe *r = g_new0(NavRecipe, 1);
    r->refs = 1;
    r->task_id = g_strdup(task_id);
    r->fix_id = g_strdup(fix_id);
    r->line = g_strdup(line);
    page_set_recipe(page, r);
}

void gaudit_window_page_from_maker(AdwNavigationPage *page, AdwNavigationPage *(*make)(void))
{
    g_return_if_fail(page != NULL && make != NULL);
    NavRecipe *r = g_new0(NavRecipe, 1);
    r->refs = 1;
    r->make = make;
    page_set_recipe(page, r);
}

void gaudit_window_page_from_help(AdwNavigationPage *page, const char *name)
{
    g_return_if_fail(page != NULL && name != NULL);
    NavRecipe *r = g_new0(NavRecipe, 1);
    r->refs = 1;
    r->help = g_strdup(name);
    page_set_recipe(page, r);
}

/* Where the recipe's line is in the task's latest collection, or -1: the
 * item it was about is gone, or not the same. */
static int recipe_item(const NavRecipe *r, const GauditTaskInfo **task_out, GPtrArray **lines_out)
{
    const GauditTaskInfo *task = gaudit_task_by_id(r->task_id);
    GPtrArray *lines = task != NULL && task->fix_page != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    for (guint i = 0; lines != NULL && i < lines->len; i++)
        if (strcmp(g_ptr_array_index(lines, i), r->line) == 0) {
            if (task_out != NULL)
                *task_out = task;
            if (lines_out != NULL)
                *lines_out = lines;
            return (int)i;
        }
    return -1;
}

static gboolean recipe_valid(const NavRecipe *r)
{
    if (r->help != NULL)
        return gaudit_help_has(r->help);
    return r->make != NULL || recipe_item(r, NULL, NULL) >= 0;
}

/* The page made again, or NULL when it cannot be. */
static AdwNavigationPage *recipe_page(NavRecipe *r)
{
    AdwNavigationPage *page = NULL;
    if (r->help != NULL)
        return gaudit_help_page_new(r->help);  /* it says how it is made again itself */
    if (r->make != NULL) {
        page = r->make();
    } else {
        const GauditTaskInfo *task = NULL;
        GPtrArray *lines = NULL;
        int item = recipe_item(r, &task, &lines);
        if (item >= 0)
            page = task->fix_page(r->fix_id, lines, (guint)item);
    }
    if (page != NULL)
        page_set_recipe(page, recipe_ref(r));
    return page;
}

typedef struct {
    NavKind kind;
    int task;                 /* the plugin it is within; -1 Home */
    NavRecipe *recipe;        /* NAV_PAGE: how it is made again, or NULL */
    AdwNavigationPage *kept;  /* NAV_PAGE without one: the page, as it was left */
} NavEntry;

static void nav_entry_free(gpointer p)
{
    NavEntry *e = p;
    recipe_unref(e->recipe);
    g_clear_object(&e->kept);
    g_free(e);
}

static gboolean nav_valid(const NavEntry *e)
{
    if (e->kind != NAV_PAGE)
        return TRUE;
    return e->recipe != NULL ? recipe_valid(e->recipe) : e->kept != NULL;
}

static NavEntry *nav_current(GauditWindow *self)
{
    return self->nav != NULL && self->nav_at < self->nav->len ? g_ptr_array_index(self->nav, self->nav_at) : NULL;
}

/* Back and Forward as they can be used now. */
static void nav_update(GauditWindow *self)
{
    gboolean back = self->nav_at > 0 && nav_valid(g_ptr_array_index(self->nav, self->nav_at - 1));
    gboolean forward = self->nav_at + 1 < self->nav->len
                       && nav_valid(g_ptr_array_index(self->nav, self->nav_at + 1));
    GAction *a = g_action_map_lookup_action(G_ACTION_MAP(self), "nav-back");
    if (a != NULL)
        g_simple_action_set_enabled(G_SIMPLE_ACTION(a), back);
    a = g_action_map_lookup_action(G_ACTION_MAP(self), "nav-forward");
    if (a != NULL)
        g_simple_action_set_enabled(G_SIMPLE_ACTION(a), forward);
}

/* Shows the step e; page, when not NULL, is that step's page, just made. */
static gboolean nav_show(GauditWindow *self, NavEntry *e, AdwNavigationPage *page)
{
    gsize n_tasks;
    gaudit_tasks_get(&n_tasks);
    self->folder = e->task >= 0 && (gsize)e->task < n_tasks ? e->task : -1;
    switch (e->kind) {
    case NAV_HOME:
        self->folder = -1;
        content_set(self, NULL);
        if (self->home_deferred) {
            /* Opened on one plugin's search: the reports of the level only now. */
            self->home_deferred = FALSE;
            gtk_widget_activate_action(GTK_WIDGET(self), "app.run-level", NULL);
        }
        break;
    case NAV_REPORT:
        show_report(self);
        break;
    case NAV_PAGE:
        if (page == NULL)
            page = e->recipe != NULL ? recipe_page(e->recipe) : e->kept;
        if (page == NULL)
            return FALSE;
        title_in_folder(self, page);
        content_set(self, page);
        break;
    }
    select_root(self, self->folder + 1);
    return TRUE;
}

/* Goes to a step: Home, plugin task's page, or page (within task, -1 for
 * Home). Going to the step shown already shows it again, nothing added. */
static void nav_go(GauditWindow *self, NavKind kind, int task, AdwNavigationPage *page, gboolean show)
{
    NavEntry *now = nav_current(self);
    if (page != NULL)
        g_object_ref_sink(page);
    if (kind != NAV_PAGE && now != NULL && now->kind == kind && (kind == NAV_HOME || now->task == task)) {
        nav_show(self, now, NULL);
    } else {
        NavEntry *e = g_new0(NavEntry, 1);
        e->kind = kind;
        e->task = kind == NAV_HOME ? -1 : task;
        if (kind == NAV_PAGE) {
            NavRecipe *r = g_object_get_data(G_OBJECT(page), "gaudit-nav-recipe");
            e->recipe = recipe_ref(r);
            if (r == NULL)
                e->kept = g_object_ref(page);
        }
        /* What lay forward goes. */
        if (self->nav->len > self->nav_at + 1)
            g_ptr_array_remove_range(self->nav, self->nav_at + 1, self->nav->len - self->nav_at - 1);
        g_ptr_array_add(self->nav, e);
        self->nav_at = self->nav->len - 1;
        nav_show(self, e, page);
    }
    if (page != NULL)
        g_object_unref(page);
    nav_update(self);
    if (show)
        show_content(self);
}

/* Back (step -1) or Forward (1). A step that no longer matches what is
 * collected is not gone to, and its button turns gray. */
static void nav_step(GauditWindow *self, int step)
{
    if ((step < 0 && self->nav_at == 0) || (step > 0 && self->nav_at + 1 >= self->nav->len))
        return;
    guint to = step < 0 ? self->nav_at - 1 : self->nav_at + 1;
    NavEntry *e = g_ptr_array_index(self->nav, to);
    if (!nav_valid(e)) {
        nav_update(self);
        return;
    }
    guint was = self->nav_at;
    self->nav_at = to;
    if (!nav_show(self, e, NULL))
        self->nav_at = was;
    nav_update(self);
}

static void on_nav_back(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    nav_step(GAUDIT_WINDOW(user_data), -1);
}

static void on_nav_forward(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    nav_step(GAUDIT_WINDOW(user_data), 1);
}

/* A collection changed in place: a step's item may be gone. */
static void on_nav_cache_changed(const GauditTaskInfo *task, gpointer user_data)
{
    (void)task;
    nav_update(GAUDIT_WINDOW(user_data));
}

/* The page shown replaced in place (made again after a change): a step
 * shown as it was left keeps the new one. */
static void on_content_replaced(AdwNavigationView *nav, gpointer user_data)
{
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    NavEntry *e = nav_current(self);
    AdwNavigationPage *visible = adw_navigation_view_get_visible_page(nav);
    if (self->syncing || e == NULL || e->kind != NAV_PAGE || e->kept == NULL || visible == NULL)
        return;
    g_set_object(&e->kept, visible);
    decorate(self, visible);
}

/* The mouse's back and forward buttons. */
static void on_mouse_button(GtkGestureClick *click, int n_press, double x, double y, gpointer user_data)
{
    (void)n_press;
    (void)x;
    (void)y;
    guint button = gtk_gesture_single_get_current_button(GTK_GESTURE_SINGLE(click));
    if (button == 8)
        nav_step(GAUDIT_WINDOW(user_data), -1);
    else if (button == 9)
        nav_step(GAUDIT_WINDOW(user_data), 1);
}

void gaudit_window_open_page(GtkWidget *from, AdwNavigationPage *page)
{
    g_return_if_fail(page != NULL);
    GtkRoot *root = from != NULL ? gtk_widget_get_root(from) : NULL;
    if (root != NULL && GAUDIT_IS_WINDOW(root)) {
        GauditWindow *self = GAUDIT_WINDOW(root);
        nav_go(self, NAV_PAGE, self->folder, page, FALSE);
        return;
    }
    GtkWidget *nav = from != NULL ? gtk_widget_get_ancestor(from, ADW_TYPE_NAVIGATION_VIEW) : NULL;
    if (nav != NULL)
        adw_navigation_view_push(ADW_NAVIGATION_VIEW(nav), page);
    else
        g_object_unref(g_object_ref_sink(page));
}

static GtkWidget *sidebar_row(const char *icon, const char *title, const char *subtitle);
static GtkWidget *primary_menu_button(void);

/* The sidebar: Home (row 0), and each plugin's page, as any step. */
static void on_sidebar_row_activated(GtkListBox *box, GtkListBoxRow *row, gpointer user_data)
{
    (void)box;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    int index = gtk_list_box_row_get_index(row);
    nav_go(self, index == 0 ? NAV_HOME : NAV_REPORT, index - 1, NULL, TRUE);
}

/* Start on page 0: the report made again at the level chosen,
 * with the parameters as they are now, in the page's place. */
static void on_start(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder < 0 || (gsize)self->folder >= n_tasks)
        return;
    AdwNavigationPage *page = gaudit_level_report_page_fresh(&tasks[self->folder], home_level(self));
    if (page == NULL)
        return;
    title_in_folder(self, page);
    content_set(self, page);
}

void gaudit_window_open_search(GauditWindow *self, const char *task_id, guint level, gboolean defer_home)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self) && task_id != NULL && level < N_HOME_LEVELS);
    const GauditTaskInfo *task = gaudit_task_by_id(task_id);
    gsize n_tasks, index = 0;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    while (task != NULL && index < n_tasks && &tasks[index] != task)
        index++;
    if (task == NULL || index >= n_tasks)
        return;
    self->home_deferred = self->home_deferred || defer_home;
    /* The level in the header bar, as the search's: every dropdown follows
     * the setting; picking it this way runs nothing else. */
    if (self->settings != NULL && home_level(self) != level) {
        /* For this session only: the level kept is put back when the
         * window goes, unless the user picks one meanwhile. */
        if (self->level_restore < 0)
            self->level_restore = (int)home_level(self);
        g_settings_set_string(self->settings, "home-level", home_levels[level]);
        fill_check_rows(self);
    }
    nav_go(self, NAV_REPORT, (int)index, NULL, TRUE);
    AdwNavigationPage *page = gaudit_level_report_page_search(task, level);
    if (page == NULL)
        return;
    title_in_folder(self, page);
    content_set(self, page);
}

/* Search on the plugin's page: the same, and a search under way with other
 * parameters is started again with these, without asking. */
static void on_search(GSimpleAction *action, GVariant *param, gpointer user_data)
{
    (void)action;
    (void)param;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    if (self->folder < 0 || (gsize)self->folder >= n_tasks)
        return;
    AdwNavigationPage *page = gaudit_level_report_page_search(&tasks[self->folder], home_level(self));
    if (page == NULL)
        return;
    title_in_folder(self, page);
    content_set(self, page);
}

/* subtitle may be NULL. */
static GtkWidget *sidebar_row(const char *icon, const char *title, const char *subtitle)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_margin_top(box, 6);
    gtk_widget_set_margin_bottom(box, 6);
    GtkWidget *image = gtk_image_new_from_icon_name(icon);
    gtk_widget_add_css_class(image, "sidebar-icon");
    /* Center in both directions so the circle is never stretched to the
     * row height. */
    gtk_widget_set_valign(image, GTK_ALIGN_CENTER);
    gtk_widget_set_halign(image, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(box), image);

    GtkWidget *text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_valign(text, GTK_ALIGN_CENTER);
    GtkWidget *label = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_box_append(GTK_BOX(text), label);
    if (subtitle != NULL) {
        GtkWidget *sub = gtk_label_new(subtitle);
        gtk_label_set_xalign(GTK_LABEL(sub), 0.0f);
        gtk_label_set_ellipsize(GTK_LABEL(sub), PANGO_ELLIPSIZE_END);
        gtk_widget_add_css_class(sub, "caption");
        gtk_widget_add_css_class(sub, "dim-label");
        gtk_box_append(GTK_BOX(text), sub);
    }
    gtk_box_append(GTK_BOX(box), text);

    GtkWidget *row = gtk_list_box_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), box);
    g_object_set_data(G_OBJECT(row), "gaudit-title", label);
    return row;
}

static GtkWidget *primary_menu_button(void)
{
    GMenu *section = g_menu_new();
    g_menu_append(section, _("_Preferences"), "app.preferences");
    g_menu_append(section, _("_Keyboard Shortcuts"), "app.shortcuts");
    /* About gAudit is in Home's context menu, beside Home's information. */

    GMenu *menu = g_menu_new();
    g_menu_append_section(menu, NULL, G_MENU_MODEL(section));
    g_object_unref(section);

    GtkWidget *button = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button), "open-menu-symbolic");
    gtk_menu_button_set_primary(GTK_MENU_BUTTON(button), TRUE);  /* F10 */
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(button), G_MENU_MODEL(menu));
    gtk_widget_set_tooltip_text(button, _("Main Menu"));
    g_object_unref(menu);
    return button;
}

/* --- Window size ---------------------------------------------------------- */

/* The app's settings, or NULL if the schema is missing: g_settings_new()
 * would abort the program then. Developer builds read the schema from the
 * build tree through a compiled-in path. */
static GSettings *open_settings(void)
{
    GSettingsSchemaSource *source = NULL;
    g_autoptr(GSettingsSchemaSource) own = NULL;
    if (GAUDIT_SCHEMA_DIR[0] != '\0') {
        own = g_settings_schema_source_new_from_directory(GAUDIT_SCHEMA_DIR,
                                                          g_settings_schema_source_get_default(),
                                                          FALSE, NULL);
        source = own;
    } else {
        source = g_settings_schema_source_get_default();
    }
    if (source == NULL)
        return NULL;
    g_autoptr(GSettingsSchema) schema = g_settings_schema_source_lookup(source, GAUDIT_APP_ID, TRUE);
    return schema != NULL ? g_settings_new_full(schema, NULL, NULL) : NULL;
}

static void on_drop_clicked(GtkButton *button, gpointer user_data)
{
    (void)user_data;
    GtkWidget *popover = gtk_widget_get_ancestor(GTK_WIDGET(button), GTK_TYPE_POPOVER);
    if (popover != NULL)
        gtk_popover_popdown(GTK_POPOVER(popover));
    gaudit_session_drop();
}

/* One switch as the state is now. */
static void switch_update(GauditWindow *self, GtkWidget *box)
{
    gboolean elevated = gaudit_session_elevated();
    GtkWidget *as_user = g_object_get_data(G_OBJECT(box), "gaudit-as-user");
    GtkWidget *marker = g_object_get_data(G_OBJECT(box), "gaudit-elevated");
    if (!elevated)
        gtk_menu_button_popdown(GTK_MENU_BUTTON(marker));
    gtk_widget_set_visible(marker, elevated);
    gtk_widget_set_visible(as_user, !elevated);
    if (gaudit_session_remote()) {
        gtk_widget_set_sensitive(as_user, FALSE);
        gtk_widget_set_tooltip_text(as_user, _("No administrator rights in a remote session"));
    }
    /* The content's own only while the sidebar is out of view. */
    gboolean collapsed = self->split != NULL && adw_overlay_split_view_get_collapsed(self->split);
    gtk_widget_set_visible(box, gaudit_session_admin_account()
                                && (g_object_get_data(G_OBJECT(box), "gaudit-collapsed-only") == NULL
                                    || collapsed));
}

static void switch_gone(gpointer data, GObject *box)
{
    GauditWindow *self = data;
    if (self->switches != NULL)
        g_ptr_array_remove(self->switches, box);
}

/* The switch: as the user a button (one click asks for the password, or
 * lets checks waiting for it go on), with administrator rights a menu
 * button that explains the lease and lets the rights go. The two icons
 * differ in shape (one person, two), not in color only. */
static GtkWidget *switch_new(GauditWindow *self, gboolean collapsed_only)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    if (collapsed_only)
        g_object_set_data(G_OBJECT(box), "gaudit-collapsed-only", GINT_TO_POINTER(1));
    GtkWidget *as_user = gtk_button_new_from_icon_name("gaudit-user-symbolic");
    gtk_actionable_set_action_name(GTK_ACTIONABLE(as_user), "app.elevate");
    gtk_widget_set_tooltip_text(as_user, _("Running as you. Click to switch to administrator"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(as_user), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Running as you. Click to switch to administrator"), -1);
    gtk_box_append(GTK_BOX(box), as_user);

    GtkWidget *marker = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(marker), "gaudit-superuser-symbolic");
    gtk_widget_set_tooltip_text(marker, _("Running with administrator rights"));
    gtk_accessible_update_property(GTK_ACCESSIBLE(marker), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   _("Running with administrator rights"), -1);
    GtkWidget *pop_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(pop_box, 6);
    gtk_widget_set_margin_bottom(pop_box, 6);
    gtk_widget_set_margin_start(pop_box, 6);
    gtk_widget_set_margin_end(pop_box, 6);
    /* The times are the helper's lease (src/helper/lease.h). */
    GtkWidget *pop_text = gtk_label_new(
        _("The program holds administrator rights. They end 2 minutes after the last check that "
          "needs them, and at the latest 30 minutes after you gave the password."));
    gtk_label_set_wrap(GTK_LABEL(pop_text), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(pop_text), 36);
    gtk_label_set_xalign(GTK_LABEL(pop_text), 0.0f);
    gtk_box_append(GTK_BOX(pop_box), pop_text);
    GtkWidget *drop = gtk_button_new_with_label(_("Drop Administrator Rights"));
    gtk_widget_add_css_class(drop, "destructive-action");
    g_signal_connect(drop, "clicked", G_CALLBACK(on_drop_clicked), self);
    gtk_box_append(GTK_BOX(pop_box), drop);
    GtkWidget *popover = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(popover), pop_box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(marker), popover);
    gtk_box_append(GTK_BOX(box), marker);

    g_object_set_data(G_OBJECT(box), "gaudit-as-user", as_user);
    g_object_set_data(G_OBJECT(box), "gaudit-elevated", marker);
    if (self->switches == NULL)
        self->switches = g_ptr_array_new();
    g_ptr_array_add(self->switches, box);
    g_object_weak_ref(G_OBJECT(box), switch_gone, self);
    switch_update(self, box);
    return box;
}

static void switches_update(GauditWindow *self)
{
    for (guint i = 0; self->switches != NULL && i < self->switches->len; i++)
        switch_update(self, g_ptr_array_index(self->switches, i));
}

/* A header's title, with switch_box to its left when not NULL. label_out
 * (may be NULL) gets the label, for a title that changes. */
static GtkWidget *titled(GtkWidget *switch_box, const char *text, GtkLabel **label_out)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    if (switch_box != NULL)
        gtk_box_append(GTK_BOX(box), switch_box);
    GtkWidget *label = gtk_label_new(text);
    gtk_widget_add_css_class(label, "title");
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_label_set_single_line_mode(GTK_LABEL(label), TRUE);
    gtk_box_append(GTK_BOX(box), label);
    if (label_out != NULL)
        *label_out = GTK_LABEL(label);
    return box;
}

static void on_collapsed(GObject *split, GParamSpec *pspec, gpointer user_data)
{
    (void)split;
    (void)pspec;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    /* Each width its default: the sidebar shown when the
     * window is wide, hidden when narrow; the button in the header bar
     * shows or hides it from there. */
    adw_overlay_split_view_set_show_sidebar(self->split, !adw_overlay_split_view_get_collapsed(self->split));
    switches_update(self);
}

static void on_close_answer(AdwAlertDialog *dialog, const char *response, gpointer user_data)
{
    (void)dialog;
    GauditWindow *self = GAUDIT_WINDOW(user_data);
    if (g_strcmp0(response, "stop") != 0)
        return;
    self->close_confirmed = TRUE;
    gaudit_session_cancel();
    gtk_window_close(GTK_WINDOW(self));
}

static gboolean on_close_request(GtkWindow *window, gpointer user_data)
{
    (void)user_data;
    GauditWindow *self = GAUDIT_WINDOW(window);
    /* A heavy run under way, in the last window: ask first. Otherwise the
     * window closes, and with the last one the app ends. */
    GtkApplication *app = gtk_window_get_application(window);
    gboolean last = app == NULL || g_list_length(gtk_application_get_windows(app)) <= 1;
    if (!self->close_confirmed && last && gaudit_session_running_long()) {
        AdwDialog *dialog = adw_alert_dialog_new(_("Stop the Check and Close?"),
            _("A check is still running. Closing stops it, and what it has found so far is lost."));
        adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", _("_Cancel"),
                                       "stop", _("_Stop and Close"), NULL);
        adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), "stop",
                                                 ADW_RESPONSE_DESTRUCTIVE);
        adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
        adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
        g_signal_connect(dialog, "response", G_CALLBACK(on_close_answer), self);
        adw_dialog_present(dialog, GTK_WIDGET(window));
        return TRUE;  /* not yet */
    }
    if (self->settings != NULL) {
        int width = 0, height = 0;
        gtk_window_get_default_size(window, &width, &height);
        g_settings_set_boolean(self->settings, "window-maximized", gtk_window_is_maximized(window));
        if (!gtk_window_is_maximized(window) && width > 0 && height > 0) {
            g_settings_set_int(self->settings, "window-width", width);
            g_settings_set_int(self->settings, "window-height", height);
        }
    }
    return FALSE;  /* go on closing */
}

static void restore_size(GauditWindow *self)
{
    int width = 900, height = 600;
    gboolean maximized = FALSE;
    if (self->settings != NULL) {
        width = g_settings_get_int(self->settings, "window-width");
        height = g_settings_get_int(self->settings, "window-height");
        maximized = g_settings_get_boolean(self->settings, "window-maximized");
    }
    gtk_window_set_default_size(GTK_WINDOW(self), width, height);
    if (maximized)
        gtk_window_maximize(GTK_WINDOW(self));
}

static void gaudit_window_dispose(GObject *object)
{
    GauditWindow *win = GAUDIT_WINDOW(object);
    if (win->level_restore >= 0 && win->settings != NULL) {
        g_settings_set_string(win->settings, "home-level", home_levels[win->level_restore]);
        g_settings_sync();
    }
    win->level_restore = -1;
    if (win->progress_id != 0) {
        g_source_remove(win->progress_id);
        win->progress_id = 0;
    }
    set_weak(&win->home_status, NULL);
    set_weak(&win->self_row, NULL);
    g_clear_pointer(&win->self_result, g_free);
    g_clear_pointer(&win->self_behind, g_free);
    for (int i = 0; i < GAUDIT_WINDOW_MAX_TASKS; i++) {
        set_weak(&win->check_rows[i], NULL);
        set_weak(&win->empty_rows[i], NULL);
        set_weak(&win->chevrons[i], NULL);
        g_clear_pointer(&win->results[i].title, g_free);
        g_clear_pointer(&win->results[i].behind, g_free);
        g_clear_pointer(&win->results[i].rows, g_ptr_array_unref);
        g_clear_pointer(&win->more_rows[i], g_ptr_array_unref);
        set_weak(&win->task_groups[i], NULL);
    }
    for (gsize g = 0; g < N_HOME_GROUPS; g++)
        set_weak(&win->groups[g], NULL);
    if (win->nav_watch != 0) {
        gaudit_cache_unwatch(win->nav_watch);
        win->nav_watch = 0;
    }
    g_clear_pointer(&win->nav, g_ptr_array_unref);
    for (guint i = 0; win->switches != NULL && i < win->switches->len; i++)
        g_object_weak_unref(g_ptr_array_index(win->switches, i), switch_gone, win);
    g_clear_pointer(&win->switches, g_ptr_array_unref);
    g_clear_object(&GAUDIT_WINDOW(object)->settings);
    g_clear_pointer(&win->warning_toasts, g_ptr_array_unref);
    for (guint i = 0; win->banners != NULL && i < win->banners->len; i++)
        g_object_weak_unref(g_ptr_array_index(win->banners, i), banner_gone, win);
    g_clear_pointer(&win->banners, g_ptr_array_unref);
    g_clear_pointer(&win->wanted, g_free);
    G_OBJECT_CLASS(gaudit_window_parent_class)->dispose(object);
}

/* --- Construction --------------------------------------------------------- */

static void gaudit_window_class_init(GauditWindowClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = gaudit_window_dispose;
}

static void gaudit_window_init(GauditWindow *self)
{
    self->pkg = gaudit_pkg_backend_default();
    self->have_status = FALSE;
    self->worst = GAUDIT_VERDICT_UNKNOWN;
    self->level_restore = -1;

    /* Translators: Title of the main window and its sidebar. */
    gtk_window_set_title(GTK_WINDOW(self), _("Audit Center"));
    self->settings = open_settings();
    restore_size(self);
    g_signal_connect(self, "close-request", G_CALLBACK(on_close_request), NULL);
    gtk_widget_set_size_request(GTK_WIDGET(self), 360, 294);

    /* Sidebar: Home first, then one row per task. */
    self->sidebar = GTK_LIST_BOX(gtk_list_box_new());
    gtk_widget_add_css_class(GTK_WIDGET(self->sidebar), "navigation-sidebar");
    gtk_list_box_append(self->sidebar,
                        sidebar_row("gaudit-home-symbolic", _("Home"), _("Overall status")));
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    for (gsize i = 0; i < n_tasks; i++)
        gtk_list_box_append(self->sidebar, sidebar_row(tasks[i].icon, _(tasks[i].title), NULL));
    g_signal_connect(self->sidebar, "row-activated", G_CALLBACK(on_sidebar_row_activated), self);

    GtkWidget *scroller = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroller),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroller), GTK_WIDGET(self->sidebar));

    /* Sidebar header: "Audit Center", and the primary menu at the end; the
     * switch is in the content's header bar. */
    AdwHeaderBar *sidebar_header = ADW_HEADER_BAR(adw_header_bar_new());
    adw_header_bar_set_title_widget(sidebar_header, titled(NULL, _("Audit Center"), NULL));
    GtkWidget *root_toggle = sidebar_toggle(self);  /* bound below, once the split view exists */
    adw_header_bar_pack_start(sidebar_header, root_toggle);
    adw_header_bar_pack_end(sidebar_header, primary_menu_button());

    AdwToolbarView *sidebar_view = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
    adw_toolbar_view_add_top_bar(sidebar_view, GTK_WIDGET(sidebar_header));
    adw_toolbar_view_set_content(sidebar_view, scroller);
    AdwNavigationPage *sidebar_page =
        adw_navigation_page_new(GTK_WIDGET(sidebar_view), GAUDIT_APP_NAME);
    adw_navigation_page_set_tag(sidebar_page, "sidebar");
    /* The sidebar is flat: each row goes to its page as any step does. */
    self->folder = -1;
    self->side_nav = ADW_NAVIGATION_VIEW(adw_navigation_view_new());
    adw_navigation_view_add(self->side_nav, sidebar_page);

    /* Content: one page at a time, the step of the history shown. */
    self->content = ADW_NAVIGATION_VIEW(adw_navigation_view_new());
    g_signal_connect(self->content, "replaced", G_CALLBACK(on_content_replaced), self);
    g_signal_connect(self->content, "pushed", G_CALLBACK(on_content_pushed), self);
    g_signal_connect(self->content, "notify::visible-page", G_CALLBACK(on_content_page_changed), self);
    static const GActionEntry entries[] = {
        { .name = "about-plugin", .activate = on_about_plugin },
        { .name = "plugin-info", .activate = on_plugin_info },
        { .name = "home-info", .activate = on_home_info },
        { .name = "start", .activate = on_start },
        { .name = "search", .activate = on_search },
        { .name = "nav-back", .activate = on_nav_back },
        { .name = "nav-forward", .activate = on_nav_forward },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(self), entries, G_N_ELEMENTS(entries), self);

    /* The sidebar beside the content when the window is wide, over it when
     * narrow, and hidden or shown with the button in the content's header
     * bar. */
    self->split = ADW_OVERLAY_SPLIT_VIEW(adw_overlay_split_view_new());
    adw_overlay_split_view_set_sidebar(self->split, GTK_WIDGET(self->side_nav));
    adw_overlay_split_view_set_content(self->split, GTK_WIDGET(self->content));
    adw_overlay_split_view_set_show_sidebar(self->split, TRUE);
    g_signal_connect(self->split, "notify::collapsed", G_CALLBACK(on_collapsed), self);
    /* The root's button was made before the split view: bound now (it was
     * unbound, so it could not hide the sidebar at the top level; a bug). */
    g_object_bind_property(self->split, "show-sidebar", root_toggle, "active",
                           G_BINDING_BIDIRECTIONAL | G_BINDING_SYNC_CREATE);

    GtkWidget *toasts = adw_toast_overlay_new();
    adw_toast_overlay_set_child(ADW_TOAST_OVERLAY(toasts), GTK_WIDGET(self->split));
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(self), toasts);

    /* Narrow windows: the sidebar is hidden, and lies over the content when
     * shown. */
    AdwBreakpoint *narrow = adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 500sp"));
    adw_breakpoint_add_setters(narrow, G_OBJECT(self->split), "collapsed", TRUE, NULL);
    adw_application_window_add_breakpoint(ADW_APPLICATION_WINDOW(self), narrow);

    /* The mouse's back and forward buttons anywhere in the window. */
    GtkGesture *click = gtk_gesture_click_new();
    gtk_gesture_single_set_button(GTK_GESTURE_SINGLE(click), 0);
    gtk_event_controller_set_propagation_phase(GTK_EVENT_CONTROLLER(click), GTK_PHASE_CAPTURE);
    g_signal_connect(click, "pressed", G_CALLBACK(on_mouse_button), self);
    gtk_widget_add_controller(GTK_WIDGET(self), GTK_EVENT_CONTROLLER(click));

    /* The history starts at Home, and the reports' fix pages are steps of it. */
    gaudit_report_set_opener(gaudit_window_open_page);
    gaudit_report_set_link_hook(gaudit_help_links);
    gaudit_report_set_term_hook(gaudit_help_set_terms);
    self->nav = g_ptr_array_new_with_free_func(nav_entry_free);
    self->nav_watch = gaudit_cache_watch(on_nav_cache_changed, self);
    nav_go(self, NAV_HOME, -1, NULL, FALSE);
}

void gaudit_window_set_elevated(GauditWindow *self, gboolean elevated)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    (void)elevated;  /* the session's own state, read by each switch */
    switches_update(self);
    fill_check_rows(self);  /* "needs administrator rights" follows the switch */
}

GauditWindow *gaudit_window_new(GtkApplication *app)
{
    /* Back and Forward from the keyboard, as in a web browser. */
    static const char *const back[] = { "<Alt>Left", "Back", NULL };
    static const char *const forward[] = { "<Alt>Right", "Forward", NULL };
    gtk_application_set_accels_for_action(app, "win.nav-back", back);
    gtk_application_set_accels_for_action(app, "win.nav-forward", forward);
    return g_object_new(GAUDIT_TYPE_WINDOW, "application", app, NULL);
}

void gaudit_window_begin_status(GauditWindow *self)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    self->have_status = FALSE;
    if (self->home_status != NULL)
        set_summary(self->home_status, FALSE, FALSE, GAUDIT_VERDICT_UNKNOWN);
}

void gaudit_window_finish_status(GauditWindow *self, gaudit_verdict worst)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    self->have_status = TRUE;
    self->worst = worst;
    if (self->home_status != NULL)
        set_summary(self->home_status, TRUE, strict_passed(self), worst);
}

/* --- Home's tasks at the chosen level --------------------------------------- */

guint gaudit_window_home_level(GauditWindow *self)
{
    g_return_val_if_fail(GAUDIT_IS_WINDOW(self), 0);
    return home_level(self);
}

void gaudit_window_self_report(GauditWindow *self, const GauditRunResult *result)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self) && result != NULL && result->kind == GAUDIT_RESULT_SELF);
    g_free(self->self_result);
    self->self_result = g_memdup2(result, sizeof *result);
    self->self_result->lines = NULL;  /* none for this kind; never shared */
    self->self_result->args = NULL;
    self->self_running = self->self_waiting = FALSE;
    g_clear_pointer(&self->self_behind, g_free);
    self->self_note = NULL;
    g_autoptr(GDateTime) now = g_date_time_new_now_local();
    g_autofree char *when = g_date_time_format(now, "%H:%M");
    g_strlcpy(self->self_when, when != NULL ? when : "", sizeof self->self_when);
    fill_self_row(self);
    sync_home_timestamps(self);
}

void gaudit_window_task_running(GauditWindow *self, gsize task_index)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    if (task_index == GAUDIT_WINDOW_SELF) {
        self->self_running = TRUE;
        self->self_note = NULL;
        fill_self_row(self);
        sync_home_timestamps(self);
        return;
    }
    if (task_index >= GAUDIT_WINDOW_MAX_TASKS)
        return;
    self->results[task_index].running = TRUE;
    self->results[task_index].note = NULL;
    fill_check_row(self, task_index);
    sync_home_timestamps(self);
    if (self->progress_id == 0)
        self->progress_id = g_timeout_add_seconds(1, on_progress_tick, self);
}

void gaudit_window_task_queued(GauditWindow *self, gsize task_index, const char *behind)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    if (task_index == GAUDIT_WINDOW_SELF) {
        g_free(self->self_behind);
        self->self_behind = g_strdup(behind);
        fill_self_row(self);
        return;
    }
    if (task_index >= GAUDIT_WINDOW_MAX_TASKS)
        return;
    g_free(self->results[task_index].behind);
    self->results[task_index].behind = g_strdup(behind);
    fill_check_row(self, task_index);
}

void gaudit_window_task_waiting(GauditWindow *self, gsize task_index, gboolean waiting)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    if (task_index == GAUDIT_WINDOW_SELF) {
        self->self_waiting = waiting;
        fill_self_row(self);
        return;
    }
    if (task_index >= GAUDIT_WINDOW_MAX_TASKS)
        return;
    self->results[task_index].waiting = waiting;
    fill_check_row(self, task_index);
}

/* What waits for administrator rights, said on every page's banner with
 * the button that unlocks it; NULL takes the banners away. */
void gaudit_window_set_wanted(GauditWindow *self, const char *text)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    g_free(self->wanted);
    self->wanted = g_strdup(text);
    for (guint i = 0; self->banners != NULL && i < self->banners->len; i++)
        banner_update(self, g_ptr_array_index(self->banners, i));
}

void gaudit_window_task_failed(GauditWindow *self, gsize task_index, gaudit_run_status status)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    if (task_index == GAUDIT_WINDOW_SELF) {
        self->self_running = self->self_waiting = FALSE;
        g_clear_pointer(&self->self_behind, g_free);
        self->self_note =
            status == GAUDIT_RUN_CANCELLED ? _("Not checked: no password was given, or the check "
                                               "was stopped")
            : status == GAUDIT_RUN_DENIED ? denied_text()
            : status == GAUDIT_RUN_OK ? _("Another check is running. Try again when it has finished")
            : _("The check could not be completed");
        fill_self_row(self);
        sync_home_timestamps(self);
        return;
    }
    if (task_index >= GAUDIT_WINDOW_MAX_TASKS)
        return;
    /* Nothing new: an earlier result stays; otherwise the row says why. */
    self->results[task_index].running = FALSE;
    self->results[task_index].waiting = FALSE;
    g_clear_pointer(&self->results[task_index].behind, g_free);
    gsize n_tasks;
    const GauditTaskInfo *tasks = gaudit_tasks_get(&n_tasks);
    gboolean admin = task_index < n_tasks
                     && gaudit_task_home_needs_admin(&tasks[task_index], home_level(self));
    self->results[task_index].note =
        status == GAUDIT_RUN_CANCELLED && !admin ? _("Not checked: it was stopped")
        : status == GAUDIT_RUN_CANCELLED ? _("Not checked: no password was given, or the check "
                                             "was stopped")
        : status == GAUDIT_RUN_DENIED ? denied_text()
        : status == GAUDIT_RUN_OK ? _("Another check is running. Try again when it has finished")
        : _("The check could not be completed");
    fill_check_row(self, task_index);
    sync_home_timestamps(self);
}

void gaudit_window_toast(GauditWindow *self, const char *text)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self) && text != NULL);
    GtkWidget *overlay = adw_application_window_get_content(ADW_APPLICATION_WINDOW(self));
    if (ADW_IS_TOAST_OVERLAY(overlay))
        adw_toast_overlay_add_toast(ADW_TOAST_OVERLAY(overlay), adw_toast_new(text));
}

static void on_warning_dismissed(AdwToast *toast, gpointer data)
{
    GauditWindow *self = data;
    if (self->warning_toasts != NULL)
        g_ptr_array_remove(self->warning_toasts, toast);
}

void gaudit_window_toast_warning(GauditWindow *self, const char *text)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self) && text != NULL);
    GtkWidget *overlay = adw_application_window_get_content(ADW_APPLICATION_WINDOW(self));
    if (!ADW_IS_TOAST_OVERLAY(overlay))
        return;
    AdwToast *toast = adw_toast_new(text);
    adw_toast_set_timeout(toast, 0);
    if (self->warning_toasts == NULL)
        self->warning_toasts = g_ptr_array_new_with_free_func(g_object_unref);
    g_ptr_array_add(self->warning_toasts, g_object_ref(toast));
    g_signal_connect_object(toast, "dismissed", G_CALLBACK(on_warning_dismissed), self, 0);
    adw_toast_overlay_add_toast(ADW_TOAST_OVERLAY(overlay), toast);
}

/* Leaving a page takes its warnings away: they are about what was done on
 * it. */
static void on_content_page_changed(G_GNUC_UNUSED GObject *nav, G_GNUC_UNUSED GParamSpec *pspec, gpointer data)
{
    GauditWindow *self = data;
    if (self->warning_toasts == NULL)
        return;
    g_autoptr(GPtrArray) all = self->warning_toasts;
    self->warning_toasts = NULL;
    for (guint i = 0; i < all->len; i++)
        adw_toast_dismiss(g_ptr_array_index(all, i));
}

void gaudit_window_set_worst(GauditWindow *self, gaudit_verdict worst)
{
    g_return_if_fail(GAUDIT_IS_WINDOW(self));
    /* Before every Home row has its answer, the summary keeps its spinner;
     * finish_status brings in the model's worst then. */
    if (!self->have_status)
        return;
    self->worst = worst;
    if (self->home_status != NULL)
        set_summary(self->home_status, TRUE, strict_passed(self), worst);
}
