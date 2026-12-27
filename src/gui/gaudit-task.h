/* SPDX-License-Identifier: GPL-3.0-only */
/* Task registry: one entry per sidebar item (Home excluded). */
#pragma once

#include <adwaita.h>
#include <glib.h>

#include "gaudit/backend.h"

G_BEGIN_DECLS

/* Home's report levels; each includes everything the ones below show. */
enum { GAUDIT_LEVEL_QUICK = 0, GAUDIT_LEVEL_NORMAL, GAUDIT_LEVEL_THOROUGH, GAUDIT_LEVEL_COUNT };

/* Only on/off parameters for now. Strings are N_()-marked; translate at use. */
typedef struct {
    const char *id;
    const char *title;
    const char *subtitle;
    gboolean default_value;
} GauditTaskParam;

typedef struct {
    const char *id;
    const char *title;
    const char *summary;   /* one sentence */
    const char *details;   /* longer explanation for non-technical users: what it does */
    const char *why;       /* why it matters to the user, N_() */
    const char *about_parameters;  /* page 0 opened from Parameters: what they do, N_() */
    const char *about_report;      /* page 0 opened from a report: what it shows, N_() */
    const char *icon;
    const char *const *capabilities;  /* NULL-terminated, resolved by the backend */
    const GauditTaskParam *params;
    gsize n_params;
    const char *run_command;  /* the orchestrator session's command for a run */
    const char *home_probe;   /* id of the Home row that leads here (e.g. "status.firewall"),
                                 which then stands for the task on Home; NULL for none */
    const char *home_tooltip; /* for the button on that row, N_()-marked */
    guint home_level;         /* a check run in the helper: the Home report level it runs
                                 at (GAUDIT_LEVEL_NORMAL, _THOROUGH); 0: not on Home */
    /* A plugin that collects for its rule script: its collection command
     * per Home report level (NULL where it has none), e.g. [QUICK]
     * "user secrets quick". run_command is then its full collection. */
    const char *home_commands[GAUDIT_LEVEL_COUNT];
    const char *home_title;   /* that row's title, N_()-marked */
    /* A plugin whose run is a collection for its rule script (run_command
     * "user <mode>"): checks one line of the collection strictly, and says
     * whether it is the last. NULL for runs that give a result directly. */
    gboolean (*collection_line)(const char *line, gboolean *last);
    const char *text_domain;  /* the plugin's own, for its report and fix pages */
    /* Its own page in the help (the wiki's page name, "Cloud-Services"), which
     * Information opens; NULL for none. Its pages named after it must be
     * reached by links from it, which the build checks. */
    const char *wiki;
    gboolean param_folders;   /* takes folders to search besides the home folder */
    gboolean param_read_limit;  /* takes the size up to which files are read */
    gboolean param_caches;    /* takes whether caches are searched too */
    gboolean param_look_for;  /* takes the user's own list of names and paths (look-for.h) */
    /* The page for a fix a report row names: item is the position of the
     * collection line it is about, in lines (the validated cache). NULL: no
     * fixes. */
    AdwNavigationPage *(*fix_page)(const char *fix_id, GPtrArray *lines, guint item);
    /* The rows at the end of a group of the report that is changed on the page
     * itself, as GauditReportEditFn with the collection;
     * NULL: none. */
    GtkWidget *(*group_edit)(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                             AdwPreferencesGroup *group);
    const char *backend;      /* only with this package backend (e.g. "debian"); NULL: any */
    /* The helper parts of its commands ("user ... then run ...") only with
     * this package backend; elsewhere they are left out, and the commands
     * run as the user alone. NULL: everywhere. */
    const char *helper_backend;
    /* While what the plugin checks is not set up, there is nothing to
     * report on: page 2 shows this setup, a sequence, in place of the
     * report, under the question mark. Made from the cached collection;
     * NULL when it is set up, or for a plugin without one. shown: the
     * setup page 2 shows now (NULL for none), returned as it is while it
     * is still under way, so a collection it ran itself does not start it
     * anew; once it is done, NULL, and page 2 shows the report. */
    GtkWidget *(*first)(GPtrArray *lines, GtkWidget *shown);
    /* When something essential is missing (no antivirus or firewall): the
     * Set Up section under the shield on the
     * plugin's page, made from the cached collection; NULL when nothing is
     * missing, or for a plugin without one. */
    GtkWidget *(*setup)(GPtrArray *lines);
    /* The fixes Set Up does while it shows (NULL-terminated): the report's
     * rows that name them lose their chevron then, so the same thing is not
     * offered twice. */
    const char *const *setup_fixes;
    /* What can be started at once, under the shield (Scan Now, Back Up Now),
     * made from the cached collection; NULL for none. */
    GtkWidget *(*actions)(GPtrArray *lines);
    /* The search on a schedule, between the parameters and the report:
     * its group and buttons; NULL for a plugin without one. */
    GtkWidget *(*schedule)(void);
    const char *run_waiting;  /* page 2 while the password is asked for, N_()-marked */
    const char *run_running;  /* page 2 while the check runs, N_()-marked */
} GauditTaskInfo;

/* The tasks for this system: those whose backend matches the one in use.
 * Indexes into this array are stable for the life of the process. */
const GauditTaskInfo *gaudit_tasks_get(gsize *n_tasks);

/* The command task runs for Home at level: its own command for the
 * nearest level at or below it (the fallback), or NULL when it has no
 * report on Home at that level. */
const char *gaudit_task_home_command(const GauditTaskInfo *task, guint level);

/* Whether a run command needs administrator rights (the password): it
 * runs in the helper ("run ..."), or has a helper part ("user ... then
 * run ..."). Decided by the command, so a plugin's levels may differ. */
gboolean gaudit_command_needs_admin(const char *command);

/* Whether task's Home report at level needs the password (FALSE when it
 * has none there). */
gboolean gaudit_task_home_needs_admin(const GauditTaskInfo *task, guint level);

/* The lowest level task has a Home report at; GAUDIT_LEVEL_COUNT for none. */
guint gaudit_task_home_from(const GauditTaskInfo *task);

/* The task with this id on this system, or NULL. */
const GauditTaskInfo *gaudit_task_by_id(const char *id);

/* The task that runs command (its own or a Home one), with its index; NULL
 * for none. */
const GauditTaskInfo *gaudit_task_for_command(const char *command, gsize *index);

/* The report level chosen in the header bar (GAUDIT_LEVEL_*), as kept in
 * gAudit's settings; Quick when unset or the schema is missing. */
guint gaudit_task_level(void);

/* The task's parameters for its full run (report "full"), or NULL when
 * the schema is missing. */
GSettings *gaudit_task_settings(const GauditTaskInfo *task);

/* The folders the task searches besides the home folder (param_folders):
 * those the user added (kept in its settings), then the file manager's
 * places outside the home folder (bookmarks, KDE places, /mnt/<user> when
 * it is the user's, mounted disks and network folders) the user has not
 * taken off the list. Places under the
 * home folder are searched with it anyway. All checked: absolute,
 * printable, no "..", existing folders, at most GAUDIT_TASK_MAX_FOLDERS.
 * Never NULL. places (may be NULL) gets which of them are places. */
#define GAUDIT_TASK_MAX_FOLDERS 15
GStrv gaudit_task_folders(const GauditTaskInfo *task);
GStrv gaudit_task_folders_split(const GauditTaskInfo *task, GStrv *places);

/* The sizes the read limit may be, smallest first; the smallest still holds
 * every real key file. 0, last, reads every file in full. */
#define GAUDIT_TASK_READ_LIMITS { 16384, 65536, 262144, 1048576, 0 }
#define GAUDIT_TASK_READ_ALL 0
#define GAUDIT_TASK_READ_LIMIT_DEFAULT 65536

/* The task's read limit as kept in its settings, checked against the list
 * (the default otherwise). */
guint gaudit_task_read_limit(const GauditTaskInfo *task);
void gaudit_task_set_read_limit(const GauditTaskInfo *task, guint bytes);

/* Every parameter back to its default; the generated ones (the file
 * manager's places) made again, none taken off the list. */
void gaudit_task_reset_parameters(const GauditTaskInfo *task);

/* Whether caches are searched too (default no). */
gboolean gaudit_task_with_caches(const GauditTaskInfo *task);
void gaudit_task_set_with_caches(const GauditTaskInfo *task, gboolean on);

/* The full run's parameters as arguments: caches, the read limit (when
 * the task takes them), then the folders. Never NULL. */
GStrv gaudit_task_run_args(const GauditTaskInfo *task);

/* Whether task takes parameters of its own (Private Files' folders and
 * limits). */
gboolean gaudit_task_has_parameters(const GauditTaskInfo *task);

/* The parameters a run of command at a level goes with (one collection
 * for Home and the plugin's page): the task's own when command is its full
 * run and it takes parameters; at its other levels the user's own list,
 * which counts at every level; NULL otherwise. */
GStrv gaudit_task_level_args(const GauditTaskInfo *task, const char *command);

/* The user's own list (param_look_for): the entries that are used, each
 * read again (look-for.h). Never NULL. */
GStrv gaudit_task_look_for(const GauditTaskInfo *task);
/* Every entry as kept, also one that is not used (a path kept before only
 * names were taken), so the list shows it and it can be removed. Valid
 * UTF-8 only. Never NULL. */
GStrv gaudit_task_look_for_kept(const GauditTaskInfo *task);

typedef enum {
    GAUDIT_LOOK_FOR_OK,
    GAUDIT_LOOK_FOR_EMPTY,
    GAUDIT_LOOK_FOR_NOT_PLAIN,
    GAUDIT_LOOK_FOR_PATH,
    GAUDIT_LOOK_FOR_TOO_WIDE,
    GAUDIT_LOOK_FOR_LISTED,
} GauditLookForResult;

/* Adds an entry, or changes old to text (old NULL: adds). *kept, to be
 * freed, is the entry as kept, or NULL. Nothing changes unless OK. */
GauditLookForResult gaudit_task_set_look_for(const GauditTaskInfo *task, const char *old, const char *text,
                                             char **kept);
void gaudit_task_remove_look_for(const GauditTaskInfo *task, const char *entry);

/* How many findings of the user's list the report shows before it is cut
 * short. */
#define GAUDIT_TASK_SHOW_UP_TO_DEFAULT 50
#define GAUDIT_TASK_SHOW_UP_TO_MAX 1000
guint gaudit_task_show_up_to(const GauditTaskInfo *task);
void gaudit_task_set_show_up_to(const GauditTaskInfo *task, guint n);

/* The home folder from the password database, never $HOME. */
const char *gaudit_task_home(void);

typedef enum {
    GAUDIT_FOLDER_OK,
    GAUDIT_FOLDER_NOT_PLAIN,   /* not a plain absolute path */
    GAUDIT_FOLDER_UNDER_HOME,  /* searched with the home folder already */
    GAUDIT_FOLDER_LISTED,      /* on the list already */
    GAUDIT_FOLDER_FULL,        /* GAUDIT_TASK_MAX_FOLDERS are on it */
} GauditFolderResult;

/* Adds a folder, and gives back a place taken off before. *kept, to be
 * freed, is the path as it is kept (no "/" at the end, none doubled), or
 * NULL. The folder need not exist: its disk may be away. */
GauditFolderResult gaudit_task_add_folder(const GauditTaskInfo *task, const char *folder, char **kept);

/* Another path for a folder on the list; a place is taken off and the new
 * path is the user's own. Nothing is changed unless the result is OK. */
GauditFolderResult gaudit_task_change_folder(const GauditTaskInfo *task, const char *old,
                                             const char *folder, char **kept);

/* Takes one off: a folder the user added is forgotten, a place is
 * remembered as removed. */
void gaudit_task_remove_folder(const GauditTaskInfo *task, const char *folder);

/* Packages needed by the task that are not installed.
 * Empty array: everything is in place. NULL: the task is not supported on
 * this distro. Only for presentation — the helper re-checks everything. */
GPtrArray *gaudit_task_missing_packages(const GauditTaskInfo *task,
                                        const gaudit_pkg_backend *pkg);

G_END_DECLS
