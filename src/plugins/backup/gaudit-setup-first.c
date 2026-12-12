/* SPDX-License-Identifier: GPL-3.0-only */
/* Set Up a Backup: what Backup's page shows in place of the report while
 * no backup is set up, since there is nothing to report on. A sequence:
 *   1. The graphical program and the backup solution, two dropdowns that
 *      depend on each other, said before anything is chosen; what is
 *      installed already is chosen. The commands that install what is
 *      missing; Next reads what is installed again.
 *   2. Where the backups go. With no graphical program this is the
 *      program's own minimum backup, complete. With one it can be skipped,
 *      and the place chosen in the program.
 *   3. With a graphical program: what to do in it, and Check.
 *   4. With Pika Backup, Vorta or Déjà Dup, when Check finds its backup
 *      with no schedule running it: how to switch the schedule on, and how
 *      the program comes to start at login, which is what runs the
 *      schedule (Pika and Déjà Dup: let it run in the background; Vorta:
 *      start it at login, in its settings). Check again, or Skip to the
 *      report. Nothing is written in their settings: as a Flatpak only
 *      Pika or Déjà Dup itself can have its schedule started, through the
 *      background portal, so a schedule switched on in its settings alone
 *      would look set up and never run.
 * Once a backup is set up, the collection says so, and the page shows the
 * report (GauditTaskInfo.first). Nothing is written to another program's
 * settings.
 *
 * The steps in step 3 are as the programs' own documentation has them
 * (read 2026-12-11): world.pages.gitlab.gnome.org/pika-backup/help/C
 * (setup-drive, feature-schedule), vorta.borgbase.com/usage (and /local),
 * help.gnome.org/users/deja-dup/stable/prefs.html. */
#include "config.h"

#include "gaudit-backup.h"

#include "apt-ops.h"
#include "bk-choice.h"
#include "gaudit-session.h"
#include "gaudit-task.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

/* What the collection says is there. */
typedef struct {
    gboolean tool[GAUDIT_BK_FRONT_N];
    gboolean engine[GAUDIT_BK_ENGINE_N];
    gboolean set;                  /* a backup set up */
    gaudit_bk_own_line own;
    /* Per program (Pika, Vorta, Déjà Dup), its backups, none of them running by
     * itself: 1 a schedule switched off, 2 switched on but nothing starts
     * the program that runs it at login; 0 one runs by itself, or none. A
     * backup of another program on a schedule leaves it 0. */
    int wait[GAUDIT_BK_FRONT_N];
} Found;

typedef struct {
    int refs;
    GtkWidget *box, *front_row, *engine_row, *front_about, *engine_about, *changed, *install, *said, *next,
        *skip, *place;  /* weak */
    Found found;
    gaudit_bk_front front;
    gaudit_bk_engine engine;
    gboolean adapting;         /* one dropdown is being set by the other */
    gboolean quiet;            /* looking by itself after an install: says nothing while more is missing */
    gboolean scheduling;       /* step 4 is shown */
    gboolean leave;            /* the report is asked for, whatever is left */
} Guide;

static Guide *guide_ref(Guide *g)
{
    g->refs++;
    return g;
}

static void set_weak(GtkWidget **slot, GtkWidget *w)
{
    if (*slot != NULL)
        g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
    *slot = w;
    if (w != NULL)
        g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void guide_unref(gpointer p)
{
    Guide *g = p;
    if (--g->refs > 0)
        return;
    GtkWidget **weak[] = { &g->box, &g->front_row, &g->engine_row, &g->front_about, &g->engine_about,
                           &g->changed, &g->install, &g->said, &g->next, &g->skip, &g->place };
    for (gsize i = 0; i < G_N_ELEMENTS(weak); i++)
        set_weak(weak[i], NULL);
    g_free(g);
}

#define CONNECT(w, sig, cb, g) \
    g_signal_connect_data(w, sig, G_CALLBACK(cb), guide_ref(g), (GClosureNotify)(void (*)(void))guide_unref, 0)

static GtkWidget *text_new(const char *text)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    return l;
}

static GtkWidget *say(Guide *g, const char *text)
{
    GtkWidget *l = text_new(text);
    gtk_box_append(GTK_BOX(g->box), l);
    return l;
}

static void heading(Guide *g, const char *text)
{
    GtkWidget *l = say(g, text);
    gtk_widget_add_css_class(l, "heading");
    gtk_widget_set_margin_top(l, 12);
}

static void dim(GtkWidget *l)
{
    gtk_widget_add_css_class(l, "dim-label");
}

static void disable(GtkWidget *w)
{
    if (w != NULL)
        gtk_widget_set_sensitive(w, FALSE);
}

static const char *front_name(gaudit_bk_front f)
{
    return f == GAUDIT_BK_FRONT_NONE ? P_("No graphical program") : gaudit_backup_tool_name(gaudit_bk_front_id(f));
}

static const char *const engine_names[GAUDIT_BK_ENGINE_N] = { "Borg", "restic", "duplicity" };

/* Pika, Vorta and Déjà Dup, the programs whose schedule runs only while a
 * program of theirs is started at login; -1 for the others. */
static int timed(const char *tool)
{
    return strcmp(tool, "pika") == 0      ? GAUDIT_BK_FRONT_PIKA
         : strcmp(tool, "vorta") == 0     ? GAUDIT_BK_FRONT_VORTA
         : strcmp(tool, "dejadup") == 0   ? GAUDIT_BK_FRONT_DEJADUP
                                          : -1;
}

static void read_found(GPtrArray *lines, Found *f)
{
    *f = (Found){ 0 };
    /* Per program and app (flatpak, package): its sets on a schedule, and
     * whether nothing starts it at login, whatever order the lines come in. */
    gboolean any[GAUDIT_BK_FRONT_N] = { FALSE }, on[GAUDIT_BK_FRONT_N][2] = { { FALSE } };
    gboolean stopped[GAUDIT_BK_FRONT_N][2] = { { FALSE } }, other_on = FALSE;
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        const char *line = g_ptr_array_index(lines, i);
        gaudit_bk_tool t;
        gaudit_bk_engine_line e;
        gaudit_bk_set s;
        char app[10], tool[8];
        int login;
        if (gaudit_bk_parse_set(line, &s) == 0) {
            f->set = TRUE;
            int k = timed(s.tool), a = strcmp(s.app, "flatpak") == 0 ? 0 : 1;
            if (k < 0)
                other_on |= s.scheduled == 1;
            else if (s.scheduled == 1)
                any[k] = on[k][a] = TRUE;
            else if (s.scheduled == 0)
                any[k] = TRUE;
        } else if (gaudit_bk_parse_monitor(line, tool, sizeof tool, app, sizeof app, &login) == 0) {
            if (timed(tool) >= 0)
                stopped[timed(tool)][strcmp(app, "flatpak") == 0 ? 0 : 1] = login == 0;
        } else if (gaudit_bk_parse_tool(line, &t) == 0) {
            for (int k = 0; k < GAUDIT_BK_FRONT_NONE; k++)
                f->tool[k] |= strcmp(t.id, gaudit_bk_front_id(k)) == 0;
        } else if (gaudit_bk_parse_engine(line, &e) == 0) {
            for (int k = 0; k < GAUDIT_BK_ENGINE_N; k++)
                f->engine[k] |= g_ascii_strcasecmp(e.id, engine_names[k]) == 0;
        } else {
            (void)gaudit_bk_parse_own(line, &f->own);
        }
    }
    /* A backup of one of them that runs counts as one running by itself,
     * as another program's on a schedule does. */
    gboolean runs = other_on;
    for (int k = 0; k < GAUDIT_BK_FRONT_N; k++)
        runs |= (on[k][0] && !stopped[k][0]) || (on[k][1] && !stopped[k][1]);
    for (int k = 0; k < GAUDIT_BK_FRONT_N; k++)
        if (any[k] && !runs)
            f->wait[k] = on[k][0] || on[k][1] ? 2 : 1;
}

/* --- Installing what was chosen ------------------------------------------- */

static void look(Guide *g, gboolean quiet);

/* After a command run from the page: go on by itself when it was the last. */
static void on_installed(gpointer data)
{
    look(data, TRUE);
}

/* A command field; its run button, if any, then looks again. */
static void field(Guide *g, const char *command, const char *const *run, const char *const *explain)
{
    GtkWidget *f = gaudit_command_field_new_step(command, run, NULL);
    for (GtkWidget *c = gtk_widget_get_first_child(f); c != NULL; c = gtk_widget_get_next_sibling(c))
        for (GtkWidget *d = gtk_widget_get_first_child(c); d != NULL; d = gtk_widget_get_next_sibling(d))
            if (g_object_get_data(G_OBJECT(d), "gaudit-run") != NULL) {
                g_object_set_data(G_OBJECT(d), "gaudit-fixed", (gpointer)on_installed);
                g_object_set_data_full(G_OBJECT(d), "gaudit-fixed-data", guide_ref(g), guide_unref);
            }
    gtk_box_append(GTK_BOX(g->install), f);
    for (; explain != NULL && *explain != NULL; explain++) {
        g_autofree char *line = g_strdup_printf("• %s", *explain);
        GtkWidget *l = text_new(line);
        gtk_widget_add_css_class(l, "caption");
        gtk_box_append(GTK_BOX(g->install), l);
    }
}

/* op of the shared table, to copy or run (Debian's systems), else the
 * packages with the system's own command, to copy. */
static void packages(Guide *g, const char *op, const char *names, const char *what)
{
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    const gaudit_apt_op *o = pkg != NULL && g_strcmp0(pkg->name, "debian") == 0 ? gaudit_apt_op_find(op) : NULL;
    char shown[256];
    if (o != NULL && gaudit_apt_op_shown(o, NULL, 0, shown, sizeof shown) == 0) {
        const char *run[] = { "session", "run", o->name, NULL };
        const char *explain[] = {
            what,
            P_("install installs it from your software sources, with what it needs; -y answers yes "
               "on your behalf."),
            P_("sudo runs it with administrator rights. From this page, the switch in the header bar "
               "asks for the password."),
            NULL };
        field(g, shown, run, explain);
    } else if (pkg != NULL && pkg->manual_install_command != NULL) {
        const char *explain[] = { what, NULL };
        g_autofree char *command = g_strdup_printf("%s %s", pkg->manual_install_command, names);
        field(g, command, NULL, explain);
    } else {
        gtk_box_append(GTK_BOX(g->install), text_new(what));
    }
}

/* What the choice needs is there: the program, and duplicity for Déjà
 * Dup to use; the program's own backup needs Borg and secret-tool. */
static gboolean installed(const Guide *g)
{
    if (g->front == GAUDIT_BK_FRONT_NONE)
        return g->found.own.borg && g->found.own.keyring;
    if (g->front == GAUDIT_BK_FRONT_DEJADUP && g->engine == GAUDIT_BK_ENGINE_DUPLICITY)
        return g->found.tool[g->front] && g->found.engine[GAUDIT_BK_ENGINE_DUPLICITY];
    return g->found.tool[g->front];
}

static const char *front_about(gaudit_bk_front f)
{
    switch (f) {
    case GAUDIT_BK_FRONT_PIKA:
        return P_("A simple program for Borg, made for GNOME: backups on a schedule, to a disk or a server, and "
                  "files brought back from them. A Flatpak from Flathub, which keeps it up to date.");
    case GAUDIT_BK_FRONT_VORTA:
        return P_("A program for Borg with more settings, made with Qt. It comes from your software "
                  "sources, so the system keeps it up to date.");
    case GAUDIT_BK_FRONT_DEJADUP:
        /* Translators: "Backups" is the name Déjà Dup has in the list of apps
           in English. Use the name its own translation gives it in your
           language; where that is "Déjà Dup" (as in nb), leave the name out. */
        return P_("A program for backups, made for GNOME, called Backups in the list of apps. It is simple to set up, and backs up to a "
                  "disk, a server or a cloud service. It brings restic with it.");
    default:
        return P_("The program sets up a minimum backup of your home folder with Borg. It runs by itself, but "
                  "files are brought back with commands.");
    }
}

static const char *engine_about(gaudit_bk_engine e)
{
    switch (e) {
    case GAUDIT_BK_ENGINE_RESTIC:
        return P_("Makes encrypted copies that take little room, much as Borg does, and can store them with "
                  "many cloud services as well as on a disk or a server. What Déjà Dup uses now.");
    case GAUDIT_BK_ENGINE_DUPLICITY:
        return P_("The older system Déjà Dup used, still behind many backups; moving those to another "
                  "system is painful. What it stores is simple, ordinary archive files, easy to copy "
                  "elsewhere and to understand without the program. It is slow: a backup can take many "
                  "times longer than with Borg.");
    default:
        return P_("Makes copies that take little room: what has not changed since the last run is stored "
                  "only once, and the copies can be encrypted. Fast, so it can run often, even every hour. "
                  "It is what Pika Backup and Vorta use, and what the program's own backup uses.");
    }
}

/* The texts and the commands for what is chosen now. */
static void show_choice(Guide *g)
{
    if (g->install == NULL || g->front_about == NULL || g->engine_about == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(g->front_about), front_about(g->front));
    gtk_label_set_text(GTK_LABEL(g->engine_about), engine_about(g->engine));
    if (g->said != NULL)
        gtk_label_set_text(GTK_LABEL(g->said), "");
    GtkWidget *c;
    while ((c = gtk_widget_get_first_child(g->install)) != NULL)
        gtk_box_remove(GTK_BOX(g->install), c);
    gboolean there = g->found.tool[g->front];
    if (installed(g)) {
        gtk_box_append(GTK_BOX(g->install), text_new(P_("All this needs is installed already.")));
    } else if (g->front == GAUDIT_BK_FRONT_PIKA) {
        const char *explain[] = {
            P_("Installs Pika Backup from Flathub, with Borg inside it. Copy the command to a terminal."), NULL };
        field(g, "flatpak install flathub org.gnome.World.PikaBackup", NULL, explain);
    } else if (g->front == GAUDIT_BK_FRONT_VORTA) {
        packages(g, "install-vorta", "vorta borgbackup",
                 P_("vorta: a graphical program for Borg. Borg is installed with it."));
    } else if (g->front == GAUDIT_BK_FRONT_NONE) {
        packages(g, "install-borgbackup", "borgbackup libsecret-tools",
                 P_("borgbackup: Borg, which makes the copies. libsecret-tools: secret-tool, which the "
                    "program's own backup uses to keep its passphrase in your keyring."));
    } else if (g->engine == GAUDIT_BK_ENGINE_RESTIC) {
        packages(g, "install-deja-dup", "deja-dup", P_("deja-dup: Déjà Dup, and restic, which it makes the copies with."));
    } else {
        packages(g, there ? "install-duplicity" : "install-deja-dup-duplicity",
                 there ? "duplicity" : "deja-dup duplicity",
                 there ? P_("duplicity: for Déjà Dup to use. Déjà Dup is installed already.")
                       : P_("deja-dup and duplicity: Déjà Dup, and duplicity for it to use."));
    }
}

/* Said under the dropdowns when one changed the other, never silently. */
static void said_changed(Guide *g, const char *text)
{
    if (g->changed == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(g->changed), text != NULL ? text : "");
    gtk_widget_set_visible(g->changed, text != NULL);
}

static void on_front(GObject *row, GParamSpec *pspec, gpointer data)
{
    (void)pspec;
    Guide *g = data;
    guint i = adw_combo_row_get_selected(ADW_COMBO_ROW(row));
    if (g->adapting || i >= GAUDIT_BK_FRONT_N)
        return;
    g->front = (gaudit_bk_front)i;
    gaudit_bk_engine was = g->engine;
    g->engine = gaudit_bk_engine_for(g->front, g->engine);
    g->adapting = TRUE;
    if (g->engine_row != NULL)
        adw_combo_row_set_selected(ADW_COMBO_ROW(g->engine_row), g->engine);
    g->adapting = FALSE;
    g_autofree char *text = g->engine == was ? NULL
        : g_strdup_printf(
              /* Translators: the first %s is a backup solution (Borg, restic), the second a program, e.g. "Vorta",
               * or "the program's own backup". */
              P_("The backup solution is changed to %s, which %s uses."), engine_names[g->engine],
              g->front == GAUDIT_BK_FRONT_NONE ? P_("the program's own backup") : front_name(g->front));
    said_changed(g, text);
    show_choice(g);
}

static void on_engine(GObject *row, GParamSpec *pspec, gpointer data)
{
    (void)pspec;
    Guide *g = data;
    guint i = adw_combo_row_get_selected(ADW_COMBO_ROW(row));
    if (g->adapting || i >= GAUDIT_BK_ENGINE_N)
        return;
    g->engine = (gaudit_bk_engine)i;
    gaudit_bk_front was = g->front;
    g->front = gaudit_bk_front_for(g->engine, g->front);
    g->adapting = TRUE;
    if (g->front_row != NULL)
        adw_combo_row_set_selected(ADW_COMBO_ROW(g->front_row), g->front);
    g->adapting = FALSE;
    g_autofree char *text = g->front == was ? NULL
        : g_strdup_printf(
              /* Translators: the first %s is a program, e.g. "Déjà Dup", the second a backup solution (restic). */
              P_("The graphical program is changed to %s, which uses %s."), front_name(g->front),
              engine_names[g->engine]);
    said_changed(g, text);
    show_choice(g);
}

/* --- Step 3: in the program itself ---------------------------------------- */

static void step_schedule(Guide *g);

/* What step 4 says is left: the schedule switched off, or switched on with
 * nothing starting it. */
static const char *schedule_left(const Guide *g)
{
    if (g->found.wait[g->front] != 2)
        return P_("The schedule is not switched on yet.");
    return g->front == GAUDIT_BK_FRONT_VORTA
        ? P_("The schedule is switched on, but Vorta does not start at login yet, so nothing runs it.")
        : g->front == GAUDIT_BK_FRONT_DEJADUP
        /* Translators: "Back Up Automatically" is the switch in Déjà Dup; use the name its
           own translation gives it (nb: "Sikkerhetskopier automatisk"). */
        ? P_("Back Up Automatically is switched on, but Déjà Dup may not run in the background yet, so nothing starts "
             "it at login.")
        : P_("The schedule is switched on, but Pika Backup may not run in the background yet, so nothing starts it at "
             "login.");
}

static void on_checked(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Guide *g = data;
    gboolean read = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_COLLECTION;
    if (read && g->box != NULL)
        read_found(result->lines, &g->found);
    /* A backup found that runs by itself: the page shows the report by
     * itself, from the collection kept. One in Pika, Vorta or Déjà Dup
     * that does not: step 4.
     * Otherwise what is left. */
    if (read && g->box != NULL && g->found.set) {
        if (g->found.wait[g->front] != 0) {
            if (!g->scheduling)
                step_schedule(g);
            else if (g->said != NULL && g->next != NULL) {
                gtk_label_set_text(GTK_LABEL(g->said), schedule_left(g));
                gtk_widget_set_sensitive(g->next, TRUE);
                if (g->skip != NULL)
                    gtk_widget_set_sensitive(g->skip, TRUE);
            }
        }
    } else if (g->said != NULL && g->next != NULL) {
        g_autofree char *none = g_strdup_printf(
            /* Translators: %s is a program, e.g. "Pika Backup". */
            P_("No backup set up in %s was found yet. Finish the steps above, then check again."),
            front_name(g->front));
        gtk_label_set_text(GTK_LABEL(g->said), read ? none : P_("The check could not be completed."));
        gtk_widget_set_sensitive(g->next, TRUE);
        if (g->skip != NULL && g->scheduling)
            gtk_widget_set_sensitive(g->skip, TRUE);
    }
    guide_unref(g);
}

static gboolean collect(Guide *g, GauditRunDoneFn done)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.backup");
    if (task != NULL
        && gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, done, guide_ref(g)))
        return TRUE;
    if (task != NULL)
        guide_unref(g);
    if (g->said != NULL)
        gtk_label_set_text(GTK_LABEL(g->said), P_("A check is under way already. Try again in a moment."));
    if (g->next != NULL)
        gtk_widget_set_sensitive(g->next, TRUE);
    return FALSE;
}

/* A check of what the user does elsewhere can be run again. */
static void on_check(GtkButton *b, gpointer data)
{
    Guide *g = data;
    gtk_widget_set_sensitive(GTK_WIDGET(b), FALSE);
    (void)collect(g, on_checked);
}

static void step_program(Guide *g, const char *place)
{
    g_autofree char *title = g_strdup_printf(
        /* Translators: a step's heading; %s is a program, e.g. "Pika Backup". */
        P_("3. In %s"), front_name(g->front));
    heading(g, title);
    gboolean chosen = place[0] != '\0';
    const char *how;
    if (g->front == GAUDIT_BK_FRONT_PIKA)
        how = chosen ? P_("Open Pika Backup and set up a backup. Under the new repository, choose a location on disk, "
                          "and the folder below as the repository's base folder. Pika makes a folder of its own in "
                          "it. Then choose encryption, make the first backup, and switch it on under Schedule.")
                     : P_("Open Pika Backup and set up a backup. Choose where it goes and whether it is encrypted, make "
                          "the first backup, and switch it on under Schedule.");
    else if (g->front == GAUDIT_BK_FRONT_VORTA)
        how = chosen ? P_("Make a new, empty folder for the backup in the folder below. Open Vorta, add a new "
                          "repository, and choose the folder you made. Give it a passphrase. Add your home folder "
                          "under Sources, start the first backup, and choose how often under Schedule. Vorta must be "
                          "running for the schedule to work, so let it start at login, under Settings.")
                     : P_("Open Vorta and add a new repository where the backup is to go. Give it a passphrase. Add "
                          "your home folder under Sources, start the first backup, and choose how often under "
                          "Schedule. Vorta must be running for the schedule to work, so let it start at login, under "
                          "Settings.");
    else
        how = chosen ? P_("Open Déjà Dup and create your first backup. As the storage location, choose a local folder, "
                          "and the one below. Give it an encryption password when it asks. Once the first backup is "
                          "made, switch on automatic backups.")
                     : P_("Open Déjà Dup and create your first backup. Choose the storage location, and give it an "
                          "encryption password when it asks. Once the first backup is made, switch on automatic "
                          "backups.");
    say(g, how);
    if (g->engine == GAUDIT_BK_ENGINE_DUPLICITY)
        say(g, P_("Déjà Dup makes new backups with restic as a rule. Look in its settings, before the first backup, "
                  "for whether your version lets you choose duplicity."));
    if (chosen)
        gtk_box_append(GTK_BOX(g->box), gaudit_file_field_new(place));
    say(g, P_("Keep the password somewhere else than on this computer. Without it nothing can be brought back."));
    say(g, P_("Once the backup is set up, Check finds it, and the page shows the report."));
    GtkWidget *check = gaudit_action_button_new(P_("Check"), FALSE, TRUE);
    gtk_widget_set_halign(check, GTK_ALIGN_END);
    CONNECT(check, "clicked", on_check, g);
    gtk_box_append(GTK_BOX(g->box), check);
    set_weak(&g->next, check);
    set_weak(&g->said, say(g, ""));
}

/* --- Step 4: the schedule in Pika, Vorta or Déjà Dup ---------------------------- */

static void on_quiet(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    guide_unref(data);
}

/* The report, with the backup as it is: taken by hand is a choice. */
static void on_schedule_skip(GtkButton *b, gpointer data)
{
    Guide *g = data;
    g->leave = TRUE;
    gtk_widget_set_sensitive(GTK_WIDGET(b), FALSE);
    disable(g->next);
    if (!collect(g, on_quiet))
        g->leave = FALSE;
}

static void step_schedule(Guide *g)
{
    g->scheduling = TRUE;
    disable(g->next);
    if (g->said != NULL)
        gtk_widget_set_visible(g->said, FALSE);
    heading(g, P_("4. On a Schedule"));
    if (g->front == GAUDIT_BK_FRONT_DEJADUP) {
        /* Translators: "Back Up Automatically" is the switch in Déjà Dup; use the name its
           own translation gives it (nb: "Sikkerhetskopier automatisk"). */
        say(g, P_("The backup is set up in Déjà Dup. Déjà Dup makes backups by itself only once Back Up "
                  "Automatically is switched on, and only when it may run in the background: that is what starts "
                  "its schedule at login."));
        /* Translators: "Back Up Automatically" is the switch in Déjà Dup; use the name its
           own translation gives it (nb: "Sikkerhetskopier automatisk"). */
        say(g, P_("In Déjà Dup, switch on Back Up Automatically, on its first page. When it asks to run in the "
                  "background, allow it. If it does not ask, allow it in the system's settings, under Apps, Déjà "
                  "Dup."));
    } else if (g->front == GAUDIT_BK_FRONT_VORTA) {
        say(g, P_("The backup is set up in Vorta. Vorta makes backups by itself only once its schedule is switched on, "
                  "and only while it runs, so it must start at login."));
        say(g, P_("In Vorta, choose how often under Schedule. Then, under Settings, switch on Automatically start "
                  "Vorta at login."));
    } else {
        say(g, P_("The backup is set up in Pika Backup. Pika makes backups by itself only once its schedule is "
                  "switched on, and only when it may run in the background: that is what starts its schedule at "
                  "login."));
        say(g, P_("In Pika Backup, open the backup, switch it on under Schedule, and choose how often. When Pika asks "
                  "to run in the background, allow it. If it does not ask, allow it in the system's settings, under "
                  "Apps, Pika Backup."));
    }
    say(g, P_("If you would rather take backups by hand, or another program backs up by itself, press Skip, and "
              "the page shows the report."));
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *skip = gaudit_action_button_new(P_("Skip"), FALSE, FALSE);
    GtkWidget *check = gaudit_action_button_new(P_("Check"), FALSE, TRUE);
    gtk_widget_set_halign(skip, GTK_ALIGN_START);
    gtk_widget_set_halign(check, GTK_ALIGN_END);
    gtk_widget_set_hexpand(check, TRUE);
    CONNECT(skip, "clicked", on_schedule_skip, g);
    CONNECT(check, "clicked", on_check, g);
    gtk_box_append(GTK_BOX(row), skip);
    gtk_box_append(GTK_BOX(row), check);
    gtk_box_append(GTK_BOX(g->box), row);
    set_weak(&g->skip, skip);
    set_weak(&g->next, check);
    set_weak(&g->said, say(g, g->found.wait[g->front] == 2 ? schedule_left(g) : ""));
}

/* --- Step 2: where the backups go ------------------------------------------ */

static void on_place_changed(gpointer data)
{
    Guide *g = data;
    if (g->place != NULL && g->next != NULL)
        gtk_widget_set_sensitive(g->next, gaudit_backup_place(g->place)[0] != '\0');
}

static void place_over(Guide *g, gboolean use)
{
    if (g->place == NULL || g->box == NULL)
        return;
    g_autofree char *place = g_strdup(use ? gaudit_backup_place(g->place) : "");
    gaudit_backup_place_done(g->place);
    disable(g->next);
    disable(g->skip);
    step_program(g, place);
}

static void on_place_next(GtkButton *b, gpointer data)
{
    (void)b;
    place_over(data, TRUE);
}

static void on_place_skip(GtkButton *b, gpointer data)
{
    (void)b;
    place_over(data, FALSE);
}

static void step_place(Guide *g)
{
    if (g->front == GAUDIT_BK_FRONT_NONE) {
        heading(g, P_("2. Where the Backups Go, and How Often"));
        if (g->found.own.state == 3) {
            say(g, P_("A timer of the same name is there that the program did not write. The program leaves it "
                      "alone, and cannot set up its own beside it."));
            return;
        }
        say(g, gaudit_backup_own_how());
        GtkWidget *note = say(g, gaudit_backup_own_note());
        dim(note);
        gtk_widget_add_css_class(note, "caption");
        say(g, P_("When you press Apply, the backup is set up, and the page shows the report."));
        GtkWidget *own = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
        gtk_box_append(GTK_BOX(g->box), own);
        gaudit_backup_own_append(own, &g->found.own);
        return;
    }
    heading(g, P_("2. Where the Backups Go"));
    g_autofree char *text = g_strdup_printf(
        /* Translators: both %s are the same program, e.g. "Pika Backup". */
        P_("Choose a disk or a folder, and the next step says how to use it in %s. Another disk than the one your "
           "files are on is best. If you would rather choose the place in %s, a server for one, skip this step."),
        front_name(g->front), front_name(g->front));
    say(g, text);
    GtkWidget *place = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_box_append(GTK_BOX(g->box), place);
    set_weak(&g->place, place);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *skip = gaudit_action_button_new(P_("Skip"), FALSE, FALSE);
    GtkWidget *next = gaudit_action_button_new(P_("Next"), FALSE, TRUE);
    gtk_widget_set_halign(skip, GTK_ALIGN_START);
    gtk_widget_set_halign(next, GTK_ALIGN_END);
    gtk_widget_set_hexpand(next, TRUE);
    CONNECT(skip, "clicked", on_place_skip, g);
    CONNECT(next, "clicked", on_place_next, g);
    gtk_box_append(GTK_BOX(row), skip);
    gtk_box_append(GTK_BOX(row), next);
    gtk_box_append(GTK_BOX(g->box), row);
    set_weak(&g->skip, skip);
    set_weak(&g->next, next);
    gaudit_backup_place_append(place, on_place_changed, g);
    on_place_changed(g);
}

/* --- Step 1: the programs ---------------------------------------------------- */

static void on_looked(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Guide *g = data;
    if (g->box == NULL || g->said == NULL || g->next == NULL) {
        guide_unref(g);
        return;
    }
    gboolean read = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_COLLECTION;
    if (read)
        read_found(result->lines, &g->found);
    if (read && installed(g)) {
        gtk_label_set_text(GTK_LABEL(g->said), P_("All this needs is installed."));
        disable(g->install);
        step_place(g);
    } else {
        if (!g->quiet) {
            g_autofree char *text = g_strdup_printf(
                /* Translators: %s is a program, e.g. "Pika Backup" or "Borg". */
                P_("%s is not installed yet. Run the command above, then press Next again."),
                g->front == GAUDIT_BK_FRONT_NONE ? "Borg" : front_name(g->front));
            gtk_label_set_text(GTK_LABEL(g->said), read ? text : P_("The check could not be completed."));
        }
        gtk_widget_set_sensitive(g->next, TRUE);
        if (g->front_row != NULL)
            gtk_widget_set_sensitive(g->front_row, TRUE);
        if (g->engine_row != NULL)
            gtk_widget_set_sensitive(g->engine_row, TRUE);
    }
    guide_unref(g);
}

/* What is installed now; the choice stays as it is meanwhile. */
static void look(Guide *g, gboolean quiet)
{
    if (g->next == NULL || !gtk_widget_get_sensitive(g->next))
        return;   /* under way, or gone on already */
    g->quiet = quiet;
    disable(g->next);
    disable(g->front_row);
    disable(g->engine_row);
    if (!collect(g, on_looked)) {
        if (g->front_row != NULL)
            gtk_widget_set_sensitive(g->front_row, TRUE);
        if (g->engine_row != NULL)
            gtk_widget_set_sensitive(g->engine_row, TRUE);
    }
}

static void on_next(GtkButton *b, gpointer data)
{
    (void)b;
    look(data, FALSE);
}

static GtkWidget *choice_row(const char *title, const char *const *names, guint selected)
{
    GtkWidget *row = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    GtkStringList *m = gtk_string_list_new(names);
    adw_combo_row_set_model(ADW_COMBO_ROW(row), G_LIST_MODEL(m));
    g_object_unref(m);
    adw_combo_row_set_selected(ADW_COMBO_ROW(row), selected);
    return row;
}

/* What is installed already, said once, in the order of the dropdowns. */
static char *already(const Found *f)
{
    g_autoptr(GString) names = g_string_new(NULL);
    for (int k = 0; k < GAUDIT_BK_FRONT_NONE; k++)
        if (f->tool[k])
            g_string_append_printf(names, "%s%s", names->len > 0 ? ", " : "", front_name(k));
    for (int k = 0; k < GAUDIT_BK_ENGINE_N; k++)
        if (f->engine[k])
            g_string_append_printf(names, "%s%s", names->len > 0 ? ", " : "", engine_names[k]);
    if (names->len == 0)
        return NULL;
    /* Translators: %s lists programs, e.g. "Déjà Dup, restic". */
    return g_strdup_printf(P_("Installed already: %s. It is chosen below."), names->str);
}

GtkWidget *gaudit_backup_first(GPtrArray *lines, GtkWidget *shown)
{
    Found found;
    read_found(lines, &found);
    /* Set up: the report. A program whose backups the program cannot read
     * yet: the report too, which says it is not known. */
    if (shown != NULL) {
        /* Under way: kept while nothing is set up, and while step 4 waits
         * for the schedule in Pika, Vorta or Déjà Dup, unless the report
         * was asked for. */
        Guide *g = g_object_get_data(G_OBJECT(shown), "gaudit-backup-guide");
        if (!found.set)
            return shown;
        if (g != NULL && !g->leave && found.wait[g->front] != 0)
            return shown;
        return NULL;
    }
    if (!gaudit_bk_setup_first(lines != NULL ? (const char *const *)lines->pdata : NULL,
                               lines != NULL ? lines->len : 0))
        return NULL;

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    Guide *g = g_new0(Guide, 1);
    g->refs = 1;
    g->found = found;
    set_weak(&g->box, box);
    g_object_set_data_full(G_OBJECT(box), "gaudit-backup-guide", g, guide_unref);
    /* What is there decides: a program first, then a solution, which
     * brings a program that goes with it; with nothing, Pika Backup. */
    const Found *f = &g->found;
    g->front = f->tool[GAUDIT_BK_FRONT_PIKA]      ? GAUDIT_BK_FRONT_PIKA
               : f->tool[GAUDIT_BK_FRONT_VORTA]   ? GAUDIT_BK_FRONT_VORTA
               : f->tool[GAUDIT_BK_FRONT_DEJADUP] ? GAUDIT_BK_FRONT_DEJADUP
               : !f->engine[GAUDIT_BK_ENGINE_BORG]
                     && (f->engine[GAUDIT_BK_ENGINE_RESTIC] || f->engine[GAUDIT_BK_ENGINE_DUPLICITY])
                   ? GAUDIT_BK_FRONT_DEJADUP
                   : GAUDIT_BK_FRONT_PIKA;
    g->engine = gaudit_bk_engine_for(
        g->front, f->engine[GAUDIT_BK_ENGINE_DUPLICITY] && !f->engine[GAUDIT_BK_ENGINE_RESTIC]
                      ? GAUDIT_BK_ENGINE_DUPLICITY
                      : GAUDIT_BK_ENGINE_RESTIC);

    say(g, P_("Nothing the program knows of copies your files elsewhere, so what is lost or broken on this computer "
              "cannot be brought back. Set up a backup here, and the page shows the report once it is there."));
    heading(g, P_("1. The Programs"));
    say(g, P_("A backup solution makes the copies, and a graphical program sets it up and brings files back. The two "
              "belong together: Pika Backup, Vorta and the program's own backup use Borg, and Déjà Dup uses restic "
              "or duplicity. When you choose in one list, the other changes to fit."));
    g_autofree char *there = already(f);
    if (there != NULL)
        say(g, there);
    const char *fronts[GAUDIT_BK_FRONT_N + 1] = { NULL };
    for (int i = 0; i < GAUDIT_BK_FRONT_N; i++)
        fronts[i] = front_name((gaudit_bk_front)i);
    const char *engines[GAUDIT_BK_ENGINE_N + 1] = { engine_names[0], engine_names[1], engine_names[2], NULL };
    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    GtkWidget *front = choice_row(P_("Graphical Program"), fronts, g->front);
    GtkWidget *engine = choice_row(P_("Backup Solution"), engines, g->engine);
    gtk_list_box_append(GTK_LIST_BOX(list), front);
    gtk_list_box_append(GTK_LIST_BOX(list), engine);
    gtk_box_append(GTK_BOX(box), list);
    set_weak(&g->front_row, front);
    set_weak(&g->engine_row, engine);
    GtkWidget *changed = say(g, "");
    gtk_widget_add_css_class(changed, "accent");
    gtk_widget_set_visible(changed, FALSE);
    set_weak(&g->changed, changed);
    GtkWidget *fa = say(g, "");
    dim(fa);
    set_weak(&g->front_about, fa);
    GtkWidget *ea = say(g, "");
    dim(ea);
    set_weak(&g->engine_about, ea);
    GtkWidget *install = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(box), install);
    set_weak(&g->install, install);
    GtkWidget *next = gaudit_action_button_new(P_("Next"), FALSE, TRUE);
    gtk_widget_set_halign(next, GTK_ALIGN_END);
    CONNECT(next, "clicked", on_next, g);
    gtk_box_append(GTK_BOX(box), next);
    set_weak(&g->next, next);
    set_weak(&g->said, say(g, ""));
    CONNECT(front, "notify::selected", on_front, g);
    CONNECT(engine, "notify::selected", on_engine, g);
    show_choice(g);
    return box;
}
