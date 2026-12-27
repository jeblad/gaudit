/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-flatpak.h"

#include "flatpak-auto.h"
#include "flatpak-lines.h"
#include "gaudit-orchestrator.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "gaudit-window.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_FLATPAK_DOMAIN, s)

gboolean gaudit_flatpak_line(const char *line, gboolean *last)
{
    gaudit_fp_end e;
    *last = gaudit_fp_parse_end(line, &e) == 0;
    char status[32];
    /* Without Flatpak, or the collector, the state is all there is. */
    if (!*last && gaudit_fp_parse_state(line, status, sizeof status) == 0) {
        *last = strcmp(status, "ok") != 0;
        return TRUE;
    }
    return *last || gaudit_fp_parse_app(line, NULL) == 0 || gaudit_fp_parse_left(line, NULL) == 0
        || gaudit_fp_parse_stale(line, NULL) == 0 || gaudit_fp_parse_updates(line, NULL) == 0
        || gaudit_fp_parse_auto(line, NULL) == 0;
}

/* What an app may reach, as overrides that take each away: copy only,
 * since an app may stop working without it, and only the user knows. */
static AdwNavigationPage *reach_page(const gaudit_fp_app *a)
{
    /* host and home: taking it away, and when it may change files, also
     * keeping it to reading only (an app that never
     * needs to write anywhere, with full rights). */
    g_autofree char *host_ro = g_strdup("--filesystem=host:ro");
    g_autofree char *home_ro = g_strdup("--filesystem=home:ro");
    const struct { int on; const char *arg; const char *what; } items[] = {
        { a->escape, "--no-talk-name=org.freedesktop.Flatpak",
          P_("It may talk to Flatpak itself, which lets it start programs outside its sandbox: a way "
             "out of the sandbox.") },
        { a->bus, "--nosocket=session-bus --nosocket=system-bus",
          P_("It may use the whole session or system bus, which other programs listen on.") },
        { a->host == 2, host_ro,
          P_("It may read and change files anywhere on the computer that you can. If it only needs to "
             "read them, this keeps it to reading. Apps not made for Flatpak often ask for this, since "
             "they open files themselves rather than through the file chooser Flatpak offers.") },
        { a->host > 0, "--nofilesystem=host",
          P_("This takes the whole computer away from it, reading too.") },
        { a->host == 0 && a->home == 2, home_ro,
          P_("It may read and change every file in your home folder, keys and passwords included, and "
             "the files that start programs when you log in. If it only needs to read them, this "
             "keeps it to reading. Apps not made for Flatpak often ask for this, since they open files "
             "themselves rather than through the file chooser Flatpak offers.") },
        { a->host == 0 && a->home > 0, "--nofilesystem=home",
          P_("This takes your home folder away from it, reading too; it then reaches only what you "
             "open with it.") },
        { a->devall, "--nodevice=all",
          P_("It may use every device: cameras, microphones and disc drives too. Flatpak has no "
             "narrower permission for many of them, so an app that needs one device often gets them "
             "all. Taking them away stops what it needed them for, such as reading discs; if it never "
             "does that for you, you will not notice.") },
        { a->x11, "--nosocket=x11 --nosocket=fallback-x11",
          P_("It uses X11 without Wayland, which lets it see keys typed in other windows.") },
    };
    GauditFixStep steps[G_N_ELEMENTS(items)];
    char *shown[G_N_ELEMENTS(items)];
    const char *explain[G_N_ELEMENTS(items)][2];
    gsize n = 0;
    for (gsize i = 0; i < G_N_ELEMENTS(items); i++) {
        if (!items[i].on)
            continue;
        shown[n] = g_strdup_printf("flatpak override --user %s %s", items[i].arg, a->id);
        explain[n][0] = items[i].what;
        explain[n][1] = NULL;
        steps[n] = (GauditFixStep){ shown[n], NULL, explain[n], NULL };
        n++;
    }
    if (n == 0)
        return NULL;
    /* Translators: %s is an app's name, e.g. "Zoom". */
    g_autofree char *problem = g_strdup_printf(P_("%s may reach beyond its sandbox."), a->name);
    /* Translators: %s is an app's id, e.g. "us.zoom.Zoom". */
    g_autofree char *note = g_strdup_printf(P_("To put every change back: flatpak override --user --reset %s"), a->id);
    AdwNavigationPage *page = gaudit_fix_page_new_steps(
        P_("What the App May Reach"), problem,
        P_("Each command takes one of these away for your account only. Some apps stop working "
           "without what they asked for: try the app afterwards, and if it no longer does what you "
           "need, put it back. Flatseal shows the same switches in a window."),
        steps, n, note, NULL, NULL, NULL);
    for (gsize i = 0; i < n; i++)
        g_free(shown[i]);
    return page;
}

static AdwNavigationPage *eol_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s, or the runtime it runs on, has reached its end of life: it no longer gets security "
           "updates."), a->name);
    return gaudit_fix_page_new(
        P_("End of Life"), problem,
        P_("Update first: the app may have moved on already. If it is still at its end of life, its "
           "developers have to move it to a newer runtime; until they do, it runs without the fixes "
           "the runtime underneath would get."),
        "flatpak update", NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *gone_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s is no longer offered by the source it was installed from, so it gets no updates: the "
           "version you have stays as it is, security problems and all."), a->name);
    return gaudit_fix_page_new(
        P_("No Longer Offered"), problem,
        P_("Look for the app elsewhere: under another name or id on Flathub, from its developers, or "
           "as a package from your distribution. Until you have something else, it keeps working, "
           "only without fixes. Removing it is your choice; the program never removes anything."),
        NULL,
        P_("This is read from the list Flatpak kept the last time it looked for updates. If that was "
           "long ago, look for updates first, and check again."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *extra_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s downloads its program from its vendor when it is installed, as extra data."), a->name);
    return gaudit_fix_page_new(
        P_("A Program From the Vendor"), problem,
        P_("Flathub then bundles the vendor's own program in a sandbox, without building it from its "
           "source code, so what runs is what the vendor ships. That is common for programs whose "
           "source is not open, and not wrong in itself."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *unverified_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("Flathub has not verified who publishes %s."), a->name);
    return gaudit_fix_page_new(
        P_("Not Verified by Flathub"), problem,
        P_("Flathub marks an app as verified when it is published by the original developer or an "
           "authorized party. Without the mark, someone else has packaged it: often a careful volunteer, "
           "but the developer has not vouched for it."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

/* What no installed app runs on: what it is, and the command that removes
 * it, to copy only; removing is the user's choice. */
static AdwNavigationPage *left_page(const gaudit_fp_left *l)
{
    g_autofree char *problem = NULL;
    if (strcmp(l->kind, "base") == 0)
        /* Translators: %s is a Flatpak id, e.g. "org.electronjs.Electron2.BaseApp". */
        problem = g_strdup_printf(P_("%s is a base for building apps: flatpak-builder copies its files "
                                     "into an app as it builds it, and the app does not need it "
                                     "afterwards."), l->id);
    else if (strcmp(l->kind, "sdk") == 0)
        /* Translators: %s is a Flatpak id, e.g. "org.freedesktop.Sdk". */
        problem = g_strdup_printf(P_("%s is an SDK, the tools and files for building apps. No installed "
                                     "app runs on it."), l->id);
    else if (strcmp(l->kind, "sdk-ext") == 0)
        /* Translators: %s is a Flatpak id, e.g. "org.freedesktop.Sdk.Extension.node22". */
        problem = g_strdup_printf(P_("%s adds tools to an SDK for building apps, such as a compiler for "
                                     "another language. No installed app runs on the SDK it belongs to."),
                                  l->id);
    else
        /* Translators: %s is a Flatpak id, e.g. "org.gnome.Platform". */
        problem = g_strdup_printf(P_("%s is a runtime, what apps run on, and no installed app runs on it."),
                                  l->id);
    g_autofree char *command = g_strdup_printf("flatpak uninstall %s %s/%s/%s/%s",
                                               strcmp(l->where, "user") == 0 ? "--user" : "--system",
                                               gaudit_fp_left_is_app(l) ? "app" : "runtime",
                                               l->id, l->arch, l->branch);
    const char *parts[4];
    gsize n = 0;
    parts[n++] = P_("If you build Flatpak apps yourself, you may want to keep it; flatpak-builder "
                    "fetches it again when it is needed.");
    if (strcmp(l->where, "system") == 0)
        parts[n++] = P_("It is installed for every account, so Flatpak asks for the administrator "
                        "password itself.");
    if (l->eol)
        parts[n++] = P_("It has reached its end of life and no longer gets security updates.");
    parts[n] = NULL;
    g_autofree char *note = g_strjoinv(" ", (char **)parts);
    return gaudit_fix_page_new(
        P_("Left Behind"), problem,
        P_("It was most likely installed when an app was built or tried out, and then left. "
           "Flatpak's own cleanup, flatpak uninstall --unused, does not always remove such "
           "things. A base for building counts as an app, and what was installed on its own is "
           "kept. If you no longer need it, this removes it. Removing it is your choice; the "
           "program never removes anything."),
        command, note, NULL, NULL, NULL, NULL);
}

/* A runtime its source no longer offers: installing it again from another
 * source that does, or, unused, what removes it; to copy only. */
static AdwNavigationPage *stale_page(const gaudit_fp_stale *st)
{
    const char *scope = strcmp(st->where, "user") == 0 ? "--user" : "--system";
    /* Translators: the first %s is a Flatpak id, e.g. "org.freedesktop.Platform.GL.default";
     * the second a source's name, e.g. "gnome-nightly". */
    g_autofree char *problem = g_strdup_printf(P_("%s was installed from %s, which no longer offers it, so it "
                                                  "gets no updates: Flatpak updates each from where it came."),
                                               st->id, st->origin);
    g_autofree char *command = NULL;
    g_autofree char *how = NULL;
    if (st->other[0] != '\0') {
        command = g_strdup_printf("flatpak install %s --reinstall %s runtime/%s/%s/%s", scope, st->other, st->id,
                                  st->arch, st->branch);
        /* Translators: %s is a source's name, e.g. "flathub". */
        how = g_strdup_printf(P_("%s offers this very one. Installing it again from there moves "
                                 "it, so it gets updates from that source from then on. The apps "
                                 "that use it go on as before."),
                              st->other);
    } else if (st->used) {
        how = g_strdup(P_("No other source set up offers it. Look for updates for the apps that use it: a newer "
                          "version may run on a newer runtime, and this one is then no longer needed."));
    } else {
        command = g_strdup_printf("flatpak uninstall %s runtime/%s/%s/%s", scope, st->id, st->arch, st->branch);
        how = g_strdup(P_("No other source set up offers it, and no app uses it now. If you no longer need it, "
                          "this removes it. Removing it is your choice; the program never removes anything."));
    }
    return gaudit_fix_page_new(
        P_("Not Updated"), problem, how, command,
        P_("This is read from the list Flatpak kept the last time it looked for updates. If no app comes from "
           "that source any longer, the source itself can be removed: flatpak remote-delete and its name."),
        NULL, NULL, NULL, NULL);
}

/* The app's own page on Flathub, only when it came from
 * Flathub's address: a fixed prefix and a plain id, never a remote's own
 * homepage, which the account's settings can change. */
static AdwNavigationPage *with_flathub(AdwNavigationPage *page, const gaudit_fp_app *a)
{
    if (page != NULL && a->flathub && gaudit_fp_plain_id(a->id)) {
        g_autofree char *uri = g_strconcat("https://flathub.org/apps/", a->id, NULL);
        gaudit_fix_page_add_link(page, P_("The App on Flathub"),
                                 P_("Its description, and who publishes it"), uri);
    }
    return page;
}

/* --- Updated automatically ------------------------------
 *
 * One of a few profiles, as Software Updater offers for apt, in a dropdown
 * with Never first; the action applies the choice, to the right, in the
 * accent color; Undo, to the far left, puts back what the page opened
 * with. The user's own apps by the orchestrator as the user, no password;
 * every account's through the helper and the switch. Then the collection
 * runs again. */

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static void recollect(void)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.flatpak");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

/* The dropdown's choices: Never, then the profiles in their order. */
#define CHOICE_NEVER 0

typedef struct {
    int refs;
    gboolean user_part, system_part;
    int user_open, system_open;   /* the profile each had when the page opened, -1 none */
    int user_now, system_now;     /* the profile in place now, as the page made it */
    int target;                   /* the profile being applied, -1 off */
    gboolean undoing, did_apply;
    char result[16];
    GtkWidget *box, *last, *undo, *act, *combo, *timer;  /* weak */
} AutoUi;

static void auto_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void auto_unref(gpointer p)
{
    AutoUi *u = p;
    if (--u->refs > 0)
        return;
    GtkWidget **weak[] = { &u->box, &u->last, &u->undo, &u->act, &u->combo, &u->timer };
    for (size_t i = 0; i < G_N_ELEMENTS(weak); i++)
        if (*weak[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*weak[i]), (gpointer *)weak[i]);
    g_free(u);
}

static void auto_say(AutoUi *u, const char *text)
{
    if (u->box == NULL || u->last == NULL)
        return;
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_insert_child_after(GTK_BOX(u->box), l, u->last);
    g_object_remove_weak_pointer(G_OBJECT(u->last), (gpointer *)&u->last);
    auto_weak(&u->last, l);
}

static int chosen_profile(AutoUi *u)
{
    guint i = u->combo != NULL ? adw_combo_row_get_selected(ADW_COMBO_ROW(u->combo)) : CHOICE_NEVER;
    return i == CHOICE_NEVER || i == GTK_INVALID_LIST_POSITION ? -1 : (int)i - 1;
}

/* Whether applying p changes either part (with only the
 * user's own timer there, Never compared with every account's "none" and
 * did nothing). */
static gboolean changes(AutoUi *u, int p)
{
    return (u->user_part && u->user_now != p) || (u->system_part && u->system_now != p);
}

/* A timer of the program's is in place for either part. */
static gboolean any_timer(AutoUi *u)
{
    return (u->user_part && u->user_now >= 0) || (u->system_part && u->system_now >= 0);
}

static void auto_buttons(AutoUi *u, gboolean busy)
{
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, !busy && changes(u, chosen_profile(u)));
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, !busy && u->did_apply);
    if (u->combo != NULL)
        gtk_widget_set_sensitive(u->combo, !busy);
}

static void auto_show_timer(AutoUi *u)
{
    if (u->timer == NULL)
        return;
    int p = chosen_profile(u);
    char text[1024];
    if (p < 0)
        gtk_label_set_text(GTK_LABEL(u->timer),
                           any_timer(u) ? P_("Removed: the program's timer and its service, the files listed above. "
                                             "Nothing else is changed.")
                                        : P_("Nothing is written: there is no timer of the program's to remove."));
    else if (gaudit_fp_auto_timer_text(p, text, sizeof text) != 0)
        gtk_label_set_text(GTK_LABEL(u->timer), "");
    else
        gtk_label_set_text(GTK_LABEL(u->timer), text);
}

static void on_choice(GObject *combo, GParamSpec *pspec, gpointer data)
{
    (void)combo;
    (void)pspec;
    AutoUi *u = data;
    auto_show_timer(u);
    auto_buttons(u, FALSE);
}

static const char *result_text(const char *r, gboolean system)
{
    if (strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0)
        return system ? P_("For all users: the timer is in place.") : P_("For you only: the timer is in place.");
    if (strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0)
        return system ? P_("For all users: the timer is removed.") : P_("For you only: the timer is removed.");
    if (strcmp(r, "foreign") == 0)
        return system ? P_("For all users: a file of the same name is there that the program did not write, so nothing was changed.")
                      : P_("For you only: a file of the same name is there that the program did not write, so nothing was changed.");
    if (strcmp(r, "edited") == 0)
        return P_("For all users: the program's files have been changed since it wrote them, so nothing was changed.");
    return system ? P_("For all users: it did not work.") : P_("For you only: it did not work.");
}

static void auto_finish(AutoUi *u, gboolean ok)
{
    /* Undo can be used while either part differs from what the page opened
     * with, also when only one of them went through. */
    u->did_apply = u->user_now != u->user_open || u->system_now != u->system_open;
    if (ok && u->undoing && u->combo != NULL) {
        int back = u->system_part && u->system_open >= 0 ? u->system_open : u->user_open;
        adw_combo_row_set_selected(ADW_COMBO_ROW(u->combo), back >= 0 ? (guint)back + 1 : CHOICE_NEVER);
    }
    recollect();
    auto_show_timer(u);
    auto_buttons(u, FALSE);
    auto_unref(u);
}

static int part_target(AutoUi *u, gboolean system)
{
    if (!u->undoing)
        return u->target;
    return system ? u->system_open : u->user_open;
}

static void on_system_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    AutoUi *u = data;
    gboolean ok = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF;
    const char *r = ok ? result->conf.result : "error";
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        auto_say(u, P_("For all users: nothing was changed, since the administrator password was not given."));
    else
        auto_say(u, result_text(r, TRUE));
    gboolean good = ok && (strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0
                           || strcmp(r, "removed") == 0 || strcmp(r, "not-there") == 0);
    if (good)
        u->system_now = part_target(u, TRUE);
    auto_finish(u, good);
}

static void run_system(AutoUi *u)
{
    /* It waits for the switch, without a time limit: say so, or it looks
     * stuck. */
    if (!gaudit_session_elevated())
        auto_say(u, P_("For all users: waiting for administrator rights. Use the switch in the header "
                       "bar; the program then goes on by itself."));
    int p = part_target(u, TRUE);
    g_autofree char *cmd = g_strdup_printf("run flatpak-auto-%s", p < 0 ? "off" : gaudit_fp_auto_id(p));
    if (!gaudit_session_run(cmd, NULL, on_system_done, u)) {
        auto_say(u, result_text("error", TRUE));
        auto_finish(u, FALSE);
    }
}

static gboolean on_user_line(const char *line, gpointer data)
{
    AutoUi *u = data;
    return u->result[0] == '\0' && sscanf(line, "(fp-auto-done (result \"%15[a-z-]\"))", u->result) == 1;
}

static void on_user_done(gboolean broken, gpointer data)
{
    AutoUi *u = data;
    const char *r = broken || u->result[0] == '\0' ? "error" : u->result;
    auto_say(u, result_text(r, FALSE));
    gboolean good = strcmp(r, "written") == 0 || strcmp(r, "unchanged") == 0 || strcmp(r, "removed") == 0
                    || strcmp(r, "not-there") == 0;
    if (good)
        u->user_now = part_target(u, FALSE);
    if (good && u->system_part && u->system_now != part_target(u, TRUE)) {
        run_system(u);
        return;
    }
    auto_finish(u, good);
}

static void auto_run(AutoUi *u, gboolean undoing)
{
    u->undoing = undoing;
    u->target = chosen_profile(u);
    u->result[0] = '\0';
    u->refs++;
    auto_buttons(u, TRUE);
    /* Only the parts that change: no password asked for what stays. */
    if (u->user_part && u->user_now != part_target(u, FALSE)) {
        int p = part_target(u, FALSE);
        const char *args[] = { "flatpak", "auto", p < 0 ? "off" : gaudit_fp_auto_id(p), NULL };
        gaudit_orchestrator_start(args, 90, FALSE, on_user_line, on_user_done, u);
        return;
    }
    if (u->system_part && u->system_now != part_target(u, TRUE)) {
        run_system(u);
        return;
    }
    auto_finish(u, TRUE);
}

static void on_auto_act(GtkButton *b, gpointer data)
{
    (void)b;
    auto_run(data, FALSE);
}

static void on_auto_undo(GtkButton *b, gpointer data)
{
    (void)b;
    auto_run(data, TRUE);
}

static AdwNavigationPage *auto_page(GPtrArray *lines, guint item)
{
    gaudit_fp_auto_line a;
    if (gaudit_fp_parse_auto(g_ptr_array_index(lines, item), &a) != 0)
        return NULL;
    gaudit_fp_updates up = { 0 };
    gboolean have_up = FALSE;
    for (guint i = 0; i < lines->len && !have_up; i++)
        have_up = gaudit_fp_parse_updates(g_ptr_array_index(lines, i), &up) == 0;
    /* A part for each installation that has refs, or has the program's timer. */
    gboolean user_part = (have_up && up.user_refs > 0) || a.user == 1 || a.user == 2;
    gboolean system_part = (have_up && up.system_refs > 0) || a.system == 1 || a.system == 2;
    if (!user_part && !system_part)
        user_part = TRUE;
    int user_open = a.user == 1 ? gaudit_fp_auto_from_id(a.user_profile) : -1;
    int system_open = a.system == 1 ? gaudit_fp_auto_from_id(a.system_profile) : -1;
    const char *problem =
        (user_part && user_open >= 0) || (system_part && system_open >= 0)
            ? P_("The program's timer updates the Flatpak apps.")
            : P_("Nothing the program knows of updates the Flatpak apps by itself, so they are as new as the last "
                 "time someone updated them.");
    const char *how =
        P_("Choose how often, as in Software Updater. The program then writes a timer of its own that runs "
           "flatpak update, and the computer catches up a run it missed while it was off. Updates are "
           "installed even when they give an app new permissions: Flatpak has no way to hold those back, "
           "and asks nothing when it runs by itself. The report shows what each app may reach, so look at "
           "it now and then.");
    g_autoptr(GString) note = g_string_new(NULL);
    if (a.tool[0] != '\0') {
        g_string_append(note, strcmp(a.tool, "discover") == 0
                                  ? P_("Discover also updates Flatpak apps while it runs, as it is set up there.")
                                  : P_("GNOME Software also updates Flatpak apps while it runs, as it is set up there."));
        g_string_append_c(note, ' ');
    }
    if (system_part)
        g_string_append(note, P_("Apps installed for all users need a timer of the system's, so the switch in the header "
                                 "bar asks for the administrator password."));
    else
        g_string_append(note, P_("For you only: the timer is yours, written as you, with no password."));
    AdwNavigationPage *page = gaudit_fix_page_new(P_("Update Flatpak Apps Automatically"), problem, how,
                                                  "flatpak update", note->str, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL)
        return page;
    AutoUi *u = g_new0(AutoUi, 1);
    u->refs = 1;
    u->user_part = user_part;
    u->system_part = system_part;
    u->user_open = user_open;
    u->system_open = system_open;
    u->user_now = user_open;
    u->system_now = system_open;
    auto_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(page), "gaudit-flatpak-auto", u, auto_unref);

    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    const char *choices[] = { P_("Never"), P_("Every day"), P_("About every two days"), P_("Every week"),
                              P_("About every two weeks"), NULL };
    GtkStringList *model = gtk_string_list_new(choices);
    GtkWidget *combo = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(combo), P_("Update Flatpak Apps"));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(combo),
                                user_part && system_part ? P_("Apps installed for you only and for all users")
                                : system_part            ? P_("Apps installed for all users")
                                                         : P_("Apps installed for you only"));
    adw_combo_row_set_model(ADW_COMBO_ROW(combo), G_LIST_MODEL(model));
    g_object_unref(model);
    int open = system_part && system_open >= 0 ? system_open : user_open;
    /* Off: every week suggested, since few update daily. */
    adw_combo_row_set_selected(ADW_COMBO_ROW(combo), open >= 0 ? (guint)open + 1 : GAUDIT_FP_AUTO_WEEKLY + 1);
    gtk_list_box_append(GTK_LIST_BOX(list), combo);
    gtk_box_append(GTK_BOX(box), list);
    auto_weak(&u->combo, combo);

    /* What is written where, shown before anything is pressed. */
    g_autoptr(GString) where = g_string_new(P_("Written, as the program's own files:"));
    if (user_part)
        g_string_append(where, "\n~/.config/systemd/user/" GAUDIT_FP_AUTO_SERVICE "\n~/.config/systemd/user/" GAUDIT_FP_AUTO_TIMER);
    if (system_part)
        g_string_append(where, "\n/etc/systemd/system/" GAUDIT_FP_AUTO_SERVICE "\n/etc/systemd/system/" GAUDIT_FP_AUTO_TIMER);
    GtkWidget *where_label = gtk_label_new(where->str);
    gtk_label_set_wrap(GTK_LABEL(where_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(where_label), 0.0f);
    gtk_box_append(GTK_BOX(box), where_label);
    GtkWidget *timer = gtk_label_new(NULL);
    gtk_label_set_selectable(GTK_LABEL(timer), TRUE);
    gtk_label_set_xalign(GTK_LABEL(timer), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(timer), TRUE);
    gtk_widget_add_css_class(timer, "monospace");
    gtk_widget_add_css_class(timer, "card");
    gtk_widget_set_margin_top(timer, 6);
    gtk_box_append(GTK_BOX(box), timer);
    auto_weak(&u->timer, timer);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, P_("Restore the Previous State"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    GtkWidget *act = gaudit_action_button_new(P_("Apply"), FALSE, TRUE);
    gtk_widget_set_halign(act, GTK_ALIGN_END);
    gtk_widget_set_hexpand(act, TRUE);
    g_signal_connect(undo, "clicked", G_CALLBACK(on_auto_undo), u);
    g_signal_connect(act, "clicked", G_CALLBACK(on_auto_act), u);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), act);
    gtk_box_append(GTK_BOX(box), row);
    auto_weak(&u->undo, undo);
    auto_weak(&u->act, act);
    auto_weak(&u->last, row);
    g_signal_connect(combo, "notify::selected", G_CALLBACK(on_choice), u);
    auto_show_timer(u);
    auto_buttons(u, FALSE);
    return page;
}

/* --- The whole list of Apps in a Sandbox ------------------------------------
 *
 * Behind the chevron in the group's header: every app the group holds, those
 * that may leave their sandbox first, each leading to its fix as its row in
 * the report does. The same split as the rule's: a way out of the sandbox
 * (escape or the whole bus), or nothing far beyond it (no wide reach, and
 * not without updates). */

static gboolean may_leave(const gaudit_fp_app *a)
{
    return a->escape || a->bus;
}

static gboolean stays_within(const gaudit_fp_app *a)
{
    return !may_leave(a) && !a->eol && a->offered != 0 && a->home == 0 && a->host == 0 && !a->x11 && !a->devall;
}

typedef struct {
    GPtrArray *lines;
    guint item;
} AppRow;

static void app_row_free(gpointer p)
{
    AppRow *r = p;
    g_ptr_array_unref(r->lines);
    g_free(r);
}

static void on_app_row(AdwActionRow *row, gpointer data)
{
    AppRow *r = data;
    AdwNavigationPage *page = gaudit_flatpak_fix_page("reach", r->lines, r->item);
    if (page == NULL)
        return;
    gaudit_window_page_from_fix(page, "core.flatpak", "reach", g_ptr_array_index(r->lines, r->item));
    gaudit_window_open_page(GTK_WIDGET(row), page);
}

static void add_app_rows(AdwPreferencesGroup *group, GPtrArray *lines, gboolean leaving, guint *n)
{
    for (guint i = 0; i < lines->len; i++) {
        gaudit_fp_app a;
        if (gaudit_fp_parse_app(g_ptr_array_index(lines, i), &a) != 0
            || !(leaving ? may_leave(&a) : stays_within(&a)))
            continue;
        g_autofree char *name = g_utf8_make_valid(a.name, -1);
        GtkWidget *row = adw_action_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), name);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),
                                    leaving ? P_("May leave its sandbox") : P_("Stays within its sandbox"));
        adw_action_row_add_prefix(ADW_ACTION_ROW(row),
                                  gaudit_verdict_icon_new(leaving ? GAUDIT_VERDICT_WARNING : GAUDIT_VERDICT_OK));
        if (leaving) {
            adw_action_row_add_suffix(ADW_ACTION_ROW(row), gtk_image_new_from_icon_name("go-next-symbolic"));
            gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
            AppRow *r = g_new0(AppRow, 1);
            r->lines = g_ptr_array_ref(lines);
            r->item = i;
            g_signal_connect_data(row, "activated", G_CALLBACK(on_app_row), r,
                                  (GClosureNotify)(void (*)(void))app_row_free, 0);
        }
        adw_preferences_group_add(group, row);
        (*n)++;
    }
}

static AdwNavigationPage *sandbox_page(GPtrArray *lines)
{
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    guint n = 0;
    add_app_rows(group, lines, TRUE, &n);
    add_app_rows(group, lines, FALSE, &n);
    if (n == 0) {
        g_object_unref(g_object_ref_sink(group));
        return NULL;
    }
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    adw_status_page_set_icon_name(status, "gaudit-status-info-symbolic");
    adw_status_page_set_title(status, P_("Apps in a Sandbox"));
    /* Translators: %u is a count of apps. */
    g_autofree char *lead = g_strdup_printf(P_("All %u apps in the group, those that may leave their sandbox first."), n);
    adw_status_page_set_description(status, lead);
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), GTK_WIDGET(group));
    adw_status_page_set_child(status, clamp);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), GTK_WIDGET(status));
    gtk_widget_set_vexpand(scroll, TRUE);
    return gaudit_page_wrap(scroll, P_("Apps in a Sandbox"), NULL);
}

static AdwNavigationPage *fix_page_inner(const char *fix_id, GPtrArray *lines, guint item)
{
    gaudit_fp_app a;
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    if (strcmp(fix_id, "auto") == 0)
        return auto_page(lines, item);
    if (strcmp(fix_id, "sandbox-all") == 0)
        return sandbox_page(lines);
    if (strcmp(fix_id, "library") == 0) {
        /* The library the collector needs, from the backend's own table. */
        const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
        const gaudit_capability *cap = pkg != NULL && pkg->capability != NULL ? pkg->capability("libflatpak")
                                                                             : NULL;
        if (cap == NULL || cap->packages == NULL || cap->packages[0] == NULL)
            return NULL;
        return gaudit_missing_software_page_new(pkg, P_("Software needed to check Flatpak apps is missing"),
                                                cap->packages);
    }
    if (strcmp(fix_id, "stale") == 0) {
        gaudit_fp_stale st;
        return gaudit_fp_parse_stale(g_ptr_array_index(lines, item), &st) == 0 ? stale_page(&st) : NULL;
    }
    if (strcmp(fix_id, "left") == 0) {
        gaudit_fp_left l;
        return gaudit_fp_parse_left(g_ptr_array_index(lines, item), &l) == 0 ? left_page(&l) : NULL;
    }
    if (gaudit_fp_parse_app(g_ptr_array_index(lines, item), &a) != 0)
        return NULL;
    if (strcmp(fix_id, "reach") == 0)
        return with_flathub(reach_page(&a), &a);
    if (strcmp(fix_id, "gone") == 0 && a.offered == 0)
        return with_flathub(gone_page(&a), &a);
    if (strcmp(fix_id, "eol") == 0 && a.eol)
        return with_flathub(eol_page(&a), &a);
    if (strcmp(fix_id, "extra") == 0 && a.extra)
        return with_flathub(extra_page(&a), &a);
    if (strcmp(fix_id, "unverified") == 0 && a.verified == 0)
        return with_flathub(unverified_page(&a), &a);
    return NULL;
}

/* Each page names the wiki page of the problem it is about, one page per
 * kind of problem, never from the rule. */
AdwNavigationPage *gaudit_flatpak_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    static const struct { const char *id, *wiki; } pages[] = {
        { "auto", "Automatic-Updates" },
        { "library", "Software-That-Is-Missing" },
        { "stale", "Software-That-Lost-Its-Source-of-Updates" },
        { "gone", "Software-That-Lost-Its-Source-of-Updates" },
        { "eol", "Software-That-Lost-Its-Source-of-Updates" },
        { "left", "Left-Behind" },
        { "reach", "What-a-Sandbox-Lets-Through" },
        { "extra", "Flatpak-Who-Published-the-App" },
        { "unverified", "Flatpak-Who-Published-the-App" },
    };
    AdwNavigationPage *page = fix_page_inner(fix_id, lines, item);
    for (gsize i = 0; page != NULL && fix_id != NULL && i < G_N_ELEMENTS(pages); i++)
        if (strcmp(fix_id, pages[i].id) == 0)
            gaudit_fix_page_set_more(page, pages[i].wiki);
    return page;
}
