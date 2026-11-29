/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include <glib/gi18n-lib.h>
#include <string.h>

#include "apt-ops.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "gaudit-session.h"
#include "gaudit-shared-folder.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "shared-folder.h"

/* The plugin's own texts. */
#define P_(s) g_dgettext(GAUDIT_SHARED_FOLDER_DOMAIN, s)
#define PN_(one, many, n) g_dngettext(GAUDIT_SHARED_FOLDER_DOMAIN, one, many, n)

gboolean gaudit_shared_folder_line(const char *line, gboolean *last)
{
    int kind = gaudit_shared_parse_line(line, NULL, NULL, NULL, NULL);
    *last = kind == GAUDIT_SHARED_LINE_END;
    return kind > 0 || gaudit_shared_parse_secret(line, NULL) == 0
           || gaudit_shared_parse_secret_scan(line, NULL) == 0
           || gaudit_shared_parse_samba(line, NULL) == 0
           || gaudit_shared_parse_gnome(line, NULL) == 0
           || gaudit_shared_parse_media(line, NULL) == 0
           || gaudit_shared_parse_lock(line, NULL) == 0
           || gaudit_shared_parse_nfs(line, NULL) == 0
           || gaudit_shared_parse_nfs_server(line, NULL, NULL) == 0
           || gaudit_shared_parse_ftp(line, NULL) == 0
           || gaudit_shared_parse_server(line, NULL) == 0
           || gaudit_shared_parse_remote(line, NULL) == 0
           || gaudit_shared_parse_bluetooth(line, NULL) == 0
           || gaudit_shared_parse_web(line, NULL) == 0;
}

/* --- After a change: the collection again ---------------------------------- */

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static void recollect(void)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.shared-folder");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected,
                           NULL);
}

/* --- The page: a sequence ----------------------------------------------------
 *
 * Each step a text and its button; under the button nothing until it is
 * pressed, then its result, and when it went well the next step under
 * that. A button whose step is over stays grey; opening the page again
 * starts anew. */

typedef struct {
    int refs;
    char from[256];      /* the duplicate, straight in the home folder */
    char to[256];        /* the folder in use, straight in the home folder */
    GtkWidget *box;      /* weak: the page's column */
    GtkWidget *last;     /* weak: what comes last in it, to add after */
    GPtrArray *clashes;  /* names in both folders, from the check */
    gaudit_shared_moves moves;
} Tidy;

static Tidy *tidy_ref(Tidy *t)
{
    t->refs++;
    return t;
}

static void tidy_unref(gpointer p)
{
    Tidy *t = p;
    if (--t->refs > 0)
        return;
    if (t->box != NULL)
        g_object_remove_weak_pointer(G_OBJECT(t->box), (gpointer *)&t->box);
    if (t->last != NULL)
        g_object_remove_weak_pointer(G_OBJECT(t->last), (gpointer *)&t->last);
    g_ptr_array_unref(t->clashes);
    g_free(t);
}

static void set_last(Tidy *t, GtkWidget *w)
{
    if (t->last != NULL)
        g_object_remove_weak_pointer(G_OBJECT(t->last), (gpointer *)&t->last);
    t->last = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)&t->last);
}

/* Adds w at the end of the sequence. */
static void append(Tidy *t, GtkWidget *w)
{
    if (t->box == NULL || t->last == NULL)
        return;
    gtk_box_insert_child_after(GTK_BOX(t->box), w, t->last);
    set_last(t, w);
}

static void say(Tidy *t, const char *text)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    append(t, l);
}

static GtkWidget *step_button(Tidy *t, const char *label, GCallback cb)
{
    GtkWidget *b = gaudit_action_button_new(label, FALSE, TRUE);
    gtk_widget_set_halign(b, GTK_ALIGN_END);
    g_signal_connect_data(b, "clicked", cb, tidy_ref(t), (GClosureNotify)(void (*)(void))tidy_unref, 0);
    append(t, b);
    return b;
}

typedef struct {
    Tidy *t;
    gboolean got;
} Run;

static gboolean on_tidy_line(const char *line, gpointer user_data)
{
    Run *r = user_data;
    char clash[256];
    gaudit_shared_moves m;
    int kind = gaudit_shared_parse_tidy(line, clash, sizeof clash, &m);
    if (kind == 1 && !r->got) {
        if (r->t->clashes->len < 16)
            g_ptr_array_add(r->t->clashes, g_strdup(clash));
        return TRUE;
    }
    if ((kind == 2 || kind == 3) && !r->got) {
        r->got = TRUE;
        r->t->moves = m;
        return TRUE;
    }
    return FALSE;
}

static void start(Tidy *t, const char *const *args, GauditOrchestratorDoneFn done)
{
    Run *r = g_new0(Run, 1);
    r->t = tidy_ref(t);
    g_ptr_array_set_size(t->clashes, 0);
    memset(&t->moves, 0, sizeof t->moves);
    gaudit_orchestrator_start(args, 60, FALSE, on_tidy_line, done, r);
}

static void finish_run(Run *r)
{
    tidy_unref(r->t);
    g_free(r);
}

static void on_remove_clicked(GtkButton *button, gpointer user_data);

static void on_removed(gboolean broken, gpointer user_data)
{
    Run *r = user_data;
    Tidy *t = r->t;
    if (broken || !r->got)
        say(t, P_("It could not be done."));
    else if (t->moves.result == 0) {
        /* Translators: %s is a folder, e.g. "~/Public". */
        g_autofree char *text = g_strdup_printf(P_("Done: ~/%s is gone, and ~/%s is the one "
                                                   "folder for what you share."), t->from, t->to);
        say(t, text);
        recollect();
    } else if (t->moves.result == 1) {
        say(t, P_("It is not empty, so it was left as it is. Look in it yourself; the program "
                  "never deletes files."));
    } else {
        say(t, P_("It was not removed: it is not one of the folders the program tidies, or "
                  "something now shares it."));
    }
    finish_run(r);
}

static void offer_remove(Tidy *t)
{
    /* Translators: %s is a folder, e.g. "Public". */
    g_autofree char *text = g_strdup_printf(P_("~/%s is empty now. Removing it leaves one folder "
                                               "for what you share. Only an empty folder can be "
                                               "removed this way."), t->from);
    say(t, text);
    step_button(t, P_("Remove the Empty Folder"), G_CALLBACK(on_remove_clicked));
}

static void on_remove_clicked(GtkButton *button, gpointer user_data)
{
    Tidy *t = user_data;
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    const char *args[] = { "shared", "remove", t->from, NULL };
    start(t, args, on_removed);
}

static void on_merged(gboolean broken, gpointer user_data)
{
    Run *r = user_data;
    Tidy *t = r->t;
    if (broken || !r->got || t->moves.result == 2) {
        say(t, P_("Nothing was moved: it is not one of the folders the program tidies, or "
                  "something now shares one of them."));
    } else if (t->moves.result == 0) {
        /* Translators: a count, then a folder. */
        g_autofree char *text = g_strdup_printf(
            PN_("Moved %u item into ~/%s.", "Moved %u items into ~/%s.", t->moves.moved),
            t->moves.moved, t->to);
        say(t, text);
        offer_remove(t);
    } else {
        say(t, P_("Something came in the way after the check, so it stopped. What was moved "
                  "is in the folder in use; open this page again to see what is left."));
    }
    finish_run(r);
}

static void on_merge_clicked(GtkButton *button, gpointer user_data)
{
    Tidy *t = user_data;
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    const char *args[] = { "shared", "merge", t->from, t->to, NULL };
    start(t, args, on_merged);
}

static void on_checked(gboolean broken, gpointer user_data)
{
    Run *r = user_data;
    Tidy *t = r->t;
    const gaudit_shared_moves *m = &t->moves;
    if (broken || !r->got || m->result == 2) {
        say(t, P_("It could not be checked: it is not one of the folders the program tidies, or "
                  "something now shares one of them."));
    } else if (m->result == 0) {
        /* Translators: a count, then two folders. */
        g_autofree char *text = g_strdup_printf(
            PN_("%u item can be moved from ~/%s into ~/%s. Nothing there has the same name, so "
                "nothing is replaced.",
                "%u items can be moved from ~/%s into ~/%s. Nothing there has the same name, so "
                "nothing is replaced.", m->moved),
            m->moved, t->from, t->to);
        say(t, text);
        /* Translators: %s is a folder, e.g. "Offentlig". */
        g_autofree char *label = g_strdup_printf(P_("Move Into ~/%s"), t->to);
        step_button(t, label, G_CALLBACK(on_merge_clicked));
    } else {
        GString *text = g_string_new(NULL);
        if (m->clashes > 0) {
            g_autofree char *names = NULL;
            g_ptr_array_add(t->clashes, NULL);
            names = g_strjoinv(", ", (char **)t->clashes->pdata);
            g_ptr_array_set_size(t->clashes, t->clashes->len - 1);
            /* Translators: two folders, then a list of names. */
            g_string_append_printf(text, P_("These have the same name in ~/%s and ~/%s: %s. "
                                            "Rename one of each yourself, or move it elsewhere, "
                                            "then open this page again."),
                                   t->from, t->to, names);
        }
        if (m->other_disk > 0) {
            if (text->len > 0)
                g_string_append(text, " ");
            g_string_append(text, P_("Some of it is on another disk, so it would have to be "
                                     "copied; the program only moves."));
        }
        if (m->failed > 0) {
            if (text->len > 0)
                g_string_append(text, " ");
            g_string_append(text, P_("Some of it could not be looked at."));
        }
        if (text->len > 0)
            g_string_append(text, " ");
        g_string_append(text, P_("Nothing has been moved."));
        say(t, text->str);
        g_string_free(text, TRUE);
    }
    finish_run(r);
}

static void on_check_clicked(GtkButton *button, gpointer user_data)
{
    Tidy *t = user_data;
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    const char *args[] = { "shared", "check", t->from, t->to, NULL };
    start(t, args, on_checked);
}

/* --- The fix page -------------------------------------------------------------- */

static gboolean within(const char *path, const char *folder)
{
    size_t n = strlen(folder);
    return n > 0 && strncmp(path, folder, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

/* --- A secret in a folder for sharing --------------------------------------
 *
 * One page per file. The rule decides whether a service shares it; the
 * page says what that means and what the user can do. Nothing is moved. */

static AdwNavigationPage *secret_page(const char *fix_id, GPtrArray *lines, guint item)
{
    gaudit_shared_secret sec;
    if (lines == NULL || item >= lines->len
        || gaudit_shared_parse_secret(g_ptr_array_index(lines, item), &sec) != 0)
        return NULL;
    gboolean shared = strcmp(fix_id, "secret-shared") == 0;
    /* Translators: %s is a file, e.g. "~/Public/id_rsa". */
    g_autofree char *what = g_strdup_printf(
        shared ? P_("%s looks like a key, a password or a stored login, and it is in a folder "
                    "that is shared on the local network: others on the same network may fetch "
                    "it, at home or on a café's Wi-Fi.")
               : P_("%s looks like a key, a password or a stored login, and it is in a folder "
                    "for sharing, the place for what is to be shared with others on the local "
                    "network. Nothing shares it now, but a sharing service switched on later "
                    "would."),
        sec.path);
    const char *how = P_("Move it into a folder of your own, outside the folders for sharing, in "
                         "the file manager. The program moves nothing itself.");
    const char *note =
        shared ? P_("Whether someone has fetched it already cannot be seen from here. Where the "
                    "file holds a key or a password, replacing it, with a new key or a changed "
                    "password, is the way to be sure.")
               : NULL;
    return gaudit_fix_page_new(P_("A Secret in a Folder for Sharing"), what, how, NULL, note,
                               NULL, NULL, NULL, NULL);
}

/* --- How Samba shares (John, 2026-11-21) ------------------------------------- */

/* A share open without a password, or one others can write to: where that
 * is set, in the file manager for its own sharing, in smb.conf otherwise.
 * The program changes nothing: a share may be set up so on purpose. */
static AdwNavigationPage *samba_access_page(GPtrArray *lines, guint item)
{
    gaudit_shared_service s;
    if (lines == NULL || item >= lines->len
        || gaudit_shared_parse_line(g_ptr_array_index(lines, item), NULL, NULL, &s, NULL)
               != GAUDIT_SHARED_LINE_SERVICE
        || (s.guest != 1 && s.write != 1))
        return NULL;
    g_autofree char *name = g_utf8_make_valid(s.name, -1);
    g_autofree char *path = g_utf8_make_valid(s.path, -1);
    /* Translators: %s is a folder, e.g. "/home/u/Public". */
    g_autofree char *what = g_strdup_printf(
        s.guest == 1 && s.write == 1
            ? P_("%s is shared so that anyone on the local network can open it without a password, "
                 "and change and delete its files: at home, or on a café's Wi-Fi.")
        : s.guest == 1
            ? P_("%s is shared so that anyone on the local network can open it without a password: "
                 "at home, or on a café's Wi-Fi.")
            : P_("%s is shared so that others can change and delete its files."),
        path);
    gboolean user = strcmp(s.kind, "samba-user") == 0;
    g_autofree char *how = user
        ? g_strdup(P_("It was shared from the file manager. In Files, open the folder's Local Network "
                      "Share from its menu, and take the tick off Guest access, and off Allow others "
                      "to create and delete files, for what you did not mean."))
        /* Translators: %s is the share's name, e.g. "media". */
        : g_strdup_printf(P_("It is shared in Samba's settings, /etc/samba/smb.conf. As "
                             "administrator, in its [%s] section, set guest ok = no for a "
                             "password, and read only = yes so others cannot change it; then have "
                             "Samba read its settings again with this command."), name);
    return gaudit_fix_page_new(
        P_("Who Can Open a Shared Folder"), what, how, user ? NULL : "sudo smbcontrol smbd reload-config",
        P_("If it is shared like this on purpose, keep it as it is: the program changes nothing."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *samba_smb1_page(GPtrArray *lines, guint item)
{
    gaudit_shared_samba sm;
    if (lines == NULL || item >= lines->len
        || gaudit_shared_parse_samba(g_ptr_array_index(lines, item), &sm) != 0 || !sm.smb1)
        return NULL;
    return gaudit_fix_page_new(
        P_("Samba Accepts SMB1"),
        P_("Samba is set up to accept SMB1, the first version of its protocol. It has known "
           "weaknesses, and computers from the last ten years do not need it: Windows has left it "
           "out since 2017."),
        P_("As administrator, in the [global] section of /etc/samba/smb.conf, change server min "
           "protocol to SMB2_02, or take the line away, since that is Samba's own default. Then "
           "have Samba read its settings again with this command."),
        "sudo smbcontrol smbd reload-config",
        P_("Something very old, such as a printer that scans to a folder, may only speak SMB1; it "
           "then stops working, and the choice is yours."),
        NULL, NULL, NULL, NULL);
}

/* --- Locked until needed (John, 2026-11-21) ----------------------------------
 *
 * A sharing service masked, so nothing starts it: not Settings, not a
 * program over D-Bus. The action is the change from the state the page
 * opened with (Lock, or Unlock), to the right, in the accent colour, as
 * the default; Undo, its opposite, plain, to the far left. The user's own
 * services (Rygel, GNOME Sharing) by the orchestrator as the user, no
 * password; MiniDLNA, the system's, through the helper and the switch.
 * Then the collection runs again, so the report and Home follow. */

typedef struct {
    int refs;
    char id[16];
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
    g_free(u);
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
        lock_say(u, u->undoing ? P_("Undone. The report is made again from a new look at the computer.")
                               : P_("Done. The report is made again from a new look at the computer."));
        recollect();
    } else if (refused) {
        lock_say(u, P_("The program does not do this here: the service is not as the report found "
                       "it. Open the report again."));
    } else {
        lock_say(u, P_("It did not go through. The command in a terminal shows why."));
    }
    gboolean act_done = u->undoing ? !ok : ok;
    if (u->act != NULL)
        gtk_widget_set_sensitive(u->act, !act_done);
    if (u->undo != NULL)
        gtk_widget_set_sensitive(u->undo, act_done);
    lock_unref(u);
}

static gboolean on_lock_line(const char *line, gpointer data)
{
    LockUi *u = data;
    return u->result[0] == '\0'
           && sscanf(line, "(shared-locked (result \"%15[a-z]\"))", u->result) == 1;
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
    if (strcmp(u->id, "rygel") != 0 && strcmp(u->id, "webdav") != 0
        && strcmp(u->id, "remote-desktop") != 0) {
        /* The other servers through the one operation, the unit its argument. */
        g_autofree char *unit = strcmp(u->id, "remote-login") == 0
                                    ? g_strdup("gnome-remote-desktop.service")
                                    : g_strdup_printf("%s.service", u->id);
        g_autofree char *cmd = gaudit_apt_lockable_unit(unit)
            ? g_strdup_printf("run service-%s %s", to_lock ? "lock" : "unlock", unit)
            : g_strdup_printf("run %s-%s", u->id, to_lock ? "lock" : "unlock");
        if (!gaudit_session_run(cmd, NULL, on_lock_session, u))
            lock_finished(u, FALSE, FALSE);
        return;
    }
    const char *args[] = { "shared", to_lock ? "lock" : "unlock", u->id, NULL };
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

static AdwNavigationPage *lock_page(GPtrArray *lines, guint item)
{
    gaudit_shared_lock l;
    if (lines == NULL || item >= lines->len
        || gaudit_shared_parse_lock(g_ptr_array_index(lines, item), &l) != 0 || l.locked == 2)
        return NULL;
    gboolean locked = l.locked == 1;
    gboolean nfs = strcmp(l.id, "nfs") == 0;
    gboolean remote = strcmp(l.id, "remote-desktop") == 0, login = strcmp(l.id, "remote-login") == 0;
    g_autofree char *as_unit = g_strdup_printf("%s.service", l.id);
    gboolean other = gaudit_apt_lockable_unit(as_unit);
    gboolean ftp = strcmp(l.id, "vsftpd") == 0 || strcmp(l.id, "proftpd") == 0
                   || strcmp(l.id, "pure-ftpd") == 0 || other;
    gboolean system = strcmp(l.id, "minidlna") == 0 || nfs || ftp || login;
    g_autofree char *ftp_unit = g_strdup_printf("%s.service", l.id);
    const char *unit = strcmp(l.id, "rygel") == 0 ? "rygel.service"
                     : strcmp(l.id, "webdav") == 0 ? "gnome-user-share-webdav.service"
                     : nfs ? "nfs-server.service" : ftp ? ftp_unit
                     : remote || login ? "gnome-remote-desktop.service" : "minidlna.service";
    /* Translators: %s is an FTP server, e.g. "vsftpd". */
    g_autofree char *ftp_title = g_strdup_printf(P_("Lock %s"), l.id);
    const char *title = strcmp(l.id, "rygel") == 0 ? P_("Lock Media Sharing")
                      : strcmp(l.id, "webdav") == 0 ? P_("Lock GNOME Sharing")
                      : nfs ? P_("Lock the NFS Server") : ftp ? ftp_title
                      : remote ? P_("Lock Remote Desktop") : login ? P_("Lock Remote Login")
                      : P_("Lock MiniDLNA");
    /* Translators: %s is an FTP server, e.g. "vsftpd". */
    g_autofree char *ftp_what = g_strdup_printf(
        l.locked == 1 ? P_("%s is locked: it does not start, not with the computer nor by anything else.")
        : other ? P_("%s is a server that shares files with other computers on the network. The program "
                     "checks only that it is there and starts, not how it is set up.")
                : P_("%s is an FTP server: it lets other computers fetch, and maybe send, files. "
                     "Unless it requires TLS, FTP sends passwords and files unencrypted, so others "
                     "on the network can see them."),
        l.id);
    const char *what =
        remote ? (locked ? P_("Remote Desktop shares the session you are already logged in to. It is "
                              "locked: nothing can start it, not Settings nor another program, so no one "
                              "can see or control this desktop from elsewhere.")
                         : P_("Remote Desktop shares the session you are already logged in to: another "
                              "computer sees what is on your screen, and where it is allowed, controls it, "
                              "as you, with everything you are logged in to."))
        : login ? (locked ? P_("Remote Login makes a new session for whoever logs in from the network. It "
                               "is locked: no one can log in to this computer that way.")
                          : P_("Remote Login makes a new session for whoever logs in from the network: "
                               "someone gives a user name and password, and gets a desktop of their own "
                               "on this computer, one that does not show on your screen. This program is "
                               "for the computer in front of you, not one run from elsewhere."))
        : ftp ? ftp_what :
        strcmp(l.id, "rygel") == 0
            ? (locked ? P_("Media Sharing is locked: nothing can start it, not Settings nor another "
                           "program.")
                      : P_("Media Sharing lets every device on the local network see and play the "
                           "music, videos and pictures in the folders it shares, without a password: "
                           "DLNA has none. Settings starts it on the networks chosen there, and other "
                           "programs can start it too."))
        : strcmp(l.id, "webdav") == 0
            ? (locked ? P_("GNOME Sharing is locked: nothing can start it, not Settings nor another "
                           "program.")
                      : P_("GNOME Sharing shares the folder for sharing with others on the local "
                           "network, on the networks Settings switches it on for, over plain HTTP. "
                           "Without its own password setting, anyone there can open it, and change "
                           "and delete its files."))
        : nfs
            ? (locked ? P_("The NFS server is locked: it does not start, not with the computer nor by "
                           "anything else.")
                      : P_("The NFS server shares the folders in /etc/exports with the computers named "
                           "there. Without Kerberos it takes each computer's own word for who a user "
                           "is, so any computer allowed can read, and where it may write, change, "
                           "your files as you."))
            : (locked ? P_("MiniDLNA is locked: it does not start, not with the computer nor by "
                           "anything else.")
                      : P_("MiniDLNA lets every device on the local network see and play what is in "
                           "the folders it shares, without a password: DLNA has none."));
    const char *how =
        locked ? P_("Unlocking lets Settings and other programs start it again; it starts nothing by "
                    "itself.")
               : P_("Locking it until you have a clear need for it is recommended: it is then "
                    "stopped, and nothing can start it, until it is unlocked here. Nothing else is "
                    "changed, and the folders are left as they are.");
    const char *note =
        system ? P_("It is the system's service, so the switch in the header bar asks for the "
                    "administrator password.")
               : P_("The program runs systemctl --user for this service only, as you, with no "
                    "password, and stops it if it was started some other way. Run by hand, its "
                    "program can still be started.");
    AdwNavigationPage *page = gaudit_fix_page_new(title, what, how, NULL, note, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *anchor = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    if (box == NULL || anchor == NULL)
        return page;
    LockUi *u = g_new0(LockUi, 1);
    u->refs = 1;
    u->was_locked = locked;
    g_strlcpy(u->id, l.id, sizeof u->id);
    lock_weak(&u->box, box);
    g_object_set_data_full(G_OBJECT(page), "gaudit-shared-lock", u, lock_unref);
    /* The command the action runs, as it is run. */
    g_autofree char *cmd = g_strdup_printf("%ssystemctl %s%s %s", system ? "sudo " : "",
                                           system ? "" : "--user ",
                                           locked ? "unmask" : "mask --now", unit);
    GtkWidget *field = gaudit_command_field_new(cmd);
    gtk_box_insert_child_after(GTK_BOX(box), field, anchor);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    gtk_widget_set_tooltip_text(undo, locked ? P_("Lock Again") : P_("Unlock Again"));
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    gtk_widget_set_sensitive(undo, FALSE);
    GtkWidget *act = gaudit_action_button_new(locked ? P_("Unlock") : P_("Lock"), FALSE, TRUE);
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

/* A web server the user started (John, 2026-11-22), serving files or its
 * own pages to the local network: how to keep it to this computer. The
 * program runs nothing: it is the user's own, started by hand. */
static AdwNavigationPage *web_page(GPtrArray *lines, guint item)
{
    gaudit_shared_service sv;
    gaudit_shared_web w;
    g_autofree char *problem = NULL;
    if (gaudit_shared_parse_line(g_ptr_array_index(lines, item), NULL, NULL, &sv, NULL) == GAUDIT_SHARED_LINE_SERVICE
        && strcmp(sv.kind, "web") == 0)
        /* Translators: the first %s is a program, e.g. "python http.server"; the second a folder. */
        problem = g_strdup_printf(P_("%s serves %s to everyone on the local network, without a password."),
                                  sv.name, sv.path);
    else if (gaudit_shared_parse_web(g_ptr_array_index(lines, item), &w) == 0)
        /* Translators: %s is a program, e.g. "Vite"; %u a port number. */
        problem = g_strdup_printf(P_("%s listens on port %u for everyone on the local network."), w.program,
                                  w.port);
    else
        return NULL;
    return gaudit_fix_page_new(
        P_("A Web Server You Started"), problem,
        P_("If only this computer is to reach it, start it again for this computer only, with its option for "
           "the address: python3 -m http.server --bind 127.0.0.1, php -S 127.0.0.1:8000, Django's runserver "
           "127.0.0.1:8000, Flask's --host 127.0.0.1, and for Vite and most others --host 127.0.0.1. Stopping "
           "it, with Ctrl-C where it was started, ends it at once."),
        NULL,
        P_("It is shown only while it runs. If you started it to try a page on a phone or another computer, "
           "it is meant; stop it when you are done."),
        NULL, NULL, NULL, NULL);
}

AdwNavigationPage *gaudit_shared_folder_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id != NULL && strcmp(fix_id, "web") == 0 && lines != NULL && item < lines->len)
        return web_page(lines, item);
    if (fix_id != NULL && strcmp(fix_id, "lock") == 0)
        return lock_page(lines, item);
    if (fix_id != NULL && strcmp(fix_id, "samba-access") == 0)
        return samba_access_page(lines, item);
    if (fix_id != NULL && strcmp(fix_id, "samba-smb1") == 0)
        return samba_smb1_page(lines, item);
    if (fix_id != NULL
        && (strcmp(fix_id, "secret-shared") == 0 || strcmp(fix_id, "secret-public") == 0))
        return secret_page(fix_id, lines, item);
    gaudit_shared_folder f;
    if (fix_id == NULL || strcmp(fix_id, "tidy") != 0 || lines == NULL || item >= lines->len
        || gaudit_shared_parse_line(g_ptr_array_index(lines, item), NULL, &f, NULL, NULL)
               != GAUDIT_SHARED_LINE_FOLDER
        || f.standard)
        return NULL;
    gaudit_shared_config c = { 0 };
    GPtrArray *services = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; i < lines->len; i++) {
        gaudit_shared_service s;
        int kind = gaudit_shared_parse_line(g_ptr_array_index(lines, i), &c, NULL, &s, NULL);
        if (kind == GAUDIT_SHARED_LINE_SERVICE)
            g_ptr_array_add(services, g_memdup2(&s, sizeof s));
    }
    const char *home = g_get_home_dir();
    g_autofree char *from_path = g_build_filename(home, f.name, NULL);
    /* The folder in use, when it is straight in the home folder. */
    const char *to = c.state == 1 && c.exists && strncmp(c.standard, "~/", 2) == 0
                     && strchr(c.standard + 2, '/') == NULL ? c.standard + 2 : NULL;
    g_autofree char *to_path = to != NULL ? g_build_filename(home, to, NULL) : NULL;
    GString *sharers = g_string_new(NULL);
    for (guint i = 0; i < services->len; i++) {
        const gaudit_shared_service *s = g_ptr_array_index(services, i);
        if (within(from_path, s->path) || within(s->path, from_path)
            || (to_path != NULL && (within(to_path, s->path) || within(s->path, to_path))))
            g_string_append_printf(sharers, "%s%s", sharers->len > 0 ? ", " : "", s->name);
    }
    g_ptr_array_unref(services);

    g_autofree char *name = g_utf8_make_valid(f.name, -1);
    g_autofree char *problem = to != NULL
        /* Translators: two folders, e.g. "~/Public" and "~/Offentlig". */
        ? g_strdup_printf(P_("~/%s looks like the shared folder, but the one in use is ~/%s."),
                          name, to)
        : g_strdup_printf(P_("~/%s looks like the shared folder."), name);
    const char *how;
    gboolean offer = FALSE;
    if (f.entries == -2) {
        how = P_("It is on another disk or a network folder, so it is not looked in here, and "
                 "nothing is moved into or out of it. Whether to keep it is up to you.");
    } else if (f.link) {
        how = P_("It is a link, not a folder of its own, so there is nothing to tidy here. "
                 "Whether to keep it is up to you.");
    } else if (sharers->len > 0) {
        how = P_("Something shares one of the two folders, so nothing is moved or removed "
                 "here: that would change what is shared without you seeing it. Decide first "
                 "whether the sharing is meant.");
    } else if (to == NULL) {
        how = P_("No folder for sharing is set up in your user folder settings, so there is "
                 "nothing to tidy it into.");
    } else {
        how = P_("Two folders for the same thing make it unclear which one is shared. The "
                 "program can move what is in it into the folder in use, never replacing "
                 "anything, and then remove it once it is empty. It never deletes files.");
        offer = TRUE;
    }
    g_autofree char *note = sharers->len > 0
        /* Translators: %s is a list of shares or programs. */
        ? g_strdup_printf(P_("Shared by: %s"), sharers->str)
        : NULL;
    g_string_free(sharers, TRUE);
    AdwNavigationPage *page = gaudit_fix_page_new(P_("Tidy the Shared Folder"), problem, how,
                                                  NULL, note, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *anchor = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    if (!offer || box == NULL || anchor == NULL)
        return page;
    Tidy *t = g_new0(Tidy, 1);
    t->refs = 1;
    t->clashes = g_ptr_array_new_with_free_func(g_free);
    g_strlcpy(t->from, f.name, sizeof t->from);
    g_strlcpy(t->to, to, sizeof t->to);
    t->box = box;
    g_object_add_weak_pointer(G_OBJECT(box), (gpointer *)&t->box);
    set_last(t, anchor);
    g_object_set_data_full(G_OBJECT(page), "gaudit-tidy", t, tidy_unref);
    if (f.entries == 0)
        offer_remove(t);
    else
        step_button(t, P_("Check What Can Be Moved"), G_CALLBACK(on_check_clicked));
    return page;
}
