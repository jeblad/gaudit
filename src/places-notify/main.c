/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-places-notify: tells the user what Places decided for the network,
 * and lets the user set the access for that network (John, 2026-12-10; see
 * AGENTS.md, "Places", and ng-notify.h).
 *
 *   gaudit-places-notify check
 *       started by the user path unit when gaudit-netguard writes its state
 *       file: reads the file, sends or withdraws one notification with a
 *       fixed id, and exits, so nothing runs while it is shown.
 *   gaudit-places-notify --gapplication-service
 *       started by GNOME over D-Bus when the notification is clicked. One
 *       of its buttons adds the network, trusted or not, with no window; a
 *       click elsewhere on it opens a small window for the network the
 *       computer is on now, and nothing else, where it is added to the list
 *       as trusted or not trusted, or, once it is there, its name and trust
 *       are changed.
 *
 * Nothing is changed before the user's click, on a button of the
 * notification or in the window, and then through the helper, as gAudit's page does: gaudit-orchestrator's session mode,
 * which starts the helper with pkexec, so the administrator password is
 * asked for after that click, never before. The helper's program reads the
 * place itself and asks the router anew; nothing the window shows goes into
 * the list. The state file is root's; one that is not, or not exactly a
 * state line, says nothing. The path unit starts this more than once for
 * one change, and once for several, so it reads the file each time and
 * compares with what it last showed (kept under XDG_RUNTIME_DIR, gone at
 * logout). */
#define _GNU_SOURCE
#include "config.h"

#include <adwaita.h>
#include <errno.h>
#include <fcntl.h>
#include <glib/gi18n.h>
#include <locale.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gaudit-environ.h"
#include "gaudit/run.h"
#include "ng-notify.h"
#include "place.h"
#include "place-names.h"

#define PLACES_ID GAUDIT_APP_ID ".Places"
#define NOTICE_ID "places"
#define KEY_FILE "gaudit-places-notified"

#define PUBLIC_FILE "/etc/gaudit/places.public"

/* A file of root's alone, never through a link, into buf. 0, or -1. */
static int read_root(const char *path, char *buf, size_t size)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    ssize_t n = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & 022) == 0
        && st.st_size < (off_t)size)
        n = read(fd, buf, size - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    return 0;
}

/* The state line. 0 and *s filled, or -1. */
static int read_state(gaudit_ng_state *s)
{
    char buf[1024];
    if (read_root(GAUDIT_NG_STATE_FILE, buf, sizeof buf) != 0)
        return -1;
    buf[strcspn(buf, "\n")] = '\0';
    return gaudit_ng_state_parse(buf, s) == 0 ? 0 : -1;
}

/* The place's line on the public list. 0 and *k filled, or -1. */
static int read_entry(const char *id, gaudit_known_place *k)
{
    static char buf[16384];
    if (id[0] == '\0' || read_root(PUBLIC_FILE, buf, sizeof buf) != 0)
        return -1;
    g_auto(GStrv) lines = g_strsplit(buf, "\n", -1);
    for (guint i = 0; lines[i] != NULL; i++)
        if (gaudit_public_place_parse(lines[i], k) == 0 && strcmp(k->id, id) == 0)
            return 0;
    return -1;
}

static char *key_path(void)
{
    return g_build_filename(g_get_user_runtime_dir(), KEY_FILE, NULL);
}

static char *last_key(void)
{
    g_autofree char *path = key_path();
    char *text = NULL;
    gsize len = 0;
    return g_file_get_contents(path, &text, &len, NULL) && len < 512 ? text : (g_free(text), NULL);
}

static void keep_key(const char *key)
{
    g_autofree char *path = key_path();
    (void)g_file_set_contents_full(path, key, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0600, NULL);
}

/* Which network the computer is on now, from what the user can read: by
 * cable or wireless, and its name over the air, never more. */
static const char *medium_text(const gaudit_place *now)
{
    return now->medium == GAUDIT_MEDIUM_WIRED ? _("A network by cable")
         : now->medium == GAUDIT_MEDIUM_WIRELESS ? _("A wireless network")
                                                 : _("A network");
}

static char *network_name(void)
{
    gaudit_place now;
    memset(&now, 0, sizeof now);
    (void)gaudit_place_read("", &now);
    return now.ssid[0] != '\0' ? g_strdup_printf(_("%s, “%s”"), medium_text(&now), now.ssid)
                               : g_strdup(medium_text(&now));
}

/* Which network it is, for telling whether a notification's button still
 * means the one the computer is on: what it is recognized by, as far as the
 * user can read it. The router's MAC may not be known yet when the notice
 * is sent, so it is left out; the helper's program asks for it. */
static char *network_mark(void)
{
    gaudit_place now;
    memset(&now, 0, sizeof now);
    (void)gaudit_place_read("", &now);
    return g_strdup_printf("%d|%s|%s|%s", now.medium, now.gateway, now.range, now.ssid);
}

/* What tells one network from the next for the notice: its name over the
 * air, or without one its range and router. Not the whole mark: an address
 * that comes a moment after the rest would have the same network told of
 * twice. */
static char *network_known_by(void)
{
    gaudit_place now;
    memset(&now, 0, sizeof now);
    (void)gaudit_place_read("", &now);
    return now.ssid[0] != '\0' ? g_strdup(now.ssid) : g_strdup_printf("%s %s", now.range, now.gateway);
}

static int run_check(void)
{
    gaudit_ng_state s;
    gaudit_ng_notice n = read_state(&s) == 0 ? gaudit_ng_notice_for(&s) : GAUDIT_NG_NOTICE_NONE;
    if (n == GAUDIT_NG_NOTICE_KEEP)
        return 0;
    char key[256];
    g_autofree char *net = n == GAUDIT_NG_NOTICE_UNKNOWN || n == GAUDIT_NG_NOTICE_LOOKALIKE ? network_known_by()
                                                                                           : NULL;
    if (gaudit_ng_notice_key(n, n == GAUDIT_NG_NOTICE_NONE ? NULL : &s, net, key, sizeof key) != 0)
        return 1;
    g_autofree char *last = last_key();
    if (last != NULL && strcmp(last, key) == 0)
        return 0;   /* shown already, or withdrawn already */
    char none[256];
    if (n == GAUDIT_NG_NOTICE_NONE && last == NULL
        && gaudit_ng_notice_key(n, NULL, NULL, none, sizeof none) == 0) {
        keep_key(none);   /* nothing shown this session: nothing to withdraw */
        return 0;
    }

    g_autoptr(GApplication) app = g_application_new(PLACES_ID, G_APPLICATION_DEFAULT_FLAGS);
    g_autoptr(GError) error = NULL;
    if (!g_application_register(app, NULL, &error)) {
        fprintf(stderr, "gaudit-places-notify: %s\n", error->message);
        return 1;
    }
    if (n == GAUDIT_NG_NOTICE_NONE) {
        g_application_withdraw_notification(app, NOTICE_ID);
    } else {
        const char *title, *body;
        GNotificationPriority prio = G_NOTIFICATION_PRIORITY_NORMAL;
        if (n == GAUDIT_NG_NOTICE_FAILED) {
            title = _("The local network could not be closed");
            body = _("New connections may come in from the local network.");
            prio = G_NOTIFICATION_PRIORITY_HIGH;
        } else if (n == GAUDIT_NG_NOTICE_LOOKALIKE) {
            title = _("A network that looks like a place you know");
            body = _("Its name or router matches a place on your list while the rest differs. It may be "
                     "harmless, such as a replaced router. New connections from it are turned away.");
        } else if (s.diff & GAUDIT_DIFF_SSID) {
            /* The router is on the list, but not reached this way. */
            title = _("Another network from a router you know");
            body = _("New connections from the local network are turned away here. Do you trust it?");
        } else {
            title = _("A network not on your list");
            body = _("New connections from the local network are turned away here. Do you trust it?");
        }
        /* The network named first, so the answer is given for the one meant. */
        g_autofree char *which = network_name();
        g_autofree char *text = g_strdup_printf("%s. %s", which, body);
        g_autoptr(GNotification) note = g_notification_new(title);
        g_notification_set_body(note, text);
        g_notification_set_priority(note, prio);
        g_notification_set_default_action(note, "app.open");
        /* For a network not on the list, the whole answer: it is added
         * under its own name, trusted or not, with no window, only the
         * password after the click (John, 2026-12-11). A click elsewhere
         * on the notification says nothing of trust, so it opens the
         * window. One that looks like a place on the list but does not add
         * up gets no buttons: its window says why first. */
        if (n == GAUDIT_NG_NOTICE_UNKNOWN) {
            g_autofree char *mark = network_mark();
            g_notification_add_button_with_target(note, _("Not Trusted"), "app.answer", "(ss)", "closed", mark);
            g_notification_add_button_with_target(note, _("Trusted"), "app.answer", "(ss)", "open", mark);
        }
        g_application_send_notification(app, NOTICE_ID, note);
    }
    g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
    keep_key(key);
    return 0;
}

/* --- The window, started when the notification is clicked --------------------
 *
 * The network's name and whether it is trusted, and one button that does
 * what they say: adds the network, or changes its entry once it is on the
 * list (John, 2026-12-11). The fields can be changed whenever nothing is
 * under way, also after a change, and the button is active whenever there
 * is something to do. */

typedef struct {
    int refs;
    GApplication *app;
    GtkWidget *window, *box, *choice, *act, *name, *about, *said, *which;   /* weak */
    GFileMonitor *watch;    /* the state file: the network may change while the window is open */
    char *mark;             /* the network the window is about */
    GSubprocess *proc;
    GDataInputStream *out;
    gboolean busy;
    gboolean conf_seen;
    char result[24];
    /* The entry as it is on the list; id "" while it is not there. */
    char id[GAUDIT_PLACE_ID_MAX];
    gboolean open;
    char was[GAUDIT_PLACE_NAME_MAX];    /* its name as shown: the user's, else the network's */
    char ssid[GAUDIT_PLACE_NAME_MAX];   /* the network's own, "" when not known */
    gboolean lookalike;
    gboolean other_way;  /* its router is on the list, reached another way */
    gboolean no_window;  /* answered in the notification */
} Win;

static void win_weak(GtkWidget **slot, GtkWidget *w)
{
    *slot = w;
    g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void win_unref(Win *w)
{
    if (--w->refs > 0)
        return;
    GtkWidget **slots[] = { &w->window, &w->box, &w->choice, &w->act, &w->name, &w->about, &w->said, &w->which };
    for (size_t i = 0; i < G_N_ELEMENTS(slots); i++)
        if (*slots[i] != NULL)
            g_object_remove_weak_pointer(G_OBJECT(*slots[i]), (gpointer *)slots[i]);
    g_clear_object(&w->watch);
    g_free(w->mark);
    g_clear_object(&w->out);
    g_clear_object(&w->proc);
    g_application_release(w->app);
    g_free(w);
}

static GtkWidget *label(const char *text, const char *css)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    if (css != NULL)
        gtk_widget_add_css_class(l, css);
    return l;
}

/* What the last click came to, in one place; NULL for nothing. */
static void say(Win *w, const char *text)
{
    if (w->said == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(w->said), text != NULL ? text : "");
    gtk_widget_set_visible(w->said, text != NULL);
}

static const char *failed_text(const char *r, gboolean adding)
{
    if (strcmp(r, "precondition") == 0 && adding)
        return _("Not added: the network could not be recognized fully, or its router did not answer. Try "
                 "again once the network has settled.");
    if (strcmp(r, "edited") == 0)
        return _("The list has been changed since the program wrote it, so nothing was changed.");
    return _("It did not work, and nothing was changed.");
}

static char *typed_name(Win *w)
{
    return g_strstrip(g_strdup(w->name != NULL ? gtk_editable_get_text(GTK_EDITABLE(w->name)) : ""));
}

static gboolean chosen_open(Win *w)
{
    return w->choice != NULL && adw_combo_row_get_selected(ADW_COMBO_ROW(w->choice)) == 1;
}

/* The texts, and what can be used, as things are now. */
static void update(Win *w)
{
    gboolean listed = w->id[0] != '\0';
    if (w->about != NULL)
        gtk_label_set_text(GTK_LABEL(w->about),
                           listed ? (w->open ? _("It is on your list and trusted.")
                                             : _("It is on your list and not trusted."))
                           : w->lookalike
                               ? _("It looks like a place on your list, but its name or router does not match "
                                   "the rest. It may be harmless, such as a replaced router. It may also be a "
                                   "network made to look like yours. Trust it only if you know why it "
                                   "differs.")
                           : w->other_way
                               ? _("Its router is on your list, but for another network from it, or for cable "
                                   "instead of wireless. So new connections from the local network are turned "
                                   "away until you add this one too.")
                               : _("It is not on your list, so new connections from the local network are "
                                   "turned away. What this computer starts itself still works."));
    if (w->choice != NULL)
        gtk_widget_set_sensitive(w->choice, !w->busy);
    if (w->name != NULL)
        gtk_widget_set_sensitive(w->name, !w->busy);
    if (w->act != NULL) {
        g_autofree char *name = typed_name(w);
        gboolean differs = !listed || chosen_open(w) != w->open || strcmp(name, w->was) != 0;
        gtk_button_set_label(GTK_BUTTON(w->act), listed ? _("Change the Entry") : _("Add to the List"));
        gtk_widget_set_sensitive(w->act, !w->busy && differs);
    }
}

/* The network's entry, when the computer is at a place on the list: what
 * is on the list, with the user's own name for it. */
static void read_listed(Win *w)
{
    gaudit_ng_state s;
    gaudit_known_place k;
    w->id[0] = '\0';
    if (read_state(&s) != 0 || s.place != GAUDIT_PLACE_KNOWN || read_entry(s.id, &k) != 0)
        return;
    g_strlcpy(w->id, k.id, sizeof w->id);
    w->open = k.open;
    if (w->ssid[0] == '\0' && gaudit_place_name_ok(k.ssid))
        g_strlcpy(w->ssid, k.ssid, sizeof w->ssid);
    const struct passwd *pw = getpwuid(getuid());
    char *text = pw != NULL ? gaudit_place_names_load(pw->pw_dir) : NULL;
    static gaudit_place_name names[GAUDIT_PLACE_NAMES_MAX];
    int n = gaudit_place_names_parse(text, names, GAUDIT_PLACE_NAMES_MAX);
    free(text);
    const char *own = gaudit_place_name_for(names, n, w->id);
    g_strlcpy(w->was, own != NULL ? own : w->ssid, sizeof w->was);
}

/* What the window shows of the network, made from how things are now. */
static void read_network(Win *w, const gaudit_ng_state *s)
{
    g_free(w->mark);
    w->mark = network_mark();
    w->lookalike = s->place == GAUDIT_PLACE_LOOKALIKE;
    w->other_way = s->place == GAUDIT_PLACE_UNKNOWN && (s->diff & GAUDIT_DIFF_SSID) != 0;
    gaudit_place now;
    memset(&now, 0, sizeof now);
    (void)gaudit_place_read("", &now);
    g_strlcpy(w->ssid, gaudit_place_name_ok(now.ssid) ? now.ssid : "", sizeof w->ssid);
    read_listed(w);
    if (w->id[0] == '\0')
        g_strlcpy(w->was, w->ssid, sizeof w->was);
}

/* The window follows the network: on another one it is made for that, and
 * what was chosen for the one before is gone, so an answer never goes to a
 * network it was not given for (John, 2026-12-11). TRUE when it was. */
static gboolean follow(Win *w)
{
    gaudit_ng_state s;
    /* Not while the connection is on its way. */
    if (w->busy || w->which == NULL || read_state(&s) != 0 || s.pending || s.place == GAUDIT_PLACE_UNSURE)
        return FALSE;
    g_autofree char *mark = network_mark();
    if (g_strcmp0(mark, w->mark) == 0) {
        /* The same network, perhaps changed on the list elsewhere: what has
         * been typed here stays. */
        read_network(w, &s);
        update(w);
        return FALSE;
    }
    read_network(w, &s);
    g_autofree char *which = network_name();
    w->busy = TRUE;  /* filled, not changed by the user */
    gtk_label_set_text(GTK_LABEL(w->which), which);
    adw_combo_row_set_selected(ADW_COMBO_ROW(w->choice), w->id[0] != '\0' && w->open ? 1 : 0);
    gtk_editable_set_text(GTK_EDITABLE(w->name), w->was);
    w->busy = FALSE;
    say(w, NULL);
    update(w);
    return TRUE;
}

static void on_state_written(GFileMonitor *m, GFile *f, GFile *other, GFileMonitorEvent ev, gpointer data)
{
    (void)m; (void)f; (void)other; (void)ev;
    (void)follow(data);
}

/* The name as it is typed, kept in the user's own area under the place's
 * id; the network's own name is no name of the user's. FALSE when it could
 * not be saved. */
static gboolean save_name(Win *w)
{
    const struct passwd *pw = getpwuid(getuid());
    g_autofree char *name = typed_name(w);
    if (pw == NULL || w->id[0] == '\0'
        || gaudit_place_name_set(pw->pw_dir, w->id, strcmp(name, w->ssid) == 0 ? "" : name) != 0)
        return FALSE;
    g_strlcpy(w->was, name[0] != '\0' ? name : w->ssid, sizeof w->was);
    /* An empty field means the network's own name again. */
    if (name[0] == '\0' && w->name != NULL)
        gtk_editable_set_text(GTK_EDITABLE(w->name), w->was);
    return TRUE;
}

/* The helper's part is over, however it went: the fields can be used again. */
static void finished(Win *w, const char *result, gboolean cancelled)
{
    gboolean adding = w->id[0] == '\0';
    w->busy = FALSE;
    if (w->no_window) {
        /* Once it is on the list there is nothing more to say, and not
         * giving the password is an answer too. Only what went wrong is
         * said, and a click on that opens the window. */
        if (cancelled || strcmp(result, "written") == 0 || strcmp(result, "unchanged") == 0)
            return;
        g_autofree char *which = network_name();
        g_autofree char *text = g_strdup_printf("%s. %s", which, failed_text(result, TRUE));
        g_autoptr(GNotification) note = g_notification_new(_("The network was not added"));
        g_notification_set_body(note, text);
        g_notification_set_default_action(note, "app.open");
        g_application_send_notification(w->app, NOTICE_ID, note);
        return;
    }
    if (cancelled) {
        say(w, _("Nothing was changed, since the administrator password was not given."));
    } else if (strcmp(result, "written") == 0 || strcmp(result, "unchanged") == 0) {
        /* gaudit-netguard has looked at the network again, so the state and
         * the list say the entry it is now. */
        read_listed(w);
        if (w->id[0] != '\0' && !save_name(w))
            say(w, _("The name could not be saved."));
        else
            say(w, adding ? _("The network is on your list now.") : _("The entry is changed."));
    } else {
        say(w, failed_text(result, adding));
    }
    update(w);
}

static void on_line(GObject *src, GAsyncResult *res, gpointer data)
{
    Win *w = data;
    g_autofree char *line = g_data_input_stream_read_line_finish(G_DATA_INPUT_STREAM(src), res, NULL, NULL);
    gaudit_run_event ev;
    gboolean ended = line == NULL;  /* the orchestrator ended without saying */
    gboolean cancelled = FALSE;
    if (line != NULL && strlen(line) < 4096 && gaudit_run_parse_line(line, &ev) == 0) {
        if (ev.type == GAUDIT_RUN_EVENT_CONF) {
            g_strlcpy(w->result, ev.conf.result, sizeof w->result);
            w->conf_seen = TRUE;
        } else if (ev.type == GAUDIT_RUN_EVENT_END) {
            ended = TRUE;
            cancelled = ev.status == GAUDIT_RUN_CANCELLED || ev.status == GAUDIT_RUN_DENIED;
        }
    }
    if (!ended) {
        g_data_input_stream_read_line_async(w->out, G_PRIORITY_DEFAULT, NULL, on_line, w);
        return;
    }
    /* The session ends with its input, and the rights with it. */
    GOutputStream *in = g_subprocess_get_stdin_pipe(w->proc);
    if (in != NULL)
        g_output_stream_close(in, NULL, NULL);
    finished(w, w->conf_seen ? w->result : "error", cancelled);
    win_unref(w);
}

/* One command to the helper, through a session of the orchestrator's. */
static void run(Win *w, const char *command)
{
    g_clear_object(&w->out);
    g_clear_object(&w->proc);
    w->conf_seen = FALSE;
    const struct passwd *pw = getpwuid(getuid());
    g_autoptr(GSubprocessLauncher) l =
        g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE);
    g_autofree char *home = g_strdup_printf("HOME=%s", pw != NULL && pw->pw_dir != NULL ? pw->pw_dir : "/");
    char *env[] = { home, NULL };
    g_subprocess_launcher_set_environ(l, env);
    w->proc = g_subprocess_launcher_spawn(l, NULL, GAUDIT_ORCHESTRATOR_PATH, "session", NULL);
    GOutputStream *in = w->proc != NULL ? g_subprocess_get_stdin_pipe(w->proc) : NULL;
    if (in == NULL || !g_output_stream_write_all(in, command, strlen(command), NULL, NULL, NULL)) {
        finished(w, "error", FALSE);
        return;
    }
    say(w, _("Waiting for the administrator password…"));
    w->out = g_data_input_stream_new(g_subprocess_get_stdout_pipe(w->proc));
    w->refs++;
    g_data_input_stream_read_line_async(w->out, G_PRIORITY_DEFAULT, NULL, on_line, w);
}

static void on_act(GtkWidget *b, gpointer data)
{
    (void)b;
    Win *w = data;
    if (w->busy)
        return;
    g_autofree char *mark = network_mark();
    if (g_strcmp0(mark, w->mark) != 0) {
        /* Another network than the one shown, and perhaps not settled yet. */
        (void)follow(w);
        say(w, _("The computer has changed network, so nothing was changed. Choose again for the one it is on now."));
        return;
    }
    g_autofree char *name = typed_name(w);
    if (name[0] != '\0' && !gaudit_place_name_ok(name)) {
        say(w, _("A name can be up to 64 bytes long, without quotation marks or backslashes."));
        return;
    }
    gboolean open = chosen_open(w);
    if (w->id[0] != '\0' && open == w->open) {
        /* Only the name, which is the user's own: no password. */
        say(w, save_name(w) ? _("The entry is changed.") : _("The name could not be saved."));
        update(w);
        return;
    }
    w->busy = TRUE;
    update(w);
    g_autofree char *cmd = w->id[0] == '\0'
        ? g_strdup_printf("run netguard-place-add known %s\n", open ? "open" : "closed")
        : g_strdup_printf("run netguard-place-set %s %s\n", w->id, open ? "open" : "closed");
    run(w, cmd);
}

/* A field was changed: what the last click came to is over. */
static void on_changed(Win *w)
{
    if (w->busy)
        return;
    say(w, NULL);
    update(w);
}

static void on_choice(GObject *row, GParamSpec *pspec, gpointer data)
{
    (void)row; (void)pspec;
    on_changed(data);
}

static void on_name(GtkEditable *entry, gpointer data)
{
    (void)entry;
    on_changed(data);
}

static void on_name_enter(GtkWidget *entry, gpointer data)
{
    Win *w = data;
    if (w->act != NULL && gtk_widget_get_sensitive(w->act))
        on_act(entry, w);
}

static void on_window_gone(gpointer data, GObject *gone)
{
    (void)gone;
    win_unref(data);
}

static void show_window(GApplication *app)
{
    g_application_withdraw_notification(app, NOTICE_ID);
    Win *w = g_new0(Win, 1);
    w->refs = 1;
    w->app = app;
    g_application_hold(app);

    gaudit_ng_state s;
    int have = read_state(&s) == 0;
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_start(box, 24);
    gtk_widget_set_margin_end(box, 24);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 24);
    win_weak(&w->box, box);

    if (!have) {
        gtk_box_append(GTK_BOX(box), label(_("Places is not switched on, or has not looked at the network yet."),
                                           NULL));
    } else if (!s.ok) {
        gtk_box_append(GTK_BOX(box), label(_("The local network could not be closed"), "title-4"));
        gtk_box_append(GTK_BOX(box), label(_("New connections may come in from the local network. The firewall's "
                                             "own tool refused the program's rules. Open gAudit's Firewall page "
                                             "to see more."), NULL));
    } else {
        read_network(w, &s);

        g_autofree char *which = network_name();
        GtkWidget *heading = label(which, "title-4");
        gtk_box_append(GTK_BOX(box), heading);
        win_weak(&w->which, heading);
        GtkWidget *about = label("", NULL);
        gtk_box_append(GTK_BOX(box), about);
        win_weak(&w->about, about);
        gtk_box_append(GTK_BOX(box),
                       label(_("Trusted: the firewall's own rules decide here. Not trusted: the "
                               "network is remembered and kept closed. A network is recognized by its router "
                               "and its name, or that it is by cable. That holds against chance, not against "
                               "someone who copies them."), "dim-label"));
        GtkWidget *group = adw_preferences_group_new();
        GtkWidget *row = adw_combo_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), _("Access"));
        const char *items[] = { _("Not Trusted"), _("Trusted"), NULL };
        g_autoptr(GtkStringList) model = gtk_string_list_new(items);
        adw_combo_row_set_model(ADW_COMBO_ROW(row), G_LIST_MODEL(model));
        adw_combo_row_set_selected(ADW_COMBO_ROW(row), w->id[0] != '\0' && w->open ? 1 : 0);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), row);
        win_weak(&w->choice, row);
        /* The name suggested is the network's own over the air; the user's
         * word for it is kept in the user's own area, never with root. */
        GtkWidget *name = adw_entry_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(name), _("Name"));
        gtk_editable_set_text(GTK_EDITABLE(name), w->was);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), name);
        win_weak(&w->name, name);
        gtk_box_append(GTK_BOX(box), group);
        GtkWidget *act = gtk_button_new();
        gtk_widget_add_css_class(act, "suggested-action");
        gtk_widget_add_css_class(act, "pill");
        gtk_widget_set_halign(act, GTK_ALIGN_END);
        gtk_box_append(GTK_BOX(box), act);
        win_weak(&w->act, act);
        gtk_box_append(GTK_BOX(box),
                       label(_("Adding the network, and changing its access, need the administrator password. "
                               "The name does not."), "dim-label"));
        GtkWidget *said = label("", NULL);
        gtk_widget_set_visible(said, FALSE);
        gtk_box_append(GTK_BOX(box), said);
        win_weak(&w->said, said);
        g_signal_connect(act, "clicked", G_CALLBACK(on_act), w);
        g_signal_connect(row, "notify::selected", G_CALLBACK(on_choice), w);
        g_signal_connect(name, "changed", G_CALLBACK(on_name), w);
        g_signal_connect(name, "entry-activated", G_CALLBACK(on_name_enter), w);
        update(w);
        g_autoptr(GFile) state = g_file_new_for_path(GAUDIT_NG_STATE_FILE);
        w->watch = g_file_monitor_file(state, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
        if (w->watch != NULL) {
            g_file_monitor_set_rate_limit(w->watch, 300);
            g_signal_connect(w->watch, "changed", G_CALLBACK(on_state_written), w);
        }
    }

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll), TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), box);
    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), scroll);
    GtkWidget *window = adw_application_window_new(GTK_APPLICATION(app));
    gtk_window_set_title(GTK_WINDOW(window), _("Places"));
    gtk_window_set_default_size(GTK_WINDOW(window), 460, -1);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);
    win_weak(&w->window, window);
    g_object_weak_ref(G_OBJECT(window), on_window_gone, w);
    w->refs++;
    gtk_window_present(GTK_WINDOW(window));
    win_unref(w);
}

static void on_open(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action; (void)param;
    show_window(app);
}

/* The notification's button: the network is added as it says, with no
 * window. Only while it is the very network the notification was about and
 * it is still not on the list; otherwise the window shows what it is. */
static void on_answer(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    const char *answer, *mark;
    g_variant_get(param, "(&s&s)", &answer, &mark);
    gboolean open = strcmp(answer, "open") == 0;
    gaudit_ng_state s;
    g_autofree char *now = network_mark();
    if ((!open && strcmp(answer, "closed") != 0) || strcmp(mark, now) != 0 || read_state(&s) != 0 || !s.ok
        || s.place != GAUDIT_PLACE_UNKNOWN) {
        show_window(app);
        return;
    }
    g_application_withdraw_notification(app, NOTICE_ID);
    Win *w = g_new0(Win, 1);
    w->refs = 1;
    w->app = app;
    w->no_window = TRUE;
    g_application_hold(app);
    run(w, open ? "run netguard-place-add known open\n" : "run netguard-place-add known closed\n");
    win_unref(w);
}

static void on_activate(GApplication *app, gpointer unused)
{
    (void)unused;
    show_window(app);
}

int main(int argc, char *argv[])
{
    /* As the GUI: no code from the caller's environment. */
    gaudit_environ_clean(argv);
    setlocale(LC_ALL, "");
    bindtextdomain(GETTEXT_PACKAGE, GAUDIT_LOCALEDIR);
    bind_textdomain_codeset(GETTEXT_PACKAGE, "UTF-8");
    textdomain(GETTEXT_PACKAGE);

    if (argc == 2 && strcmp(argv[1], "check") == 0)
        return run_check();

    g_set_application_name(_("Places"));
    g_autoptr(AdwApplication) app = adw_application_new(PLACES_ID, G_APPLICATION_DEFAULT_FLAGS);
    /* gAudit's own icons, compiled in, as in gaudit-disks. */
    g_application_set_resource_base_path(G_APPLICATION(app), "/io/github/jeblad/gaudit");
    const GActionEntry entries[] = {
        { "open", on_open, NULL, NULL, NULL, { 0 } },
        { "answer", on_answer, "(ss)", NULL, NULL, { 0 } },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_application_set_inactivity_timeout(G_APPLICATION(app), 10000);
    return g_application_run(G_APPLICATION(app), argc, argv);
}
