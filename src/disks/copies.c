/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-copies: Secondary Copies in GNOME (GAUDIT_APP_ID.Copies). It
 * offers a copy to an external disk when one of the user's registered disks
 * is plugged in, and writes the copies to a cloud folder (see AGENTS.md, "A
 * secondary copy on external disks", "Copies in a cloud folder").
 *
 *   gaudit-copies inserted <UUID>
 *       started by the user unit bound to that disk's device unit: asks
 *       gaudit-xs-writer what is on the disk, sends one notification and
 *       exits, so nothing runs while the question waits. The disk is never
 *       mounted for the account: it is protected (xs-set.h), and the writer
 *       mounts it only while it writes. A disk that is not protected gets
 *       no copy, and the notification says so.
 *   gaudit-copies removed <UUID>
 *       run by the same unit as it stops, when the disk is taken out: a
 *       message that held only while the disk was in is taken away.
 *   gaudit-copies cloud
 *       started each day by the cloud folder's timer (extstore.h), on mains
 *       power: writes a copy to the cloud folder in the setup when one is
 *       due by its profile, or goes on with one left unfinished there, as
 *       the user with gaudit-xs-folder. One message, when it is done or
 *       failed. When the program runs already (a disk's copy, a click), it
 *       is asked to do it, and this ends.
 *   action cloud-now (from the report's Write a Copy Now)
 *       the same copy at once, whether one is due or not, on battery too:
 *       the user asked; said also when nothing new was there to write.
 *   gaudit-copies --gapplication-service
 *       started by GNOME over D-Bus when the notification or one of its
 *       buttons is clicked, or by gAudit: the actions show, write, resume,
 *       cloud-now and the like.
 *
 * A click on the notification itself opens a small window with the choice,
 * Write the Copy the default; the buttons in the opened notification are a
 * shortcut. Tried on GNOME Shell 51: the notification shows collapsed, its
 * buttons only once opened, and goes soon after the user is back.
 *
 * Write the Copy writes it (write.c). */
#define _GNU_SOURCE
#include "config.h"

#include <adwaita.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glib/gi18n.h>
#include <glib-unix.h>
#include <limits.h>
#include <locale.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "av-disks.h"
#include "companion.h"
#include "extstore.h"
#include "write.h"

/* --- What is said ------------------------------------------------------------ */

typedef struct {
    gaudit_xs_config cfg;
    int index;           /* the disk put in */
    size_t owner;        /* the disk that owns the period now */
    char mount[PATH_MAX];
    int mounted;
    char *unfinished;    /* an unfinished copy's archive on the disk, or NULL */
    gint64 unfinished_made;
    int kept;            /* protected: the writer may write to it */
} Insert;

static void insert_clear(Insert *in)
{
    g_clear_pointer(&in->unfinished, g_free);
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(Insert, insert_clear)

static int insert_load(const char *uuid, Insert *in)
{
    memset(in, 0, sizeof *in);
    if (!gaudit_xs_uuid_ok(uuid) || load_config(&in->cfg) != 0)
        return -1;
    in->index = gaudit_xs_find(&in->cfg, uuid);
    if (in->index < 0)
        return -1;
    long day = gaudit_xs_local_day(time(NULL));
    in->owner = gaudit_xs_owner(&in->cfg, gaudit_xs_period_of(in->cfg.period, day));
    in->mounted = mounted_at(uuid, in->mount, sizeof in->mount) == 0;
    in->kept = gaudit_xs_kept("", uuid);
    return 0;
}

/* An unfinished copy on the disk, as the writer says; it mounts the disk
 * for that, where only it sees it. */
static void insert_peek(Insert *in)
{
    g_autofree char *code = NULL;
    g_clear_pointer(&in->unfinished, g_free);
    if (in->kept)
        (void)gaudit_xs_peek(in->cfg.disks[in->index].uuid, &in->unfinished, &in->unfinished_made, &code);
}

static const char *not_kept_text(void)
{
    return _("It is not protected, so no copy is written to it. Protect it in the report on backups, under "
             "Secondary Copies on External Disks.");
}

/* When a backup was made, as "30 Nov at 14:42", or NULL. */
static char *made_text(gint64 made)
{
    if (made <= 0)
        return NULL;
    g_autoptr(GDateTime) dt = g_date_time_new_from_unix_local(made);
    /* TRANSLATORS: a date and time in strftime's form, as "30 Nov at 14:42". */
    return g_date_time_format(dt, _("%-d %b at %H:%M"));
}

static char *insert_title(const Insert *in)
{
    /* TRANSLATORS: %s is the name the user gave the disk, e.g. EXTSTORE_1. */
    return g_strdup_printf(_("%s is plugged in"), in->cfg.disks[in->index].name);
}

static char *insert_body(const Insert *in)
{
    int week = in->cfg.period == GAUDIT_XS_WEEK;
    if ((size_t)in->index == in->owner)
        return g_strdup(week ? _("This week's copy belongs on it. Write it now?")
                             : _("Today's copy belongs on it. Write it now?"));
    const char *other = in->cfg.disks[in->owner].name;
    /* TRANSLATORS: %s is the name of the disk whose turn it is. */
    return g_strdup_printf(week ? _("This week's copy belongs on %s. Write it to this one all the "
                                    "same?")
                                : _("Today's copy belongs on %s. Write it to this one all the "
                                    "same?"),
                           other);
}

/* What the notification says: GNOME shows it collapsed, its title and one
 * line of text, so what matters is in the title and the text is short;
 * the window says the rest. */
static char *note_title(const Insert *in)
{
    if (in->unfinished)
        /* TRANSLATORS: %s is the name the user gave the disk. */
        return g_strdup_printf(_("Continue the copy to %s?"), in->cfg.disks[in->index].name);
    if ((size_t)in->index == in->owner)
        /* TRANSLATORS: %s is the name the user gave the disk, e.g. EXTSTORE_A. */
        return g_strdup_printf(_("Write the copy to %s?"), in->cfg.disks[in->index].name);
    return insert_title(in);
}

static char *note_body(const Insert *in)
{
    if (in->unfinished) {
        g_autofree char *made = made_text(in->unfinished_made);
        return made
            /* TRANSLATORS: %s is when the backup was made, as "30 Nov at 14:42". */
            ? g_strdup_printf(_("The copy of the backup from %s was not finished."), made)
            : g_strdup(_("A copy was not finished."));
    }
    int week = in->cfg.period == GAUDIT_XS_WEEK;
    if ((size_t)in->index == in->owner)
        return g_strdup(week ? _("This week's copy belongs here.") : _("Today's copy belongs here."));
    /* TRANSLATORS: %s is the name of the disk whose turn it is. */
    return g_strdup_printf(week ? _("This week belongs to %s.") : _("Today belongs to %s."),
                           in->cfg.disks[in->owner].name);
}

/* --- What a message says once the disk is taken out ------------------------ */

/* A message about a disk that only holds while it is plugged in (a copy
 * offered, "it can be taken out") is taken away when the disk is: the
 * disk's unit stops then, and runs "gaudit-copies removed". One that says
 * something went wrong stays. Which the last message was is kept per disk,
 * as an empty file in a folder of the user's own under /run/user, since
 * the program is not running when the disk is taken out. */
static int marks_dir(char *buf, size_t size)
{
    int n = snprintf(buf, size, "/run/user/%u/gaudit-disks", (unsigned)getuid());
    if (n < 0 || (size_t)n >= size)
        return -1;
    if (mkdir(buf, 0700) != 0 && errno != EEXIST)
        return -1;
    struct stat st;
    if (lstat(buf, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077) != 0)
        return -1;
    return 0;
}

static int mark_path(const char *uuid, char *buf, size_t size)
{
    char dir[PATH_MAX];
    if (!gaudit_xs_uuid_ok(uuid) || marks_dir(dir, sizeof dir) != 0)
        return -1;
    int n = snprintf(buf, size, "%s/%s", dir, uuid);
    return n < 0 || (size_t)n >= size ? -1 : 0;
}

/* Called after each message with notification_id(uuid): TRUE when it goes
 * with the disk. */
static void note_sent(const char *uuid, gboolean goes_with_disk)
{
    char path[PATH_MAX];
    if (mark_path(uuid, path, sizeof path) != 0)
        return;
    if (goes_with_disk) {
        int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0)
            close(fd);
    } else {
        unlink(path);
    }
}

static GHashTable *writing;   /* the UUIDs a copy is being written to -> Writing */
static void on_removed(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    char path[PATH_MAX];
    if ((writing != NULL && g_hash_table_contains(writing, uuid)) || mark_path(uuid, path, sizeof path) != 0)
        return;
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return;
    unlink(path);
    g_autofree char *id = notification_id(uuid);
    g_application_withdraw_notification(app, id);
    if (GTK_IS_APPLICATION(app))
        close_window(app, uuid);
}

/* --- gaudit-copies removed <UUID> ------------------------------------------- */

/* From the disk's unit as it stops. Sent to the program if it runs, which
 * knows whether a copy is being written; otherwise done here. */
static int run_removed(const char *uuid)
{
    if (!gaudit_xs_uuid_ok(uuid))
        return 0;
    g_autoptr(GApplication) app = g_application_new(COPIES_ID, G_APPLICATION_DEFAULT_FLAGS);
    const GActionEntry entries[] = { { "removed", on_removed, "s", NULL, NULL, { 0 } } };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_autoptr(GError) error = NULL;
    if (!g_application_register(app, NULL, &error)) {
        fprintf(stderr, "gaudit-copies: %s\n", error->message);
        return 1;
    }
    g_action_group_activate_action(G_ACTION_GROUP(app), "removed", g_variant_new_string(uuid));
    g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
    return 0;
}

/* --- gaudit-copies inserted <UUID> ------------------------------------------ */

static int run_inserted(const char *uuid)
{
    g_auto(Insert) in = { 0 };
    if (insert_load(uuid, &in) != 0)
        return 0;   /* not one of the user's disks, or no setup: nothing to offer */
    insert_peek(&in);

    g_autoptr(GApplication) app = g_application_new(COPIES_ID, G_APPLICATION_DEFAULT_FLAGS);
    g_autoptr(GError) error = NULL;
    if (!g_application_register(app, NULL, &error)) {
        fprintf(stderr, "gaudit-copies: %s\n", error->message);
        return 1;
    }
    g_autofree char *id = notification_id(uuid);
    /* Not protected: said, and nothing offered, so the copies are never
     * written where the account could change them. */
    if (!in.kept) {
        g_autofree char *title = insert_title(&in);
        g_autoptr(GNotification) n = g_notification_new(title);
        g_notification_set_body(n, not_kept_text());
        g_application_send_notification(app, id, n);
        note_sent(uuid, FALSE);
        g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
        return 0;
    }
    /* Nothing to eject: it is mounted only while the copy is written. A
     * protected disk holds only the copies, so it is not scanned. */
    g_autofree char *title = note_title(&in);
    g_autofree char *body = note_body(&in);
    g_autoptr(GNotification) n = g_notification_new(title);
    g_notification_set_body(n, body);
    /* No icon of its own: GNOME shows the app's, from its desktop file. */
    g_notification_set_default_action_and_target(n, "app.show", "s", uuid);
    if (in.unfinished) {
        g_notification_add_button_with_target(n, _("Write a New Copy"), "app.write", "s", uuid);
        g_notification_add_button_with_target(n, _("Continue"), "app.resume", "s", uuid);
    } else {
        g_notification_add_button_with_target(n, _("Write the Copy"), "app.write", "s", uuid);
    }
    g_application_send_notification(app, id, n);
    note_sent(uuid, TRUE);
    g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
    return 0;
}

/* One copy at a time per disk: a second click while one is written does
 * nothing. */

typedef struct {
    GApplication *app;
    char *uuid;
    char *name;
    GauditXsWriting *copy;
    unsigned long long sectors;   /* written to the disk when the copy began */
    guint tick;
    struct { gint64 at; guint64 written; } seen[6];   /* the last minutes, for the speed now */
    guint n_seen;
    char *progress;               /* how far it has come, as the message says it; NULL before the first */
    gboolean root;                /* to the cloud, kept by root: root uploads it, not the service's program */
    char *box_copy;               /* kept by root, written: its folder, waited for at the service */
    long long box_since;          /* when it was whole in the container */
    gint64 box_waited;            /* when the wait began, monotonic */
    char *box_ending;             /* what the message says of the backup besides, " · " joined; may be NULL */
    GtkWidget *page;              /* weak: the window's, while it is open */
    gboolean cloud;               /* to the cloud folder: no disk, and one message at the end */
    char *folder;                 /* the cloud folder, for the program's record of its copies */
    gboolean now;                 /* asked for by the user: said also when nothing new was written */
    const char *result;           /* how it ended, for the report: "ok", "already", "failed" */
    char *result_message;         /* ... what a failure said */
    unsigned fills;               /* positions of the pool filled in this run */
    char sel[65];                 /* the fingerprint of the folders the copy takes, for the disk's note */
} Writing;

/* The cloud folder's copy in the table of copies under way. */
#define CLOUD_KEY "cloud"

static const char *keep_in_text(void)
{
    return _("Do not take it out until the program says it is done.");
}

/* The window's text: how far it has come, and that the disk stays in. */
static void writing_page_fill(Writing *w)
{
    if (w->page == NULL)
        return;
    /* A copy to the cloud has no disk to keep in. */
    const char *progress = w->progress != NULL ? w->progress : _("Starting…");
    g_autofree char *text = w->cloud ? g_strdup(progress) : g_strdup_printf("%s\n\n%s", progress, keep_in_text());
    g_autofree char *escaped = g_markup_escape_text(text, -1);
    adw_status_page_set_description(ADW_STATUS_PAGE(w->page), escaped);
}

/* A click on the message while the copy is written: a small window with
 * all of it, kept up to date each minute. GNOME shows the message with
 * one line only, and takes it away when it is clicked. */
static void on_show_writing(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    Writing *w = writing != NULL ? g_hash_table_lookup(writing, uuid) : NULL;
    if (w == NULL)
        return;
    close_window(app, uuid);
    g_autofree char *title = g_strdup_printf(_("Writing the copy to %s"), w->name);
    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-page-backup-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), title);
    if (w->page != NULL)
        g_object_remove_weak_pointer(G_OBJECT(w->page), (gpointer *)&w->page);
    w->page = page;
    g_object_add_weak_pointer(G_OBJECT(page), (gpointer *)&w->page);
    writing_page_fill(w);
    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    GtkWidget *window = adw_application_window_new(GTK_APPLICATION(app));
    gtk_window_set_title(GTK_WINDOW(window), title);
    gtk_window_set_default_size(GTK_WINDOW(window), 440, 360);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);
    g_object_set_data_full(G_OBJECT(window), "extstore-uuid", g_strdup(uuid), g_free);
    /* Opened by the user's click on the message, so it may come forward. */
    gtk_window_present(GTK_WINDOW(window));
}

#define TICK_SECONDS 60

/* The message and an open window say w->progress. It is replaced, at low
 * priority, so it stays in the list without popping up again. */
static void writing_progress_send(Writing *w)
{
    writing_page_fill(w);
    g_autofree char *id = notification_id(w->uuid);
    g_autofree char *title = g_strdup_printf(_("Writing the copy to %s"), w->name);
    g_autoptr(GNotification) n = g_notification_new(title);
    g_notification_set_body(n, w->progress != NULL ? w->progress : _("Starting…"));
    g_notification_set_priority(n, G_NOTIFICATION_PRIORITY_LOW);
    g_notification_set_default_action_and_target(n, "app.show-writing", "s", w->uuid);
    g_application_send_notification(w->app, id, n);
    note_sent(w->uuid, FALSE);
}

/* Each minute the message says how far the copy has come, and about how
 * long is left at the speed of the last minutes: a stick is often fast at
 * first and slow after that. It is replaced, at low priority, so it stays
 * in the list without popping up again. */
static void progress_update(Writing *w, guint64 to_disk);

static gboolean write_tick(gpointer data)
{
    Writing *w = data;
    unsigned long long sectors = 0;
    unsigned under_way;
    if (gaudit_av_written(w->uuid, &sectors, &under_way) != 0 || sectors < w->sectors)
        return G_SOURCE_CONTINUE;
    progress_update(w, (sectors - w->sectors) * 512);
    return G_SOURCE_CONTINUE;
}

/* A copy to the cloud the user asked for, each minute: what the writer
 * has taken, by what was handed over and what is read back, since no disk
 * of its own can be counted. Not one the timer writes: then only how it
 * ended is said. */
static gboolean cloud_tick(gpointer data)
{
    progress_update(data, G_MAXUINT64 / 2);
    return G_SOURCE_CONTINUE;
}

static void progress_update(Writing *w, guint64 to_disk)
{
    guint64 written, total;
    gaudit_xs_write_progress(w->copy, to_disk, &written, &total);
    /* Nothing is written while what is on the disk is checked, which can
     * take minutes: said once, instead of a count that stands still. */
    GauditXsChecking checking = gaudit_xs_write_checking(w->copy);
    if (checking != GAUDIT_XS_CHECKING_NONE && (written == 0 || checking == GAUDIT_XS_CHECKING_FINISHED)) {
        const char *text = checking == GAUDIT_XS_CHECKING_WAITING   ? _("Waiting for the backup to finish…")
                           : checking == GAUDIT_XS_CHECKING_RESUMED ? _("Checking what is written already…")
                                                                    : _("Checking the copy on the disk…");
        if (g_strcmp0(w->progress, text) != 0) {
            g_free(w->progress);
            w->progress = g_strdup(text);
            writing_progress_send(w);
        }
        return;
    }
    if (written == 0)
        return;
    if (w->n_seen == G_N_ELEMENTS(w->seen)) {
        memmove(&w->seen[0], &w->seen[1], (w->n_seen - 1) * sizeof w->seen[0]);
        w->n_seen--;
    }
    w->seen[w->n_seen].at = g_get_monotonic_time();
    w->seen[w->n_seen++].written = written;
    int left = gaudit_xs_minutes_left(written, total, written - w->seen[0].written,
                                      (w->seen[w->n_seen - 1].at - w->seen[0].at) / G_USEC_PER_SEC);

    g_autofree char *so_far = g_format_size(written);
    g_autofree char *of = g_format_size(total);
    g_autoptr(GString) body = g_string_new(NULL);
    if (total > 0)
        /* TRANSLATORS: two sizes, as "10.2 GB of about 15.1 GB". */
        g_string_append_printf(body, _("%s of about %s"), so_far, of);
    else
        /* TRANSLATORS: a size, as "10.2 GB written". */
        g_string_append_printf(body, _("%s written"), so_far);
    if (left >= 0)
        g_string_append(body, " · ");
    if (left == 0)
        g_string_append(body, _("less than 5 minutes left"));
    else if (left > 0 && left < 60)
        g_string_append_printf(body, _("about %d minutes left"), left);
    else if (left >= 60)
        /* TRANSLATORS: hours and minutes, as "about 1 h 20 min left". */
        g_string_append_printf(body, _("about %d h %d min left"), left / 60, left % 60);
    g_free(w->progress);
    w->progress = g_strdup(body->str);
    writing_progress_send(w);
}

/* The copy is no longer under way. */
static void writing_end(Writing *w)
{
    /* How it ended first, then the mark: the report reads it when the mark goes. */
    if (w->result != NULL)
        (void)gaudit_xs_writing_result_set(w->uuid, w->result, w->result_message);
    g_free(w->result_message);
    (void)gaudit_xs_writing_set(w->uuid, 0);
    g_hash_table_remove(writing, w->uuid);
    g_application_release(w->app);
    g_free(w->uuid);
    g_free(w->name);
    g_free(w->progress);
    g_free(w->folder);
    g_free(w->box_copy);
    g_free(w->box_ending);
    g_free(w);
}

/* After a session with the cloud folder: positions marked for removal go
 * with their copies, once a copy was written (never the last whole one),
 * and what the folder holds is noted for the report, which does not list a
 * folder mounted from the service (extstore.h): which copy is in which
 * position, from the listing right after the writer has used it. */
static void cloud_after(const Writing *w, gboolean written)
{
    static gaudit_xs_cloud_copy before[GAUDIT_XS_CLOUD_COPIES_MAX], now[GAUDIT_XS_CLOUD_COPIES_MAX];
    const char *home = home_dir();
    gaudit_xs_config cfg;
    if (home == NULL || w->folder == NULL || load_config(&cfg) != 0 || strcmp(cfg.cloud, w->folder) != 0)
        return;
    int nb = gaudit_xs_cloud_record_read(home, before, GAUDIT_XS_CLOUD_COPIES_MAX);
    if (nb < 0)
        nb = 0;
    /* Kept by root: the container's copies, from the writer's status; which
     * is in which position is noted as for a cloud folder. The pool is
     * changed through the helper, not here. */
    int n = cfg.cloud_root ? gaudit_xs_box_list("", now, GAUDIT_XS_CLOUD_COPIES_MAX)
                           : gaudit_xs_cloud_list(w->folder, now, GAUDIT_XS_CLOUD_COPIES_MAX);
    if (n < 0)
        return;
    gaudit_xs_cloud_assign(&cfg, now, (unsigned)n, before, (unsigned)nb);
    if (cfg.cloud_root) {
        /* A position marked for removal goes once the writer has taken its
         * copy out (root's list said which), as for a cloud folder. */
        gboolean dropped = FALSE;
        for (size_t k = 0; written && k < cfg.n_slots;) {
            gboolean held = FALSE;
            for (int i = 0; i < n; i++)
                held |= now[i].slot == cfg.slots[k].id;
            if (!cfg.slots[k].marked || held || gaudit_xs_cloud_kept(&cfg) < 1) {
                k++;
                continue;
            }
            memmove(&cfg.slots[k], &cfg.slots[k + 1], (cfg.n_slots - k - 1) * sizeof cfg.slots[0]);
            cfg.n_slots--;
            cfg.cloud_keep = (unsigned)cfg.n_slots;
            dropped = TRUE;
        }
        if (dropped && gaudit_xs_config_write(home, &cfg) != 0)
            g_warning("the positions marked for removal could not be taken out of the setup");
        if (gaudit_xs_cloud_record_write(home, now, (unsigned)n) != 0)
            g_warning("the record of the copies kept by root could not be written");
        return;
    }

    gboolean changed = FALSE;
    for (size_t k = 0; written && k < cfg.n_slots;) {
        if (!cfg.slots[k].marked) {
            k++;
            continue;
        }
        int at = -1;
        unsigned whole_else = 0;
        for (int i = 0; i < n; i++) {
            if (now[i].slot == cfg.slots[k].id)
                at = i;
            else if (now[i].state == GAUDIT_XS_COPY_WHOLE)
                whole_else++;
        }
        /* Its copy goes first; the position only once it is gone. */
        if (at >= 0 && (whole_else == 0 || gaudit_xs_cloud_remove(w->folder, now[at].name) != 0)) {
            k++;
            continue;
        }
        if (at >= 0) {
            memmove(&now[at], &now[at + 1], (size_t)(n - at - 1) * sizeof now[0]);
            n--;
        }
        memmove(&cfg.slots[k], &cfg.slots[k + 1], (cfg.n_slots - k - 1) * sizeof cfg.slots[0]);
        cfg.n_slots--;
        cfg.cloud_keep = (unsigned)cfg.n_slots;
        changed = TRUE;
    }
    if (changed && gaudit_xs_config_write(home, &cfg) != 0)
        g_warning("the positions marked for removal could not be taken out of the setup");
    if (gaudit_xs_cloud_record_write(home, now, (unsigned)n) != 0)
        g_warning("the record of the copies in the cloud folder could not be written");
}

/* Asked for by the user, a run brings the pool up to date: a position with
 * no copy is filled with the newest backup once more, under a fingerprint
 * of its own (extstore.h), so each position holds a copy. TRUE when one is
 * started. */
static void write_done(const GauditXsWriteResult *r, gpointer data);
static gboolean cloud_fill_next(Writing *w)
{
    static gaudit_xs_cloud_copy before[GAUDIT_XS_CLOUD_COPIES_MAX], now[GAUDIT_XS_CLOUD_COPIES_MAX];
    const char *home = home_dir();
    gaudit_xs_config cfg;
    /* Kept by root, the container keeps each copy once: nothing to fill. */
    if (home == NULL || w->folder == NULL || load_config(&cfg) != 0 || strcmp(cfg.cloud, w->folder) != 0
        || cfg.cloud_root)
        return FALSE;
    int nb = gaudit_xs_cloud_record_read(home, before, GAUDIT_XS_CLOUD_COPIES_MAX);
    int n = gaudit_xs_cloud_list(w->folder, now, GAUDIT_XS_CLOUD_COPIES_MAX);
    if (n < 0)
        return FALSE;
    gaudit_xs_cloud_assign(&cfg, now, (unsigned)n, before, nb > 0 ? (unsigned)nb : 0);
    for (size_t k = 0; k < cfg.n_slots; k++) {
        if (cfg.slots[k].marked)
            continue;
        gboolean held = FALSE;
        for (int i = 0; i < n; i++)
            held |= now[i].slot == cfg.slots[k].id && now[i].state != GAUDIT_XS_COPY_OTHER;
        if (held)
            continue;
        char plain[65], sel[65];
        gaudit_xs_selection(&cfg, plain);
        gaudit_xs_selection_fill(plain, cfg.slots[k].id, sel);
        w->fills++;
        w->copy = gaudit_xs_write_folder_fill(&cfg, cfg.cloud, gaudit_xs_cloud_kept(&cfg), sel, write_done, w);
        return TRUE;
    }
    return FALSE;
}

#define UPLOAD_LOOK_SECONDS 30
#define UPLOAD_WAIT_HOURS 6

/* Kept by root: the copy is done when it is at the service. The message
 * says so then, the state it ends in, never that an upload is under way
 * when it may be over by the time it is read. */
static void box_ending(Writing *w, int how)
{
    g_autofree char *id = notification_id(w->uuid);
    const char *title, *more;
    if (how > 0) {
        title = _("The copy is at the service");
        more = NULL;
        w->result = "ok";
    } else if (how < 0) {
        title = _("The upload to the service failed");
        more = _("root's login at the service, or the remote's name, may be wrong");
        w->result = "failed";
        g_free(w->result_message);
        w->result_message = g_strdup(more);
    } else {
        title = _("Root keeps the copy");
        more = _("it is not at the service yet; the report says when it is");
        w->result = "kept";
    }
    g_autofree char *body = w->box_ending != NULL && more != NULL ? g_strjoin(" · ", w->box_ending, more, NULL)
                            : g_strdup(w->box_ending != NULL ? w->box_ending : more != NULL ? more : "");
    g_autoptr(GNotification) n = g_notification_new(title);
    if (body[0])
        g_notification_set_body(n, body);
    g_application_send_notification(w->app, id, n);
    note_sent(w->uuid, how > 0);
    writing_end(w);
}

static gboolean upload_tick(gpointer data)
{
    Writing *w = data;
    int how = gaudit_xs_upload_after("", w->box_copy, w->box_since);
    if (how == 0 && g_get_monotonic_time() - w->box_waited < (gint64)UPLOAD_WAIT_HOURS * 3600 * G_USEC_PER_SEC)
        return G_SOURCE_CONTINUE;
    w->tick = 0;
    box_ending(w, how);
    return G_SOURCE_REMOVE;
}

/* Kept by root and written: wait for root's upload. The newest copy in the
 * container is this one. Asked for by the user, the message says that it
 * is uploaded meanwhile; written by the timer, nothing is said until the
 * end. FALSE when the copy cannot be told: then it ends at once. */
static gboolean box_wait(Writing *w, const char *ending)
{
    static gaudit_xs_cloud_copy now[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = gaudit_xs_box_list("", now, GAUDIT_XS_CLOUD_COPIES_MAX);
    if (n <= 0)
        return FALSE;
    w->box_copy = g_strdup(now[0].name);
    w->box_since = now[0].written > 0 ? now[0].written : (long long)time(NULL);
    w->box_waited = g_get_monotonic_time();
    w->box_ending = ending != NULL && ending[0] ? g_strdup(ending) : NULL;
    if (w->now) {
        g_free(w->progress);
        w->progress = g_strdup(_("Uploading to the service…"));
        writing_progress_send(w);
    }
    w->tick = g_timeout_add_seconds(UPLOAD_LOOK_SECONDS, upload_tick, w);
    return TRUE;
}

static void write_done(const GauditXsWriteResult *r, gpointer data)
{
    Writing *w = data;
    if (w->tick != 0)
        g_source_remove(w->tick);
    w->tick = 0;
    /* Asked for by the user, a run also takes the marked positions away
     * when nothing new was written, and fills those with no copy. */
    if (w->cloud)
        cloud_after(w, r->ok && (!r->already || w->now));
    if (w->cloud && w->now && r->ok && w->fills < GAUDIT_XS_CLOUD_KEEP_MAX && cloud_fill_next(w))
        return;
    /* To the cloud folder with nothing new in the backup since the last
     * copy: nothing said, and the timer looks again tomorrow; asked for by
     * the user, said. */
    w->result = !r->ok ? "failed" : r->already && w->fills == 0 ? "already" : "ok";
    g_free(w->result_message);
    w->result_message = g_strdup(r->ok ? NULL : r->message);
    if (w->cloud && r->ok && r->already) {
        if (w->now && w->fills == 0) {
            g_autofree char *nid = notification_id(w->uuid);
            g_autoptr(GNotification) n = g_notification_new(w->root ? _("Root keeps the newest copy already")
                                                                     : _("The cloud folder has the newest copy already"));
            g_notification_set_body(n, _("Nothing new has been backed up since the last copy"));
            g_application_send_notification(w->app, nid, n);
        }
        writing_end(w);
        return;
    }
    g_autofree char *id = notification_id(w->uuid);
    g_autofree char *title = NULL;
    g_autofree char *body = NULL;
    /* What kind of copy it is: the backup by when it was made, not the
     * archive's name, which says the user nothing. */
    /* Short parts with a middle dot between: GNOME shows the title and one
     * line of the text. */
    GPtrArray *parts = g_ptr_array_new_with_free_func(g_free);
    /* Which backup, only when it is not today's: the user knows the day. */
    if (r->made > 0) {
        g_autoptr(GDateTime) when = g_date_time_new_from_unix_local(r->made);
        g_autoptr(GDateTime) now = g_date_time_new_now_local();
        if (g_date_time_get_year(when) != g_date_time_get_year(now) ||
            g_date_time_get_day_of_year(when) != g_date_time_get_day_of_year(now)) {
            /* TRANSLATORS: a date in strftime's form, as "28 Nov". */
            g_autofree char *day = g_date_time_format(when, _("%-d %b"));
            /* TRANSLATORS: %s is the day the backup was made, as "28 Nov". */
            g_ptr_array_add(parts, g_strdup_printf(_("From %s"), day));
        }
    }
    /* First: the copy is whole, but the backup lacks what was chosen. */
    if (r->ok && r->missing != NULL)
        /* TRANSLATORS: %s is one or more folders' names. */
        g_ptr_array_insert(parts, 0, g_strdup_printf(_("Not in the backup: %s"), r->missing));
    if (w->cloud && w->root && r->ok) {
        /* Noted as for any copy: when, and with which folders. */
        const char *home = home_dir();
        if (home != NULL)
            gaudit_xs_state_write_sel(home, GAUDIT_XS_CLOUD_STATE, r->made, (long long)time(NULL),
                                      w->sel[0] ? w->sel : NULL);
        /* Done when it is at the service: said then. */
        g_ptr_array_add(parts, NULL);
        g_autofree char *ending = g_strjoinv(" · ", (char **)parts->pdata);
        g_ptr_array_free(parts, TRUE);
        if (box_wait(w, ending))
            return;
        box_ending(w, 0);
        return;
    } else if (w->cloud && r->ok) {
        /* Written here; at the service once its own program has uploaded
         * it, which the program does not see. */
        title = g_strdup(_("The copy is written to the cloud folder"));
        g_ptr_array_add(parts, g_strdup(_("at the service once its program has uploaded it")));
    } else if (w->cloud && w->root) {
        title = g_strdup(_("The copy to the cloud failed"));
    } else if (w->cloud) {
        title = g_strdup(_("The copy to the cloud folder failed"));
        g_ptr_array_set_size(parts, 0);
        g_ptr_array_add(parts, g_strdup(r->message ? r->message : ""));
    } else if (r->ok && r->already) {
        /* TRANSLATORS: %s is the name the user gave the disk. */
        title = g_strdup_printf(_("%s has the newest copy already"), w->name);
        g_ptr_array_add(parts, g_strdup(_("nothing written")));
    } else if (r->ok) {
        title = g_strdup_printf(_("The copy is written to %s"), w->name);
    } else if (r->offer_uuid != NULL) {
        /* TRANSLATORS: %s is the name the user gave the disk. */
        title = g_strdup_printf(_("Not room for a new copy on %s"), w->name);
        g_ptr_array_set_size(parts, 0);
        g_ptr_array_add(parts, g_strdup(_("Another disk has a whole copy, so the old one here can go first")));
    } else {
        title = g_strdup_printf(_("The copy to %s failed"), w->name);
        g_ptr_array_set_size(parts, 0);
        g_ptr_array_add(parts, g_strdup(r->message ? r->message : ""));
    }
    if (r->removed > 0)
        /* TRANSLATORS: older copies removed from the disk to make room. */
        g_ptr_array_add(parts, g_strdup_printf(ngettext("%u older removed", "%u older removed", r->removed),
                                               r->removed));
    /* The writer has unmounted it: nothing to eject. */
    if (r->ok && !w->cloud)
        g_ptr_array_add(parts, g_strdup(_("it can be taken out")));
    g_ptr_array_add(parts, NULL);
    body = g_strjoinv(" · ", (char **)parts->pdata);
    g_ptr_array_unref(parts);
    g_autoptr(GNotification) n = g_notification_new(title);
    g_notification_set_body(n, body);
    /* The choice is made in a window, opened by a click on the message,
     * never by a button in it: it removes a copy. */
    if (r->offer_uuid != NULL)
        g_notification_set_default_action_and_target(n, "app.show-room", "(ssx)", w->uuid, r->offer_uuid,
                                                     (gint64)r->offer_made);
    g_application_send_notification(w->app, id, n);
    /* What a finished copy says goes with the disk, and so does the
     * offer; a failure, or folders missing from the backup, stays. */
    note_sent(w->uuid, (r->ok && r->missing == NULL) || r->offer_uuid != NULL);
    /* Noted per disk, so the report knows when it last got a copy while
     * it is out. One there already counts from now
     * only when nothing was noted before. */
    const char *home = home_dir();
    const char *key = w->cloud ? GAUDIT_XS_CLOUD_STATE : w->uuid;
    long long made0, written0;
    /* With the folders the copy was made with, so the report can tell
     * whether a copy written now would differ; one there already keeps its
     * times and gets the fingerprint. */
    const char *sel = w->sel[0] ? w->sel : NULL;
    if (r->ok && home != NULL) {
        if (!r->already || gaudit_xs_state_read(home, key, &made0, &written0) != 0)
            gaudit_xs_state_write_sel(home, key, r->made, (long long)time(NULL), sel);
        else
            gaudit_xs_state_write_sel(home, key, made0, written0, sel);
    }
    /* An open window says how it ended. */
    if (w->page != NULL) {
        adw_status_page_set_title(ADW_STATUS_PAGE(w->page), title);
        g_autofree char *escaped = g_markup_escape_text(body, -1);
        adw_status_page_set_description(ADW_STATUS_PAGE(w->page), escaped);
        g_object_remove_weak_pointer(G_OBJECT(w->page), (gpointer *)&w->page);
    }
    writing_end(w);
}

static void start_write(GApplication *app, const char *uuid, GauditXsWriteMode mode)
{
    g_auto(Insert) in = { 0 };
    if (insert_load(uuid, &in) != 0)
        return;
    g_autofree char *id = notification_id(uuid);
    close_window(app, uuid);
    if (!writing)
        writing = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    if (g_hash_table_contains(writing, uuid))
        return;
    if (!in.kept) {
        g_autoptr(GNotification) n = g_notification_new(_("The copy was not written"));
        g_notification_set_body(n, not_kept_text());
        g_application_send_notification(app, id, n);
        note_sent(uuid, FALSE);
        return;
    }
    const char *name = in.cfg.disks[in.index].name;
    g_autofree char *title = g_strdup_printf(_("Writing the copy to %s"), name);
    g_autoptr(GNotification) n = g_notification_new(title);
    g_notification_set_body(n, keep_in_text());
    g_notification_set_default_action_and_target(n, "app.show-writing", "s", uuid);
    g_application_send_notification(app, id, n);
    note_sent(uuid, FALSE);

    Writing *w = g_new0(Writing, 1);
    g_hash_table_insert(writing, g_strdup(uuid), w);
    /* Seen by the report while it is written: its run button gray. */
    (void)gaudit_xs_writing_set(uuid, 1);
    w->app = app;
    w->uuid = g_strdup(uuid);
    w->name = g_strdup(name);
    gaudit_xs_selection(&in.cfg, w->sel);
    g_application_hold(app);
    unsigned under_way;
    (void)gaudit_av_written(uuid, &w->sectors, &under_way);
    w->copy = gaudit_xs_write_start(&in.cfg, uuid, mode, write_done, w);
    w->tick = g_timeout_add_seconds(TICK_SECONDS, write_tick, w);
}

/* --- gaudit-copies cloud ------------------------------------------------------ */

/* 1 when the cloud folder holds a copy left unfinished (a progress file in
 * one of the copies' folders), 0 when not; never through a link. */
static int cloud_unfinished(const char *folder)
{
    int top = open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int xs = top >= 0 ? openat(top, "gaudit-extstore", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (top >= 0)
        close(top);
    DIR *d = xs >= 0 ? fdopendir(xs) : NULL;
    if (d == NULL) {
        if (xs >= 0)
            close(xs);
        return 0;
    }
    int found = 0;
    struct dirent *e;
    while (!found && (e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        int sub = openat(dirfd(d), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat st;
        found = sub >= 0 && fstatat(sub, "progress", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode);
        if (sub >= 0)
            close(sub);
    }
    closedir(d);
    return found;
}

/* From the timer, each day on mains power: a copy when one is due, or one
 * left unfinished gone on with; otherwise nothing, and nothing said. */
/* A copy to the cloud folder: by the timer when one is due, or one is left
 * unfinished; asked for by the user (now), whenever, on battery too. */
static void cloud_copy(GApplication *app, gboolean now)
{
    if (!writing)
        writing = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    gaudit_xs_config cfg;
    const char *home = home_dir();
    /* One copy at a time. Asked for while one is written, it is said, so
     * the request is never lost without a word: what was chosen since
     * comes in the next copy. */
    if (g_hash_table_contains(writing, CLOUD_KEY)) {
        if (now) {
            g_autofree char *nid = notification_id("cloud-busy");
            g_autoptr(GNotification) n = g_notification_new(_("A copy to the cloud folder is being written already"));
            g_notification_set_body(n, _("What was chosen since it began comes in the next copy"));
            g_application_send_notification(app, nid, n);
        }
        return;
    }
    if (home == NULL || load_config(&cfg) != 0 || !cfg.cloud[0])
        return;
    /* While the copies are moved between the two ways, or until the move
     * is confirmed, no new copy: it would go to the old place. */
    {
        gaudit_xs_move mv;
        if (gaudit_xs_move_read(home, &mv) == 0) {
            if (now) {
                g_autofree char *nid = notification_id(CLOUD_KEY);
                g_autoptr(GNotification) n = g_notification_new(_("The copies are being moved"));
                g_notification_set_body(n, _("No new copy is written until the move is confirmed in the report"));
                g_application_send_notification(app, nid, n);
            }
            return;
        }
    }
    long long made, written;
    if (gaudit_xs_state_read(home, GAUDIT_XS_CLOUD_STATE, &made, &written) != 0)
        written = 0;
    /* Kept by root, its staging is root's to read: an unfinished copy there
     * is gone on with when the next is due. */
    if (!now && (cfg.cloud_root || !cloud_unfinished(cfg.cloud))
        && !gaudit_xs_cloud_due(cfg.cloud_profile, written, (long long)time(NULL)))
        return;
    g_autofree char *id = notification_id(CLOUD_KEY);
    struct stat st;
    if (lstat(cfg.cloud, &st) != 0 || !S_ISDIR(st.st_mode)) {
        /* The service's folder gone, or a mount that is not there now. */
        g_autoptr(GNotification) n = g_notification_new(_("The copy to the cloud folder failed"));
        /* TRANSLATORS: %s is the cloud folder's path. */
        g_autofree char *body = g_strdup_printf(_("The folder %s is not there"), cfg.cloud);
        g_notification_set_body(n, body);
        g_application_send_notification(app, id, n);
        return;
    }
    Writing *w = g_new0(Writing, 1);
    g_hash_table_insert(writing, g_strdup(CLOUD_KEY), w);
    (void)gaudit_xs_writing_set(CLOUD_KEY, 1);
    w->app = app;
    w->uuid = g_strdup(CLOUD_KEY);
    w->name = g_strdup(cfg.cloud_root ? _("the cloud") : _("the cloud folder"));
    w->cloud = TRUE;
    w->root = cfg.cloud_root;
    w->now = now;
    /* Asked for: how far it has come, each minute, as for a disk. */
    if (now) {
        w->tick = g_timeout_add_seconds(TICK_SECONDS, cloud_tick, w);
        writing_progress_send(w);   /* "Starting…" until the first minute */
    }
    g_application_hold(app);
    /* Kept by root: to the writer, which keeps the container; the pool,
     * its positions and the record are the cloud folder's only. */
    if (cfg.cloud_root) {
        /* With the folders it is made with, so the report can tell
         * whether a copy written now would differ. */
        gaudit_xs_selection(&cfg, w->sel);
        w->folder = g_strdup(cfg.cloud);
        w->copy = gaudit_xs_write_box_start(&cfg, write_done, w);
        return;
    }
    w->folder = g_strdup(cfg.cloud);
    w->copy = gaudit_xs_write_folder_start(&cfg, cfg.cloud, gaudit_xs_cloud_kept(&cfg), write_done, w);
}

/* The timer runs a copy it missed as soon as the computer wakes, just
 * when the backup program catches up on its own: the copy waits a few
 * minutes first, so the backup has the repository (see write.c, where it
 * then waits for the backup to finish). A copy asked for waits for none. */
#define CLOUD_SETTLE_SECONDS (5 * 60)
static guint cloud_settle;

static gboolean cloud_settled(gpointer app)
{
    cloud_settle = 0;
    cloud_copy(app, FALSE);
    g_application_release(app);
    return G_SOURCE_REMOVE;
}

static void on_cloud(G_GNUC_UNUSED GSimpleAction *a, G_GNUC_UNUSED GVariant *param, gpointer app)
{
    if (cloud_settle != 0)
        return;
    g_application_hold(app);
    cloud_settle = g_timeout_add_seconds(CLOUD_SETTLE_SECONDS, cloud_settled, app);
}

/* Asked for in the report: a copy now, the same as the timer's, whether one
 * is due or not. */
static void on_cloud_now(G_GNUC_UNUSED GSimpleAction *a, G_GNUC_UNUSED GVariant *param, gpointer app)
{
    if (cloud_settle != 0) {   /* the timer's copy is this one */
        g_source_remove(cloud_settle);
        cloud_settle = 0;
        g_application_release(app);
    }
    cloud_copy(app, TRUE);
}

/* --- Moving the copies between the two ways to the cloud --------------------------------
 *
 * The plan is the move's state file (extstore.h), written by the user's
 * confirmation; here each copy not moved yet is moved in turn, oldest
 * first, and the file says how far it has come. The old copies are left as
 * they are: they are freed only once the user has confirmed the new ones
 * are at the service. While it goes on, the cloud's mark holds, so the
 * timer writes no copy meanwhile and the report's run icon is gray. */

typedef struct {
    GApplication *app;
    gaudit_xs_move plan;
    gaudit_xs_config cfg;
    GauditXsWriting *copy;
    unsigned at;          /* the copy under way */
    guint tick;
    gboolean stop;
} Mover;

static Mover *mover;

static void move_say(Mover *m, const char *title, const char *body, gboolean low)
{
    g_autofree char *id = notification_id(CLOUD_KEY);
    g_autoptr(GNotification) n = g_notification_new(title);
    if (body != NULL && body[0])
        g_notification_set_body(n, body);
    if (low)
        g_notification_set_priority(n, G_NOTIFICATION_PRIORITY_LOW);
    g_application_send_notification(m->app, id, n);
}

static unsigned move_moved(const Mover *m)
{
    unsigned k = 0;
    for (unsigned i = 0; i < m->plan.n; i++)
        k += m->plan.copies[i].moved != 0;
    return k;
}

/* Each minute: which copy, and how far it has come. */
static gboolean move_tick(gpointer data)
{
    Mover *m = data;
    if (m->copy == NULL)
        return G_SOURCE_CONTINUE;
    guint64 written, total;
    gaudit_xs_write_progress(m->copy, G_MAXUINT64 / 2, &written, &total);
    g_autofree char *so_far = g_format_size(written);
    g_autofree char *of = g_format_size(total);
    /* TRANSLATORS: which copy is moved, as "Copy 2 of 3". */
    g_autofree char *which = g_strdup_printf(_("Copy %u of %u"), move_moved(m) + 1, m->plan.n);
    /* TRANSLATORS: two sizes, as "10.2 GB of about 15.1 GB". */
    g_autofree char *how = total > 0 ? g_strdup_printf(_("%s of about %s"), so_far, of) : g_strdup(so_far);
    g_autofree char *body = g_strjoin(" · ", which, how, NULL);
    move_say(m, _("Moving the copies"), body, TRUE);
    return G_SOURCE_CONTINUE;
}

static void move_end(Mover *m)
{
    if (m->tick != 0)
        g_source_remove(m->tick);
    (void)gaudit_xs_writing_set(CLOUD_KEY, 0);
    g_application_release(m->app);
    g_free(m);
    mover = NULL;
}

static void move_next(Mover *m);

static void move_done(const GauditXsWriteResult *r, gpointer data)
{
    Mover *m = data;
    m->copy = NULL;
    const char *home = home_dir();
    if (r->ok) {
        m->plan.copies[m->at].moved = 1;
        if (home != NULL)
            (void)gaudit_xs_move_write(home, &m->plan);
        move_next(m);
        return;
    }
    m->plan.state = m->stop ? GAUDIT_XS_MOVE_STOPPED : GAUDIT_XS_MOVE_FAILED;
    if (home != NULL)
        (void)gaudit_xs_move_write(home, &m->plan);
    if (m->stop)
        move_say(m, _("The move was stopped"), _("The copies moved so far stay where they are now"), FALSE);
    else
        move_say(m, _("A copy could not be moved"), r->message, FALSE);
    move_end(m);
}

static void move_next(Mover *m)
{
    const char *home = home_dir();
    while (m->at < m->plan.n && m->plan.copies[m->at].moved)
        m->at++;
    if (m->at >= m->plan.n) {
        m->plan.state = GAUDIT_XS_MOVE_MOVED;
        if (home != NULL)
            (void)gaudit_xs_move_write(home, &m->plan);
        move_say(m, _("The copies are moved"),
                 _("Confirm in the report on backups that they are at the service; the old ones are freed then"),
                 FALSE);
        move_end(m);
        return;
    }
    if (m->stop) {
        move_done(&(GauditXsWriteResult){ .ok = FALSE }, m);
        return;
    }
    /* Kept in the cloud folder: as many as are moved there. */
    m->copy = gaudit_xs_move_start(&m->cfg, m->plan.to_root, m->plan.folder, m->plan.copies[m->at].name, m->plan.n,
                                   move_done, m);
}

static void on_move(G_GNUC_UNUSED GSimpleAction *a, G_GNUC_UNUSED GVariant *param, gpointer app)
{
    const char *home = home_dir();
    gaudit_xs_move plan;
    if (mover != NULL || home == NULL || gaudit_xs_move_read(home, &plan) != 0
        || (plan.state != GAUDIT_XS_MOVE_READY && plan.state != GAUDIT_XS_MOVE_STOPPED
            && plan.state != GAUDIT_XS_MOVE_FAILED))
        return;
    /* Not beside a copy being written to the cloud. */
    if ((writing != NULL && g_hash_table_contains(writing, CLOUD_KEY))
        || gaudit_xs_writing_under_way(CLOUD_KEY, GAUDIT_COPIES_PATH)) {
        g_autofree char *nid = notification_id(CLOUD_KEY);
        g_autoptr(GNotification) n = g_notification_new(_("A copy to the cloud is being written"));
        g_notification_set_body(n, _("The move begins once it is done; start it again then"));
        g_application_send_notification(app, nid, n);
        return;
    }
    Mover *m = g_new0(Mover, 1);
    m->app = app;
    m->plan = plan;
    if (load_config(&m->cfg) != 0) {
        g_free(m);
        return;
    }
    mover = m;
    g_application_hold(app);
    (void)gaudit_xs_writing_set(CLOUD_KEY, 1);
    m->plan.state = GAUDIT_XS_MOVE_RUNNING;
    (void)gaudit_xs_move_write(home, &m->plan);
    move_say(m, _("Moving the copies"), _("Starting…"), TRUE);
    m->tick = g_timeout_add_seconds(TICK_SECONDS, move_tick, m);
    move_next(m);
}

static void on_move_stop(G_GNUC_UNUSED GSimpleAction *a, G_GNUC_UNUSED GVariant *param, gpointer app)
{
    (void)app;
    if (mover == NULL)
        return;
    mover->stop = TRUE;
    if (mover->copy != NULL)
        gaudit_xs_write_stop(mover->copy);
}

/* Stopped from outside (logout, a shutdown, kill): the message that says
 * the copy is being written would stay behind, saying something that is
 * no longer true. So each is replaced, sent out before the program ends.
 * The writer sees the connection close, removes the part it was writing
 * and unmounts the disk. A SIGKILL cannot be caught: then the message
 * stays until the disk is plugged in again, which replaces it. */
static gboolean on_stop_signal(gpointer app)
{
    /* A move stopped from outside: to go on with later. */
    if (mover != NULL) {
        const char *home = home_dir();
        mover->plan.state = GAUDIT_XS_MOVE_STOPPED;
        if (home != NULL)
            (void)gaudit_xs_move_write(home, &mover->plan);
        move_say(mover, _("The move was stopped"), _("The copies moved so far stay where they are now"), FALSE);
        (void)gaudit_xs_writing_set(CLOUD_KEY, 0);
    }
    if (writing != NULL) {
        GHashTableIter iter;
        gpointer value;
        g_hash_table_iter_init(&iter, writing);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Writing *w = value;
            g_autofree char *id = notification_id(w->uuid);
            /* Kept by root and written, waiting for the upload: the copy
             * is safe, and root uploads it without the companion. */
            if (w->box_copy != NULL) {
                g_autoptr(GNotification) kept = g_notification_new(_("Root keeps the copy"));
                g_notification_set_body(kept, _("it is not at the service yet; the report says when it is"));
                g_application_send_notification(app, id, kept);
                note_sent(w->uuid, FALSE);
                (void)gaudit_xs_writing_set(w->uuid, 0);
                continue;
            }
            /* TRANSLATORS: %s is the name the user gave the disk. */
            g_autofree char *title = w->cloud && w->root ? g_strdup(_("The copy to the cloud was stopped"))
                                     : w->cloud          ? g_strdup(_("The copy to the cloud folder was stopped"))
                                              : g_strdup_printf(_("The copy to %s was stopped"), w->name);
            g_autoptr(GNotification) n = g_notification_new(title);
            g_notification_set_body(n, w->cloud ? _("It goes on by itself within a day, when the computer is on mains power.")
                                                : _("Plug the disk in again to go on with it."));
            g_application_send_notification(app, id, n);
            note_sent(w->uuid, FALSE);
            /* No longer under way: the report's run button is let go. */
            (void)gaudit_xs_writing_set(w->uuid, 0);
        }
    }
    GDBusConnection *bus = g_application_get_dbus_connection(app);
    if (bus != NULL)
        g_dbus_connection_flush_sync(bus, NULL, NULL);
    g_application_quit(app);
    return G_SOURCE_REMOVE;
}

/* The name the user gave a disk on the setup's list, or NULL. */
static char *setup_disk_name(const char *uuid)
{
    gaudit_xs_config cfg;
    if (load_config(&cfg) != 0)
        return NULL;
    int i = gaudit_xs_find(&cfg, uuid);
    return i >= 0 ? g_strdup(cfg.disks[i].name) : NULL;
}

static void on_cancel_clicked(G_GNUC_UNUSED GtkButton *b, gpointer window)
{
    gtk_window_destroy(GTK_WINDOW(window));
}

/* Not room for two copies on the disk, while another disk has a whole
 * copy: the old copy may go first, if the user says so here. Cancel is
 * the default, since the other removes a copy. What the message carries
 * is only shown; the writer checks its own record again before it removes
 * anything. */
static void on_show_room(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid, *other;
    gint64 made;
    g_variant_get(param, "(&s&sx)", &uuid, &other, &made);
    if (!gaudit_xs_uuid_ok(uuid) || !gaudit_xs_uuid_ok(other))
        return;
    g_autofree char *name = setup_disk_name(uuid);
    g_autofree char *other_name = setup_disk_name(other);
    if (name == NULL)
        return;
    close_window(app, uuid);
    g_autoptr(GDateTime) when = g_date_time_new_from_unix_local(made);
    /* TRANSLATORS: a date in strftime's form, as "28 Nov". */
    g_autofree char *day = when ? g_date_time_format(when, _("%-d %b")) : g_strdup("?");
    const char *other_shown = other_name != NULL ? other_name : _("another disk");

    /* TRANSLATORS: %s is the name the user gave the disk. */
    g_autofree char *title = g_strdup_printf(_("Not room for a new copy on %s"), name);
    /* TRANSLATORS: %1$s is this disk's name, %2$s the other disk's, %3$s
     * the day the other disk's backup was made, as "28 Nov". */
    g_autofree char *text = g_strdup_printf(
        _("There is not room on %1$s for a new copy beside the one already there.\n\n"
          "%2$s has a whole copy of the backup from %3$s. The program can remove the copy on %1$s first, "
          "and then write the new one. Until the new one is finished, the copy on %2$s is the only whole "
          "one.\n\n"
          "You can also choose fewer folders for the copies, or use a larger disk."),
        name, other_shown, day);

    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-page-backup-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), title);
    g_autofree char *escaped = g_markup_escape_text(text, -1);
    adw_status_page_set_description(ADW_STATUS_PAGE(page), escaped);

    GtkWidget *window = adw_application_window_new(GTK_APPLICATION(app));
    GtkWidget *cancel = gtk_button_new_with_mnemonic(_("_Cancel"));
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_cancel_clicked), window);
    GtkWidget *go = gtk_button_new_with_mnemonic(_("_Remove and Write"));
    gtk_widget_add_css_class(go, "destructive-action");
    gtk_actionable_set_action_name(GTK_ACTIONABLE(go), "app.write-first");
    gtk_actionable_set_action_target(GTK_ACTIONABLE(go), "s", uuid);
    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_halign(buttons, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(buttons), cancel);
    gtk_box_append(GTK_BOX(buttons), go);
    adw_status_page_set_child(ADW_STATUS_PAGE(page), buttons);

    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    gtk_window_set_title(GTK_WINDOW(window), title);
    gtk_window_set_default_size(GTK_WINDOW(window), 440, 440);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);
    g_object_set_data_full(G_OBJECT(window), "extstore-uuid", g_strdup(uuid), g_free);
    gtk_window_set_default_widget(GTK_WINDOW(window), cancel);
    /* Opened by the user's click on the message, so it may come forward. */
    gtk_window_present(GTK_WINDOW(window));
}

static void on_write_first(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    start_write(app, g_variant_get_string(param, NULL), GAUDIT_XS_WRITE_FIRST);
}

static void on_write(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    start_write(app, g_variant_get_string(param, NULL), GAUDIT_XS_WRITE_NEW);
}

static void on_resume(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    start_write(app, g_variant_get_string(param, NULL), GAUDIT_XS_WRITE_RESUME);
}

static void on_show(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    g_auto(Insert) in = { 0 };
    if (insert_load(uuid, &in) != 0)
        return;
    close_window(app, uuid);
    insert_peek(&in);

    g_autofree char *title = in.unfinished ? note_title(&in) : insert_title(&in);
    g_autofree char *body = !in.kept ? g_strdup(not_kept_text()) : in.unfinished ? note_body(&in) : insert_body(&in);
    const char *where = in.kept ? _("Only the program opens the disk, and only while it writes a copy. So you can "
                                    "take it out at any time when no copy is being written.")
                                : "";
    g_autofree char *text = where[0] != '\0' ? g_strdup_printf("%s\n\n%s", body, where) : g_strdup(body);

    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-page-backup-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), title);
    /* A status page's description is markup: the mount point comes from
     * the system, so it is escaped and shown as plain text. */
    g_autofree char *escaped = g_markup_escape_text(text, -1);
    adw_status_page_set_description(ADW_STATUS_PAGE(page), escaped);

    /* With an unfinished copy: a new one, or Continue, the default. */
    GtkWidget *fresh = NULL;
    if (in.unfinished) {
        fresh = gtk_button_new_with_mnemonic(_("Write a _New Copy"));
        gtk_actionable_set_action_name(GTK_ACTIONABLE(fresh), "app.write");
        gtk_actionable_set_action_target(GTK_ACTIONABLE(fresh), "s", uuid);
        gtk_widget_set_sensitive(fresh, in.kept);
    }
    GtkWidget *write = gtk_button_new_with_mnemonic(in.unfinished ? _("_Continue") : _("_Write the Copy"));
    gtk_widget_add_css_class(write, "suggested-action");
    gtk_actionable_set_action_name(GTK_ACTIONABLE(write), in.unfinished ? "app.resume" : "app.write");
    gtk_actionable_set_action_target(GTK_ACTIONABLE(write), "s", uuid);
    gtk_widget_set_sensitive(write, in.kept);

    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_halign(buttons, GTK_ALIGN_CENTER);
    if (fresh)
        gtk_box_append(GTK_BOX(buttons), fresh);
    gtk_box_append(GTK_BOX(buttons), write);
    adw_status_page_set_child(ADW_STATUS_PAGE(page), buttons);

    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);

    GtkWidget *window = adw_application_window_new(GTK_APPLICATION(app));
    gtk_window_set_title(GTK_WINDOW(window), title);
    gtk_window_set_default_size(GTK_WINDOW(window), 440, 400);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);
    g_object_set_data_full(G_OBJECT(window), "extstore-uuid", g_strdup(uuid), g_free);
    if (in.kept)
        gtk_window_set_default_widget(GTK_WINDOW(window), write);
    /* Opened by the user's click on the notification, so it may come forward. */
    gtk_window_present(GTK_WINDOW(window));
}


/* Started by the cloud folder's timer: the first activation is the
 * program's own start, which opens no window. */
static gboolean cloud_start;

/* Started from the app grid: say what this is and where it is set up. */
static void on_activate(GApplication *app, G_GNUC_UNUSED gpointer unused)
{
    if (cloud_start) {
        cloud_start = FALSE;
        return;
    }
    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-page-backup-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), _("Secondary Copies"));
    adw_status_page_set_description(ADW_STATUS_PAGE(page),
        _("When one of your external disks for secondary copies is plugged in, the program offers to write a copy "
          "to it, and it writes the copies to a cloud folder on a schedule. They are set up in gAudit, under "
          "Backup."));
    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    GtkWidget *window = adw_application_window_new(GTK_APPLICATION(app));
    gtk_window_set_default_size(GTK_WINDOW(window), 440, 360);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);
    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char *argv[])
{
    companion_init(argv);
    if (argc == 3 && strcmp(argv[1], "inserted") == 0)
        return run_inserted(argv[2]);
    if (argc == 3 && strcmp(argv[1], "removed") == 0)
        return run_removed(argv[2]);

    g_set_application_name(_("Secondary Copies"));
    g_autoptr(AdwApplication) app = adw_application_new(COPIES_ID, G_APPLICATION_DEFAULT_FLAGS);
    /* gAudit's own icons, compiled in, as in the GUI: under gAudit's
     * resource path, not one made from this app's id. */
    g_application_set_resource_base_path(G_APPLICATION(app), "/io/github/jeblad/gaudit");
    const GActionEntry entries[] = {
        { "show", on_show, "s", NULL, NULL, { 0 } },
        { "show-writing", on_show_writing, "s", NULL, NULL, { 0 } },
        { "write", on_write, "s", NULL, NULL, { 0 } },
        { "resume", on_resume, "s", NULL, NULL, { 0 } },
        { "removed", on_removed, "s", NULL, NULL, { 0 } },
        { "show-room", on_show_room, "(ssx)", NULL, NULL, { 0 } },
        { "write-first", on_write_first, "s", NULL, NULL, { 0 } },
        { "cloud", on_cloud, NULL, NULL, NULL, { 0 } },
        { "cloud-now", on_cloud_now, NULL, NULL, NULL, { 0 } },
        { "move", on_move, NULL, NULL, NULL, { 0 } },
        { "move-stop", on_move_stop, NULL, NULL, NULL, { 0 } },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_unix_signal_add(SIGTERM, on_stop_signal, app);
    g_unix_signal_add(SIGINT, on_stop_signal, app);
    g_unix_signal_add(SIGHUP, on_stop_signal, app);
    g_application_set_inactivity_timeout(G_APPLICATION(app), 10000);
    if (argc == 2 && strcmp(argv[1], "cloud") == 0) {
        g_autoptr(GError) error = NULL;
        if (!g_application_register(G_APPLICATION(app), NULL, &error)) {
            fprintf(stderr, "gaudit-copies: %s\n", error->message);
            return 1;
        }
        /* The program runs already: it writes the copy, at its own
         * priority, not this unit's. */
        if (g_application_get_is_remote(G_APPLICATION(app))) {
            g_action_group_activate_action(G_ACTION_GROUP(app), "cloud", NULL);
            g_dbus_connection_flush_sync(g_application_get_dbus_connection(G_APPLICATION(app)), NULL, NULL);
            return 0;
        }
        cloud_start = TRUE;
        g_action_group_activate_action(G_ACTION_GROUP(app), "cloud", NULL);
        char *args[] = { argv[0], NULL };
        return g_application_run(G_APPLICATION(app), 1, args);
    }
    return g_application_run(G_APPLICATION(app), argc, argv);
}
