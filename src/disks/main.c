/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-disks: the companion for a disk put in. It offers a copy to an external disk
 * when one of the user's registered disks is put in (see AGENTS.md, "A secondary copy on external disks").
 *
 *   gaudit-disks inserted <UUID>
 *       started by the user unit bound to that disk's device unit: asks
 *       gaudit-xs-writer what is on the disk, sends one notification and
 *       exits, so nothing runs while the question waits. The disk is never
 *       mounted for the account: it is protected (xs-set.h), and the writer
 *       mounts it only while it writes. A disk that is not protected gets
 *       no copy, and the notification says so.
 *   gaudit-disks removed <UUID>
 *       run by the same unit as it stops, when the disk is taken out: a
 *       message that held only while the disk was in is taken away.
 *   gaudit-disks --gapplication-service
 *       started by GNOME over D-Bus when the notification or one of its
 *       buttons is clicked: the actions show, eject and write.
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
#include "extstore.h"
#include "scan.h"
#include "scan-run.h"
#include "holders.h"
#include "gaudit-environ.h"
#include "write.h"

#define EXTSTORE_ID GAUDIT_APP_ID ".Disks"
#define MOUNT_WAIT_SECONDS 30
#define CONFIG_MAX (64 * 1024)
#define MOUNTINFO_MAX (1024 * 1024)

/* --- The setup file ------------------------------------------------------- */

/* The home folder from the password database, never $HOME. */
static const char *home_dir(void)
{
    const struct passwd *pw = getpwuid(getuid());
    return pw && pw->pw_dir ? pw->pw_dir : NULL;
}

/* Reads the user's setup file: a regular file of the user's own, opened
 * without following a link. 0 when read and valid. */
static int load_config(gaudit_xs_config *cfg)
{
    const char *home = home_dir();
    char path[PATH_MAX];
    if (!home || gaudit_xs_config_path(home, path, sizeof path) < 0)
        return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        st.st_size > CONFIG_MAX) {
        close(fd);
        return -1;
    }
    char *text = malloc(CONFIG_MAX + 1);
    size_t len = 0;
    ssize_t n;
    while (text && len <= CONFIG_MAX &&
           (n = read(fd, text + len, CONFIG_MAX + 1 - len)) > 0)
        len += (size_t)n;
    close(fd);
    unsigned bad;
    int rc = (text && len <= CONFIG_MAX) ? gaudit_xs_parse(text, len, cfg, &bad) : -1;
    if (rc != 0 && text)
        fprintf(stderr, "gaudit-disks: %s is not valid (line %u)\n", path, bad);
    free(text);
    return rc;
}

/* --- Where the disk is mounted --------------------------------------------- */

/* Reads a file in /proc to its end: such files say 0 for their size. */
static char *read_proc(const char *path, size_t max)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    size_t cap = 64 * 1024, len = 0;
    char *buf = malloc(cap + 1);
    ssize_t n;
    while (buf) {
        if (len == cap) {
            if (cap >= max) {
                free(buf);
                buf = NULL;
                break;
            }
            cap *= 2;
            char *more = realloc(buf, cap + 1);
            if (!more) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = more;
        }
        n = read(fd, buf + len, cap - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        len += (size_t)n;
    }
    close(fd);
    if (buf)
        buf[len] = '\0';
    return buf;
}

/* Undoes the octal escapes mountinfo uses (\040 for a space) in place. */
static void unescape_octal(char *s)
{
    char *w = s;
    for (char *r = s; *r; r++) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '3' && r[2] >= '0' && r[2] <= '7' &&
            r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 3;
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
}

/* Where the filesystem with this UUID is mounted now, by the device its
 * /dev/disk/by-uuid link leads to, never by a label. 0 when found. */
static int mounted_at(const char *uuid, char *out, size_t size)
{
    char link[128], dev[PATH_MAX];
    snprintf(link, sizeof link, "/dev/disk/by-uuid/%s", uuid);
    if (!realpath(link, dev))
        return -1;
    char *info = read_proc("/proc/self/mountinfo", MOUNTINFO_MAX);
    if (!info)
        return -1;
    int found = -1;
    char *save = NULL;
    for (char *line = strtok_r(info, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        /* id parent major:minor root mountpoint options [optional...] - fstype source super */
        char *sep = strstr(line, " - ");
        if (!sep)
            continue;
        *sep = '\0';
        char *after = sep + 3;
        char *fields[6] = { 0 };
        char *fs = NULL;
        int i = 0;
        for (char *f = strtok_r(line, " ", &fs); f && i < 6; f = strtok_r(NULL, " ", &fs))
            fields[i++] = f;
        char *as = NULL;
        char *fstype = strtok_r(after, " ", &as);
        char *source = fstype ? strtok_r(NULL, " ", &as) : NULL;
        if (i < 5 || !source)
            continue;
        unescape_octal(source);
        if (strcmp(source, dev) != 0)
            continue;
        unescape_octal(fields[4]);
        if (strlen(fields[4]) >= size)
            continue;
        memcpy(out, fields[4], strlen(fields[4]) + 1);
        found = 0;
        break;
    }
    free(info);
    return found;
}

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
             "Secondary Copies.");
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

/* A scan is due: not an exception, and not scanned in full within the
 * limit. */
static gboolean scan_due(const char *uuid, int again)
{
    const char *home = home_dir();
    if (home == NULL || again < 0 || gaudit_disks_excepted(home, uuid))
        return FALSE;
    /* How soon is the disk's own, when one was chosen for it. */
    again = gaudit_av_again_for(home, uuid, again);
    gint64 last = gaudit_disks_scanned(home, uuid);
    return last <= 0 || g_get_real_time() / G_USEC_PER_SEC - last >= gaudit_av_again_seconds(again);
}

static char *scan_notification_id(const char *uuid)
{
    return g_strconcat("scan-", uuid, NULL);
}

static char *notification_id(const char *uuid)
{
    return g_strconcat("extstore-", uuid, NULL);
}

/* --- What a message says once the disk is taken out ------------------------ */

/* A message about a disk that only holds while it is plugged in (a copy
 * offered, "it can be taken out") is taken away when the disk is: the
 * disk's unit stops then, and runs "gaudit-disks removed". One that says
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
static void close_window(GApplication *app, const char *uuid);

/* The disk was taken out. While a copy is written, the copy's own end says
 * what happened. */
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

/* --- gaudit-disks removed <UUID> ------------------------------------------- */

/* From the disk's unit as it stops. Sent to the program if it runs, which
 * knows whether a copy is being written; otherwise done here. */
static int run_removed(const char *uuid)
{
    if (!gaudit_xs_uuid_ok(uuid))
        return 0;
    g_autoptr(GApplication) app = g_application_new(EXTSTORE_ID, G_APPLICATION_DEFAULT_FLAGS);
    const GActionEntry entries[] = { { "removed", on_removed, "s", NULL, NULL, { 0 } } };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_autoptr(GError) error = NULL;
    if (!g_application_register(app, NULL, &error)) {
        fprintf(stderr, "gaudit-disks: %s\n", error->message);
        return 1;
    }
    g_action_group_activate_action(G_ACTION_GROUP(app), "removed", g_variant_new_string(uuid));
    g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
    return 0;
}

/* --- gaudit-disks inserted <UUID> ------------------------------------------ */

static int run_inserted(const char *uuid)
{
    g_auto(Insert) in = { 0 };
    if (insert_load(uuid, &in) != 0)
        return 0;   /* not one of the user's disks, or no setup: nothing to offer */
    insert_peek(&in);

    g_autoptr(GApplication) app = g_application_new(EXTSTORE_ID, G_APPLICATION_DEFAULT_FLAGS);
    g_autoptr(GError) error = NULL;
    if (!g_application_register(app, NULL, &error)) {
        fprintf(stderr, "gaudit-disks: %s\n", error->message);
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

/* --- gaudit-disks mounted --again <limit> ----------------------------------- */

/* What the user calls a disk in the report, else its volume name, else
 * otherwise. */
static char *called(const GauditDisk *d, const char *otherwise)
{
    const char *home = home_dir();
    gaudit_av_known known[GAUDIT_AV_DISKS_MAX];
    unsigned n = home != NULL ? gaudit_av_known_disks(home, known, GAUDIT_AV_DISKS_MAX) : 0;
    for (unsigned i = 0; i < n; i++)
        if (g_ascii_strcasecmp(known[i].uuid, d->uuid) == 0 && known[i].name[0] != '\0')
            return g_strdup(known[i].name);
    return g_strdup(d->label[0] != '\0' ? d->label : otherwise);
}

/* Started by the path unit for scanning disks put in: not once per change,
 * and sometimes before the mount, so it waits for a removable disk to be
 * mounted and asks about each that is due, once per mount; a disk
 * registered for copies is left to its own unit, which asks about both. */
static int run_mounted(const char *again_id)
{
    int again = gaudit_av_again_from_id(again_id);
    const char *home = home_dir();
    if (again < 0 || home == NULL)
        return 0;
    gaudit_xs_config cfg;
    gboolean have_cfg = load_config(&cfg) == 0;
    g_autoptr(GApplication) app = NULL;
    for (int i = 0; i < MOUNT_WAIT_SECONDS; i++) {
        GauditDisk disks[16];
        guint n = gaudit_disks_removable(disks, G_N_ELEMENTS(disks));
        guint asked = 0;
        for (guint k = 0; k < n; k++) {
            const GauditDisk *d = &disks[k];
            /* The volume name it has now (or its size), read here, where
             * it is mounted: kept where the disk is known already, never
             * added. */
            if (d->label[0] != '\0' && gaudit_av_label_ok(d->label)) {
                (void)gaudit_av_except_rename(home, d->uuid, d->label);
                (void)gaudit_av_known_set(home, d->uuid, d->label, NULL, 0);
                (void)gaudit_disks_note_rename(home, d->uuid, d->label);
            }
            if ((have_cfg && gaudit_xs_find(&cfg, d->uuid) >= 0) || gaudit_disks_asked(home, d)
                || !scan_due(d->uuid, again))
                continue;
            if (app == NULL) {
                app = g_application_new(EXTSTORE_ID, G_APPLICATION_DEFAULT_FLAGS);
                if (!g_application_register(app, NULL, NULL))
                    return 1;
            }
            g_autofree char *name = called(d, _("A disk"));
            /* TRANSLATORS: %s is the disk's name, or "A disk". */
            g_autofree char *title = g_strdup_printf(_("%s is plugged in"), name);
            g_autoptr(GNotification) note = g_notification_new(title);
            g_notification_set_body(note, _("Scan it for viruses?"));
            g_notification_set_default_action_and_target(note, "app.show-scan", "s", d->uuid);
            g_notification_add_button_with_target(note, _("Eject"), "app.eject", "s", d->uuid);
            g_notification_add_button_with_target(note, _("Scan"), "app.scan", "s", d->uuid);
            g_autofree char *id = scan_notification_id(d->uuid);
            g_application_send_notification(app, id, note);
            gaudit_disks_note_asked(home, d);
            asked++;
        }
        if (asked > 0)
            break;
        sleep(1);
    }
    if (app != NULL)
        g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
    return 0;
}

/* --- Started over D-Bus ------------------------------------------------------ */

static void close_window(GApplication *app, const char *uuid)
{
    GList *windows = gtk_application_get_windows(GTK_APPLICATION(app));
    for (GList *l = windows; l; l = l->next) {
        const char *for_uuid = g_object_get_data(l->data, "extstore-uuid");
        if (for_uuid && strcmp(for_uuid, uuid) == 0) {
            gtk_window_destroy(l->data);
            return;
        }
    }
}

/* Eject: unmount the disk and power it off, as Files does, through GIO
 * (udisks), so it can be taken out safely. Not writing needs no button:
 * the notification is closed with its own cross. */
typedef struct {
    GApplication *app;
    char *uuid;
    char *name;
    char *mount;
    gboolean eject;   /* ejected, or only unmounted: asked once, before, never after */
} Eject;

/* The program as the user knows it: what its menu entry is called. */
static char *program_title(const char *name)
{
    if (name[0] == '\0')
        /* TRANSLATORS: in "It is in use by %s", where a shell is. */
        return g_strdup(_("a terminal"));
    GList *apps = g_app_info_get_all();
    char *title = NULL;
    for (GList *a = apps; a != NULL && title == NULL; a = a->next) {
        const char *exe = g_app_info_get_executable(a->data);
        g_autofree char *base = exe != NULL ? g_path_get_basename(exe) : NULL;
        if (g_strcmp0(base, name) == 0 && g_app_info_should_show(a->data))
            title = g_strdup(g_app_info_get_display_name(a->data));
    }
    g_list_free_full(apps, g_object_unref);
    return title != NULL ? title : g_strdup(name);
}

/* Why a disk could not be ejected: most often a program that uses it. */
static char *not_ejected_text(const char *mount, const GError *error)
{
    g_autoptr(GPtrArray) names = gaudit_disks_holders("/proc", mount, 3);
    if (names->len > 0) {
        g_autoptr(GString) who = g_string_new(NULL);
        for (guint i = 0; i < names->len; i++) {
            g_autofree char *t = program_title(g_ptr_array_index(names, i));
            g_string_append_printf(who, "%s%s", i > 0 ? ", " : "", t);
        }
        /* TRANSLATORS: %s is one or more programs, as "Files, a terminal". */
        return g_strdup_printf(_("It is in use by %s. Close the window, or leave the disk's folder there, and try "
                                 "again."), who->str);
    }
    if (error == NULL || g_error_matches(error, G_IO_ERROR, G_IO_ERROR_BUSY))
        return g_strdup(_("A program is using it, such as a file window or a terminal in one of its folders. Close "
                          "it and try again."));
    return g_strdup(error->message);
}

static void eject_done(GObject *source, GAsyncResult *res, gpointer data)
{
    Eject *e = data;
    g_autoptr(GError) error = NULL;
    gboolean ok = e->eject
                      ? g_mount_eject_with_operation_finish(G_MOUNT(source), res, &error)
                      : g_mount_unmount_with_operation_finish(G_MOUNT(source), res, &error);
    g_autofree char *id = notification_id(e->uuid);
    g_autofree char *title = ok
        /* TRANSLATORS: %s is the name the user gave the disk. */
        ? g_strdup_printf(_("%s can be taken out"), e->name)
        : g_strdup_printf(_("%s could not be ejected"), e->name);
    g_autoptr(GNotification) n = g_notification_new(title);
    if (!ok) {
        g_autofree char *why = not_ejected_text(e->mount, error);
        g_notification_set_body(n, why);
        g_notification_add_button_with_target(n, _("Eject"), "app.eject", "s", e->uuid);
    }
    g_application_send_notification(e->app, id, n);
    note_sent(e->uuid, ok);
    g_application_release(e->app);
    g_free(e->uuid);
    g_free(e->name);
    g_free(e->mount);
    g_free(e);
}

static void eject_uuid(GApplication *app, const char *uuid);
/* While the disk is scanned: the scan stopped, and the disk ejected once
 * it has, so it is not busy. TRUE when that is so. */
static gboolean eject_after_scan(const char *uuid);

static void on_eject(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    if (!gaudit_xs_uuid_ok(uuid))
        return;
    eject_uuid(app, uuid);
}

static void eject_uuid(GApplication *app, const char *uuid)
{
    /* Not while a copy is written to it: what says so stays. */
    if (writing != NULL && g_hash_table_contains(writing, uuid))
        return;
    if (eject_after_scan(uuid))
        return;
    /* Any disk, by its UUID: one registered for copies by its name there,
     * any other by what the user calls it, or its own label. */
    g_auto(Insert) in = { 0 };
    gboolean registered = insert_load(uuid, &in) == 0;
    char mount_path[PATH_MAX];
    g_autofree char *name = registered ? g_strdup(in.cfg.disks[in.index].name) : NULL;
    if (name == NULL) {
        GauditDisk disks[16];
        guint n = gaudit_disks_removable(disks, G_N_ELEMENTS(disks));
        for (guint k = 0; k < n && name == NULL; k++)
            if (strcmp(disks[k].uuid, uuid) == 0)
                name = called(&disks[k], _("The disk"));
    }
    g_autofree char *id = notification_id(uuid);
    g_autofree char *sid = scan_notification_id(uuid);
    g_application_withdraw_notification(app, id);
    g_application_withdraw_notification(app, sid);
    close_window(app, uuid);
    /* A protected disk is mounted only while the writer writes to it. */
    if (registered && in.kept) {
        /* TRANSLATORS: %s is the name the user gave the disk. */
        g_autofree char *title = g_strdup_printf(_("%s can be taken out"), name);
        g_autoptr(GNotification) n = g_notification_new(title);
        g_application_send_notification(app, id, n);
        note_sent(uuid, TRUE);
        return;
    }
    if (name == NULL || mounted_at(uuid, mount_path, sizeof mount_path) != 0)
        return;
    g_autoptr(GFile) root = g_file_new_for_path(mount_path);
    g_autoptr(GError) error = NULL;
    g_autoptr(GMount) mount = g_file_find_enclosing_mount(root, NULL, &error);
    if (!mount) {
        g_autoptr(GNotification) n = g_notification_new(_("The disk could not be ejected"));
        g_notification_set_body(n, error->message);
        g_application_send_notification(app, id, n);
        note_sent(uuid, FALSE);
        return;
    }
    Eject *e = g_new0(Eject, 1);
    e->app = app;
    e->uuid = g_strdup(uuid);
    e->name = g_strdup(name);
    e->mount = g_strdup(mount_path);
    e->eject = g_mount_can_eject(mount);
    g_application_hold(app);
    if (e->eject)
        g_mount_eject_with_operation(mount, G_MOUNT_UNMOUNT_NONE, NULL, NULL, eject_done, e);
    else
        g_mount_unmount_with_operation(mount, G_MOUNT_UNMOUNT_NONE, NULL, NULL, eject_done, e);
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
    GtkWidget *page;              /* weak: the window's, while it is open */
} Writing;

static const char *keep_in_text(void)
{
    return _("Do not take it out until the program says it is done.");
}

/* The window's text: how far it has come, and that the disk stays in. */
static void writing_page_fill(Writing *w)
{
    if (w->page == NULL)
        return;
    g_autofree char *text = g_strdup_printf("%s\n\n%s", w->progress != NULL ? w->progress : _("Starting…"),
                                            keep_in_text());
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
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-backup-symbolic");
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
    g_notification_set_body(n, w->progress);
    g_notification_set_priority(n, G_NOTIFICATION_PRIORITY_LOW);
    g_notification_set_default_action_and_target(n, "app.show-writing", "s", w->uuid);
    g_application_send_notification(w->app, id, n);
    note_sent(w->uuid, FALSE);
}

/* Each minute the message says how far the copy has come, and about how
 * long is left at the speed of the last minutes: a stick is often fast at
 * first and slow after that. It is replaced, at low priority, so it stays
 * in the list without popping up again. */
static gboolean write_tick(gpointer data)
{
    Writing *w = data;
    unsigned long long sectors = 0;
    unsigned under_way;
    guint64 written, total;
    if (gaudit_av_written(w->uuid, &sectors, &under_way) != 0 || sectors < w->sectors)
        return G_SOURCE_CONTINUE;
    gaudit_xs_write_progress(w->copy, (sectors - w->sectors) * 512, &written, &total);
    /* Nothing is written while what is on the disk is checked, which can
     * take minutes: said once, instead of a count that stands still. */
    GauditXsChecking checking = gaudit_xs_write_checking(w->copy);
    if (checking != GAUDIT_XS_CHECKING_NONE && (written == 0 || checking == GAUDIT_XS_CHECKING_FINISHED)) {
        const char *text = checking == GAUDIT_XS_CHECKING_RESUMED ? _("Checking what is written already…")
                                                                  : _("Checking the copy on the disk…");
        if (g_strcmp0(w->progress, text) != 0) {
            g_free(w->progress);
            w->progress = g_strdup(text);
            writing_progress_send(w);
        }
        return G_SOURCE_CONTINUE;
    }
    if (written == 0)
        return G_SOURCE_CONTINUE;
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
    return G_SOURCE_CONTINUE;
}

static void write_done(const GauditXsWriteResult *r, gpointer data)
{
    Writing *w = data;
    g_source_remove(w->tick);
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
    if (r->ok && r->already) {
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
    if (r->ok)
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
    long long made0, written0;
    if (r->ok && home != NULL &&
        (!r->already || gaudit_xs_state_read(home, w->uuid, &made0, &written0) != 0))
        gaudit_xs_state_write(home, w->uuid, r->made, (long long)time(NULL));
    /* An open window says how it ended. */
    if (w->page != NULL) {
        adw_status_page_set_title(ADW_STATUS_PAGE(w->page), title);
        g_autofree char *escaped = g_markup_escape_text(body, -1);
        adw_status_page_set_description(ADW_STATUS_PAGE(w->page), escaped);
        g_object_remove_weak_pointer(G_OBJECT(w->page), (gpointer *)&w->page);
    }
    g_hash_table_remove(writing, w->uuid);
    g_application_release(w->app);
    g_free(w->uuid);
    g_free(w->name);
    g_free(w->progress);
    g_free(w);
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
    w->app = app;
    w->uuid = g_strdup(uuid);
    w->name = g_strdup(name);
    g_application_hold(app);
    unsigned under_way;
    (void)gaudit_av_written(uuid, &w->sectors, &under_way);
    w->copy = gaudit_xs_write_start(&in.cfg, uuid, mode, write_done, w);
    w->tick = g_timeout_add_seconds(TICK_SECONDS, write_tick, w);
}

/* Stopped from outside (logout, a shutdown, kill): the message that says
 * the copy is being written would stay behind, saying something that is
 * no longer true. So each is replaced, sent out before the program ends.
 * The writer sees the connection close, removes the part it was writing
 * and unmounts the disk. A SIGKILL cannot be caught: then the message
 * stays until the disk is plugged in again, which replaces it. */
static gboolean on_stop_signal(gpointer app)
{
    if (writing != NULL) {
        GHashTableIter iter;
        gpointer value;
        g_hash_table_iter_init(&iter, writing);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Writing *w = value;
            g_autofree char *id = notification_id(w->uuid);
            /* TRANSLATORS: %s is the name the user gave the disk. */
            g_autofree char *title = g_strdup_printf(_("The copy to %s was stopped"), w->name);
            g_autoptr(GNotification) n = g_notification_new(title);
            g_notification_set_body(n, _("Plug the disk in again to go on with it."));
            g_application_send_notification(app, id, n);
            note_sent(w->uuid, FALSE);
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
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-backup-symbolic");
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

/* --- Scanning a disk ---------------------------------------------------------
 *
 * One scan at a time per disk. A disk due a copy too gets it only once the
 * scan is done and found nothing; once something is found, nothing more is
 * done with the disk. */

static void eject_uuid(GApplication *app, const char *uuid);

typedef struct {
    GApplication *app;
    char *uuid;
    char *name;
    gboolean write_after;
    gboolean eject_after;
    GauditDisksScan *scan;
} Scanning;

static GHashTable *scanning;   /* uuid -> Scanning */

/* A disk's name for what is said: its name for copies, else what the user
 * calls it, else its label. */
static char *disk_name(const char *uuid, char *mount, size_t size)
{
    g_auto(Insert) in = { 0 };
    if (insert_load(uuid, &in) == 0) {
        if (in.mounted)
            g_strlcpy(mount, in.mount, size);
        else
            mount[0] = '\0';
        return g_strdup(in.cfg.disks[in.index].name);
    }
    GauditDisk disks[16];
    guint n = gaudit_disks_removable(disks, G_N_ELEMENTS(disks));
    for (guint k = 0; k < n; k++)
        if (strcmp(disks[k].uuid, uuid) == 0) {
            g_strlcpy(mount, disks[k].mount, size);
            return called(&disks[k], _("The disk"));
        }
    mount[0] = '\0';
    return NULL;
}

/* Its volume name (or its size), for the notes; NULL when not mounted. */
static char *disk_volume(const char *uuid)
{
    GauditDisk disks[16];
    guint n = gaudit_disks_removable(disks, G_N_ELEMENTS(disks));
    for (guint k = 0; k < n; k++)
        if (strcmp(disks[k].uuid, uuid) == 0)
            return g_strdup(disks[k].label);
    return NULL;
}

static void scanning_free(Scanning *w)
{
    g_free(w->uuid);
    g_free(w->name);
    g_free(w);
}

static void scan_finished(const GauditDisksScanResult *r, gpointer data)
{
    Scanning *w = data;
    g_autofree char *sid = scan_notification_id(w->uuid);
    g_autofree char *title = NULL;
    g_autofree char *body = NULL;
    gboolean eject_button = FALSE;
    if (r->halted && r->finding != NULL) {
        /* "<signature>\t<path>" */
        g_auto(GStrv) parts = g_strsplit(r->finding, "\t", 2);
        /* TRANSLATORS: %s is the disk's name. */
        title = g_strdup_printf(_("ClamAV found a harmful file on %s"), w->name);
        /* TRANSLATORS: the first %s is the signature's name, the second where the file is on the disk. */
        body = g_strdup_printf(_("%s in %s. Nothing more is done with the disk."), parts[0],
                               parts[1] != NULL ? parts[1] : "");
        eject_button = TRUE;
    } else if (r->complete && r->found > 0) {
        title = g_strdup_printf(_("ClamAV found a harmful file on %s"), w->name);
        body = g_strdup(_("Found before this scan resumed. Nothing more is done with the disk."));
        eject_button = TRUE;
    } else if (r->complete) {
        title = g_strdup_printf(_("%s was scanned"), w->name);
        body = g_strdup(_("Nothing was found."));
    } else if (r->stopped) {
        title = g_strdup_printf(_("The scan of %s was stopped"), w->name);
        body = g_strdup(_("It goes on from there the next time the disk is plugged in."));
    } else {
        title = g_strdup_printf(_("The scan of %s failed"), w->name);
        body = g_strdup(r->message != NULL ? r->message : "");
    }
    g_autoptr(GNotification) n = g_notification_new(title);
    g_notification_set_body(n, body);
    if (eject_button)
        g_notification_add_button_with_target(n, _("Eject"), "app.eject", "s", w->uuid);
    g_application_send_notification(w->app, sid, n);
    gboolean clean = r->complete && r->found == 0;
    GApplication *app = w->app;
    g_autofree char *uuid = g_strdup(w->uuid);
    gboolean write_after = w->write_after && clean;
    gboolean eject_after = w->eject_after;
    g_hash_table_remove(scanning, w->uuid);
    g_application_release(app);
    if (write_after)
        start_write(app, uuid, GAUDIT_XS_WRITE_NEW);
    if (eject_after)
        eject_uuid(app, uuid);
}

static void start_scan(GApplication *app, const char *uuid, gboolean write_after, gboolean by_hand)
{
    g_autofree char *sid = scan_notification_id(uuid);
    g_autofree char *id = notification_id(uuid);
    g_application_withdraw_notification(app, sid);
    g_application_withdraw_notification(app, id);
    close_window(app, uuid);
    if (scanning == NULL)
        scanning = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, (GDestroyNotify)scanning_free);
    if (g_hash_table_contains(scanning, uuid))
        return;
    char mount[PATH_MAX];
    g_autofree char *name = disk_name(uuid, mount, sizeof mount);
    const char *home = home_dir();
    if (name == NULL || mount[0] == '\0' || home == NULL) {
        g_autoptr(GNotification) n = g_notification_new(_("The disk was not scanned"));
        g_notification_set_body(n, _("The disk is not mounted."));
        g_application_send_notification(app, sid, n);
        return;
    }
    Scanning *w = g_new0(Scanning, 1);
    w->app = app;
    w->uuid = g_strdup(uuid);
    w->name = g_strdup(name);
    w->write_after = write_after;
    g_hash_table_insert(scanning, w->uuid, w);
    /* TRANSLATORS: %s is the disk's name. */
    g_autofree char *title = g_strdup_printf(_("Scanning %s"), name);
    g_autoptr(GNotification) n = g_notification_new(title);
    g_notification_set_body(n, _("You can use the disk meanwhile. Ejecting it stops the scan."));
    g_notification_add_button_with_target(n, _("Stop"), "app.stop-scan", "s", uuid);
    g_notification_add_button_with_target(n, _("Eject"), "app.eject", "s", uuid);
    g_application_send_notification(app, sid, n);
    g_application_hold(app);
    g_autofree char *volume = disk_volume(uuid);
    w->scan = gaudit_disks_scan_start(home, uuid, volume, mount, by_hand, scan_finished, w);
}

static void on_scan(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    if (gaudit_xs_uuid_ok(uuid))
        start_scan(app, uuid, FALSE, FALSE);
}

static void on_scan_write(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    if (gaudit_xs_uuid_ok(uuid))
        start_scan(app, uuid, TRUE, FALSE);
}

/* Scan Now on Antivirus' page: the same scan, noted as started by hand.
 * */
static void on_scan_by_hand(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    if (gaudit_xs_uuid_ok(uuid))
        start_scan(app, uuid, FALSE, TRUE);
}

static gboolean eject_after_scan(const char *uuid)
{
    Scanning *w = scanning != NULL ? g_hash_table_lookup(scanning, uuid) : NULL;
    if (w == NULL || w->eject_after)
        return FALSE;
    w->eject_after = TRUE;
    if (w->scan != NULL)
        gaudit_disks_scan_stop(w->scan);
    return TRUE;
}

static void on_stop_scan(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, G_GNUC_UNUSED gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    Scanning *w = scanning != NULL ? g_hash_table_lookup(scanning, uuid) : NULL;
    if (w != NULL && w->scan != NULL)
        gaudit_disks_scan_stop(w->scan);
}

/* The window for a disk asked about a scan only. */
static void on_show_scan(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    if (!gaudit_xs_uuid_ok(uuid))
        return;
    GauditDisk disks[16];
    guint n = gaudit_disks_removable(disks, G_N_ELEMENTS(disks));
    const GauditDisk *d = NULL;
    for (guint k = 0; k < n && d == NULL; k++)
        if (strcmp(disks[k].uuid, uuid) == 0)
            d = &disks[k];
    close_window(app, uuid);
    if (d == NULL)
        return;
    g_autofree char *name = called(d, _("A disk"));
    g_autofree char *title = g_strdup_printf(_("%s is plugged in"), name);
    /* TRANSLATORS: %s is where the disk is mounted. */
    g_autofree char *where = g_strdup_printf(_("Mounted at %s."), d->mount);
    g_autofree char *text = g_strdup_printf(
        "%s\n\n%s", _("A disk that has been elsewhere may have more on it than you put there. The scan runs at the "
                       "lowest priority, so you can use the disk meanwhile, and stops when you eject it."),
        where);
    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-status-unknown-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), title);
    g_autofree char *escaped = g_markup_escape_text(text, -1);
    adw_status_page_set_description(ADW_STATUS_PAGE(page), escaped);
    GtkWidget *eject = gtk_button_new_with_mnemonic(_("_Eject"));
    gtk_actionable_set_action_name(GTK_ACTIONABLE(eject), "app.eject");
    gtk_actionable_set_action_target(GTK_ACTIONABLE(eject), "s", uuid);
    GtkWidget *scan = gtk_button_new_with_mnemonic(_("_Scan"));
    gtk_widget_add_css_class(scan, "suggested-action");
    gtk_actionable_set_action_name(GTK_ACTIONABLE(scan), "app.scan");
    gtk_actionable_set_action_target(GTK_ACTIONABLE(scan), "s", uuid);
    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_halign(buttons, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(buttons), eject);
    gtk_box_append(GTK_BOX(buttons), scan);
    adw_status_page_set_child(ADW_STATUS_PAGE(page), buttons);
    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    GtkWidget *window = adw_application_window_new(GTK_APPLICATION(app));
    gtk_window_set_title(GTK_WINDOW(window), title);
    gtk_window_set_default_size(GTK_WINDOW(window), 440, 400);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);
    g_object_set_data_full(G_OBJECT(window), "extstore-uuid", g_strdup(uuid), g_free);
    gtk_window_set_default_widget(GTK_WINDOW(window), scan);
    gtk_window_present(GTK_WINDOW(window));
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
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-backup-symbolic");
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

/* Started from the app grid: say what this is and where it is set up. */
static void on_activate(GApplication *app, G_GNUC_UNUSED gpointer unused)
{
    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-backup-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), _("Copies to External Disks"));
    adw_status_page_set_description(ADW_STATUS_PAGE(page),
        _("When one of your external disks is plugged in, the program offers to write a copy to it. "
          "The disks are set up in gAudit, under Backup."));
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
    /* As the GUI: no code from the caller's environment. */
    gaudit_environ_clean(argv);
    setlocale(LC_ALL, "");
    bindtextdomain(GETTEXT_PACKAGE, GAUDIT_LOCALEDIR);
    bind_textdomain_codeset(GETTEXT_PACKAGE, "UTF-8");
    textdomain(GETTEXT_PACKAGE);

    if (argc == 3 && strcmp(argv[1], "inserted") == 0)
        return run_inserted(argv[2]);
    if (argc == 3 && strcmp(argv[1], "removed") == 0)
        return run_removed(argv[2]);
    /* A disk mounted, from the path unit for scanning disks put in. */
    if (argc == 4 && strcmp(argv[1], "mounted") == 0 && strcmp(argv[2], "--again") == 0)
        return run_mounted(argv[3]);

    g_set_application_name(_("External Disks"));
    g_autoptr(AdwApplication) app = adw_application_new(EXTSTORE_ID, G_APPLICATION_DEFAULT_FLAGS);
    /* gAudit's own icons, compiled in, as in the GUI: under gAudit's
     * resource path, not one made from this app's id. */
    g_application_set_resource_base_path(G_APPLICATION(app), "/io/github/jeblad/gaudit");
    const GActionEntry entries[] = {
        { "show", on_show, "s", NULL, NULL, { 0 } },
        { "show-writing", on_show_writing, "s", NULL, NULL, { 0 } },
        { "eject", on_eject, "s", NULL, NULL, { 0 } },
        { "write", on_write, "s", NULL, NULL, { 0 } },
        { "resume", on_resume, "s", NULL, NULL, { 0 } },
        { "scan", on_scan, "s", NULL, NULL, { 0 } },
        { "scan-write", on_scan_write, "s", NULL, NULL, { 0 } },
        { "scan-by-hand", on_scan_by_hand, "s", NULL, NULL, { 0 } },
        { "show-scan", on_show_scan, "s", NULL, NULL, { 0 } },
        { "stop-scan", on_stop_scan, "s", NULL, NULL, { 0 } },
        { "removed", on_removed, "s", NULL, NULL, { 0 } },
        { "show-room", on_show_room, "(ssx)", NULL, NULL, { 0 } },
        { "write-first", on_write_first, "s", NULL, NULL, { 0 } },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_unix_signal_add(SIGTERM, on_stop_signal, app);
    g_unix_signal_add(SIGINT, on_stop_signal, app);
    g_unix_signal_add(SIGHUP, on_stop_signal, app);
    g_application_set_inactivity_timeout(G_APPLICATION(app), 10000);
    return g_application_run(G_APPLICATION(app), argc, argv);
}
