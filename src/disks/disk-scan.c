/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-disk-scan: Disk Scan in GNOME (GAUDIT_APP_ID.DiskScan). It offers
 * to scan a disk plugged in that has not been scanned within its limit, for
 * Antivirus (see AGENTS.md, "Scanning a disk that is plugged in").
 *
 *   gaudit-disk-scan mounted --again <limit>
 *       started by the path unit for scanning disks plugged in: waits for a
 *       removable disk to be mounted and asks about each that is due.
 *   gaudit-disk-scan --gapplication-service
 *       started by GNOME over D-Bus when the notification or one of its
 *       buttons is clicked, or by gAudit: the actions scan, scan-by-hand,
 *       stop-scan, show-scan and eject.
 *
 * A disk for secondary copies is left to gaudit-copies: it is protected,
 * never mounted for the account, and so never scanned. */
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
#include "holders.h"
#include "scan.h"
#include "scan-run.h"

#define MOUNT_WAIT_SECONDS 30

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

/* --- gaudit-disk-scan mounted --again <limit> ----------------------------------- */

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
 * mounted and asks about each that is due, once per mount, as Disk Scan;
 * a disk registered for copies is left to Secondary Copies. */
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
                app = g_application_new(SCAN_ID, G_APPLICATION_DEFAULT_FLAGS);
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

/* The name a disk has on the setup's list for copies, or NULL. */
static char *setup_disk_name(const char *uuid)
{
    gaudit_xs_config cfg;
    if (load_config(&cfg) != 0)
        return NULL;
    int i = gaudit_xs_find(&cfg, uuid);
    return i >= 0 ? g_strdup(cfg.disks[i].name) : NULL;
}

static void eject_uuid(GApplication *app, const char *uuid)
{
    /* Not while gaudit-copies writes a copy to it: what says so stays. */
    if (gaudit_xs_writing_under_way(uuid, GAUDIT_COPIES_PATH))
        return;
    if (eject_after_scan(uuid))
        return;
    /* Any disk, by its UUID: one registered for copies by its name there,
     * any other by what the user calls it, or its own label. */
    g_autofree char *setup_name = setup_disk_name(uuid);
    gboolean registered = setup_name != NULL;
    gboolean kept = registered && gaudit_xs_kept("", uuid);
    char mount_path[PATH_MAX];
    g_autofree char *name = g_strdup(setup_name);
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
    if (kept) {
        /* TRANSLATORS: %s is the name the user gave the disk. */
        g_autofree char *title = g_strdup_printf(_("%s can be taken out"), name);
        g_autoptr(GNotification) n = g_notification_new(title);
        g_application_send_notification(app, id, n);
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
    gboolean eject_after;
    GauditDisksScan *scan;
} Scanning;

static GHashTable *scanning;   /* uuid -> Scanning */

/* A disk's name for what is said: its name for copies, else what the user
 * calls it, else its label. */
static char *disk_name(const char *uuid, char *mount, size_t size)
{
    char *registered = setup_disk_name(uuid);
    if (registered != NULL) {
        if (mounted_at(uuid, mount, size) != 0)
            mount[0] = '\0';
        return registered;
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
    GApplication *app = w->app;
    g_autofree char *uuid = g_strdup(w->uuid);
    gboolean eject_after = w->eject_after;
    g_hash_table_remove(scanning, w->uuid);
    g_application_release(app);
    if (eject_after)
        eject_uuid(app, uuid);
}

static void start_scan(GApplication *app, const char *uuid, gboolean by_hand)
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
        start_scan(app, uuid, FALSE);
}

/* Scan Now on Antivirus' page: the same scan, noted as started by hand.
 * */
static void on_scan_by_hand(G_GNUC_UNUSED GSimpleAction *a, GVariant *param, gpointer app)
{
    const char *uuid = g_variant_get_string(param, NULL);
    if (gaudit_xs_uuid_ok(uuid))
        start_scan(app, uuid, TRUE);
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


static gboolean on_stop_signal(gpointer app)
{
    GDBusConnection *bus = g_application_get_dbus_connection(app);
    if (bus != NULL)
        g_dbus_connection_flush_sync(bus, NULL, NULL);
    g_application_quit(app);
    return G_SOURCE_REMOVE;
}

/* Started from the app grid: say what this is and where it is set up. */
static void on_activate(GApplication *app, G_GNUC_UNUSED gpointer unused)
{
    GtkWidget *page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page), "gaudit-page-antivirus-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(page), _("Disk Scan"));
    adw_status_page_set_description(ADW_STATUS_PAGE(page),
        _("When a disk is plugged in that has not been scanned for a while, the program offers to scan it for "
          "viruses. It is set up in gAudit, under Antivirus."));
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
    /* A disk mounted, from the path unit for scanning disks plugged in. */
    if (argc == 4 && strcmp(argv[1], "mounted") == 0 && strcmp(argv[2], "--again") == 0)
        return run_mounted(argv[3]);

    g_set_application_name(_("Disk Scan"));
    g_autoptr(AdwApplication) app = adw_application_new(SCAN_ID, G_APPLICATION_DEFAULT_FLAGS);
    g_application_set_resource_base_path(G_APPLICATION(app), "/io/github/jeblad/gaudit");
    const GActionEntry entries[] = {
        { "eject", on_eject, "s", NULL, NULL, { 0 } },
        { "scan", on_scan, "s", NULL, NULL, { 0 } },
        { "scan-by-hand", on_scan_by_hand, "s", NULL, NULL, { 0 } },
        { "show-scan", on_show_scan, "s", NULL, NULL, { 0 } },
        { "stop-scan", on_stop_scan, "s", NULL, NULL, { 0 } },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_unix_signal_add(SIGTERM, on_stop_signal, app);
    g_unix_signal_add(SIGINT, on_stop_signal, app);
    g_unix_signal_add(SIGHUP, on_stop_signal, app);
    g_application_set_inactivity_timeout(G_APPLICATION(app), 10000);
    return g_application_run(G_APPLICATION(app), argc, argv);
}
