/* SPDX-License-Identifier: GPL-3.0-only */
/* The disks of the secondary copies, changed in the report's own group, as
 * Antivirus' User-Mounted Disks are: a row is only selected, and the group's
 * last row changes the selected one (its name, and a bin), or is a plus
 * sign that adds a disk plugged in now while none is. A disk is known by its
 * UUID; the name is the user's own, shared with Antivirus' list. The rotation
 * follows the number of disks by itself, so nothing else is set per disk.
 * The last disk cannot be taken out while no cloud folder takes the copies:
 * switching the copies off is the setup page's. Written by the orchestrator, as the user (extstore disk …).
 *
 * A disk is also kept from the account (xs-set.h), through the helper and
 * the administrator switch: after it is added, by Protect on a disk that is
 * not yet, and taken away before it is taken out. It is unmounted first,
 * as the user, since once it is kept, nothing on the account can unmount
 * it. The program writes no copy to a disk that is not kept. */
#define _GNU_SOURCE   /* realpath */
#include "config.h"

#include "gaudit-backup.h"

#include "av-disks.h"
#include "extstore.h"
#include "gaudit-orchestrator.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-window.h"
#include "gaudit/run.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

typedef struct {
    int refs;
    char selected[GAUDIT_XS_UUID_MAX + 1];   /* "" for none */
    char *draft;                             /* a name typed and not saved yet */
    gboolean busy, filling, fresh;
    guint n_disks;                           /* on the list now */
    gboolean cloud;                          /* a cloud folder takes the copies too */
    GHashTable *listed;                      /* UUIDs on the list, lower case */
    GObject *keep;
    void (*recollect)(gpointer);
    gaudit_xs_disk_line disk;                /* the selected one */
    gboolean turn_known;                     /* a disk has its turn now */
    gaudit_xs_disk_line turn;                /* ... that one */
    guint watch;                             /* while a run waits for it, or is under way */
    gint64 asked_at;                         /* when a run was asked for, until gaudit-copies marks it */
    gboolean was_writing;                    /* a copy was under way at the last look */
    gboolean ran;                            /* started here: how it ended is said here too */
    gboolean awaiting;                       /* a copy is done, the report not made again yet */
    char ran_uuid[GAUDIT_XS_UUID_MAX + 1];   /* ... to this disk */
    char ran_name[128];
    GFileMonitor *marks;                     /* gaudit-copies's marks: a copy begun from a notification */
    /* weak */
    AdwPreferencesGroup *group;
    GtkWidget *list, *add_row, *entry, *bin, *protect, *write;
} Edit;

static void bind(GtkWidget **slot, GtkWidget *w)
{
    if (*slot != NULL)
        g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
    *slot = w;
    if (w != NULL)
        g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void edit_unref(gpointer p)
{
    Edit *e = p;
    if (--e->refs > 0)
        return;
    GtkWidget **slots[] = { &e->list, &e->add_row, &e->entry, &e->bin, &e->protect, &e->write,
                            (GtkWidget **)&e->group };
    for (gsize i = 0; i < G_N_ELEMENTS(slots); i++)
        bind(slots[i], NULL);
    if (e->watch != 0)
        g_source_remove(e->watch);
    if (e->marks != NULL) {
        g_signal_handlers_disconnect_by_data(e->marks, e);
        g_file_monitor_cancel(e->marks);
        g_clear_object(&e->marks);
    }
    g_hash_table_unref(e->listed);
    g_free(e->draft);
    g_free(e);
}

static void page_gone(gpointer p)
{
    Edit *e = p;
    e->keep = NULL;
    edit_unref(e);
}

/* What a change came to, as a toast: the group itself only has rows. A
 * warning (not done, refused, a typing error) stays until it is closed;
 * what went as asked goes by itself. */
static void toast(Edit *e, const char *text, gboolean warning)
{
    GtkRoot *root = text != NULL && e->group != NULL ? gtk_widget_get_root(GTK_WIDGET(e->group)) : NULL;
    if (root == NULL || !GAUDIT_IS_WINDOW(root))
        return;
    if (warning)
        gaudit_window_toast_warning(GAUDIT_WINDOW(root), text);
    else
        gaudit_window_toast(GAUDIT_WINDOW(root), text);
}

static void say(Edit *e, const char *text)
{
    toast(e, text, TRUE);
}

static void info(Edit *e, const char *text)
{
    toast(e, text, FALSE);
}

static const char *shown_name(const gaudit_xs_disk_line *d)
{
    return d->name[0] != '\0' ? d->name : d->volume;
}

static char *device_of(const char *uuid);

/* A copy to the disk whose turn it is under way: gaudit-copies's mark, or a
 * run just asked for that it has not marked yet. */
static gboolean writing_now(Edit *e)
{
    if (e->turn_known && gaudit_xs_writing_under_way(e->turn.uuid, GAUDIT_COPIES_PATH))
        return TRUE;
    return e->asked_at != 0 && g_get_monotonic_time() - e->asked_at < 15 * G_USEC_PER_SEC;
}

static void fill_write(Edit *e)
{
    /* A run, beside the plus sign: shown only while something has changed
     * that the disk whose turn it is would get a new copy for (none noted
     * for it, or other folders chosen), so the user sees it in the program
     * too; usable only while that very disk is plugged in, and protected. */
    if (e->write != NULL) {
        gboolean busy = writing_now(e);
        /* Done, and the report not made again yet: what it says is from
         * before the copy, so nothing is offered until the new one is in. */
        gboolean show = e->turn_known && !e->awaiting && (e->turn.changes || busy);
        g_autofree char *dev = show && e->turn.kept ? device_of(e->turn.uuid) : NULL;
        const char *name = shown_name(&e->turn);
        g_autofree char *tip = !show                ? NULL
                               : busy               ? g_strdup_printf(P_("A copy is being written to %s"), name)
                               : !e->turn.kept      ? g_strdup_printf(P_("Protect %s first, then plug it in"), name)
                               : dev == NULL        ? g_strdup_printf(P_("Plug in %s to write the copy"), name)
                                                    : g_strdup_printf(P_("Write a Copy to %s Now"), name);
        gtk_widget_set_visible(e->write, show);
        gtk_widget_set_sensitive(e->write, !e->busy && !busy && dev != NULL);
        gtk_widget_set_tooltip_text(e->write, tip);
    }
}

static void fill(Edit *e)
{
    gboolean one = e->selected[0] != '\0';
    e->filling = TRUE;
    if (e->add_row != NULL)
        gtk_widget_set_visible(e->add_row, !one);
    if (e->entry != NULL) {
        gtk_widget_set_visible(e->entry, one);
        gtk_widget_set_sensitive(e->entry, !e->busy);
        const char *name = e->draft != NULL ? e->draft : shown_name(&e->disk);
        if (one && strcmp(gtk_editable_get_text(GTK_EDITABLE(e->entry)), name) != 0)
            gtk_editable_set_text(GTK_EDITABLE(e->entry), name);
    }
    /* A gray button gets no pointer, so its holder says why. */
    if (e->bin != NULL) {
        gboolean last = e->n_disks <= 1 && !e->cloud;
        gtk_widget_set_sensitive(e->bin, !last && !e->busy);
        gtk_widget_set_tooltip_text(gtk_widget_get_parent(e->bin),
                                    last ? P_("The last disk cannot be taken out: switch the copies off on their "
                                              "page instead")
                                         : P_("Take Out of the Rotation"));
    }
    if (e->protect != NULL) {
        gtk_widget_set_visible(e->protect, one && !e->disk.kept);
        gtk_widget_set_sensitive(e->protect, !e->busy);
    }
    fill_write(e);
    e->filling = FALSE;
}

/* --- A change, written by the orchestrator ---------------------------------------- */

typedef enum { ACT_ADD, ACT_NAME, ACT_REMOVE, ACT_PROTECT, ACT_UNPROTECT, ACT_WIPE } Act;

typedef struct {
    Edit *e;
    Act act;
    char uuid[GAUDIT_XS_UUID_MAX + 1];
    char text[128];
    char result[16];
} Run;

static void protect(Edit *e, const char *uuid, Act act);
static void start(Edit *e, Act act, const char *uuid, const char *text);

static gboolean on_line(const char *line, gpointer data)
{
    Run *r = data;
    const char *p = g_str_has_prefix(line, "(xs-disk-done (result \"") ? line + 23 : NULL;
    size_t n = p != NULL ? strcspn(p, "\"") : 0;
    if (p == NULL || n == 0 || n >= sizeof r->result || strcmp(p + n, "\"))") != 0)
        return FALSE;
    memcpy(r->result, p, n);
    r->result[n] = '\0';
    return TRUE;
}

static void on_done(gboolean broken, gpointer data)
{
    Run *r = data;
    Edit *e = r->e;
    const char *res = broken ? "" : r->result;
    gboolean good = strcmp(res, "ok") == 0 || strcmp(res, "unchanged") == 0 || strcmp(res, "foreign") == 0;
    e->busy = FALSE;
    say(e, good && strcmp(res, "foreign") != 0 ? NULL
           : strcmp(res, "foreign") == 0
           ? P_("Changed, but another program's unit of the same name was left alone")
           : strcmp(res, "last") == 0 ? P_("The last disk cannot be taken out.")
           : strcmp(res, "full") == 0 ? P_("There are as many disks as the copies can take.")
                                      : P_("It could not be changed."));
    if (good && r->act == ACT_NAME && strcmp(e->selected, r->uuid) == 0) {
        g_clear_pointer(&e->draft, g_free);
        g_strlcpy(e->disk.name, r->text, sizeof e->disk.name);
    } else if (good && r->act == ACT_REMOVE && strcmp(e->selected, r->uuid) == 0) {
        g_clear_pointer(&e->draft, g_free);
        e->selected[0] = '\0';
    } else if (good && r->act == ACT_ADD) {
        /* Selected once it is listed, so it can be named at once. */
        g_clear_pointer(&e->draft, g_free);
        g_strlcpy(e->selected, r->uuid, sizeof e->selected);
        memset(&e->disk, 0, sizeof e->disk);
        g_strlcpy(e->disk.uuid, r->uuid, sizeof e->disk.uuid);
        g_strlcpy(e->disk.volume, r->text, sizeof e->disk.volume);
    }
    fill(e);
    if (good)
        e->recollect(NULL);
    /* Added: kept from the account next, which waits for the switch. */
    if (good && r->act == ACT_ADD && strcmp(res, "unchanged") != 0)
        protect(e, r->uuid, ACT_PROTECT);
    edit_unref(e);
    g_free(r);
}

static void start(Edit *e, Act act, const char *uuid, const char *text)
{
    static const char *const names[] = { "add", "name", "remove" };
    if (e->busy || !gaudit_xs_uuid_ok(uuid) || act > ACT_REMOVE)
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = act;
    g_strlcpy(r->uuid, uuid, sizeof r->uuid);
    g_strlcpy(r->text, text, sizeof r->text);
    e->busy = TRUE;
    e->refs++;
    fill(e);
    const char *args[] = { "extstore", "disk", names[act], r->uuid, text[0] != '\0' ? r->text : NULL, NULL };
    gaudit_orchestrator_start(args, 60, FALSE, on_line, on_done, r);
}

/* --- Kept from the account, through the helper ------------------------------------- */

typedef struct {
    char uuid[GAUDIT_XS_UUID_MAX + 1];
    gboolean keep;
    gboolean wipe;            /* the copies on it deleted, not kept or let go */
    GauditXsKeptDone done;
    gpointer data;
} Keep;

static void keep_finish(Keep *k, gaudit_run_status status, const char *result)
{
    k->done(status, result, k->data);
    g_free(k);
}

static void keep_ran(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    keep_finish(data, status,
                status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF ? result->conf.result
                                                                                                : "error");
}

static void keep_run(Keep *k)
{
    g_autofree char *cmd = g_strdup_printf(k->wipe   ? "run xs-disk-wipe %s"
                                           : k->keep ? "run xs-disk-add %s"
                                                     : "run xs-disk-remove %s",
                                           k->uuid);
    if (!gaudit_session_run(cmd, NULL, keep_ran, k))
        keep_finish(k, GAUDIT_RUN_FAILED, "error");
}

static char *device_of(const char *uuid);
static gboolean device_mounted(const char *dev);

static void keep_unmounted(GObject *source, GAsyncResult *res, gpointer data)
{
    Keep *k = data;
    g_autoptr(GError) error = NULL;
    g_autofree char *dev = device_of(k->uuid);
    /* Still mounted, somewhere else too: never kept while it is, since
     * then nothing on the account could unmount it. */
    if (!g_mount_unmount_with_operation_finish(G_MOUNT(source), res, &error) || device_mounted(dev))
        keep_finish(k, GAUDIT_RUN_FAILED, "busy");
    else
        keep_run(k);
}

/* The device the filesystem with this UUID is on, by udev's own link;
 * NULL when it is not plugged in. */
static char *device_of(const char *uuid)
{
    g_autofree char *link = g_strdup_printf("/dev/disk/by-uuid/%s", uuid);
    char dev[PATH_MAX];
    return realpath(link, dev) != NULL ? g_strdup(dev) : NULL;
}

/* Whether that device is mounted anywhere, by the kernel's own list. */
static gboolean device_mounted(const char *dev)
{
    struct stat st;
    g_autofree char *info = NULL;
    if (dev == NULL || stat(dev, &st) != 0 || !S_ISBLK(st.st_mode)
        || !g_file_get_contents("/proc/self/mountinfo", &info, NULL, NULL))
        return FALSE;
    g_autofree char *want = g_strdup_printf(" %u:%u ", major(st.st_rdev), minor(st.st_rdev));
    for (char *l = info; l != NULL && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        /* "36 25 8:17 / /media/… …": the third field. */
        const char *sp = strchr(l, ' ');
        sp = sp ? strchr(sp + 1, ' ') : NULL;
        if (sp != NULL && strncmp(sp, want, strlen(want)) == 0)
            return TRUE;
    }
    return FALSE;
}

/* The disk's mount, as the file manager has it: by its filesystem's UUID,
 * or by the device it is on. */
static GMount *mount_of(const char *uuid)
{
    g_autofree char *dev = device_of(uuid);
    g_autoptr(GVolumeMonitor) vm = g_volume_monitor_get();
    GList *mounts = g_volume_monitor_get_mounts(vm);
    GMount *found = NULL;
    for (GList *l = mounts; l != NULL && found == NULL; l = l->next) {
        g_autoptr(GVolume) v = g_mount_get_volume(l->data);
        g_autofree char *u = v != NULL ? g_volume_get_uuid(v) : NULL;
        g_autofree char *mu = g_mount_get_uuid(l->data);
        g_autofree char *vid = v != NULL ? g_volume_get_identifier(v, G_VOLUME_IDENTIFIER_KIND_UUID) : NULL;
        g_autofree char *vdev = v != NULL ? g_volume_get_identifier(v, G_VOLUME_IDENTIFIER_KIND_UNIX_DEVICE) : NULL;
        if ((u != NULL && g_ascii_strcasecmp(u, uuid) == 0) || (mu != NULL && g_ascii_strcasecmp(mu, uuid) == 0)
            || (vid != NULL && g_ascii_strcasecmp(vid, uuid) == 0)
            || (vdev != NULL && dev != NULL && strcmp(vdev, dev) == 0))
            found = g_object_ref(l->data);
    }
    g_list_free_full(mounts, g_object_unref);
    return found;
}

void gaudit_backup_xs_keep(const char *uuid, gboolean keep, GauditXsKeptDone done, gpointer data)
{
    Keep *k = g_new0(Keep, 1);
    g_strlcpy(k->uuid, uuid, sizeof k->uuid);
    k->keep = keep;
    k->done = done;
    k->data = data;
    if (!gaudit_xs_uuid_ok(uuid)) {
        keep_finish(k, GAUDIT_RUN_FAILED, "error");
        return;
    }
    /* Once it is kept, nothing on the account can unmount it. */
    g_autoptr(GMount) m = keep ? mount_of(uuid) : NULL;
    g_autofree char *dev = keep && m == NULL ? device_of(uuid) : NULL;
    if (m != NULL)
        g_mount_unmount_with_operation(m, G_MOUNT_UNMOUNT_NONE, NULL, NULL, keep_unmounted, k);
    else if (device_mounted(dev))
        keep_finish(k, GAUDIT_RUN_FAILED, "mounted");   /* mounted where the file manager does not see it */
    else
        keep_run(k);
}

/* The copies on a protected disk, deleted through the helper with the
 * administrator password: the writer's socket, open to the account, is
 * never asked to. The disk must be plugged in. */
static void xs_wipe(const char *uuid, GauditXsKeptDone done, gpointer data)
{
    Keep *k = g_new0(Keep, 1);
    g_strlcpy(k->uuid, uuid, sizeof k->uuid);
    k->wipe = TRUE;
    k->done = done;
    k->data = data;
    if (!gaudit_xs_uuid_ok(uuid))
        keep_finish(k, GAUDIT_RUN_FAILED, "error");
    else
        keep_run(k);
}

gboolean gaudit_backup_xs_kept_good(const char *result)
{
    return g_strcmp0(result, "written") == 0 || g_strcmp0(result, "unchanged") == 0
           || g_strcmp0(result, "removed") == 0 || g_strcmp0(result, "not-there") == 0;
}

const char *gaudit_backup_xs_kept_text(gaudit_run_status status, const char *result, gboolean keep)
{
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        return keep ? P_("Not protected: the administrator password was not given")
                    : P_("Nothing changed: the administrator password was not given");
    if (gaudit_backup_xs_kept_good(result))
        return NULL;
    if (g_strcmp0(result, "busy") == 0)
        return P_("Not protected: the disk is in use. Close what uses it and try again");
    if (g_strcmp0(result, "mounted") == 0)
        return P_("Not protected: it cannot be unmounted. Protect it while it is out");
    if (g_strcmp0(result, "precondition") == 0)
        return P_("Not protected: another account's disks are protected already");
    if (g_strcmp0(result, "foreign") == 0 || g_strcmp0(result, "edited") == 0)
        return P_("Left alone: the list of protected disks was changed by something else");
    return P_("It could not be changed.");
}

static void protect(Edit *e, const char *uuid, Act act);

/* The copies deleted: then the disk is let go and taken out, as without. */
static void wiped_done(gaudit_run_status status, const char *res, gpointer data)
{
    Run *r = data;
    Edit *e = r->e;
    e->busy = FALSE;
    gboolean good = status == GAUDIT_RUN_OK && g_strcmp0(res, "removed") == 0;
    if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
        say(e, P_("Nothing deleted: the administrator password was not given"));
    else if (g_strcmp0(res, "not-there") == 0)
        say(e, P_("Nothing deleted: plug the disk in first"));
    else if (g_strcmp0(res, "precondition") == 0)
        say(e, P_("Nothing deleted: the disk is in use. Try again shortly"));
    else if (!good)
        say(e, P_("Not all was deleted. The disk is still in the rotation"));
    fill(e);
    if (good)
        protect(e, r->uuid, ACT_UNPROTECT);
    edit_unref(e);
    g_free(r);
}

static void wipe(Edit *e, const char *uuid)
{
    if (e->busy || !gaudit_xs_uuid_ok(uuid))
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = ACT_WIPE;
    g_strlcpy(r->uuid, uuid, sizeof r->uuid);
    e->busy = TRUE;
    e->refs++;
    fill(e);
    if (!gaudit_session_elevated())
        info(e, P_("Waiting for administrator rights: use the switch in the header bar"));
    xs_wipe(uuid, wiped_done, r);
}

static void kept_done(gaudit_run_status status, const char *res, gpointer data)
{
    Run *r = data;
    Edit *e = r->e;
    gboolean good = gaudit_backup_xs_kept_good(res);
    e->busy = FALSE;
    say(e, gaudit_backup_xs_kept_text(status, res, r->act == ACT_PROTECT));
    if (good && r->act == ACT_PROTECT && strcmp(e->selected, r->uuid) == 0)
        e->disk.kept = 1;
    fill(e);
    if (good)
        e->recollect(NULL);
    /* No longer kept: now it can be taken out of the rotation. */
    if (good && r->act == ACT_UNPROTECT)
        start(e, ACT_REMOVE, r->uuid, "");
    edit_unref(e);
    g_free(r);
}

/* Kept from the account (ACT_PROTECT), unmounted first; or no longer
 * (ACT_UNPROTECT), then taken out of the rotation. */
static void protect(Edit *e, const char *uuid, Act act)
{
    if (e->busy || !gaudit_xs_uuid_ok(uuid))
        return;
    Run *r = g_new0(Run, 1);
    r->e = e;
    r->act = act;
    g_strlcpy(r->uuid, uuid, sizeof r->uuid);
    e->busy = TRUE;
    e->refs++;
    fill(e);
    if (!gaudit_session_elevated())
        info(e, P_("Waiting for administrator rights: use the switch in the header bar"));
    gaudit_backup_xs_keep(uuid, act == ACT_PROTECT, kept_done, r);
}

static gboolean watch_turn(gpointer data);

static void write_called(GObject *source, GAsyncResult *res, gpointer data)
{
    Edit *e = data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (v != NULL) {
        info(e, P_("Writing a copy: a notification says how it goes"));
    } else {
        e->asked_at = 0;
        e->ran = FALSE;
        say(e, P_("The copy could not be started"));
    }
    fill_write(e);
    edit_unref(e);
}

/* The copy to the disk whose turn it is, now, asked of the companion
 * (gaudit-copies) as its notification's Write the Copy does: through the
 * writer, with its notifications saying how it goes. */
static void on_write(G_GNUC_UNUSED GtkButton *b, gpointer data)
{
    Edit *e = data;
    GApplication *app = g_application_get_default();
    GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
    if (bus == NULL || !e->turn_known || !gaudit_xs_uuid_ok(e->turn.uuid)) {
        say(e, P_("The copy could not be started"));
        return;
    }
    const char *name = GAUDIT_APP_ID ".Copies";
    g_autofree char *path = g_strconcat("/", name, NULL);
    g_strdelimit(path, ".", '/');
    g_strdelimit(path, "-", '_');
    e->asked_at = g_get_monotonic_time();
    e->ran = TRUE;
    g_strlcpy(e->ran_uuid, e->turn.uuid, sizeof e->ran_uuid);
    g_strlcpy(e->ran_name, shown_name(&e->turn), sizeof e->ran_name);
    {
        char code[16], message[512];
        (void)gaudit_xs_writing_result_take(e->ran_uuid, code, sizeof code, message, sizeof message);
    }
    fill_write(e);
    if (e->watch == 0)
        e->watch = g_timeout_add_seconds(2, watch_turn, e);
    GVariant *arg = g_variant_new_variant(g_variant_new_string(e->turn.uuid));
    GVariant *params = g_variant_new("(s@av@a{sv})", "write", g_variant_new_array(G_VARIANT_TYPE_VARIANT, &arg, 1),
                                     g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
    e->refs++;
    g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                           G_DBUS_CALL_FLAGS_NONE, 10000, NULL, write_called, e);
}

static void on_protect(GtkButton *b, gpointer data)
{
    (void)b;
    Edit *e = data;
    if (e->selected[0] != '\0')
        protect(e, e->selected, ACT_PROTECT);
}

/* Enter saves the name. */
static void on_name_enter(GtkWidget *entry, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0')
        return;
    g_autofree char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(entry))));
    if (!gaudit_av_label_ok(text)) {
        say(e, P_("At most 127 bytes, without quotation marks or backslashes"));
        return;
    }
    /* The disk's own volume name is no name of the user's. */
    start(e, ACT_NAME, e->selected, strcmp(text, e->disk.volume) == 0 ? "" : text);
}

static void on_name_changed(GtkEditable *entry, gpointer data)
{
    Edit *e = data;
    if (e->filling || e->selected[0] == '\0' || GTK_WIDGET(entry) != e->entry)
        return;
    g_free(e->draft);
    e->draft = g_strdup(gtk_editable_get_text(entry));
}

/* Taken out of the rotation, asked first, since it changes which disk's
 * turn each period is: the copies on it stay, or, at the user's word,
 * are deleted first, through the helper with the administrator password
 * (the disk protected and plugged in). Never by the program on its own. */
static void on_remove_response(AdwAlertDialog *dialog, const char *response, gpointer data)
{
    Edit *e = data;
    const char *uuid = g_object_get_data(G_OBJECT(dialog), "gaudit-uuid");
    if (strcmp(response, "wipe") == 0 && strcmp(e->selected, uuid) == 0 && e->disk.kept) {
        wipe(e, uuid);
        return;
    }
    if (strcmp(response, "remove") != 0)
        return;
    /* A disk kept from the account is let go first, through the helper. */
    if (strcmp(e->selected, uuid) == 0 && e->disk.kept)
        protect(e, uuid, ACT_UNPROTECT);
    else
        start(e, ACT_REMOVE, uuid, "");
}

static void on_bin(GtkButton *b, gpointer data)
{
    Edit *e = data;
    if (e->busy || e->selected[0] == '\0' || (e->n_disks <= 1 && !e->cloud))
        return;
    g_autofree char *title = g_strdup_printf(P_("Take “%s” Out of the Rotation?"), shown_name(&e->disk));
    /* The copies on it can be deleted too, while it is protected and
     * plugged in: through the helper, with the administrator password. */
    g_autofree char *dev = e->disk.kept ? device_of(e->selected) : NULL;
    gboolean can_wipe = dev != NULL;
    AdwDialog *dialog = adw_alert_dialog_new(
        title, can_wipe
                   ? P_("The other disks take turns without it. Take Out leaves the copies on it; Delete the Copies "
                        "deletes them too, which asks for the administrator password and cannot be undone.")
               : e->disk.kept
                   ? P_("The other disks take turns without it. The copies on it stay; to delete them too, plug it "
                        "in first.")
                   : P_("The other disks take turns without it. The copies on it stay."));
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dialog), "cancel", P_("_Cancel"), "remove", P_("_Take Out"), NULL);
    if (can_wipe)
        adw_alert_dialog_add_response(ADW_ALERT_DIALOG(dialog), "wipe", P_("_Delete the Copies"));
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dialog), can_wipe ? "wipe" : "remove",
                                             ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dialog), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dialog), "cancel");
    g_object_set_data_full(G_OBJECT(dialog), "gaudit-uuid", g_strdup(e->selected), g_free);
    e->refs++;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_remove_response), e,
                          (GClosureNotify)(void (*)(void))edit_unref, 0);
    adw_dialog_present(dialog, GTK_WIDGET(b));
}

/* --- Adding a disk: the disks plugged in now, those not on the list ----------------- */

typedef struct {
    Edit *e;
    GPtrArray *lines;
    GtkWidget *group, *waiting;   /* weak */
} Look;

static char *line_field(const char *line, const char *key)
{
    g_autofree char *open = g_strdup_printf("(%s \"", key);
    const char *p = strstr(line, open);
    if (p == NULL)
        return NULL;
    p += strlen(open);
    GString *v = g_string_new(NULL);
    for (; *p && *p != '"'; p++) {
        if (*p == '\\' && p[1] != '\0')
            p++;
        g_string_append_c(v, *p);
    }
    if (*p != '"' || !g_utf8_validate(v->str, -1, NULL)) {
        g_string_free(v, TRUE);
        return NULL;
    }
    return g_string_free(v, FALSE);
}

static long long line_number(const char *line, const char *key)
{
    g_autofree char *open = g_strdup_printf("(%s ", key);
    const char *p = strstr(line, open);
    return p != NULL ? g_ascii_strtoll(p + strlen(open), NULL, 10) : 0;
}

static void on_pick(AdwActionRow *row, gpointer data)
{
    Edit *e = data;
    if (e->busy)
        return;
    start(e, ACT_ADD, g_object_get_data(G_OBJECT(row), "gaudit-uuid"), g_object_get_data(G_OBJECT(row), "gaudit-volume"));
    GtkWidget *dialog = gtk_widget_get_ancestor(GTK_WIDGET(row), ADW_TYPE_DIALOG);
    if (dialog != NULL)
        adw_dialog_close(ADW_DIALOG(dialog));
}

static GtkWidget *pick_row(Edit *e, const char *uuid, const char *title, const char *volume)
{
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    /* TRANSLATORS: %s is the disk's filesystem UUID. */
    g_autofree char *sub = g_strdup_printf(P_("ID %s"), uuid);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), gtk_image_new_from_icon_name("list-add-symbolic"));
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
    g_object_set_data_full(G_OBJECT(row), "gaudit-uuid", g_strdup(uuid), g_free);
    g_object_set_data_full(G_OBJECT(row), "gaudit-volume", g_strdup(volume), g_free);
    e->refs++;
    g_signal_connect_data(row, "activated", G_CALLBACK(on_pick), e, (GClosureNotify)(void (*)(void))edit_unref, 0);
    return row;
}

static gboolean look_line(const char *line, gpointer data)
{
    Look *l = data;
    if (l->lines->len >= 32 || !g_str_has_prefix(line, "(xs-disk"))
        return FALSE;
    g_ptr_array_add(l->lines, g_strdup(line));
    return TRUE;
}

static void look_done(gboolean broken, gpointer data)
{
    Look *k = data;
    Edit *e = k->e;
    if (k->group != NULL) {
        AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(k->group);
        if (k->waiting != NULL)
            adw_preferences_group_remove(group, k->waiting);
        guint added = 0;
        for (guint i = 0; !broken && i < k->lines->len; i++) {
            const char *l = g_ptr_array_index(k->lines, i);
            if (!g_str_has_prefix(l, "(xs-disk "))
                continue;
            g_autofree char *uuid = line_field(l, "uuid");
            g_autofree char *label = line_field(l, "label");
            if (uuid == NULL || !gaudit_xs_uuid_ok(uuid))
                continue;
            g_autofree char *key = g_ascii_strdown(uuid, -1);
            if (g_hash_table_contains(e->listed, key))
                continue;
            /* No volume name: shown by its size; the setup gives it a name of
             * its own, which the user can change. */
            char by_size[32] = "";
            if (label == NULL || label[0] == '\0')
                gaudit_av_size_name(line_number(l, "device-size"), by_size, sizeof by_size);
            const char *title = label != NULL && label[0] != '\0' ? label : by_size;
            adw_preferences_group_add(group, pick_row(e, uuid, title[0] != '\0' ? title : P_("A disk without a name"),
                                                      label != NULL ? label : ""));
            added++;
        }
        if (added == 0) {
            GtkWidget *row = adw_action_row_new();
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), broken ? P_("The disks could not be listed")
                                                                          : P_("No other disk is plugged in"));
            adw_action_row_set_subtitle(ADW_ACTION_ROW(row),
                                        P_("Plug the disk in, wait until Files shows it, and open this again."));
            adw_preferences_group_add(group, row);
        }
    }
    bind(&k->group, NULL);
    bind(&k->waiting, NULL);
    g_ptr_array_unref(k->lines);
    edit_unref(e);
    g_free(k);
}

static void on_add(GtkButton *b, gpointer data)
{
    Edit *e = data;
    AdwDialog *dialog = adw_dialog_new();
    adw_dialog_set_title(dialog, P_("Add a Disk"));
    adw_dialog_set_content_width(dialog, 480);
    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group), P_("Disks Plugged In"));
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),
                                          P_("Those that take turns already are not shown. A disk added takes its "
                                             "turn after the others."));
    GtkWidget *waiting = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(waiting), P_("Looking for disks…"));
    adw_action_row_add_suffix(ADW_ACTION_ROW(waiting), adw_spinner_new());
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), waiting);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(group));
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), page);
    adw_dialog_set_child(dialog, view);

    Look *l = g_new0(Look, 1);
    l->e = e;
    e->refs++;
    l->lines = g_ptr_array_new_with_free_func(g_free);
    bind(&l->group, group);
    bind(&l->waiting, waiting);
    adw_dialog_present(dialog, GTK_WIDGET(b));
    const char *args[] = { "extstore", "disks", NULL };
    gaudit_orchestrator_start(args, 30, FALSE, look_line, look_done, l);
}

/* --- Selecting a row ----------------------------------------------------------- */

static void on_row_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    Edit *e = data;
    if (GTK_WIDGET(list) != e->list || e->filling || e->keep == NULL
        || g_object_get_data(e->keep, "gaudit-updating") != NULL)
        return;
    const gaudit_xs_disk_line *d = row != NULL ? g_object_get_data(G_OBJECT(row), "gaudit-xs-disk") : NULL;
    g_clear_pointer(&e->draft, g_free);
    e->selected[0] = '\0';
    if (d != NULL) {
        e->disk = *d;
        g_strlcpy(e->selected, d->uuid, sizeof e->selected);
        e->fresh = TRUE;
    }
    if (!e->busy)
        say(e, NULL);
    fill(e);
}

/* A click on the selected row lets go of it, so the plus sign is back. */
static void on_row_activated(AdwActionRow *row, gpointer data)
{
    Edit *e = data;
    if (e->list == NULL || !gtk_widget_is_ancestor(GTK_WIDGET(row), e->list))
        return;
    if (e->fresh) {
        e->fresh = FALSE;
        return;
    }
    gtk_list_box_unselect_all(GTK_LIST_BOX(e->list));
}

static void on_entry_map(GtkWidget *entry, gpointer data)
{
    (void)data;
    g_signal_handlers_disconnect_by_func(entry, G_CALLBACK(on_entry_map), data);
    adw_entry_row_grab_focus_without_selecting(ADW_ENTRY_ROW(entry));
    gtk_editable_set_position(GTK_EDITABLE(entry), -1);
}

static gboolean has_focus(GtkWidget *w)
{
    GtkRoot *root = w != NULL ? gtk_widget_get_root(w) : NULL;
    GtkWidget *f = root != NULL ? gtk_root_get_focus(root) : NULL;
    return f != NULL && (f == w || gtk_widget_is_ancestor(f, w));
}

/* --- The group's last rows ------------------------------------------------------ */

static GtkWidget *plain_row(GtkWidget *child)
{
    GtkWidget *row = adw_preferences_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), child);
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    return row;
}

static GtkWidget *flat_button(const char *icon, const char *tip)
{
    GtkWidget *b = gtk_button_new_from_icon_name(icon);
    gtk_widget_add_css_class(b, "flat");
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    gtk_accessible_update_property(GTK_ACCESSIBLE(b), GTK_ACCESSIBLE_PROPERTY_LABEL, tip, -1);
    return b;
}

static void build(Edit *e, AdwPreferencesGroup *group)
{
    GtkWidget *add = flat_button("list-add-symbolic", P_("Add a Disk"));
    gtk_widget_set_tooltip_text(add, P_("Add a Disk"));
    /* The plus sign in the middle; a run at the end, apart from it, since
     * it is not a change to the list (as for the cloud folder). */
    GtkWidget *write = flat_button("gaudit-run-symbolic", P_("Write a Copy Now"));
    GtkWidget *bar = gtk_center_box_new();
    gtk_widget_set_margin_end(bar, 12);
    gtk_center_box_set_center_widget(GTK_CENTER_BOX(bar), add);
    gtk_center_box_set_end_widget(GTK_CENTER_BOX(bar), write);
    GtkWidget *add_row = plain_row(bar);
    gtk_widget_set_size_request(add_row, -1, 50);
    adw_preferences_group_add(group, add_row);

    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Name"));
    gtk_widget_set_tooltip_text(entry, P_("Press Enter to save the name"));
    gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(entry), FALSE);
    GtkWidget *bin = flat_button("gaudit-trash-symbolic", P_("Take Out of the Rotation"));
    GtkWidget *holder = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    /* Only for a disk that is not kept from the account yet. */
    GtkWidget *protect_b = gtk_button_new_with_mnemonic(P_("_Protect"));
    gtk_widget_add_css_class(protect_b, "suggested-action");
    gtk_widget_set_valign(protect_b, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(protect_b, P_("Keep programs on your account from opening the disk, so they cannot "
                                              "change the copies on it. Asks for the administrator password."));
    gtk_box_append(GTK_BOX(holder), protect_b);
    /* The bin in a box of its own, whose tooltip says why it is gray. */
    GtkWidget *bin_holder = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_append(GTK_BOX(bin_holder), bin);
    gtk_box_append(GTK_BOX(holder), bin_holder);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), holder);
    adw_preferences_group_add(group, entry);


    bind((GtkWidget **)&e->group, GTK_WIDGET(group));
    bind(&e->add_row, add_row);
    bind(&e->entry, entry);
    bind(&e->bin, bin);
    bind(&e->protect, protect_b);
    bind(&e->write, write);
    g_signal_connect(add, "clicked", G_CALLBACK(on_add), e);
    g_signal_connect(entry, "changed", G_CALLBACK(on_name_changed), e);
    g_signal_connect(entry, "entry-activated", G_CALLBACK(on_name_enter), e);
    g_signal_connect(bin, "clicked", G_CALLBACK(on_bin), e);
    g_signal_connect(protect_b, "clicked", G_CALLBACK(on_protect), e);
    g_signal_connect(write, "clicked", G_CALLBACK(on_write), e);

    GtkWidget *list = gtk_widget_get_ancestor(entry, GTK_TYPE_LIST_BOX);
    bind(&e->list, list);
    if (list != NULL) {
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
        g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), e);
        gaudit_list_escape_unselects(list);
    }
}

/* How a run started here ended, as a toast where it was started: the
 * notifications may not be shown at all, and the run button is then the
 * user's one way in. */
static void say_result(Edit *e)
{
    char code[16], message[512];
    if (!e->ran || gaudit_xs_writing_result_take(e->ran_uuid, code, sizeof code, message, sizeof message) != 0)
        return;
    e->ran = FALSE;
    g_autofree char *text = strcmp(code, "ok") == 0
                                /* TRANSLATORS: %s is the disk's name. */
                                ? g_strdup_printf(P_("The copy is written to %s"), e->ran_name)
                            : strcmp(code, "already") == 0
                                ? g_strdup_printf(P_("%s has the newest copy already"), e->ran_name)
                            : message[0] ? g_strdup(message)
                                         : g_strdup_printf(P_("The copy to %s failed"), e->ran_name);
    if (strcmp(code, "failed") == 0)
        say(e, text);
    else
        info(e, text);
}

/* Every two seconds while a run waits for the disk, or a copy to it is
 * under way: when that is done, the report is made again. */
static gboolean watch_turn(gpointer data)
{
    Edit *e = data;
    gboolean busy = e->keep != NULL && writing_now(e);
    if (e->keep == NULL || e->group == NULL || !(busy || (e->turn_known && e->turn.changes && e->turn.kept))) {
        e->watch = 0;
        if (e->keep != NULL && e->was_writing) {
            e->was_writing = FALSE;
            e->asked_at = 0;
            say_result(e);
            e->awaiting = TRUE;
            e->recollect(NULL);
        }
        return G_SOURCE_REMOVE;
    }
    if (busy)
        e->was_writing = TRUE;
    else if (e->was_writing) {
        e->was_writing = FALSE;
        e->asked_at = 0;
        say_result(e);
        e->awaiting = TRUE;
        e->recollect(NULL);
    }
    fill_write(e);
    return G_SOURCE_CONTINUE;
}

/* A copy begun from a disk's notification is seen when its mark appears,
 * and followed until it is done. */
static void on_mark(G_GNUC_UNUSED GFileMonitor *m, GFile *file, GFile *other, GFileMonitorEvent ev,
                    gpointer data)
{
    Edit *e = data;
    /* The mark is written beside, then renamed into place. */
    if (ev == G_FILE_MONITOR_EVENT_RENAMED && other != NULL) {
        file = other;
        ev = G_FILE_MONITOR_EVENT_CREATED;
    }
    g_autofree char *base = g_file_get_basename(file);
    if (e->keep == NULL || !e->turn_known || base == NULL || !g_str_has_prefix(base, "writing-")
        || g_ascii_strcasecmp(base + 8, e->turn.uuid) != 0
        || (ev != G_FILE_MONITOR_EVENT_CREATED && ev != G_FILE_MONITOR_EVENT_MOVED_IN
            && ev != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT))
        return;
    fill_write(e);
    if (e->watch == 0)
        e->watch = g_timeout_add_seconds(2, watch_turn, e);
}

static void watch_marks(Edit *e)
{
    if (e->marks != NULL)
        return;
    g_autofree char *dir = g_strdup_printf("/run/user/%u/gaudit", (unsigned)getuid());
    if (g_mkdir_with_parents(dir, 0700) != 0)
        return;
    g_autoptr(GFile) f = g_file_new_for_path(dir);
    e->marks = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (e->marks != NULL)
        g_signal_connect(e->marks, "changed", G_CALLBACK(on_mark), e);
}

GtkWidget *gaudit_backup_xs_disks_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep, AdwPreferencesGroup *group,
                                       void (*recollect)(gpointer))
{
    Edit *e = g_object_get_data(keep, "gaudit-xs-disks-edit");
    if (e == NULL) {
        e = g_new0(Edit, 1);
        e->refs = 1;
        e->listed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        e->recollect = recollect;
        e->keep = keep;
        g_object_set_data_full(keep, "gaudit-xs-disks-edit", e, page_gone);
    }
    gboolean fresh = e->group != group, typing = fresh && has_focus(e->entry);
    if (fresh)
        build(e, group);

    GtkListBoxRow *chosen = NULL;
    g_hash_table_remove_all(e->listed);
    e->n_disks = 0;
    e->cloud = FALSE;
    for (guint i = 0; i < lines->len; i++)
        e->cloud |= gaudit_xs_parse_cloud_line(g_ptr_array_index(lines, i), NULL) == 0
                   || gaudit_xs_parse_box_line(g_ptr_array_index(lines, i), NULL) == 0;
    /* A report made again: what it says is now. */
    e->awaiting = FALSE;
    /* The disk whose turn it is now, as gaudit-copies counts it: the disks
     * in the setup's order, the period counted from the epoch. */
    {
        gaudit_xs_config order = { 0 };
        gaudit_xs_summary sum = { 0 };
        static gaudit_xs_disk_line in_order[GAUDIT_XS_DISKS_MAX];
        for (guint i = 0; i < lines->len; i++) {
            const char *l = g_ptr_array_index(lines, i);
            if (gaudit_xs_parse_summary(l, &sum) == 0)
                order.period = sum.period;
            else if (order.n_disks < GAUDIT_XS_DISKS_MAX && gaudit_xs_parse_disk_line(l, &in_order[order.n_disks]) == 0)
                order.n_disks++;
        }
        e->turn_known = order.n_disks > 0;
        if (e->turn_known) {
            long day = gaudit_xs_local_day(time(NULL));
            e->turn = in_order[gaudit_xs_owner(&order, gaudit_xs_period_of(order.period, day))];
        }
    }
    for (guint i = 0; i < rows->len; i++) {
        GtkWidget *row = g_ptr_array_index(rows, i);
        guint item = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "gaudit-item"));
        gaudit_xs_disk_line d;
        if (item >= lines->len || gaudit_xs_parse_disk_line(g_ptr_array_index(lines, item), &d) != 0) {
            gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
            continue;
        }
        e->n_disks++;
        g_hash_table_add(e->listed, g_ascii_strdown(d.uuid, -1));
        if (g_object_get_data(G_OBJECT(row), "gaudit-xs-disk") == NULL)
            g_signal_connect(row, "activated", G_CALLBACK(on_row_activated), e);
        g_object_set_data_full(G_OBJECT(row), "gaudit-xs-disk", g_memdup2(&d, sizeof d), g_free);
        if (g_ascii_strcasecmp(d.uuid, e->selected) == 0) {
            chosen = GTK_LIST_BOX_ROW(row);
            e->disk = d;
        }
    }
    if (chosen == NULL) {
        e->selected[0] = '\0';
        g_clear_pointer(&e->draft, g_free);
    }
    e->fresh = FALSE;
    if (e->list != NULL) {
        e->filling = TRUE;
        if (chosen == NULL)
            gtk_list_box_unselect_all(GTK_LIST_BOX(e->list));
        else if (gtk_list_box_get_selected_row(GTK_LIST_BOX(e->list)) != chosen)
            gtk_list_box_select_row(GTK_LIST_BOX(e->list), chosen);
        e->filling = FALSE;
    }
    /* While a run waits for the disk, plugging it in or taking it out is
     * seen within two seconds; nothing is watched otherwise. */
    if (e->watch == 0 && (writing_now(e) || (e->turn_known && e->turn.changes && e->turn.kept)))
        e->watch = g_timeout_add_seconds(2, watch_turn, e);
    watch_marks(e);
    fill(e);
    if (typing && chosen != NULL)
        g_signal_connect(e->entry, "map", G_CALLBACK(on_entry_map), NULL);
    return e->entry;
}
