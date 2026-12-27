/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-snap.h"

#include "apt-ops.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "gaudit-window.h"
#include "snap-ifaces.h"
#include "snap-lines.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_SNAP_DOMAIN, s)

gboolean gaudit_snap_line(const char *line, gboolean *last)
{
    *last = gaudit_sn_parse_end(line, NULL) == 0;
    char status[32];
    /* Without Snap, snapd or the collector, the state is all there is. */
    if (!*last && gaudit_sn_parse_state(line, status, sizeof status) == 0) {
        *last = strcmp(status, "ok") != 0;
        return TRUE;
    }
    return *last || gaudit_sn_parse_app(line, NULL) == 0 || gaudit_sn_parse_conn(line, NULL) == 0
           || gaudit_sn_parse_left(line, NULL) == 0 || gaudit_sn_parse_refresh(line, NULL) == 0;
}

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

static void recollect(gpointer data)
{
    (void)data;
    const GauditTaskInfo *task = gaudit_task_by_id("core.snap");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

/* What an interface lets a snap do, in a phrase. */
static const char *iface_what(const char *iface, int write)
{
    if (strcmp(iface, "personal-files") == 0)
        return write ? P_("personal-files: it may change particular hidden files in your home folder, such as "
                          "those that start programs when you log in.")
                     : P_("personal-files: it may read particular hidden files in your home folder.");
    if (strcmp(iface, "system-files") == 0)
        return write ? P_("system-files: it may change particular files of the system.")
                     : P_("system-files: it may read particular files of the system.");
    if (strcmp(iface, "snapd-control") == 0)
        return P_("snapd-control: it may install, remove and change snaps, so it can give itself anything.");
    if (strcmp(iface, "docker-support") == 0)
        return P_("docker-support: it may run containers, which in practice is root.");
    if (strcmp(iface, "lxd-support") == 0)
        return P_("lxd-support: it may run containers and virtual machines, which in practice is root.");
    if (strcmp(iface, "multipass-support") == 0)
        return P_("multipass-support: it may run virtual machines with the system's rights.");
    if (strcmp(iface, "kubernetes-support") == 0)
        return P_("kubernetes-support: it may run containers, which in practice is root.");
    if (strcmp(iface, "greengrass-support") == 0)
        return P_("greengrass-support: it may run containers, which in practice is root.");
    if (strcmp(iface, "kernel-module-control") == 0)
        return P_("kernel-module-control: it may load code into the kernel.");
    if (strcmp(iface, "kernel-module-load") == 0)
        return P_("kernel-module-load: it may load kernel modules.");
    if (strcmp(iface, "mount-control") == 0)
        return P_("mount-control: it may mount filesystems.");
    if (strcmp(iface, "block-devices") == 0)
        return P_("block-devices: it may read and write whole disks, past every file's permissions.");
    if (strcmp(iface, "raw-volume") == 0)
        return P_("raw-volume: it may read and write disk partitions directly.");
    if (strcmp(iface, "physical-memory-control") == 0)
        return P_("physical-memory-control: it may write the computer's memory directly.");
    if (strcmp(iface, "io-ports-control") == 0)
        return P_("io-ports-control: it may talk to hardware directly.");
    if (strcmp(iface, "desktop-launch") == 0)
        return P_("desktop-launch: it may start other programs outside its sandbox.");
    if (strcmp(iface, "home") == 0)
        return P_("home: it may read and change the files in your home folder that are not hidden.");
    if (strcmp(iface, "removable-media") == 0)
        return P_("removable-media: it may read and change what is on USB sticks and other removable disks.");
    if (strcmp(iface, "ssh-keys") == 0)
        return P_("ssh-keys: it may read your SSH keys, which log you in to other computers.");
    if (strcmp(iface, "gpg-keys") == 0)
        return P_("gpg-keys: it may read your GPG keys, which sign and decrypt for you.");
    if (strcmp(iface, "password-manager-service") == 0)
        return P_("password-manager-service: it may read the passwords your desktop keeps.");
    if (strcmp(iface, "x11") == 0)
        return P_("x11: it uses X11, which lets it see keys typed in other windows.");
    if (strcmp(iface, "camera") == 0)
        return P_("camera: it may use the cameras.");
    if (strcmp(iface, "audio-record") == 0)
        return P_("audio-record: it may record from the microphones.");
    if (strcmp(iface, "raw-usb") == 0)
        return P_("raw-usb: it may talk to any USB device directly.");
    if (strcmp(iface, "network-control") == 0)
        return P_("network-control: it may change the network's settings.");
    if (strcmp(iface, "firewall-control") == 0)
        return P_("firewall-control: it may change the firewall.");
    if (strcmp(iface, "system-observe") == 0)
        return P_("system-observe: it may see every process and much of the system's state.");
    if (strcmp(iface, "process-control") == 0)
        return P_("process-control: it may stop and change other processes.");
    if (strcmp(iface, "login-session-control") == 0)
        return P_("login-session-control: it may control login sessions.");
    return NULL;
}

typedef struct {
    char ref[132];
    char shown[256];
    char *run[5];
    const char *explain[4];
} SnStep;

/* Each connection that reaches far, a step that disconnects it: copy and
 * run, through the helper (snap disconnect takes the access away; the
 * page says how to connect it again). */
static AdwNavigationPage *reach_page(const gaudit_sn_app *a, GPtrArray *lines)
{
    const gaudit_apt_op *op = gaudit_apt_op_find("snap-disconnect");
    if (op == NULL)
        return NULL;
    g_autoptr(GPtrArray) steps = g_ptr_array_new_with_free_func(g_free);
    g_autoptr(GString) again = g_string_new(NULL);
    for (guint i = 0; i < lines->len; i++) {
        gaudit_sn_conn c;
        if (gaudit_sn_parse_conn(g_ptr_array_index(lines, i), &c) != 0 || strcmp(c.snap, a->name) != 0
            || gaudit_sn_iface_kind_of(c.iface, c.write) == GAUDIT_SN_IFACE_NONE)
            continue;
        SnStep *st = g_new0(SnStep, 1);
        g_snprintf(st->ref, sizeof st->ref, "%s:%s", c.snap, c.plug);
        const char *args[1] = { st->ref };
        if (gaudit_apt_op_shown(op, args, 1, st->shown, sizeof st->shown) != 0) {
            g_free(st);
            continue;
        }
        st->run[0] = (char *)"session";
        st->run[1] = (char *)"run";
        st->run[2] = (char *)op->name;
        st->run[3] = st->ref;
        st->run[4] = NULL;
        gsize n = 0;
        const char *what = iface_what(c.iface, c.write);
        if (what != NULL)
            st->explain[n++] = what;
        st->explain[n++] = c.manual ? P_("It was connected by hand, not by the store's decision.")
                                    : P_("It was connected automatically, as the store allows for this snap.");
        st->explain[n] = NULL;
        g_ptr_array_add(steps, st);
        g_string_append_printf(again, "%ssudo snap connect %s", again->len > 0 ? ", " : "", st->ref);
    }
    if (steps->len == 0)
        return NULL;
    g_autofree GauditFixStep *s = g_new0(GauditFixStep, steps->len);
    for (guint i = 0; i < steps->len; i++) {
        SnStep *st = g_ptr_array_index(steps, i);
        s[i] = (GauditFixStep){ st->shown, (const char *const *)st->run, st->explain, NULL };
    }
    /* Translators: %s is a snap's name, e.g. "Spotify". */
    g_autofree char *problem = g_strdup_printf(P_("%s may reach beyond its sandbox."), a->title);
    /* Translators: %s is a list of commands, e.g. "sudo snap connect vlc:home". */
    g_autofree char *note = g_strdup_printf(P_("To connect it again: %s"), again->str);
    AdwNavigationPage *page = gaudit_fix_page_new_steps(
        P_("What the Snap May Reach"), problem,
        P_("Each command takes one of these away. Some snaps stop doing what you need without "
           "what they asked for: try the snap afterwards, and if it no longer works for you, "
           "connect it again. The switch in the header bar asks for the administrator password."),
        s, steps->len, note, recollect, NULL, NULL);
    return page;
}

static AdwNavigationPage *classic_page(const gaudit_sn_app *a)
{
    gboolean devmode = strcmp(a->confinement, "devmode") == 0;
    /* Translators: %s is a snap's name. */
    g_autofree char *problem = devmode
        ? g_strdup_printf(P_("%s runs in developer mode: its sandbox only logs what it would stop."), a->title)
        : g_strdup_printf(P_("%s has classic confinement: it runs without a sandbox, and may do anything you can."),
                          a->title);
    return gaudit_fix_page_new(
        devmode ? P_("Developer Mode") : P_("No Sandbox"), problem,
        devmode ? P_("Developer mode is for trying a snap while it is made, and is not allowed in the "
                     "store's stable channel, so it is most often left from testing. If you did not "
                     "mean it, install it again from the store as an ordinary snap.")
                : P_("Some programs need it, such as editors and tools that work on the whole computer, "
                     "and the store reviews every classic snap. All the same it means there is no "
                     "fence: if the snap is taken over, so is your account. If an ordinary snap, a "
                     "package from your distribution or a Flatpak does the same, consider that "
                     "instead. Removing it is your choice; the program never removes anything."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *local_page(const gaudit_sn_app *a)
{
    /* Translators: %s is a snap's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s was installed from a file, not from the store: it is never updated, and the store has "
           "not signed it."),
        a->title);
    g_autofree char *cmd = g_strdup_printf("sudo snap refresh --amend %s", a->name);
    return gaudit_fix_page_new(
        P_("Installed From a File"), problem,
        P_("If the store has the same snap, this switches it to the store's, which then gets updates. "
           "If you built it yourself, or it comes from somewhere you trust, it stays as it is until you "
           "install a newer file."),
        cmd, P_("snapd replaces the snap with the store's; its data stays."), NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *held_page(const gaudit_sn_app *a)
{
    g_autofree char *problem = a->held == 2 ? g_strdup_printf(P_("%s is held from updates "
                                                                 "indefinitely."), a->title)
                                            : g_strdup_printf(P_("%s is held from updates for now."), a->title);
    g_autofree char *cmd = g_strdup_printf("sudo snap refresh --unhold %s", a->name);
    return gaudit_fix_page_new(
        P_("Held From Updates"), problem,
        P_("Someone held it on purpose, maybe because a new version broke something. Until it is let "
           "go, it gets no fixes. This lets snapd update it again as usual."),
        cmd, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *left_page(const gaudit_sn_left *l)
{
    g_autofree char *problem = strcmp(l->kind, "base") == 0
        ? g_strdup_printf(P_("%s is a base, what snaps are built on, and no installed snap uses it."), l->name)
        : g_strdup_printf(P_("%s holds shared content, such as themes or libraries, and no installed snap uses it."),
                          l->name);
    g_autofree char *cmd = g_strdup_printf("sudo snap remove %s", l->name);
    return gaudit_fix_page_new(
        P_("Left Behind"), problem,
        P_("It was most likely installed with a snap that is gone, and left. If you no longer need it, "
           "this removes it. Removing it is your choice; the program never removes anything."),
        cmd, P_("snapd refuses to remove what something still needs."), NULL, NULL, NULL, NULL);
}

/* --- The whole list of Snaps in a Sandbox -----------------------------------
 *
 * Behind the chevron in the group's header: every snap the group holds,
 * those that may leave their sandbox first, each leading to its fix as its
 * row in the report does. The same split as the rule's, with the same
 * table of interfaces: no sandbox, or an interface out of it; or nothing
 * far beyond it (no wide interface, and not without updates). */

/* The kinds of the snap's connections, as GAUDIT_SN_IFACE_* bits. */
static unsigned conn_kinds(GPtrArray *lines, const char *snap)
{
    unsigned kinds = 0;
    for (guint i = 0; i < lines->len; i++) {
        gaudit_sn_conn c;
        if (gaudit_sn_parse_conn(g_ptr_array_index(lines, i), &c) == 0 && strcmp(c.snap, snap) == 0)
            kinds |= 1u << gaudit_sn_iface_kind_of(c.iface, c.write);
    }
    return kinds;
}

static gboolean may_leave(const gaudit_sn_app *a, unsigned kinds)
{
    return strcmp(a->confinement, "strict") != 0 || (kinds & (1u << GAUDIT_SN_IFACE_ESCAPE)) != 0;
}

static gboolean stays_within(const gaudit_sn_app *a, unsigned kinds)
{
    return !may_leave(a, kinds) && !a->local && a->held == 0 && (kinds & (1u << GAUDIT_SN_IFACE_WIDE)) == 0;
}

typedef struct {
    GPtrArray *lines;
    guint item;
    char fix[16];
} SnapRow;

static void snap_row_free(gpointer p)
{
    SnapRow *r = p;
    g_ptr_array_unref(r->lines);
    g_free(r);
}

static void on_snap_row(AdwActionRow *row, gpointer data)
{
    SnapRow *r = data;
    AdwNavigationPage *page = gaudit_snap_fix_page(r->fix, r->lines, r->item);
    if (page == NULL)
        return;
    gaudit_window_page_from_fix(page, "core.snap", r->fix, g_ptr_array_index(r->lines, r->item));
    gaudit_window_open_page(GTK_WIDGET(row), page);
}

static void add_snap_rows(AdwPreferencesGroup *group, GPtrArray *lines, gboolean leaving, guint *n)
{
    for (guint i = 0; i < lines->len; i++) {
        gaudit_sn_app a;
        if (gaudit_sn_parse_app(g_ptr_array_index(lines, i), &a) != 0 || strcmp(a.type, "app") != 0)
            continue;
        unsigned kinds = conn_kinds(lines, a.name);
        if (!(leaving ? may_leave(&a, kinds) : stays_within(&a, kinds)))
            continue;
        g_autofree char *title = g_utf8_make_valid(a.title, -1);
        GtkWidget *row = adw_action_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row),
                                    leaving ? P_("May leave its sandbox") : P_("Stays within its sandbox"));
        adw_action_row_add_prefix(ADW_ACTION_ROW(row),
                                  gaudit_verdict_icon_new(leaving ? GAUDIT_VERDICT_WARNING : GAUDIT_VERDICT_OK));
        if (leaving) {
            /* The fix its row has, as the rule picks it: its connections
             * first, then no sandbox. */
            SnapRow *r = g_new0(SnapRow, 1);
            r->lines = g_ptr_array_ref(lines);
            r->item = i;
            gboolean conns = (kinds & ((1u << GAUDIT_SN_IFACE_ESCAPE) | (1u << GAUDIT_SN_IFACE_WIDE))) != 0;
            g_strlcpy(r->fix, conns ? "reach" : "classic", sizeof r->fix);
            adw_action_row_add_suffix(ADW_ACTION_ROW(row), gtk_image_new_from_icon_name("go-next-symbolic"));
            gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), TRUE);
            g_signal_connect_data(row, "activated", G_CALLBACK(on_snap_row), r,
                                  (GClosureNotify)(void (*)(void))snap_row_free, 0);
        }
        adw_preferences_group_add(group, row);
        (*n)++;
    }
}

static AdwNavigationPage *sandbox_page(GPtrArray *lines)
{
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    guint n = 0;
    add_snap_rows(group, lines, TRUE, &n);
    add_snap_rows(group, lines, FALSE, &n);
    if (n == 0) {
        g_object_unref(g_object_ref_sink(group));
        return NULL;
    }
    AdwStatusPage *status = ADW_STATUS_PAGE(adw_status_page_new());
    gaudit_status_page_top(status);
    adw_status_page_set_icon_name(status, "gaudit-status-info-symbolic");
    adw_status_page_set_title(status, P_("Snaps in a Sandbox"));
    /* Translators: %u is a count of snaps. */
    g_autofree char *lead = g_strdup_printf(P_("All %u snaps in the group, those that may leave their sandbox first."), n);
    adw_status_page_set_description(status, lead);
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_child(ADW_CLAMP(clamp), GTK_WIDGET(group));
    adw_status_page_set_child(status, clamp);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), GTK_WIDGET(status));
    gtk_widget_set_vexpand(scroll, TRUE);
    return gaudit_page_wrap(scroll, P_("Snaps in a Sandbox"), NULL);
}

static AdwNavigationPage *fix_page_inner(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    if (strcmp(fix_id, "library") == 0) {
        /* The library the collector needs, from the backend's own table. */
        const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
        const gaudit_capability *cap = pkg != NULL && pkg->capability != NULL ? pkg->capability("libjson-glib")
                                                                             : NULL;
        if (cap == NULL || cap->packages == NULL || cap->packages[0] == NULL)
            return NULL;
        return gaudit_missing_software_page_new(pkg, P_("Software needed to check snaps is missing"),
                                                cap->packages);
    }
    if (strcmp(fix_id, "sandbox-all") == 0)
        return sandbox_page(lines);
    if (strcmp(fix_id, "left") == 0) {
        gaudit_sn_left l;
        return gaudit_sn_parse_left(g_ptr_array_index(lines, item), &l) == 0 ? left_page(&l) : NULL;
    }
    gaudit_sn_app a;
    if (gaudit_sn_parse_app(g_ptr_array_index(lines, item), &a) != 0)
        return NULL;
    if (strcmp(fix_id, "reach") == 0)
        return reach_page(&a, lines);
    if (strcmp(fix_id, "classic") == 0 && strcmp(a.confinement, "strict") != 0)
        return classic_page(&a);
    if (strcmp(fix_id, "local") == 0 && a.local)
        return local_page(&a);
    if (strcmp(fix_id, "held") == 0 && a.held > 0)
        return held_page(&a);
    return NULL;
}

/* Each page names the wiki page of the problem it is about, one page per
 * kind of problem, never from the rule. */
AdwNavigationPage *gaudit_snap_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    static const struct { const char *id, *wiki; } pages[] = {
        { "library", "Software-That-Is-Missing" },
        { "left", "Left-Behind" },
        { "reach", "What-a-Sandbox-Lets-Through" },
        { "classic", "What-a-Sandbox-Lets-Through" },
        { "local", "Software-That-Lost-Its-Source-of-Updates" },
        { "held", "Software-That-Lost-Its-Source-of-Updates" },
    };
    AdwNavigationPage *page = fix_page_inner(fix_id, lines, item);
    for (gsize i = 0; page != NULL && fix_id != NULL && i < G_N_ELEMENTS(pages); i++)
        if (strcmp(fix_id, pages[i].id) == 0)
            gaudit_fix_page_set_more(page, pages[i].wiki);
    return page;
}
