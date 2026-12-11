/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-firewall.h"
#include "gaudit-places.h"

#include "apt-ops.h"
#include "firewall.h"
#include "gaudit-category.h"
#include "gaudit-report-run.h"
#include "gaudit-session.h"
#include "gaudit-task.h"
#include "gaudit-task-page.h"
#include "gaudit/backend.h"
#include "gaudit/run.h"
#include "lan.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_FIREWALL_DOMAIN, s)

gboolean gaudit_firewall_line(const char *line, gboolean *last)
{
    gaudit_fw_program p;
    gaudit_fw_listening l;
    gaudit_fw_end e;
    gaudit_fw_bridge b;
    gaudit_fw_forward fwd;
    gaudit_fw_port port;
    gaudit_fw_netguard ng;
    gaudit_fw_place place;
    char value[GAUDIT_LAN_NET_MAX];
    *last = gaudit_fw_parse_end(line, &e) == 0;
    /* Places is switched on: its part of the report follows the network. */
    if (gaudit_fw_parse_netguard(line, &ng) == 0 && ng.on)
        gaudit_places_follow();
    if (*last || gaudit_fw_parse_program(line, &p) == 0 || gaudit_fw_parse_listening(line, &l) == 0
        || gaudit_fw_parse_bridge(line, &b) == 0 || gaudit_fw_parse_forward(line, &fwd) == 0
        || gaudit_fw_parse_port(line, &port) == 0 || gaudit_fw_parse_netguard(line, &ng) == 0
        || gaudit_fw_parse_place(line, &place) == 0
        || gaudit_fw_parse_item(line, value, sizeof value) != NULL)
        return TRUE;
    /* The rules, from the helper (the session takes them from no one else). */
    gaudit_run_event ev;
    return gaudit_run_parse_line(line, &ev) == 0 && ev.type == GAUDIT_RUN_EVENT_FIREWALL;
}

/* --- After a change: the collection again ---------------------------------- */

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

/* The rules are read again (the lease from the step that ran still holds),
 * so the report says what is so now, never what the step should have done. */
static void recollect(gpointer data)
{
    (void)data;
    const GauditTaskInfo *task = gaudit_task_by_id("core.firewall");
    if (task == NULL)
        return;
    const char *command = gaudit_cache_command(task);
    if (command == NULL)
        command = gaudit_task_home_command(task, GAUDIT_LEVEL_NORMAL);
    gaudit_session_run(command, NULL, on_recollected, NULL);
}

/* --- Steps from the shared table -----------------------------------------------
 *
 * The command shown is the helper's argv (common/apt-ops.h of Updates, the
 * one table of system-tool operations), and what each part does is said
 * in plain words, so pressing Run or copying it is an informed choice. A
 * network is one the collection found; the helper finds them again itself
 * and runs the step only for one of them. */

typedef struct {
    char shown[256];
    char net[GAUDIT_LAN_NET_MAX];
    const char *title;
    char line[200];  /* what this step does, for the service page */
    char *run[5];
    const char *explain[6];
    GauditFixStep step;
} FwStep;

/* What a service is, in a phrase, for the step that lets it in. */
static const char *service_what(const char *op)
{
    if (strcmp(op, "ufw-allow-ssh") == 0)
        return P_("SSH lets you log in to this computer from another one.");
    if (strcmp(op, "ufw-allow-kdeconnect") == 0)
        return P_("KDE Connect lets your phone and this computer work together.");
    if (strcmp(op, "ufw-allow-syncthing") == 0)
        return P_("Syncthing keeps folders in step with your other devices.");
    if (strcmp(op, "ufw-allow-gsconnect-tcp") == 0)
        return P_("GSConnect is KDE Connect for GNOME: your phone and this computer work together. It "
                  "takes two steps, one for each kind of connection (TCP and UDP).");
    if (strcmp(op, "ufw-allow-gsconnect-udp") == 0)
        return P_("GSConnect, the second of its two steps (UDP).");
    return NULL;
}

static gboolean fw_step(FwStep *a, const char *op, const char *net)
{
    const gaudit_apt_op *o = gaudit_apt_op_find(op);
    if (o == NULL)
        return FALSE;
    const char *args[1] = { net };
    size_t n_args = net != NULL ? 1 : 0;
    if (net != NULL)
        g_strlcpy(a->net, net, sizeof a->net);
    if (gaudit_apt_op_shown(o, n_args > 0 ? args : NULL, n_args, a->shown, sizeof a->shown) != 0)
        return FALSE;
    gsize k = 0;
    a->run[k++] = (char *)"session";
    a->run[k++] = (char *)"run";
    a->run[k++] = (char *)o->name;
    if (net != NULL)
        a->run[k++] = a->net;
    a->run[k] = NULL;
    gsize n = 0;
    const char *what = service_what(op);
    if (what != NULL) {
        a->explain[n++] = what;
        a->explain[n++] = P_("ufw allow adds a rule. The address after from is your local network, so only "
                             "computers on it are let in, never anyone else.");
    } else if (strcmp(op, "install-gufw") == 0 || strcmp(op, "install-firewall-config") == 0) {
        a->explain[n++] = strcmp(op, "install-gufw") == 0
            ? P_("Gufw: a program to see and change ufw's rules without commands. Recommended, not "
                 "required.")
            : P_("firewall-config: a program to see and change firewalld's rules without commands. "
                 "Recommended, not required.");
        a->explain[n++] = P_("install installs the program from your software sources, with what it "
                             "needs.");
        a->explain[n++] = P_("-y answers yes on your behalf, so it does not stop to ask.");
        a->explain[n++] = P_("The two --force-conf options: where you have changed a settings file "
                             "and the package brings a new one, your version is kept.");
    } else if (strcmp(op, "ufw-unit-enable") == 0) {
        a->explain[n++] = P_("enable --now starts ufw's service now, and at every start, so its rules are "
                             "loaded again. ufw's own setting says on already.");
        a->explain[n++] = P_("If it says the unit is masked, run sudo systemctl unmask ufw.service first.");
    } else if (strcmp(op, "ufw-enable") == 0) {
        a->explain[n++] = P_("enable switches ufw on now, and at every start. From then on, "
                             "incoming connections are turned away unless a rule allows them.");
        a->explain[n++] = P_("--force goes on without asking. ufw would otherwise ask whether a "
                             "remote session, such as SSH, may be cut. Nothing could answer that "
                             "from here.");
    } else {
        a->explain[n++] = P_("enable --now switches firewalld on now, and at every start. Its "
                             "default zone decides what may come in.");
    }
    a->explain[n++] = P_("sudo runs it with administrator rights. From this page, the switch in the header "
                         "bar asks for the password.");
    a->explain[n] = NULL;
    a->step = (GauditFixStep){ a->shown, (const char *const *)a->run, a->explain, NULL };
    return TRUE;
}

/* What the collection found: the local networks, the services, the
 * tools, whether something listens on SSH's port. */
typedef struct {
    GPtrArray *nets;      /* char * */
    gboolean service[GAUDIT_FW_SERVICE_COUNT];
    gboolean tool[GAUDIT_FW_TOOL_COUNT];
    gboolean ssh_listens;
    gboolean have_ufw, ufw_on, have_firewalld;
    gboolean ufw_unit_off;  /* on in its setting, its service not started */
} Found;

static void found_read(GPtrArray *lines, Found *f)
{
    memset(f, 0, sizeof *f);
    f->nets = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        const char *line = g_ptr_array_index(lines, i);
        char value[GAUDIT_LAN_NET_MAX];
        const char *head = gaudit_fw_parse_item(line, value, sizeof value);
        gaudit_fw_listening l;
        gaudit_fw_program p;
        if (head != NULL && strcmp(head, "fw-lan") == 0) {
            g_ptr_array_add(f->nets, g_strdup(value));
        } else if (head != NULL && strcmp(head, "fw-service") == 0) {
            for (int s = 0; s < GAUDIT_FW_SERVICE_COUNT; s++)
                if (strcmp(value, gaudit_fw_service_name(s)) == 0)
                    f->service[s] = TRUE;
        } else if (head != NULL && strcmp(head, "fw-tool") == 0) {
            for (int t = 0; t < GAUDIT_FW_TOOL_COUNT; t++)
                if (strcmp(value, gaudit_fw_tool_name(t)) == 0)
                    f->tool[t] = TRUE;
        } else if (gaudit_fw_parse_listening(line, &l) == 0) {
            f->ssh_listens = l.status == 0 && l.ssh;
        } else if (gaudit_fw_parse_program(line, &p) == 0 && p.id == GAUDIT_FW_UFW && p.installed) {
            f->have_ufw = TRUE;
            f->ufw_unit_off = p.on == 1 && p.unit == 0;
            f->ufw_on = p.on == 1 && !f->ufw_unit_off;
        } else if (gaudit_fw_parse_program(line, &p) == 0 && p.id == GAUDIT_FW_FIREWALLD && p.installed) {
            f->have_firewalld = TRUE;
        }
    }
}

/* --- Switching a program on ------------------------------------------------- */

/* ufw's own setting on, its service not started (John, 2026-11-30). */
static AdwNavigationPage *unit_page(void)
{
    FwStep st = { 0 };
    if (!fw_step(&st, "ufw-unit-enable", NULL))
        return gaudit_fix_page_new(
            P_("Start ufw With the Computer"),
            P_("ufw is switched on in its own setting, but its service does not start, so nothing loads "
               "its rules."),
            P_("Switch its service on, and check again here."), "sudo systemctl enable --now ufw.service",
            NULL, NULL, NULL, NULL, NULL);
    st.step.command = st.shown;
    st.step.run_args = (const char *const *)st.run;
    st.step.explain = st.explain;
    return gaudit_fix_page_new_steps(
        P_("Start ufw With the Computer"),
        P_("ufw is switched on in its own setting, but its service does not start, so nothing loads its "
           "rules."),
        P_("Someone or something switched its service off. Switch it on again; afterwards, the program "
           "checks the firewall again."),
        &st.step, 1, NULL, recollect, NULL, NULL);
}

/* Two firewalls switched on at once (John, 2026-11-30): one is switched off,
 * with its own command; the program does not choose. */
static AdwNavigationPage *two_page(GPtrArray *lines)
{
    GauditFixStep steps[GAUDIT_FW_PROGRAM_COUNT];
    gsize n = 0;
    for (guint i = 0; lines != NULL && i < lines->len && n < GAUDIT_FW_PROGRAM_COUNT; i++) {
        gaudit_fw_program p;
        if (gaudit_fw_parse_program(g_ptr_array_index(lines, i), &p) != 0 || p.on != 1
            || (p.id == GAUDIT_FW_UFW && p.unit == 0))
            continue;
        /* Fixed texts, to copy: switching one off is the user's choice. */
        const char *command = p.id == GAUDIT_FW_UFW ? "sudo ufw disable"
                            : p.id == GAUDIT_FW_FIREWALLD ? "sudo systemctl disable --now firewalld.service"
                                                          : "sudo systemctl disable --now nftables.service";
        steps[n++] = (GauditFixStep){ command, NULL, NULL, NULL };
    }
    return gaudit_fix_page_new_steps(
        P_("Two Firewalls"),
        P_("More than one firewall is switched on. They write over each other's rules, and which hold after a "
           "restart depends on which starts last."),
        P_("Keep the one you use, and switch the other off with its own command below. Use one of "
           "the commands, not both. Afterwards, check again here."),
        steps, n, P_("The program does not choose for you."), NULL, NULL, NULL);
}

static AdwNavigationPage *enable_page(const gaudit_fw_program *p, GPtrArray *lines)
{
    if (p->id == GAUDIT_FW_UFW && p->on == 1 && p->unit == 0)
        return unit_page();
    Found f;
    found_read(lines, &f);
    /* SSH let in from each local network first, when something listens
     * for it; then the program switched on. The page copies the steps. */
    gsize max = f.nets->len + 1;
    g_autofree FwStep *steps = g_new0(FwStep, max);
    gsize n = 0;
    gboolean ssh = p->id == GAUDIT_FW_UFW && f.ssh_listens && f.nets->len > 0;
    for (guint i = 0; ssh && i < f.nets->len; i++)
        if (fw_step(&steps[n], "ufw-allow-ssh", g_ptr_array_index(f.nets, i)))
            n++;
    gboolean ok = fw_step(&steps[n], p->id == GAUDIT_FW_UFW ? "ufw-enable" : "firewalld-enable", NULL);
    g_ptr_array_unref(f.nets);
    if (!ok)
        return NULL;
    n++;
    g_autofree GauditFixStep *s = g_new0(GauditFixStep, n);
    for (gsize i = 0; i < n; i++)
        s[i] = steps[i].step;
    const char *name = gaudit_fw_program_name(p->id);
    /* Translators: %s is a program, e.g. "ufw". */
    g_autofree char *problem = g_strdup_printf(
        P_("%s is installed, but switched off, so nothing filters incoming connections."), name);
    return gaudit_fix_page_new_steps(
        P_("Switch On the Firewall"), problem,
        ssh ? P_("Something listens for SSH on this computer. If you use it from another one on "
                 "the local network, let SSH in from there first, or you will be shut out; then "
                 "switch the firewall on. An SSH session from beyond the local network may be "
                 "cut. Afterwards, the program checks the firewall again.")
            : P_("Switch it on. It starts now, and again at each start-up. Afterwards, the program "
                 "checks the firewall again."),
        s, n,
        P_("Switching the firewall off again is the program's own command, such as sudo ufw "
           "disable; it cannot be undone from here."),
        recollect, NULL, NULL);
}

/* --- A graphical program for the firewall (John, 2026-11-21) -----------------
 *
 * Recommended while ufw or firewalld is there and none is: with one, the
 * user can see what may come in and change it without commands, and the
 * program goes on only checking. Gufw for ufw, firewall-config for
 * firewalld; run from the shared table on Debian and Ubuntu, otherwise
 * the backend's own command to copy, when it knows the package. */

static const char *gui_capability(const Found *f)
{
    return f->have_ufw ? "gufw" : f->have_firewalld ? "firewall-config" : NULL;
}

/* The install step for the program, when the backend can run it. */
static gboolean gui_step(const Found *f, FwStep *st)
{
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    const char *cap = gui_capability(f);
    if (cap == NULL || pkg == NULL || g_strcmp0(pkg->name, "debian") != 0)
        return FALSE;
    return fw_step(st, strcmp(cap, "gufw") == 0 ? "install-gufw" : "install-firewall-config", NULL);
}

/* The backend's manual command, when it knows the package but cannot run it. */
static char *gui_manual(const Found *f)
{
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    const char *cap = gui_capability(f);
    const gaudit_capability *c = cap != NULL && pkg != NULL && pkg->capability != NULL
                                     ? pkg->capability(cap) : NULL;
    if (c == NULL || c->packages == NULL || c->packages[0] == NULL || pkg->manual_install_command == NULL)
        return NULL;
    g_autofree char *names = g_strjoinv(" ", (char **)c->packages);
    return g_strjoin(" ", pkg->manual_install_command, names, NULL);
}

static const char *gui_name(const Found *f)
{
    return f->have_ufw ? "Gufw" : "firewall-config";
}

static AdwNavigationPage *gui_page(GPtrArray *lines)
{
    Found f;
    found_read(lines, &f);
    g_ptr_array_unref(f.nets);
    if (gui_capability(&f) == NULL)
        return NULL;
    /* Translators: %s is a program, e.g. "Gufw". */
    g_autofree char *how = g_strdup_printf(
        P_("%s shows what may come in, and lets you change it, without commands. The program goes "
           "on checking the firewall as before; it never changes the rules itself."),
        gui_name(&f));
    const char *title = P_("A Program for the Firewall");
    const char *problem = P_("No program for seeing and changing the firewall's rules is installed, "
                             "so they can only be changed with commands.");
    const char *note = P_("This is a recommendation: the firewall works as well without it.");
    FwStep st = { 0 };
    if (gui_step(&f, &st)) {
        st.step.command = st.shown;
        st.step.run_args = (const char *const *)st.run;
        st.step.explain = st.explain;
        return gaudit_fix_page_new_steps(title, problem, how, &st.step, 1, note, recollect, NULL, NULL);
    }
    g_autofree char *manual = gui_manual(&f);
    return gaudit_fix_page_new(title, problem, how, manual, note, NULL, NULL, NULL, NULL);
}

/* ufw's own IPv6 setting: a line in its settings file, which the user
 * edits as administrator; then ufw reads it again. */
static AdwNavigationPage *ipv6_page(void)
{
    return gaudit_fix_page_new(
        P_("Filter IPv6 Too"),
        P_("ufw filters incoming IPv4 connections, but its own setting leaves IPv6 out, and this "
           "computer can be reached over IPv6."),
        P_("Open /etc/default/ufw as administrator and change the line IPV6=no to IPV6=yes. Then "
           "have ufw read its settings again with this command, and check again here."),
        "sudo ufw reload",
        P_("ufw's rules for IPv6 are the same as for IPv4, so what you allow is allowed both ways."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *service_page(const char *id, GPtrArray *lines);

AdwNavigationPage *gaudit_firewall_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    const char *line = g_ptr_array_index(lines, item);
    if (strcmp(fix_id, "gui") == 0) {
        gaudit_fw_end e;
        return gaudit_fw_parse_end(line, &e) == 0 ? gui_page(lines) : NULL;
    }
    if (strcmp(fix_id, "two") == 0) {
        gaudit_fw_end e;
        return gaudit_fw_parse_end(line, &e) == 0 ? two_page(lines) : NULL;
    }
    if (strcmp(fix_id, "service") == 0) {
        char value[GAUDIT_LAN_NET_MAX];
        const char *head = gaudit_fw_parse_item(line, value, sizeof value);
        return head != NULL && strcmp(head, "fw-service") == 0 ? service_page(value, lines) : NULL;
    }
    if (strcmp(fix_id, "places") == 0)
        return gaudit_places_page_new(lines, item, recollect);
    if (strcmp(fix_id, "choose") == 0) {
        gaudit_fw_end e;
        const GauditCategory *firewalls = gaudit_category_for_probe("status.firewall");
        return gaudit_fw_parse_end(line, &e) == 0 && firewalls != NULL
                   ? gaudit_category_page_new(firewalls, gaudit_pkg_backend_default())
                   : NULL;
    }
    gaudit_fw_program p;
    if (gaudit_fw_parse_program(line, &p) != 0 || !p.installed)
        return NULL;
    if (strcmp(fix_id, "enable") == 0 && (p.on == 0 || (p.id == GAUDIT_FW_UFW && p.on == 1 && p.unit == 0)))
        return enable_page(&p, lines);
    if (strcmp(fix_id, "ipv6") == 0 && p.id == GAUDIT_FW_UFW && p.ipv6 == 0)
        return ipv6_page();
    return NULL;
}

/* --- A service let in from the local network (John, 2026-11-29) --------------
 *
 * Each service the collection found, a row of the report's, leads here:
 * its steps let it in from each local network this computer is on, never
 * from anywhere. Nothing runs until the user presses a step's run button. */

#define OUTSIDE_NOTE \
    P_("This lets the service in from the local network only. For this computer to be reached from " \
       "beyond it, the router, and any firewall in front of it, has to be set up too; the program " \
       "does not touch those.")

#define SERVICE_NOTE \
    P_("There is one step for each network this computer is on, such as the home Wi-Fi and a cable; " \
       "you only need the one you use it from. Each step adds one rule with ufw allow. The address " \
       "after from is the network, so only computers on it are let in. sudo runs the command with " \
       "administrator rights; from this page, the switch in the header bar asks for the password. " \
       "The rule lets the service in from the local network only. For this computer to be reached " \
       "from beyond it, the router, and any firewall in front of it, has to be set up too; the " \
       "program does not touch those.")

/* The operations that let service s in. */
static gsize service_ops(int s, const char **ops)
{
    switch (s) {
    case 0: ops[0] = "ufw-allow-ssh"; return 1;
    case 1: ops[0] = "ufw-allow-kdeconnect"; return 1;
    case 2: ops[0] = "ufw-allow-gsconnect-tcp"; ops[1] = "ufw-allow-gsconnect-udp"; return 2;
    default: ops[0] = "ufw-allow-syncthing"; return 1;
    }
}

static const char *service_title(int s)
{
    switch (s) {
    case 0: return P_("Let SSH In");
    case 1: return P_("Let KDE Connect In");
    case 2: return P_("Let GSConnect In");
    default: return P_("Let Syncthing In");
    }
}

static const char *service_problem(int s)
{
    switch (s) {
    case 0:
        return P_("ufw turns away every connection that no rule lets in. That includes you logging in to "
                  "this computer from another one with SSH.");
    case 1:
        return P_("ufw turns away every connection that no rule lets in. That includes your phone "
                  "reaching this computer with KDE Connect.");
    case 2:
        return P_("ufw turns away every connection that no rule lets in. That includes your phone "
                  "reaching this computer with GSConnect.");
    default:
        return P_("ufw turns away every connection that no rule lets in. That includes your other "
                  "devices keeping folders in step with Syncthing.");
    }
}

/* The first and last address of an IPv4 network such as 192.168.1.0/24,
 * for the page to say who is let in. FALSE for anything else (IPv6). */
static gboolean net_range(const char *net, char *first, char *last, gsize len)
{
    unsigned a, b, c, d, bits;
    char tail;
    if (sscanf(net, "%u.%u.%u.%u/%u%c", &a, &b, &c, &d, &bits, &tail) != 5 || a > 255 || b > 255
        || c > 255 || d > 255 || bits < 8 || bits > 30)
        return FALSE;
    guint32 ip = (a << 24) | (b << 16) | (c << 8) | d;
    guint32 mask = ~0u << (32 - bits);
    guint32 lo = (ip & mask) + 1, hi = ((ip & mask) | ~mask) - 1;
    g_snprintf(first, len, "%u.%u.%u.%u", lo >> 24, (lo >> 16) & 255, (lo >> 8) & 255, lo & 255);
    g_snprintf(last, len, "%u.%u.%u.%u", hi >> 24, (hi >> 16) & 255, (hi >> 8) & 255, hi & 255);
    return TRUE;
}

/* What one step of a service page is for, and who it lets in. The
 * explanation of the command's parts stands once, in the page's note,
 * never under each step (John, 2026-12-05). */
static void service_step_line(FwStep *a, const char *op, const char *net)
{
    const char *why;
    if (strcmp(op, "ufw-allow-ssh") == 0)
        why = P_("Use this if you log in to this computer from another one on this network.");
    else if (strcmp(op, "ufw-allow-kdeconnect") == 0)
        why = P_("Use this if your phone connects to this computer over this network, with KDE Connect.");
    else if (strcmp(op, "ufw-allow-syncthing") == 0)
        why = P_("Use this if your other devices keep folders in step with this computer over this "
                 "network, with Syncthing.");
    else if (strcmp(op, "ufw-allow-gsconnect-tcp") == 0)
        why = P_("Use this if your phone connects to this computer over this network, with GSConnect. "
                 "This step is for TCP; the next one is for UDP. Both are needed.");
    else
        why = P_("The second step for GSConnect on this network, for UDP. It goes together with the one "
                 "before it, for TCP.");
    char first[20], last[20];
    if (strcmp(net, "fe80::/10") == 0)
        g_snprintf(a->line, sizeof a->line, "%s",
                   P_("Only computers on the same Wi-Fi or cable, with the automatic IPv6 addresses that "
                      "start with fe80, are let in."));
    else if (net_range(net, first, last, sizeof first))
        g_snprintf(a->line, sizeof a->line,
                   P_("Only computers with an address from %s to %s are let in."), first, last);
    else
        g_snprintf(a->line, sizeof a->line, P_("Only computers on the network %s are let in."), net);
    a->explain[0] = why;
    a->explain[1] = a->line;
    a->explain[2] = NULL;
    a->title = strcmp(net, "fe80::/10") == 0 ? P_("Local network with IPv6, automatic addresses")
               : strchr(net, ':') != NULL    ? P_("Local network with IPv6")
                                             : P_("Local network with IPv4");
}

static AdwNavigationPage *service_page(const char *id, GPtrArray *lines)
{
    int sv = -1;
    for (int k = 0; k < GAUDIT_FW_SERVICE_COUNT; k++)
        if (strcmp(id, gaudit_fw_service_name(k)) == 0)
            sv = k;
    if (sv < 0)
        return NULL;
    Found f;
    found_read(lines, &f);
    const char *title = service_title(sv);
    if (f.nets->len == 0) {
        g_ptr_array_unref(f.nets);
        return gaudit_fix_page_new(
            title, P_("This computer is not connected to a network right now."),
            P_("Services are let in from the local network this computer is on. Connect to it, "
               "then check again so the program knows the network."),
            NULL, OUTSIDE_NOTE, NULL, NULL, NULL, NULL);
    }
    const char *ops[2];
    gsize n_ops = service_ops(sv, ops);
    GArray *steps = g_array_new(FALSE, TRUE, sizeof(FwStep));
    for (guint i = 0; i < f.nets->len; i++)
        for (gsize o = 0; o < n_ops; o++) {
            FwStep st = { 0 };
            if (fw_step(&st, ops[o], g_ptr_array_index(f.nets, i))) {
                service_step_line(&st, ops[o], g_ptr_array_index(f.nets, i));
                g_array_append_val(steps, st);
            }
        }
    g_ptr_array_unref(f.nets);
    /* The steps point into the array's elements; the page copies them. */
    g_autofree GauditFixStep *st = g_new0(GauditFixStep, steps->len);
    for (guint i = 0; i < steps->len; i++) {
        FwStep *a = &g_array_index(steps, FwStep, i);
        a->step.command = a->shown;
        a->step.run_args = (const char *const *)a->run;
        a->step.explain = a->explain;
        a->explain[1] = a->line;
        if (a->run[3] != NULL)
            a->run[3] = a->net;
        st[i] = a->step;
    }
    g_autofree const char **titles = g_new0(const char *, steps->len + 1);
    for (guint i = 0; i < steps->len; i++)
        titles[i] = g_array_index(steps, FwStep, i).title;
    AdwNavigationPage *page = gaudit_fix_page_new_steps_titled(
        title,
        service_problem(sv),
        f.ufw_on ? P_("If you do not use it that way, leave it as it is. If you do, let it in from "
                      "your local network with the steps below. Afterwards, the program checks "
                      "the firewall again.")
                 : P_("If you do not use it that way, leave it as it is. If you do, add the rule "
                      "first with the steps below. ufw is switched off now; switch it on from the "
                      "report afterwards."),
        st, titles, steps->len, SERVICE_NOTE, recollect, NULL, NULL);
    g_array_unref(steps);
    return page;
}

/* --- Set Up, when there is no firewall (John, 2026-11-29) ----------------------
 *
 * ufw or firewalld, the distribution's usual first; each installed, then
 * switched on (with SSH let in from the local network first, for ufw,
 * when something listens for it); then its graphical program, or none. On
 * Debian and Ubuntu each step runs through the helper; elsewhere the
 * backend's own command is to copy. */

typedef struct {
    FwStep steps[2][GAUDIT_LAN_MAX + 2];
    FwStep gui[2];
    GauditFixStep fix[2][GAUDIT_LAN_MAX + 2];
    GauditFixStep gui_fix[2];
    char manual[2][3][256];  /* install, switch on, graphical program */
    const char *titles[2][GAUDIT_LAN_MAX + 2];
    const char *gui_titles[2][1];
    GauditSetupOption fronts[2][2];
    GauditSetupChoice choices[2];
} FwSetup;

static gboolean fw_ready(FwStep *a)
{
    a->step.command = a->shown;
    a->step.run_args = (const char *const *)a->run;
    a->step.explain = a->explain;
    if (a->run[3] != NULL)
        a->run[3] = a->net;
    return TRUE;
}

/* A command to copy only: the backend's install command for capability. */
static gboolean manual_step(char *buf, gsize len, GauditFixStep *step, const char *capability)
{
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    const gaudit_capability *cap = pkg != NULL && pkg->capability != NULL ? pkg->capability(capability) : NULL;
    if (cap == NULL || cap->packages == NULL || cap->packages[0] == NULL || pkg->manual_install_command == NULL)
        return FALSE;
    g_autofree char *names = g_strjoinv(" ", (char **)cap->packages);
    g_snprintf(buf, len, "%s %s", pkg->manual_install_command, names);
    *step = (GauditFixStep){ buf, NULL, NULL, NULL };
    return TRUE;
}

/* The choice for program k (0 ufw, 1 firewalld) into c; FALSE when the
 * backend knows no way to install it. installed: it is there already, so
 * its step is left out; tool: its graphical program is. */
static gboolean fw_choice(FwSetup *a, int k, const Found *f, gboolean debian, gboolean installed, gboolean tool)
{
    gboolean ufw = k == 0;
    gsize n = 0;
    if (installed) {
        /* Nothing to install. */
    } else if (debian && fw_step(&a->steps[k][n], ufw ? "install-ufw" : "install-firewalld", NULL)) {
        fw_ready(&a->steps[k][n]);
        a->steps[k][n].explain[0] = ufw ? P_("ufw: the firewall, from your software sources.")
                                        : P_("firewalld: the firewall, from your software sources.");
        a->fix[k][n] = a->steps[k][n].step;
    } else if (!manual_step(a->manual[k][0], sizeof a->manual[k][0], &a->fix[k][n], ufw ? "ufw" : "firewalld")) {
        return FALSE;
    }
    if (!installed)
        a->titles[k][n++] = ufw ? P_("Install ufw") : P_("Install firewalld");
    /* SSH from the local network first, so switching on does not shut it out. */
    for (guint i = 0; ufw && debian && f->ssh_listens && i < f->nets->len && n < GAUDIT_LAN_MAX + 1; i++)
        if (fw_step(&a->steps[k][n], "ufw-allow-ssh", g_ptr_array_index(f->nets, i))) {
            fw_ready(&a->steps[k][n]);
            a->fix[k][n] = a->steps[k][n].step;
            a->titles[k][n++] = P_("Let SSH in from the local network");
        }
    if (debian && fw_step(&a->steps[k][n], ufw && f->ufw_unit_off ? "ufw-unit-enable"
                                           : ufw ? "ufw-enable" : "firewalld-enable", NULL)) {
        fw_ready(&a->steps[k][n]);
        a->fix[k][n] = a->steps[k][n].step;
    } else {
        g_snprintf(a->manual[k][1], sizeof a->manual[k][1], "%s",
                   ufw ? "sudo ufw enable" : "sudo systemctl enable --now firewalld.service");
        a->fix[k][n] = (GauditFixStep){ a->manual[k][1], NULL, NULL, NULL };
    }
    a->titles[k][n++] = ufw ? P_("Switch ufw on") : P_("Switch firewalld on");
    /* Its graphical program, or none. */
    gsize nf = 0;
    gboolean gui = tool || (debian ? fw_step(&a->gui[k], ufw ? "install-gufw" : "install-firewall-config", NULL)
                                   : manual_step(a->manual[k][2], sizeof a->manual[k][2], &a->gui_fix[k],
                                                 ufw ? "gufw" : "firewall-config"));
    if (gui) {
        if (debian && !tool) {
            fw_ready(&a->gui[k]);
            a->gui_fix[k] = a->gui[k].step;
        }
        a->gui_titles[k][0] = ufw ? P_("Install Gufw") : P_("Install firewall-config");
        a->fronts[k][nf++] = (GauditSetupOption){
            .title = ufw ? "Gufw" : "firewall-config",
            .about = ufw ? P_("Shows what may come in, and lets you change ufw's rules without commands.")
                         : P_("Shows firewalld's zones and what each lets in, and lets you change them "
                              "without commands."),
            .steps = tool ? NULL : &a->gui_fix[k], .step_titles = tool ? NULL : a->gui_titles[k],
            .n_steps = tool ? 0 : 1 };
    }
    a->fronts[k][nf++] = (GauditSetupOption){
        .title = P_("No graphical program"),
        .about = ufw ? P_("ufw is set up with commands, such as sudo ufw allow. The report offers to let in, "
                          "from the local network, the services found here.")
                     : P_("firewalld is set up with commands, such as firewall-cmd.") };
    a->choices[k] = (GauditSetupChoice){
        { .title = ufw ? "ufw" : "firewalld",
          .about = ufw ? P_("Uncomplicated Firewall: simple to set up, and the usual choice on Ubuntu, Debian "
                            "and Arch. Once switched on, it turns away connections from other computers "
                            "unless a rule lets them in. Graphical program: Gufw.")
                       : P_("The usual firewall on Fedora and openSUSE. It sorts networks into zones, such as "
                            "home and public, each letting in its own services. More to take in than ufw. "
                            "Graphical program: firewall-config."),
          .steps = a->fix[k], .step_titles = a->titles[k], .n_steps = n },
        a->fronts[k], nf, 0 };
    return TRUE;
}

const char *const gaudit_firewall_setup_fixes[] = { "choose", "enable", "gui", NULL };

GtkWidget *gaudit_firewall_setup(GPtrArray *lines)
{
    /* Set up and working (John, 2026-11-29): a firewall switched on, ufw,
     * firewalld or rules by hand. Until then, what is left. */
    gboolean working = FALSE, installed[2] = { FALSE, FALSE };
    for (guint i = 0; lines != NULL && i < lines->len; i++) {
        gaudit_fw_program p;
        if (gaudit_fw_parse_program(g_ptr_array_index(lines, i), &p) != 0)
            continue;
        /* on, or its settings unread (not known to be off); ufw only when its
         * service starts too */
        if (p.installed && p.on != 0 && !(p.id == GAUDIT_FW_UFW && p.on == 1 && p.unit == 0))
            working = TRUE;
        if (p.id != GAUDIT_FW_NFTABLES)
            installed[p.id == GAUDIT_FW_UFW ? 0 : 1] = p.installed;
    }
    gboolean have = working;
    gaudit_fw_end e;
    gboolean ended = FALSE;
    for (guint i = 0; lines != NULL && i < lines->len && !ended; i++)
        ended = gaudit_fw_parse_end(g_ptr_array_index(lines, i), &e) == 0;
    if (have || !ended)
        return NULL;
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    gboolean debian = pkg != NULL && g_strcmp0(pkg->name, "debian") == 0;
    Found f;
    found_read(lines, &f);
    FwSetup *a = g_new0(FwSetup, 1);
    /* The distribution's usual one first. */
    gboolean firewalld_first = FALSE;
    for (const char *const *r = pkg != NULL ? pkg->recommended : NULL; r != NULL && *r != NULL; r++)
        if (strcmp(*r, "firewalld") == 0)
            firewalld_first = TRUE;
    GauditSetupChoice choices[2];
    gsize n = 0;
    int order[2] = { firewalld_first ? 1 : 0, firewalld_first ? 0 : 1 };
    /* One installed already: it first, so it is the one chosen. */
    if (installed[order[1]] && !installed[order[0]]) {
        int t = order[0];
        order[0] = order[1];
        order[1] = t;
    }
    gboolean tools[2] = { f.tool[0], f.tool[1] };  /* Gufw, firewall-config */
    for (int k = 0; k < 2; k++)
        if (fw_choice(a, order[k], &f, debian, installed[order[k]], tools[order[k]]))
            choices[n++] = a->choices[order[k]];
    g_ptr_array_unref(f.nets);
    if (n == 0) {
        g_free(a);
        return NULL;
    }
    for (gsize k = 0; k < n; k++)
        a->choices[k] = choices[k];
    return gaudit_setup_new(installed[0] || installed[1]
                                ? P_("A firewall is installed, but switched off, so nothing decides which "
                                     "connections from other computers may reach this one. The steps below "
                                     "are what is left.")
                                : P_("No firewall was found, so nothing decides which connections from "
                                     "other computers may reach this one. Choose one, and a graphical "
                                     "program for it if you want one."),
                            a->choices, n, 0, a, g_free);
}

GtkWidget *gaudit_firewall_group_edit(const char *edit_id, GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                     AdwPreferencesGroup *group)
{
    return strcmp(edit_id, "places") == 0 ? gaudit_places_edit(lines, rows, keep, group, recollect) : NULL;
}
