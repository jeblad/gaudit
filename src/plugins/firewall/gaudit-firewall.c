/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-firewall.h"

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
    char value[GAUDIT_LAN_NET_MAX];
    *last = gaudit_fw_parse_end(line, &e) == 0;
    if (*last || gaudit_fw_parse_program(line, &p) == 0 || gaudit_fw_parse_listening(line, &l) == 0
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
    char *run[5];
    const char *explain[6];
    GauditFixStep step;
} FwStep;

/* What a service is, in a phrase, for the step that lets it in. */
static const char *service_what(const char *op)
{
    if (strcmp(op, "ufw-allow-ssh") == 0)
        return P_("SSH: logging in to this computer from another one.");
    if (strcmp(op, "ufw-allow-kdeconnect") == 0)
        return P_("KDE Connect: your phone and this computer working together.");
    if (strcmp(op, "ufw-allow-syncthing") == 0)
        return P_("Syncthing: keeping folders in step with your other devices.");
    if (strcmp(op, "ufw-allow-gsconnect-tcp") == 0)
        return P_("GSConnect: KDE Connect for GNOME, your phone and this computer working together. "
                  "It takes two steps, one for each kind of connection (TCP and UDP).");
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
        a->explain[n++] = P_("allow from lets it in only from that network, one the computer is on "
                             "now, never from anywhere.");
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
    } else if (strcmp(op, "ufw-enable") == 0) {
        a->explain[n++] = P_("enable switches ufw on now, and at every start. From then on, "
                             "incoming connections are turned away unless a rule allows them.");
        a->explain[n++] = P_("--force goes on without asking. ufw would otherwise ask whether a "
                             "remote session, such as SSH, may be cut, and nothing could answer "
                             "it from here.");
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
            f->ufw_on = p.on == 1;
        } else if (gaudit_fw_parse_program(line, &p) == 0 && p.id == GAUDIT_FW_FIREWALLD && p.installed) {
            f->have_firewalld = TRUE;
        }
    }
}

/* --- Switching a program on ------------------------------------------------- */

static AdwNavigationPage *enable_page(const gaudit_fw_program *p, GPtrArray *lines)
{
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

AdwNavigationPage *gaudit_firewall_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    const char *line = g_ptr_array_index(lines, item);
    if (strcmp(fix_id, "gui") == 0) {
        gaudit_fw_end e;
        return gaudit_fw_parse_end(line, &e) == 0 ? gui_page(lines) : NULL;
    }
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
    if (strcmp(fix_id, "enable") == 0 && p.on == 0)
        return enable_page(&p, lines);
    if (strcmp(fix_id, "ipv6") == 0 && p.id == GAUDIT_FW_UFW && p.ipv6 == 0)
        return ipv6_page();
    return NULL;
}

/* --- Set Up the Firewall (John, 2026-11-21) ---------------------------------
 *
 * A shallow setup aimed at a safe computer: ufw turns away what no rule
 * lets in, and the page offers to let in only the services there is
 * reason to believe the user needs, each from the local networks only.
 * With a graphical firewall program installed, the setting is left to it.
 * Nothing runs until the user presses Run on a step. */

static const char *tool_title(int t)
{
    switch (t) {
    case 0: return "Gufw";
    case 1: return P_("Firewall (firewall-config)");
    default: return P_("Firewall in System Settings (plasma-firewall)");
    }
}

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

#define OUTSIDE_NOTE \
    P_("This lets services in from the local network only. For this computer to be reached from " \
       "beyond it, the router, and any firewall in front of it, has to be set up too; the program " \
       "does not touch those.")

AdwNavigationPage *gaudit_firewall_setup_page(void)
{
    const GauditTaskInfo *task = gaudit_task_by_id("core.firewall");
    GPtrArray *lines = task != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    const char *title = P_("Set Up the Firewall");
    if (lines == NULL)
        return gaudit_fix_page_new(
            title, P_("Nothing is known about the firewall yet."),
            P_("Open the report first: it looks at how the firewall is set up, and this page "
               "builds on what it finds."),
            NULL, NULL, NULL, NULL, NULL, NULL);

    Found f;
    found_read(lines, &f);
    GString *tools = g_string_new(NULL);
    for (int t = 0; t < GAUDIT_FW_TOOL_COUNT; t++)
        if (f.tool[t])
            g_string_append_printf(tools, "%s%s", tools->len > 0 ? ", " : "", tool_title(t));
    if (tools->len > 0) {
        /* Translators: %s names one or more programs, e.g. "Gufw". */
        g_autofree char *problem = g_strdup_printf(
            P_("A program for setting up the firewall is installed: %s."), tools->str);
        g_string_free(tools, TRUE);
        g_ptr_array_unref(f.nets);
        return gaudit_fix_page_new(
            title, problem,
            P_("Set the firewall up there. Two programs setting up the same firewall get in each "
               "other's way, so this page leaves it to that one."),
            NULL, OUTSIDE_NOTE, NULL, NULL, NULL, NULL);
    }
    g_string_free(tools, TRUE);
    if (!f.have_ufw) {
        g_ptr_array_unref(f.nets);
        return gaudit_fix_page_new(
            title, P_("This page sets up ufw, which is not installed."),
            P_("The report shows which firewall this computer has, and leads to choosing one when "
               "there is none."),
            NULL, NULL, NULL, NULL, NULL, NULL);
    }
    if (f.nets->len == 0) {
        g_ptr_array_unref(f.nets);
        return gaudit_fix_page_new(
            title, P_("This computer is on no network with a way out right now."),
            P_("Services are let in from the local network this computer is on. Connect to it, "
               "then open the report again so this page knows the network."),
            NULL, OUTSIDE_NOTE, NULL, NULL, NULL, NULL);
    }

    GArray *steps = g_array_new(FALSE, TRUE, sizeof(FwStep));
    for (int sv = 0; sv < GAUDIT_FW_SERVICE_COUNT; sv++) {
        if (!f.service[sv])
            continue;
        const char *ops[2];
        gsize n_ops = service_ops(sv, ops);
        for (guint i = 0; i < f.nets->len; i++)
            for (gsize o = 0; o < n_ops; o++) {
                FwStep st = { 0 };
                if (fw_step(&st, ops[o], g_ptr_array_index(f.nets, i)))
                    g_array_append_val(steps, st);
            }
    }
    g_ptr_array_unref(f.nets);
    /* Last, a program to see and change the rules: none is installed, or
     * this page would have left the setting to it. */
    guint n_services = steps->len;
    FwStep gui = { 0 };
    if (gui_step(&f, &gui))
        g_array_append_val(steps, gui);
    if (steps->len == 0) {
        g_array_unref(steps);
        return gaudit_fix_page_new(
            title, P_("Nothing was found that needs to be let in."),
            P_("ufw turns away every connection no rule allows. The program offers to let in only "
               "services it has reason to believe you use, installed and switched on: SSH, KDE "
               "Connect, GSConnect and Syncthing. None of them is here."),
            NULL, OUTSIDE_NOTE, NULL, NULL, NULL, NULL);
    }
    /* The steps point into the array's elements; the page copies them. */
    g_autofree GauditFixStep *s = g_new0(GauditFixStep, steps->len);
    for (guint i = 0; i < steps->len; i++) {
        FwStep *st = &g_array_index(steps, FwStep, i);
        st->step.command = st->shown;
        st->step.run_args = (const char *const *)st->run;
        st->step.explain = st->explain;
        if (st->run[3] != NULL)
            st->run[3] = st->net;
        s[i] = st->step;
    }
    if (n_services == 0) {
        g_autofree char *how = g_strdup_printf(
            /* Translators: %s is a program, e.g. "Gufw". */
            P_("No service was found that needs to be let in: ufw turns away every connection no "
               "rule allows. %s shows what may come in, and lets you change it, without commands; "
               "it is recommended, not required."),
            gui_name(&f));
        AdwNavigationPage *page = gaudit_fix_page_new_steps(
            title, P_("Nothing was found that needs to be let in."), how, s, steps->len,
            OUTSIDE_NOTE, recollect, NULL, NULL);
        g_array_unref(steps);
        return page;
    }
    AdwNavigationPage *page = gaudit_fix_page_new_steps(
        title,
        P_("ufw turns away every connection no rule allows. These programs on this computer wait "
           "for connections from your other devices, so each can be let in from the local "
           "network, if you use it."),
        f.ufw_on
            ? P_("Run the steps for the ones you use, and skip the others. Nothing is required, "
                 "and nothing runs until you press a step's run button.")
            : P_("Run the steps for the ones you use, and skip the others. ufw is switched off; "
                 "the rules can be added first, and it is switched on from the report. Nothing "
                 "runs until you press a step's run button."),
        s, steps->len, OUTSIDE_NOTE, recollect, NULL, NULL);
    g_array_unref(steps);
    return page;
}
