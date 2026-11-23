/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-antivirus.h"

#include "antivirus.h"
#include "apt-ops.h"
#include "gaudit-category.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "gaudit/backend.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_ANTIVIRUS_DOMAIN, s)

gboolean gaudit_antivirus_line(const char *line, gboolean *last)
{
    *last = gaudit_av_parse_end(line, NULL) == 0;
    return *last || gaudit_av_parse_clamav(line, NULL) == 0;
}

static void on_recollected(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    (void)status;
    (void)result;
    (void)data;
}

/* Looked at again, so the report says what is so now. */
static void recollect(gpointer data)
{
    (void)data;
    const GauditTaskInfo *task = gaudit_task_by_id("core.antivirus");
    if (task != NULL)
        gaudit_session_run(gaudit_task_home_command(task, GAUDIT_LEVEL_QUICK), NULL, on_recollected, NULL);
}

/* One step of the shared table (Updates' common/apt-ops.h): the command as
 * it runs, copy and run through the helper. */
typedef struct {
    char shown[256];
    char *run[4];
    const char *explain[5];
    GauditFixStep step;
} AvStep;

static gboolean av_step(AvStep *a, const char *op)
{
    const gaudit_apt_op *o = gaudit_apt_op_find(op);
    if (o == NULL || gaudit_apt_op_shown(o, NULL, 0, a->shown, sizeof a->shown) != 0)
        return FALSE;
    a->run[0] = (char *)"session";
    a->run[1] = (char *)"run";
    a->run[2] = (char *)o->name;
    a->run[3] = NULL;
    gsize n = 0;
    if (strcmp(op, "freshclam-enable") == 0) {
        a->explain[n++] = P_("enable --now switches freshclam's service on now, and at every start. It "
                             "looks for new signatures every hour.");
    } else {
        a->explain[n++] = P_("ClamTk: a program to scan files and folders, and to set up scheduled scans, "
                             "without commands.");
        a->explain[n++] = P_("install installs it from your software sources, with what it needs.");
        a->explain[n++] = P_("-y answers yes on your behalf, so it does not stop to ask.");
    }
    a->explain[n++] = P_("sudo runs it with administrator rights. From this page, the switch beside the title "
                         "asks for the password.");
    a->explain[n] = NULL;
    a->step = (GauditFixStep){ a->shown, (const char *const *)a->run, a->explain, NULL };
    return TRUE;
}

static AdwNavigationPage *freshclam_page(const gaudit_av_clamav *c)
{
    const char *problem = !c->signatures ? P_("ClamAV has no virus signatures, so it cannot find anything.")
                        : strcmp(c->updater, "none") == 0
                            ? P_("Nothing keeps ClamAV's virus signatures up to date, so it does not know of new "
                                 "threats.")
                            : P_("ClamAV's virus signatures have not changed for more than a week, though new "
                                 "ones come several times a day.");
    AvStep st = { 0 };
    if (strcmp(c->updater, "none") == 0 && av_step(&st, "freshclam-enable"))
        return gaudit_fix_page_new_steps(
            P_("Keep the Signatures Up to Date"), problem,
            P_("freshclam fetches new signatures. Switched on, its service does it by itself. Afterwards, "
               "the program looks again."),
            &st.step, 1, P_("The first fetch can take some minutes; then the signatures are there."),
            recollect, NULL, NULL);
    return gaudit_fix_page_new(
        P_("Keep the Signatures Up to Date"), problem,
        P_("freshclam is set up, but the signatures do not change. Its status says why, often that it "
           "cannot reach the network or has been refused for asking too often."),
        "systemctl status clamav-freshclam.service",
        P_("This only shows its status; it changes nothing."), NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *gui_page(void)
{
    const char *title = P_("A Program to Scan With");
    const char *problem = P_("No program for scanning files and folders is installed, so they can only be "
                             "scanned with commands.");
    const char *how = P_("ClamTk scans files and folders, and sets up scheduled scans, without commands. "
                         "ClamUI, a Flatpak, does the same. The program goes on only checking.");
    const char *note = P_("This is a recommendation: ClamAV works as well without it.");
    AvStep st = { 0 };
    if (av_step(&st, "install-clamtk"))
        return gaudit_fix_page_new_steps(title, problem, how, &st.step, 1, note, recollect, NULL, NULL);
    return gaudit_fix_page_new(title, problem, how, NULL, note, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *scan_page(const gaudit_av_clamav *c)
{
    return gaudit_fix_page_new(
        P_("A Scheduled Scan"),
        P_("No scheduled scan was found, so files are scanned only when you ask."),
        c->clamtk ? P_("In ClamTk, Scheduler sets up a scan of your home folder at a time each day.")
        : c->clamui ? P_("In ClamUI, its scheduled scans set up a scan at a time each day or week.")
                    : P_("A program to scan with, such as ClamTk or ClamUI, sets up scheduled scans without "
                         "commands."),
        NULL,
        c->crontab == 2 ? P_("A schedule kept in your own crontab, as ClamTk keeps it, cannot be read from here, "
                             "so one may be set up all the same.")
                        : P_("This is a recommendation: scanning when you ask is a choice too."),
        NULL, NULL, NULL, NULL);
}

AdwNavigationPage *gaudit_antivirus_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    gaudit_av_clamav c;
    if (gaudit_av_parse_clamav(g_ptr_array_index(lines, item), &c) != 0)
        return NULL;
    if (strcmp(fix_id, "choose") == 0) {
        const GauditCategory *av = gaudit_category_for_probe("status.antivirus");
        return av != NULL ? gaudit_category_page_new(av, gaudit_pkg_backend_default()) : NULL;
    }
    if (strcmp(fix_id, "freshclam") == 0 && c.installed)
        return freshclam_page(&c);
    if (strcmp(fix_id, "gui") == 0 && c.installed)
        return gui_page();
    if (strcmp(fix_id, "scan") == 0 && c.installed)
        return scan_page(&c);
    return NULL;
}
