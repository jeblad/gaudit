/* SPDX-License-Identifier: GPL-3.0-only */
/* A plugin's report, as its rule script returns it through gaudit-engine:
 * parsed strictly, then shown generically. The texts are the plugin's own
 * msgids, translated in the plugin's text domain; nothing in a report is
 * markup, and nothing in it ever becomes part of a command (a fix names a
 * collection item, and the plugin builds the fix from the cached data).
 *
 *   (report (verdict V) (title MSG) (description MSG) [(applies 0)])   first, once
 *   (section (title MSG) (description MSG) [(summary MSG)] [(info)] [(fix ID (item N))])
 *   (row (verdict V) (title MSG) (subtitle MSG) [(fix ID (item N))] [(short MSG)])
 *   (note MSG)
 *
 *   V    ok | warning | critical | unknown; a row may also be advice (a
 *        recommendation: counts as fine, never on Home)
 *   MSG  (msg "text" (key VALUE) ...) | (msgn "one" "many" N (key VALUE) ...) | (text "plain")
 *   VALUE  "string" | integer | MSG
 *
 * Texts carry {key} placeholders, never printf formats.
 *
 * Home has one row per group (John, 2026-11-29), made here, never by the
 * rule: the group's title, the worst verdict in it, and as subtitle the
 * short titles of the rows giving that verdict (a row's short, or its
 * title; an empty short keeps a row of detail off the list), or the
 * group's summary while all in it is fine. A group marked info holds
 * facts only and has no row on Home. */
#pragma once

#include <adwaita.h>

#include "gaudit/model.h"

G_BEGIN_DECLS

typedef struct _GauditReport GauditReport;

/* All lines of a report; NULL if any of them breaks the format. */
GauditReport *gaudit_report_parse(const char *const *lines, gsize n_lines);
void gaudit_report_free(GauditReport *report);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(GauditReport, gaudit_report_free)

gaudit_verdict gaudit_report_verdict(const GauditReport *report);

/* The report's title, translated in domain and filled in. g_free it. */
char *gaudit_report_title(const GauditReport *report, const char *domain);

/* One of Home's rows. */
typedef struct {
    gaudit_verdict verdict;  /* OK for a recommendation */
    char *title;
    char *subtitle;
    gboolean advice;         /* a recommendation: its own symbol, never worse for the summary */
} GauditHomeRow;

/* Home's rows, translated in domain and filled in; for a report without
 * groups, one from its verdict and title. Never NULL; empty when
 * the report does not apply here, so the plugin has no group on Home. */
GPtrArray *gaudit_report_home_rows(const GauditReport *report, const char *domain);

/* The page for a fix a row names, or NULL when the plugin has none for it.
 * fix_id is the rule's symbol, item the position of the collection line
 * the fix is about. */
typedef AdwNavigationPage *(*GauditReportFixFn)(const char *fix_id, guint item, gpointer user_data);

/* Fills page 2 (status) with the report: the verdict as the shield, the
 * title and description, then a group per section with its rows, each
 * row with its verdict as a symbol; a row naming a fix leads on to it. */
void gaudit_report_show(AdwStatusPage *status, const GauditReport *report, const char *domain,
                        const char *page_title, GauditReportFixFn fix_fn, gpointer fix_data, GDestroyNotify fix_data_free);

/* The text escaped, followed by a "Read more" link to the wiki page (a plain
 * name; the address is the program's own). Free with g_free. */
char *gaudit_wiki_link_markup(const char *text, const char *page);

G_END_DECLS
