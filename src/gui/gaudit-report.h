/* SPDX-License-Identifier: GPL-3.0-only */
/* A plugin's report, as its rule script returns it through gaudit-engine:
 * parsed strictly, then shown generically. The texts are the plugin's own
 * msgids, translated in the plugin's text domain; nothing in a report is
 * markup, and nothing in it ever becomes part of a command (a fix names a
 * collection item, and the plugin builds the fix from the cached data).
 *
 *   (report (verdict V) (title MSG) (description MSG) [(applies 0)])   first, once
 *   (section (title MSG) (description MSG) [(summary MSG)] [(info)] [(fix ID (item N))]
 *            [(more "Wiki-Page")] [(edit ID)])
 *   (row (verdict V) (title MSG) (subtitle MSG) [(fix ID (item N))] [(short MSG)] [(item N)])
 *   (note MSG [(more "Wiki-Page")])
 *
 *   V    ok | warning | critical | unknown; a row may also be advice (a
 *        recommendation: counts as fine)
 *   MSG  (msg "text" (key VALUE) ...) | (msgn "one" "many" N (key VALUE) ...) | (text "plain")
 *        | (upcase MSG): its first letter in capitals, after the translation
 *        | (join MSG ...): one or more, with the list separator between them
 *   VALUE  "string" | integer | MSG
 *
 * Texts carry {key} placeholders, never printf formats.
 *
 * A section with edit is changed on the page itself (an
 * attempt): its rows with an item can be selected, and the plugin gives
 * the rows at the end of the group that change the one selected. Only for what
 * needs no steps and no Undo; everything else has a page behind a chevron.
 *
 * Home has one row per group, made here, never by the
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

/* The plugin's own rows at the end of a group that is changed on the page
 * itself: edit_id the rule's symbol, rows the report's
 * rows that can be selected (GtkWidget *, each with its collection line's
 * position as "gaudit-item"), keep the page, for what is to be kept from
 * one report to the next. The first time for a group it adds its rows to
 * it; later, for the same group, it changes them. Gives any one of them, or
 * NULL for none. While the rows are being changed, keep has
 * "gaudit-updating" set: what the list says then is not the user's doing. */
typedef GtkWidget *(*GauditReportEditFn)(const char *edit_id, GPtrArray *rows, GObject *keep,
                                         AdwPreferencesGroup *group, gpointer user_data);

/* A row whose change waits for administrator rights (a row
 * asked to be removed stayed as it was, and looked forgotten): the question
 * mark in place of its verdict, as on every row that waits for them, and
 * text in place of its subtitle. NULL: as the report has it again. A report
 * made again sets its rows as they are, so it is then to be said anew. */
void gaudit_report_row_wait(GtkWidget *row, const char *text);

/* Fills page 2 (status) with the report: the verdict as the shield, the
 * title and description, then a group per section with its rows, each
 * row with its verdict as a symbol; a row naming a fix leads on to it.
 * Called again with a newer report, the rows that stand there are changed,
 * and the page is built anew only when the groups are others.
 * edit_fn (may be NULL) gets fix_data too. */
void gaudit_report_show(AdwStatusPage *status, const GauditReport *report, const char *domain,
                        const char *page_title, GauditReportFixFn fix_fn, GauditReportEditFn edit_fn,
                        gpointer fix_data, GDestroyNotify fix_data_free);

/* How a fix page a row or a group's chevron leads to is gone to (the
 * window's history); without one, it is pushed on the report's navigation
 * view. */
void gaudit_report_set_opener(void (*fn)(GtkWidget *from, AdwNavigationPage *page));
/* What makes "Read more" links under a widget open the help; without one,
 * they open in the browser. */
void gaudit_report_set_link_hook(void (*fn)(GtkWidget *widget));
/* What renders [[label|Glossary#key]] term markers (gaudit_help_set_terms)
 * on top-of-page descriptions and group header descriptions; without one,
 * markers are shown as plain label text. Never called on group rows. */
void gaudit_report_set_term_hook(void (*fn)(GtkWidget *target, const char *text,
                                            const char *suffix_markup));

/* The text escaped, followed by a "Read more" link to the wiki page (a plain
 * name; the address is the program's own). Free with g_free. */
char *gaudit_wiki_link_markup(const char *text, const char *page);

G_END_DECLS
