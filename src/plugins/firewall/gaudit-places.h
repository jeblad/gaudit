/* SPDX-License-Identifier: GPL-3.0-only */
/* Places (John, 2026-12-07; "Places", AGENTS.md): the page that switches
 * gaudit-netguard on and off, reached from the chevron on the Firewall
 * report's group, and the rows at that group's end to add, name, trust and
 * remove a place (John, 2026-12-11). Built from the cached collection
 * (the (fw-netguard ...) line and the (fw-place ...) lines), never from
 * the root-only list; every change goes through the helper. */
#pragma once

#include <adwaita.h>

/* item: the (fw-netguard ...) line's index in lines; recollect is called
 * after every change, so the report says what is so now. NULL when item
 * is not such a line. */
AdwNavigationPage *gaudit_places_page_new(GPtrArray *lines, guint item, void (*recollect)(gpointer));

/* As GauditReportEditFn, for the group's places; NULL while switched off. */
GtkWidget *gaudit_places_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep,
                              AdwPreferencesGroup *group, void (*recollect)(gpointer));

/* From now on, and while gAudit is open, the places in the cached collection
 * follow what gaudit-netguard writes. Once is enough; more does nothing. */
void gaudit_places_follow(void);

/* lines with its place lines replaced by with's: a new array, or NULL when
 * nothing would change or it has none. Exposed for tests. */
GPtrArray *gaudit_places_merge(GPtrArray *lines, GPtrArray *with);

/* Shared by the two: whether conf-write's result r says it is done, and
 * what to say when it is not. */
gboolean gaudit_places_result_good(const char *r);
const char *gaudit_places_failed_text(const char *r);
