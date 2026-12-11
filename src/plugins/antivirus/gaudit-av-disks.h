/* SPDX-License-Identifier: GPL-3.0-only */
/* The disks in Antivirus' report, changed in their own group: what each is
 * called, how soon the program asks about it again, a scan now, and off the list.
 * From the cached collection's (av-disk ...) lines. */
#pragma once

#include <adwaita.h>

/* The page behind the group's chevron: the offer switched on and off, with
 * Undo. item: the (av-disks ...) line's index in lines. */
AdwNavigationPage *gaudit_av_disks_page_new(GPtrArray *lines, guint item, void (*recollect)(gpointer));

/* As GauditReportEditFn, for the group User-Mounted Disks; recollect is
 * called after every change, so the report says what is so now. */
GtkWidget *gaudit_av_disks_edit(GPtrArray *lines, GPtrArray *rows, GObject *keep,
                                AdwPreferencesGroup *group, void (*recollect)(gpointer));
