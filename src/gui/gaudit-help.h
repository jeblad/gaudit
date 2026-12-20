/* SPDX-License-Identifier: GPL-3.0-only */
/* The help: the wiki's pages, normalized when the program is built
 * (src/help/wiki-help.c) and read from GAUDIT_HELP_DIR when one is opened,
 * as an ordinary page of the program. A file is read only when it is
 * root's, no one else can write it (outside developer builds), and its
 * SHA-256 is the one the build compiled in, so text changed since is
 * never shown. Links to other wiki pages are steps of the window's
 * history; links out are gathered at the page's end and open in the
 * browser. */
#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

/* Made by the build: each file under GAUDIT_HELP_DIR ("en/Home.help",
 * "en/version") and its SHA-256 in hex; the last is { NULL, NULL }. */
typedef struct {
    const char *file;
    const char *sha256;
} GauditHelpDigest;

extern const GauditHelpDigest gaudit_help_digests[];
extern const char gaudit_help_lang[];

/* Whether the help has the page (a plain wiki page name, "Cloud-Services"). */
gboolean gaudit_help_has(const char *page);

/* The page, or NULL when it is not there, or not as the build made it. */
AdwNavigationPage *gaudit_help_page_new(const char *page);

/* Links to the wiki in labels at and under widget ("Read more") open the
 * page in the help when it has it, and in the browser otherwise. */
void gaudit_help_links(GtkWidget *widget);

/* Sets plain text (which may include [[label|Glossary#key]] markers) and
 * optional suffix_markup (e.g. a "Read more" link, appended after a space when
 * text is non-empty) on target (a GtkLabel or AdwPreferencesGroup). Valid
 * Glossary terms get colored dotted underlines and hover/click popovers; when
 * needed, target is wrapped in a GtkOverlay inside its GtkBox. Never call on
 * group rows. */
void gaudit_help_set_terms(GtkWidget *target, const char *text, const char *suffix_markup);

G_END_DECLS
