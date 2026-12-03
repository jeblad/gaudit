/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-appimage.h"

#include "appimage-lines.h"
#include "gaudit-orchestrator.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_APPIMAGE_DOMAIN, s)
#define PN_(s, p, n) g_dngettext(GAUDIT_APPIMAGE_DOMAIN, s, p, n)

gboolean gaudit_appimage_line(const char *line, gboolean *last)
{
    *last = gaudit_ail_parse_end(line, NULL) == 0;
    char status[32];
    /* Without the library, or the collector, the state is all there is. */
    if (!*last && gaudit_ail_parse_state(line, status, sizeof status) == 0) {
        *last = strcmp(status, "ok") != 0;
        return TRUE;
    }
    return *last || gaudit_ail_parse_file(line, NULL) == 0;
}

/* When the collection was made: its last line. */
static long long collected_at(GPtrArray *lines)
{
    gaudit_ai_end end;
    for (guint i = lines->len; i > 0; i--)
        if (gaudit_ail_parse_end(g_ptr_array_index(lines, i - 1), &end) == 0)
            return end.now;
    return 0;
}

/* "less than a month ago", "6 months ago": the months counted as the rule
 * counts them (30.4 days), so what is said agrees with where its limits fall. */
static char *months_ago(long long built, long long now)
{
    long long days = now > built ? (now - built) / 86400 : 0;
    long long months = days * 10 / 304;
    if (months < 1)
        return g_strdup(P_("less than a month ago"));
    /* Translators: %d is a number of months, at least one. */
    return g_strdup_printf(PN_("%d month ago", "%d months ago", (gulong)months), (int)months);
}

/* --- Checking the signature of a file the user has downloaded ------------------ */

/* A fingerprint in groups of four, as people read them. */
static char *grouped_fingerprint(const char *fp)
{
    GString *g = g_string_new(NULL);
    for (size_t i = 0; fp[i] != '\0'; i++) {
        if (i > 0 && i % 4 == 0)
            g_string_append_c(g, ' ');
        g_string_append_c(g, fp[i]);
    }
    return g_string_free(g, FALSE);
}

/* What the check found, in words that say no more than it shows: a valid signature is a file unchanged
 * since it was signed by the holder of the key in the file, and only a fingerprint the user got from the
 * project ties that key to anyone. */
static char *verify_text(const gaudit_ai_verify *v, gboolean got)
{
    if (!got)
        return g_strdup(P_("The check gave no answer."));
    if (strcmp(v->status, "valid") == 0) {
        g_autofree char *fp = grouped_fingerprint(v->fingerprint);
        if (v->expected == 1)
            /* Translators: %s is a fingerprint in groups of four hexadecimal digits. */
            return g_strdup_printf(P_("The signature is valid. It was made by the key with the fingerprint "
                                      "%s, which is the one you gave. The file is unchanged since it was "
                                      "signed with that key."), fp);
        if (v->expected == 0)
            /* Translators: %s is a fingerprint in groups of four hexadecimal digits. */
            return g_strdup_printf(P_("The signature is valid, but it was made by the key with the "
                                      "fingerprint %s, which is not the one you gave. The file was not "
                                      "signed by the key you expected."), fp);
        if (v->expected == 3)
            /* Translators: %s is a fingerprint in groups of four hexadecimal digits. */
            return g_strdup_printf(P_("What you entered is not a fingerprint, which is 40 or 64 hexadecimal "
                                      "digits. The signature is valid, and it was made by the key with the "
                                      "fingerprint %s."), fp);
        /* Translators: %s is a fingerprint in groups of four hexadecimal digits. */
        return g_strdup_printf(P_("The signature is valid. It was made by the key with the fingerprint %s, "
                                  "and the file is unchanged since it was signed. That does not show who "
                                  "holds the key. To tie it to the project, compare the fingerprint with one "
                                  "the project gives, or enter that one above and check again."), fp);
    }
    if (strcmp(v->status, "invalid") == 0)
        return g_strdup(P_("The signature does not match. The file has changed since it was signed, it was "
                           "not signed by the key stored in the file, or the signature uses a method that is "
                           "no longer accepted. Do not take the file for the project's."));
    if (strcmp(v->status, "no-signature") == 0)
        return g_strdup(P_("The file has no signature, so there is nothing to check."));
    if (strcmp(v->status, "no-key") == 0)
        return g_strdup(P_("The file has a signature, but no key to check it against."));
    if (strcmp(v->status, "no-tool") == 0)
        return g_strdup(P_("sqv, the program that checks signatures, is not installed."));
    if (strcmp(v->status, "not-appimage") == 0)
        return g_strdup(P_("This is not an AppImage the program can read."));
    return g_strdup(P_("The program could not read the signature of this file."));
}

typedef struct {
    GtkWidget *result;      /* weak: the page may be gone when the check ends */
    GtkWidget *entry;       /* the fingerprint's row; weak */
    GtkWidget *button;      /* weak */
    gaudit_ai_verify v;
    gboolean got;
} Verify;

static void verify_free(Verify *r)
{
    if (r->result != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->result), (gpointer *)&r->result);
    if (r->button != NULL)
        g_object_remove_weak_pointer(G_OBJECT(r->button), (gpointer *)&r->button);
    g_free(r);
}

static gboolean on_verify_line(const char *line, gpointer data)
{
    Verify *r = data;
    if (r->got)
        return FALSE;
    r->got = gaudit_ail_parse_verify(line, &r->v) == 0;
    return r->got;
}

static void on_verify_done(gboolean broken, gpointer data)
{
    Verify *r = data;
    if (r->result != NULL) {
        g_autofree char *text = verify_text(&r->v, r->got && !broken);
        gtk_label_set_text(GTK_LABEL(r->result), text);
    }
    if (r->button != NULL)
        gtk_widget_set_sensitive(r->button, TRUE);
    verify_free(r);
}

static void on_file_chosen(GObject *source, GAsyncResult *res, gpointer data)
{
    Verify *r = data;
    g_autoptr(GFile) file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source), res, NULL);
    g_autofree char *path = file != NULL ? g_file_get_path(file) : NULL;
    if (path == NULL || path[0] != '/') {            /* cancelled, or not a file on this computer */
        if (r->button != NULL)
            gtk_widget_set_sensitive(r->button, TRUE);
        verify_free(r);
        return;
    }
    g_autofree char *fp = r->entry != NULL ? g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(r->entry))))
                                           : NULL;
    if (r->result != NULL)
        gtk_label_set_text(GTK_LABEL(r->result), P_("Checking…"));
    const char *args[] = { "appimage", "verify", path, (fp != NULL && fp[0] != '\0') ? fp : NULL, NULL };
    gaudit_orchestrator_start(args, 90, FALSE, on_verify_line, on_verify_done, r);
}

static void on_choose_clicked(GtkButton *button, gpointer data)
{
    GtkWidget *entry = data;
    Verify *r = g_new0(Verify, 1);
    GtkWidget *result = g_object_get_data(G_OBJECT(button), "gaudit-result");
    r->result = result;
    r->entry = entry;
    r->button = GTK_WIDGET(button);
    g_object_add_weak_pointer(G_OBJECT(r->result), (gpointer *)&r->result);
    g_object_add_weak_pointer(G_OBJECT(r->button), (gpointer *)&r->button);
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    GtkFileDialog *dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, P_("Choose the Downloaded File"));
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(button));
    gtk_file_dialog_open(dialog, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL, on_file_chosen, r);
    g_object_unref(dialog);
}

/* The step after a download (John, 2026-12-03): the user chooses the file, and may enter a fingerprint
 * from the project's own site. A step on a click, so nothing is asked of the system before. */
static void add_download_check(AdwNavigationPage *page)
{
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box == NULL)
        return;
    GtkWidget *heading = gtk_label_new(P_("After You Have Downloaded a Newer Version"));
    gtk_widget_add_css_class(heading, "heading");
    gtk_label_set_xalign(GTK_LABEL(heading), 0.0f);
    gtk_widget_set_margin_top(heading, 24);
    gtk_box_append(GTK_BOX(box), heading);
    GtkWidget *intro = gtk_label_new(P_("Choose the file here. The program checks the signature the file "
                                        "carries, if it has one. It does not run the file."));
    gtk_label_set_wrap(GTK_LABEL(intro), TRUE);
    gtk_label_set_xalign(GTK_LABEL(intro), 0.0f);
    gtk_box_append(GTK_BOX(box), intro);
    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    GtkWidget *entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(entry), P_("Fingerprint From the Project (Optional)"));
    gtk_list_box_append(GTK_LIST_BOX(list), entry);
    gtk_widget_set_margin_top(list, 12);
    gtk_box_append(GTK_BOX(box), list);
    GtkWidget *button = gtk_button_new_with_label(P_("Choose the Downloaded File…"));
    gtk_widget_set_halign(button, GTK_ALIGN_START);
    gtk_widget_set_margin_top(button, 12);
    GtkWidget *result = gtk_label_new(NULL);
    gtk_label_set_wrap(GTK_LABEL(result), TRUE);
    gtk_label_set_xalign(GTK_LABEL(result), 0.0f);
    gtk_label_set_selectable(GTK_LABEL(result), TRUE);
    gtk_widget_set_margin_top(result, 12);
    g_object_set_data(G_OBJECT(button), "gaudit-result", result);
    g_signal_connect(button, "clicked", G_CALLBACK(on_choose_clicked), entry);
    gtk_box_append(GTK_BOX(box), button);
    gtk_box_append(GTK_BOX(box), result);
}

/* The file's path for a shell, to copy: under the home folder as ~/'...', the tilde left out of the quotes. */
static char *quoted_path(const gaudit_ai_file *f)
{
    if (f->where[0] == '~') {
        g_autofree char *inner = g_strdup_printf("%s%s%s", f->where[1] == '/' ? f->where + 2 : "",
                                                 f->where[1] == '/' && f->where[2] != '\0' ? "/" : "",
                                                 f->name);
        g_autofree char *q = g_shell_quote(inner);
        return g_strdup_printf("~/%s", q);
    }
    g_autofree char *full = g_strdup_printf("%s/%s", f->where, f->name);
    return g_shell_quote(full);
}

/* A name or an owner as GitHub has them: letters, digits, '.', '_' and '-'. */
static gboolean plain_ident(const char *s)
{
    if (s == NULL || s[0] == '\0' || strlen(s) > 100)
        return FALSE;
    for (const char *c = s; *c != '\0'; c++)
        if (!g_ascii_isalnum(*c) && *c != '.' && *c != '_' && *c != '-')
            return FALSE;
    return TRUE;
}

/* The name to search for: what the file's desktop entry calls it, else its stem with spaces for hyphens. */
static char *search_name(const gaudit_ai_file *f)
{
    if (f->app_name[0] != '\0')
        return g_strdup(f->app_name);
    char *n = g_strdup(f->stem[0] != '\0' ? f->stem : f->name);
    for (char *c = n; *c != '\0'; c++)
        if (*c == '-' || *c == '_')
            *c = ' ';
    return n;
}

static void add_search(AdwNavigationPage *page, const char *title, const char *query)
{
    g_autofree char *esc = g_uri_escape_string(query, NULL, FALSE);
    g_autofree char *uri = g_strdup_printf("https://duckduckgo.com/?q=%s", esc);
    gaudit_fix_page_add_link(page, title, query, uri);
}

/* Where to look for the program and for a newer version, built only from what the file says and
 * from parts checked here, never from text of the file used as an address: the program makes no
 * request, the links open in the browser when clicked (John, 2026-12-03). The search is the last
 * resort, when the file names nothing. */
static void add_where_to_look(AdwNavigationPage *page, const gaudit_ai_file *f)
{
    gboolean have = FALSE;
    if (f->homepage[0] != '\0') {
        gaudit_fix_page_add_link(page, P_("Home Page"), f->homepage, f->homepage);
        have = TRUE;
    }
    g_autofree char *owner = NULL, *repo = NULL, *id = NULL;
    if (strcmp(f->update_kind, "gh-releases-zsync") == 0) {
        g_auto(GStrv) parts = g_strsplit(f->update, "|", 4);
        if (g_strv_length(parts) >= 3 && plain_ident(parts[1]) && plain_ident(parts[2])) {
            owner = g_strdup(parts[1]);
            repo = g_strdup(parts[2]);
        }
    } else if (strcmp(f->update_kind, "pling-v1-zsync") == 0) {
        g_auto(GStrv) parts = g_strsplit(f->update, "|", 3);
        if (g_strv_length(parts) >= 2 && parts[1][0] != '\0' && strlen(parts[1]) <= 12
            && strspn(parts[1], "0123456789") == strlen(parts[1]))
            id = g_strdup(parts[1]);
    }
    if (owner == NULL && f->gh_owner[0] != '\0') {
        owner = g_strdup(f->gh_owner);
        repo = g_strdup(f->gh_repo);
    }
    if (owner != NULL && repo != NULL) {
        g_autofree char *uri = g_strdup_printf("https://github.com/%s/%s/releases", owner, repo);
        g_autofree char *sub = g_strdup_printf("%s/%s", owner, repo);
        gaudit_fix_page_add_link(page, P_("Releases on GitHub"), sub, uri);
        have = TRUE;
    }
    if (id != NULL) {
        g_autofree char *uri = g_strdup_printf("https://www.appimagehub.com/p/%s", id);
        gaudit_fix_page_add_link(page, P_("Page on appimagehub.com"), id, uri);
        have = TRUE;
    }
    if (have)
        return;
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    if (box != NULL) {
        GtkWidget *label = gtk_label_new(P_("The file names no place to look. These open a search in your "
                                            "browser. The program cannot tell which result is the project's, "
                                            "so that is for you to judge."));
        gtk_label_set_wrap(GTK_LABEL(label), TRUE);
        gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
        gtk_widget_add_css_class(label, "dim-label");
        gtk_widget_set_margin_top(label, 12);
        gtk_box_append(GTK_BOX(box), label);
    }
    g_autofree char *name = search_name(f);
    g_autofree char *q1 = g_strdup_printf("\"%s\" AppImage", name);
    g_autofree char *q2 = g_strdup_printf("\"%s\" site:appimage.github.io", name);
    add_search(page, P_("Search the AppImage Catalogue"), q2);
    add_search(page, P_("Search the Web"), q1);
}

static AdwNavigationPage *outdated_page(const gaudit_ai_file *f, long long now)
{
    g_autofree char *ago = months_ago(f->built, now);
    long long days = now > f->built ? (now - f->built) / 86400 : 0;
    g_autofree char *problem = NULL;
    if (days >= 365)
        /* Translators: the first %s is a file name, the second a folder, the third "14 months ago". */
        problem = g_strdup_printf(P_("%s in %s was built %s, and nothing updates it. The program may be "
                                     "abandoned, or this may only be an old copy of a program that is "
                                     "still maintained."),
                                  f->name, f->where, ago);
    else
        /* Translators: the first %s is a file name, the second a folder, the third "7 months ago". */
        problem = g_strdup_printf(P_("%s in %s was built %s. A new version should be out by now, and "
                                     "nothing updates this one for you."),
                                  f->name, f->where, ago);
    g_autofree char *how = NULL;
    g_autofree char *command = NULL;
    const char *base = P_("Look for a newer version. A package from your distribution or its own software "
                          "source, or a Flatpak or a snap, is best, since the system then keeps it updated "
                          "for you. Otherwise, download the newest AppImage from the program's own site. An "
                          "AppImage you download is still one that nothing updates.");
    if (f->update_state == 1) {
        /* The tool and what it does, as its documentation gives it (read 2026-12-03): the program
         * never runs it. */
        g_autofree char *quoted = quoted_path(f);
        command = g_strdup_printf("AppImageUpdate %s", quoted);
        how = g_strdup_printf("%s\n\n%s", base,
                              P_("This file has its own update information, so it can be updated with "
                                 "AppImageUpdate, a tool from the AppImage project. Download the tool from "
                                 "github.com/AppImage/AppImageUpdate/releases and make it executable. Then run "
                                 "the tool on this file with the command below. The project's documentation "
                                 "says the tool saves the new version beside this one and leaves this one "
                                 "untouched. The tool checks that the download is intact. It does not check who "
                                 "made it, so use it only for a program you trust. The program never runs the "
                                 "tool for you."));
    } else {
        how = g_strdup(base);
    }
    /* What the file itself says, as it is written there: found in the file, never from a table of
     * the program's own, and not read into more than it says (John, 2026-12-03). */
    g_autofree char *note = f->update_state == 1
        ? g_strdup_printf(P_("The update information in this file reads: %s"), f->update)
        : NULL;
    AdwNavigationPage *page = gaudit_fix_page_new(P_("An Old AppImage"), problem, how, command, note, NULL, NULL,
                                                  NULL, NULL);
    add_where_to_look(page, f);
    add_download_check(page);
    return page;
}

/* The newest copy with the same stem, when it is newer by at least a day: the one the rule names. */
static gboolean newer_sibling(GPtrArray *lines, const gaudit_ai_file *f, gaudit_ai_file *out)
{
    gboolean found = FALSE;
    if (f->stem[0] == '\0' || f->built < 0)
        return FALSE;
    for (guint i = 0; i < lines->len; i++) {
        gaudit_ai_file g;
        if (gaudit_ail_parse_file(g_ptr_array_index(lines, i), &g) != 0 || g.built < 0
            || strcmp(g.stem, f->stem) != 0)
            continue;
        if (!found || g.built > out->built) {
            *out = g;
            found = TRUE;
        }
    }
    return found && out->built - f->built >= 86400;
}

static AdwNavigationPage *older_page(const gaudit_ai_file *f, const gaudit_ai_file *newer, long long now)
{
    g_autofree char *ago = months_ago(f->built, now);
    g_autofree char *newer_ago = months_ago(newer->built, now);
    /* Translators: the first two %s are an AppImage's file name and folder, the third "3 months ago";
     * the last three are the same for a newer copy that looks like the same program. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s in %s was built %s. %s in %s was built %s and looks like a newer copy of the same program. "
           "It is easy to start the old one by mistake."),
        f->name, f->where, ago, newer->name, newer->where, newer_ago);
    return gaudit_fix_page_new(
        P_("An Older Copy of an AppImage"), problem,
        P_("Use the newer copy. If a shortcut or a menu entry still starts the old one, change it to start "
           "the new one. Whether the two are the same program is a guess from their names. The program "
           "removes nothing and does not tell you to, so whether to keep the old copy is your choice."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *unsigned_page(const gaudit_ai_file *f)
{
    /* Translators: the first %s is a file name, the second a folder. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s in %s has no signature, so nothing shows who made it, or that it is unchanged since it was "
           "made."),
        f->name, f->where);
    g_autofree char *quoted = quoted_path(f);
    g_autofree char *command = g_strdup_printf("sha256sum %s", quoted);
    AdwNavigationPage *page = gaudit_fix_page_new(
        P_("An AppImage Without a Signature"), problem,
        P_("Ask the project for a signed version. Or get the program as a package from your distribution or "
           "its own software source, or as a Flatpak or a snap, where the system checks where it comes from. "
           "If the project publishes a checksum for the file, the command below prints this file's, so you "
           "can compare the two. They match only if this is the file the project published, and only if you "
           "got the checksum from a place you trust."),
        command, NULL, NULL, NULL, NULL, NULL);
    add_where_to_look(page, f);
    return page;
}

static AdwNavigationPage *no_update_page(const gaudit_ai_file *f)
{
    /* Translators: the first %s is a file name, the second a folder. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s in %s has no update information, so no tool can update it for you."), f->name, f->where);
    AdwNavigationPage *page = gaudit_fix_page_new(
        P_("An AppImage Without Update Information"), problem,
        P_("Look for a newer version yourself. A package from your distribution or its own software source, "
           "or a Flatpak or a snap, is best, since the system then keeps it updated for you. Otherwise, "
           "look on the program's own site. You can also ask the project to add update information to its "
           "AppImages."),
        NULL, NULL, NULL, NULL, NULL, NULL);
    add_where_to_look(page, f);
    add_download_check(page);
    return page;
}

static AdwNavigationPage *fix_page_inner(const char *fix_id, GPtrArray *lines, guint item)
{
    gaudit_ai_file f;
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    if (strcmp(fix_id, "outdated") == 0 && gaudit_ail_parse_file(g_ptr_array_index(lines, item), &f) == 0
        && f.built >= 0)
        return outdated_page(&f, collected_at(lines));
    if (strcmp(fix_id, "unsigned") == 0 && gaudit_ail_parse_file(g_ptr_array_index(lines, item), &f) == 0)
        return unsigned_page(&f);
    if (strcmp(fix_id, "noupdate") == 0 && gaudit_ail_parse_file(g_ptr_array_index(lines, item), &f) == 0)
        return no_update_page(&f);
    gaudit_ai_file newer;
    if (strcmp(fix_id, "older") == 0 && gaudit_ail_parse_file(g_ptr_array_index(lines, item), &f) == 0
        && newer_sibling(lines, &f, &newer))
        return older_page(&f, &newer, collected_at(lines));
    return NULL;
}

/* Each page names the wiki page of the problem it is about, never from the
 * rule (John, 2026-12-03). */
AdwNavigationPage *gaudit_appimage_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    AdwNavigationPage *page = fix_page_inner(fix_id, lines, item);
    if (page != NULL && strcmp(fix_id, "outdated") == 0)
        gaudit_fix_page_set_more(page, "AppImage-Outdated");
    if (page != NULL && strcmp(fix_id, "older") == 0)
        gaudit_fix_page_set_more(page, "AppImage-Older-Copies");
    if (page != NULL && strcmp(fix_id, "unsigned") == 0)
        gaudit_fix_page_set_more(page, "AppImage-Signatures");
    if (page != NULL && strcmp(fix_id, "noupdate") == 0)
        gaudit_fix_page_set_more(page, "AppImage-Update-Information");
    return page;
}
