/* SPDX-License-Identifier: GPL-3.0-only */
/* Copies to External Disks: the page in Backup's folder that sets them up
 * (John, 2026-12-01; see AGENTS.md, "A secondary copy on external disks").
 *
 * With no setup yet, a sequence: the backup the copies come from (its
 * passphrase typed once when another program set it up, sent straight to
 * the keyring), the age key (its private part shown once), the disks put
 * in now, and the period; then Set Up, which the orchestrator writes as
 * the user (gaudit-orchestrator extstore …). With a setup, what it is,
 * and two groups, Include and Exclude, changed in place. */
#include "config.h"

#include "gaudit-backup.h"

#include "backup.h"
#include "bk-own.h"
#include "cloud-folders.h"
#include "extstore.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)

#define MAX_REPOS 8

typedef struct {
    char path[GAUDIT_XS_PATH_MAX];
    char tool[12];
    char token[GAUDIT_XS_SECRET_LEN + 1];   /* the program's own: known already */
} Repo;

typedef struct {
    int refs;
    GtkWidget *box;      /* weak */
    GtkWidget *last;     /* weak: what comes last, to add after */
    GtkWidget *repo_dropdown, *pass_entry, *key_check, *period_dropdown;   /* weak, may be NULL */
    Repo repos[MAX_REPOS];
    guint n_repos;
    gaudit_xs_config cfg;   /* what is being set up, or what is set up */
    gaudit_xs_config old;   /* the setup there before Set Up Again, kept from */
    gboolean have_setup, have_old;
} Setup;

static Setup *setup_ref(Setup *s)
{
    s->refs++;
    return s;
}

static void clear_weak(GtkWidget **w)
{
    if (*w != NULL)
        g_object_remove_weak_pointer(G_OBJECT(*w), (gpointer *)w);
    *w = NULL;
}

static void set_weak(GtkWidget **slot, GtkWidget *w)
{
    clear_weak(slot);
    *slot = w;
    if (w != NULL)
        g_object_add_weak_pointer(G_OBJECT(w), (gpointer *)slot);
}

static void setup_unref(gpointer p)
{
    Setup *s = p;
    if (--s->refs > 0)
        return;
    clear_weak(&s->box);
    clear_weak(&s->last);
    clear_weak(&s->repo_dropdown);
    clear_weak(&s->pass_entry);
    clear_weak(&s->key_check);
    clear_weak(&s->period_dropdown);
    g_free(s);
}

#define CONNECT(w, sig, cb, s) \
    g_signal_connect_data(w, sig, G_CALLBACK(cb), setup_ref(s), (GClosureNotify)(void (*)(void))setup_unref, 0)

/* --- Building the page downwards (as the rclone page) --------------------- */

static void append(Setup *s, GtkWidget *w)
{
    if (s->box == NULL || s->last == NULL)
        return;
    gtk_box_insert_child_after(GTK_BOX(s->box), w, s->last);
    set_weak(&s->last, w);
}

static GtkWidget *say(Setup *s, const char *text)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    append(s, l);
    return l;
}

static void heading(Setup *s, const char *text)
{
    GtkWidget *l = say(s, text);
    gtk_widget_add_css_class(l, "heading");
    gtk_widget_set_margin_top(l, 12);
}

static GtkWidget *button(Setup *s, const char *label, gboolean is_default, GCallback cb)
{
    GtkWidget *b = gaudit_action_button_new(label, FALSE, is_default);
    gtk_widget_set_halign(b, GTK_ALIGN_END);
    g_signal_connect_data(b, "clicked", cb, setup_ref(s), (GClosureNotify)(void (*)(void))setup_unref, 0);
    append(s, b);
    return b;
}

/* A step's button goes grey once used, whatever came of it. */
static void used(GtkWidget *b)
{
    gtk_widget_set_sensitive(b, FALSE);
}

/* --- Reading the orchestrator's lines ------------------------------------- */

/* The quoted value of (key "…") in line, its escapes undone; NULL if none. */
static char *field(const char *line, const char *key)
{
    g_autofree char *open = g_strdup_printf("(%s \"", key);
    const char *p = strstr(line, open);
    if (p == NULL)
        return NULL;
    p += strlen(open);
    GString *v = g_string_new(NULL);
    for (; *p && *p != '"'; p++) {
        if (*p == '\\' && p[1] != '\0')
            p++;
        g_string_append_c(v, *p);
    }
    if (*p != '"') {
        g_string_free(v, TRUE);
        return NULL;
    }
    return g_string_free(v, FALSE);
}

static guint64 number(const char *line, const char *key)
{
    g_autofree char *open = g_strdup_printf("(%s ", key);
    const char *p = strstr(line, open);
    return p ? g_ascii_strtoull(p + strlen(open), NULL, 10) : 0;
}

typedef struct {
    Setup *s;
    GPtrArray *lines;
    void (*done)(Setup *s, GPtrArray *lines);
} Run;

static gboolean run_line(const char *line, gpointer data)
{
    Run *r = data;
    if (line[0] != '(' || r->lines->len >= 64)
        return FALSE;
    g_ptr_array_add(r->lines, g_strdup(line));
    return TRUE;
}

static void run_done(gboolean broken, gpointer data)
{
    Run *r = data;
    if (broken)
        g_ptr_array_set_size(r->lines, 0);
    if (r->s->box != NULL)
        r->done(r->s, r->lines);
    g_ptr_array_unref(r->lines);
    setup_unref(r->s);
    g_free(r);
}

/* Runs gaudit-orchestrator extstore <args>, with input on its stdin when
 * given; done gets its lines. */
static void run(Setup *s, const char *const *args, const char *input,
                void (*done)(Setup *s, GPtrArray *lines))
{
    Run *r = g_new0(Run, 1);
    r->s = setup_ref(s);
    r->lines = g_ptr_array_new_with_free_func(g_free);
    r->done = done;
    GauditOrchestrator *o = gaudit_orchestrator_start(args, 120, input != NULL, run_line, run_done, r);
    if (o != NULL && input != NULL) {
        gaudit_orchestrator_send(o, input);
        gaudit_orchestrator_close_input(o);
    }
}

static const char *first(GPtrArray *lines, const char *head)
{
    for (guint i = 0; i < lines->len; i++)
        if (g_str_has_prefix(g_ptr_array_index(lines, i), head))
            return g_ptr_array_index(lines, i);
    return NULL;
}

/* --- Writing the setup ------------------------------------------------------- */

static void write_done(Setup *s, GPtrArray *lines);

static void write_setup(Setup *s)
{
    char text[64 * 1024];
    int n = gaudit_xs_format(&s->cfg, text, sizeof text);
    if (n < 0) {
        say(s, P_("The setup could not be made. Nothing was written."));
        return;
    }
    const char *args[] = { "extstore", "setup", NULL };
    run(s, args, text, write_done);
}

/* --- With a setup: what it is, and Include and Exclude ------------------- */

static void show_setup(Setup *s);
static void one_disk_note(Setup *s);

static void folders_saved(Setup *s, GPtrArray *lines)
{
    const char *l = first(lines, "(xs-setup ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    if (g_strcmp0(result, "ok") != 0)
        say(s, P_("The change could not be saved."));
}

static void remove_folder(GtkButton *b, Setup *s)
{
    const char *path = g_object_get_data(G_OBJECT(b), "gaudit-path");
    gboolean exclude = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(b), "gaudit-exclude"));
    size_t *n = exclude ? &s->cfg.n_excludes : &s->cfg.n_includes;
    char (*list)[GAUDIT_XS_PATH_MAX] = exclude ? s->cfg.excludes : s->cfg.includes;
    for (size_t i = 0; i < *n; i++)
        if (strcmp(list[i], path) == 0) {
            memmove(list[i], list[i + 1], (*n - i - 1) * sizeof list[0]);
            (*n)--;
            break;
        }
    GtkWidget *row = gtk_widget_get_ancestor(GTK_WIDGET(b), ADW_TYPE_ACTION_ROW);
    GtkWidget *group = row ? gtk_widget_get_ancestor(row, ADW_TYPE_PREFERENCES_GROUP) : NULL;
    if (group != NULL)
        adw_preferences_group_remove(ADW_PREFERENCES_GROUP(group), row);
    const char *args[] = { "extstore", "setup", NULL };
    char text[64 * 1024];
    if (gaudit_xs_format(&s->cfg, text, sizeof text) >= 0)
        run(s, args, text, folders_saved);
}

static GtkWidget *folder_row(Setup *s, const char *path, gboolean exclude)
{
    GtkWidget *row = adw_action_row_new();
    /* A path from the user's own setup: plain text, never markup. */
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), path);
    GtkWidget *rm = gtk_button_new_from_icon_name("gaudit-remove-symbolic");
    gtk_widget_set_valign(rm, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(rm, "flat");
    gtk_widget_set_tooltip_text(rm, P_("Remove From the List"));
    g_object_set_data_full(G_OBJECT(rm), "gaudit-path", g_strdup(path), g_free);
    g_object_set_data(G_OBJECT(rm), "gaudit-exclude", GINT_TO_POINTER(exclude));
    CONNECT(rm, "clicked", remove_folder, s);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), rm);
    return row;
}

typedef struct {
    Setup *s;
    gboolean exclude;
    GtkWidget *group;   /* weak */
} Pick;

static void picked(GObject *source, GAsyncResult *res, gpointer data)
{
    Pick *p = data;
    g_autoptr(GFile) dir = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(source), res, NULL);
    g_autofree char *path = dir ? g_file_get_path(dir) : NULL;
    Setup *s = p->s;
    size_t *n = p->exclude ? &s->cfg.n_excludes : &s->cfg.n_includes;
    char (*list)[GAUDIT_XS_PATH_MAX] = p->exclude ? s->cfg.excludes : s->cfg.includes;
    gboolean known = FALSE;
    for (size_t i = 0; path && i < *n; i++)
        known |= strcmp(list[i], path) == 0;
    if (path && !known && *n < GAUDIT_XS_FOLDERS_MAX && gaudit_xs_path_ok(path) && s->box != NULL) {
        g_strlcpy(list[(*n)++], path, GAUDIT_XS_PATH_MAX);
        if (p->group != NULL)
            adw_preferences_group_add(ADW_PREFERENCES_GROUP(p->group), folder_row(s, path, p->exclude));
        const char *args[] = { "extstore", "setup", NULL };
        char text[64 * 1024];
        if (gaudit_xs_format(&s->cfg, text, sizeof text) >= 0)
            run(s, args, text, folders_saved);
    }
    if (p->group != NULL)
        g_object_remove_weak_pointer(G_OBJECT(p->group), (gpointer *)&p->group);
    setup_unref(p->s);
    g_free(p);
}

static void add_folder(GtkButton *b, Setup *s)
{
    Pick *p = g_new0(Pick, 1);
    p->s = setup_ref(s);
    p->exclude = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(b), "gaudit-exclude"));
    p->group = g_object_get_data(G_OBJECT(b), "gaudit-group");
    if (p->group != NULL)
        g_object_add_weak_pointer(G_OBJECT(p->group), (gpointer *)&p->group);
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, p->exclude ? P_("A Folder to Leave Out") : P_("A Folder to Include"));
    g_autoptr(GFile) home = g_file_new_for_path(g_get_home_dir());
    gtk_file_dialog_set_initial_folder(d, home);
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(b));
    gtk_file_dialog_select_folder(d, GTK_IS_WINDOW(root) ? GTK_WINDOW(root) : NULL, NULL, picked, p);
    g_object_unref(d);
}

static void folders_group(Setup *s, gboolean exclude)
{
    GtkWidget *group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group),
                                    exclude ? P_("Exclude") : P_("Include"));
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group),
        exclude ? P_("Folders left out of the copies, with everything in them.")
                : P_("Only these folders are copied. With none, the whole backup is."));
    size_t n = exclude ? s->cfg.n_excludes : s->cfg.n_includes;
    for (size_t i = 0; i < n; i++)
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group),
                                  folder_row(s, exclude ? s->cfg.excludes[i] : s->cfg.includes[i], exclude));
    GtkWidget *add = gtk_button_new_from_icon_name("list-add-symbolic");
    gtk_widget_add_css_class(add, "flat");
    gtk_widget_set_tooltip_text(add, exclude ? P_("Add a Folder to Leave Out") : P_("Add a Folder to Include"));
    g_object_set_data(G_OBJECT(add), "gaudit-exclude", GINT_TO_POINTER(exclude));
    g_object_set_data(G_OBJECT(add), "gaudit-group", group);
    CONNECT(add, "clicked", add_folder, s);
    adw_preferences_group_set_header_suffix(ADW_PREFERENCES_GROUP(group), add);
    gtk_widget_set_margin_top(group, 12);
    append(s, group);
}

static void start_sequence(Setup *s);

static void on_again(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    start_sequence(s);
}

static void show_setup(Setup *s)
{
    GString *disks = g_string_new(NULL);
    for (size_t i = 0; i < s->cfg.n_disks; i++)
        g_string_append_printf(disks, "%s%s", i ? ", " : "", s->cfg.disks[i].name);
    heading(s, P_("The Setup"));
    g_autofree char *offered = g_strdup_printf(
        /* TRANSLATORS: %s is the disks' names, as "EXTSTORE_A, EXTSTORE_B". */
        P_("A copy is offered when one of these disks is plugged in: %s."), disks->str);
    g_autofree char *from = g_strdup_printf(
        /* TRANSLATORS: %s is the backup's folder. */
        P_("The copies come from the backup in %s."), s->cfg.repo);
    g_autofree char *what = g_strjoin(
        " ", offered,
        s->cfg.period == GAUDIT_XS_WEEK ? P_("Each week is one disk's turn.")
                                        : P_("Each day is one disk's turn."),
        from, NULL);
    g_string_free(disks, TRUE);
    say(s, what);
    one_disk_note(s);
    /* Its button with it, before the groups (John, 2026-12-01): at the
     * end of the page it read as Apply for all, while Include and Exclude
     * are kept as they change. */
    button(s, P_("Set Up Again"), FALSE, G_CALLBACK(on_again));
    folders_group(s, FALSE);
    folders_group(s, TRUE);
}

/* --- The sequence -------------------------------------------------------------- */

static void ask_key(Setup *s);
static void ask_disks(Setup *s);
static void ask_period(Setup *s);

static void secret_done(Setup *s, GPtrArray *lines)
{
    const char *l = first(lines, "(xs-secret ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    g_autofree char *token = l ? field(l, "token") : NULL;
    if (g_strcmp0(result, "ok") == 0 && token != NULL && gaudit_xs_secret_ok(token)) {
        g_strlcpy(s->cfg.secret, token, sizeof s->cfg.secret);
        say(s, P_("The passphrase opens the backup. It is kept in your keyring."));
        ask_key(s);
        return;
    }
    if (g_strcmp0(result, "wrong") == 0)
        say(s, P_("That passphrase does not open the backup, so it was not kept. Open this page again to try once more."));
    else if (g_strcmp0(result, "empty") == 0)
        say(s, P_("No passphrase was typed. Open this page again to try once more."));
    else
        say(s, P_("The passphrase could not be checked or kept. Are Borg and secret-tool installed?"));
}

static void on_check_passphrase(GtkButton *b, Setup *s)
{
    if (s->pass_entry == NULL)
        return;
    used(GTK_WIDGET(b));
    /* Straight on to the orchestrator's stdin, then out of the field. */
    g_autofree char *pass = g_strdup(gtk_editable_get_text(GTK_EDITABLE(s->pass_entry)));
    gtk_editable_set_text(GTK_EDITABLE(s->pass_entry), "");
    gtk_widget_set_sensitive(s->pass_entry, FALSE);
    GString *in = g_string_new(pass);
    g_string_append_c(in, '\n');
    const char *args[] = { "extstore", "secret", s->cfg.repo, NULL };
    run(s, args, in->str, secret_done);
    memset(in->str, 0, in->len);
    g_string_free(in, TRUE);
    memset(pass, 0, strlen(pass));
}

static void on_repo_chosen(GtkButton *b, Setup *s)
{
    if (s->repo_dropdown == NULL)
        return;
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->repo_dropdown, FALSE);
    guint i = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->repo_dropdown));
    if (i >= s->n_repos)
        return;
    const Repo *r = &s->repos[i];
    g_strlcpy(s->cfg.repo, r->path, sizeof s->cfg.repo);
    if (r->token[0] != '\0') {   /* the program's own: its passphrase is in the keyring already */
        g_strlcpy(s->cfg.secret, r->token, sizeof s->cfg.secret);
        ask_key(s);
        return;
    }
    if (s->have_old && strcmp(s->old.repo, r->path) == 0 && gaudit_xs_secret_ok(s->old.secret)) {
        /* The same backup as before: its passphrase is in the keyring already. */
        g_strlcpy(s->cfg.secret, s->old.secret, sizeof s->cfg.secret);
        ask_key(s);
        return;
    }
    const char *tool = strcmp(r->tool, "pika") == 0 ? "Pika Backup" : strcmp(r->tool, "vorta") == 0 ? "Vorta" : "Borg";
    /* TRANSLATORS: %s is the program that set the backup up, as "Pika Backup". */
    g_autofree char *text = g_strdup_printf(
        P_("Type the passphrase you chose when the backup was set up in %s. Not a new password: the one "
           "that opens this backup. It is checked at once, and kept in your keyring so nothing is asked "
           "when a copy is written."),
        tool);
    say(s, text);
    GtkWidget *entry = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry), TRUE);
    append(s, entry);
    set_weak(&s->pass_entry, entry);
    button(s, P_("Check the Passphrase"), TRUE, G_CALLBACK(on_check_passphrase));
}

static void ask_repo(Setup *s)
{
    heading(s, P_("1. The Backup"));
    if (s->n_repos == 0) {
        say(s, P_("No Borg backup on this computer was found. The copies are made from one, so set up a "
                  "backup first, with Pika Backup, Vorta or the program's own, then open this page again."));
        return;
    }
    say(s, P_("The copies are made from the newest archive of a Borg backup on this computer."));
    GtkStringList *names = gtk_string_list_new(NULL);
    for (guint i = 0; i < s->n_repos; i++) {
        const char *tool = strcmp(s->repos[i].tool, "pika") == 0 ? "Pika Backup"
                         : strcmp(s->repos[i].tool, "vorta") == 0 ? "Vorta"
                         : strcmp(s->repos[i].tool, "gaudit") == 0 ? P_("the program's own") : "Borg";
        g_autofree char *item = g_strdup_printf("%s · %s", s->repos[i].path, tool);
        gtk_string_list_append(names, item);
    }
    GtkWidget *dd = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
    gtk_widget_set_halign(dd, GTK_ALIGN_START);
    append(s, dd);
    set_weak(&s->repo_dropdown, dd);
    button(s, P_("Next"), TRUE, G_CALLBACK(on_repo_chosen));
}

static void on_key_kept(GtkButton *b, Setup *s)
{
    if (s->key_check == NULL || !gtk_check_button_get_active(GTK_CHECK_BUTTON(s->key_check)))
        return;
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->key_check, FALSE);
    ask_disks(s);
}

static void key_check_toggled(GtkCheckButton *c, Setup *s)
{
    GtkWidget *next = g_object_get_data(G_OBJECT(c), "gaudit-next");
    if (next != NULL && s->box != NULL)
        gtk_widget_set_sensitive(next, gtk_check_button_get_active(c));
}

static void keygen_done(Setup *s, GPtrArray *lines)
{
    const char *l = first(lines, "(xs-key ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    g_autofree char *pub = l ? field(l, "public") : NULL;
    g_autofree char *sec = l ? field(l, "secret") : NULL;
    if (g_strcmp0(result, "ok") != 0 || pub == NULL || sec == NULL || !gaudit_xs_recipient_ok(pub) ||
        !gaudit_xs_secret_key_ok(sec)) {
        say(s, g_strcmp0(result, "missing") == 0
                   ? P_("The program age is not installed. On Debian and Ubuntu: sudo apt install age")
                   : P_("A key could not be made."));
        if (sec != NULL)
            memset(sec, 0, strlen(sec));
        return;
    }
    g_strlcpy(s->cfg.recipient, pub, sizeof s->cfg.recipient);
    say(s, P_("This is the private key. It is shown once, now, and kept nowhere by the program. Without it you "
              "cannot read the copies. Write it down, or store it in a password manager you can reach when "
              "this computer cannot."));
    append(s, gaudit_command_field_new(sec));
    memset(sec, 0, strlen(sec));
    GtkWidget *check = gtk_check_button_new_with_label(P_("I have written it down or stored it safely"));
    append(s, check);
    set_weak(&s->key_check, check);
    GtkWidget *next = button(s, P_("Next"), TRUE, G_CALLBACK(on_key_kept));
    gtk_widget_set_sensitive(next, FALSE);
    g_object_set_data(G_OBJECT(check), "gaudit-next", next);
    CONNECT(check, "toggled", key_check_toggled, s);
}

static void on_make_key(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    const char *args[] = { "extstore", "keygen", NULL };
    run(s, args, NULL, keygen_done);
}

static void on_keep_key(GtkButton *b, Setup *s)
{
    GtkWidget *other = g_object_get_data(G_OBJECT(b), "gaudit-other");
    used(GTK_WIDGET(b));
    if (other != NULL)
        used(other);
    g_strlcpy(s->cfg.recipient, s->old.recipient, sizeof s->cfg.recipient);
    say(s, P_("The key is kept. The copies are encrypted to it as before, and the private part you keep "
              "still opens them all."));
    ask_disks(s);
}

static void on_new_key(GtkButton *b, Setup *s)
{
    GtkWidget *other = g_object_get_data(G_OBJECT(b), "gaudit-other");
    if (other != NULL)
        used(other);
    say(s, P_("The copies already on the disks stay encrypted to the old key: keep its private part too, "
              "as long as they are there."));
    on_make_key(b, s);
}

static void ask_key(Setup *s)
{
    heading(s, P_("2. The Key"));
    say(s, P_("The copies are encrypted with a key of their own, so a disk that is lost tells nothing. The "
              "program makes the key; you keep its private part."));
    if (s->have_old && gaudit_xs_recipient_ok(s->old.recipient)) {
        /* Set up again: keeping the key is the default, so the copies
         * on the disks can still be read with the private part kept. */
        say(s, P_("A key is set up already. Keep it, so one private key opens every copy, also those "
                  "already on the disks."));
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
        gtk_widget_set_halign(row, GTK_ALIGN_END);
        GtkWidget *fresh = gaudit_action_button_new(P_("Make a New Key"), FALSE, FALSE);
        GtkWidget *keep = gaudit_action_button_new(P_("Keep the Key"), FALSE, TRUE);
        g_object_set_data(G_OBJECT(fresh), "gaudit-other", keep);
        g_object_set_data(G_OBJECT(keep), "gaudit-other", fresh);
        CONNECT(fresh, "clicked", on_new_key, s);
        CONNECT(keep, "clicked", on_keep_key, s);
        gtk_box_append(GTK_BOX(row), fresh);
        gtk_box_append(GTK_BOX(row), keep);
        append(s, row);
        return;
    }
    button(s, P_("Make the Key"), TRUE, G_CALLBACK(on_make_key));
}

/* A suggested name for the disk at position i: letters, never numbers
 * (John, 2026-12-01). */
static void suggest_name(size_t i, char *out, size_t size)
{
    snprintf(out, size, "EXTSTORE_%c", (char)('A' + (int)(i % 26)));
}

static void on_disks_done_next(GtkButton *b, Setup *s)
{
    if (s->cfg.n_disks == 0)
        return;
    used(GTK_WIDGET(b));
    ask_period(s);
}

static void disks_found(Setup *s, GPtrArray *lines)
{
    guint added = 0;
    for (guint i = 0; i < lines->len; i++) {
        const char *l = g_ptr_array_index(lines, i);
        if (!g_str_has_prefix(l, "(xs-disk "))
            continue;
        g_autofree char *uuid = field(l, "uuid");
        g_autofree char *label = field(l, "label");
        if (uuid == NULL || !gaudit_xs_uuid_ok(uuid) || gaudit_xs_find(&s->cfg, uuid) >= 0 ||
            s->cfg.n_disks == GAUDIT_XS_DISKS_MAX)
            continue;
        gaudit_xs_disk *d = &s->cfg.disks[s->cfg.n_disks];
        g_strlcpy(d->uuid, uuid, sizeof d->uuid);
        /* Its own label when it can be a name, else a suggestion. */
        gboolean own = label != NULL && gaudit_xs_name_ok(label);
        for (size_t k = 0; own && k < s->cfg.n_disks; k++)
            own = strcmp(s->cfg.disks[k].name, label) != 0;
        if (own)
            g_strlcpy(d->name, label, sizeof d->name);
        else
            suggest_name(s->cfg.n_disks, d->name, sizeof d->name);
        s->cfg.n_disks++;
        g_autofree char *size = g_format_size(number(l, "size"));
        g_autofree char *line = own
            /* TRANSLATORS: the first %s is the disk's name, the second its size. */
            ? g_strdup_printf(P_("Added: %s, %s."), d->name, size)
            /* TRANSLATORS: %s is a suggested name, the second the disk's size. */
            : g_strdup_printf(P_("Added: a disk of %2$s, as %1$s. Give it that name in Disks, so you know it "
                                 "when you see it."), d->name, size);
        say(s, line);
        added++;
    }
    if (added == 0)
        say(s, P_("No new disk was found. Is it plugged in, and shown in Files?"));
}

static void on_look(GtkButton *b, Setup *s)
{
    (void)b;
    const char *args[] = { "extstore", "disks", NULL };
    run(s, args, NULL, disks_found);
}

static void ask_disks(Setup *s)
{
    heading(s, P_("3. The Disks"));
    say(s, P_("Plug in a disk or USB stick to use, then press Look for Disks. Do it once for each; two or more "
              "take turns. Each is known by its own identity, whatever it is named, and only the program's "
              "own folder on it is ever written to."));
    button(s, P_("Look for Disks"), FALSE, G_CALLBACK(on_look));
    button(s, P_("Next"), TRUE, G_CALLBACK(on_disks_done_next));
}

static void on_set_up(GtkButton *b, Setup *s)
{
    if (s->period_dropdown == NULL)
        return;
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->period_dropdown, FALSE);
    s->cfg.period = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->period_dropdown)) == 1 ? GAUDIT_XS_DAY
                                                                                     : GAUDIT_XS_WEEK;
    s->cfg.keep = 0;
    /* Cloud folders left out from the start (John, 2026-12-01). */
    s->cfg.n_excludes = 0;
    for (unsigned i = 0; i < gaudit_cloud_languages_count && s->cfg.n_excludes < GAUDIT_XS_FOLDERS_MAX; i++) {
        g_autofree char *p = g_build_filename(g_get_home_dir(), gaudit_cloud_languages[i].gathering, NULL);
        gboolean dup = FALSE;
        for (size_t k = 0; k < s->cfg.n_excludes; k++)
            dup |= strcmp(s->cfg.excludes[k], p) == 0;
        if (!dup && g_file_test(p, G_FILE_TEST_IS_DIR) && !g_file_test(p, G_FILE_TEST_IS_SYMLINK) &&
            gaudit_xs_path_ok(p))
            g_strlcpy(s->cfg.excludes[s->cfg.n_excludes++], p, GAUDIT_XS_PATH_MAX);
    }
    write_setup(s);
}

/* One disk works, but says what it costs (John, 2026-12-01): room for two
 * copies, and the only copy by the computer while it is written. */
static void one_disk_note(Setup *s)
{
    if (s->cfg.n_disks == 1)
        say(s, P_("One disk works, but there are two things to know. It needs room for two "
                  "copies, since the old one is removed only once the new one is written. And "
                  "while a copy is written, the only one stands by the computer. A second disk "
                  "that takes turns keeps one away at all times."));
}

static void ask_period(Setup *s)
{
    one_disk_note(s);
    heading(s, P_("4. How Often"));
    say(s, P_("Each period is one disk's turn. When you plug in a disk, the program says whether it is its turn, "
              "and offers to write the copy."));
    const char *items[] = { P_("A week each"), P_("A day each"), NULL };
    GtkWidget *dd = gtk_drop_down_new_from_strings(items);
    gtk_widget_set_halign(dd, GTK_ALIGN_START);
    append(s, dd);
    set_weak(&s->period_dropdown, dd);
    button(s, P_("Set Up"), TRUE, G_CALLBACK(on_set_up));
}

static void write_done(Setup *s, GPtrArray *lines)
{
    const char *l = first(lines, "(xs-setup ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    if (g_strcmp0(result, "ok") != 0) {
        say(s, P_("The setup could not be written."));
        return;
    }
    s->have_setup = TRUE;
    say(s, P_("Set up. The next time one of the disks is plugged in, a notification offers to write a copy to "
              "it. Cloud folders are left out; change what is copied below."));
    folders_group(s, FALSE);
    folders_group(s, TRUE);
}

static void start_sequence(Setup *s)
{
    if (s->have_setup) {
        s->old = s->cfg;
        s->have_old = TRUE;
    }
    gaudit_xs_config fresh = { 0 };
    s->cfg = fresh;
    ask_repo(s);
}

/* --- The page ------------------------------------------------------------------- */

/* The Borg backups to copy from: those Backup's latest collection found,
 * kept on a disk of this computer; the program's own with its token. */
static void find_repos(Setup *s)
{
    gaudit_bk_own own = { 0 };
    g_autofree char *units = g_build_filename(g_get_home_dir(), ".config", "systemd", "user", NULL);
    gaudit_bk_own_find(units, &own);
    const GauditTaskInfo *task = gaudit_task_by_id("core.backup");
    GPtrArray *lines = task != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    for (guint i = 0; lines != NULL && i < lines->len && s->n_repos < MAX_REPOS; i++) {
        gaudit_bk_set set;
        if (gaudit_bk_parse_set(g_ptr_array_index(lines, i), &set) != 0 || strcmp(set.engine, "borg") != 0 ||
            !gaudit_xs_path_ok(set.where))
            continue;
        gboolean dup = FALSE;
        for (guint k = 0; k < s->n_repos; k++)
            dup |= strcmp(s->repos[k].path, set.where) == 0;
        if (dup)
            continue;
        Repo *r = &s->repos[s->n_repos++];
        g_strlcpy(r->path, set.where, sizeof r->path);
        g_strlcpy(r->tool, set.tool, sizeof r->tool);
        if ((own.state == 1 || own.state == 2) && strcmp(own.repo, set.where) == 0 &&
            gaudit_xs_secret_ok(own.token))
            g_strlcpy(r->token, own.token, sizeof r->token);
    }
}

/* The setup there now, read as the companion reads it. */
static gboolean load_setup(gaudit_xs_config *cfg)
{
    g_autofree char *path = g_build_filename(g_get_home_dir(), ".config", "gaudit", "extstore.conf", NULL);
    g_autofree char *text = NULL;
    gsize len = 0;
    unsigned bad;
    return g_file_test(path, G_FILE_TEST_IS_REGULAR) && !g_file_test(path, G_FILE_TEST_IS_SYMLINK) &&
           g_file_get_contents(path, &text, &len, NULL) && gaudit_xs_parse(text, len, cfg, &bad) == 0;
}

AdwNavigationPage *gaudit_backup_extstore_page(void)
{
    AdwNavigationPage *page = gaudit_fix_page_new(
        P_("Copies to External Disks"),
        P_("Besides the backup on this computer, an extra copy on disks or USB sticks kept "
           "elsewhere. A disk in a drawer survives a fire, a theft or a broken computer."),
        P_("Two or more disks take turns. When one is plugged in, a notification offers to write the newest "
           "backup to it, encrypted. Nothing runs between times, and nothing is written without your click."),
        NULL, NULL, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *anchor = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    if (box == NULL || anchor == NULL)
        return page;
    Setup *s = g_new0(Setup, 1);
    s->refs = 1;
    set_weak(&s->box, box);
    set_weak(&s->last, anchor);
    g_object_set_data_full(G_OBJECT(page), "gaudit-extstore-setup", s, setup_unref);
    find_repos(s);
    if (load_setup(&s->cfg)) {
        s->have_setup = TRUE;
        show_setup(s);
    } else {
        start_sequence(s);
    }
    return page;
}
