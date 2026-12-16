/* SPDX-License-Identifier: GPL-3.0-only */
/* Secondary copies: the page in Backup's folder that sets them up (see
 * AGENTS.md, "A secondary copy on external disks" and "Copies in a cloud
 * folder").
 *
 * With no setup yet, a sequence: first what both targets share, the
 * backup the copies come from (its passphrase typed once when another
 * program set it up, sent straight to the keyring) and the age key (its
 * private part shown once); then where the copies go, the external disks,
 * a cloud folder or both. The disks: those put in now, and the period. The
 * cloud folder: one the Cloud Services collection found, how many copies
 * are kept there, with the room they take, and how often. Then Set Up,
 * which the orchestrator writes as the user (gaudit-orchestrator extstore
 * …), and the disks protected through the helper. With a setup, what it
 * is; the cloud folder chosen, changed or taken away, with Apply and
 * Undo; and Set Up Again. The disks, and the folders the copies take or
 * leave out, are changed in the report itself (gaudit-xs-disks.c,
 * gaudit-xs-folders.c). */
#include "config.h"

#include "gaudit-backup.h"

#include "backup.h"
#include "bk-own.h"
#include "cloud.h"
#include "cloud-folders.h"
#include "extstore.h"
#include "gaudit-orchestrator.h"
#include "gaudit-report-run.h"
#include "gaudit-session.h"
#include "gaudit-task-page.h"
#include "gaudit-task.h"
#include "apt-ops.h"
#include "upload.h"

#include <string.h>
#include <sys/statvfs.h>

#define P_(s) g_dgettext(GAUDIT_BACKUP_DOMAIN, s)
#define PN_(one, many, n) g_dngettext(GAUDIT_BACKUP_DOMAIN, one, many, n)

#define MAX_REPOS 8
#define MAX_CLOUDS 16

typedef struct {
    char path[GAUDIT_XS_PATH_MAX];
    char tool[12];
    char token[GAUDIT_XS_SECRET_LEN + 1];   /* the program's own: known already */
} Repo;

typedef struct {
    char path[GAUDIT_XS_PATH_MAX];
    char label[GAUDIT_XS_PATH_MAX + 64];
} Cloud;

typedef struct {
    int refs;
    GtkWidget *box;      /* weak */
    GtkWidget *last;     /* weak: what comes last, to add after */
    GtkWidget *repo_dropdown, *pass_entry, *key_check, *period_dropdown;   /* weak, may be NULL */
    GtkWidget *disks_check, *cloud_check;                                    /* weak: where the copies go */
    GtkWidget *cloud_dropdown, *keep_dropdown, *profile_dropdown;           /* weak: the cloud folder */
    GtkWidget *apply_button, *undo_button, *cloud_result;                   /* weak: changed with a setup */
    GtkWidget *root_check, *folder_check, *remote_entry, *box_button, *waiting;   /* weak: kept by root */
    Repo repos[MAX_REPOS];
    guint n_repos;
    Cloud clouds[MAX_CLOUDS];
    guint n_clouds;
    gboolean cloud_none;    /* the folder dropdown starts with None (a setup there) */
    long long copy_bytes;   /* about how large a copy is; -1 not known */
    gaudit_xs_config cfg;   /* what is being set up, or what is set up */
    gaudit_xs_config old;   /* the setup there before Set Up Again, kept from */
    gaudit_xs_config opened;   /* the setup as the page opened with it, for Undo */
    gaudit_xs_config want;     /* what Apply writes, while it does */
    gboolean have_setup, have_old, want_disks, want_cloud, writing;
    gboolean box_apply;     /* kept by root chosen with a setup: only the cloud's line changes */
    gboolean cloud_page;    /* opened from the cloud's group: its part only */
    guint step;             /* the sequence's last step heading */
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
    clear_weak(&s->disks_check);
    clear_weak(&s->cloud_check);
    clear_weak(&s->cloud_dropdown);
    clear_weak(&s->keep_dropdown);
    clear_weak(&s->profile_dropdown);
    clear_weak(&s->apply_button);
    clear_weak(&s->undo_button);
    clear_weak(&s->cloud_result);
    clear_weak(&s->root_check);
    clear_weak(&s->folder_check);
    clear_weak(&s->remote_entry);
    clear_weak(&s->box_button);
    clear_weak(&s->waiting);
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

/* The sequence's next step, numbered through: which steps there are
 * depends on where the copies go. */
static void step(Setup *s, const char *text)
{
    /* TRANSLATORS: a step's number and its title, as "3. The Disks". */
    g_autofree char *t = g_strdup_printf(P_("%u. %s"), ++s->step, text);
    heading(s, t);
}

static GtkWidget *button(Setup *s, const char *label, gboolean is_default, GCallback cb)
{
    GtkWidget *b = gaudit_action_button_new(label, FALSE, is_default);
    gtk_widget_set_halign(b, GTK_ALIGN_END);
    g_signal_connect_data(b, "clicked", cb, setup_ref(s), (GClosureNotify)(void (*)(void))setup_unref, 0);
    append(s, b);
    return b;
}

/* A step's button goes gray once used, whatever came of it. */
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
static void run_for(Setup *s, const char *const *args, const char *input, void (*done)(Setup *s, GPtrArray *lines),
                    unsigned seconds)
{
    Run *r = g_new0(Run, 1);
    r->s = setup_ref(s);
    r->lines = g_ptr_array_new_with_free_func(g_free);
    r->done = done;
    GauditOrchestrator *o = gaudit_orchestrator_start(args, seconds, input != NULL, run_line, run_done, r);
    if (o != NULL && input != NULL) {
        gaudit_orchestrator_send(o, input);
        gaudit_orchestrator_close_input(o);
    }
}

static void run(Setup *s, const char *const *args, const char *input, void (*done)(Setup *s, GPtrArray *lines))
{
    run_for(s, args, input, done, 120);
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

/* --- With a setup: what it is ------------------------------------------- */

static void show_setup(Setup *s);
static void one_disk_note(Setup *s);

static void start_sequence(Setup *s);
static void ask_protect(Setup *s);

static void on_again(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    /* The cloud folder's part above is over: the sequence decides anew. */
    GtkWidget **old[] = { &s->cloud_dropdown, &s->keep_dropdown, &s->profile_dropdown, &s->apply_button,
                          &s->undo_button };
    for (size_t i = 0; i < G_N_ELEMENTS(old); i++) {
        if (*old[i] != NULL)
            gtk_widget_set_sensitive(*old[i], FALSE);
        clear_weak(old[i]);
    }
    clear_weak(&s->cloud_result);
    start_sequence(s);
}

static void cloud_section(Setup *s);
static void box_section(Setup *s);

static void show_setup(Setup *s)
{
    /* From the cloud's group: the cloud's part, and nothing of the disks. */
    if (s->cloud_page) {
        if (s->cfg.cloud_root)
            box_section(s);
        else
            cloud_section(s);
        return;
    }
    heading(s, P_("The Setup"));
    g_autofree char *from = g_strdup_printf(
        /* TRANSLATORS: %s is the backup's folder. */
        P_("The copies come from the backup in %s."), s->cfg.repo);
    if (s->cfg.n_disks > 0) {
        GString *disks = g_string_new(NULL);
        for (size_t i = 0; i < s->cfg.n_disks; i++)
            g_string_append_printf(disks, "%s%s", i ? ", " : "", s->cfg.disks[i].name);
        g_autofree char *offered = g_strdup_printf(
            /* TRANSLATORS: %s is the disks' names, as "EXTSTORE_A, EXTSTORE_B". */
            P_("A copy is offered when one of these disks is plugged in: %s."), disks->str);
        g_string_free(disks, TRUE);
        g_autofree char *what = g_strjoin(
            " ", offered,
            s->cfg.period == GAUDIT_XS_WEEK ? P_("Each week is one disk's turn.")
                                            : P_("Each day is one disk's turn."),
            from, NULL);
        say(s, what);
        one_disk_note(s);
    } else {
        g_autofree char *what = g_strjoin(" ", P_("No disk is chosen: the copies go to the cloud folder only."), from, NULL);
        say(s, what);
    }
    /* The disks and the folders the copies take are changed in the report,
     * in the group Secondary Copies on External Disks and the two groups of folders. */
    say(s, P_("The disks, and the folders the copies take or leave out, are changed in the report."));
    heading(s, P_("Set Up Again"));
    say(s, P_("Choose the backup, the key and where the copies go anew."));
    button(s, P_("Set Up Again"), FALSE, G_CALLBACK(on_again));
}

/* --- The sequence -------------------------------------------------------------- */

static void ask_key(Setup *s);
static void ask_targets(Setup *s);
static void ask_disks(Setup *s);
static void ask_period(Setup *s);
static void ask_cloud(Setup *s);
static void finish_setup(Setup *s);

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
    step(s, P_("The Backup"));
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
    ask_targets(s);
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
    ask_targets(s);
}

static void on_new_key(GtkButton *b, Setup *s)
{
    GtkWidget *other = g_object_get_data(G_OBJECT(b), "gaudit-other");
    if (other != NULL)
        used(other);
    say(s, P_("The copies already written stay encrypted to the old key: keep its private part too, "
              "as long as they are there."));
    on_make_key(b, s);
}

static void ask_key(Setup *s)
{
    step(s, P_("The Key"));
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

/* --- Where the copies go ------------------------------------------------------ */

static void targets_toggled(GtkCheckButton *c, Setup *s)
{
    GtkWidget *next = g_object_get_data(G_OBJECT(c), "gaudit-next");
    if (next != NULL && s->disks_check != NULL && s->cloud_check != NULL)
        gtk_widget_set_sensitive(next, gtk_check_button_get_active(GTK_CHECK_BUTTON(s->disks_check)) ||
                                       gtk_check_button_get_active(GTK_CHECK_BUTTON(s->cloud_check)));
}

static void on_targets_next(GtkButton *b, Setup *s)
{
    if (s->disks_check == NULL || s->cloud_check == NULL)
        return;
    s->want_disks = gtk_check_button_get_active(GTK_CHECK_BUTTON(s->disks_check));
    s->want_cloud = gtk_check_button_get_active(GTK_CHECK_BUTTON(s->cloud_check));
    if (!s->want_disks && !s->want_cloud)
        return;
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->disks_check, FALSE);
    gtk_widget_set_sensitive(s->cloud_check, FALSE);
    if (s->want_disks)
        ask_disks(s);
    else
        ask_cloud(s);
}

/* Each is in use when a place is chosen for it; both may be. */
static void ask_targets(Setup *s)
{
    step(s, P_("Where the Copies Go"));
    say(s, P_("Disks that take turns are the best guard: a disk that is taken out is out of reach of anything "
              "on this computer, ransomware too. A cloud service's folder on this computer guards against fire "
              "and theft, but not against ransomware, since your account can change it. You can choose both."));
    GtkWidget *disks = gtk_check_button_new_with_label(P_("External disks or USB sticks"));
    GtkWidget *cloud = gtk_check_button_new_with_label(P_("A cloud service's folder"));
    /* Set up again: where they went before; otherwise the disks. */
    gtk_check_button_set_active(GTK_CHECK_BUTTON(disks), !s->have_old || s->old.n_disks > 0);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(cloud), s->have_old && s->old.cloud[0] != '\0');
    append(s, disks);
    append(s, cloud);
    set_weak(&s->disks_check, disks);
    set_weak(&s->cloud_check, cloud);
    GtkWidget *next = button(s, P_("Next"), TRUE, G_CALLBACK(on_targets_next));
    g_object_set_data(G_OBJECT(disks), "gaudit-next", next);
    g_object_set_data(G_OBJECT(cloud), "gaudit-next", next);
    CONNECT(disks, "toggled", targets_toggled, s);
    CONNECT(cloud, "toggled", targets_toggled, s);
}

/* --- The cloud folder --------------------------------------------------------- */

/* The folders the Cloud Services collection found this session, each with
 * the service it is for. A folder mounted by rclone counts as any other. */
static void find_clouds(Setup *s)
{
    s->n_clouds = 0;
    const GauditTaskInfo *task = gaudit_task_by_id("core.cloud");
    GPtrArray *lines = task != NULL ? gaudit_cache_lines(task, NULL) : NULL;
    for (guint i = 0; lines != NULL && i < lines->len && s->n_clouds < MAX_CLOUDS; i++) {
        gaudit_cloud_line l;
        if (gaudit_cloud_parse_line(g_ptr_array_index(lines, i), &l, NULL) != 1 || l.path[0] == '\0'
            || (l.how != 0 && l.how != 1 && l.how != 3))
            continue;
        g_autofree char *path = g_str_has_prefix(l.path, "~/") ? g_build_filename(g_get_home_dir(), l.path + 2, NULL)
                                                                : g_strdup(l.path);
        if (!gaudit_xs_path_ok(path) || !g_file_test(path, G_FILE_TEST_IS_DIR))
            continue;
        gboolean dup = FALSE;
        for (guint k = 0; k < s->n_clouds; k++)
            dup |= strcmp(s->clouds[k].path, path) == 0;
        if (dup)
            continue;
        Cloud *c = &s->clouds[s->n_clouds++];
        g_strlcpy(c->path, path, sizeof c->path);
        g_snprintf(c->label, sizeof c->label, "%s · %s", path, l.name[0] != '\0' ? l.name : l.service);
    }
}

/* "2 copies · about 31 GB", once the size of a copy is known. */
static char *keep_label(unsigned n, long long bytes)
{
    /* TRANSLATORS: how many copies are kept in the cloud folder. */
    g_autofree char *count = g_strdup_printf(PN_("%u copy", "%u copies", n), n);
    if (bytes <= 0)
        return g_steal_pointer(&count);
    /* With one kept, the one before stays until the new one is whole: two. */
    g_autofree char *room = g_format_size((guint64)bytes * (n == 1 ? 2 : n));
    /* TRANSLATORS: how many copies, and the room they take, as "2 copies · about 31 GB". */
    return g_strdup_printf(P_("%s · about %s"), count, room);
}

static void keep_labels(Setup *s)
{
    if (s->keep_dropdown == NULL)
        return;
    GtkStringList *list = GTK_STRING_LIST(gtk_drop_down_get_model(GTK_DROP_DOWN(s->keep_dropdown)));
    guint at = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->keep_dropdown));
    char *items[GAUDIT_XS_CLOUD_KEEP_MAX + 1] = { NULL };
    for (unsigned n = 1; n <= GAUDIT_XS_CLOUD_KEEP_MAX; n++)
        items[n - 1] = keep_label(n, s->copy_bytes);
    gtk_string_list_splice(list, 0, g_list_model_get_n_items(G_LIST_MODEL(list)), (const char *const *)items);
    for (unsigned n = 0; n < GAUDIT_XS_CLOUD_KEEP_MAX; n++)
        g_free(items[n]);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(s->keep_dropdown), at);
}

static void size_done(Setup *s, GPtrArray *lines)
{
    const char *l = first(lines, "(xs-size ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    if (g_strcmp0(result, "ok") == 0 && number(l, "bytes") > 0) {
        s->copy_bytes = (long long)number(l, "bytes");
        keep_labels(s);
    }
}

/* About how large a copy is, from Borg, for the room the copies take: of
 * the folders the copies take, as the setup has them. */
static void ask_size(Setup *s)
{
    if (s->copy_bytes > 0 || !gaudit_xs_path_ok(s->cfg.repo) || !gaudit_xs_secret_ok(s->cfg.secret))
        return;
    /* Listing the files of a large archive, for the folders the copies
     * take, can take some minutes. */
    const char *args[] = { "extstore", "size", s->cfg.repo, s->cfg.secret, NULL };
    run_for(s, args, NULL, size_done, 600);
}

/* The dropdowns for the cloud folder, how many copies and how often. With
 * a setup, the folder's starts with None, and its own folder is there
 * even when the collection did not find it this time. */
static void cloud_choices(Setup *s, const gaudit_xs_config *now)
{
    GtkStringList *names = gtk_string_list_new(NULL);
    if (s->cloud_none)
        gtk_string_list_append(names, P_("None"));
    if (now != NULL && now->cloud[0] != '\0') {
        gboolean found = FALSE;
        for (guint k = 0; k < s->n_clouds; k++)
            found |= strcmp(s->clouds[k].path, now->cloud) == 0;
        if (!found && s->n_clouds < MAX_CLOUDS) {
            memmove(&s->clouds[1], &s->clouds[0], s->n_clouds * sizeof s->clouds[0]);
            g_strlcpy(s->clouds[0].path, now->cloud, sizeof s->clouds[0].path);
            g_strlcpy(s->clouds[0].label, now->cloud, sizeof s->clouds[0].label);
            s->n_clouds++;
        }
    }
    for (guint k = 0; k < s->n_clouds; k++)
        gtk_string_list_append(names, s->clouds[k].label);
    GtkWidget *dd = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
    gtk_widget_set_halign(dd, GTK_ALIGN_START);
    append(s, dd);
    set_weak(&s->cloud_dropdown, dd);

    say(s, P_("Each copy is the whole backup, and the room it takes at the service is room you pay for. With one "
              "copy kept, the old one stays until the new one is whole, so the service holds two. When the service "
              "is full, the upload stops while the copy on this computer looks fine."));
    /* Once copies are kept there, how many is changed in the report, one
     * at a time, where each copy has its row. */
    if (s->cloud_none && now != NULL && now->cloud[0] != '\0') {
        say(s, P_("How many copies are kept is changed in the report, in the group Secondary Copies in the Cloud."));
        set_weak(&s->keep_dropdown, NULL);
    } else {
        GtkStringList *keep = gtk_string_list_new(NULL);
        for (unsigned n = 1; n <= GAUDIT_XS_CLOUD_KEEP_MAX; n++) {
            g_autofree char *label = keep_label(n, s->copy_bytes);
            gtk_string_list_append(keep, label);
        }
        GtkWidget *kd = gtk_drop_down_new(G_LIST_MODEL(keep), NULL);
        gtk_widget_set_halign(kd, GTK_ALIGN_START);
        append(s, kd);
        set_weak(&s->keep_dropdown, kd);
    }

    say(s, P_("A copy is written by itself, only while the computer is on mains power. A slow connection limits "
              "how often one can be uploaded."));
    const char *every[] = { P_("Every week (suggested)"), P_("About every two weeks"), P_("Every month"), NULL };
    GtkWidget *pd = gtk_drop_down_new_from_strings(every);
    gtk_widget_set_halign(pd, GTK_ALIGN_START);
    append(s, pd);
    set_weak(&s->profile_dropdown, pd);

    guint at = 0;
    for (guint k = 0; now != NULL && now->cloud[0] != '\0' && k < s->n_clouds; k++)
        if (strcmp(s->clouds[k].path, now->cloud) == 0)
            at = k + (s->cloud_none ? 1 : 0);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(dd), at);
    if (now != NULL && now->cloud[0] != '\0') {
        if (s->keep_dropdown != NULL)
            gtk_drop_down_set_selected(GTK_DROP_DOWN(s->keep_dropdown), now->cloud_keep - 1);
        gtk_drop_down_set_selected(GTK_DROP_DOWN(pd), (guint)now->cloud_profile);
    }
    ask_size(s);
}

/* What the dropdowns say, into cfg's cloud fields. */
static void cloud_chosen(Setup *s, gaudit_xs_config *cfg)
{
    guint at = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->cloud_dropdown));
    if (s->cloud_none && at == 0) {
        cfg->cloud[0] = '\0';
        cfg->cloud_keep = 0;
        cfg->n_slots = 0;
        cfg->cloud_profile = GAUDIT_XS_CLOUD_WEEK;
        return;
    }
    at -= s->cloud_none ? 1 : 0;
    if (at >= s->n_clouds) {
        cfg->cloud[0] = '\0';
        return;
    }
    g_strlcpy(cfg->cloud, s->clouds[at].path, sizeof cfg->cloud);
    /* How many is chosen here only while no pool is there: then its
     * positions are 1 to N, unnamed. Otherwise the pool stays as it is. */
    if (s->keep_dropdown != NULL || s->cfg.n_slots == 0) {
        cfg->cloud_keep = s->keep_dropdown != NULL ? gtk_drop_down_get_selected(GTK_DROP_DOWN(s->keep_dropdown)) + 1
                                                   : 1;
        cfg->n_slots = 0;
    }
    guint p = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->profile_dropdown));
    cfg->cloud_profile = p == 1 ? GAUDIT_XS_CLOUD_FORTNIGHT : p == 2 ? GAUDIT_XS_CLOUD_MONTH : GAUDIT_XS_CLOUD_WEEK;
}

static void on_cloud_set_up(GtkButton *b, Setup *s)
{
    if (s->cloud_dropdown == NULL || s->keep_dropdown == NULL || s->profile_dropdown == NULL)
        return;
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->cloud_dropdown, FALSE);
    gtk_widget_set_sensitive(s->keep_dropdown, FALSE);
    gtk_widget_set_sensitive(s->profile_dropdown, FALSE);
    cloud_chosen(s, &s->cfg);
    finish_setup(s);
}

static void on_without_cloud(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    s->cfg.cloud[0] = '\0';
    finish_setup(s);
}

static void ask_box(Setup *s);
static void write_cloud(Setup *s, const gaudit_xs_config *cloud_from);

static void ask_folder(Setup *s)
{
    if (s->n_clouds == 0) {
        say(s, P_("No cloud service's folder was found on this computer. Set one up with the service's own program, "
                  "or with rclone under Cloud Services, then open this page again."));
        if (s->want_disks)
            button(s, P_("Set Up Without It"), TRUE, G_CALLBACK(on_without_cloud));
        return;
    }
    say(s, P_("The copies go in a folder of their own, gaudit-extstore, in the cloud folder you choose. The "
              "service's own program uploads them; the program needs no network for it."));
    s->cloud_none = FALSE;
    cloud_choices(s, s->have_old && !s->old.cloud_root ? &s->old : NULL);
    button(s, P_("Set Up"), TRUE, G_CALLBACK(on_cloud_set_up));
}

static void on_way_next(GtkButton *b, Setup *s)
{
    if (s->root_check == NULL || s->folder_check == NULL)
        return;
    used(GTK_WIDGET(b));
    gboolean root = gtk_check_button_get_active(GTK_CHECK_BUTTON(s->root_check));
    gtk_widget_set_sensitive(s->root_check, FALSE);
    gtk_widget_set_sensitive(s->folder_check, FALSE);
    if (root)
        ask_box(s);
    else
        ask_folder(s);
}

/* Two ways to the cloud: kept by root, the one recommended, or as the
 * user, through a cloud service's folder on this computer. */
static void ask_cloud(Setup *s)
{
    step(s, P_("The Cloud"));
    say(s, P_("Kept by root, the copies are out of reach of your account, here and at the service, so ransomware "
              "that runs as you cannot touch them. It takes the administrator password, and a login at the "
              "service for root."));
    say(s, P_("In a cloud service's folder, your account can change the copies, and what it changes is uploaded "
              "too. It guards against fire and theft, not against ransomware."));
    GtkWidget *root = gtk_check_button_new_with_label(P_("Kept by root (recommended)"));
    GtkWidget *folder = gtk_check_button_new_with_label(P_("In a cloud service's folder"));
    gtk_check_button_set_group(GTK_CHECK_BUTTON(folder), GTK_CHECK_BUTTON(root));
    gboolean was_folder = s->have_old && s->old.cloud[0] != '\0' && !s->old.cloud_root;
    gtk_check_button_set_active(GTK_CHECK_BUTTON(was_folder ? folder : root), TRUE);
    append(s, root);
    append(s, folder);
    set_weak(&s->root_check, root);
    set_weak(&s->folder_check, folder);
    button(s, P_("Next"), TRUE, G_CALLBACK(on_way_next));
}

/* --- Kept by root ------------------------------------------------------------------- */

#define BOX_DIR "/var/backups/gaudit"
#define ARCHIVEMOUNT "/usr/bin/archivemount"
#define RCLONE "/usr/bin/rclone"

/* Free room where the container goes: on its folder's filesystem, or the
 * nearest folder above it that is there; -1 when not known. */
static long long box_free(void)
{
    const char *at[] = { BOX_DIR, "/var/backups", "/var" };
    struct statvfs v;
    for (size_t i = 0; i < G_N_ELEMENTS(at); i++)
        if (statvfs(at[i], &v) == 0)
            return (long long)v.f_bavail * (long long)v.f_frsize;
    return -1;
}

/* A package to install: op of the shared table, to copy or run (Debian's
 * systems), else the system's own command, to copy. */
static void install_field(Setup *s, const char *op, const char *names, const char *what)
{
    const gaudit_pkg_backend *pkg = gaudit_pkg_backend_default();
    const gaudit_apt_op *o =
        op != NULL && pkg != NULL && g_strcmp0(pkg->name, "debian") == 0 ? gaudit_apt_op_find(op) : NULL;
    char shown[256];
    say(s, what);
    if (o != NULL && gaudit_apt_op_shown(o, NULL, 0, shown, sizeof shown) == 0) {
        const char *run_args[] = { "session", "run", o->name, NULL };
        append(s, gaudit_command_field_new_step(shown, run_args, NULL));
    } else if (pkg != NULL && pkg->manual_install_command != NULL) {
        g_autofree char *command = g_strdup_printf("%s %s", pkg->manual_install_command, names);
        append(s, gaudit_command_field_new(command));
    }
}

static void box_entry_changed(GtkEditable *e, Setup *s)
{
    if (s->box_button != NULL)
        gtk_widget_set_sensitive(s->box_button, xs_upload_remote_ok(gtk_editable_get_text(e)));
}

/* --- Moving the copies between the two ways ------------------------------------ */

static void move_offer(Setup *s, gboolean to_root, const char *folder);

/* The companion asked to begin the move. */
static void move_called(GObject *source, GAsyncResult *res, gpointer data)
{
    Setup *s = data;
    g_autoptr(GVariant) v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, NULL);
    if (s->box != NULL)
        say(s, v != NULL ? P_("The move has begun. The report says how far it has come, and what to do once it is done.")
                         : P_("The program that moves the copies could not be reached."));
    setup_unref(s);
}

static void move_planned(Setup *s, GPtrArray *lines)
{
    const char *l = first(lines, "(xs-disk-done ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    if (g_strcmp0(result, "ok") != 0) {
        say(s, g_strcmp0(result, "empty") == 0 ? P_("There is no whole copy to move.")
                                               : P_("The move could not be planned. Nothing was changed."));
        return;
    }
    GApplication *app = g_application_get_default();
    GDBusConnection *bus = app != NULL ? g_application_get_dbus_connection(app) : NULL;
    if (bus == NULL) {
        say(s, P_("The program that moves the copies could not be reached."));
        return;
    }
    const char *name = GAUDIT_APP_ID ".Copies";
    g_autofree char *path = g_strconcat("/", name, NULL);
    g_strdelimit(path, ".", '/');
    g_strdelimit(path, "-", '_');
    GVariant *params = g_variant_new("(s@av@a{sv})", "move", g_variant_new_array(G_VARIANT_TYPE_VARIANT, NULL, 0),
                                     g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0));
    g_dbus_connection_call(bus, name, path, "org.freedesktop.Application", "ActivateAction", params, NULL,
                           G_DBUS_CALL_FLAGS_NONE, 10000, NULL, move_called, setup_ref(s));
}

static void on_move_begin(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    const char *way = g_object_get_data(G_OBJECT(b), "gaudit-move-way");
    const char *folder = g_object_get_data(G_OBJECT(b), "gaudit-move-folder");
    if (way == NULL || folder == NULL)
        return;
    const char *args[] = { "extstore", "move", "plan", way, folder, NULL };
    run(s, args, NULL, move_planned);
}

/* What the move takes, said before anything is done: how many copies, how
 * much room here while it goes on, and at the service. Nothing begins until
 * the user says so, and not at all without room for the whole pool once
 * more (the old copies stay until the move is confirmed). */
static void move_offer(Setup *s, gboolean to_root, const char *folder)
{
    static gaudit_xs_cloud_copy copies[GAUDIT_XS_CLOUD_COPIES_MAX];
    int n = to_root ? gaudit_xs_cloud_list(folder, copies, GAUDIT_XS_CLOUD_COPIES_MAX)
                    : gaudit_xs_box_list("", copies, GAUDIT_XS_CLOUD_COPIES_MAX);
    guint64 total = 0, biggest = 0;
    unsigned whole = 0;
    for (int i = 0; i < n; i++)
        if (copies[i].state == GAUDIT_XS_COPY_WHOLE) {
            whole++;
            total += (guint64)copies[i].bytes;
            biggest = MAX(biggest, (guint64)copies[i].bytes);
        }
    heading(s, P_("Move the Copies"));
    if (whole == 0) {
        say(s, P_("There is no whole copy to move."));
        return;
    }
    /* Into the container a copy is first whole in staging beside it. */
    guint64 need = total + (to_root ? biggest : 0);
    long long room = -1;
    struct statvfs v;
    if (to_root)
        room = box_free();
    else if (statvfs(folder, &v) == 0)
        room = (long long)v.f_bavail * (long long)v.f_frsize;
    g_autofree char *size = g_format_size(total);
    g_autofree char *what = g_strdup_printf(
        /* TRANSLATORS: %u copies, %s their size, the last %s where they go. */
        PN_("%u copy, about %s, is moved %s. It can take long: wait with large jobs on this computer while it goes on.",
            "%u copies, about %s, are moved %s, one at a time. It can take long: wait with large jobs on this computer "
            "while it goes on.",
            whole),
        whole, size, to_root ? P_("to root") : P_("to the cloud folder"));
    say(s, what);
    if (room >= 0) {
        g_autofree char *need_s = g_format_size(need);
        g_autofree char *free_s = g_format_size((guint64)room);
        if ((guint64)room < need) {
            g_autofree char *missing = g_format_size(need - (guint64)room);
            g_autofree char *no = g_strdup_printf(
                /* TRANSLATORS: three sizes: needed, free, and missing. */
                P_("It needs about %s here, and %s is free: about %s more is needed. Keep fewer copies first, or make "
                   "room."),
                need_s, free_s, missing);
            say(s, no);
            return;
        }
        g_autofree char *left = g_format_size((guint64)room - need);
        g_autofree char *yes = g_strdup_printf(
            /* TRANSLATORS: three sizes: needed, free now, and free while it goes on. */
            P_("It needs about %s here, and %s is free, so about %s is left while it goes on."), need_s, free_s, left);
        say(s, yes);
    }
    say(s, P_("The old copies stay, here and at the service, until you confirm that the new ones are there. Until "
              "then the copies take room twice at the service too."));
    GtkWidget *b = button(s, P_("Move the Copies"), TRUE, G_CALLBACK(on_move_begin));
    g_object_set_data(G_OBJECT(b), "gaudit-move-way", (gpointer)(to_root ? "root" : "folder"));
    g_object_set_data_full(G_OBJECT(b), "gaudit-move-folder", g_strdup(folder), g_free);
}

static void box_on_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Setup *s = data;
    const char *r = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF
                        ? result->conf.result
                        : "error";
    if (s->waiting != NULL)
        gtk_widget_set_visible(s->waiting, FALSE);
    if (s->box != NULL) {
        if ((g_strcmp0(r, "written") == 0 || g_strcmp0(r, "unchanged") == 0) && s->box_apply) {
            /* Copies in the cloud folder: moved, and the setup switched once
             * the move is confirmed; none, switched now. */
            static gaudit_xs_cloud_copy have[GAUDIT_XS_CLOUD_COPIES_MAX];
            int nh = s->cfg.cloud[0] && !s->cfg.cloud_root
                         ? gaudit_xs_cloud_list(s->cfg.cloud, have, GAUDIT_XS_CLOUD_COPIES_MAX)
                         : 0;
            gboolean any = FALSE;
            for (int i = 0; i < nh; i++)
                any |= have[i].state == GAUDIT_XS_COPY_WHOLE;
            if (any) {
                move_offer(s, TRUE, s->cfg.cloud);
            } else {
                gaudit_xs_config chosen = s->want;
                write_cloud(s, &chosen);
            }
        } else if (g_strcmp0(r, "written") == 0 || g_strcmp0(r, "unchanged") == 0)
            finish_setup(s);
        else if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED)
            say(s, P_("Nothing was set up: the administrator password was not given."));
        else if (g_strcmp0(r, "foreign") == 0 || g_strcmp0(r, "edited") == 0)
            say(s, P_("Nothing was set up: a file the program would write was changed by something else."));
        else if (g_strcmp0(r, "precondition") == 0)
            say(s, P_("Nothing was set up: gaudit-xs-writer or gaudit-xs-upload is not installed, or another "
                      "account's copies are set up already."));
        else if (g_strcmp0(r, "unsafe") == 0)
            say(s, P_("Nothing was set up: a folder on the way is not root's alone."));
        else
            /* The files may be written while systemctl failed: a new try
             * finds them unchanged and starts the units again. */
            say(s, P_("It could not be set up. Try again; if it fails again, the helper's log says why."));
    }
    setup_unref(s);
}

static void on_box_set_up(GtkButton *b, Setup *s)
{
    /* From a cloud folder set up already, how many and how often are the
     * pool's as it is: not asked again. */
    gboolean given = s->box_apply && s->cfg.cloud[0] && !s->cfg.cloud_root;
    if (s->remote_entry == NULL || (!given && (s->keep_dropdown == NULL || s->profile_dropdown == NULL)))
        return;
    const char *remote = gtk_editable_get_text(GTK_EDITABLE(s->remote_entry));
    if (!xs_upload_remote_ok(remote))
        return;
    if (!g_file_test(ARCHIVEMOUNT, G_FILE_TEST_IS_EXECUTABLE)) {
        say(s, P_("archivemount is not installed yet. Install it above first."));
        return;
    }
    unsigned keep = given ? s->cfg.cloud_keep : gtk_drop_down_get_selected(GTK_DROP_DOWN(s->keep_dropdown)) + 1;
    long long room = box_free();
    /* The copies kept, and one more while a new one is written. */
    if (s->copy_bytes > 0 && room >= 0 && (long long)(keep + 1) * s->copy_bytes > room) {
        say(s, P_("There is not room here for that many copies, and one more while a new one is written. "
                  "Choose fewer, or make room first."));
        return;
    }
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->remote_entry, FALSE);
    if (s->keep_dropdown != NULL)
        gtk_widget_set_sensitive(s->keep_dropdown, FALSE);
    if (s->profile_dropdown != NULL)
        gtk_widget_set_sensitive(s->profile_dropdown, FALSE);
    /* In the sequence, into what is set up; with a setup, only the cloud's
     * part, written once the helper has done its part. */
    gaudit_xs_config *to = s->box_apply ? &s->want : &s->cfg;
    if (s->box_apply)
        *to = s->cfg;
    g_strlcpy(to->cloud, BOX_DIR, sizeof to->cloud);
    to->cloud_root = 1;
    /* Root's login is set up for Jottacloud on this page, so far. */
    g_strlcpy(to->cloud_service, "jottacloud", sizeof to->cloud_service);
    /* Given: the pool's positions, with their names, as they are. */
    if (!given) {
        to->cloud_keep = keep;
        to->n_slots = 0;
        guint p = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->profile_dropdown));
        to->cloud_profile = p == 1 ? GAUDIT_XS_CLOUD_FORTNIGHT : p == 2 ? GAUDIT_XS_CLOUD_MONTH : GAUDIT_XS_CLOUD_WEEK;
    }
    if (!gaudit_session_elevated())
        set_weak(&s->waiting, say(s, P_("Waiting for administrator rights. Use the switch in the header bar; the "
                                        "program then goes on by itself.")));
    g_autofree char *cmd = g_strdup_printf("run xs-box-on %u %s", keep, remote);
    if (!gaudit_session_run(cmd, NULL, box_on_done, setup_ref(s))) {
        setup_unref(s);
        say(s, P_("It is being set up already."));
    }
}

static void ask_box(Setup *s)
{
    say(s, P_("The copies are kept in /var/backups/gaudit, a folder only root can open. Root uploads them with rclone "
              "and a login of its own, to a place at the service that is not synced to this computer."));
    if (!g_file_test(ARCHIVEMOUNT, G_FILE_TEST_IS_EXECUTABLE))
        install_field(s, "install-archivemount", "archivemount",
                      P_("archivemount, which root uses to read the copies when it uploads them, is not installed:"));
    if (!g_file_test(RCLONE, G_FILE_TEST_IS_EXECUTABLE))
        install_field(s, NULL, "rclone", P_("rclone, which uploads them, is not installed:"));
    /* Jottacloud's, as on the rclone page under Cloud Services: rclone's
     * own headings, from its Jottacloud documentation and source
     * (backend/jottacloud, 2026-11-20). */
    say(s, P_("Root needs a login at the service of its own, never yours. With Jottacloud, first make a login "
              "token: log in on its web site, open Settings, then Security, find \"Personal login token\" and "
              "press Generate. Copy what it shows. It can be used only once."));
    say(s, P_("Then run rclone config for root in a terminal. It asks one thing at a time; answer like this:"));
    append(s, gaudit_command_field_new("sudo rclone config --config /etc/gaudit/rclone.conf"));
    const GauditAnswer a[] = {
        { "No remotes found, make a new one?", TRUE, "n", TRUE,
          P_("New remote. Never Set configuration password: it locks the file with a password, and root's "
             "upload runs by itself, so nothing could type it. Only root can read the file already.") },
        { "Enter name for new remote.", TRUE, "jotta", TRUE, NULL },
        { "Option Storage.", TRUE, "jottacloud", TRUE,
          P_("Type the name, not the number: the numbers in the list change between versions of rclone.") },
        { "Option client_id.", TRUE, NULL, FALSE, P_("Press Enter, to leave it empty.") },
        { "Option client_secret.", TRUE, NULL, FALSE, NULL },
        { "Edit advanced config?", TRUE, "n", TRUE, NULL },
        { "Option config_type.", TRUE, "standard", TRUE, P_("Standard authentication.") },
        { "Option config_login_token.", TRUE, P_("Paste the token you made"), FALSE, NULL },
        { "Use a non-standard device/mountpoint?", TRUE, "n", TRUE,
          P_("The Archive section, which is apart from what is synced to your computers.") },
        { "Keep this \"jotta\" remote?", TRUE, "y", TRUE, NULL },
        { "Current remotes", TRUE, "q", TRUE, P_("Quit config.") },
    };
    append(s, gaudit_answers_new(P_("rclone asks"), P_("You type"), a, G_N_ELEMENTS(a)));
    say(s, P_("Turn on two-factor login at the service too. Otherwise anyone with your password could empty it "
              "from a browser."));
    say(s, P_("Then the remote's name as you gave it, a colon, and a folder of its own there:"));
    GtkWidget *e = gtk_entry_new();
    /* The same folder name as on a disk and in a cloud folder (store.h). */
    gtk_editable_set_text(GTK_EDITABLE(e), "jotta:gaudit-extstore");
    gtk_widget_set_halign(e, GTK_ALIGN_START);
    gtk_editable_set_width_chars(GTK_EDITABLE(e), 32);
    append(s, e);
    set_weak(&s->remote_entry, e);

    say(s, P_("Each copy is the whole backup. It takes room both here and at the service, and the room at the "
              "service is room you pay for. While a new copy is written, there is one more here."));
    long long room = box_free();
    if (room >= 0) {
        g_autofree char *free_text = g_format_size((guint64)room);
        g_autofree char *line = g_strdup_printf(
            /* TRANSLATORS: %s is free room on a disk, as "120 GB". */
            P_("There is %s free where they are kept."), free_text);
        say(s, line);
    }
    /* From a cloud folder set up already: as many, as often, as now. */
    if (s->box_apply && s->cfg.cloud[0] && !s->cfg.cloud_root) {
        g_autofree char *as_now = g_strdup_printf(
            /* TRANSLATORS: %u copies kept, as in the report's pool. */
            PN_("As now, %u copy is kept, and written as often as now.",
                "As now, %u copies are kept, and written as often as now.", s->cfg.cloud_keep),
            s->cfg.cloud_keep);
        say(s, as_now);
        set_weak(&s->keep_dropdown, NULL);
        set_weak(&s->profile_dropdown, NULL);
        GtkWidget *set_up = button(s, P_("Set Up"), TRUE, G_CALLBACK(on_box_set_up));
        gtk_widget_set_sensitive(set_up, xs_upload_remote_ok(gtk_editable_get_text(GTK_EDITABLE(e))));
        set_weak(&s->box_button, set_up);
        CONNECT(e, "changed", box_entry_changed, s);
        return;
    }
    GtkStringList *keep = gtk_string_list_new(NULL);
    for (unsigned n = 1; n <= GAUDIT_XS_CLOUD_KEEP_MAX; n++) {
        g_autofree char *label = keep_label(n, s->copy_bytes);
        gtk_string_list_append(keep, label);
    }
    GtkWidget *kd = gtk_drop_down_new(G_LIST_MODEL(keep), NULL);
    gtk_widget_set_halign(kd, GTK_ALIGN_START);
    append(s, kd);
    set_weak(&s->keep_dropdown, kd);

    say(s, P_("A copy is written by itself, only while the computer is on mains power. A slow connection limits "
              "how often one can be uploaded."));
    const char *every[] = { P_("Every week (suggested)"), P_("About every two weeks"), P_("Every month"), NULL };
    GtkWidget *pd = gtk_drop_down_new_from_strings(every);
    gtk_widget_set_halign(pd, GTK_ALIGN_START);
    append(s, pd);
    set_weak(&s->profile_dropdown, pd);
    if (s->have_old && s->old.cloud_root) {
        gtk_drop_down_set_selected(GTK_DROP_DOWN(kd), s->old.cloud_keep - 1);
        gtk_drop_down_set_selected(GTK_DROP_DOWN(pd), (guint)s->old.cloud_profile);
    }
    GtkWidget *set_up = button(s, P_("Set Up"), TRUE, G_CALLBACK(on_box_set_up));
    gtk_widget_set_sensitive(set_up, xs_upload_remote_ok(gtk_editable_get_text(GTK_EDITABLE(e))));
    set_weak(&s->box_button, set_up);
    CONNECT(e, "changed", box_entry_changed, s);
    ask_size(s);
}

/* A suggested name for the disk at position i: letters, never numbers.
 * */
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
    step(s, P_("The Disks"));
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
    if (s->want_cloud)
        ask_cloud(s);
    else
        finish_setup(s);
}

/* Everything chosen: the setup written. */
static void finish_setup(Setup *s)
{
    if (s->cfg.n_disks == 0)
        s->cfg.period = GAUDIT_XS_WEEK;   /* no disk takes turns, but the file names a period */
    s->cfg.keep = 0;
    /* Cloud folders left out from the start. */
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

/* One disk works, but says what it costs: room for two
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
    step(s, P_("How Often"));
    say(s, P_("Each period is one disk's turn. When you plug in a disk, the program says whether it is its turn, "
              "and offers to write the copy."));
    const char *items[] = { P_("A week each"), P_("A day each"), NULL };
    GtkWidget *dd = gtk_drop_down_new_from_strings(items);
    gtk_widget_set_halign(dd, GTK_ALIGN_START);
    append(s, dd);
    set_weak(&s->period_dropdown, dd);
    button(s, s->want_cloud ? P_("Next") : P_("Set Up"), TRUE, G_CALLBACK(on_set_up));
}

/* --- 5. Protecting the disks, through the helper --------------------------------- */

typedef struct {
    Setup *s;
    size_t next;
    GtkWidget *waiting;   /* weak */
} Protecting;

static void protect_next(Protecting *p);

static void protected_one(gaudit_run_status status, const char *result, gpointer data)
{
    Protecting *p = data;
    Setup *s = p->s;
    if (!gaudit_backup_xs_kept_good(result)) {
        if (s->box != NULL)
            say(s, gaudit_backup_xs_kept_text(status, result, TRUE));
        clear_weak(&p->waiting);
        setup_unref(s);
        g_free(p);
        return;
    }
    p->next++;
    protect_next(p);
}

static void protect_next(Protecting *p)
{
    Setup *s = p->s;
    if (p->next >= s->cfg.n_disks || s->box == NULL) {
        if (p->waiting != NULL)
            gtk_widget_set_visible(p->waiting, FALSE);
        if (s->box != NULL)
            say(s, P_("Protected. The next time one of the disks is plugged in, a notification offers to write a "
                      "copy to it."));
        clear_weak(&p->waiting);
        setup_unref(s);
        g_free(p);
        return;
    }
    gaudit_backup_xs_keep(s->cfg.disks[p->next].uuid, TRUE, protected_one, p);
}

static void on_protect(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    Protecting *p = g_new0(Protecting, 1);
    p->s = setup_ref(s);
    if (!gaudit_session_elevated())
        set_weak(&p->waiting, say(s, P_("Waiting for administrator rights. Use the switch in the header bar; the "
                                        "program then goes on by itself.")));
    protect_next(p);
}

/* The disks are kept from the account, so that nothing on it can change
 * the copies; the writer writes to no other disk. */
static void ask_protect(Setup *s)
{
    step(s, P_("Protect the Disks"));
    say(s, P_("Programs on your account can change everything on a disk they can open, the copies too. So the "
              "program keeps the disks from being opened on this computer, and writes the copies itself. A disk "
              "plugged in now is ejected first. It asks for the administrator password."));
    button(s, P_("Protect"), TRUE, G_CALLBACK(on_protect));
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
    if (s->cfg.cloud_root)
        say(s, P_("A copy is written within a day, while the computer is on mains power, and root uploads it."));
    else if (s->cfg.cloud[0] != '\0')
        say(s, P_("A copy is written to the cloud folder within a day, while the computer is on mains power."));
    if (s->cfg.n_disks == 0) {
        say(s, P_("Set up. Cloud folders are left out; what is copied is changed in the report."));
        return;
    }
    say(s, P_("Set up. Cloud folders are left out; what is copied, and the disks, are changed in the report."));
    ask_protect(s);
}

static void start_sequence(Setup *s)
{
    if (s->have_setup) {
        s->old = s->cfg;
        s->have_old = TRUE;
    }
    gaudit_xs_config fresh = { 0 };
    s->cfg = fresh;
    s->step = 0;
    s->want_disks = s->want_cloud = FALSE;
    s->copy_bytes = -1;
    ask_repo(s);
}

/* --- The cloud folder, with a setup: Apply and Undo -------------------------------- */

static gboolean same_cloud(const gaudit_xs_config *a, const gaudit_xs_config *b)
{
    if (strcmp(a->cloud, b->cloud) != 0)
        return FALSE;
    return a->cloud[0] == '\0' || (a->cloud_keep == b->cloud_keep && a->cloud_profile == b->cloud_profile);
}

/* Apply while the dropdowns say something else than what is written;
 * Undo while what is written is not what the page opened with. */
static void cloud_buttons(Setup *s)
{
    if (s->cloud_dropdown == NULL || s->apply_button == NULL || s->undo_button == NULL)
        return;
    gaudit_xs_config chosen = s->cfg;
    cloud_chosen(s, &chosen);
    gtk_widget_set_sensitive(s->apply_button, !s->writing && !same_cloud(&chosen, &s->cfg));
    gtk_widget_set_sensitive(s->undo_button, !s->writing && !same_cloud(&s->cfg, &s->opened));
    /* How many and how often say nothing without a folder. */
    gboolean any = chosen.cloud[0] != '\0';
    if (s->keep_dropdown != NULL)
        gtk_widget_set_sensitive(s->keep_dropdown, !s->writing && any);
    if (s->profile_dropdown != NULL)
        gtk_widget_set_sensitive(s->profile_dropdown, !s->writing && any);
}

static void cloud_changed(G_GNUC_UNUSED GObject *o, G_GNUC_UNUSED GParamSpec *p, Setup *s)
{
    cloud_buttons(s);
}

static void cloud_result(Setup *s, const char *text)
{
    if (s->cloud_result != NULL)
        gtk_label_set_text(GTK_LABEL(s->cloud_result), text);
}

static void apply_done(Setup *s, GPtrArray *lines)
{
    s->writing = FALSE;
    const char *l = first(lines, "(xs-setup ");
    g_autofree char *result = l ? field(l, "result") : NULL;
    if (g_strcmp0(result, "ok") != 0) {
        cloud_result(s, P_("The setup could not be written. Nothing was changed."));
    } else {
        gboolean had = s->cfg.cloud[0] != '\0';
        s->cfg = s->want;
        cloud_result(s, s->cfg.cloud_root
                            ? P_("Written. A copy is written within a day, while the computer is on mains power, "
                                 "and root uploads it.")
                        : s->cfg.cloud[0] != '\0'
                            ? P_("Written. A copy is written to the cloud folder within a day, while the computer is "
                                 "on mains power.")
                        : had ? P_("Written. No more copies are written to the cloud folder; those there are kept.")
                              : P_("Written."));
    }
    cloud_buttons(s);
}

static void write_cloud(Setup *s, const gaudit_xs_config *cloud_from)
{
    s->want = s->cfg;
    g_strlcpy(s->want.cloud, cloud_from->cloud, sizeof s->want.cloud);
    s->want.cloud_root = cloud_from->cloud_root;
    g_strlcpy(s->want.cloud_service, cloud_from->cloud_service, sizeof s->want.cloud_service);
    s->want.cloud_keep = cloud_from->cloud_keep;
    /* The positions, with their names, stay while the number is the same,
     * whichever way the copies go. */
    if (s->want.n_slots != s->want.cloud_keep)
        s->want.n_slots = 0;
    s->want.cloud_profile = cloud_from->cloud_profile;
    if (s->want.cloud[0] == '\0' && s->want.n_disks == 0) {
        cloud_result(s, P_("No disk is chosen either, so the copies would stop altogether. Add a disk in the report "
                           "first, or use Set Up Again."));
        return;
    }
    char text[64 * 1024];
    if (gaudit_xs_format(&s->want, text, sizeof text) < 0) {
        cloud_result(s, P_("The setup could not be made. Nothing was written."));
        return;
    }
    s->writing = TRUE;
    cloud_result(s, "");
    cloud_buttons(s);
    const char *args[] = { "extstore", "setup", NULL };
    run(s, args, text, apply_done);
}

static void on_cloud_apply(G_GNUC_UNUSED GtkButton *b, Setup *s)
{
    if (s->cloud_dropdown == NULL)
        return;
    gaudit_xs_config chosen = s->cfg;
    cloud_chosen(s, &chosen);
    write_cloud(s, &chosen);
}

/* Back to what the page opened with: the dropdowns too. */
static void on_cloud_undo(G_GNUC_UNUSED GtkButton *b, Setup *s)
{
    if (s->cloud_dropdown == NULL)
        return;
    guint at = 0;
    for (guint k = 0; s->opened.cloud[0] != '\0' && k < s->n_clouds; k++)
        if (strcmp(s->clouds[k].path, s->opened.cloud) == 0)
            at = k + 1;
    gtk_drop_down_set_selected(GTK_DROP_DOWN(s->cloud_dropdown), at);
    if (s->opened.cloud[0] != '\0') {
        if (s->keep_dropdown != NULL)
            gtk_drop_down_set_selected(GTK_DROP_DOWN(s->keep_dropdown), s->opened.cloud_keep - 1);
        gtk_drop_down_set_selected(GTK_DROP_DOWN(s->profile_dropdown), (guint)s->opened.cloud_profile);
    }
    write_cloud(s, &s->opened);
}

/* Kept by root instead, with a setup: the cloud folder's part above is
 * over, and only the cloud's line changes. */
static void on_box_start(GtkButton *b, Setup *s)
{
    used(GTK_WIDGET(b));
    GtkWidget **old[] = { &s->cloud_dropdown, &s->keep_dropdown, &s->profile_dropdown, &s->apply_button,
                          &s->undo_button };
    for (size_t i = 0; i < G_N_ELEMENTS(old); i++) {
        if (*old[i] != NULL)
            gtk_widget_set_sensitive(*old[i], FALSE);
        clear_weak(old[i]);
    }
    s->box_apply = TRUE;
    ask_box(s);
    set_weak(&s->cloud_result, say(s, ""));
}

/* The cloud folder is in use when one is chosen; None takes it away, and
 * the copies there are kept. A conf page's buttons: Undo far left, Apply
 * on the right. */
static void cloud_section(Setup *s)
{
    heading(s, P_("Copies in a Cloud Folder"));
    say(s, P_("An extra copy in a cloud service's folder on this computer, which the service's own program uploads. "
              "It guards against fire and theft, not against ransomware: your account can change the folder."));
    s->cloud_none = TRUE;
    s->copy_bytes = -1;
    cloud_choices(s, &s->cfg);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    GtkWidget *undo = gaudit_action_button_new(P_("Undo"), FALSE, FALSE);
    GtkWidget *apply = gaudit_action_button_new(P_("Apply"), FALSE, TRUE);
    gtk_widget_set_tooltip_text(undo, P_("Put the cloud folder back as it was when the page opened"));
    gtk_widget_set_hexpand(undo, TRUE);
    gtk_widget_set_halign(undo, GTK_ALIGN_START);
    gtk_box_append(GTK_BOX(row), undo);
    gtk_box_append(GTK_BOX(row), apply);
    append(s, row);
    set_weak(&s->undo_button, undo);
    set_weak(&s->apply_button, apply);
    CONNECT(undo, "clicked", on_cloud_undo, s);
    CONNECT(apply, "clicked", on_cloud_apply, s);
    GtkWidget *result = say(s, "");
    set_weak(&s->cloud_result, result);
    CONNECT(s->cloud_dropdown, "notify::selected", cloud_changed, s);
    if (s->keep_dropdown != NULL)
        CONNECT(s->keep_dropdown, "notify::selected", cloud_changed, s);
    CONNECT(s->profile_dropdown, "notify::selected", cloud_changed, s);
    cloud_buttons(s);

    heading(s, P_("Copies Kept by Root"));
    say(s, P_("Kept by root, the copies are out of reach of your account, here and at the service, so ransomware "
              "that runs as you cannot touch them. The disks stay as they are."));
    button(s, P_("Keep Them by Root"), FALSE, G_CALLBACK(on_box_start));
}

/* Kept by root, switched off: the helper takes away what it set up, then
 * the setup no longer names the container. The copies here and at the
 * service stay. */
static void box_off_done(gaudit_run_status status, const GauditRunResult *result, gpointer data)
{
    Setup *s = data;
    const char *r = status == GAUDIT_RUN_OK && result != NULL && result->kind == GAUDIT_RESULT_CONF
                        ? result->conf.result
                        : "error";
    if (s->waiting != NULL)
        gtk_widget_set_visible(s->waiting, FALSE);
    if (s->box != NULL) {
        if (g_strcmp0(r, "removed") == 0 || g_strcmp0(r, "not-there") == 0) {
            gaudit_xs_config none = { 0 };
            none.cloud_profile = GAUDIT_XS_CLOUD_WEEK;
            write_cloud(s, &none);
        } else if (status == GAUDIT_RUN_CANCELLED || status == GAUDIT_RUN_DENIED) {
            cloud_result(s, P_("Nothing changed: the administrator password was not given."));
        } else {
            cloud_result(s, P_("It could not be switched off. Nothing was changed."));
        }
        if (s->apply_button != NULL)
            gtk_widget_set_sensitive(s->apply_button, s->cfg.cloud_root);
    }
    setup_unref(s);
}

static void on_box_off(GtkButton *b, Setup *s)
{
    if (s->cfg.n_disks == 0) {
        cloud_result(s, P_("No disk is chosen either, so the copies would stop altogether. Add a disk in the report "
                           "first, or use Set Up Again."));
        return;
    }
    gtk_widget_set_sensitive(GTK_WIDGET(b), FALSE);
    cloud_result(s, "");
    if (!gaudit_session_elevated())
        cloud_result(s, P_("Waiting for administrator rights. Use the switch in the header bar; the program then "
                           "goes on by itself."));
    if (!gaudit_session_run("run xs-box-off", NULL, box_off_done, setup_ref(s)))
        setup_unref(s);
}

static void on_move_to_folder(GtkButton *b, Setup *s)
{
    if (s->cloud_dropdown == NULL)
        return;
    guint at = gtk_drop_down_get_selected(GTK_DROP_DOWN(s->cloud_dropdown));
    if (at >= s->n_clouds)
        return;
    used(GTK_WIDGET(b));
    gtk_widget_set_sensitive(s->cloud_dropdown, FALSE);
    move_offer(s, FALSE, s->clouds[at].path);
}

static void box_section(Setup *s)
{
    heading(s, P_("Copies Kept by Root"));
    g_autofree char *what = g_strdup_printf(
        /* TRANSLATORS: %u is how many copies are kept. */
        PN_("%u copy is kept in /var/backups/gaudit, which only root can open, and root uploads it to the service.",
            "%u copies are kept in /var/backups/gaudit, which only root can open, and root uploads them to the "
            "service.",
            s->cfg.cloud_keep),
        s->cfg.cloud_keep);
    say(s, what);
    say(s, P_("Switching off stops new copies. Those kept here and at the service stay."));
    GtkWidget *off = button(s, P_("Switch Off"), TRUE, G_CALLBACK(on_box_off));
    set_weak(&s->apply_button, off);
    GtkWidget *result = say(s, "");
    set_weak(&s->cloud_result, result);
    /* The other way: the copies moved to a cloud folder. */
    if (s->n_clouds > 0) {
        heading(s, P_("In a Cloud Service's Folder Instead"));
        say(s, P_("The copies can be moved to a cloud service's folder on this computer, which the service's own "
                  "program uploads. Your account can change them there."));
        GtkStringList *names = gtk_string_list_new(NULL);
        for (guint k = 0; k < s->n_clouds; k++)
            gtk_string_list_append(names, s->clouds[k].label);
        GtkWidget *dd = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
        gtk_widget_set_halign(dd, GTK_ALIGN_START);
        append(s, dd);
        set_weak(&s->cloud_dropdown, dd);
        button(s, P_("See What It Takes"), FALSE, G_CALLBACK(on_move_to_folder));
    }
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

AdwNavigationPage *gaudit_backup_extstore_page(gboolean cloud)
{
    AdwNavigationPage *page = cloud ? gaudit_fix_page_new(
        P_("Secondary Copies in the Cloud"),
        P_("An extra copy of the backup at a cloud service, which survives a fire, a theft or a broken computer."),
        P_("Kept by root, the copies are out of reach of your account, and root uploads them with a login of its "
           "own. In a cloud service's folder, the service's program uploads them, and your account can change them."),
        NULL, NULL, NULL, NULL, NULL, NULL) : gaudit_fix_page_new(
        P_("Secondary Copies"),
        P_("Besides the backup on this computer, an extra copy kept elsewhere: on disks or USB sticks in a "
           "drawer, which survive a fire, a theft or a broken computer, or in a cloud service's folder."),
        P_("Disks take turns. When one is plugged in, a notification offers to write the newest backup to it, "
           "encrypted, and nothing is written without your click. A copy to a cloud folder is written by itself, "
           "encrypted, on mains power."),
        NULL, NULL, NULL, NULL, NULL, NULL);
    GtkWidget *box = g_object_get_data(G_OBJECT(page), "gaudit-fix-box");
    GtkWidget *anchor = g_object_get_data(G_OBJECT(page), "gaudit-fix-how");
    if (box == NULL || anchor == NULL)
        return page;
    Setup *s = g_new0(Setup, 1);
    s->refs = 1;
    s->cloud_page = cloud;
    set_weak(&s->box, box);
    set_weak(&s->last, anchor);
    g_object_set_data_full(G_OBJECT(page), "gaudit-extstore-setup", s, setup_unref);
    find_repos(s);
    find_clouds(s);
    s->copy_bytes = -1;
    if (load_setup(&s->cfg)) {
        s->have_setup = TRUE;
        s->opened = s->cfg;
        show_setup(s);
    } else {
        start_sequence(s);
    }
    return page;
}
