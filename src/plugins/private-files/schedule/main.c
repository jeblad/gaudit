/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-pf-schedule: Private Files' search on a schedule (AGENTS.md, "A
 * search on a schedule"). A background program with no window, started
 * only by the user's timer (--run), and by GNOME over D-Bus when its
 * notification is clicked. It knows only Private Files.
 *
 *   --run   the orchestrator's collection at Normal (the user's own home
 *           folder, the start of files read; no caches, no network
 *           folders, so a weekly run fetches nothing), with the
 *           parameters the user set; the fingerprints of the files others
 *           can read compared with the last run's; one notification when
 *           they differ, with numbers only.
 *
 * The key of the fingerprints is a secret of the user's own in GNOME
 * Keyring; while the keyring cannot be opened, nothing is kept and the run
 * waits for the next. A click on the notification starts gAudit on
 * Private Files, which runs the search there and shows the files. */
#define _GNU_SOURCE
#include "config.h"

#include "gaudit-environ.h"
#include "pf-schedule.h"
#include "prints.h"

#include <gio/gio.h>
#include <glib/gi18n.h>
#include <libsecret/secret.h>
#include <locale.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>

#define APP_ID GAUDIT_APP_ID ".PrivateFiles"
#define NOTICE_ID "changed"
#define KEY_BYTES 32
/* The collection's output at most: a search of a large home
 * folder sends a line per area and per finding, capped by the collection. */
#define MAX_OUTPUT (16u << 20)

static const SecretSchema *key_schema(void)
{
    static const SecretSchema schema = {
        .name = GAUDIT_APP_ID ".PrivateFiles.Key",
        .flags = SECRET_SCHEMA_NONE,
        .attributes = { { "purpose", SECRET_SCHEMA_ATTRIBUTE_STRING }, { NULL, 0 } },
    };
    return &schema;
}

/* The key, from the keyring; made and kept there the first time. NULL
 * while the keyring cannot be opened. */
static GBytes *the_key(void)
{
    g_autoptr(GError) error = NULL;
    g_autofree char *hex = secret_password_lookup_sync(key_schema(), NULL, &error, "purpose", "fingerprints",
                                                      NULL);
    if (error != NULL)
        return NULL;
    if (hex == NULL) {
        guint8 raw[KEY_BYTES];
        if (getrandom(raw, sizeof raw, 0) != (ssize_t)sizeof raw)
            return NULL;
        GString *s = g_string_new(NULL);
        for (gsize i = 0; i < sizeof raw; i++)
            g_string_append_printf(s, "%02x", raw[i]);
        hex = g_string_free(s, FALSE);
        if (!secret_password_store_sync(key_schema(), SECRET_COLLECTION_DEFAULT,
                                        _("gAudit: the key of Private Files' fingerprints"), hex, NULL, &error,
                                        "purpose", "fingerprints", NULL))
            return NULL;
    }
    gsize n = strlen(hex);
    if (n != KEY_BYTES * 2)
        return NULL;
    guint8 *key = g_malloc(KEY_BYTES);
    for (gsize i = 0; i < KEY_BYTES; i++) {
        int hi = g_ascii_xdigit_value(hex[2 * i]), lo = g_ascii_xdigit_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            g_free(key);
            return NULL;
        }
        key[i] = (guint8)(hi * 16 + lo);
    }
    return g_bytes_new_take(key, KEY_BYTES);
}

/* The user's parameters, as the GUI keeps them, given to the collection
 * as its options: the read limit and the user's own list. */
static void parameters(GPtrArray *argv)
{
    GSettingsSchemaSource *source = g_settings_schema_source_get_default();
    g_autoptr(GSettingsSchemaSource) own = NULL;
    if (GAUDIT_SCHEMA_DIR[0] != '\0')
        source = own = g_settings_schema_source_new_from_directory(GAUDIT_SCHEMA_DIR, source, FALSE, NULL);
    g_autoptr(GSettingsSchema) schema =
        source != NULL ? g_settings_schema_source_lookup(source, GAUDIT_APP_ID ".plugin", TRUE) : NULL;
    if (schema == NULL)
        return;
    g_autofree char *base = g_strdelimit(g_strdup(GAUDIT_APP_ID), ".", '/');
    g_autofree char *path = g_strdup_printf("/%s/plugins/core-private-files/full/", base);
    g_autoptr(GSettings) settings = g_settings_new_full(schema, NULL, path);
    /* Checked again by the orchestrator, which refuses what it does not take. */
    g_ptr_array_add(argv, g_strdup_printf("--read-limit=%u", g_settings_get_uint(settings, "read-limit")));
    g_auto(GStrv) list = g_settings_get_strv(settings, "look-for");
    for (guint i = 0; list[i] != NULL; i++)
        if (strchr(list[i], '/') == NULL && list[i][0] != '~' && g_utf8_validate(list[i], -1, NULL))
            g_ptr_array_add(argv, g_strconcat("--look-for=", list[i], NULL));
}

/* The collection at Normal, as the GUI runs it: nothing from this
 * environment but HOME. Its lines, or NULL. */
static GPtrArray *collect(void)
{
    g_autoptr(GPtrArray) argv = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(argv, g_strdup(GAUDIT_ORCHESTRATOR_PATH));
    g_ptr_array_add(argv, g_strdup("secrets"));
    g_ptr_array_add(argv, g_strdup("normal"));
    parameters(argv);
    g_ptr_array_add(argv, NULL);
    g_autoptr(GSubprocessLauncher) launcher =
        g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE);
    g_autofree char *home = g_strdup_printf("HOME=%s", g_get_home_dir());
    char *env[] = { home, NULL };
    g_subprocess_launcher_set_environ(launcher, env);
    g_autoptr(GSubprocess) proc = g_subprocess_launcher_spawnv(launcher, (const char *const *)argv->pdata, NULL);
    if (proc == NULL)
        return NULL;
    GInputStream *in = g_subprocess_get_stdout_pipe(proc);
    GByteArray *all = g_byte_array_new();
    guint8 buf[65536];
    gssize n;
    while ((n = g_input_stream_read(in, buf, sizeof buf, NULL, NULL)) > 0) {
        if (all->len + (gsize)n > MAX_OUTPUT) {
            g_subprocess_force_exit(proc);
            g_byte_array_unref(all);
            return NULL;
        }
        g_byte_array_append(all, buf, (guint)n);
    }
    if (!g_subprocess_wait_check(proc, NULL, NULL) || n < 0) {
        g_byte_array_unref(all);
        return NULL;
    }
    g_byte_array_append(all, (const guint8 *)"", 1);
    g_autofree char *text = (char *)g_byte_array_free(all, FALSE);
    g_auto(GStrv) parts = g_strsplit(text, "\n", -1);
    GPtrArray *lines = g_ptr_array_new_with_free_func(g_free);
    gboolean summary = FALSE;
    for (guint i = 0; parts[i] != NULL; i++) {
        if (parts[i][0] == '\0' || g_str_has_prefix(parts[i], "(progress "))
            continue;
        summary = summary || g_str_has_prefix(parts[i], "(secrets ");
        g_ptr_array_add(lines, g_strdup(parts[i]));
    }
    if (!summary) {  /* not a whole collection */
        g_ptr_array_unref(lines);
        return NULL;
    }
    return lines;
}

/* One notification, numbers only: never a file's name. */
static void tell(GApplication *app, guint added, guint gone)
{
    g_autoptr(GString) body = g_string_new(NULL);
    if (added > 0)
        /* Translators: a notification; files others can read, found since the last search. */
        g_string_append_printf(body, ngettext("%u new file others can read.", "%u new files others can read.",
                                              added), added);
    if (gone > 0) {
        if (body->len > 0)
            g_string_append_c(body, ' ');
        g_string_append_printf(body, ngettext("%u file is no longer readable by others.",
                                              "%u files are no longer readable by others.", gone), gone);
    }
    g_string_append_c(body, ' ');
    g_string_append(body, _("Click to search again and see which."));
    g_autoptr(GNotification) note = g_notification_new(_("Private files have changed"));
    g_notification_set_body(note, body->str);
    g_notification_set_default_action(note, "app.open");
    g_application_send_notification(app, NOTICE_ID, note);
}

static int run(void)
{
    g_autoptr(GApplication) app = g_application_new(APP_ID, G_APPLICATION_DEFAULT_FLAGS);
    if (!g_application_register(app, NULL, NULL))
        return 1;
    g_autoptr(GBytes) key = the_key();
    if (key == NULL) {
        fprintf(stderr, "gaudit-pf-schedule: the keyring could not be opened; tried again at the next run\n");
        return 0;
    }
    g_autoptr(GPtrArray) lines = collect();
    if (lines == NULL) {
        fprintf(stderr, "gaudit-pf-schedule: the search did not finish\n");
        return 1;
    }
    if (!gaudit_pf_prints_complete(lines)) {
        /* Nothing is kept: the last run's prints stand. */
        fprintf(stderr, "gaudit-pf-schedule: the home folder could not be searched\n");
        return 1;
    }
    gsize key_len;
    const guint8 *k = g_bytes_get_data(key, &key_len);
    g_autoptr(GPtrArray) now = gaudit_pf_prints_from_lines(lines, k, key_len);
    g_autofree char *state = g_build_filename(g_get_home_dir(), GAUDIT_PF_SCHED_STATE_DIR, NULL);
    g_autofree char *file = g_build_filename(g_get_home_dir(), GAUDIT_PF_SCHED_PRINTS, NULL);
    if (g_mkdir_with_parents(state, 0700) != 0)
        return 1;
    g_autoptr(GPtrArray) before = gaudit_pf_prints_read(file);
    guint added, gone;
    gaudit_pf_prints_compare(before, now, &added, &gone);
    if (!gaudit_pf_prints_write(file, now))
        return 1;
    if (added > 0 || gone > 0) {
        tell(app, added, gone);
        g_dbus_connection_flush_sync(g_application_get_dbus_connection(app), NULL, NULL);
    }
    return 0;
}

/* The notification clicked: gAudit, on Private Files, searching. */
static void on_open(GSimpleAction *action, GVariant *param, gpointer app)
{
    (void)action;
    (void)param;
    const char *argv[] = { GAUDIT_GUI_RUN_PATH, "--search-secrets", NULL };
    g_autoptr(GSubprocess) gui = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_NONE, NULL);
    g_application_withdraw_notification(G_APPLICATION(app), NOTICE_ID);
}

static void on_activate(GApplication *app, gpointer unused)
{
    (void)app;
    (void)unused;
}

int main(int argc, char *argv[])
{
    /* As the GUI: no code from the caller's environment. */
    gaudit_environ_clean(argv);
    setlocale(LC_ALL, "");
    bindtextdomain(GETTEXT_PACKAGE, GAUDIT_LOCALEDIR);
    bind_textdomain_codeset(GETTEXT_PACKAGE, "UTF-8");
    textdomain(GETTEXT_PACKAGE);

    if (argc == 2 && strcmp(argv[1], "--run") == 0)
        return run();

    g_set_application_name(_("Private Files"));
    g_autoptr(GApplication) app = g_application_new(APP_ID, G_APPLICATION_DEFAULT_FLAGS);
    const GActionEntry entries[] = {
        { "open", on_open, NULL, NULL, NULL, { 0 } },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(app), entries, G_N_ELEMENTS(entries), app);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_application_set_inactivity_timeout(app, 10000);
    return g_application_run(app, argc, argv);
}
