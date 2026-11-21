/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-flatpak-probe: collector for the Flatpak status on Home.
 *
 * Runs as the user, reads only local data (no network), and prints one
 * S-expression on stdout:
 *
 *   (flatpak (apps N) (eol-apps N) (eol-unused N) (eol-pinned N))
 *
 *   apps        installed apps, system and user installations
 *   eol-apps    apps that are end-of-life, or whose runtime is
 *   eol-unused  end-of-life refs that "flatpak uninstall --unused" removes
 *   eol-pinned  end-of-life runtimes no app uses that "--unused" keeps
 *               (pinned, typically installed by hand, e.g. an old SDK);
 *               only top-level runtimes are counted, never an extension
 *               of another installed runtime (.Locale, .Debug, .GL.*)
 *
 * This is the only part of gAudit linked against libflatpak, so gAudit runs
 * without the library; the caller recognises exit status 127 (the dynamic
 * loader failing) as "library missing". Any other failure exits with 1 and
 * prints nothing. */
#include <flatpak.h>
#include <gio/gio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "flatpak-lines.h"
#include "flatpak-perms.h"

static gboolean ref_is_eol(FlatpakInstalledRef *ref)
{
    return flatpak_installed_ref_get_eol(ref) != NULL
        || flatpak_installed_ref_get_eol_rebase(ref) != NULL;
}

static char *ref_key(FlatpakInstalledRef *ref)
{
    FlatpakRef *r = FLATPAK_REF(ref);
    return g_strdup_printf("%s/%s/%s", flatpak_ref_get_name(r),
                           flatpak_ref_get_arch(r), flatpak_ref_get_branch(r));
}

/* "org.gnome.Platform/x86_64/48" from the app's metadata, or NULL. */
static char *app_runtime(FlatpakInstalledRef *ref)
{
    g_autoptr(GBytes) metadata = flatpak_installed_ref_load_metadata(ref, NULL, NULL);
    if (metadata == NULL)
        return NULL;
    gsize len;
    const char *data = g_bytes_get_data(metadata, &len);
    g_autoptr(GKeyFile) kf = g_key_file_new();
    if (!g_key_file_load_from_data(kf, data, len, G_KEY_FILE_NONE, NULL))
        return NULL;
    return g_key_file_get_string(kf, "Application", "runtime", NULL);
}

/* name is an extension of a runtime in names ("org.freedesktop.Sdk.Locale" of
 * "org.freedesktop.Sdk"). names holds runtime names without arch/branch. */
static gboolean is_extension(const char *name, GHashTable *names)
{
    GHashTableIter iter;
    gpointer key;
    g_hash_table_iter_init(&iter, names);
    while (g_hash_table_iter_next(&iter, &key, NULL)) {
        const char *base = key;
        size_t len = strlen(base);
        if (strncmp(name, base, len) == 0 && name[len] == '.')
            return TRUE;
    }
    return FALSE;
}

#define DEFAULT_SYSTEM_DIR "/var/lib/flatpak"

/* One of installations is at path (compared after resolving symlinks). */
static gboolean has_installation_at(GPtrArray *installations, const char *path)
{
    g_autofree char *wanted = realpath(path, NULL);
    if (wanted == NULL)
        return FALSE;
    for (guint i = 0; i < installations->len; i++) {
        g_autoptr(GFile) file = flatpak_installation_get_path(installations->pdata[i]);
        g_autofree char *where = file != NULL ? g_file_get_path(file) : NULL;
        g_autofree char *resolved = where != NULL ? realpath(where, NULL) : NULL;
        if (resolved != NULL && strcmp(resolved, wanted) == 0)
            return TRUE;
    }
    return FALSE;
}

/* NULL on failure. An installation whose directory does not exist yet (a
 * user installation never used) is empty, not a failure. */
static GPtrArray *installed_refs(FlatpakInstallation *inst)
{
    g_autoptr(GError) error = NULL;
    GPtrArray *refs = flatpak_installation_list_installed_refs(inst, NULL, &error);
    if (refs != NULL)
        return refs;
    g_autoptr(GFile) path = flatpak_installation_get_path(inst);
    if (path != NULL && !g_file_query_exists(path, NULL))
        return g_ptr_array_new_with_free_func(g_object_unref);
    return NULL;
}

/* --- "apps": each app, what it may reach (John, 2026-11-21) ------------------- */

/* The decompressed appstream of a remote, read once per file. */
static GHashTable *appstreams;

static const char *appstream_text(const char *path)
{
    if (appstreams == NULL)
        appstreams = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    if (g_hash_table_contains(appstreams, path))
        return g_hash_table_lookup(appstreams, path);
    char *text = NULL;
    g_autoptr(GFile) file = g_file_new_for_path(path);
    g_autoptr(GFileInputStream) raw = g_file_read(file, NULL, NULL);
    if (raw != NULL) {
        g_autoptr(GZlibDecompressor) z = g_zlib_decompressor_new(G_ZLIB_COMPRESSOR_FORMAT_GZIP);
        g_autoptr(GInputStream) in = g_converter_input_stream_new(G_INPUT_STREAM(raw), G_CONVERTER(z));
        g_autoptr(GOutputStream) out = g_memory_output_stream_new_resizable();
        /* At most 256 MiB, far more than Flathub's. */
        gssize n = g_output_stream_splice(out, in, G_OUTPUT_STREAM_SPLICE_CLOSE_SOURCE, NULL, NULL);
        if (n > 0 && n < 256 * 1024 * 1024 && g_output_stream_write(out, "", 1, NULL, NULL) == 1
            && g_output_stream_close(out, NULL, NULL))
            text = g_memory_output_stream_steal_data(G_MEMORY_OUTPUT_STREAM(out));
    }
    g_hash_table_insert(appstreams, g_strdup(path), text);
    return text;
}

/* Whether Flathub has verified who publishes id: 1 yes, 0 no, 2 not known. */
static int verified(FlatpakInstallation *inst, FlatpakInstalledRef *ref, const char *id)
{
    const char *origin = flatpak_installed_ref_get_origin(ref);
    if (origin == NULL || strcmp(origin, "flathub") != 0)
        return 2;
    g_autoptr(GFile) base = flatpak_installation_get_path(inst);
    g_autofree char *dir = base != NULL ? g_file_get_path(base) : NULL;
    if (dir == NULL)
        return 2;
    g_autofree char *path = g_strdup_printf("%s/appstream/flathub/%s/active/appstream.xml.gz", dir,
                                            flatpak_ref_get_arch(FLATPAK_REF(ref)));
    const char *text = appstream_text(path);
    if (text == NULL)
        return 2;
    g_autofree char *needle = g_strdup_printf("<id>%s</id>", id);
    const char *at = strstr(text, needle);
    if (at == NULL)
        return 2;  /* not listed (perhaps no longer offered): not known */
    const char *end = strstr(at, "</component>");
    const char *mark = strstr(at, "flathub::verification::verified\">true");
    return mark != NULL && (end == NULL || mark < end);
}

/* The refs each remote offers, from the list Flatpak keeps from its last
 * look for updates (only that cached list, never the network), as a set of
 * "name/arch/branch" per "installation path\nremote"; NULL when no list. */
static GHashTable *offered_sets;

static GHashTable *offered_refs(FlatpakInstallation *inst, const char *remote)
{
    if (offered_sets == NULL)
        offered_sets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
                                             (GDestroyNotify)g_hash_table_unref);
    g_autoptr(GFile) base = flatpak_installation_get_path(inst);
    g_autofree char *dir = base != NULL ? g_file_get_path(base) : g_strdup("");
    g_autofree char *key = g_strdup_printf("%s\n%s", dir, remote);
    if (g_hash_table_contains(offered_sets, key))
        return g_hash_table_lookup(offered_sets, key);
    GHashTable *set = NULL;
    g_autoptr(GPtrArray) refs = flatpak_installation_list_remote_refs_sync_full(
        inst, remote, FLATPAK_QUERY_FLAGS_ONLY_CACHED, NULL, NULL);
    if (refs != NULL) {
        set = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        for (guint i = 0; i < refs->len; i++) {
            FlatpakRef *r = refs->pdata[i];
            g_hash_table_add(set, g_strdup_printf("%s/%s/%s", flatpak_ref_get_name(r),
                                                  flatpak_ref_get_arch(r), flatpak_ref_get_branch(r)));
        }
    }
    g_hash_table_insert(offered_sets, g_strdup(key), set != NULL ? g_hash_table_ref(set) : NULL);
    if (set != NULL)
        g_hash_table_unref(set);
    return set;
}

/* 1 still offered, 0 no longer, 2 not known. */
static int still_offered(FlatpakInstallation *inst, FlatpakInstalledRef *ref)
{
    const char *origin = flatpak_installed_ref_get_origin(ref);
    if (origin == NULL)
        return 2;
    GHashTable *set = offered_refs(inst, origin);
    if (set == NULL || g_hash_table_size(set) == 0)
        return 2;
    g_autofree char *key = ref_key(ref);
    return g_hash_table_contains(set, key);
}

static char *read_text(const char *path)
{
    char *text = NULL;
    return g_file_get_contents(path, &text, NULL, NULL) ? text : NULL;
}

/* The app's name, printable and short, for plain text. */
static void plain_name(const char *in, char *out, size_t len)
{
    size_t n = 0;
    for (const unsigned char *c = (const unsigned char *)(in != NULL ? in : ""); *c != '\0' && n + 1 < len; c++)
        out[n++] = *c < 0x20 || *c == 0x7f ? ' ' : (char)*c;
    out[n] = '\0';
}

static int list_apps(GPtrArray *installations, GPtrArray *all_refs, GHashTable *eol_runtimes,
                     const char *system_dir, const char *user_dir, unsigned *shown, int *more)
{
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        FlatpakInstallation *inst = installations->pdata[i];
        gboolean is_user = flatpak_installation_get_is_user(inst);
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            if (flatpak_ref_get_kind(FLATPAK_REF(ref)) != FLATPAK_REF_KIND_APP)
                continue;
            const char *id = flatpak_ref_get_name(FLATPAK_REF(ref));
            if (!gaudit_fp_plain_id(id))
                continue;
            if (*shown >= GAUDIT_FP_APPS_MAX) {
                *more = 1;
                continue;
            }
            g_autoptr(GBytes) md = flatpak_installed_ref_load_metadata(ref, NULL, NULL);
            g_autofree char *metadata = md != NULL ? g_strndup(g_bytes_get_data(md, NULL), g_bytes_get_size(md)) : NULL;
            /* The overrides as Flatpak applies them: the system's, then the user's. */
            g_autofree char *paths[4] = {
                g_strdup_printf("%s/overrides/global", system_dir), g_strdup_printf("%s/overrides/%s", system_dir, id),
                g_strdup_printf("%s/overrides/global", user_dir), g_strdup_printf("%s/overrides/%s", user_dir, id),
            };
            char *texts[4];
            for (int k = 0; k < 4; k++)
                texts[k] = read_text(paths[k]);
            gaudit_fp_perms perms;
            gaudit_fp_perms_read(metadata, (const char *const *)texts, 4, &perms);
            for (int k = 0; k < 4; k++) {
                g_free(texts[k]);
                g_free(paths[k]);
                paths[k] = NULL;
            }
            g_autofree char *runtime = app_runtime(ref);
            gaudit_fp_app a = {
                .eol = ref_is_eol(ref) || (runtime != NULL && g_hash_table_contains(eol_runtimes, runtime)),
                .home = perms.home, .host = perms.host, .x11 = perms.x11, .devall = perms.devall,
                .bus = perms.bus, .escape = perms.escape, .extra = perms.extra,
                .verified = verified(inst, ref, id),
                .offered = still_offered(inst, ref),
            };
            snprintf(a.id, sizeof a.id, "%s", id);
            plain_name(flatpak_installed_ref_get_appdata_name(ref), a.name, sizeof a.name);
            if (a.name[0] == '\0')
                snprintf(a.name, sizeof a.name, "%s", id);
            snprintf(a.where, sizeof a.where, "%s", is_user ? "user" : "system");
            struct stat st;
            const char *deploy = flatpak_installed_ref_get_deploy_dir(ref);
            a.deployed = deploy != NULL && stat(deploy, &st) == 0 ? (long long)st.st_mtime : 0;
            char buf[1024];
            if (gaudit_fp_format_app(&a, buf, sizeof buf) == 0) {
                fputs(buf, stdout);
                (*shown)++;
            }
        }
    }
    return 0;
}

int main(int argc, char *argv[])
{
    int apps_mode = argc == 2 && strcmp(argv[1], "apps") == 0;
    if (argc > 1 && !apps_mode)
        return 1;
    g_autoptr(GPtrArray) installations = g_ptr_array_new_with_free_func(g_object_unref);

    g_autoptr(GError) error = NULL;
    g_autoptr(GPtrArray) system = flatpak_get_system_installations(NULL, &error);
    if (system == NULL)
        return 1;
    for (guint i = 0; i < system->len; i++)
        g_ptr_array_add(installations, g_object_ref(system->pdata[i]));

    /* libflatpak only warns and skips a system installation it cannot open.
     * If the default one exists on disk but is missing here, its apps would
     * silently not be counted: fail instead, so the row says unknown. */
    if (g_file_test(DEFAULT_SYSTEM_DIR, G_FILE_TEST_IS_DIR)
        && !has_installation_at(system, DEFAULT_SYSTEM_DIR))
        return 1;

    g_clear_error(&error);
    FlatpakInstallation *user = flatpak_installation_new_user(NULL, &error);
    if (user != NULL)
        g_ptr_array_add(installations, user);

    /* Pass 1: end-of-life runtimes, across all installations (an app may
     * use a runtime from another installation). */
    g_autoptr(GHashTable) eol_runtimes = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_autoptr(GPtrArray) all_refs = g_ptr_array_new_with_free_func((GDestroyNotify)g_ptr_array_unref);
    for (guint i = 0; i < installations->len; i++) {
        GPtrArray *refs = installed_refs(installations->pdata[i]);
        if (refs == NULL)
            return 1;
        g_ptr_array_add(all_refs, refs);
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            if (flatpak_ref_get_kind(FLATPAK_REF(ref)) == FLATPAK_REF_KIND_RUNTIME && ref_is_eol(ref))
                g_hash_table_add(eol_runtimes, ref_key(ref));
        }
    }

    /* Pass 2: apps, and the runtimes they use. */
    g_autoptr(GHashTable) used_runtimes = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    unsigned apps = 0, eol_apps = 0;
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            if (flatpak_ref_get_kind(FLATPAK_REF(ref)) != FLATPAK_REF_KIND_APP)
                continue;
            apps++;
            g_autofree char *runtime = app_runtime(ref);
            if (ref_is_eol(ref) || (runtime != NULL && g_hash_table_contains(eol_runtimes, runtime)))
                eol_apps++;
            if (runtime != NULL)
                g_hash_table_add(used_runtimes, g_steal_pointer(&runtime));
        }
    }

    /* Unused end-of-life refs: what "flatpak uninstall --unused" removes. */
    g_autoptr(GHashTable) unused_keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    unsigned eol_unused = 0;
    for (guint i = 0; i < installations->len; i++) {
        g_autoptr(GError) unused_error = NULL;
        g_autoptr(GPtrArray) unused =
            flatpak_installation_list_unused_refs(installations->pdata[i], NULL, NULL, &unused_error);
        if (unused == NULL) {
            if (((GPtrArray *)all_refs->pdata[i])->len == 0)
                continue;  /* empty installation */
            return 1;
        }
        for (guint j = 0; j < unused->len; j++) {
            g_hash_table_add(unused_keys, ref_key(unused->pdata[j]));
            if (ref_is_eol(unused->pdata[j]))
                eol_unused++;
        }
    }

    /* Names of all installed runtimes, to recognise extensions. */
    g_autoptr(GHashTable) runtime_names = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        for (guint j = 0; j < refs->len; j++) {
            FlatpakRef *r = FLATPAK_REF(refs->pdata[j]);
            if (flatpak_ref_get_kind(r) == FLATPAK_REF_KIND_RUNTIME)
                g_hash_table_add(runtime_names, g_strdup(flatpak_ref_get_name(r)));
        }
    }

    /* End-of-life runtimes kept although no app uses them. */
    unsigned eol_pinned = 0;
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            if (flatpak_ref_get_kind(FLATPAK_REF(ref)) != FLATPAK_REF_KIND_RUNTIME || !ref_is_eol(ref))
                continue;
            g_autofree char *key = ref_key(ref);
            if (g_hash_table_contains(used_runtimes, key) || g_hash_table_contains(unused_keys, key)
                || is_extension(flatpak_ref_get_name(FLATPAK_REF(ref)), runtime_names))
                continue;
            eol_pinned++;
        }
    }

    if (apps_mode) {
        g_autofree char *user_dir = g_build_filename(g_get_home_dir(), ".local/share/flatpak", NULL);
        unsigned shown = 0;
        int more = 0;
        list_apps(installations, all_refs, eol_runtimes, DEFAULT_SYSTEM_DIR, user_dir, &shown, &more);
        gaudit_fp_end e = { .apps = apps, .eol_apps = eol_apps, .eol_unused = eol_unused,
                            .eol_pinned = eol_pinned, .more = more };
        char buf[256];
        if (gaudit_fp_format_end(&e, buf, sizeof buf) != 0 || fputs(buf, stdout) < 0)
            return 1;
        return fflush(stdout) == 0 ? 0 : 1;
    }
    printf("(flatpak (apps %u) (eol-apps %u) (eol-unused %u) (eol-pinned %u))\n",
           apps, eol_apps, eol_unused, eol_pinned);
    return fflush(stdout) == 0 ? 0 : 1;
}
