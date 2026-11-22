/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-flatpak-probe: collector for the Flatpak status on Home.
 *
 * Runs as the user, reads only local data (no network). With "apps" it
 * prints the Flatpak plugin's lines (flatpak-lines.h); without, one
 * S-expression on stdout for Home's row:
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
#include <time.h>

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
        /* Each ref with the commit the list names, NULL when it names none. */
        set = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        for (guint i = 0; i < refs->len; i++) {
            FlatpakRef *r = refs->pdata[i];
            const char *commit = flatpak_ref_get_commit(r);
            g_hash_table_insert(set, g_strdup_printf("%s/%s/%s", flatpak_ref_get_name(r),
                                                     flatpak_ref_get_arch(r), flatpak_ref_get_branch(r)),
                                commit != NULL ? g_strdup(commit) : NULL);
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

/* The app came from a remote whose address is Flathub's own, whatever the
 * remote is named: a name anyone can give. */
static int from_flathub(FlatpakInstallation *inst, FlatpakInstalledRef *ref)
{
    const char *origin = flatpak_installed_ref_get_origin(ref);
    if (origin == NULL)
        return 0;
    g_autoptr(FlatpakRemote) remote = flatpak_installation_get_remote_by_name(inst, origin, NULL, NULL);
    g_autofree char *url = remote != NULL ? flatpak_remote_get_url(remote) : NULL;
    return url != NULL && (strcmp(url, "https://dl.flathub.org/repo/") == 0
                           || strcmp(url, "https://dl.flathub.org/repo") == 0);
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

/* An app named "*.BaseApp": a base flatpak-builder copies into the apps it
 * builds, never run on its own (John, 2026-11-22). */
static gboolean is_base_app(const char *id)
{
    return g_str_has_suffix(id, ".BaseApp");
}

static GKeyFile *ref_metadata(FlatpakInstalledRef *ref)
{
    g_autoptr(GBytes) md = flatpak_installed_ref_load_metadata(ref, NULL, NULL);
    if (md == NULL)
        return NULL;
    gsize len;
    const char *data = g_bytes_get_data(md, &len);
    GKeyFile *kf = g_key_file_new();
    if (!g_key_file_load_from_data(kf, data, len, G_KEY_FILE_NONE, NULL)) {
        g_key_file_unref(kf);
        return NULL;
    }
    return kf;
}

/* "name/arch/branch" from "kind/name/arch/branch" or "name/arch/branch". */
static char *strip_kind(const char *ref)
{
    if (g_str_has_prefix(ref, "app/"))
        return g_strdup(ref + 4);
    if (g_str_has_prefix(ref, "runtime/"))
        return g_strdup(ref + 8);
    return g_strdup(ref);
}

static gboolean is_sdk_name(const char *name, GHashTable *sdk_names)
{
    return g_str_has_suffix(name, ".Sdk") || g_hash_table_contains(sdk_names, name);
}

/* What no installed app runs on: base apps, SDKs and their extensions, and
 * other runtimes that are not extensions (John, 2026-11-22). */
typedef struct {
    GHashTable *runs_on;    /* "name/arch/branch" an installed app runs on */
    GHashTable *sdk_names;  /* names apps give as "sdk=" */
    GHashTable *bases;      /* "name/arch/branch" an app names as "base=", with how many */
    GHashTable *ext_names;  /* "name/branch" an app names as an extension of its own */
    GHashTable *ext_under;  /* "name./branch": every extension under name (subdirectories) */
} app_uses;

/* The extensions an app names in its own metadata ("[Extension
 * org.freedesktop.Sdk.Extension.node24]" with version=26.08: ClamUI's,
 * John 2026-11-22), each with the versions it takes (version=, versions=,
 * or the app's own branch). */
static void app_extensions(GKeyFile *kf, const char *app_branch, app_uses *u)
{
    g_auto(GStrv) groups = g_key_file_get_groups(kf, NULL);
    for (gsize i = 0; groups != NULL && groups[i] != NULL; i++) {
        if (!g_str_has_prefix(groups[i], "Extension "))
            continue;
        const char *name = groups[i] + strlen("Extension ");
        g_autofree char *version = g_key_file_get_string(kf, groups[i], "version", NULL);
        g_autofree char *versions = g_key_file_get_string(kf, groups[i], "versions", NULL);
        gboolean under = g_key_file_get_boolean(kf, groups[i], "subdirectories", NULL);
        g_auto(GStrv) list = g_strsplit(versions != NULL ? versions
                                        : version != NULL ? version
                                        : app_branch != NULL ? app_branch : "", ";", -1);
        for (gsize j = 0; list[j] != NULL; j++) {
            if (list[j][0] == '\0')
                continue;
            g_hash_table_add(u->ext_names, g_strdup_printf("%s/%s", name, list[j]));
            if (under)
                g_hash_table_add(u->ext_under, g_strdup_printf("%s./%s", name, list[j]));
        }
    }
}

/* An app names name/branch as an extension of its own, or names what it
 * lies under with subdirectories. */
static gboolean app_extension_used(const app_uses *u, const char *name, const char *branch)
{
    g_autofree char *key = g_strdup_printf("%s/%s", name, branch);
    if (g_hash_table_contains(u->ext_names, key))
        return TRUE;
    GHashTableIter it;
    gpointer k;
    g_hash_table_iter_init(&it, u->ext_under);
    while (g_hash_table_iter_next(&it, &k, NULL)) {
        const char *slash = strrchr(k, '/');
        size_t len = (size_t)(slash - (const char *)k);
        if (strcmp(slash + 1, branch) == 0 && strncmp(name, k, len) == 0)
            return TRUE;
    }
    return FALSE;
}

/* What the installed apps, base apps left out, run on, were built with
 * and on. */
static void uses_read(GPtrArray *all_refs, app_uses *u)
{
    u->runs_on = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    u->sdk_names = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    u->bases = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    u->ext_names = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    u->ext_under = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    GHashTable *runs_on = u->runs_on, *sdk_names = u->sdk_names, *bases = u->bases;
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            if (flatpak_ref_get_kind(FLATPAK_REF(ref)) != FLATPAK_REF_KIND_APP
                || is_base_app(flatpak_ref_get_name(FLATPAK_REF(ref))))
                continue;
            g_autoptr(GKeyFile) kf = ref_metadata(ref);
            if (kf == NULL)
                continue;
            g_autofree char *runtime = g_key_file_get_string(kf, "Application", "runtime", NULL);
            g_autofree char *sdk = g_key_file_get_string(kf, "Application", "sdk", NULL);
            g_autofree char *base = g_key_file_get_string(kf, "Application", "base", NULL);
            app_extensions(kf, flatpak_ref_get_branch(FLATPAK_REF(ref)), u);
            if (runtime != NULL)
                g_hash_table_add(runs_on, strip_kind(runtime));
            if (sdk != NULL) {
                g_auto(GStrv) parts = g_strsplit(sdk, "/", 2);
                if (parts[0] != NULL)
                    g_hash_table_add(sdk_names, g_strdup(parts[0]));
            }
            if (base != NULL) {
                g_autofree char *key = strip_kind(base);
                gpointer n = g_hash_table_lookup(bases, key);
                g_hash_table_replace(bases, g_steal_pointer(&key), GUINT_TO_POINTER(GPOINTER_TO_UINT(n) + 1));
            }
        }
    }
}

static void uses_free(app_uses *u)
{
    g_hash_table_unref(u->runs_on);
    g_hash_table_unref(u->sdk_names);
    g_hash_table_unref(u->bases);
    g_hash_table_unref(u->ext_names);
    g_hash_table_unref(u->ext_under);
}

static void list_left(GPtrArray *installations, GPtrArray *all_refs, const app_uses *u,
                      GHashTable *runtime_names, int *more)
{
    GHashTable *runs_on = u->runs_on, *sdk_names = u->sdk_names, *bases = u->bases;
    unsigned shown = 0;
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        gboolean is_user = flatpak_installation_get_is_user(installations->pdata[i]);
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            FlatpakRef *r = FLATPAK_REF(ref);
            const char *name = flatpak_ref_get_name(r);
            g_autofree char *key = ref_key(ref);
            gaudit_fp_left l = { .eol = ref_is_eol(ref) };
            if (flatpak_ref_get_kind(r) == FLATPAK_REF_KIND_APP) {
                if (!is_base_app(name))
                    continue;
                snprintf(l.kind, sizeof l.kind, "base");
                l.built = GPOINTER_TO_UINT(g_hash_table_lookup(bases, key));
            } else {
                if (g_hash_table_contains(runs_on, key)
                    || app_extension_used(u, name, flatpak_ref_get_branch(r) != NULL ? flatpak_ref_get_branch(r) : ""))
                    continue;
                g_autoptr(GKeyFile) kf = ref_metadata(ref);
                g_autofree char *parent = kf != NULL ? g_key_file_get_string(kf, "ExtensionOf", "ref", NULL) : NULL;
                if (parent != NULL) {
                    /* Only an SDK's own extensions ("org.freedesktop.Sdk.Extension.node22");
                     * .Locale, .Debug and .GL.* follow what they extend. */
                    g_autofree char *pkey = strip_kind(parent);
                    g_auto(GStrv) parts = g_strsplit(pkey, "/", 2);
                    g_autofree char *prefix = parts[0] != NULL ? g_strconcat(parts[0], ".Extension.", NULL) : NULL;
                    if (prefix == NULL || !is_sdk_name(parts[0], sdk_names) || !g_str_has_prefix(name, prefix)
                        || g_hash_table_contains(runs_on, pkey))
                        continue;
                    snprintf(l.kind, sizeof l.kind, "sdk-ext");
                } else if (is_extension(name, runtime_names)) {
                    /* Not every extension says so: org.freedesktop.Platform.openh264
                     * has no [ExtensionOf] (checked on Flathub, 2026-11-22). */
                    continue;
                } else {
                    snprintf(l.kind, sizeof l.kind, "%s", is_sdk_name(name, sdk_names) ? "sdk" : "runtime");
                }
            }
            snprintf(l.id, sizeof l.id, "%s", name);
            snprintf(l.arch, sizeof l.arch, "%s", flatpak_ref_get_arch(r));
            snprintf(l.branch, sizeof l.branch, "%s", flatpak_ref_get_branch(r) != NULL ? flatpak_ref_get_branch(r) : "");
            snprintf(l.where, sizeof l.where, "%s", is_user ? "user" : "system");
            char buf[512];
            if (gaudit_fp_format_left(&l, buf, sizeof buf) != 0)
                continue;
            if (shown >= GAUDIT_FP_LEFT_MAX) {
                *more = 1;
                continue;
            }
            fputs(buf, stdout);
            shown++;
        }
    }
}

/* What was waiting when Flatpak last looked: each installed ref whose
 * commit is not the one its remote's cached list names. Never the
 * network. And how many days since anything was installed or updated. */
static void count_updates(GPtrArray *installations, GPtrArray *all_refs)
{
    gaudit_fp_updates u = { 0 };
    time_t newest = 0;
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        FlatpakInstallation *inst = installations->pdata[i];
        gboolean is_user = flatpak_installation_get_is_user(inst);
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            if (is_user)
                u.user_refs++;
            else
                u.system_refs++;
            struct stat st;
            const char *deploy = flatpak_installed_ref_get_deploy_dir(ref);
            if (deploy != NULL && stat(deploy, &st) == 0 && st.st_mtime > newest)
                newest = st.st_mtime;
            const char *origin = flatpak_installed_ref_get_origin(ref);
            GHashTable *set = origin != NULL ? offered_refs(inst, origin) : NULL;
            if (set == NULL || g_hash_table_size(set) == 0)
                continue;
            u.known = 1;
            g_autofree char *key = ref_key(ref);
            const char *offered = g_hash_table_lookup(set, key);
            const char *have = flatpak_ref_get_commit(FLATPAK_REF(ref));
            if (offered != NULL && have != NULL && strcmp(offered, have) != 0)
                u.pending++;
        }
    }
    time_t now = time(NULL);
    u.changed_days = newest > 0 && now > newest ? (unsigned)((now - newest) / 86400) : 0;
    if (u.changed_days > 100000)
        u.changed_days = 100000;
    char buf[256];
    if (gaudit_fp_format_updates(&u, buf, sizeof buf) == 0)
        fputs(buf, stdout);
}

/* A configured remote of inst, other than origin, whose cached list offers
 * key; Flathub first. NULL when none. */
static char *other_remote(FlatpakInstallation *inst, const char *origin, const char *key)
{
    g_autoptr(GPtrArray) remotes = flatpak_installation_list_remotes(inst, NULL, NULL);
    if (remotes == NULL)
        return NULL;
    char *found = NULL;
    for (guint i = 0; i < remotes->len; i++) {
        FlatpakRemote *remote = remotes->pdata[i];
        const char *name = flatpak_remote_get_name(remote);
        if (flatpak_remote_get_disabled(remote) || !gaudit_fp_plain_id(name) || strcmp(name, origin) == 0)
            continue;
        GHashTable *set = offered_refs(inst, name);
        if (set == NULL || !g_hash_table_contains(set, key))
            continue;
        if (strcmp(name, "flathub") == 0) {
            g_free(found);
            return g_strdup(name);
        }
        if (found == NULL)
            found = g_strdup(name);
    }
    return found;
}

/* Runtimes and extensions their remote no longer offers, so they get no
 * updates (John, 2026-11-22: GL extensions installed from gnome-nightly,
 * which no longer has them). In use when an app runs on it or on what it
 * extends. */
static void list_stale(GPtrArray *installations, GPtrArray *all_refs, const app_uses *u, int *more)
{
    unsigned shown = 0;
    for (guint i = 0; i < all_refs->len; i++) {
        GPtrArray *refs = all_refs->pdata[i];
        FlatpakInstallation *inst = installations->pdata[i];
        gboolean is_user = flatpak_installation_get_is_user(inst);
        for (guint j = 0; j < refs->len; j++) {
            FlatpakInstalledRef *ref = refs->pdata[j];
            FlatpakRef *r = FLATPAK_REF(ref);
            if (flatpak_ref_get_kind(r) != FLATPAK_REF_KIND_RUNTIME || still_offered(inst, ref) != 0)
                continue;
            const char *name = flatpak_ref_get_name(r);
            g_autofree char *key = ref_key(ref);
            gboolean used = g_hash_table_contains(u->runs_on, key)
                || app_extension_used(u, name, flatpak_ref_get_branch(r) != NULL ? flatpak_ref_get_branch(r) : "");
            g_autoptr(GKeyFile) kf = ref_metadata(ref);
            g_autofree char *parent = kf != NULL ? g_key_file_get_string(kf, "ExtensionOf", "ref", NULL) : NULL;
            if (!used && parent != NULL) {
                g_autofree char *pkey = strip_kind(parent);
                used = g_hash_table_contains(u->runs_on, pkey);
            }
            if (!used) {
                /* An extension without [ExtensionOf] (openh264): by name. */
                GHashTableIter it;
                gpointer k;
                g_hash_table_iter_init(&it, u->runs_on);
                while (!used && g_hash_table_iter_next(&it, &k, NULL)) {
                    g_auto(GStrv) parts = g_strsplit(k, "/", 2);
                    size_t len = parts[0] != NULL ? strlen(parts[0]) : 0;
                    used = len > 0 && strncmp(name, parts[0], len) == 0 && name[len] == '.';
                }
            }
            const char *origin = flatpak_installed_ref_get_origin(ref);
            g_autofree char *other = other_remote(inst, origin, key);
            gaudit_fp_stale st = { .used = used };
            snprintf(st.id, sizeof st.id, "%s", name);
            snprintf(st.arch, sizeof st.arch, "%s", flatpak_ref_get_arch(r));
            snprintf(st.branch, sizeof st.branch, "%s", flatpak_ref_get_branch(r) != NULL ? flatpak_ref_get_branch(r) : "");
            snprintf(st.where, sizeof st.where, "%s", is_user ? "user" : "system");
            snprintf(st.origin, sizeof st.origin, "%s", origin);
            snprintf(st.other, sizeof st.other, "%s", other != NULL ? other : "");
            char buf[512];
            if (gaudit_fp_format_stale(&st, buf, sizeof buf) != 0)
                continue;
            if (shown >= GAUDIT_FP_LEFT_MAX) {
                *more = 1;
                continue;
            }
            fputs(buf, stdout);
            shown++;
        }
    }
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
            if (!gaudit_fp_plain_id(id) || is_base_app(id))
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
                .flathub = from_flathub(inst, ref),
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
        count_updates(installations, all_refs);
        app_uses uses;
        uses_read(all_refs, &uses);
        list_stale(installations, all_refs, &uses, &more);
        list_left(installations, all_refs, &uses, runtime_names, &more);
        uses_free(&uses);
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
