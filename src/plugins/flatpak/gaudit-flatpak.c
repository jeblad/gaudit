/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-flatpak.h"

#include "flatpak-lines.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_FLATPAK_DOMAIN, s)

gboolean gaudit_flatpak_line(const char *line, gboolean *last)
{
    gaudit_fp_end e;
    *last = gaudit_fp_parse_end(line, &e) == 0;
    char status[32];
    /* Without Flatpak, or the collector, the state is all there is. */
    if (!*last && gaudit_fp_parse_state(line, status, sizeof status) == 0) {
        *last = strcmp(status, "ok") != 0;
        return TRUE;
    }
    return *last || gaudit_fp_parse_app(line, NULL) == 0 || gaudit_fp_parse_left(line, NULL) == 0
        || gaudit_fp_parse_stale(line, NULL) == 0;
}

/* What an app may reach, as overrides that take each away: copy only,
 * since an app may stop working without it, and only the user knows. */
static AdwNavigationPage *reach_page(const gaudit_fp_app *a)
{
    /* host and home: taking it away, and when it may change files, also
     * keeping it to reading only (John, 2026-11-22: an app that never
     * needs to write anywhere, with full rights). */
    g_autofree char *host_ro = g_strdup("--filesystem=host:ro");
    g_autofree char *home_ro = g_strdup("--filesystem=home:ro");
    const struct { int on; const char *arg; const char *what; } items[] = {
        { a->escape, "--no-talk-name=org.freedesktop.Flatpak",
          P_("It may talk to Flatpak itself, which lets it start programs outside its sandbox: a way "
             "out of the sandbox.") },
        { a->bus, "--nosocket=session-bus --nosocket=system-bus",
          P_("It may use the whole session or system bus, which other programs listen on.") },
        { a->host == 2, host_ro,
          P_("It may read and change files anywhere on the computer that you can. If it only needs to "
             "read them, this keeps it to reading. Apps not made for Flatpak often ask for this, since "
             "they open files themselves rather than through the file chooser Flatpak offers.") },
        { a->host > 0, "--nofilesystem=host",
          P_("This takes the whole computer away from it, reading too.") },
        { a->host == 0 && a->home == 2, home_ro,
          P_("It may read and change every file in your home folder, keys and passwords included, and "
             "the files that start programs when you log in. If it only needs to read them, this "
             "keeps it to reading. Apps not made for Flatpak often ask for this, since they open files "
             "themselves rather than through the file chooser Flatpak offers.") },
        { a->host == 0 && a->home > 0, "--nofilesystem=home",
          P_("This takes your home folder away from it, reading too; it then reaches only what you "
             "open with it.") },
        { a->devall, "--nodevice=all",
          P_("It may use every device: cameras, microphones and disc drives too. Flatpak has no "
             "narrower permission for many of them, so an app that needs one device often gets them "
             "all. Taking them away stops what it needed them for, such as reading discs; if it never "
             "does that for you, you will not notice.") },
        { a->x11, "--nosocket=x11 --nosocket=fallback-x11",
          P_("It uses X11 without Wayland, which lets it see keys typed in other windows.") },
    };
    GauditFixStep steps[G_N_ELEMENTS(items)];
    char *shown[G_N_ELEMENTS(items)];
    const char *explain[G_N_ELEMENTS(items)][2];
    gsize n = 0;
    for (gsize i = 0; i < G_N_ELEMENTS(items); i++) {
        if (!items[i].on)
            continue;
        shown[n] = g_strdup_printf("flatpak override --user %s %s", items[i].arg, a->id);
        explain[n][0] = items[i].what;
        explain[n][1] = NULL;
        steps[n] = (GauditFixStep){ shown[n], NULL, explain[n], NULL };
        n++;
    }
    if (n == 0)
        return NULL;
    /* Translators: %s is an app's name, e.g. "Zoom". */
    g_autofree char *problem = g_strdup_printf(P_("%s may reach beyond its sandbox."), a->name);
    /* Translators: %s is an app's id, e.g. "us.zoom.Zoom". */
    g_autofree char *note = g_strdup_printf(P_("To put every change back: flatpak override --user --reset %s"), a->id);
    AdwNavigationPage *page = gaudit_fix_page_new_steps(
        P_("What the App May Reach"), problem,
        P_("Each command takes one of these away for your account only. Some apps stop working "
           "without what they asked for: try the app afterwards, and if it no longer does what you "
           "need, put it back. Flatseal shows the same switches in a window."),
        steps, n, note, NULL, NULL, NULL);
    for (gsize i = 0; i < n; i++)
        g_free(shown[i]);
    return page;
}

static AdwNavigationPage *eol_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s, or the runtime it runs on, has reached its end of life: it no longer gets security "
           "updates."), a->name);
    return gaudit_fix_page_new(
        P_("End of Life"), problem,
        P_("Update first: the app may have moved on already. If it is still at its end of life, its "
           "developers have to move it to a newer runtime; until they do, it runs without the fixes "
           "the runtime underneath would get."),
        "flatpak update", NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *gone_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s is no longer offered by the source it was installed from, so it gets no updates: the "
           "version you have stays as it is, security problems and all."), a->name);
    return gaudit_fix_page_new(
        P_("No Longer Offered"), problem,
        P_("Look for the app elsewhere: under another name or id on Flathub, from its developers, or "
           "as a package from your distribution. Until you have something else, it keeps working, "
           "only without fixes. Removing it is your choice; the program never removes anything."),
        NULL,
        P_("This is read from the list Flatpak kept the last time it looked for updates. If that was "
           "long ago, look for updates first, and check again."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *extra_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s downloads its program from its vendor when it is installed, as extra data."), a->name);
    return gaudit_fix_page_new(
        P_("A Program From the Vendor"), problem,
        P_("Flathub then packs the vendor's own program in a sandbox, but does not build it from its "
           "source code, so what runs is what the vendor ships. That is common for programs whose "
           "source is not open, and not wrong in itself."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *unverified_page(const gaudit_fp_app *a)
{
    /* Translators: %s is an app's name. */
    g_autofree char *problem = g_strdup_printf(
        P_("Flathub has not verified who publishes %s."), a->name);
    return gaudit_fix_page_new(
        P_("Not Verified by Flathub"), problem,
        P_("Flathub marks an app as verified when it is published by the original developer or an "
           "authorized party. Without the mark, someone else packs it: often a careful volunteer, "
           "but the developer has not vouched for it."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

/* What no installed app runs on: what it is, and the command that removes
 * it, to copy only; removing is the user's choice (John, 2026-11-22). */
static AdwNavigationPage *left_page(const gaudit_fp_left *l)
{
    g_autofree char *problem = NULL;
    if (strcmp(l->kind, "base") == 0)
        /* Translators: %s is a Flatpak id, e.g. "org.electronjs.Electron2.BaseApp". */
        problem = g_strdup_printf(P_("%s is a base for building apps: flatpak-builder copies its files "
                                     "into an app as it builds it, and the app does not need it "
                                     "afterwards."), l->id);
    else if (strcmp(l->kind, "sdk") == 0)
        /* Translators: %s is a Flatpak id, e.g. "org.freedesktop.Sdk". */
        problem = g_strdup_printf(P_("%s is an SDK, the tools and files for building apps. No installed "
                                     "app runs on it."), l->id);
    else if (strcmp(l->kind, "sdk-ext") == 0)
        /* Translators: %s is a Flatpak id, e.g. "org.freedesktop.Sdk.Extension.node22". */
        problem = g_strdup_printf(P_("%s adds tools to an SDK for building apps, such as a compiler for "
                                     "another language. No installed app runs on the SDK it belongs to."),
                                  l->id);
    else
        /* Translators: %s is a Flatpak id, e.g. "org.gnome.Platform". */
        problem = g_strdup_printf(P_("%s is a runtime, what apps run on, and no installed app runs on it."),
                                  l->id);
    g_autofree char *command = g_strdup_printf("flatpak uninstall %s %s/%s/%s/%s",
                                               strcmp(l->where, "user") == 0 ? "--user" : "--system",
                                               gaudit_fp_left_is_app(l) ? "app" : "runtime",
                                               l->id, l->arch, l->branch);
    const char *parts[4];
    gsize n = 0;
    parts[n++] = P_("If you build Flatpak apps yourself, you may want to keep it; flatpak-builder "
                    "fetches it again when it is needed.");
    if (strcmp(l->where, "system") == 0)
        parts[n++] = P_("It is installed for every account, so Flatpak asks for the administrator "
                        "password itself.");
    if (l->eol)
        parts[n++] = P_("It has reached its end of life and no longer gets security updates.");
    parts[n] = NULL;
    g_autofree char *note = g_strjoinv(" ", (char **)parts);
    return gaudit_fix_page_new(
        P_("Left Behind"), problem,
        P_("It was most likely installed when an app was built or tried out, and then left. Flatpak's "
           "own cleanup, flatpak uninstall --unused, does not always remove such things: a base for "
           "building counts as an app, and what was installed on its own is kept. If you no longer "
           "need it, this removes it. Removing it is your choice; the program never removes "
           "anything."),
        command, note, NULL, NULL, NULL, NULL);
}

/* A runtime its source no longer offers: installing it again from another
 * source that does, or, unused, what removes it; to copy only. */
static AdwNavigationPage *stale_page(const gaudit_fp_stale *st)
{
    const char *scope = strcmp(st->where, "user") == 0 ? "--user" : "--system";
    /* Translators: the first %s is a Flatpak id, e.g. "org.freedesktop.Platform.GL.default";
     * the second a source's name, e.g. "gnome-nightly". */
    g_autofree char *problem = g_strdup_printf(P_("%s was installed from %s, which no longer offers it, so it "
                                                  "gets no updates: Flatpak updates each from where it came."),
                                               st->id, st->origin);
    g_autofree char *command = NULL;
    g_autofree char *how = NULL;
    if (st->other[0] != '\0') {
        command = g_strdup_printf("flatpak install %s --reinstall %s runtime/%s/%s/%s", scope, st->other, st->id,
                                  st->arch, st->branch);
        /* Translators: %s is a source's name, e.g. "flathub". */
        how = g_strdup_printf(P_("%s offers the very same. Installing it again from there moves it, so it gets "
                                 "updates from that source from then on; the apps that use it go on as before."),
                              st->other);
    } else if (st->used) {
        how = g_strdup(P_("No other source set up offers it. Look for updates for the apps that use it: a newer "
                          "version may run on a newer runtime, and this one is then no longer needed."));
    } else {
        command = g_strdup_printf("flatpak uninstall %s runtime/%s/%s/%s", scope, st->id, st->arch, st->branch);
        how = g_strdup(P_("No other source set up offers it, and no app uses it now. If you no longer need it, "
                          "this removes it. Removing it is your choice; the program never removes anything."));
    }
    return gaudit_fix_page_new(
        P_("Not Updated"), problem, how, command,
        P_("This is read from the list Flatpak kept the last time it looked for updates. If no app comes from "
           "that source any longer, the source itself can be removed: flatpak remote-delete and its name."),
        NULL, NULL, NULL, NULL);
}

/* The app's own page on Flathub (John, 2026-11-22), only when it came from
 * Flathub's address: a fixed prefix and a plain id, never a remote's own
 * homepage, which the account's settings can change. */
static AdwNavigationPage *with_flathub(AdwNavigationPage *page, const gaudit_fp_app *a)
{
    if (page != NULL && a->flathub && gaudit_fp_plain_id(a->id)) {
        g_autofree char *uri = g_strconcat("https://flathub.org/apps/", a->id, NULL);
        gaudit_fix_page_add_link(page, P_("The App on Flathub"),
                                 P_("Its description, and who publishes it"), uri);
    }
    return page;
}

AdwNavigationPage *gaudit_flatpak_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    gaudit_fp_app a;
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    if (strcmp(fix_id, "stale") == 0) {
        gaudit_fp_stale st;
        return gaudit_fp_parse_stale(g_ptr_array_index(lines, item), &st) == 0 ? stale_page(&st) : NULL;
    }
    if (strcmp(fix_id, "left") == 0) {
        gaudit_fp_left l;
        return gaudit_fp_parse_left(g_ptr_array_index(lines, item), &l) == 0 ? left_page(&l) : NULL;
    }
    if (gaudit_fp_parse_app(g_ptr_array_index(lines, item), &a) != 0)
        return NULL;
    if (strcmp(fix_id, "reach") == 0)
        return with_flathub(reach_page(&a), &a);
    if (strcmp(fix_id, "gone") == 0 && a.offered == 0)
        return with_flathub(gone_page(&a), &a);
    if (strcmp(fix_id, "eol") == 0 && a.eol)
        return with_flathub(eol_page(&a), &a);
    if (strcmp(fix_id, "extra") == 0 && a.extra)
        return with_flathub(extra_page(&a), &a);
    if (strcmp(fix_id, "unverified") == 0 && a.verified == 0)
        return with_flathub(unverified_page(&a), &a);
    return NULL;
}
