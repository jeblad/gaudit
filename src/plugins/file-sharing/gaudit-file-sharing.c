/* SPDX-License-Identifier: GPL-3.0-only */
#include "config.h"

#include "gaudit-file-sharing.h"

#include "fs-lines.h"
#include "gaudit-task-page.h"

#include <string.h>

#define P_(s) g_dgettext(GAUDIT_FILE_SHARING_DOMAIN, s)

gboolean gaudit_file_sharing_line(const char *line, gboolean *last)
{
    *last = gaudit_fs_parse_end(line, NULL) == 0;
    return *last || gaudit_fs_parse_client(line, NULL) == 0 || gaudit_fs_parse_share(line, NULL) == 0
           || gaudit_fs_parse_adhoc(line, NULL) == 0 || gaudit_fs_parse_tunnel(line, NULL) == 0
           || gaudit_fs_parse_secret(line, NULL) == 0 || gaudit_fs_parse_scan(line, NULL) == 0;
}

/* Names as the programs call themselves: never translated. */
static const char *client_name(const char *id)
{
    static const char *const names[][2] = {
        { "qbittorrent", "qBittorrent" }, { "qbittorrent-nox", "qBittorrent (nox)" },
        { "transmission", "Transmission" }, { "transmission-daemon", "transmission-daemon" },
        { "deluge", "Deluge" }, { "deluge-web", "Deluge Web" }, { "nicotine", "Nicotine+" },
        { "ktorrent", "KTorrent" }, { "fragments", "Fragments" },
    };
    for (gsize i = 0; i < G_N_ELEMENTS(names); i++)
        if (strcmp(id, names[i][0]) == 0)
            return names[i][1];
    return id;
}

/* Where each program keeps the setting for control from the network. */
static const char *remote_how(const char *id)
{
    if (strcmp(id, "qbittorrent") == 0)
        return P_("In qBittorrent, open Tools › Options › Web UI. Switch the Web UI off. If you "
                  "keep it, set its address to 127.0.0.1 so only this computer reaches it, and "
                  "give it a password of your own.");
    if (strcmp(id, "qbittorrent-nox") == 0)
        return P_("In its Web UI, open Options › Web UI. Set the address to 127.0.0.1 so only "
                  "this computer reaches it, and give it a password of your own. Without one, it "
                  "makes a new temporary password at each start.");
    if (strcmp(id, "transmission") == 0)
        return P_("In Transmission, open Edit › Preferences › Remote. Switch remote access off, "
                  "or allow only 127.0.0.1 and require a user name and password.");
    if (strcmp(id, "transmission-daemon") == 0)
        return P_("In its settings.json, set rpc-whitelist to 127.0.0.1 and switch on "
                  "rpc-authentication-required, but only with the daemon stopped. It writes the "
                  "file again when it stops, so a change made while it runs is lost.");
    if (strcmp(id, "deluge") == 0)
        return P_("In Deluge, open Preferences › Daemon and switch Allow Remote Connections off.");
    if (strcmp(id, "deluge-web") == 0)
        return P_("In Deluge's web page, open Preferences › Interface and change the password. "
                  "The default, deluge, is in its own documentation for anyone to read. Or, with "
                  "it stopped, set interface to 127.0.0.1 in ~/.config/deluge/web.conf so only "
                  "this computer reaches it.");
    return P_("In the program's own settings, keep control to this computer only, and give it a password.");
}

static AdwNavigationPage *remote_page(const gaudit_fs_client_line *c)
{
    const char *name = client_name(c->id);
    /* Translators: %s is a program, e.g. "qBittorrent". */
    g_autofree char *problem = c->password == 3
        ? g_strdup_printf(P_("%s can be controlled from the network, and its web page has the default password."), name)
        : c->password == 0
        ? g_strdup_printf(P_("%s can be controlled from the network by anyone, without a password."), name)
        : g_strdup_printf(P_("%s can be controlled from the network, with a password that is sent unencrypted."), name);
    return gaudit_fix_page_new(
        P_("Control From the Network"), problem, remote_how(c->id), NULL,
        P_("Whoever controls it can make it fetch anything, and see and fetch what it has downloaded. Kept to "
           "this computer, it is controlled from here only."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *forward_page(const gaudit_fs_client_line *c)
{
    /* Translators: %s is a program, e.g. "Transmission". */
    g_autofree char *problem = g_strdup_printf(
        P_("%s opens its port in the router by itself (UPnP or NAT-PMP), so strangers on the internet can "
           "connect to it."),
        client_name(c->id));
    return gaudit_fix_page_new(
        P_("A Port Opened in the Router"), problem,
        P_("That is how such programs find each other, and it is common. Switching it off in the "
           "program's network settings (Use UPnP / NAT-PMP port forwarding) keeps the router "
           "closed. Downloads still work, often more slowly. A port you open in the router "
           "yourself is a choice you make there."),
        NULL, P_("The router decides whether it lets a program open ports; many do by default."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *share_page(const gaudit_fs_share_line *s)
{
    /* Translators: the first %s is a folder, the second a program, e.g. "Nicotine+". */
    g_autofree char *problem = g_strdup_printf(
        P_("%s is shared by %s with everyone on its network."), s->path, client_name(s->client));
    return gaudit_fix_page_new(
        P_("A Folder Chosen to Share"), problem,
        P_("Everyone there can browse it and fetch what is in it, also what is put there later. Check that "
           "it holds only what you mean to share; in Nicotine+, Preferences › Shares lists what is shared, "
           "and whether only friends you have added may see it."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *tunnel_page(const gaudit_fs_tunnel_line *t)
{
    g_autofree char *problem = t->system
        /* Translators: %s is a program, e.g. "cloudflared". */
        ? g_strdup_printf(P_("%s is a system service, started with the computer, that makes a "
                             "service here reachable from the internet."), t->program)
        : g_strdup_printf(P_("%s runs now, and makes a service on this computer reachable from the internet."),
                          t->program);
    g_autofree char *cmd = t->system ? g_strdup_printf("sudo systemctl disable --now %s.service", t->program)
                                     : NULL;
    return gaudit_fix_page_new(
        P_("A Tunnel to the Internet"), problem,
        t->system ? P_("If it is not meant, this stops it and keeps it from starting again.")
                  : P_("If it is not meant, stop it where it was started (Ctrl-C), or end the program. A tunnel "
                       "goes past the router and its firewall, so what it reaches can be reached by anyone who "
                       "knows its address."),
        cmd, P_("A tunnel is often set up on purpose, to show something to someone; then stop it when you are done."),
        NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *secret_page(const gaudit_fs_secret_line *s)
{
    /* Translators: the first %s is a file, the second a program. */
    g_autofree char *problem = g_strdup_printf(
        P_("%s looks like a secret, and lies in what %s shares with strangers on the internet."), s->path,
        client_name(s->client));
    return gaudit_fix_page_new(
        P_("A Secret in What Is Shared"), problem,
        P_("Move it to a folder of your own, in the file manager. Whether someone fetched it "
           "cannot be seen from here, so the way to be sure is to replace it with a new key or a "
           "changed password."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

static AdwNavigationPage *adhoc_page(const gaudit_fs_adhoc_line *a)
{
    const char *name = strcmp(a->id, "warpinator") == 0 ? "Warpinator" : strcmp(a->id, "localsend") == 0 ? "LocalSend" : a->id;
    /* Translators: %s is a program, e.g. "LocalSend". */
    g_autofree char *problem = g_strdup_printf(
        P_("%s starts at login, so it listens on the local network all the time, not only when you send."), name);
    return gaudit_fix_page_new(
        P_("Always Listening"), problem,
        P_("Started when you want to send or receive, it listens only then. Switch off starting at login in "
           "its own settings, or in Startup Applications, and check whether it accepts files without asking."),
        NULL, NULL, NULL, NULL, NULL, NULL);
}

AdwNavigationPage *gaudit_file_sharing_fix_page(const char *fix_id, GPtrArray *lines, guint item)
{
    if (fix_id == NULL || lines == NULL || item >= lines->len)
        return NULL;
    const char *line = g_ptr_array_index(lines, item);
    gaudit_fs_client_line c;
    gaudit_fs_share_line s;
    gaudit_fs_tunnel_line t;
    gaudit_fs_secret_line sec;
    gaudit_fs_adhoc_line a;
    if ((strcmp(fix_id, "remote") == 0 || strcmp(fix_id, "forward") == 0) && gaudit_fs_parse_client(line, &c) == 0)
        return strcmp(fix_id, "remote") == 0 ? remote_page(&c) : forward_page(&c);
    if (strcmp(fix_id, "share") == 0 && gaudit_fs_parse_share(line, &s) == 0)
        return share_page(&s);
    if (strcmp(fix_id, "tunnel") == 0 && gaudit_fs_parse_tunnel(line, &t) == 0)
        return tunnel_page(&t);
    if (strcmp(fix_id, "secret") == 0 && gaudit_fs_parse_secret(line, &sec) == 0)
        return secret_page(&sec);
    if (strcmp(fix_id, "adhoc") == 0 && gaudit_fs_parse_adhoc(line, &a) == 0)
        return adhoc_page(&a);
    return NULL;
}
