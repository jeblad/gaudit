/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-snap-probe: collector for the Snap status on Home.
 *
 * Asks snapd's REST API on /run/snapd.socket (readable without privileges,
 * local only) and prints one S-expression on stdout:
 *
 *   (snap (running N) (snaps N) (devmode N) (classic N) (held N)
 *         (last-refresh EPOCH) (refresh-hold EPOCH))
 *
 *   running        1 if snapd answered, else 0 (then the rest is 0)
 *   snaps          installed snaps
 *   devmode        snaps in developer mode: sandbox violations only logged
 *   classic        snaps with classic confinement: no sandbox, by design
 *   held           snaps the user has held back from refreshes
 *   last-refresh   time of the last automatic refresh, 0 if unknown
 *   refresh-hold   automatic refreshes held system-wide until then, 0 if not
 *
 * With "apps" it prints the Snap plugin's lines instead (snap-lines.h):
 * each snap, its connections whose interface the plugin speaks of
 * (snap-ifaces.h), and what no installed snap uses; or only
 * (sn-state (status "not-running")) when snapd does not answer.
 *
 * This is the only part of gAudit linked against json-glib; exit status
 * 127 (the dynamic loader failing) means a library is missing. Any other
 * failure exits with 1 and prints nothing. */
#include <gio/gio.h>
#include <gio/gunixsocketaddress.h>
#include <json-glib/json-glib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "snap-ifaces.h"
#include "snap-lines.h"

#define SOCKET_PATH  "/run/snapd.socket"
#define MAX_RESPONSE (8 * 1024 * 1024)

/* One HTTP/1.0 GET over the socket; the server closes the connection after
 * the response. Returns the body, or NULL. */
static char *http_get(const char *path)
{
    g_autoptr(GSocketClient) client = g_socket_client_new();
    g_socket_client_set_timeout(client, 3);
    g_autoptr(GSocketAddress) address = g_unix_socket_address_new(SOCKET_PATH);
    g_autoptr(GSocketConnection) conn =
        g_socket_client_connect(client, G_SOCKET_CONNECTABLE(address), NULL, NULL);
    if (conn == NULL)
        return NULL;

    g_autofree char *request = g_strdup_printf("GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n", path);
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
    if (!g_output_stream_write_all(out, request, strlen(request), NULL, NULL, NULL))
        return NULL;

    GInputStream *in = g_io_stream_get_input_stream(G_IO_STREAM(conn));
    g_autoptr(GByteArray) response = g_byte_array_new();
    guint8 chunk[16384];
    for (;;) {
        gssize n = g_input_stream_read(in, chunk, sizeof chunk, NULL, NULL);
        if (n < 0)
            return NULL;
        if (n == 0)
            break;
        if (response->len + (gsize)n > MAX_RESPONSE)
            return NULL;
        g_byte_array_append(response, chunk, (guint)n);
    }
    g_byte_array_append(response, (const guint8 *)"", 1);

    const char *text = (const char *)response->data;
    if (strncmp(text, "HTTP/1.", 7) != 0 || strncmp(text + 8, " 200 ", 5) != 0)
        return NULL;
    const char *body = strstr(text, "\r\n\r\n");
    return body != NULL ? g_strdup(body + 4) : NULL;
}

/* The "result" member of snapd's response envelope, or NULL. */
static JsonNode *result_of(JsonParser *parser, const char *body)
{
    if (body == NULL || !json_parser_load_from_data(parser, body, -1, NULL))
        return NULL;
    JsonNode *root = json_parser_get_root(parser);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root))
        return NULL;
    JsonObject *obj = json_node_get_object(root);
    return json_object_has_member(obj, "result") ? json_object_get_member(obj, "result") : NULL;
}

/* RFC 3339 time to seconds since epoch; 0 if absent or unparsable. */
static gint64 epoch_of(JsonObject *obj, const char *member)
{
    if (obj == NULL || !json_object_has_member(obj, member))
        return 0;
    const char *text = json_object_get_string_member(obj, member);
    if (text == NULL)
        return 0;
    g_autoptr(GDateTime) dt = g_date_time_new_from_iso8601(text, NULL);
    gint64 t = dt != NULL ? g_date_time_to_unix(dt) : 0;
    return t > 0 ? t : 0;
}

/* --- "apps": the plugin's lines (John, 2026-11-22) ------------------------- */

static const char *str_of(JsonObject *o, const char *member)
{
    JsonNode *n = o != NULL && json_object_has_member(o, member) ? json_object_get_member(o, member) : NULL;
    return n != NULL && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_STRING
               ? json_node_get_string(n) : NULL;
}

static JsonObject *obj_of(JsonObject *o, const char *member)
{
    JsonNode *n = o != NULL && json_object_has_member(o, member) ? json_object_get_member(o, member) : NULL;
    return n != NULL && JSON_NODE_HOLDS_OBJECT(n) ? json_node_get_object(n) : NULL;
}

static JsonArray *arr_of(JsonObject *o, const char *member)
{
    JsonNode *n = o != NULL && json_object_has_member(o, member) ? json_object_get_member(o, member) : NULL;
    return n != NULL && JSON_NODE_HOLDS_ARRAY(n) ? json_node_get_array(n) : NULL;
}

/* Printable, short, for plain text. */
static void plain_text(const char *in, char *out, size_t len)
{
    size_t n = 0;
    for (const unsigned char *c = (const unsigned char *)(in != NULL ? in : ""); *c != '\0' && n + 1 < len; c++)
        out[n++] = *c < 0x20 || *c == 0x7f ? ' ' : (char)*c;
    out[n] = '\0';
}

static int apps_mode(void)
{
    g_autofree char *snaps_body = http_get("/v2/snaps");
    if (snaps_body == NULL) {
        char buf[64];
        if (gaudit_sn_format_state("not-running", buf, sizeof buf) != 0)
            return 1;
        fputs(buf, stdout);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    g_autoptr(JsonParser) snaps_parser = json_parser_new();
    JsonNode *snaps = result_of(snaps_parser, snaps_body);
    g_autofree char *conn_body = http_get("/v2/connections?select=all");
    g_autoptr(JsonParser) conn_parser = json_parser_new();
    JsonNode *conns = result_of(conn_parser, conn_body);
    if (snaps == NULL || !JSON_NODE_HOLDS_ARRAY(snaps) || conns == NULL || !JSON_NODE_HOLDS_OBJECT(conns))
        return 1;
    JsonArray *list = json_node_get_array(snaps);
    JsonObject *co = json_node_get_object(conns);
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    unsigned shown = 0, total = 0;
    int more = 0;
    char buf[1024];
    /* The bases in use: a snap without one uses "core". */
    g_autoptr(GHashTable) bases_used = g_hash_table_new(g_str_hash, g_str_equal);
    for (guint i = 0; i < json_array_get_length(list); i++) {
        JsonNode *node = json_array_get_element(list, i);
        if (!JSON_NODE_HOLDS_OBJECT(node))
            continue;
        JsonObject *sn = json_node_get_object(node);
        const char *type = str_of(sn, "type"), *base = str_of(sn, "base");
        if (g_strcmp0(type, "app") == 0 || g_strcmp0(type, "gadget") == 0 || g_strcmp0(type, "kernel") == 0)
            g_hash_table_add(bases_used, (gpointer)(base != NULL ? base : "core"));
    }
    for (guint i = 0; i < json_array_get_length(list); i++) {
        JsonNode *node = json_array_get_element(list, i);
        if (!JSON_NODE_HOLDS_OBJECT(node))
            continue;
        JsonObject *sn = json_node_get_object(node);
        total++;
        gaudit_sn_app a = { 0 };
        snprintf(a.name, sizeof a.name, "%s", str_of(sn, "name") != NULL ? str_of(sn, "name") : "");
        plain_text(str_of(sn, "title") != NULL ? str_of(sn, "title") : a.name, a.title, sizeof a.title);
        snprintf(a.type, sizeof a.type, "%s", str_of(sn, "type") != NULL ? str_of(sn, "type") : "");
        JsonObject *pub = obj_of(sn, "publisher");
        plain_text(str_of(pub, "display-name") != NULL ? str_of(pub, "display-name") : str_of(pub, "username"),
                   a.publisher, sizeof a.publisher);
        const char *validation = str_of(pub, "validation");
        a.verified = validation == NULL ? 2
                   : strcmp(validation, "verified") == 0 || strcmp(validation, "starred") == 0 ? 1 : 0;
        const char *confinement = str_of(sn, "confinement");
        gboolean devmode = json_object_has_member(sn, "devmode") && json_object_get_boolean_member(sn, "devmode");
        snprintf(a.confinement, sizeof a.confinement, "%s",
                 devmode ? "devmode" : confinement != NULL ? confinement : "strict");
        const char *revision = str_of(sn, "revision");
        a.local = revision != NULL && revision[0] == 'x';
        /* Held "forever" is 290 years in snapd; anything past a hundred is without end. */
        gint64 hold = epoch_of(sn, "hold");
        a.held = hold == 0 ? 0 : hold > now + 100LL * 365 * 86400 ? 2 : 1;
        snprintf(a.base, sizeof a.base, "%s", str_of(sn, "base") != NULL ? str_of(sn, "base") : "");
        a.inhibit = epoch_of(obj_of(sn, "refresh-inhibit"), "proceed-time");
        if (shown >= GAUDIT_SN_APPS_MAX) {
            more = 1;
            continue;
        }
        if (gaudit_sn_format_app(&a, buf, sizeof buf) == 0) {
            fputs(buf, stdout);
            shown++;
        }
        /* A base no snap uses. */
        if (strcmp(a.type, "base") == 0 && !g_hash_table_contains(bases_used, a.name)) {
            gaudit_sn_left l = { 0 };
            snprintf(l.name, sizeof l.name, "%s", a.name);
            snprintf(l.kind, sizeof l.kind, "base");
            if (gaudit_sn_format_left(&l, buf, sizeof buf) == 0)
                fputs(buf, stdout);
        }
    }
    /* The connections the plugin speaks of, the plug side. */
    JsonArray *est = arr_of(co, "established");
    unsigned n_conns = 0;
    for (guint i = 0; est != NULL && i < json_array_get_length(est); i++) {
        JsonNode *node = json_array_get_element(est, i);
        if (!JSON_NODE_HOLDS_OBJECT(node))
            continue;
        JsonObject *c = json_node_get_object(node);
        const char *iface = str_of(c, "interface");
        JsonObject *plug = obj_of(c, "plug");
        JsonArray *writes = arr_of(obj_of(c, "plug-attrs"), "write");
        int write = gaudit_sn_iface_has_write(iface) && writes != NULL && json_array_get_length(writes) > 0;
        if (gaudit_sn_iface_kind_of(iface, write) == GAUDIT_SN_IFACE_NONE)
            continue;
        gaudit_sn_conn cn = { .manual = json_object_has_member(c, "manual") && json_object_get_boolean_member(c, "manual"),
                              .write = write };
        snprintf(cn.snap, sizeof cn.snap, "%s", str_of(plug, "snap") != NULL ? str_of(plug, "snap") : "");
        snprintf(cn.plug, sizeof cn.plug, "%s", str_of(plug, "plug") != NULL ? str_of(plug, "plug") : "");
        snprintf(cn.iface, sizeof cn.iface, "%s", iface);
        if (n_conns >= GAUDIT_SN_CONNS_MAX) {
            more = 1;
            break;
        }
        if (gaudit_sn_format_conn(&cn, buf, sizeof buf) == 0) {
            fputs(buf, stdout);
            n_conns++;
        }
    }
    /* A content snap with no programs of its own whose content slots no
     * snap is connected to. */
    g_autoptr(GHashTable) content_used = g_hash_table_new(g_str_hash, g_str_equal);
    g_autoptr(GHashTable) content_has = g_hash_table_new(g_str_hash, g_str_equal);
    JsonArray *slots = arr_of(co, "slots");
    for (guint i = 0; slots != NULL && i < json_array_get_length(slots); i++) {
        JsonNode *node = json_array_get_element(slots, i);
        if (!JSON_NODE_HOLDS_OBJECT(node))
            continue;
        JsonObject *sl = json_node_get_object(node);
        const char *snap = str_of(sl, "snap");
        if (snap == NULL || g_strcmp0(str_of(sl, "interface"), "content") != 0)
            continue;
        g_hash_table_add(content_has, (gpointer)snap);
        JsonArray *to = arr_of(sl, "connections");
        if (to != NULL && json_array_get_length(to) > 0)
            g_hash_table_add(content_used, (gpointer)snap);
    }
    unsigned n_left = 0;
    for (guint i = 0; i < json_array_get_length(list) && n_left < GAUDIT_SN_LEFT_MAX; i++) {
        JsonNode *node = json_array_get_element(list, i);
        if (!JSON_NODE_HOLDS_OBJECT(node))
            continue;
        JsonObject *sn = json_node_get_object(node);
        const char *name = str_of(sn, "name");
        JsonArray *apps = arr_of(sn, "apps");
        if (name == NULL || !g_hash_table_contains(content_has, name) || g_hash_table_contains(content_used, name)
            || (apps != NULL && json_array_get_length(apps) > 0))
            continue;
        gaudit_sn_left l = { 0 };
        snprintf(l.name, sizeof l.name, "%s", name);
        snprintf(l.kind, sizeof l.kind, "content");
        if (gaudit_sn_format_left(&l, buf, sizeof buf) == 0) {
            fputs(buf, stdout);
            n_left++;
        }
    }
    gaudit_sn_end e = { .snaps = total, .more = more };
    if (gaudit_sn_format_end(&e, buf, sizeof buf) != 0 || fputs(buf, stdout) < 0)
        return 1;
    return fflush(stdout) == 0 ? 0 : 1;
}

int main(int argc, char *argv[])
{
    if (argc == 2 && strcmp(argv[1], "apps") == 0)
        return apps_mode();
    if (argc > 1)
        return 1;
    g_autofree char *info_body = http_get("/v2/system-info");
    if (info_body == NULL) {
        /* No answer: snapd is not running (or not reachable). */
        printf("(snap (running 0) (snaps 0) (devmode 0) (classic 0) (held 0)"
               " (last-refresh 0) (refresh-hold 0))\n");
        return fflush(stdout) == 0 ? 0 : 1;
    }

    g_autoptr(JsonParser) info_parser = json_parser_new();
    JsonNode *info = result_of(info_parser, info_body);
    if (info == NULL || !JSON_NODE_HOLDS_OBJECT(info))
        return 1;
    JsonObject *info_obj = json_node_get_object(info);
    JsonObject *refresh = json_object_has_member(info_obj, "refresh")
        ? json_object_get_object_member(info_obj, "refresh") : NULL;
    gint64 last_refresh = epoch_of(refresh, "last");
    gint64 refresh_hold = epoch_of(refresh, "hold");

    g_autofree char *snaps_body = http_get("/v2/snaps");
    g_autoptr(JsonParser) snaps_parser = json_parser_new();
    JsonNode *snaps = result_of(snaps_parser, snaps_body);
    if (snaps == NULL || !JSON_NODE_HOLDS_ARRAY(snaps))
        return 1;

    unsigned n_snaps = 0, devmode = 0, classic = 0, held = 0;
    JsonArray *list = json_node_get_array(snaps);
    for (guint i = 0; i < json_array_get_length(list); i++) {
        JsonNode *node = json_array_get_element(list, i);
        if (!JSON_NODE_HOLDS_OBJECT(node))
            continue;
        JsonObject *snap = json_node_get_object(node);  /* top-level fields only */
        n_snaps++;
        const char *confinement = json_object_has_member(snap, "confinement")
            ? json_object_get_string_member(snap, "confinement") : NULL;
        gboolean is_devmode = json_object_has_member(snap, "devmode")
            && json_object_get_boolean_member(snap, "devmode");
        if (is_devmode || g_strcmp0(confinement, "devmode") == 0)
            devmode++;
        else if (g_strcmp0(confinement, "classic") == 0)
            classic++;
        if (json_object_has_member(snap, "hold"))
            held++;
    }

    printf("(snap (running 1) (snaps %u) (devmode %u) (classic %u) (held %u)"
           " (last-refresh %" G_GINT64_FORMAT ") (refresh-hold %" G_GINT64_FORMAT "))\n",
           n_snaps, devmode, classic, held, last_refresh, refresh_hold);
    return fflush(stdout) == 0 ? 0 : 1;
}
