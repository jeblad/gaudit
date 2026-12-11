/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-netguard: closes the local network to new connections unless the
 * computer is at a place the user knows and has opened (John, 2026-12-07;
 * "Places", AGENTS.md). Root, started only by the system, never by a user:
 *
 *   gaudit-netguard boot | sleep | wake   from the program's system units
 *   gaudit-netguard <iface> <action>      from NetworkManager's dispatcher
 *   gaudit-netguard place:add home|known open|closed
 *   gaudit-netguard place:remove <id>
 *   gaudit-netguard place:set <id> open|closed
 *                                         from the helper, on the user's
 *                                         request (with the password)
 *
 * The dispatcher's interface is ignored and the place is read from the
 * kernel (place.c), never from NetworkManager's variables; an action not on
 * the program's list is ignored without changing anything. What it decides
 * is in netguard.c; this is the glue: the root-owned list of known places,
 * the table put in place or removed with /usr/sbin/nft (a fixed argv, an
 * empty environment, the text on stdin), and the state file under
 * /run/gaudit for the companion that tells the user.
 *
 * Without the list (/etc/gaudit/places) the function is switched off and
 * nothing is done. A list that cannot be trusted (not root's, writable by
 * others, not well formed) is taken as empty, so every place is unknown and
 * the network is closed. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "conf-write.h"
#include "netguard-set.h"
#include "netguard.h"
#include "place.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LIST_DIR    "/etc/gaudit"
#define LIST_PATH   LIST_DIR "/places"
#define STATE_DIR   "/run/gaudit"
#define STATE_PATH  STATE_DIR "/netguard"
#define STATE_TMP   STATE_DIR "/netguard.tmp"
#define LOCK_PATH   STATE_DIR "/netguard.lock"
#define NFT_PATH    "/usr/sbin/nft"
#define LIST_MAX_BYTES 16384
#define NFT_TIMEOUT_S 10
#define WAKE_ASK_MS 15000   /* the link may take some seconds to come back */
#define UP_ASK_MS 3000      /* NetworkManager has just said the link is up */

/* A folder or file only root can change: root's, not writable by group or
 * others. */
static int root_only(const struct stat *st)
{
    return st->st_uid == 0 && (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* 1 the list was read (n set, possibly 0 places or -1 for one that cannot
 * be trusted), 0 there is no list (switched off). */
static int read_list(gaudit_known_place *list, int max, int *n)
{
    *n = -1;
    struct stat st;
    if (lstat(LIST_DIR, &st) != 0)
        return errno == ENOENT ? 0 : 1;
    if (!S_ISDIR(st.st_mode) || !root_only(&st))
        return 1;
    int fd = open(LIST_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : 1;
    char buf[LIST_MAX_BYTES];
    size_t used = 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && root_only(&st)
        && st.st_size <= (off_t)sizeof buf) {
        for (;;) {
            ssize_t r = read(fd, buf + used, sizeof buf - used);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            used += (size_t)r;
            if (used == sizeof buf)
                break;
        }
        if (used < sizeof buf)
            *n = gaudit_ng_list_parse(buf, used, list, max);
    }
    close(fd);
    return 1;
}

/* Whether the table was gone before this event, and whether a connection
 * was pending, by the state file the program wrote last; a file that is not
 * its own says closed and not pending. */
static int last_state(int *pending)
{
    *pending = 0;
    int fd = open(STATE_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    char buf[256] = { 0 };
    int open_now = 0, ok = 0, pend = 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && root_only(&st)
        && read(fd, buf, sizeof buf - 1) > 0
        && sscanf(buf, "(netguard (ok %d) (open %d) (pending %d)", &ok, &open_now, &pend) == 3) {
        open_now = ok == 1 && open_now == 1;
        *pending = pend == 1;
    } else {
        open_now = 0;
    }
    close(fd);
    return open_now;
}

/* Runs nft -f - with text on stdin; 0 when it exits 0 in time. */
static int run_nft(const char *text)
{
    int in[2];
    if (pipe2(in, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(in[0]);
        close(in[1]);
        return -1;
    }
    if (pid == 0) {
        if (dup2(in[0], STDIN_FILENO) < 0)
            _exit(127);
        int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (null >= 0)
            dup2(null, STDOUT_FILENO);
        char *const argv[] = { (char *)"nft", (char *)"-f", (char *)"-", NULL };
        char *const envp[] = { NULL };
        execve(NFT_PATH, argv, envp);
        _exit(127);
    }
    close(in[0]);
    size_t len = strlen(text), done = 0;
    signal(SIGPIPE, SIG_IGN);
    while (done < len) {
        ssize_t w = write(in[1], text + done, len - done);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            break;
        done += (size_t)w;
    }
    close(in[1]);

    int status = 0;
    for (int waited = 0;; waited++) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid)
            break;
        if (r < 0 && errno != EINTR)
            return -1;
        if (waited >= NFT_TIMEOUT_S * 10) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            return -1;
        }
        struct timespec ts = { 0, 100 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    return done == len && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int write_state(const char *line)
{
    int fd = open(STATE_TMP, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t len = strlen(line);
    int ok = write(fd, line, len) == (ssize_t)len;
    if (fchmod(fd, 0644) != 0)
        ok = 0;
    if (close(fd) != 0)
        ok = 0;
    if (!ok || rename(STATE_TMP, STATE_PATH) != 0) {
        unlink(STATE_TMP);
        return -1;
    }
    return 0;
}

/* Whether a place on the list set to open has the gateway and range read
 * now, reached the same way: only then is the router asked. */
static int could_open(const gaudit_place *now, const gaudit_known_place *list, int n)
{
    if (!now->found || now->gateway[0] == '\0' || strchr(now->gateway, ':') != NULL)
        return 0;
    for (int i = 0; i < n; i++)
        if (list[i].open && gaudit_place_same_way(now, &list[i])
            && strcmp(list[i].gateway, now->gateway) == 0 && strcmp(list[i].range, now->range) == 0)
            return 1;
    return 0;
}

static const char *place_word(int state)
{
    switch (state) {
    case GAUDIT_PLACE_UNKNOWN: return "unknown";
    case GAUDIT_PLACE_KNOWN: return "known";
    case GAUDIT_PLACE_LOOKALIKE: return "lookalike";
    default: return "unsure";
    }
}

static const char *mac_word(int source)
{
    switch (source) {
    case GAUDIT_MAC_NEIGHBOR: return "neighbor table";
    case GAUDIT_MAC_FROM_ADDRESS: return "router's address";
    case GAUDIT_MAC_ASKED: return "asked";
    default: return "none";
    }
}

static int usage(void)
{
    fputs("usage: gaudit-netguard boot | sleep | wake | <interface> <action>\n"
          "       gaudit-netguard place:add home|known open|closed\n"
          "       gaudit-netguard place:remove <id> | place:set <id> open|closed\n", stderr);
    return 2;
}

/* Puts the table in place or takes it away as the place read now says, and
 * writes the state file. lock is held. 1 when it went as decided. */
static int evaluate(int event, const gaudit_known_place *list, int n)
{
    gaudit_place now;
    if (gaudit_place_read("", &now) != 0)
        memset(&now, 0, sizeof now);
    /* At up and at a wake, the router is asked anew, and its answer is the
     * MAC in the identity: the neighbor table may still hold the network the
     * computer fell asleep on, or nothing at all right after the link came
     * back (seen on a real machine: up closed with the router's entry not
     * yet there). Asked only where a place on the list set to open has this
     * gateway and range, so at a place that could not open nothing is
     * sent. No answer keeps what the kernel has at up, and closes at a wake. */
    int pending = 0;
    int was_open = last_state(&pending);
    int as = gaudit_ng_effective_event(event, pending);
    int fresh = 0;
    if ((as == GAUDIT_NG_EV_UP || as == GAUDIT_NG_EV_WAKE || as == GAUDIT_NG_EV_CHECK)
        && could_open(&now, list, n)) {
        char mac[GAUDIT_PLACE_MAC_MAX];
        int timeout = event == GAUDIT_NG_EV_WAKE ? WAKE_ASK_MS : UP_ASK_MS;
        if (gaudit_ng_router_mac(now.iface, now.gateway, mac, timeout) == 1) {
            memcpy(now.mac, mac, sizeof now.mac);
            now.mac_source = GAUDIT_MAC_ASKED;
            fresh = 1;
        }
    }
    gaudit_ng_decision d = gaudit_ng_decide(as, &now, list, n, was_open, fresh);
    int pending_now = gaudit_ng_pending_after(event, pending, &d);

    int ok;
    if (d.open) {
        ok = run_nft(gaudit_ng_open_text()) == 0;
    } else {
        char names[8][GAUDIT_PLACE_IFACE_MAX];
        const char *extra[8];
        int n_extra = gaudit_ng_physical_extra("", names, 8);
        for (int i = 0; i < n_extra; i++)
            extra[i] = names[i];
        char text[4096];
        ok = gaudit_ng_close_text(extra, n_extra, text, sizeof text) > 0 && run_nft(text) == 0;
    }

    /* The id of the place on the list, for the page: known or a lookalike. */
    const char *id = d.match.index >= 0 && d.match.index < n
                     && (d.match.state == GAUDIT_PLACE_KNOWN || d.match.state == GAUDIT_PLACE_LOOKALIKE)
                     ? list[d.match.index].id : "";
    char line[320];
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (gaudit_ng_state_format(&d, ok, pending_now, event, id, (long long)ts.tv_sec, line,
                               sizeof line) < 0
        || write_state(line) != 0)
        ok = 0;
    fprintf(stderr, "gaudit-netguard: %s: %s (place %s, router MAC from %s%s)%s\n",
            gaudit_ng_event_name(event), d.open ? "open" : "closed",
            place_word(d.match.state), mac_word(now.mac_source),
            pending_now ? ", waiting for the place" : "",
            ok ? "" : " (FAILED to apply)");
    return ok;
}

/* --- Changing the list, on the user's request --------------------------- */

static const gaudit_conf_env system_env = { .root = "/", .register_dir = "var/lib/gaudit", .owner = 0 };

/* Both lists, through the register: they change only while they are as
 * the program last wrote them. */
static gaudit_conf_result write_lists(const gaudit_known_place *list, int n)
{
    static char full[LIST_MAX_BYTES], pub[LIST_MAX_BYTES];
    size_t fl = 0, pl = 0;
    for (int i = 0; i < n; i++) {
        if (gaudit_known_place_format(&list[i], full + fl, sizeof full - fl) != 0)
            return GAUDIT_CONF_ERROR;
        fl += strlen(full + fl);
        if (gaudit_public_place_format(&list[i], pub + pl, sizeof pub - pl) != 0)
            return GAUDIT_CONF_ERROR;
        pl += strlen(pub + pl);
    }
    gaudit_conf_plan fp = {
        .path = GAUDIT_NG_LIST_PATH, .template_id = GAUDIT_NG_LIST_TEMPLATE, .values = "list",
        .content = full, .len = fl, .mode = 0600,
    };
    gaudit_conf_result r = gaudit_conf_write(&system_env, &fp);
    if (r != GAUDIT_CONF_WRITTEN && r != GAUDIT_CONF_UNCHANGED)
        return r;
    gaudit_conf_plan pp = {
        .path = GAUDIT_NG_PUBLIC_PATH, .template_id = GAUDIT_NG_LIST_TEMPLATE, .values = "public",
        .content = pub, .len = pl, .mode = 0644,
    };
    gaudit_conf_result q = gaudit_conf_write(&system_env, &pp);
    if (q != GAUDIT_CONF_WRITTEN && q != GAUDIT_CONF_UNCHANGED)
        return q;
    return r == GAUDIT_CONF_WRITTEN || q == GAUDIT_CONF_WRITTEN ? GAUDIT_CONF_WRITTEN
                                                                : GAUDIT_CONF_UNCHANGED;
}

static int find_id(const gaudit_known_place *list, int n, const char *id)
{
    for (int i = 0; i < n; i++)
        if (strcmp(list[i].id, id) == 0)
            return i;
    return -1;
}

/* A new id: random, never one on the list already. */
static int new_id(const gaudit_known_place *list, int n, char id[GAUDIT_PLACE_ID_MAX])
{
    for (int tries = 0; tries < 8; tries++) {
        unsigned char b[4];
        if (getrandom(b, sizeof b, 0) != (ssize_t)sizeof b)
            return -1;
        snprintf(id, GAUDIT_PLACE_ID_MAX, "%02x%02x%02x%02x", b[0], b[1], b[2], b[3]);
        if (find_id(list, n, id) < 0)
            return 0;
    }
    return -1;
}

/* The place the computer is at now, its router asked anew: only a whole
 * identity with a fresh answer is taken onto the list. A wireless network's
 * name is part of it. */
static int place_now(gaudit_known_place *k, gaudit_place *as)
{
    gaudit_place now;
    if (gaudit_place_read("", &now) != 0 || !now.found || now.range[0] == '\0'
        || now.gateway[0] == '\0' || strchr(now.gateway, ':') != NULL
        || (now.medium == GAUDIT_MEDIUM_WIRELESS && now.ssid[0] == '\0'))
        return -1;
    char mac[GAUDIT_PLACE_MAC_MAX];
    if (gaudit_ng_router_mac(now.iface, now.gateway, mac, UP_ASK_MS) != 1)
        return -1;
    memset(k, 0, sizeof *k);
    k->medium = now.medium;
    memcpy(k->gateway, now.gateway, sizeof k->gateway);
    memcpy(k->mac, mac, sizeof k->mac);
    memcpy(k->range, now.range, sizeof k->range);
    memcpy(k->ssid, now.ssid, sizeof k->ssid);
    *as = now;
    return 0;
}

/* The list changed as asked; the result is conf-write's. */
static gaudit_conf_result change_list(int argc, char **argv, gaudit_known_place *list, int *n)
{
    const char *op = argv[1];
    if (strcmp(op, "place:add") == 0) {
        if (argc != 4 || (strcmp(argv[2], "home") != 0 && strcmp(argv[2], "known") != 0)
            || (strcmp(argv[3], "open") != 0 && strcmp(argv[3], "closed") != 0))
            return GAUDIT_CONF_ERROR;
        int home = strcmp(argv[2], "home") == 0, open_it = strcmp(argv[3], "open") == 0;
        gaudit_known_place k;
        gaudit_place now;
        if (place_now(&k, &now) != 0)
            return GAUDIT_CONF_PRECONDITION;   /* not a whole place, or the router did not answer */
        int at = -1;
        for (int i = 0; i < *n; i++)
            /* One added when the name could not be read (before 2026-12-11)
             * gets it now, rather than a second entry beside it. */
            if ((gaudit_place_same_way(&now, &list[i])
                 || (now.medium == GAUDIT_MEDIUM_WIRELESS && list[i].medium == now.medium
                     && list[i].ssid[0] == '\0'))
                && strcmp(list[i].mac, k.mac) == 0 && strcmp(list[i].gateway, k.gateway) == 0
                && strcmp(list[i].range, k.range) == 0)
                if (at < 0 || list[i].ssid[0] != '\0')
                    at = i;
        if (at < 0) {
            if (*n >= GAUDIT_PLACE_LIST_MAX || new_id(list, *n, k.id) != 0)
                return GAUDIT_CONF_ERROR;
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            k.added = (long long)ts.tv_sec;
            at = (*n)++;
            list[at] = k;
        }
        memcpy(list[at].ssid, k.ssid, sizeof list[at].ssid);
        list[at].open = open_it;
        list[at].home = home;
        if (home)   /* one home */
            for (int i = 0; i < *n; i++)
                if (i != at)
                    list[i].home = 0;
        return write_lists(list, *n);
    }
    if (strcmp(op, "place:remove") == 0) {
        if (argc != 3 || !gaudit_place_id_plain(argv[2]))
            return GAUDIT_CONF_ERROR;
        int at = find_id(list, *n, argv[2]);
        if (at < 0)
            return GAUDIT_CONF_NOT_THERE;
        memmove(&list[at], &list[at + 1], (size_t)(*n - at - 1) * sizeof list[0]);
        (*n)--;
        gaudit_conf_result r = write_lists(list, *n);
        return r == GAUDIT_CONF_WRITTEN ? GAUDIT_CONF_REMOVED : r;
    }
    if (strcmp(op, "place:set") == 0) {
        if (argc != 4 || !gaudit_place_id_plain(argv[2])
            || (strcmp(argv[3], "open") != 0 && strcmp(argv[3], "closed") != 0))
            return GAUDIT_CONF_ERROR;
        int at = find_id(list, *n, argv[2]);
        if (at < 0)
            return GAUDIT_CONF_NOT_THERE;
        list[at].open = strcmp(argv[3], "open") == 0;
        return write_lists(list, *n);
    }
    return GAUDIT_CONF_ERROR;
}

/* What a change of the list exits with, so the helper can say it:
 * PLACE_EXIT_BASE plus conf-write's result. */
#define PLACE_EXIT_BASE 10

int main(int argc, char **argv)
{
    int place_op = argc >= 2 && strncmp(argv[1], "place:", 6) == 0;
    int event = -1;
    if (!place_op) {
        const char *action;
        if (argc == 2)
            action = argv[1];
        else if (argc == 3)
            action = argv[2];
        else
            return usage();
        event = gaudit_ng_event_parse(action);
        int from_units = event == GAUDIT_NG_EV_BOOT || event == GAUDIT_NG_EV_SLEEP
                         || event == GAUDIT_NG_EV_WAKE;
        if (event == GAUDIT_NG_EV_CHECK)
            return usage();   /* the program's own, after a change of the list */
        if (argc == 2 && !from_units)
            return usage();
        if (argc == 3 && from_units)
            return usage();
        if (event < 0)
            return 0;   /* hostname, vpn-up, reapply ...: nothing to do */
    }

    if (getuid() != 0 || geteuid() != 0) {
        fputs("gaudit-netguard: must run as root\n", stderr);
        return 2;
    }
    if (clearenv() != 0)
        return 1;
    umask(022);
    if (chdir("/") != 0)
        return 1;
    if (syscall(SYS_close_range, 3U, ~0U, 0) != 0)
        return 1;

    static gaudit_known_place list[GAUDIT_PLACE_LIST_MAX];
    int n = -1;
    if (!read_list(list, GAUDIT_PLACE_LIST_MAX, &n))
        return place_op ? PLACE_EXIT_BASE + GAUDIT_CONF_PRECONDITION : 0;   /* switched off */
    if (n < 0) {
        fputs("gaudit-netguard: the list of places cannot be trusted; every place is unknown\n",
              stderr);
        if (place_op)
            return PLACE_EXIT_BASE + GAUDIT_CONF_EDITED;   /* never written over */
        n = 0;
    }

    struct stat st;
    if (mkdir(STATE_DIR, 0755) != 0 && errno != EEXIST)
        return 1;
    if (lstat(STATE_DIR, &st) != 0 || !S_ISDIR(st.st_mode) || !root_only(&st))
        return 1;
    int lock = open(LOCK_PATH, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX) != 0)
        return 1;

    if (place_op) {
        /* Read again under the lock: another event may have run meanwhile. */
        if (!read_list(list, GAUDIT_PLACE_LIST_MAX, &n) || n < 0) {
            close(lock);
            return PLACE_EXIT_BASE + GAUDIT_CONF_EDITED;
        }
        gaudit_conf_result r = change_list(argc, argv, list, &n);
        fprintf(stderr, "gaudit-netguard: %s: %s\n", argv[1], gaudit_conf_result_name(r));
        /* What the list now says, the network follows at once; a change
         * that did not go through changes nothing. */
        if (r == GAUDIT_CONF_WRITTEN || r == GAUDIT_CONF_REMOVED)
            (void)evaluate(GAUDIT_NG_EV_CHECK, list, n);
        close(lock);
        return PLACE_EXIT_BASE + (int)r;
    }

    int ok = evaluate(event, list, n);
    close(lock);
    return ok ? 0 : 1;
}
