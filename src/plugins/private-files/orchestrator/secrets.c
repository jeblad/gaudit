/* SPDX-License-Identifier: GPL-3.0-only */
/* "gaudit-orchestrator secrets quick|normal|thorough": the plugin's
 * collection, as the user. Every level checks the known locations first,
 * then searches the whole home folder, going on into local filesystems
 * mounted inside it:
 *   quick     by name only, nothing read, so a key left where it should
 *             not be is found by its usual name (id_rsa) for every account;
 *   normal    and the start of files read, to recognize a key whatever it
 *             is called;
 *   thorough  and caches, and the network and FUSE folders mounted inside
 *             the home folder, each searched as an area of its own, by name
 *             only, since reading a file there fetches it from the server.
 * A folder on a removable disk is never searched. A path is reported once,
 * and a deeper level finds everything a shallower one does. Reports path,
 * reason, mode and reach, never any content. Those others can reach come
 * first, so they are always among the findings sent. */
#include "config.h"

#include "secrets-mode.h"

#include "private-files.h"
#include "secret-scan.h"
#include "secrets.h"
#include "probe-quote.h"
#include "pf-schedule.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

/* Findings kept for sorting; beyond this they are counted only. */
#define MAX_KEPT 4096

typedef struct {
    const struct passwd *me;
    int own_gid_private;          /* the user's primary group is their own private group */
    char home[4096];
    unsigned area;                /* the area being searched */
    gaudit_secret_finding *kept;
    unsigned n_kept;
    gaudit_secrets_summary sum;
    gaudit_own_summary own;       /* the findings of the user's list, counted apart */
} scan_state;

/* The user's own list, as given (look-for.h), and how many of its findings
 * the report lists. */
static const char *const *look_for;
static size_t n_look_for;
static unsigned show_up_to = GAUDIT_SECRETS_SHOW_UP_TO_DEFAULT;

void gaudit_private_files_set_look_for(const char *const *entries, size_t n, unsigned up_to)
{
    look_for = n > 0 ? entries : NULL;
    n_look_for = entries != NULL ? (n < GAUDIT_SECRETS_MAX_ENTRIES ? n : GAUDIT_SECRETS_MAX_ENTRIES) : 0;
    show_up_to = up_to <= GAUDIT_SECRETS_SHOW_UP_TO_MAX ? up_to : GAUDIT_SECRETS_SHOW_UP_TO_MAX;
}

/* The user's own private group: same name as the user and their primary
 * group, with no other members (as Ubuntu creates them). */
static int own_private_group(const struct passwd *me)
{
    struct group *gr = getgrgid(me->pw_gid);
    if (gr == NULL || strcmp(gr->gr_name, me->pw_name) != 0)
        return 0;
    for (char **m = gr->gr_mem; *m != NULL; m++)
        if (strcmp(*m, me->pw_name) != 0)
            return 0;
    return 1;
}

/* Whether text goes through the protocol unchanged (no byte replaced). */
static int sent_as_is(const char *text)
{
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++)
        if (*p < 0x20 || *p == 0x7f)
            return 0;
    return 1;
}

/* Counts a finding and keeps it for sending; one of the user's list (own:
 * 1 + its entry) counted apart. */
static void add(scan_state *st, const char *rel, const char *reason, unsigned mode,
                gaudit_secret_reach reach, int owned, int own)
{
    unsigned *count = own > 0 ? &st->own.count : &st->sum.count;
    unsigned *others = own > 0 ? &st->own.others : &st->sum.others;
    unsigned *groups = own > 0 ? &st->own.groups : &st->sum.groups;
    (*count)++;
    if (reach == GAUDIT_SECRET_OTHERS)
        (*others)++;
    else if (reach == GAUDIT_SECRET_GROUP)
        (*groups)++;
    if (st->n_kept >= MAX_KEPT)
        return;
    gaudit_secret_finding *f = &st->kept[st->n_kept];
    memset(f, 0, sizeof *f);
    /* Too long to send: counted, not listed. */
    if (snprintf(f->path, sizeof f->path, "%s", rel[0] != '\0' ? rel : ".") >= (int)sizeof f->path
        || snprintf(f->reason, sizeof f->reason, "%s", reason) >= (int)sizeof f->reason)
        return;
    f->area = st->area;
    f->mode = mode & 07777;
    f->reach = reach;
    f->owned = owned;
    f->exact = sent_as_is(rel);
    f->own = own;
    st->n_kept++;
}

/* Whether rel was reported already (by the known locations). */
static int already(const scan_state *st, const char *rel)
{
    for (unsigned i = 0; i < st->n_kept; i++)
        if (st->kept[i].area == st->area && strcmp(st->kept[i].path, rel) == 0)
            return 1;
    return 0;
}

/* A problem in a known location: the same rules as Home's count. */
static void on_known(const char *rel, gaudit_private_rule rule, void *ctx)
{
    scan_state *st = ctx;
    static const char *const reasons[] = {
        [GAUDIT_PRIVATE_HOME_WRITABLE] = "home-writable",
        [GAUDIT_PRIVATE_TOOL_MODE] = "tool-mode",
        [GAUDIT_PRIVATE_REACH] = "known-secret",
    };
    char path[8192];
    struct stat sb;
    unsigned mode = 0;
    int owned = 0;
    if (snprintf(path, sizeof path, "%s/%s", st->home, rel) < (int)sizeof path && stat(path, &sb) == 0) {
        mode = (unsigned)(sb.st_mode & 07777);
        owned = sb.st_uid == st->me->pw_uid;
    }
    /* Others' bits open: every account; otherwise a group (simplified
     * where the folders on the way differ, as Home's rule is). */
    gaudit_secret_reach reach = (mode & 0007) != 0 || !owned ? GAUDIT_SECRET_OTHERS : GAUDIT_SECRET_GROUP;
    add(st, rel, reasons[rule], mode, reach, owned, 0);
}

static void on_hit(const gaudit_secret_hit *hit, void *ctx)
{
    scan_state *st = ctx;
    const char *rel = hit->rel;
    if (already(st, rel))
        return;  /* the known locations, or the search before, have judged it */
    gaudit_secret_reach reach = GAUDIT_SECRET_OWNER;
    if (hit->reach == GAUDIT_REACH_OTHERS)
        reach = GAUDIT_SECRET_OTHERS;
    else if (hit->reach == GAUDIT_REACH_GROUP)
        reach = st->own_gid_private && hit->gid == st->me->pw_gid ? GAUDIT_SECRET_OWN_GROUP
                                                                  : GAUDIT_SECRET_GROUP;
    add(st, rel, hit->reason, (unsigned)hit->mode, reach, hit->owned, hit->own);
}

/* The user's list's apart, after the others; wider reach first; then by
 * path, so the order is stable. */
static int by_reach(const void *a, const void *b)
{
    const gaudit_secret_finding *x = a, *y = b;
    if ((x->own > 0) != (y->own > 0))
        return (x->own > 0) - (y->own > 0);
    if (x->reach != y->reach)
        return (int)y->reach - (int)x->reach;
    return strcmp(x->path, y->path);
}

static int emit_area(FILE *out, unsigned index, const char *path, gaudit_area_status status)
{
    gaudit_secret_area a = { .index = index, .status = status, .exact = sent_as_is(path) };
    if (snprintf(a.path, sizeof a.path, "%s", path) >= (int)sizeof a.path) {
        /* Named cut short (only an unreadable one, or a very long home). */
        a.path[sizeof a.path - 2] = '/';
        a.path[sizeof a.path - 1] = '\0';
        a.exact = 0;
    }
    a.remote = status == GAUDIT_AREA_SEARCHED && gaudit_secret_fs_slow(path);
    char line[1200];
    return gaudit_secrets_format_area(&a, line, sizeof line) == 0 && fputs(line, out) != EOF ? 0 : -1;
}

/* Progress: "(progress (count N) (where "..."))", entries looked at so
 * far and the folder being searched ("~" for the home folder), about
 * every second, so the GUI can show the search is alive and where it
 * is slow. Not part of the collection. */
typedef struct {
    FILE *out;
    unsigned long done;      /* entries in the areas finished */
    struct timespec last_time;
    char root[300];          /* the area's root as shown: "~" or a path */
    char last[PATH_MAX];     /* the folder at the last report, under root */
} progress_state;

/* A new area: its root, shown as it is reported. */
static void progress_where(progress_state *p, const char *root)
{
    snprintf(p->root, sizeof p->root, "%s", root);
    p->last[0] = '\0';
}

/* The stem two reports share: the longest run of whole folder names that
 * the folder now and the folder two seconds ago have in common. A search
 * that stays in one tree narrows to it; one moving quickly shows a higher
 * level. Roughly where it is, not exactly. */
static void common_stem(char *last, const char *now)
{
    size_t i = 0, cut = 0;
    while (last[i] != '\0' && last[i] == now[i]) {
        i++;
        if (last[i] == '/' || last[i] == '\0')
            cut = (now[i] == '/' || now[i] == '\0') ? i : cut;
    }
    last[cut] = '\0';
}

/* After an area's search: how it went. */
static int emit_stats(FILE *out, unsigned index, const gaudit_secret_stats *s,
                      const struct timespec *start)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    gaudit_secret_area_stats a = { .index = index, .entries = (unsigned long)s->dirs + s->files,
                                   .seconds = (unsigned)(now.tv_sec - start->tv_sec),
                                   .truncated = s->truncated, .caches = s->caches };
    char line[256];
    return gaudit_secrets_format_area_stats(&a, line, sizeof line) == 0 && fputs(line, out) != EOF
           ? 0 : -1;
}

static void on_progress(unsigned long entries, const char *rel, void *ctx)
{
    progress_state *p = ctx;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec - p->last_time.tv_sec < 1)
        return;
    p->last_time = now;
    /* Where it was then, narrowed to what it shares with where it is now. */
    char stem[PATH_MAX];
    snprintf(stem, sizeof stem, "%s", p->last);
    if (p->last[0] != '\0')
        common_stem(stem, rel);
    else
        snprintf(stem, sizeof stem, "%s", rel);
    snprintf(p->last, sizeof p->last, "%s", rel);
    char where[PATH_MAX + 320], quoted[2 * (PATH_MAX + 320)];
    snprintf(where, sizeof where, "%s%s%s", p->root, stem[0] != '\0' ? "/" : "", stem);
    if (strlen(where) > 240)  /* fits the protocol's text field */
        where[240] = '\0';
    if (gaudit_probe_quote(quoted, sizeof quoted, where) != 0)
        snprintf(quoted, sizeof quoted, "\"?\"");
    fprintf(p->out, "(progress (count %lu) (where %s))\n", p->done + entries, quoted);
    fflush(p->out);
}

/* The user's own list read as entries, each said in a look-for line; one
 * that cannot be read as an entry keeps its place, matching nothing. NULL
 * when there is no list. */
static gaudit_lf_entry *own_list(FILE *out, int *broken)
{
    *broken = 0;
    if (n_look_for == 0)
        return NULL;
    gaudit_lf_entry *e = calloc(n_look_for, sizeof *e);
    if (e == NULL) {
        *broken = 1;
        return NULL;
    }
    for (size_t k = 0; k < n_look_for; k++) {
        gaudit_look_for_line l = { .index = (unsigned)k };
        if (gaudit_lf_parse(look_for[k], &e[k]) != GAUDIT_LF_OK) {
            memset(&e[k], 0, sizeof e[k]);   /* kind 0: matches nothing */
            l.status = GAUDIT_LOOK_FOR_REFUSED;
            /* Said as given where it can be; else not named at all. */
            if (snprintf(l.text, sizeof l.text, "%s", look_for[k]) >= (int)sizeof l.text)
                continue;
        } else {
            snprintf(l.text, sizeof l.text, "%s", e[k].text);
            l.kind = (int)e[k].kind;
            l.broad = e[k].broad;
            l.status = GAUDIT_LOOK_FOR_USED;
        }
        char line[1024];
        if (gaudit_secrets_format_look_for(&l, line, sizeof line) == 0 && fputs(line, out) == EOF)
            *broken = 1;
    }
    return e;
}

/* The folders mounted inside the home folder the search did not go into,
 * relative to it. */
typedef struct {
    char rel[GAUDIT_SECRETS_MAX_AREAS][PATH_MAX];
    gaudit_mount_kind kind[GAUDIT_SECRETS_MAX_AREAS];
    unsigned n;
    unsigned dropped;          /* beyond what can be named */
} mounts_found;

static void on_mount(const char *rel, gaudit_mount_kind kind, void *ctx)
{
    mounts_found *m = ctx;
    if (m->n >= GAUDIT_SECRETS_MAX_AREAS - 1) {
        m->dropped++;
        return;
    }
    snprintf(m->rel[m->n], sizeof m->rel[0], "%s", rel);
    m->kind[m->n++] = kind;
}

int gaudit_private_files_collect(const struct passwd *pw, gaudit_secrets_depth depth, FILE *out)
{
    progress_state progress = { .out = out };
    clock_gettime(CLOCK_MONOTONIC, &progress.last_time);
    progress_where(&progress, "~");
    int reads = depth >= GAUDIT_SECRETS_NORMAL;
    if (reads)
        fprintf(out, "(read-limit (bytes %zu))\n", gaudit_secret_scan_read_limit());
    gaudit_secret_scan_set_content(reads);
    gaudit_secret_scan_set_caches(depth >= GAUDIT_SECRETS_THOROUGH);
    gaudit_secret_scan_set_progress(on_progress, &progress);
    mounts_found mounts = { 0 };
    gaudit_secret_scan_set_mounts(on_mount, &mounts);
    scan_state st = { 0 };
    st.sum.status = GAUDIT_SECRETS_UNKNOWN;
    st.own.show_up_to = show_up_to;
    st.kept = calloc(MAX_KEPT, sizeof *st.kept);
    gaudit_lf_entry *own = NULL;
    int broken = 0;
    if (pw != NULL && pw->pw_dir != NULL && st.kept != NULL) {
        st.me = pw;
        st.own_gid_private = own_private_group(pw);
        snprintf(st.home, sizeof st.home, "%s", pw->pw_dir);
        gaudit_secret_stats stats;
        gid_t own_gid = st.own_gid_private ? pw->pw_gid : (gid_t)-1;
        memset(&stats, 0, sizeof stats);
        if (emit_area(out, 0, pw->pw_dir, GAUDIT_AREA_SEARCHED) != 0)
            goto broke;
        /* The user's list, before any search: its names are matched by the
         * searches below. */
        own = own_list(out, &broken);
        if (broken)
            goto broke;
        gaudit_secret_scan_set_own(own, n_look_for);
        struct timespec started;
        clock_gettime(CLOCK_MONOTONIC, &started);
        if (gaudit_private_files_each(pw->pw_dir, getuid(), own_gid, on_known, &st) >= 0
            && gaudit_secret_scan(pw->pw_dir, getuid(), on_hit, &st, &stats) == 0) {
            st.sum.status = GAUDIT_SECRETS_OK;
            st.sum.truncated = stats.truncated;
            progress.done += stats.dirs + stats.files;
            if (emit_stats(out, 0, &stats, &started) != 0)
                goto broke;
        }
        /* The folders mounted inside it that the search left: the slow
         * ones searched at Thorough, each an area of its own; the others
         * named as not searched. */
        gaudit_secret_scan_set_mounts(NULL, NULL);
        unsigned n_areas = 1;
        for (unsigned k = 0; st.sum.status == GAUDIT_SECRETS_OK && k < mounts.n; k++) {
            char real[PATH_MAX];
            if (snprintf(real, sizeof real, "%s/%s", pw->pw_dir, mounts.rel[k]) >= (int)sizeof real
                || strlen(real) >= sizeof ((gaudit_secret_area *)0)->path)
                continue;
            gaudit_area_status status = mounts.kind[k] == GAUDIT_MOUNT_REMOVABLE ? GAUDIT_AREA_REMOVABLE
                                      : depth >= GAUDIT_SECRETS_THOROUGH ? GAUDIT_AREA_SEARCHED
                                                                         : GAUDIT_AREA_SLOW;
            if (status == GAUDIT_AREA_SEARCHED && access(real, R_OK | X_OK) != 0)
                status = GAUDIT_AREA_UNREADABLE;
            if (emit_area(out, status == GAUDIT_AREA_SEARCHED ? n_areas : 0, real, status) != 0)
                goto broke;
            if (status != GAUDIT_AREA_SEARCHED)
                continue;
            gaudit_secret_stats area_stats;
            memset(&area_stats, 0, sizeof area_stats);
            struct timespec area_start;
            clock_gettime(CLOCK_MONOTONIC, &area_start);
            st.area = n_areas;
            progress_where(&progress, real);
            /* A network or FUSE folder by name only: reading a file there
             * fetches it from the server. */
            gaudit_secret_scan_set_content(0);
            int scanned = gaudit_secret_scan_area(real, getuid(), on_hit, &st, &area_stats);
            gaudit_secret_scan_set_content(reads);
            if (scanned == 0) {
                st.sum.truncated |= area_stats.truncated;
                progress.done += area_stats.dirs + area_stats.files;
            }
            if (emit_stats(out, n_areas, &area_stats, &area_start) != 0)
                goto broke;
            n_areas++;
        }
    }
    gaudit_secret_scan_set_mounts(NULL, NULL);
    gaudit_secret_scan_set_own(NULL, 0);
    free(own);
    own = NULL;
    if (st.sum.status != GAUDIT_SECRETS_OK) {
        /* Nothing from a failed search counts. */
        st.sum = (gaudit_secrets_summary){ .status = GAUDIT_SECRETS_UNKNOWN };
        st.own = (gaudit_own_summary){ .show_up_to = show_up_to };
        st.n_kept = 0;
    }
    qsort(st.kept, st.n_kept, sizeof *st.kept, by_reach);
    char line[1024];
    for (unsigned i = 0; i < st.n_kept; i++) {
        gaudit_secret_finding *f = &st.kept[i];
        unsigned *shown = f->own > 0 ? &st.own.shown : &st.sum.shown;
        if (*shown >= (f->own > 0 ? GAUDIT_SECRETS_OWN_MAX_SHOWN : GAUDIT_SECRETS_MAX_SHOWN))
            continue;
        if (gaudit_secrets_format_finding(f, line, sizeof line) != 0 || fputs(line, out) == EOF)
            goto broke;
        (*shown)++;
    }
    free(st.kept);
    gaudit_secret_scan_set_progress(NULL, NULL);
    if (n_look_for > 0
        && (gaudit_secrets_format_own(&st.own, line, sizeof line) != 0 || fputs(line, out) == EOF))
        return 1;
    if (gaudit_secrets_format_summary(&st.sum, line, sizeof line) != 0 || fputs(line, out) == EOF)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
broke:
    gaudit_secret_scan_set_mounts(NULL, NULL);
    gaudit_secret_scan_set_own(NULL, 0);
    free(own);
    free(st.kept);
    gaudit_secret_scan_set_progress(NULL, NULL);
    return 1;
}

/* For the known locations check of one path. */
typedef struct {
    const char *rel;
    int found;
    gaudit_private_rule rule;
} item_known;

static void on_item_known(const char *rel, gaudit_private_rule rule, void *ctx)
{
    item_known *k = ctx;
    const char *mine = strcmp(k->rel, ".") == 0 ? "" : k->rel;
    if (strcmp(rel, mine) == 0) {
        k->found = 1;
        k->rule = rule;
    }
}

/* "secrets item <area> <root> <path> [entry]": one finding checked again,
 * by the same rules as the collection (the known locations first, for the
 * home folder); with entry, one the user's list found, which counts while
 * it is a regular file there. Area 0 is always the home folder from the
 * password database, whatever root says. */
static int check_item(const char *index_text, const char *root, const char *rel, const char *entry_text)
{
    char *end;
    int own = 0;
    if (entry_text != NULL) {
        unsigned long entry = strtoul(entry_text, &end, 10);
        if (*end != '\0' || entry_text[0] == '\0' || entry >= GAUDIT_SECRETS_MAX_ENTRIES)
            return 2;
        own = (int)entry + 1;
    }
    unsigned long index = strtoul(index_text, &end, 10);
    const struct passwd *pw = getpwuid(getuid());
    if (*end != '\0' || index >= GAUDIT_SECRETS_MAX_AREAS || pw == NULL || pw->pw_dir == NULL
        || rel == NULL || rel[0] == '\0' || rel[0] == '/' || strstr(rel, "..") != NULL)
        return 2;
    if (index == 0)
        root = pw->pw_dir;
    scan_state st = { 0 };
    st.me = pw;
    st.own_gid_private = own_private_group(pw);
    snprintf(st.home, sizeof st.home, "%s", pw->pw_dir);
    st.area = (unsigned)index;
    st.kept = calloc(1, sizeof *st.kept);
    if (st.kept == NULL)
        return 1;
    if (index == 0 && own == 0) {
        item_known k = { .rel = rel };
        gid_t own_gid = st.own_gid_private ? pw->pw_gid : (gid_t)-1;
        if (gaudit_private_files_each(pw->pw_dir, getuid(), own_gid, on_item_known, &k) >= 0 && k.found)
            on_known(strcmp(rel, ".") == 0 ? "" : rel, k.rule, &st);
    }
    if (st.n_kept == 0 && strcmp(rel, ".") != 0) {
        gaudit_secret_hit hit;
        int r = gaudit_secret_check_own(root, index > 0, rel, getuid(), own, &hit);
        if (r < 0) {
            free(st.kept);
            return 1;
        }
        if (r == 1)
            on_hit(&hit, &st);
    }
    char line[1024];
    int ok;
    if (st.n_kept == 1)
        ok = gaudit_secrets_format_finding(&st.kept[0], line, sizeof line) == 0 && fputs(line, stdout) != EOF;
    else
        ok = fputs("(secret-gone)\n", stdout) != EOF;
    free(st.kept);
    return ok && fflush(stdout) == 0 ? 0 : 1;
}

/* systemctl --user verb [--now] [unit], as the user: an environment of
 * HOME, LC_ALL=C and XDG_RUNTIME_DIR worked out from the uid, never taken
 * from the environment. Its exit status, or -1. */
static int user_systemctl(const char *home, unsigned uid, const char *verb, int now, const char *unit)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char env_home[1100], env_run[64];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        snprintf(env_run, sizeof env_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
        char *const env[] = { env_home, (char *)"LC_ALL=C", env_run, NULL };
        char *argv[6];
        size_t n = 0;
        argv[n++] = (char *)"/usr/bin/systemctl";
        argv[n++] = (char *)"--user";
        argv[n++] = (char *)verb;
        if (now)
            argv[n++] = (char *)"--now";
        if (unit != NULL)
            argv[n++] = (char *)unit;
        argv[n] = NULL;
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(argv[0], argv, env);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* "secrets schedule <profile>|off": the search on a schedule switched on
 * at profile, or off; only the program's own files are written or
 * removed. "(pf-schedule-done (result R))". */
static int schedule(const char *what)
{
    const struct passwd *pw = getpwuid(getuid());
    int profile = strcmp(what, "off") == 0 ? -1 : gaudit_pf_sched_from_id(what);
    if (pw == NULL || pw->pw_dir == NULL || (profile < 0 && strcmp(what, "off") != 0))
        return 2;
    char result[16];
    unsigned uid = (unsigned)getuid();
    if (profile < 0)  /* stopped before its files go */
        (void)user_systemctl(pw->pw_dir, uid, "disable", 1, GAUDIT_PF_SCHED_TIMER);
    int r = gaudit_pf_sched_user_files(pw->pw_dir, GAUDIT_PF_SCHEDULE_PATH, profile, result, sizeof result);
    if (r == 0
        && (user_systemctl(pw->pw_dir, uid, "daemon-reload", 0, NULL) != 0
            || (profile >= 0
                && (user_systemctl(pw->pw_dir, uid, "enable", 0, GAUDIT_PF_SCHED_TIMER) != 0
                    || user_systemctl(pw->pw_dir, uid, "restart", 0, GAUDIT_PF_SCHED_TIMER) != 0))))
        snprintf(result, sizeof result, "error");
    printf("(pf-schedule-done (result \"%s\"))\n", result);
    return fflush(stdout) == 0 ? 0 : 1;
}

int gaudit_private_files_secrets(const char *level, const char *const *args, size_t n_args)
{
    if (level != NULL && strcmp(level, "schedule") == 0)
        return n_args == 1 ? schedule(args[0]) : 2;
    if (level != NULL && strcmp(level, "item") == 0)
        return n_args == 3 || n_args == 4
               ? check_item(args[0], args[1], args[2], n_args == 4 ? args[3] : NULL) : 2;
    /* Options, in any order: "--read-limit=N" (one of the allowed sizes),
     * "--show-up-to=N" and "--look-for=ENTRY" for each entry of the user's
     * list, read again here (look-for.h). Nothing else. */
    static const char limit_opt[] = "--read-limit=", up_opt[] = "--show-up-to=", look_opt[] = "--look-for=";
    static const char *entries[GAUDIT_SECRETS_MAX_ENTRIES];
    size_t n_entries = 0;
    unsigned up_to = GAUDIT_SECRETS_SHOW_UP_TO_DEFAULT;
    for (; n_args > 0; args++, n_args--) {
        char *end;
        if (strncmp(args[0], limit_opt, sizeof limit_opt - 1) == 0) {
            unsigned long n = strtoul(args[0] + sizeof limit_opt - 1, &end, 10);
            if (*end != '\0' || args[0][sizeof limit_opt - 1] == '\0'
                || gaudit_secret_scan_set_read_limit(n) != 0)
                return 2;
        } else if (strncmp(args[0], up_opt, sizeof up_opt - 1) == 0) {
            unsigned long n = strtoul(args[0] + sizeof up_opt - 1, &end, 10);
            if (*end != '\0' || args[0][sizeof up_opt - 1] == '\0' || n < 1
                || n > GAUDIT_SECRETS_SHOW_UP_TO_MAX)
                return 2;
            up_to = (unsigned)n;
        } else if (strncmp(args[0], look_opt, sizeof look_opt - 1) == 0) {
            if (n_entries >= GAUDIT_SECRETS_MAX_ENTRIES)
                return 2;
            entries[n_entries++] = args[0] + sizeof look_opt - 1;
        } else {
            return 2;
        }
    }
    gaudit_secrets_depth depth;
    if (level == NULL)
        return 2;
    else if (strcmp(level, "quick") == 0)
        depth = GAUDIT_SECRETS_QUICK;
    else if (strcmp(level, "normal") == 0)
        depth = GAUDIT_SECRETS_NORMAL;
    else if (strcmp(level, "thorough") == 0)
        depth = GAUDIT_SECRETS_THOROUGH;
    else
        return 2;
    gaudit_private_files_set_look_for(entries, n_entries, up_to);
    /* The home directory from the password database, not from $HOME. */
    return gaudit_private_files_collect(getpwuid(getuid()), depth, stdout);
}
