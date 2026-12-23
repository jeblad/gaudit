/* SPDX-License-Identifier: GPL-3.0-only */
/* "gaudit-orchestrator secrets quick|full [folder ...]": the plugin's
 * collection, as the user. quick: the known locations only (fast, for
 * Home). full: the same known locations first, then the deep scan of the
 * whole home directory, and of each folder the user added (its whole tree,
 * within its filesystem); a path is reported once. So the full collection
 * always holds everything the quick one finds: a deeper level adds to the
 * collection, it does not replace it, and only the presentation differs.
 * Reports path, reason, mode and reach, never any content. Those others
 * can reach come first, so they are always among the findings sent. */
#include "secrets-mode.h"

#include "private-files.h"
#include "secret-scan.h"
#include "secrets.h"
#include "probe-quote.h"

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
    char prefix[PATH_MAX];        /* a folder of the user's list: its place in the area, "" none */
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
    /* Beneath a folder of the user's list: its place in the area. */
    char joined[PATH_MAX];
    const char *rel = hit->rel;
    if (st->prefix[0] != '\0') {
        if (snprintf(joined, sizeof joined, "%s%s%s", st->prefix, rel[0] != '\0' ? "/" : "", rel)
            >= (int)sizeof joined)
            return;
        rel = joined;
    }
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

/* Network filesystems: modes and owners there may not say who can reach a
 * file on the server. */
static int remote_fs(const char *path)
{
    struct statfs sf;
    if (statfs(path, &sf) != 0)
        return 0;
    switch ((unsigned long)sf.f_type) {
    case 0x6969UL:       /* NFS */
    case 0x517BUL:       /* SMB */
    case 0xFF534D42UL:   /* CIFS */
    case 0xFE534D42UL:   /* SMB2 */
    case 0x65735546UL:   /* FUSE (sshfs, rclone, gvfs and others) */
    case 0x01021997UL:   /* 9P */
    case 0x00C36400UL:   /* Ceph */
    case 0x5346414FUL:   /* AFS */
    case 0x73757245UL:   /* Coda */
        return 1;
    default:
        return 0;
    }
}

/* Whether a is b or lies inside it. */
static int within(const char *a, const char *b)
{
    size_t n = strlen(b);
    return strncmp(a, b, n) == 0 && (a[n] == '\0' || a[n] == '/' || (n == 1 && b[0] == '/'));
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
    a.remote = status == GAUDIT_AREA_SEARCHED && remote_fs(path);
    char line[1200];
    return gaudit_secrets_format_area(&a, line, sizeof line) == 0 && fputs(line, out) != EOF ? 0 : -1;
}

/* Progress: "(progress (count N) (where "..."))", entries looked at so
 * far and the folder being searched ("~" for the home folder), at most
 * every two seconds, so the GUI can show the search is alive and where it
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
    if (now.tv_sec - p->last_time.tv_sec < 2)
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

/* The user's own list read as entries, each said in a look-for line; a
 * path that cannot be read as an entry keeps its place, with nothing to
 * match. NULL when there is no list. */
static gaudit_lf_entry *own_list(const char *home, FILE *out, int *broken)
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
        if (gaudit_lf_parse(look_for[k], home, &e[k]) != GAUDIT_LF_OK) {
            memset(&e[k], 0, sizeof e[k]);   /* a path with nothing to match */
            e[k].kind = GAUDIT_LF_PATH;
            l.status = GAUDIT_LOOK_FOR_REFUSED;
            /* Said as given where it can be; else not named at all. */
            if (snprintf(l.text, sizeof l.text, "%s", look_for[k]) >= (int)sizeof l.text)
                continue;
        } else {
            struct stat sb;
            snprintf(l.text, sizeof l.text, "%s", e[k].text);
            l.kind = (int)e[k].kind;
            l.broad = e[k].broad;
            l.status = e[k].kind == GAUDIT_LF_PATH && lstat(e[k].full, &sb) != 0 ? GAUDIT_LOOK_FOR_MISSING
                                                                                 : GAUDIT_LOOK_FOR_USED;
        }
        char line[1024];
        if (gaudit_secrets_format_look_for(&l, line, sizeof line) == 0 && fputs(line, out) == EOF)
            *broken = 1;
    }
    return e;
}

/* The paths of the user's list, at every level: a file as a fixed file, a
 * folder as a fixed place, each in the area that holds it, or in an area
 * of its own named before it. -1 when the output broke. */
static int own_paths(scan_state *st, const gaudit_lf_entry *e, char roots[][PATH_MAX], unsigned *n_roots,
                     FILE *out)
{
    for (size_t k = 0; e != NULL && k < n_look_for; k++) {
        char real[PATH_MAX];
        struct stat sb;
        if (e[k].kind != GAUDIT_LF_PATH || e[k].full[0] != '/' || realpath(e[k].full, real) == NULL
            || stat(real, &sb) != 0 || (!S_ISDIR(sb.st_mode) && !S_ISREG(sb.st_mode)))
            continue;
        /* The area it lies in: the innermost that holds it. */
        int area = -1;
        size_t best = 0;
        for (unsigned r = 0; r < *n_roots; r++)
            if (within(real, roots[r]) && strlen(roots[r]) >= best) {
                area = (int)r;
                best = strlen(roots[r]);
            }
        if (area < 0) {
            /* Its own: the folder itself, or the file's folder. */
            if (*n_roots >= GAUDIT_SECRETS_MAX_AREAS)
                continue;
            char root[PATH_MAX];
            snprintf(root, sizeof root, "%s", real);
            if (S_ISREG(sb.st_mode)) {
                char *slash = strrchr(root, '/');
                if (slash == root)
                    slash[1] = '\0';
                else if (slash != NULL)
                    *slash = '\0';
            }
            if (strlen(root) >= sizeof ((gaudit_secret_area *)0)->path)
                continue;
            if (emit_area(out, *n_roots, root, GAUDIT_AREA_SEARCHED) != 0)
                return -1;
            snprintf(roots[*n_roots], PATH_MAX, "%s", root);
            area = (int)(*n_roots)++;
        }
        const char *root = roots[area];
        size_t rl = strlen(root);
        const char *rel = real[rl] == '/' ? real + rl + 1 : real + rl;
        if (strcmp(root, "/") == 0)
            rel = real + 1;
        st->area = (unsigned)area;
        if (S_ISDIR(sb.st_mode)) {
            gaudit_secret_stats stats;
            memset(&stats, 0, sizeof stats);
            snprintf(st->prefix, sizeof st->prefix, "%s", rel);
            (void)gaudit_secret_scan_all(real, getuid(), (unsigned)k, on_hit, st, &stats);
            st->prefix[0] = '\0';
            st->sum.truncated |= stats.truncated;
        } else if (rel[0] != '\0') {
            gaudit_secret_hit hit;
            if (gaudit_secret_check_own(root, area > 0, rel, getuid(), (int)k + 1, &hit) == 1)
                on_hit(&hit, st);
        }
    }
    return 0;
}

int gaudit_private_files_collect(const struct passwd *pw, int deep, const char *const *folders,
                                 size_t n_folders, FILE *out)
{
    progress_state progress = { .out = out };
    clock_gettime(CLOCK_MONOTONIC, &progress.last_time);
    progress_where(&progress, "~");
    if (deep)
        fprintf(out, "(read-limit (bytes %zu))\n", gaudit_secret_scan_read_limit());
    gaudit_secret_scan_set_progress(on_progress, &progress);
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
        /* The user's list, before any search: its names and patterns are
         * matched by the searches below, its paths looked at after them. */
        own = own_list(pw->pw_dir, out, &broken);
        if (broken)
            goto broke;
        gaudit_secret_scan_set_own(own, n_look_for);
        struct timespec started;
        clock_gettime(CLOCK_MONOTONIC, &started);
        if (gaudit_private_files_each(pw->pw_dir, getuid(), own_gid, on_known, &st) >= 0
            && (!deep || gaudit_secret_scan(pw->pw_dir, getuid(), on_hit, &st, &stats) == 0)) {
            st.sum.status = GAUDIT_SECRETS_OK;
            st.sum.truncated = stats.truncated;
            progress.done += stats.dirs + stats.files;
            if (deep && emit_stats(out, 0, &stats, &started) != 0)
                goto broke;
        }
        /* The folders the user added, full collection only. */
        char roots[GAUDIT_SECRETS_MAX_AREAS][PATH_MAX];
        snprintf(roots[0], sizeof roots[0], "%s", pw->pw_dir);
        unsigned n_roots = 1;
        for (size_t k = 0; deep && st.sum.status == GAUDIT_SECRETS_OK && k < n_folders
                           && n_roots < GAUDIT_SECRETS_MAX_AREAS; k++) {
            char real[PATH_MAX];
            gaudit_area_status status = GAUDIT_AREA_SEARCHED;
            if (folders[k][0] != '/' || strlen(folders[k]) >= sizeof ((gaudit_secret_area *)0)->path
                || realpath(folders[k], real) == NULL
                || strlen(real) >= sizeof ((gaudit_secret_area *)0)->path)
                status = GAUDIT_AREA_UNREADABLE;  /* also: too long to name in the report */
            for (unsigned r = 0; status == GAUDIT_AREA_SEARCHED && r < n_roots; r++)
                if (within(real, roots[r]) || within(roots[r], real))
                    status = GAUDIT_AREA_OVERLAPS;  /* searched already, or holding one */
            const char *shown = status == GAUDIT_AREA_UNREADABLE ? folders[k] : real;
            /* An area that cannot be opened is named as such; one that can is
             * named before its search, and how it went follows. */
            if (status == GAUDIT_AREA_SEARCHED && access(real, R_OK | X_OK) != 0)
                status = GAUDIT_AREA_UNREADABLE;
            if (emit_area(out, status == GAUDIT_AREA_SEARCHED ? n_roots : 0, shown, status) != 0)
                goto broke;
            if (status != GAUDIT_AREA_SEARCHED)
                continue;
            gaudit_secret_stats area_stats;
            memset(&area_stats, 0, sizeof area_stats);
            struct timespec area_start;
            clock_gettime(CLOCK_MONOTONIC, &area_start);
            st.area = n_roots;
            progress_where(&progress, real);
            if (gaudit_secret_scan_area(real, getuid(), on_hit, &st, &area_stats) == 0) {
                st.sum.truncated |= area_stats.truncated;
                progress.done += area_stats.dirs + area_stats.files;
            }
            if (emit_stats(out, n_roots, &area_stats, &area_start) != 0)
                goto broke;
            snprintf(roots[n_roots++], sizeof roots[0], "%s", real);
        }
        if (st.sum.status == GAUDIT_SECRETS_OK && own_paths(&st, own, roots, &n_roots, out) != 0)
            goto broke;
    }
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

int gaudit_private_files_secrets(const char *level, const char *const *folders, size_t n_folders)
{
    if (level != NULL && strcmp(level, "item") == 0)
        return n_folders == 3 || n_folders == 4
               ? check_item(folders[0], folders[1], folders[2], n_folders == 4 ? folders[3] : NULL) : 2;
    /* Options before the folders, in any order: "--with-caches",
     * "--read-limit=N" (one of the allowed sizes), "--show-up-to=N" and
     * "--look-for=ENTRY" for each entry of the user's list, read again here
     * (look-for.h). Folders are absolute, so never taken for one. */
    static const char limit_opt[] = "--read-limit=", up_opt[] = "--show-up-to=", look_opt[] = "--look-for=";
    static const char *entries[GAUDIT_SECRETS_MAX_ENTRIES];
    size_t n_entries = 0;
    unsigned up_to = GAUDIT_SECRETS_SHOW_UP_TO_DEFAULT;
    while (n_folders > 0 && strncmp(folders[0], "--", 2) == 0) {
        char *end;
        if (strcmp(folders[0], "--with-caches") == 0) {
            gaudit_secret_scan_set_caches(1);
        } else if (strncmp(folders[0], limit_opt, sizeof limit_opt - 1) == 0) {
            unsigned long n = strtoul(folders[0] + sizeof limit_opt - 1, &end, 10);
            if (*end != '\0' || gaudit_secret_scan_set_read_limit(n) != 0)
                return 2;
        } else if (strncmp(folders[0], up_opt, sizeof up_opt - 1) == 0) {
            unsigned long n = strtoul(folders[0] + sizeof up_opt - 1, &end, 10);
            if (*end != '\0' || folders[0][sizeof up_opt - 1] == '\0' || n < 1
                || n > GAUDIT_SECRETS_SHOW_UP_TO_MAX)
                return 2;
            up_to = (unsigned)n;
        } else if (strncmp(folders[0], look_opt, sizeof look_opt - 1) == 0) {
            if (n_entries >= GAUDIT_SECRETS_MAX_ENTRIES)
                return 2;
            entries[n_entries++] = folders[0] + sizeof look_opt - 1;
        } else {
            return 2;
        }
        folders++;
        n_folders--;
    }
    gaudit_private_files_set_look_for(entries, n_entries, up_to);
    int deep = level != NULL && strcmp(level, "full") == 0;
    if (level == NULL || (!deep && strcmp(level, "quick") != 0))
        return 2;
    /* The home directory from the password database, not from $HOME. */
    if (!deep && n_folders > 0)
        return 2;  /* the quick collection is the home folder's only */
    return gaudit_private_files_collect(getpwuid(getuid()), deep, folders, n_folders, stdout);
}
