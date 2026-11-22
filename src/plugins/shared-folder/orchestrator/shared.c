/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "shared-mode.h"

#include "probe-quote.h"
#include "public-share.h"
#include "secret-scan.h"
#include "shared-folder.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int emit(FILE *out, int r, const char *buf)
{
    return r == 0 && fputs(buf, out) >= 0 ? 0 : -1;
}

/* The standard folder as shown: "~/name" in the home folder, else absolute. */
static void shown_standard(const char *home, const char *standard, char *out, size_t len)
{
    size_t hl = strlen(home);
    if (strncmp(standard, home, hl) == 0 && standard[hl] == '/')
        snprintf(out, len, "~%s", standard + hl);
    else
        snprintf(out, len, "%s", standard);
}

/* --- Secrets where the folders for sharing are ------------------------------- */

static const char *const service_kinds[] = { "samba", "samba-user", "gnome", "rygel", "minidlna", "nfs",
                                         "rsync", "afp", "apache", "web" };

typedef struct {
    FILE *out;
    const char *home;
    const char *folder;
    const gaudit_share_services *sv;
    unsigned found, sent;
} secret_ctx;

static void on_secret(const gaudit_secret_hit *hit, void *data)
{
    secret_ctx *c = data;
    c->found++;
    char abs[2048];
    snprintf(abs, sizeof abs, "%s/%s", c->folder, hit->rel);
    gaudit_shared_secret s = { 0 };
    char shown[2048];
    shown_standard(c->home, abs, shown, sizeof shown);
    /* A name cut short would point at another file: left out of the list. */
    if (c->sent >= GAUDIT_SHARED_SECRETS_MAX || strlen(shown) >= sizeof s.path)
        return;
    snprintf(s.path, sizeof s.path, "%.255s", shown);
    snprintf(s.reason, sizeof s.reason, "%s", hit->reason);
    for (unsigned i = 0; i < c->sv->n && s.by[0] == '\0'; i++)
        if (gaudit_path_within(abs, c->sv->s[i].path))
            snprintf(s.by, sizeof s.by, "%s", service_kinds[c->sv->s[i].kind]);
    char buf[2048];
    if (gaudit_shared_format_secret(&s, buf, sizeof buf) == 0 && fputs(buf, c->out) >= 0)
        c->sent++;
}

/* One folder, unless it is on another filesystem than the home folder
 * (a network folder: listing it may fetch it), a link, the home folder or
 * above it (that is Private Files' search), or inside one searched. */
static void search_one(secret_ctx *c, const char *folder, dev_t home_dev, char done[][1024],
                       unsigned *n_done, gaudit_shared_secret_scan *sum)
{
    struct stat st;
    if (lstat(folder, &st) != 0)
        return;
    if (!S_ISDIR(st.st_mode) || st.st_dev != home_dev) {
        sum->skipped++;
        return;
    }
    if (gaudit_path_within(c->home, folder))
        return;
    for (unsigned i = 0; i < *n_done; i++)
        if (gaudit_path_within(folder, done[i]))
            return;
    if (*n_done >= 32 || sum->folders >= 100)
        return;
    snprintf(done[(*n_done)++], 1024, "%s", folder);
    c->folder = folder;
    gaudit_secret_stats stats;
    if (gaudit_secret_scan_area(folder, getuid(), on_secret, c, &stats) == 0) {
        sum->folders++;
        sum->truncated |= stats.truncated;
    }
}

static void search_secrets(const char *home, const gaudit_public_share *s,
                           const gaudit_share_services *sv, int full, FILE *out)
{
    struct stat hs;
    if (stat(home, &hs) != 0)
        return;
    secret_ctx c = { .out = out, .home = home, .sv = sv };
    gaudit_shared_secret_scan sum = { 0 };
    static char done[32][1024];
    unsigned n_done = 0;
    char p[1024];
    for (unsigned i = 0; i < s->n_found; i++) {
        if (s->found[i].symlink || s->found[i].entries == -2) {
            sum.skipped++;
            continue;
        }
        snprintf(p, sizeof p, "%s/%s", home, s->found[i].name);
        search_one(&c, p, hs.st_dev, done, &n_done, &sum);
    }
    for (unsigned i = 0; full && i < sv->n; i++)
        search_one(&c, sv->s[i].path, hs.st_dev, done, &n_done, &sum);
    sum.found = c.found;
    sum.more = c.found > c.sent;
    char buf[256];
    if (gaudit_shared_format_secret_scan(&sum, buf, sizeof buf) == 0)
        fputs(buf, out);
}

int gaudit_shared_collect(const char *home, unsigned uid, const char *const *locale_dirs,
                          const char *smb_conf, const char *proc, int full, FILE *out)
{
    gaudit_public_where w = { .home = home, .locale_dirs = locale_dirs };
    gaudit_public_share s;
    if (gaudit_public_share_find(&w, &s) != 0)
        return 1;
    char buf[2048];
    gaudit_shared_config c = { .state = (int)s.config, .exists = s.standard_exists, .names = s.names };
    if (s.config == GAUDIT_PUBLIC_CONFIG_SET) {
        shown_standard(home, s.standard, c.standard, sizeof c.standard);
        if (strlen(s.standard) >= sizeof c.standard - 1)
            c.state = GAUDIT_PUBLIC_CONFIG_UNKNOWN;  /* too long to send: not guessed at */
    }
    snprintf(c.locale, sizeof c.locale, "%s", s.locale);
    snprintf(c.default_name, sizeof c.default_name, "%.127s", s.system_default);
    if (emit(out, gaudit_shared_format_config(&c, buf, sizeof buf), buf) != 0)
        return 1;
    unsigned folders = 0;
    for (unsigned i = 0; i < s.n_found; i++) {
        const gaudit_public_folder *p = &s.found[i];
        gaudit_shared_folder f = { .machine = p->from_machine, .current = p->current_name,
                                   .standard = p->is_standard, .link = p->symlink,
                                   .case_differs = p->case_differs, .entries = p->entries };
        snprintf(f.name, sizeof f.name, "%s", p->name);
        snprintf(f.lang, sizeof f.lang, "%s", p->lang);
        snprintf(f.target, sizeof f.target, "%.255s", p->link_target);
        if (gaudit_shared_format_folder(&f, buf, sizeof buf) == 0 && fputs(buf, out) >= 0)
            folders++;
    }
    gaudit_share_where sw = { .home = home, .smb_conf = smb_conf, .proc = proc, .uid = uid,
                              .publicshare = s.config == GAUDIT_PUBLIC_CONFIG_SET ? s.standard : NULL };
    gaudit_share_services sv;
    gaudit_share_services_find(&sw, &sv);
    static const char *const kinds[] = { "samba", "samba-user", "gnome", "rygel", "minidlna", "nfs",
                                         "rsync", "afp", "apache", "web" };
    unsigned services = 0;
    for (unsigned i = 0; i < sv.n; i++) {
        gaudit_shared_service o = { 0 };
        snprintf(o.kind, sizeof o.kind, "%s", kinds[sv.s[i].kind]);
        snprintf(o.name, sizeof o.name, "%s", sv.s[i].name);
        snprintf(o.path, sizeof o.path, "%.255s", sv.s[i].path);
        o.guest = sv.s[i].guest;
        o.write = sv.s[i].writable;
        o.outside = s.config != GAUDIT_PUBLIC_CONFIG_SET || !gaudit_path_within(sv.s[i].path, s.standard);
        if (gaudit_shared_format_service(&o, buf, sizeof buf) == 0 && fputs(buf, out) >= 0)
            services++;
    }
    if (sv.rygel_installed || sv.minidlna_installed) {
        gaudit_shared_media md = { .rygel = sv.rygel_installed, .rygel_networks = (unsigned)sv.rygel_networks,
                                   .rygel_read = sv.rygel_read, .rygel_running = sv.rygel_running,
                                   .minidlna = sv.minidlna_installed, .minidlna_on = sv.minidlna_on };
        if (emit(out, gaudit_shared_format_media(&md, buf, sizeof buf), buf) != 0)
            return 1;
    }
    /* Each sharing service there, and whether it is locked. */
    const int there[GAUDIT_LOCK_COUNT] = { sv.rygel_installed, sv.gnome_installed, sv.minidlna_installed,
                                           sv.nfs_installed, sv.ftp[0].installed, sv.ftp[1].installed,
                                           sv.ftp[2].installed, sv.other[0].installed, sv.other[1].installed,
                                           sv.other[2].installed, sv.other[3].installed, sv.other[4].installed,
                                           sv.other[5].installed, sv.rd_installed, sv.rd_installed };
    for (int i = 0; i < GAUDIT_LOCK_COUNT; i++) {
        if (!there[i])
            continue;
        gaudit_shared_lock lk = { .locked = sv.locked[i] };
        snprintf(lk.id, sizeof lk.id, "%s", gaudit_share_lock_id(i));
        if (emit(out, gaudit_shared_format_lock(&lk, buf, sizeof buf), buf) != 0)
            return 1;
    }
    if (sv.bt_obexd && emit(out, gaudit_shared_format_bluetooth(sv.bt_blueman, buf, sizeof buf), buf) != 0)
        return 1;
    /* Web servers the user started that serve their own pages; those that
     * serve files are among the services above. */
    for (unsigned i = 0; i < sv.n_web; i++) {
        if (sv.web[i].file)
            continue;
        gaudit_shared_web web = { .port = sv.web[i].port };
        snprintf(web.program, sizeof web.program, "%s", sv.web[i].program);
        if (emit(out, gaudit_shared_format_web(&web, buf, sizeof buf), buf) != 0)
            return 1;
    }
    if (sv.rd_installed) {
        gaudit_shared_remote rd = { .read = sv.rd_read, .rdp = sv.rd_rdp, .vnc = sv.rd_vnc,
                                    .control = sv.rd_control, .prompt = sv.rd_prompt,
                                    .networks = (unsigned)sv.rd_networks, .desktop_on = sv.rd_desktop_on,
                                    .login_on = sv.rd_login_on };
        if (emit(out, gaudit_shared_format_remote(&rd, buf, sizeof buf), buf) != 0)
            return 1;
    }
    for (int i = 0; i < 6; i++) {
        if (!sv.other[i].installed)
            continue;
        gaudit_shared_server srv = { .on = sv.other[i].on, .userdir = sv.other[i].userdir };
        snprintf(srv.id, sizeof srv.id, "%s", gaudit_share_lock_id(GAUDIT_LOCK_KSMBD + i));
        if (emit(out, gaudit_shared_format_server(&srv, buf, sizeof buf), buf) != 0)
            return 1;
    }
    for (int i = 0; i < 3; i++) {
        if (!sv.ftp[i].installed)
            continue;
        gaudit_shared_ftp fp = { .on = sv.ftp[i].on, .anonymous = sv.ftp[i].anonymous,
                                 .anon_write = sv.ftp[i].anon_write, .local = sv.ftp[i].local,
                                 .tls = sv.ftp[i].tls };
        snprintf(fp.id, sizeof fp.id, "%s", gaudit_share_lock_id(GAUDIT_LOCK_VSFTPD + i));
        if (emit(out, gaudit_shared_format_ftp(&fp, buf, sizeof buf), buf) != 0)
            return 1;
    }
    if (sv.nfs_installed) {
        if (emit(out, gaudit_shared_format_nfs_server(sv.nfs_on, sv.n_nfs, buf, sizeof buf), buf) != 0)
            return 1;
        for (unsigned i = 0; i < sv.n_nfs; i++) {
            gaudit_shared_nfs nf = { .everyone = sv.nfs[i].everyone, .rw = sv.nfs[i].rw,
                                     .root = sv.nfs[i].root, .insecure = sv.nfs[i].insecure,
                                     .krb = sv.nfs[i].krb };
            snprintf(nf.path, sizeof nf.path, "%.255s", sv.nfs[i].path);
            snprintf(nf.clients, sizeof nf.clients, "%.127s", sv.nfs[i].clients);
            if (gaudit_shared_format_nfs(&nf, buf, sizeof buf) == 0)
                fputs(buf, out);
        }
    }
    if (sv.gnome_installed) {
        gaudit_shared_gnome gn = { .networks = (unsigned)sv.gnome_networks, .read = sv.gnome_read };
        snprintf(gn.password, sizeof gn.password, "%s", sv.gnome_password);
        if (emit(out, gaudit_shared_format_gnome(&gn, buf, sizeof buf), buf) != 0)
            return 1;
    }
    if (sv.samba_read) {
        gaudit_shared_samba sm = { .smb1 = sv.smb1, .includes = sv.includes };
        if (emit(out, gaudit_shared_format_samba(&sm, buf, sizeof buf), buf) != 0)
            return 1;
    }
    search_secrets(home, &s, &sv, full, out);
    gaudit_shared_end e = { .folders = folders, .services = services, .more = s.more || sv.more,
                            .usershares = sv.usershares_unreadable };
    if (emit(out, gaudit_shared_format_end(&e, buf, sizeof buf), buf) != 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

/* --- Tidying ------------------------------------------------------------------ */

/* Whether a service shares folder, or a folder above it (Samba's [homes]
 * shares the whole home folder). */
static int shared_by_service(const gaudit_share_services *sv, const char *folder)
{
    for (unsigned i = 0; i < sv->n; i++)
        if (gaudit_path_within(folder, sv->s[i].path) || gaudit_path_within(sv->s[i].path, folder))
            return 1;
    return 0;
}

/* The tidying only works on what the collection itself finds: <to> must be
 * the folder user-dirs.dirs names, straight in the home folder, and <from>
 * (or <name>) one of the other folders with a name it could have had,
 * not a link; and no service may share either. */
static int allowed(const char *home, unsigned uid, const char *from, const char *to)
{
    gaudit_public_where w = { .home = home };
    gaudit_public_share s;
    if (gaudit_public_share_find(&w, &s) != 0)
        return 0;
    int from_ok = 0, to_ok = to == NULL;
    for (unsigned i = 0; i < s.n_found; i++) {
        const gaudit_public_folder *f = &s.found[i];
        if (f->symlink || f->entries == -2)
            continue;  /* a link, or a mount: never tidied */
        if (!f->is_standard && strcmp(f->name, from) == 0)
            from_ok = 1;
        if (to != NULL && f->is_standard && strcmp(f->name, to) == 0)
            to_ok = 1;
    }
    if (!from_ok || !to_ok)
        return 0;
    gaudit_share_where sw = { .home = home, .uid = uid,
                              .publicshare = s.config == GAUDIT_PUBLIC_CONFIG_SET ? s.standard : NULL };
    gaudit_share_services sv;
    gaudit_share_services_find(&sw, &sv);
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", home, from);
    if (shared_by_service(&sv, path))
        return 0;
    if (to != NULL) {
        snprintf(path, sizeof path, "%s/%s", home, to);
        if (shared_by_service(&sv, path))
            return 0;
    }
    return 1;
}

static int report_moves(int result, const gaudit_public_merge_result *r)
{
    for (unsigned i = 0; i < r->clashes && i < GAUDIT_PUBLIC_MAX_CLASHES; i++) {
        char name[sizeof r->clash[0] * 2 + 3];
        if (gaudit_probe_quote(name, sizeof name, r->clash[i]) == 0)
            printf("(shared-clash (name %s))\n", name);
    }
    printf("(shared-moves (result %d) (moved %u) (clashes %u) (other-disk %u) (failed %u))\n",
           result, r->moved, r->clashes, r->other_disk, r->failed);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* --- Locking a sharing service (John, 2026-11-21) -------------------------------
 *
 * Until it is needed: systemctl --user mask --now, so nothing starts it,
 * not Settings nor a program over D-Bus; then anything still running the
 * program as the user (started by hand, or outside systemd) is stopped,
 * since a lock that leaves it running locks nothing. Unlocking is unmask,
 * and starts nothing. The user's own services only; MiniDLNA, the
 * system's, goes through the helper. */

static int run_systemctl(const char *systemctl, const char *home, unsigned uid, const char *verb,
                         const char *unit, int now)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char env_home[1100], env_run[64];
        snprintf(env_home, sizeof env_home, "HOME=%s", home);
        snprintf(env_run, sizeof env_run, "XDG_RUNTIME_DIR=/run/user/%u", uid);
        char *const env[] = { env_home, (char *)"LC_ALL=C", env_run, NULL };
        char *const args_now[] = { (char *)systemctl, (char *)"--user", (char *)verb, (char *)"--now",
                                   (char *)unit, NULL };
        char *const args[] = { (char *)systemctl, (char *)"--user", (char *)verb, (char *)unit, NULL };
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || null < 0 || dup2(null, STDIN_FILENO) < 0
            || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 || chdir("/") != 0)
            _exit(126);
        execve(systemctl, now ? args_now : args, env);
        _exit(127);
    }
    for (int waited = 0; waited < 600; waited++) {  /* at most a minute */
        int status;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (r < 0 && errno != EINTR)
            return -1;
        struct timespec t = { 0, 100 * 1000 * 1000 };
        nanosleep(&t, NULL);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
}

/* The user's processes running program: signal them, and count those
 * still there. */
static unsigned signal_program(const char *proc, unsigned uid, const char *program, int sig)
{
    DIR *d = opendir(proc);
    if (d == NULL)
        return 0;
    unsigned n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9')
            continue;
        char path[512], target[512];
        struct stat st;
        snprintf(path, sizeof path, "%s/%s", proc, de->d_name);
        if (stat(path, &st) != 0 || st.st_uid != uid)
            continue;
        snprintf(path, sizeof path, "%s/%s/exe", proc, de->d_name);
        ssize_t len = readlink(path, target, sizeof target - 1);
        if (len <= 0)
            continue;
        target[len] = '\0';
        if (strcmp(target, program) != 0)
            continue;
        n++;
        if (sig != 0)
            kill((pid_t)atoi(de->d_name), sig);
    }
    closedir(d);
    return n;
}

int gaudit_shared_lock_service(const char *home, unsigned uid, const char *how, const char *id,
                               const char *systemctl, const char *proc, const char *etc)
{
    int lock = gaudit_share_lock_find(id);
    int locking = how != NULL && strcmp(how, "lock") == 0;
    int unlocking = how != NULL && strcmp(how, "unlock") == 0;
    /* The user's own services only; the system's go through the helper. */
    if (lock != GAUDIT_LOCK_RYGEL && lock != GAUDIT_LOCK_WEBDAV && lock != GAUDIT_LOCK_REMOTE)
        return 2;
    if (!locking && !unlocking)
        return 2;
    /* Only as the collection sees it: locking what is unlocked, unlocking
     * the user's own lock (never the administrator's). */
    gaudit_share_where w = { .home = home, .uid = uid, .proc = proc, .etc = etc,
                             .smb_conf = "/nonexistent" };
    gaudit_share_services sv;
    gaudit_share_services_find(&w, &sv);
    int there = lock == GAUDIT_LOCK_RYGEL ? sv.rygel_installed
              : lock == GAUDIT_LOCK_REMOTE ? sv.rd_installed : sv.gnome_installed;
    if (!there || (locking && sv.locked[lock] != 0) || (unlocking && sv.locked[lock] != 1))
        return 2;
    const char *bin = systemctl != NULL ? systemctl : "/usr/bin/systemctl";
    int r = run_systemctl(bin, home, uid, locking ? "mask" : "unmask", gaudit_share_lock_unit(lock),
                          locking);
    if (r != 0)
        return 1;
    if (!locking)
        return 0;
    /* What runs outside the unit: asked to stop, then made to. */
    const char *p = proc != NULL ? proc : "/proc";
    const char *program = gaudit_share_lock_program(lock);
    if (signal_program(p, uid, program, SIGTERM) > 0) {
        for (int i = 0; i < 30 && signal_program(p, uid, program, 0) > 0; i++) {
            struct timespec t = { 0, 100 * 1000 * 1000 };
            nanosleep(&t, NULL);
        }
        signal_program(p, uid, program, SIGKILL);
        struct timespec t = { 0, 300 * 1000 * 1000 };
        nanosleep(&t, NULL);
    }
    return signal_program(p, uid, program, 0) == 0 ? 0 : 1;
}

int gaudit_shared_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/')
        return 1;
    const char *home = pw->pw_dir;
    if (argc == 3 && (strcmp(argv[2], "quick") == 0 || strcmp(argv[2], "full") == 0))
        return gaudit_shared_collect(home, (unsigned)getuid(), NULL, NULL, NULL,
                                     strcmp(argv[2], "full") == 0, stdout);
    if (argc == 5 && (strcmp(argv[2], "check") == 0 || strcmp(argv[2], "merge") == 0)) {
        gaudit_public_merge_result r = { 0 };
        if (!allowed(home, (unsigned)getuid(), argv[3], argv[4]))
            return report_moves(2, &r);
        int res = strcmp(argv[2], "check") == 0 ? gaudit_public_merge_check(home, argv[3], argv[4], &r)
                                                : gaudit_public_merge(home, argv[3], argv[4], &r);
        return report_moves(res < 0 ? 2 : res, &r);
    }
    if (argc == 4 && (strcmp(argv[2], "lock") == 0 || strcmp(argv[2], "unlock") == 0)) {
        int r = gaudit_shared_lock_service(home, (unsigned)getuid(), argv[2], argv[3], NULL, NULL, NULL);
        printf("(shared-locked (result \"%s\"))\n", r == 0 ? "done" : r == 1 ? "failed" : "refused");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (argc == 4 && strcmp(argv[2], "remove") == 0) {
        int res = allowed(home, (unsigned)getuid(), argv[3], NULL)
                      ? gaudit_public_remove_empty(home, argv[3]) : -1;
        printf("(shared-removed (result %d))\n", res < 0 ? 2 : res);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    return 2;
}
