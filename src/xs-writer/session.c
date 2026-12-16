/* SPDX-License-Identifier: GPL-3.0-only */
/* One session with the user's side. See session.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "session.h"

#include "disks.h"
#include "record.h"
#include "sha256.h"
#include "store.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int in, out;
    char buf[64 * 1024];
    size_t start, end;
    int rootfd, topfd;
    /* The copy being written. */
    xs_copy cur;
    int curfd;
    int writing;     /* a new or resumed copy is open */
    int gone;        /* the user's side closed its end, or went away */
    int first;       /* the copies here were removed before this one, as the user said */
    char uuid[65];
    const xs_session_opts *opts;
} S;

static uint64_t free_of(const S *s)
{
    return s->opts && s->opts->free_bytes ? s->opts->free_bytes(s->rootfd) : xs_free(s->rootfd);
}

static int64_t now_of(const S *s)
{
    return s->opts && s->opts->now ? s->opts->now : (int64_t)time(NULL);
}

/* --- Reading and saying ----------------------------------------------------- */

static int fill(S *s)
{
    if (s->start > 0) {
        memmove(s->buf, s->buf + s->start, s->end - s->start);
        s->end -= s->start;
        s->start = 0;
    }
    if (s->end == sizeof s->buf)
        return -1;
    for (;;) {
        ssize_t n = read(s->in, s->buf + s->end, sizeof s->buf - s->end);
        if (n < 0 && errno == EINTR)
            continue;
        if (n == 0 || (n < 0 && errno == ECONNRESET))
            s->gone = 1;
        if (n <= 0)
            return -1;
        s->end += (size_t)n;
        return 0;
    }
}

/* A line without its newline, at most XS_LINE bytes, printable ASCII only. */
static int read_line(S *s, char line[XS_LINE + 1])
{
    for (;;) {
        char *nl = memchr(s->buf + s->start, '\n', s->end - s->start);
        if (nl) {
            size_t len = (size_t)(nl - (s->buf + s->start));
            if (len > XS_LINE)
                return -1;
            memcpy(line, s->buf + s->start, len);
            line[len] = '\0';
            s->start += len + 1;
            for (size_t i = 0; i < len; i++)
                if (line[i] < 0x20 || line[i] > 0x7e)
                    return -1;
            return 0;
        }
        if (s->end - s->start > XS_LINE || fill(s) != 0)
            return -1;
    }
}

/* Exactly len bytes, to out (or nowhere, when out is NULL, to keep the
 * framing after a failure), hashed into ctx. 0, -1 when the stream broke,
 * or the errno writing failed with (the rest is read all the same). */
static int read_bytes(S *s, size_t len, int out, gaudit_sha256 *ctx, int *werr)
{
    while (len > 0) {
        if (s->start == s->end && fill(s) != 0)
            return -1;
        size_t n = s->end - s->start;
        if (n > len)
            n = len;
        const char *p = s->buf + s->start;
        gaudit_sha256_update(ctx, p, n);
        if (out >= 0 && *werr == 0) {
            size_t left = n;
            while (left > 0) {
                ssize_t w = write(out, p, left);
                if (w < 0 && errno == EINTR)
                    continue;
                if (w <= 0) {
                    *werr = w < 0 ? errno : EIO;
                    break;
                }
                p += w;
                left -= (size_t)w;
            }
        }
        s->start += n;
        len -= n;
    }
    return 0;
}

static int say(S *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int say(S *s, const char *fmt, ...)
{
    char line[XS_LINE + 2];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line - 1, fmt, ap);
    va_end(ap);
    if (n < 0 || n > XS_LINE)
        return -1;
    line[n++] = '\n';
    const char *p = line;
    while (n > 0) {
        ssize_t w = write(s->out, p, (size_t)n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EPIPE || errno == ECONNRESET))
            s->gone = 1;
        if (w <= 0)
            return -1;
        p += w;
        n -= (int)w;
    }
    return 0;
}

static void hex(const unsigned char d[32], char out[65])
{
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", d[i]);
}

static int parse_u64(const char *t, uint64_t *v)
{
    if (!*t || *t == '-' || *t == '+')
        return -1;
    char *e;
    errno = 0;
    unsigned long long x = strtoull(t, &e, 10);
    if (errno || *e)
        return -1;
    *v = x;
    return 0;
}

static int parse_i64(const char *t, int64_t *v)
{
    if (!*t)
        return -1;
    char *e;
    errno = 0;
    long long x = strtoll(t, &e, 10);
    if (errno || *e)
        return -1;
    *v = x;
    return 0;
}

/* Splits a line at single spaces into at most max words. */
static size_t words(char *line, char **w, size_t max)
{
    size_t n = 0;
    char *p = line;
    while (n < max) {
        w[n++] = p;
        char *sp = strchr(p, ' ');
        if (!sp)
            return n;
        *sp = '\0';
        p = sp + 1;
    }
    return max + 1;   /* too many */
}

/* --- The README ------------------------------------------------------------- */

char *xs_readme_text(void)
{
    static const char text[] =
        XS_README_MARK "\n\n"
        "# Copies of your backup\n\n"
        "This disk holds encrypted copies of your backup, written by gAudit. Each copy is a folder "
        "in gaudit-extstore/, named after the Borg archive it was made from; when the same archive was "
        "copied again with other folders chosen, the name ends with + and eight more letters. It holds "
        "the copy in "
        "parts (part-0000.zst.age, part-0001.zst.age, …) and a manifest. A folder without a manifest "
        "is a copy that was not finished.\n\n"
        "## What you need\n\n"
        "- The age private key: the line that starts with AGE-SECRET-KEY-1. Without it you cannot read "
        "the copies. The key must be kept in a safe place. Write it down, or store it so you can reach it "
        "when it is needed.\n"
        "- The programs age, zstd and tar. On Debian and Ubuntu: sudo apt install age zstd\n"
        "- You do not need the passphrase of the backup program (Borg): the copies on this disk are "
        "opened with the age key alone.\n\n"
        "## On the computer that wrote the copies\n\n"
        "gAudit keeps this disk from being opened on that computer, so that nothing running on your "
        "account can change the copies. Open it on another computer. To open it on that one, take it "
        "out of the rotation in gAudit, or switch the secondary copies off; both ask for the "
        "administrator password.\n\n"
        "## Unpack a copy\n\n"
        "Put the private key in a file (key.txt below), go into the copy's folder, and run this. Each "
        "part is encrypted on its own, so each is decrypted in turn and the results joined:\n\n"
        "```\nmkdir -p ~/restored\n"
        "for p in part-*.zst.age; do age -d -i key.txt \"$p\" || exit 1; done | zstd -d | tar -x -C ~/restored\n"
        "```\n\n"
        "To see what a copy holds without unpacking it, end the line with tar -t instead. Delete key.txt "
        "afterwards.\n\n"
        "## Check a copy\n\n"
        "The manifest names each part with its size and checksum before and after encryption. This "
        "checks the parts on the disk, without the key:\n\n"
        "```\nawk '/^part /{print $6\"  \"$2}' manifest | sha256sum -c\n```\n\n"
        "The line “made” in the manifest is when the backup was made, in seconds since 1970; "
        "date -d @<number> shows it as a date.\n";
    return strdup(text);
}

/* --- The copies -------------------------------------------------------------- */

static int good(const xs_copy *c)
{
    return c->complete && !c->damaged;
}

/* Removes copies to make room for a new copy in the folder keep: unfinished ones,
 * then the oldest finished ones by keep_n, or while there is not room for
 * one as large as the newest plus a tenth; never the last good one. */
static int make_room(S *s, const char *keep, uint64_t keep_n, uint64_t *need, int last_too)
{
    xs_copy *c;
    size_t n;
    if (xs_list(s->topfd, &c, &n) != 0)
        return -1;
    size_t n_good = 0;
    uint64_t newest = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(c[i].folder, keep) == 0)
            continue;
        if (!c[i].complete) {
            if (xs_remove(s->topfd, c[i].folder) == 0)
                say(s, "removed %s", c[i].name);
            c[i].folder[0] = '\0';
        } else if (good(&c[i])) {
            n_good++;
            newest = c[i].bytes;
        }
    }
    *need = newest + newest / 10;
    for (size_t i = 0; i < n && n_good > (last_too ? 0u : 1u); i++) {
        if (!c[i].folder[0] || !c[i].complete || strcmp(c[i].folder, keep) == 0)
            continue;
        int by_count = keep_n > 0 && n_good >= keep_n;
        int by_room = keep_n == 0 && free_of(s) < *need;
        if (!by_count && !by_room)
            break;
        if (xs_remove(s->topfd, c[i].folder) == 0) {
            say(s, "removed %s", c[i].name);
            if (good(&c[i]))
                n_good--;
        }
    }
    xs_copies_free(c, n);
    return keep_n == 0 && free_of(s) < *need ? 1 : 0;
}

/* Room for one more part: while there is not, the oldest good copy other
 * than the one written goes, never the last. When none is left to remove,
 * the part is tried all the same: the last is often smaller. */
static void room_for_part(S *s)
{
    while (free_of(s) < XS_PART_MAX) {
        xs_copy *c;
        size_t n;
        if (xs_list(s->topfd, &c, &n) != 0)
            return;
        size_t n_good = 0, oldest = n;
        for (size_t i = 0; i < n; i++)
            if (good(&c[i]) && strcmp(c[i].folder, s->cur.folder) != 0 && n_good++ == 0)
                oldest = i;
        int rc = n_good > (s->first ? 0u : 1u) ? xs_remove(s->topfd, c[oldest].folder) : -1;
        if (rc == 0)
            say(s, "removed %s", c[oldest].name);
        xs_copies_free(c, n);
        if (rc != 0)
            return;
    }
}

static int state(S *s)
{
    xs_copy *c;
    size_t n;
    if (xs_list(s->topfd, &c, &n) != 0)
        return -1;
    int rc = 0;
    for (size_t i = 0; i < n && rc == 0; i++) {
        rc = say(s, "copy %s %" PRId64 " %s %d %d %" PRIu64 " %zu", c[i].name, c[i].made,
                 c[i].selection[0] ? c[i].selection : "-", c[i].complete, c[i].damaged, c[i].bytes, c[i].n_parts);
        for (size_t j = 0; !c[i].complete && j < c[i].n_parts && rc == 0; j++) {
            const xs_part *p = &c[i].parts[j];
            rc = say(s, "part %s %" PRIu64 " %s %" PRIu64 " %s", p->name, p->plain, p->plain_sha, p->enc, p->enc_sha);
        }
    }
    xs_copies_free(c, n);
    if (rc == 0)
        rc = say(s, "free %" PRIu64 " %d", free_of(s), xs_readonly(s->rootfd));
    return rc == 0 ? say(s, "end") : -1;
}

static void close_cur(S *s)
{
    if (s->curfd >= 0)
        close(s->curfd);
    s->curfd = -1;
    xs_copy_clear(&s->cur);
    s->writing = 0;
}

/* 1 when folder holds a finished copy, read into have. */
static int finished_in(S *s, const char *folder, xs_copy *have)
{
    int cfd = openat(s->topfd, folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0)
        return 0;
    snprintf(have->folder, sizeof have->folder, "%s", folder);
    int ok = xs_notes_read(cfd, 1, have) == 0;
    close(cfd);
    return ok;
}

/* Whether the whole copies here, but for the one in keep, could go first
 * to make room (need) for a new one: only when that would make room, and
 * another disk has a whole copy not older than the newest here, by root's
 * record. Its record, or -1. */
static int could_go_first(S *s, const char *keep, uint64_t need, xs_record *rec)
{
    if (!s->opts || !s->opts->record || !s->opts->disks || xs_record_read(s->opts->record, rec) != 0)
        return -1;
    xs_copy *c;
    size_t n;
    if (xs_list(s->topfd, &c, &n) != 0)
        return -1;
    size_t n_good = 0;
    uint64_t freed = 0;
    int64_t newest = INT64_MIN;
    for (size_t i = 0; i < n; i++)
        if (good(&c[i]) && strcmp(c[i].folder, keep) != 0) {
            n_good++;
            freed += c[i].bytes;
            if (c[i].made > newest)
                newest = c[i].made;
        }
    xs_copies_free(c, n);
    if (n_good == 0 || free_of(s) + freed < need)
        return -1;
    return xs_record_other(rec, s->opts->disks, s->uuid, newest, now_of(s));
}

static int cmd_new(S *s, char **w, size_t n_words)
{
    xs_copy c = { 0 };
    uint64_t keep, first = 0, form = 0;
    if (!xs_archive_ok(w[1]) || parse_i64(w[2], &c.made) != 0 || !xs_sha_ok(w[3]) || !xs_recipient_ok(w[4]) ||
        parse_u64(w[5], &keep) != 0 || keep > 1000 || (n_words >= 7 && (parse_u64(w[6], &first) != 0 || first > 1))
        || (n_words == 8 && (parse_u64(w[7], &form) != 0 || form > 1)))
        return -1;
    close_cur(s);
    if (xs_readonly(s->rootfd))
        return say(s, "error readonly");
    /* Finished already, with the same folders: nothing to write. One
     * finished with other folders stays: the new one goes in a folder of
     * its own, so it is never removed before the new one is finished. */
    char own[XS_FOLDER_MAX + 1], folder[XS_FOLDER_MAX + 1];
    xs_folder_name(w[1], w[3], 0, own);
    int own_finished = 0;
    for (int other = 0; other < 2; other++) {
        xs_folder_name(w[1], w[3], other, folder);
        xs_copy have = { 0 };
        int finished = 0;
        if (finished_in(s, folder, &have)) {
            finished = 1;
            if (strcmp(have.selection, w[3]) == 0) {
                xs_copy_clear(&have);
                return say(s, "already");
            }
        }
        int kept = s->opts && s->opts->has_copy ? s->opts->has_copy(folder, w[3], s->opts->whole_data) : 0;
        if (kept == 1) {
            xs_copy_clear(&have);
            return say(s, "already");
        }
        finished |= kept == 2;
        xs_copy_clear(&have);
        if (!other)
            own_finished = finished;
        else if (finished)
            return say(s, "error io %d", EEXIST);   /* another selection with the same first eight */
    }
    /* A copy moved here keeps the name it had, where that is free: the
     * archive's own name, or with its selection's first eight. */
    xs_folder_name(w[1], w[3], own_finished || form == 1, folder);
    char *readme = xs_readme_text();
    if (readme)
        (void)xs_readme(s->rootfd, readme, strlen(readme));
    free(readme);
    uint64_t need = 0;
    int full = make_room(s, folder, keep, &need, 0);
    if (full < 0)
        return say(s, "error io %d", errno);
    if (full) {
        /* Not room for two: the copies here may go first, once the user
         * has said yes and while another disk has a whole copy. */
        xs_record rec;
        int other = could_go_first(s, folder, need, &rec);
        if (first && other >= 0) {
            /* This disk has no whole copy from now on, until this one is
             * finished: it no longer stands in for another. */
            if (xs_record_note(s->opts->record, s->uuid, NULL, 0, 0) != 0)
                return say(s, "error io %d", errno);
            s->first = 1;
            fprintf(stderr, "gaudit-xs-writer: the copies on %s are removed first, as the user said yes; "
                            "the copy on %s stands in\n", s->uuid, rec.w[other].uuid);
            full = make_room(s, folder, keep, &need, 1);
            if (full < 0)
                return say(s, "error io %d", errno);
        }
        if (full && !first && other >= 0)
            return say(s, "error noroom %" PRIu64 " %s %" PRId64, need, rec.w[other].uuid, rec.w[other].made);
        if (full)
            return say(s, "error noroom %" PRIu64, need);
    }
    (void)xs_remove(s->topfd, folder);   /* an unfinished one, never a finished one (above) */
    if (mkdirat(s->topfd, folder, 0755) != 0 ||
        (s->curfd = openat(s->topfd, folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0)
        return say(s, "error io %d", errno);
    snprintf(c.name, sizeof c.name, "%s", w[1]);
    snprintf(c.folder, sizeof c.folder, "%s", folder);
    memcpy(c.selection, w[3], 65);
    snprintf(c.recipient, sizeof c.recipient, "%s", w[4]);
    s->cur = c;
    s->writing = 1;
    return say(s, "ok");
}

static int cmd_resume(S *s, char **w)
{
    if (!xs_archive_ok(w[1]) || !xs_sha_ok(w[2]) || !xs_recipient_ok(w[3]))
        return -1;
    close_cur(s);
    if (xs_readonly(s->rootfd))
        return say(s, "error readonly");
    /* The unfinished copy of this archive with these folders: in the
     * archive's own folder, or the one beside a finished copy. */
    int cfd = -1, seen = 0;
    xs_copy c = { 0 };
    for (int other = 0; other < 2 && cfd < 0; other++) {
        char folder[XS_FOLDER_MAX + 1];
        xs_folder_name(w[1], w[2], other, folder);
        int fd = openat(s->topfd, folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            continue;
        seen = 1;
        xs_copy_clear(&c);
        snprintf(c.folder, sizeof c.folder, "%s", folder);
        struct stat st;
        if (fstatat(fd, "manifest", &st, AT_SYMLINK_NOFOLLOW) != 0 && xs_notes_read(fd, 0, &c) == 0 &&
            strcmp(c.selection, w[2]) == 0 && (!c.recipient[0] || strcmp(c.recipient, w[3]) == 0))
            cfd = fd;
        else
            close(fd);
    }
    if (cfd < 0) {
        xs_copy_clear(&c);
        return say(s, seen ? "error mismatch" : "error notfound");
    }
    /* The parts written already, read back from the disk: it was perhaps
     * taken out while they were written. */
    for (size_t i = 0; i < c.n_parts; i++) {
        uint64_t size;
        char sha[65];
        if (xs_read_back(cfd, c.parts[i].name, &size, sha) != 0 || size != c.parts[i].enc ||
            strcmp(sha, c.parts[i].enc_sha) != 0) {
            xs_copy_clear(&c);
            close(cfd);
            return say(s, "error stored");
        }
    }
    snprintf(c.recipient, sizeof c.recipient, "%s", w[3]);
    s->cur = c;
    s->curfd = cfd;
    s->writing = 1;
    return say(s, "ok %zu", c.n_parts);
}

static int cmd_part(S *s, char **w)
{
    xs_part p = { 0 };
    (void)w;
    if (!s->writing || s->cur.n_parts >= XS_MAX_PARTS)
        return -1;
    xs_part_name(s->cur.n_parts, p.name, sizeof p.name);
    room_for_part(s);
    char tmp[48];
    snprintf(tmp, sizeof tmp, "%s.partial", p.name);
    int file = openat(s->curfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    int werr = file < 0 ? errno : 0;
    gaudit_sha256 ctx;
    gaudit_sha256_init(&ctx);
    char line[XS_LINE + 1];
    /* The stream broken or out of order: the part is never kept, and its
     * file is closed, so the disk can be unmounted cleanly. */
    for (;;) {
        char *v[5];
        if (read_line(s, line) != 0)
            goto broken;
        size_t n = words(line, v, 4);
        uint64_t len;
        if (n == 2 && strcmp(v[0], "data") == 0 && parse_u64(v[1], &len) == 0 && len > 0 && len <= XS_CHUNK) {
            if (p.enc + len > XS_PART_MAX)
                goto broken;
            if (read_bytes(s, (size_t)len, file, &ctx, &werr) != 0)
                goto broken;
            p.enc += len;
            continue;
        }
        if (n == 4 && strcmp(v[0], "end") == 0 && parse_u64(v[1], &p.plain) == 0 && p.plain > 0 &&
            p.plain <= XS_PART_PLAIN && xs_sha_ok(v[2]) && xs_sha_ok(v[3])) {
            memcpy(p.plain_sha, v[2], 65);
            memcpy(p.enc_sha, v[3], 65);
            break;
        }
        goto broken;
    }
    if (werr == 0 && fsync(file) != 0)
        werr = errno;
    if (file >= 0 && close(file) != 0 && werr == 0)
        werr = errno;
    unsigned char d[32];
    char got[65];
    gaudit_sha256_final(&ctx, d);
    hex(d, got);
    if (strcmp(got, p.enc_sha) != 0 || p.enc == 0) {
        unlinkat(s->curfd, tmp, 0);
        return -1;   /* the user's side sent other than it said */
    }
    if (werr != 0) {
        unlinkat(s->curfd, tmp, 0);
        if (xs_readonly(s->rootfd))
            return say(s, "error readonly");
        if (werr == ENOSPC)
            return say(s, "error full");
        return say(s, "error io %d", werr);
    }
    /* Read back from the disk itself: it must hold what came. */
    uint64_t size;
    char back[65];
    int rerr = xs_read_back(s->curfd, tmp, &size, back);
    if (rerr != 0)
        return say(s, "error io %d", rerr);
    if (size != p.enc || strcmp(back, p.enc_sha) != 0) {
        unlinkat(s->curfd, tmp, 0);
        return say(s, "error stored");
    }
    if (renameat(s->curfd, tmp, s->curfd, p.name) != 0)
        return say(s, "error io %d", errno);
    xs_part *grown = realloc(s->cur.parts, (s->cur.n_parts + 1) * sizeof *grown);
    if (!grown)
        return -1;
    s->cur.parts = grown;
    s->cur.parts[s->cur.n_parts++] = p;
    s->cur.bytes += p.enc;
    /* Noted after each part, so an interrupted copy can go on. */
    char *text = xs_notes_text(&s->cur, 0, NULL);
    int rc = xs_note_write(s->curfd, "progress", text, strlen(text));
    free(text);
    if (rc != 0)
        return say(s, "error io %d", errno);
    return say(s, "stored %" PRIu64, p.enc);

broken:
    if (file >= 0) {
        close(file);
        unlinkat(s->curfd, tmp, 0);
    }
    return -1;
}

static int cmd_finish(S *s)
{
    if (!s->writing || s->cur.n_parts == 0)
        return -1;
    /* Each part was read back once it was written; read back again, all
     * of them, before the copy is said to be finished: what was written
     * after a part may have damaged it, on a stick whose table or cells
     * give way. Unfinished then, so it is never counted as whole. How
     * long it took is said in the journal. */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (size_t i = 0; i < s->cur.n_parts; i++) {
        const xs_part *p = &s->cur.parts[i];
        uint64_t size;
        char sha[65];
        int rerr = xs_read_back(s->curfd, p->name, &size, sha);
        if (rerr != 0)
            return say(s, "error io %d", rerr);
        if (size != p->enc || strcmp(sha, p->enc_sha) != 0)
            return say(s, "error stored");
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    fprintf(stderr, "gaudit-xs-writer: read back %zu parts, %.1f GB, in %.0f s (%.0f MB/s)\n", s->cur.n_parts,
            (double)s->cur.bytes / 1e9, secs, secs > 0 ? (double)s->cur.bytes / 1e6 / secs : 0.0);
    char when[32];
    time_t now = time(NULL);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));
    char *text = xs_notes_text(&s->cur, 1, when);
    int rc = xs_note_write(s->curfd, "manifest", text, strlen(text));
    free(text);
    if (rc != 0)
        return say(s, "error io %d", errno);
    unlinkat(s->curfd, "progress", 0);
    fsync(s->curfd);
    /* Noted in root's record: this disk has a whole copy, which may stand
     * in while another disk's copies go first. */
    if (s->opts && s->opts->record &&
        xs_record_note(s->opts->record, s->uuid, s->cur.name, s->cur.made, now_of(s)) != 0)
        fprintf(stderr, "gaudit-xs-writer: %s could not be noted: %s\n", s->opts->record, strerror(errno));
    char folder[XS_FOLDER_MAX + 1];
    snprintf(folder, sizeof folder, "%s", s->cur.folder);
    close_cur(s);
    /* Kept by root: the whole copy goes from staging into the container. */
    if (s->opts && s->opts->whole) {
        int werr = s->opts->whole(s->topfd, folder, s->opts->whole_data);
        if (werr != 0)
            return say(s, "error io %d", werr);
    }
    return say(s, "done");
}

/* --- Reading a copy out (the container) ------------------------------------------ */

static int put_raw(S *s, const void *buf, size_t len)
{
    const char *p = buf;
    while (len > 0) {
        ssize_t w = write(s->out, p, len);
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EPIPE || errno == ECONNRESET))
            s->gone = 1;
        if (w <= 0)
            return -1;
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

static int get_file(void *ctx, const char *name, uint64_t size)
{
    return say(ctx, "file %s %llu", name, (unsigned long long)size);
}

static int get_data(void *ctx, const void *data, size_t len)
{
    const char *p = data;
    while (len > 0) {
        size_t n = len < XS_CHUNK ? len : XS_CHUNK;
        if (say(ctx, "data %zu", n) != 0 || put_raw(ctx, p, n) != 0)
            return -1;
        p += n;
        len -= n;
    }
    return 0;
}

static int cmd_get(S *s, char **w)
{
    if (s->writing || s->opts == NULL || s->opts->get == NULL || !xs_box_folder_ok(w[1]))
        return say(s, "error protocol") == 0 ? 0 : -1;
    int rc = s->opts->get(w[1], get_file, get_data, s, s->opts->whole_data);
    if (s->gone)
        return -1;
    /* Something said half way cannot be taken back: the user's side sees
     * the error after what came, and throws it away. */
    return say(s, rc == 0 ? "end" : rc == ENOENT ? "error notfound" : "error io") == 0 ? 0 : -1;
}

int xs_session(int in, int out, xs_open_disk open_disk, void *data, const xs_session_opts *opts)
{
    S *s = calloc(1, sizeof *s);
    if (!s)
        return -1;
    s->in = in;
    s->out = out;
    s->rootfd = s->topfd = s->curfd = -1;
    s->opts = opts;
    int rc = -1;
    char line[XS_LINE + 1];
    char *w[8];

    if (read_line(s, line) != 0 || words(line, w, 3) != 3 || strcmp(w[0], "gaudit-xs") != 0 ||
        strcmp(w[1], "1") != 0 || !xs_uuid_ok(w[2])) {
        say(s, "error protocol");
        goto out;
    }
    const char *code = "disk";
    snprintf(s->uuid, sizeof s->uuid, "%s", w[2]);
    s->rootfd = open_disk(w[2], &code, data);
    if (s->rootfd < 0) {
        say(s, "error %s", code);
        goto out;
    }
    if ((s->topfd = xs_top_open(s->rootfd)) < 0) {
        say(s, xs_readonly(s->rootfd) ? "error readonly" : "error io %d", errno);
        goto out;
    }
    if (say(s, "ready") != 0 || state(s) != 0)
        goto out;

    for (;;) {
        if (read_line(s, line) != 0)
            break;   /* the user's side went away: an unfinished copy stays */
        size_t n = words(line, w, 8);
        int r;
        if ((n == 6 || n == 7 || n == 8) && strcmp(w[0], "new") == 0)
            r = cmd_new(s, w, n);
        else if (n == 4 && strcmp(w[0], "resume") == 0)
            r = cmd_resume(s, w);
        else if (n == 1 && strcmp(w[0], "part") == 0)
            r = cmd_part(s, w);
        else if (n == 1 && strcmp(w[0], "finish") == 0)
            r = cmd_finish(s);
        else if (n == 2 && strcmp(w[0], "get") == 0)
            r = cmd_get(s, w);
        else if (n == 1 && strcmp(w[0], "quit") == 0) {
            rc = 0;
            break;
        } else
            r = -1;
        if (r != 0) {
            if (!s->gone)
                say(s, "error protocol");
            break;
        }
    }
    /* Gone without quit: stopped from the user's side (a kill, a logout,
     * the disk's unit stopped), not something wrong here. */
    if (rc != 0 && s->gone) {
        rc = XS_SESSION_GONE;
        if (s->writing)
            fprintf(stderr, "gaudit-xs-writer: the copy %s was stopped before it was finished, "
                            "and can be resumed\n", s->cur.name);
    }
out:
    close_cur(s);
    if (s->topfd >= 0) {
        syncfs(s->topfd);
        close(s->topfd);
    }
    if (s->rootfd >= 0)
        close(s->rootfd);
    free(s);
    return rc;
}
