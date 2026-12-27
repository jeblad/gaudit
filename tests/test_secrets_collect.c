/* SPDX-License-Identifier: GPL-3.0-only */
/* Private Files has one collection at three levels: everything the
 * known-locations check finds is in every level's collection, once; Quick
 * adds what the whole home folder holds by name, Normal what it holds by
 * content, Thorough caches too. Runs on a home built here, never the real
 * one. */
#include "private-files.h"
#include "secrets-mode.h"
#include "secret-scan.h"
#include "secrets.h"

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static char base[] = "/tmp/gaudit-collect-XXXXXX";

static void put(const char *rel, const char *content, mode_t mode)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", base, rel);
    for (char *p = path + strlen(base) + 1; *p != '\0'; p++)
        if (*p == '/') {
            *p = '\0';
            mkdir(path, 0755);
            *p = '/';
        }
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        perror(path);
        exit(1);
    }
    fputs(content, fp);
    fclose(fp);
    chmod(path, mode);
}

static int rm_one(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb; (void)flag; (void)ftw;
    return remove(path);
}

typedef struct {
    char paths[16][256];
    int n;
} known;

static void on_known(const char *rel, gaudit_private_rule rule, void *ctx)
{
    (void)rule;
    known *k = ctx;
    if (k->n < 16)
        snprintf(k->paths[k->n++], sizeof k->paths[0], "%s", rel[0] != '\0' ? rel : ".");
}

int main(void)
{
    if (mkdtemp(base) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    chmod(base, 0755);
    static const char key[] =
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "-----END OPENSSH PRIVATE KEY-----\n";
    put(".netrc", "machine example.org login me password x\n", 0644);  /* known, others */
    put(".ssh/id_ed25519", key, 0600);
    char ssh[512];
    snprintf(ssh, sizeof ssh, "%s/.ssh", base);
    chmod(ssh, 0755);                                                  /* known: ssh refuses */
    put("Desktop/copy.key", key, 0644);                                /* deep scan only */
    put("Documents/notes.txt", "nothing secret here\n", 0644);

    /* The known locations, as Home counts them. */
    known k = { .n = 0 };
    int problems = gaudit_private_files_each(base, getuid(), (gid_t)-1, on_known, &k);
    CHECK(problems == k.n && problems >= 2);

    struct passwd pw = { .pw_name = (char *)"nobody-here", .pw_dir = base,
                         .pw_uid = getuid(), .pw_gid = (gid_t)-2 };
    put("Downloads/id_rsa", key, 0644);         /* by its name at every level */
    put(".cache/tool/left.key", key, 0644);      /* a cache: Thorough only */
    for (int depth = GAUDIT_SECRETS_QUICK; depth <= GAUDIT_SECRETS_THOROUGH; depth++) {
        char *buf = NULL;
        size_t len = 0;
        FILE *out = open_memstream(&buf, &len);
        CHECK(out != NULL && gaudit_private_files_collect(&pw, (gaudit_secrets_depth)depth, out) == 0);
        fclose(out);

        gaudit_secret_finding f[64];
        int n = 0, read_limit_line = 0;
        gaudit_secrets_summary sum = { 0 };
        int have_sum = 0;
        for (char *line = strtok(buf, "\n"); line != NULL; line = strtok(NULL, "\n")) {
            gaudit_secret_finding one;
            int r = gaudit_secrets_parse_line(line, &one, &sum);
            CHECK(r >= 1 && r <= 5);
            if (r == 1 && n < 64)
                f[n++] = one;
            if (r == 2)
                have_sum = 1;
            read_limit_line += r == 5;
        }
        free(buf);
        CHECK(have_sum && sum.status == GAUDIT_SECRETS_OK && (int)sum.shown == n);
        /* Quick reads nothing, so it names no read limit. */
        CHECK(read_limit_line == (depth > GAUDIT_SECRETS_QUICK));

        /* The known locations' findings are there, each once, at every level. */
        for (int i = 0; i < k.n; i++) {
            int times = 0;
            for (int j = 0; j < n; j++)
                times += strcmp(f[j].path, k.paths[i]) == 0;
            if (times != 1) {
                fprintf(stderr, "depth %d: known finding %s listed %d times\n", depth, k.paths[i], times);
                failures++;
            }
        }
        int stray = 0, by_name = 0, ssh_key = 0, cache = 0;
        for (int j = 0; j < n; j++) {
            stray += strcmp(f[j].path, "Desktop/copy.key") == 0;
            cache += strcmp(f[j].path, ".cache/tool/left.key") == 0;
            if (strcmp(f[j].path, "Downloads/id_rsa") == 0)
                by_name += strcmp(f[j].reason, depth == GAUDIT_SECRETS_QUICK ? "ssh-key-name"
                                                                             : "openssh-private-key") == 0;
            ssh_key += strcmp(f[j].path, ".ssh/id_ed25519") == 0;
        }
        /* A key by its usual name at every level; one by content only once
         * files are read; a cache only at Thorough. */
        CHECK(by_name == 1 && ssh_key == 1);
        CHECK(stray == (depth > GAUDIT_SECRETS_QUICK));
        CHECK(cache == (depth == GAUDIT_SECRETS_THOROUGH));
        CHECK(n == k.n + 2 + (depth > GAUDIT_SECRETS_QUICK) + (depth == GAUDIT_SECRETS_THOROUGH));
    }

    /* Read limits: a key past the limit is not found; with every file read
     * in full it is, also one lying across two of the pieces read. */
    {
        size_t big = 1048576 + 512 * 1024;
        char *filler = malloc(big + sizeof key);
        CHECK(filler != NULL);
        if (filler != NULL) {
            memset(filler, 'a', big);
            for (size_t i = 79; i < big; i += 80)
                filler[i] = '\n';
            /* The key starts a little before the first piece ends. */
            size_t at = 1048576 - 40;
            filler[at - 1] = '\n';
            memcpy(filler + at, key, sizeof key - 1);
            filler[at + sizeof key - 1] = '\0';
            put("Documents/bigfile", filler, 0600);
            free(filler);
        }
        for (int all = 0; all <= 1; all++) {
            CHECK(gaudit_secret_scan_set_read_limit(all ? GAUDIT_SECRET_READ_ALL
                                                        : GAUDIT_SECRET_READ_LIMIT_DEFAULT) == 0);
            char *buf = NULL;
            size_t len = 0;
            FILE *out = open_memstream(&buf, &len);
            CHECK(out != NULL && gaudit_private_files_collect(&pw, GAUDIT_SECRETS_NORMAL, out) == 0);
            fclose(out);
            int found = 0;
            for (char *line = strtok(buf, "\n"); line != NULL; line = strtok(NULL, "\n")) {
                gaudit_secret_finding one;
                gaudit_secrets_summary sum;
                if (gaudit_secrets_parse_line(line, &one, &sum) == 1)
                    found += strcmp(one.path, "Documents/bigfile") == 0;
            }
            free(buf);
            CHECK(found == all);
        }
        CHECK(gaudit_secret_scan_set_read_limit(GAUDIT_SECRET_READ_LIMIT_DEFAULT) == 0);
        char big_path[600];
        snprintf(big_path, sizeof big_path, "%s/Documents/bigfile", base);
        remove(big_path);
    }

    /* The user's own list: names and patterns, matched at every level
     * within what the level searches; a path is refused, kept in its
     * place. A file the program's own rules know stays theirs, untagged. */
    put("work/creds.env", "A=1\n", 0644);
    put("work/plain.txt", "nothing\n", 0644);
    put("vault/two.key", key, 0644);   /* the program's own rule knows it at Normal */
    put("notes/hemmelig.txt", "x\n", 0640);
    const char *list[] = { "hemmelig.txt", "*.env", "plain.txt", "~/vault", "work/rel", "two.key" };
    for (int depth = GAUDIT_SECRETS_QUICK; depth <= GAUDIT_SECRETS_NORMAL; depth++) {
        gaudit_private_files_set_look_for(list, 6, 2);
        char *buf = NULL;
        size_t len = 0;
        FILE *out = open_memstream(&buf, &len);
        CHECK(out != NULL && gaudit_private_files_collect(&pw, (gaudit_secrets_depth)depth, out) == 0);
        fclose(out);
        gaudit_private_files_set_look_for(NULL, 0, GAUDIT_SECRETS_SHOW_UP_TO_DEFAULT);
        int lines = 0, refused = 0, own_line = 0, own_found = 0, seen_own_line = 0;
        int notes = 0, env = 0, plain = 0, two_own = 0, two_theirs = 0;
        gaudit_own_summary os = { 0 };
        for (char *line = strtok(buf, "\n"); line != NULL; line = strtok(NULL, "\n")) {
            gaudit_secret_finding one;
            gaudit_secrets_summary sum;
            gaudit_look_for_line lf;
            int r = gaudit_secrets_parse_line(line, &one, &sum);
            CHECK(r >= 1 && r <= 9);
            if (r == 8 && gaudit_secrets_parse_look_for(line, &lf) == 0) {
                lines++;
                refused += lf.status == GAUDIT_LOOK_FOR_REFUSED;
            }
            if (r == 9) {
                own_line++;
                CHECK(gaudit_secrets_parse_own(line, &os) == 0);
            }
            if (r == 2)
                CHECK(seen_own_line == 1);   /* the list's count before the summary */
            seen_own_line = own_line;
            if (r != 1)
                continue;
            CHECK(own_line == 0);   /* every finding before the counts */
            own_found += one.own > 0;
            if (strcmp(one.path, "notes/hemmelig.txt") == 0)
                notes += one.own == 1 && one.reach == GAUDIT_SECRET_GROUP;
            if (strcmp(one.path, "work/creds.env") == 0)
                env += one.own == 2;
            if (strcmp(one.path, "work/plain.txt") == 0)
                plain += one.own == 3;
            if (strcmp(one.path, "vault/two.key") == 0) {
                two_own += one.own == 6;
                two_theirs += one.own == 0;
            }
        }
        free(buf);
        CHECK(lines == 6 && refused == 2 && own_line == 1);
        CHECK(notes == 1 && env == 1 && plain == 1);
        /* At Quick nothing is read, so the list finds it; at Normal the
         * program's own rule knows it by content. */
        CHECK(two_own == (depth == GAUDIT_SECRETS_QUICK) && two_theirs == (depth == GAUDIT_SECRETS_NORMAL));
        CHECK(os.count == (unsigned)own_found && os.shown == os.count && os.show_up_to == 2);
    }

    nftw(base, rm_one, 16, FTW_DEPTH | FTW_PHYS);
    if (failures == 0)
        puts("secrets-collect: all checks passed");
    return failures == 0 ? 0 : 1;
}
