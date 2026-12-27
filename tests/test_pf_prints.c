/* SPDX-License-Identifier: GPL-3.0-only */
/* The fingerprints of Private Files' search on a schedule: only files
 * others can read count, each by its whole path and the user's key; what
 * is new and what is gone are counted; the file keeping them round-trips,
 * is the user's alone, and one that is not the program's counts as none. */
#define _GNU_SOURCE
#include "prints.h"

#include <glib/gstdio.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static GPtrArray *lines_of(const char *const *l)
{
    GPtrArray *a = g_ptr_array_new_with_free_func(g_free);
    for (; *l != NULL; l++)
        g_ptr_array_add(a, g_strdup(*l));
    return a;
}

int main(void)
{
    static const guint8 key[] = "a key of the user's own, 32 bytes";
    static const guint8 other_key[] = "another user's key, also 32 byte";
    static const char *const one[] = {
        "(area (index 0) (path \"/home/u\") (status 0) (remote 0) (exact 1))",
        "(secret (area 0) (path \".netrc\") (reason \"netrc\") (mode 420) (reach 3) (owned 1) (exact 1))",
        "(secret (area 0) (path \"work/deploy\") (reason \"x\") (mode 416) (reach 2) (owned 1) (exact 1))",
        "(secret (area 0) (path \".ssh/id_ed25519\") (reason \"x\") (mode 384) (reach 0) (owned 1) (exact 1))",
        "(secret (area 0) (path \"own\") (reason \"x\") (mode 416) (reach 1) (owned 1) (exact 1))",
        "(secrets (status 0) (count 4) (shown 4) (others 1) (groups 1) (truncated 0))",
        NULL,
    };
    g_autoptr(GPtrArray) l1 = lines_of(one);
    g_autoptr(GPtrArray) p1 = gaudit_pf_prints_from_lines(l1, key, sizeof key - 1);
    /* Only what others can read: every account, or another group; the
     * user's own private group counts as the user. */
    CHECK(p1->len == 2);
    for (guint i = 0; i < p1->len; i++)
        CHECK(strlen(g_ptr_array_index(p1, i)) == 64);
    /* The same files give the same prints; another key, others. */
    g_autoptr(GPtrArray) p1b = gaudit_pf_prints_from_lines(l1, key, sizeof key - 1);
    g_autoptr(GPtrArray) p1o = gaudit_pf_prints_from_lines(l1, other_key, sizeof other_key - 1);
    guint added, gone;
    gaudit_pf_prints_compare(p1, p1b, &added, &gone);
    CHECK(added == 0 && gone == 0);
    gaudit_pf_prints_compare(p1, p1o, &added, &gone);
    CHECK(added == 2 && gone == 2);

    /* Only a search that went through counts. */
    CHECK(gaudit_pf_prints_complete(l1));
    static const char *const failed[] = {
        "(area (index 0) (path \"/home/u\") (status 0) (remote 0) (exact 1))",
        "(secrets (status 1) (count 0) (shown 0) (others 0) (groups 0) (truncated 0))",
        NULL,
    };
    g_autoptr(GPtrArray) lf = lines_of(failed);
    CHECK(!gaudit_pf_prints_complete(lf));
    static const char *const no_summary[] = {
        "(area (index 0) (path \"/home/u\") (status 0) (remote 0) (exact 1))",
        NULL,
    };
    g_autoptr(GPtrArray) ln = lines_of(no_summary);
    CHECK(!gaudit_pf_prints_complete(ln));

    /* One fixed, one new: one added, one gone. */
    static const char *const two[] = {
        "(area (index 0) (path \"/home/u\") (status 0) (remote 0) (exact 1))",
        "(secret (area 0) (path \".netrc\") (reason \"netrc\") (mode 420) (reach 3) (owned 1) (exact 1))",
        "(secret (area 0) (path \"Downloads/id_rsa\") (reason \"x\") (mode 420) (reach 3) (owned 1) (exact 1))",
        NULL,
    };
    g_autoptr(GPtrArray) l2 = lines_of(two);
    g_autoptr(GPtrArray) p2 = gaudit_pf_prints_from_lines(l2, key, sizeof key - 1);
    gaudit_pf_prints_compare(p1, p2, &added, &gone);
    CHECK(added == 1 && gone == 1);
    /* Nothing before: all new. */
    gaudit_pf_prints_compare(NULL, p2, &added, &gone);
    CHECK(added == 2 && gone == 0);

    /* Kept and read back, the user's alone; no path in the file. */
    g_autofree char *dir = g_dir_make_tmp("gaudit-prints-XXXXXX", NULL);
    CHECK(dir != NULL);
    g_autofree char *file = g_build_filename(dir, "prints", NULL);
    CHECK(gaudit_pf_prints_read(file) == NULL);   /* none yet */
    CHECK(gaudit_pf_prints_write(file, p2));
    struct stat st;
    CHECK(stat(file, &st) == 0 && (st.st_mode & 07777) == 0600);
    g_autofree char *text = NULL;
    CHECK(g_file_get_contents(file, &text, NULL, NULL) && strstr(text, "id_rsa") == NULL
          && strstr(text, "netrc") == NULL);
    g_autoptr(GPtrArray) back = gaudit_pf_prints_read(file);
    CHECK(back != NULL);
    if (back != NULL) {
        gaudit_pf_prints_compare(p2, back, &added, &gone);
        CHECK(back->len == p2->len && added == 0 && gone == 0);
    }
    /* A file changed by hand, or not the program's, counts as none. */
    CHECK(g_file_set_contents(file, "gaudit-pf-prints 1\nnot a print\n", -1, NULL));
    g_autoptr(GPtrArray) bad = gaudit_pf_prints_read(file);
    CHECK(bad != NULL && bad->len == 0);
    /* A link is never followed. */
    g_autofree char *link = g_build_filename(dir, "link", NULL);
    CHECK(symlink(file, link) == 0);
    CHECK(gaudit_pf_prints_read(link) == NULL);
    CHECK(!gaudit_pf_prints_write(link, p2) || (lstat(link, &st) == 0 && !S_ISLNK(st.st_mode)));
    g_unlink(link);
    g_unlink(file);
    g_rmdir(dir);

    if (failures == 0)
        puts("pf-prints: all checks passed");
    return failures == 0 ? 0 : 1;
}
