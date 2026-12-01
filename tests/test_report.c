/* SPDX-License-Identifier: GPL-3.0-only */
/* A plugin's report, as the GUI parses it: what the engine writes for
 * Private Files is accepted, anything off the format is refused, and
 * texts are filled in from their {key} placeholders, never as formats. */
#include "gaudit-report.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

/* The view's icons are not under test. */
GtkWidget *gaudit_verdict_icon_new(gaudit_verdict verdict);
GtkWidget *gaudit_verdict_icon_new(gaudit_verdict verdict)
{
    (void)verdict;
    return NULL;
}
GtkWidget *gaudit_section_title_new(const char *text);
GtkWidget *gaudit_section_title_new(const char *text)
{
    (void)text;
    return NULL;
}

static GauditReport *parse_file(const char *path)
{
    gchar *text = NULL;
    if (!g_file_get_contents(path, &text, NULL, NULL))
        return NULL;
    gchar **lines = g_strsplit(g_strchomp(text), "\n", -1);
    GauditReport *r = gaudit_report_parse((const char *const *)lines, g_strv_length(lines));
    g_strfreev(lines);
    g_free(text);
    return r;
}

static GauditReport *parse_one(const char *head, const char *line)
{
    const char *lines[] = { head, line };
    return gaudit_report_parse(lines, line != NULL ? 2 : 1);
}

#define HEAD "(report (verdict ok) (title (msg \"T\")) (description (text \"D\")))"

int main(int argc, char *argv[])
{
    if (argc != 2)
        return 2;
    char path[1024];

    snprintf(path, sizeof path, "%s/private-files-1.out", argv[1]);
    GauditReport *r = parse_file(path);
    CHECK(r != NULL);
    if (r != NULL) {
        CHECK(gaudit_report_verdict(r) == GAUDIT_VERDICT_WARNING);
        char *t = gaudit_report_title(r, "gaudit-test-none");
        CHECK(strcmp(t, "2 secrets can be read by others") == 0);
        g_free(t);
        gaudit_report_free(r);
    }
    snprintf(path, sizeof path, "%s/private-files-2.out", argv[1]);
    r = parse_file(path);
    CHECK(r != NULL && gaudit_report_verdict(r) == GAUDIT_VERDICT_UNKNOWN);
    gaudit_report_free(r);

    /* Placeholders: known ones filled, unknown ones left, formats inert. */
    r = parse_one("(report (verdict ok) (title (msg \"{a} and {b} %s %n\" (a 1))) (description (text \"\")))", NULL);
    CHECK(r != NULL);
    if (r != NULL) {
        char *t = gaudit_report_title(r, "gaudit-test-none");
        CHECK(strcmp(t, "1 and {b} %s %n") == 0);
        g_free(t);
        gaudit_report_free(r);
    }
    /* A nested message as a value. */
    r = parse_one("(report (verdict ok) (title (msg \"x {k}\" (k (msgn \"one\" \"many {n}\" 3 (n 3))))) (description (text \"\")))", NULL);
    CHECK(r != NULL);
    if (r != NULL) {
        char *t = gaudit_report_title(r, "gaudit-test-none");
        CHECK(strcmp(t, "x many 3") == 0);
        g_free(t);
        gaudit_report_free(r);
    }

    static const char *const bad_heads[] = {
        "(report (verdict fine) (title (msg \"T\")) (description (msg \"D\")))",
        "(report (verdict ok) (title (msg \"T\")))",
        "(report (verdict ok) (title (msg \"T\")) (description (msg \"D\")) (extra 1))",
        "(report (verdict ok) (title (msg \"T\")) (title (msg \"T\")) (description (msg \"D\")))",
        "(report (verdict ok) (title \"T\") (description (msg \"D\")))",
        "(report (verdict ok) (title (msg \"T\\n\")) (description (msg \"D\")))",
        "(report (verdict ok) (title (msg \"T\")) (description (msg \"D\"))) trailing",
        "(section (title (msg \"T\")) (description (msg \"D\")))",
        "(report (verdict OK) (title (msg \"T\")) (description (msg \"D\")))",
    };
    /* One chevron in a group's header (John, 2026-12-01): a fix by id and
     * item, as a row's. */
    r = parse_one(HEAD, "(section (title (msg \"T\")) (description (msg \"D\")) (fix extstore (item 4)))");
    CHECK(r != NULL);
    if (r != NULL)
        gaudit_report_free(r);
    const char *bad_header_fix[] = {
        "(section (title (msg \"T\")) (description (msg \"D\")) (fix \"extstore\" (item 4)))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (fix extstore (item -1)))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (fix extstore))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (fix extstore (item 4)) (fix x (item 1)))",
    };
    for (size_t i = 0; i < sizeof bad_header_fix / sizeof bad_header_fix[0]; i++) {
        r = parse_one(HEAD, bad_header_fix[i]);
        CHECK(r == NULL);
        if (r != NULL)
            gaudit_report_free(r);
    }
    /* A note's wiki page by a plain name only: never an address or a path. */
    r = parse_one(HEAD, "(note (msg \"N\") (more \"Cloud-Services\"))");
    CHECK(r != NULL);
    if (r != NULL)
        gaudit_report_free(r);
    const char *bad_more[] = {
        "(note (msg \"N\") (more \"https://example.com\"))",
        "(note (msg \"N\") (more \"../Home\"))",
        "(note (msg \"N\") (more \"\"))",
        "(note (msg \"N\") (more Page))",
        "(note (msg \"N\") (link \"Cloud-Services\"))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (more \"Cloud-Services\"))",
    };
    for (size_t i = 0; i < sizeof bad_more / sizeof bad_more[0]; i++) {
        r = parse_one(HEAD, bad_more[i]);
        CHECK(r == NULL);
        if (r != NULL)
            gaudit_report_free(r);
    }
    for (size_t i = 0; i < sizeof bad_heads / sizeof bad_heads[0]; i++) {
        r = parse_one(bad_heads[i], NULL);
        if (r != NULL) {
            fprintf(stderr, "accepted: %s\n", bad_heads[i]);
            failures++;
            gaudit_report_free(r);
        }
    }
    static const char *const bad_lines[] = {
        "(row (verdict ok) (title (text \"x\")))",
        "(row (verdict ok) (title (text \"x\")) (subtitle (text \"y\")) (fix make-private))",
        "(row (verdict ok) (title (text \"x\")) (subtitle (text \"y\")) (fix make-private (item -1)))",
        "(row (verdict ok) (title (text \"x\")) (subtitle (text \"y\")) (fix \"rm -rf ~\" (item 0)))",
        "(note \"plain\")",
        "(note (msg \"x\" (k)))",
        "(note (msg \"x\" (\"k\" 1)))",
        "(script (msg \"x\"))",
        "(note (msg \"x\" (k (msg \"y\" (k (msg \"z\" (k (msg \"w\" (k (msg \"v\"))))))))))",
        /* Advice is never the report's own verdict. */
        "(report (verdict advice) (title (msg \"x\")) (description (msg \"y\")))",
        "(row (verdict hint) (title (msg \"x\")) (subtitle (msg \"y\")))",
    };
    for (size_t i = 0; i < sizeof bad_lines / sizeof bad_lines[0]; i++) {
        r = parse_one(HEAD, bad_lines[i]);
        if (r != NULL) {
            fprintf(stderr, "accepted: %s\n", bad_lines[i]);
            failures++;
            gaudit_report_free(r);
        }
    }
    /* Home's rows come from the groups only (John, 2026-11-29): a rule
     * giving its own is refused. */
    r = parse_one(HEAD, "(home (verdict advice) (title (msg \"x\")) (subtitle (msg \"y\")))");
    CHECK(r == NULL);
    gaudit_report_free(r);
    r = parse_one(HEAD, "(row (verdict warning) (title (text \"~/x\")) (subtitle (msg \"y\")) (fix make-private (item 3)))");
    CHECK(r != NULL);
    gaudit_report_free(r);
    /* A recommendation on page 2: taken, and it leaves the verdict as it is. */
    r = parse_one(HEAD, "(row (verdict advice) (title (msg \"x\")) (subtitle (msg \"y\")) (fix automatic-on (item 4)))");
    CHECK(r != NULL);
    gaudit_report_free(r);

    /* Home's rows from the groups (John, 2026-11-29): one per group, its
     * title, the worst verdict, the short titles of the rows that give it
     * (an empty short not listed), the summary when all is fine, and none
     * for a group of facts. */
    {
        const char *lines[] = {
            HEAD,
            "(section (title (text \"A\")) (description (text \"\")))",
            "(row (verdict ok) (title (text \"fine\")) (subtitle (text \"\")))",
            "(row (verdict warning) (title (text \"one\")) (subtitle (text \"\")))",
            "(row (verdict warning) (title (text \"two long\")) (subtitle (text \"\")) (short (text \"two\")))",
            "(row (verdict warning) (title (text \"detail\")) (subtitle (text \"\")) (short (text \"\")))",
            "(row (verdict warning) (title (text \"one\")) (subtitle (text \"again\")))",
            "(row (verdict advice) (title (text \"adv\")) (subtitle (text \"\")))",
            "(section (title (text \"B\")) (description (text \"\")) (summary (text \"all good\")))",
            "(row (verdict ok) (title (text \"x\")) (subtitle (text \"\")))",
            "(row (verdict ok) (title (text \"y\")) (subtitle (text \"\")))",
            "(section (title (text \"C\")) (description (text \"\")))",
            "(row (verdict advice) (title (text \"maybe\")) (subtitle (text \"\")))",
            "(section (title (text \"D\")) (description (text \"\")) (info))",
            "(row (verdict warning) (title (text \"fact\")) (subtitle (text \"\")))",
            "(section (title (text \"E\")) (description (text \"\")))",
            "(row (verdict ok) (title (text \"alone\")) (subtitle (text \"\")))",
        };
        r = gaudit_report_parse(lines, G_N_ELEMENTS(lines));
        CHECK(r != NULL);
        if (r != NULL) {
            GPtrArray *home = gaudit_report_home_rows(r, NULL);
            CHECK(home->len == 4);
            if (home->len == 4) {
                const GauditHomeRow *a = g_ptr_array_index(home, 0), *b = g_ptr_array_index(home, 1),
                                    *c = g_ptr_array_index(home, 2), *e = g_ptr_array_index(home, 3);
                CHECK(strcmp(a->title, "A") == 0 && a->verdict == GAUDIT_VERDICT_WARNING && !a->advice
                      && strcmp(a->subtitle, "one · two") == 0);
                CHECK(strcmp(b->title, "B") == 0 && b->verdict == GAUDIT_VERDICT_OK
                      && strcmp(b->subtitle, "all good") == 0);
                CHECK(strcmp(c->title, "C") == 0 && c->advice && strcmp(c->subtitle, "maybe") == 0);
                CHECK(strcmp(e->title, "E") == 0 && strcmp(e->subtitle, "alone") == 0);
            }
            g_ptr_array_unref(home);
            gaudit_report_free(r);
        }
    }

    if (failures == 0)
        puts("report: all checks passed");
    return failures == 0 ? 0 : 1;
}
