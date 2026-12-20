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

    /* A row with eight facts, joined flat. The chain it was before nested one
     * level per fact, and a report was refused from the fifth fact on. */
    snprintf(path, sizeof path, "%s/flatpak-8.out", argv[1]);
    r = parse_file(path);
    CHECK(r != NULL);
    if (r != NULL)
        gaudit_report_free(r);
    {
        /* The old chain, five facts deep, is refused: the limit is still there. */
        GString *chain = g_string_new("(report (verdict ok) (title ");
        for (int i = 0; i < 5; i++)
            g_string_append(chain, "(msg \"{a}\" (a ");
        g_string_append(chain, "(msg \"x\")");
        for (int i = 0; i < 5; i++)
            g_string_append(chain, "))");
        g_string_append(chain, ") (description (text \"\")))");
        r = parse_one(chain->str, NULL);
        CHECK(r == NULL);
        if (r != NULL)
            gaudit_report_free(r);
        g_string_free(chain, TRUE);
    }

    /* Placeholders: known ones filled, unknown ones left, formats inert. */
    /* A lead under the report's heading: a message, or the report is refused. */
    r = parse_one("(report (verdict ok) (title (text \"T\")) (description (text \"D\")) (lead (msg \"Nothing is listed.\")) (applies 0))", NULL);
    CHECK(r != NULL);
    if (r != NULL)
        gaudit_report_free(r);
    CHECK(parse_one("(report (verdict ok) (title (text \"T\")) (description (text \"D\")) (lead 3))", NULL) == NULL);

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

    /* (upcase MSG): the translated and filled in text, its first letter in
     * capitals; also a letter outside ASCII, and a fragment among others. */
    {
        static const struct { const char *msg, *want; } up[] = {
            { "(upcase (msg \"may use {x}\" (x \"it\")))", "May use it" },
            { "(upcase (text \"\"))", "" },
            { "(upcase (msg \"Already\"))", "Already" },
            { "(upcase (msg \"1 file\"))", "1 file" },
            { "(upcase (upcase (msg \"twice\")))", "Twice" },
        };
        for (size_t i = 0; i < sizeof up / sizeof up[0]; i++) {
            char line[512];
            snprintf(line, sizeof line, "(report (verdict ok) (title %s) (description (text \"\")))", up[i].msg);
            r = parse_one(line, NULL);
            CHECK(r != NULL);
            if (r == NULL)
                continue;
            char *t = gaudit_report_title(r, "gaudit-test-none");
            if (up[i].want != NULL)
                CHECK(strcmp(t, up[i].want) == 0);
            g_free(t);
            gaudit_report_free(r);
        }
        /* A non-ASCII first letter, and a fragment that is not the first. */
        r = parse_one("(report (verdict ok) (title (upcase (msg \"\xc3\xa5pen mappe\"))) (description (text \"\")))", NULL);
        CHECK(r != NULL);
        if (r != NULL) {
            char *t = gaudit_report_title(r, "gaudit-test-none");
            CHECK(strcmp(t, "\xc3\x85pen mappe") == 0);
            g_free(t);
            gaudit_report_free(r);
        }
        r = parse_one("(report (verdict ok) (title (msg \"{a} / {b}\" (a (upcase (msg \"first\"))) (b (msg \"second\")))) (description (text \"\")))", NULL);
        CHECK(r != NULL);
        if (r != NULL) {
            char *t = gaudit_report_title(r, "gaudit-test-none");
            CHECK(strcmp(t, "First / second") == 0);
            g_free(t);
            gaudit_report_free(r);
        }
        /* A fragment that starts with a name that must keep its spelling
         * (gAudit, ufw) begins with U+200B ZERO WIDTH SPACE: it has no case, so
         * nothing is capitalized. It stays in the text, and is invisible. */
        r = parse_one("(report (verdict ok) (title (upcase (msg \"\xe2\x80\x8b" "ufw is on\"))) (description (text \"\")))", NULL);
        CHECK(r != NULL);
        if (r != NULL) {
            char *t = gaudit_report_title(r, "gaudit-test-none");
            CHECK(strcmp(t, "\xe2\x80\x8b" "ufw is on") == 0);
            g_free(t);
            gaudit_report_free(r);
        }
        /* (join MSG ...): flat, with the separator between, however many;
         * the first may be an upcase. */
        r = parse_one("(report (verdict ok) (title (join (upcase (msg \"a {x}\" (x \"1\"))) (msg \"b\") (text \"c\") (msg \"d\") (msg \"e\") (msg \"f\") (msg \"g\") (msg \"h\"))) (description (text \"\")))", NULL);
        CHECK(r != NULL);
        if (r != NULL) {
            char *t = gaudit_report_title(r, "gaudit-test-none");
            CHECK(strcmp(t, "A 1 \xc2\xb7 b \xc2\xb7 c \xc2\xb7 d \xc2\xb7 e \xc2\xb7 f \xc2\xb7 g \xc2\xb7 h") == 0);
            g_free(t);
            gaudit_report_free(r);
        }
        r = parse_one("(report (verdict ok) (title (join (msg \"only\"))) (description (text \"\")))", NULL);
        CHECK(r != NULL);
        if (r != NULL)
            gaudit_report_free(r);
        {
            /* The most it takes: 24; 25 is refused. */
            GString *many = g_string_new("(report (verdict ok) (title (join");
            for (int i = 0; i < 24; i++)
                g_string_append(many, " (msg \"x\")");
            g_string_append(many, ")) (description (text \"\")))");
            r = parse_one(many->str, NULL);
            CHECK(r != NULL);
            if (r != NULL)
                gaudit_report_free(r);
            g_string_insert(many, strlen("(report (verdict ok) (title (join"), " (msg \"x\")");
            r = parse_one(many->str, NULL);
            CHECK(r == NULL);
            if (r != NULL)
                gaudit_report_free(r);
            g_string_free(many, TRUE);
        }
        static const char *const bad_join[] = {
            "(join)",
            "(join \"x\")",
            "(join (msg \"a\") \"b\")",
            "(join (msg \"a\") (note \"b\"))",
            "(join (msg \"a\") 3)",
        };
        for (size_t i = 0; i < sizeof bad_join / sizeof bad_join[0]; i++) {
            char line[256];
            snprintf(line, sizeof line, "(report (verdict ok) (title %s) (description (text \"\")))", bad_join[i]);
            r = parse_one(line, NULL);
            CHECK(r == NULL);
            if (r != NULL)
                gaudit_report_free(r);
        }
        /* Only one message inside, and nothing else. */
        static const char *const bad_up[] = {
            "(upcase)",
            "(upcase \"x\")",
            "(upcase (msg \"a\") (msg \"b\"))",
            "(upcase (text \"x\") 1)",
            "(upcase (note \"x\"))",
        };
        for (size_t i = 0; i < sizeof bad_up / sizeof bad_up[0]; i++) {
            char line[256];
            snprintf(line, sizeof line, "(report (verdict ok) (title %s) (description (text \"\")))", bad_up[i]);
            r = parse_one(line, NULL);
            CHECK(r == NULL);
            if (r != NULL)
                gaudit_report_free(r);
        }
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
    /* One chevron in a group's header: a fix by id and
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
    /* A group's too. */
    r = parse_one(HEAD, "(section (title (msg \"T\")) (description (msg \"D\")) (more \"Cloud-Services-Found\"))");
    CHECK(r != NULL);
    if (r != NULL)
        gaudit_report_free(r);
    /* A group changed on the page: its symbol, and rows with an item. */
    r = parse_one(HEAD, "(section (title (msg \"T\")) (description (msg \"D\")) (edit places))");
    CHECK(r != NULL);
    gaudit_report_free(r);
    const char *with_row[] = { HEAD, "(section (title (msg \"T\")) (description (msg \"D\")) (edit places))",
                               "(row (verdict ok) (title (text \"x\")) (subtitle (text \"y\")) (item 3))" };
    r = gaudit_report_parse(with_row, 3);
    CHECK(r != NULL);
    gaudit_report_free(r);
    const char *bad_edit[] = {
        "(section (title (msg \"T\")) (description (msg \"D\")) (edit \"places\"))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (edit))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (edit places (item 1)))",
    };
    for (size_t i = 0; i < sizeof bad_edit / sizeof bad_edit[0]; i++)
        CHECK(parse_one(HEAD, bad_edit[i]) == NULL);
    const char *bad_item[] = {
        "(row (verdict ok) (title (text \"x\")) (subtitle (text \"y\")) (item -1))",
        "(row (verdict ok) (title (text \"x\")) (subtitle (text \"y\")) (item \"3\"))",
    };
    for (size_t i = 0; i < sizeof bad_item / sizeof bad_item[0]; i++)
        CHECK(parse_one(HEAD, bad_item[i]) == NULL);
    const char *bad_more[] = {
        "(note (msg \"N\") (more \"https://example.com\"))",
        "(note (msg \"N\") (more \"../Home\"))",
        "(note (msg \"N\") (more \"\"))",
        "(note (msg \"N\") (more Page))",
        "(note (msg \"N\") (link \"Cloud-Services\"))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (more \"https://example.com\"))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (more \"../Home\"))",
        "(section (title (msg \"T\")) (description (msg \"D\")) (more Page))",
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
    /* Home's rows come from the groups only: a rule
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

    /* Home's rows from the groups: one per group, its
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

    /* A group's own warning: counted as a row's would be, its words first
     * on Home, while its rows say nothing of it; with a warning row besides,
     * both, the group's first. */
    {
        const char *lines[] = {
            HEAD,
            "(section (title (text \"Dropbox\")) (description (text \"not end-to-end\")) (summary (text \"s\"))"
            " (warning (text \"Dropbox can read the files\")))",
            "(row (verdict ok) (title (text \"~/Dropbox\")) (subtitle (text \"synced folder\")))",
            "(section (title (text \"pCloud\")) (description (text \"\")) (warning (text \"pCloud can read them\")))",
            "(row (verdict warning) (title (text \"~/pCloud\")) (subtitle (text \"\")) (short (text \"not there\")))",
        };
        r = gaudit_report_parse(lines, G_N_ELEMENTS(lines));
        CHECK(r != NULL);
        if (r != NULL) {
            GPtrArray *home = gaudit_report_home_rows(r, NULL);
            CHECK(home->len == 2);
            if (home->len == 2) {
                const GauditHomeRow *d = g_ptr_array_index(home, 0), *p = g_ptr_array_index(home, 1);
                CHECK(d->verdict == GAUDIT_VERDICT_WARNING && strcmp(d->subtitle, "Dropbox can read the files") == 0);
                CHECK(p->verdict == GAUDIT_VERDICT_WARNING && strcmp(p->subtitle, "pCloud can read them · not there") == 0);
            }
            g_ptr_array_unref(home);
            gaudit_report_free(r);
        }
        /* Not a message: refused. */
        r = parse_one(HEAD, "(section (title (text \"x\")) (description (text \"\")) (warning 3))");
        CHECK(r == NULL);
        gaudit_report_free(r);
    }

    if (failures == 0)
        puts("report: all checks passed");
    return failures == 0 ? 0 : 1;
}
