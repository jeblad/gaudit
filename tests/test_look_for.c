/* SPDX-License-Identifier: GPL-3.0-only */
/* The user's own list of what Private Files also looks for: how an entry
 * is read, what is refused, and what a name or a pattern matches. */
#include "look-for.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #cond); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

int main(void)
{
    gaudit_lf_entry e;

    /* Names only: anything with "/", or starting with "~", is a path. */
    CHECK(gaudit_lf_parse("~/a/b/c", &e) == GAUDIT_LF_PATH_GIVEN);
    CHECK(gaudit_lf_parse("/home/u/a", &e) == GAUDIT_LF_PATH_GIVEN);
    CHECK(gaudit_lf_parse("john/a/b/c", &e) == GAUDIT_LF_PATH_GIVEN);
    CHECK(gaudit_lf_parse("./a", &e) == GAUDIT_LF_PATH_GIVEN);
    CHECK(gaudit_lf_parse("~", &e) == GAUDIT_LF_PATH_GIVEN);
    CHECK(gaudit_lf_parse("~other", &e) == GAUDIT_LF_PATH_GIVEN);
    CHECK(gaudit_lf_parse("keys/*.pem", &e) == GAUDIT_LF_PATH_GIVEN);
    /* Too wide: wildcards only. */
    CHECK(gaudit_lf_parse("*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(gaudit_lf_parse("*.*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(gaudit_lf_parse("?*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(gaudit_lf_parse("[abc]*", &e) == GAUDIT_LF_TOO_WIDE);
    /* Not plain: "." and "..", a backslash, control and direction
     * characters, broken UTF-8, too long; empty. */
    CHECK(gaudit_lf_parse("..", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(gaudit_lf_parse(".", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(gaudit_lf_parse("a\\b", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(gaudit_lf_parse("a\tb\x01", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(gaudit_lf_parse("evil\xe2\x80\xaename", &e) == GAUDIT_LF_NOT_PLAIN);   /* U+202E */
    CHECK(gaudit_lf_parse("bad\xc3", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(gaudit_lf_parse("\xc0\xaf", &e) == GAUDIT_LF_NOT_PLAIN);                /* overlong "/" */
    char longer[300];
    memset(longer, 'a', sizeof longer - 1);
    longer[sizeof longer - 1] = '\0';
    CHECK(gaudit_lf_parse(longer, &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(gaudit_lf_parse("   ", &e) == GAUDIT_LF_EMPTY);

    /* A name: the whole name; trimmed; UTF-8 is fine. */
    CHECK(gaudit_lf_parse("  hemmelig.txt ", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_NAME && !e.broad
          && strcmp(e.text, "hemmelig.txt") == 0);
    CHECK(gaudit_lf_matches(&e, "hemmelig.txt"));
    CHECK(!gaudit_lf_matches(&e, "hemmelig.txt.bak"));
    CHECK(gaudit_lf_parse("nøkler", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_NAME);

    /* A pattern: against the name. */
    CHECK(gaudit_lf_parse("*.env", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_PATTERN && !e.broad);
    CHECK(gaudit_lf_matches(&e, "creds.env") && gaudit_lf_matches(&e, ".env"));
    CHECK(!gaudit_lf_matches(&e, "creds.envx"));
    /* Little fixed text: kept, said as giving many findings. */
    CHECK(gaudit_lf_parse("*.k", &e) == GAUDIT_LF_OK && e.broad);
    CHECK(gaudit_lf_parse("*.?", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(gaudit_lf_parse("a*", &e) == GAUDIT_LF_OK && e.broad);
    /* An entry not read matches nothing. */
    gaudit_lf_entry none;
    memset(&none, 0, sizeof none);
    CHECK(!gaudit_lf_matches(&none, "a"));

    if (failures == 0)
        puts("look-for: all checks passed");
    return failures == 0 ? 0 : 1;
}
