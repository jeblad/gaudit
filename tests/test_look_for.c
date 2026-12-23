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

static gaudit_lf_check parse(const char *text, gaudit_lf_entry *e)
{
    return gaudit_lf_parse(text, "/home/u", e);
}

int main(void)
{
    gaudit_lf_entry e;

    /* Paths: "/" and "~/" are anchors; "~/" is the home folder given. */
    CHECK(parse("~/a/b/c", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_PATH
          && strcmp(e.full, "/home/u/a/b/c") == 0 && strcmp(e.text, "~/a/b/c") == 0);
    CHECK(parse("/home/u/a/b/c", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_PATH
          && strcmp(e.full, "/home/u/a/b/c") == 0);
    /* Tidied: doubled slashes, "." and a slash at the end; spaces trimmed. */
    CHECK(parse("  /srv//keys/./x/  ", &e) == GAUDIT_LF_OK && strcmp(e.full, "/srv/keys/x") == 0
          && strcmp(e.text, "/srv//keys/./x/") == 0);
    /* Relative with "/": not known what it is relative to. */
    CHECK(parse("john/a/b/c", &e) == GAUDIT_LF_RELATIVE);
    CHECK(parse("./a", &e) == GAUDIT_LF_RELATIVE);
    CHECK(parse("~other/a", &e) == GAUDIT_LF_RELATIVE);
    /* Too wide: everything, or a whole home folder. */
    CHECK(parse("/", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("~", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("~/", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("/home/u/", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("*.*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("?*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("[abc]*", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("/*/*", &e) == GAUDIT_LF_TOO_WIDE);
    /* Not plain: "..", a backslash, control and direction characters,
     * broken UTF-8, too long; empty. */
    CHECK(parse("/srv/../etc", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(parse("..", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(parse("a\\b", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(parse("a\tb\x01", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(parse("evil\xe2\x80\xaename", &e) == GAUDIT_LF_NOT_PLAIN);   /* U+202E */
    CHECK(parse("bad\xc3", &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(parse("\xc0\xaf", &e) == GAUDIT_LF_NOT_PLAIN);                /* overlong "/" */
    char longer[300];
    memset(longer, 'a', sizeof longer - 1);
    longer[sizeof longer - 1] = '\0';
    CHECK(parse(longer, &e) == GAUDIT_LF_NOT_PLAIN);
    CHECK(parse("   ", &e) == GAUDIT_LF_EMPTY);

    /* A name: the whole name, anywhere; UTF-8 is fine. */
    CHECK(parse("hemmelig.txt", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_NAME && !e.broad);
    CHECK(gaudit_lf_matches(&e, "hemmelig.txt", "/x/hemmelig.txt"));
    CHECK(!gaudit_lf_matches(&e, "hemmelig.txt.bak", NULL));
    CHECK(parse("nøkler", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_NAME);

    /* A pattern without "/": against the name. */
    CHECK(parse("*.env", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_PATTERN && !e.broad);
    CHECK(gaudit_lf_matches(&e, "creds.env", NULL) && gaudit_lf_matches(&e, ".env", NULL));
    CHECK(!gaudit_lf_matches(&e, "creds.envx", NULL));
    /* Little fixed text: kept, said as giving many findings. */
    CHECK(parse("*.k", &e) == GAUDIT_LF_OK && e.broad);
    CHECK(parse("*.?", &e) == GAUDIT_LF_TOO_WIDE);
    CHECK(parse("a*", &e) == GAUDIT_LF_OK && e.broad);
    /* A pattern with "/": anchored, against the whole path, "*" within one folder. */
    CHECK(parse("~/keys/*.pem", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_PATTERN
          && strcmp(e.full, "/home/u/keys/*.pem") == 0 && !e.broad);
    CHECK(gaudit_lf_matches(&e, "a.pem", "/home/u/keys/a.pem"));
    CHECK(!gaudit_lf_matches(&e, "a.pem", "/home/u/keys/sub/a.pem"));
    CHECK(!gaudit_lf_matches(&e, "a.pem", NULL));
    CHECK(parse("/home/*/.netrc", &e) == GAUDIT_LF_OK && e.kind == GAUDIT_LF_PATTERN);
    CHECK(gaudit_lf_matches(&e, ".netrc", "/home/v/.netrc"));
    CHECK(parse("~/x/*", &e) == GAUDIT_LF_OK && e.broad);
    /* A path never matches in the search: the collection looks at it. */
    CHECK(parse("~/a", &e) == GAUDIT_LF_OK && !gaudit_lf_matches(&e, "a", "/home/u/a"));

    if (failures == 0)
        puts("look-for: all checks passed");
    return failures == 0 ? 0 : 1;
}
