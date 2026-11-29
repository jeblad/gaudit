/* SPDX-License-Identifier: GPL-3.0-only */
/* The shared collector runner, with fake collectors in tests/data/collector/:
 * what it gives back, how it fails, and that the caller's environment does
 * not leak; and the shared S-expression parser. */
#include "collector.h"

#include <stdio.h>
#include <stdlib.h>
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

#define DATA GAUDIT_TEST_DATA_DIR "/collector"

static char buf[4096];

static gaudit_backend_status run(const char *script, int timeout_ms)
{
    buf[0] = '\0';
    return gaudit_collector_run(script, timeout_ms, buf, sizeof buf);
}

int main(void)
{
    /* A normal answer, and one argument passed on. */
    CHECK(run(DATA "/ok.sh", 2000) == GAUDIT_BACKEND_OK && strcmp(buf, "(answer (n 12))\n") == 0);
    CHECK(gaudit_collector_run_arg(DATA "/args.sh", "apps", 2000, buf, sizeof buf) == GAUDIT_BACKEND_OK
          && strcmp(buf, "(args \"1\" \"apps\")\n") == 0);

    /* Not built, and a library missing (exit 127). */
    CHECK(run(DATA "/no-such-collector", 2000) == GAUDIT_BACKEND_NOT_IMPLEMENTED);
    CHECK(run(DATA "/missing-library.sh", 2000) == GAUDIT_BACKEND_MISSING_DEPENDENCY);

    /* Failures, too much output, timeouts. */
    CHECK(run(DATA "/fails.sh", 2000) == GAUDIT_BACKEND_ERROR);
    CHECK(run(DATA "/floods.sh", 2000) == GAUDIT_BACKEND_ERROR);
    CHECK(run(DATA "/hangs.sh", 300) == GAUDIT_BACKEND_ERROR);
    CHECK(run(DATA "/lingers.sh", 300) == GAUDIT_BACKEND_ERROR);  /* answers, then never exits */

    /* The caller's environment does not leak; HOME is set. */
    setenv("GAUDIT_TEST_LEAK", "1", 1);
    CHECK(run(DATA "/environment.sh", 2000) == GAUDIT_BACKEND_OK && strcmp(buf, "(env clean)\n") == 0);

    /* Shared parser: a key that is a prefix of the head, and unknown heads. */
    long long v = 0;
    const gaudit_sexpr_field one[] = { { .key = "n", .value = &v, .max = 10 } };
    CHECK(gaudit_sexpr_parse("(x (n 10))", "x", one, 1) == 0 && v == 10);
    CHECK(gaudit_sexpr_parse("(x (n 11))", "x", one, 1) != 0);   /* above max */
    CHECK(gaudit_sexpr_parse("(xy (n 1))", "x", one, 1) != 0);
    CHECK(gaudit_sexpr_parse("(x (n 1)", "x", one, 1) != 0);

    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
