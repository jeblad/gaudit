/* SPDX-License-Identifier: GPL-3.0-only */
/* Which groups make an account an administrator, and that root always is. */
#include "gaudit-admin-account.h"

#include <stdio.h>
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

int main(void)
{
    CHECK(gaudit_admin_group("sudo"));
    CHECK(gaudit_admin_group("wheel"));
    CHECK(gaudit_admin_group("admin"));
    CHECK(!gaudit_admin_group("adm"));        /* reads logs, nothing more */
    CHECK(!gaudit_admin_group("sudoers"));
    CHECK(!gaudit_admin_group("Sudo"));
    CHECK(!gaudit_admin_group(""));
    CHECK(!gaudit_admin_group(NULL));
    CHECK(gaudit_admin_account(0) == GAUDIT_ADMIN_YES);
    /* The account running the test gives an answer, whichever it is. */
    gaudit_admin_kind me = gaudit_admin_account(getuid());
    CHECK(me == GAUDIT_ADMIN_YES || me == GAUDIT_ADMIN_NO || me == GAUDIT_ADMIN_UNKNOWN);
    /* An account that does not exist is unknown, never "no". */
    CHECK(gaudit_admin_account((uid_t)4294967000u) == GAUDIT_ADMIN_UNKNOWN);
    return failures != 0;
}
