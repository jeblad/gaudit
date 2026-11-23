/* SPDX-License-Identifier: GPL-3.0-only */
/* The orchestrator's "antivirus" mode, as the user (John, 2026-11-23):
 *
 *   antivirus quick    the antivirus program there, its signatures, what
 *                      keeps them up to date, scans set up, and a program
 *                      to scan with (antivirus.h)
 *
 * Read from files only; nothing changes. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "antivirus-mode.h"

#include "antivirus.h"

#include <pwd.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int gaudit_antivirus_collect(const char *root, const char *home, const char *user, long long now, FILE *out)
{
    gaudit_av_where w = { .root = root, .home = home, .user = user, .now = now };
    gaudit_av_clamav c;
    if (gaudit_av_find(&w, &c) != 0)
        return 1;
    char buf[1024];
    if (gaudit_av_format_clamav(&c, buf, sizeof buf) != 0 || fputs(buf, out) < 0
        || gaudit_av_format_end(c.installed ? 1 : 0, buf, sizeof buf) != 0 || fputs(buf, out) < 0)
        return 1;
    return fflush(out) == 0 ? 0 : 1;
}

int gaudit_antivirus_mode(int argc, char *argv[])
{
    struct passwd *pw = getpwuid(getuid());
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/' || argc != 3 || strcmp(argv[2], "quick") != 0)
        return 2;
    return gaudit_antivirus_collect("", pw->pw_dir, pw->pw_name, (long long)time(NULL), stdout);
}
