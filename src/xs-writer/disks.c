/* SPDX-License-Identifier: GPL-3.0-only */
/* Root's list of the disks for secondary copies. See disks.h. */
#include "disks.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

int xs_uuid_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 64)
        return 0;
    for (; *s; s++)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F') || *s == '-'))
            return 0;
    return 1;
}

int xs_disks_has(const xs_disks *d, const char *uuid)
{
    for (size_t i = 0; i < d->n; i++)
        if (strcasecmp(d->uuid[i], uuid) == 0)
            return 1;
    return 0;
}

int xs_disks_parse(const char *text, size_t len, xs_disks *out)
{
    memset(out, 0, sizeof *out);
    if (len == 0 || text[len - 1] != '\n' || memchr(text, '\0', len))
        return -1;
    int have_uid = 0;
    size_t line_no = 0;
    const char *p = text, *end = text + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t n = (size_t)(nl - p);
        char line[128];
        if (n >= sizeof line)
            return -1;
        memcpy(line, p, n);
        line[n] = '\0';
        p = nl + 1;
        if (line_no++ == 0) {
            if (strcmp(line, "gaudit-xs-disks 1") != 0)
                return -1;
        } else if (strncmp(line, "uid ", 4) == 0 && !have_uid) {
            char *e;
            errno = 0;
            unsigned long v = strtoul(line + 4, &e, 10);
            if (errno || *e || line[4] < '0' || line[4] > '9' || v == 0 || v >= 4294967295UL)
                return -1;   /* never root, never the overflow uid */
            out->uid = (uid_t)v;
            have_uid = 1;
        } else if (strncmp(line, "disk ", 5) == 0) {
            if (!xs_uuid_ok(line + 5) || out->n >= XS_DISKS_MAX || xs_disks_has(out, line + 5))
                return -1;
            snprintf(out->uuid[out->n++], sizeof out->uuid[0], "%s", line + 5);
        } else {
            return -1;
        }
    }
    return have_uid ? 0 : -1;
}

int xs_disks_format(const xs_disks *d, char *buf, size_t size)
{
    if (d->uid == 0 || d->n > XS_DISKS_MAX)
        return -1;
    int len = snprintf(buf, size, "gaudit-xs-disks 1\nuid %u\n", (unsigned)d->uid);
    if (len < 0 || (size_t)len >= size)
        return -1;
    for (size_t i = 0; i < d->n; i++) {
        if (!xs_uuid_ok(d->uuid[i]))
            return -1;
        int n = snprintf(buf + len, size - (size_t)len, "disk %s\n", d->uuid[i]);
        if (n < 0 || (size_t)n >= size - (size_t)len)
            return -1;
        len += n;
    }
    return len;
}
