/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ssh-brake.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only keywords OpenSSH 9.8 has: crash, authfail, noauth, grace-exceeded,
 * max and min (refuseconnection came in 9.9, invaliduser in 10.3), so one
 * file is read by every release that has PerSourcePenalties at all. The
 * comment is English, since the helper never translates. */
#define HEAD                                                                              \
    "# Written by gAudit: slows down repeated failed SSH logins.\n"                       \
    "# A source address that keeps failing is refused for a while, longer the more it\n"  \
    "# fails. gAudit replaces or removes this file only while it is exactly as\n"         \
    "# written. To change it, use gAudit's Remote Access page.\n"

static const char standard_text[] =
    HEAD
    "# Standard: OpenSSH's own values, spelled out so that a later setting cannot\n"
    "# switch them off.\n"
    "PerSourcePenalties crash:90s authfail:5s noauth:1s grace-exceeded:10s min:15s max:10m\n"
    "MaxAuthTries 6\n";

static const char strict_text[] =
    HEAD
    "# Strict: a source is refused for longer, and each connection gets fewer tries.\n"
    "PerSourcePenalties crash:5m authfail:30s noauth:5s grace-exceeded:30s min:30s max:1h\n"
    "MaxAuthTries 3\n";

const char *gaudit_ssh_brake_id(int profile)
{
    switch (profile) {
    case GAUDIT_SSH_BRAKE_STANDARD: return "standard";
    case GAUDIT_SSH_BRAKE_STRICT: return "strict";
    default: return NULL;
    }
}

int gaudit_ssh_brake_from_id(const char *id)
{
    for (int p = 0; p < GAUDIT_SSH_BRAKE_N; p++)
        if (id != NULL && strcmp(id, gaudit_ssh_brake_id(p)) == 0)
            return p;
    return -1;
}

const char *gaudit_ssh_brake_text(int profile)
{
    switch (profile) {
    case GAUDIT_SSH_BRAKE_STANDARD: return standard_text;
    case GAUDIT_SSH_BRAKE_STRICT: return strict_text;
    default: return NULL;
    }
}

int gaudit_ssh_brake_find(const char *root)
{
    if (root == NULL)
        root = "";
    char path[1100];
    snprintf(path, sizeof path, "%s/" GAUDIT_SSH_BRAKE_PATH, root);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    char buf[2048];
    ssize_t n = -1;
    int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < (off_t)sizeof buf
             && (root[0] != '\0' || st.st_uid == 0);
    if (ok)
        n = read(fd, buf, sizeof buf);
    close(fd);
    if (!ok || n < 0)
        return -2;
    for (int p = 0; p < GAUDIT_SSH_BRAKE_N; p++) {
        const char *t = gaudit_ssh_brake_text(p);
        if ((size_t)n == strlen(t) && memcmp(buf, t, (size_t)n) == 0)
            return p;
    }
    return -2;
}

unsigned gaudit_ssh_version(const char *root)
{
    if (root == NULL)
        root = "";
    char path[1100];
    snprintf(path, sizeof path, "%s/var/lib/dpkg/status", root);
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return 0;
    char line[512];
    int in = 0, installed = 0;
    unsigned version = 0;
    while (fgets(line, sizeof line, f) != NULL) {
        if (line[0] == '\n') {
            if (in && installed && version != 0)
                break;
            in = installed = 0;
            version = 0;
            continue;
        }
        if (strncmp(line, "Package: ", 9) == 0)
            in = strncmp(line + 9, "openssh-server\n", 15) == 0;
        else if (in && strncmp(line, "Status: ", 8) == 0)
            installed = strstr(line, " installed") != NULL && strstr(line, "not-installed") == NULL;
        else if (in && strncmp(line, "Version: ", 9) == 0) {
            /* [epoch:]major.minor[pN]-revision */
            const char *v = line + 9;
            const char *colon = strchr(v, ':');
            if (colon != NULL && colon < v + 8)
                v = colon + 1;
            char *end;
            unsigned long major = strtoul(v, &end, 10);
            if (end != v && *end == '.' && major < 100) {
                v = end + 1;
                unsigned long minor = strtoul(v, &end, 10);
                if (end != v && minor < 100)
                    version = (unsigned)(major * 100 + minor);
            }
        }
    }
    fclose(f);
    return in && installed ? version : 0;
}
