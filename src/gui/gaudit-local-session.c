/* SPDX-License-Identifier: GPL-3.0-only */
#include "gaudit-local-session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* KEY=value of a logind record (one per line), into out; 0 when found. */
static int record_value(const char *path, const char *key, char *out, size_t len)
{
    FILE *f = fopen(path, "re");
    if (f == NULL)
        return -1;
    char line[512];
    size_t klen = strlen(key);
    int found = -1;
    while (fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, key, klen) != 0 || line[klen] != '=')
            continue;
        char *v = line + klen + 1;
        v[strcspn(v, "\r\n")] = '\0';
        snprintf(out, len, "%s", v);
        found = 0;
    }
    fclose(f);
    return found;
}

/* A session id as logind writes them: letters and digits only. */
static int plain_id(const char *id)
{
    if (id[0] == '\0' || strlen(id) > 32)
        return 0;
    for (const char *c = id; *c != '\0'; c++)
        if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z')))
            return 0;
    return 1;
}

/* REMOTE= of session id: remote, local, or unknown without a record. */
static gaudit_session_kind kind_of_id(const char *run, const char *id)
{
    if (!plain_id(id))
        return GAUDIT_SESSION_UNKNOWN;
    char path[512], remote[16], class[32];
    snprintf(path, sizeof path, "%s/systemd/sessions/%s", run, id);
    /* The user's service manager has a session of its own in newer
     * systemd (class "manager"), always local, whatever the user logged in
     * through: it says nothing about where the user sits. */
    if (record_value(path, "CLASS", class, sizeof class) == 0 && strncmp(class, "manager", 7) == 0)
        return GAUDIT_SESSION_UNKNOWN;
    if (record_value(path, "REMOTE", remote, sizeof remote) != 0) {
        /* A record without the key is a local one; no record, unknown. */
        FILE *f = fopen(path, "re");
        if (f == NULL)
            return GAUDIT_SESSION_UNKNOWN;
        fclose(f);
        return GAUDIT_SESSION_LOCAL;
    }
    return strcmp(remote, "1") == 0 ? GAUDIT_SESSION_REMOTE : GAUDIT_SESSION_LOCAL;
}

gaudit_session_kind gaudit_session_kind_of(const char *proc, const char *run, pid_t pid, uid_t uid)
{
    char path[512], id[64];
    snprintf(path, sizeof path, "%s/%ld/sessionid", proc, (long)pid);
    FILE *f = fopen(path, "re");
    if (f != NULL) {
        if (fgets(id, sizeof id, f) != NULL) {
            id[strcspn(id, "\r\n")] = '\0';
            /* 4294967295: no audit session. */
            gaudit_session_kind k = strcmp(id, "4294967295") != 0 ? kind_of_id(run, id)
                                                                  : GAUDIT_SESSION_UNKNOWN;
            fclose(f);
            if (k != GAUDIT_SESSION_UNKNOWN)
                return k;
        } else {
            fclose(f);
        }
    }
    /* Under the user's service manager: the user's graphical session. */
    snprintf(path, sizeof path, "%s/systemd/users/%lu", run, (unsigned long)uid);
    char display[64];
    if (record_value(path, "DISPLAY", display, sizeof display) != 0)
        return GAUDIT_SESSION_UNKNOWN;
    return kind_of_id(run, display);
}
