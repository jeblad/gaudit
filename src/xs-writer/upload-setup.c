/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-upload's setup: the remote, its setup file and its units, for
 * the helper that writes them as well as for the uploader. See upload.h. */
#include "upload.h"

#include <stdio.h>
#include <string.h>

int xs_upload_remote_ok(const char *s)
{
    size_t n = strlen(s);
    const char *colon = strchr(s, ':');
    if (n == 0 || n > XS_UPLOAD_REMOTE_MAX || colon == NULL || colon == s || colon[1] == '\0' || colon[1] == '/')
        return 0;
    for (const char *p = s; p < colon; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_'
              || *p == '-'))
            return 0;
    const char *path = colon + 1;
    if (path[strlen(path) - 1] == '/')
        return 0;
    for (const char *p = path; *p;) {
        size_t l = strcspn(p, "/");
        if (l == 0 || (l == 1 && p[0] == '.') || (l == 2 && p[0] == '.' && p[1] == '.'))
            return 0;
        for (size_t i = 0; i < l; i++)
            if (!((p[i] >= 'a' && p[i] <= 'z') || (p[i] >= 'A' && p[i] <= 'Z') || (p[i] >= '0' && p[i] <= '9')
                  || strchr("._-", p[i])))
                return 0;
        p += l;
        if (*p == '/')
            p++;
    }
    return 1;
}

int xs_upload_parse(const char *text, size_t len, char *remote, size_t size)
{
    static const char head[] = "gaudit-xs-upload 1\nremote ";
    char line[XS_UPLOAD_REMOTE_MAX + 2];
    if (len < sizeof head || len > sizeof head + XS_UPLOAD_REMOTE_MAX || memcmp(text, head, sizeof head - 1) != 0
        || text[len - 1] != '\n' || memchr(text, '\0', len))
        return -1;
    size_t n = len - (sizeof head - 1) - 1;
    memcpy(line, text + sizeof head - 1, n);
    line[n] = '\0';
    if (strchr(line, '\n') != NULL || !xs_upload_remote_ok(line) || n >= size)
        return -1;
    memcpy(remote, line, n + 1);
    return 0;
}

int xs_upload_service_text(const char *program, char *buf, size_t size)
{
    if (program == NULL || program[0] != '/' || strpbrk(program, " \t\n%\"'\\") != NULL)
        return -1;
    int n = snprintf(buf, size,
                     "# Written by gAudit: uploads the secondary copies kept by root.\n"
                     "[Unit]\n"
                     "Description=gAudit: upload the secondary copies kept by root\n"
                     "Wants=network-online.target\n"
                     "After=network-online.target\n"
                     "\n"
                     "[Service]\n"
                     "Type=oneshot\n"
                     "ExecStart=%s\n"
                     "Nice=19\n"
                     "IOSchedulingClass=idle\n"
                     "PrivateTmp=yes\n"
                     "ProtectHome=yes\n"
                     "NoNewPrivileges=yes\n",
                     program);
    return n < 0 || (size_t)n >= size ? -1 : n;
}

int xs_upload_path_text(char *buf, size_t size)
{
    int n = snprintf(buf, size,
                     "# Written by gAudit: uploads the secondary copies kept by root when they change.\n"
                     "[Unit]\n"
                     "Description=gAudit: the secondary copies kept by root have changed\n"
                     "\n"
                     "[Path]\n"
                     "PathChanged=/" XS_BOX_STATUS_PATH "\n"
                     "Unit=" XS_UPLOAD_SERVICE "\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=paths.target\n");
    return n < 0 || (size_t)n >= size ? -1 : n;
}
