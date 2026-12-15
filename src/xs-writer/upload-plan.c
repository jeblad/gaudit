/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-xs-upload's plain logic. See upload.h. */
#include "upload.h"

#include "store.h"

#include <stdio.h>
#include <string.h>

size_t xs_upload_status_copies(char *text, const char **out, size_t max)
{
    size_t n = 0;
    if (text == NULL || strncmp(text, "gaudit-xs-upload 1\n", 19) != 0)
        return 0;
    for (char *line = strtok(text + 19, "\n"); line != NULL && n < max; line = strtok(NULL, "\n"))
        if (strncmp(line, "copy ", 5) == 0 && xs_folder_ok(line + 5))
            out[n++] = line + 5;
    return n;
}

size_t xs_upload_to_purge(const char *const *remote, size_t n_remote, const char *const *prev, size_t n_prev,
                          const xs_box_copy *local, size_t n_local, const char **out, size_t max)
{
    size_t whole = 0, k = 0;
    for (size_t i = 0; i < n_local; i++)
        whole += local[i].whole != 0;
    if (whole == 0)
        return 0;
    for (size_t r = 0; r < n_remote && k < max; r++) {
        int ours = 0;
        for (size_t i = 0; i < n_prev && !ours; i++)
            ours = strcmp(prev[i], remote[r]) == 0;
        if (!ours || !xs_folder_ok(remote[r]))
            continue;   /* not put there by this program: never touched */
        int kept = 0;
        for (size_t i = 0; i < n_local && !kept; i++)
            kept = strcmp(local[i].folder, remote[r]) == 0;
        if (!kept)
            out[k++] = remote[r];
    }
    return k;
}

