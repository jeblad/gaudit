/* SPDX-License-Identifier: GPL-3.0-only */
/* gaudit-orchestrator extstore: the setup of copies to external disks,
 * as the user. See extstore-mode.c. */
#pragma once

#include <stddef.h>

int gaudit_extstore_mode(int argc, char *argv[]);

/* A removable disk mounted now. */
typedef struct {
    const char *uuid, *label, *mount, *fs;   /* label "" when it has none */
    unsigned long long size, free;
    int readonly;
    long long device_size;                   /* the device's own, 0 not known */
} gaudit_extstore_disk;

/* Calls fn for each; how many, or -1 when they could not be read. */
int gaudit_extstore_each_disk(void (*fn)(const gaudit_extstore_disk *d, void *data), void *data);
