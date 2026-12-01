/* SPDX-License-Identifier: GPL-3.0-only */
/* Scanning a disk put in (John, 2026-12-01; see AGENTS.md): the list of its
 * files made by the program, sorted, the program's own folder for copies
 * left out, never through a link, never off the disk's own filesystem;
 * one scanner over the list, clamdscan when ClamAV's service runs, else
 * clamscan at the lowest priority (nice 19, idle I/O), each file's line
 * read as it comes, so how far it came is known; noted per disk, so a scan
 * stopped, or a disk taken out, goes on after the last file done. In a
 * thread; the result comes back in the main loop. */
#pragma once

#include <glib.h>

#define GAUDIT_DISKS_FOUND_MAX 50

typedef struct {
    gboolean complete;    /* every file looked at */
    gboolean stopped;     /* stopped by the user, or the disk taken out */
    gboolean halted;      /* stopped at the first file found (John, 2026-12-01: once
                             something is found, nothing more is done with the disk) */
    char *message;        /* why it failed, for the user, or NULL */
    guint64 files;        /* looked at, this time and before */
    guint found;          /* files found, this time and before */
    char *finding;        /* the last found, "<signature>\t<path from the disk's root>", or NULL */
} GauditDisksScanResult;

typedef void (*GauditDisksScanDone)(const GauditDisksScanResult *result, gpointer data);

typedef struct _GauditDisksScan GauditDisksScan;

/* Starts the scan of the disk with this UUID, mounted at mount. The
 * handle is valid until done has returned. */
/* name: the disk's name, kept in the notes for the report. by_hand: started
 * from the button on Antivirus' page, not from the question when the disk
 * was plugged in; kept in the notes as "how 1" or "how 2" (John, 2026-12-01). */
GauditDisksScan *gaudit_disks_scan_start(const char *home, const char *uuid, const char *name, const char *mount,
                                         gboolean by_hand, GauditDisksScanDone done, gpointer data);

/* Asks it to stop: the scanner is ended, how far it came is kept. */
void gaudit_disks_scan_stop(GauditDisksScan *scan);
