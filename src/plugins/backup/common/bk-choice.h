/* SPDX-License-Identifier: GPL-3.0-only */
/* Setting up a backup: which graphical program goes with which backup
 * solution, so that choosing one adapts the other. Plain C, no GLib. */
#pragma once

typedef enum {
    GAUDIT_BK_FRONT_PIKA,
    GAUDIT_BK_FRONT_VORTA,
    GAUDIT_BK_FRONT_DEJADUP,
    GAUDIT_BK_FRONT_NONE,      /* the program's own minimum backup, with Borg */
    GAUDIT_BK_FRONT_N,
} gaudit_bk_front;

typedef enum {
    GAUDIT_BK_ENGINE_BORG,
    GAUDIT_BK_ENGINE_RESTIC,
    GAUDIT_BK_ENGINE_DUPLICITY,
    GAUDIT_BK_ENGINE_N,
} gaudit_bk_engine;

/* The solution to go with front: engine itself where they go together,
 * otherwise the one front uses. */
gaudit_bk_engine gaudit_bk_engine_for(gaudit_bk_front front, gaudit_bk_engine engine);
/* The program to go with engine: front itself where they go together,
 * otherwise the one recommended for engine. */
gaudit_bk_front gaudit_bk_front_for(gaudit_bk_engine engine, gaudit_bk_front front);

/* "pika", "vorta", "dejadup", as the collection names them; "gaudit" for
 * none, as its own backup is named there. */
const char *gaudit_bk_front_id(gaudit_bk_front front);

/* Whether the page shows Set Up a Backup in place of the report, from the
 * collection's lines: only while no backup is set up and no program is
 * installed whose backups are not read (Vorta, when its database could
 * not be read, Back In Time and luckyBackup): such a program's backups may be
 * there, so the report says it is not known. Timeshift saves the system,
 * not the files, so it does not stand in the setup's way. 1 the setup, 0
 * the report. */
int gaudit_bk_setup_first(const char *const *lines, unsigned n);
