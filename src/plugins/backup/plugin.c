/* SPDX-License-Identifier: GPL-3.0-only */
/* The Backup plugin's description, in C until the plugin description
 * format exists; it then moves to it, marked core. */
#include "config.h"

#include "gaudit-backup.h"
#include "gaudit-plugins.h"

#include <glib/gi18n.h>

const GauditTaskInfo gaudit_plugin_backup = {
    .id = "core.backup",
    .title = N_("Backup"),
    .summary = N_("Checks that your files are backed up, to another disk, and recently."),
    .details = N_("A backup is a copy of your files somewhere else, made again and again. "
                  "Programs such as Pika Backup and Déjà Dup set it up and run it; the copies "
                  "themselves are made by Borg, duplicity or restic. This plugin reads what those "
                  "programs have set up:\n"
                  "• where each backup goes\n"
                  "• when it was last made\n"
                  "• how the last run ended\n"
                  "• whether a schedule runs it\n"
                  "\n"
                  "It reads their settings and history only, never the backups, and changes "
                  "nothing."),
    .why = N_("A disk that fails, a file deleted by mistake or a program that encrypts your files for ransom: "
              "without a recent copy elsewhere, what is lost stays lost."),
    .about_parameters = NULL,
    .about_report = N_("The report lists each backup set up now, where it goes and when it was "
                       "last made, then the programs for backups.\n"
                       "\n"
                       "These are warnings:\n"
                       "• no backup\n"
                       "• no backup that is up to date\n"
                       "• a backup on the same disk as your files\n"
                       "• a scheduled backup that failed or is overdue\n"
                       "\n"
                       "A manual backup is only noted as a fact while another backup is up to date. "
                       "Having no program for backups is a recommendation."),
    .icon = "gaudit-page-backup-symbolic",
    .capabilities = NULL,
    .params = NULL,
    .n_params = 0,
    .run_command = "user backup quick",
    .home_probe = NULL,
    .home_tooltip = N_("See how your files are backed up"),
    .home_commands = { [GAUDIT_LEVEL_QUICK] = "user backup quick" },
    .home_title = N_("Backup"),
    .collection_line = gaudit_backup_line,
    .text_domain = GAUDIT_BACKUP_DOMAIN,
    .wiki = "Backup",
    .fix_page = gaudit_backup_fix_page,
    .group_edit = gaudit_backup_group_edit,
    .first = gaudit_backup_first,
    .actions = gaudit_backup_actions,
    .run_waiting = N_("Checking the backups…"),
    .run_running = N_("Checking the backups…"),
};
