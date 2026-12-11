/* SPDX-License-Identifier: GPL-3.0-only */
/* The folders a task searches besides the home folder, edited in place on
 * the plugin's page. */
#pragma once

#include <adwaita.h>

#include "gaudit-task.h"

GtkWidget *gaudit_folders_group_new(const GauditTaskInfo *task);
