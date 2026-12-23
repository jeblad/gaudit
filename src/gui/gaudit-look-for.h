/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once

#include <adwaita.h>

#include "gaudit-task.h"

G_BEGIN_DECLS

/* The group under Parameters for the user's own list of names and paths
 * also looked for (param_look_for), edited in place. */
GtkWidget *gaudit_look_for_group_new(const GauditTaskInfo *task);

G_END_DECLS
