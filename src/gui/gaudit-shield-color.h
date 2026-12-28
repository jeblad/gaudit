/* SPDX-License-Identifier: GPL-3.0-only */
/* The color inside the shields that do not say good or bad (unknown, info,
 * unavailable): the user's accent color, unless it is too close in hue to
 * the theme's success, warning or error, which the other shields use; then
 * the one of GNOME's accent colors nearest it that is far enough, never
 * the gray one. The same when the user's accent is gray. Chosen
 * when the app starts, and again when the accent color or the theme
 * changes. */
#pragma once

void gaudit_shield_color_init(void);
