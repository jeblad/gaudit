/* SPDX-License-Identifier: GPL-3.0-only */
#include "bk-choice.h"

#include "backup.h"

#include <string.h>

gaudit_bk_engine gaudit_bk_engine_for(gaudit_bk_front front, gaudit_bk_engine engine)
{
    if (front != GAUDIT_BK_FRONT_DEJADUP)
        return GAUDIT_BK_ENGINE_BORG;
    return engine == GAUDIT_BK_ENGINE_DUPLICITY ? GAUDIT_BK_ENGINE_DUPLICITY : GAUDIT_BK_ENGINE_RESTIC;
}

gaudit_bk_front gaudit_bk_front_for(gaudit_bk_engine engine, gaudit_bk_front front)
{
    if (engine != GAUDIT_BK_ENGINE_BORG)
        return GAUDIT_BK_FRONT_DEJADUP;
    return front == GAUDIT_BK_FRONT_DEJADUP ? GAUDIT_BK_FRONT_PIKA : front;
}

const char *gaudit_bk_front_id(gaudit_bk_front front)
{
    return front == GAUDIT_BK_FRONT_PIKA ? "pika" : front == GAUDIT_BK_FRONT_VORTA ? "vorta"
         : front == GAUDIT_BK_FRONT_DEJADUP ? "dejadup" : "gaudit";
}

int gaudit_bk_setup_first(const char *const *lines, unsigned n)
{
    int unread = 0, vorta = 0, vorta_read = 0;
    for (unsigned i = 0; i < n; i++) {
        gaudit_bk_tool t;
        char tool[8];
        if (lines[i] == NULL)
            continue;
        if (gaudit_bk_parse_set(lines[i], NULL) == 0)
            return 0;
        if (gaudit_bk_parse_read(lines[i], tool, sizeof tool) == 0)
            vorta_read |= strcmp(tool, "vorta") == 0;
        else if (gaudit_bk_parse_tool(lines[i], &t) == 0) {
            vorta |= strcmp(t.id, "vorta") == 0;
            unread |= strcmp(t.id, "backintime") == 0 || strcmp(t.id, "luckybackup") == 0;
        }
    }
    return unread || (vorta && !vorta_read) ? 0 : 1;
}
