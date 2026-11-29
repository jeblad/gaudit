/* SPDX-License-Identifier: GPL-3.0-only */
#include "probe-quote.h"

/* Text as a quoted string: \" and \\ escaped, other non-printable bytes
 * replaced, so the receiving parser always accepts it. */
int gaudit_probe_quote(char *out, size_t len, const char *text)
{
    size_t o = 0;
    if (len < 3)
        return -1;
    out[o++] = '"';
    for (const char *p = text; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= len)
                return -1;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else {
            if (o + 1 >= len)
                return -1;
            out[o++] = (c < 0x20 || c == 0x7f) ? '?' : (char)c;
        }
    }
    if (o + 2 > len)
        return -1;
    out[o++] = '"';
    out[o] = '\0';
    return 0;
}
