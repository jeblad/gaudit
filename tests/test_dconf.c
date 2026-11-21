/* SPDX-License-Identifier: GPL-3.0-only */
/* Reading dconf's database file: against one dconf itself compiled
 * (tests/data/dconf/user-1, made with `dconf compile` in Ubuntu 26.04), and
 * files broken in the ways a strict reader must refuse. */
#include "dconf-read.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

static unsigned char data[1 << 16];
static size_t data_len;

static void write_copy(const char *path, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f != NULL) {
        fwrite(data, 1, len, f);
        fclose(f);
    }
}

int main(int argc, char *argv[])
{
    if (argc != 2)
        return 2;
    const char *file = argv[1];
    char s[64];
    unsigned n = 99;

    CHECK(gaudit_dconf_string(file, "/org/gnome/desktop/file-sharing/require-password", s, sizeof s)
          == GAUDIT_DCONF_FOUND && strcmp(s, "on_write") == 0);
    CHECK(gaudit_dconf_string(file, "/org/gnome/desktop/interface/color-scheme", s, sizeof s)
          == GAUDIT_DCONF_FOUND && strcmp(s, "prefer-dark") == 0);
    CHECK(gaudit_dconf_strv_count(file,
              "/org/gnome/settings-daemon/plugins/sharing/gnome-user-share-webdav/enabled-connections",
              &n) == GAUDIT_DCONF_FOUND && n == 2);
    /* Not set: the default holds. No file at all: the same. */
    CHECK(gaudit_dconf_string(file, "/org/gnome/desktop/interface/clock-format", s, sizeof s)
          == GAUDIT_DCONF_MISSING);
    CHECK(gaudit_dconf_string("no-such-file", "/a/b", s, sizeof s) == GAUDIT_DCONF_MISSING);
    /* The wrong type, or too small a buffer: not trusted. */
    CHECK(gaudit_dconf_strv_count(file, "/org/gnome/desktop/file-sharing/require-password", &n)
          == GAUDIT_DCONF_BAD);
    CHECK(gaudit_dconf_string(file, "/org/gnome/desktop/file-sharing/require-password", s, 4)
          == GAUDIT_DCONF_BAD);
    /* A key's prefix is not the key. */
    CHECK(gaudit_dconf_string(file, "/org/gnome/desktop/file-sharing/", s, sizeof s)
          == GAUDIT_DCONF_MISSING);

    FILE *f = fopen(file, "rb");
    if (f == NULL)
        return 1;
    data_len = fread(data, 1, sizeof data, f);
    fclose(f);
    const char *copy = "dconf-broken";
    /* Another signature, a pointer past the end, a file cut short. */
    data[0] = 'X';
    write_copy(copy, data_len);
    CHECK(gaudit_dconf_string(copy, "/org/gnome/desktop/interface/color-scheme", s, sizeof s)
          == GAUDIT_DCONF_BAD);
    data[0] = 'G';
    unsigned char saved = data[21];
    data[21] = 0x7f;
    write_copy(copy, data_len);
    CHECK(gaudit_dconf_string(copy, "/org/gnome/desktop/interface/color-scheme", s, sizeof s)
          == GAUDIT_DCONF_BAD);
    data[21] = saved;
    write_copy(copy, data_len / 2);
    CHECK(gaudit_dconf_string(copy, "/org/gnome/desktop/interface/color-scheme", s, sizeof s)
          == GAUDIT_DCONF_BAD);
    unlink(copy);

    if (failures)
        fprintf(stderr, "%d check(s) failed\n", failures);
    return failures ? 1 : 0;
}
