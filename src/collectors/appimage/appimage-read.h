/* SPDX-License-Identifier: GPL-3.0-only */
/* appimage-read: what can be read of an AppImage without running it.
 *
 * An AppImage (type 2) is an ELF program with a squashfs filesystem
 * appended right after the ELF's last section header. It is read here with
 * pread only: never executed, never mapped, never followed through a link
 * (the caller opens the file), and every offset is checked against the
 * file's size before it is used. What cannot be read is said as unknown,
 * never guessed.
 *
 * The build time is the modification time of the filesystem's root
 * directory. The filesystem's own "made" time is not used: reproducible
 * builds set it to zero (appimagetool's releases and its continuous build
 * all do; checked 2026-12-03). The root directory's time holds the date the
 * image was built in all of them. */
#ifndef GAUDIT_APPIMAGE_READ_H
#define GAUDIT_APPIMAGE_READ_H

#ifdef __cplusplus
extern "C" {
#endif

#define GAUDIT_AI_UPDATE_MAX 1024

typedef enum {
    GAUDIT_AI_OK = 0,           /* an AppImage of type 2, read as far as it could be */
    GAUDIT_AI_NOT_APPIMAGE = 1, /* not an ELF file with the AppImage mark */
    GAUDIT_AI_TYPE1 = 2,        /* type 1 (an ISO 9660 image): marked, nothing more read */
    GAUDIT_AI_MALFORMED = 3,    /* the mark is there, but the structure does not hold */
    GAUDIT_AI_OTHER_TYPE = 4    /* a type this reader does not know */
} gaudit_ai_status;

typedef enum {
    GAUDIT_AI_BUILT_OK = 0,
    GAUDIT_AI_BUILT_NONE = 1,        /* the root directory has no time (zero) */
    GAUDIT_AI_BUILT_UNSUPPORTED = 2, /* a compression this reader does not take */
    GAUDIT_AI_BUILT_UNREADABLE = 3   /* the filesystem does not hold together */
} gaudit_ai_built_status;

typedef struct {
    gaudit_ai_status status;
    long long size;               /* the file's size */
    gaudit_ai_built_status built_status;
    long long built;              /* seconds since 1970 when built_status is OK, else -1 */
    int compression;              /* squashfs compression id, 0 when not read */
    /* The file's own update information (its .upd_info section): 0 none,
     * 1 text (in update_info), 2 there but not plain text. */
    int update_state;
    char update_info[GAUDIT_AI_UPDATE_MAX + 1];
    /* The .sha256_sig and .sig_key sections: 0 none (not there, or empty:
     * the spec has an unsigned image's section filled with zeros), 1 holds
     * something, 2 not known (the section could not be read). Whether the
     * signature is right is not checked here. */
    int has_signature;
    int has_key;
    /* Where those two sections lie in the file, for a check of the signature: offset and length, 0
     * when the section is not there or could not be placed. */
    long long sig_off, sig_len, key_off, key_len;
    /* What the files inside say, empty where nothing was found or the filesystem could not be read
     * (never a guess): the desktop file's Name= and X-AppImage-Version=, the metainfo's homepage, and
     * the update source an Electron app names in resources/app-update.yml when it is GitHub. Only plain
     * values are taken in (see appimage-read.c). */
    char name[128];
    char version[64];
    char homepage[200];
    char gh_owner[64];
    char gh_repo[100];
} gaudit_ai_info;

/* Reads from an open file (a regular file the caller has opened). Returns
 * the status, also stored in out->status. */
gaudit_ai_status gaudit_ai_read(int fd, gaudit_ai_info *out);

#ifdef __cplusplus
}
#endif
#endif
