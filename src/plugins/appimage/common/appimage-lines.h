/* SPDX-License-Identifier: GPL-3.0-only */
/* The AppImages collection's lines ("gaudit-orchestrator appimage quick"),
 * parsed strictly wherever they are read (John, 2026-12-03):
 *
 *   (ai-state (status "ok"|"missing-library"|"not-built"|"error"))     first
 *   (ai-file (where "...") (name "...") (type 1|2) (size N) (touched N)
 *            (built N) (built-status 0|1|2|3) (compression N)
 *            (update-state 0|1|2) (update-kind "...") (update "...")
 *            (signed 0|1|2) (key 0|1|2) (stem "...")
 *            (app-name "...") (app-version "...") (homepage "...")
 *            (gh-owner "...") (gh-repo "..."))
 *                                                         one per file, at most 100
 *   (ai-end (files N) (skipped N) (more 0|1) (now N))                  last
 *
 * and, for "gaudit-orchestrator appimage verify <file> [fingerprint]", one line:
 *
 *   (ai-verify (status "valid"|"invalid"|"no-signature"|"no-key"|"unreadable"|"no-tool"|"not-appimage")
 *              (fingerprint "...") (digest "...") (expected 0|1|2|3))
 *
 * the result of checking the signature the file carries (appimage-verify.h):
 * fingerprint of the key that made a valid signature, upper case hex of 40 or
 * 64 digits, else empty; digest the SHA-256 that was signed, 64 lower case hex
 * digits, empty when not worked out; expected the fingerprint the user gave
 * against the one found: 0 not equal, 1 equal, 2 none given, 3 given but not
 * a fingerprint.
 *
 * Found in known places only, never the whole disk: ~/Applications,
 * ~/.local/bin, ~/Downloads (files directly in them) and /opt (files
 * directly in a folder in it); a regular file, never through a link, whose
 * name ends in .AppImage or that can be run, and whose own marks say it is
 * an AppImage (appimage-read.h). Nothing is run.
 *   where      the folder, "~/..." under the home folder
 *   touched    the file's own modification time, when it was put there,
 *              not when it was built
 *   built      seconds since 1970 when the image was built, -1 not known;
 *              built-status 0 known, 1 no time in the image, 2 a
 *              compression not taken, 3 not readable (appimage-read.h)
 *   update     the file's own update information, when it is plain text
 *              of at most 255 bytes (update-state 1); 2 is there but not
 *              taken in, 0 none
 *   update-kind  of an update information that is text: "zsync" (a web
 *              address), "gh-releases-zsync" (GitHub releases),
 *              "pling-v1-zsync" (the store behind appimagehub.com) or "other";
 *              "" when there is none. The kinds are the AppImage
 *              specification's (a 2016 draft, read 2026-12-03)
 *   signed, key  the file's signature and key sections: 0 none (not there, or
 *              empty), 1 hold something, 2 not known (not readable). Whether a
 *              signature is right is not checked
 *   app-name, app-version  what the file's desktop entry says (Name=,
 *              X-AppImage-Version=); empty where it says nothing or could not
 *              be read
 *   homepage   the metainfo's <url type="homepage">, a plain http(s) address,
 *              or empty
 *   gh-owner, gh-repo  the GitHub project an Electron app names as its update
 *              source in resources/app-update.yml, plain names, both or neither
 *   stem       the name without versions, architecture and git hashes
 *              (gaudit_ail_stem), so two copies of what looks like the same
 *              program have the same stem; empty when nothing is left
 *   skipped    files that carried the mark but could not be read, or whose
 *              name could not be shown
 *   now        seconds since 1970 when the collection was made: a rule has no
 *              clock, so the age is counted from this
 * Names are shown as plain text, never markup. */
#pragma once

#include <stddef.h>

#define GAUDIT_AI_FILES_MAX 100

typedef struct {
    char where[200];
    char name[128];
    int type;
    long long size, touched;
    long long built;
    int built_status;
    int compression;
    int update_state;
    char update_kind[24];
    char update[256];
    int signed_, key;
    char stem[128];
    char app_name[128];
    char app_version[64];
    char homepage[200];
    char gh_owner[64];
    char gh_repo[100];
} gaudit_ai_file;

typedef struct {
    char status[16];
    char fingerprint[72];
    char digest[65];
    int expected;
} gaudit_ai_verify;

typedef struct {
    unsigned files, skipped;
    int more;
    long long now;
} gaudit_ai_end;

/* The name of an AppImage without what changes from one copy to the next:
 * ".AppImage", versions ("1.9.0", "v2"), architectures ("x86_64",
 * "aarch64"), "linux", "latest" and git hashes. Lower case, the rest joined
 * with "-". "appimagetool-x86_64.1.9.1.AppImage" gives "appimagetool". What
 * looks like one program from its name is only that: a guess, said so. */
void gaudit_ail_stem(const char *name, char *out, size_t len);

/* The kind of an update information text: the first of its fields when it is
 * one the specification names, else "other"; "" for an empty text. */
const char *gaudit_ail_update_kind(const char *update);

int gaudit_ail_format_state(const char *status, char *buf, size_t len);
int gaudit_ail_parse_state(const char *line, char *out, size_t len);
int gaudit_ail_format_file(const gaudit_ai_file *f, char *buf, size_t len);
int gaudit_ail_parse_file(const char *line, gaudit_ai_file *out);
int gaudit_ail_format_verify(const gaudit_ai_verify *v, char *buf, size_t len);
int gaudit_ail_parse_verify(const char *line, gaudit_ai_verify *out);
int gaudit_ail_format_end(const gaudit_ai_end *e, char *buf, size_t len);
int gaudit_ail_parse_end(const char *line, gaudit_ai_end *out);
