/* SPDX-License-Identifier: GPL-3.0-only */
/* The copies on a disk for secondary copies, as gaudit-xs-writer keeps them
 * (root). Everything is opened from the disk's root folder, never through a
 * link, and only the program's own files are written or removed:
 *
 *   README.md                               only where there is none, or ours
 *   gaudit-extstore/<folder>/part-NNNN.zst.age
 *   gaudit-extstore/<folder>/progress        while it is written
 *   gaudit-extstore/<folder>/manifest        written last: the copy is finished
 *
 * The folder is named after the archive. A copy of an archive that has a
 * finished copy with other folders chosen gets <archive>+<the first eight of
 * its selection>, so the finished one stays until the new one is finished,
 * as any older copy does. The manifest says which archive it is.
 *
 * The parts arrive encrypted; nothing here can read them. What it can do is
 * keep what is on the disk: a part is hashed on its way, read back from the
 * disk past the kernel's memory and compared, and a copy is removed only to
 * make room for a new one, never the last finished one. Plain C, no GLib:
 * it runs as root on what the user's side sends. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define XS_TOP "gaudit-extstore"
#define XS_ARCHIVE_MAX 100
#define XS_FOLDER_MAX (XS_ARCHIVE_MAX + 9)
/* A part's size before encryption: below FAT32's 4 GiB limit per file.
 * age adds a little, so one encrypted part may be somewhat larger. */
#define XS_PART_PLAIN ((uint64_t)2 << 30)
#define XS_PART_MAX (XS_PART_PLAIN + ((uint64_t)64 << 20))
#define XS_MAX_PARTS 100000
#define XS_README_MAX (16 * 1024)

typedef struct {
    char name[32];
    uint64_t plain;
    char plain_sha[65];
    uint64_t enc;
    char enc_sha[65];
} xs_part;

typedef struct {
    char name[XS_ARCHIVE_MAX + 1];   /* the archive's name, from its notes (the folder's when unread) */
    char folder[XS_FOLDER_MAX + 1];  /* the folder in gaudit-extstore/ */
    int64_t made;
    char selection[65];
    char recipient[128];
    int complete;                    /* it has a manifest that reads in full */
    int damaged;                     /* a part is missing or of another size than noted */
    uint64_t bytes;                  /* the parts' encrypted sizes, as noted */
    xs_part *parts;
    size_t n_parts;
} xs_copy;

int xs_archive_ok(const char *s);
/* A copy's folder: an archive's name, or one with "+" and eight more. */
int xs_folder_ok(const char *s);
/* The folder for a copy of archive with selection sel: the archive's own
 * name, or with sel's first eight when other is set. */
void xs_folder_name(const char *archive, const char *sel, int other, char out[XS_FOLDER_MAX + 1]);
int xs_sha_ok(const char *s);
/* An age X25519 recipient: "age1" and 58 more of bech32's letters. */
int xs_recipient_ok(const char *s);
void xs_part_name(size_t i, char *buf, size_t size);

/* Opens gaudit-extstore/ under the disk's root, made if it is not there.
 * -1 with errno. */
int xs_top_open(int rootfd);

/* Reads a copy's manifest (manifest != 0) or progress file in c->folder's
 * dirfd. 0 when it is one of ours, well formed, and of an archive the
 * folder is named for; c->name is then the archive. */
int xs_notes_read(int dirfd, int manifest, xs_copy *c);
/* The text of a manifest or progress file for c. To be freed. */
char *xs_notes_text(const xs_copy *c, int manifest, const char *written);

/* Every copy in top, oldest first. Their sizes are checked against what is
 * noted (fstat, not read). 0, or -1 with errno. */
int xs_list(int topfd, xs_copy **copies, size_t *n);
void xs_copies_free(xs_copy *copies, size_t n);
void xs_copy_clear(xs_copy *c);

/* Removes a copy: only the program's own files in it, then the folder if
 * nothing else is left. */
int xs_remove(int topfd, const char *folder);

/* Free bytes on the filesystem of fd. */
uint64_t xs_free(int fd);
int xs_readonly(int fd);

/* A file's size and SHA-256 read from the disk, past what the kernel has in
 * memory. 0, or an errno. */
int xs_read_back(int dirfd, const char *name, uint64_t *size, char sha[65]);

/* Writes a small file as name.partial, synced, then renamed over name. */
int xs_note_write(int dirfd, const char *name, const char *text, size_t len);

/* The README at the disk's root: written where there is none, or where it
 * is ours (it starts with the mark), never over another. 1 written,
 * 0 left alone, -1 failed. */
#define XS_README_MARK "<!-- written by gAudit: copies to external disks -->"
int xs_readme(int rootfd, const char *text, size_t len);
/* Removes the README at the disk's root when it is the program's own (it
 * starts with the mark), never another. 1 removed, 0 left alone, -1 failed. */
int xs_readme_remove(int rootfd);
