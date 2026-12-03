/* SPDX-License-Identifier: GPL-3.0-only */
/* An AppImage type 2 image made in memory, for the AppImage tests: an ELF
 * program with a squashfs right after its last section header (the shape
 * checked against appimagetool's own releases, 2026-12-03). */
#pragma once

#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <zstd.h>

typedef struct {
    int comp;              /* squashfs compression id: 1 gzip, 6 zstd, others stored */
    int stored;            /* the metadata block is stored, not compressed */
    unsigned mtime;        /* the root directory's time */
    unsigned inode_type;   /* 1 is a directory */
    const char *upd;       /* the .upd_info text, or NULL for none */
    int plain_bytes;       /* make the update information not plain text */
    int sig, key;          /* the signature and key sections hold something */
    unsigned char ai_type; /* the type byte, 2 */
} Spec;

#define IMAGE_KEY_LEN 4096   /* the .sig_key section: room for a key in armor */
#define IMAGE_SIG_OFF 1088   /* where .sha256_sig starts */
#define IMAGE_KEY_OFF 2112   /* where .sig_key starts */

static inline void put16(unsigned char *p, unsigned v) { p[0] = v & 255; p[1] = (v >> 8) & 255; }
static inline void put32(unsigned char *p, unsigned v) { put16(p, v & 0xffff); put16(p + 2, v >> 16); }
static inline void put64(unsigned char *p, unsigned long long v) { put32(p, (unsigned)v); put32(p + 4, (unsigned)(v >> 32)); }

static const char SHSTR[] = "\0.upd_info\0.sha256_sig\0.sig_key\0.shstrtab";

/* An image in out; returns its length. */
static inline size_t build(unsigned char *out, size_t cap, const Spec *s)
{
    memset(out, 0, cap);
    size_t upd_off = 64, sig_off = upd_off + 1024, key_off = sig_off + 1024, str_off = key_off + IMAGE_KEY_LEN;
    size_t str_len = sizeof SHSTR;                 /* the final NUL included */
    size_t shoff = str_off + str_len;
    size_t base = shoff + 5 * 64;
    memcpy(out, "\x7f" "ELF", 4);
    out[4] = 2; out[5] = 1; out[6] = 1;
    out[8] = 'A'; out[9] = 'I'; out[10] = s->ai_type;
    put64(out + 0x28, shoff);
    put16(out + 0x3A, 64); put16(out + 0x3C, 5); put16(out + 0x3E, 4);
    if (s->upd != NULL)
        memcpy(out + upd_off, s->upd, strlen(s->upd));
    if (s->plain_bytes)
        out[upd_off] = 0x01;
    if (s->sig)
        out[sig_off + 7] = 0x55;
    if (s->key)
        out[key_off + 100] = 0x66;
    memcpy(out + str_off, SHSTR, str_len);
    /* name offsets in SHSTR: .upd_info 1, .sha256_sig 11, .sig_key 23, .shstrtab 32 */
    struct { unsigned name; size_t off, sz; } sh[5] = {
        { 0, 0, 0 }, { 1, upd_off, 1024 }, { 11, sig_off, 1024 }, { 23, key_off, IMAGE_KEY_LEN },
        { 32, str_off, str_len } };
    for (int i = 0; i < 5; i++) {
        unsigned char *h = out + shoff + (size_t)i * 64;
        put32(h, sh[i].name);
        put64(h + 0x18, sh[i].off);
        put64(h + 0x20, sh[i].sz);
    }
    /* the squashfs: a superblock, then one metadata block */
    unsigned char *sb = out + base;
    put32(sb, 0x73717368u);
    put16(sb + 20, (unsigned)s->comp);
    put16(sb + 28, 4); put16(sb + 30, 0);
    put64(sb + 32, 4);                     /* the root directory's inode at offset 4 in block 0 */
    put64(sb + 64, 96);                    /* the inode table right after the superblock */
    unsigned char plain[20] = { 0 };
    put16(plain + 4, s->inode_type);
    put16(plain + 6, 0755);
    put32(plain + 12, s->mtime);
    unsigned char *blk = sb + 96;
    if (s->stored || (s->comp != 1 && s->comp != 6)) {
        put16(blk, 0x8000u | 20);
        memcpy(blk + 2, plain, 20);
        return base + 96 + 2 + 20;
    }
    unsigned char z[256];
    size_t zl;
    if (s->comp == 1) {
        uLongf dl = sizeof z;
        compress(z, &dl, plain, sizeof plain);
        zl = dl;
    } else {
        zl = ZSTD_compress(z, sizeof z, plain, sizeof plain, 3);
    }
    put16(blk, (unsigned)zl);
    memcpy(blk + 2, z, zl);
    return base + 96 + 2 + zl;
}


/* Where the squashfs starts in an image from build(). */
static inline size_t image_base(void)
{
    return 64 + 1024 + 1024 + IMAGE_KEY_LEN + sizeof SHSTR + 5 * 64;
}

/* An image whose squashfs is the given one (made by mksquashfs). */
static inline size_t build_with_squashfs(unsigned char *out, size_t cap, const Spec *s,
                                         const unsigned char *sq, size_t sq_len)
{
    build(out, cap, s);
    if (image_base() + sq_len > cap)
        return 0;
    memcpy(out + image_base(), sq, sq_len);
    return image_base() + sq_len;
}
