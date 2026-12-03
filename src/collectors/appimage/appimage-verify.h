/* SPDX-License-Identifier: GPL-3.0-only */
/* appimage-verify: checks the signature an AppImage carries, without running it.
 *
 * How an AppImage is signed, as AppImageKit does it (appimagetool_sign.c and
 * validate.c, read 2026-12-03): the file's SHA-256, calculated with the two
 * sections .sha256_sig and .sig_key filled with zeros, written as 64
 * hexadecimal characters with no line break, is signed with a detached,
 * armored OpenPGP signature that is stored in .sha256_sig; the signer's
 * public key is stored in .sig_key. AppImageKit's own validate tool imports
 * no key from the file and trusts only the user's own keyring.
 *
 * What a valid result shows here: that the file is unchanged since it was
 * signed by the holder of the key in the file. It does not show who that is.
 * Only a fingerprint the caller has from a place the project itself gives,
 * compared with the fingerprint of the key that made the signature, ties the
 * signature to anyone, and the result says whether they are equal.
 *
 * The signature is checked by sqv (Sequoia), as the user, with an empty
 * environment and files that only this process can read, in a folder made for
 * the purpose and removed again. */
#ifndef GAUDIT_APPIMAGE_VERIFY_H
#define GAUDIT_APPIMAGE_VERIFY_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    GAUDIT_AIV_VALID = 0,        /* sqv accepted the signature against the key in the file */
    GAUDIT_AIV_INVALID = 1,      /* sqv did not: changed since signed, or not signed by that key */
    GAUDIT_AIV_NO_SIGNATURE = 2, /* the signature section is empty or not there */
    GAUDIT_AIV_NO_KEY = 3,       /* there is a signature, but no key to check it against */
    GAUDIT_AIV_UNREADABLE = 4,   /* the sections or the file could not be read as they should */
    GAUDIT_AIV_NO_TOOL = 5,      /* sqv is not there */
    GAUDIT_AIV_NOT_APPIMAGE = 6  /* not an AppImage of type 2 */
} gaudit_aiv_status;

typedef struct {
    gaudit_aiv_status status;
    char fingerprint[72];        /* of the key that made a valid signature, upper case hex; else empty */
    char digest[65];             /* the SHA-256 that was signed, lower case hex; empty when not worked out */
    /* The fingerprint the caller gave, against the one found: 0 not equal, 1 equal, 2 none given or not
     * valid, 3 given but not a fingerprint. Only 1 and 0 for a valid signature. */
    int expected;
} gaudit_aiv_result;

/* A fingerprint as people write it (spaces, colons, either case) as plain upper case hex of 40 or 64
 * digits; 0 when it is not one. out must hold 65 bytes. */
int gaudit_aiv_normalize_fingerprint(const char *text, char *out);

/* SHA-256 of len bytes as 64 lower case hex characters, out of 65 bytes. */
void gaudit_aiv_sha256_hex(const unsigned char *data, unsigned long long len, char *out);

/* Checks the signature of the open file. expected may be NULL. sqv_path is the program that checks. */
gaudit_aiv_status gaudit_aiv_verify(int fd, const char *expected, const char *sqv_path, gaudit_aiv_result *out);

#ifdef __cplusplus
}
#endif
#endif
