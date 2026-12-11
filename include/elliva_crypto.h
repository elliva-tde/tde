/*-------------------------------------------------------------------------
 *
 * elliva_crypto.h
 *	  Cryptographic primitives used by elliva_tde (OpenSSL 3 EVP).
 *
 *	  Data pages	AES-256-XTS, tweak = (relation number, fork, block).
 *					Size-preserving, no per-page IV storage needed. The
 *					24-byte page header stays in clear text so PostgreSQL
 *					can still read the LSN, checksum and free-space pointers.
 *	  Key wrap		AES-256-GCM with a random 96-bit IV; the additional
 *					authenticated data binds a wrapped key to its location.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_CRYPTO_H
#define ELLIVA_CRYPTO_H

#include "elliva_tde.h"

/* Bytes at the start of each page that are never encrypted (PageHeaderData). */
#define ELLIVA_PAGE_CLEAR_BYTES		24

extern void elliva_random_bytes(unsigned char *buf, size_t len);

extern void elliva_page_encrypt(const unsigned char *key,		/* ELLIVA_REL_KEY_LEN */
								uint32 relnumber, int forknum, uint32 blkno,
								const char *in, char *out, size_t len);
extern void elliva_page_decrypt(const unsigned char *key,
								uint32 relnumber, int forknum, uint32 blkno,
								const char *in, char *out, size_t len);

extern void elliva_key_wrap(const unsigned char *kek,			/* 32 bytes */
							const unsigned char *aad, size_t aadlen,
							const unsigned char *key, size_t keylen,
							unsigned char *iv,					/* out, 12 */
							unsigned char *wrapped,				/* out, keylen */
							unsigned char *tag);				/* out, 16 */
extern bool elliva_key_unwrap(const unsigned char *kek,
							  const unsigned char *aad, size_t aadlen,
							  const unsigned char *iv,
							  const unsigned char *wrapped, size_t keylen,
							  const unsigned char *tag,
							  unsigned char *key);				/* out */

extern void elliva_key_fingerprint(const unsigned char *key, size_t len,
								   unsigned char *fp);			/* out, 16 */

/* Known-answer and behaviour tests; returns number of failures. */
typedef void (*elliva_selftest_report) (const char *name, bool ok, void *arg);
extern int	elliva_crypto_selftest(elliva_selftest_report report, void *arg);

#endif							/* ELLIVA_CRYPTO_H */
