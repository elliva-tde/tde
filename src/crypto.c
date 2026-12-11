/*-------------------------------------------------------------------------
 *
 * crypto.c
 *	  OpenSSL 3 wrapper: page encryption (AES-256-XTS), key wrapping
 *	  (AES-256-GCM), key fingerprints and the power-on self-test.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include "elliva_crypto.h"

#define XTS_TWEAK_LEN 16

static void
crypto_error(const char *what)
{
	unsigned long e = ERR_get_error();
	char		buf[256];

	ERR_error_string_n(e, buf, sizeof(buf));
	ereport(ERROR,
			(errcode(ERRCODE_INTERNAL_ERROR),
			 errmsg("elliva_tde: %s failed: %s", what, e ? buf : "unknown OpenSSL error")));
}

void
elliva_random_bytes(unsigned char *buf, size_t len)
{
	if (RAND_bytes(buf, (int) len) != 1)
		crypto_error("random number generation");
}

/* Tweak: relation number, fork, block, zero - little-endian, 4 bytes each. */
static void
make_tweak(unsigned char *t, uint32 relnumber, int forknum, uint32 blkno)
{
	uint32		v[4] = {relnumber, (uint32) forknum, blkno, 0};

	for (int i = 0; i < 4; i++)
	{
		t[i * 4 + 0] = v[i] & 0xff;
		t[i * 4 + 1] = (v[i] >> 8) & 0xff;
		t[i * 4 + 2] = (v[i] >> 16) & 0xff;
		t[i * 4 + 3] = (v[i] >> 24) & 0xff;
	}
}

static void
xts_crypt(bool enc, const unsigned char *key, uint32 relnumber, int forknum,
		  uint32 blkno, const char *in, char *out, size_t len)
{
	EVP_CIPHER_CTX *ctx;
	unsigned char tweak[XTS_TWEAK_LEN];
	int			outl = 0,
				finl = 0;
	size_t		body;

	if (len <= ELLIVA_PAGE_CLEAR_BYTES + 16)
		elog(ERROR, "elliva_tde: page too small to encrypt (%zu bytes)", len);

	/* page header stays readable */
	if (out != in)
		memcpy(out, in, ELLIVA_PAGE_CLEAR_BYTES);
	body = len - ELLIVA_PAGE_CLEAR_BYTES;

	make_tweak(tweak, relnumber, forknum, blkno);

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		crypto_error("cipher context allocation");
	if (EVP_CipherInit_ex(ctx, EVP_aes_256_xts(), NULL, key, tweak, enc ? 1 : 0) != 1 ||
		EVP_CipherUpdate(ctx, (unsigned char *) out + ELLIVA_PAGE_CLEAR_BYTES, &outl,
						 (const unsigned char *) in + ELLIVA_PAGE_CLEAR_BYTES, (int) body) != 1 ||
		EVP_CipherFinal_ex(ctx, (unsigned char *) out + ELLIVA_PAGE_CLEAR_BYTES + outl, &finl) != 1)
	{
		EVP_CIPHER_CTX_free(ctx);
		crypto_error(enc ? "page encryption" : "page decryption");
	}
	EVP_CIPHER_CTX_free(ctx);

	if ((size_t) (outl + finl) != body)
		elog(ERROR, "elliva_tde: page cipher returned %d bytes, expected %zu", outl + finl, body);
}

void
elliva_page_encrypt(const unsigned char *key, uint32 relnumber, int forknum, uint32 blkno,
					const char *in, char *out, size_t len)
{
	xts_crypt(true, key, relnumber, forknum, blkno, in, out, len);
}

void
elliva_page_decrypt(const unsigned char *key, uint32 relnumber, int forknum, uint32 blkno,
					const char *in, char *out, size_t len)
{
	xts_crypt(false, key, relnumber, forknum, blkno, in, out, len);
}

void
elliva_key_wrap(const unsigned char *kek, const unsigned char *aad, size_t aadlen,
				const unsigned char *key, size_t keylen,
				unsigned char *iv, unsigned char *wrapped, unsigned char *tag)
{
	EVP_CIPHER_CTX *ctx;
	int			outl = 0,
				finl = 0;

	elliva_random_bytes(iv, ELLIVA_GCM_IV_LEN);

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		crypto_error("cipher context allocation");
	if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, ELLIVA_GCM_IV_LEN, NULL) != 1 ||
		EVP_EncryptInit_ex(ctx, NULL, NULL, kek, iv) != 1 ||
		(aadlen > 0 && EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int) aadlen) != 1) ||
		EVP_EncryptUpdate(ctx, wrapped, &outl, key, (int) keylen) != 1 ||
		EVP_EncryptFinal_ex(ctx, wrapped + outl, &finl) != 1 ||
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, ELLIVA_GCM_TAG_LEN, tag) != 1)
	{
		EVP_CIPHER_CTX_free(ctx);
		crypto_error("key wrapping");
	}
	EVP_CIPHER_CTX_free(ctx);
}

bool
elliva_key_unwrap(const unsigned char *kek, const unsigned char *aad, size_t aadlen,
				  const unsigned char *iv, const unsigned char *wrapped, size_t keylen,
				  const unsigned char *tag, unsigned char *key)
{
	EVP_CIPHER_CTX *ctx;
	int			outl = 0,
				finl = 0;
	bool		ok;

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		crypto_error("cipher context allocation");
	if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, ELLIVA_GCM_IV_LEN, NULL) != 1 ||
		EVP_DecryptInit_ex(ctx, NULL, NULL, kek, iv) != 1 ||
		(aadlen > 0 && EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int) aadlen) != 1) ||
		EVP_DecryptUpdate(ctx, key, &outl, wrapped, (int) keylen) != 1 ||
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, ELLIVA_GCM_TAG_LEN, (void *) tag) != 1)
	{
		EVP_CIPHER_CTX_free(ctx);
		crypto_error("key unwrapping");
	}
	/* Final fails if the tag does not authenticate: wrong key, AAD or tampering. */
	ok = (EVP_DecryptFinal_ex(ctx, key + outl, &finl) == 1);
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
		explicit_bzero(key, keylen);
	return ok;
}

/* First 16 bytes of SHA-256("elliva_tde/fingerprint/v1" || key). */
void
elliva_key_fingerprint(const unsigned char *key, size_t len, unsigned char *fp)
{
	static const char label[] = "elliva_tde/fingerprint/v1";
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int dlen = 0;
	EVP_MD_CTX *md = EVP_MD_CTX_new();

	if (md == NULL ||
		EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 ||
		EVP_DigestUpdate(md, label, sizeof(label) - 1) != 1 ||
		EVP_DigestUpdate(md, key, len) != 1 ||
		EVP_DigestFinal_ex(md, digest, &dlen) != 1)
	{
		EVP_MD_CTX_free(md);
		crypto_error("key fingerprint");
	}
	EVP_MD_CTX_free(md);
	memcpy(fp, digest, ELLIVA_FINGERPRINT_LEN);
}

/* ------------------------------------------------------------------------
 * Self-test
 * ------------------------------------------------------------------------
 */

static bool
hexeq(const unsigned char *a, const char *hex, size_t n)
{
	for (size_t i = 0; i < n; i++)
	{
		unsigned int b;

		if (sscanf(hex + 2 * i, "%2x", &b) != 1 || a[i] != (unsigned char) b)
			return false;
	}
	return true;
}

/*
 * Runs known-answer and behaviour tests. Each result is passed to report();
 * returns the number of failures. Uses only stack memory and no ereport on
 * failure, so it is safe to run in the postmaster at start-up.
 */
int
elliva_crypto_selftest(elliva_selftest_report report, void *arg)
{
	int			failures = 0;
	unsigned char key64[ELLIVA_REL_KEY_LEN];
	unsigned char kek[32];
	char		page[8192];
	char		enc[8192];
	char		dec[8192];
	bool		ok;

#define RESULT(name, cond) do { ok = (cond); if (!ok) failures++; if (report) report((name), ok, arg); } while (0)

	/*
	 * 1. AES-256-GCM known answer: NIST GCM spec test case 14 (zero key, zero
	 * 96-bit IV, 16 zero bytes plaintext).
	 */
	{
		EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
		unsigned char zero[32] = {0};
		unsigned char ct[16],
					tag[16];
		int			l1 = 0,
					l2 = 0;

		ok = ctx &&
			EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, zero, zero) == 1 &&
			EVP_EncryptUpdate(ctx, ct, &l1, zero, 16) == 1 &&
			EVP_EncryptFinal_ex(ctx, ct + l1, &l2) == 1 &&
			EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1 &&
			hexeq(ct, "cea7403d4d606b6e074ec5d3baf39d18", 16) &&
			hexeq(tag, "d0d1c8a799996bf0265b98b5d48ab919", 16);
		EVP_CIPHER_CTX_free(ctx);
		RESULT("aes-256-gcm known answer (NIST test case 14)", ok);
	}

	/*
	 * 2. AES-256-XTS known answer: key 00..3f, tweak (16384, 0, 7), 64-byte
	 * pattern. Reference value produced with the Python "cryptography"
	 * package; guards against changes in mode, key or tweak layout.
	 */
	{
		EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
		unsigned char tweak[16],
					pt[64],
					ct[64];
		int			l1 = 0,
					l2 = 0;

		for (int i = 0; i < 64; i++)
		{
			key64[i] = (unsigned char) i;
			pt[i] = (unsigned char) ((i * 7) & 0xff);
		}
		make_tweak(tweak, 16384, 0, 7);
		ok = ctx &&
			EVP_EncryptInit_ex(ctx, EVP_aes_256_xts(), NULL, key64, tweak) == 1 &&
			EVP_EncryptUpdate(ctx, ct, &l1, pt, 64) == 1 &&
			EVP_EncryptFinal_ex(ctx, ct + l1, &l2) == 1 &&
			hexeq(ct, "444230a56c4c133c6abf59517251660cc503b39f62a420d06880ce8fdd2bec2a"
				  "167fe16611cb65358519b12af4cc146ff0fccae4b64a44cc25f2a250c0d8ab28", 64);
		EVP_CIPHER_CTX_free(ctx);
		RESULT("aes-256-xts known answer", ok);
	}

	/* 3. Page round trip, header kept in clear, ciphertext differs. */
	for (int i = 0; i < (int) sizeof(page); i++)
		page[i] = (char) (i * 31 + 5);
	if (RAND_bytes(key64, sizeof(key64)) != 1)
		return failures + 1;
	{
		EVP_CIPHER_CTX *probe = EVP_CIPHER_CTX_new();

		/* reuse elliva_page_* only through raw EVP to avoid ereport here */
		unsigned char tw[16];
		int			l1 = 0,
					l2 = 0;
		size_t		body = sizeof(page) - ELLIVA_PAGE_CLEAR_BYTES;

		make_tweak(tw, 1, 0, 0);
		memcpy(enc, page, ELLIVA_PAGE_CLEAR_BYTES);
		memcpy(dec, enc, ELLIVA_PAGE_CLEAR_BYTES);
		ok = probe &&
			EVP_CipherInit_ex(probe, EVP_aes_256_xts(), NULL, key64, tw, 1) == 1 &&
			EVP_CipherUpdate(probe, (unsigned char *) enc + ELLIVA_PAGE_CLEAR_BYTES, &l1,
							 (unsigned char *) page + ELLIVA_PAGE_CLEAR_BYTES, (int) body) == 1 &&
			EVP_CipherFinal_ex(probe, (unsigned char *) enc + ELLIVA_PAGE_CLEAR_BYTES + l1, &l2) == 1 &&
			EVP_CipherInit_ex(probe, EVP_aes_256_xts(), NULL, key64, tw, 0) == 1 &&
			EVP_CipherUpdate(probe, (unsigned char *) dec + ELLIVA_PAGE_CLEAR_BYTES, &l1,
							 (unsigned char *) enc + ELLIVA_PAGE_CLEAR_BYTES, (int) body) == 1 &&
			EVP_CipherFinal_ex(probe, (unsigned char *) dec + ELLIVA_PAGE_CLEAR_BYTES + l1, &l2) == 1 &&
			memcmp(dec, page, sizeof(page)) == 0 &&
			memcmp(enc, page, ELLIVA_PAGE_CLEAR_BYTES) == 0 &&
			memcmp(enc + ELLIVA_PAGE_CLEAR_BYTES, page + ELLIVA_PAGE_CLEAR_BYTES, body) != 0;
		EVP_CIPHER_CTX_free(probe);
		RESULT("page round trip (8 KB, header in clear)", ok);
	}

	/* 4. Key wrap round trip, then rejection of wrong AAD and tampering. */
	{
		EVP_CIPHER_CTX *ctx;
		unsigned char iv[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
		unsigned char wrapped[ELLIVA_REL_KEY_LEN],
					tag[16],
					out[ELLIVA_REL_KEY_LEN];
		const unsigned char aad1[] = "db=1 rel=2";
		const unsigned char aad2[] = "db=1 rel=3";
		int			l = 0;
		bool		good,
					bad_aad,
					bad_tag;

		if (RAND_bytes(kek, sizeof(kek)) != 1)
			return failures + 1;

#define GCM_RUN(encflag, aad, inbuf, outbuf, settag) \
		(ctx = EVP_CIPHER_CTX_new(), \
		 ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, kek, iv, (encflag)) == 1 && \
		 EVP_CipherUpdate(ctx, NULL, &l, (aad), sizeof(aad) - 1) == 1 && \
		 EVP_CipherUpdate(ctx, (outbuf), &l, (inbuf), ELLIVA_REL_KEY_LEN) == 1 && \
		 ((encflag) || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (settag)) == 1) && \
		 EVP_CipherFinal_ex(ctx, (outbuf) + l, &l) == 1 && \
		 (!(encflag) || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1))

		good = GCM_RUN(1, aad1, key64, wrapped, NULL);
		EVP_CIPHER_CTX_free(ctx);
		good = good && GCM_RUN(0, aad1, wrapped, out, tag) && memcmp(out, key64, sizeof(out)) == 0;
		EVP_CIPHER_CTX_free(ctx);
		bad_aad = GCM_RUN(0, aad2, wrapped, out, tag);
		EVP_CIPHER_CTX_free(ctx);
		wrapped[0] ^= 0x01;
		bad_tag = GCM_RUN(0, aad1, wrapped, out, tag);
		EVP_CIPHER_CTX_free(ctx);
#undef GCM_RUN
		RESULT("key wrap round trip", good);
		RESULT("key wrap rejects wrong relation (AAD)", !bad_aad);
		RESULT("key wrap rejects tampered key", !bad_tag);
		explicit_bzero(out, sizeof(out));
	}

	explicit_bzero(key64, sizeof(key64));
	explicit_bzero(kek, sizeof(kek));
#undef RESULT
	return failures;
}
