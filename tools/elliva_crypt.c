/*-------------------------------------------------------------------------
 *
 * elliva_crypt.c
 *	  Streaming AES-256-GCM encryption for elliva_tde backups.
 *
 *	  elliva_crypt encrypt --key-fd N --header H   < plain  > encrypted
 *	  elliva_crypt decrypt --key-fd N              < encrypted > plain
 *	  elliva_crypt verify  --key-fd N              < encrypted     (exit 0 = intact)
 *	  elliva_crypt header                          < encrypted     (prints the header line)
 *
 *	  The key (64 hex digits) is read from file descriptor N, never from the
 *	  command line or the environment. elliva-backup.sh gets it from
 *	  elliva_tde_backup_key_create() / elliva_tde_backup_key_open().
 *
 *	  File format:
 *	    "ELLIVABK1\n"
 *	    header line (EBK1|...) "\n"
 *	    chunks: uint32 length (big endian) | uint8 last | ciphertext | 16-byte tag
 *	  Each chunk holds at most 1 MiB. Nonce = 4 zero bytes + 8-byte chunk number;
 *	  AAD = SHA-256(header line) + chunk number + last flag. So chunks cannot be
 *	  reordered, dropped, moved between backups or cut off at the end without
 *	  decryption failing. Every backup has its own key, so nonces never repeat.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#define MAGIC		"ELLIVABK1\n"
#define CHUNK		(1024 * 1024)
#define TAGLEN		16
#define MAXHEADER	4096

static unsigned char key[32];

static void
die(const char *msg)
{
	fprintf(stderr, "elliva_crypt: %s\n", msg);
	memset(key, 0, sizeof(key));
	exit(1);
}

static void
read_key(int fd)
{
	char		hex[80];
	ssize_t		n,
				got = 0;

	while (got < (ssize_t) sizeof(hex) - 1 &&
		   (n = read(fd, hex + got, sizeof(hex) - 1 - got)) > 0)
		got += n;
	close(fd);
	hex[got] = '\0';
	while (got > 0 && (hex[got - 1] == '\n' || hex[got - 1] == '\r'))
		hex[--got] = '\0';
	if (got != 64)
		die("the key must be 64 hex digits on the key file descriptor");
	for (int i = 0; i < 32; i++)
	{
		unsigned int b;

		if (sscanf(hex + 2 * i, "%2x", &b) != 1)
			die("the key is not hexadecimal");
		key[i] = (unsigned char) b;
	}
	memset(hex, 0, sizeof(hex));
}

static size_t
read_full(FILE *f, unsigned char *buf, size_t len)
{
	size_t		got = 0,
				n;

	while (got < len && (n = fread(buf + got, 1, len - got, f)) > 0)
		got += n;
	if (ferror(f))
		die("read error");
	return got;
}

static void
write_full(const unsigned char *buf, size_t len)
{
	if (len > 0 && fwrite(buf, 1, len, stdout) != len)
		die("write error");
}

static void
make_nonce_aad(const unsigned char *hhash, uint64_t idx, int last,
			   unsigned char *nonce, unsigned char *aad)
{
	memset(nonce, 0, 4);
	for (int i = 0; i < 8; i++)
		nonce[4 + i] = (unsigned char) (idx >> (56 - 8 * i));
	memcpy(aad, hhash, 32);
	memcpy(aad + 32, nonce + 4, 8);
	aad[40] = (unsigned char) last;
}

static int
gcm(int enc, const unsigned char *nonce, const unsigned char *aad,
	const unsigned char *in, int len, unsigned char *out, unsigned char *tag)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int			outl,
				ok;

	if (ctx == NULL ||
		!EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL, enc) ||
		!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) ||
		!EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, enc) ||
		!EVP_CipherUpdate(ctx, NULL, &outl, aad, 41) ||
		(len > 0 && !EVP_CipherUpdate(ctx, out, &outl, in, len)))
		die("cipher error");
	if (!enc && !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAGLEN, tag))
		die("cipher error");
	ok = EVP_CipherFinal_ex(ctx, out + (len > 0 ? len : 0), &outl);
	if (ok && enc)
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAGLEN, tag);
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

static void
do_encrypt(const char *header)
{
	unsigned char *a = malloc(CHUNK),
			   *b = malloc(CHUNK),
			   *ct = malloc(CHUNK);
	unsigned char hhash[32],
				nonce[12],
				aad[41],
				tag[TAGLEN],
				lenb[5];
	size_t		alen,
				blen;
	uint64_t	idx = 0;

	if (!a || !b || !ct)
		die("out of memory");
	if (strncmp(header, "EBK1|", 5) != 0 || strchr(header, '\n') || strlen(header) >= MAXHEADER)
		die("invalid header");
	SHA256((const unsigned char *) header, strlen(header), hhash);
	write_full((const unsigned char *) MAGIC, strlen(MAGIC));
	write_full((const unsigned char *) header, strlen(header));
	write_full((const unsigned char *) "\n", 1);

	/* read one chunk ahead so the last one can be flagged */
	alen = read_full(stdin, a, CHUNK);
	for (;;)
	{
		int			last;
		unsigned char *t;

		blen = (alen == CHUNK) ? read_full(stdin, b, CHUNK) : 0;
		last = (blen == 0);
		make_nonce_aad(hhash, idx, last, nonce, aad);
		if (!gcm(1, nonce, aad, a, (int) alen, ct, tag))
			die("encryption failed");
		lenb[0] = alen >> 24;
		lenb[1] = alen >> 16;
		lenb[2] = alen >> 8;
		lenb[3] = alen;
		lenb[4] = last;
		write_full(lenb, 5);
		write_full(ct, alen);
		write_full(tag, TAGLEN);
		idx++;
		if (last)
			break;
		t = a;
		a = b;
		b = t;
		alen = blen;
	}
	memset(a, 0, CHUNK);
	memset(b, 0, CHUNK);
	if (fflush(stdout) != 0)
		die("write error");
}

static char *
read_header(unsigned char *hhash)
{
	static char header[MAXHEADER];
	char		magic[sizeof(MAGIC)];
	size_t		n;

	if (read_full(stdin, (unsigned char *) magic, strlen(MAGIC)) != strlen(MAGIC) ||
		memcmp(magic, MAGIC, strlen(MAGIC)) != 0)
		die("not an elliva_tde encrypted backup");
	if (fgets(header, sizeof(header), stdin) == NULL)
		die("missing header");
	n = strlen(header);
	if (n == 0 || header[n - 1] != '\n')
		die("header too long");
	header[--n] = '\0';
	if (strncmp(header, "EBK1|", 5) != 0)
		die("unknown header version");
	if (hhash)
		SHA256((const unsigned char *) header, n, hhash);
	return header;
}

static void
do_decrypt(int output)
{
	unsigned char *ct = malloc(CHUNK),
			   *pt = malloc(CHUNK);
	unsigned char hhash[32],
				nonce[12],
				aad[41],
				tag[TAGLEN],
				lenb[5];
	uint64_t	idx = 0;
	unsigned long long total = 0;

	if (!ct || !pt)
		die("out of memory");
	read_header(hhash);
	for (;;)
	{
		size_t		len;
		int			last;
		size_t		n = read_full(stdin, lenb, 5);

		if (n == 0)
			die("backup is truncated (no final chunk)");
		if (n != 5)
			die("backup is truncated");
		len = ((size_t) lenb[0] << 24) | ((size_t) lenb[1] << 16) | ((size_t) lenb[2] << 8) | lenb[3];
		last = lenb[4];
		if (len > CHUNK || last > 1)
			die("backup is corrupt (bad chunk header)");
		if (read_full(stdin, ct, len) != len || read_full(stdin, tag, TAGLEN) != TAGLEN)
			die("backup is truncated");
		make_nonce_aad(hhash, idx, last, nonce, aad);
		if (!gcm(0, nonce, aad, ct, (int) len, pt, tag))
		{
			fprintf(stderr, "elliva_crypt: chunk %llu failed authentication\n", (unsigned long long) idx);
			die("backup was modified, is corrupt, or the key is wrong");
		}
		if (output)
			write_full(pt, len);
		total += len;
		idx++;
		if (last)
			break;
	}
	if (fgetc(stdin) != EOF)
		die("unexpected data after the final chunk");
	memset(pt, 0, CHUNK);
	if (output && fflush(stdout) != 0)
		die("write error");
	if (!output)
		fprintf(stderr, "elliva_crypt: OK, %llu chunk(s), %llu bytes authenticated\n",
				(unsigned long long) idx, total);
}

static void
usage(void)
{
	fprintf(stderr,
			"usage: elliva_crypt encrypt --key-fd N --header H  < plain > encrypted\n"
			"       elliva_crypt decrypt --key-fd N  < encrypted > plain\n"
			"       elliva_crypt verify  --key-fd N  < encrypted\n"
			"       elliva_crypt header  < encrypted\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	const char *mode;
	const char *header = NULL;
	int			keyfd = -1;

	if (argc < 2)
		usage();
	mode = argv[1];
	for (int i = 2; i < argc; i++)
	{
		if (strcmp(argv[i], "--key-fd") == 0 && i + 1 < argc)
			keyfd = atoi(argv[++i]);
		else if (strcmp(argv[i], "--header") == 0 && i + 1 < argc)
			header = argv[++i];
		else
			usage();
	}

	if (strcmp(mode, "header") == 0)
	{
		printf("%s\n", read_header(NULL));
		return 0;
	}
	if (keyfd < 0)
		usage();
	read_key(keyfd);
	if (strcmp(mode, "encrypt") == 0)
	{
		if (header == NULL)
			usage();
		do_encrypt(header);
	}
	else if (strcmp(mode, "decrypt") == 0)
		do_decrypt(1);
	else if (strcmp(mode, "verify") == 0)
		do_decrypt(0);
	else
		usage();
	memset(key, 0, sizeof(key));
	return 0;
}
