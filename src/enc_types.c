/*-------------------------------------------------------------------------
 *
 * enc_types.c
 *	  Encrypted column types for community PostgreSQL.
 *
 *	  enc_text, enc_varchar(n), enc_bytea, enc_jsonb, enc_numeric, enc_int4,
 *	  enc_int8, enc_float8, enc_bool, enc_uuid, enc_date, enc_timestamp,
 *	  enc_timestamptz
 *
 *	  Each value is stored as
 *		version (1 byte) | IV (12) | AES-256-GCM ciphertext | tag (16)
 *	  of the value's "stored form" (see stored_from_base). The additional
 *	  authenticated data is (base type, database), so a value cannot be
 *	  decrypted as another type or in another database.
 *
 *	  Keys: every database has one data key (64 bytes: 32 for AES-256-GCM,
 *	  32 for HMAC-SHA-256), created on first use and stored in the
 *	  database's key map wrapped with its principal key.
 *
 *	  Reading plain values (output function, cast to the base type) needs
 *	  EXECUTE on elliva_tde_decrypt_privilege(); superusers always pass.
 *	  Comparing and hashing do not (index maintenance needs them).
 *
 *	  Per-row encryption: a constant in a statement (INSERT ... SELECT 'x',
 *	  UPDATE ... SET c = 'x') is encrypted once by the planner, so every row
 *	  would get the same ciphertext. The row trigger elliva_tde_rerandomize()
 *	  (attached automatically to tables with enc_* columns) re-encrypts a
 *	  value whose IV was already written to the same column earlier in the
 *	  same statement.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "access/htup_details.h"
#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/pg_collation.h"
#include "catalog/pg_proc.h"
#include "catalog/pg_type.h"
#include "commands/extension.h"
#include "commands/trigger.h"
#include "elliva_audit.h"
#include "elliva_crypto.h"
#include "elliva_keys.h"
#include "elliva_am.h"
#include "fmgr.h"
#include "funcapi.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "utils/acl.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/date.h"
#include "utils/fmgrprotos.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/syscache.h"
#include "utils/timestamp.h"

#define ENC_VALUE_VERSION	1
#define ENC_OVERHEAD		(1 + ELLIVA_GCM_IV_LEN + ELLIVA_GCM_TAG_LEN)
#define DATA_KEY_ENC(k)		(k)
#define DATA_KEY_MAC(k)		((k) + 32)


typedef enum EncKind
{
	K_TEXT,
	K_VARCHAR,
	K_BYTEA,
	K_JSONB,
	K_NUMERIC,
	K_INT4,
	K_INT8,
	K_FLOAT8,
	K_BOOL,
	K_UUID,
	K_DATE,
	K_TIMESTAMP,
	K_TIMESTAMPTZ,
	K_NKINDS
} EncKind;

typedef struct EncKindInfo
{
	const char *name;			/* SQL type name */
	Oid			base;			/* base type OID */
} EncKindInfo;

static const EncKindInfo kinds[K_NKINDS] = {
	[K_TEXT] = {"enc_text", TEXTOID},
	[K_VARCHAR] = {"enc_varchar", VARCHAROID},
	[K_BYTEA] = {"enc_bytea", BYTEAOID},
	[K_JSONB] = {"enc_jsonb", JSONBOID},
	[K_NUMERIC] = {"enc_numeric", NUMERICOID},
	[K_INT4] = {"enc_int4", INT4OID},
	[K_INT8] = {"enc_int8", INT8OID},
	[K_FLOAT8] = {"enc_float8", FLOAT8OID},
	[K_BOOL] = {"enc_bool", BOOLOID},
	[K_UUID] = {"enc_uuid", UUIDOID},
	[K_DATE] = {"enc_date", DATEOID},
	[K_TIMESTAMP] = {"enc_timestamp", TIMESTAMPOID},
	[K_TIMESTAMPTZ] = {"enc_timestamptz", TIMESTAMPTZOID},
};

/* A plaintext buffer with explicit length (bytea values may contain NULs). */
typedef struct Plain
{
	char	   *data;			/* always NUL-terminated as a convenience */
	size_t		len;
} Plain;

static void
plain_free(Plain p)
{
	if (p.data)
	{
		explicit_bzero(p.data, p.len);
		pfree(p.data);
	}
}

static Plain
plain_from_cstring(char *s)
{
	Plain		p = {s, strlen(s)};

	return p;
}

/* elliva_tde.reencrypt_all: make the row trigger re-encrypt every value. */
static bool reencrypt_all = false;

void		elliva_enc_types_init(void);

void
elliva_enc_types_init(void)
{
	DefineCustomBoolVariable("elliva_tde.reencrypt_all",
							 "Re-encrypt every enc_* value written (used by elliva_tde_reencrypt_table).",
							 NULL, &reencrypt_all, false, PGC_SUSET, 0, NULL, NULL, NULL);
}

/* ------------------------------------------------------------------------
 * Data keys (cached per backend)
 *
 * A database has one or more data-key generations, stored in its key map
 * under the reserved tablespace OID 0 with relnumber = generation. One is
 * marked current (flag bit 1; generation 0 if none is marked). New values
 * are encrypted with the current generation; any generation still in the
 * key map can decrypt. The HMAC half of generation 0 is used for hash
 * indexes in every generation, so hash indexes stay valid across rotation.
 *
 * Value formats
 *	v1: 0x01 | IV (12) | ciphertext | tag (16)            generation 0
 *	v2: 0x02 | generation (2, big endian) | IV | ct | tag  generation >= 1
 * ------------------------------------------------------------------------
 */
#define DK_CACHE 16

static struct
{
	Oid			dboid;
	uint64		version;		/* elliva_keymap_version() when loaded */
	bool		loaded;
	int			current;		/* current generation */
	int			n;
	int			gen[DK_CACHE];
	unsigned char key[DK_CACHE][ELLIVA_REL_KEY_LEN];
}			dk;

static EllivaRelKeyId
dk_id(int gen)
{
	EllivaRelKeyId id = {InvalidOid, (uint32) gen};

	return id;
}

static void
dk_reset(void)
{
	explicit_bzero(dk.key, sizeof(dk.key));
	dk.n = 0;
	dk.loaded = false;
}

/* Read which generation is current; create generation 0 on first use. */
static void
dk_load(void)
{
	List	   *entries;
	ListCell   *lc;
	bool		have_any = false;
	int			current = 0;

	if (dk.loaded && dk.dboid == MyDatabaseId && dk.version == elliva_keymap_version())
		return;
	dk_reset();
	dk.version = elliva_keymap_version();

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	entries = elliva_keymap_list(MyDatabaseId);
	LWLockRelease(elliva_tde_lock());
	foreach(lc, entries)
	{
		EllivaKeyMapEntryInfo *e = lfirst(lc);

		if (OidIsValid(e->id.spcoid))
			continue;
		have_any = true;
		if (e->flags & 1)
			current = (int) e->id.relnumber;
	}

	if (!have_any)
	{
		unsigned char tmp[ELLIVA_REL_KEY_LEN];

		if (RecoveryInProgress())
			ereport(ERROR,
					(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
					 errmsg("the data key of this database is not present on this standby"),
					 errhint("It is created on the primary with the first encrypted value and reaches standbys through WAL.")));
		/* first encrypted value in this database: create generation 0 */
		LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
		if (!elliva_keymap_get(MyDatabaseId, dk_id(0), tmp))
			elliva_keymap_create(MyDatabaseId, dk_id(0));
		LWLockRelease(elliva_tde_lock());
		explicit_bzero(tmp, sizeof(tmp));
		dk.version = elliva_keymap_version();
	}

	dk.dboid = MyDatabaseId;
	dk.current = current;
	dk.loaded = true;
}

static const unsigned char *
get_data_key_gen(int gen)
{
	bool		found;

	dk_load();
	for (int i = 0; i < dk.n; i++)
		if (dk.gen[i] == gen)
			return dk.key[i];

	if (dk.n == DK_CACHE)
		dk_reset(), dk_load();
	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	found = elliva_keymap_get(MyDatabaseId, dk_id(gen), dk.key[dk.n]);
	LWLockRelease(elliva_tde_lock());
	if (!found)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("data key generation %d of this database does not exist", gen),
				 errdetail("The value was encrypted with a data key that has been retired or never existed here.")));
	dk.gen[dk.n] = gen;
	return dk.key[dk.n++];
}

static int
current_generation(void)
{
	dk_load();
	return dk.current;
}

/* HMAC key for hash indexes: always generation 0, so indexes survive rotation */
static const unsigned char *
hash_key(void)
{
	return DATA_KEY_MAC(get_data_key_gen(0));
}

/* ------------------------------------------------------------------------
 * Encrypt / decrypt one value
 * ------------------------------------------------------------------------
 */
static void
make_aad(const char *label, const void *ctx, size_t ctxlen, int gen,
		 unsigned char *aad, size_t *len)
{
	size_t		n = strlen(label);

	Assert(n + ctxlen + 8 <= 128);
	memcpy(aad, label, n);
	memcpy(aad + n, ctx, ctxlen);
	memcpy(aad + n + ctxlen, &MyDatabaseId, 4);
	*len = n + ctxlen + 4;
	if (gen > 0)
	{
		uint32		g = (uint32) gen;

		memcpy(aad + *len, &g, 4);
		*len += 4;
	}
}

/* header length of a stored value: 1 (v1) or 3 (v2) */
static inline int
value_header_len(unsigned char version)
{
	return version == 2 ? 3 : 1;
}

/* IV of a stored value, for per-row duplicate detection */
static const unsigned char *
value_iv(const bytea *v)
{
	const unsigned char *p = (const unsigned char *) VARDATA_ANY(v);

	return p + value_header_len(p[0]);
}

/*
 * Reusable cipher contexts: the AES key schedule is set up once per key and
 * only the IV changes per value.
 */
static EVP_CIPHER_CTX *enc_ctx = NULL;
static EVP_CIPHER_CTX *dec_ctx = NULL;
static unsigned char enc_ctx_key[32];
static unsigned char dec_ctx_key[32];
static bool enc_ctx_ready = false;
static bool dec_ctx_ready = false;

static bool
ctx_for_key(EVP_CIPHER_CTX **ctxp, unsigned char *cached, bool *ready,
			const unsigned char *key, bool encrypt)
{
	if (*ctxp == NULL)
	{
		*ctxp = EVP_CIPHER_CTX_new();
		if (*ctxp == NULL)
			return false;
		*ready = false;
	}
	if (!*ready || memcmp(cached, key, 32) != 0)
	{
		if (encrypt)
		{
			if (EVP_EncryptInit_ex(*ctxp, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
				EVP_CIPHER_CTX_ctrl(*ctxp, EVP_CTRL_GCM_SET_IVLEN, ELLIVA_GCM_IV_LEN, NULL) != 1 ||
				EVP_EncryptInit_ex(*ctxp, NULL, NULL, key, NULL) != 1)
				return *ready = false;
		}
		else
		{
			if (EVP_DecryptInit_ex(*ctxp, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
				EVP_CIPHER_CTX_ctrl(*ctxp, EVP_CTRL_GCM_SET_IVLEN, ELLIVA_GCM_IV_LEN, NULL) != 1 ||
				EVP_DecryptInit_ex(*ctxp, NULL, NULL, key, NULL) != 1)
				return *ready = false;
		}
		memcpy(cached, key, 32);
		*ready = true;
	}
	return true;
}

/*
 * Encrypt plen bytes with the current data-key generation.
 * The AAD is label | ctx | database OID [| generation].
 */
static bytea *
seal_core(const char *label, const void *ctx, size_t ctxlen,
		  const char *plain, size_t plen, const char *what)
{
	int			gen = current_generation();
	const unsigned char *key = get_data_key_gen(gen);
	int			hl = gen > 0 ? 3 : 1;
	size_t		total = hl + ELLIVA_GCM_IV_LEN + plen + ELLIVA_GCM_TAG_LEN;
	bytea	   *result = palloc(VARHDRSZ + total);
	unsigned char *p = (unsigned char *) VARDATA(result);
	unsigned char *iv = p + hl;
	unsigned char *ct = iv + ELLIVA_GCM_IV_LEN;
	unsigned char aad[128];
	size_t		aadlen;
	EVP_CIPHER_CTX *c;
	int			outl = 0,
				finl = 0;

	SET_VARSIZE(result, VARHDRSZ + total);
	if (gen > 0)
	{
		p[0] = 2;
		p[1] = (unsigned char) ((gen >> 8) & 0xff);
		p[2] = (unsigned char) (gen & 0xff);
	}
	else
		p[0] = ENC_VALUE_VERSION;
	elliva_random_bytes(iv, ELLIVA_GCM_IV_LEN);
	make_aad(label, ctx, ctxlen, gen, aad, &aadlen);

	if (!ctx_for_key(&enc_ctx, enc_ctx_key, &enc_ctx_ready, DATA_KEY_ENC(key), true))
		ereport(ERROR,
				(errcode(ERRCODE_INTERNAL_ERROR),
				 errmsg("elliva_tde: could not set up encryption")));
	c = enc_ctx;
	if (EVP_EncryptInit_ex(c, NULL, NULL, NULL, iv) != 1 ||
		EVP_EncryptUpdate(c, NULL, &outl, aad, (int) aadlen) != 1 ||
		(plen > 0 && EVP_EncryptUpdate(c, ct, &outl, (const unsigned char *) plain, (int) plen) != 1) ||
		EVP_EncryptFinal_ex(c, ct + (plen > 0 ? outl : 0), &finl) != 1 ||
		EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, ELLIVA_GCM_TAG_LEN, ct + plen) != 1)
	{
		enc_ctx_ready = false;
		ereport(ERROR,
				(errcode(ERRCODE_INTERNAL_ERROR),
				 errmsg("elliva_tde: could not encrypt %s", what)));
	}
	return result;
}

/* Decrypt a value made by seal_core; result is palloc'd and NUL-terminated. */
static char *
open_core(const char *label, const void *ctx, size_t ctxlen,
		  const char *data, size_t len, size_t *plen, const char *what)
{
	const unsigned char *p = (const unsigned char *) data;
	int			hl;
	int			gen;
	const unsigned char *key;
	const unsigned char *iv;
	const unsigned char *ct;
	char	   *out;
	size_t		outlen;
	unsigned char aad[128];
	size_t		aadlen;
	EVP_CIPHER_CTX *c;
	int			outl = 0,
				finl = 0;
	bool		ok;

	if (len < 1 || (p[0] != 1 && p[0] != 2))
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("invalid %s", what)));
	hl = value_header_len(p[0]);
	if (len < (size_t) hl + ELLIVA_GCM_IV_LEN + ELLIVA_GCM_TAG_LEN)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("invalid %s", what)));
	gen = p[0] == 2 ? ((int) p[1] << 8) | p[2] : 0;
	if (p[0] == 2 && gen == 0)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("invalid %s", what)));
	key = get_data_key_gen(gen);
	iv = p + hl;
	ct = iv + ELLIVA_GCM_IV_LEN;

	outlen = len - hl - ELLIVA_GCM_IV_LEN - ELLIVA_GCM_TAG_LEN;
	out = palloc(outlen + 1);
	make_aad(label, ctx, ctxlen, gen, aad, &aadlen);

	ok = ctx_for_key(&dec_ctx, dec_ctx_key, &dec_ctx_ready, DATA_KEY_ENC(key), false);
	c = dec_ctx;
	ok = ok &&
		EVP_DecryptInit_ex(c, NULL, NULL, NULL, iv) == 1 &&
		EVP_DecryptUpdate(c, NULL, &outl, aad, (int) aadlen) == 1 &&
		(outlen == 0 || EVP_DecryptUpdate(c, (unsigned char *) out, &outl, ct, (int) outlen) == 1) &&
		EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, ELLIVA_GCM_TAG_LEN, (void *) (ct + outlen)) == 1 &&
		EVP_DecryptFinal_ex(c, (unsigned char *) out + (outlen > 0 ? outl : 0), &finl) == 1;

	if (!ok)
	{
		explicit_bzero(out, outlen);
		pfree(out);
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("%s failed authentication", what),
				 errdetail("The data was modified, or was encrypted in another database or for another purpose.")));
	}
	out[outlen] = '\0';
	*plen = outlen;
	return out;
}

static const char value_label[] = "elliva_tde/value/v1";

static bytea *
enc_encrypt(EncKind kind, const char *plain, size_t plen)
{
	Oid			base = kinds[kind].base;
	char		what[64];

	snprintf(what, sizeof(what), "%s value", kinds[kind].name);
	return seal_core(value_label, &base, 4, plain, plen, what);
}

static Plain
enc_decrypt(EncKind kind, const bytea *v)
{
	Oid			base = kinds[kind].base;
	char		what[64];
	Plain		out;

	snprintf(what, sizeof(what), "%s value", kinds[kind].name);
	out.data = open_core(value_label, &base, 4, VARDATA_ANY(v), VARSIZE_ANY_EXHDR(v),
						 &out.len, what);
	return out;
}

/* ------------------------------------------------------------------------
 * Exported for elliva_heap / elliva_btree
 * ------------------------------------------------------------------------
 */
bytea *
elliva_seal(const char *label, const void *ctx, size_t ctxlen,
			const char *plain, size_t plen)
{
	return seal_core(label, ctx, ctxlen, plain, plen, label);
}

char *
elliva_open(const char *label, const void *ctx, size_t ctxlen,
			const bytea *v, size_t *plen)
{
	return open_core(label, ctx, ctxlen, VARDATA_ANY(v), VARSIZE_ANY_EXHDR(v),
					 plen, label);
}

static bytea *
enc_encrypt_plain(EncKind kind, Plain p)
{
	bytea	   *r = enc_encrypt(kind, p.data, p.len);

	plain_free(p);
	return r;
}

/* ------------------------------------------------------------------------
 * Stored form
 *	text, varchar	the string
 *	bytea			the raw bytes
 *	jsonb			normalised jsonb text
 *	numeric, int4, int8, bool, uuid	canonical text output
 *	float8			IEEE bits as decimal (exact, independent of extra_float_digits)
 *	date, timestamp, timestamptz	internal integer (independent of DateStyle/TimeZone)
 * ------------------------------------------------------------------------
 */
static bool
parse_int64(const char *s, int64 *v)
{
	char	   *end;
	long long	x;

	errno = 0;
	x = strtoll(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0')
		return false;
	*v = (int64) x;
	return true;
}

static Datum
base_from_stored(EncKind kind, Plain p)
{
	Oid			typinput,
				typioparam;
	int64		v;

	switch (kind)
	{
		case K_TEXT:
		case K_VARCHAR:
			return PointerGetDatum(cstring_to_text_with_len(p.data, (int) p.len));
		case K_BYTEA:
			{
				bytea	   *b = palloc(VARHDRSZ + p.len);

				SET_VARSIZE(b, VARHDRSZ + p.len);
				memcpy(VARDATA(b), p.data, p.len);
				return PointerGetDatum(b);
			}
		case K_FLOAT8:
			{
				float8		d;
				uint64		bits;

				if (!parse_int64(p.data, &v))
					goto corrupt;
				bits = (uint64) v;
				memcpy(&d, &bits, sizeof(d));
				return Float8GetDatum(d);
			}
		case K_DATE:
			if (!parse_int64(p.data, &v) || v < PG_INT32_MIN || v > PG_INT32_MAX)
				goto corrupt;
			return DateADTGetDatum((DateADT) v);
		case K_TIMESTAMP:
		case K_TIMESTAMPTZ:
			if (!parse_int64(p.data, &v))
				goto corrupt;
			return TimestampGetDatum((Timestamp) v);
		default:
			getTypeInputInfo(kinds[kind].base, &typinput, &typioparam);
			return OidInputFunctionCall(typinput, p.data, typioparam, -1);
	}

corrupt:
	ereport(ERROR,
			(errcode(ERRCODE_DATA_CORRUPTED),
			 errmsg("invalid %s value", kinds[kind].name)));
	return (Datum) 0;			/* keep compiler quiet */
}

static Plain
stored_from_base(EncKind kind, Datum d)
{
	Oid			typoutput;
	bool		isvarlena;
	Plain		p;

	switch (kind)
	{
		case K_TEXT:
		case K_VARCHAR:
		case K_BYTEA:
			{
				struct varlena *t = PG_DETOAST_DATUM_PACKED(d);

				p.len = VARSIZE_ANY_EXHDR(t);
				p.data = palloc(p.len + 1);
				memcpy(p.data, VARDATA_ANY(t), p.len);
				p.data[p.len] = '\0';
				return p;
			}
		case K_FLOAT8:
			{
				float8		f = DatumGetFloat8(d);
				uint64		bits;

				memcpy(&bits, &f, sizeof(bits));
				return plain_from_cstring(psprintf("%lld", (long long) (int64) bits));
			}
		case K_DATE:
			return plain_from_cstring(psprintf("%d", (int) DatumGetDateADT(d)));
		case K_TIMESTAMP:
		case K_TIMESTAMPTZ:
			return plain_from_cstring(psprintf("%lld", (long long) DatumGetTimestamp(d)));
		default:
			getTypeOutputInfo(kinds[kind].base, &typoutput, &isvarlena);
			return plain_from_cstring(OidOutputFunctionCall(typoutput, d));
	}
}

/* Parse user input as the base type (respects DateStyle, TimeZone etc.). */
static Datum
base_from_input(EncKind kind, char *s)
{
	Oid			typinput,
				typioparam;

	if (kind == K_TEXT || kind == K_VARCHAR)
		return PointerGetDatum(cstring_to_text(s));
	getTypeInputInfo(kinds[kind].base, &typinput, &typioparam);
	return OidInputFunctionCall(typinput, s, typioparam, -1);
}

static char *
base_output(EncKind kind, Datum d)
{
	Oid			typoutput;
	bool		isvarlena;

	getTypeOutputInfo(kinds[kind].base, &typoutput, &isvarlena);
	return OidOutputFunctionCall(typoutput, d);
}

static void
check_varchar_length(const char *s, size_t len, int32 typmod, bool truncate_ok, Plain *truncated)
{
	int			maxlen;

	if (typmod < (int32) VARHDRSZ)
		return;
	maxlen = typmod - VARHDRSZ;
	if (pg_mbstrlen_with_len(s, (int) len) <= maxlen)
		return;
	if (truncate_ok && truncated)
	{
		int			bytes = pg_mbcharcliplen(s, (int) len, maxlen);

		truncated->data = pnstrdup(s, bytes);
		truncated->len = bytes;
		return;
	}
	ereport(ERROR,
			(errcode(ERRCODE_STRING_DATA_RIGHT_TRUNCATION),
			 errmsg("value too long for type enc_varchar(%d)", maxlen)));
}

/* Input text -> stored form (validates the value as the base type). */
static Plain
enc_canonical(EncKind kind, char *s, int32 typmod)
{
	Plain		p;

	if (kind == K_TEXT)
		return plain_from_cstring(pstrdup(s));
	if (kind == K_VARCHAR)
	{
		p = plain_from_cstring(pstrdup(s));
		check_varchar_length(p.data, p.len, typmod, false, NULL);
		return p;
	}
	return stored_from_base(kind, base_from_input(kind, s));
}

/* Who may see plain values: EXECUTE on elliva_tde_decrypt_privilege(). */
static void
check_decrypt_privilege(EncKind kind)
{
	Oid			extoid;
	Oid			nsp;
	Oid			funcoid;
	oidvector  *noargs;

	if (superuser())
		return;

	extoid = get_extension_oid("elliva_tde", true);
	if (!OidIsValid(extoid))
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("extension elliva_tde is not installed in this database")));
	nsp = get_extension_schema(extoid);
	noargs = buildoidvector(NULL, 0);
	funcoid = GetSysCacheOid3(PROCNAMEARGSNSP, Anum_pg_proc_oid,
							  CStringGetDatum("elliva_tde_decrypt_privilege"),
							  PointerGetDatum(noargs), ObjectIdGetDatum(nsp));
	if (!OidIsValid(funcoid) ||
		object_aclcheck(ProcedureRelationId, funcoid, GetUserId(), ACL_EXECUTE) != ACLCHECK_OK)
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("permission denied to decrypt %s values", kinds[kind].name),
				 errhint("GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO <role>;")));
}

/* Decrypt and convert to the base type (no privilege check). */
static Datum
enc_to_base_datum(EncKind kind, const bytea *v)
{
	Plain		p = enc_decrypt(kind, v);
	Datum		d = base_from_stored(kind, p);

	plain_free(p);
	return d;
}

static int
enc_compare(EncKind kind, const bytea *a, const bytea *b)
{
	Datum		da = enc_to_base_datum(kind, a);
	Datum		db = enc_to_base_datum(kind, b);

	switch (kind)
	{
		case K_TEXT:
		case K_VARCHAR:
			/* byte order (C collation): deterministic and locale independent */
			return DatumGetInt32(DirectFunctionCall2Coll(bttextcmp, C_COLLATION_OID, da, db));
		case K_BYTEA:
			return DatumGetInt32(DirectFunctionCall2(byteacmp, da, db));
		case K_JSONB:
			return DatumGetInt32(DirectFunctionCall2(jsonb_cmp, da, db));
		case K_NUMERIC:
			return DatumGetInt32(DirectFunctionCall2(numeric_cmp, da, db));
		case K_INT4:
			return DatumGetInt32(DirectFunctionCall2(btint4cmp, da, db));
		case K_INT8:
			return DatumGetInt32(DirectFunctionCall2(btint8cmp, da, db));
		case K_FLOAT8:
			return DatumGetInt32(DirectFunctionCall2(btfloat8cmp, da, db));
		case K_BOOL:
			return DatumGetInt32(DirectFunctionCall2(btboolcmp, da, db));
		case K_UUID:
			return DatumGetInt32(DirectFunctionCall2(uuid_cmp, da, db));
		case K_DATE:
			return DatumGetInt32(DirectFunctionCall2(date_cmp, da, db));
		case K_TIMESTAMP:
		case K_TIMESTAMPTZ:
			return DatumGetInt32(DirectFunctionCall2(timestamp_cmp, da, db));
		case K_NKINDS:
			break;
	}
	return 0;					/* keep compiler quiet */
}

static int32
enc_hash(EncKind kind, const bytea *v)
{
	Datum		d = enc_to_base_datum(kind, v);
	int32		h = 0;
	unsigned char mac[EVP_MAX_MD_SIZE];
	unsigned int maclen = 0;
	int32		result;

	switch (kind)
	{
		case K_TEXT:
		case K_VARCHAR:
			h = DatumGetInt32(DirectFunctionCall1Coll(hashtext, C_COLLATION_OID, d));
			break;
		case K_BYTEA:
			h = DatumGetInt32(DirectFunctionCall1(hashvarlena, d));
			break;
		case K_JSONB:
			h = DatumGetInt32(DirectFunctionCall1(jsonb_hash, d));
			break;
		case K_NUMERIC:
			h = DatumGetInt32(DirectFunctionCall1(hash_numeric, d));
			break;
		case K_INT4:
		case K_DATE:
			h = DatumGetInt32(DirectFunctionCall1(hashint4, d));
			break;
		case K_INT8:
			h = DatumGetInt32(DirectFunctionCall1(hashint8, d));
			break;
		case K_FLOAT8:
			h = DatumGetInt32(DirectFunctionCall1(hashfloat8, d));
			break;
		case K_BOOL:
			h = DatumGetInt32(DirectFunctionCall1(hashchar, CharGetDatum(DatumGetBool(d) ? 1 : 0)));
			break;
		case K_UUID:
			h = DatumGetInt32(DirectFunctionCall1(uuid_hash, d));
			break;
		case K_TIMESTAMP:
		case K_TIMESTAMPTZ:
			h = DatumGetInt32(DirectFunctionCall1(timestamp_hash, d));
			break;
		case K_NKINDS:
			break;
	}

	if (HMAC(EVP_sha256(), hash_key(), 32,
			 (const unsigned char *) &h, sizeof(h), mac, &maclen) == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_INTERNAL_ERROR),
				 errmsg("elliva_tde: HMAC failed")));
	memcpy(&result, mac, sizeof(result));
	return result;
}

/* Value of any input type -> stored form of the target type. */
static Plain
any_to_stored(EncKind kind, FunctionCallInfo fcinfo)
{
	Oid			argtype = get_fn_expr_argtype(fcinfo->flinfo, 0);
	Datum		arg = PG_GETARG_DATUM(0);

	if (!OidIsValid(argtype))
		elog(ERROR, "could not determine argument type");

	/* same base type: take the value directly */
	if (argtype == kinds[kind].base ||
		((kind == K_TEXT || kind == K_VARCHAR) && (argtype == TEXTOID || argtype == VARCHAROID)))
		return stored_from_base(kind, arg);
	if (argtype == BPCHAROID && (kind == K_TEXT || kind == K_VARCHAR))
		return enc_canonical(kind, TextDatumGetCString(arg), -1);

	/* other types: through their text form, parsed as the target type */
	{
		Oid			typoutput;
		bool		isvarlena;

		getTypeOutputInfo(argtype, &typoutput, &isvarlena);
		return enc_canonical(kind, OidOutputFunctionCall(typoutput, arg), -1);
	}
}

/* ------------------------------------------------------------------------
 * SQL-callable functions, generated per type
 * ------------------------------------------------------------------------
 */
static Datum
enc_out_common(EncKind kind, bytea *v)
{
	Plain		p;
	char	   *s;

	check_decrypt_privilege(kind);
	p = enc_decrypt(kind, v);
	switch (kind)
	{
		case K_TEXT:
		case K_VARCHAR:
		case K_JSONB:
		case K_NUMERIC:
		case K_INT4:
		case K_INT8:
		case K_BOOL:
		case K_UUID:
			return CStringGetDatum(p.data);
		default:
			s = base_output(kind, base_from_stored(kind, p));
			plain_free(p);
			return CStringGetDatum(s);
	}
}

#define ENC_TYPE_FUNCTIONS(T, KIND) \
PG_FUNCTION_INFO_V1(T##_in); \
Datum T##_in(PG_FUNCTION_ARGS) \
{ \
	char	   *s = PG_GETARG_CSTRING(0); \
	int32		typmod = PG_NARGS() > 2 ? PG_GETARG_INT32(2) : -1; \
	PG_RETURN_BYTEA_P(enc_encrypt_plain(KIND, enc_canonical(KIND, s, typmod))); \
} \
PG_FUNCTION_INFO_V1(T##_out); \
Datum T##_out(PG_FUNCTION_ARGS) \
{ PG_RETURN_DATUM(enc_out_common(KIND, PG_GETARG_BYTEA_PP(0))); } \
PG_FUNCTION_INFO_V1(T##_from_base); \
Datum T##_from_base(PG_FUNCTION_ARGS) \
{ PG_RETURN_BYTEA_P(enc_encrypt_plain(KIND, any_to_stored(KIND, fcinfo))); } \
PG_FUNCTION_INFO_V1(T##_to_base); \
Datum T##_to_base(PG_FUNCTION_ARGS) \
{ \
	check_decrypt_privilege(KIND); \
	PG_RETURN_DATUM(enc_to_base_datum(KIND, PG_GETARG_BYTEA_PP(0))); \
} \
PG_FUNCTION_INFO_V1(T##_cmp); \
Datum T##_cmp(PG_FUNCTION_ARGS) \
{ PG_RETURN_INT32(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1))); } \
PG_FUNCTION_INFO_V1(T##_eq); \
Datum T##_eq(PG_FUNCTION_ARGS) \
{ PG_RETURN_BOOL(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1)) == 0); } \
PG_FUNCTION_INFO_V1(T##_ne); \
Datum T##_ne(PG_FUNCTION_ARGS) \
{ PG_RETURN_BOOL(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1)) != 0); } \
PG_FUNCTION_INFO_V1(T##_lt); \
Datum T##_lt(PG_FUNCTION_ARGS) \
{ PG_RETURN_BOOL(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1)) < 0); } \
PG_FUNCTION_INFO_V1(T##_le); \
Datum T##_le(PG_FUNCTION_ARGS) \
{ PG_RETURN_BOOL(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1)) <= 0); } \
PG_FUNCTION_INFO_V1(T##_gt); \
Datum T##_gt(PG_FUNCTION_ARGS) \
{ PG_RETURN_BOOL(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1)) > 0); } \
PG_FUNCTION_INFO_V1(T##_ge); \
Datum T##_ge(PG_FUNCTION_ARGS) \
{ PG_RETURN_BOOL(enc_compare(KIND, PG_GETARG_BYTEA_PP(0), PG_GETARG_BYTEA_PP(1)) >= 0); } \
PG_FUNCTION_INFO_V1(T##_hash); \
Datum T##_hash(PG_FUNCTION_ARGS) \
{ PG_RETURN_INT32(enc_hash(KIND, PG_GETARG_BYTEA_PP(0))); }

ENC_TYPE_FUNCTIONS(enc_text, K_TEXT)
ENC_TYPE_FUNCTIONS(enc_varchar, K_VARCHAR)
ENC_TYPE_FUNCTIONS(enc_bytea, K_BYTEA)
ENC_TYPE_FUNCTIONS(enc_jsonb, K_JSONB)
ENC_TYPE_FUNCTIONS(enc_numeric, K_NUMERIC)
ENC_TYPE_FUNCTIONS(enc_int4, K_INT4)
ENC_TYPE_FUNCTIONS(enc_int8, K_INT8)
ENC_TYPE_FUNCTIONS(enc_float8, K_FLOAT8)
ENC_TYPE_FUNCTIONS(enc_bool, K_BOOL)
ENC_TYPE_FUNCTIONS(enc_uuid, K_UUID)
ENC_TYPE_FUNCTIONS(enc_date, K_DATE)
ENC_TYPE_FUNCTIONS(enc_timestamp, K_TIMESTAMP)
ENC_TYPE_FUNCTIONS(enc_timestamptz, K_TIMESTAMPTZ)

/* enc_varchar(n): type modifier input/output and length coercion */

PG_FUNCTION_INFO_V1(enc_varchar_typmod_in);
Datum
enc_varchar_typmod_in(PG_FUNCTION_ARGS)
{
	ArrayType  *ta = PG_GETARG_ARRAYTYPE_P(0);
	int32	   *tl;
	int			n;

	tl = ArrayGetIntegerTypmods(ta, &n);
	if (n != 1)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("invalid type modifier for enc_varchar")));
	if (tl[0] < 1 || tl[0] > 10485760)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("length for type enc_varchar must be between 1 and 10485760")));
	PG_RETURN_INT32(tl[0] + VARHDRSZ);
}

PG_FUNCTION_INFO_V1(enc_varchar_typmod_out);
Datum
enc_varchar_typmod_out(PG_FUNCTION_ARGS)
{
	int32		typmod = PG_GETARG_INT32(0);

	if (typmod >= (int32) VARHDRSZ)
		PG_RETURN_CSTRING(psprintf("(%d)", typmod - VARHDRSZ));
	PG_RETURN_CSTRING(pstrdup(""));
}

/* enc_varchar(enc_varchar, typmod, explicit): enforce the length limit */
PG_FUNCTION_INFO_V1(enc_varchar_length);
Datum
enc_varchar_length(PG_FUNCTION_ARGS)
{
	bytea	   *v = PG_GETARG_BYTEA_PP(0);
	int32		typmod = PG_GETARG_INT32(1);
	bool		isexplicit = PG_GETARG_BOOL(2);
	Plain		p;
	Plain		truncated = {NULL, 0};

	if (typmod < (int32) VARHDRSZ)
		PG_RETURN_BYTEA_P(v);
	p = enc_decrypt(K_VARCHAR, v);
	check_varchar_length(p.data, p.len, typmod, isexplicit, &truncated);
	plain_free(p);
	if (truncated.data == NULL)
		PG_RETURN_BYTEA_P(v);
	PG_RETURN_BYTEA_P(enc_encrypt_plain(K_VARCHAR, truncated));
}

/* Marker function: EXECUTE on it grants the right to read plain values. */
PG_FUNCTION_INFO_V1(elliva_tde_decrypt_privilege);
Datum
elliva_tde_decrypt_privilege(PG_FUNCTION_ARGS)
{
	PG_RETURN_BOOL(true);
}

/* Whether the current database's data key exists. */
PG_FUNCTION_INFO_V1(elliva_tde_data_key_exists);
Datum
elliva_tde_data_key_exists(PG_FUNCTION_ARGS)
{
	List	   *entries;
	ListCell   *lc;
	bool		found = false;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	entries = elliva_keymap_list(MyDatabaseId);
	LWLockRelease(elliva_tde_lock());
	foreach(lc, entries)
	{
		EllivaKeyMapEntryInfo *e = lfirst(lc);

		if (!OidIsValid(e->id.spcoid))
			found = true;
	}
	PG_RETURN_BOOL(found);
}

/* ------------------------------------------------------------------------
 * Per-row encryption trigger
 * ------------------------------------------------------------------------
 */

#define RECENT_IVS 16			/* repeats detected among this many values per column */

typedef struct ColumnIVs
{
	int			next;
	int			count;
	unsigned char iv[RECENT_IVS][ELLIVA_GCM_IV_LEN];
} ColumnIVs;

static struct
{
	Oid			relid;
	TimestampTz stmt_start;
	CommandId	cid;
	int			natts;
	int		   *kind;			/* per attribute: EncKind or -1 */
	ColumnIVs  *cols;			/* per attribute */
	MemoryContext cxt;
}			rr;

/* EncKind of a column type, or -1 if it is not an elliva_tde type. */
static int
enc_kind_of_type(Oid typid, Oid nsp)
{
	HeapTuple	tup;
	int			result = -1;

	tup = SearchSysCache1(TYPEOID, ObjectIdGetDatum(typid));
	if (!HeapTupleIsValid(tup))
		return -1;
	if (((Form_pg_type) GETSTRUCT(tup))->typnamespace == nsp)
	{
		const char *name = NameStr(((Form_pg_type) GETSTRUCT(tup))->typname);

		for (int k = 0; k < K_NKINDS; k++)
			if (strcmp(name, kinds[k].name) == 0)
				result = k;
	}
	ReleaseSysCache(tup);
	return result;
}

static void
rr_reset(Relation rel)
{
	TupleDesc	desc = RelationGetDescr(rel);
	Oid			nsp = get_extension_schema(get_extension_oid("elliva_tde", false));

	if (rr.cxt == NULL)
		rr.cxt = AllocSetContextCreate(TopMemoryContext, "elliva_tde rerandomize",
									   ALLOCSET_SMALL_SIZES);
	MemoryContextReset(rr.cxt);

	rr.relid = RelationGetRelid(rel);
	rr.stmt_start = GetCurrentStatementStartTimestamp();
	rr.cid = GetCurrentCommandId(false);
	rr.natts = desc->natts;
	rr.kind = MemoryContextAlloc(rr.cxt, sizeof(int) * desc->natts);
	rr.cols = MemoryContextAllocZero(rr.cxt, sizeof(ColumnIVs) * desc->natts);
	for (int i = 0; i < desc->natts; i++)
	{
		Form_pg_attribute att = TupleDescAttr(desc, i);

		rr.kind[i] = att->attisdropped ? -1 : enc_kind_of_type(att->atttypid, nsp);
	}
}

/* true if this IV was already written to the column in this statement */
static bool
rr_seen(ColumnIVs *c, const unsigned char *iv)
{
	for (int i = 0; i < c->count; i++)
		if (memcmp(c->iv[i], iv, ELLIVA_GCM_IV_LEN) == 0)
			return true;
	memcpy(c->iv[c->next], iv, ELLIVA_GCM_IV_LEN);
	c->next = (c->next + 1) % RECENT_IVS;
	if (c->count < RECENT_IVS)
		c->count++;
	return false;
}

PG_FUNCTION_INFO_V1(elliva_tde_rerandomize);
Datum
elliva_tde_rerandomize(PG_FUNCTION_ARGS)
{
	TriggerData *td = (TriggerData *) fcinfo->context;
	HeapTuple	tuple;
	TupleDesc	desc;
	Datum	   *values;
	bool	   *nulls;
	bool	   *replace;
	bool		changed = false;

	if (!CALLED_AS_TRIGGER(fcinfo) ||
		!TRIGGER_FIRED_BEFORE(td->tg_event) || !TRIGGER_FIRED_FOR_ROW(td->tg_event) ||
		!(TRIGGER_FIRED_BY_INSERT(td->tg_event) || TRIGGER_FIRED_BY_UPDATE(td->tg_event)))
		elog(ERROR, "elliva_tde_rerandomize must be a BEFORE INSERT OR UPDATE ... FOR EACH ROW trigger");

	tuple = TRIGGER_FIRED_BY_UPDATE(td->tg_event) ? td->tg_newtuple : td->tg_trigtuple;
	desc = RelationGetDescr(td->tg_relation);

	if (rr.relid != RelationGetRelid(td->tg_relation) ||
		rr.stmt_start != GetCurrentStatementStartTimestamp() ||
		rr.cid != GetCurrentCommandId(false) ||
		rr.natts != desc->natts)
		rr_reset(td->tg_relation);

	values = palloc(sizeof(Datum) * desc->natts);
	nulls = palloc(sizeof(bool) * desc->natts);
	replace = palloc0(sizeof(bool) * desc->natts);

	for (int i = 0; i < desc->natts; i++)
	{
		bool		isnull;
		Datum		d;
		bytea	   *v;

		if (rr.kind[i] < 0)
			continue;
		d = heap_getattr(tuple, i + 1, desc, &isnull);
		if (isnull)
			continue;
		v = DatumGetByteaPP(d);
		if (VARSIZE_ANY_EXHDR(v) < 1 ||
			VARSIZE_ANY_EXHDR(v) < (size_t) value_header_len(*(unsigned char *) VARDATA_ANY(v)) +
			ELLIVA_GCM_IV_LEN + ELLIVA_GCM_TAG_LEN)
			continue;			/* invalid value: leave it, decrypt will report it */

		if (reencrypt_all ||
			rr_seen(&rr.cols[i], value_iv(v)))
		{
			Plain		p = enc_decrypt(rr.kind[i], v);

			values[i] = PointerGetDatum(enc_encrypt_plain(rr.kind[i], p));
			nulls[i] = false;
			replace[i] = true;
			changed = true;
		}
	}

	if (changed)
		tuple = heap_modify_tuple(tuple, desc, values, nulls, replace);
	return PointerGetDatum(tuple);
}

/* ------------------------------------------------------------------------
 * Data-key rotation
 * ------------------------------------------------------------------------
 */

static void
require_primary_superuser(const char *what)
{
	elliva_require_key_admin(what);
}

/* Create a new data-key generation and make it current. Returns it. */
static Datum
rotate_data_key_impl(FunctionCallInfo fcinfo)
{
	List	   *entries;
	ListCell   *lc;
	int			maxgen = -1;

	require_primary_superuser("rotate the data key");
	(void) current_generation();	/* makes sure generation 0 exists */

	LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
	entries = elliva_keymap_list(MyDatabaseId);
	foreach(lc, entries)
	{
		EllivaKeyMapEntryInfo *e = lfirst(lc);

		if (!OidIsValid(e->id.spcoid) && (int) e->id.relnumber > maxgen)
			maxgen = (int) e->id.relnumber;
	}
	if (maxgen + 1 > 65535)
		ereport(ERROR,
				(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
				 errmsg("too many data-key generations")));
	elliva_keymap_create(MyDatabaseId, dk_id(maxgen + 1));
	elliva_keymap_set_current_data_key(MyDatabaseId, (uint32) (maxgen + 1));
	LWLockRelease(elliva_tde_lock());
	dk_reset();
	PG_RETURN_INT32(maxgen + 1);
}

PG_FUNCTION_INFO_V1(elliva_tde_data_keys);
Datum
elliva_tde_data_keys(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	List	   *entries;
	ListCell   *lc;
	bool		any_current = false;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	entries = elliva_keymap_list(MyDatabaseId);
	LWLockRelease(elliva_tde_lock());
	foreach(lc, entries)
	{
		EllivaKeyMapEntryInfo *e = lfirst(lc);

		if (!OidIsValid(e->id.spcoid) && (e->flags & 1))
			any_current = true;
	}
	foreach(lc, entries)
	{
		EllivaKeyMapEntryInfo *e = lfirst(lc);
		Datum		values[2];
		bool		nulls[2] = {false, false};

		if (OidIsValid(e->id.spcoid))
			continue;
		values[0] = Int32GetDatum((int32) e->id.relnumber);
		values[1] = BoolGetDatum((e->flags & 1) || (!any_current && e->id.relnumber == 0));
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	return (Datum) 0;
}

/* Data-key generation of a stored enc_* value (NULL for NULL input). */
PG_FUNCTION_INFO_V1(elliva_tde_key_generation);
Datum
elliva_tde_key_generation(PG_FUNCTION_ARGS)
{
	Oid			argtype = get_fn_expr_argtype(fcinfo->flinfo, 0);
	Oid			nsp = get_extension_schema(get_extension_oid("elliva_tde", false));
	struct varlena *v;
	const unsigned char *p;

	if (enc_kind_of_type(getBaseType(argtype), nsp) < 0)
		ereport(ERROR,
				(errcode(ERRCODE_DATATYPE_MISMATCH),
				 errmsg("elliva_tde_key_generation() needs an enc_* value")));
	v = PG_DETOAST_DATUM_PACKED(PG_GETARG_DATUM(0));
	if (VARSIZE_ANY_EXHDR(v) < 3)
		PG_RETURN_NULL();
	p = (const unsigned char *) VARDATA_ANY(v);
	if (p[0] == 1)
		PG_RETURN_INT32(0);
	if (p[0] == 2)
		PG_RETURN_INT32(((int) p[1] << 8) | p[2]);
	PG_RETURN_NULL();
}

/* Remove a data-key generation (the SQL wrapper checks it is unused). */
static Datum
delete_data_key_impl(FunctionCallInfo fcinfo)
{
	int32		gen = PG_GETARG_INT32(0);
	bool		deleted;

	require_primary_superuser("retire a data key");
	if (gen == 0)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_IN_USE),
				 errmsg("data key generation 0 cannot be retired"),
				 errdetail("It holds the hashing key used by hash indexes on encrypted columns.")));
	if (gen == current_generation())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_IN_USE),
				 errmsg("data key generation %d is the current one", gen)));
	LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
	deleted = elliva_keymap_delete(MyDatabaseId, dk_id(gen));
	LWLockRelease(elliva_tde_lock());
	dk_reset();
	PG_RETURN_BOOL(deleted);
}

/* Audited entry points for data-key changes. */
PG_FUNCTION_INFO_V1(elliva_tde_rotate_data_key);
Datum
elliva_tde_rotate_data_key(PG_FUNCTION_ARGS)
{
	volatile Datum result = (Datum) 0;

	ELLIVA_AUDITED("rotate_data_key", "", result = rotate_data_key_impl(fcinfo));
	return result;
}

PG_FUNCTION_INFO_V1(elliva_tde_delete_data_key);
Datum
elliva_tde_delete_data_key(PG_FUNCTION_ARGS)
{
	volatile Datum result = (Datum) 0;
	char		target[16];

	snprintf(target, sizeof(target), "generation %d", PG_GETARG_INT32(0));
	ELLIVA_AUDITED("delete_data_key", target, result = delete_data_key_impl(fcinfo));
	return result;
}
