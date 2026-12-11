/*-------------------------------------------------------------------------
 *
 * sql_api.c
 *	  SQL-callable functions of elliva_tde.
 *
 *	  Every function takes elliva_tde_lock() itself (shared to read,
 *	  exclusive to change). Functions that change keys check that the user
 *	  may manage keys (elliva_require_key_admin) and are audited.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/relation.h"
#include "access/xlog.h"
#include "catalog/pg_class.h"
#include "elliva_crypto.h"
#include "elliva_audit.h"
#include "elliva_keys.h"
#include "elliva_pkcs11.h"
#include "fmgr.h"
#include "funcapi.h"
#include "miscadmin.h"
#include "storage/bufmgr.h"
#include "utils/builtins.h"
#include "utils/rel.h"

PG_FUNCTION_INFO_V1(elliva_tde_version);
PG_FUNCTION_INFO_V1(elliva_tde_server_info);
PG_FUNCTION_INFO_V1(elliva_tde_selftest);
PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_file);
PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_command);
PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_pkcs11);
PG_FUNCTION_INFO_V1(elliva_tde_delete_global_key_provider);
PG_FUNCTION_INFO_V1(elliva_tde_list_global_key_providers);
PG_FUNCTION_INFO_V1(elliva_tde_create_key);
PG_FUNCTION_INFO_V1(elliva_tde_set_principal_key);
PG_FUNCTION_INFO_V1(elliva_tde_principal_key_info);
PG_FUNCTION_INFO_V1(elliva_tde_verify_principal_key);
PG_FUNCTION_INFO_V1(elliva_tde_create_relation_key);
PG_FUNCTION_INFO_V1(elliva_tde_delete_relation_key);
PG_FUNCTION_INFO_V1(elliva_tde_relation_keys);
PG_FUNCTION_INFO_V1(elliva_tde_test_page_encryption);
PG_FUNCTION_INFO_V1(elliva_tde_key_cache_info);
PG_FUNCTION_INFO_V1(elliva_tde_key_cache_reset);

Datum
elliva_tde_key_cache_info(PG_FUNCTION_ARGS)
{
	TupleDesc	tupdesc;
	Datum		values[4];
	bool		nulls[4] = {false, false, false, false};
	int			entries;
	uint64		hits,
				calls;

	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");
	elliva_key_cache_stats(&entries, &hits, &calls);
	values[0] = BoolGetDatum(elliva_key_cache_enabled);
	values[1] = Int32GetDatum(entries);
	values[2] = Int64GetDatum((int64) hits);
	values[3] = Int64GetDatum((int64) calls);
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(BlessTupleDesc(tupdesc), values, nulls)));
}

Datum
elliva_tde_key_cache_reset(PG_FUNCTION_ARGS)
{
	ELLIVA_AUDITED("reset_key_cache", "",
				   elliva_require_key_admin("reset the key cache");
				   elliva_key_cache_reset());
	PG_RETURN_VOID();
}

static void
fp_hex(const unsigned char *fp, char *out)
{
	for (int i = 0; i < ELLIVA_FINGERPRINT_LEN; i++)
		sprintf(out + 2 * i, "%02x", fp[i]);
}

static EllivaRelKeyId
relation_key_id(Oid relid, Relation *relp)
{
	Relation	rel = relation_open(relid, AccessShareLock);
	EllivaRelKeyId id;

	if (!RELKIND_HAS_STORAGE(rel->rd_rel->relkind))
		ereport(ERROR,
				(errcode(ERRCODE_WRONG_OBJECT_TYPE),
				 errmsg("\"%s\" has no storage", RelationGetRelationName(rel))));
	if (rel->rd_rel->relpersistence == RELPERSISTENCE_TEMP)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("temporary tables are not supported yet")));

	id.spcoid = rel->rd_locator.spcOid;
	id.relnumber = rel->rd_locator.relNumber;
	if (relp)
		*relp = rel;
	else
		relation_close(rel, AccessShareLock);
	return id;
}

/* ---------------------------------------------------------------------- */

Datum
elliva_tde_version(PG_FUNCTION_ARGS)
{
	PG_RETURN_TEXT_P(cstring_to_text("elliva_tde " ELLIVA_TDE_VERSION));
}

Datum
elliva_tde_server_info(PG_FUNCTION_ARGS)
{
	TupleDesc	tupdesc;
	Datum		values[3];
	bool		nulls[3] = {false, false, false};

	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");

	values[0] = CStringGetTextDatum(ELLIVA_TDE_VERSION);
#ifdef ELLIVA_HAVE_STORAGE_HOOKS
	values[1] = BoolGetDatum(true);
	values[2] = Int32GetDatum(ELLIVA_API_VERSION);
#else
	values[1] = BoolGetDatum(false);
	nulls[2] = true;
#endif
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(BlessTupleDesc(tupdesc), values, nulls)));
}

typedef struct SelftestState
{
	ReturnSetInfo *rsinfo;
} SelftestState;

static void
selftest_row(const char *name, bool ok, void *arg)
{
	SelftestState *st = arg;
	Datum		values[2];
	bool		nulls[2] = {false, false};

	values[0] = CStringGetTextDatum(name);
	values[1] = BoolGetDatum(ok);
	tuplestore_putvalues(st->rsinfo->setResult, st->rsinfo->setDesc, values, nulls);
}

/* Self-test: library-level tests plus tests of this module's own functions. */
Datum
elliva_tde_selftest(PG_FUNCTION_ARGS)
{
	SelftestState st;
	unsigned char relkey[ELLIVA_REL_KEY_LEN];
	unsigned char kek[32];
	unsigned char iv[ELLIVA_GCM_IV_LEN],
				tag[ELLIVA_GCM_TAG_LEN],
				wrapped[ELLIVA_REL_KEY_LEN],
				out[ELLIVA_REL_KEY_LEN];
	char	   *page = palloc(BLCKSZ),
			   *enc = palloc(BLCKSZ),
			   *dec = palloc(BLCKSZ),
			   *enc2 = palloc(BLCKSZ);
	const unsigned char aad[] = "aad";
	const unsigned char aad2[] = "aaD";

	InitMaterializedSRF(fcinfo, 0);
	st.rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;

	elliva_crypto_selftest(selftest_row, &st);

	do
		elliva_random_bytes(relkey, sizeof(relkey));
	while (memcmp(relkey, relkey + 32, 32) == 0);
	for (int i = 0; i < BLCKSZ; i++)
		page[i] = (char) (i % 251);

	elliva_page_encrypt(relkey, 16384, 0, 0, page, enc, BLCKSZ);
	elliva_page_decrypt(relkey, 16384, 0, 0, enc, dec, BLCKSZ);
	selftest_row("module: page encrypt/decrypt round trip", memcmp(page, dec, BLCKSZ) == 0, &st);
	selftest_row("module: page header left in clear text",
				 memcmp(page, enc, ELLIVA_PAGE_CLEAR_BYTES) == 0, &st);

	elliva_page_encrypt(relkey, 16384, 0, 1, page, enc2, BLCKSZ);
	selftest_row("module: same data in another block encrypts differently",
				 memcmp(enc + ELLIVA_PAGE_CLEAR_BYTES, enc2 + ELLIVA_PAGE_CLEAR_BYTES,
						BLCKSZ - ELLIVA_PAGE_CLEAR_BYTES) != 0, &st);

	memcpy(enc2, page, BLCKSZ);
	elliva_page_encrypt(relkey, 16384, 0, 0, enc2, enc2, BLCKSZ);
	selftest_row("module: in-place encryption matches", memcmp(enc2, enc, BLCKSZ) == 0, &st);

	elliva_random_bytes(kek, sizeof(kek));
	elliva_key_wrap(kek, aad, 3, relkey, sizeof(relkey), iv, wrapped, tag);
	selftest_row("module: key wrap/unwrap round trip",
				 elliva_key_unwrap(kek, aad, 3, iv, wrapped, sizeof(relkey), tag, out) &&
				 memcmp(out, relkey, sizeof(relkey)) == 0, &st);
	selftest_row("module: key unwrap rejects wrong AAD",
				 !elliva_key_unwrap(kek, aad2, 3, iv, wrapped, sizeof(relkey), tag, out), &st);
	kek[0] ^= 1;
	selftest_row("module: key unwrap rejects wrong key",
				 !elliva_key_unwrap(kek, aad, 3, iv, wrapped, sizeof(relkey), tag, out), &st);

	explicit_bzero(relkey, sizeof(relkey));
	explicit_bzero(kek, sizeof(kek));
	explicit_bzero(out, sizeof(out));
	return (Datum) 0;
}

/* ---------------------------------------------------------------------- */
/* Key providers                                                           */

Datum
elliva_tde_add_global_key_provider_file(PG_FUNCTION_ARGS)
{
	char	   *name = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *path = text_to_cstring(PG_GETARG_TEXT_PP(1));

	ELLIVA_AUDITED("add_key_provider", name,
				   elliva_require_key_admin("add key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_add_provider(name, ELLIVA_PROVIDER_FILE, path);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_add_global_key_provider_command(PG_FUNCTION_ARGS)
{
	char	   *name = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *command = text_to_cstring(PG_GETARG_TEXT_PP(1));

	ELLIVA_AUDITED("add_key_provider", name,
				   elliva_require_key_admin("add key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_add_provider(name, ELLIVA_PROVIDER_COMMAND, command);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_add_global_key_provider_pkcs11(PG_FUNCTION_ARGS)
{
	char	   *name = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *module = text_to_cstring(PG_GETARG_TEXT_PP(1));
	char	   *token = text_to_cstring(PG_GETARG_TEXT_PP(2));
	char	   *key = text_to_cstring(PG_GETARG_TEXT_PP(3));
	char	   *pin_file = text_to_cstring(PG_GETARG_TEXT_PP(4));

	ELLIVA_AUDITED("add_key_provider", name,
				   elliva_require_key_admin("add key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_add_provider(name, ELLIVA_PROVIDER_PKCS11,
									   elliva_pkcs11_make_options(module, token, key, pin_file));
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_delete_global_key_provider(PG_FUNCTION_ARGS)
{
	char	   *name = text_to_cstring(PG_GETARG_TEXT_PP(0));

	ELLIVA_AUDITED("delete_key_provider", name,
				   elliva_require_key_admin("delete key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_delete_provider(name);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_list_global_key_providers(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	List	   *providers;
	ListCell   *lc;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	providers = elliva_list_providers();
	LWLockRelease(elliva_tde_lock());

	foreach(lc, providers)
	{
		EllivaProvider *p = lfirst(lc);
		Datum		values[3];
		bool		nulls[3] = {false, false, false};

		values[0] = CStringGetTextDatum(p->name);
		values[1] = CStringGetTextDatum(elliva_provider_type_name(p->type));
		values[2] = CStringGetTextDatum(p->options);
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	return (Datum) 0;
}

Datum
elliva_tde_create_key(PG_FUNCTION_ARGS)
{
	char	   *key_name = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *provider = text_to_cstring(PG_GETARG_TEXT_PP(1));
	EllivaProvider prov;
	char		target[2 * ELLIVA_NAME_MAXLEN + 2];

	snprintf(target, sizeof(target), "%s/%s", provider, key_name);
	ELLIVA_AUDITED("create_key", target,
				   elliva_require_key_admin("create keys");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   if (!elliva_get_provider(provider, &prov))
					   ereport(ERROR,
							   (errcode(ERRCODE_UNDEFINED_OBJECT),
								errmsg("key provider \"%s\" does not exist", provider)));
				   elliva_provider_create_key(&prov, key_name);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

/* ---------------------------------------------------------------------- */
/* Principal keys (current database)                                       */

Datum
elliva_tde_set_principal_key(PG_FUNCTION_ARGS)
{
	char	   *key_name = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *provider = text_to_cstring(PG_GETARG_TEXT_PP(1));
	char		target[2 * ELLIVA_NAME_MAXLEN + 2];

	snprintf(target, sizeof(target), "%s/%s", provider, key_name);
	ELLIVA_AUDITED("set_principal_key", target,
				   elliva_require_key_admin("set the principal key");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_set_principal_key(MyDatabaseId, key_name, provider);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_principal_key_info(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	EllivaPrincipalKeyRef ref;
	bool		found;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	found = elliva_read_principal_ref(MyDatabaseId, &ref);
	LWLockRelease(elliva_tde_lock());

	if (found)
	{
		Datum		values[5];
		bool		nulls[5] = {false, false, false, false, false};
		char		fp[ELLIVA_FINGERPRINT_LEN * 2 + 1];

		fp_hex(ref.fingerprint, fp);
		values[0] = CStringGetTextDatum(ref.provider);
		values[1] = CStringGetTextDatum(ref.key_name);
		values[2] = CStringGetTextDatum(fp);
		values[3] = CStringGetTextDatum(ref.set_at);
		values[4] = BoolGetDatum(ref.has_prev);
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	return (Datum) 0;
}

Datum
elliva_tde_verify_principal_key(PG_FUNCTION_ARGS)
{
	unsigned char key[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char fp[ELLIVA_FINGERPRINT_LEN];
	bool		found;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	elliva_bypass_key_cache = true;
	PG_TRY();
	{
		found = elliva_load_principal_key(MyDatabaseId, key, fp);
	}
	PG_FINALLY();
	{
		elliva_bypass_key_cache = false;
	}
	PG_END_TRY();
	LWLockRelease(elliva_tde_lock());
	explicit_bzero(key, sizeof(key));

	if (!found)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("no principal key is set for this database")));
	PG_RETURN_BOOL(true);
}

/* ---------------------------------------------------------------------- */
/* Relation keys (called by the storage hook in the next milestone)        */

Datum
elliva_tde_create_relation_key(PG_FUNCTION_ARGS)
{
	EllivaRelKeyId id = relation_key_id(PG_GETARG_OID(0), NULL);
	char		target[32];

	snprintf(target, sizeof(target), "%u/%u", id.spcoid, id.relnumber);
	ELLIVA_AUDITED("create_relation_key", target,
				   elliva_require_key_admin("create relation keys");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_keymap_create(MyDatabaseId, id);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_delete_relation_key(PG_FUNCTION_ARGS)
{
	EllivaRelKeyId id = relation_key_id(PG_GETARG_OID(0), NULL);
	volatile bool deleted = false;
	char		target[32];

	snprintf(target, sizeof(target), "%u/%u", id.spcoid, id.relnumber);
	ELLIVA_AUDITED("delete_relation_key", target,
				   elliva_require_key_admin("delete relation keys");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   deleted = elliva_keymap_delete(MyDatabaseId, id);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_BOOL(deleted);
}

Datum
elliva_tde_relation_keys(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	List	   *entries;
	ListCell   *lc;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	entries = elliva_keymap_list(MyDatabaseId);
	LWLockRelease(elliva_tde_lock());

	foreach(lc, entries)
	{
		EllivaKeyMapEntryInfo *e = lfirst(lc);
		Datum		values[2];
		bool		nulls[2] = {false, false};

		if (!OidIsValid(e->id.spcoid))
			continue;			/* the database data key, not a relation key */
		values[0] = ObjectIdGetDatum(e->id.spcoid);
		values[1] = ObjectIdGetDatum(e->id.relnumber);
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	return (Datum) 0;
}

/*
 * Encrypt block 0 of a real relation with its relation key and check the
 * result: ciphertext differs, header unchanged, decrypts back exactly.
 * Proves the whole key chain end to end before the storage hook exists.
 */
Datum
elliva_tde_test_page_encryption(PG_FUNCTION_ARGS)
{
	Relation	rel;
	EllivaRelKeyId id = relation_key_id(PG_GETARG_OID(0), &rel);
	unsigned char relkey[ELLIVA_REL_KEY_LEN];
	char	   *page = palloc(BLCKSZ);
	char	   *enc = palloc(BLCKSZ);
	char	   *dec = palloc(BLCKSZ);
	Buffer		buf;
	bool		found;
	bool		ok;

	if (RelationGetNumberOfBlocks(rel) == 0)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("relation \"%s\" is empty", RelationGetRelationName(rel))));

	buf = ReadBuffer(rel, 0);
	LockBuffer(buf, BUFFER_LOCK_SHARE);
	memcpy(page, BufferGetPage(buf), BLCKSZ);
	UnlockReleaseBuffer(buf);
	relation_close(rel, AccessShareLock);

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	found = elliva_keymap_get(MyDatabaseId, id, relkey);
	LWLockRelease(elliva_tde_lock());
	if (!found)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("relation has no encryption key"),
				 errhint("Run elliva_tde_create_relation_key() first.")));

	elliva_page_encrypt(relkey, id.relnumber, MAIN_FORKNUM, 0, page, enc, BLCKSZ);
	elliva_page_decrypt(relkey, id.relnumber, MAIN_FORKNUM, 0, enc, dec, BLCKSZ);
	explicit_bzero(relkey, sizeof(relkey));

	ok = memcmp(dec, page, BLCKSZ) == 0 &&
		memcmp(enc, page, ELLIVA_PAGE_CLEAR_BYTES) == 0 &&
		memcmp(enc + ELLIVA_PAGE_CLEAR_BYTES, page + ELLIVA_PAGE_CLEAR_BYTES,
			   BLCKSZ - ELLIVA_PAGE_CLEAR_BYTES) != 0;
	PG_RETURN_BOOL(ok);
}
