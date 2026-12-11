/*-------------------------------------------------------------------------
 *
 * elliva_btree.c
 *	  elliva_btree: a B-tree index whose keys are encrypted.
 *
 *	  The standard nbtree code builds and searches the index. Each key is
 *	  stored as the AES-256-GCM encryption of the value (opclass STORAGE
 *	  bytea), so index files, WAL and backups hold no plain keys. Every
 *	  comparison decrypts both sides: the opclass support function 1 is
 *	  elliva_btcmp_<left>_<right>, which decrypts and calls the type's
 *	  ordinary B-tree comparison function.
 *
 *	  Scan arguments are encrypted too, so that nbtree only ever sees
 *	  ciphertext. To keep nbtree from comparing two scan arguments directly
 *	  (with the plain operator), a scan keeps at most one equality, one lower
 *	  and one upper bound per column, and stops at the first column without
 *	  an equality; other conditions are rechecked on the heap row (every
 *	  result is marked for recheck). Array conditions (= ANY) are handled by
 *	  the executor (amsearcharray = false).
 *
 *	  Only for elliva_heap tables. No index-only scans, no INCLUDE columns,
 *	  no deduplication (ciphertext is never byte-equal).
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/amapi.h"
#include "access/detoast.h"
#include "access/genam.h"
#include "access/nbtree.h"
#include "access/relscan.h"
#include "access/tableam.h"
#include "access/xloginsert.h"
#include "storage/bufmgr.h"
#include "access/xact.h"
#include "catalog/pg_am.h"
#include "catalog/pg_type.h"
#include "commands/defrem.h"
#include "miscadmin.h"
#include "nodes/execnodes.h"
#include "nodes/tidbitmap.h"
#include "utils/builtins.h"
#include "utils/elog.h"
#include "utils/fmgrprotos.h"
#include "common/hashfn.h"
#include "utils/hsearch.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/regproc.h"
#include "utils/syscache.h"

#include "elliva_am.h"

PG_FUNCTION_INFO_V1(elliva_btree_handler);
PG_FUNCTION_INFO_V1(elliva_btcmp);

static const char index_label[] = "elliva_tde/index/v1";

static IndexAmRoutine bt_routine;
static bool bt_loaded = false;

/* scratch memory for decrypted comparison arguments, reset per comparison */
static MemoryContext cmp_cxt = NULL;

Oid
elliva_btree_am_oid(bool missing_ok)
{
	return get_am_oid("elliva_btree", missing_ok);
}

static void
load_bt(void)
{
	if (!bt_loaded)
	{
		IndexAmRoutine *r = (IndexAmRoutine *) DatumGetPointer(DirectFunctionCall1(bthandler, (Datum) 0));

		bt_routine = *r;
		bt_loaded = true;
	}
}

static MemoryContext
get_cmp_cxt(void)
{
	if (cmp_cxt == NULL)
		cmp_cxt = AllocSetContextCreate(TopMemoryContext, "elliva_btree compare",
										ALLOCSET_SMALL_SIZES);
	return cmp_cxt;
}

static bool ebt_insert(Relation index, Datum *values, bool *isnull, ItemPointer heap_tid,
					   Relation heap, IndexUniqueCheck checkUnique, bool indexUnchanged,
					   IndexInfo *indexInfo);

bool
elliva_btree_is_ours(Relation index)
{
	return index->rd_indam != NULL && index->rd_indam->aminsert == ebt_insert;
}

/* ------------------------------------------------------------------------
 * Value <-> ciphertext
 * ------------------------------------------------------------------------
 */
static bytea *
seal_value(Oid typid, Datum value)
{
	int16		typlen;
	bool		typbyval;
	char		buf[8];
	const char *data;
	size_t		len;
	struct varlena *detoasted = NULL;
	bytea	   *r;

	get_typlenbyval(typid, &typlen, &typbyval);
	if (typbyval)
	{
		store_att_byval(buf, value, typlen);
		data = buf;
		len = typlen;
	}
	else if (typlen > 0)
	{
		data = DatumGetPointer(value);
		len = typlen;
	}
	else if (typlen == -1)
	{
		struct varlena *v = (struct varlena *) DatumGetPointer(value);

		if (VARATT_IS_EXTENDED(v))
			v = detoasted = detoast_attr(v);
		data = (const char *) v;
		len = VARSIZE_ANY(v);
	}
	else
	{
		data = DatumGetCString(value);
		len = strlen(data) + 1;
	}
	r = elliva_seal(index_label, &typid, sizeof(Oid), data, len);
	if (detoasted)
		pfree(detoasted);
	return r;
}

static Datum
open_value(Oid typid, Datum cipher)
{
	int16		typlen;
	bool		typbyval;
	bytea	   *b = (bytea *) PG_DETOAST_DATUM(cipher);
	size_t		len;
	char	   *data = elliva_open(index_label, &typid, sizeof(Oid), b, &len);

	get_typlenbyval(typid, &typlen, &typbyval);
	if (typbyval)
	{
		if (len != (size_t) typlen)
			goto bad;
		return fetch_att(data, true, typlen);
	}
	if (typlen > 0)
	{
		if (len != (size_t) typlen)
			goto bad;
		return PointerGetDatum(data);
	}
	if (typlen == -1)
	{
		/* data starts with the varlena header, possibly a short one */
		if (len < 1 || VARSIZE_ANY(data) != len)
			goto bad;
		return PointerGetDatum(data);
	}
	if (len < 1 || data[len - 1] != '\0')
		goto bad;
	return CStringGetDatum(data);

bad:
	ereport(ERROR,
			(errcode(ERRCODE_DATA_CORRUPTED),
			 errmsg("elliva_btree: malformed key of type %s", format_type_be(typid))));
	return (Datum) 0;
}


/* ------------------------------------------------------------------------
 * Decrypted-key cache
 *
 * Every search compares against the same upper-level keys, so the plain
 * values of recently decrypted keys are kept (direct-mapped, per backend).
 * A hit requires the full ciphertext to match.
 * ------------------------------------------------------------------------
 */
#define VC_SIZE		8192
#define VC_MAXLEN	512			/* do not cache longer ciphertexts */

typedef struct VCEntry
{
	uint32		hash;
	Oid			typid;
	uint32		clen;			/* 0 = empty */
	char	   *cipher;			/* clen bytes */
	Datum		value;			/* byval value, or pointer into plain */
	char	   *plain;
} VCEntry;

static VCEntry *vcache = NULL;
static MemoryContext vcache_cxt = NULL;

static void
vc_free(VCEntry *e)
{
	if (e->clen == 0)
		return;
	pfree(e->cipher);
	if (e->plain)
	{
		pfree(e->plain);
	}
	e->clen = 0;
	e->plain = NULL;
}

/*
 * Plain value of a stored key. *slot_out returns the cache slot used (or -1);
 * avoid_slot is never evicted (it holds the other argument of a comparison).
 */
static Datum
open_value_cached(Oid typid, Datum cipher, int avoid_slot, int *slot_out)
{
	bytea	   *b = (bytea *) PG_DETOAST_DATUM_PACKED(cipher);
	const char *cdata = VARDATA_ANY(b);
	uint32		clen = VARSIZE_ANY_EXHDR(b);
	uint32		h;
	int			slot;
	VCEntry    *e;
	Datum		v;
	int16		typlen;
	bool		typbyval;

	*slot_out = -1;
	if (clen == 0 || clen > VC_MAXLEN)
		return open_value(typid, cipher);
	if (vcache == NULL)
	{
		vcache_cxt = AllocSetContextCreate(TopMemoryContext, "elliva_btree key cache",
										   ALLOCSET_DEFAULT_SIZES);
		vcache = MemoryContextAllocZero(vcache_cxt, sizeof(VCEntry) * VC_SIZE);
	}
	h = hash_bytes((const unsigned char *) cdata, (int) clen) ^ typid;
	slot = h & (VC_SIZE - 1);
	e = &vcache[slot];
	if (e->clen == clen && e->hash == h && e->typid == typid &&
		memcmp(e->cipher, cdata, clen) == 0)
	{
		*slot_out = slot;
		return e->value;
	}
	v = open_value(typid, cipher);
	if (slot == avoid_slot)
		return v;				/* keep the other argument's entry */

	vc_free(e);
	get_typlenbyval(typid, &typlen, &typbyval);
	e->cipher = MemoryContextAlloc(vcache_cxt, clen);
	memcpy(e->cipher, cdata, clen);
	if (typbyval)
	{
		e->value = v;
		e->plain = NULL;
	}
	else
	{
		Size		vlen = typlen > 0 ? (Size) typlen :
			typlen == -1 ? VARSIZE_ANY(DatumGetPointer(v)) :
			strlen(DatumGetCString(v)) + 1;

		e->plain = MemoryContextAlloc(vcache_cxt, vlen);
		memcpy(e->plain, DatumGetPointer(v), vlen);
		e->value = PointerGetDatum(e->plain);
	}
	e->hash = h;
	e->typid = typid;
	e->clen = clen;
	*slot_out = slot;
	return e->value;
}

void
elliva_btree_encrypt_keys(Relation index, Datum *values, const bool *isnull)
{
	int			nkeys = IndexRelationGetNumberOfKeyAttributes(index);

	for (int i = 0; i < nkeys; i++)
		if (!isnull[i])
			values[i] = PointerGetDatum(seal_value(index->rd_opcintype[i], values[i]));
}

/* ------------------------------------------------------------------------
 * Comparison support function: elliva_btcmp_<left>_<right>(bytea, bytea)
 * ------------------------------------------------------------------------
 */
typedef struct CmpCache
{
	Oid			ltype;
	Oid			rtype;
	FmgrInfo	orig;
} CmpCache;

static Oid
type_from_name(const char *name)
{
	return DatumGetObjectId(DirectFunctionCall1(regtypein, CStringGetDatum(name)));
}

static CmpCache *
cmp_cache(FunctionCallInfo fcinfo)
{
	FmgrInfo   *flinfo = fcinfo->flinfo;
	CmpCache   *c = (CmpCache *) flinfo->fn_extra;

	if (c == NULL)
	{
		char	   *proname = get_func_name(flinfo->fn_oid);
		char	   *l,
				   *r;
		Oid			opclass;
		Oid			opfamily;
		RegProcedure proc;

		/* elliva_btcmp_<left>_<right> */
		if (proname == NULL || strncmp(proname, "elliva_btcmp_", 13) != 0)
			elog(ERROR, "elliva_btcmp: unexpected function name");
		l = pstrdup(proname + 13);
		r = strrchr(l, '_');
		if (r == NULL)
			elog(ERROR, "elliva_btcmp: unexpected function name \"%s\"", proname);
		*r++ = '\0';

		c = MemoryContextAllocZero(flinfo->fn_mcxt, sizeof(CmpCache));
		c->ltype = type_from_name(l);
		c->rtype = type_from_name(r);
		opclass = GetDefaultOpClass(c->ltype, BTREE_AM_OID);
		if (!OidIsValid(opclass))
			elog(ERROR, "elliva_btcmp: no default btree operator class for %s",
				 format_type_be(c->ltype));
		opfamily = get_opclass_family(opclass);
		proc = get_opfamily_proc(opfamily, c->ltype, c->rtype, BTORDER_PROC);
		if (!RegProcedureIsValid(proc))
			elog(ERROR, "elliva_btcmp: no btree comparison function for %s and %s",
				 format_type_be(c->ltype), format_type_be(c->rtype));
		fmgr_info_cxt(proc, &c->orig, flinfo->fn_mcxt);
		flinfo->fn_extra = c;
	}
	return c;
}

Datum
elliva_btcmp(PG_FUNCTION_ARGS)
{
	CmpCache   *c = cmp_cache(fcinfo);
	MemoryContext cxt = get_cmp_cxt();
	MemoryContext old;
	Datum		a,
				b;
	int32		result;

	int			sa,
				sb;

	MemoryContextReset(cxt);
	old = MemoryContextSwitchTo(cxt);
	a = open_value_cached(c->ltype, PG_GETARG_DATUM(0), -1, &sa);
	b = open_value_cached(c->rtype, PG_GETARG_DATUM(1), sa, &sb);
	result = DatumGetInt32(FunctionCall2Coll(&c->orig, PG_GET_COLLATION(), a, b));
	MemoryContextSwitchTo(old);
	MemoryContextReset(cxt);
	PG_RETURN_INT32(result);
}

/* ------------------------------------------------------------------------
 * Operator wrapper for scan keys: decrypt both arguments, call the operator
 * ------------------------------------------------------------------------
 */
typedef struct OpWrap
{
	Oid			ltype;
	Oid			rtype;
	FmgrInfo	orig;
} OpWrap;

static Datum
ebt_opwrap(PG_FUNCTION_ARGS)
{
	OpWrap	   *w = (OpWrap *) fcinfo->flinfo->fn_extra;
	MemoryContext cxt = get_cmp_cxt();
	MemoryContext old;
	Datum		a,
				b;
	bool		result;

	int			sa,
				sb;

	MemoryContextReset(cxt);
	old = MemoryContextSwitchTo(cxt);
	a = open_value_cached(w->ltype, PG_GETARG_DATUM(0), -1, &sa);
	b = open_value_cached(w->rtype, PG_GETARG_DATUM(1), sa, &sb);
	result = DatumGetBool(FunctionCall2Coll(&w->orig, PG_GET_COLLATION(), a, b));
	MemoryContextSwitchTo(old);
	MemoryContextReset(cxt);
	PG_RETURN_BOOL(result);
}

/* ------------------------------------------------------------------------
 * Per-scan state
 * ------------------------------------------------------------------------
 */
typedef struct EbtScanState
{
	IndexScanDesc scan;			/* hash key */
	MemoryContext cxt;
	int			nkeys_orig;
	int			nkeys_kept;
} EbtScanState;

static HTAB *scan_states = NULL;
static bool xact_cb_registered = false;

static void
scan_states_xact_cb(XactEvent event, void *arg)
{
	if (scan_states != NULL &&
		(event == XACT_EVENT_COMMIT || event == XACT_EVENT_ABORT ||
		 event == XACT_EVENT_PARALLEL_COMMIT || event == XACT_EVENT_PARALLEL_ABORT ||
		 event == XACT_EVENT_PREPARE))
	{
		hash_destroy(scan_states);
		scan_states = NULL;
	}
}

static EbtScanState *
scan_state(IndexScanDesc scan, bool create)
{
	EbtScanState  *st;
	bool		found;

	if (scan_states == NULL)
	{
		HASHCTL		ctl;

		if (!create)
			elog(ERROR, "elliva_btree: unknown scan");
		ctl.keysize = sizeof(IndexScanDesc);
		ctl.entrysize = sizeof(EbtScanState);
		ctl.hcxt = TopMemoryContext;
		scan_states = hash_create("elliva_btree scans", 16, &ctl,
								  HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
		if (!xact_cb_registered)
		{
			RegisterXactCallback(scan_states_xact_cb, NULL);
			xact_cb_registered = true;
		}
	}
	st = hash_search(scan_states, &scan, create ? HASH_ENTER : HASH_FIND, &found);
	if (!create && !found)
		elog(ERROR, "elliva_btree: unknown scan");
	return st;
}

/* ------------------------------------------------------------------------
 * Index AM callbacks
 * ------------------------------------------------------------------------
 */
static bool
ebt_validate(Oid opclassoid)
{
	return true;
}


/*
 * nbtree reports a duplicate key with the stored (encrypted) values; replace
 * the detail with the plain key.
 */
static bool
bt_insert_plainmsg(Relation index, Datum *enc, Datum *plain, bool *isnull,
				   ItemPointer heap_tid, Relation heap, IndexUniqueCheck checkUnique,
				   bool indexUnchanged, IndexInfo *indexInfo)
{
	MemoryContext oldcxt = CurrentMemoryContext;
	bool		result = false;

	PG_TRY();
	{
		result = bt_routine.aminsert(index, enc, isnull, heap_tid, heap, checkUnique,
									 indexUnchanged, indexInfo);
	}
	PG_CATCH();
	{
		ErrorData  *ed;
		Datum		vals[INDEX_MAX_KEYS];
		char	   *desc;
		int			nkeys = IndexRelationGetNumberOfKeyAttributes(index);

		MemoryContextSwitchTo(oldcxt);
		ed = CopyErrorData();
		if (ed->sqlerrcode != ERRCODE_UNIQUE_VIOLATION)
			PG_RE_THROW();
		FlushErrorState();
		for (int i = 0; i < nkeys; i++)
			vals[i] = isnull[i] ? (Datum) 0 :
				(plain ? plain[i] : open_value(index->rd_opcintype[i], enc[i]));
		desc = BuildIndexValueDescription(index, vals, isnull);
		ereport(ERROR,
				(errcode(ERRCODE_UNIQUE_VIOLATION),
				 errmsg("%s", ed->message),
				 desc ? errdetail("Key %s already exists.", desc) : 0,
				 errtableconstraint(heap, RelationGetRelationName(index))));
	}
	PG_END_TRY();
	return result;
}

/*
 * Build by inserting every row (nbtree's sorted build needs sort support,
 * which PostgreSQL 16 and 17 offer only for the btree access method itself).
 * The heap scan (elliva_heap) passes keys that are already encrypted.
 */
/*
 * Encrypting the new key and decrypting the keys it is compared with
 * allocate memory on every insert. Do that in a context of our own that is
 * emptied after each (outermost) insert, so a statement that inserts
 * millions of rows does not accumulate it in the executor's memory.
 */
static MemoryContext insert_cxt = NULL;
static int	insert_depth = 0;

static MemoryContext
insert_cxt_enter(void)
{
	if (insert_cxt == NULL)
		insert_cxt = AllocSetContextCreate(TopMemoryContext, "elliva_btree insert",
										   ALLOCSET_DEFAULT_SIZES);
	insert_depth++;
	return MemoryContextSwitchTo(insert_cxt);
}

static void
insert_cxt_leave(MemoryContext old)
{
	MemoryContextSwitchTo(old);
	if (--insert_depth == 0)
		MemoryContextReset(insert_cxt);
}

typedef struct EbtBuildState
{
	Relation	heap;
	IndexInfo  *indexInfo;
	double		indtuples;
} EbtBuildState;

static void
ebt_build_callback(Relation index, ItemPointer tid, Datum *values, bool *isnull,
				   bool tupleIsAlive, void *state)
{
	EbtBuildState *bs = (EbtBuildState *) state;
	MemoryContext old = insert_cxt_enter();

	PG_TRY();
	{
		bt_insert_plainmsg(index, values, NULL, isnull, tid, bs->heap,
						   (bs->indexInfo->ii_Unique && tupleIsAlive) ? UNIQUE_CHECK_YES : UNIQUE_CHECK_NO,
						   false, bs->indexInfo);
	}
	PG_FINALLY();
	{
		insert_cxt_leave(old);
	}
	PG_END_TRY();
	bs->indtuples += 1;
}

static void
ebt_write_metapage(Relation index)
{
	Buffer		buf;
	Page		page;

	buf = ExtendBufferedRel(BMR_REL(index), MAIN_FORKNUM, NULL, EB_LOCK_FIRST);
	if (BufferGetBlockNumber(buf) != BTREE_METAPAGE)
		elog(ERROR, "elliva_btree: index \"%s\" is not empty", RelationGetRelationName(index));
	page = BufferGetPage(buf);
	START_CRIT_SECTION();
	_bt_initmetapage(page, P_NONE, 0, false);
	MarkBufferDirty(buf);
	if (RelationNeedsWAL(index))
		log_newpage_buffer(buf, true);
	END_CRIT_SECTION();
	UnlockReleaseBuffer(buf);
}

static IndexBuildResult *
ebt_build(Relation heap, Relation index, IndexInfo *indexInfo)
{
	EbtBuildState bs;
	IndexBuildResult *result;
	double		reltuples;

	if (!elliva_heap_rel_is_encrypted(heap))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("elliva_btree indexes can only be created on elliva_heap tables"),
				 errhint("Use a btree index on table \"%s\".", RelationGetRelationName(heap))));

	ebt_write_metapage(index);
	bs.heap = heap;
	bs.indexInfo = indexInfo;
	bs.indtuples = 0;
	reltuples = table_index_build_scan(heap, index, indexInfo, true, true,
									   ebt_build_callback, &bs, NULL);
	result = palloc(sizeof(IndexBuildResult));
	result->heap_tuples = reltuples;
	result->index_tuples = bs.indtuples;
	return result;
}

static bool
ebt_insert(Relation index, Datum *values, bool *isnull, ItemPointer heap_tid,
		   Relation heap, IndexUniqueCheck checkUnique, bool indexUnchanged,
		   IndexInfo *indexInfo)
{
	Datum		enc[INDEX_MAX_KEYS];
	int			natts = IndexRelationGetNumberOfAttributes(index);
	MemoryContext old = insert_cxt_enter();
	volatile bool result = false;

	PG_TRY();
	{
		memcpy(enc, values, sizeof(Datum) * natts);
		elliva_btree_encrypt_keys(index, enc, isnull);
		result = bt_insert_plainmsg(index, enc, values, isnull, heap_tid, heap, checkUnique,
									indexUnchanged, indexInfo);
	}
	PG_FINALLY();
	{
		insert_cxt_leave(old);
	}
	PG_END_TRY();
	return result;
}

static IndexScanDesc
ebt_beginscan(Relation index, int nkeys, int norderbys)
{
	IndexScanDesc scan = bt_routine.ambeginscan(index, nkeys, norderbys);
	EbtScanState  *st = scan_state(scan, true);

	st->scan = scan;
	st->cxt = AllocSetContextCreate(CurrentMemoryContext, "elliva_btree scan keys",
									ALLOCSET_SMALL_SIZES);
	st->nkeys_orig = nkeys;
	st->nkeys_kept = 0;
	return scan;
}

static void
ebt_endscan(IndexScanDesc scan)
{
	EbtScanState  *st = scan_state(scan, false);
	MemoryContext cxt = st->cxt;

	hash_search(scan_states, &scan, HASH_REMOVE, NULL);
	bt_routine.amendscan(scan);
	MemoryContextDelete(cxt);
}

static void
emit_key(Relation index, ScanKey in, ScanKey out)
{
	*out = *in;
	if (in->sk_flags & (SK_ISNULL | SK_SEARCHNULL | SK_SEARCHNOTNULL))
		return;					/* no argument to compare */
	{
		Oid			ltype = index->rd_opcintype[in->sk_attno - 1];
		Oid			rtype = OidIsValid(in->sk_subtype) ? in->sk_subtype : ltype;
		OpWrap	   *w = palloc0(sizeof(OpWrap));

		w->ltype = ltype;
		w->rtype = rtype;
		fmgr_info_copy(&w->orig, &in->sk_func, CurrentMemoryContext);
		out->sk_func.fn_addr = ebt_opwrap;
		out->sk_func.fn_extra = w;
		out->sk_func.fn_mcxt = CurrentMemoryContext;
		out->sk_argument = PointerGetDatum(seal_value(rtype, in->sk_argument));
	}
}

/*
 * Choose the keys nbtree may use: per column one "=" (or IS NULL), or one
 * lower and one upper bound; stop after the first column without "=".
 * Everything else is left to the recheck on the heap row.
 */
static int
choose_keys(Relation index, ScanKey keys, int nkeys, ScanKey out)
{
	int			natts = IndexRelationGetNumberOfKeyAttributes(index);
	int			n = 0;

	for (int a = 1; a <= natts; a++)
	{
		ScanKey		eq = NULL,
					lo = NULL,
					hi = NULL,
					isnull = NULL,
					notnull = NULL,
					nullarg = NULL;
		bool		any = false;

		for (int i = 0; i < nkeys; i++)
		{
			ScanKey		k = &keys[i];

			if (k->sk_attno != a)
				continue;
			any = true;
			if (k->sk_flags & (SK_ROW_HEADER | SK_SEARCHARRAY | SK_ORDER_BY))
				continue;
			if (k->sk_flags & SK_SEARCHNULL)
			{
				isnull = k;
				continue;
			}
			if (k->sk_flags & SK_SEARCHNOTNULL)
			{
				notnull = k;
				continue;
			}
			if (k->sk_flags & SK_ISNULL)
			{
				nullarg = k;	/* comparison with NULL: never true */
				continue;
			}
			switch (k->sk_strategy)
			{
				case BTEqualStrategyNumber:
					if (!eq)
						eq = k;
					break;
				case BTLessStrategyNumber:
				case BTLessEqualStrategyNumber:
					if (!hi)
						hi = k;
					break;
				case BTGreaterStrategyNumber:
				case BTGreaterEqualStrategyNumber:
					if (!lo)
						lo = k;
					break;
				default:
					break;
			}
		}
		if (!any)
			break;
		if (nullarg)
		{
			emit_key(index, nullarg, &out[n++]);
			break;
		}
		if (isnull)
		{
			emit_key(index, isnull, &out[n++]);
			continue;
		}
		if (eq)
		{
			emit_key(index, eq, &out[n++]);
			continue;
		}
		if (lo)
			emit_key(index, lo, &out[n++]);
		if (hi)
			emit_key(index, hi, &out[n++]);
		if (!lo && !hi && notnull)
			emit_key(index, notnull, &out[n++]);
		break;
	}
	return n;
}

static void
ebt_rescan(IndexScanDesc scan, ScanKey keys, int nkeys, ScanKey orderbys, int norderbys)
{
	EbtScanState  *st = scan_state(scan, false);
	ScanKey		out = NULL;

	if (keys != NULL && nkeys > 0)
	{
		MemoryContext old;

		MemoryContextReset(st->cxt);
		old = MemoryContextSwitchTo(st->cxt);
		out = palloc(sizeof(ScanKeyData) * nkeys);
		st->nkeys_kept = choose_keys(scan->indexRelation, keys, nkeys, out);
		MemoryContextSwitchTo(old);
	}
	else if (keys != NULL)
		st->nkeys_kept = 0;

	scan->numberOfKeys = st->nkeys_kept;
	bt_routine.amrescan(scan, out, st->nkeys_kept, orderbys, norderbys);
	scan->numberOfKeys = st->nkeys_orig;
}

static bool
ebt_gettuple(IndexScanDesc scan, ScanDirection dir)
{
	EbtScanState  *st = scan_state(scan, false);
	bool		found;

	scan->numberOfKeys = st->nkeys_kept;
	found = bt_routine.amgettuple(scan, dir);
	scan->numberOfKeys = st->nkeys_orig;
	scan->xs_recheck = true;
	return found;
}

static int64
ebt_getbitmap(IndexScanDesc scan, TIDBitmap *tbm)
{
	EbtScanState  *st = scan_state(scan, false);
	int64		ntids = 0;

	scan->numberOfKeys = st->nkeys_kept;
	while (bt_routine.amgettuple(scan, ForwardScanDirection))
	{
		CHECK_FOR_INTERRUPTS();
		tbm_add_tuples(tbm, &scan->xs_heaptid, 1, true);
		ntids++;
	}
	scan->numberOfKeys = st->nkeys_orig;
	return ntids;
}

Datum
elliva_btree_handler(PG_FUNCTION_ARGS)
{
	IndexAmRoutine *r;

	load_bt();
	r = makeNode(IndexAmRoutine);
	*r = bt_routine;

	r->amstorage = true;		/* keys are stored as bytea */
	r->amcanreturn = NULL;		/* no index-only scans: keys are ciphertext */
	r->amsearcharray = false;	/* executor handles = ANY */
	r->amcaninclude = false;
	r->amcanparallel = false;
#if PG_VERSION_NUM >= 170000
	r->amcanbuildparallel = false;
#endif
	r->amestimateparallelscan = NULL;
	r->aminitparallelscan = NULL;
	r->amparallelrescan = NULL;
	r->amadjustmembers = NULL;
	r->amvalidate = ebt_validate;
	r->ambuild = ebt_build;
	r->aminsert = ebt_insert;
	r->ambeginscan = ebt_beginscan;
	r->amrescan = ebt_rescan;
	r->amgettuple = ebt_gettuple;
	r->amgetbitmap = ebt_getbitmap;
	r->amendscan = ebt_endscan;

	PG_RETURN_POINTER(r);
}
