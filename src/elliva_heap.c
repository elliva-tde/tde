/*-------------------------------------------------------------------------
 *
 * elliva_heap.c
 *	  elliva_heap: an encrypted table access method for community PostgreSQL.
 *
 *	  Rows are stored by the standard heap code, but each stored row has a
 *	  single bytea attribute holding the AES-256-GCM encryption of the whole
 *	  plain row (its heap tuple data, pglz-compressed when large). Every
 *	  column of every type is therefore ciphertext in the table file, TOAST,
 *	  WAL and backups. Rows are decrypted when they are read into a slot.
 *
 *	  Visibility, locking, vacuum, HOT pruning, free space and the visibility
 *	  map are the heap's own: only the tuple contents differ. While the heap
 *	  code writes a row (insert, update, delete, toast), the relation's tuple
 *	  descriptor is temporarily replaced by the one-column storage descriptor,
 *	  so toasting and logging see the stored form.
 *
 *	  Stored row:   elliva_row bytea  =  seal("elliva_tde/heap/v1",
 *	                    flag(1) [rawlen(4)] | heap tuple header + data)
 *
 *	  Updates are never HOT on tables with indexes (each update inserts new
 *	  index entries) and always take the key-update lock level.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/detoast.h"
#include "access/heapam.h"
#include "access/heaptoast.h"
#include "access/htup_details.h"
#include "access/nbtree.h"
#include "access/relscan.h"
#include "access/table.h"
#include "access/genam.h"
#include "funcapi.h"
#include "access/tableam.h"
#include "access/xact.h"
#include "catalog/catalog.h"
#include "catalog/index.h"
#include "catalog/pg_am.h"
#include "catalog/pg_type.h"
#include "commands/defrem.h"
#include "commands/progress.h"
#include "common/pg_lzcompress.h"
#include "executor/executor.h"
#include "executor/tuptable.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "storage/bufmgr.h"
#include "storage/lmgr.h"
#include "storage/procarray.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"

#include "elliva_am.h"

PG_FUNCTION_INFO_V1(elliva_heap_handler);

#define ROW_PLAIN		0
#define ROW_PGLZ		1
#define ROW_COMPRESS_MIN 256

static const char heap_label[] = "elliva_tde/heap/v1";

static TableAmRoutine elliva_heap_routine;
static const TableAmRoutine *heap_rt = NULL;

/* storage descriptor for slots (not reference counted) */
static TupleDesc storage_desc_slot = NULL;

/* storage descriptor swapped into the relcache entry (never freed) */
static TupleDesc storage_desc_rel = NULL;

/*
 * Raw mode: our scans return stored rows unchanged and slots are buffer heap
 * tuple slots with the storage descriptor (used to copy stored rows as they
 * are, for VACUUM FULL).
 */
static bool raw_mode = false;

/* in raw mode: re-encrypt each stored row with the current data key */
static bool raw_reencrypt = false;
static MemoryContext reencrypt_cxt = NULL;

static void eh_init(void);

/* ------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------
 */
Oid
elliva_heap_am_oid(bool missing_ok)
{
	return get_am_oid("elliva_heap", missing_ok);
}

bool
elliva_heap_rel_is_encrypted(Relation rel)
{
	eh_init();
	return rel->rd_tableam == &elliva_heap_routine;
}

static TupleDesc
make_storage_desc(void)
{
	TupleDesc	d = CreateTemplateTupleDesc(1);

	TupleDescInitEntry(d, (AttrNumber) 1, "elliva_row", BYTEAOID, -1, 0);
	TupleDescAttr(d, 0)->attstorage = TYPSTORAGE_EXTERNAL;
	return d;
}

/* Encrypt the row in slot into a stored (one-attribute) heap tuple. */
static HeapTuple
row_encrypt(Relation rel, TupleTableSlot *slot)
{
	TupleDesc	desc = RelationGetDescr(rel);
	int			natts = desc->natts;
	Datum	   *values;
	bool	   *isnull;
	bool	   *freeit;
	HeapTuple	plain;
	char	   *buf;
	size_t		buflen;
	bytea	   *cipher;
	Datum		d;
	bool		n = false;
	HeapTuple	stored;

	slot_getallattrs(slot);
	if (slot->tts_tupleDescriptor->natts != natts)
		elog(ERROR, "elliva_heap: slot has %d attributes, relation \"%s\" has %d",
			 slot->tts_tupleDescriptor->natts, RelationGetRelationName(rel), natts);

	values = palloc(sizeof(Datum) * Max(natts, 1));
	isnull = palloc(sizeof(bool) * Max(natts, 1));
	freeit = palloc0(sizeof(bool) * Max(natts, 1));
	for (int i = 0; i < natts; i++)
	{
		values[i] = slot->tts_values[i];
		isnull[i] = slot->tts_isnull[i];
		if (!isnull[i] && TupleDescAttr(desc, i)->attlen == -1)
		{
			struct varlena *v = (struct varlena *) DatumGetPointer(values[i]);

			/* the row must be self-contained: fetch out-of-line values */
			if (VARATT_IS_EXTERNAL(v))
			{
				values[i] = PointerGetDatum(detoast_external_attr(v));
				freeit[i] = true;
			}
		}
	}
	plain = heap_form_tuple(desc, values, isnull);

	if (plain->t_len >= ROW_COMPRESS_MIN)
	{
		int32		clen;

		buf = palloc(1 + 4 + PGLZ_MAX_OUTPUT(plain->t_len));
		clen = pglz_compress((char *) plain->t_data, (int32) plain->t_len,
							 buf + 5, PGLZ_strategy_default);
		if (clen >= 0)
		{
			uint32		rawlen = plain->t_len;

			buf[0] = ROW_PGLZ;
			memcpy(buf + 1, &rawlen, 4);
			buflen = 5 + clen;
		}
		else
		{
			buf[0] = ROW_PLAIN;
			memcpy(buf + 1, plain->t_data, plain->t_len);
			buflen = 1 + plain->t_len;
		}
	}
	else
	{
		buf = palloc(1 + plain->t_len);
		buf[0] = ROW_PLAIN;
		memcpy(buf + 1, plain->t_data, plain->t_len);
		buflen = 1 + plain->t_len;
	}

	cipher = elliva_seal(heap_label, NULL, 0, buf, buflen);
	d = PointerGetDatum(cipher);
	stored = heap_form_tuple(storage_desc_slot, &d, &n);

	explicit_bzero(buf, buflen);
	pfree(buf);
	explicit_bzero(plain->t_data, plain->t_len);
	heap_freetuple(plain);
	pfree(cipher);
	for (int i = 0; i < natts; i++)
		if (freeit[i])
			pfree(DatumGetPointer(values[i]));
	pfree(values);
	pfree(isnull);
	pfree(freeit);
	return stored;
}

/* Decrypt a stored row and put the plain row into slot. */
static void
row_decrypt_into(Relation rel, HeapTuple stup, TupleTableSlot *slot)
{
	bool		isnull;
	Datum		d;
	bytea	   *b;
	char	   *buf;
	size_t		len;
	char	   *data;
	size_t		dlen;
	char	   *dec = NULL;
	HeapTuple	t;
	HeapTupleHeader h;
	HeapTupleHeader s = stup->t_data;
	MemoryContext old;

	d = heap_getattr(stup, 1, storage_desc_slot, &isnull);
	if (isnull)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("elliva_heap: stored row in \"%s\" at (%u,%u) is empty",
						RelationGetRelationName(rel),
						ItemPointerGetBlockNumber(&stup->t_self),
						ItemPointerGetOffsetNumber(&stup->t_self))));
	b = (bytea *) PG_DETOAST_DATUM(d);
	buf = elliva_open(heap_label, NULL, 0, b, &len);
	if ((Pointer) b != DatumGetPointer(d))
		pfree(b);

	if (len >= 1 && buf[0] == ROW_PLAIN)
	{
		data = buf + 1;
		dlen = len - 1;
	}
	else if (len >= 5 && buf[0] == ROW_PGLZ)
	{
		uint32		rawlen;

		memcpy(&rawlen, buf + 1, 4);
		if (rawlen > MaxAllocSize)
			elog(ERROR, "elliva_heap: invalid row length");
		dec = palloc(rawlen);
		if (pglz_decompress(buf + 5, (int32) (len - 5), dec, (int32) rawlen, true) != (int32) rawlen)
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("elliva_heap: compressed row in \"%s\" is corrupt",
							RelationGetRelationName(rel))));
		data = dec;
		dlen = rawlen;
	}
	else
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("elliva_heap: unknown row format in \"%s\"",
						RelationGetRelationName(rel))));

	if (dlen < SizeofHeapTupleHeader ||
		((HeapTupleHeader) data)->t_hoff > dlen)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("elliva_heap: decrypted row in \"%s\" is malformed",
						RelationGetRelationName(rel))));

	old = MemoryContextSwitchTo(slot->tts_mcxt);
	t = (HeapTuple) palloc(HEAPTUPLESIZE + dlen);
	MemoryContextSwitchTo(old);
	t->t_data = (HeapTupleHeader) ((char *) t + HEAPTUPLESIZE);
	memcpy(t->t_data, data, dlen);
	t->t_len = (uint32) dlen;
	t->t_self = stup->t_self;
	t->t_tableOid = RelationGetRelid(rel);

	/* transaction status comes from the stored row */
	h = t->t_data;
	h->t_choice = s->t_choice;
	h->t_ctid = s->t_ctid;
	h->t_infomask = (h->t_infomask & ~HEAP_XACT_MASK) | (s->t_infomask & HEAP_XACT_MASK);
	h->t_infomask2 = (h->t_infomask2 & ~HEAP2_XACT_MASK) | (s->t_infomask2 & HEAP2_XACT_MASK);

	explicit_bzero(buf, len);
	pfree(buf);
	if (dec)
	{
		explicit_bzero(dec, dlen);
		pfree(dec);
	}

	ExecForceStoreHeapTuple(t, slot, true);
	slot->tts_tableOid = RelationGetRelid(rel);
	slot->tts_tid = stup->t_self;
}


/*
 * Re-encrypt a stored row with the current data-key generation, keeping its
 * header (transaction status, update chain). Used by VACUUM FULL when
 * elliva_tde.reencrypt_all is on.
 */
static HeapTuple
row_reencrypt(Relation rel, HeapTuple stup)
{
	bool		isnull;
	Datum		d;
	bytea	   *b;
	char	   *buf;
	size_t		len;
	bytea	   *cipher;
	bool		n = false;
	HeapTuple	nt;
	HeapTupleHeader h;
	HeapTupleHeader s = stup->t_data;

	d = heap_getattr(stup, 1, storage_desc_slot, &isnull);
	if (isnull)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("elliva_heap: stored row in \"%s\" is empty", RelationGetRelationName(rel))));
	b = (bytea *) PG_DETOAST_DATUM(d);
	buf = elliva_open(heap_label, NULL, 0, b, &len);
	cipher = elliva_seal(heap_label, NULL, 0, buf, len);
	explicit_bzero(buf, len);
	pfree(buf);
	d = PointerGetDatum(cipher);
	nt = heap_form_tuple(storage_desc_slot, &d, &n);
	h = nt->t_data;
	h->t_choice = s->t_choice;
	h->t_ctid = s->t_ctid;
	h->t_infomask = (h->t_infomask & ~HEAP_XACT_MASK) | (s->t_infomask & HEAP_XACT_MASK);
	h->t_infomask2 = (h->t_infomask2 & ~HEAP2_XACT_MASK) | (s->t_infomask2 & HEAP2_XACT_MASK);
	nt->t_self = stup->t_self;
	nt->t_tableOid = stup->t_tableOid;
	return nt;
}

static void
raw_decrypt_into(Relation rel, TupleTableSlot *raw, TupleTableSlot *slot)
{
	HeapTuple	stup = ExecFetchSlotHeapTuple(raw, false, NULL);

	row_decrypt_into(rel, stup, slot);
	ExecClearTuple(raw);
}

/* ------------------------------------------------------------------------
 * Storage descriptor swap around heap writes
 * ------------------------------------------------------------------------
 */
typedef struct SwapState
{
	Relation	rel;
	TupleDesc	saved_att;
	bool		bitmaps;
	bool		attrsvalid;
	Bitmapset  *keyattr,
			   *pkattr,
			   *idattr,
			   *hotattr,
			   *sumattr;
} SwapState;

static void
swap_in(Relation rel, SwapState *st, bool bitmaps)
{
	st->rel = rel;
	st->saved_att = rel->rd_att;
	st->bitmaps = bitmaps;
	if (bitmaps)
	{
		/*
		 * The stored row is one attribute that changes on every update, so
		 * tell the heap that every indexed column is attribute 1: updates of
		 * tables with indexes are never HOT and always count as key updates.
		 */
		Bitmapset  *one = NULL;

		if (rel->rd_rel->relhasindex)
			one = bms_make_singleton(1 - FirstLowInvalidHeapAttributeNumber);
		st->attrsvalid = rel->rd_attrsvalid;
		st->keyattr = rel->rd_keyattr;
		st->pkattr = rel->rd_pkattr;
		st->idattr = rel->rd_idattr;
		st->hotattr = rel->rd_hotblockingattr;
		st->sumattr = rel->rd_summarizedattr;
		rel->rd_keyattr = bms_copy(one);
		rel->rd_pkattr = bms_copy(one);
		rel->rd_idattr = bms_copy(one);
		rel->rd_hotblockingattr = bms_copy(one);
		rel->rd_summarizedattr = NULL;
		rel->rd_attrsvalid = true;
		bms_free(one);
	}
	rel->rd_att = storage_desc_rel;
}

static void
swap_out(SwapState *st)
{
	Relation	rel = st->rel;

	/* relcache entry rebuilt meanwhile: it has fresh fields already */
	if (rel->rd_att != storage_desc_rel)
		return;
	rel->rd_att = st->saved_att;
	if (st->bitmaps)
	{
		bms_free(rel->rd_keyattr);
		bms_free(rel->rd_pkattr);
		bms_free(rel->rd_idattr);
		bms_free(rel->rd_hotblockingattr);
		rel->rd_keyattr = st->keyattr;
		rel->rd_pkattr = st->pkattr;
		rel->rd_idattr = st->idattr;
		rel->rd_hotblockingattr = st->hotattr;
		rel->rd_summarizedattr = st->sumattr;
		rel->rd_attrsvalid = st->attrsvalid;
	}
}

#define WITH_STORAGE_DESC(rel, bitmaps, stmt) \
	do { \
		SwapState	swst_; \
		swap_in((rel), &swst_, (bitmaps)); \
		PG_TRY(); \
		{ \
			stmt; \
		} \
		PG_FINALLY(); \
		{ \
			swap_out(&swst_); \
		} \
		PG_END_TRY(); \
	} while (0)

/* ------------------------------------------------------------------------
 * Slots
 * ------------------------------------------------------------------------
 */
static const TupleTableSlotOps *
eh_slot_callbacks(Relation rel)
{
	if (raw_mode)
		return &TTSOpsBufferHeapTuple;
	return &TTSOpsHeapTuple;
}

static TupleTableSlot *
make_raw_slot(bool buffer)
{
	return MakeSingleTupleTableSlot(storage_desc_slot,
									buffer ? &TTSOpsBufferHeapTuple : &TTSOpsHeapTuple);
}

/* ------------------------------------------------------------------------
 * Sequential, TID-range, sample, bitmap and analyze scans
 * ------------------------------------------------------------------------
 */
typedef struct EllivaScanDescData
{
	TableScanDescData base;		/* must be first */
	TableScanDesc inner;		/* the heap's scan */
	TupleTableSlot *raw;		/* stored rows from the heap */
} EllivaScanDescData;

typedef EllivaScanDescData *EllivaScanDesc;

static inline TableScanDesc
inner_scan(TableScanDesc sscan)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;

#if PG_VERSION_NUM >= 180000
	/* the executor sets the bitmap iterator in the scan it knows */
	if (sscan->rs_flags & SO_TYPE_BITMAPSCAN)
		s->inner->st = sscan->st;
#endif
	return s->inner;
}

static TableScanDesc
eh_scan_begin(Relation rel, Snapshot snapshot, int nkeys,
			  struct ScanKeyData *key, ParallelTableScanDesc pscan, uint32 flags)
{
	EllivaScanDesc s;
	TableScanDesc inner;

	if (nkeys > 0)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("elliva_heap does not support scan keys")));
	inner = heap_rt->scan_begin(rel, snapshot, nkeys, key, pscan, flags);
	s = palloc0(sizeof(EllivaScanDescData));
	memcpy(&s->base, inner, sizeof(TableScanDescData));
	s->inner = inner;
	s->raw = make_raw_slot(true);
	return &s->base;
}

static void
eh_scan_end(TableScanDesc sscan)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;
	TableScanDesc inner = inner_scan(sscan);

	ExecDropSingleTupleTableSlot(s->raw);
	heap_rt->scan_end(inner);
	pfree(s);
}

static void
eh_scan_rescan(TableScanDesc sscan, struct ScanKeyData *key, bool set_params,
			   bool allow_strat, bool allow_sync, bool allow_pagemode)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;
	TableScanDesc inner = inner_scan(sscan);

	ExecClearTuple(s->raw);
	heap_rt->scan_rescan(inner, key, set_params, allow_strat, allow_sync, allow_pagemode);
	sscan->rs_flags = inner->rs_flags;
}

static bool
eh_scan_getnextslot(TableScanDesc sscan, ScanDirection direction, TupleTableSlot *slot)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;

	if (raw_mode && !raw_reencrypt)
		return heap_rt->scan_getnextslot(s->inner, direction, slot);
	if (raw_mode)
	{
		HeapTuple	nt;
		MemoryContext old;

		if (!heap_rt->scan_getnextslot(s->inner, direction, s->raw))
		{
			ExecClearTuple(slot);
			return false;
		}
		/* the previous row is no longer referenced by the caller */
		ExecClearTuple(slot);
		MemoryContextReset(reencrypt_cxt);
		old = MemoryContextSwitchTo(reencrypt_cxt);
		nt = row_reencrypt(sscan->rs_rd, ExecFetchSlotHeapTuple(s->raw, false, NULL));
		MemoryContextSwitchTo(old);
		ExecStoreBufferHeapTuple(nt, slot, ((BufferHeapTupleTableSlot *) s->raw)->buffer);
		ExecClearTuple(s->raw);
		return true;
	}
	if (!heap_rt->scan_getnextslot(s->inner, direction, s->raw))
	{
		ExecClearTuple(slot);
		return false;
	}
	raw_decrypt_into(sscan->rs_rd, s->raw, slot);
	return true;
}

static void
eh_scan_set_tidrange(TableScanDesc sscan, ItemPointer mintid, ItemPointer maxtid)
{
	heap_rt->scan_set_tidrange(inner_scan(sscan), mintid, maxtid);
}

static bool
eh_scan_getnextslot_tidrange(TableScanDesc sscan, ScanDirection direction,
							 TupleTableSlot *slot)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;

	if (!heap_rt->scan_getnextslot_tidrange(s->inner, direction, s->raw))
	{
		ExecClearTuple(slot);
		return false;
	}
	raw_decrypt_into(sscan->rs_rd, s->raw, slot);
	return true;
}

static bool
eh_tuple_tid_valid(TableScanDesc sscan, ItemPointer tid)
{
	return heap_rt->tuple_tid_valid(inner_scan(sscan), tid);
}

static void
eh_tuple_get_latest_tid(TableScanDesc sscan, ItemPointer tid)
{
	heap_rt->tuple_get_latest_tid(inner_scan(sscan), tid);
}

#if PG_VERSION_NUM >= 170000
static bool
eh_scan_analyze_next_block(TableScanDesc sscan, ReadStream *stream)
{
	return heap_rt->scan_analyze_next_block(inner_scan(sscan), stream);
}
#else
static bool
eh_scan_analyze_next_block(TableScanDesc sscan, BlockNumber blockno,
						   BufferAccessStrategy bstrategy)
{
	return heap_rt->scan_analyze_next_block(inner_scan(sscan), blockno, bstrategy);
}
#endif

static bool
eh_scan_analyze_next_tuple(TableScanDesc sscan, TransactionId OldestXmin,
						   double *liverows, double *deadrows, TupleTableSlot *slot)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;

	if (!heap_rt->scan_analyze_next_tuple(s->inner, OldestXmin, liverows, deadrows, s->raw))
	{
		ExecClearTuple(slot);
		return false;
	}
	raw_decrypt_into(sscan->rs_rd, s->raw, slot);
	return true;
}

#if PG_VERSION_NUM >= 180000
static bool
eh_scan_bitmap_next_tuple(TableScanDesc sscan, TupleTableSlot *slot, bool *recheck,
						  uint64 *lossy_pages, uint64 *exact_pages)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;
	TableScanDesc inner = inner_scan(sscan);
	bool		found;

	found = heap_rt->scan_bitmap_next_tuple(inner, s->raw, recheck, lossy_pages, exact_pages);
	sscan->st = inner->st;
	if (!found)
	{
		ExecClearTuple(slot);
		return false;
	}
	raw_decrypt_into(sscan->rs_rd, s->raw, slot);
	return true;
}
#else
static bool
eh_scan_bitmap_next_block(TableScanDesc sscan, struct TBMIterateResult *tbmres)
{
	return heap_rt->scan_bitmap_next_block(inner_scan(sscan), tbmres);
}

static bool
eh_scan_bitmap_next_tuple(TableScanDesc sscan, struct TBMIterateResult *tbmres,
						  TupleTableSlot *slot)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;

	if (!heap_rt->scan_bitmap_next_tuple(s->inner, tbmres, s->raw))
	{
		ExecClearTuple(slot);
		return false;
	}
	raw_decrypt_into(sscan->rs_rd, s->raw, slot);
	return true;
}
#endif

static bool
eh_scan_sample_next_block(TableScanDesc sscan, struct SampleScanState *scanstate)
{
	return heap_rt->scan_sample_next_block(inner_scan(sscan), scanstate);
}

static bool
eh_scan_sample_next_tuple(TableScanDesc sscan, struct SampleScanState *scanstate,
						  TupleTableSlot *slot)
{
	EllivaScanDesc s = (EllivaScanDesc) sscan;

	if (!heap_rt->scan_sample_next_tuple(s->inner, scanstate, s->raw))
	{
		ExecClearTuple(slot);
		return false;
	}
	raw_decrypt_into(sscan->rs_rd, s->raw, slot);
	return true;
}

/* ------------------------------------------------------------------------
 * Index fetches and single-row access
 * ------------------------------------------------------------------------
 */
typedef struct EllivaIndexFetch
{
	IndexFetchTableData base;	/* must be first */
	IndexFetchTableData *inner;
	TupleTableSlot *raw;
} EllivaIndexFetch;

static IndexFetchTableData *
eh_index_fetch_begin(Relation rel)
{
	EllivaIndexFetch *f = palloc0(sizeof(EllivaIndexFetch));

	f->base.rel = rel;
	f->inner = heap_rt->index_fetch_begin(rel);
	f->raw = make_raw_slot(true);
	return &f->base;
}

static void
eh_index_fetch_reset(IndexFetchTableData *scan)
{
	EllivaIndexFetch *f = (EllivaIndexFetch *) scan;

	ExecClearTuple(f->raw);
	heap_rt->index_fetch_reset(f->inner);
}

static void
eh_index_fetch_end(IndexFetchTableData *scan)
{
	EllivaIndexFetch *f = (EllivaIndexFetch *) scan;

	ExecDropSingleTupleTableSlot(f->raw);
	heap_rt->index_fetch_end(f->inner);
	pfree(f);
}

static bool
eh_index_fetch_tuple(IndexFetchTableData *scan, ItemPointer tid, Snapshot snapshot,
					 TupleTableSlot *slot, bool *call_again, bool *all_dead)
{
	EllivaIndexFetch *f = (EllivaIndexFetch *) scan;

	if (!heap_rt->index_fetch_tuple(f->inner, tid, snapshot, f->raw, call_again, all_dead))
		return false;
	raw_decrypt_into(scan->rel, f->raw, slot);
	return true;
}

static bool
eh_tuple_fetch_row_version(Relation rel, ItemPointer tid, Snapshot snapshot,
						   TupleTableSlot *slot)
{
	TupleTableSlot *raw = make_raw_slot(true);
	bool		found;

	found = heap_rt->tuple_fetch_row_version(rel, tid, snapshot, raw);
	if (found)
		raw_decrypt_into(rel, raw, slot);
	ExecDropSingleTupleTableSlot(raw);
	return found;
}

static bool
eh_tuple_satisfies_snapshot(Relation rel, TupleTableSlot *slot, Snapshot snapshot)
{
	HeapTupleData tuple;
	Buffer		buffer;
	bool		visible;

	tuple.t_self = slot->tts_tid;
	visible = heap_fetch(rel, snapshot, &tuple, &buffer, false);
	if (BufferIsValid(buffer))
		ReleaseBuffer(buffer);
	return visible;
}

static TM_Result
eh_tuple_lock(Relation rel, ItemPointer tid, Snapshot snapshot, TupleTableSlot *slot,
			  CommandId cid, LockTupleMode mode, LockWaitPolicy wait_policy,
			  uint8 flags, TM_FailureData *tmfd)
{
	TupleTableSlot *raw = make_raw_slot(true);
	TM_Result	result;

	result = heap_rt->tuple_lock(rel, tid, snapshot, raw, cid, mode, wait_policy, flags, tmfd);
	if (!TTS_EMPTY(raw))
		raw_decrypt_into(rel, raw, slot);
	else
		ExecClearTuple(slot);
	ExecDropSingleTupleTableSlot(raw);
	return result;
}

/* ------------------------------------------------------------------------
 * Writes
 * ------------------------------------------------------------------------
 */
static void
eh_tuple_insert(Relation rel, TupleTableSlot *slot, CommandId cid, int options,
				struct BulkInsertStateData *bistate)
{
	HeapTuple	stup = row_encrypt(rel, slot);

	stup->t_tableOid = RelationGetRelid(rel);
	WITH_STORAGE_DESC(rel, false, heap_insert(rel, stup, cid, options, bistate));
	slot->tts_tableOid = RelationGetRelid(rel);
	ItemPointerCopy(&stup->t_self, &slot->tts_tid);
	heap_freetuple(stup);
}

static void
eh_tuple_insert_speculative(Relation rel, TupleTableSlot *slot, CommandId cid,
							int options, struct BulkInsertStateData *bistate,
							uint32 specToken)
{
	HeapTuple	stup = row_encrypt(rel, slot);

	stup->t_tableOid = RelationGetRelid(rel);
	HeapTupleHeaderSetSpeculativeToken(stup->t_data, specToken);
	WITH_STORAGE_DESC(rel, false,
					  heap_insert(rel, stup, cid, options | HEAP_INSERT_SPECULATIVE, bistate));
	slot->tts_tableOid = RelationGetRelid(rel);
	ItemPointerCopy(&stup->t_self, &slot->tts_tid);
	heap_freetuple(stup);
}

static void
eh_tuple_complete_speculative(Relation rel, TupleTableSlot *slot, uint32 specToken,
							  bool succeeded)
{
	WITH_STORAGE_DESC(rel, false,
					  heap_rt->tuple_complete_speculative(rel, slot, specToken, succeeded));
}

static void
eh_multi_insert(Relation rel, TupleTableSlot **slots, int nslots, CommandId cid,
				int options, struct BulkInsertStateData *bistate)
{
	TupleTableSlot **raws = palloc(sizeof(TupleTableSlot *) * Max(nslots, 1));

	for (int i = 0; i < nslots; i++)
	{
		raws[i] = make_raw_slot(false);
		ExecStoreHeapTuple(row_encrypt(rel, slots[i]), raws[i], true);
	}
	WITH_STORAGE_DESC(rel, false,
					  heap_multi_insert(rel, raws, nslots, cid, options, bistate));
	for (int i = 0; i < nslots; i++)
	{
		slots[i]->tts_tableOid = RelationGetRelid(rel);
		slots[i]->tts_tid = raws[i]->tts_tid;
		ExecDropSingleTupleTableSlot(raws[i]);
	}
	pfree(raws);
}

static TM_Result
eh_tuple_delete(Relation rel, ItemPointer tid, CommandId cid, Snapshot snapshot,
				Snapshot crosscheck, bool wait, TM_FailureData *tmfd, bool changingPart)
{
	volatile TM_Result result = TM_Ok;

	WITH_STORAGE_DESC(rel, true,
					  result = heap_rt->tuple_delete(rel, tid, cid, snapshot, crosscheck,
													 wait, tmfd, changingPart));
	return result;
}

static TM_Result
eh_tuple_update(Relation rel, ItemPointer otid, TupleTableSlot *slot, CommandId cid,
				Snapshot snapshot, Snapshot crosscheck, bool wait, TM_FailureData *tmfd,
				LockTupleMode *lockmode, TU_UpdateIndexes *update_indexes)
{
	TupleTableSlot *raw = make_raw_slot(false);
	volatile TM_Result result = TM_Ok;

	ExecStoreHeapTuple(row_encrypt(rel, slot), raw, true);
	WITH_STORAGE_DESC(rel, true,
					  result = heap_rt->tuple_update(rel, otid, raw, cid, snapshot, crosscheck,
													 wait, tmfd, lockmode, update_indexes));
	slot->tts_tableOid = RelationGetRelid(rel);
	slot->tts_tid = raw->tts_tid;
	ExecDropSingleTupleTableSlot(raw);
	return result;
}

/* ------------------------------------------------------------------------
 * DDL support
 * ------------------------------------------------------------------------
 */
static bool
eh_relation_needs_toast_table(Relation rel)
{
	/* a stored row is one bytea of any length */
	return true;
}

/* TOAST chunks are pieces of the encrypted stored row: a plain heap holds them */
static Oid
eh_relation_toast_am(Relation rel)
{
	return HEAP_TABLE_AM_OID;
}

static void
eh_relation_copy_for_cluster(Relation OldTable, Relation NewTable, Relation OldIndex,
							 bool use_sort, TransactionId OldestXmin,
							 TransactionId *xid_cutoff, MultiXactId *multi_cutoff,
							 double *num_tuples, double *tups_vacuumed,
							 double *tups_recently_dead)
{
	SwapState	st_old,
				st_new;

	if (OldIndex != NULL)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("CLUSTER is not supported for elliva_heap tables"),
				 errhint("Use VACUUM FULL to rewrite the table.")));

	/* copy stored rows as they are, or re-encrypted with the current key */
	raw_reencrypt = strcmp(GetConfigOption("elliva_tde.reencrypt_all", false, false), "on") == 0;
	if (raw_reencrypt && reencrypt_cxt == NULL)
		reencrypt_cxt = AllocSetContextCreate(TopMemoryContext, "elliva_heap re-encrypt",
											  ALLOCSET_DEFAULT_SIZES);
	swap_in(OldTable, &st_old, false);
	swap_in(NewTable, &st_new, false);
	raw_mode = true;
	PG_TRY();
	{
		heap_rt->relation_copy_for_cluster(OldTable, NewTable, OldIndex, use_sort,
										   OldestXmin, xid_cutoff, multi_cutoff,
										   num_tuples, tups_vacuumed, tups_recently_dead);
	}
	PG_FINALLY();
	{
		raw_mode = false;
		raw_reencrypt = false;
		if (reencrypt_cxt)
			MemoryContextReset(reencrypt_cxt);
		swap_out(&st_new);
		swap_out(&st_old);
	}
	PG_END_TRY();
}

static void
eh_index_validate_scan(Relation table_rel, Relation index_rel, struct IndexInfo *index_info,
					   Snapshot snapshot, struct ValidateIndexState *state)
{
	ereport(ERROR,
			(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
			 errmsg("CREATE INDEX CONCURRENTLY and REINDEX CONCURRENTLY are not supported for elliva_heap tables")));
}

static BlockNumber
blocks_done(HeapScanDesc hscan)
{
	ParallelBlockTableScanDesc bpscan = NULL;
	BlockNumber startblock;

	if (hscan->rs_base.rs_parallel != NULL)
	{
		bpscan = (ParallelBlockTableScanDesc) hscan->rs_base.rs_parallel;
		startblock = bpscan->phs_startblock;
	}
	else
		startblock = hscan->rs_startblock;
	if (hscan->rs_cblock > startblock)
		return hscan->rs_cblock - startblock;
	return (bpscan != NULL ? bpscan->phs_nblocks : hscan->rs_nblocks) - startblock +
		hscan->rs_cblock;
}

/*
 * Index build: the heap's algorithm (HOT chains, concurrent inserts and
 * deletes), with each row decrypted before the index values are computed.
 * Keys of elliva_btree indexes are encrypted before they reach the index.
 */
static double
eh_index_build_range_scan(Relation heapRelation, Relation indexRelation,
						  IndexInfo *indexInfo, bool allow_sync, bool anyvisible,
						  bool progress, BlockNumber start_blockno,
						  BlockNumber numblocks, IndexBuildCallback callback,
						  void *callback_state, TableScanDesc scan)
{
	TableScanDesc inner;
	HeapScanDesc hscan;
	bool		own_scan = false;
	bool		is_system_catalog;
	bool		checking_uniqueness;
	bool		encrypt_keys;
	HeapTuple	heapTuple;
	Datum		values[INDEX_MAX_KEYS];
	bool		isnull[INDEX_MAX_KEYS];
	double		reltuples;
	ExprState  *predicate;
	TupleTableSlot *slot;
	TupleTableSlot *raw;
	EState	   *estate;
	ExprContext *econtext;
	Snapshot	snapshot;
	bool		need_unregister_snapshot = false;
	TransactionId OldestXmin;
	BlockNumber previous_blkno = InvalidBlockNumber;
	BlockNumber root_blkno = InvalidBlockNumber;
	OffsetNumber root_offsets[MaxHeapTuplesPerPage];

	is_system_catalog = IsSystemRelation(heapRelation);
	checking_uniqueness = (indexInfo->ii_Unique || indexInfo->ii_ExclusionOps != NULL);
	encrypt_keys = elliva_btree_is_ours(indexRelation);

	estate = CreateExecutorState();
	econtext = GetPerTupleExprContext(estate);
	slot = MakeSingleTupleTableSlot(RelationGetDescr(heapRelation), &TTSOpsHeapTuple);
	raw = make_raw_slot(true);
	econtext->ecxt_scantuple = slot;
	predicate = ExecPrepareQual(indexInfo->ii_Predicate, estate);

	OldestXmin = InvalidTransactionId;
	if (!IsBootstrapProcessingMode() && !indexInfo->ii_Concurrent)
		OldestXmin = GetOldestNonRemovableTransactionId(heapRelation);

	if (!scan)
	{
		uint32		flags = SO_TYPE_SEQSCAN | SO_ALLOW_STRAT | SO_ALLOW_PAGEMODE;

		if (allow_sync)
			flags |= SO_ALLOW_SYNC;
		if (!TransactionIdIsValid(OldestXmin))
		{
			snapshot = RegisterSnapshot(GetTransactionSnapshot());
			need_unregister_snapshot = true;
		}
		else
			snapshot = SnapshotAny;
		inner = heap_rt->scan_begin(heapRelation, snapshot, 0, NULL, NULL, flags);
		own_scan = true;
	}
	else
	{
		snapshot = scan->rs_snapshot;
		inner = ((EllivaScanDesc) scan)->inner;
	}
	hscan = (HeapScanDesc) inner;

	if (progress)
	{
		BlockNumber nblocks;

		if (hscan->rs_base.rs_parallel != NULL)
			nblocks = ((ParallelBlockTableScanDesc) hscan->rs_base.rs_parallel)->phs_nblocks;
		else
			nblocks = hscan->rs_nblocks;
		pgstat_progress_update_param(PROGRESS_SCAN_BLOCKS_TOTAL, nblocks);
	}

	if (!allow_sync)
		heap_setscanlimits(inner, start_blockno, numblocks);

	reltuples = 0;
	while (heap_rt->scan_getnextslot(inner, ForwardScanDirection, raw))
	{
		bool		tupleIsAlive;

		CHECK_FOR_INTERRUPTS();
		heapTuple = ExecFetchSlotHeapTuple(raw, false, NULL);

		if (progress)
		{
			BlockNumber done = blocks_done(hscan);

			if (done != previous_blkno)
			{
				pgstat_progress_update_param(PROGRESS_SCAN_BLOCKS_DONE, done);
				previous_blkno = done;
			}
		}

		if (hscan->rs_cblock != root_blkno)
		{
			Page		page = BufferGetPage(hscan->rs_cbuf);

			LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_SHARE);
			heap_get_root_tuples(page, root_offsets);
			LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_UNLOCK);
			root_blkno = hscan->rs_cblock;
		}

		if (snapshot == SnapshotAny)
		{
			bool		indexIt;
			TransactionId xwait;

	recheck:
			LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_SHARE);
			switch (HeapTupleSatisfiesVacuum(heapTuple, OldestXmin, hscan->rs_cbuf))
			{
				case HEAPTUPLE_DEAD:
					indexIt = false;
					tupleIsAlive = false;
					break;
				case HEAPTUPLE_LIVE:
					indexIt = true;
					tupleIsAlive = true;
					reltuples += 1;
					break;
				case HEAPTUPLE_RECENTLY_DEAD:
					if (HeapTupleIsHotUpdated(heapTuple))
					{
						indexIt = false;
						indexInfo->ii_BrokenHotChain = true;
					}
					else
						indexIt = true;
					tupleIsAlive = false;
					break;
				case HEAPTUPLE_INSERT_IN_PROGRESS:
					if (anyvisible)
					{
						indexIt = true;
						tupleIsAlive = true;
						reltuples += 1;
						break;
					}
					xwait = HeapTupleHeaderGetXmin(heapTuple->t_data);
					if (!TransactionIdIsCurrentTransactionId(xwait))
					{
						if (!is_system_catalog)
							elog(WARNING, "concurrent insert in progress within table \"%s\"",
								 RelationGetRelationName(heapRelation));
						if (checking_uniqueness)
						{
							LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_UNLOCK);
							XactLockTableWait(xwait, heapRelation, &heapTuple->t_self,
											  XLTW_InsertIndexUnique);
							CHECK_FOR_INTERRUPTS();
							goto recheck;
						}
					}
					else
						reltuples += 1;
					indexIt = true;
					tupleIsAlive = true;
					break;
				case HEAPTUPLE_DELETE_IN_PROGRESS:
					if (anyvisible)
					{
						indexIt = true;
						tupleIsAlive = false;
						reltuples += 1;
						break;
					}
					xwait = HeapTupleHeaderGetUpdateXid(heapTuple->t_data);
					if (!TransactionIdIsCurrentTransactionId(xwait))
					{
						if (!is_system_catalog)
							elog(WARNING, "concurrent delete in progress within table \"%s\"",
								 RelationGetRelationName(heapRelation));
						if (checking_uniqueness || HeapTupleIsHotUpdated(heapTuple))
						{
							LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_UNLOCK);
							XactLockTableWait(xwait, heapRelation, &heapTuple->t_self,
											  XLTW_InsertIndexUnique);
							CHECK_FOR_INTERRUPTS();
							goto recheck;
						}
						indexIt = true;
						reltuples += 1;
					}
					else if (HeapTupleIsHotUpdated(heapTuple))
					{
						indexIt = false;
						indexInfo->ii_BrokenHotChain = true;
					}
					else
						indexIt = true;
					tupleIsAlive = false;
					break;
				default:
					elog(ERROR, "unexpected HeapTupleSatisfiesVacuum result");
					indexIt = tupleIsAlive = false;
					break;
			}
			LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_UNLOCK);
			if (!indexIt)
				continue;
		}
		else
		{
			tupleIsAlive = true;
			reltuples += 1;
		}

		MemoryContextReset(econtext->ecxt_per_tuple_memory);
		{
			MemoryContext old = MemoryContextSwitchTo(econtext->ecxt_per_tuple_memory);

			row_decrypt_into(heapRelation, heapTuple, slot);
			MemoryContextSwitchTo(old);
		}

		if (predicate != NULL && !ExecQual(predicate, econtext))
			continue;

		FormIndexDatum(indexInfo, slot, estate, values, isnull);
		if (encrypt_keys)
		{
			MemoryContext old = MemoryContextSwitchTo(econtext->ecxt_per_tuple_memory);

			elliva_btree_encrypt_keys(indexRelation, values, isnull);
			MemoryContextSwitchTo(old);
		}

		if (HeapTupleIsHeapOnly(heapTuple))
		{
			ItemPointerData tid;
			OffsetNumber offnum = ItemPointerGetOffsetNumber(&heapTuple->t_self);

			if (root_offsets[offnum - 1] == InvalidOffsetNumber)
			{
				Page		page = BufferGetPage(hscan->rs_cbuf);

				LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_SHARE);
				heap_get_root_tuples(page, root_offsets);
				LockBuffer(hscan->rs_cbuf, BUFFER_LOCK_UNLOCK);
			}
			if (!OffsetNumberIsValid(root_offsets[offnum - 1]))
				ereport(ERROR,
						(errcode(ERRCODE_DATA_CORRUPTED),
						 errmsg_internal("failed to find parent tuple for heap-only tuple at (%u,%u) in table \"%s\"",
										 ItemPointerGetBlockNumber(&heapTuple->t_self),
										 offnum, RelationGetRelationName(heapRelation))));
			ItemPointerSet(&tid, ItemPointerGetBlockNumber(&heapTuple->t_self),
						   root_offsets[offnum - 1]);
			callback(indexRelation, &tid, values, isnull, tupleIsAlive, callback_state);
		}
		else
			callback(indexRelation, &heapTuple->t_self, values, isnull, tupleIsAlive,
					 callback_state);
	}

	if (progress)
	{
		BlockNumber nblocks;

		if (hscan->rs_base.rs_parallel != NULL)
			nblocks = ((ParallelBlockTableScanDesc) hscan->rs_base.rs_parallel)->phs_nblocks;
		else
			nblocks = hscan->rs_nblocks;
		pgstat_progress_update_param(PROGRESS_SCAN_BLOCKS_DONE, nblocks);
	}

	ExecDropSingleTupleTableSlot(raw);
	if (own_scan)
		heap_rt->scan_end(inner);
	else
		table_endscan(scan);
	if (need_unregister_snapshot)
		UnregisterSnapshot(snapshot);
	ExecDropSingleTupleTableSlot(slot);
	FreeExecutorState(estate);
	indexInfo->ii_ExpressionsState = NIL;
	indexInfo->ii_PredicateState = NULL;
	return reltuples;
}


/* ------------------------------------------------------------------------
 * elliva_tde_heap_generations(rel): data-key generations still in use by
 * the stored rows of an elliva_heap table (all row versions) and the keys
 * of its elliva_btree indexes. Reads only value headers; decrypts nothing.
 * ------------------------------------------------------------------------
 */
PG_FUNCTION_INFO_V1(elliva_tde_heap_generations);

#define MAX_GEN 65536

static void
count_blob(Datum d, int64 *counts)
{
	struct varlena *v = (struct varlena *) DatumGetPointer(d);
	struct varlena *h = detoast_attr_slice(v, 0, 3);
	const unsigned char *p = (const unsigned char *) VARDATA_ANY(h);
	int			gen = -1;

	if (VARSIZE_ANY_EXHDR(h) >= 1 && p[0] == 1)
		gen = 0;
	else if (VARSIZE_ANY_EXHDR(h) >= 3 && p[0] == 2)
		gen = ((int) p[1] << 8) | p[2];
	if (gen >= 0)
		counts[gen]++;
	pfree(h);
}

Datum
elliva_tde_heap_generations(PG_FUNCTION_ARGS)
{
	Oid			relid = PG_GETARG_OID(0);
	ReturnSetInfo *rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	Relation	rel;
	int64	   *counts;
	TableScanDesc scan;
	TupleTableSlot *raw;
	List	   *indexes;
	ListCell   *lc;

	eh_init();
	InitMaterializedSRF(fcinfo, 0);
	rel = table_open(relid, AccessShareLock);
	if (!elliva_heap_rel_is_encrypted(rel))
		ereport(ERROR,
				(errcode(ERRCODE_WRONG_OBJECT_TYPE),
				 errmsg("\"%s\" is not an elliva_heap table", RelationGetRelationName(rel))));
	counts = palloc0(sizeof(int64) * MAX_GEN);

	/* every stored row version, dead or alive */
	scan = heap_rt->scan_begin(rel, SnapshotAny, 0, NULL, NULL,
							   SO_TYPE_SEQSCAN | SO_ALLOW_PAGEMODE);
	raw = make_raw_slot(true);
	while (heap_rt->scan_getnextslot(scan, ForwardScanDirection, raw))
	{
		bool		isnull;
		Datum		d = slot_getattr(raw, 1, &isnull);

		CHECK_FOR_INTERRUPTS();
		if (!isnull)
			count_blob(d, counts);
	}
	ExecDropSingleTupleTableSlot(raw);
	heap_rt->scan_end(scan);

	/* every key on every page of the elliva_btree indexes */
	indexes = RelationGetIndexList(rel);
	foreach(lc, indexes)
	{
		Relation	idx = index_open(lfirst_oid(lc), AccessShareLock);

		if (elliva_btree_is_ours(idx))
		{
			BlockNumber nblocks = RelationGetNumberOfBlocks(idx);
			TupleDesc	itupdesc = RelationGetDescr(idx);

			for (BlockNumber blk = BTREE_METAPAGE + 1; blk < nblocks; blk++)
			{
				Buffer		buf = ReadBufferExtended(idx, MAIN_FORKNUM, blk, RBM_NORMAL, NULL);
				Page		page;
				BTPageOpaque opaque;
				OffsetNumber maxoff;

				CHECK_FOR_INTERRUPTS();
				LockBuffer(buf, BUFFER_LOCK_SHARE);
				page = BufferGetPage(buf);
				opaque = BTPageGetOpaque(page);
				if (!PageIsNew(page) && !P_ISDELETED(opaque))
				{
					maxoff = PageGetMaxOffsetNumber(page);
					for (OffsetNumber off = FirstOffsetNumber; off <= maxoff; off++)
					{
						ItemId		iid = PageGetItemId(page, off);
						IndexTuple	itup;
						int			natts;

						if (!ItemIdIsUsed(iid) || !ItemIdHasStorage(iid))
							continue;
						itup = (IndexTuple) PageGetItem(page, iid);
						natts = BTreeTupleGetNAtts(itup, idx);
						for (int a = 1; a <= natts && a <= IndexRelationGetNumberOfKeyAttributes(idx); a++)
						{
							bool		isnull;
							Datum		d = index_getattr(itup, a, itupdesc, &isnull);

							if (!isnull)
								count_blob(d, counts);
						}
					}
				}
				UnlockReleaseBuffer(buf);
			}
		}
		index_close(idx, AccessShareLock);
	}
	table_close(rel, AccessShareLock);

	for (int g = 0; g < MAX_GEN; g++)
	{
		Datum		values[2];
		bool		nulls[2] = {false, false};

		if (counts[g] == 0)
			continue;
		values[0] = Int32GetDatum(g);
		values[1] = Int64GetDatum(counts[g]);
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	pfree(counts);
	return (Datum) 0;
}

/* ------------------------------------------------------------------------
 * Handler
 * ------------------------------------------------------------------------
 */
static void
eh_init(void)
{
	MemoryContext old;

	if (heap_rt != NULL)
		return;

	old = MemoryContextSwitchTo(TopMemoryContext);
	storage_desc_slot = make_storage_desc();
	storage_desc_rel = make_storage_desc();
	storage_desc_rel->tdrefcount = PG_INT32_MAX / 2;	/* never released */
	MemoryContextSwitchTo(old);

	elliva_heap_routine = *GetHeapamTableAmRoutine();
	elliva_heap_routine.slot_callbacks = eh_slot_callbacks;
	elliva_heap_routine.scan_begin = eh_scan_begin;
	elliva_heap_routine.scan_end = eh_scan_end;
	elliva_heap_routine.scan_rescan = eh_scan_rescan;
	elliva_heap_routine.scan_getnextslot = eh_scan_getnextslot;
	elliva_heap_routine.scan_set_tidrange = eh_scan_set_tidrange;
	elliva_heap_routine.scan_getnextslot_tidrange = eh_scan_getnextslot_tidrange;
	elliva_heap_routine.index_fetch_begin = eh_index_fetch_begin;
	elliva_heap_routine.index_fetch_reset = eh_index_fetch_reset;
	elliva_heap_routine.index_fetch_end = eh_index_fetch_end;
	elliva_heap_routine.index_fetch_tuple = eh_index_fetch_tuple;
	elliva_heap_routine.tuple_fetch_row_version = eh_tuple_fetch_row_version;
	elliva_heap_routine.tuple_tid_valid = eh_tuple_tid_valid;
	elliva_heap_routine.tuple_get_latest_tid = eh_tuple_get_latest_tid;
	elliva_heap_routine.tuple_satisfies_snapshot = eh_tuple_satisfies_snapshot;
	elliva_heap_routine.tuple_insert = eh_tuple_insert;
	elliva_heap_routine.tuple_insert_speculative = eh_tuple_insert_speculative;
	elliva_heap_routine.tuple_complete_speculative = eh_tuple_complete_speculative;
	elliva_heap_routine.multi_insert = eh_multi_insert;
	elliva_heap_routine.tuple_delete = eh_tuple_delete;
	elliva_heap_routine.tuple_update = eh_tuple_update;
	elliva_heap_routine.tuple_lock = eh_tuple_lock;
	elliva_heap_routine.relation_copy_for_cluster = eh_relation_copy_for_cluster;
	elliva_heap_routine.scan_analyze_next_block = eh_scan_analyze_next_block;
	elliva_heap_routine.scan_analyze_next_tuple = eh_scan_analyze_next_tuple;
	elliva_heap_routine.index_build_range_scan = eh_index_build_range_scan;
	elliva_heap_routine.index_validate_scan = eh_index_validate_scan;
	elliva_heap_routine.relation_needs_toast_table = eh_relation_needs_toast_table;
	elliva_heap_routine.relation_toast_am = eh_relation_toast_am;
#if PG_VERSION_NUM < 180000
	elliva_heap_routine.scan_bitmap_next_block = eh_scan_bitmap_next_block;
#endif
	elliva_heap_routine.scan_bitmap_next_tuple = eh_scan_bitmap_next_tuple;
	elliva_heap_routine.scan_sample_next_block = eh_scan_sample_next_block;
	elliva_heap_routine.scan_sample_next_tuple = eh_scan_sample_next_tuple;

	heap_rt = GetHeapamTableAmRoutine();
}

Datum
elliva_heap_handler(PG_FUNCTION_ARGS)
{
	eh_init();
	PG_RETURN_POINTER(&elliva_heap_routine);
}
