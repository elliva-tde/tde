/*-------------------------------------------------------------------------
 *
 * elliva_convert.c
 *	  Online conversion support: swap a finished encrypted copy into place.
 *
 *	  elliva_tde_swap_relation(orig, shadow, orig_indexes, shadow_indexes)
 *	  exchanges the storage of orig and shadow (data files, access method,
 *	  TOAST table ownership, size statistics, frozen XIDs) and of each index
 *	  pair (data files, access method). The table keeps its OID, name,
 *	  constraints, foreign keys, triggers, grants, views and sequences; only
 *	  its storage changes. The caller holds ACCESS EXCLUSIVE locks and drops
 *	  the shadow table (now holding the old storage) in the same transaction.
 *
 *	  Modeled on swap_relation_files() in src/backend/commands/cluster.c.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/htup_details.h"
#include "access/relation.h"
#include "access/xact.h"
#include "access/table.h"
#include "access/toast_compression.h"
#include "catalog/catalog.h"
#include "catalog/dependency.h"
#include "catalog/indexing.h"
#include "catalog/namespace.h"
#include "catalog/pg_am.h"
#include "catalog/pg_class.h"
#include "catalog/pg_depend.h"
#include "commands/tablecmds.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "storage/lmgr.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/inval.h"
#include "utils/lsyscache.h"
#include "utils/rel.h"
#include "utils/relcache.h"
#include "utils/syscache.h"

#include "elliva_am.h"

PG_FUNCTION_INFO_V1(elliva_tde_swap_relation);

static void
fix_toast_owner(Oid owner, Oid toast)
{
	ObjectAddress base,
				toastobj;
	long		count;

	count = deleteDependencyRecordsFor(RelationRelationId, toast, false);
	if (count != 1)
		elog(ERROR, "expected one dependency record for TOAST table %u, found %ld", toast, count);
	base.classId = RelationRelationId;
	base.objectId = owner;
	base.objectSubId = 0;
	toastobj.classId = RelationRelationId;
	toastobj.objectId = toast;
	toastobj.objectSubId = 0;
	recordDependencyOn(&toastobj, &base, DEPENDENCY_INTERNAL);
}

/* TOAST tables are named pg_toast_<owner OID>; keep that after the swap */
static void
rename_toast(Oid toast, Oid owner, bool temporary)
{
	char		name[NAMEDATALEN];
	Oid			toastidx;
	Relation	trel;

	if (!OidIsValid(toast))
		return;
	snprintf(name, sizeof(name), temporary ? "pg_toast_%u_elliva_swap" : "pg_toast_%u", owner);
	RenameRelationInternal(toast, name, true, false);
	trel = table_open(toast, AccessExclusiveLock);
	toastidx = RelationGetIndexList(trel) != NIL ? linitial_oid(RelationGetIndexList(trel)) : InvalidOid;
	table_close(trel, NoLock);
	if (OidIsValid(toastidx))
	{
		snprintf(name, sizeof(name), temporary ? "pg_toast_%u_elliva_swap_index" : "pg_toast_%u_index", owner);
		RenameRelationInternal(toastidx, name, true, true);
	}
	CommandCounterIncrement();
}

static void
swap_pair(Relation relRelation, Oid r1, Oid r2, bool is_index)
{
	HeapTuple	tup1,
				tup2;
	Form_pg_class f1,
				f2;
	Oid			am1,
				am2;
	Oid			tmp;
	char		ctmp;
	int32		itmp;
	float4		ftmp;
	TransactionId xtmp;
	CatalogIndexState indstate;
	Relation	rel1;

	tup1 = SearchSysCacheCopy1(RELOID, ObjectIdGetDatum(r1));
	tup2 = SearchSysCacheCopy1(RELOID, ObjectIdGetDatum(r2));
	if (!HeapTupleIsValid(tup1) || !HeapTupleIsValid(tup2))
		elog(ERROR, "cache lookup failed for relation %u or %u", r1, r2);
	f1 = (Form_pg_class) GETSTRUCT(tup1);
	f2 = (Form_pg_class) GETSTRUCT(tup2);

	if (!RelFileNumberIsValid(f1->relfilenode) || !RelFileNumberIsValid(f2->relfilenode))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("cannot swap mapped relations")));
	if (f1->relpersistence != f2->relpersistence)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("\"%s\" and \"%s\" differ in persistence",
						NameStr(f1->relname), NameStr(f2->relname))));

	am1 = f1->relam;
	am2 = f2->relam;

	tmp = f1->relfilenode;
	f1->relfilenode = f2->relfilenode;
	f2->relfilenode = tmp;
	tmp = f1->reltablespace;
	f1->reltablespace = f2->reltablespace;
	f2->reltablespace = tmp;
	f1->relam = am2;
	f2->relam = am1;
	ctmp = f1->relpersistence;
	f1->relpersistence = f2->relpersistence;
	f2->relpersistence = ctmp;
	if (!is_index)
	{
		tmp = f1->reltoastrelid;
		f1->reltoastrelid = f2->reltoastrelid;
		f2->reltoastrelid = tmp;
		xtmp = f1->relfrozenxid;
		f1->relfrozenxid = f2->relfrozenxid;
		f2->relfrozenxid = xtmp;
		xtmp = f1->relminmxid;
		f1->relminmxid = f2->relminmxid;
		f2->relminmxid = xtmp;
	}
	itmp = f1->relpages;
	f1->relpages = f2->relpages;
	f2->relpages = itmp;
	ftmp = f1->reltuples;
	f1->reltuples = f2->reltuples;
	f2->reltuples = ftmp;
	itmp = f1->relallvisible;
	f1->relallvisible = f2->relallvisible;
	f2->relallvisible = itmp;
#if PG_VERSION_NUM >= 180000
	itmp = f1->relallfrozen;
	f1->relallfrozen = f2->relallfrozen;
	f2->relallfrozen = itmp;
#endif

	indstate = CatalogOpenIndexes(relRelation);
	CatalogTupleUpdateWithInfo(relRelation, &tup1->t_self, tup1, indstate);
	CatalogTupleUpdateWithInfo(relRelation, &tup2->t_self, tup2, indstate);
	CatalogCloseIndexes(indstate);

	/* r1 now uses storage created in this or an earlier transaction */
	rel1 = relation_open(r1, NoLock);
	RelationAssumeNewRelfilelocator(rel1);
	relation_close(rel1, NoLock);

	if (am1 != am2)
	{
		if (changeDependencyFor(RelationRelationId, r1, AccessMethodRelationId, am1, am2) != 1 ||
			changeDependencyFor(RelationRelationId, r2, AccessMethodRelationId, am2, am1) != 1)
		{
			/* index access-method dependencies are not recorded; tables' are */
			if (!is_index)
				elog(ERROR, "could not change access method dependency of relation %u", r1);
		}
	}

	if (!is_index && (f1->reltoastrelid || f2->reltoastrelid))
	{
		/* toast tables now belong to the other relation */
		if (f1->reltoastrelid)
			fix_toast_owner(r1, f1->reltoastrelid);
		if (f2->reltoastrelid)
			fix_toast_owner(r2, f2->reltoastrelid);
		CommandCounterIncrement();
		rename_toast(f1->reltoastrelid, r1, true);
		rename_toast(f2->reltoastrelid, r2, false);
		rename_toast(f1->reltoastrelid, r1, false);
	}

	heap_freetuple(tup1);
	heap_freetuple(tup2);
}

Datum
elliva_tde_swap_relation(PG_FUNCTION_ARGS)
{
	Oid			orig = PG_GETARG_OID(0);
	Oid			shadow = PG_GETARG_OID(1);
	ArrayType  *oidx = PG_GETARG_ARRAYTYPE_P(2);
	ArrayType  *sidx = PG_GETARG_ARRAYTYPE_P(3);
	Datum	   *oi,
			   *si;
	int			no,
				ns;
	Relation	relRelation;
	Relation	r1,
				r2;

	if (!superuser())
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("only superusers can swap relation storage")));

	deconstruct_array(oidx, REGCLASSOID, sizeof(Oid), true, TYPALIGN_INT, &oi, NULL, &no);
	deconstruct_array(sidx, REGCLASSOID, sizeof(Oid), true, TYPALIGN_INT, &si, NULL, &ns);
	if (no != ns)
		elog(ERROR, "index lists differ in length");

	/* both tables and all their indexes: ACCESS EXCLUSIVE */
	r1 = table_open(orig, AccessExclusiveLock);
	r2 = table_open(shadow, AccessExclusiveLock);
	if (r1->rd_rel->relkind != RELKIND_RELATION && r1->rd_rel->relkind != RELKIND_MATVIEW)
		elog(ERROR, "\"%s\" is not a table", RelationGetRelationName(r1));
	if (RelationGetDescr(r1)->natts != RelationGetDescr(r2)->natts)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("\"%s\" changed during the conversion (column count)",
						RelationGetRelationName(r1))));
	for (int i = 0; i < RelationGetDescr(r1)->natts; i++)
	{
		Form_pg_attribute a = TupleDescAttr(RelationGetDescr(r1), i);
		Form_pg_attribute b = TupleDescAttr(RelationGetDescr(r2), i);

		if (a->attlen != b->attlen || a->attalign != b->attalign ||
			a->attbyval != b->attbyval || (!a->attisdropped && a->atttypid != b->atttypid))
			ereport(ERROR,
					(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
					 errmsg("\"%s\" changed during the conversion (column %d)",
							RelationGetRelationName(r1), i + 1)));
	}
	if (r1->rd_rel->reltoastrelid)
		LockRelationOid(r1->rd_rel->reltoastrelid, AccessExclusiveLock);
	if (r2->rd_rel->reltoastrelid)
		LockRelationOid(r2->rd_rel->reltoastrelid, AccessExclusiveLock);
	for (int i = 0; i < no; i++)
	{
		LockRelationOid(DatumGetObjectId(oi[i]), AccessExclusiveLock);
		LockRelationOid(DatumGetObjectId(si[i]), AccessExclusiveLock);
	}
	table_close(r1, NoLock);
	table_close(r2, NoLock);

	relRelation = table_open(RelationRelationId, RowExclusiveLock);
	swap_pair(relRelation, orig, shadow, false);
	for (int i = 0; i < no; i++)
		swap_pair(relRelation, DatumGetObjectId(oi[i]), DatumGetObjectId(si[i]), true);
	table_close(relRelation, RowExclusiveLock);

	CacheInvalidateRelcacheByRelid(orig);
	CacheInvalidateRelcacheByRelid(shadow);
	CommandCounterIncrement();
	PG_RETURN_VOID();
}
