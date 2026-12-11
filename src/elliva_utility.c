/*-------------------------------------------------------------------------
 *
 * elliva_utility.c
 *	  DDL rules for elliva_heap tables.
 *
 *	  - PRIMARY KEY and UNIQUE constraints of elliva_heap tables get
 *	    elliva_btree indexes; CREATE INDEX ... USING btree on an elliva_heap
 *	    table becomes elliva_btree.
 *	  - Index types that would store plain values (GIN, GiST, BRIN, SP-GiST)
 *	    are refused on elliva_heap tables unless
 *	    elliva_tde.allow_plaintext_indexes is on. Hash indexes store only
 *	    hash codes and are allowed.
 *	  - CREATE INDEX CONCURRENTLY and INCLUDE columns are refused.
 *	  - ALTER TABLE ... SET ACCESS METHOD to or from elliva_heap is refused
 *	    when indexes would have to change type; elliva_tde_heap_encrypt_table()
 *	    and elliva_tde_heap_decrypt_table() convert the indexes as well.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/htup_details.h"
#include "access/table.h"
#include "access/tableam.h"
#include "catalog/namespace.h"
#include "commands/extension.h"
#include "catalog/pg_am.h"
#include "catalog/pg_class.h"
#include "catalog/toasting.h"
#include "miscadmin.h"
#include "utils/acl.h"
#include "access/xact.h"
#include "storage/lmgr.h"
#include "nodes/parsenodes.h"
#include "tcop/utility.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/rel.h"
#include "utils/syscache.h"

#include "elliva_am.h"

bool		elliva_allow_plaintext_indexes = false;
bool		elliva_encrypt_all_tables = false;
char	   *elliva_default_key_provider = NULL;
char	   *elliva_default_key_name = NULL;
static bool elliva_heap_statistics = false;

static ProcessUtility_hook_type prev_ProcessUtility = NULL;

static Oid
rel_am(Oid relid)
{
	HeapTuple	tp;
	Oid			am = InvalidOid;

	tp = SearchSysCache1(RELOID, ObjectIdGetDatum(relid));
	if (HeapTupleIsValid(tp))
	{
		am = ((Form_pg_class) GETSTRUCT(tp))->relam;
		ReleaseSysCache(tp);
	}
	return am;
}

static bool
is_elliva_heap_rel(Oid relid)
{
	Oid			am = elliva_heap_am_oid(true);

	return OidIsValid(relid) && OidIsValid(am) && rel_am(relid) == am;
}

static void
fix_constraint(Constraint *c, const char *table)
{
	if (c->contype == CONSTR_PRIMARY || c->contype == CONSTR_UNIQUE)
	{
		if (c->access_method == NULL || strcmp(c->access_method, "btree") == 0)
			c->access_method = pstrdup("elliva_btree");
		if (c->including != NIL)
			ereport(ERROR,
					(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
					 errmsg("INCLUDE columns are not supported on elliva_heap table \"%s\"", table)));
	}
	else if (c->contype == CONSTR_EXCLUSION && !elliva_allow_plaintext_indexes)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("exclusion constraints are not supported on elliva_heap table \"%s\"", table),
				 errdetail("Their index would store plain values."),
				 errhint("Set elliva_tde.allow_plaintext_indexes = on to allow it.")));
}

static void
fix_column(ColumnDef *col, const char *table)
{
	ListCell   *lc;

	foreach(lc, col->constraints)
		if (IsA(lfirst(lc), Constraint))
			fix_constraint((Constraint *) lfirst(lc), table);
}

static void
check_index_am(const char *am, const char *table)
{
	if (strcmp(am, "elliva_btree") == 0 || strcmp(am, "hash") == 0)
		return;
	if (!elliva_allow_plaintext_indexes)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("%s indexes are not supported on elliva_heap table \"%s\"", am, table),
				 errdetail("A %s index would store plain values.", am),
				 errhint("Use a btree (stored as elliva_btree) or hash index, or set elliva_tde.allow_plaintext_indexes = on.")));
}

/* indexes of relid whose access method is not elliva_btree/hash (or not btree/hash) */
static void
check_indexes_for_am_change(Oid relid, bool to_elliva)
{
	Relation	rel = table_open(relid, AccessShareLock);
	List	   *indexes = RelationGetIndexList(rel);
	ListCell   *lc;
	Oid			ebt = elliva_btree_am_oid(false);

	foreach(lc, indexes)
	{
		Oid			idx = lfirst_oid(lc);
		Oid			am = rel_am(idx);
		bool		ok;

		if (to_elliva)
			ok = am == ebt || am == HASH_AM_OID ||
				(elliva_allow_plaintext_indexes && am != BTREE_AM_OID);
		else
			ok = am != ebt;
		if (!ok)
			ereport(ERROR,
					(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
					 errmsg("index \"%s\" of table \"%s\" must change type first",
							get_rel_name(idx), RelationGetRelationName(rel)),
					 errhint(to_elliva ?
							 "Use SELECT elliva_tde_heap_encrypt_table('%s'), which converts the indexes too." :
							 "Use SELECT elliva_tde_heap_decrypt_table('%s'), which converts the indexes too.",
							 RelationGetRelationName(rel))));
	}
	table_close(rel, NoLock);
}

static void
rewrite_stmt(Node *parsetree)
{
	switch (nodeTag(parsetree))
	{
		case T_CreateStmt:
			{
				CreateStmt *stmt = (CreateStmt *) parsetree;
				const char *am = stmt->accessMethod ? stmt->accessMethod : default_table_access_method;
				ListCell   *lc;

				if (am == NULL || strcmp(am, "elliva_heap") != 0)
					break;
				foreach(lc, stmt->tableElts)
				{
					Node	   *n = lfirst(lc);

					if (IsA(n, ColumnDef))
						fix_column((ColumnDef *) n, stmt->relation->relname);
					else if (IsA(n, Constraint))
						fix_constraint((Constraint *) n, stmt->relation->relname);
				}
				foreach(lc, stmt->constraints)
					fix_constraint((Constraint *) lfirst(lc), stmt->relation->relname);
				break;
			}
		case T_IndexStmt:
			{
				IndexStmt  *stmt = (IndexStmt *) parsetree;
				Oid			relid;

				if (stmt->relation == NULL)
					break;
				relid = RangeVarGetRelid(stmt->relation, NoLock, true);
				if (!is_elliva_heap_rel(relid))
					break;
				if (stmt->accessMethod == NULL || strcmp(stmt->accessMethod, "btree") == 0)
					stmt->accessMethod = pstrdup("elliva_btree");
				check_index_am(stmt->accessMethod, stmt->relation->relname);
				if (stmt->concurrent)
					ereport(ERROR,
							(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
							 errmsg("CREATE INDEX CONCURRENTLY is not supported on elliva_heap table \"%s\"",
									stmt->relation->relname)));
				if (stmt->indexIncludingParams != NIL && strcmp(stmt->accessMethod, "elliva_btree") == 0)
					ereport(ERROR,
							(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
							 errmsg("INCLUDE columns are not supported on elliva_heap table \"%s\"",
									stmt->relation->relname),
							 errdetail("Included columns would be stored as plain values.")));
				break;
			}
		case T_AlterTableStmt:
			{
				AlterTableStmt *stmt = (AlterTableStmt *) parsetree;
				Oid			relid;
				bool		is_elliva;
				ListCell   *lc;

				if (stmt->relation == NULL)
					break;
				relid = RangeVarGetRelid(stmt->relation, NoLock, true);
				if (!OidIsValid(relid))
					break;
				is_elliva = is_elliva_heap_rel(relid);
				foreach(lc, stmt->cmds)
				{
					AlterTableCmd *cmd = lfirst(lc);

					if (cmd->subtype == AT_SetAccessMethod)
					{
						bool		to_elliva = cmd->name != NULL && strcmp(cmd->name, "elliva_heap") == 0;

						if (to_elliva && !is_elliva)
							check_indexes_for_am_change(relid, true);
						else if (!to_elliva && is_elliva)
							check_indexes_for_am_change(relid, false);
					}
					else if (is_elliva && cmd->subtype == AT_AddConstraint &&
							 cmd->def && IsA(cmd->def, Constraint))
						fix_constraint((Constraint *) cmd->def, stmt->relation->relname);
					else if (is_elliva && cmd->subtype == AT_AddColumn &&
							 cmd->def && IsA(cmd->def, ColumnDef))
						fix_column((ColumnDef *) cmd->def, stmt->relation->relname);
				}
				break;
			}
		default:
			break;
	}
}


/*
 * elliva_tde.encrypt_all_tables: every new table and materialized view is
 * elliva_heap, whatever default_table_access_method or USING says.
 */
static void
require_elliva_am(const char *what)
{
	if (!OidIsValid(elliva_heap_am_oid(true)))
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("elliva_tde.encrypt_all_tables is on, but this database has no elliva_heap access method"),
				 errdetail("Cannot create %s unencrypted.", what),
				 errhint("Run CREATE EXTENSION elliva_tde in this database (and in template1 for new databases).")));
}

static const char *
enforce_am(const char *am, const char *what)
{
	require_elliva_am(what);
	if (am != NULL && strcmp(am, "elliva_heap") != 0)
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("%s must use elliva_heap: elliva_tde.encrypt_all_tables is on", what),
				 errdetail("USING %s would store the data unencrypted.", am)));
	return "elliva_heap";
}


/*
 * pg_repack builds its copy in schema "repack" (table_<oid>) and then swaps
 * only the data files. With elliva_heap on either side that leaves a table
 * whose catalog and files disagree, so refuse it.
 */
static void
refuse_pg_repack(RangeVar *rv)
{
	Oid			srcoid;

	if (rv == NULL || rv->schemaname == NULL || strcmp(rv->schemaname, "repack") != 0 ||
		strncmp(rv->relname, "table_", 6) != 0)
		return;
	srcoid = (Oid) strtoul(rv->relname + 6, NULL, 10);
	if (elliva_encrypt_all_tables || is_elliva_heap_rel(srcoid))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("pg_repack cannot be used with elliva_tde encrypted tables"),
				 errdetail("pg_repack swaps data files without the table access method; the result would be unreadable."),
				 errhint("Use VACUUM FULL, or CALL elliva_tde_encrypt_table_online() to convert a table online.")));
}

static void
enforce_stmt(Node *parsetree)
{
	if (IsA(parsetree, CreateTableAsStmt) && ((CreateTableAsStmt *) parsetree)->into)
		refuse_pg_repack(((CreateTableAsStmt *) parsetree)->into->rel);
	else if (IsA(parsetree, CreateStmt))
		refuse_pg_repack(((CreateStmt *) parsetree)->relation);
	if (!elliva_encrypt_all_tables || creating_extension)
		return;
	switch (nodeTag(parsetree))
	{
		case T_CreateStmt:
			{
				CreateStmt *stmt = (CreateStmt *) parsetree;

				/* a partitioned table has no storage; its partitions are checked */
				if (stmt->partspec != NULL)
					break;
				stmt->accessMethod = pstrdup(enforce_am(stmt->accessMethod, "tables"));
				break;
			}
		case T_CreateTableAsStmt:
			{
				CreateTableAsStmt *stmt = (CreateTableAsStmt *) parsetree;

				if (stmt->into == NULL)
					break;
#if PG_VERSION_NUM >= 140000
				if (stmt->objtype != OBJECT_TABLE && stmt->objtype != OBJECT_MATVIEW)
					break;
#endif
				stmt->into->accessMethod = pstrdup(enforce_am(stmt->into->accessMethod,
															  "tables and materialized views"));
				break;
			}
		case T_AlterTableStmt:
			{
				AlterTableStmt *stmt = (AlterTableStmt *) parsetree;
				ListCell   *lc;

				foreach(lc, stmt->cmds)
				{
					AlterTableCmd *cmd = lfirst(lc);

					if (cmd->subtype == AT_SetAccessMethod)
						(void) enforce_am(cmd->name ? cmd->name : "the default access method", "tables");
				}
				break;
			}
		default:
			break;
	}
}

/*
 * ALTER TABLE ... SET ACCESS METHOD elliva_heap on a table that has no TOAST
 * table (only short columns, e.g. int + varchar(20)) leaves the encrypted table
 * without one: the rewrite copies the old table's TOAST state, and elliva_heap
 * rows (ciphertext) need TOAST. The next ALTER TABLE with a weaker lock (SET
 * STATISTICS from our event trigger) then fails with "AccessExclusiveLock
 * required to add toast table". So, before such an ALTER TABLE (or any ALTER
 * TABLE on an elliva_heap table without TOAST), create the TOAST table under
 * AccessExclusiveLock.
 */
static bool
alter_makes_elliva_heap(AlterTableStmt *stmt)
{
	ListCell   *lc;

	foreach(lc, stmt->cmds)
	{
		AlterTableCmd *cmd = lfirst_node(AlterTableCmd, lc);

		if (cmd->subtype == AT_SetAccessMethod)
		{
			const char *am = cmd->name ? cmd->name : default_table_access_method;

			if (am && strcmp(am, "elliva_heap") == 0)
				return true;
		}
	}
	return false;
}

static void
ensure_toast_before_alter(AlterTableStmt *stmt)
{
	Oid			relid;
	Oid			ehoid = elliva_heap_am_oid(true);
	HeapTuple	tup;
	Form_pg_class form;
	bool		need;

	if (!OidIsValid(ehoid) || stmt->relation == NULL ||
		(stmt->objtype != OBJECT_TABLE && stmt->objtype != OBJECT_MATVIEW))
		return;
	relid = RangeVarGetRelid(stmt->relation, NoLock, true);
	if (!OidIsValid(relid))
		return;
	tup = SearchSysCache1(RELOID, ObjectIdGetDatum(relid));
	if (!HeapTupleIsValid(tup))
		return;
	form = (Form_pg_class) GETSTRUCT(tup);
	need = (form->relkind == RELKIND_RELATION || form->relkind == RELKIND_MATVIEW) &&
		!OidIsValid(form->reltoastrelid) &&
		(form->relam == ehoid || alter_makes_elliva_heap(stmt));
	ReleaseSysCache(tup);
	if (!need)
		return;
	/* permission checks happen in ALTER TABLE itself; only owners get that far */
	if (!object_ownercheck(RelationRelationId, relid, GetUserId()))
		return;
	LockRelationOid(relid, AccessExclusiveLock);
	NewHeapCreateToastTable(relid, (Datum) 0, AccessExclusiveLock, InvalidOid);
	CommandCounterIncrement();
}

static void
elliva_ProcessUtility(PlannedStmt *pstmt, const char *queryString, bool readOnlyTree,
					  ProcessUtilityContext context, ParamListInfo params,
					  QueryEnvironment *queryEnv, DestReceiver *dest, QueryCompletion *qc)
{
	NodeTag		tag = nodeTag(pstmt->utilityStmt);

	if (tag == T_CreateStmt || tag == T_IndexStmt || tag == T_AlterTableStmt ||
		tag == T_CreateTableAsStmt)
	{
		bool		have_am = OidIsValid(elliva_heap_am_oid(true));

		if (have_am || elliva_encrypt_all_tables)
		{
			if (readOnlyTree)
			{
				pstmt = copyObject(pstmt);
				readOnlyTree = false;
			}
			enforce_stmt(pstmt->utilityStmt);
			if (have_am)
				rewrite_stmt(pstmt->utilityStmt);
			if (have_am && tag == T_AlterTableStmt)
				ensure_toast_before_alter((AlterTableStmt *) pstmt->utilityStmt);
		}
	}

	if (prev_ProcessUtility)
		prev_ProcessUtility(pstmt, queryString, readOnlyTree, context, params,
							queryEnv, dest, qc);
	else
		standard_ProcessUtility(pstmt, queryString, readOnlyTree, context, params,
								queryEnv, dest, qc);
}

void
elliva_am_init(void)
{
	DefineCustomBoolVariable("elliva_tde.allow_plaintext_indexes",
							 "Allow index types that store plain values (GIN, GiST, BRIN, SP-GiST) on elliva_heap tables.",
							 NULL, &elliva_allow_plaintext_indexes, false, PGC_SUSET, 0,
							 NULL, NULL, NULL);
	DefineCustomBoolVariable("elliva_tde.heap_statistics",
							 "Keep planner statistics (sample values) for columns of new elliva_heap tables.",
							 "Statistics store sample values unencrypted in pg_statistic. When off, columns of new elliva_heap tables get STATISTICS 0.",
							 &elliva_heap_statistics, false, PGC_SUSET, 0,
							 NULL, NULL, NULL);
	DefineCustomBoolVariable("elliva_tde.encrypt_all_tables",
							 "Create every new table and materialized view as elliva_heap.",
							 "USING other table access methods and ALTER TABLE ... SET ACCESS METHOD to them are refused.",
							 &elliva_encrypt_all_tables, false, PGC_SUSET, 0,
							 NULL, NULL, NULL);
	DefineCustomStringVariable("elliva_tde.default_key_provider",
							   "Key provider for databases that have no principal key yet.",
							   NULL, &elliva_default_key_provider, "", PGC_SIGHUP, 0,
							   NULL, NULL, NULL);
	DefineCustomStringVariable("elliva_tde.default_key_name",
							   "Principal key name for databases that have none yet (%d = database name, %o = database OID).",
							   "The key is created in the provider if it does not exist.",
							   &elliva_default_key_name, "", PGC_SIGHUP, 0,
							   NULL, NULL, NULL);
	prev_ProcessUtility = ProcessUtility_hook;
	ProcessUtility_hook = elliva_ProcessUtility;
}
