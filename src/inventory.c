/*-------------------------------------------------------------------------
 *
 * inventory.c
 *	  Backup keys, and the cluster-wide key inventory.
 *
 *	  Backup keys: every encrypted backup gets its own random 256-bit data
 *	  key. It is wrapped (AES-256-GCM) with a master key from a key provider
 *	  (key file, Vault, HSM, AWS KMS, Azure Key Vault) and the wrapped form
 *	  is written into the backup file's header and into
 *	  $PGDATA/elliva_tde/backup_keys (WAL-logged, so standbys have it).
 *	  Restoring needs the header and access to the master key, through any
 *	  server running elliva_tde with the same provider.
 *
 *	  Header (one line, '|'-separated):
 *	    EBK1|backup_id|provider|master key|master fingerprint|iv|wrapped|tag
 *
 *	  backup_keys lines (tab-separated):
 *	    backup_id created_at kind label database provider key fingerprint
 *	    created_by status bytes header
 *	  status is "started" until elliva-backup.sh reports "completed" or
 *	  "failed" through elliva_tde_backup_key_finish().
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <dirent.h>

#include "access/htup_details.h"
#include "access/xlog.h"
#include "catalog/pg_database.h"
#include "commands/dbcommands.h"
#include "elliva_audit.h"
#include "elliva_crypto.h"
#include "elliva_keys.h"
#include "elliva_kms.h"
#include "elliva_tde.h"
#include "fmgr.h"
#include "funcapi.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "pgtime.h"
#include "storage/fd.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/timestamp.h"

#define BACKUP_KEYS_FILE	"backup_keys"
#define BACKUP_OPERATOR_ROLE "elliva_tde_backup_operator"
#define BK_FIELDS			12
#define BK_AAD_PREFIX		"elliva_tde/backup/v1|"

PG_FUNCTION_INFO_V1(elliva_tde_backup_key_create);
PG_FUNCTION_INFO_V1(elliva_tde_backup_key_open);
PG_FUNCTION_INFO_V1(elliva_tde_backup_keys);
PG_FUNCTION_INFO_V1(elliva_tde_principal_keys_all);
PG_FUNCTION_INFO_V1(elliva_tde_data_keys_all);

/* ------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------
 */
static void
hex_of(const unsigned char *in, size_t len, char *out)
{
	for (size_t i = 0; i < len; i++)
		sprintf(out + 2 * i, "%02x", in[i]);
	out[2 * len] = '\0';
}

static bool
unhex(const char *hex, unsigned char *out, size_t len)
{
	if (strlen(hex) != 2 * len)
		return false;
	for (size_t i = 0; i < len; i++)
	{
		unsigned int b;

		if (sscanf(hex + 2 * i, "%2x", &b) != 1)
			return false;
		out[i] = (unsigned char) b;
	}
	return true;
}

static int
split(char *line, char sep, char **fields, int max)
{
	int			n = 0;
	char	   *p = line;

	while (n < max)
	{
		char	   *s = strchr(p, sep);

		fields[n++] = p;
		if (s == NULL)
			break;
		*s = '\0';
		p = s + 1;
	}
	return n;
}

static void
clean_copy(char *dst, size_t len, const char *src)
{
	size_t		i;

	for (i = 0; i + 1 < len && src[i]; i++)
		dst[i] = (src[i] == '\t' || src[i] == '\n' || src[i] == '\r' || src[i] == '|') ? ' ' : src[i];
	dst[i] = '\0';
}

static void
utc_now(char *out, size_t len, const char *fmt)
{
	pg_time_t	secs = timestamptz_to_time_t(GetCurrentTimestamp());

	pg_strftime(out, len, fmt, pg_gmtime(&secs));
}

/*
 * Backup keys may be made and opened by superusers, backup operators and
 * security officers (a backup key cannot change or reveal a principal key).
 */
static void
require_backup_role(const char *what)
{
	Oid			op = get_role_oid(BACKUP_OPERATOR_ROLE, true);
	Oid			off = get_role_oid(ELLIVA_OFFICER_ROLE, true);
	Oid			me = GetUserId();

	if (superuser_arg(me) ||
		(OidIsValid(op) && is_member_of_role_nosuper(me, op)) ||
		(OidIsValid(off) && is_member_of_role_nosuper(me, off)))
		return;
	ereport(ERROR,
			(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
			 errmsg("permission denied to %s", what),
			 errdetail("Must be superuser or a member of %s or %s.",
					   BACKUP_OPERATOR_ROLE, ELLIVA_OFFICER_ROLE)));
}

static void
fetch_master(const char *provider, const char *key_name, unsigned char *key)
{
	EllivaProvider prov;
	bool		found;

	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	found = elliva_get_provider(provider, &prov);
	LWLockRelease(elliva_tde_lock());
	if (!found)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("key provider \"%s\" does not exist", provider)));
	if (!elliva_provider_get_key(&prov, key_name, key))
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("key \"%s\" does not exist in key provider \"%s\"", key_name, provider),
				 errhint("Create a backup master key first: SELECT elliva_tde_create_key('%s', '%s');",
						 key_name, provider)));
}

/* Lines of the backup_keys file (palloc'd copies). */
static List *
read_backup_keys(StringInfo all)
{
	char		path[MAXPGPATH];
	FILE	   *f;
	StringInfoData line;
	List	   *lines = NIL;
	int			c;

	elliva_tde_path(path, sizeof(path), BACKUP_KEYS_FILE);
	f = AllocateFile(path, "r");
	if (f == NULL)
	{
		if (errno == ENOENT)
			return NIL;
		ereport(ERROR, (errcode_for_file_access(), errmsg("could not open \"%s\": %m", path)));
	}
	initStringInfo(&line);
	while ((c = fgetc(f)) != EOF)
	{
		if (c == '\n')
		{
			if (line.len > 0)
				lines = lappend(lines, pstrdup(line.data));
			if (all)
				appendStringInfo(all, "%s\n", line.data);
			resetStringInfo(&line);
		}
		else
			appendStringInfoChar(&line, (char) c);
	}
	if (line.len > 0)
	{
		lines = lappend(lines, pstrdup(line.data));
		if (all)
			appendStringInfo(all, "%s\n", line.data);
	}
	FreeFile(f);
	return lines;
}

bool
elliva_backup_keys_use_provider(const char *provider)
{
	List	   *lines = read_backup_keys(NULL);
	ListCell   *lc;

	foreach(lc, lines)
	{
		char	   *f[BK_FIELDS];

		if (split((char *) lfirst(lc), '\t', f, BK_FIELDS) == BK_FIELDS &&
			strcmp(f[5], provider) == 0)
			return true;
	}
	return false;
}

/* ------------------------------------------------------------------------
 * elliva_tde_backup_key_create(kind, label, provider, key_name)
 *   -> (backup_id, data_key, header)
 * ------------------------------------------------------------------------
 */
Datum
elliva_tde_backup_key_create(PG_FUNCTION_ARGS)
{
	char	   *kind = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *label = text_to_cstring(PG_GETARG_TEXT_PP(1));
	char	   *provider = text_to_cstring(PG_GETARG_TEXT_PP(2));
	char	   *key_name = text_to_cstring(PG_GETARG_TEXT_PP(3));
	TupleDesc	tupdesc;
	char		target[ELLIVA_NAME_MAXLEN * 2 + 80];
	char		backup_id[64];
	char		stamp[32];
	char		when[40];
	unsigned char rnd[4];
	char		rndhex[9];
	unsigned char master[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char fp[ELLIVA_FINGERPRINT_LEN];
	unsigned char dkey[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char iv[12],
				wrapped[ELLIVA_PRINCIPAL_KEY_LEN],
				tag[16];
	char		fphex[2 * ELLIVA_FINGERPRINT_LEN + 1],
				ivhex[25],
				wrhex[2 * ELLIVA_PRINCIPAL_KEY_LEN + 1],
				taghex[33],
				dkhex[2 * ELLIVA_PRINCIPAL_KEY_LEN + 1];
	char		clabel[201];
	StringInfoData header;
	StringInfoData aad;
	StringInfoData all;
	char		path[MAXPGPATH];
	const char *dbname;
	Datum		values[3];
	bool		nulls[3] = {false, false, false};

	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");
	if (strcmp(kind, "logical") != 0 && strcmp(kind, "physical") != 0 && strcmp(kind, "other") != 0)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("backup kind must be logical, physical or other")));

	utc_now(stamp, sizeof(stamp), "%Y%m%dT%H%M%SZ");
	elliva_random_bytes(rnd, sizeof(rnd));
	hex_of(rnd, sizeof(rnd), rndhex);
	snprintf(backup_id, sizeof(backup_id), "bk-%s-%s", stamp, rndhex);
	snprintf(target, sizeof(target), "%s (%s/%s)", backup_id, provider, key_name);

	initStringInfo(&header);
	ELLIVA_AUDITED("backup_key_create", target,
		require_backup_role("create backup keys");
		if (RecoveryInProgress())
			ereport(ERROR,
					(errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION),
					 errmsg("cannot create backup keys on a standby"),
					 errhint("Backup keys are recorded in WAL; create them on the primary.")));
		fetch_master(provider, key_name, master);
		elliva_key_fingerprint(master, sizeof(master), fp);
		elliva_random_bytes(dkey, sizeof(dkey));

		initStringInfo(&aad);
		appendStringInfo(&aad, "%s%s", BK_AAD_PREFIX, backup_id);
		elliva_key_wrap(master, (unsigned char *) aad.data, aad.len, dkey, sizeof(dkey),
						iv, wrapped, tag);
		explicit_bzero(master, sizeof(master));

		hex_of(fp, sizeof(fp), fphex);
		hex_of(iv, sizeof(iv), ivhex);
		hex_of(wrapped, sizeof(wrapped), wrhex);
		hex_of(tag, sizeof(tag), taghex);
		hex_of(dkey, sizeof(dkey), dkhex);
		explicit_bzero(dkey, sizeof(dkey));
		appendStringInfo(&header, "EBK1|%s|%s|%s|%s|%s|%s|%s",
						 backup_id, provider, key_name, fphex, ivhex, wrhex, taghex);

		/* record it (cluster-wide, WAL-logged) */
		clean_copy(clabel, sizeof(clabel), label);
		utc_now(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ");
		dbname = get_database_name(MyDatabaseId);
		LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
		initStringInfo(&all);
		(void) read_backup_keys(&all);
		appendStringInfo(&all, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\tstarted\t-\t%s\n",
						 backup_id, when, kind, clabel[0] ? clabel : "-", dbname ? dbname : "-",
						 provider, key_name, fphex,
						 GetUserNameFromId(GetSessionUserId(), false), header.data);
		elliva_tde_ensure_dir();
		elliva_tde_path(path, sizeof(path), BACKUP_KEYS_FILE);
		elliva_tde_write_file_durable(path, all.data, all.len);
		LWLockRelease(elliva_tde_lock()));

	values[0] = CStringGetTextDatum(backup_id);
	values[1] = CStringGetTextDatum(dkhex);
	values[2] = CStringGetTextDatum(header.data);
	explicit_bzero(dkhex, sizeof(dkhex));
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(BlessTupleDesc(tupdesc), values, nulls)));
}

/* ------------------------------------------------------------------------
 * elliva_tde_backup_key_open(header or backup_id) -> data key (hex)
 * ------------------------------------------------------------------------
 */
static char *
header_for_id(const char *id)
{
	List	   *lines = read_backup_keys(NULL);
	ListCell   *lc;

	foreach(lc, lines)
	{
		char	   *f[BK_FIELDS];

		if (split((char *) lfirst(lc), '\t', f, BK_FIELDS) == BK_FIELDS &&
			strcmp(f[0], id) == 0)
			return pstrdup(f[11]);
	}
	return NULL;
}

Datum
elliva_tde_backup_key_open(PG_FUNCTION_ARGS)
{
	char	   *arg = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *hdr;
	char	   *f[8];
	unsigned char master[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char fp[ELLIVA_FINGERPRINT_LEN],
				want_fp[ELLIVA_FINGERPRINT_LEN];
	unsigned char iv[12],
				wrapped[ELLIVA_PRINCIPAL_KEY_LEN],
				tag[16],
				dkey[ELLIVA_PRINCIPAL_KEY_LEN];
	char		dkhex[2 * ELLIVA_PRINCIPAL_KEY_LEN + 1];
	char		target[200];
	StringInfoData aad;
	volatile bool ok = false;

	while (*arg == ' ' || *arg == '\n')
		arg++;
	hdr = (strncmp(arg, "EBK1|", 5) == 0) ? pstrdup(arg) : header_for_id(arg);
	if (hdr == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("no backup key \"%s\" is recorded on this server", arg),
				 errhint("Pass the header line of the backup file instead (elliva_crypt header < FILE).")));
	{
		size_t		n = strlen(hdr);

		while (n > 0 && (hdr[n - 1] == '\n' || hdr[n - 1] == '\r'))
			hdr[--n] = '\0';
	}
	if (split(hdr, '|', f, 8) != 8 || strcmp(f[0], "EBK1") != 0 ||
		!unhex(f[4], want_fp, sizeof(want_fp)) || !unhex(f[5], iv, sizeof(iv)) ||
		!unhex(f[6], wrapped, sizeof(wrapped)) || !unhex(f[7], tag, sizeof(tag)))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("malformed elliva_tde backup header")));
	snprintf(target, sizeof(target), "%s (%s/%s)", f[1], f[2], f[3]);

	ELLIVA_AUDITED("backup_key_open", target,
		require_backup_role("open backup keys");
		fetch_master(f[2], f[3], master);
		elliva_key_fingerprint(master, sizeof(master), fp);
		if (memcmp(fp, want_fp, sizeof(fp)) != 0)
		{
			explicit_bzero(master, sizeof(master));
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("backup master key \"%s\" in key provider \"%s\" has changed", f[3], f[2]),
					 errdetail("Its fingerprint no longer matches the one recorded in the backup.")));
		}
		initStringInfo(&aad);
		appendStringInfo(&aad, "%s%s", BK_AAD_PREFIX, f[1]);
		ok = elliva_key_unwrap(master, (unsigned char *) aad.data, aad.len, iv,
							   wrapped, sizeof(wrapped), tag, dkey);
		explicit_bzero(master, sizeof(master));
		if (!ok)
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("backup header %s failed its integrity check", f[1]))));

	hex_of(dkey, sizeof(dkey), dkhex);
	explicit_bzero(dkey, sizeof(dkey));
	PG_RETURN_TEXT_P(cstring_to_text(dkhex));
}

/* ------------------------------------------------------------------------
 * elliva_tde_backup_keys(): the recorded backup keys (no key material)
 * ------------------------------------------------------------------------
 */
Datum
elliva_tde_backup_keys(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	List	   *lines;
	ListCell   *lc;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	lines = read_backup_keys(NULL);
	LWLockRelease(elliva_tde_lock());
	foreach(lc, lines)
	{
		char	   *f[BK_FIELDS];
		Datum		values[11];
		bool		nulls[11] = {0};

		if (split((char *) lfirst(lc), '\t', f, BK_FIELDS) != BK_FIELDS)
			continue;
		for (int i = 0; i < 11; i++)
		{
			if (strcmp(f[i], "-") == 0 && i >= 3)
				nulls[i] = true;
			else
				values[i] = CStringGetTextDatum(f[i]);
		}
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	return (Datum) 0;
}

/* ------------------------------------------------------------------------
 * elliva_tde_backup_key_finish(backup_id, status, bytes)
 *   records how the backup ended (completed / failed) and its size
 * ------------------------------------------------------------------------
 */
PG_FUNCTION_INFO_V1(elliva_tde_backup_key_finish);

Datum
elliva_tde_backup_key_finish(PG_FUNCTION_ARGS)
{
	char	   *id = text_to_cstring(PG_GETARG_TEXT_PP(0));
	char	   *status = text_to_cstring(PG_GETARG_TEXT_PP(1));
	int64		bytes = PG_ARGISNULL(2) ? -1 : PG_GETARG_INT64(2);
	List	   *lines;
	ListCell   *lc;
	StringInfoData all;
	char		path[MAXPGPATH];
	bool		found = false;

	if (strcmp(status, "completed") != 0 && strcmp(status, "failed") != 0)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("status must be completed or failed")));
	require_backup_role("finish backup keys");
	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION),
				 errmsg("cannot record backups on a standby")));

	LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
	lines = read_backup_keys(NULL);
	initStringInfo(&all);
	foreach(lc, lines)
	{
		char	   *line = (char *) lfirst(lc);
		char	   *copy = pstrdup(line);
		char	   *f[BK_FIELDS];

		if (split(copy, '\t', f, BK_FIELDS) == BK_FIELDS && strcmp(f[0], id) == 0)
		{
			found = true;
			for (int i = 0; i < 9; i++)
				appendStringInfo(&all, "%s\t", f[i]);
			appendStringInfo(&all, "%s\t", status);
			if (bytes >= 0)
				appendStringInfo(&all, INT64_FORMAT "\t", bytes);
			else
				appendStringInfoString(&all, "-\t");
			appendStringInfo(&all, "%s\n", f[11]);
		}
		else
			appendStringInfo(&all, "%s\n", line);
	}
	if (!found)
	{
		LWLockRelease(elliva_tde_lock());
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("no backup key \"%s\" is recorded on this server", id)));
	}
	elliva_tde_path(path, sizeof(path), BACKUP_KEYS_FILE);
	elliva_tde_write_file_durable(path, all.data, all.len);
	LWLockRelease(elliva_tde_lock());
	PG_RETURN_VOID();
}

/* ------------------------------------------------------------------------
 * Inventory helpers: principal keys and data keys of every database
 * ------------------------------------------------------------------------
 */
static List *
pkey_oids(const char *suffix)
{
	DIR		   *dir = AllocateDir(ELLIVA_TDE_DIR);
	struct dirent *de;
	List	   *oids = NIL;
	size_t		sl = strlen(suffix);

	if (dir == NULL)
		return NIL;
	while ((de = ReadDir(dir, ELLIVA_TDE_DIR)) != NULL)
	{
		size_t		len = strlen(de->d_name);
		char	   *end;
		unsigned long v;

		if (len <= sl || strcmp(de->d_name + len - sl, suffix) != 0)
			continue;
		v = strtoul(de->d_name, &end, 10);
		if (end == de->d_name + len - sl)
			oids = lappend_oid(oids, (Oid) v);
	}
	FreeDir(dir);
	return oids;
}

static Datum
dbname_datum(Oid dboid, bool *isnull)
{
	char	   *n = get_database_name(dboid);

	*isnull = (n == NULL);
	return n ? CStringGetTextDatum(n) : (Datum) 0;
}

/* (database_oid, database, provider, key_name, fingerprint, set_at,
 *  previous_provider, previous_key) for every database with a principal key */
Datum
elliva_tde_principal_keys_all(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	List	   *oids;
	ListCell   *lc;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	oids = pkey_oids(".pkey");
	foreach(lc, oids)
	{
		Oid			dboid = lfirst_oid(lc);
		EllivaPrincipalKeyRef ref;
		Datum		values[8];
		bool		nulls[8] = {0};
		char		fphex[2 * ELLIVA_FINGERPRINT_LEN + 1];

		if (!elliva_read_principal_ref(dboid, &ref))
			continue;
		hex_of(ref.fingerprint, sizeof(ref.fingerprint), fphex);
		values[0] = ObjectIdGetDatum(dboid);
		values[1] = dbname_datum(dboid, &nulls[1]);
		values[2] = CStringGetTextDatum(ref.provider);
		values[3] = CStringGetTextDatum(ref.key_name);
		values[4] = CStringGetTextDatum(fphex);
		values[5] = CStringGetTextDatum(ref.set_at);
		if (ref.has_prev)
		{
			values[6] = CStringGetTextDatum(ref.prev_provider);
			values[7] = CStringGetTextDatum(ref.prev_key_name);
		}
		else
			nulls[6] = nulls[7] = true;
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	LWLockRelease(elliva_tde_lock());
	return (Datum) 0;
}

/* (database_oid, database, generation, is_current, relation_keys) */
Datum
elliva_tde_data_keys_all(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	List	   *oids;
	ListCell   *lc;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	LWLockAcquire(elliva_tde_lock(), LW_SHARED);
	oids = pkey_oids(".map");
	foreach(lc, oids)
	{
		Oid			dboid = lfirst_oid(lc);
		List	   *entries = elliva_keymap_list(dboid);
		ListCell   *ec;
		int64		relkeys = 0;
		bool		any_current = false;

		foreach(ec, entries)
		{
			EllivaKeyMapEntryInfo *e = lfirst(ec);

			if (OidIsValid(e->id.spcoid))
				relkeys++;
			else if (e->flags & 1)
				any_current = true;
		}
		foreach(ec, entries)
		{
			EllivaKeyMapEntryInfo *e = lfirst(ec);
			Datum		values[5];
			bool		nulls[5] = {0};

			if (OidIsValid(e->id.spcoid))
				continue;
			values[0] = ObjectIdGetDatum(dboid);
			values[1] = dbname_datum(dboid, &nulls[1]);
			values[2] = Int32GetDatum((int32) e->id.relnumber);
			values[3] = BoolGetDatum((e->flags & 1) != 0 || (!any_current && e->id.relnumber == 0));
			values[4] = Int64GetDatum(relkeys);
			tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
		}
	}
	LWLockRelease(elliva_tde_lock());
	return (Datum) 0;
}

/* ------------------------------------------------------------------------
 * Cloud envelope providers
 *   elliva_tde_add_global_key_provider_awskms(name, key_id, region, profile, script)
 *   elliva_tde_add_global_key_provider_azurekv(name, vault, key_name, script)
 * NULL region/profile mean "use the AWS CLI defaults".
 * ------------------------------------------------------------------------
 */
PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_awskms);
PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_azurekv);

PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_aws_secrets);
PG_FUNCTION_INFO_V1(elliva_tde_add_global_key_provider_azure_secrets);

/* default helper location: next to the postgres binary (pg_config --bindir) */
static char *
default_script(const char *file)
{
	char		dir[MAXPGPATH];
	char	   *slash;

	strlcpy(dir, my_exec_path, sizeof(dir));
	slash = strrchr(dir, '/');
	if (slash)
		*slash = '\0';
	return psprintf("%s/%s", dir, file);
}

static void
check_plain(const char *what, const char *v)
{
	for (const char *p = v; *p; p++)
		if (!(isalnum((unsigned char) *p) || *p == '-' || *p == '_' || *p == '.'))
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("%s may contain only letters, digits, '-', '_' and '.'", what)));
}

static char *
opt_arg(FunctionCallInfo fcinfo, int n)
{
	if (PG_ARGISNULL(n))
		return NULL;
	return text_to_cstring(PG_GETARG_TEXT_PP(n));
}

Datum
elliva_tde_add_global_key_provider_awskms(PG_FUNCTION_ARGS)
{
	char	   *name,
			   *key_id,
			   *region,
			   *profile,
			   *script;

	if (PG_ARGISNULL(0) || PG_ARGISNULL(1))
		ereport(ERROR,
				(errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED),
				 errmsg("provider name and key id must not be NULL")));
	name = opt_arg(fcinfo, 0);
	key_id = opt_arg(fcinfo, 1);
	region = opt_arg(fcinfo, 2);
	profile = opt_arg(fcinfo, 3);
	script = opt_arg(fcinfo, 4);
	if (script == NULL)
		script = default_script("elliva-kms-aws.sh");

	ELLIVA_AUDITED("add_key_provider", name,
				   elliva_require_key_admin("add key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_add_provider(name, ELLIVA_PROVIDER_AWSKMS,
									   elliva_kms_make_options(ELLIVA_PROVIDER_AWSKMS, script,
															   key_id, region, profile, NULL));
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_add_global_key_provider_azurekv(PG_FUNCTION_ARGS)
{
	char	   *name,
			   *vault,
			   *key,
			   *script;

	if (PG_ARGISNULL(0) || PG_ARGISNULL(1) || PG_ARGISNULL(2))
		ereport(ERROR,
				(errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED),
				 errmsg("provider name, vault and key name must not be NULL")));
	name = opt_arg(fcinfo, 0);
	vault = opt_arg(fcinfo, 1);
	key = opt_arg(fcinfo, 2);
	script = opt_arg(fcinfo, 3);
	if (script == NULL)
		script = default_script("elliva-kms-azure.sh");

	ELLIVA_AUDITED("add_key_provider", name,
				   elliva_require_key_admin("add key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_add_provider(name, ELLIVA_PROVIDER_AZUREKV,
									   elliva_kms_make_options(ELLIVA_PROVIDER_AZUREKV, script,
															   key, NULL, NULL, vault));
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

/*
 * Secret-style providers: thin wrappers over the command provider.
 *   elliva_tde_add_global_key_provider_aws_secrets(name, region, script)
 *   elliva_tde_add_global_key_provider_azure_secrets(name, vault, script)
 */
static Datum
add_secrets_provider(FunctionCallInfo fcinfo, const char *default_file, const char *what)
{
	char	   *name,
			   *where,
			   *script,
			   *command;

	if (PG_ARGISNULL(0))
		ereport(ERROR,
				(errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED),
				 errmsg("provider name must not be NULL")));
	name = opt_arg(fcinfo, 0);
	where = opt_arg(fcinfo, 1);
	script = opt_arg(fcinfo, 2);
	if (script == NULL)
		script = default_script(default_file);
	if (!is_absolute_path(script))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("script must be an absolute path")));
	check_plain("script path", last_dir_separator(script) + 1);
	if (where)
		check_plain(what, where);
	command = psprintf("%s %%o %%k%s%s", script, where ? " " : "", where ? where : "");

	ELLIVA_AUDITED("add_key_provider", name,
				   elliva_require_key_admin("add key providers");
				   LWLockAcquire(elliva_tde_lock(), LW_EXCLUSIVE);
				   elliva_add_provider(name, ELLIVA_PROVIDER_COMMAND, command);
				   LWLockRelease(elliva_tde_lock()));
	PG_RETURN_VOID();
}

Datum
elliva_tde_add_global_key_provider_aws_secrets(PG_FUNCTION_ARGS)
{
	return add_secrets_provider(fcinfo, "elliva-keyprovider-aws-secrets.sh", "region");
}

Datum
elliva_tde_add_global_key_provider_azure_secrets(PG_FUNCTION_ARGS)
{
	if (PG_ARGISNULL(1))
		ereport(ERROR,
				(errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED),
				 errmsg("vault must not be NULL")));
	return add_secrets_provider(fcinfo, "elliva-keyprovider-azure-secrets.sh", "vault");
}
