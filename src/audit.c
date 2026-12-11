/*-------------------------------------------------------------------------
 *
 * audit.c
 *	  Audit log of key operations, and the security-officer check.
 *
 *	  Every key-management operation (providers, keys, principal keys,
 *	  data keys, key cache) and, optionally, every fetch of a principal key
 *	  from its provider is written as one line to
 *	  $PGDATA/elliva_tde/audit.log and to the server log, whether it
 *	  succeeded or failed.
 *
 *	  Lines are hash-chained: each line carries the SHA-256 of the previous
 *	  line's hash plus its own fields, so changing, removing or inserting a
 *	  line breaks the chain (elliva_tde_audit_verify()). The server-log copy,
 *	  shipped to a SIEM, is the external anchor: someone who rewrites the
 *	  whole file cannot change what the SIEM already received.
 *
 *	  Line format (tab-separated):
 *	    seq time pid database session_user current_user client
 *	    operation target result detail prev_hash hash
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/sha.h>

#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/pg_authid.h"
#include "commands/dbcommands.h"
#include "elliva_audit.h"
#include "elliva_tde.h"
#include "fmgr.h"
#include "funcapi.h"
#include "libpq/libpq-be.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "pgtime.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/timestamp.h"

bool		elliva_audit_enabled = true;
bool		elliva_audit_key_access = true;
bool		elliva_separation_of_duties = false;

#define AUDIT_FIELDS	13
#define HASH_HEX_LEN	64
#define ZERO_HASH		"0000000000000000000000000000000000000000000000000000000000000000"

PG_FUNCTION_INFO_V1(elliva_tde_audit_records);
PG_FUNCTION_INFO_V1(elliva_tde_audit_verify);
PG_FUNCTION_INFO_V1(elliva_tde_key_admin_check);

void
elliva_audit_init_gucs(void)
{
	DefineCustomBoolVariable("elliva_tde.audit",
							 "Write key operations to $PGDATA/elliva_tde/audit.log and the server log.",
							 "Can only be changed in postgresql.conf; the change shows in the server log.",
							 &elliva_audit_enabled, true, PGC_SIGHUP, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("elliva_tde.audit_key_access",
							 "Also audit each fetch of a principal key from its key provider.",
							 NULL, &elliva_audit_key_access, true, PGC_SIGHUP, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("elliva_tde.separation_of_duties",
							 "Reserve key management to members of elliva_tde_security_officer who are not superusers.",
							 NULL, &elliva_separation_of_duties, false, PGC_POSTMASTER, 0, NULL, NULL, NULL);
}

/* ------------------------------------------------------------------------
 * Writing
 * ------------------------------------------------------------------------
 */
static void
copy_clean(char *dst, size_t len, const char *src)
{
	size_t		i;

	if (src == NULL)
		src = "";
	for (i = 0; i + 1 < len && src[i]; i++)
		dst[i] = (src[i] == '\t' || src[i] == '\n' || src[i] == '\r') ? ' ' : src[i];
	dst[i] = '\0';
}

static void
hash_hex(const char *data, size_t len, char *out)
{
	unsigned char md[SHA256_DIGEST_LENGTH];

	SHA256((const unsigned char *) data, len, md);
	for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
		sprintf(out + 2 * i, "%02x", md[i]);
	out[HASH_HEX_LEN] = '\0';
}

/* Split a line (modified in place) into fields; returns the count. */
static int
split_fields(char *line, char **fields, int max)
{
	int			n = 0;
	char	   *p = line;

	while (n < max)
	{
		char	   *tab = strchr(p, '\t');

		fields[n++] = p;
		if (tab == NULL)
			break;
		*tab = '\0';
		p = tab + 1;
	}
	return n;
}

/* Sequence number and hash of the last line of the open audit file. */
static void
read_last(int fd, uint64 *seq, char *hash)
{
	struct stat st;
	char		buf[8192 + 1];
	off_t		off;
	ssize_t		n;
	char	   *end,
			   *start;
	char	   *fields[AUDIT_FIELDS];

	*seq = 0;
	strcpy(hash, ZERO_HASH);
	if (fstat(fd, &st) != 0 || st.st_size == 0)
		return;
	off = st.st_size > 8192 ? st.st_size - 8192 : 0;
	n = pread(fd, buf, st.st_size - off, off);
	if (n <= 0)
		return;
	buf[n] = '\0';
	end = buf + n;
	while (end > buf && (end[-1] == '\n' || end[-1] == '\r'))
		*--end = '\0';
	start = end;
	while (start > buf && start[-1] != '\n')
		start--;
	if (split_fields(start, fields, AUDIT_FIELDS) != AUDIT_FIELDS)
		return;
	*seq = strtoull(fields[0], NULL, 10);
	strlcpy(hash, fields[AUDIT_FIELDS - 1], HASH_HEX_LEN + 1);
}

static void
utc_now(char *out, size_t len)
{
	TimestampTz now = GetCurrentTimestamp();
	pg_time_t	secs = timestamptz_to_time_t(now);
	struct pg_tm *tm = pg_gmtime(&secs);
	char		base[32];

	pg_strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", tm);
	snprintf(out, len, "%s.%06dZ", base, (int) (now % USECS_PER_SEC < 0 ? 0 : now % USECS_PER_SEC));
}

void
elliva_audit_begin(EllivaAudit *a, const char *op, const char *target)
{
	const char *s = NULL,
			   *c = NULL,
			   *d = NULL;

	memset(a, 0, sizeof(*a));
	a->cxt = CurrentMemoryContext;
	copy_clean(a->op, sizeof(a->op), op);
	copy_clean(a->target, sizeof(a->target), target);

	if (IsTransactionState())
	{
		s = GetUserNameFromId(GetSessionUserId(), true);
		c = GetUserNameFromId(GetUserId(), true);
		if (OidIsValid(MyDatabaseId))
			d = get_database_name(MyDatabaseId);
	}
	if (s == NULL && MyProcPort)
		s = MyProcPort->user_name;
	if (d == NULL && MyProcPort)
		d = MyProcPort->database_name;
	copy_clean(a->session_user, sizeof(a->session_user), s ? s : "-");
	copy_clean(a->current_user, sizeof(a->current_user), c ? c : a->session_user);
	copy_clean(a->database, sizeof(a->database), d ? d : "-");
	copy_clean(a->client, sizeof(a->client),
			   (MyProcPort && MyProcPort->remote_host) ? MyProcPort->remote_host : "local");
}

void
elliva_audit_write(EllivaAudit *a, bool ok, const char *detail)
{
	char		path[MAXPGPATH];
	char		when[48];
	char		det[512];
	char		prev[HASH_HEX_LEN + 1];
	char		hash[HASH_HEX_LEN + 1];
	uint64		seq;
	StringInfoData body;
	int			fd;
	bool		written = false;

	if (!elliva_audit_enabled)
		return;

	copy_clean(det, sizeof(det), detail);
	utc_now(when, sizeof(when));

	/* plain malloc-free buffer: this may run while an error is pending */
	initStringInfo(&body);

	elliva_tde_ensure_dir();
	elliva_tde_path(path, sizeof(path), ELLIVA_AUDIT_FILE);
	fd = open(path, O_RDWR | O_CREAT | O_APPEND | PG_BINARY, S_IRUSR | S_IWUSR);
	if (fd >= 0)
	{
		if (flock(fd, LOCK_EX) == 0)
		{
			read_last(fd, &seq, prev);
			seq++;
			appendStringInfo(&body, UINT64_FORMAT "\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s",
							 seq, when, MyProcPid, a->database, a->session_user,
							 a->current_user, a->client, a->op, a->target,
							 ok ? "ok" : "failed", det, prev);
			hash_hex(body.data, body.len, hash);
			appendStringInfo(&body, "\t%s\n", hash);
			if (write(fd, body.data, body.len) == body.len && pg_fsync(fd) == 0)
				written = true;
			flock(fd, LOCK_UN);
		}
		close(fd);
	}

	if (written)
		ereport(LOG,
				(errmsg("elliva_tde audit: seq=" UINT64_FORMAT " op=%s target=\"%s\" result=%s database=%s user=%s/%s client=%s%s%s%s hash=%s",
						seq, a->op, a->target, ok ? "ok" : "failed", a->database,
						a->session_user, a->current_user, a->client,
						det[0] ? " detail=\"" : "", det, det[0] ? "\"" : "", hash),
				 errhidestmt(true), errhidecontext(true)));
	else
		ereport(WARNING,
				(errmsg("elliva_tde audit: could not write \"%s\": %m", path),
				 errdetail("op=%s target=\"%s\" result=%s user=%s", a->op, a->target,
						   ok ? "ok" : "failed", a->session_user)));
	pfree(body.data);
}

void
elliva_audit_fail(EllivaAudit *a)
{
	MemoryContext old = MemoryContextSwitchTo(a->cxt);
	ErrorData  *edata = CopyErrorData();
	char	   *text;

	if (edata->detail)
		text = psprintf("%s (%s)", edata->message, edata->detail);
	else
		text = pstrdup(edata->message ? edata->message : "error");
	elliva_audit_write(a, false, text);
	pfree(text);
	FreeErrorData(edata);
	MemoryContextSwitchTo(old);
}

void
elliva_audit_event(const char *op, const char *target, bool ok, const char *detail)
{
	EllivaAudit a;

	if (!elliva_audit_enabled)
		return;
	elliva_audit_begin(&a, op, target);
	elliva_audit_write(&a, ok, detail);
}

/* ------------------------------------------------------------------------
 * Security officer
 * ------------------------------------------------------------------------
 */
static bool
key_admin_allowed(Oid userid, const char **why)
{
	Oid			officer = get_role_oid(ELLIVA_OFFICER_ROLE, true);
	bool		member = OidIsValid(officer) && is_member_of_role_nosuper(userid, officer);
	bool		su = superuser_arg(userid);

	if (elliva_separation_of_duties)
	{
		if (su)
		{
			*why = "separation of duties is on: superusers may not manage keys";
			return false;
		}
		if (!member)
		{
			*why = "separation of duties is on: key management is reserved to members of " ELLIVA_OFFICER_ROLE;
			return false;
		}
		return true;
	}
	if (su || member)
		return true;
	*why = "must be superuser or a member of " ELLIVA_OFFICER_ROLE;
	return false;
}

void
elliva_require_key_admin(const char *what)
{
	const char *why = NULL;

	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION),
				 errmsg("cannot %s on a standby", what),
				 errhint("Run it on the primary; key changes reach the standbys through WAL.")));
	if (!key_admin_allowed(GetUserId(), &why))
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("permission denied to %s", what),
				 errdetail("%s.", why)));
}

/* elliva_tde_key_admin_check(): may the current user manage keys, and why not. */
Datum
elliva_tde_key_admin_check(PG_FUNCTION_ARGS)
{
	TupleDesc	tupdesc;
	Datum		values[3];
	bool		nulls[3] = {false, false, false};
	const char *why = NULL;
	bool		ok;

	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");
	ok = key_admin_allowed(GetUserId(), &why);
	values[0] = BoolGetDatum(ok);
	values[1] = BoolGetDatum(elliva_separation_of_duties);
	if (why)
		values[2] = CStringGetTextDatum(why);
	else
		nulls[2] = true;
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(BlessTupleDesc(tupdesc), values, nulls)));
}

/* ------------------------------------------------------------------------
 * Reading and verifying
 * ------------------------------------------------------------------------
 */
static FILE *
open_audit_file(void)
{
	char		path[MAXPGPATH];
	FILE	   *f;

	elliva_tde_path(path, sizeof(path), ELLIVA_AUDIT_FILE);
	f = AllocateFile(path, "r");
	if (f == NULL && errno != ENOENT)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not open audit log \"%s\": %m", path)));
	return f;
}

/* Read one whole line of any length; false at end of file. */
static bool
read_line(FILE *f, StringInfo line)
{
	int			c;

	resetStringInfo(line);
	while ((c = fgetc(f)) != EOF)
	{
		if (c == '\n')
			return true;
		appendStringInfoChar(line, (char) c);
	}
	return line->len > 0;
}

/* Raw records, newest last; the SQL wrapper converts types. */
Datum
elliva_tde_audit_records(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	FILE	   *f;
	StringInfoData line;

	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;

	f = open_audit_file();
	if (f == NULL)
		return (Datum) 0;
	initStringInfo(&line);
	while (read_line(f, &line))
	{
		char	   *fields[AUDIT_FIELDS];
		Datum		values[AUDIT_FIELDS];
		bool		nulls[AUDIT_FIELDS];

		if (split_fields(line.data, fields, AUDIT_FIELDS) != AUDIT_FIELDS)
			continue;
		for (int i = 0; i < AUDIT_FIELDS; i++)
		{
			values[i] = CStringGetTextDatum(fields[i]);
			nulls[i] = false;
		}
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
	}
	FreeFile(f);
	return (Datum) 0;
}

/*
 * Check the hash chain. Returns (records, valid, first_bad_line, last_hash,
 * problem).
 */
Datum
elliva_tde_audit_verify(PG_FUNCTION_ARGS)
{
	TupleDesc	tupdesc;
	Datum		values[5];
	bool		nulls[5] = {false, false, false, false, false};
	FILE	   *f;
	StringInfoData line;
	StringInfoData copy;
	char		prev[HASH_HEX_LEN + 1];
	char		calc[HASH_HEX_LEN + 1];
	int64		records = 0;
	int64		lineno = 0;
	uint64		last_seq = 0;
	int64		bad = 0;
	const char *problem = NULL;

	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");

	strcpy(prev, ZERO_HASH);
	f = open_audit_file();
	if (f != NULL)
	{
		initStringInfo(&line);
		initStringInfo(&copy);
		while (read_line(f, &line))
		{
			char	   *fields[AUDIT_FIELDS];
			char	   *lasttab;
			uint64		seq;

			lineno++;
			resetStringInfo(&copy);
			appendBinaryStringInfo(&copy, line.data, line.len);
			if (split_fields(line.data, fields, AUDIT_FIELDS) != AUDIT_FIELDS)
			{
				problem = "malformed line";
				bad = lineno;
				break;
			}
			seq = strtoull(fields[0], NULL, 10);
			if (seq != last_seq + 1)
			{
				problem = "sequence gap or reordering (lines removed or inserted)";
				bad = lineno;
				break;
			}
			if (strcmp(fields[AUDIT_FIELDS - 2], prev) != 0)
			{
				problem = "previous-hash mismatch (lines removed, inserted or changed)";
				bad = lineno;
				break;
			}
			lasttab = strrchr(copy.data, '\t');
			hash_hex(copy.data, lasttab - copy.data, calc);
			if (strcmp(calc, fields[AUDIT_FIELDS - 1]) != 0)
			{
				problem = "hash mismatch (line changed)";
				bad = lineno;
				break;
			}
			strcpy(prev, calc);
			last_seq = seq;
			records++;
		}
		FreeFile(f);
	}

	values[0] = Int64GetDatum(records);
	values[1] = BoolGetDatum(problem == NULL);
	if (bad)
		values[2] = Int64GetDatum(bad);
	else
		nulls[2] = true;
	values[3] = CStringGetTextDatum(prev);
	if (problem)
		values[4] = CStringGetTextDatum(problem);
	else
		nulls[4] = true;
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(BlessTupleDesc(tupdesc), values, nulls)));
}
