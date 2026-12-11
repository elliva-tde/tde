/*-------------------------------------------------------------------------
 *
 * elliva_audit.h
 *	  Audit log of key operations and the security-officer check.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_AUDIT_H
#define ELLIVA_AUDIT_H

#include "postgres.h"
#include "utils/elog.h"
#include "utils/palloc.h"

#define ELLIVA_AUDIT_FILE		"audit.log"		/* under $PGDATA/elliva_tde */
#define ELLIVA_OFFICER_ROLE		"elliva_tde_security_officer"

typedef struct EllivaAudit
{
	char		op[48];
	char		target[256];
	char		session_user[NAMEDATALEN];
	char		current_user[NAMEDATALEN];
	char		database[NAMEDATALEN];
	char		client[64];
	MemoryContext cxt;
} EllivaAudit;

extern bool elliva_audit_enabled;
extern bool elliva_audit_key_access;
extern bool elliva_separation_of_duties;

extern void elliva_audit_init_gucs(void);

/* Record the who/where of an operation; call before the operation runs. */
extern void elliva_audit_begin(EllivaAudit *a, const char *op, const char *target);
/* Write one record (ok or failed). */
extern void elliva_audit_write(EllivaAudit *a, bool ok, const char *detail);
/* Call from PG_CATCH: records the pending error's message. */
extern void elliva_audit_fail(EllivaAudit *a);

/* One-shot record outside a key-management function. */
extern void elliva_audit_event(const char *op, const char *target, bool ok, const char *detail);

/*
 * May the current user manage keys? Superusers and members of
 * elliva_tde_security_officer may; with elliva_tde.separation_of_duties on,
 * only members who are not superusers may. Errors otherwise.
 */
extern void elliva_require_key_admin(const char *what);

/*
 * Run a key-management statement block and audit it, whether it succeeds
 * or fails. Locals assigned inside and read after must be volatile.
 */
#define ELLIVA_AUDITED(op, target, ...) \
	do { \
		EllivaAudit _ea; \
		elliva_audit_begin(&_ea, (op), (target)); \
		PG_TRY(); \
		{ \
			__VA_ARGS__; \
		} \
		PG_CATCH(); \
		{ \
			elliva_audit_fail(&_ea); \
			PG_RE_THROW(); \
		} \
		PG_END_TRY(); \
		elliva_audit_write(&_ea, true, NULL); \
	} while (0)

#endif							/* ELLIVA_AUDIT_H */
