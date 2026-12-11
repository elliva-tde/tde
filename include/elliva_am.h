/*-------------------------------------------------------------------------
 *
 * elliva_am.h
 *	  Encrypted table and index access methods (elliva_heap, elliva_btree).
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_AM_H
#define ELLIVA_AM_H

#include "postgres.h"
#include "utils/relcache.h"

/* enc_types.c: AES-256-GCM with the database's current data key */
extern bytea *elliva_seal(const char *label, const void *ctx, size_t ctxlen,
						  const char *plain, size_t plen);
extern char *elliva_open(const char *label, const void *ctx, size_t ctxlen,
						 const bytea *v, size_t *plen);

/* elliva_heap.c */
extern Oid	elliva_heap_am_oid(bool missing_ok);
extern bool elliva_heap_rel_is_encrypted(Relation rel);

/* elliva_btree.c */
extern Oid	elliva_btree_am_oid(bool missing_ok);
extern bool elliva_btree_is_ours(Relation index);
extern void elliva_btree_encrypt_keys(Relation index, Datum *values, const bool *isnull);

/* elliva_utility.c */
extern bool elliva_allow_plaintext_indexes;
extern bool elliva_encrypt_all_tables;
extern char *elliva_default_key_provider;
extern char *elliva_default_key_name;
extern void elliva_am_init(void);

#endif							/* ELLIVA_AM_H */
