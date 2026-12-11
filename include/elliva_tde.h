/*-------------------------------------------------------------------------
 *
 * elliva_tde.h
 *	  Common definitions for the elliva_tde extension.
 *
 * Key hierarchy
 *	  key provider (KMS / key file)
 *	    └─ principal key        one per database, 256 bits, lives in the provider
 *	         └─ relation key    one per relation file, 512 bits (AES-256-XTS),
 *	                            stored wrapped (AES-256-GCM) in the key map
 *	              └─ data pages
 *
 * On-disk files, all under $PGDATA/elliva_tde/
 *	  providers		global key providers (text)
 *	  <dboid>.pkey	principal key reference of one database (text)
 *	  <dboid>.map	relation keys of one database (binary, CRC-protected)
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_TDE_H
#define ELLIVA_TDE_H

#include "postgres.h"
#include "storage/lwlock.h"

#define ELLIVA_TDE_VERSION			"0.8.2"
#define ELLIVA_TDE_DIR				"elliva_tde"	/* relative to $PGDATA */

#define ELLIVA_NAME_MAXLEN			63		/* provider and key names */
#define ELLIVA_PRINCIPAL_KEY_LEN	32		/* AES-256 */
#define ELLIVA_REL_KEY_LEN			64		/* AES-256-XTS: two 256-bit keys */
#define ELLIVA_GCM_IV_LEN			12
#define ELLIVA_GCM_TAG_LEN			16
#define ELLIVA_FINGERPRINT_LEN		16

/*
 * Does the server provide the storage-manager / WAL extension points
 * (Elliva Server for PostgreSQL)? Community builds do not.
 */
#if defined(__has_include)
#if __has_include("utils/elliva.h")
#include "utils/elliva.h"
#define ELLIVA_HAVE_STORAGE_HOOKS 1
#endif
#endif

/* elliva_tde.c */

/* Shared state: key cache and change counter. */
#define ELLIVA_KEY_CACHE_SIZE 64

typedef struct EllivaKeyCacheEntry
{
	bool		used;
	unsigned char fp[16];		/* ELLIVA_FINGERPRINT_LEN */
	unsigned char key[32];		/* ELLIVA_PRINCIPAL_KEY_LEN */
} EllivaKeyCacheEntry;

extern bool elliva_key_cache_enabled;
extern bool elliva_key_cache_lookup(const unsigned char *fp, unsigned char *key);
extern void elliva_key_cache_store(const unsigned char *fp, const unsigned char *key);
extern void elliva_key_cache_reset(void);
extern void elliva_key_cache_stats(int *entries, uint64 *hits, uint64 *provider_calls);
extern void elliva_key_cache_count_provider_call(void);
extern uint64 elliva_keymap_version(void);

extern LWLock *elliva_tde_lock(void);
extern void elliva_tde_ensure_dir(void);
extern void elliva_tde_path(char *buf, size_t len, const char *fmt,...) pg_attribute_printf(3, 4);
extern void elliva_tde_write_file_durable(const char *path, const void *data, size_t len);
extern bool elliva_tde_valid_name(const char *name);

#endif							/* ELLIVA_TDE_H */
