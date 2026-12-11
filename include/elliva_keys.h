/*-------------------------------------------------------------------------
 *
 * elliva_keys.h
 *	  Key providers, principal keys and the relation key map.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_KEYS_H
#define ELLIVA_KEYS_H

#include "elliva_tde.h"
#include "nodes/pg_list.h"

/* ---------- key providers (keyring.c) ---------- */

typedef enum EllivaProviderType
{
	ELLIVA_PROVIDER_FILE = 1,
	ELLIVA_PROVIDER_VAULT = 2,	/* reserved: HashiCorp Vault / OpenBao */
	ELLIVA_PROVIDER_KMIP = 3,	/* reserved */
	ELLIVA_PROVIDER_COMMAND = 4,	/* external command: Vault/OpenBao CLI, cloud KMS, HSM tools */
	ELLIVA_PROVIDER_PKCS11 = 5,	/* hardware security module via PKCS#11 */
	ELLIVA_PROVIDER_AWSKMS = 6,	/* AWS KMS, envelope (wrapped key in PGDATA) */
	ELLIVA_PROVIDER_AZUREKV = 7	/* Azure Key Vault key, envelope */
} EllivaProviderType;

typedef struct EllivaProvider
{
	char		name[ELLIVA_NAME_MAXLEN + 1];
	EllivaProviderType type;
	char		options[MAXPGPATH];	/* file: key-file path; command: template; pkcs11: name=value;... */
} EllivaProvider;

extern const char *elliva_provider_type_name(EllivaProviderType type);
extern List *elliva_list_providers(void);
extern bool elliva_get_provider(const char *name, EllivaProvider *out);
extern void elliva_add_provider(const char *name, EllivaProviderType type, const char *options);
extern void elliva_delete_provider(const char *name);

/* Create a new random key in a provider; errors if the name exists. */
extern void elliva_provider_create_key(const EllivaProvider *prov, const char *key_name);
/* Fetch a key; returns false if the provider has no such key. */
extern bool elliva_provider_get_key(const EllivaProvider *prov, const char *key_name,
									unsigned char *key /* ELLIVA_PRINCIPAL_KEY_LEN */ );

/* ---------- principal keys (principal_key.c) ---------- */

typedef struct EllivaPrincipalKeyRef
{
	char		provider[ELLIVA_NAME_MAXLEN + 1];
	char		key_name[ELLIVA_NAME_MAXLEN + 1];
	unsigned char fingerprint[ELLIVA_FINGERPRINT_LEN];
	char		set_at[40];
	/* previous key, kept until the key map has been re-wrapped */
	bool		has_prev;
	char		prev_provider[ELLIVA_NAME_MAXLEN + 1];
	char		prev_key_name[ELLIVA_NAME_MAXLEN + 1];
	unsigned char prev_fingerprint[ELLIVA_FINGERPRINT_LEN];
} EllivaPrincipalKeyRef;

extern bool elliva_read_principal_ref(Oid dboid, EllivaPrincipalKeyRef *ref);
extern void elliva_set_principal_key(Oid dboid, const char *key_name, const char *provider);
/* Load the current principal key; false if none is set. Caller must zero it. */
extern bool elliva_load_principal_key(Oid dboid, unsigned char *key, unsigned char *fp);
extern bool elliva_provider_in_use(const char *provider);
extern bool elliva_bypass_key_cache;

/* ---------- relation key map (keymap.c) ---------- */

typedef struct EllivaRelKeyId
{
	Oid			spcoid;
	uint32		relnumber;
} EllivaRelKeyId;

typedef struct EllivaKeyMapEntryInfo
{
	EllivaRelKeyId id;
	uint32		flags;
} EllivaKeyMapEntryInfo;

/* Create a relation key; errors if one exists. */
extern void elliva_keymap_create(Oid dboid, EllivaRelKeyId id);
/* Get the unwrapped relation key; false if the relation has none. */
extern bool elliva_keymap_get(Oid dboid, EllivaRelKeyId id, unsigned char *relkey);
extern bool elliva_keymap_delete(Oid dboid, EllivaRelKeyId id);
extern List *elliva_keymap_list(Oid dboid);	/* of EllivaKeyMapEntryInfo * */
/* Re-wrap all relation keys from old to new principal key (lock held by caller). */
extern void elliva_keymap_rewrap(Oid dboid,
								 const unsigned char *old_pk, const unsigned char *old_fp,
								 const unsigned char *new_pk, const unsigned char *new_fp);
extern void elliva_keymap_set_current_data_key(Oid dboid, uint32 gen);
/* Fingerprint of the principal key the map is wrapped with; false if no map. */
extern bool elliva_keymap_fingerprint(Oid dboid, unsigned char *fp);

#endif							/* ELLIVA_KEYS_H */
