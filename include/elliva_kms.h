/*-------------------------------------------------------------------------
 *
 * elliva_kms.h
 *	  Cloud KMS envelope providers (AWS KMS, Azure Key Vault) and
 *	  backup keys.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_KMS_H
#define ELLIVA_KMS_H

#include "elliva_keys.h"

extern void elliva_kms_validate_options(EllivaProviderType type, const char *options);
extern char *elliva_kms_make_options(EllivaProviderType type, const char *script,
									 const char *key, const char *region,
									 const char *profile, const char *vault);
extern bool elliva_kms_get_key(const EllivaProvider *prov, const char *key_name,
							   unsigned char *key);
extern void elliva_kms_create_key(const EllivaProvider *prov, const char *key_name);

/* backup keys (inventory.c) */
extern bool elliva_backup_keys_use_provider(const char *provider);

#endif							/* ELLIVA_KMS_H */
