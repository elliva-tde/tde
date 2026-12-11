/*-------------------------------------------------------------------------
 *
 * elliva_pkcs11.h
 *	  HSM (PKCS#11) key provider.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef ELLIVA_PKCS11_H
#define ELLIVA_PKCS11_H

#include "elliva_keys.h"

extern void elliva_pkcs11_validate_options(const char *options);
extern char *elliva_pkcs11_make_options(const char *module, const char *token,
										const char *key, const char *pin_file);
extern bool elliva_pkcs11_get_key(const EllivaProvider *prov, const char *key_name,
								  unsigned char *key);
extern void elliva_pkcs11_create_key(const EllivaProvider *prov, const char *key_name);

#endif							/* ELLIVA_PKCS11_H */
