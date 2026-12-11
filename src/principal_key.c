/*-------------------------------------------------------------------------
 *
 * principal_key.c
 *	  Per-database principal key references and key rotation.
 *
 *	  $PGDATA/elliva_tde/<dboid>.pkey holds one line:
 *		v1 TAB provider TAB key TAB fingerprint TAB set_at
 *		   TAB prev_provider TAB prev_key TAB prev_fingerprint NEWLINE
 *	  ("-" when there is no previous key). The key itself never leaves the
 *	  provider; only its name and fingerprint are stored here.
 *
 *	  Rotation is crash-safe:
 *		1. write .pkey with new key as current and old key as previous
 *		2. re-wrap every relation key in the key map with the new key
 *		3. write .pkey without the previous key
 *	  The key map header records which principal key it is wrapped with,
 *	  so after a crash between steps 1 and 2 the previous key is still
 *	  found, and the next rotation call finishes the job.
 *
 *	  Locking: callers hold elliva_tde_lock().
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "elliva_crypto.h"
#include "elliva_audit.h"
#include "elliva_keys.h"
#include "lib/stringinfo.h"
#include "storage/fd.h"
#include "utils/timestamp.h"

static void
fp_to_hex(const unsigned char *fp, char *hex)
{
	for (int i = 0; i < ELLIVA_FINGERPRINT_LEN; i++)
		sprintf(hex + 2 * i, "%02x", fp[i]);
}

static bool
hex_to_fp(const char *hex, unsigned char *fp)
{
	if (strlen(hex) != ELLIVA_FINGERPRINT_LEN * 2)
		return false;
	for (int i = 0; i < ELLIVA_FINGERPRINT_LEN; i++)
	{
		unsigned int b;

		if (sscanf(hex + 2 * i, "%2x", &b) != 1)
			return false;
		fp[i] = (unsigned char) b;
	}
	return true;
}

/* set by elliva_tde_verify_principal_key() to force a provider round trip */
bool		elliva_bypass_key_cache = false;

static void
pkey_path(Oid dboid, char *path)
{
	elliva_tde_path(path, MAXPGPATH, "%u.pkey", dboid);
}

static bool
read_ref_file(const char *path, EllivaPrincipalKeyRef *ref)
{
	FILE	   *f;
	char		line[512];
	char	   *fields[8];
	char	   *save = NULL;
	int			n = 0;

	f = AllocateFile(path, "r");
	if (f == NULL)
	{
		if (errno == ENOENT)
			return false;
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not open file \"%s\": %m", path)));
	}
	if (fgets(line, sizeof(line), f) == NULL)
		line[0] = '\0';
	FreeFile(f);

	line[strcspn(line, "\r\n")] = '\0';
	for (char *tok = strtok_r(line, "\t", &save); tok && n < 8; tok = strtok_r(NULL, "\t", &save))
		fields[n++] = tok;

	memset(ref, 0, sizeof(*ref));
	if (n != 8 || strcmp(fields[0], "v1") != 0 ||
		!elliva_tde_valid_name(fields[1]) || !elliva_tde_valid_name(fields[2]) ||
		!hex_to_fp(fields[3], ref->fingerprint))
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("principal key file \"%s\" is corrupted", path)));

	strlcpy(ref->provider, fields[1], sizeof(ref->provider));
	strlcpy(ref->key_name, fields[2], sizeof(ref->key_name));
	strlcpy(ref->set_at, fields[4], sizeof(ref->set_at));
	if (strcmp(fields[5], "-") != 0)
	{
		if (!elliva_tde_valid_name(fields[5]) || !elliva_tde_valid_name(fields[6]) ||
			!hex_to_fp(fields[7], ref->prev_fingerprint))
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("principal key file \"%s\" is corrupted", path)));
		ref->has_prev = true;
		strlcpy(ref->prev_provider, fields[5], sizeof(ref->prev_provider));
		strlcpy(ref->prev_key_name, fields[6], sizeof(ref->prev_key_name));
	}
	return true;
}

bool
elliva_read_principal_ref(Oid dboid, EllivaPrincipalKeyRef *ref)
{
	char		path[MAXPGPATH];

	pkey_path(dboid, path);
	return read_ref_file(path, ref);
}

static void
write_ref(Oid dboid, const EllivaPrincipalKeyRef *ref)
{
	char		path[MAXPGPATH];
	char		fp[ELLIVA_FINGERPRINT_LEN * 2 + 1];
	char		pfp[ELLIVA_FINGERPRINT_LEN * 2 + 1];
	StringInfoData buf;

	fp_to_hex(ref->fingerprint, fp);
	initStringInfo(&buf);
	if (ref->has_prev)
	{
		fp_to_hex(ref->prev_fingerprint, pfp);
		appendStringInfo(&buf, "v1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
						 ref->provider, ref->key_name, fp, ref->set_at,
						 ref->prev_provider, ref->prev_key_name, pfp);
	}
	else
		appendStringInfo(&buf, "v1\t%s\t%s\t%s\t%s\t-\t-\t-\n",
						 ref->provider, ref->key_name, fp, ref->set_at);

	elliva_tde_ensure_dir();
	pkey_path(dboid, path);
	elliva_tde_write_file_durable(path, buf.data, buf.len);
	pfree(buf.data);
}

/* Fetch a key from its provider and check it still has the recorded fingerprint. */
static void
fetch_key_from_provider(const char *provider, const char *key_name, const unsigned char *expect_fp,
		  unsigned char *key)
{
	EllivaProvider prov;
	unsigned char fp[ELLIVA_FINGERPRINT_LEN];

	if (!elliva_get_provider(provider, &prov))
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("key provider \"%s\" does not exist", provider)));
	elliva_key_cache_count_provider_call();
	if (!elliva_provider_get_key(&prov, key_name, key))
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("key \"%s\" not found in key provider \"%s\"", key_name, provider)));
	if (expect_fp)
	{
		elliva_key_fingerprint(key, ELLIVA_PRINCIPAL_KEY_LEN, fp);
		if (memcmp(fp, expect_fp, ELLIVA_FINGERPRINT_LEN) != 0)
		{
			explicit_bzero(key, ELLIVA_PRINCIPAL_KEY_LEN);
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("key \"%s\" in key provider \"%s\" has changed", key_name, provider),
					 errdetail("Its fingerprint no longer matches the one recorded when it was set as principal key.")));
		}
		elliva_key_cache_store(fp, key);
	}
	else
	{
		elliva_key_fingerprint(key, ELLIVA_PRINCIPAL_KEY_LEN, fp);
		elliva_key_cache_store(fp, key);
	}
}

static void
fetch_key(const char *provider, const char *key_name, const unsigned char *expect_fp,
		  unsigned char *key)
{
	char		target[2 * ELLIVA_NAME_MAXLEN + 2];

	/* shared cache: the provider is asked only once per key */
	if (expect_fp && !elliva_bypass_key_cache && elliva_key_cache_lookup(expect_fp, key))
		return;

	if (!elliva_audit_key_access)
	{
		fetch_key_from_provider(provider, key_name, expect_fp, key);
		return;
	}
	snprintf(target, sizeof(target), "%s/%s", provider, key_name);
	ELLIVA_AUDITED("fetch_principal_key", target,
				   fetch_key_from_provider(provider, key_name, expect_fp, key));
}

/*
 * Load the principal key that the key map is currently wrapped with
 * (normally the current key; the previous key during an unfinished rotation).
 */
bool
elliva_load_principal_key(Oid dboid, unsigned char *key, unsigned char *fp)
{
	EllivaPrincipalKeyRef ref;
	unsigned char mapfp[ELLIVA_FINGERPRINT_LEN];

	if (!elliva_read_principal_ref(dboid, &ref))
		return false;

	if (elliva_keymap_fingerprint(dboid, mapfp) &&
		memcmp(mapfp, ref.fingerprint, ELLIVA_FINGERPRINT_LEN) != 0)
	{
		if (ref.has_prev && memcmp(mapfp, ref.prev_fingerprint, ELLIVA_FINGERPRINT_LEN) == 0)
		{
			fetch_key(ref.prev_provider, ref.prev_key_name, ref.prev_fingerprint, key);
			memcpy(fp, ref.prev_fingerprint, ELLIVA_FINGERPRINT_LEN);
			return true;
		}
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("relation key map of database %u is wrapped with an unknown principal key", dboid)));
	}

	fetch_key(ref.provider, ref.key_name, ref.fingerprint, key);
	memcpy(fp, ref.fingerprint, ELLIVA_FINGERPRINT_LEN);
	return true;
}

void
elliva_set_principal_key(Oid dboid, const char *key_name, const char *provider)
{
	EllivaPrincipalKeyRef cur;
	EllivaPrincipalKeyRef next;
	bool		have_cur;
	unsigned char new_key[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char new_fp[ELLIVA_FINGERPRINT_LEN];
	unsigned char old_key[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char old_fp[ELLIVA_FINGERPRINT_LEN];
	unsigned char map_fp[ELLIVA_FINGERPRINT_LEN];
	bool		have_map;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	fetch_key(provider, key_name, NULL, new_key);
	elliva_key_fingerprint(new_key, sizeof(new_key), new_fp);

	have_cur = elliva_read_principal_ref(dboid, &cur);
	have_map = elliva_keymap_fingerprint(dboid, map_fp);

	memset(&next, 0, sizeof(next));
	strlcpy(next.provider, provider, sizeof(next.provider));
	strlcpy(next.key_name, key_name, sizeof(next.key_name));
	memcpy(next.fingerprint, new_fp, sizeof(new_fp));
	strlcpy(next.set_at, timestamptz_to_str(GetCurrentTimestamp()), sizeof(next.set_at));

	if (have_map && memcmp(map_fp, new_fp, sizeof(new_fp)) != 0)
	{
		/* Key map must be re-wrapped: find the key it is wrapped with now. */
		if (!have_cur)
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("database %u has relation keys but no principal key reference", dboid)));
		if (!elliva_load_principal_key(dboid, old_key, old_fp))
			elog(ERROR, "elliva_tde: principal key disappeared during rotation");

		/* step 1: record new key, keep the one the map uses as "previous" */
		next.has_prev = true;
		if (memcmp(old_fp, cur.fingerprint, sizeof(old_fp)) == 0)
		{
			strlcpy(next.prev_provider, cur.provider, sizeof(next.prev_provider));
			strlcpy(next.prev_key_name, cur.key_name, sizeof(next.prev_key_name));
		}
		else
		{
			strlcpy(next.prev_provider, cur.prev_provider, sizeof(next.prev_provider));
			strlcpy(next.prev_key_name, cur.prev_key_name, sizeof(next.prev_key_name));
		}
		memcpy(next.prev_fingerprint, old_fp, sizeof(old_fp));
		write_ref(dboid, &next);

		/* step 2: re-wrap all relation keys */
		elliva_keymap_rewrap(dboid, old_key, old_fp, new_key, new_fp);
		explicit_bzero(old_key, sizeof(old_key));

		/* step 3: forget the previous key */
		next.has_prev = false;
	}
	explicit_bzero(new_key, sizeof(new_key));

	write_ref(dboid, &next);
}

bool
elliva_provider_in_use(const char *provider)
{
	DIR		   *dir;
	struct dirent *de;
	bool		used = false;

	dir = AllocateDir(ELLIVA_TDE_DIR);
	if (dir == NULL)
		return false;
	while (!used && (de = ReadDir(dir, ELLIVA_TDE_DIR)) != NULL)
	{
		char		path[MAXPGPATH];
		EllivaPrincipalKeyRef ref;
		size_t		len = strlen(de->d_name);

		if (len < 6 || strcmp(de->d_name + len - 5, ".pkey") != 0)
			continue;
		snprintf(path, sizeof(path), "%s/%s", ELLIVA_TDE_DIR, de->d_name);
		if (read_ref_file(path, &ref) &&
			(strcmp(ref.provider, provider) == 0 ||
			 (ref.has_prev && strcmp(ref.prev_provider, provider) == 0)))
			used = true;
	}
	FreeDir(dir);
	return used;
}
