/*-------------------------------------------------------------------------
 *
 * keymap.c
 *	  Per-database relation key map: $PGDATA/elliva_tde/<dboid>.map
 *
 *	  Header (40 bytes)
 *		magic "ELVKMAP1", version, database OID,
 *		fingerprint of the principal key the entries are wrapped with,
 *		entry count, CRC-32C of the header
 *	  Entry (112 bytes) per encrypted relation file
 *		tablespace OID, relation file number, flags, reserved,
 *		GCM IV, GCM tag, wrapped 512-bit relation key, CRC-32C of the entry
 *
 *	  Each relation key is wrapped with AES-256-GCM under the principal key.
 *	  The additional authenticated data is (database, tablespace, relation
 *	  file number), so a wrapped key copied to another entry fails to unwrap.
 *
 *	  The whole file is rewritten atomically on every change. That is simple
 *	  and safe; an append-only format with a shared-memory cache is planned
 *	  once the storage hook makes this a hot path.
 *
 *	  Locking: callers hold elliva_tde_lock().
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elliva_audit.h"
#include "elliva_crypto.h"
#include "elliva_keys.h"
#include "elliva_am.h"
#include "port/pg_crc32c.h"
#include "commands/dbcommands.h"
#include "storage/fd.h"
#include "lib/stringinfo.h"
#include "access/xlog.h"

#define KEYMAP_MAGIC	"ELVKMAP1"
#define KEYMAP_VERSION	1

typedef struct KeyMapHeader
{
	char		magic[8];
	uint32		version;
	Oid			dboid;
	unsigned char pk_fp[ELLIVA_FINGERPRINT_LEN];
	uint32		nentries;
	pg_crc32c	crc;
} KeyMapHeader;

typedef struct KeyMapEntry
{
	Oid			spcoid;
	uint32		relnumber;
	uint32		flags;
	uint32		reserved;
	unsigned char iv[ELLIVA_GCM_IV_LEN];
	unsigned char tag[ELLIVA_GCM_TAG_LEN];
	unsigned char wrapped[ELLIVA_REL_KEY_LEN];
	pg_crc32c	crc;
} KeyMapEntry;

StaticAssertDecl(sizeof(KeyMapHeader) == 40, "key map header must be 40 bytes");
StaticAssertDecl(sizeof(KeyMapEntry) == 112, "key map entry must be 112 bytes");

typedef struct KeyMap
{
	KeyMapHeader hdr;
	KeyMapEntry *entries;		/* palloc'd array of hdr.nentries */
} KeyMap;

static void
map_path(Oid dboid, char *path)
{
	elliva_tde_path(path, MAXPGPATH, "%u.map", dboid);
}

static pg_crc32c
crc_of(const void *data, size_t len)
{
	pg_crc32c	c;

	INIT_CRC32C(c);
	COMP_CRC32C(c, data, len);
	FIN_CRC32C(c);
	return c;
}

static void
make_aad(Oid dboid, Oid spcoid, uint32 relnumber, unsigned char *aad, size_t *aadlen)
{
	static const char label[] = "elliva_tde/relkey/v1";
	size_t		n = sizeof(label) - 1;

	memcpy(aad, label, n);
	memcpy(aad + n, &dboid, 4);
	memcpy(aad + n + 4, &spcoid, 4);
	memcpy(aad + n + 8, &relnumber, 4);
	*aadlen = n + 12;
}

/* Read the map; returns false if it does not exist. */
static bool
read_map(Oid dboid, KeyMap *map)
{
	char		path[MAXPGPATH];
	int			fd;
	struct stat st;
	char	   *buf;
	size_t		expect;

	map_path(dboid, path);
	fd = OpenTransientFile(path, O_RDONLY | PG_BINARY);
	if (fd < 0)
	{
		if (errno == ENOENT)
			return false;
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not open file \"%s\": %m", path)));
	}
	if (fstat(fd, &st) != 0)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not stat file \"%s\": %m", path)));

	buf = palloc(st.st_size > 0 ? st.st_size : 1);
	if (read(fd, buf, st.st_size) != st.st_size)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not read file \"%s\": %m", path)));
	CloseTransientFile(fd);

	if (st.st_size < (off_t) sizeof(KeyMapHeader))
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("relation key map \"%s\" is truncated", path)));

	memcpy(&map->hdr, buf, sizeof(KeyMapHeader));
	if (memcmp(map->hdr.magic, KEYMAP_MAGIC, 8) != 0 ||
		map->hdr.version != KEYMAP_VERSION ||
		map->hdr.crc != crc_of(&map->hdr, offsetof(KeyMapHeader, crc)) ||
		map->hdr.dboid != dboid)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("relation key map \"%s\" has an invalid header", path)));

	expect = sizeof(KeyMapHeader) + (size_t) map->hdr.nentries * sizeof(KeyMapEntry);
	if ((size_t) st.st_size != expect)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("relation key map \"%s\" has size %lld, expected %zu",
						path, (long long) st.st_size, expect)));

	map->entries = palloc(Max(map->hdr.nentries, 1) * sizeof(KeyMapEntry));
	memcpy(map->entries, buf + sizeof(KeyMapHeader), map->hdr.nentries * sizeof(KeyMapEntry));
	pfree(buf);

	for (uint32 i = 0; i < map->hdr.nentries; i++)
	{
		if (map->entries[i].crc != crc_of(&map->entries[i], offsetof(KeyMapEntry, crc)))
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("relation key map \"%s\": entry %u is corrupted", path, i)));
	}
	return true;
}

static void
write_map(Oid dboid, KeyMap *map)
{
	char		path[MAXPGPATH];
	size_t		len = sizeof(KeyMapHeader) + (size_t) map->hdr.nentries * sizeof(KeyMapEntry);
	char	   *buf = palloc(len);

	memcpy(map->hdr.magic, KEYMAP_MAGIC, 8);
	map->hdr.version = KEYMAP_VERSION;
	map->hdr.dboid = dboid;
	map->hdr.crc = crc_of(&map->hdr, offsetof(KeyMapHeader, crc));
	memcpy(buf, &map->hdr, sizeof(KeyMapHeader));
	for (uint32 i = 0; i < map->hdr.nentries; i++)
		map->entries[i].crc = crc_of(&map->entries[i], offsetof(KeyMapEntry, crc));
	memcpy(buf + sizeof(KeyMapHeader), map->entries, map->hdr.nentries * sizeof(KeyMapEntry));

	elliva_tde_ensure_dir();
	map_path(dboid, path);
	elliva_tde_write_file_durable(path, buf, len);
	pfree(buf);
}

static int
find_entry(KeyMap *map, EllivaRelKeyId id)
{
	for (uint32 i = 0; i < map->hdr.nentries; i++)
		if (map->entries[i].spcoid == id.spcoid && map->entries[i].relnumber == id.relnumber)
			return (int) i;
	return -1;
}

/*
 * Key name for a database from elliva_tde.default_key_name:
 * %d = database name, %o = database OID, %% = %.
 */
static void
default_key_name_for(Oid dboid, char *out, size_t outlen)
{
	const char *p = elliva_default_key_name;
	char	   *dbname = get_database_name(dboid);
	StringInfoData buf;

	initStringInfo(&buf);
	for (; *p; p++)
	{
		if (*p == '%' && p[1] == 'd')
		{
			appendStringInfoString(&buf, dbname ? dbname : "unknown");
			p++;
		}
		else if (*p == '%' && p[1] == 'o')
		{
			appendStringInfo(&buf, "%u", dboid);
			p++;
		}
		else if (*p == '%' && p[1] == '%')
		{
			appendStringInfoChar(&buf, '%');
			p++;
		}
		else
			appendStringInfoChar(&buf, *p);
	}
	strlcpy(out, buf.data, outlen);
	pfree(buf.data);
}

/*
 * The database has no principal key yet: when elliva_tde.default_key_provider
 * and elliva_tde.default_key_name are set, use that key (creating it in the
 * provider if needed). Caller holds elliva_tde_lock() exclusively.
 */
static bool
set_default_principal_key(Oid dboid)
{
	EllivaProvider prov;
	char		name[256];
	unsigned char tmp[ELLIVA_PRINCIPAL_KEY_LEN];

	if (elliva_default_key_provider == NULL || elliva_default_key_provider[0] == '\0' ||
		elliva_default_key_name == NULL || elliva_default_key_name[0] == '\0')
		return false;
	if (!LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE))
		return false;
	if (RecoveryInProgress())
		return false;
	if (!elliva_get_provider(elliva_default_key_provider, &prov))
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("elliva_tde.default_key_provider: key provider \"%s\" does not exist",
						elliva_default_key_provider)));
	default_key_name_for(dboid, name, sizeof(name));
	if (!elliva_provider_get_key(&prov, name, tmp))
		elliva_provider_create_key(&prov, name);
	explicit_bzero(tmp, sizeof(tmp));
	elliva_set_principal_key(dboid, name, elliva_default_key_provider);
	{
		char		target[ELLIVA_NAME_MAXLEN + 260];

		snprintf(target, sizeof(target), "%s/%s", elliva_default_key_provider, name);
		elliva_audit_event("set_principal_key", target, true, "default principal key (elliva_tde.default_key_name)");
	}
	ereport(LOG,
			(errmsg("elliva_tde: database \"%s\" now uses principal key \"%s\" from provider \"%s\" (elliva_tde.default_key_name)",
					get_database_name(dboid), name, elliva_default_key_provider)));
	return true;
}

static void
require_principal_key(Oid dboid, unsigned char *pk, unsigned char *fp)
{
	if (elliva_load_principal_key(dboid, pk, fp))
		return;
	if (set_default_principal_key(dboid) && elliva_load_principal_key(dboid, pk, fp))
		return;
	ereport(ERROR,
			(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
			 errmsg("no principal key is set for database \"%s\"", get_database_name(dboid)),
			 errhint("Run elliva_tde_set_principal_key() in this database first, or set elliva_tde.default_key_provider and elliva_tde.default_key_name.")));
}

void
elliva_keymap_create(Oid dboid, EllivaRelKeyId id)
{
	KeyMap		map;
	KeyMapEntry *e;
	unsigned char pk[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char fp[ELLIVA_FINGERPRINT_LEN];
	unsigned char relkey[ELLIVA_REL_KEY_LEN];
	unsigned char aad[64];
	size_t		aadlen;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	require_principal_key(dboid, pk, fp);

	if (!read_map(dboid, &map))
	{
		memset(&map.hdr, 0, sizeof(map.hdr));
		memcpy(map.hdr.pk_fp, fp, sizeof(fp));
		map.entries = palloc(sizeof(KeyMapEntry));
	}
	else if (find_entry(&map, id) >= 0)
	{
		explicit_bzero(pk, sizeof(pk));
		ereport(ERROR,
				(errcode(ERRCODE_DUPLICATE_OBJECT),
				 errmsg("relation already has an encryption key"),
				 errdetail("Tablespace %u, relation file %u.", id.spcoid, id.relnumber)));
	}

	map.entries = repalloc(map.entries, (map.hdr.nentries + 1) * sizeof(KeyMapEntry));
	e = &map.entries[map.hdr.nentries];
	memset(e, 0, sizeof(*e));
	e->spcoid = id.spcoid;
	e->relnumber = id.relnumber;

	/*
	 * XTS needs its two key halves to differ; with 512 random bits a clash
	 * is practically impossible, but OpenSSL rejects it, so check anyway.
	 */
	do
		elliva_random_bytes(relkey, sizeof(relkey));
	while (memcmp(relkey, relkey + 32, 32) == 0);

	make_aad(dboid, id.spcoid, id.relnumber, aad, &aadlen);
	elliva_key_wrap(pk, aad, aadlen, relkey, sizeof(relkey), e->iv, e->wrapped, e->tag);
	explicit_bzero(relkey, sizeof(relkey));
	explicit_bzero(pk, sizeof(pk));

	map.hdr.nentries++;
	write_map(dboid, &map);
	pfree(map.entries);
}

bool
elliva_keymap_get(Oid dboid, EllivaRelKeyId id, unsigned char *relkey)
{
	KeyMap		map;
	int			idx;
	unsigned char pk[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char fp[ELLIVA_FINGERPRINT_LEN];
	unsigned char aad[64];
	size_t		aadlen;
	bool		ok;

	Assert(LWLockHeldByMe(elliva_tde_lock()));

	if (!read_map(dboid, &map))
		return false;
	idx = find_entry(&map, id);
	if (idx < 0)
	{
		pfree(map.entries);
		return false;
	}

	require_principal_key(dboid, pk, fp);
	if (memcmp(fp, map.hdr.pk_fp, sizeof(fp)) != 0)
	{
		explicit_bzero(pk, sizeof(pk));
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("relation key map of database %u does not match its principal key", dboid)));
	}

	make_aad(dboid, id.spcoid, id.relnumber, aad, &aadlen);
	ok = elliva_key_unwrap(pk, aad, aadlen, map.entries[idx].iv, map.entries[idx].wrapped,
						   ELLIVA_REL_KEY_LEN, map.entries[idx].tag, relkey);
	explicit_bzero(pk, sizeof(pk));
	pfree(map.entries);

	if (!ok)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("encryption key of relation %u/%u failed authentication",
						id.spcoid, id.relnumber),
				 errdetail("The key map entry was modified, moved, or wrapped with another key.")));
	return true;
}

bool
elliva_keymap_delete(Oid dboid, EllivaRelKeyId id)
{
	KeyMap		map;
	int			idx;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	if (!read_map(dboid, &map))
		return false;
	idx = find_entry(&map, id);
	if (idx < 0)
	{
		pfree(map.entries);
		return false;
	}
	memmove(&map.entries[idx], &map.entries[idx + 1],
			(map.hdr.nentries - idx - 1) * sizeof(KeyMapEntry));
	map.hdr.nentries--;
	write_map(dboid, &map);
	pfree(map.entries);
	return true;
}

List *
elliva_keymap_list(Oid dboid)
{
	KeyMap		map;
	List	   *result = NIL;

	Assert(LWLockHeldByMe(elliva_tde_lock()));

	if (!read_map(dboid, &map))
		return NIL;
	for (uint32 i = 0; i < map.hdr.nentries; i++)
	{
		EllivaKeyMapEntryInfo *info = palloc(sizeof(EllivaKeyMapEntryInfo));

		info->id.spcoid = map.entries[i].spcoid;
		info->id.relnumber = map.entries[i].relnumber;
		info->flags = map.entries[i].flags;
		result = lappend(result, info);
	}
	pfree(map.entries);
	return result;
}

void
elliva_keymap_rewrap(Oid dboid,
					 const unsigned char *old_pk, const unsigned char *old_fp,
					 const unsigned char *new_pk, const unsigned char *new_fp)
{
	KeyMap		map;
	unsigned char relkey[ELLIVA_REL_KEY_LEN];
	unsigned char aad[64];
	size_t		aadlen;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	if (!read_map(dboid, &map))
		return;
	if (memcmp(map.hdr.pk_fp, old_fp, ELLIVA_FINGERPRINT_LEN) != 0)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("relation key map of database %u is not wrapped with the expected principal key", dboid)));

	for (uint32 i = 0; i < map.hdr.nentries; i++)
	{
		KeyMapEntry *e = &map.entries[i];

		make_aad(dboid, e->spcoid, e->relnumber, aad, &aadlen);
		if (!elliva_key_unwrap(old_pk, aad, aadlen, e->iv, e->wrapped, ELLIVA_REL_KEY_LEN,
							   e->tag, relkey))
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("encryption key of relation %u/%u failed authentication during rotation",
							e->spcoid, e->relnumber)));
		elliva_key_wrap(new_pk, aad, aadlen, relkey, sizeof(relkey), e->iv, e->wrapped, e->tag);
	}
	explicit_bzero(relkey, sizeof(relkey));

	memcpy(map.hdr.pk_fp, new_fp, ELLIVA_FINGERPRINT_LEN);
	write_map(dboid, &map);
	pfree(map.entries);
}

/*
 * Data-key generations live under the reserved tablespace OID 0
 * (relnumber = generation). Mark one generation as current (flag bit 1).
 */
void
elliva_keymap_set_current_data_key(Oid dboid, uint32 gen)
{
	KeyMap		map;
	bool		found = false;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	if (!read_map(dboid, &map))
		elog(ERROR, "elliva_tde: no key map for database %u", dboid);
	for (uint32 i = 0; i < map.hdr.nentries; i++)
	{
		KeyMapEntry *e = &map.entries[i];

		if (OidIsValid(e->spcoid))
			continue;
		if (e->relnumber == gen)
		{
			e->flags |= 1;
			found = true;
		}
		else
			e->flags &= ~1u;
	}
	if (!found)
		elog(ERROR, "elliva_tde: data key generation %u not found", gen);
	write_map(dboid, &map);
	pfree(map.entries);
}

bool
elliva_keymap_fingerprint(Oid dboid, unsigned char *fp)
{
	KeyMap		map;

	if (!read_map(dboid, &map))
		return false;
	memcpy(fp, map.hdr.pk_fp, ELLIVA_FINGERPRINT_LEN);
	pfree(map.entries);
	return true;
}
