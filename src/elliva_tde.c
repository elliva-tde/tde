/*-------------------------------------------------------------------------
 *
 * elliva_tde.c
 *	  Module load, shared memory, WAL resource manager and file helpers.
 *
 *	  WAL: every change to a file in $PGDATA/elliva_tde (key providers,
 *	  principal-key references, key maps) is written to WAL as a full image
 *	  of the new file before the file itself is replaced. Redo writes the
 *	  same file, so standbys, crash recovery and point-in-time recovery
 *	  always have the same keys as the primary at that point in WAL. The
 *	  files hold no plaintext keys (key maps hold wrapped keys only).
 *
 *	  Shared memory: a small cache of principal keys, keyed by their
 *	  fingerprint, so the key provider (e.g. Vault) is asked once rather
 *	  than once per connection; and a counter that changes whenever a key
 *	  map changes, so backends know to reload their cached data keys.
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

#include "access/xlog.h"
#include "access/xlog_internal.h"
#include "access/xloginsert.h"
#include "access/xlogreader.h"
#include "elliva_tde.h"
#include "elliva_am.h"
#include "elliva_audit.h"
#include "elliva_crypto.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "port/atomics.h"
#include "storage/fd.h"
#include "storage/ipc.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "storage/spin.h"
#include "utils/guc.h"

PG_MODULE_MAGIC;

#define ELLIVA_LWLOCK_TRANCHE	"elliva_tde"

/* WAL record types (high bits of xl_info) */
#define XLOG_ELLIVA_WRITE_FILE	0x10

typedef struct EllivaShared
{
	slock_t		mutex;			/* protects the cache */
	int			next;			/* next slot to replace */
	pg_atomic_uint64 hits;
	pg_atomic_uint64 provider_calls;
	pg_atomic_uint64 keymap_version;
	EllivaKeyCacheEntry cache[ELLIVA_KEY_CACHE_SIZE];
} EllivaShared;

static shmem_request_hook_type prev_shmem_request_hook = NULL;
static shmem_startup_hook_type prev_shmem_startup_hook = NULL;
static LWLock *elliva_lock = NULL;
static EllivaShared *shared = NULL;

static int	elliva_rmgr_id = RM_EXPERIMENTAL_ID;
bool		elliva_key_cache_enabled = true;

void		_PG_init(void);
extern void elliva_enc_types_init(void);

static void elliva_redo(XLogReaderState *record);
static void elliva_desc(StringInfo buf, XLogReaderState *record);
static const char *elliva_identify(uint8 info);

static RmgrData elliva_rmgr = {
	.rm_name = "elliva_tde",
	.rm_redo = elliva_redo,
	.rm_desc = elliva_desc,
	.rm_identify = elliva_identify,
};

static void
elliva_shmem_request(void)
{
	if (prev_shmem_request_hook)
		prev_shmem_request_hook();
	RequestNamedLWLockTranche(ELLIVA_LWLOCK_TRANCHE, 1);
	RequestAddinShmemSpace(MAXALIGN(sizeof(EllivaShared)));
}

static void
elliva_shmem_startup(void)
{
	bool		found;

	if (prev_shmem_startup_hook)
		prev_shmem_startup_hook();

	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
	shared = ShmemInitStruct("elliva_tde", sizeof(EllivaShared), &found);
	if (!found)
	{
		memset(shared, 0, sizeof(EllivaShared));
		SpinLockInit(&shared->mutex);
		pg_atomic_init_u64(&shared->hits, 0);
		pg_atomic_init_u64(&shared->provider_calls, 0);
		pg_atomic_init_u64(&shared->keymap_version, 1);
	}
	LWLockRelease(AddinShmemInitLock);
}

static void
selftest_log(const char *name, bool ok, void *arg)
{
	if (!ok)
		ereport(LOG, (errmsg("elliva_tde: crypto self-test \"%s\" FAILED", name)));
}

static bool elliva_restore_mode = false;

void
_PG_init(void)
{
	int			failures;

	if (!process_shared_preload_libraries_in_progress)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("elliva_tde must be loaded via shared_preload_libraries"),
				 errhint("Add elliva_tde to shared_preload_libraries in postgresql.conf and restart the server.")));

	/* Power-on self-test: refuse to start with broken cryptography. */
	failures = elliva_crypto_selftest(selftest_log, NULL);
	if (failures > 0)
		ereport(FATAL,
				(errmsg("elliva_tde: %d cryptographic self-test(s) failed; server not started", failures)));

	DefineCustomIntVariable("elliva_tde.wal_rmgr_id",
							"WAL resource manager ID used for elliva_tde key changes.",
							"Must be the same on primary and standbys; change only if another extension uses it.",
							&elliva_rmgr_id, RM_EXPERIMENTAL_ID, RM_MIN_CUSTOM_ID, RM_MAX_CUSTOM_ID,
							PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("elliva_tde.key_cache",
							 "Cache principal keys in shared memory so the key provider is asked once.",
							 NULL, &elliva_key_cache_enabled, true, PGC_SIGHUP, 0, NULL, NULL, NULL);

	DefineCustomBoolVariable("elliva_tde.restore_mode",
							 "Set by elliva-backup.sh while restoring a logical backup.",
							 "Tables are not given the re-randomize trigger when created; the dump creates it itself.",
							 &elliva_restore_mode, false, PGC_USERSET, 0, NULL, NULL, NULL);

	elliva_enc_types_init();
	elliva_am_init();
	elliva_audit_init_gucs();
	/* after every elliva_tde.* parameter is defined */
	MarkGUCPrefixReserved("elliva_tde");

	RegisterCustomRmgr(elliva_rmgr_id, &elliva_rmgr);

	prev_shmem_request_hook = shmem_request_hook;
	shmem_request_hook = elliva_shmem_request;
	prev_shmem_startup_hook = shmem_startup_hook;
	shmem_startup_hook = elliva_shmem_startup;

#ifdef ELLIVA_HAVE_STORAGE_HOOKS
	ereport(LOG, (errmsg("elliva_tde %s loaded (Elliva Server API %d, storage hooks available)",
						 ELLIVA_TDE_VERSION, ELLIVA_API_VERSION)));
#else
	ereport(LOG, (errmsg("elliva_tde %s loaded (community server: key management only, no storage hooks)",
						 ELLIVA_TDE_VERSION)));
#endif
}

/* The single lock that serialises all changes to files in $PGDATA/elliva_tde. */
LWLock *
elliva_tde_lock(void)
{
	if (elliva_lock == NULL)
		elliva_lock = &(GetNamedLWLockTranche(ELLIVA_LWLOCK_TRANCHE))->lock;
	return elliva_lock;
}

/* ------------------------------------------------------------------------
 * Key cache
 * ------------------------------------------------------------------------
 */
bool
elliva_key_cache_lookup(const unsigned char *fp, unsigned char *key)
{
	bool		found = false;

	if (!elliva_key_cache_enabled || shared == NULL)
		return false;
	SpinLockAcquire(&shared->mutex);
	for (int i = 0; i < ELLIVA_KEY_CACHE_SIZE; i++)
	{
		if (shared->cache[i].used && memcmp(shared->cache[i].fp, fp, 16) == 0)
		{
			memcpy(key, shared->cache[i].key, 32);
			found = true;
			break;
		}
	}
	SpinLockRelease(&shared->mutex);
	if (found)
		pg_atomic_fetch_add_u64(&shared->hits, 1);
	return found;
}

void
elliva_key_cache_store(const unsigned char *fp, const unsigned char *key)
{
	if (!elliva_key_cache_enabled || shared == NULL)
		return;
	SpinLockAcquire(&shared->mutex);
	for (int i = 0; i < ELLIVA_KEY_CACHE_SIZE; i++)
	{
		if (shared->cache[i].used && memcmp(shared->cache[i].fp, fp, 16) == 0)
		{
			SpinLockRelease(&shared->mutex);
			return;
		}
	}
	{
		EllivaKeyCacheEntry *e = &shared->cache[shared->next];

		e->used = true;
		memcpy(e->fp, fp, 16);
		memcpy(e->key, key, 32);
		shared->next = (shared->next + 1) % ELLIVA_KEY_CACHE_SIZE;
	}
	SpinLockRelease(&shared->mutex);
}

void
elliva_key_cache_reset(void)
{
	if (shared == NULL)
		return;
	SpinLockAcquire(&shared->mutex);
	explicit_bzero(shared->cache, sizeof(shared->cache));
	shared->next = 0;
	SpinLockRelease(&shared->mutex);
}

void
elliva_key_cache_stats(int *entries, uint64 *hits, uint64 *provider_calls)
{
	int			n = 0;

	*entries = 0;
	*hits = *provider_calls = 0;
	if (shared == NULL)
		return;
	SpinLockAcquire(&shared->mutex);
	for (int i = 0; i < ELLIVA_KEY_CACHE_SIZE; i++)
		if (shared->cache[i].used)
			n++;
	SpinLockRelease(&shared->mutex);
	*entries = n;
	*hits = pg_atomic_read_u64(&shared->hits);
	*provider_calls = pg_atomic_read_u64(&shared->provider_calls);
}

void
elliva_key_cache_count_provider_call(void)
{
	if (shared)
		pg_atomic_fetch_add_u64(&shared->provider_calls, 1);
}

uint64
elliva_keymap_version(void)
{
	return shared ? pg_atomic_read_u64(&shared->keymap_version) : 0;
}

/* ------------------------------------------------------------------------
 * Files
 * ------------------------------------------------------------------------
 */
void
elliva_tde_ensure_dir(void)
{
	struct stat st;

	if (stat(ELLIVA_TDE_DIR, &st) == 0)
	{
		if (!S_ISDIR(st.st_mode))
			ereport(ERROR, (errmsg("\"%s\" exists but is not a directory", ELLIVA_TDE_DIR)));
		return;
	}
	if (MakePGDirectory(ELLIVA_TDE_DIR) < 0 && errno != EEXIST)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not create directory \"%s\": %m", ELLIVA_TDE_DIR)));
	fsync_fname(ELLIVA_TDE_DIR, true);
	fsync_fname(".", true);
}

void
elliva_tde_path(char *buf, size_t len, const char *fmt,...)
{
	va_list		ap;
	int			n;

	n = snprintf(buf, len, "%s/", ELLIVA_TDE_DIR);
	va_start(ap, fmt);
	vsnprintf(buf + n, len - n, fmt, ap);
	va_end(ap);
}

static void
write_file_raw(const char *path, const void *data, size_t len)
{
	char		tmppath[MAXPGPATH];
	int			fd;
	size_t		done = 0;

	snprintf(tmppath, sizeof(tmppath), "%s.tmp", path);
	fd = OpenTransientFile(tmppath, O_CREAT | O_TRUNC | O_WRONLY | PG_BINARY);
	if (fd < 0)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not create file \"%s\": %m", tmppath)));

	while (done < len)
	{
		ssize_t		w = write(fd, (const char *) data + done, len - done);

		if (w < 0)
		{
			if (errno == EINTR)
				continue;
			ereport(ERROR,
					(errcode_for_file_access(),
					 errmsg("could not write file \"%s\": %m", tmppath)));
		}
		done += w;
	}

	if (pg_fsync(fd) != 0)
		ereport(data_sync_elevel(ERROR),
				(errcode_for_file_access(),
				 errmsg("could not fsync file \"%s\": %m", tmppath)));
	if (CloseTransientFile(fd) != 0)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not close file \"%s\": %m", tmppath)));

	(void) durable_rename(tmppath, path, ERROR);
}

static bool
is_pgdata_key_file(const char *path)
{
	size_t		n = strlen(ELLIVA_TDE_DIR);

	return strncmp(path, ELLIVA_TDE_DIR, n) == 0 && path[n] == '/' &&
		strchr(path + n + 1, '/') == NULL;
}

static void
after_file_change(const char *path)
{
	size_t		len = strlen(path);

	if (shared && len > 4 && strcmp(path + len - 4, ".map") == 0)
		pg_atomic_fetch_add_u64(&shared->keymap_version, 1);
}

/*
 * Write a file atomically and durably. Files inside $PGDATA/elliva_tde are
 * WAL-logged first (full image), so standbys and recovery get them too.
 * Other files (the file key provider's key file) are never WAL-logged.
 */
void
elliva_tde_write_file_durable(const char *path, const void *data, size_t len)
{
	if (is_pgdata_key_file(path) && !RecoveryInProgress())
	{
		const char *name = path + strlen(ELLIVA_TDE_DIR) + 1;
		uint32		namelen = (uint32) strlen(name);
		uint32		datalen = (uint32) len;
		XLogRecPtr	lsn;

		XLogBeginInsert();
		XLogRegisterData((char *) &namelen, sizeof(namelen));
		XLogRegisterData((char *) &datalen, sizeof(datalen));
		XLogRegisterData((char *) name, namelen);
		if (len > 0)
			XLogRegisterData((char *) data, datalen);
		lsn = XLogInsert(elliva_rmgr_id, XLOG_ELLIVA_WRITE_FILE);
		XLogFlush(lsn);
	}

	write_file_raw(path, data, len);
	after_file_change(path);
}

/* ------------------------------------------------------------------------
 * WAL redo
 * ------------------------------------------------------------------------
 */
static bool
parse_record(XLogReaderState *record, char *name, const char **data, uint32 *datalen)
{
	const char *p = XLogRecGetData(record);
	size_t		total = XLogRecGetDataLen(record);
	uint32		namelen;

	if (total < 8)
		return false;
	memcpy(&namelen, p, 4);
	memcpy(datalen, p + 4, 4);
	if (namelen == 0 || namelen >= MAXPGPATH - 32 || 8 + (size_t) namelen + *datalen != total)
		return false;
	memcpy(name, p + 8, namelen);
	name[namelen] = '\0';
	*data = p + 8 + namelen;
	return strchr(name, '/') == NULL && strstr(name, "..") == NULL;
}

static void
elliva_redo(XLogReaderState *record)
{
	uint8		info = XLogRecGetInfo(record) & ~XLR_INFO_MASK;
	char		name[MAXPGPATH];
	char		path[MAXPGPATH];
	const char *data;
	uint32		datalen;

	if (info != XLOG_ELLIVA_WRITE_FILE)
		elog(PANIC, "elliva_tde redo: unknown record type %u", info);
	if (!parse_record(record, name, &data, &datalen))
		elog(PANIC, "elliva_tde redo: malformed record");

	elliva_tde_ensure_dir();
	elliva_tde_path(path, sizeof(path), "%s", name);
	write_file_raw(path, data, datalen);
	after_file_change(path);
	if (shared)
		elliva_key_cache_reset();	/* keys may have changed (rotation) */
}

static void
elliva_desc(StringInfo buf, XLogReaderState *record)
{
	char		name[MAXPGPATH];
	const char *data;
	uint32		datalen;

	if (parse_record(record, name, &data, &datalen))
		appendStringInfo(buf, "write %s/%s (%u bytes)", ELLIVA_TDE_DIR, name, datalen);
	else
		appendStringInfoString(buf, "malformed");
}

static const char *
elliva_identify(uint8 info)
{
	if ((info & ~XLR_INFO_MASK) == XLOG_ELLIVA_WRITE_FILE)
		return "WRITE_KEY_FILE";
	return NULL;
}

/* Provider and key names: 1-63 characters of [A-Za-z0-9_.-]. */
bool
elliva_tde_valid_name(const char *name)
{
	size_t		len = strlen(name);

	if (len == 0 || len > ELLIVA_NAME_MAXLEN)
		return false;
	for (const char *p = name; *p; p++)
	{
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
			  (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == '.'))
			return false;
	}
	return true;
}
