# elliva_tde

Data encryption for **community PostgreSQL**, by Elliva Software Consulting
([ellivainc.com](https://ellivainc.com)). Open source under the PostgreSQL Licence.

> **Status: 0.8.2 preview.** All 265 automated tests pass on PostgreSQL 16. Before
> production, run the test suites on your own PostgreSQL version (18 is the target) and
> test your key service (AWS KMS, Azure Key Vault, Vault, HSM) for real: those were
> tested here against simulated services. See "Testing" below and `CHANGELOG.md`.

**Version 0.8.2.** Two ways to encrypt data, both on unmodified community
PostgreSQL (PGDG packages), with no server patches:

- **Encrypted tables** (`elliva_heap`, new in 0.5): every column of every row is
  encrypted, whatever its type. Applications see normal types. B-tree indexes on
  these tables store encrypted keys (`elliva_btree`).
- **Encrypted column types** (`enc_*`): chosen columns of ordinary tables, with a
  separate decrypt privilege.

Either way, the data is ciphertext in table files, indexes, TOAST, WAL and base
backups. What it protects and what it does not: `docs/threat-model.md`. Step-by-step
installation: `docs/runbook.md`.

| Milestone | Content | Status |
|---|---|---|
| 0.1 | Crypto library, key providers, per-database principal keys, rotation, key map | done |
| 0.2 | Encrypted column types, decrypt privilege, upgrade from 0.1 | done |
| 0.3 | Per-row encryption, 6 more types, table-level encryption, KMS command provider (Vault/OpenBao) | done |
| 0.4 | Key changes in WAL (standbys, PITR), shared-memory key cache, data-key rotation, compatibility views | done |
| 0.5 | Encrypted tables (`elliva_heap`) and encrypted B-tree indexes (`elliva_btree`) | done |
| 0.6 | Encrypt every table of the instance by default; default principal keys; whole-database conversion | done |
| 0.7 | Online conversion of existing tables, conversion planner, parallel runner, pg_repack guard | done |
| 0.8 | HSM key provider (PKCS#11), hash-chained audit log of key operations, security-officer role and separation of duties, compliance report | done |
| **0.8.2** | **AWS KMS and Azure Key Vault providers, encrypted logical and physical backups with per-backup keys, key inventory, advanced benchmark** | **this release** |
| 0.9 | Dual control (2 of N) for key changes, FIPS 140-3 mode, key-rotation policy and alerts | next |
| 1.0 | Hardening, performance work, RPM packages, documentation | |

## Install with yum / dnf

For RHEL, Rocky Linux, AlmaLinux, Oracle Linux and CentOS Stream 8, 9 and 10
(x86_64) with PostgreSQL 18 from the official PostgreSQL (PGDG) repository:

```bash
# 1. PostgreSQL repository (skip if PostgreSQL 18 is already installed from PGDG)
sudo dnf install -y https://download.postgresql.org/pub/repos/yum/reporpms/EL-$(rpm -E %rhel)-x86_64/pgdg-redhat-repo-latest.noarch.rpm

# 2. Elliva repository
sudo curl -o /etc/yum.repos.d/elliva-tde.repo https://elliva-tde.github.io/yum/elliva-tde.repo

# 3. Install (the first install asks once to import the Elliva signing key: answer y)
sudo dnf install elliva_tde_18
```

The package installs into `/usr/pgsql-18`: the extension, its SQL files, and the
tools (`elliva-encrypt-instance.sh`, `elliva-backup.sh`, `elliva_crypt`, ...) in
`/usr/pgsql-18/bin`. Then load it into PostgreSQL:

```bash
# postgresql.conf
shared_preload_libraries = 'elliva_tde'       # keep any existing entries, comma-separated

sudo systemctl restart postgresql-18
psql -c "CREATE EXTENSION elliva_tde;"
```

Next steps (key provider, keys, encrypting tables): `docs/runbook.md`.
Packages are signed; the repository is at https://elliva-tde.github.io/yum.
To build from source instead, see "Testing" below and `docs/runbook.md`.
Maintainers: building and publishing the packages is described in `packaging/README.md`.

## What is and is not encrypted

| Encrypted | Not encrypted |
|---|---|
| Every column of `elliva_heap` tables: table and TOAST files, WAL, backups; keys of their B-tree indexes (`elliva_btree`) | Hash indexes store hash codes of values (not the values); NULL markers; row and page counts |
| Values of `enc_*` columns, everywhere PostgreSQL stores them: table and TOAST files, B-tree and hash indexes, WAL, backups, temporary sort files | Other columns; table, column and index names (catalogs) |
| | Plain values in server memory and in query results sent to authorised clients |
| | Literal values inside SQL text if statement logging is on (`log_statement`) |
| | Temporary files of large sorts and hash joins on `elliva_heap` tables (`pgsql_tmp`): use an encrypted volume or `temp_tablespaces` on one |

Protect the rest of the disk with volume encryption: see `docs/luks-runbook.md`.

## Cloud keys, encrypted backups and key inventory (0.8.2)

### AWS KMS and Azure Key Vault

Two ways to keep the master key in the cloud:

| Style | How | Provider function |
|---|---|---|
| **Envelope** (recommended) | The KMS key never leaves AWS KMS / Azure Key Vault. elliva_tde makes a random 256-bit principal key, the KMS wraps it, and only the wrapped copy is stored in `$PGDATA/elliva_tde/kms_<provider>.keys` (WAL-logged, so standbys have it). Every key fetch asks the KMS to unwrap it. Disabling the KMS key makes the data unreadable. | `elliva_tde_add_global_key_provider_awskms(name, key_id, region, profile)`, `elliva_tde_add_global_key_provider_azurekv(name, vault, key_name)` |
| **Secret** | The principal key is stored as a secret in AWS Secrets Manager or Azure Key Vault. | `elliva_tde_add_global_key_provider_aws_secrets(name, region)`, `elliva_tde_add_global_key_provider_azure_secrets(name, vault)` |

```sql
-- AWS KMS: key ARN or alias; the server needs kms:Encrypt and kms:Decrypt on it
SELECT elliva_tde_add_global_key_provider_awskms('aws-kms', 'alias/elliva-tde', 'ap-south-1');
-- Azure Key Vault: RSA key (or AES on Managed HSM); role "Key Vault Crypto User"
SELECT elliva_tde_add_global_key_provider_azurekv('azure-kv', 'elliva-prod-kv', 'elliva-tde-kek');

SELECT elliva_tde_create_key('salesdb-key-2026', 'aws-kms');
SELECT elliva_tde_set_principal_key('salesdb-key-2026', 'aws-kms');
```

The provider calls helper scripts installed next to `psql`
(`elliva-kms-aws.sh`, `elliva-kms-azure.sh`, `elliva-keyprovider-aws-secrets.sh`,
`elliva-keyprovider-azure-secrets.sh`). They use the AWS CLI v2 / Azure CLI, read
settings from `/etc/elliva/aws.env` and `/etc/elliva/azure.env` (owner postgres,
mode 0600), and pass keys only on stdin/stdout. Prefer an EC2 instance role or an
Azure managed identity (`ELLIVA_AZ_LOGIN=identity`) to stored credentials. Each
script's header lists the exact IAM / Key Vault permissions needed. With the key
cache on (default) the KMS is asked once per key after a restart, not per query.

### Encrypted backups (`elliva-backup.sh`)

Every backup gets its **own random AES-256 key**. The key is wrapped by a master
key from any key provider (file, Vault, HSM, AWS KMS, Azure Key Vault); the
wrapped copy is written into the backup file's header and recorded in the key
inventory. The backup is streamed through `elliva_crypt` (AES-256-GCM in 1 MiB
authenticated chunks), so it is never written unencrypted, and any change,
reordering or truncation is detected on restore.

```bash
# once: a master key for backups (may live in AWS KMS, Azure, HSM, ...)
psql -c "SELECT elliva_tde_create_key('backup-master-2026', 'aws-kms')"

elliva-backup.sh logical  -d salesdb -p aws-kms -k backup-master-2026 -l "daily RET-35" -o /backup/salesdb.ebk
elliva-backup.sh physical          -p aws-kms -k backup-master-2026 -l "weekly full"  -o /backup/cluster.ebk
elliva-backup.sh verify  -i /backup/salesdb.ebk          # opens the key, authenticates every chunk
elliva-backup.sh list                                    # what elliva_tde_backups shows

createdb salesdb_restored
elliva-backup.sh restore-logical  -i /backup/salesdb.ebk -d salesdb_restored -T aws-kms:salesdb-key-2026
elliva-backup.sh restore-physical -i /backup/cluster.ebk -D /pgdata/restore1
```

- Restoring needs the backup file **and** access to the master key through a
  server running elliva_tde with the same provider (`-K DB` names the database used
  to open the key, default `postgres`). Deleting or disabling the master key in the
  KMS destroys every backup made with it (crypto-shredding).
- A logical backup holds decrypted values (that is how `pg_dump` works); they are
  encrypted again on load with the target database's own principal key, which `-T`
  sets if the target has none. A physical backup keeps the data files encrypted
  as they are, plus the `elliva_tde` key directory; the restored cluster needs
  access to the same key providers.
- `restore-physical` authenticates the whole file before writing anything.
- Defaults (`ELLIVA_BACKUP_PROVIDER`, `ELLIVA_BACKUP_KEY`, `ELLIVA_BACKUP_DIR`,
  `ELLIVA_BACKUP_KEYDB`) can go in `/etc/elliva/backup.env`.
- Members of the role `elliva_tde_backup_operator` may create and open backup keys
  and nothing else; give the backup OS user that role (plus REPLICATION for
  physical backups, `pg_read_all_data` for logical ones) instead of superuser. A
  logical backup of `enc_*` columns also needs the decrypt privilege in each
  database it dumps (`GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO
  backup_user;`), because pg_dump reads plain values; physical backups do not.
  Every create and open is in the audit log.
- `pg_basebackup -D - -Ft` (used for physical backups) supports one tablespace; for
  clusters with extra tablespaces back up with your usual tool onto encrypted storage.

### Key inventory

One view lists every key of the cluster, without key material:

```sql
SELECT key_class, key_name, provider_name, provider_type, database, status, created_at, last_used, detail
  FROM elliva_tde_key_inventory;
```

| key_class | What |
|---|---|
| key provider | each provider and where its keys live |
| principal key | current (and previous) principal key of **every** database, its fingerprint, when it was set and last fetched (from the audit log) |
| data key | data-key generations of every database (current / retired) and how many relation keys exist |
| backup key | every backup made with `elliva-backup.sh`: kind, label, master key, status (started / completed / failed), size |

Keys of a dropped database show status `database dropped`: their files are kept on
purpose, because point-in-time recovery to before the drop still needs them.

`elliva_tde_backups` shows the backups alone. A key provider that backups still
need cannot be deleted. The compliance report gains a *Backups* check and knows
the cloud providers.

### Advanced performance analysis

`tools/elliva-benchmark-advanced.sh` (installed as `elliva-benchmark-advanced.sh`)
adds to the 0.8.1 benchmark: throughput and p50/p95/p99 latency at several client
counts, CPU per transaction split into user and system time, WAL per row and per
transaction, shared-buffer hit ratio, index build and VACUUM time, key-provider
round trip, and encrypted backup/restore time against plain `pg_dump`, with an
HTML report with charts.

```bash
PGHOST=/run/postgresql elliva-benchmark-advanced.sh --provider kf --rows 1000000 \
    --clients-list 1,2,4,8,16,32 --duration 60 --backup-key kf:backup-master-2026 \
    --restart-cmd "sudo systemctl restart postgresql-18" --logo elliva-logo.jpg
```

## Banking controls (0.8)

### HSM key provider (PKCS#11)

The principal keys are protected by an AES-256 key that lives in a hardware
security module (Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM, or any
PKCS#11 v2.20+ module) and never leaves it. elliva_tde generates each principal
key, has the HSM encrypt it (`CKM_AES_CBC_PAD`), and stores only that wrapped
form in `$PGDATA/elliva_tde/pkcs11_<provider>.keys`. The file is WAL-logged, so
standbys and PITR get it; they need access to the same HSM key.

The HSM administrator creates the wrapping key once (AES-256, label of your
choice, `CKA_ENCRYPT`/`CKA_DECRYPT` true, `CKA_EXTRACTABLE` false) and gives the
postgres OS user the token PIN in a file:

```bash
install -m 600 -o postgres -g postgres /dev/null /etc/elliva/hsm.pin
echo -n 'the-user-pin' > /etc/elliva/hsm.pin
```

```sql
SELECT elliva_tde_add_global_key_provider_pkcs11(
         'hsm',                                  -- provider name
         '/opt/safenet/lunaclient/lib/libCryptoki2_64.so',   -- vendor module
         'BANK-PART-1',                          -- token label, or 'slot:<id>'
         'elliva-wrap',                          -- label of the AES key in the HSM
         '/etc/elliva/hsm.pin');                 -- PIN file, mode 0600
SELECT elliva_tde_create_key('salesdb-key', 'hsm');
SELECT elliva_tde_set_principal_key('salesdb-key', 'hsm');
```

For a test without hardware, SoftHSM2 works the same way:

```bash
softhsm2-util --init-token --free --label ELLIVA-TEST --so-pin 0000 --pin 1234
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so --token-label ELLIVA-TEST --login --pin 1234 \
  --keygen --key-type AES:32 --label elliva-wrap --usage-decrypt
```

If the HSM is unreachable, running servers keep working from the key cache; a
restarted server cannot read encrypted data until the HSM is back (the error
names the provider and the PKCS#11 call that failed).

### Audit log of key operations

Every key operation is written to `$PGDATA/elliva_tde/audit.log` (mode 0600) and,
as `elliva_tde audit: ...` lines, to the server log, whether it succeeded or
failed: providers added or deleted, keys created, principal keys set or
rotated, data keys rotated or retired, key-cache resets, and (with
`elliva_tde.audit_key_access = on`, the default) every fetch of a principal key
from its provider, including failed HSM or Vault access. Each record holds the
time (UTC), database, session and current user, client address, operation,
target, result and error.

Records are hash-chained (SHA-256 over the previous hash and the record), so a
changed, removed or inserted line is detected:

```sql
SELECT * FROM elliva_tde_audit_log() ORDER BY seq DESC LIMIT 20;
SELECT * FROM elliva_tde_audit_verify();   -- valid, first_bad_line, last_hash
```

Ship the server log to the SIEM (`log_destination = 'syslog'` or `'csvlog'`);
the SIEM's copy is the external anchor: compare its last hash with
`elliva_tde_audit_verify().last_hash`. Settings (postgresql.conf only):
`elliva_tde.audit` (on), `elliva_tde.audit_key_access` (on). The audit log is
per server; standbys keep their own.

### Security officer and separation of duties

The role `elliva_tde_security_officer` (NOLOGIN, created by the extension) may
run the key-management functions, the audit functions and the compliance
report. It has no access to table data. Grant it to the bank's key custodians:

```sql
CREATE ROLE key_custodian1 LOGIN PASSWORD '...';
GRANT elliva_tde_security_officer TO key_custodian1;
```

With `elliva_tde.separation_of_duties = on` (postgresql.conf, restart), key
management is reserved to members of that role **who are not superusers**:
DBAs run the database but cannot create, rotate or retire keys, and each
refused attempt is audited. `SELECT * FROM elliva_tde_key_admin_check()`
tells a user whether they may manage keys and why not.

A PostgreSQL superuser can still change server settings and files; this
control is enforced at the SQL level and every change is audited. For a hard
guarantee, keep the HSM PIN or Vault credentials away from DBAs as well.

### Compliance report

```sql
SELECT * FROM elliva_tde_compliance_report();        -- current database
SELECT * FROM elliva_tde_compliance_report(180);     -- warn on principal keys older than 180 days
```

Checks: principal key set, reachable, not mid-rotation, its age and provider
type; data-key generations; `encrypt_all_tables`; tables not yet encrypted;
plaintext indexes and planner statistics on encrypted tables; separation of
duties, security officers, SSL; audit settings and the audit log's hash chain.

For the whole instance, as one HTML file for auditors (run on the database
server as postgres, so the data directory can be checked for an encrypted
volume and correct permissions):

```bash
tools/elliva-compliance-report.sh -o /tmp/compliance.html --title "Bank name" --logo logo.png
```

The script exits non-zero when any check fails, so it can run from cron or a
monitoring system.

## Converting existing tables with minimal downtime (0.7)

```sql
-- 1. plan: method and estimated time per table (measures this server's speed)
SELECT * FROM elliva_tde_encrypt_plan();

-- 2. large table with a primary key: stays readable and writable throughout
CALL elliva_tde_encrypt_table_online('public.orders');
SELECT * FROM elliva_tde_conversion_progress;        -- from another session
```

```bash
# whole instance: small tables rewritten 4 at a time, large ones online
tools/elliva-encrypt-instance.sh --dry-run                 # the plan, nothing changes
tools/elliva-encrypt-instance.sh --parallel 4 --online     # maintenance window recommended
```

How online conversion works:

1. An encrypted shadow table with the same column layout is created, and a
   trigger records the key of every row inserted, updated or deleted from then on.
2. Rows are copied in block ranges, one short transaction each (`batch_blocks`).
   Applications keep reading and writing the table.
3. Recorded changes are applied; indexes are built on the shadow table.
4. Under a short ACCESS EXCLUSIVE lock (`lock_wait`, default 2 s, retried up to
   `max_attempts` times) the last changes are applied and the storage is swapped.
   The table keeps its OID, name, constraints, foreign keys, grants, views and
   triggers. The old, unencrypted files are deleted at commit.

`elliva_tde_encrypt_plan()` picks per table: `rewrite` for small tables (below
`small_table_mb`, default 1 GB) or tables without a primary key; `online` for
large tables with a primary key or replica identity index; `blocked` with the
reason (GIN/GiST/BRIN indexes, INCLUDE columns, non-default operator classes).

Notes:

- Run `CALL` outside a transaction block. An interrupted conversion (cancel,
  crash, restart) resumes where it stopped when called again;
  `CALL elliva_tde_encrypt_table_online_abort('t')` removes the shadow table,
  log and triggers instead.
- During the conversion: about 2.5× the table size in free disk; each write to
  the table also writes its key to the change log; `TRUNCATE` and column changes
  are refused until it ends.
- The swap waits up to `lock_wait` for running queries on the table; during that
  wait new queries on the table queue behind it. Use a short `lock_wait`.
- pg_repack (and pg_squeeze) must not be used on encrypted tables: they swap data
  files without the access method. elliva_tde refuses pg_repack's copy table.
- Tested: 400,000 rows converted while 6 sessions inserted, updated (including
  key changes) and deleted rows; the result matched a reference copy row for row.

## Encrypt every table of the instance (0.6)

```ini
# postgresql.conf, then restart
shared_preload_libraries        = 'elliva_tde'
elliva_tde.encrypt_all_tables   = on        # every new table is elliva_heap
elliva_tde.default_key_provider = 'vault'   # key provider for databases without a key
elliva_tde.default_key_name     = 'pg-%d'   # %d = database name, %o = database OID
```

```bash
# once, as postgres: extension in every database (template1 too), then convert
# the existing tables. Maintenance window: each table is rewritten under lock.
tools/elliva-encrypt-instance.sh --provider-command vault '/usr/local/bin/elliva-keyprovider-vault.sh %o %k' --dry-run
tools/elliva-encrypt-instance.sh --provider-command vault '/usr/local/bin/elliva-keyprovider-vault.sh %o %k'
```

After that:

- Every `CREATE TABLE`, `CREATE TABLE AS`, `SELECT INTO` and materialized view is
  `elliva_heap`, whatever `default_table_access_method` or `USING` says;
  `USING heap` and `ALTER TABLE ... SET ACCESS METHOD heap` are refused. Primary
  keys, unique constraints and B-tree indexes have encrypted keys.
- New databases come from template1 with the extension, and get their own
  principal key (`pg-<dbname>`) created in the provider on first write.
- `SELECT * FROM elliva_tde_unencrypted_tables();` lists what is still plain in a
  database; `SELECT * FROM elliva_tde_encrypt_database();` converts it.
- Tables created by extensions during `CREATE EXTENSION`, and partitioned parents
  (which hold no data), are left alone; partitions are encrypted.
- Tables that need GIN, GiST, BRIN or SP-GiST indexes cannot be converted (those
  indexes store plain values): `elliva_tde_encrypt_database()` reports them as
  skipped. Drop such indexes, or set `elliva_tde.allow_plaintext_indexes = on`
  and accept them.
- System catalogs (table and column names, statistics), WAL record headers and
  server logs are outside any extension's reach: keep the data directory on an
  encrypted volume (`docs/luks-runbook.md`).

Fixed in 0.6: `elliva_tde.*` settings in `postgresql.conf` other than `key_cache`
and `wal_rmgr_id` were ignored at server start in 0.2–0.5 (they worked with `SET`).

## Encrypted tables (elliva_heap)

```sql
-- new tables
CREATE TABLE customers (id int PRIMARY KEY, name text, ssn text, salary numeric)
  USING elliva_heap;
CREATE INDEX ON customers (name);                 -- stored as elliva_btree

-- every new table in a database
ALTER DATABASE salesdb SET default_table_access_method = 'elliva_heap';

-- existing tables (rewrites the table; ACCESS EXCLUSIVE lock while it runs)
SELECT elliva_tde_heap_encrypt_table('orders');   -- B-tree indexes become elliva_btree
SELECT elliva_tde_heap_decrypt_table('orders');   -- back to heap + btree

SELECT * FROM elliva_tde_heap_tables();           -- tables, indexes, keys_encrypted
```

How it works: the table is stored by PostgreSQL's own heap code, but each stored
row is one AES-256-GCM encrypted value holding the whole row (compressed first when
large). Visibility, locking, VACUUM, the visibility map and WAL are the heap's own.
Rows are decrypted when a query reads them; no privilege beyond the table's own
GRANTs is needed (this is TDE: it protects files, backups and WAL, not query results).

`elliva_btree` is PostgreSQL's B-tree with encrypted keys: each key is encrypted,
and comparisons decrypt both sides. On `elliva_heap` tables:

- `CREATE INDEX ... (col)`, `PRIMARY KEY` and `UNIQUE` automatically use `elliva_btree`.
- Hash indexes are allowed (they store 32-bit hash codes, not values).
- GIN, GiST, BRIN and SP-GiST indexes, exclusion constraints and `INCLUDE` columns
  are refused, because they would store plain values
  (`elliva_tde.allow_plaintext_indexes = on` allows them, knowingly).
- Index types covered: integers, floats, numeric, text/varchar, char(n), bytea, bool,
  oid, uuid, date, timestamp, timestamptz, time, timetz, interval, inet, jsonb;
  cross-type comparisons for integers, floats and date/timestamp.
- Planner statistics (sample values in `pg_statistic`) are off for these tables by
  default (`STATISTICS 0`; row counts are still kept). `elliva_tde.heap_statistics = on`
  keeps them for new tables, at the cost of plain sample values in the catalog.

Data-key rotation for these tables: after `elliva_tde_rotate_data_key()` new rows use
the new key; to re-encrypt existing rows and index keys run
`SET elliva_tde.reencrypt_all = on; VACUUM FULL <table>;`.
`elliva_tde_heap_generations(table)` shows which key generations are still in use,
and `elliva_tde_retire_data_key()` checks these tables before deleting a key.

### Limits in 0.5

| Feature | Status |
|---|---|
| SELECT / INSERT / UPDATE / DELETE / COPY, transactions, savepoints, row locks, concurrent updates | supported |
| Index scans, bitmap scans, `IN (...)`, range conditions, multi-column indexes, partial and expression indexes | supported |
| VACUUM, VACUUM FULL, REINDEX, TRUNCATE, ALTER TABLE (add/drop/alter columns), materialized views, temp tables | supported |
| Streaming standbys, PITR, crash recovery, `pg_dump`/`pg_restore` | supported (dumps contain plain values, as with any table) |
| `INSERT ... ON CONFLICT` with an `elliva_btree` unique index | PostgreSQL 18 only (16/17 require a plain btree for this) |
| New FOREIGN KEY referencing an `elliva_btree` key | PostgreSQL 18 only. On 16/17: create the foreign key first, then run `elliva_tde_heap_encrypt_table()`; existing foreign keys keep working |
| Index-only scans; ORDER BY / MIN / MAX served by the index | no (the index is used for search, rows are sorted after) |
| CLUSTER, CREATE INDEX CONCURRENTLY, REINDEX CONCURRENTLY | refused (use VACUUM FULL, plain CREATE INDEX) |
| Logical replication of `elliva_heap` tables | not supported (decoding sees the encrypted row) |
| `amcheck`, `pageinspect` on these tables | report the stored (encrypted) form |
| HOT updates | no: every update of a table with indexes adds index entries |

### Performance (100,000 rows, PostgreSQL 16, one CPU core, same hardware as below)

| Operation | heap | elliva_heap | Factor |
|---|---|---|---|
| INSERT 100k rows (int PK, text, numeric, date) | 0.19 s | 1.8 s | ~9× |
| Full scan with aggregate | 13 ms | 49 ms | ~4× |
| 5,000 primary-key lookups | 19 ms | 103 ms | ~5× |
| 5,000 single-row updates | 47 ms | 313 ms | ~7× |
| CREATE INDEX on a text column | 0.09 s | 1.9 s | ~20× |
| Size (table + indexes) | 11 MB | 28 MB | ~2.5× |

Index builds insert key by key (PostgreSQL 16 and 17 allow the faster sorted build
only for the built-in btree). Encrypt the tables that hold sensitive data; for
large, write-heavy tables with few sensitive columns, `enc_*` columns cost less.

## Encrypted column types (enc_*)

### Types

| Type | Base type | Stored form (encrypted) | Since |
|---|---|---|---|
| `enc_text` | text | the text | 0.2 |
| `enc_varchar(n)` | varchar(n) | the text (length checked like varchar) | 0.2 |
| `enc_numeric` | numeric | canonical number text | 0.2 |
| `enc_int4`, `enc_int8` | integer, bigint | number text | 0.2 |
| `enc_date`, `enc_timestamp` | date, timestamp | internal value (independent of DateStyle) | 0.2 |
| `enc_timestamptz` | timestamptz | internal value (independent of TimeZone) | 0.3 |
| `enc_bytea` | bytea | the raw bytes | 0.3 |
| `enc_jsonb` | jsonb | normalised JSON (`->`, `->>`, `?` work through the cast) | 0.3 |
| `enc_float8` | double precision | exact IEEE bits (independent of extra_float_digits) | 0.3 |
| `enc_bool` | boolean | t / f | 0.3 |
| `enc_uuid` | uuid | canonical uuid text | 0.3 |

Not yet supported: arrays, `char(n)`, `json` (use `enc_jsonb`), `time`, `interval`.

Each value: version (1 byte) + random 96-bit IV + AES-256-GCM ciphertext + 16-byte
tag (30 bytes overhead). The authenticated data binds a value to its type and
database: a changed byte, a value cast to another type, or a value copied to
another database fails with an authentication error.

## Using it

```sql
-- one-time set-up (as in 0.1)
CREATE EXTENSION elliva_tde;
SELECT elliva_tde_add_global_key_provider_file('elliva-keys', '/etc/elliva/keys');
SELECT elliva_tde_create_key('salesdb-key-2026', 'elliva-keys');
SELECT elliva_tde_set_principal_key('salesdb-key-2026', 'elliva-keys');

-- encrypted columns
CREATE TABLE customers (
  id      int PRIMARY KEY,
  name    enc_varchar(50),
  pan     enc_varchar(19),
  salary  enc_numeric,
  dob     enc_date
);
INSERT INTO customers VALUES (1, 'Ravi', '4111-1111-1111-1111', 85000, '1990-04-12');
SELECT * FROM customers WHERE pan = '4111-1111-1111-1111';

-- indexes
CREATE INDEX ON customers (pan);                    -- B-tree: =, <, >, ORDER BY, UNIQUE
CREATE INDEX ON customers USING hash (salary);      -- hash: = only

-- convert an existing column (rewrites the table; plan a maintenance window)
ALTER TABLE customers ALTER COLUMN name TYPE enc_varchar(50) USING name::enc_varchar(50);

-- who may read plain values (superusers always can)
GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO app_reader;
```

Applications keep using normal SQL. Values are encrypted on insert/update
(literals, parameters, `COPY`) and decrypted on output. Expressions such as
`name || '!'`, `upper(name)`, `salary * 2`, `dob + 1`, `LIKE`, `sum()` work
through automatic casts to the base type.

### Table-level encryption

```sql
SELECT elliva_tde_encrypt_table('customers', preview => true);   -- show the ALTER TABLE only
SELECT elliva_tde_encrypt_table('customers');                     -- convert every supported column
SELECT elliva_tde_encrypt_table('customers', include_keys => true); -- also primary/unique/foreign keys
```

Columns of supported types are converted in one `ALTER TABLE` (one table rewrite).
Key columns are skipped by default (NOTICE lists them). Defaults, unique
constraints and indexes are kept. Views that use a column block the change
(drop and recreate them). `numeric(p,s)` and `varchar` length limits: `varchar(n)`
keeps its limit, `numeric(p,s)` precision is not enforced on new values.

### Per-row encryption

Every table with an `enc_*` column automatically gets the trigger
`zzz_elliva_tde_rerandomize` (an event trigger adds it on `CREATE TABLE`,
`ALTER TABLE`, `CREATE TABLE AS`). Without it, a constant written to many rows in
one statement (`INSERT … SELECT 'x'`, `UPDATE … SET status = 'blocked'`) is
encrypted once and every row stores the same ciphertext, which reveals that
those rows hold the same value. The trigger re-encrypts any value whose
ciphertext was already written to the same column among the last 16 values of
the same statement.

Tables written with 0.2 may contain repeated ciphertext; fix them once with
`SELECT elliva_tde_reencrypt_table('tablename');` (rewrites every row).

### Privileges

| Action on an `enc_*` column | Needs |
|---|---|
| INSERT / UPDATE / COPY FROM | table privileges only |
| `WHERE col = '...'`, `<`, `>`, ORDER BY, joins, index maintenance | table privileges only |
| Read plain value (`SELECT col`, `col::text`, `col || ''`, `COPY TO`) | EXECUTE on `elliva_tde_decrypt_privilege()` |
| See the stored ciphertext: `col::bytea` | table privileges only |

Users without the decrypt privilege can still **filter** on encrypted columns
(they can test whether a guessed value matches), but cannot read values.

### Using indexes

The index is used when the comparison value is a quoted literal or a parameter of
the encrypted type:

```sql
WHERE salary = '85000'            -- index used
WHERE salary = 85000              -- works, but compares as numeric: no index, needs decrypt privilege
WHERE pan = $1::enc_varchar       -- index used (prepared statements)
```

## Performance benchmark (0.8.1)

`tools/elliva-benchmark.sh` measures, on your own server, what encryption costs:
the same 1,000,000-row table unencrypted, with `enc_*` columns and as
`elliva_heap`, for bulk load, disk space, lookups, 1,000-row ranges, full scans
(warm and after restart), updates and a mixed transfer transaction. For each
test it records time, throughput, database CPU per operation, pages read and
query memory, and writes `report.html` and `results.csv`.

```bash
tools/elliva-benchmark.sh --provider kf --rows 1000000 --duration 60 \
    --restart-cmd "sudo systemctl restart postgresql-18"
```

Measured on a 2-vCPU VM (AES-NI), PostgreSQL 16, 1,000,000 rows, 2 clients:
elliva_heap keeps 79% of update speed, 84% of a mixed transfer transaction,
45% of single-row lookups, 39% of full-scan speed, 19% of 1,000-row range reads
and 17% of bulk-load speed; `enc_*` columns keep 88% of lookup speed. Database
CPU per OLTP operation rises 1.6-2.4x. Query memory does not change (decrypted
rows are never cached); disk space grows 1.6x.

0.8.1 fixes memory growth in large single statements that insert into
`elliva_btree` indexes (about 3.5 KB per inserted row until the statement
ended); bulk loads now run in constant memory.

## Performance (measured, 100,000 rows, PostgreSQL 16, one CPU core)

| Operation | Plain | Encrypted | Factor |
|---|---|---|---|
| INSERT 100k rows (2 columns), 0.2 without per-row trigger | 94 ms | 831 ms | ~9× |
| INSERT 100k rows (2 columns), 0.3 with per-row trigger | 94 ms | 1.66 s | ~18× |
| CREATE B-tree index | 143 ms | 4.2 s | ~29× (every comparison decrypts two values) |
| CREATE hash index | – | 0.39 s | |
| Index lookup by equality | 0.9 ms | 0.4–0.6 ms | same |
| `sum()` over 100k values | 10 ms | 121 ms | ~12× |
| Table + index size | 8 MB | 20 MB | ~2.5× |

Encrypt the columns that need it (card numbers, identity numbers, salaries,
health data), not every column. Prefer hash indexes for equality-only lookups.

## Keys

```
key provider (KMS / key file)
  └─ principal key     one per database (0.1)
       └─ data keys    per database, numbered generations 0, 1, 2 …
            │            each 512-bit: 256 for AES-256-GCM, 256 for HMAC
            └─ enc_* column values (each value records its generation)
```

- Principal keys can live in a KMS through the **command provider** (below), so no
  key is stored on the database server.
- The data key is created automatically on the first encrypted value in a database
  and stored wrapped by the principal key in `$PGDATA/elliva_tde/<dboid>.map`.
- `elliva_tde_set_principal_key()` rotates the principal key: the data key is
  re-wrapped; no stored value changes.
- The principal key is fetched from the provider once and kept in a shared-memory
  cache (64 entries, checked against the key fingerprint), so sessions do not call
  Vault/KMS each time. `elliva_tde_key_cache_info()` shows hits and provider calls;
  `elliva_tde_key_cache_reset()` empties it; `elliva_tde.key_cache = off` disables it.
  A running server keeps working through a short KMS outage; a restart needs the KMS.
- Hash index values are HMAC-SHA-256 under the generation-0 HMAC key, so hash indexes cannot be
  attacked offline with a dictionary.
- **Losing the key provider means losing the encrypted values.** Back up the key
  file (or KMS) separately from database backups.

## Key providers

| Provider | Function | Use |
|---|---|---|
| file | `elliva_tde_add_global_key_provider_file(name, path)` | development and tests |
| command | `elliva_tde_add_global_key_provider_command(name, command)` | Vault, OpenBao, cloud KMS, HSM tools |

The command provider runs a program you choose. `%o` is replaced by `get` or
`create`, `%k` by the key name.

- `get`: print the key as 64 hex digits on stdout, exit 0; exit 3 if the key does not exist.
- `create`: read 64 hex digits from stdin and store them; exit 4 if the key exists.
- Any other exit status is an error; the command's stderr goes to the server log.
- The key is only passed through stdin/stdout, never on a command line.

HashiCorp Vault / OpenBao (KV v2), script included:

```bash
sudo install -m 755 tools/elliva-keyprovider-vault.sh /usr/local/bin/
sudo install -o postgres -m 600 /dev/null /etc/elliva/vault.env
# edit /etc/elliva/vault.env: VAULT_ADDR, VAULT_CACERT, VAULT_TOKEN_FILE or AppRole,
# ELLIVA_VAULT_CLI=vault (or bao), ELLIVA_VAULT_MOUNT, ELLIVA_VAULT_PATH
```
```sql
SELECT elliva_tde_add_global_key_provider_command('vault',
       '/usr/local/bin/elliva-keyprovider-vault.sh %o %k');
SELECT elliva_tde_create_key('salesdb-2026', 'vault');
SELECT elliva_tde_set_principal_key('salesdb-2026', 'vault');   -- rotates from the file key
```

The script's header lists the Vault policy it needs (create + read only; no update
or delete). It was written against the Vault/OpenBao CLI but has not yet been run
against a live Vault server: test it on a non-production Vault first.

The principal key is fetched once per database connection that touches encrypted
data. If the KMS is unreachable, encrypted columns cannot be read (other data is
unaffected).

## Client drivers

Encrypted columns arrive in text format with their own type OID. psql, JDBC
(`getString`, `getInt`, `getBigDecimal` parse the text) and most drivers work. Some
drivers (e.g. psycopg, node-postgres) return unknown types as strings: cast in
the query (`SELECT salary::numeric`) or register the enc_* types with the driver's
type-adapter API.

### Data-key rotation

```sql
SELECT elliva_tde_rotate_data_key();               -- new generation; new writes use it
SELECT * FROM elliva_tde_data_keys();              -- generation | is_current
SELECT * FROM elliva_tde_reencrypt_database();     -- rewrite old values online (row locks only)
SELECT elliva_tde_retire_data_key(1);              -- delete generation 1 once nothing uses it
SELECT elliva_tde_key_generation(ssn), count(*) FROM customers GROUP BY 1;
```

Old values stay readable after rotation, so re-encryption can run later or table by
table (`elliva_tde_reencrypt_table()`). `retire` refuses while any value still uses
the generation, and refuses generation 0 (it also holds the HMAC key for equality and
hash indexes, so hash indexes need no rebuild after rotation).

### Compatibility views

Applications that expect the original column types can use a view:

```sql
SELECT elliva_tde_create_compat_view('customers', swap => true);
-- table renamed to customers_encrypted; view "customers" shows text, numeric, date …
INSERT INTO customers (name, ssn) VALUES ('Ravi', '444-55-6666');   -- works
UPDATE customers SET salary = salary + 100 WHERE id = 2;               -- needs a primary key
```

Without `swap`, the view is named `<table>_plain` (or `view_name`). The view runs
with the caller's rights (`security_invoker`), so users without the decrypt
privilege still get an error, not plaintext. Writes go through an INSTEAD OF
trigger. A filter on an encrypted column through the view (`WHERE ssn = '…'`)
decrypts every row; for indexed lookups query the table with
`WHERE ssn = '…'::enc_text`.

## Standby servers and point-in-time recovery

Every change to the files in `$PGDATA/elliva_tde` (provider list, principal-key
references, key maps, data-key generations) is written to WAL as an elliva_tde
record and replayed on standbys and during recovery. Nothing has to be copied by hand:

- a database keyed after the standby was built is readable on the standby,
- principal-key and data-key rotations reach standbys,
- PITR from a base backup plus archived WAL rebuilds the key files.

Standbys and restored servers still need `shared_preload_libraries = 'elliva_tde'`
(the redo code lives in the extension) and access to the same key provider. Key
changes are refused on a standby.

The WAL records use custom resource manager ID 128 (`elliva_tde.wal_rmgr_id`, the
ID PostgreSQL reserves for experiments). `pg_waldump` shows them as `custom128`.
Before production, register an ID on the PostgreSQL wiki "CustomWALResourceManagers"
page and set it on every server; it must never change once WAL has been written.

## Things to know

- `pg_dump` run by a user with the decrypt privilege writes **plain values** into the
  dump (they are re-encrypted on restore). Use `elliva-backup.sh logical`, which
  encrypts the dump as it is written; treat plain dumps as sensitive. To restore a
  plain dump of encrypted tables with `pg_restore`, set the target's principal key
  first and run with `PGOPTIONS="-c elliva_tde.restore_mode=on"`. Physical
  backups (`pg_basebackup`, pgBackRest) keep the ciphertext.
- `enc_text` / `enc_varchar` sort in byte order (C collation), not the database locale.
- Range comparisons, sorts and B-tree index builds decrypt values, so they are slower.
- B-tree indexes on encrypted columns reveal the order of values to someone who can
  read the raw index file. Use hash indexes where only equality is needed.
- Ciphertext can be copied between rows of the same column type in the same
  database without detection (it is authenticated per type and database, not per row).

## Supported servers

| Server | Verified |
|---|---|
| Community PostgreSQL 18 (PGDG `postgresql18-server`) | 0.5 compiles cleanly against 18.7 headers; run the test suites on your PGDG 18 host before production |
| Community PostgreSQL 17.12 | compiles cleanly |
| Community PostgreSQL 16.15 | compiles; all 17 SQL suites, 62 file tests and the instance test (`test/instance_test.sh`) pass (incl. standby, PITR, crash recovery, dump/restore of `elliva_heap`) |

## Build, install, test

```bash
make PG_CONFIG=/usr/pgsql-18/bin/pg_config with_llvm=no
sudo make PG_CONFIG=/usr/pgsql-18/bin/pg_config with_llvm=no install
# as postgres:
make PG_CONFIG=/usr/pgsql-18/bin/pg_config with_llvm=no test     # 18 SQL suites
test/file_tests.sh /usr/pgsql-18/bin                              # 92 on-disk/standby/PITR/online/HSM/audit tests (needs gcc + openssl-devel for the mock HSM)
test/cloud_backup_tests.sh /usr/pgsql-18/bin                      # 64 AWS/Azure provider, backup and inventory tests (mock cloud CLIs; needs python3)
test/crypt_tests.sh $PWD/tools/elliva_crypt                       # 24 backup-file encryption edge cases (sizes, tampering, bad keys)
test/release_tests.sh /usr/pgsql-18/bin                           # 67 release tests: standby, crash, parallel backups, hung KMS, upgrades from 0.1-0.8, 800k-row round trip
```

Upgrading: restart the server after `make install`, then in each database that
has the extension run `ALTER EXTENSION elliva_tde UPDATE;` (goes to 0.8.2 from 0.1 to
0.8; the 0.8 update creates the role elliva_tde_security_officer, the 0.8.2 update the role
elliva_tde_backup_operator). `make install` also installs `elliva_crypt` and the tools
(`elliva-backup.sh`, the KMS helpers, the benchmarks) into the PostgreSQL bin directory. Upgrade standbys first, then the primary, so standbys can replay the
new WAL records. The update attaches the per-row trigger to existing tables with encrypted
columns; run `elliva_tde_reencrypt_table()` on tables written with 0.2.

The SQL install scripts are generated: edit `tools/gen_enc_types_sql.py`, then run it.

## SQL functions

| Function | Purpose |
|---|---|
| `elliva_tde_version()`, `elliva_tde_server_info()`, `elliva_tde_selftest()` | information and self-test |
| `elliva_tde_add_global_key_provider_file(name, path)` | add a file key provider |
| `elliva_tde_add_global_key_provider_command(name, command)` | add a KMS/HSM command provider |
| `elliva_tde_encrypt_table(rel, include_keys, preview)` | convert all supported columns of a table |
| `elliva_tde_reencrypt_table(rel)` | give every encrypted value of a table a fresh IV |
| `elliva_tde_protect_table(rel)` | attach the per-row trigger (normally automatic) |
| `elliva_tde_delete_global_key_provider(name)`, `elliva_tde_list_global_key_providers()` | manage providers |
| `elliva_tde_create_key(key, provider)` | create a 256-bit key in a provider |
| `elliva_tde_set_principal_key(key, provider)` | set or rotate this database's principal key |
| `elliva_tde_principal_key_info()`, `elliva_tde_verify_principal_key()` | check the principal key |
| `elliva_tde_decrypt_privilege()` | GRANT EXECUTE on it to allow reading plain values |
| `elliva_tde_data_key_exists()` | whether this database's data key has been created |
| `elliva_tde_rotate_data_key()`, `elliva_tde_data_keys()` | rotate / list data-key generations |
| `elliva_tde_reencrypt_database()`, `elliva_tde_retire_data_key(gen)` | re-encrypt all values / delete an unused generation |
| `elliva_tde_key_generation(value)` | the data-key generation of one stored value |
| `elliva_tde_create_compat_view(rel, swap, view_name)` | view with the original column types |
| `elliva_tde_key_cache_info()`, `elliva_tde_key_cache_reset()` | shared key cache |
| `elliva_tde_heap_encrypt_table(rel)`, `elliva_tde_heap_decrypt_table(rel)` | convert a table (and its B-tree indexes) to or from `elliva_heap` |
| `CALL elliva_tde_encrypt_table_online(rel, batch_blocks, lock_wait, max_attempts)` | encrypt a table while it stays in use |
| `CALL elliva_tde_encrypt_table_online_abort(rel)` | remove an unfinished online conversion |
| `elliva_tde_conversion_progress` (view) | phase, % copied, changes replayed, lock attempts |
| `elliva_tde_encrypt_plan(small_table_mb, speed_mb_s)` | method and estimated time per unencrypted table |
| `elliva_tde_measure_speed()` | MB/s this server encrypts (plain data size) |
| `elliva_tde_encrypt_database()` | convert every table of the database to `elliva_heap`; reports skipped tables |
| `elliva_tde_unencrypted_tables()` | tables of the database still stored unencrypted |
| `elliva_tde_heap_tables()` | `elliva_heap` tables, their indexes, whether index keys are encrypted |
| `elliva_tde_heap_generations(rel)` | data-key generations used by a table's stored rows and index keys |
| `elliva_tde_heap_hide_statistics(rel)` | set STATISTICS 0 on all columns and delete sample values |
| `elliva_tde_add_global_key_provider_pkcs11(name, module, token, key_label, pin_file)` | HSM key provider (0.8) |
| `elliva_tde_audit_log()`, `elliva_tde_audit_verify()` | audit records of key operations; hash-chain check (0.8) |
| `elliva_tde_key_admin_check()` | may the current user manage keys, and why not (0.8) |
| `elliva_tde_compliance_report(max_key_age_days)` | encryption, key, backup and audit checks for this database (0.8) |
| `elliva_tde_add_global_key_provider_awskms(name, key_id, region, profile, script)` | AWS KMS envelope provider (0.8.2) |
| `elliva_tde_add_global_key_provider_azurekv(name, vault, key_name, script)` | Azure Key Vault envelope provider (0.8.2) |
| `elliva_tde_add_global_key_provider_aws_secrets(name, region, script)`, `..._azure_secrets(name, vault, script)` | principal keys as cloud secrets (0.8.2) |
| `elliva_tde_backup_key_create(kind, label, provider, key)`, `elliva_tde_backup_key_open(header_or_id)`, `elliva_tde_backup_key_finish(id, status, bytes)` | backup keys, used by `elliva-backup.sh` (0.8.2) |
| `elliva_tde_backups` (view), `elliva_tde_key_inventory` (view) | backups and every key of the cluster (0.8.2) |
| `elliva_tde_principal_keys_all()`, `elliva_tde_data_keys_all()` | principal keys and data keys of every database (0.8.2) |

## Licence

Copyright (c) 2026, Elliva Software Consulting. Released under the PostgreSQL
Licence: see `LICENSE`. "Elliva" and the Elliva logo are trademarks of Elliva
Software Consulting.

## Support

- Questions and bug reports: open an issue in the project repository.
- Security problems: see `SECURITY.md` (please report privately).
- Commercial support, implementation, consulting and custom features:
  **Elliva Software Consulting**, https://ellivainc.com
