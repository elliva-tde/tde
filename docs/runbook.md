# elliva\_tde 0.8.2 – Installation and Operations Runbook

By Elliva Software Consulting ([ellivainc.com](https://ellivainc.com)), released with elliva\_tde under the PostgreSQL Licence. Remove any earlier elliva\_tde installation, install 0.8.2 on PGDG PostgreSQL 18 (written for CentOS Stream 10 / RHEL-compatible systems), set up keys, encryption, encrypted backups and the key inventory, and measure performance. Every step says why it is done and how to check it worked.

## Before you start

**How to read this runbook.** Every step has three parts: **Why** (what the step achieves), the commands, and **Check** (what you must see before going on). Every command block says whether to run it as **root** or as **postgres**. If a Check does not match, stop and look the error up in Part T.

**What is new in 0.8.2.** AWS KMS and Azure Key Vault key providers (D4–D6); encrypted logical and physical backups with their own key per backup (Part K); one view with every key of the instance, `elliva_tde_key_inventory` (K7); an advanced performance analysis (Part L). Everything from 0.8.1 stays as it was.

**Order of the parts.**

| Part | Purpose | When |
| --- | --- | --- |
| A | Remove all earlier versions and test leftovers (A0: or upgrade in place); P1–P3 come first | once, only when starting clean (test data only) |
| B | Build, install and test 0.8.2 | every new version |
| C | Load elliva\_tde into the PostgreSQL instance | once |
| D | Key provider: key file, Vault, HSM, AWS KMS, Azure Key Vault | once |
| E | Encrypt the databases and tables | once per instance |
| F | Access control and banking controls | once |
| G | Prove that the data on disk is encrypted | after E |
| J | Encrypt the whole data disk (LUKS) | recommended for production |
| K | Encrypted backups, restore, key inventory | after E, then daily |
| H | Daily operations, rotations, standbys, upgrades | ongoing |
| L | Advanced performance analysis | before go-live |
| I | Rollback and uninstall | only if needed |
| T | Errors and their fixes | whenever a Check fails |

If the instance already runs an earlier elliva\_tde with **real data**, do not run A1–A8: follow A0 instead.

**Run order, every step.** Tick each step as you finish it. Steps marked *(choose one)* depend on your key provider; all others are needed on every new installation.

- [ ] P1 Copy the package to the server and check it
- [ ] P2 Set the variables (below) for root and postgres
- [ ] P3 Fill in the names worksheet (below)
- [ ] A0 Instance with real data: upgrade in place, then skip to D — otherwise A1–A8
- [ ] A1 Find what is installed
- [ ] A2 Drop the test tables
- [ ] A3 Drop the extension in every database, and its roles
- [ ] A4 Remove it from the server configuration (and every `elliva_tde.*` setting)
- [ ] A5 Remove the installed files and tools
- [ ] A6 Remove old keys, settings and test leftovers
- [ ] A7 Remove old source folders and builds
- [ ] A8 Check that nothing is left
- [ ] B1 Build tools
- [ ] B2 Unpack, build, install
- [ ] B3 Run the three test suites
- [ ] C1 Add to `shared_preload_libraries`
- [ ] C2 Keep plain values out of the server log
- [ ] C3 Restart and check
- [ ] D1 / D2 / D3 / D4 / D5 / D6 Key provider *(choose one; D1 for test servers)*
- [ ] E0 Encrypt every table of the instance (steps 1–4)
- [ ] E0b Large tables online *(only if E0 shows `online` tables)*
- [ ] E1 Principal key for one database *(only for databases you name keys for yourself)*
- [ ] E2–E5 Column or table encryption by hand *(only where `encrypt_all_tables` is off)*
- [ ] F1 Decrypt privilege for enc\_\* columns *(only if you use enc\_* columns)\*
- [ ] F2 Security officers
- [ ] F3 Separation of duties
- [ ] F4 Audit log to the SIEM and verify
- [ ] F5 Compliance report
- [ ] G1–G4 Prove the data on disk and in backups is encrypted
- [ ] J1–J4 LUKS disk encryption *(production)*
- [ ] K1 Backup master key, backup user, `backup.env`
- [ ] K2 First logical backup
- [ ] K3 First physical backup
- [ ] K4 Verify and list
- [ ] K5 Test a logical restore
- [ ] K6 Test a physical restore
- [ ] K7 Key inventory
- [ ] K8 Schedule backups
- [ ] L1–L3 Performance analysis *(before go-live)*
- [ ] H1–H9 Hand over to operations (key backups, rotation dates, daily check, restore tests)

**How commands are written.** Run each code block line by line, or paste it whole. A line ending in `\` continues on the next line: paste both lines together, or type the command on one line **without** the `\` (a `\` followed by a space in the middle of a line breaks the command: `unknown option  -d`). Replace text in `<angle brackets>` with your value.

### P1. Copy the package and check it (root)

**Why:** building from a damaged or old package gives confusing errors later.

```bash
mkdir -p /pgbinary/softwares
cp /path/from/download/elliva_tde-0.8.2.tar.gz /pgbinary/softwares/
cd /pgbinary/softwares
sha256sum elliva_tde-0.8.2.tar.gz          # compare with the value Elliva sent with the package
tar tzf elliva_tde-0.8.2.tar.gz | head -3  # elliva_tde-0.8.2/ ...
```

**Check:** the checksum matches and the listing starts with `elliva_tde-0.8.2/`.

**Design.** The PGDG package `postgresql18-server` stays unchanged; elliva\_tde is an extension loaded into it. Tables are stored as `elliva_heap` (every column encrypted, B-tree indexes with encrypted keys) or keep only sensitive columns as `enc_*` types. Both are ciphertext in data files, WAL, replicas and physical backups. Backups made with `elliva-backup.sh` are encrypted again as a whole. Catalogs, temporary files and logs are protected by LUKS disk encryption (Part J).

### P2. Variables (root and postgres)

**Variables.** Set these in every shell you use (root and postgres). Why: every command below uses them, so a wrong path in one place cannot creep in. Change them if your paths differ.

```bash
export PGBIN=/usr/pgsql-18/bin              # community PostgreSQL 18 (PGDG)
export PG_CONFIG=$PGBIN/pg_config
export PGDATA=/pgdata/data1                 # data directory of the instance
export SRC=/pgbinary/softwares              # where source packages are unpacked
export SVC=postgresql-18          # systemd unit of the instance
export PATH=$PGBIN:$PATH
```

Tip: put these lines in `~postgres/.bash_profile`, because `su - postgres` starts a fresh shell without them.

| Item | Value used in this runbook |
| --- | --- |
| OS | CentOS Stream 10 |
| PostgreSQL | community 18 from PGDG, binaries in `/usr/pgsql-18` |
| Data directory | `/pgdata/data1` |
| Service | `postgresql-18` |
| Package | `elliva_tde-0.8.2.tar.gz` |
| Key and settings folder | `/etc/elliva` |
| Backup folder | `/backup/elliva` |

### P3. Names worksheet (write them down before you start)

**Why:** the same names appear in many steps. A name used in one place and spelled differently in another stops the work: for example `elliva_tde.default_key_provider = 'vault'` in `postgresql.conf` while only `elliva-keys` was created gives `key provider "vault" does not exist` on the first insert.

| Name | Used in | Test server (D1) | Your value |
| --- | --- | --- | --- |
| Key provider | D, E0 `default_key_provider`, E1, K1 `ELLIVA_BACKUP_PROVIDER` | `elliva-keys` |  |
| Default key name pattern | E0 `default_key_name` | `pg-%d` (gives `pg-<database>`) |  |
| Backup master key | K1 `ELLIVA_BACKUP_KEY` | `backup-master-2026` |  |
| Database used to open backup keys | K1 `ELLIVA_BACKUP_KEYDB`, `-K` | `postgres` (must have the extension) |  |
| Backup folder | K1 `ELLIVA_BACKUP_DIR` | `/backup/elliva` |  |
| Security officer login | F2, F3 | `key_custodian1` |  |
| Logo file for reports | F5, L2 | `/tmp/elliva-logo.jpg` |  |

**Check:** every name you will type later is in this table, and the provider name in D is the one you put in E0 and K1.

**Part A deletes all data encrypted with earlier versions.** Use Part A only on test installations. If any database holds real data in `enc_*` columns or `elliva_heap` tables, use A0 or copy the data out first (A1).

## Part A – Remove all previous versions

This removes earlier elliva\_tde versions (0.1 to 0.8.2) from every database, the server configuration, the PostgreSQL installation, the key files, the test leftovers and the old source folders, so 0.8.2 starts from a known clean state.

### A0. Instance with real data: upgrade in place instead (root, then postgres)

**Why:** an upgrade keeps all encrypted data and keys; Part A would destroy them. Use this, not A1–A8, on any instance that holds data you need.

1. Take a physical backup and a separate copy of the keys (`/etc/elliva`, Vault snapshot or HSM backup).
2. Do Part B (build, install, test) on this server. Do standbys first, then the primary.
3. Restart, then update the extension in every database (postgres):

```bash
systemctl restart $SVC                                      # root
for db in $(psql -XAtc "SELECT datname FROM pg_database WHERE datallowconn"); do
  psql -XAtq -d "$db" -c "ALTER EXTENSION elliva_tde UPDATE" 2>/dev/null
done
psql -XAtc "SELECT elliva_tde_version()"
psql -XAtc "SELECT extversion FROM pg_extension WHERE extname = 'elliva_tde'"
```

**Check:** `elliva_tde 0.8.2` and extension version `0.8.2` in every database that has it. The update from 0.8 creates the role `elliva_tde_backup_operator` and the new functions and views; existing data and keys are not touched. Then continue with D4–D6 (if you use a cloud key), Part K and Part L.

### A1. Find what is installed (postgres)

**Why:** you need to know which databases use elliva\_tde and which tables or columns hold encrypted data before anything is removed, so nothing you need is lost by accident.

```bash
for db in $(psql -XAtc "SELECT datname FROM pg_database WHERE datallowconn"); do
  v=$(psql -XAt -d "$db" -c "SELECT extversion FROM pg_extension WHERE extname = 'elliva_tde'")
  [ -n "$v" ] || continue
  echo "database $db: elliva_tde $v"
  psql -XAt -d "$db" -c "SELECT '  column ' || a.attrelid::regclass || '.' || a.attname || ' (' || t.typname || ')'
     FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
    WHERE t.typname LIKE 'enc\_%' AND a.attnum > 0 AND NOT a.attisdropped"
  psql -XAt -d "$db" -c "SELECT '  table ' || c.oid::regclass || ' (elliva_heap)'
     FROM pg_class c JOIN pg_am m ON m.oid = c.relam WHERE m.amname = 'elliva_heap'" 2>/dev/null
done
ls /backup/elliva/*.ebk 2>/dev/null                 # encrypted backups made with 0.8.2, if any
```

**Check:** note every database, encrypted column and encrypted table listed. If one holds data you need, copy it to a plain table now, for example `CREATE TABLE keep_x AS SELECT id, name::text AS name FROM x;` (as a superuser, so the values can be decrypted). Backups listed by `ls` cannot be restored once the keys are removed in A6.

### A2. Drop the test tables (postgres)

**Why:** removes the tables created during earlier tests so they do not block or confuse the extension removal.

In each database from A1, drop the test tables you created with earlier versions, for example:

```sql
DROP TABLE IF EXISTS tde_test, wal_check, wal_plain, enc_proof, verify_enc, verify_plain CASCADE;
```

### A3. Drop the extension in every database, and its roles (postgres)

**Why:** the extension's types, functions and access methods belong to the old version; removing them gives 0.8.2 a clean install. The roles the extension created are cluster-wide and stay behind otherwise.

**Warning:** `CASCADE` drops every column of an `enc_*` type, every `elliva_heap` table and anything that depends on them (indexes, views). Their data is gone.

```bash
for db in $(psql -XAtc "SELECT datname FROM pg_database WHERE datallowconn"); do
  psql -X -d "$db" -c "DROP EXTENSION IF EXISTS elliva_tde CASCADE"
done
psql -X -c "DROP DATABASE IF EXISTS elliva_bench"
psql -X -c "DROP ROLE IF EXISTS elliva_tde_backup_operator"
psql -X -c "DROP ROLE IF EXISTS elliva_tde_security_officer"
```

**Check:** A1 run again prints no database. If a `DROP ROLE` fails because test users are members (for example `key_custodian1`, `backup_user`), drop those test users first or leave the roles: the new install reuses them.

### A4. Remove it from the server configuration (postgres, then root)

**Why:** as long as elliva\_tde is in `shared_preload_libraries`, the old library is loaded at every start; and the old key files in `$PGDATA/elliva_tde` refer to keys that no longer protect anything.

Find where it is set:

```bash
grep -n "shared_preload_libraries\|^elliva_tde" $PGDATA/postgresql.conf $PGDATA/postgresql.auto.conf
```

- If the value is only `'elliva_tde'`, clear it: `sed -i "s/^shared_preload_libraries *= *'elliva_tde'/shared_preload_libraries = ''/" $PGDATA/postgresql.conf`
- If it lists other libraries too (for example `'pgaudit,pgauditlogtofile,elliva_tde'`), edit the line by hand and remove only `elliva_tde`.
- If it was set with ALTER SYSTEM: `psql -XAtc "ALTER SYSTEM RESET shared_preload_libraries"` (then add pgaudit back if it was in the same setting).
- Delete any other `elliva_tde.*` lines found by the grep.

Then stop the server, remove the old key-map folder and start again (root):

```bash
systemctl stop $SVC
rm -rf $PGDATA/elliva_tde                 # principal-key references, key maps, audit log, backup-key record
systemctl start $SVC
su - postgres -c "psql -XAtc 'SHOW shared_preload_libraries'"
```

**Check:** the last command does not show `elliva_tde`, and pgaudit is still listed if you use it.

### A5. Remove the installed files (root)

**Why:** old `.so` files, SQL scripts and tools could be used instead of the new ones if anything goes wrong with the install. 0.8.2 also installs `elliva_crypt` and the `elliva-*.sh` tools next to `psql`.

```bash
for cfg in /usr/pgsql-*/bin/pg_config; do
  [ -x "$cfg" ] || continue
  lib=$($cfg --pkglibdir); share=$($cfg --sharedir); bin=$($cfg --bindir)
  rm -fv "$lib/elliva_tde.so" "$share"/extension/elliva_tde*
  rm -rfv "$lib/bitcode/elliva_tde" "$lib/bitcode/elliva_tde.index.bc"
  rm -fv "$bin"/elliva_crypt "$bin"/elliva-*.sh "$bin"/elliva_bench_report.py
done
rm -fv /usr/local/bin/elliva-keyprovider-vault.sh        # copy made by the 0.8.1 runbook
```

### A6. Remove old keys, settings and test leftovers (root)

**Why:** the old keys can no longer decrypt anything after A3, and leftover test folders owned by root block the next test run (“Operation not permitted”). Keep `vault.env`, `aws.env`, `azure.env` and `hsm.pin` if they point at your real key services.

Only after A3 has run in every database:

```bash
rm -rf /etc/elliva/keys /etc/elliva/keys.tmp /etc/elliva/keys2 /etc/elliva/postgresql.conf /etc/elliva/backup.env
rm -rf /tmp/elliva_tde_regress /tmp/elliva_ft.* /tmp/elliva_cb.* /tmp/elliva-bench* /tmp/compliance*.html
rm -rf /backup/elliva/*.ebk /backup/elliva/*.sha256      # test backups only: their keys are gone
```

### A7. Remove old source folders and builds (root)

**Why:** building in a folder that still holds files from an older version can mix old and new code.

```bash
cd $SRC
rm -rf elliva_tde elliva_tde-0.*.tar.gz
```

### A8. Check that nothing is left (postgres)

**Why:** confirms the clean state before building 0.8.2.

Each command must print nothing:

```bash
ls $($PG_CONFIG --pkglibdir) | grep elliva
ls $($PG_CONFIG --sharedir)/extension | grep elliva
ls $PGBIN | grep elliva
ls -d $PGDATA/elliva_tde 2>/dev/null
psql -XAtc "SHOW shared_preload_libraries" | grep elliva
ls -d /tmp/elliva_tde_regress /tmp/elliva_ft.* /tmp/elliva_cb.* 2>/dev/null
```

## Part B – Build, install and test

The extension is compiled from source against your PostgreSQL 18 installation, installed into it, and then tested. The test suites start their own temporary PostgreSQL servers, so they never touch your instance.

### B1. Build tools (root)

**Why:** compiling needs a C compiler, the OpenSSL headers (all encryption uses OpenSSL) and the PostgreSQL server headers from `postgresql18-devel`. `perl-IPC-Run` is used by the test framework; `python3` by the cloud and backup tests, the Azure helper and the benchmark report.

```bash
dnf -y install dnf-plugins-core
dnf config-manager --set-enabled crb
dnf -y install gcc make openssl openssl-devel redhat-rpm-config postgresql18-devel postgresql18-contrib perl-IPC-Run python3
ls $($PG_CONFIG --includedir-server)/postgres.h
grep -m1 -o -w aes /proc/cpuinfo
```

**Check:** the `ls` prints the path of `postgres.h`, and the last command prints `aes`. The CPU's AES instructions make encryption fast; without them, do not use the server for production. `postgresql18-contrib` provides `pgbench` for Part L.

### B2. Unpack and build (root)

**Why:** builds `elliva_tde.so` and installs it, with the SQL install and upgrade scripts, into the PostgreSQL directories. 0.8.2 also builds `elliva_crypt` (backup encryption) and installs it with the tools (`elliva-backup.sh`, the KMS helpers, the benchmarks) next to `psql`. Unpacking into an empty folder and running `make clean` makes sure no file from an older version is reused.

Copy `elliva_tde-0.8.2.tar.gz` to `$SRC` first.

```bash
cd $SRC
rm -rf elliva_tde elliva_tde-0.8.2                   # never unpack over an older version
tar xzf elliva_tde-0.8.2.tar.gz
mv elliva_tde-0.8.2 elliva_tde
cd elliva_tde
make PG_CONFIG=$PG_CONFIG with_llvm=no clean
make PG_CONFIG=$PG_CONFIG with_llvm=no
make PG_CONFIG=$PG_CONFIG with_llvm=no install
ls $($PG_CONFIG --sharedir)/extension/elliva_tde*    # control file + 0.1 … 0.8.2 scripts
ls $PGBIN | grep elliva                              # elliva_crypt and the tools
```

`with_llvm=no` stops the build from looking for clang (JIT bitcode is not needed).

**Check:** the build prints no `error`; the first `ls` lists `elliva_tde.control` and the scripts up to `elliva_tde--0.8.2.sql` and `elliva_tde--0.8--0.8.2.sql`; the second lists `elliva_crypt`, `elliva-backup.sh`, `elliva-benchmark.sh`, `elliva-benchmark-advanced.sh`, `elliva_bench_report.py`, `elliva-compliance-report.sh`, `elliva-encrypt-instance.sh`, `elliva-keyprovider-vault.sh`, `elliva-kms-aws.sh`, `elliva-kms-azure.sh`, `elliva-keyprovider-aws-secrets.sh` and `elliva-keyprovider-azure-secrets.sh`. SQL and library version are both 0.8.2.

### B3. Run the test suites (postgres, never with sudo)

**Why:** proves that this build works on this server before it touches real data: 18 SQL test suites, 92 file-level tests (encrypted bytes on disk and in WAL, crash recovery, standbys, PITR, HSM provider, audit log, separation of duties, online conversion, upgrades) and 64 cloud and backup tests (AWS KMS and Azure Key Vault providers against stand-in cloud tools, encrypted logical and physical backup and restore, tamper detection, key inventory, upgrade from 0.8). PostgreSQL refuses to run its test servers as root, so `sudo` makes the tests fail and leaves root-owned files behind.

```bash
chown -R postgres:postgres $SRC/elliva_tde        # as root, once
su - postgres
export PGBIN=/usr/pgsql-18/bin PG_CONFIG=/usr/pgsql-18/bin/pg_config
cd /pgbinary/softwares/elliva_tde
make PG_CONFIG=$PG_CONFIG with_llvm=no test       # 18 SQL suites
test/file_tests.sh $PGBIN                         # 92 file-level tests
test/cloud_backup_tests.sh $PGBIN                 # 64 cloud-key and backup tests
test/crypt_tests.sh $PWD/tools/elliva_crypt       # 24 backup-file encryption edge cases
test/release_tests.sh $PGBIN                      # 62 release tests (about 5 minutes, 2 GB free in /tmp)
```

**Check:** `# All 18 tests passed.`, `# 92 passed, 0 failed, # 64 passed, 0 failed, # 24 passed, 0 failed and # 62 passed, 0 failed`. Do not continue if anything fails: report the `not ok` / `FAIL` lines and `regression.diffs` in an issue. The message “could not set core size” is harmless. The cloud tests do not contact AWS or Azure; D4–D5 test the real services.

| Problem | Fix |
| --- | --- |
| `initdb: cannot be run as root` | run B3 as postgres, without sudo |
| `rm: cannot remove '/tmp/elliva_tde_regress': Operation not permitted` | an earlier run used sudo: as root `rm -rf /tmp/elliva_tde_regress /tmp/elliva_ft.* /tmp/elliva_cb.*`, then run again as postgres |
| `Permission denied` on `regression.out` | as root `chown -R postgres:postgres $SRC/elliva_tde` and delete `tmp_check log results regression.*` |
| `clang: No such file` | add `with_llvm=no` |
| `postgres.h: No such file` | install `postgresql18-devel` (B1) |
| `could not build mock PKCS#11 module` | install `gcc` and `openssl-devel` (B1) |
| `python3: command not found` in the cloud tests | install `python3` (B1) |
| version tests fail (`0.8.2` expected) | repeat B2 from `rm -rf elliva_tde` |
| `FAIL - no audit lines in server log` | an old package: 0.8.2 tests start their servers with `logging_collector=off`; repeat B2 |

## Part C – Configure the instance

elliva\_tde must be loaded when the server starts, because it registers its encryption access methods, its WAL records and its shared key cache at startup. This needs one restart.

### C1. Add to shared\_preload\_libraries (postgres)

**Why:** a library in `shared_preload_libraries` is loaded once by the server at start and is available to every session and to WAL replay.

```bash
grep -n "^shared_preload_libraries" $PGDATA/postgresql.conf $PGDATA/postgresql.auto.conf
```

- Empty or missing: `echo "shared_preload_libraries = 'elliva_tde'" >> $PGDATA/postgresql.conf`
- Already has libraries: edit the line and add `elliva_tde`, for example `shared_preload_libraries = 'pgaudit,pgauditlogtofile,elliva_tde'`. A setting in `postgresql.auto.conf` (ALTER SYSTEM) overrides `postgresql.conf`: change it there with `ALTER SYSTEM SET shared_preload_libraries = 'pgaudit,pgauditlogtofile,elliva_tde'`.

### C2. Keep plain values out of the server log (postgres)

**Why:** if PostgreSQL logs SQL statements, the values inside them (card numbers, names) end up in the log file in plain text, outside any encryption. These two settings log only schema changes and keep failing statements out of the log. pgaudit logs statement text too: use `pgaudit.log = 'ddl, role'` (not `write` or `all`) and `pgaudit.log_parameter = off` on encrypted databases.

```bash
cat >> $PGDATA/postgresql.conf <<'EOF'
log_statement = 'ddl'            # not 'all' or 'mod': those log inserted values
log_min_error_statement = panic  # failing statements are not logged with their values
EOF
```

### C3. Restart and check (root, then postgres)

**Why:** the new settings take effect only after a restart; the log confirms that the right version was loaded and that its built-in crypto self-test passed.

```bash
systemctl restart $SVC                                 # root
psql -XAtc "SHOW shared_preload_libraries"             # postgres
grep -h "elliva_tde" $PGDATA/log/*.log | tail -1
```

**Check:** the setting includes `elliva_tde`, and the log line says `elliva_tde 0.8.2 loaded (community server: key management only, no storage hooks)`. “No storage hooks” only means the unmodified community server is used; table and column encryption work fully. If the server does not start, the log shows the reason: a failed crypto self-test stops the server on purpose.

## Part D – Key provider

A key provider is where the principal (master) keys live. It is defined once per instance and shared by all databases. elliva\_tde never stores a principal key in readable form inside the data directory; it keeps only references and wrapped (encrypted) keys there. Choose one option (several can be used side by side, for example HSM for databases and AWS KMS for backups):

|  | D1 Key file | D2 Vault / OpenBao | D3 HSM (PKCS#11) | D4 AWS KMS | D5 Azure Key Vault |
| --- | --- | --- | --- | --- | --- |
| Use for | test servers, first rollout | organisations with a central key service | banks and regulated workloads | servers in AWS or with AWS KMS | servers in Azure |
| Key stored on the DB server | yes, `/etc/elliva/keys` | no | no, only an HSM-wrapped copy | no, only a KMS-wrapped copy | no, only a Key Vault-wrapped copy |
| Survives loss of the DB server | only with a separate backup of the key file | yes | yes | yes | yes |
| Audit of key access | elliva\_tde audit log | + Vault audit | + HSM logs | + AWS CloudTrail | + Azure Monitor |
| If unavailable | running servers continue from the key cache; a restarted server cannot read encrypted data | same | same | same | same |

**Whatever you choose, losing the provider's keys means losing the encrypted data and every backup.** Back the keys up separately from database backups.

### D1. File provider – test and development (root, then postgres)

**Why:** the simplest option: keys are kept in a file outside the data directory, readable only by postgres. No extra infrastructure is needed.

```bash
mkdir -p /etc/elliva && chown postgres:postgres /etc/elliva && chmod 700 /etc/elliva    # root
```

```sql
-- in psql, any database (postgres)
CREATE EXTENSION elliva_tde;
SELECT * FROM elliva_tde_selftest();                 -- every row: passed = t
SELECT elliva_tde_add_global_key_provider_file('elliva-keys', '/etc/elliva/keys');
```

**Check:** every self-test row shows `passed = t`. The key file is created with mode 0600 when the first key is made. Keep `/etc/elliva` out of database backups and back it up separately.

### D2. Vault / OpenBao – production (root, then postgres)

**Why:** the database server never stores the principal key; it asks Vault when the key is first needed after a start and keeps it only in memory. Vault keeps its own audit trail of every access.

1. **In Vault (a Vault administrator):** a KV v2 mount (here `secret`) and a policy that lets the database server only create and read its keys, never change or delete them:

```bash
cat > elliva-tde-policy.hcl <<'EOF'
path "secret/data/elliva-tde/*"     { capabilities = ["create", "read"] }
path "secret/metadata/elliva-tde/*" { capabilities = ["read"] }
EOF
export VAULT_ADDR=https://vault.internal:8200
vault login                                                     # administrator token
vault secrets enable -path=secret kv-v2 2>/dev/null || true     # KV v2 mount, if not there yet
vault policy write elliva-tde elliva-tde-policy.hcl
vault token create -policy=elliva-tde -period=768h -field=token > vault-token
```

Copy `vault-token` to the database server as `/etc/elliva/vault-token` (owner postgres, mode 600). With OpenBao, use `bao` instead of `vault`.

2. **On the database server (root):** install the Vault CLI (`vault`) or OpenBao CLI (`bao`), then the settings (the helper script was installed in B2 as `$PGBIN/elliva-keyprovider-vault.sh`):

```bash
mkdir -p /etc/elliva && chown postgres:postgres /etc/elliva && chmod 700 /etc/elliva
cat > /etc/elliva/vault.env <<'EOF'
VAULT_ADDR=https://vault.internal:8200
VAULT_CACERT=/etc/elliva/vault-ca.pem
VAULT_TOKEN_FILE=/etc/elliva/vault-token
ELLIVA_VAULT_CLI=vault
ELLIVA_VAULT_MOUNT=secret
ELLIVA_VAULT_PATH=elliva-tde
EOF
chown postgres:postgres /etc/elliva/vault.env /etc/elliva/vault-token
chmod 600 /etc/elliva/vault.env /etc/elliva/vault-token
```

3. **Test the script as postgres before using it from SQL.** Why: it shows connection or permission problems directly, instead of as a database error later.

```bash
su - postgres -c "$PGBIN/elliva-keyprovider-vault.sh get no-such-key; echo exit=\$?"   # exit=3
```

**Check:** `exit=3` (key not found) means Vault was reached and the policy works. Any other number: check `vault.env`, the token and the policy.

4. **Register it (postgres):**

```sql
CREATE EXTENSION IF NOT EXISTS elliva_tde;
SELECT elliva_tde_add_global_key_provider_command('vault',
       '/usr/pgsql-18/bin/elliva-keyprovider-vault.sh %o %k');
```

The script has not yet been run against a live Vault server: do steps 3–4 and the first key in Part E on a non-production Vault first.

### D3. Hardware security module (PKCS#11) – banks (root, then postgres)

**Why:** the HSM holds an AES-256 wrapping key that never leaves the hardware. elliva\_tde generates each principal key, has the HSM encrypt it, and stores only that wrapped form in `$PGDATA/elliva_tde`. Without the HSM, the stored keys are useless.

1. **In the HSM (HSM administrator):** create an AES-256 secret key, for example with label `elliva-wrap`, with encrypt and decrypt allowed and not extractable. Provide the vendor's PKCS#11 library path, the token label and the user PIN.
2. **On the database server (root):** install the HSM vendor's client software, then store the PIN in a file only postgres can read:

```bash
install -d -m 700 -o postgres -g postgres /etc/elliva
install -m 600 -o postgres -g postgres /dev/null /etc/elliva/hsm.pin
echo -n 'the-user-pin' > /etc/elliva/hsm.pin
```

3. **Register it (postgres):**

```sql
CREATE EXTENSION IF NOT EXISTS elliva_tde;
SELECT elliva_tde_add_global_key_provider_pkcs11('hsm',
       '/opt/safenet/lunaclient/lib/libCryptoki2_64.so',   -- vendor PKCS#11 library
       'TOKEN-LABEL',                                      -- token label, or 'slot:<id>'
       'elliva-wrap',                                      -- label of the AES key in the HSM
       '/etc/elliva/hsm.pin');
```

**Check:** the first key you create with this provider (Part E) succeeds; elliva\_tde tests wrapping and unwrapping with the HSM before the key is used. To try the provider without hardware, SoftHSM2 works the same way:

```bash
softhsm2-util --init-token --free --label ELLIVA-TEST --so-pin 0000 --pin 1234
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so --token-label ELLIVA-TEST --login --pin 1234 \
  --keygen --key-type AES:32 --label elliva-wrap --usage-decrypt
```

The HSM provider has been tested with a simulated PKCS#11 module; run it once with SoftHSM2 or the real HSM before production.

### D4. AWS KMS – key stays in AWS (root, then postgres)

**Why:** the master key never leaves AWS KMS. elliva\_tde makes a random principal key, KMS wraps it, and only the wrapped copy is stored in `$PGDATA/elliva_tde/kms_<provider>.keys` (in WAL too, so standbys have it). Every key fetch after a restart asks KMS to unwrap it, so disabling the KMS key makes the data unreadable.

1. **In AWS (cloud administrator):** create a symmetric KMS key with alias `alias/elliva-tde`. Give the server's EC2 instance role (preferred) or an IAM user `kms:Encrypt` and `kms:Decrypt` on it, limited to the encryption context `app=elliva_tde`.
2. **On the database server (root):** install the AWS CLI v2, then the settings file (needed only without an instance role):

```bash
install -d -o postgres -m 700 /etc/elliva
cat > /etc/elliva/aws.env <<'EOF'
# leave empty when the EC2 instance role is used
AWS_SHARED_CREDENTIALS_FILE=/etc/elliva/aws-credentials
AWS_CONFIG_FILE=/etc/elliva/aws-config
EOF
chown postgres /etc/elliva/aws.env; chmod 600 /etc/elliva/aws.env
```

3. **Test the helper as postgres before PostgreSQL uses it:**

```bash
su - postgres -c "openssl rand -hex 32 | $PGBIN/elliva-kms-aws.sh wrap --key alias/elliva-tde --region ap-south-1 | $PGBIN/elliva-kms-aws.sh unwrap --key alias/elliva-tde --region ap-south-1"
```

**Check:** 64 hex digits come back. An error names the AWS problem (credentials, region, permission).

4. **Register it (postgres):**

```sql
CREATE EXTENSION IF NOT EXISTS elliva_tde;
SELECT elliva_tde_add_global_key_provider_awskms('aws-kms', 'alias/elliva-tde', 'ap-south-1');
```

**Check:** `SELECT provider_type FROM elliva_tde_list_global_key_providers()` shows `awskms`. After the first key (Part E), `$PGDATA/elliva_tde/kms_aws-kms.keys` holds a line with the key name followed by `aws1:` and base64: the wrapped key, never the key itself.

### D5. Azure Key Vault – key stays in Azure (root, then postgres)

**Why:** the same model in Azure: the Key Vault key (RSA, or AES on Managed HSM) wraps the principal key, and only the wrapped copy and the key version used are stored in PGDATA. Rotating the key in Key Vault keeps old versions usable.

1. **In Azure (cloud administrator):** create a Key Vault (`elliva-prod-kv`) and an RSA key `elliva-tde-kek`. Give the VM's managed identity the role **Key Vault Crypto User** on the vault.
2. **On the database server (root):** install the Azure CLI and curl, then:

```bash
cat > /etc/elliva/azure.env <<'EOF'
ELLIVA_AZ_LOGIN=identity
ELLIVA_AZ_ALG=RSA-OAEP-256
EOF
chown postgres /etc/elliva/azure.env; chmod 600 /etc/elliva/azure.env
su - postgres -c "openssl rand -hex 32 | $PGBIN/elliva-kms-azure.sh wrap --key elliva-tde-kek --vault elliva-prod-kv | $PGBIN/elliva-kms-azure.sh unwrap --key elliva-tde-kek --vault elliva-prod-kv"
```

**Check:** 64 hex digits come back.

3. **Register it (postgres):**

```sql
SELECT elliva_tde_add_global_key_provider_azurekv('azure-kv', 'elliva-prod-kv', 'elliva-tde-kek');
```

**Check:** after the first key, `kms_azure-kv.keys` holds `az1:https://elliva-prod-kv.vault.azure.net/keys/elliva-tde-kek/<version>|…`.

### D6. Cloud secrets (optional)

**Why:** for customers who keep keys as secrets rather than KMS keys: the principal key itself is stored in AWS Secrets Manager or as an Azure Key Vault secret.

```sql
SELECT elliva_tde_add_global_key_provider_aws_secrets('aws-sm', 'ap-south-1');          -- secrets elliva-tde/<key>
SELECT elliva_tde_add_global_key_provider_azure_secrets('az-secrets', 'elliva-prod-kv'); -- secrets elliva-tde-<key>
```

Permissions: `secretsmanager:CreateSecret`, `GetSecretValue`, `DescribeSecret` (AWS); secrets get and set (Azure). Azure secret names allow only letters, digits and `-`, so name keys like `salesdb-key-2026`.

**Check:** `SELECT elliva_tde_create_key('test-key-1', 'aws-sm')` succeeds and the secret appears in the cloud console.

**Check (any provider):** `SELECT provider_name, provider_type FROM elliva_tde_list_global_key_providers();` lists it. With any cloud provider the key cache means the cloud is asked once per key after a restart; if it is unreachable at that moment, queries on encrypted data fail with `unwrap failed` until it is back.

## Part E – Set up the databases and encrypt data

E0 and E0b are the recommended instance-wide setup: every table in every database is stored encrypted, including plain types (`int`, `text`, `numeric`, …), and nobody has to convert tables one by one. E1–E5 are for databases you manage by hand, or for encrypting only selected columns. In the examples, replace `elliva-keys` with your provider name from Part D (`vault`, `hsm`, `aws-kms`, `azure-kv`).

### E0. Encrypt every table of the instance (recommended)

**Why:** with these settings every new table is created encrypted automatically, each database gets its own principal key, and unencrypted tables can no longer be created by mistake.

1. Add to `$PGDATA/postgresql.conf` (postgres) next to `shared_preload_libraries`, then restart (root):

```ini
elliva_tde.encrypt_all_tables   = on               # every new table is elliva_heap; USING heap is refused
elliva_tde.default_key_provider = 'elliva-keys'    # the provider from Part D
elliva_tde.default_key_name     = 'pg-%d'          # one principal key per database: pg-<dbname>
```

```bash
systemctl restart $SVC                             # root
psql -XAtc "SHOW elliva_tde.encrypt_all_tables"    # postgres: on
```

**Check:** the provider named in `default_key_provider` exists (it was created in Part D), and no other file overrides these settings:

```bash
psql -XAtc "SELECT provider_name, provider_type FROM elliva_tde_list_global_key_providers()"   # must list elliva-keys
psql -XAtc "SHOW elliva_tde.default_key_provider"                                            # same name
grep -n "^elliva_tde\." $PGDATA/postgresql.conf $PGDATA/postgresql.auto.conf                  # one line per setting
```

If they differ (for example `vault` left over from an earlier setup), correct the line, then `psql -XAtc "SELECT pg_reload_conf()"` (these two settings need only a reload) and reconnect. A setting in `postgresql.auto.conf` wins over `postgresql.conf`: change it with `ALTER SYSTEM SET elliva_tde.default_key_provider = 'elliva-keys';`.

2. **Install the extension everywhere and preview the conversion (postgres).** Why: the script creates the extension in every database, including `template1` so that new databases get it automatically, and shows per table how it would be encrypted before anything changes.

```bash
elliva-encrypt-instance.sh --dry-run
```

**Check:** every existing table is listed with a method – `rewrite` (small table, short lock), `online` (large table with a primary key, stays in use) or `blocked` with the reason – plus its size and estimated time. `blocked` usually means a GIN, GiST, BRIN or SP-GiST index, which would store plain values: drop that index, or keep that table plain and protected by LUKS (Part J).

3. **Convert all existing tables (postgres, preferably in a quiet period).**

```bash
elliva-encrypt-instance.sh --parallel 4 --online
```

`--parallel 4` converts four tables at a time (use at most half the CPU cores). `--online` converts large tables while applications keep using them (E0b). Small tables are rewritten under a short exclusive lock, smallest first. The output lists every table as encrypted or skipped with the reason. An interrupted run can be started again and continues where it stopped.

4. **Check (in each database):**

```sql
SELECT * FROM elliva_tde_unencrypted_tables();     -- no rows: everything is encrypted
SELECT * FROM elliva_tde_heap_tables();            -- every index: keys_encrypted = t
CREATE TABLE test_plain (id int) USING heap;       -- ERROR: tables must use elliva_heap
```

Notes:

- A new database (`CREATE DATABASE`) gets its key `pg-<dbname>` created in the provider on the first write; the server log shows `now uses principal key`.
- Tables created by other extensions during `CREATE EXTENSION`, and partitioned parent tables (which hold no data), are left alone; partitions are encrypted.
- On encrypted tables: no `CLUSTER` (use `VACUUM FULL`), no `CREATE INDEX CONCURRENTLY`, no logical replication; `INSERT ... ON CONFLICT` and new foreign keys need PostgreSQL 18 (fine here).
- Building an index on a large encrypted table takes much longer than on a plain one (every key is decrypted and sorted): Part L measures it; plan index builds in quiet periods.

### E0b. Converting large tables with minimal downtime (online)

**Why:** a normal rewrite locks the table for its whole duration. Online conversion copies the table in the background while applications keep reading and writing it, and locks it only for about a second at the end.

How it works: an encrypted copy of the table is created; a trigger records every change made meanwhile; rows are copied in small batches; the recorded changes are applied and indexes built; then, under a short lock, the last changes are applied and the encrypted copy takes the original's place. The table keeps its OID, name, foreign keys, views, grants and triggers.

One table by hand (postgres, psql, outside a transaction block):

```sql
\c salesdb
SELECT * FROM elliva_tde_encrypt_plan() WHERE table_name = 'public.orders'::regclass;   -- method and estimate
CALL elliva_tde_encrypt_table_online('public.orders');
```

Watch it from another session:

```sql
SELECT table_name, phase, copied_pct, rows_replayed, lock_attempts, copy_time_left
  FROM elliva_tde_conversion_progress;
```

Phases: `copy` (rows copied in batches) → `indexes` → `catch-up` (changes made meanwhile) → `swap` (short lock) → `done`.

**Check:** `\d orders` shows `Access method: elliva_heap`.

- If it stops (cancel, restart, lock not available after 60 attempts): run the same `CALL` again; it continues where it stopped. To give up instead: `CALL elliva_tde_encrypt_table_online_abort('public.orders');`
- Free disk of about 2.5× the table size is needed while it runs.
- `TRUNCATE` and `ALTER TABLE` on the table are refused until it ends.
- Tables without a primary key cannot be converted online; the plan shows them as `rewrite`.
- Never run pg\_repack or pg\_squeeze on encrypted tables. elliva\_tde refuses pg\_repack; pg\_squeeze cannot be detected.

### E1. Principal key for one database (security officer or postgres, psql)

**Why:** each database has its own principal key, so a key problem or rotation in one database does not affect the others. With E0's default key settings this happens automatically; do it by hand to choose the key name yourself.

```sql
\c salesdb
CREATE EXTENSION IF NOT EXISTS elliva_tde;
SELECT elliva_tde_create_key('salesdb-key-2026', 'elliva-keys');
SELECT elliva_tde_set_principal_key('salesdb-key-2026', 'elliva-keys');
SELECT provider_name, key_name, rotation_pending FROM elliva_tde_principal_key_info();
SELECT elliva_tde_verify_principal_key();          -- t
```

**Check:** `key_name` is the new key, `rotation_pending` is `f`, verify returns `t`. Name keys `<database>-key-<year>` so rotations are easy to follow.

### E2. New tables with encrypted columns only

**Why:** when only a few fields are sensitive, encrypting just those columns costs much less CPU than encrypting the whole table, and other columns stay fast. Use this in databases where `encrypt_all_tables` is off.

```sql
CREATE TABLE customers (
  id        bigint PRIMARY KEY,
  full_name enc_varchar(100),
  pan_card  enc_varchar(10),
  aadhaar   enc_varchar(12),
  card_no   enc_varchar(19),
  salary    enc_numeric,
  dob       enc_date,
  kyc_doc   enc_jsonb,
  city      text                  -- not sensitive: stays plain and fast
);
CREATE INDEX ON customers USING hash (pan_card);   -- equality lookups
CREATE INDEX ON customers (card_no);               -- B-tree: =, <, >, ORDER BY
```

The per-row trigger `zzz_elliva_tde_rerandomize` is attached automatically; check with `\d customers`.

| Plain type | Encrypted type |
| --- | --- |
| text / varchar(n) | enc\_text / enc\_varchar(n) |
| numeric | enc\_numeric |
| integer / bigint | enc\_int4 / enc\_int8 |
| double precision / real | enc\_float8 |
| boolean | enc\_bool |
| uuid | enc\_uuid |
| date / timestamp / timestamptz | enc\_date / enc\_timestamp / enc\_timestamptz |
| bytea / jsonb | enc\_bytea / enc\_jsonb |

### E3. Encrypt columns of existing tables

**Why:** converts sensitive columns of a table that already holds data. The table is rewritten under an exclusive lock: plan a maintenance window and have a recent backup (Part K).

```sql
-- 1. see what would change (nothing is changed)
SELECT elliva_tde_encrypt_table('customers', preview => true);
-- 2. views on the table block the change: list them and save their definitions
SELECT DISTINCT v.oid::regclass AS view, pg_get_viewdef(v.oid) AS definition
  FROM pg_depend d JOIN pg_rewrite r ON r.oid = d.objid JOIN pg_class v ON v.oid = r.ev_class
 WHERE d.refobjid = 'customers'::regclass AND v.oid <> 'customers'::regclass;
-- 3. convert (key columns stay plain unless include_keys => true)
SELECT elliva_tde_encrypt_table('customers');
-- 4. or convert chosen columns only
ALTER TABLE customers
  ALTER COLUMN pan_card TYPE enc_varchar(10) USING pan_card::enc_varchar(10),
  ALTER COLUMN salary   TYPE enc_numeric     USING salary::enc_numeric;
```

After converting, recreate the views from step 2, then run `ANALYZE customers;`.

### E4. Queries that keep using indexes (enc\_\* columns)

**Why:** a comparison value must have the encrypted type for the index to be used; otherwise every row is decrypted and compared.

| Write | Index used | Note |
| --- | --- | --- |
| `WHERE pan_card = 'ABCDE1234F'` | yes | quoted literal |
| `WHERE pan_card = $1::enc_varchar` | yes | prepared statements |
| `WHERE salary = '85000'` | yes | quote numbers too |
| `WHERE salary = 85000` | no | works, but decrypts every row |

### E5. Encrypt whole tables one by one (elliva\_heap)

**Why:** an `elliva_heap` table stores every row encrypted, whatever the column types. Applications keep using `int`, `text`, `numeric`; no special privilege beyond normal GRANTs is needed to read it. B-tree indexes become `elliva_btree` (encrypted keys) automatically. Use this when `encrypt_all_tables` is off and only some tables must be encrypted.

New tables (postgres, psql):

```sql
\c salesdb
CREATE TABLE accounts (id int PRIMARY KEY, name text, ssn text, salary numeric, joined date) USING elliva_heap;
CREATE INDEX ON accounts (name);                  -- shown as elliva_btree
```

Existing tables (maintenance window: rewritten under an exclusive lock; for large tables use E0b instead):

```sql
SELECT elliva_tde_heap_encrypt_table('public.orders');   -- converts its B-tree indexes too
SELECT * FROM elliva_tde_heap_tables();                  -- every index: keys_encrypted = t
```

If the function refuses an index (GIN, GiST, BRIN, or a B-tree with INCLUDE columns), drop that index first; those index types would store plain values. Hash indexes are kept.

What to know: expect higher CPU use and more disk space (Part L measures both on your server); `pg_dump` output contains plain values, as for any table, so back up with `elliva-backup.sh` (Part K); to undo: `SELECT elliva_tde_heap_decrypt_table('public.orders');`.

## Part F – Access control and banking controls

### F1. Who may read plain values of enc\_\* columns (postgres)

**Why:** for `enc_*` columns, elliva\_tde adds a second check on top of table privileges: a role may write and search encrypted columns without being able to read them in plain text. This keeps, for example, a batch-loading application from ever seeing card numbers. (Tables stored as `elliva_heap` use normal GRANTs only.)

```sql
\c salesdb
CREATE ROLE app_writer LOGIN PASSWORD '...';
CREATE ROLE app_reader LOGIN PASSWORD '...';
GRANT SELECT, INSERT, UPDATE ON customers TO app_writer, app_reader;
GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO app_reader;   -- only app_reader sees plain values
```

**Check:**

```sql
SET ROLE app_writer; SELECT full_name FROM customers LIMIT 1;   -- ERROR: permission denied to decrypt
RESET ROLE;
SET ROLE app_reader; SELECT full_name FROM customers LIMIT 1;   -- plain value
RESET ROLE;
```

| Action on an encrypted column | app\_writer | app\_reader |
| --- | --- | --- |
| INSERT / UPDATE / COPY FROM | yes | yes |
| `WHERE col = '...'`, joins, ORDER BY | yes | yes |
| `SELECT col`, `col::text`, COPY TO, pg\_dump | no: permission denied | yes |
| `col::bytea` (ciphertext) | yes | yes |

### F2. Security officers and backup operators (postgres)

**Why:** banks require that the people who manage keys are named and separate from the people who run the database. The role `elliva_tde_security_officer` may manage key providers and keys, rotate keys, read the audit log, the key inventory and the compliance report, but has no access to table data. The role `elliva_tde_backup_operator` (new in 0.8.2) may only create and open backup keys (Part K).

```sql
CREATE ROLE key_custodian1 LOGIN PASSWORD 'change-me';
GRANT elliva_tde_security_officer TO key_custodian1;
```

**Check:** `psql -U key_custodian1 -d postgres -c "SELECT * FROM elliva_tde_key_admin_check()"` shows `allowed = t`.

### F3. Separation of duties (root)

**Why:** without this setting, superusers (DBAs) can also manage keys. With it, only security officers who are **not** superusers may; DBAs keep running the database but cannot create, rotate or retire keys, and every refused attempt is recorded in the audit log.

```bash
echo "elliva_tde.separation_of_duties = on" >> $PGDATA/postgresql.conf
systemctl restart $SVC
```

**Check:**

```bash
su - postgres -c "psql -XAtc \"SELECT elliva_tde_create_key('sod-test', 'elliva-keys')\""     # refused
psql -XAt -U key_custodian1 -d postgres -c "SELECT allowed FROM elliva_tde_key_admin_check()"  # t
```

The first command fails with “separation of duties is on: superusers may not manage keys”. From now on, run the key steps (E1, H2–H4, K1) as a security officer. Backup keys are not principal keys: backup operators and superusers can still make backups. A PostgreSQL superuser can still change server settings and files; keep HSM PINs, Vault tokens and cloud credentials away from DBAs too.

### F4. Audit log of key operations (on by default)

**Why:** auditors ask who touched the keys and when. Every key operation, successful or refused, every fetch of a key from the provider, and every backup key created or opened is written to `$PGDATA/elliva_tde/audit.log` and to the server log. Records are chained by SHA-256 hashes, so changing or deleting a line is detected.

Send the server log to the SIEM (root, in `$PGDATA/postgresql.conf`, then `systemctl reload $SVC`):

```ini
log_destination = 'syslog'          # or 'csvlog' collected by the SIEM agent
```

Review and verify (security officer, any database with the extension):

```sql
SELECT seq, logged_at, session_user_name, operation, target, result, detail
  FROM elliva_tde_audit_log() ORDER BY seq DESC LIMIT 20;
SELECT * FROM elliva_tde_audit_verify();
```

**Check:** `valid = t`. `last_hash` must match the last `hash=` value the SIEM received in a line starting `elliva_tde audit:`. On the server, `grep -h "elliva_tde audit:" $PGDATA/log/*.log | tail -3` shows the same lines.

### F5. Compliance report

**Why:** gives auditors one page showing the state of encryption, keys, backups, access control and audit, instead of a set of manual queries.

One database: `SELECT * FROM elliva_tde_compliance_report();`. Whole instance, as an HTML file (postgres, on the database server):

```bash
elliva-compliance-report.sh -o /tmp/compliance.html --title "Bank name" --logo /path/to/elliva-logo.jpg
```

**Check:** no `FAIL` lines. Typical `WARN` items: key file provider (move to Vault, HSM or a cloud KMS), `ssl = off` (enable TLS for client connections), separation of duties off (F3), no encrypted backup yet (Part K), data directory not on an encrypted volume (Part J). The script exits with an error when anything fails, so it can run daily from cron.

## Part G – Verify encryption

**Why:** this is the proof you show an auditor: a made-up marker value is written into an encrypted table and into a plain control table, and the raw files on disk are searched for it. The control proves the search would find a leak if there were one. Use marker values that cannot appear anywhere else (short words such as `manu` also occur in PostgreSQL's own catalogs).

### G1. Write markers (postgres, psql)

```sql
\c salesdb
CREATE TABLE verify_enc (id int PRIMARY KEY, v text) USING elliva_heap;   -- encrypted table
INSERT INTO verify_enc SELECT g, 'ZQ7-enc-proof-4711' FROM generate_series(1, 10) g;
SET elliva_tde.encrypt_all_tables = off;                                  -- this session only
CREATE TABLE verify_plain (id int, v text) USING heap;                    -- control, not encrypted
INSERT INTO verify_plain SELECT g, 'ZQ7-plain-proof-4711' FROM generate_series(1, 10) g;
RESET elliva_tde.encrypt_all_tables;
CHECKPOINT;
SELECT count(*) FROM verify_enc WHERE v = 'ZQ7-enc-proof-4711';           -- 10: readable through SQL
SELECT pg_relation_filepath('verify_enc'), pg_relation_filepath('verify_enc_pkey'),
       pg_relation_filepath('verify_plain');
```

`CHECKPOINT` forces the data from memory into the files, so the search below looks at what is really on disk.

### G2. Look at the files (postgres)

```bash
cd $PGDATA
grep -c 'ZQ7-enc-proof-4711'   <verify_enc file>         # 0  = table encrypted
grep -c 'ZQ7-plain-proof-4711' <verify_plain file>       # >0 = control: plain is visible
grep -ac 'ZQ7-enc-proof-4711'   pg_wal/0* | grep -v ':0'  # no output = not in WAL either
grep -ac 'ZQ7-plain-proof-4711' pg_wal/0* | grep -v ':0'  # prints a file = control works
od -c <verify_enc file> | tail -8                        # ciphertext, no readable text
```

**Check:** both encrypted searches find nothing and both control searches find the marker. If the encrypted marker shows up anywhere, stop and report it privately (`SECURITY.md`).

### G3. The same proof for an encrypted backup (postgres)

**Why:** shows that a backup file holds no plain values, even though `pg_dump` decrypts them (needs Part K1 first).

```bash
elliva-backup.sh logical -d salesdb -l "proof" -o /tmp/proof.ebk
grep -ac 'ZQ7-enc-proof-4711'   /tmp/proof.ebk           # 0
grep -ac 'ZQ7-plain-proof-4711' /tmp/proof.ebk           # 0: the whole backup is encrypted, plain tables too
rm -f /tmp/proof.ebk /tmp/proof.ebk.sha256
```

### G4. Clean up

```sql
DROP TABLE verify_enc, verify_plain;
CHECKPOINT;
```

The plain marker stays in old WAL files until they are recycled; it is a made-up value, so that does not matter.

## Part J – Encrypt the whole data disk (LUKS)

**Why:** elliva\_tde encrypts table data, indexes and the data in WAL. A few files PostgreSQL itself writes stay outside it: system catalogs (table and column names), temporary sort files of large queries, and server logs (including the pgaudit log files). LUKS encrypts the whole disk underneath, with the PGDG packages unchanged. LUKS protects a stolen or copied disk; it does not hide files from someone logged in to the running server: that is what elliva\_tde is for. Together they cover everything.

**Formatting destroys a disk's contents.** Use a new, empty disk (here `/dev/sdb`) and move the data onto it.

### J1. Encrypt the new disk (root)

**Why:** creates the encrypted container with a random key file, a recovery passphrase in case the key file is lost, and a backup of the LUKS header (without it, a damaged header makes the disk unreadable).

```bash
lsblk                                   # confirm /dev/sdb is the new, empty disk
dnf -y install cryptsetup
mkdir -p /etc/elliva/luks && chmod 700 /etc/elliva/luks
dd if=/dev/urandom of=/etc/elliva/luks/pgdata.key bs=64 count=1 && chmod 400 /etc/elliva/luks/pgdata.key
cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 /dev/sdb /etc/elliva/luks/pgdata.key
cryptsetup luksAddKey /dev/sdb --key-file /etc/elliva/luks/pgdata.key      # recovery passphrase
cryptsetup luksHeaderBackup /dev/sdb --header-backup-file /root/sdb-luks-header.img
```

Store the recovery passphrase and `/root/sdb-luks-header.img` off the server.

### J2. File system and boot-time unlock (root)

**Why:** opens the container, creates the file system on it, and registers it in `/etc/crypttab` so it unlocks automatically at boot.

```bash
cryptsetup open /dev/sdb pgdata_crypt --key-file /etc/elliva/luks/pgdata.key
mkfs.xfs /dev/mapper/pgdata_crypt
mkdir -p /pgdata_new && mount /dev/mapper/pgdata_crypt /pgdata_new
echo "pgdata_crypt UUID=$(cryptsetup luksUUID /dev/sdb) /etc/elliva/luks/pgdata.key luks,discard" >> /etc/crypttab
```

### J3. Move the data directory (root, maintenance window)

**Why:** copies the stopped instance onto the encrypted disk and mounts that disk at the original path, so PostgreSQL's configuration does not change.

```bash
systemctl stop $SVC
rsync -aHAX /pgdata/ /pgdata_new/
umount /pgdata_new
mv /pgdata /pgdata_old && mkdir /pgdata
echo "/dev/mapper/pgdata_crypt /pgdata xfs defaults,nofail 0 0" >> /etc/fstab
systemctl daemon-reload && mount /pgdata
chown postgres:postgres /pgdata && chmod 700 /pgdata
systemctl start $SVC
lsblk -f | grep -A1 crypto_LUKS          # /pgdata is on the encrypted disk
```

**Check:** the database starts and Part G passes. Then remove `/pgdata_old`. Add `RequiresMountsFor=/pgdata` under `[Unit]` with `systemctl edit $SVC`, so PostgreSQL never starts before the disk is mounted. Put `/backup/elliva` on encrypted storage too if it is on this server.

### J4. Production: unlock from the network instead of a key file

**Why:** with the key file on the boot disk, a stolen data disk is protected but a stolen whole server is not. With Clevis and Tang, the disk unlocks only while the server can reach your Tang server inside the network.

```bash
dnf -y install clevis clevis-luks clevis-systemd
clevis luks bind -k /etc/elliva/luks/pgdata.key -d /dev/sdb tang '{"url":"http://tang1.internal"}'
systemctl enable clevis-luks-askpass.path
sed -i 's#/etc/elliva/luks/pgdata.key#none#; s#luks,discard#luks,discard,_netdev#' /etc/crypttab
sed -i 's#xfs defaults,nofail#xfs defaults,nofail,_netdev#' /etc/fstab
# after a successful reboot test:
cryptsetup luksRemoveKey /dev/sdb /etc/elliva/luks/pgdata.key && shred -u /etc/elliva/luks/pgdata.key
```

Full details: `docs/luks-runbook.md` in the package.

## Part K – Encrypted backups and key inventory

Every backup made with `elliva-backup.sh` gets its own random AES-256 key, wrapped by a master key from any key provider (file, Vault, HSM, AWS KMS, Azure Key Vault). The wrapped key travels in the backup file's header and is recorded in the key inventory; the backup is streamed through `elliva_crypt` and never written unencrypted. Any changed byte, reordering or cut-off is detected on restore.

### K1. Master key for backups, backup user and settings (security officer, then root)

**Why:** a separate master key for backups lets you destroy old backups by disabling one key, and a backup operator can make and open backup keys without being able to change database keys.

```sql
-- in psql, database postgres (security officer, or postgres when F3 is off)
CREATE EXTENSION IF NOT EXISTS elliva_tde;                            -- the database that opens backup keys needs it
SELECT elliva_tde_create_key('backup-master-2026', 'elliva-keys');    -- your provider from P3: vault / hsm / aws-kms / azure-kv
-- only if backups run as their own user instead of postgres:
CREATE ROLE backup_user LOGIN REPLICATION IN ROLE elliva_tde_backup_operator, pg_read_all_data;
-- and, in every database with enc_* columns that it backs up logically:
GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO backup_user;
```

```bash
# root
install -d -o postgres -m 700 /backup/elliva
cat > /etc/elliva/backup.env <<'EOF'
ELLIVA_BACKUP_PROVIDER=elliva-keys
ELLIVA_BACKUP_KEY=backup-master-2026
ELLIVA_BACKUP_DIR=/backup/elliva
ELLIVA_BACKUP_KEYDB=postgres
EOF
chown postgres:postgres /etc/elliva/backup.env; chmod 600 /etc/elliva/backup.env
su - postgres -c "cat /etc/elliva/backup.env"          # postgres must be able to read it
```

**Check:** `elliva_tde_create_key` succeeded, so the key exists in the provider. Backups run as the postgres OS user (or as `backup_user` with `PGUSER=backup_user`; then it needs a `pg_hba.conf` line for replication if it connects over TCP). `ELLIVA_BACKUP_KEYDB` is the database used to open keys: it must have the extension.

Why the decrypt grant: a logical backup is made by `pg_dump`, which reads plain values; without it the backup stops with `permission denied to decrypt enc_text values` and is recorded as `failed`. The values are encrypted again as they are written to the backup file. Physical backups copy the encrypted files and need no grant. Giving the grant means `backup_user` can read the data, so keep its password as carefully as a DBA's.

### K2. Logical backup of one database (postgres)

**Why:** `pg_dump` writes decrypted values; `elliva-backup.sh logical` encrypts that stream as it is written, so no plain copy ever reaches disk.

```bash
elliva-backup.sh logical -d salesdb -l "daily RET-35"
```

**Check:** the last line is a backup id such as `bk-20261210T093000Z-1a2b3c4d` and the message reports MB and MB/s; `/backup/elliva/logical-salesdb-<time>.ebk` and its `.sha256` exist. Extra `pg_dump` options go after `--`, for example `-- -n sales`.

### K3. Physical backup of the whole instance (postgres)

**Why:** a full copy of PGDATA (data files stay encrypted as they are, plus the `elliva_tde` key directory) for disaster recovery, encrypted again with the backup key.

```bash
elliva-backup.sh physical -l "weekly full"
```

**Check:** as K2, file `physical-cluster-<time>.ebk`. Limitation: one tablespace (it uses `pg_basebackup -D - -Ft`); with extra tablespaces keep using your backup tool on encrypted storage.

### K4. Verify and list backups (postgres)

**Why:** proves every backup is complete and that its key still opens, before you need it.

```bash
elliva-backup.sh verify -i /backup/elliva/logical-salesdb-<time>.ebk
elliva-backup.sh list
```

**Check:** `OK, n chunk(s), ... bytes authenticated` and `is intact and its key opens`; `list` shows each backup with status `completed`. A changed byte, a cut-off file or a wrong key fails verification. Schedule `verify` weekly, for example from cron.

### K5. Restore a logical backup (postgres)

**Why:** loads the dump into a new database; the values are encrypted again with the target database's own principal key, which `-T` sets.

```bash
# 1. the target database and a principal key for it (skip the key when E0's default_key_provider is set:
#    the database then gets pg-<name> automatically, and -T can be left out)
createdb salesdb_restored
psql -d postgres -c "SELECT elliva_tde_create_key('salesdb_restored-key', 'elliva-keys')"
# 2. the backup file to restore
elliva-backup.sh list
ls -lt /backup/elliva/*.ebk | head
# 3. restore (one line)
elliva-backup.sh restore-logical -i /backup/elliva/logical-salesdb-<time>.ebk -d salesdb_restored -T elliva-keys:salesdb_restored-key
```

**Check:** `restore completed`; row counts match the source database; `SELECT key_name FROM elliva_tde_principal_key_info()` in `salesdb_restored` shows the key given with `-T`. A plain dump restored with `pg_restore` by hand needs the target's principal key set first and `PGOPTIONS="-c elliva_tde.restore_mode=on"`.

### K6. Restore a physical backup (root, then postgres)

**Why:** rebuilds a whole instance. The file is authenticated completely before anything is written.

```bash
systemctl stop $SVC                                         # root, only when replacing this instance
elliva-backup.sh restore-physical -i /backup/elliva/physical-cluster-<time>.ebk -D /pgdata/restore1   # postgres
```

Then check `postgresql.conf` in the new directory (port, paths), make sure this host can reach the same key providers, and start it (`pg_ctl -D /pgdata/restore1 start`, or point the service unit at it).

**Check:** the server starts and `SELECT count(*)` on encrypted tables works. Opening the backup key needs a running server with elliva\_tde and the backup's provider (`-K` names its database, default `postgres`): when the instance itself is lost, use a standby or a spare server with the same providers.

### K7. Key inventory (security officer)

**Why:** one place for auditors to see every key: providers, principal keys of every database, data-key generations, backup keys, and when each was last used. No key material is shown.

```sql
SELECT key_class, key_name, provider_name, provider_type, database, status, created_at, last_used, detail
  FROM elliva_tde_key_inventory ORDER BY key_class, database;
SELECT * FROM elliva_tde_backups ORDER BY created_at DESC;
SELECT * FROM elliva_tde_compliance_report() WHERE area IN ('Keys', 'Backups');
```

**Check:** every database with the extension appears with its principal key; each backup shows `completed`; the compliance report's *encrypted backups* line is `PASS`. A provider that backups still need cannot be deleted (`in use by encrypted backups`).

### K8. Schedule backups (root)

**Why:** daily logical backups, a weekly full physical backup and a weekly verification, without manual work.

```bash
cat > /etc/cron.d/elliva-backup <<'EOF'
PATH=/usr/pgsql-18/bin:/usr/bin:/bin
30 1 * * *  postgres  elliva-backup.sh logical -d salesdb -l daily   >> /var/log/elliva-backup.log 2>&1
30 2 * * 0  postgres  elliva-backup.sh physical -l weekly            >> /var/log/elliva-backup.log 2>&1
30 4 * * 0  postgres  for f in $(ls -t /backup/elliva/*.ebk | head -3); do elliva-backup.sh verify -i $f; done >> /var/log/elliva-backup.log 2>&1
EOF
touch /var/log/elliva-backup.log && chown postgres /var/log/elliva-backup.log
```

**Check:** the next morning `elliva-backup.sh list` shows the new backup as `completed`. Delete old `.ebk` files by your retention policy; their records stay in the inventory for the audit trail.

## Part H – Operations

With separation of duties on (F3), run the key steps in this part as a security officer, for example `psql -U key_custodian1 -d salesdb`; table maintenance stays with the DBA.

### H1. Keys and backups belong in different places

**Why:** an encrypted backup is only useful together with its keys, and keys stored next to the backups would make the encryption pointless.

| What | How | Why |
| --- | --- | --- |
| Keys | Key file: copy `/etc/elliva/keys` to a safe outside the server after every new key. Vault: Vault snapshots. HSM: the vendor's backup procedure. AWS KMS / Azure Key Vault: kept by the cloud; protect the key from deletion (KMS deletion waiting period, Key Vault soft-delete and purge protection). | Without them, no backup can be read. |
| Database backups | `elliva-backup.sh` (Part K) | Encrypted with a key per backup; recorded in the key inventory. |
| Other physical backup tools (pgBackRest, pg\_basebackup) | as usual, onto encrypted storage | They include `$PGDATA/elliva_tde` (key maps, wrapped keys, audit log). Table data stays ciphertext; catalogs and the backup as a whole are not encrypted by elliva\_tde. |
| Plain `pg_dump` | avoid; use `elliva-backup.sh logical` | A plain dump contains plain values. |

Never store the keys in the same place as the database backups.

### H2. Rotate the principal key (yearly or per policy)

**Why:** limits how long one key protects the data. Only the small data-key files are re-wrapped; no table is rewritten and there is no downtime. The same steps move a database to a different provider (for example from the key file to the HSM or AWS KMS).

```sql
\c salesdb
SELECT elliva_tde_create_key('salesdb-key-2027', 'elliva-keys');
SELECT elliva_tde_set_principal_key('salesdb-key-2027', 'elliva-keys');
SELECT key_name, rotation_pending FROM elliva_tde_principal_key_info();   -- salesdb-key-2027, f
```

**Check:** the new key name and `rotation_pending = f`. Keep the old key in the provider until every backup made before the rotation has expired. The change reaches standbys through WAL (H7). Rotate the backup master key the same way each year: create `backup-master-2027`, change `ELLIVA_BACKUP_KEY` in `/etc/elliva/backup.env`; keep the old one until its backups expire.

### H3. Rotate the data key (optional, for example after a suspected leak)

**Why:** rotating the principal key only re-wraps the data key. To replace the data key itself, create a new generation and re-encrypt the stored data, then retire the old generation.

```sql
\c salesdb
SELECT elliva_tde_rotate_data_key();                    -- e.g. 1: new writes use generation 1
-- enc_* columns: re-encrypt online (row locks only)
SELECT * FROM elliva_tde_reencrypt_database();
-- elliva_heap tables: re-encrypt by rewriting (DBA, exclusive lock while it runs)
SET elliva_tde.reencrypt_all = on;
VACUUM FULL public.orders;
SELECT * FROM elliva_tde_heap_generations('public.orders');   -- only the new generation
-- when nothing uses an older generation any more
SELECT elliva_tde_retire_data_key(1);
SELECT * FROM elliva_tde_data_keys();
```

Generation 0 is never retired: it also holds the HMAC key for equality and hash indexes, so no index rebuild is needed.

### H4. Applications that need the original column types (enc\_\* columns)

**Why:** some applications or reporting tools expect `text` or `numeric`, not `enc_*` types. A compatibility view presents the original types without changing the table.

```sql
SELECT elliva_tde_create_compat_view('customers', swap => true);
-- table becomes customers_encrypted; view customers shows text/numeric/date and accepts INSERT/UPDATE/DELETE
```

UPDATE and DELETE through the view need a primary key. Filters on encrypted columns through the view decrypt every row; use the table with `WHERE ssn = '...'::enc_text` for indexed lookups. Not needed for `elliva_heap` tables, which keep their original types.

### H5. Key cache

**Why:** keys are fetched from the provider once and kept in shared memory, so sessions do not call Vault, the HSM or the cloud KMS each time, and a running server survives a short provider outage. A restart needs the provider.

```sql
SELECT * FROM elliva_tde_key_cache_info();   -- entries, hits, provider calls
SELECT elliva_tde_key_cache_reset();         -- security officer: forces a fresh fetch (e.g. to test provider access)
```

### H6. Daily check (postgres)

**Why:** catches a key, provider, backup or audit problem before it turns into an outage or an audit finding.

```bash
for db in $(psql -XAtc "SELECT datname FROM pg_database WHERE datallowconn"); do
  psql -XAt -d "$db" -c "SELECT current_database(), key_name, rotation_pending,
         elliva_tde_verify_principal_key() FROM elliva_tde_principal_key_info()" 2>/dev/null
done
psql -XAtc "SELECT valid, records FROM elliva_tde_audit_verify()"
psql -XAtc "SELECT backup_id, status, created_at FROM elliva_tde_backups WHERE created_at > now() - interval '1 day'"
elliva-compliance-report.sh -o /var/tmp/compliance-$(date +%F).html
```

Alert if a database errors, verify is not `t`, `rotation_pending` stays `t` (re-run the last `elliva_tde_set_principal_key()` to finish it), the audit chain is not valid, there is no `completed` backup from the last day, or the compliance report exits with an error.

### H7. Standby servers and upgrading elliva\_tde

**Why:** every change to `$PGDATA/elliva_tde` (providers, principal keys, data keys, cloud-wrapped keys, backup-key records, their rotations) is written to WAL and replayed on standbys and during point-in-time recovery, so nothing is copied by hand. Each standby or restored server still needs the extension and access to the keys.

Each standby needs:

- the same elliva\_tde version installed (Part B), and `elliva_tde` in `shared_preload_libraries`;
- access to the key provider: a secure copy of `/etc/elliva`, the same Vault access, the same HSM client, token and PIN file, or the same cloud role and `aws.env` / `azure.env`;
- the same `elliva_tde.wal_rmgr_id` as the primary (default 128; never change it after WAL is written).

```bash
# check on a standby (postgres)
psql -d salesdb -c "SELECT * FROM elliva_tde_data_keys()"          # same generations as the primary
$PGBIN/pg_waldump $PGDATA/pg_wal/<segment> | grep custom128         # elliva_tde key-file records
```

Key changes and backup keys are refused on a standby (run `elliva-backup.sh` against the primary); the audit log is kept per server.

**Upgrading an instance that already runs elliva\_tde 0.4–0.8.1 (keeps all data):** see A0. Install on standbys and restart them first, then the primary, then run `ALTER EXTENSION elliva_tde UPDATE` in every database on the primary.

### H8. Restore test (quarterly)

**Why:** a backup that has never been restored with its keys is not a backup.

Restore the latest physical backup (K6) and one logical backup (K5) on a spare server that has the elliva\_tde package and access to the keys, start it, and run Part G there.

### H9. PostgreSQL upgrades

| Upgrade | Steps |
| --- | --- |
| Minor (18.x → 18.y) | Install the new packages, restart. The extension keeps working. |
| Major (18 → 19) | Build elliva\_tde for 19 (Part B with the 19 `pg_config`). Run `pg_upgrade`. Before starting the new cluster, copy `$PGDATA/elliva_tde` from the old data directory to the new one (`pg_upgrade` does not copy it). Add `elliva_tde` to `shared_preload_libraries` of the new cluster. Take a new physical backup (K3) afterwards. |

## Part L – Advanced performance analysis

**Why:** encryption costs CPU on every row read or written, more disk space and more WAL. Measuring on your own hardware, before go-live, sizes the servers and gives the customer real numbers. Run on a test server or out of hours: the concurrency test loads every CPU.

### L1. Prepare (postgres)

The benchmark creates its own database `elliva_bench` (dropped at the end), a principal key in the provider you name, and, for the backup test, uses an existing backup master key. Separation of duties must be off on the test server (or run as a security officer who is a superuser).

**As root** (not as postgres: these commands need root). Replace `/root/elliva-logo.jpg` with where your logo file really is.

```bash
dnf -y install postgresql18-contrib python3
cp /root/elliva-logo.jpg /tmp/elliva-logo.jpg && chmod 644 /tmp/elliva-logo.jpg
echo 'postgres ALL=(root) NOPASSWD: /usr/bin/systemctl restart postgresql-18' > /etc/sudoers.d/elliva-bench
chmod 440 /etc/sudoers.d/elliva-bench && visudo -cf /etc/sudoers.d/elliva-bench
```

**Then as postgres** (`su - postgres`):

```bash
which pgbench elliva-benchmark-advanced.sh elliva_bench_report.py
sudo -n systemctl restart postgresql-18 && echo restart-ok
psql -XAtc "CREATE EXTENSION IF NOT EXISTS elliva_tde"                      # database postgres needs the extension
psql -XAtc "SELECT provider_name FROM elliva_tde_list_global_key_providers()" # elliva-keys
psql -XAtc "SELECT elliva_tde_create_key('backup-master-bench', 'elliva-keys')"
```

**Check:** `which` prints three paths under `/usr/pgsql-18/bin` (or `/usr/bin` for pgbench), `visudo` says `parsed OK`, and the restart prints `restart-ok`. Without the sudo rule, leave `--restart-cmd` out in L2: the from-disk scan is then skipped and every other test still runs. Remove `/etc/sudoers.d/elliva-bench` after the benchmark.

### L2. Run (postgres)

```bash
PGHOST=/run/postgresql elliva-benchmark-advanced.sh --provider elliva-keys --rows 1000000 --clients-list 1,2,4,8,16,32 --duration 60 --backup-key elliva-keys:backup-master-bench --restart-cmd "sudo systemctl restart postgresql-18" --logo /tmp/elliva-logo.jpg --title "Server name - test" --out /tmp/elliva-bench-adv
```

`--restart-cmd` enables the cold read test (needs a sudo rule for postgres); leave it out otherwise. Use `--clients-list` up to about 4× the CPU cores. The run takes about 45 minutes at these settings.

| What is measured | For each of: unencrypted table, `enc_*` columns, `elliva_heap` table |
| --- | --- |
| Bulk load | time, rows/s, CPU user and system, WAL bytes per row |
| Create index, VACUUM | time, CPU, WAL |
| Disk space | table, indexes, total |
| Full scan | in memory and from disk: time, MB/s, CPU |
| Mixed OLTP at each client count | transactions/s, average and p50/p95/p99 latency, CPU ms per transaction (user/system), WAL per transaction, cache hit %, host CPU % |
| Lookup, 1,000-row range, update | the same, at the highest client count |
| Keys | principal key round trip to the provider, with and without the key cache |
| Backups | `elliva-backup.sh logical` vs plain `pg_dump`, verify, restore, `elliva_crypt` MB/s |

### L3. Read the results

**Check:** the run ends with `done: /tmp/elliva-bench-adv/report.html`, and `report.html`, `results.csv`, `scaling.csv` and `benchmark.log` are in the folder. Keep these four files: they are the evidence for sizing and for auditors.

For comparison, a 2-vCPU test VM (PostgreSQL 16, 200,000 rows, 8 clients) gave:

| Measure | `enc_*` columns | `elliva_heap` table |
| --- | --- | --- |
| Mixed OLTP throughput | 91% of unencrypted | 43% of unencrypted |
| Mixed OLTP p95 latency | 2.4 ms (unencrypted 2.2 ms) | 5.6 ms |
| Single-row lookup throughput | 95% | 55% |
| Bulk load time | 2.3× | 5.3× |
| Create index time | 1.0× | 55× |
| Disk space | 1.6× | 2.3× |
| Backup encryption speed (`elliva_crypt`) | about 1,200 MB/s |  |

Your server will differ; use your own report for sizing. If the run stops, `benchmark.log` names the failing step; `KEEP_DB=1` keeps `elliva_bench` for a look.

**If the folder has no `report.html`:** the package is older than the fix of 10 December 2026 (repeat B2 with the current package), or the run was killed. Look for the line `FAILED at line ... (step: ...)` in `benchmark.log`, fix that cause, and run again with a new `--out` folder. A report from whatever was measured can be made at any time:

```bash
python3 /usr/pgsql-18/bin/elliva_bench_report.py /tmp/elliva-bench-adv --logo /tmp/elliva-logo.jpg
```

## Part I – Rollback and uninstall

**Why:** to stop using elliva\_tde without losing data, every encrypted table and column must first be turned back into plain data; dropping the extension while data is still encrypted makes that data unreadable. Each step rewrites tables: plan a maintenance window and take a backup first (K2/K3).

### I1. Stop encrypting new tables (postgres, then root)

Remove `elliva_tde.encrypt_all_tables`, `elliva_tde.default_key_*` and `elliva_tde.separation_of_duties` from `$PGDATA/postgresql.conf`, remove `/etc/cron.d/elliva-backup`, then `systemctl restart $SVC`.

### I2. Decrypt encrypted tables (superuser, in each database)

```sql
SELECT format('SELECT elliva_tde_heap_decrypt_table(%L);', c.oid::regclass)
  FROM pg_class c JOIN pg_am m ON m.oid = c.relam
 WHERE m.amname = 'elliva_heap' AND c.relkind = 'r' \gexec
```

`\gexec` runs each generated statement; each table is rewritten as a normal table with normal indexes.

### I3. Decrypt encrypted columns (superuser, in each database)

```sql
SELECT format('ALTER TABLE %s ALTER COLUMN %I TYPE %s USING %I::%s;',
              a.attrelid::regclass, a.attname,
              substr(format_type(a.atttypid, a.atttypmod), 5),
              a.attname,
              substr(format_type(a.atttypid, a.atttypmod), 5))
  FROM pg_attribute a
  JOIN pg_type t ON t.oid = a.atttypid
  JOIN pg_class c ON c.oid = a.attrelid
 WHERE t.typname LIKE 'enc\_%' AND c.relkind IN ('r', 'p')
   AND a.attnum > 0 AND NOT a.attisdropped
 ORDER BY 1 \gexec
```

`enc_varchar(20)` becomes `varchar(20)`, `enc_numeric` becomes `numeric`, and so on.

### I4. Check nothing is left, then drop the extension

```sql
SELECT count(*) FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
 WHERE t.typname LIKE 'enc\_%' AND a.attnum > 0 AND NOT a.attisdropped;          -- must be 0
SELECT count(*) FROM pg_class c JOIN pg_am m ON m.oid = c.relam
 WHERE m.amname IN ('elliva_heap', 'elliva_btree');                               -- must be 0
DROP EXTENSION elliva_tde CASCADE;     -- removes the functions and per-row triggers
```

Repeat I2–I4 in every database that has the extension.

### I5. Remove from the server

Follow Part A steps A3 (roles) to A6: remove `elliva_tde` from `shared_preload_libraries`, delete `$PGDATA/elliva_tde`, restart, remove the installed files and tools and, once no backup needs them, the keys. Encrypted backups (`.ebk`) cannot be restored after the extension and keys are gone: restore what you need first, or keep a server with elliva\_tde and the keys until they expire.

| Situation | Do |
| --- | --- |
| Keep data, stop using elliva\_tde | I1 → I5 |
| Test data only, start again | Part A |
| Problem after upgrading to 0.8.2 | 0.8.2 adds SQL objects that 0.8.1 does not have, so going back means restoring the physical backup taken before the upgrade (A0 step 1), with its keys. Report the problem first: a fixed 0.8.2 package is usually the quicker route. |

## Part T – Errors and their fixes

Errors you may meet, with the step they belong to, their cause and the fix.

| Error message (or symptom) | Step | Cause | Fix |
| --- | --- | --- | --- |
| `initdb: cannot be run as root` | B3 | tests run with sudo or as root | run as postgres, without sudo |
| `rm: cannot remove '/tmp/elliva_tde_regress': Operation not permitted` | B3 | an earlier run used sudo | as root `rm -rf /tmp/elliva_tde_regress /tmp/elliva_ft.* /tmp/elliva_cb.*`, run again as postgres |
| `FAIL - no audit lines in server log` / `load message missing` | B3 | old package; PGDG's `logging_collector` sends the log elsewhere | repeat B2 with the 0.8.2 package |
| `elliva_tde 0.8.1 loaded` but 0.8.2 expected | C3 | old library still installed | A5, then B2 from `rm -rf elliva_tde`, restart |
| `key provider "vault" does not exist` on the first insert | E0 | `elliva_tde.default_key_provider` names a provider that was not created | E0 step 1 Check: set it to your provider (P3), `SELECT pg_reload_conf()`, reconnect |
| `key "salesdb-key-2026" ... has changed` | E1, A6 | the key file was deleted or replaced, but the database still refers to the old key | test data only: get the database OID (`psql -XAtc "SELECT oid FROM pg_database WHERE datname='<database>'"`), `DROP EXTENSION elliva_tde CASCADE` in it, stop the server, `rm $PGDATA/elliva_tde/<that number>.pkey $PGDATA/elliva_tde/<that number>.map` (the number itself, not the text `<oid>`), start, `CREATE EXTENSION`, set a new key. Real data: restore the key file from its backup |
| `separation of duties is on: superusers may not manage keys` | F3 | intended | run key steps as the security officer (`psql -U key_custodian1`) |
| `<provider> key provider "...": unwrap failed` | D4, D5 | the cloud KMS is unreachable, or the role lost permission | run the helper test from D4/D5 as postgres; the error names the AWS or Azure problem |
| `elliva-backup: set the master key: -p PROVIDER -k KEY` | K2 | `/etc/elliva/backup.env` missing or not readable by postgres | K1 (create the key, write the file, `chown postgres`), or give `-p elliva-keys -k backup-master-2026` |
| `could not create a backup key` / `extension ... does not exist` | K2 | the database in `ELLIVA_BACKUP_KEYDB` (default `postgres`) has no extension | `CREATE EXTENSION elliva_tde` in it, or `-K <database with the extension>` |
| `elliva-backup: unknown option  -d` | K5 | a `\` pasted in the middle of a one-line command | type the command on one line without `\` |
| `database ... has no principal key; pass -T PROVIDER:KEY` | K5 | target database has no key yet | create a key and add `-T elliva-keys:<key>`, or set `default_key_provider` (E0) |
| `trigger "zzz_elliva_tde_rerandomize" ... already exists` | K5 | a plain dump restored by hand with `pg_restore` | use `elliva-backup.sh restore-logical`, or run pg\_restore with `PGOPTIONS="-c elliva_tde.restore_mode=on"` |
| `backup was modified, is corrupt, or the key is wrong` | K4–K6 | the file was changed or cut off, or the master key differs | use another backup; check the key with K7 |
| `backup master key ... has changed` | K4–K6 | the master key in the provider is not the one the backup was made with | restore the provider's key from its backup (H1) |
| `cannot create backup keys on a standby` | K2, K3 | backup started against a standby | run `elliva-backup.sh` against the primary |
| `key provider "..." is in use by encrypted backups` | D, I5 | backups still need that provider | keep it until those backups expire |
| `extension "elliva_tde" already exists` in the benchmark | L2 | old package; `template1` already carries the extension | repeat B2 with the current package |
| Benchmark folder has no `report.html` | L2 | run stopped early (often the restart command needs the sudo rule from L1) | L3: find `FAILED at line`, fix, rerun; make a partial report with `elliva_bench_report.py` |
| FAILED at line 269 (step: scaling) ... pgbench | L2 | two clients updated the same two rows in opposite order (deadlock); pgbench stopped | install the fixed elliva-benchmark-advanced.sh (updates in id order, retries, a pgbench error no longer stops the run) and run L2 again with a new --out folder |
| pg\_dump: ... permission denied to decrypt enc\_text values (backup marked failed) | K2 | the backup user is not a superuser and has no decrypt privilege in that database | in that database: GRANT EXECUTE ON FUNCTION elliva\_tde\_decrypt\_privilege() TO backup\_user; (K1) |
| key inventory shows status 'database dropped' | K7 | the database was dropped; its key files are kept on purpose | nothing to do: point-in-time recovery to before the drop still needs them |

Anything not in this table: open an issue in the project repository with the command, its full output, and the last 50 lines of the server log (`tail -50 $PGDATA/log/*.log`). Security problems: report privately as described in `SECURITY.md`.

## Support

elliva\_tde is open source under the PostgreSQL Licence. For commercial support, implementation, consulting or custom features, contact **Elliva Software Consulting** at [ellivainc.com](https://ellivainc.com).
