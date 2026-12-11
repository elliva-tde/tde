#!/usr/bin/env bash
# cloud_backup_tests.sh - tests for the 0.8.2 features: AWS KMS / Azure Key Vault
# providers (envelope and secret-style), encrypted logical and physical backups,
# and the key inventory. Cloud services are replaced by test/mock_cloud.py.
# Run as a non-root user after `make install`:  test/cloud_backup_tests.sh [bindir]
set -uo pipefail

BIN="${1:-$(pg_config --bindir)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d /tmp/elliva_cb.XXXXXX)
D=$W/data
PORT=55442
PASS=0; FAIL=0
export PGHOST=$W PGPORT=$PORT PGDATABASE=postgres

ok()   { echo "ok   - $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $1"; FAIL=$((FAIL+1)); }
sqlv() { "$BIN/psql" -XAtq -c "$1" 2>&1; }
sqld() { "$BIN/psql" -XAtq -d "$1" -c "$2" 2>&1; }
expect_ok()    { local out; out=$(sqlv "$2") || true; [[ "$out" == "$3" ]] && ok "$1" || bad "$1 (got: $out)"; }
expect_error() { local out; out=$(sqlv "$2") || true; [[ "$out" == *"$3"* ]] && ok "$1" || bad "$1 (got: $out)"; }
start() { "$BIN/pg_ctl" -D "$1" -l "$W/log${2:+.$2}" -w -o "-p ${2:-$PORT} -k $W -c listen_addresses='' -c logging_collector=off" start >/dev/null; }
stop()  { "$BIN/pg_ctl" -D "$1" -w stop -m fast >/dev/null 2>&1; }
trap 'stop $D; stop $W/restored' EXIT

# --- mock cloud CLIs ---------------------------------------------------------------
mkdir -p "$W/bin" "$W/cloud"
for t in aws az curl; do ln -s "$HERE/mock_cloud.py" "$W/bin/$t"; done
cat > "$W/aws.env" <<EOF
ELLIVA_AWS_CLI=$W/bin/aws
MOCK_CLOUD_DIR=$W/cloud
EOF
cat > "$W/azure.env" <<EOF
ELLIVA_AZ_CLI=$W/bin/az
ELLIVA_CURL=$W/bin/curl
MOCK_CLOUD_DIR=$W/cloud
EOF
export ELLIVA_AWS_ENV=$W/aws.env ELLIVA_AZURE_ENV=$W/azure.env   # inherited by the server

echo "# setting up cluster in $W"
"$BIN/initdb" -D "$D" -A trust >/dev/null
cat >> "$D/postgresql.conf" <<EOF
shared_preload_libraries = 'elliva_tde'
elliva_tde.audit_key_access = on
EOF
start "$D"

# --- AWS KMS envelope provider -----------------------------------------------------------
sqlv "CREATE EXTENSION elliva_tde" >/dev/null
expect_ok "AWS KMS provider added" \
  "SELECT elliva_tde_add_global_key_provider_awskms('aws', 'alias/elliva-test', 'ap-south-1')" ""
expect_ok "provider type is awskms" \
  "SELECT provider_type FROM elliva_tde_list_global_key_providers() WHERE provider_name = 'aws'" "awskms"
expect_ok "key created through KMS" "SELECT elliva_tde_create_key('aws-pk', 'aws')" ""
grep -q "^aws-pk	aws1:" "$D/elliva_tde/kms_aws.keys" && ok "only the KMS-wrapped key is stored in PGDATA" || bad "kms_aws.keys content"
expect_ok "principal key set from AWS KMS" "SELECT elliva_tde_set_principal_key('aws-pk', 'aws')" ""
sqlv "CREATE TABLE acct (id int PRIMARY KEY, iban enc_text) ; INSERT INTO acct SELECT g, 'IN' || g FROM generate_series(1, 500) g" >/dev/null
stop "$D"; start "$D"
expect_ok "data readable after restart (key unwrapped by KMS)" "SELECT count(*), max(iban) FROM acct" "500|IN99"
grep -c "kms decrypt" "$W/cloud/calls.log" >/dev/null && ok "KMS decrypt was called" || bad "no KMS decrypt call"
expect_error "duplicate key name rejected" "SELECT elliva_tde_create_key('aws-pk', 'aws')" "already exists"
touch "$W/cloud/down"
stop "$D"; start "$D"
expect_error "KMS unreachable gives a clear error" "SELECT max(iban) FROM acct" "awskms key provider \"aws\": unwrap failed"
rm "$W/cloud/down"
expect_ok "works again when KMS is back" "SELECT max(iban) FROM acct" "IN99"
expect_error "invalid characters in KMS options rejected" \
  "SELECT elliva_tde_add_global_key_provider_awskms('bad', 'alias/x\$(id)')" "may contain only"
expect_error "relative helper path rejected" \
  "SELECT elliva_tde_add_global_key_provider_awskms('bad', 'alias/x', NULL, NULL, 'kms.sh')" "absolute script path"

# --- Azure Key Vault envelope provider -----------------------------------------------------
sqlv "CREATE DATABASE azdb" >/dev/null
sqld azdb "CREATE EXTENSION IF NOT EXISTS elliva_tde" >/dev/null
expect_ok "Azure Key Vault provider added" \
  "SELECT elliva_tde_add_global_key_provider_azurekv('azure', 'elliva-test-kv', 'tde-kek')" ""
expect_ok "key created through Key Vault wrapkey" "SELECT elliva_tde_create_key('az-pk', 'azure')" ""
grep -q "^az-pk	az1:https://elliva-test-kv.vault.azure.net/keys/tde-kek/" "$D/elliva_tde/kms_azure.keys" \
  && ok "wrapped key stored with its Key Vault key version" || bad "kms_azure.keys content"
OUT=$(sqld azdb "SELECT elliva_tde_set_principal_key('az-pk', 'azure'); CREATE TABLE t (v enc_text); INSERT INTO t VALUES ('azure-secret-value')") || true
stop "$D"; start "$D"
OUT=$(sqld azdb "SELECT v FROM t") || true
[[ "$OUT" == "azure-secret-value" ]] && ok "Azure-protected database readable after restart" || bad "azure read (got: $OUT)"
grep -q "unwrapkey" "$W/cloud/calls.log" && ok "Key Vault unwrapkey was called" || bad "no unwrapkey call"

# --- secret-style providers ------------------------------------------------------------
expect_ok "AWS Secrets Manager provider added" \
  "SELECT elliva_tde_add_global_key_provider_aws_secrets('aws-sm', 'ap-south-1')" ""
expect_ok "provider is a command provider" \
  "SELECT provider_type || ' ' || (options LIKE '%elliva-keyprovider-aws-secrets.sh %o %k ap-south-1') FROM elliva_tde_list_global_key_providers() WHERE provider_name = 'aws-sm'" "command true"
expect_ok "key stored in Secrets Manager" "SELECT elliva_tde_create_key('sm-key', 'aws-sm')" ""
[ -s "$W/cloud/secrets/elliva-tde%sm-key" ] && ok "secret elliva-tde/sm-key exists" || bad "secret missing"
expect_ok "Azure secrets provider added" \
  "SELECT elliva_tde_add_global_key_provider_azure_secrets('az-sec', 'elliva-test-kv')" ""
expect_ok "key stored as Key Vault secret" "SELECT elliva_tde_create_key('kv-key-1', 'az-sec')" ""
expect_error "Key Vault secret names reject '_'" "SELECT elliva_tde_create_key('kv_key', 'az-sec')" "failed"
sqlv "CREATE DATABASE smdb" >/dev/null
OUT=$(sqld smdb "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_set_principal_key('sm-key', 'aws-sm'); CREATE TABLE t (v enc_int4); INSERT INTO t VALUES (42); SELECT v FROM t") || true
[[ "$OUT" == *42 ]] && ok "database protected by a Secrets Manager key" || bad "smdb (got: $OUT)"

# --- backups ---------------------------------------------------------------------
B="$BIN/elliva-backup.sh"
export ELLIVA_BACKUP_ENV=/nonexistent
sqlv "SELECT elliva_tde_add_global_key_provider_file('bkf', '$W/backup-keys')" >/dev/null
sqlv "SELECT elliva_tde_create_key('backup-master', 'bkf')" >/dev/null
sqlv "SELECT elliva_tde_create_key('backup-kms', 'aws')" >/dev/null
sqlv "SELECT elliva_tde_add_global_key_provider_file('kf2', '$W/keys2')" >/dev/null
sqlv "SELECT elliva_tde_create_key('restore-key', 'kf2')" >/dev/null

ID=$("$B" logical -d postgres -p aws -k backup-kms -l "daily RET-30" -o "$W/l1.ebk" 2>"$W/b.err") \
  && ok "logical backup encrypted with an AWS KMS-wrapped key ($ID)" || { bad "logical backup"; cat "$W/b.err"; }
head -c 10 "$W/l1.ebk" | grep -q ELLIVABK1 && ok "backup file has the elliva header" || bad "header magic"
! grep -aq "IN499" "$W/l1.ebk" && ok "backup file holds no plaintext" || bad "plaintext in backup"
[ -s "$W/l1.ebk.sha256" ] && ok "checksum file written" || bad "no checksum file"
expect_ok "backup recorded as completed" \
  "SELECT kind || ' ' || status || ' ' || label || ' ' || provider_name || ' ' || (bytes > 0) FROM elliva_tde_backups WHERE backup_id = '$ID'" \
  "logical completed daily RET-30 aws true"
grep -q "	backup-kms	" "$D/elliva_tde/backup_keys" && ! grep -qE "[0-9a-f]{64}" <(cut -f1-11 "$D/elliva_tde/backup_keys") \
  && ok "backup_keys holds no plain key" || bad "backup_keys content"
"$B" verify -i "$W/l1.ebk" 2>"$W/v.err" && ok "verify: backup intact" || { bad "verify"; cat "$W/v.err"; }
sqlv "CREATE DATABASE restored" >/dev/null
"$B" restore-logical -i "$W/l1.ebk" -d restored 2>/dev/null && bad "restore without a target key allowed" || ok "restore asks for a target principal key"
"$B" restore-logical -i "$W/l1.ebk" -d restored -T kf2:restore-key 2>"$W/r.err" && ok "restore-logical ran" || { bad "restore-logical"; cat "$W/r.err"; }
OUT=$(sqld restored "SELECT count(*), max(iban) FROM acct") || true
[[ "$OUT" == "500|IN99" ]] && ok "restored data matches" || bad "restored data (got: $OUT)"

python3 -c "
import sys; d=bytearray(open('$W/l1.ebk','rb').read()); d[len(d)//2]^=1; open('$W/l1-bad.ebk','wb').write(d)"
"$B" verify -i "$W/l1-bad.ebk" 2>/dev/null && bad "tampered backup accepted" || ok "tampered backup detected"
sqlv "CREATE DATABASE restored2" >/dev/null
sqld restored2 "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_set_principal_key('restore-key', 'kf2')" >/dev/null
"$B" restore-logical -i "$W/l1-bad.ebk" -d restored2 2>/dev/null && bad "restore of tampered backup succeeded" || ok "restore of tampered backup fails"
head -c 2000 "$W/l1.ebk" > "$W/l1-cut.ebk"
"$B" verify -i "$W/l1-cut.ebk" 2>/dev/null && bad "truncated backup accepted" || ok "truncated backup detected"

# header copied to another backup id is refused
HDR=$("$BIN/elliva_crypt" header < "$W/l1.ebk")
FORGED=$(sed 's/|bk-[^|]*|/|bk-20990101T000000Z-deadbeef|/' <<<"$HDR")
expect_error "header with a changed backup id fails" "SELECT elliva_tde_backup_key_open('$FORGED')" "failed its integrity check"
expect_ok "key opens by backup id too" "SELECT length(elliva_tde_backup_key_open('$ID'))" "64"

ID2=$("$B" physical -p bkf -k backup-master -l "weekly full" -o "$W/p1.ebk" 2>"$W/b.err") \
  && ok "physical backup encrypted ($ID2)" || { bad "physical backup"; cat "$W/b.err"; }
"$B" restore-physical -i "$W/p1.ebk" -D "$W/restored" 2>"$W/r.err" && ok "restore-physical ran" || { bad "restore-physical"; cat "$W/r.err"; }
rm -f "$W/restored/postmaster.pid"
start "$W/restored" 55443 && ok "restored cluster starts" || { bad "restored cluster start"; tail "$W/log.55443"; }
OUT=$("$BIN/psql" -XAtq -p 55443 -d postgres -c "SELECT count(*) FROM acct" 2>&1) || true
[[ "$OUT" == "500" ]] && ok "restored cluster reads encrypted data (keys came along)" || bad "restored read (got: $OUT)"
OUT=$("$BIN/psql" -XAtq -p 55443 -d azdb -c "SELECT v FROM t" 2>&1) || true
[[ "$OUT" == "azure-secret-value" ]] && ok "restored cluster reaches Azure Key Vault" || bad "restored azure (got: $OUT)"
stop "$W/restored"
"$B" restore-physical -i "$W/p1.ebk" -D "$W/restored" 2>/dev/null && bad "restore into non-empty dir allowed" || ok "restore refuses a non-empty directory"

# a failed backup is recorded as failed
"$B" logical -d no_such_db -p bkf -k backup-master -o "$W/fail.ebk" 2>/dev/null && bad "backup of missing db succeeded" || true
expect_ok "failed backup recorded" "SELECT count(*) FROM elliva_tde_backups WHERE status = 'failed'" "1"
[ ! -e "$W/fail.ebk" ] && ok "no partial file left" || bad "partial backup file left"

# master key replaced -> refuse
cp "$W/backup-keys" "$W/backup-keys.save"
python3 - "$W/backup-keys" <<'EOF'
import sys, re
p = sys.argv[1]; s = open(p).read()
s = re.sub(r'(backup-master\S*\s+)([0-9a-f]{64})', lambda m: m.group(1) + ('0' * 64), s)
open(p, 'w').write(s)
EOF
sqlv "SELECT elliva_tde_key_cache_reset()" >/dev/null
expect_error "changed master key is detected" "SELECT elliva_tde_backup_key_open('$ID2')" "has changed"
cp "$W/backup-keys.save" "$W/backup-keys"

# --- roles ---------------------------------------------------------------------------
sqlv "CREATE ROLE bkop LOGIN IN ROLE elliva_tde_backup_operator; CREATE ROLE nobody LOGIN" >/dev/null
OUT=$("$BIN/psql" -XAtq -U bkop -c "SELECT length(elliva_tde_backup_key_open('$ID'))" 2>&1) || true
[[ "$OUT" == "64" ]] && ok "backup operator may open backup keys" || bad "operator open (got: $OUT)"
OUT=$("$BIN/psql" -XAtq -U bkop -c "SELECT elliva_tde_create_key('x', 'bkf')" 2>&1) || true
[[ "$OUT" == *"permission denied"* ]] && ok "backup operator may not manage principal keys" || bad "operator create_key (got: $OUT)"
OUT=$("$BIN/psql" -XAtq -U nobody -c "SELECT elliva_tde_backup_key_open('$ID')" 2>&1) || true
[[ "$OUT" == *"permission denied"* ]] && ok "other users may not open backup keys" || bad "nobody open (got: $OUT)"
expect_error "provider used by backups cannot be deleted" "SELECT elliva_tde_delete_global_key_provider('bkf')" "in use"

# --- inventory -----------------------------------------------------------------------
expect_ok "inventory lists every key class" \
  "SELECT string_agg(DISTINCT key_class, ',' ORDER BY key_class) FROM elliva_tde_key_inventory" \
  "backup key,data key,key provider,principal key"
expect_ok "inventory: principal keys of all databases" \
  "SELECT string_agg(database || '=' || key_name || '@' || provider_type, ',' ORDER BY database) FROM elliva_tde_key_inventory WHERE key_class = 'principal key' AND status = 'active' AND database IN ('postgres','azdb','smdb')" \
  "azdb=az-pk@azurekv,postgres=aws-pk@awskms,smdb=sm-key@command"
expect_ok "inventory: backup keys with status" \
  "SELECT count(*) FILTER (WHERE status = 'completed') || '/' || count(*) FROM elliva_tde_key_inventory WHERE key_class = 'backup key'" "2/3"
expect_ok "inventory: last use from the audit log" \
  "SELECT last_used IS NOT NULL FROM elliva_tde_key_inventory WHERE key_class = 'principal key' AND database = 'postgres'" "t"
OUT=$(sqlv "SELECT count(*) FROM elliva_tde_key_inventory WHERE detail ~ '[0-9a-f]{64}' OR fingerprint ~ '[0-9a-f]{64}'")
[[ "$OUT" == "0" ]] && ok "inventory shows no key material" || bad "inventory leaks (got: $OUT)"
expect_ok "compliance report: AWS KMS provider passes" \
  "SELECT status FROM elliva_tde_compliance_report() WHERE item = 'key provider'" "PASS"
expect_ok "compliance report: backups section" \
  "SELECT status FROM elliva_tde_compliance_report() WHERE item = 'encrypted backups'" "PASS"
A="$D/elliva_tde/audit.log"
grep -q "	backup_key_create	" "$A" && grep -q "	backup_key_open	" "$A" && ok "backup key use is audited" || bad "backup audit"
expect_ok "audit chain still intact" "SELECT valid FROM elliva_tde_audit_verify()" "t"

# --- upgrade from 0.8 ---------------------------------------------------------------------
sqlv "CREATE DATABASE upg" >/dev/null
OUT=$(sqld upg "DROP EXTENSION IF EXISTS elliva_tde CASCADE; CREATE EXTENSION elliva_tde VERSION '0.8'; ALTER EXTENSION elliva_tde UPDATE TO '0.8.2'; SELECT extversion FROM pg_extension WHERE extname = 'elliva_tde'") || true
[[ "$OUT" == *"0.8.2" ]] && ok "ALTER EXTENSION UPDATE from 0.8 to 0.8.2" || bad "upgrade (got: $OUT)"
OUT=$(sqld upg "SELECT count(*) > 0 FROM elliva_tde_key_inventory") || true
[[ "$OUT" == "t" ]] && ok "inventory works after upgrade" || bad "inventory after upgrade (got: $OUT)"

echo "# $PASS passed, $FAIL failed"
[[ -n "${KEEP:-}" ]] || rm -rf "$W"
[[ $FAIL -eq 0 ]]
