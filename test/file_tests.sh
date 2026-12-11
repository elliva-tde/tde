#!/usr/bin/env bash
# file_tests.sh - on-disk and failure tests for elliva_tde (run as a non-root user,
# after `make install`).  Usage:  test/file_tests.sh [bindir]
set -euo pipefail

BIN="${1:-$(pg_config --bindir)}"
W=$(mktemp -d /tmp/elliva_ft.XXXXXX)
D=$W/data
PORT=55432
PASS=0; FAIL=0
export PGHOST=$W PGPORT=$PORT PGDATABASE=postgres

ok()   { echo "ok   - $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $1"; FAIL=$((FAIL+1)); }
sqlv() { "$BIN/psql" -XAtq -c "$1" 2>&1; }
expect_ok()    { local out; out=$(sqlv "$2") || true; [[ "$out" == "$3" ]] && ok "$1" || bad "$1 (got: $out)"; }
expect_error() { local out; out=$(sqlv "$2") || true; [[ "$out" == *"$3"* ]] && ok "$1" || bad "$1 (got: $out)"; }
start() { "$BIN/pg_ctl" -D "$D" -l "$W/log" -w -o "-p $PORT -k $W -c listen_addresses='' -c logging_collector=off" start >/dev/null; }
stop()  { "$BIN/pg_ctl" -D "$D" -w stop -m fast >/dev/null; }
trap 'stop 2>/dev/null || true' EXIT

# python helper: CRC-32C and key-map editing
cat > "$W/kmap.py" <<'EOF'
import sys, struct
def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF
path, op = sys.argv[1], sys.argv[2]
buf = bytearray(open(path, 'rb').read())
H, E = 40, 112
n = struct.unpack_from('I', buf, 32)[0]
if op == 'count':
    print(n); sys.exit()
if op == 'flip':            # flip one bit in entry 0's wrapped key, leave CRC alone
    buf[H + 44] ^= 1
if op == 'swap':            # swap wrapped keys of entries 0 and 1, fix CRCs
    a, b = H, H + E
    ka, kb = bytes(buf[a+16:a+108]), bytes(buf[b+16:b+108])
    buf[a+16:a+108], buf[b+16:b+108] = kb, ka
    for off in (a, b):
        struct.pack_into('I', buf, off + 108, crc32c(bytes(buf[off:off+108])))
open(path, 'wb').write(buf)
EOF

echo "# setting up cluster in $W"
"$BIN/initdb" -D "$D" -A trust >/dev/null
echo "shared_preload_libraries = 'elliva_tde'" >> "$D/postgresql.conf"
mkdir "$W/archive"
printf "archive_mode = on\narchive_command = 'cp %%p $W/archive/%%f'\n" >> "$D/postgresql.conf"
start

grep -q "elliva_tde 0.8.2 loaded" "$W/log" && ok "server log shows extension loaded" || bad "load message missing"

sqlv "CREATE EXTENSION elliva_tde" >/dev/null
sqlv "SELECT elliva_tde_add_global_key_provider_file('kf', '$W/keys')" >/dev/null
sqlv "SELECT elliva_tde_create_key('k1', 'kf')" >/dev/null
sqlv "SELECT elliva_tde_set_principal_key('k1', 'kf')" >/dev/null
sqlv "CREATE TABLE t1 AS SELECT g AS id, md5(g::text) AS v FROM generate_series(1,1000) g" >/dev/null
sqlv "CREATE TABLE t2 AS SELECT g AS id FROM generate_series(1,100) g" >/dev/null
sqlv "SELECT elliva_tde_create_relation_key('t1')" >/dev/null
sqlv "SELECT elliva_tde_create_relation_key('t2')" >/dev/null
DBOID=$(sqlv "SELECT oid FROM pg_database WHERE datname = current_database()")
MAP=$D/elliva_tde/$DBOID.map
PKEY=$D/elliva_tde/$DBOID.pkey

# --- files on disk ------------------------------------------------------------
[[ $(stat -c %a "$W/keys") == 600 ]] && ok "key file mode is 0600" || bad "key file mode $(stat -c %a "$W/keys")"
[[ $(stat -c %s "$MAP") == $((40 + 2*112)) ]] && ok "key map size = header + 2 entries" || bad "key map size $(stat -c %s "$MAP")"
KEYHEX=$(cut -f2 "$W/keys")
if grep -q "$KEYHEX" "$PKEY" "$MAP" "$D/elliva_tde/providers" 2>/dev/null; then bad "principal key found in PGDATA"; else ok "principal key material not stored in PGDATA"; fi

# --- persistence across restart ---------------------------------------------
stop; start
expect_ok "keys work after restart" "SELECT elliva_tde_test_page_encryption('t1')" "t"

# --- tampering ------------------------------------------------------------------
cp "$MAP" "$W/map.good"
python3 "$W/kmap.py" "$MAP" flip
expect_error "flipped bit in key map is detected (CRC)" "SELECT elliva_tde_test_page_encryption('t1')" "is corrupted"
cp "$W/map.good" "$MAP"
python3 "$W/kmap.py" "$MAP" swap
expect_error "swapped relation keys are rejected (GCM AAD)" "SELECT elliva_tde_test_page_encryption('t1')" "failed authentication"
cp "$W/map.good" "$MAP"
expect_ok "restored key map works again" "SELECT elliva_tde_test_page_encryption('t1')" "t"

# --- key changed inside the provider -----------------------------------------
cp "$W/keys" "$W/keys.good"
sed -i "s/\t\(.\)/\t0/" "$W/keys"; [[ $(cut -f2 "$W/keys") == "$KEYHEX" ]] && sed -i "s/\t\(.\)/\t1/" "$W/keys"
expect_error "changed principal key in provider is detected" "SELECT elliva_tde_verify_principal_key()" "has changed"
cp "$W/keys.good" "$W/keys"

# --- crash between rotation steps 1 and 2 ------------------------------------
sqlv "SELECT elliva_tde_create_key('k2', 'kf')" >/dev/null
OLDFP=$(cut -f4 "$PKEY")
cp "$MAP" "$W/map.k1"                       # map wrapped with k1
sqlv "SELECT elliva_tde_set_principal_key('k2', 'kf')" >/dev/null
NEWLINE=$(cat "$PKEY")
# rebuild the state right after step 1: pkey says current=k2, previous=k1; map still on k1
python3 - "$PKEY" "$OLDFP" <<'EOF'
import sys
p, oldfp = sys.argv[1], sys.argv[2]
f = open(p).read().rstrip('\n').split('\t')
f[5], f[6], f[7] = 'kf', 'k1', oldfp
open(p, 'w').write('\t'.join(f) + '\n')
EOF
cp "$W/map.k1" "$MAP"
expect_ok "after crash, rotation shows as pending" "SELECT rotation_pending FROM elliva_tde_principal_key_info()" "t"
expect_ok "after crash, relation keys still readable (previous key)" "SELECT elliva_tde_test_page_encryption('t1')" "t"
sqlv "SELECT elliva_tde_set_principal_key('k2', 'kf')" >/dev/null
expect_ok "re-running rotation finishes it" "SELECT rotation_pending FROM elliva_tde_principal_key_info()" "f"
expect_ok "relation keys readable after finished rotation" "SELECT elliva_tde_test_page_encryption('t2')" "t"
[[ $(head -c 40 "$MAP" | tail -c 24 | head -c 16 | od -An -tx1 | tr -d ' \n') == $(cut -f4 "$PKEY") ]] \
  && ok "key map header now carries new key fingerprint" || bad "key map fingerprint not updated"

# --- provider unreachable ------------------------------------------------------
mv "$W/keys" "$W/keys.away"
expect_ok "key cache keeps a running server working during a provider outage" "SELECT elliva_tde_test_page_encryption('t1')" "t"
sqlv "SELECT elliva_tde_key_cache_reset()" >/dev/null
expect_error "after a cache reset, a missing key gives a clear error" "SELECT elliva_tde_test_page_encryption('t1')" "not found in key provider"
mv "$W/keys.away" "$W/keys"

# --- 0.2: encrypted columns on disk and in WAL ----------------------------------
# A marker that cannot occur in system catalogs (short words like "manu" do:
# pg_description contains "manufacturer" and "manual").
MARK="ZQ7-elliva-secret-$RANDOM$RANDOM"
sqlv "CREATE TABLE tde_test (id integer, name enc_varchar(40), salary enc_numeric)" >/dev/null
sqlv "INSERT INTO tde_test SELECT g, '$MARK', 85000 + g FROM generate_series(1,1000) g" >/dev/null
sqlv "CREATE INDEX ON tde_test (name)" >/dev/null
sqlv "CHECKPOINT" >/dev/null
TF=$D/$(sqlv "SELECT pg_relation_filepath('tde_test')")
IF=$D/$(sqlv "SELECT pg_relation_filepath('tde_test_name_idx')")
[[ $(grep -c "$MARK" "$TF") == 0 ]] && ok "table file has no plaintext of encrypted column" || bad "plaintext found in table file"
[[ $(grep -c "$MARK" "$IF") == 0 ]] && ok "index file has no plaintext of encrypted column" || bad "plaintext found in index file"
[[ $(cat "$D"/pg_wal/0* | grep -ac "$MARK") == 0 ]] && ok "WAL has no plaintext of encrypted column" || bad "plaintext found in WAL"
# control: the same value in a plain column IS visible, so the checks above are meaningful
sqlv "CREATE TABLE plain_test AS SELECT '$MARK'::text AS v" >/dev/null
sqlv "CHECKPOINT" >/dev/null
[[ $(grep -c "$MARK" "$D/$(sqlv "SELECT pg_relation_filepath('plain_test')")") -gt 0 ]] \
  && ok "control: same value in a plain column is visible on disk" || bad "control check failed"
[[ $(cat "$D"/pg_wal/0* | grep -ac "$MARK") -gt 0 ]] \
  && ok "control: same value in a plain column is visible in WAL" || bad "control WAL check failed"
expect_ok "encrypted column reads back" "SELECT count(*) FROM tde_test WHERE name = '$MARK' AND salary > '85500'" "500"
stop; start
expect_ok "encrypted column readable after restart" "SELECT name || ':' || salary FROM tde_test WHERE id = 7" "$MARK:85007"
mv "$W/keys" "$W/keys.away"; stop; start
expect_error "without the key provider, values cannot be read" "SELECT name FROM tde_test WHERE id = 7" "not found in key provider"
mv "$W/keys.away" "$W/keys"

# --- 0.5: elliva_heap tables and elliva_btree indexes on disk and in WAL ---------
HMARK="ZQ8-heap-secret-$RANDOM$RANDOM"
sqlv "CREATE TABLE eh_disk (id int PRIMARY KEY, card text, amount numeric, born date) USING elliva_heap" >/dev/null
sqlv "CREATE INDEX eh_disk_card ON eh_disk (card)" >/dev/null
sqlv "INSERT INTO eh_disk SELECT g, '$HMARK-' || g, g * 1.5, date '1990-01-01' + g FROM generate_series(1, 2000) g" >/dev/null
sqlv "UPDATE eh_disk SET card = card || '-u' WHERE id <= 100" >/dev/null
sqlv "CHECKPOINT" >/dev/null
EHF="$D/$(sqlv "SELECT pg_relation_filepath('eh_disk')")"
EHI="$D/$(sqlv "SELECT pg_relation_filepath('eh_disk_card')")"
[[ $(grep -ac "$HMARK" "$EHF") -eq 0 ]] && ok "elliva_heap table file has no plaintext" || bad "plaintext in elliva_heap file"
[[ $(grep -ac "$HMARK" "$EHI") -eq 0 ]] && ok "elliva_btree index file has no plaintext" || bad "plaintext in elliva_btree file"
[[ $(cat "$D"/pg_wal/0* | grep -ac "$HMARK") -eq 0 ]] && ok "WAL has no plaintext of elliva_heap rows" || bad "plaintext in WAL (elliva_heap)"
sqlv "CREATE TABLE eh_ctl AS SELECT '$HMARK-control' AS c; CHECKPOINT" >/dev/null
[[ $(grep -ac "$HMARK-control" "$D/$(sqlv "SELECT pg_relation_filepath('eh_ctl')")") -gt 0 ]] \
  && ok "control: plain heap table shows the marker" || bad "control heap check failed"
expect_ok "elliva_btree lookup" "SET enable_seqscan = off; SELECT id FROM eh_disk WHERE card = '$HMARK-1500'" "1500"
stop; start
expect_ok "elliva_heap readable after restart" "SELECT count(*), sum(amount) FROM eh_disk" "2000|3001500.0"
# crash recovery: replay of elliva_heap WAL
sqlv "INSERT INTO eh_disk VALUES (9001, '$HMARK-crash', 1, '2000-01-01')" >/dev/null
"$BIN/pg_ctl" -D "$D" -w stop -m immediate >/dev/null; start
expect_ok "elliva_heap row recovered after crash" "SET enable_seqscan = off; SELECT id FROM eh_disk WHERE card = '$HMARK-crash'" "9001"
# dump and restore keep the access methods
"$BIN/pg_dump" -d postgres -t eh_disk -f "$W/eh.sql" 2>/dev/null
grep -q "SET default_table_access_method = elliva_heap" "$W/eh.sql" && grep -q "USING elliva_btree" "$W/eh.sql" \
  && ok "pg_dump writes elliva_heap / elliva_btree" || bad "pg_dump access methods"
[[ $(grep -ac "$HMARK-1500" "$W/eh.sql") -gt 0 ]] && ok "pg_dump output holds plain values (as documented)" || bad "pg_dump content"
sqlv "CREATE DATABASE ehr" >/dev/null
"$BIN/psql" -XAtq -d ehr -c "CREATE EXTENSION elliva_tde; SELECT elliva_tde_set_principal_key('k2','kf')" >/dev/null 2>&1
"$BIN/psql" -XAtq -d ehr -f "$W/eh.sql" >/dev/null 2>&1
OUT=$("$BIN/psql" -XAtq -d ehr -c "SET enable_seqscan = off; SELECT count(*) FROM eh_disk; SELECT id FROM eh_disk WHERE card = '$HMARK-77-u'" 2>&1 | tr '\n' ' ')
[[ "$OUT" == "2001 77 " ]] && ok "restore into another database works" || bad "restore (got: $OUT)"

# --- 0.7: online conversion is interrupted and resumes --------------------------
sqlv "CREATE TABLE oc_resume (id int PRIMARY KEY, v text); INSERT INTO oc_resume SELECT g, repeat(md5(g::text), 4) FROM generate_series(1, 200000) g" >/dev/null
"$BIN/psql" -XAtq -d postgres -c "CALL elliva_tde_encrypt_table_online('oc_resume', batch_blocks => 20)" >/dev/null 2>&1 &
CPID=$!
for i in $(seq 1 50); do
  D1=$(sqlv "SELECT blocks_done FROM elliva_tde_conversions WHERE table_name = 'oc_resume'" 2>/dev/null)
  [[ -n "$D1" && "$D1" -gt 100 ]] && break; sleep 0.2
done
sqlv "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE query LIKE 'CALL elliva_tde_encrypt_table_online%'" >/dev/null
wait $CPID 2>/dev/null || true
R1=$(sqlv "SELECT phase || ' ' || (blocks_done > 0 AND blocks_done < blocks_total) FROM elliva_tde_conversions WHERE table_name = 'oc_resume'")
[[ "$R1" == "copy true" ]] && ok "cancelled online conversion keeps its progress" || bad "progress after cancel (got: $R1)"
sqlv "INSERT INTO oc_resume VALUES (900001, 'while-paused'); UPDATE oc_resume SET v = 'changed' WHERE id = 5; DELETE FROM oc_resume WHERE id = 6" >/dev/null
OUT=$("$BIN/psql" -XAtq -d postgres -c "CALL elliva_tde_encrypt_table_online('oc_resume', batch_blocks => 200)" 2>&1 | grep -c resuming || true)
[[ "$OUT" == 1 ]] && ok "second call resumes the copy" || bad "resume message missing"
expect_ok "resumed conversion is complete and correct" \
  "SELECT amname || ' ' || (SELECT count(*) FROM oc_resume) || ' ' || (SELECT v FROM oc_resume WHERE id = 5) || ' ' || (SELECT count(*) FROM oc_resume WHERE id = 6) FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.relname = 'oc_resume'" \
  "elliva_heap 200000 changed 0"

# --- upgrade from 0.1 ------------------------------------------------------------
sqlv "CREATE DATABASE upg" >/dev/null
UPG=$("$BIN/psql" -XAtq -d upg -c "CREATE EXTENSION elliva_tde VERSION '0.1'; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.1" ]] && ok "0.1 installs" || bad "0.1 install (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "ALTER EXTENSION elliva_tde UPDATE TO '0.2'; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.2" ]] && ok "ALTER EXTENSION UPDATE to 0.2" || bad "update (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT elliva_tde_set_principal_key('k2','kf'); CREATE TABLE t (v enc_text); INSERT INTO t SELECT 'after-upgrade' FROM generate_series(1,5); SELECT v FROM t LIMIT 1" 2>&1 | tail -1)
[[ "$UPG" == "after-upgrade" ]] && ok "encrypted types work after upgrade to 0.2" || bad "types after upgrade (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT count(DISTINCT v::bytea) FROM t" 2>&1) || true
[[ "$UPG" == "1" ]] && ok "0.2 wrote repeated ciphertext for a constant (expected before 0.3)" || bad "0.2 repeat check (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "ALTER EXTENSION elliva_tde UPDATE TO '0.3'; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.3" ]] && ok "ALTER EXTENSION UPDATE to 0.3" || bad "update to 0.3 (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT count(*) FROM pg_trigger WHERE tgrelid = 't'::regclass AND tgname = 'zzz_elliva_tde_rerandomize'" 2>&1) || true
[[ "$UPG" == "1" ]] && ok "upgrade protects existing tables with encrypted columns" || bad "trigger after upgrade (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT elliva_tde_reencrypt_table('t'); SELECT count(DISTINCT v::bytea) FROM t" 2>&1 | tail -1)
[[ "$UPG" == "5" ]] && ok "reencrypt_table removes repeated ciphertext" || bad "reencrypt (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "ALTER EXTENSION elliva_tde UPDATE TO '0.4'; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.4" ]] && ok "ALTER EXTENSION UPDATE to 0.4" || bad "update to 0.4 (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT elliva_tde_key_generation(v) FROM t LIMIT 1; SELECT v FROM t LIMIT 1" 2>&1 | tr '\n' ' ') || true
[[ "$UPG" == "0 after-upgrade " ]] && ok "0.3 values (generation 0) read after upgrade to 0.4" || bad "values after 0.4 upgrade (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "ALTER EXTENSION elliva_tde UPDATE TO '0.5'; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.5" ]] && ok "ALTER EXTENSION UPDATE to 0.5" || bad "update to 0.5 (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "ALTER EXTENSION elliva_tde UPDATE TO '0.7'; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.7" ]] && ok "ALTER EXTENSION UPDATE to 0.7" || bad "update to 0.7 (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "ALTER EXTENSION elliva_tde UPDATE; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'" 2>&1) || true
[[ "$UPG" == "0.8.2" ]] && ok "ALTER EXTENSION UPDATE to 0.8.2 (via 0.8)" || bad "update to 0.8.2 (got: $UPG)"
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT count(*) FROM pg_roles WHERE rolname = 'elliva_tde_security_officer'" 2>&1) || true
[[ "$UPG" == "1" ]] && ok "upgrade to 0.8 creates the security-officer role" || bad "officer role after upgrade (got: $UPG)"

# --- command (KMS) key provider ---------------------------------------------------
KMS="$W/kms"
MOCK="$(cd "$(dirname "$0")" && pwd)/mock_kms.sh"
"$BIN/psql" -XAtq -d upg -c "SELECT elliva_tde_add_global_key_provider_command('kms', '$MOCK %o %k $KMS')" >/dev/null
"$BIN/psql" -XAtq -d upg -c "SELECT elliva_tde_create_key('kms-1', 'kms'); SELECT elliva_tde_set_principal_key('kms-1', 'kms')" >/dev/null
KMSHEX=$(cat "$KMS/kms-1")
if grep -rq "$KMSHEX" "$D" 2>/dev/null; then bad "KMS key found in PGDATA"; else ok "KMS principal key not stored in PGDATA"; fi
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT v FROM t LIMIT 1" 2>&1) || true
[[ "$UPG" == "after-upgrade" ]] && ok "data readable with KMS principal key" || bad "KMS read (got: $UPG)"
mv "$KMS" "$KMS.away"; stop; start
UPG=$("$BIN/psql" -XAtq -d upg -c "SELECT v FROM t LIMIT 1" 2>&1) || true
[[ "$UPG" == *"key provider"* ]] && ok "KMS unreachable: data cannot be read" || bad "KMS unreachable (got: $UPG)"
mv "$KMS.away" "$KMS"

# --- streaming standby ------------------------------------------------------------
S=$W/standby
"$BIN/pg_basebackup" -D "$S" -R -X stream -c fast >/dev/null 2>&1
"$BIN/pg_basebackup" -D "$W/pitr" -X fetch -c fast >/dev/null 2>&1
"$BIN/pg_ctl" -D "$S" -l "$W/standby.log" -w -o "-p $((PORT+1)) -k $W -c listen_addresses='' -c logging_collector=off" start >/dev/null
SB() { "$BIN/psql" -XAtq -p $((PORT+1)) "$@" 2>&1 || true; }
sleep 1
[[ $(SB -d upg -c "SELECT v FROM t LIMIT 1") == "after-upgrade" ]] && ok "standby reads encrypted data (keys copied by pg_basebackup)" || bad "standby read"
# a database whose data key is created after the standby was built: arrives through WAL
sqlv "CREATE DATABASE late_db" >/dev/null
"$BIN/psql" -XAtq -d late_db -c "CREATE EXTENSION elliva_tde; SELECT elliva_tde_set_principal_key('kms-1','kms'); CREATE TABLE s (v enc_text); INSERT INTO s VALUES ('late-value')" >/dev/null
sleep 1
OUT=$(SB -d late_db -c "SELECT v FROM s")
[[ "$OUT" == "late-value" ]] && ok "standby reads a database keyed after it was built (key map via WAL)" || bad "standby late key (got: $OUT)"
OUT=$(SB -d postgres -c "SET enable_seqscan = off; SELECT id FROM eh_disk WHERE card = '$HMARK-1500'")
[[ "$OUT" == "1500" ]] && ok "standby reads elliva_heap table through elliva_btree" || bad "standby elliva_heap (got: $OUT)"
OUT=$(SB -d upg -c "SELECT elliva_tde_create_key('nope', 'kms')")
[[ "$OUT" == *"on a standby"* ]] && ok "key changes refused on standby" || bad "standby key change guard (got: $OUT)"
# data-key rotation on the primary replicates
"$BIN/psql" -XAtq -d late_db -c "SELECT elliva_tde_rotate_data_key(); INSERT INTO s VALUES ('gen1-value')" >/dev/null
sleep 1
OUT=$(SB -d late_db -c "SELECT string_agg(v || ':' || elliva_tde_key_generation(v), ',' ORDER BY v) FROM s")
[[ "$OUT" == "gen1-value:1,late-value:0" ]] && ok "standby reads values written after data-key rotation" || bad "standby rotation (got: $OUT)"
# principal-key rotation on the primary replicates
"$BIN/psql" -XAtq -d late_db -c "SELECT elliva_tde_create_key('kms-2', 'kms'); SELECT elliva_tde_set_principal_key('kms-2', 'kms')" >/dev/null
sleep 1
"$BIN/pg_ctl" -D "$S" -w restart -m fast -l "$W/standby.log" -o "-p $((PORT+1)) -k $W -c listen_addresses='' -c logging_collector=off" >/dev/null
OUT=$(SB -d late_db -c "SELECT key_name FROM elliva_tde_principal_key_info(); SELECT count(*) FROM s" | tr '\n' ' ')
[[ "$OUT" == "kms-2 2 " ]] && ok "standby follows principal-key rotation after restart" || bad "standby principal rotation (got: $OUT)"
DIFFS=$(for f in "$D"/elliva_tde/*; do [[ "$(basename "$f")" == audit.log ]] && continue; cmp -s "$f" "$S/elliva_tde/$(basename "$f")" || echo "$(basename "$f")"; done)
[[ -z "$DIFFS" ]] && ok "standby key files identical to primary (no manual copy)" || bad "key files differ: $DIFFS"
# the key-file records are visible to pg_waldump under the custom rmgr
WD=$(for f in "$W"/archive/0*; do "$BIN/pg_waldump" "$f" 2>/dev/null; done | grep -ci "custom128\|elliva" || true)
[[ "$WD" -gt 0 ]] && ok "pg_waldump shows elliva_tde key-file records ($WD)" || bad "no key-file records in WAL"
# point-in-time recovery: a base backup taken before late_db existed, plus archived WAL
"$BIN/pg_ctl" -D "$S" -w stop -m fast >/dev/null
sqlv "SELECT pg_switch_wal()" >/dev/null; sleep 2
printf "restore_command = 'cp $W/archive/%%f %%p'\narchive_mode = off\n" >> "$W/pitr/postgresql.conf"
touch "$W/pitr/recovery.signal"
LATE=$(sqlv "SELECT oid FROM pg_database WHERE datname='late_db'")
[[ ! -e "$W/pitr/elliva_tde/$LATE.map" ]] && ok "base backup has no key map for late_db" || bad "pitr precondition"
"$BIN/pg_ctl" -D "$W/pitr" -l "$W/pitr.log" -w -t 120 -o "-p $((PORT+2)) -k $W -c listen_addresses='' -c logging_collector=off" start >/dev/null
sleep 2
OUT=$("$BIN/psql" -XAtq -p $((PORT+2)) -d late_db -c "SELECT string_agg(v, ',' ORDER BY v) FROM s" 2>&1 || true)
[[ "$OUT" == "gen1-value,late-value" ]] && ok "PITR rebuilds key files from archived WAL" || bad "PITR (got: $OUT)"
"$BIN/pg_ctl" -D "$W/pitr" -w stop -m fast >/dev/null

# --- 0.8: HSM (PKCS#11) key provider ----------------------------------------------
HERE="$(cd "$(dirname "$0")" && pwd)"
if cc -shared -fPIC -I"$HERE/../include" -o "$W/mock_pkcs11.so" "$HERE/mock_pkcs11.c" -lcrypto 2>"$W/cc.log"; then
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/hsm.key"
  printf '1234\n' > "$W/hsm.pin"; chmod 600 "$W/hsm.pin"
  export MOCK_P11_KEYFILE="$W/hsm.key" MOCK_P11_DOWN="$W/hsm.down"
  stop; start
  sqlv "CREATE DATABASE hsm_db" >/dev/null
  H() { "$BIN/psql" -XAtq -d hsm_db -c "$1" 2>&1; }
  H "CREATE EXTENSION elliva_tde" >/dev/null
  OUT=$(H "SELECT elliva_tde_add_global_key_provider_pkcs11('hsm', '$W/mock_pkcs11.so', 'ELLIVA-TEST', 'elliva-wrap', '$W/hsm.pin'); SELECT elliva_tde_create_key('hsm-k1', 'hsm'); SELECT elliva_tde_set_principal_key('hsm-k1', 'hsm')" | tr -d '\n') || true
  [[ -z "$OUT" ]] && ok "PKCS#11 provider: key created and set as principal key" || bad "pkcs11 setup (got: $OUT)"
  H "CREATE TABLE acct (id int PRIMARY KEY, pan text) USING elliva_heap; INSERT INTO acct SELECT g, '4111-HSM-' || g FROM generate_series(1, 100) g" >/dev/null || true
  expect_hsm() { local out; out=$(H "$2") || true; [[ "$out" == "$3" ]] && ok "$1" || bad "$1 (got: $out)"; }
  expect_hsm "data readable with HSM-wrapped principal key" "SELECT pan FROM acct WHERE id = 42" "4111-HSM-42"
  [[ -s "$D/elliva_tde/pkcs11_hsm.keys" ]] && ok "wrapped key stored in PGDATA/elliva_tde (WAL-logged)" || bad "no wrapped key file"
  if grep -rq "$(cat "$W/hsm.key")" "$D" 2>/dev/null; then bad "HSM wrapping key found in PGDATA"; else ok "HSM wrapping key never written to PGDATA"; fi
  stop; start
  expect_hsm "HSM-wrapped key unwraps after restart" "SELECT pan FROM acct WHERE id = 7" "4111-HSM-7"
  touch "$W/hsm.down"; stop; start
  OUT=$(H "SELECT pan FROM acct WHERE id = 7") || true
  [[ "$OUT" == *"PKCS#11 key provider \"hsm\""*"failed"* ]] && ok "HSM unreachable: data cannot be read, clear error" || bad "hsm down (got: $OUT)"
  rm -f "$W/hsm.down"
  expect_hsm "HSM back: data readable again" "SELECT pan FROM acct WHERE id = 7" "4111-HSM-7"
  chmod 644 "$W/hsm.pin"; stop; start
  OUT=$(H "SELECT pan FROM acct WHERE id = 7") || true
  [[ "$OUT" == *"accessible by group or others"* ]] && ok "PIN file readable by others is refused" || bad "pin mode (got: $OUT)"
  chmod 600 "$W/hsm.pin"
  printf '9999\n' > "$W/hsm.pin"; stop; start
  OUT=$(H "SELECT pan FROM acct WHERE id = 7") || true
  [[ "$OUT" == *"C_Login failed"* ]] && ok "wrong PIN is reported" || bad "wrong pin (got: $OUT)"
  printf '1234\n' > "$W/hsm.pin"
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/other.key"; cp "$W/hsm.key" "$W/hsm.key.good"; cp "$W/other.key" "$W/hsm.key"; stop; start
  OUT=$(H "SELECT pan FROM acct WHERE id = 7") || true
  [[ "$OUT" == *"failed"* || "$OUT" == *"has changed"* || "$OUT" == *"did not unwrap"* ]] && ok "different HSM key cannot unwrap the principal key" || bad "wrong hsm key (got: $OUT)"
  cp "$W/hsm.key.good" "$W/hsm.key"; stop; start
  expect_hsm "original HSM key works again" "SELECT count(*) FROM acct" "100"
else
  bad "could not build mock PKCS#11 module: $(head -3 "$W/cc.log")"
fi

# --- 0.8: audit log ------------------------------------------------------------------
A="$D/elliva_tde/audit.log"
[[ "$(stat -c %a "$A")" == "600" ]] && ok "audit log is mode 0600" || bad "audit log mode $(stat -c %a "$A")"
for op in add_key_provider create_key set_principal_key fetch_principal_key; do
  grep -q "	$op	" "$A" && ok "audit log records $op" || bad "audit log lacks $op"
done
grep -q "	fetch_principal_key	hsm/hsm-k1	failed	" "$A" && ok "audit log records failed HSM access" || bad "no failed fetch record"
grep -q "elliva_tde audit: seq=" "$W/log" && ok "audit records reach the server log (SIEM)" || bad "no audit lines in server log"
expect_ok "audit chain verifies" "SELECT valid FROM elliva_tde_audit_verify()" "t"
cp "$A" "$W/audit.bak"
sed -i '3s/\tok\t/\tfailed\t/' "$A"
expect_ok "changed audit line is detected" "SELECT valid || ' ' || first_bad_line FROM elliva_tde_audit_verify()" "false 3"
cp "$W/audit.bak" "$A"; sed -i '2d' "$A"
expect_error "removed audit line is detected" "SELECT problem FROM elliva_tde_audit_verify()" "sequence gap"
cp "$W/audit.bak" "$A"
expect_ok "restored audit log verifies" "SELECT valid FROM elliva_tde_audit_verify()" "t"

# --- 0.8: separation of duties ----------------------------------------------------------
sqlv "CREATE ROLE custodian LOGIN; GRANT elliva_tde_security_officer TO custodian" >/dev/null
echo "elliva_tde.separation_of_duties = on" >> "$D/postgresql.conf"
stop; start
expect_error "separation of duties: superuser may not manage keys" "SELECT elliva_tde_create_key('sod-1', 'kf')" "superusers may not manage keys"
OUT=$("$BIN/psql" -XAtq -U custodian -d postgres -c "SELECT elliva_tde_create_key('sod-2', 'kf')" 2>&1) || true
[[ -z "$OUT" ]] && ok "separation of duties: security officer manages keys" || bad "officer create key (got: $OUT)"
OUT=$("$BIN/psql" -XAtq -U custodian -d postgres -c "SELECT count(*) FROM t1" 2>&1) || true
[[ "$OUT" == *"permission denied"* ]] && ok "security officer cannot read table data" || bad "officer read data (got: $OUT)"
grep -q "	create_key	kf/sod-1	failed	.*superusers may not manage keys" "$A" && ok "refused superuser attempt is audited" || bad "refused attempt not audited"
grep -qP "\tcustodian\tcustodian\t.*\tcreate_key\tkf/sod-2\tok\t" "$A" && ok "officer's key creation is audited with their name" || bad "officer action not audited"
OUT=$("$BIN/psql" -XAtq -U custodian -d postgres -c "SELECT status FROM elliva_tde_compliance_report() WHERE item = 'separation of duties'" 2>&1) || true
[[ "$OUT" == "PASS" ]] && ok "compliance report (run by officer) shows separation of duties" || bad "report sod (got: $OUT)"
sed -i '/elliva_tde.separation_of_duties/d' "$D/postgresql.conf"
stop; start

# --- load without shared_preload_libraries --------------------------------------
stop
sed -i "s/^shared_preload_libraries.*/shared_preload_libraries = ''/" "$D/postgresql.conf"
start
expect_error "refuses to load without shared_preload_libraries" "SELECT elliva_tde_version()" "must be loaded via shared_preload_libraries"

echo "# $PASS passed, $FAIL failed"
[[ -n "${KEEP:-}" ]] || rm -rf "$W"
[[ $FAIL -eq 0 ]]
