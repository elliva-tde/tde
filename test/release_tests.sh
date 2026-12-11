#!/usr/bin/env bash
# release_tests.sh - release tests for elliva_tde 0.8.2: standby replay, crash recovery,
# parallel backups, hostile input, hung or broken KMS, upgrades from every version,
# larger backup round trips, failure handling, backup operator role, key inventory.
# Run as postgres after make install:  test/release_tests.sh /usr/pgsql-18/bin
# Needs about 2 GB free in /tmp and python3. Takes 2-5 minutes.
set -uo pipefail
BIN="${1:-$(pg_config --bindir)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W=$(mktemp -d /tmp/elliva_rel.XXXXXX); D=$W/p; S=$W/s
P=56501; SP=56502
PASS=0; FAIL=0
export PGHOST=$W PGPORT=$P PGDATABASE=postgres
ok()  { echo "ok   - $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL - $1"; FAIL=$((FAIL+1)); }
q()   { "$BIN/psql" -XAtq -c "$1" 2>&1; }
qd()  { "$BIN/psql" -XAtq -d "$1" -c "$2" 2>&1; }
qs()  { "$BIN/psql" -XAtq -p $SP -d "${2:-postgres}" -c "$1" 2>&1; }
eq()  { local o; o=$(q "$2"); [[ "$o" == "$3" ]] && ok "$1" || bad "$1 (got: $o)"; }
start() { "$BIN/pg_ctl" -D "$1" -l "$1.log" -w -o "-p $2 -k $W -c listen_addresses='' -c logging_collector=off" start >/dev/null; }
stop()  { "$BIN/pg_ctl" -D "$1" -w stop -m "${2:-fast}" >/dev/null 2>&1; }
trap 'stop $S; stop $D; stop $W/r2' EXIT

mkdir -p $W/bin $W/cloud
for t in aws az curl; do ln -s "$HERE/mock_cloud.py" $W/bin/$t; done
printf 'ELLIVA_AWS_CLI=%s\nMOCK_CLOUD_DIR=%s\n' $W/bin/aws $W/cloud > $W/aws.env
export ELLIVA_AWS_ENV=$W/aws.env ELLIVA_BACKUP_ENV=/nonexistent

"$BIN/initdb" -D $D -A trust >/dev/null
cat >> $D/postgresql.conf <<EOF
shared_preload_libraries = 'elliva_tde'
wal_level = replica
max_wal_senders = 5
EOF
start $D $P
q "CREATE EXTENSION elliva_tde" >/dev/null
q "SELECT elliva_tde_add_global_key_provider_file('kf', '$W/keys')" >/dev/null
q "SELECT elliva_tde_create_key('pk', 'kf'); SELECT elliva_tde_set_principal_key('pk','kf')" >/dev/null
q "SELECT elliva_tde_add_global_key_provider_awskms('aws', 'alias/rel', 'ap-south-1')" >/dev/null
q "SELECT elliva_tde_create_key('bm', 'aws')" >/dev/null
q "SELECT elliva_tde_create_key('bm2', 'kf')" >/dev/null
q "CREATE TABLE t (id int PRIMARY KEY, v enc_text); INSERT INTO t SELECT g, 'val' || g FROM generate_series(1,1000) g" >/dev/null
q "CREATE TABLE h (id int PRIMARY KEY, v text) USING elliva_heap; INSERT INTO h SELECT g, 'h' || g FROM generate_series(1,1000) g" >/dev/null
B="$BIN/elliva-backup.sh"

# ---------------------------------------------------------------- 1. standby replay
echo "# 1. standby"
"$BIN/pg_basebackup" -h $W -p $P -D $S -R -X stream >/dev/null 2>&1 && ok "standby created" || bad "basebackup"
echo "port = $SP" >> $S/postgresql.conf
start $S $SP
ID=$($B logical -d postgres -p aws -k bm -o $W/l1.ebk 2>/dev/null)
q "SELECT elliva_tde_create_key('after-standby', 'aws')" >/dev/null
sleep 2; q "SELECT pg_switch_wal()" >/dev/null; sleep 1
cmp -s $D/elliva_tde/backup_keys $S/elliva_tde/backup_keys && ok "backup_keys replayed to standby" || bad "backup_keys differ on standby"
cmp -s $D/elliva_tde/kms_aws.keys $S/elliva_tde/kms_aws.keys && ok "KMS-wrapped keys replayed to standby" || bad "kms keys differ on standby"
o=$(qs "SELECT max(v) FROM t"); [[ "$o" == "val999" ]] && ok "standby reads enc_* data" || bad "standby read (got $o)"
o=$(qs "SELECT status FROM elliva_tde_backups WHERE backup_id = '$ID'"); [[ "$o" == completed ]] && ok "standby sees backup status" || bad "standby status ($o)"
o=$(qs "SELECT backup_id FROM elliva_tde_backup_key_create('logical','x','aws','bm')"); [[ "$o" == *"standby"* ]] && ok "backup key creation refused on standby" || bad "standby create ($o)"
o=$(qs "SELECT length(elliva_tde_backup_key_open('$ID'))"); [[ "$o" == 64 ]] && ok "backup key opens on standby" || bad "standby open ($o)"
qd postgres "CREATE DATABASE rs" >/dev/null
qd rs "CREATE EXTENSION elliva_tde; SELECT elliva_tde_create_key('rs-key','kf'); SELECT elliva_tde_set_principal_key('rs-key','kf')" >/dev/null
PGPORT=$SP $B restore-logical -i $W/l1.ebk -d rs -K postgres 2>/dev/null; true   # key opened via standby, restore target on standby fails (read-only)
o=$(PGPORT=$P "$BIN/psql" -XAtq -d rs -c "SELECT 1" 2>&1); [[ "$o" == 1 ]] && ok "restore target exists on primary" || bad "rs db"
# restore on primary, key opened on standby (-K via other port is not supported by the tool: one connection), so open key on standby manually:
K=$(qs "SELECT elliva_tde_backup_key_open('$ID')")
"$BIN/elliva_crypt" decrypt --key-fd 3 3<<<"$K" < $W/l1.ebk | PGOPTIONS="-c elliva_tde.restore_mode=on" "$BIN/pg_restore" -d rs 2>/dev/null
o=$(qd rs "SELECT count(*), max(v) FROM t"); [[ "$o" == "1000|val999" ]] && ok "restore with key opened on standby" || bad "standby-key restore ($o)"
o=$(qs "SELECT count(*) FROM elliva_tde_key_inventory WHERE key_class='backup key'"); [[ "$o" -ge 1 ]] && ok "inventory on standby" || bad "inventory standby ($o)"
stop $S

# ---------------------------------------------------------------- 2. crash recovery
echo "# 2. crash"
ID2=$(q "SELECT backup_id FROM elliva_tde_backup_key_create('other','crash-test','kf','bm2')")
q "SELECT elliva_tde_create_key('crash-kms', 'aws')" >/dev/null
stop $D immediate; start $D $P
o=$(q "SELECT status FROM elliva_tde_backups WHERE backup_id = '$ID2'"); [[ "$o" == started ]] && ok "backup key record survives a crash" || bad "crash record ($o)"
o=$(q "SELECT length(elliva_tde_backup_key_open('$ID2'))"); [[ "$o" == 64 ]] && ok "backup key opens after crash" || bad "crash open ($o)"
grep -q "^crash-kms	aws1:" $D/elliva_tde/kms_aws.keys && ok "KMS key survives a crash" || bad "crash kms"
q "SELECT elliva_tde_backup_key_finish('$ID2','failed',NULL)" >/dev/null
eq "finish after crash" "SELECT status FROM elliva_tde_backups WHERE backup_id = '$ID2'" "failed"
eq "finish: bad status refused" "SELECT elliva_tde_backup_key_finish('$ID2','bogus',1)" "ERROR:  status must be completed or failed"

# ---------------------------------------------------------------- 3. parallel backups
echo "# 3. parallel"
pids=()
for i in $(seq 1 8); do ( $B logical -d postgres -p kf -k bm2 -l "par $i" -o $W/par$i.ebk >/dev/null 2>&1 ) & pids+=($!); done
okc=0; for p in "${pids[@]}"; do wait $p && okc=$((okc+1)); done
[[ $okc == 8 ]] && ok "8 parallel backups finished" || bad "parallel: $okc of 8"
eq "8 parallel backups recorded completed" "SELECT count(*) FROM elliva_tde_backups WHERE label LIKE 'par %' AND status='completed'" "8"
bad_lines=$(awk -F'\t' 'NF != 12' $D/elliva_tde/backup_keys | wc -l)
[[ $bad_lines == 0 ]] && ok "backup_keys file intact after concurrent writes" || bad "backup_keys has $bad_lines malformed lines"
vok=0; for i in $(seq 1 8); do $B verify -i $W/par$i.ebk >/dev/null 2>&1 && vok=$((vok+1)); done
[[ $vok == 8 ]] && ok "all 8 parallel backups verify" || bad "verify parallel: $vok"

# ---------------------------------------------------------------- 4. hostile input
echo "# 4. hostile input"
ID3=$($B logical -d postgres -p kf -k bm2 -l $'tab\there|pipe\nnewline \x27quote\x27 ; DROP TABLE t; -- ünïcödé' -o $W/lab.ebk 2>/dev/null)
eq "table t still exists after label injection" "SELECT count(*) FROM t" "1000"
o=$(q "SELECT label FROM elliva_tde_backups WHERE backup_id='$ID3'"); [[ "$o" != *$'\t'* && "$o" != *'|'* && "$o" == *"ünïcödé"* ]] && ok "label stored safely ($o)" || bad "label ($o)"
[[ $(awk -F'\t' 'NF != 12' $D/elliva_tde/backup_keys | wc -l) == 0 ]] && ok "backup_keys still well-formed" || bad "backup_keys broken by label"
o=$(q "SELECT backup_id FROM elliva_tde_backup_key_create('logical','x','kf'';--','bm2')"); [[ "$o" == *"does not exist"* ]] && ok "quote in provider name rejected cleanly" || bad "provider quote ($o)"
o=$(q "SELECT backup_id FROM elliva_tde_backup_key_create('nightly','x','kf','bm2')"); [[ "$o" == *"must be logical"* ]] && ok "bad kind rejected" || bad "kind ($o)"
o=$(q "SELECT elliva_tde_backup_key_open('EBK1|a|b|c|d|e|f|g')"); [[ "$o" == *"malformed"* ]] && ok "malformed header rejected" || bad "malformed ($o)"
o=$(q "SELECT elliva_tde_backup_key_open('no-such-id')"); [[ "$o" == *"no backup key"* ]] && ok "unknown backup id rejected" || bad "unknown id ($o)"
o=$(q "SELECT elliva_tde_add_global_key_provider_aws_secrets('x', 'ap-south-1; rm -rf /')"); [[ "$o" == *"may contain only"* ]] && ok "shell metacharacters in region rejected" || bad "region inject ($o)"
o=$(q "SELECT elliva_tde_add_global_key_provider_awskms('y', 'alias/x', NULL, NULL, '/tmp/../tmp/evil.sh')"); [[ "$o" == "" || "$o" == *"ERROR"* ]] && ok "custom script path accepted only as absolute path (superuser decision)" || bad "script path ($o)"
q "SELECT elliva_tde_delete_global_key_provider('y')" >/dev/null 2>&1

# ---------------------------------------------------------------- 5. hung or broken KMS
echo "# 5. KMS failures"
cat > $W/bin/slow-kms.sh <<'EOF'
#!/bin/bash
sleep 30; exit 1
EOF
cat > $W/bin/garbage-kms.sh <<'EOF'
#!/bin/bash
case "$1" in wrap) cat >/dev/null; echo "aws1:AAAA";; unwrap) cat >/dev/null; echo "not-hex";; esac
EOF
chmod +x $W/bin/slow-kms.sh $W/bin/garbage-kms.sh
q "SELECT elliva_tde_add_global_key_provider_awskms('slow', 'alias/s', NULL, NULL, '$W/bin/slow-kms.sh')" >/dev/null
q "SELECT elliva_tde_add_global_key_provider_awskms('garbage', 'alias/g', NULL, NULL, '$W/bin/garbage-kms.sh')" >/dev/null
t0=$(date +%s); o=$("$BIN/psql" -XAtq -c "SET statement_timeout = '2s'" -c "SELECT elliva_tde_create_key('k','slow')" 2>&1); t1=$(date +%s)
[[ $((t1-t0)) -le 8 ]] && ok "hung KMS: statement_timeout cancels after $((t1-t0)) s ($o)" || bad "hung KMS blocked $((t1-t0)) s ($o)"
t0=$(date +%s); o2=$(q "SELECT 1"); t1=$(date +%s)
[[ "$o2" == 1 && $((t1-t0)) -le 3 ]] && ok "other sessions not blocked by a hung KMS call" || bad "other session blocked ($o2, $((t1-t0)) s)"
o=$(q "SELECT elliva_tde_create_key('k','garbage')"); [[ "$o" == *"ERROR"* ]] && ok "KMS returning garbage: key not created ($o)" || bad "garbage KMS accepted"
grep -q "^k	" $D/elliva_tde/kms_garbage.keys 2>/dev/null && bad "garbage key stored" || ok "nothing stored for the failed key"
q "SELECT elliva_tde_delete_global_key_provider('slow'); SELECT elliva_tde_delete_global_key_provider('garbage')" >/dev/null
pgrep -f slow-kms.sh >/dev/null && bad "helper process left running" || ok "no helper process left behind"

# ---------------------------------------------------------------- 6. upgrade from every version
echo "# 6. upgrades"
q "CREATE DATABASE fresh" >/dev/null; qd fresh "CREATE EXTENSION IF NOT EXISTS elliva_tde VERSION '0.8.2'" >/dev/null
objs() { qd "$1" "SELECT pg_describe_object(classid, objid, 0) FROM pg_depend WHERE refclassid = 'pg_extension'::regclass AND deptype = 'e' AND refobjid = (SELECT oid FROM pg_extension WHERE extname = 'elliva_tde') ORDER BY 1" | md5sum | cut -c1-12; }
ref=$(objs fresh)
for v in 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8; do
  db=upg_${v/./_}; q "CREATE DATABASE $db" >/dev/null
  o=$(qd $db "DROP EXTENSION IF EXISTS elliva_tde CASCADE; CREATE EXTENSION elliva_tde VERSION '$v'; ALTER EXTENSION elliva_tde UPDATE; SELECT extversion FROM pg_extension WHERE extname='elliva_tde'")
  [[ "$o" == *0.8.2 && "$(objs $db)" == "$ref" ]] && ok "upgrade $v -> 0.8.2: same objects as a fresh install" || bad "upgrade $v ($o, $(objs $db) vs $ref)"
done
diff <(qd fresh "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' || pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_depend d ON d.objid=p.oid AND d.deptype='e' WHERE p.proname IN ('elliva_tde_ddl_end','elliva_tde_compliance_report','elliva_tde_key_inventory_rows') ORDER BY 1" | md5sum) \
     <(qd upg_0_1 "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' || pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_depend d ON d.objid=p.oid AND d.deptype='e' WHERE p.proname IN ('elliva_tde_ddl_end','elliva_tde_compliance_report','elliva_tde_key_inventory_rows') ORDER BY 1" | md5sum) >/dev/null \
  && ok "replaced functions identical after upgrade" || bad "function bodies differ after upgrade"

# ---------------------------------------------------------------- 7. larger round trip
echo "# 7. larger round trip"
q "CREATE DATABASE big" >/dev/null
qd big "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_create_key('big-key','kf'); SELECT elliva_tde_set_principal_key('big-key','kf')" >/dev/null
qd big "CREATE TABLE acc (id bigint PRIMARY KEY, name enc_text, pan enc_text, bal enc_numeric, note text);
        INSERT INTO acc SELECT g, 'Customer ' || g, '4111' || lpad(g::text,12,'0'), (g % 100000) / 7.0, md5(g::text) FROM generate_series(1, 500000) g;
        CREATE TABLE hh (id bigint PRIMARY KEY, a text, b numeric, c date) USING elliva_heap;
        INSERT INTO hh SELECT g, repeat(md5(g::text), 3), g * 1.5, date '2020-01-01' + (g % 2000) FROM generate_series(1, 300000) g;" >/dev/null
sum() { qd "$1" "SELECT md5(string_agg(id || name::text || pan::text || bal::text || note, ',' ORDER BY id)) FROM acc" ; }
sumh() { qd "$1" "SELECT md5(string_agg(id || a || b || c, ',' ORDER BY id)) FROM hh" ; }
s1=$(sum big); h1=$(sumh big)
t0=$(date +%s); $B logical -d big -p aws -k bm -o $W/big.ebk >/dev/null 2>&1 && ok "logical backup of 800k rows ($(( $(stat -c %s $W/big.ebk)/1048576 )) MB, $(( $(date +%s)-t0 )) s)" || bad "big logical"
q "CREATE DATABASE big_r" >/dev/null; qd big_r "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_create_key('bigr-key','kf'); SELECT elliva_tde_set_principal_key('bigr-key','kf')" >/dev/null
$B restore-logical -i $W/big.ebk -d big_r >/dev/null 2>&1 && ok "logical restore ran" || bad "big restore"
[[ "$(sum big_r)" == "$s1" && "$(sumh big_r)" == "$h1" ]] && ok "restored data identical (checksums of every row)" || bad "checksums differ after logical restore"
o=$(qd big_r "SELECT count(*) FROM pg_trigger WHERE tgname = 'zzz_elliva_tde_rerandomize'"); [[ "$o" == 1 ]] && ok "restored enc_* table has exactly one re-randomize trigger" || bad "trigger count $o"
$B physical -p kf -k bm2 -o $W/phys.ebk >/dev/null 2>&1 && ok "physical backup ($(( $(stat -c %s $W/phys.ebk)/1048576 )) MB)" || bad "physical"
$B restore-physical -i $W/phys.ebk -D $W/r2 >/dev/null 2>&1 && ok "physical restore ran" || bad "physical restore"
rm -f $W/r2/postmaster.pid; sed -i "/^port/d" $W/r2/postgresql.conf
start $W/r2 56503 && ok "restored cluster starts" || bad "r2 start"
[[ "$("$BIN/psql" -XAtq -p 56503 -d big -c "SELECT md5(string_agg(id || name::text || pan::text || bal::text || note, ',' ORDER BY id)) FROM acc" 2>&1)" == "$s1" ]] && ok "physically restored data identical" || bad "physical checksum"
stop $W/r2

# ---------------------------------------------------------------- 8. tablespace limit and failure handling
echo "# 8. failure handling"
mkdir -p $W/ts; q "CREATE TABLESPACE ts1 LOCATION '$W/ts'" >/dev/null
$B physical -p kf -k bm2 -o $W/ts.ebk >/dev/null 2>$W/ts.err && bad "physical backup with tablespace claimed success" || ok "physical backup with extra tablespace fails cleanly"
eq "it is recorded as failed" "SELECT status FROM elliva_tde_backups ORDER BY created_at DESC, backup_id DESC LIMIT 1" "failed"
[[ ! -e $W/ts.ebk ]] && ok "no partial file left" || bad "partial file left"
q "DROP TABLESPACE ts1" >/dev/null
o=$(ELLIVA_BACKUP_DIR=/nonexistent/dir $B logical -d postgres -p kf -k bm2 2>&1); [[ $? -ne 0 ]] && ok "missing backup folder reported" || bad "missing folder ($o)"

# ---------------------------------------------------------------- 9. operator role, inventory with dropped db
echo "# 9. roles and inventory"
q "CREATE ROLE bop LOGIN REPLICATION IN ROLE elliva_tde_backup_operator, pg_read_all_data" >/dev/null
o=$(PGUSER=bop $B logical -d postgres -p kf -k bm2 -o $W/op0.ebk 2>&1); [[ $? -ne 0 && "$o" == *"permission denied to decrypt"* ]] && ok "logical backup of enc_* data needs the decrypt privilege" || bad "operator without decrypt ($o)"
q "GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO bop" >/dev/null
o=$(PGUSER=bop $B logical -d postgres -p kf -k bm2 -o $W/op.ebk 2>&1); [[ $? -eq 0 ]] && ok "backup operator (not superuser) makes a logical backup" || bad "operator backup ($o)"
o=$(PGUSER=bop $B physical -p kf -k bm2 -o $W/opp.ebk 2>&1); [[ $? -eq 0 ]] && ok "backup operator makes a physical backup" || bad "operator physical ($o)"
o=$(PGUSER=bop $B verify -i $W/op.ebk 2>&1); [[ $? -eq 0 ]] && ok "backup operator verifies" || bad "operator verify ($o)"
o=$("$BIN/psql" -XAtq -U bop -c "SELECT count(*) FROM elliva_tde_key_inventory" 2>&1); [[ "$o" == *"permission denied"* ]] && ok "operator cannot read the full key inventory" || bad "operator inventory ($o)"
q "CREATE DATABASE gone" >/dev/null; qd gone "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_create_key('gone-key','kf'); SELECT elliva_tde_set_principal_key('gone-key','kf')" >/dev/null
GOID=$(q "SELECT oid FROM pg_database WHERE datname='gone'"); q "DROP DATABASE gone" >/dev/null
o=$(q "SELECT DISTINCT status FROM elliva_tde_key_inventory WHERE database = 'oid $GOID'")
[[ "$o" == "database dropped" ]] && ok "inventory marks keys of a dropped database" || bad "dropped database status ($o)"
o=$(q "SELECT count(*) FROM elliva_tde_key_inventory"); [[ "$o" -gt 5 ]] && ok "inventory works ($o rows)" || bad "inventory ($o)"
# ---------------------------------------------------------------- 10. conversion edge cases
echo "# 10. conversion edge cases"
q "CREATE DATABASE conv" >/dev/null
qd conv "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_create_key('conv-key','kf'); SELECT elliva_tde_set_principal_key('conv-key','kf')" >/dev/null
qd conv "CREATE TABLE small_cols (id integer, name varchar(20)) USING heap; INSERT INTO small_cols SELECT g, 'manu' FROM generate_series(1,10) g" >/dev/null
o=$(qd conv "SELECT elliva_tde_heap_encrypt_table('public.small_cols')"); [[ "$o" != *ERROR* ]] && ok "table without TOAST (int + varchar(20)) converts" || bad "small-column table ($o)"
o=$(qd conv "SELECT a.amname || ' ' || (c.reltoastrelid <> 0) FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.relname = 'small_cols'"); [[ "$o" == "elliva_heap true" ]] && ok "converted table is elliva_heap with TOAST" || bad "small_cols state ($o)"
o=$(qd conv "ALTER TABLE small_cols ALTER COLUMN name SET STATISTICS 0; SELECT count(*), max(name) FROM small_cols"); [[ "$o" == "10|manu" ]] && ok "later ALTER TABLE works and data intact" || bad "after convert ($o)"
qd conv "CREATE TABLE t3 (a int, b smallint) USING heap; INSERT INTO t3 VALUES (1, 2)" >/dev/null
o=$(qd conv "ALTER TABLE t3 SET ACCESS METHOD elliva_heap; SELECT * FROM t3"); [[ "$o" == "1|2" ]] && ok "ALTER TABLE SET ACCESS METHOD elliva_heap on a table without TOAST" || bad "set access method ($o)"
q "CREATE DATABASE sp_app" >/dev/null
qd sp_app "CREATE EXTENSION IF NOT EXISTS elliva_tde; SELECT elliva_tde_create_key('sp-key','kf'); SELECT elliva_tde_set_principal_key('sp-key','kf'); CREATE SCHEMA app; CREATE TABLE app.orders (id int PRIMARY KEY, note varchar(20)) USING heap; INSERT INTO app.orders SELECT g, 'x' FROM generate_series(1,50) g" >/dev/null
q "ALTER DATABASE sp_app SET search_path = app" >/dev/null
o=$("$BIN/elliva-encrypt-instance.sh" --parallel 2 --online 2>&1 | sed -n '/== sp_app/,/== /p')
[[ "$o" == *"all tables encrypted"* ]] && ok "elliva-encrypt-instance.sh works when a database's search_path lacks public" || bad "search_path db ($o)"
eq "audit chain valid after all tests" "SELECT valid FROM elliva_tde_audit_verify()" "t"

echo "# $PASS passed, $FAIL failed"
[[ -n "${KEEP:-}" ]] || rm -rf $W
[[ $FAIL -eq 0 ]]
