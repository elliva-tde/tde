#!/usr/bin/env bash
# elliva-benchmark-advanced.sh - detailed performance analysis of elliva_tde.
#
# Same three copies of a banking-style table as elliva-benchmark.sh:
#   plain : ordinary table (no encryption)
#   cols  : sensitive columns as enc_* types
#   heap  : elliva_heap table (every column encrypted, encrypted indexes)
# and, for each, measures:
#   load       time, CPU user/system, WAL bytes per row
#   size       table, index and total size
#   index      CREATE INDEX time and CPU
#   scan       full scan in memory (and from disk with --restart-cmd): time, CPU, MB/s
#   scaling    mixed OLTP at several client counts: TPS, latency p50/p95/p99,
#              CPU ms per transaction (user/system), WAL bytes per transaction,
#              buffer cache hit ratio, host CPU busy
#   lookup / range / update   at the highest client count, with percentiles
#   vacuum     VACUUM after the update tests
#   keys       principal-key round trip to the key provider (verify) and with
#              the key cache emptied first
#   backup     elliva-backup.sh logical backup vs plain pg_dump; restore time;
#              elliva_crypt encrypt/decrypt throughput
# Results: results.csv, scaling.csv and an HTML report with charts.
#
# Run on the database server as the postgres OS user. Connection settings for the
# backup tests come from PGHOST/PGPORT/PGUSER (elliva-backup.sh uses libpq defaults).
#   tools/elliva-benchmark-advanced.sh --provider <key provider> [--rows 1000000]
#       [--clients-list 1,2,4,8,16,32] [--duration 60] [--backup-key <provider>:<key>]
#       [--restart-cmd "sudo systemctl restart postgresql-18"] [--out DIR]
#       [--logo logo.jpg] [--title "Customer"] [psql connection options]
#
# --backup-key  master key for the backup tests (skipped if not given)
# The database elliva_bench is dropped and recreated. Run on a test server or
# out of hours: the scaling test loads every CPU.
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
set -Eeuo pipefail

ROWS=1000000
NCPU=$(nproc 2>/dev/null || echo 2)
CLIENTS_LIST="1,2,4,8,16,32"
DURATION=60
PROVIDER=""
BACKUP_KEY=""
RESTART_CMD=""
OUT="elliva-bench-adv-$(date +%Y%m%d-%H%M)"
LOGO=""
TITLE=""
DB=elliva_bench
PSQL_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rows) ROWS="$2"; shift 2 ;;
    --clients-list) CLIENTS_LIST="$2"; shift 2 ;;
    --duration) DURATION="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --backup-key) BACKUP_KEY="$2"; shift 2 ;;
    --restart-cmd) RESTART_CMD="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --logo) LOGO="$2"; shift 2 ;;
    --title) TITLE="$2"; shift 2 ;;
    -h|--help) sed -n '2,35p' "$0"; exit 0 ;;
    *) PSQL_ARGS+=("$1"); shift ;;
  esac
done
[[ "$ROWS" =~ ^[0-9]+$ && "$DURATION" =~ ^[0-9]+$ && "$CLIENTS_LIST" =~ ^[0-9]+(,[0-9]+)*$ ]] \
  || { echo "--rows, --duration and --clients-list must be numbers" >&2; exit 2; }
IFS=, read -r -a CLIENTS <<<"$CLIENTS_LIST"
MAXC=${CLIENTS[-1]}

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_PY="$HERE/elliva_bench_report.py"
[[ -f "$REPORT_PY" ]] || REPORT_PY="$HERE/elliva_bench_report.py"
mkdir -p "$OUT" "$OUT/pgbench"
CSV="$OUT/results.csv"; SCALE="$OUT/scaling.csv"; LOG="$OUT/benchmark.log"
: > "$LOG"
PSQL=(psql -XAtq -v ON_ERROR_STOP=1 "${PSQL_ARGS[@]}")
PGBENCH=(pgbench "${PSQL_ARGS[@]}")
q()  { "${PSQL[@]}" -d "$DB" -c "$1"; }
q0() { "${PSQL[@]}" -d postgres -c "$1"; }
say() { echo "$(date +%H:%M:%S) $*" | tee -a "$LOG"; }
now() { date +%s.%N; }
calc() { awk "BEGIN { printf \"%.${2:-3}f\", $1 }"; }

HZ=$(getconf CLK_TCK)
PGDATA_DIR=$(q0 "SHOW data_directory")
postmaster_pid() { head -1 "$PGDATA_DIR/postmaster.pid" 2>/dev/null || echo ""; }
# user and system CPU of finished sessions, collected by the postmaster
cpu_us() {
  local p; p=$(postmaster_pid)
  [[ -n "$p" && -r /proc/$p/stat ]] || { echo "-1 -1"; return; }
  awk -v hz="$HZ" '{ sub(/^.*\) /, ""); printf "%.3f %.3f\n", $14 / hz, $15 / hz }' "/proc/$p/stat"
}
CPU_OK=1; [[ "$(cpu_us)" == "-1 -1" ]] && CPU_OK=0
wal_lsn() { q0 "SELECT pg_current_wal_lsn()"; }
wal_diff() { q0 "SELECT pg_wal_lsn_diff('$2', '$1')"; }
dbstat() { q0 "SELECT blks_hit || ' ' || blks_read FROM pg_stat_database WHERE datname = '$DB'"; }
host_busy() { awk '/^cpu / {print $2+$3+$4+$7+$8+$9}' /proc/stat; }
host_total() { awk '/^cpu / {s=0; for (i=2;i<=NF;i++) s+=$i; print s}' /proc/stat; }

echo "variant,test,metric,value,unit" > "$CSV"
echo "variant,workload,clients,tps,lat_avg_ms,p50_ms,p95_ms,p99_ms,cpu_user_ms_tx,cpu_sys_ms_tx,wal_bytes_tx,hit_ratio,host_cpu_pct" > "$SCALE"
rec() { echo "$1,$2,$3,$4,$5" >> "$CSV"; }

# time a statement: records seconds, CPU user/sys and WAL
measure() {  # variant test sql [rows]
  local v=$1 t=$2 s=$3 n=${4:-} c0 c1 w0 w1 t0 t1 el
  read -r cu0 cs0 < <(cpu_us); w0=$(wal_lsn); t0=$(now)
  q "$s" >/dev/null
  t1=$(now); sleep 0.3; read -r cu1 cs1 < <(cpu_us); w1=$(wal_lsn)
  el=$(calc "$t1 - $t0")
  rec "$v" "$t" seconds "$el" s
  if [[ $CPU_OK == 1 ]]; then
    rec "$v" "$t" cpu_user_s "$(calc "$cu1 - $cu0" 2)" s
    rec "$v" "$t" cpu_sys_s "$(calc "$cs1 - $cs0" 2)" s
  fi
  local wb; wb=$(wal_diff "$w0" "$w1")
  rec "$v" "$t" wal_mb "$(calc "$wb / 1048576" 1)" MB
  if [[ -n "$n" ]]; then
    rec "$v" "$t" rows_per_s "$(calc "$n / $el" 0)" rows/s
    rec "$v" "$t" wal_bytes_per_row "$(calc "$wb / $n" 0)" B
  fi
}

# a failed step stops the run, but the report is still written from what was measured
STEP="start"
DONE=0
on_err() { say "FAILED at line $1 (step: $STEP): $2"; }
write_report() {
  if [[ -f "$CSV" ]]; then
    python3 -I "$REPORT_PY" "$OUT" ${LOGO:+--logo "$LOGO"} >> "$LOG" 2>&1 \
      && say "report: $OUT/report.html$([[ $DONE == 1 ]] || echo ' (partial: the run stopped early, see benchmark.log)')" \
      || say "report generation failed (see $LOG); raw data in $CSV and $SCALE"
  fi
}
trap 'on_err $LINENO "$BASH_COMMAND"' ERR
trap 'write_report' EXIT

# ---------------------------------------------------------------- environment
say "elliva_tde advanced benchmark: $ROWS rows, clients $CLIENTS_LIST, ${DURATION}s per run"
{
  echo "version=PostgreSQL $(q0 "SHOW server_version" | cut -d' ' -f1)"
  echo "elliva_tde=$(q0 "SELECT elliva_tde_version()" 2>/dev/null || echo '?')"
  echo "cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
  echo "cores=$NCPU"
  echo "aesni=$(grep -qw aes /proc/cpuinfo && echo yes || echo no)"
  echo "ram_gb=$(awk '/MemTotal/ {printf "%.1f", $2/1048576}' /proc/meminfo)"
  echo "shared_buffers=$(q0 'SHOW shared_buffers')"
  echo "rows=$ROWS"; echo "duration=$DURATION"; echo "clients=$CLIENTS_LIST"
  echo "date=$(date '+%Y-%m-%d %H:%M %Z')"; echo "host=$(hostname)"
  echo "title=$TITLE"
} > "$OUT/environment.txt"
[[ $CPU_OK == 1 ]] || say "note: cannot read the postmaster's CPU counters (run as postgres on the database server)"

# ---------------------------------------------------------------- setup
STEP="setup"; say "creating database $DB"
q0 "DROP DATABASE IF EXISTS $DB" >/dev/null
q0 "CREATE DATABASE $DB" >/dev/null
q "CREATE EXTENSION IF NOT EXISTS elliva_tde" >/dev/null
if [[ "$(q "SELECT key_name IS NOT NULL FROM elliva_tde_principal_key_info()")" != "t" ]]; then
  [[ -n "$PROVIDER" ]] || { echo "this database has no principal key: give --provider <name>" >&2; exit 2; }
  q "SELECT elliva_tde_create_key('elliva-bench-key', '$PROVIDER')" >/dev/null 2>&1 || true
  q "SELECT elliva_tde_set_principal_key('elliva-bench-key', '$PROVIDER')" >/dev/null
fi
COLS_PLAIN="id bigint PRIMARY KEY, customer text, pan text, balance numeric(14,2), branch text, opened date, note text"
COLS_ENC="id bigint PRIMARY KEY, customer enc_text, pan enc_text, balance enc_numeric, branch text, opened date, note text"
q "SET elliva_tde.encrypt_all_tables = off;
   CREATE TABLE b_plain ($COLS_PLAIN) USING heap;
   CREATE TABLE b_cols  ($COLS_ENC) USING heap;
   CREATE TABLE b_heap  ($COLS_PLAIN) USING elliva_heap;" >/dev/null
VARIANTS=(plain cols heap)
declare -A BAL=([plain]="balance" [cols]="balance::numeric" [heap]="balance")

# ---------------------------------------------------------------- load, size, index
for v in "${VARIANTS[@]}"; do
  STEP="load $v"; say "load $v"
  measure "$v" load "INSERT INTO b_$v SELECT g, 'Customer ' || g, '4111' || lpad(g::text, 12, '0'),
       round(((g::bigint * 7919) % 1000000) / 3.0, 2), 'BR' || (g % 500), date '2015-01-01' + (g % 3650),
       md5(g::text) FROM generate_series(1, $ROWS) g" "$ROWS"
  say "index $v"
  measure "$v" index "CREATE INDEX b_${v}_branch ON b_$v (branch, opened)"
  q "VACUUM ANALYZE b_$v" >/dev/null 2>&1 || q "VACUUM b_$v" >/dev/null
done
q "CHECKPOINT" >/dev/null
for v in "${VARIANTS[@]}"; do
  read -r tbl idx tot < <(q "SELECT pg_table_size('b_$v'), pg_indexes_size('b_$v'), pg_total_relation_size('b_$v')" | tr '|' ' ')
  rec "$v" size table_mb "$(calc "$tbl / 1048576" 1)" MB
  rec "$v" size index_mb "$(calc "$idx / 1048576" 1)" MB
  rec "$v" size total_mb "$(calc "$tot / 1048576" 1)" MB
done

# ---------------------------------------------------------------- scans
scan() {  # variant test
  local v=$1 t=$2 out ms hit read
  read -r cu0 cs0 < <(cpu_us)
  out=$(q "EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) SELECT count(*), sum(${BAL[$v]}), max(customer::text), max(pan::text) FROM b_$v")
  sleep 0.3; read -r cu1 cs1 < <(cpu_us)
  echo "$out" >> "$LOG"
  ms=$(echo "$out" | sed -n 's/^Execution Time: \([0-9.]*\) ms$/\1/p' | tail -1)
  hit=$(echo "$out" | grep -m1 -o 'shared[^)]*' | grep -o 'hit=[0-9]*' | cut -d= -f2 || true)
  read=$(echo "$out" | grep -m1 -o 'shared[^)]*' | grep -o 'read=[0-9]*' | cut -d= -f2 || true)
  rec "$v" "$t" seconds "$(calc "${ms:-0} / 1000")" s
  rec "$v" "$t" rows_per_s "$(calc "$ROWS / (${ms:-1} / 1000)" 0)" rows/s
  rec "$v" "$t" mb_per_s "$(calc "(${hit:-0} + ${read:-0}) * 8 / 1024 / (${ms:-1} / 1000)" 0)" MB/s
  rec "$v" "$t" pages_from_disk "${read:-0}" pages
  if [[ $CPU_OK == 1 ]]; then
    rec "$v" "$t" cpu_user_s "$(calc "$cu1 - $cu0" 2)" s
    rec "$v" "$t" cpu_sys_s "$(calc "$cs1 - $cs0" 2)" s
  fi
}
for v in "${VARIANTS[@]}"; do
  q "SELECT count(*) FROM b_$v" >/dev/null
  STEP="scan $v"; say "scan (in memory) $v"; scan "$v" scan_warm
done
if [[ -n "$RESTART_CMD" ]]; then
  for v in "${VARIANTS[@]}"; do
    STEP="cold scan $v"; say "scan (from disk) $v"
    if ! bash -c "$RESTART_CMD" >> "$LOG" 2>&1; then
      say "  restart command failed (see $LOG): cold scans skipped. Check that postgres may run: $RESTART_CMD"
      break
    fi
    if [[ $EUID -eq 0 ]]; then sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; fi
    for _ in $(seq 1 30); do q0 "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
    scan "$v" scan_cold
  done
fi

# ---------------------------------------------------------------- pgbench workloads
SCR="$OUT/scripts"; mkdir -p "$SCR"
for v in "${VARIANTS[@]}"; do
  printf '\\set id random(1, %s)\nSELECT * FROM b_%s WHERE id = :id;\n' "$ROWS" "$v" > "$SCR/lookup_$v.sql"
  printf '\\set id random(1, %s)\nSELECT count(*), sum(%s) FROM b_%s WHERE id BETWEEN :id AND :id + 999;\n' \
    "$((ROWS > 1000 ? ROWS - 1000 : 1))" "${BAL[$v]}" "$v" > "$SCR/range_$v.sql"
  printf '\\set id random(1, %s)\nUPDATE b_%s SET balance = %s + 1, note = md5(random()::text) WHERE id = :id;\n' \
    "$ROWS" "$v" "${BAL[$v]}" > "$SCR/update_$v.sql"
  cat > "$SCR/mixed_$v.sql" <<EOF
\set a random(1, $ROWS)
\set b random(1, $ROWS)
\set c random(1, $ROWS)
\set d random(1, $ROWS)
\set lo least(:a, :d)
\set hi greatest(:a, :d)
BEGIN;
SELECT * FROM b_$v WHERE id = :a;
SELECT * FROM b_$v WHERE id = :b;
SELECT * FROM b_$v WHERE id = :c;
UPDATE b_$v SET balance = ${BAL[$v]} - 10 WHERE id = :lo;
UPDATE b_$v SET balance = ${BAL[$v]} + 10 WHERE id = :hi;
COMMIT;
EOF
done

percentiles() {  # pgbench log files -> "p50 p95 p99" in ms
  python3 -I -c '
import sys
lat = []
for f in sys.argv[1:]:
    for line in open(f):
        p = line.split()
        if len(p) >= 3 and p[2].isdigit(): lat.append(int(p[2]))
lat.sort()
def pc(q): return lat[min(len(lat) - 1, int(q * len(lat)))] / 1000.0 if lat else 0
print("%.3f %.3f %.3f" % (pc(0.50), pc(0.95), pc(0.99)))' "$@"
}

run() {  # variant workload clients
  local v=$1 w=$2 c=$3 out tx tps lat
  local pfx="$OUT/pgbench/${w}_${v}_c${c}"
  rm -f "$pfx".*
  read -r cu0 cs0 < <(cpu_us); w0=$(wal_lsn); read -r h0 r0 < <(dbstat); b0=$(host_busy); a0=$(host_total)
  # rows are updated in id order (no deadlocks); --max-tries retries any lock conflict that still occurs.
  # A pgbench error ends only this run, not the benchmark.
  out=$("${PGBENCH[@]}" -n -T "$DURATION" -c "$c" -j "$(( c < NCPU ? c : NCPU ))" -l --log-prefix="$pfx" \
        --max-tries=10 -f "$SCR/${w}_$v.sql" "$DB" 2>&1) || say "  pgbench reported errors for $w $v c=$c (see $LOG)"
  sleep 1
  read -r cu1 cs1 < <(cpu_us); w1=$(wal_lsn); read -r h1 r1 < <(dbstat); b1=$(host_busy); a1=$(host_total)
  echo "$out" >> "$LOG"
  tps=$(echo "$out" | sed -n 's/^tps = \([0-9.]*\) .*/\1/p' | tail -1)
  lat=$(echo "$out" | sed -n 's/^latency average = \([0-9.]*\) ms$/\1/p' | tail -1)
  tx=$(echo "$out" | sed -n 's/^number of transactions actually processed: \([0-9]*\).*/\1/p' | tail -1)
  [[ -n "$tx" && "$tx" -gt 0 ]] || { say "  pgbench failed: $(echo "$out" | tail -2 | tr '\n' ' ')"; return; }
  read -r p50 p95 p99 < <(percentiles "$pfx".*)
  local wb; wb=$(wal_diff "$w0" "$w1")
  local cpuu=- cpus=-
  if [[ $CPU_OK == 1 ]]; then cpuu=$(calc "1000 * ($cu1 - $cu0) / $tx"); cpus=$(calc "1000 * ($cs1 - $cs0) / $tx"); fi
  local hr; hr=$(calc "100 * ($h1 - $h0) / (($h1 - $h0) + ($r1 - $r0) + 0.000001)" 2)
  echo "$v,$w,$c,$tps,$lat,$p50,$p95,$p99,$cpuu,$cpus,$(calc "$wb / $tx" 0),$hr,$(calc "100 * ($b1 - $b0) / ($a1 - $a0)" 0)" >> "$SCALE"
  rm -f "$pfx".*
  say "  $w $v c=$c: $tps tx/s, p95 ${p95} ms"
}

STEP="scaling"; say "scaling: mixed OLTP, clients $CLIENTS_LIST"
for c in "${CLIENTS[@]}"; do
  for v in "${VARIANTS[@]}"; do run "$v" mixed "$c"; done
done
for w in lookup range update; do
  say "$w at $MAXC clients"
  for v in "${VARIANTS[@]}"; do run "$v" "$w" "$MAXC"; done
done

for v in "${VARIANTS[@]}"; do
  STEP="vacuum $v"; say "vacuum $v"
  measure "$v" vacuum "VACUUM (FREEZE) b_$v"
done

# ---------------------------------------------------------------- key provider round trip
STEP="keys"; say "key provider round trip"
printf 'SELECT elliva_tde_verify_principal_key();\n' > "$SCR/key_verify.sql"
printf 'SELECT elliva_tde_key_cache_reset();\nSELECT elliva_tde_verify_principal_key();\n' > "$SCR/key_cold.sql"
for k in verify cold; do
  out=$("${PGBENCH[@]}" -n -t 200 -c 1 -f "$SCR/key_$k.sql" "$DB" 2>&1) || true
  lat=$(echo "$out" | sed -n 's/^latency average = \([0-9.]*\) ms$/\1/p' | tail -1)
  rec heap "key_$k" latency_ms "${lat:-0}" ms
done

# ---------------------------------------------------------------- backups
if [[ -n "$BACKUP_KEY" ]]; then
  BK="$HERE/elliva-backup.sh"; CRYPT="$(command -v elliva_crypt || echo "$HERE/elliva_crypt")"
  BDIR="$OUT/backup-tmp"; mkdir -p "$BDIR"
  STEP="backups"; say "backup: plain pg_dump"
  t0=$(now); pg_dump "${PSQL_ARGS[@]}" -Fc -d "$DB" -f "$BDIR/plain.dump"; t1=$(now)
  rec plain backup_logical seconds "$(calc "$t1 - $t0")" s
  rec plain backup_logical size_mb "$(calc "$(stat -c %s "$BDIR/plain.dump") / 1048576" 1)" MB
  say "backup: elliva-backup.sh logical"
  t0=$(now)
  if "$BK" logical -d "$DB" -K "$DB" -p "${BACKUP_KEY%%:*}" -k "${BACKUP_KEY#*:}" -l benchmark -o "$BDIR/enc.ebk" >>"$LOG" 2>&1; then
    t1=$(now)
    rec heap backup_logical seconds "$(calc "$t1 - $t0")" s
    rec heap backup_logical size_mb "$(calc "$(stat -c %s "$BDIR/enc.ebk") / 1048576" 1)" MB
    say "backup: verify"
    t0=$(now); "$BK" verify -K "$DB" -i "$BDIR/enc.ebk" >>"$LOG" 2>&1; t1=$(now)
    rec heap backup_verify seconds "$(calc "$t1 - $t0")" s
    say "restore: plain pg_restore"
    q0 "DROP DATABASE IF EXISTS elliva_bench_r1" >/dev/null; q0 "CREATE DATABASE elliva_bench_r1" >/dev/null
    "${PSQL[@]}" -d elliva_bench_r1 -c "CREATE EXTENSION IF NOT EXISTS elliva_tde" -c "SELECT elliva_tde_set_principal_key('${BACKUP_KEY#*:}', '${BACKUP_KEY%%:*}')" >/dev/null
    t0=$(now); PGOPTIONS="-c elliva_tde.restore_mode=on" pg_restore "${PSQL_ARGS[@]}" -d elliva_bench_r1 "$BDIR/plain.dump" >>"$LOG" 2>&1 || true; t1=$(now)
    rec plain restore_logical seconds "$(calc "$t1 - $t0")" s
    say "restore: elliva-backup.sh restore-logical"
    q0 "DROP DATABASE IF EXISTS elliva_bench_r2" >/dev/null; q0 "CREATE DATABASE elliva_bench_r2" >/dev/null
    t0=$(now)
    "$BK" restore-logical -K "$DB" -i "$BDIR/enc.ebk" -d elliva_bench_r2 -T "${BACKUP_KEY}" >>"$LOG" 2>&1 || say "  restore reported errors (see log)"
    t1=$(now)
    rec heap restore_logical seconds "$(calc "$t1 - $t0")" s
    q0 "DROP DATABASE IF EXISTS elliva_bench_r1" >/dev/null; q0 "DROP DATABASE IF EXISTS elliva_bench_r2" >/dev/null
  else
    say "  elliva-backup.sh failed (see log)"
  fi
  STEP="elliva_crypt"; say "elliva_crypt throughput"
  K=$(openssl rand -hex 32 2>/dev/null || od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
  head -c $((512 * 1048576)) /dev/urandom > "$BDIR/raw" 2>/dev/null || dd if=/dev/urandom of="$BDIR/raw" bs=1M count=512 2>/dev/null
  t0=$(now); "$CRYPT" encrypt --key-fd 3 --header "EBK1|bench|-|-|-|-|-|-" 3<<<"$K" < "$BDIR/raw" > "$BDIR/raw.enc"; t1=$(now)
  rec heap crypt_encrypt mb_per_s "$(calc "512 / ($t1 - $t0)" 0)" MB/s
  t0=$(now); "$CRYPT" decrypt --key-fd 3 3<<<"$K" < "$BDIR/raw.enc" > /dev/null; t1=$(now)
  rec heap crypt_decrypt mb_per_s "$(calc "512 / ($t1 - $t0)" 0)" MB/s
  rm -rf "$BDIR"
fi

# ---------------------------------------------------------------- end
DONE=1
say "done: all tests ran"
[[ -n "${KEEP_DB:-}" ]] || q0 "DROP DATABASE IF EXISTS $DB" >/dev/null
