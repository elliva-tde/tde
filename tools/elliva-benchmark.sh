#!/usr/bin/env bash
# elliva-benchmark.sh - measure what encryption costs on this server.
#
# Compares three copies of the same banking-style table:
#   plain : ordinary PostgreSQL table (no encryption)
#   cols  : ordinary table with sensitive columns as enc_* types
#   heap  : elliva_heap table (every column encrypted, elliva_btree index)
# and records, for each test, time, throughput, database CPU time, I/O and
# memory. Results go to a CSV file and an HTML report.
#
# Run on the database server as the postgres OS user (CPU and memory are read
# from /proc and the data directory):
#
#   tools/elliva-benchmark.sh --provider <key provider> [--rows 1000000]
#       [--clients N] [--duration 60] [--restart-cmd "sudo systemctl restart postgresql-18"]
#       [--out DIR] [--logo logo.jpg] [--title "Customer"] [psql connection options]
#
# --provider    key provider for the benchmark database's principal key (not
#               needed if elliva_tde.default_key_provider is set)
# --restart-cmd command that restarts PostgreSQL; enables the cold-read test
#               (empty shared buffers; OS cache dropped too when run as root)
# The benchmark database (elliva_bench) is dropped and recreated. Run it on a
# test server or out of hours: the mixed test loads the CPU fully.
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
set -euo pipefail

ROWS=1000000
CLIENTS=$(nproc 2>/dev/null || echo 2)
DURATION=60
PROVIDER=""
RESTART_CMD=""
OUT="elliva-bench-$(date +%Y%m%d-%H%M)"
LOGO=""
TITLE=""
DB=elliva_bench
PSQL_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rows) ROWS="$2"; shift 2 ;;
    --clients) CLIENTS="$2"; shift 2 ;;
    --duration) DURATION="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --restart-cmd) RESTART_CMD="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --logo) LOGO="$2"; shift 2 ;;
    --title) TITLE="$2"; shift 2 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) PSQL_ARGS+=("$1"); shift ;;
  esac
done
for v in ROWS CLIENTS DURATION; do [[ "${!v}" =~ ^[0-9]+$ ]] || { echo "--${v,,} must be a number" >&2; exit 2; }; done

mkdir -p "$OUT"
CSV="$OUT/results.csv"
LOG="$OUT/benchmark.log"
: > "$LOG"
PSQL=(psql -XAtq -v ON_ERROR_STOP=1 "${PSQL_ARGS[@]}")
PGBENCH=(pgbench "${PSQL_ARGS[@]}")
q()  { "${PSQL[@]}" -d "$DB" -c "$1"; }
q0() { "${PSQL[@]}" -d postgres -c "$1"; }
say() { echo "$(date +%H:%M:%S) $*" | tee -a "$LOG"; }

HZ=$(getconf CLK_TCK)
PGDATA_DIR=$(q0 "SHOW data_directory")
postmaster_pid() { head -1 "$PGDATA_DIR/postmaster.pid" 2>/dev/null || echo ""; }
# CPU time of finished database sessions: the postmaster collects its children's CPU
child_cpu() {
  local p; p=$(postmaster_pid)
  [[ -n "$p" && -r /proc/$p/stat ]] || { echo -1; return; }
  awk -v hz="$HZ" '{ sub(/^.*\) /, ""); print ($14 + $15) / hz }' "/proc/$p/stat"
}
now() { date +%s.%N; }
calc() { awk "BEGIN { printf \"%.${2:-3}f\", $1 }"; }

echo "variant,test,metric,value,unit" > "$CSV"
rec() { echo "$1,$2,$3,$4,$5" >> "$CSV"; }

# ---------------------------------------------------------------- environment
say "elliva_tde benchmark: $ROWS rows, $CLIENTS clients, ${DURATION}s per throughput test"
VER=$(q0 "SELECT version()")
CPU_MODEL=$(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2- | sed 's/^ //' || echo unknown)
AESNI=$(grep -qw aes /proc/cpuinfo && echo yes || echo no)
MEM_GB=$(awk '/MemTotal/ {printf "%.1f", $2/1048576}' /proc/meminfo)
SB=$(q0 "SHOW shared_buffers")
[[ "$(child_cpu)" == "-1" ]] && say "note: cannot read the postmaster's CPU counters (run as postgres on the database server); CPU columns will be empty"

# ---------------------------------------------------------------- setup
say "creating database $DB"
q0 "DROP DATABASE IF EXISTS $DB" >/dev/null
q0 "CREATE DATABASE $DB" >/dev/null
q "CREATE EXTENSION IF NOT EXISTS elliva_tde" >/dev/null   # template1 may already carry it
HASKEY=$(q "SELECT key_name IS NOT NULL FROM elliva_tde_principal_key_info()")
if [[ "$HASKEY" != "t" ]]; then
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
declare -A LABEL=([plain]="Not encrypted" [cols]="Encrypted columns (enc_*)" [heap]="Encrypted table (elliva_heap)")
declare -A BAL=([plain]="balance" [cols]="balance::numeric" [heap]="balance")

# ---------------------------------------------------------------- T1 load
for v in "${VARIANTS[@]}"; do
  say "T1 load $v"
  c0=$(child_cpu); t0=$(now)
  q "INSERT INTO b_$v SELECT g, 'Customer ' || g, '4111' || lpad(g::text, 12, '0'),
       round(((g::bigint * 7919) % 1000000) / 3.0, 2), 'BR' || (g % 500), date '2015-01-01' + (g % 3650),
       md5(g::text) FROM generate_series(1, $ROWS) g" >/dev/null
  t1=$(now); sleep 0.5; c1=$(child_cpu)
  el=$(calc "$t1 - $t0")
  rec "$v" load seconds "$el" s
  rec "$v" load rows_per_s "$(calc "$ROWS / $el" 0)" rows/s
  [[ "$c0" != "-1" ]] && rec "$v" load cpu_seconds "$(calc "$c1 - $c0" 2)" s
  q "VACUUM ANALYZE b_$v" >/dev/null 2>&1 || q "VACUUM b_$v" >/dev/null
done
q "CHECKPOINT" >/dev/null

# ---------------------------------------------------------------- T2 size
for v in "${VARIANTS[@]}"; do
  read -r tbl idx tot < <(q "SELECT pg_table_size('b_$v'), pg_indexes_size('b_$v'), pg_total_relation_size('b_$v')" | tr '|' ' ')
  rec "$v" size table_mb "$(calc "$tbl / 1048576" 1)" MB
  rec "$v" size index_mb "$(calc "$idx / 1048576" 1)" MB
  rec "$v" size total_mb "$(calc "$tot / 1048576" 1)" MB
done

# ---------------------------------------------------------------- single-session scans
# EXPLAIN ANALYZE runs the full scan (every row read and decrypted) without
# sending rows to the client, so the time is the server's own work.
scan() {  # variant test
  local v=$1 t=$2 out c0 c1 ms hit read mem anon
  c0=$(child_cpu)
  out=$("${PSQL[@]}" -d "$DB" <<SQL
SELECT pg_backend_pid() AS bpid \gset
\setenv BPID :bpid
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) SELECT count(*), sum(${BAL[$v]}), max(customer::text) FROM b_$v;
SELECT 'MEMCTX', sum(total_bytes) FROM pg_backend_memory_contexts;
\! awk '/^(RssAnon|VmHWM):/ {print "PROC", \$1, \$2}' /proc/\$BPID/status
SQL
)
  sleep 0.5; c1=$(child_cpu)
  echo "$out" >> "$LOG"
  ms=$(echo "$out" | sed -n 's/^Execution Time: \([0-9.]*\) ms$/\1/p' | tail -1)
  hit=$(echo "$out" | grep -m1 -o 'shared[^)]*' | grep -o 'hit=[0-9]*' | cut -d= -f2 || true)
  read=$(echo "$out" | grep -m1 -o 'shared[^)]*' | grep -o 'read=[0-9]*' | cut -d= -f2 || true)
  mem=$(echo "$out" | awk -F'|' '$1=="MEMCTX" {print $2}')
  anon=$(echo "$out" | awk '$1=="PROC" && $2=="RssAnon:" {print $3}')
  rec "$v" "$t" seconds "$(calc "${ms:-0} / 1000")" s
  rec "$v" "$t" rows_per_s "$(calc "$ROWS / (${ms:-1} / 1000)" 0)" rows/s
  [[ "$c0" != "-1" ]] && rec "$v" "$t" cpu_seconds "$(calc "$c1 - $c0" 2)" s
  rec "$v" "$t" pages_from_cache "${hit:-0}" pages
  rec "$v" "$t" pages_from_disk "${read:-0}" pages
  rec "$v" "$t" mb_read "$(calc "(${hit:-0} + ${read:-0}) * 8 / 1024" 1)" MB
  [[ -n "$mem" ]] && rec "$v" "$t" backend_memory_mb "$(calc "$mem / 1048576" 1)" MB
  [[ -n "$anon" ]] && rec "$v" "$t" backend_private_rss_mb "$(calc "$anon / 1024" 1)" MB
}

for v in "${VARIANTS[@]}"; do
  q "SELECT count(*) FROM b_$v" >/dev/null           # warm the cache
  say "T5 warm scan $v"
  scan "$v" scan_warm
done

if [[ -n "$RESTART_CMD" ]]; then
  for v in "${VARIANTS[@]}"; do
    say "T6 cold scan $v (restart)"
    bash -c "$RESTART_CMD" >> "$LOG" 2>&1
    if [[ $EUID -eq 0 ]]; then sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; fi
    for _ in $(seq 1 30); do q0 "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
    scan "$v" scan_cold
  done
else
  say "T6 cold scan skipped (no --restart-cmd)"
fi

# ---------------------------------------------------------------- throughput tests (pgbench)
SCR="$OUT/scripts"; mkdir -p "$SCR"
for v in "${VARIANTS[@]}"; do
  cat > "$SCR/lookup_$v.sql" <<EOF
\set id random(1, $ROWS)
SELECT * FROM b_$v WHERE id = :id;
EOF
  cat > "$SCR/range_$v.sql" <<EOF
\set id random(1, $((ROWS > 1000 ? ROWS - 1000 : 1)))
SELECT count(*), sum(${BAL[$v]}) FROM b_$v WHERE id BETWEEN :id AND :id + 999;
EOF
  cat > "$SCR/update_$v.sql" <<EOF
\set id random(1, $ROWS)
UPDATE b_$v SET balance = ${BAL[$v]} + 1, note = md5(random()::text) WHERE id = :id;
EOF
  cat > "$SCR/mixed_$v.sql" <<EOF
\set a random(1, $ROWS)
\set b random(1, $ROWS)
\set c random(1, $ROWS)
\set d random(1, $ROWS)
BEGIN;
SELECT * FROM b_$v WHERE id = :a;
SELECT * FROM b_$v WHERE id = :b;
SELECT * FROM b_$v WHERE id = :c;
UPDATE b_$v SET balance = ${BAL[$v]} - 10 WHERE id = :a;
UPDATE b_$v SET balance = ${BAL[$v]} + 10 WHERE id = :d;
COMMIT;
EOF
done

host_busy() { awk '/^cpu / {print $2+$3+$4+$7+$8+$9}' /proc/stat; }
host_total() { awk '/^cpu / {s=0; for (i=2;i<=NF;i++) s+=$i; print s}' /proc/stat; }

bench() {  # variant test
  local v=$1 t=$2 out c0 c1 b0 b1 a0 a1 tps lat tx
  c0=$(child_cpu); b0=$(host_busy); a0=$(host_total)
  out=$("${PGBENCH[@]}" -n -r -T "$DURATION" -c "$CLIENTS" -j "$CLIENTS" -f "$SCR/${t}_$v.sql" "$DB" 2>&1)
  sleep 1; c1=$(child_cpu); b1=$(host_busy); a1=$(host_total)
  echo "$out" >> "$LOG"
  tps=$(echo "$out" | sed -n 's/^tps = \([0-9.]*\) .*/\1/p' | tail -1)
  lat=$(echo "$out" | sed -n 's/^latency average = \([0-9.]*\) ms$/\1/p' | tail -1)
  tx=$(echo "$out" | sed -n 's/^number of transactions actually processed: \([0-9]*\).*/\1/p' | tail -1)
  rec "$v" "$t" tps "${tps:-0}" tx/s
  rec "$v" "$t" latency_ms "${lat:-0}" ms
  rec "$v" "$t" host_cpu_pct "$(calc "100 * ($b1 - $b0) / ($a1 - $a0)" 0)" %
  if [[ "$c0" != "-1" && -n "$tx" && "$tx" -gt 0 ]]; then
    rec "$v" "$t" cpu_ms_per_tx "$(calc "1000 * ($c1 - $c0) / $tx")" ms
  fi
}

for t in lookup range update mixed; do
  for v in "${VARIANTS[@]}"; do
    say "T-$t $v (${DURATION}s, $CLIENTS clients)"
    bench "$v" "$t"
  done
done

# key cache and per-backend caches
KC=$(q "SELECT count(*) FROM elliva_tde_key_cache_info()" 2>/dev/null || echo "?")

# ---------------------------------------------------------------- HTML report
val() { awk -F, -v v="$1" -v t="$2" -v m="$3" '$1==v && $2==t && $3==m {print $4}' "$CSV"; }
ratio() {  # how many times the plain value (higher-is-better metrics invert)
  local p e; p=$(val plain "$2" "$3"); e=$(val "$1" "$2" "$3")
  [[ -z "$p" || -z "$e" ]] && { echo "–"; return; }
  if [[ "$4" == "lower" ]]; then calc "($e) / ($p == 0 ? 1 : $p)" 1; else calc "($p) / ($e == 0 ? 1 : $e)" 1; fi
}
row() {  # label test metric unit better
  local h="<tr><td>$1</td>"
  for v in "${VARIANTS[@]}"; do h+="<td>$(val "$v" "$2" "$3")</td>"; done
  h+="<td>$(ratio cols "$2" "$3" "$5")×</td><td>$(ratio heap "$2" "$3" "$5")×</td><td>$4</td></tr>"
  echo "$h"
}
LOGOTAG=""
if [[ -n "$LOGO" && -f "$LOGO" ]]; then
  LOGOTAG="<img src=\"data:$(file -b --mime-type "$LOGO" 2>/dev/null || echo image/jpeg);base64,$(base64 -w0 "$LOGO")\" alt=\"logo\" style=\"height:56px\">"
fi
{
cat <<EOF
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>elliva_tde performance test</title>
<style>
 body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2433;margin:32px auto;max-width:1100px;padding:0 20px}
 h1{font-size:22px;margin:16px 0 4px} h2{font-size:17px;margin:26px 0 8px} .meta{color:#5b6475}
 table{border-collapse:collapse;width:100%;margin-bottom:22px} th,td{text-align:left;padding:6px 9px;border-bottom:1px solid #e6e9ef}
 th{background:#f4f6f9} td:nth-child(n+2){font-variant-numeric:tabular-nums}
 footer{color:#5b6475;font-size:12px;margin-top:24px}
</style></head><body>
$LOGOTAG
<h1>elliva_tde performance and resource test${TITLE:+ – $TITLE}</h1>
<div class="meta">$(echo "$VER" | cut -c1-80) · CPU: $CPU_MODEL ($(nproc) cores, AES-NI: $AESNI) · RAM ${MEM_GB} GB · shared_buffers $SB ·
$ROWS rows · $CLIENTS clients · ${DURATION}s per throughput test · $(date '+%Y-%m-%d %H:%M %Z')</div>
<h2>Results</h2>
<table><tr><th>Test</th><th>${LABEL[plain]}</th><th>${LABEL[cols]}</th><th>${LABEL[heap]}</th><th>enc_* cost</th><th>elliva_heap cost</th><th>Unit</th></tr>
$(row "T1 Bulk load: time" load seconds s lower)
$(row "T1 Bulk load: database CPU" load cpu_seconds "CPU s" lower)
$(row "T2 Disk space (table + indexes)" size total_mb MB lower)
$(row "T5 Full scan, data in memory: time" scan_warm seconds s lower)
$(row "T5 Full scan: database CPU" scan_warm cpu_seconds "CPU s" lower)
$(row "T5 Full scan: data read" scan_warm mb_read MB lower)
$(row "T5 Full scan: backend private memory" scan_warm backend_private_rss_mb MB lower)
$(row "T6 Full scan from disk: time" scan_cold seconds s lower)
$(row "T3 Look up one record by id" lookup tps "tx/s" higher)
$(row "T3 Look up: latency" lookup latency_ms ms lower)
$(row "T3 Look up: CPU per lookup" lookup cpu_ms_per_tx ms lower)
$(row "T4 Range of 1000 records" range tps "tx/s" higher)
$(row "T4 Range: CPU per query" range cpu_ms_per_tx ms lower)
$(row "T7 Update one record" update tps "tx/s" higher)
$(row "T7 Update: CPU per update" update cpu_ms_per_tx ms lower)
$(row "T8 Mixed OLTP (3 reads + 2 updates)" mixed tps "tx/s" higher)
$(row "T8 Mixed: latency" mixed latency_ms ms lower)
$(row "T8 Mixed: CPU per transaction" mixed cpu_ms_per_tx ms lower)
$(row "T8 Mixed: host CPU busy" mixed host_cpu_pct % lower)
</table>
<p>"Cost" columns: how many times the unencrypted figure (time, CPU, space: higher means more expensive; throughput: higher means slower).
CPU is the database sessions' own CPU time. Private memory is the backend's own memory after the scan; shared buffers are counted separately by PostgreSQL.
Entries in the shared key cache: $KC.</p>
<footer>Produced with tools/elliva-benchmark.sh (elliva_tde, Elliva Software Consulting). Raw figures: results.csv; full output: benchmark.log.</footer>
</body></html>
EOF
} > "$OUT/report.html"

say "done: $OUT/report.html, $CSV"
[[ -n "${KEEP_DB:-}" ]] || q0 "DROP DATABASE IF EXISTS $DB" >/dev/null
