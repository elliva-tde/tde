#!/usr/bin/env bash
# elliva-backup.sh - encrypted logical and physical backups for elliva_tde.
#
# Every backup gets its own random AES-256 key. The key is wrapped by a master
# key from an elliva_tde key provider (key file, Vault, HSM, AWS KMS, Azure Key
# Vault), the wrapped copy travels in the backup file's header and is recorded in
# the key inventory (SELECT * FROM elliva_tde_backups). Restoring needs the
# backup file plus access to the master key through a server running elliva_tde.
#
#   elliva-backup.sh logical  -d DB [-o FILE] [options] [-- pg_dump options]
#   elliva-backup.sh physical [-o FILE] [options] [-- pg_basebackup options]
#   elliva-backup.sh restore-logical  -i FILE -d TARGET_DB [-T PROVIDER:KEY] [-- pg_restore options]
#   elliva-backup.sh restore-physical -i FILE -D NEW_DATA_DIR
#   elliva-backup.sh verify  -i FILE
#   elliva-backup.sh header  -i FILE
#   elliva-backup.sh list
#
# Options:
#   -p PROVIDER   key provider holding the master key   (ELLIVA_BACKUP_PROVIDER)
#   -k KEY        master key name in that provider       (ELLIVA_BACKUP_KEY)
#   -K DB         database used to call the key functions (ELLIVA_BACKUP_KEYDB, default postgres)
#   -l LABEL      free text stored with the backup (ticket, retention class, ...)
#   -o FILE       output file (default: $ELLIVA_BACKUP_DIR/<kind>-<db>-<time>.ebk)
#   -T P:K        restore-logical: principal key for the target database (key K of
#                 provider P), set before loading if the target has none yet. A logical
#                 dump holds decrypted values; they are encrypted again on load with the
#                 target database's own keys.
# Connection: the usual libpq settings (PGHOST, PGPORT, PGUSER, ~/.pgpass).
# Defaults may be set in /etc/elliva/backup.env (ELLIVA_BACKUP_ENV to override).
#
# The user needs superuser, or membership in elliva_tde_backup_operator (plus
# the REPLICATION attribute for physical backups and read access for pg_dump).
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.

set -uo pipefail
PROG=elliva-backup
die() { echo "$PROG: $*" >&2; exit 1; }
note() { echo "$PROG: $*" >&2; }

ENV_FILE="${ELLIVA_BACKUP_ENV:-/etc/elliva/backup.env}"
if [ -r "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi

BINDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
find_bin() { if [ -x "$BINDIR/$1" ]; then echo "$BINDIR/$1"; else command -v "$1" || echo "$1"; fi; }
PSQL=$(find_bin psql); PG_DUMP=$(find_bin pg_dump); PG_RESTORE=$(find_bin pg_restore)
PG_BASEBACKUP=$(find_bin pg_basebackup); CRYPT=$(find_bin elliva_crypt)

cmd="${1:-}"; shift || true
PROVIDER="${ELLIVA_BACKUP_PROVIDER:-}"; KEY="${ELLIVA_BACKUP_KEY:-}"; KEYDB="${ELLIVA_BACKUP_KEYDB:-postgres}"
LABEL=""; OUT=""; IN=""; DB=""; DATADIR=""; TARGET_KEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    -p) PROVIDER="$2"; shift 2 ;;
    -k) KEY="$2"; shift 2 ;;
    -K) KEYDB="$2"; shift 2 ;;
    -l) LABEL="$2"; shift 2 ;;
    -o) OUT="$2"; shift 2 ;;
    -i) IN="$2"; shift 2 ;;
    -d) DB="$2"; shift 2 ;;
    -D) DATADIR="$2"; shift 2 ;;
    -T) TARGET_KEY="$2"; shift 2 ;;
    --) shift; break ;;
    *) die "unknown option $1 (see the top of $0)" ;;
  esac
done
EXTRA=("$@")

[ -x "$CRYPT" ] || command -v "$CRYPT" >/dev/null || die "elliva_crypt not found (make install puts it next to psql)"

# run SQL with psql variables; prints tab-separated rows
sql() {
  local db="$1"; shift
  "$PSQL" -X -q -A -t -F $'\t' -v ON_ERROR_STOP=1 -d "$db" "$@"
}

new_key() {   # kind label -> sets BACKUP_ID DATA_KEY HEADER
  [ -n "$PROVIDER" ] && [ -n "$KEY" ] || die "set the master key: -p PROVIDER -k KEY (or ELLIVA_BACKUP_PROVIDER/KEY)"
  local row
  row=$(sql "$KEYDB" -v kind="$1" -v label="$2" -v prov="$PROVIDER" -v key="$KEY" <<'SQL'
SELECT backup_id, data_key, header FROM elliva_tde_backup_key_create(:'kind', :'label', :'prov', :'key');
SQL
) || die "could not create a backup key (see the error above)"
  IFS=$'\t' read -r BACKUP_ID DATA_KEY HEADER <<<"$row"
  [[ "$DATA_KEY" =~ ^[0-9a-f]{64}$ ]] || die "unexpected reply from elliva_tde_backup_key_create"
}

open_key() {  # file -> sets DATA_KEY HEADER
  HEADER=$("$CRYPT" header < "$1") || die "$1 is not an elliva_tde encrypted backup"
  DATA_KEY=$(sql "$KEYDB" -v hdr="$HEADER" <<'SQL'
SELECT elliva_tde_backup_key_open(:'hdr');
SQL
) || die "could not open the backup key (see the error above)"
  [[ "$DATA_KEY" =~ ^[0-9a-f]{64}$ ]] || die "unexpected reply from elliva_tde_backup_key_open"
}

finish() {    # status bytes
  sql "$KEYDB" -v id="$BACKUP_ID" -v st="$1" -v by="$2" >/dev/null <<'SQL' || note "could not record the backup status"
SELECT elliva_tde_backup_key_finish(:'id', :'st', nullif(:'by', '')::bigint);
SQL
}

default_out() {
  local dir="${ELLIVA_BACKUP_DIR:-.}"
  echo "$dir/$1-$2-$(date -u +%Y%m%dT%H%M%SZ).ebk"
}

run_backup() {  # kind dbname-for-file producer...
  local kind="$1" name="$2"; shift 2
  [ -n "$OUT" ] || OUT=$(default_out "$kind" "$name")
  [ -e "$OUT" ] && die "$OUT already exists"
  new_key "$kind" "$LABEL"
  note "backup $BACKUP_ID -> $OUT (master key $KEY in provider $PROVIDER)"
  local t0 t1 rc
  t0=$(date +%s.%N)
  umask 077
  "$@" | "$CRYPT" encrypt --key-fd 3 --header "$HEADER" 3< <(printf '%s\n' "$DATA_KEY") > "$OUT"
  rc=("${PIPESTATUS[@]}")
  DATA_KEY=""
  t1=$(date +%s.%N)
  if [ "${rc[0]}" -ne 0 ] || [ "${rc[1]}" -ne 0 ]; then
    finish failed ""
    rm -f "$OUT"
    die "backup failed (producer exit ${rc[0]}, elliva_crypt exit ${rc[1]}); $BACKUP_ID marked failed"
  fi
  local bytes; bytes=$(stat -c %s "$OUT")
  finish completed "$bytes"
  sha256sum "$OUT" | sed "s#  .*#  $(basename "$OUT")#" > "$OUT.sha256"
  awk -v b="$bytes" -v t0="$t0" -v t1="$t1" -v id="$BACKUP_ID" -v f="$OUT" \
    'BEGIN { s = t1 - t0; printf "%s: completed %s: %s, %.1f MB in %.1f s (%.1f MB/s)\n", "elliva-backup", id, f, b/1048576, s, (s>0? b/1048576/s : 0) }' >&2
  echo "$BACKUP_ID"
}

case "$cmd" in
  logical)
    [ -n "$DB" ] || die "logical backup needs -d DATABASE"
    run_backup logical "$DB" "$PG_DUMP" -Fc -d "$DB" "${EXTRA[@]}"
    ;;
  physical)
    run_backup physical "cluster" "$PG_BASEBACKUP" -D - -Ft -X fetch --checkpoint=fast "${EXTRA[@]}"
    ;;
  restore-logical)
    [ -n "$IN" ] && [ -n "$DB" ] || die "restore-logical needs -i FILE -d TARGET_DB"
    open_key "$IN"
    # the target database needs elliva_tde and a principal key before encrypted columns load
    sql "$DB" -c "CREATE EXTENSION IF NOT EXISTS elliva_tde" >/dev/null 2>&1 || true
    tk=$(sql "$DB" -c "SELECT key_name FROM elliva_tde_principal_key_info()" 2>/dev/null) || tk=""
    if [ -z "$tk" ]; then
      [ -n "$TARGET_KEY" ] || { DATA_KEY=""; die "database $DB has no principal key; pass -T PROVIDER:KEY (or set it with elliva_tde_set_principal_key first)"; }
      sql "$DB" -v k="${TARGET_KEY#*:}" -v p="${TARGET_KEY%%:*}" >/dev/null <<'SQL' || { DATA_KEY=""; die "could not set the principal key of $DB"; }
SELECT elliva_tde_set_principal_key(:'k', :'p');
SQL
      note "principal key of $DB set to $TARGET_KEY"
    fi
    note "restoring $(cut -d'|' -f2 <<<"$HEADER") into database $DB"
    "$CRYPT" decrypt --key-fd 3 3< <(printf '%s\n' "$DATA_KEY") < "$IN" \
      | PGOPTIONS="${PGOPTIONS:-} -c elliva_tde.restore_mode=on" "$PG_RESTORE" -d "$DB" "${EXTRA[@]}"
    rc=("${PIPESTATUS[@]}"); DATA_KEY=""
    [ "${rc[0]}" -eq 0 ] || die "decryption failed: the backup was modified or is incomplete (nothing after the bad chunk was restored)"
    [ "${rc[1]}" -eq 0 ] || die "pg_restore reported errors (exit ${rc[1]})"
    note "restore completed"
    ;;
  restore-physical)
    [ -n "$IN" ] && [ -n "$DATADIR" ] || die "restore-physical needs -i FILE -D NEW_DATA_DIR"
    if [ -d "$DATADIR" ] && [ -n "$(ls -A "$DATADIR" 2>/dev/null)" ]; then die "$DATADIR is not empty"; fi
    open_key "$IN"
    # check the whole file first, so a damaged backup never leaves a half-written data directory
    "$CRYPT" verify --key-fd 3 3< <(printf '%s\n' "$DATA_KEY") < "$IN" || { DATA_KEY=""; die "verification failed; nothing restored"; }
    mkdir -p "$DATADIR" && chmod 700 "$DATADIR" || die "cannot create $DATADIR"
    "$CRYPT" decrypt --key-fd 3 3< <(printf '%s\n' "$DATA_KEY") < "$IN" | tar -x -C "$DATADIR"
    rc=("${PIPESTATUS[@]}"); DATA_KEY=""
    [ "${rc[0]}" -eq 0 ] && [ "${rc[1]}" -eq 0 ] || die "restore failed (elliva_crypt ${rc[0]}, tar ${rc[1]})"
    note "data directory restored to $DATADIR"
    note "next: check $DATADIR/postgresql.conf (port, paths), make sure this host can reach the key providers"
    note "      listed by elliva_tde_list_global_key_providers(), then start: pg_ctl -D $DATADIR start"
    ;;
  verify)
    [ -n "$IN" ] || die "verify needs -i FILE"
    open_key "$IN"
    "$CRYPT" verify --key-fd 3 3< <(printf '%s\n' "$DATA_KEY") < "$IN"; rc=$?; DATA_KEY=""
    if [ -r "$IN.sha256" ]; then (cd "$(dirname "$IN")" && sha256sum --quiet -c "$(basename "$IN").sha256") && note "checksum file matches"; fi
    [ $rc -eq 0 ] && note "backup $(cut -d'|' -f2 <<<"$HEADER") is intact and its key opens" || die "verification failed"
    ;;
  header)
    [ -n "$IN" ] || die "header needs -i FILE"
    "$CRYPT" header < "$IN" | awk -F'|' '{ printf "format     %s\nbackup id  %s\nprovider   %s\nmaster key %s\nfingerprint %s\n", $1, $2, $3, $4, $5 }'
    ;;
  list)
    "$PSQL" -X -d "$KEYDB" -c "SELECT backup_id, created_at, kind, label, database, provider_name, key_name, status, size FROM elliva_tde_backups ORDER BY created_at"
    ;;
  *)
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
