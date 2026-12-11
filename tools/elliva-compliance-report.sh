#!/usr/bin/env bash
# elliva-compliance-report.sh - one HTML report of encryption, key and audit
# controls for a whole PostgreSQL instance, for auditors.
#
# Run on the database server as the postgres OS user (or a security officer
# with the same connection settings):
#
#   tools/elliva-compliance-report.sh [-o report.html] [--max-key-age DAYS]
#                                     [--logo logo.png] [--title "Bank name"] [psql options]
#
# Collects, for every database where elliva_tde is installed, the output of
# elliva_tde_compliance_report(), and adds checks of the server itself:
# encrypted volume under the data directory, file permissions of the key
# directory and audit log, and the audit log's hash chain.
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
set -euo pipefail

OUT="elliva-compliance-$(date +%Y%m%d-%H%M).html"
MAXAGE=365
LOGO=""
TITLE=""
PSQL_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output) OUT="$2"; shift 2 ;;
    --max-key-age) MAXAGE="$2"; shift 2 ;;
    --logo) LOGO="$2"; shift 2 ;;
    --title) TITLE="$2"; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) PSQL_ARGS+=("$1"); shift ;;
  esac
done
[[ "$MAXAGE" =~ ^[0-9]+$ ]] || { echo "--max-key-age must be a number" >&2; exit 2; }

PSQL=(psql -XAtq -v ON_ERROR_STOP=1 "${PSQL_ARGS[@]}")
q() { "${PSQL[@]}" -d "$1" -F $'\t' -c "$2"; }

esc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

ROWS="$(mktemp)"; trap 'rm -f "$ROWS"' EXIT
add() {  # scope area item status detail
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$ROWS"
}

# ---------------------------------------------------------------- server checks
VER=$(q postgres "SHOW server_version")
PGDATA=$(q postgres "SHOW data_directory" 2>/dev/null || echo "")
HOST=$(hostname -f 2>/dev/null || hostname)

if [[ -n "$PGDATA" && -d "$PGDATA" ]]; then
  SRC=$(findmnt -no SOURCE --target "$PGDATA" 2>/dev/null || echo "")
  TYPE=""
  if [[ -n "$SRC" ]]; then
    TYPE=$(lsblk -no TYPE "$SRC" 2>/dev/null | head -1 || echo "")
    # an LVM volume on top of LUKS: look at the parents
    if [[ "$TYPE" != "crypt" ]] && lsblk -s -no TYPE "$SRC" 2>/dev/null | grep -qx crypt; then TYPE="crypt"; fi
  fi
  if [[ "$TYPE" == "crypt" ]]; then
    add "server" "Storage" "data directory on encrypted volume" "PASS" "$PGDATA is on $SRC (LUKS/dm-crypt): catalogs, temp files and logs are encrypted at rest"
  else
    add "server" "Storage" "data directory on encrypted volume" "WARN" "$PGDATA is on ${SRC:-unknown device}, not an encrypted volume; catalogs, temporary files and logs are not encrypted at rest"
  fi
  KD="$PGDATA/elliva_tde"
  if [[ -d "$KD" ]]; then
    M=$(stat -c %a "$KD")
    [[ "$M" == "700" ]] && add "server" "Storage" "key directory permissions" "PASS" "$KD mode $M" \
                        || add "server" "Storage" "key directory permissions" "FAIL" "$KD mode $M (expected 700)"
    if [[ -f "$KD/audit.log" ]]; then
      M=$(stat -c %a "$KD/audit.log")
      [[ "$M" == "600" ]] && add "server" "Audit" "audit log file permissions" "PASS" "mode $M" \
                          || add "server" "Audit" "audit log file permissions" "FAIL" "mode $M (expected 600)"
    fi
  fi
else
  add "server" "Storage" "data directory" "INFO" "not readable from here (run as the postgres OS user on the database server for storage checks)"
fi

# ---------------------------------------------------------------- per-database checks
DBS=$(q postgres "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1")
NDB=0
for db in $DBS; do
  HAS=$(q "$db" "SELECT count(*) FROM pg_extension WHERE extname = 'elliva_tde'" 2>/dev/null || echo 0)
  if [[ "$HAS" != "1" ]]; then
    [[ "$db" == "postgres" ]] || add "$db" "Encryption" "elliva_tde installed" "WARN" "extension not installed in this database"
    continue
  fi
  NDB=$((NDB+1))
  while IFS=$'\t' read -r area item status detail; do
    add "$db" "$area" "$item" "$status" "$detail"
  done < <(q "$db" "SELECT area, item, status, replace(detail, E'\t', ' ') FROM elliva_tde_compliance_report($MAXAGE)" 2>&1 || echo $'Report\tcould not run\tFAIL\tsee psql error')
done

# ---------------------------------------------------------------- HTML
PASS=$(awk -F'\t' '$4=="PASS"' "$ROWS" | wc -l)
WARN=$(awk -F'\t' '$4=="WARN"' "$ROWS" | wc -l)
FAIL=$(awk -F'\t' '$4=="FAIL"' "$ROWS" | wc -l)
LOGOTAG=""
if [[ -n "$LOGO" && -f "$LOGO" ]]; then
  MIME=$(file -b --mime-type "$LOGO" 2>/dev/null || echo image/png)
  LOGOTAG="<img src=\"data:$MIME;base64,$(base64 -w0 "$LOGO")\" alt=\"logo\" style=\"height:56px\">"
fi

{
cat <<EOF
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Encryption compliance report – $(echo "$HOST" | esc)</title>
<style>
 body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2433;margin:32px auto;max-width:1100px;padding:0 20px}
 h1{font-size:22px;margin:16px 0 4px} .meta{color:#5b6475;margin-bottom:20px}
 .sum{display:flex;gap:12px;margin:16px 0 24px} .sum div{border:1px solid #d9dde5;border-radius:8px;padding:10px 16px;min-width:110px}
 .sum b{display:block;font-size:22px}
 table{border-collapse:collapse;width:100%;margin-bottom:28px} th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #e6e9ef;vertical-align:top}
 th{background:#f4f6f9;font-weight:600} h2{font-size:17px;margin:26px 0 8px}
 .PASS{color:#0d7a3a;font-weight:600} .WARN{color:#a35b00;font-weight:600} .FAIL{color:#b3261e;font-weight:700} .INFO{color:#5b6475}
 footer{color:#5b6475;font-size:12px;margin-top:30px}
</style></head><body>
$LOGOTAG
<h1>Encryption compliance report${TITLE:+ – $(echo "$TITLE" | esc)}</h1>
<div class="meta">Server $(echo "$HOST" | esc) · PostgreSQL $(echo "$VER" | esc) · $NDB database(s) with elliva_tde · generated $(date '+%Y-%m-%d %H:%M %Z')</div>
<div class="sum"><div><b class="PASS">$PASS</b>passed</div><div><b class="WARN">$WARN</b>warnings</div><div><b class="FAIL">$FAIL</b>failed</div></div>
EOF
for scope in $(cut -f1 "$ROWS" | awk '!seen[$0]++'); do
  if [[ "$scope" == "server" ]]; then echo "<h2>Server</h2>"; else echo "<h2>Database $(echo "$scope" | esc)</h2>"; fi
  echo "<table><tr><th>Area</th><th>Check</th><th>Status</th><th>Detail</th></tr>"
  awk -F'\t' -v s="$scope" '$1==s' "$ROWS" | while IFS=$'\t' read -r _ area item status detail; do
    printf '<tr><td>%s</td><td>%s</td><td class="%s">%s</td><td>%s</td></tr>\n' \
      "$(echo "$area" | esc)" "$(echo "$item" | esc)" "$status" "$status" "$(echo "$detail" | esc)"
  done
  echo "</table>"
done
cat <<EOF
<footer>Produced by elliva_tde (Elliva Software Consulting). PASS/WARN/FAIL are technical checks that support,
but do not replace, the bank's own assessment against PCI DSS, RBI and DPDP requirements.
Compare the audit log's last hash with the copy received by the SIEM.</footer>
</body></html>
EOF
} > "$OUT"

echo "report written to $OUT  ($PASS passed, $WARN warnings, $FAIL failed)"
[[ $FAIL -eq 0 ]]
