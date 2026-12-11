#!/bin/bash
# elliva-encrypt-instance.sh - turn on elliva_tde for a whole PostgreSQL instance
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
#
# Run as the postgres OS user after adding to postgresql.conf and restarting:
#
#   shared_preload_libraries        = 'elliva_tde'
#   elliva_tde.encrypt_all_tables   = on
#   elliva_tde.default_key_provider = '<provider name>'
#   elliva_tde.default_key_name     = 'pg-%d'          # %d = database name
#
# What it does, in every database that accepts connections (template1 included,
# so that new databases are created with the extension):
#   1. CREATE EXTENSION elliva_tde (or ALTER EXTENSION ... UPDATE)
#   2. adds the key provider once, if --provider-file / --provider-command is given
#   3. converts every existing table to elliva_heap (elliva_tde_encrypt_database())
#   4. lists what is still unencrypted
#
# Usage:
#   elliva-encrypt-instance.sh [psql connection options]
#        [--provider-file NAME PATH | --provider-command NAME 'COMMAND']
#        [--only-extension]          # steps 1-2 only, no table conversion
#        [--dry-run]                 # show the conversion plan, change nothing
#        [--parallel N]              # convert N tables at a time (default 1)
#        [--online]                  # large tables with a primary key: online
#                                    # conversion (readable and writable throughout)
#        [--small-mb M]              # tables below M MB are rewritten directly (default 1024)
#
# Table conversion rewrites each table under an ACCESS EXCLUSIVE lock: run it in
# a maintenance window. Tables are converted smallest first; a table that cannot
# be converted (for example one with a GIN index) is reported and skipped.

set -euo pipefail

PSQL_OPTS=()
PROV_KIND=""
PROV_NAME=""
PROV_ARG=""
ONLY_EXT=0
DRY=0
PAR=1
ONLINE=0
SMALL=1024

while [[ $# -gt 0 ]]; do
	case "$1" in
		--provider-file)    PROV_KIND=file;    PROV_NAME="$2"; PROV_ARG="$3"; shift 3 ;;
		--provider-command) PROV_KIND=command; PROV_NAME="$2"; PROV_ARG="$3"; shift 3 ;;
		--only-extension)   ONLY_EXT=1; shift ;;
		--dry-run)          DRY=1; shift ;;
		--parallel)         PAR="$2"; shift 2 ;;
		--online)           ONLINE=1; shift ;;
		--small-mb)         SMALL="$2"; shift 2 ;;
		--worker)           shift; [[ $# -eq 3 ]] || { echo "usage: --worker DB METHOD TABLE"; exit 2; }; WORKER=("$@"); break ;;
		-h|-p|-U)           PSQL_OPTS+=("$1" "$2"); shift 2 ;;
		*)                  PSQL_OPTS+=("$1"); shift ;;
	esac
done

PSQL=(psql -X -v ON_ERROR_STOP=1 "${PSQL_OPTS[@]}")
q() { "${PSQL[@]}" -Atq -d "$1" -c "$2"; }
# schema the extension lives in (a database may have its own search_path), quoted
xs() { q "$1" "SELECT quote_ident(n.nspname) FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'elliva_tde'"; }

# --worker DB METHOD TABLE: convert one table (used for parallel runs)
if [[ -n "${WORKER+x}" ]]; then
	db="${WORKER[0]}"; method="${WORKER[1]}"; tbl="${WORKER[2]}"
	S=$(xs "$db")
	start=$(date +%s)
	for try in 1 2 3 4 5; do
		if [[ "$method" == online ]]; then
			out=$(echo "CALL $S.elliva_tde_encrypt_table_online(:'t');" |
				"${PSQL[@]}" -Atq -d "$db" -v t="$tbl" -f - 2>&1) && rc=0 || rc=$?
		else
			out=$(printf "SET lock_timeout = '10s';\nSELECT $S.elliva_tde_heap_encrypt_table(:'t');\n" |
				"${PSQL[@]}" -Atq -d "$db" -v t="$tbl" -f - 2>&1) && rc=0 || rc=$?
		fi
		[[ $rc == 0 ]] && { echo "   $db.$tbl: encrypted ($method, $(( $(date +%s) - start ))s)"; exit 0; }
		[[ "$out" == *"lock timeout"* || "$out" == *"could not lock"* ]] || break
		sleep $((try * 5))
	done
	echo "   $db.$tbl: FAILED ($method): $(echo "$out" | grep -m1 ERROR)"
	exit 0
fi

echo "== checking the server"
SPL=$(q postgres "SHOW shared_preload_libraries")
[[ "$SPL" == *elliva_tde* ]] || { echo "ERROR: elliva_tde is not in shared_preload_libraries (restart after adding it)"; exit 1; }
EALL=$(q postgres "SELECT current_setting('elliva_tde.encrypt_all_tables', true)")
DKP=$(q postgres "SELECT current_setting('elliva_tde.default_key_provider', true)")
DKN=$(q postgres "SELECT current_setting('elliva_tde.default_key_name', true)")
echo "   elliva_tde.encrypt_all_tables   = ${EALL:-off}"
echo "   elliva_tde.default_key_provider = ${DKP:-<not set>}"
echo "   elliva_tde.default_key_name     = ${DKN:-<not set>}"
[[ "$EALL" == "on" ]] || echo "   WARNING: new tables will not be encrypted automatically (encrypt_all_tables is off)"
[[ -n "$DKP" && -n "$DKN" ]] || echo "   WARNING: databases without a principal key need elliva_tde_set_principal_key() first"

DBS=$(q postgres "SELECT datname FROM pg_database WHERE datallowconn ORDER BY datname = 'template1' DESC, datname")

echo "== extension"
for db in $DBS; do
	if [[ $(q "$db" "SELECT count(*) FROM pg_extension WHERE extname = 'elliva_tde'") == 0 ]]; then
		q "$db" "CREATE EXTENSION elliva_tde" && echo "   $db: created in schema $(xs "$db")" || echo "   $db: FAILED to create the extension"
	else
		q "$db" "ALTER EXTENSION elliva_tde UPDATE" 2>/dev/null || true; echo "   $db: $(q "$db" "SELECT extversion FROM pg_extension WHERE extname = 'elliva_tde'")"
	fi
done

if [[ -n "$PROV_KIND" ]]; then
	echo "== key provider $PROV_NAME"
	if [[ $(q postgres "SELECT count(*) FROM elliva_tde_list_global_key_providers() WHERE provider_name = '$PROV_NAME'") == 0 ]]; then
		if [[ "$PROV_KIND" == file ]]; then
			q postgres "SELECT elliva_tde_add_global_key_provider_file('$PROV_NAME', '$PROV_ARG')" >/dev/null
		else
			echo "SELECT elliva_tde_add_global_key_provider_command(:'name', :'cmd');" |
				"${PSQL[@]}" -Atq -d postgres -v name="$PROV_NAME" -v cmd="$PROV_ARG" -f - >/dev/null
		fi
		echo "   added"
	else
		echo "   already exists"
	fi
fi

[[ $ONLY_EXT == 1 ]] && { echo "== done (extension only)"; exit 0; }

FAILED_DBS=()
for db in $DBS; do
	[[ "$db" == template1 ]] && continue
	echo "== $db"
	S=$(xs "$db" 2>/dev/null || true)
	if [[ -z "$S" ]]; then
		echo "   SKIPPED: elliva_tde is not installed in this database (see the extension step above)"
		FAILED_DBS+=("$db"); continue
	fi
	if [[ $DRY == 1 || $PAR -gt 1 || $ONLINE == 1 ]]; then
		if ! PLAN=$("${PSQL[@]}" -Atq -d "$db" -F '|' -c "SELECT table_name, method, size_mb, coalesce(est_seconds::text, '-'), coalesce(reason, '') FROM $S.elliva_tde_encrypt_plan(small_table_mb => $SMALL)" 2>&1); then
			echo "   SKIPPED: could not plan the conversion: $(echo "$PLAN" | grep -m1 ERROR)"
			echo "   extension schema: $S, version $(q "$db" "SELECT extversion FROM pg_extension WHERE extname = 'elliva_tde'"), search_path: $(q "$db" "SHOW search_path")"
			FAILED_DBS+=("$db"); continue
		fi
		if [[ $DRY == 1 ]]; then
			echo "$PLAN" | awk -F'|' 'NF { printf "   %-40s %-8s %10s MB  ~%ss  %s\n", $1, $2, $3, $4, $5 }'
			continue
		fi
		# online tables only when --online; otherwise everything not blocked is rewritten
		echo "$PLAN" | awk -F'|' -v online=$ONLINE 'NF && $2 != "blocked" { m = $2; if (m == "online" && online != 1) m = "rewrite"; print m "\t" $1 }' |
			while IFS=$'\t' read -r m t; do printf '%s\0%s\0%s\0' "$db" "$m" "$t"; done |
			xargs -0 -r -n 3 -P "$PAR" "$0" "${PSQL_OPTS[@]}" --worker
		echo "$PLAN" | awk -F'|' 'NF && $2 == "blocked" { print "   " $1 ": skipped: " $5 }'
	else
		"${PSQL[@]}" -Atq -d "$db" -F ' | ' -c "SELECT '   ' || table_name, status, coalesce(detail, '') FROM $S.elliva_tde_encrypt_database()" || FAILED_DBS+=("$db")
	fi
	LEFT=$(q "$db" "SELECT count(*) FROM $S.elliva_tde_unencrypted_tables()")
	if [[ "$LEFT" == 0 ]]; then
		echo "   all tables encrypted"
	else
		echo "   still unencrypted:"
		q "$db" "SELECT '     ' || table_name || ' (' || coalesce(access_method, '?') || ')' FROM $S.elliva_tde_unencrypted_tables()"
	fi
done
if [[ ${#FAILED_DBS[@]} -gt 0 ]]; then
	echo "== done, with problems in: ${FAILED_DBS[*]}"
	exit 1
fi
echo "== done"
