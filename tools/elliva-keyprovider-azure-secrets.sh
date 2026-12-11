#!/usr/bin/env bash
# elliva-keyprovider-azure-secrets.sh - elliva_tde key provider storing principal keys
# as Azure Key Vault secrets (secret-style).
#
# Register in PostgreSQL (key administrator):
#   SELECT elliva_tde_add_global_key_provider_azure_secrets('azure-secrets', 'elliva-prod-kv');
# which is the same as
#   SELECT elliva_tde_add_global_key_provider_command('azure-secrets',
#          '/usr/local/bin/elliva-keyprovider-azure-secrets.sh %o %k elliva-prod-kv');
#
# Key Vault secret names allow only letters, digits and '-': use such key names
# (e.g. salesdb-key-2026). Configuration: /etc/elliva/azure.env (see elliva-kms-azure.sh),
# plus optionally ELLIVA_AZ_SECRET_PREFIX=elliva-tde-
# Permissions: secrets/get and secrets/set ("Key Vault Secrets Officer" or an access policy).
#
# Protocol: get <key> (exit 3 = not found), create <key> (exit 4 = exists); key on stdin/stdout.

set -uo pipefail
op="${1:-}"; key="${2:-}"; vault="${3:-}"
die() { echo "elliva-keyprovider-azure-secrets: $*" >&2; exit "${2:-1}"; }
[[ "$key" =~ ^[A-Za-z0-9-]{1,63}$ ]] || die "invalid key name (Key Vault secret names allow letters, digits and -)"
[[ "$vault" =~ ^[A-Za-z0-9-]{3,24}$ ]] || die "invalid vault name"

ENV_FILE="${ELLIVA_AZURE_ENV:-/etc/elliva/azure.env}"
if [ -r "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi
AZ="${ELLIVA_AZ_CLI:-az}"
NAME="${ELLIVA_AZ_SECRET_PREFIX:-elliva-tde-}$key"
command -v "$AZ" >/dev/null || die "$AZ not found"
case "${ELLIVA_AZ_LOGIN:-}" in
  identity) "$AZ" account show >/dev/null 2>&1 || "$AZ" login --identity >/dev/null || die "managed identity login failed" ;;
  sp) "$AZ" account show >/dev/null 2>&1 || "$AZ" login --service-principal -u "$AZURE_CLIENT_ID" \
        --tenant "$AZURE_TENANT_ID" --certificate "$AZURE_CLIENT_CERT" >/dev/null || die "service principal login failed" ;;
esac

case "$op" in
  get)
    errf=$(mktemp)
    if ! out=$("$AZ" keyvault secret show --vault-name "$vault" --name "$NAME" --query value -o tsv 2>"$errf"); then
      err=$(<"$errf"); rm -f "$errf"
      grep -qi "SecretNotFound\|not found" <<<"$err" && exit 3
      die "secret show failed: $err"
    fi
    rm -f "$errf"
    [[ "$out" =~ ^[0-9a-f]{64}$ ]] || die "secret $NAME is not 64 hex digits"
    printf '%s\n' "$out"
    ;;
  create)
    "$AZ" keyvault secret show --vault-name "$vault" --name "$NAME" -o none >/dev/null 2>&1 && exit 4
    IFS= read -r hex || die "no key on stdin"
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "malformed key on stdin"
    printf '%s' "$hex" | "$AZ" keyvault secret set --vault-name "$vault" --name "$NAME" --file /dev/stdin \
        --description "elliva_tde principal key" -o none || die "secret set failed"
    ;;
  *) die "usage: $0 get|create <key> <vault>" ;;
esac
