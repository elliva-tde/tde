#!/usr/bin/env bash
# elliva-kms-azure.sh - Azure Key Vault envelope helper for elliva_tde (provider type azurekv).
#
# The Key Vault key (RSA, or AES on Managed HSM) never leaves Azure. elliva_tde
# makes a random 256-bit principal key, this helper calls the Key Vault
# "wrapkey" operation on it, and only the wrapped copy (with the exact key
# version used) is kept in $PGDATA/elliva_tde/kms_<provider>.keys. Each fetch
# calls "unwrapkey". Rotating the key in Azure keeps old versions usable.
#
# Register in PostgreSQL (key administrator):
#   SELECT elliva_tde_add_global_key_provider_azurekv('azure-kv', 'elliva-prod-kv', 'elliva-tde-kek');
#
# Configuration: /etc/elliva/azure.env (owner postgres, mode 0600), optional, e.g.
#   # managed identity of the VM (preferred): az login --identity is run for you
#   ELLIVA_AZ_LOGIN=identity
#   # or a service principal:
#   # ELLIVA_AZ_LOGIN=sp AZURE_CLIENT_ID=... AZURE_TENANT_ID=... AZURE_CLIENT_CERT=/etc/elliva/sp.pem
#   ELLIVA_AZ_CLI=/usr/bin/az
#   ELLIVA_AZ_ALG=RSA-OAEP-256            # A256KW for Managed HSM AES keys
#   ELLIVA_AZ_DOMAIN=vault.azure.net      # managedhsm.azure.net, vault.azure.cn, ...
#
# Key Vault permissions needed: keys/wrapKey and keys/unwrapKey
# (RBAC role "Key Vault Crypto User"), nothing else.
#
# Protocol: as elliva-kms-aws.sh, with --vault V instead of --region.

set -uo pipefail
die() { echo "elliva-kms-azure: $*" >&2; exit 1; }

op="${1:-}"; shift || true
KEY=""; VAULT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY="$2"; shift 2 ;;
    --vault) VAULT="$2"; shift 2 ;;
    --region|--profile) shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[[ "$KEY" =~ ^[A-Za-z0-9-]{1,127}$ ]] || die "invalid key name (Key Vault allows letters, digits and -)"
[[ "$VAULT" =~ ^[A-Za-z0-9-]{3,24}$ ]] || die "invalid vault name"

ENV_FILE="${ELLIVA_AZURE_ENV:-/etc/elliva/azure.env}"
if [ -r "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi
AZ="${ELLIVA_AZ_CLI:-az}"
CURL="${ELLIVA_CURL:-curl}"
ALG="${ELLIVA_AZ_ALG:-RSA-OAEP-256}"
DOMAIN="${ELLIVA_AZ_DOMAIN:-vault.azure.net}"
API="api-version=7.4"
command -v "$AZ" >/dev/null || die "$AZ not found (install Azure CLI or set ELLIVA_AZ_CLI)"
command -v python3 >/dev/null || die "python3 not found"

case "${ELLIVA_AZ_LOGIN:-}" in
  identity) "$AZ" account show >/dev/null 2>&1 || "$AZ" login --identity >/dev/null || die "managed identity login failed" ;;
  sp) "$AZ" account show >/dev/null 2>&1 || "$AZ" login --service-principal -u "$AZURE_CLIENT_ID" \
        --tenant "$AZURE_TENANT_ID" --certificate "$AZURE_CLIENT_CERT" >/dev/null || die "service principal login failed" ;;
esac
RESOURCE="https://$DOMAIN"
TOKEN=$("$AZ" account get-access-token --resource "$RESOURCE" --query accessToken -o tsv) || die "could not get an access token"

# POST JSON (stdin) to a Key Vault URL; the token goes in a header file, not argv
kv_post() {
  "$CURL" -sS --fail-with-body -X POST "$1?$API" \
    -H @<(printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$TOKEN") \
    --data-binary @-
}

py() { python3 -I -c "$1"; }

case "$op" in
  wrap)
    IFS= read -r hex || die "no key on stdin"
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "malformed key on stdin"
    resp=$(printf '%s' "$hex" | py "import sys,json,base64;k=bytes.fromhex(sys.stdin.read().strip());print(json.dumps({'alg':'$ALG','value':base64.urlsafe_b64encode(k).decode().rstrip('=')}))" \
           | kv_post "https://$VAULT.$DOMAIN/keys/$KEY/wrapkey") || die "wrapkey failed: $resp"
    blob=$(printf '%s' "$resp" | py "import sys,json;r=json.load(sys.stdin);print(r['kid']+'|'+r['value'])") || die "unexpected wrapkey reply"
    printf 'az1:%s\n' "$blob"
    ;;
  unwrap)
    IFS= read -r blob || die "no blob on stdin"
    [[ "$blob" =~ ^az1:https://[A-Za-z0-9.-]+/keys/[A-Za-z0-9-]+/[A-Za-z0-9]+\|[A-Za-z0-9_-]+$ ]] || die "not an Azure Key Vault blob"
    blob=${blob#az1:}; kid=${blob%%|*}; val=${blob#*|}
    resp=$(printf '{"alg":"%s","value":"%s"}' "$ALG" "$val" | kv_post "$kid/unwrapkey") || die "unwrapkey failed: $resp"
    hex=$(printf '%s' "$resp" | py "import sys,json,base64;v=json.load(sys.stdin)['value'];print(base64.urlsafe_b64decode(v+'='*(-len(v)%4)).hex())") || die "unexpected unwrapkey reply"
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "unwrapped key is not 32 bytes"
    printf '%s\n' "$hex"
    ;;
  *) die "usage: $0 wrap|unwrap --key K --vault V" ;;
esac
