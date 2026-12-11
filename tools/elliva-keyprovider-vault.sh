#!/usr/bin/env bash
# elliva-keyprovider-vault.sh - elliva_tde key provider for HashiCorp Vault or OpenBao (KV v2).
#
# Register in PostgreSQL (as superuser):
#   SELECT elliva_tde_add_global_key_provider_command('vault',
#          '/usr/local/bin/elliva-keyprovider-vault.sh %o %k');
#
# Configuration: /etc/elliva/vault.env (owner postgres, mode 0600), for example
#   VAULT_ADDR=https://vault.internal:8200
#   VAULT_CACERT=/etc/elliva/vault-ca.pem
#   VAULT_TOKEN_FILE=/etc/elliva/vault-token      # or VAULT_TOKEN=..., or AppRole (below)
#   ELLIVA_VAULT_CLI=vault                        # or: bao  (OpenBao)
#   ELLIVA_VAULT_MOUNT=secret                     # KV v2 mount
#   ELLIVA_VAULT_PATH=elliva-tde                  # keys stored at <mount>/<path>/<key name>
#   # AppRole login instead of a token file:
#   # VAULT_ROLE_ID=...   VAULT_SECRET_ID_FILE=/etc/elliva/vault-secret-id
#
# Vault policy needed (KV v2):
#   path "secret/data/elliva-tde/*"     { capabilities = ["create", "read"] }
#   path "secret/metadata/elliva-tde/*" { capabilities = ["read"] }
# Do not grant "update" or "delete": keys are never overwritten or removed by PostgreSQL.
#
# Protocol (see elliva_tde README):
#   get <key>     print 64 hex digits; exit 3 if the key does not exist
#   create <key>  read 64 hex digits on stdin and store them; exit 4 if it exists
# The key is passed on stdin/stdout only, never on a command line.

set -uo pipefail
op="${1:-}"; key="${2:-}"
ENV_FILE="${ELLIVA_VAULT_ENV:-/etc/elliva/vault.env}"

die() { echo "elliva-keyprovider-vault: $*" >&2; exit "${2:-1}"; }

[[ "$key" =~ ^[A-Za-z0-9_.-]{1,63}$ ]] || die "invalid key name"
[ -r "$ENV_FILE" ] || die "cannot read $ENV_FILE"
set -a; . "$ENV_FILE"; set +a

CLI="${ELLIVA_VAULT_CLI:-vault}"
MOUNT="${ELLIVA_VAULT_MOUNT:-secret}"
KPATH="${ELLIVA_VAULT_PATH:-elliva-tde}/$key"
command -v "$CLI" >/dev/null || die "$CLI not found in PATH"
export VAULT_CLIENT_TIMEOUT="${VAULT_CLIENT_TIMEOUT:-10s}"

# authentication
if [ -z "${VAULT_TOKEN:-}" ]; then
  if [ -n "${VAULT_TOKEN_FILE:-}" ]; then
    VAULT_TOKEN=$(<"$VAULT_TOKEN_FILE") || die "cannot read $VAULT_TOKEN_FILE"
  elif [ -n "${VAULT_ROLE_ID:-}" ] && [ -n "${VAULT_SECRET_ID_FILE:-}" ]; then
    VAULT_TOKEN=$("$CLI" write -field=token auth/approle/login \
        role_id="$VAULT_ROLE_ID" secret_id=@"$VAULT_SECRET_ID_FILE") || die "AppRole login failed"
  else
    die "no Vault credentials (set VAULT_TOKEN_FILE or AppRole in $ENV_FILE)"
  fi
  export VAULT_TOKEN
fi

exists() { "$CLI" kv metadata get -mount="$MOUNT" "$KPATH" >/dev/null 2>&1; }

case "$op" in
  get)
    errf=$(mktemp)
    if ! out=$("$CLI" kv get -mount="$MOUNT" -field=key "$KPATH" 2>"$errf"); then
      err=$(<"$errf"); rm -f "$errf"
      exists || exit 3                        # key not there
      die "vault read failed: $err"
    fi
    rm -f "$errf"
    [[ "$out" =~ ^[0-9a-f]{64}$ ]] || die "key $key in Vault is not 64 hex digits"
    printf '%s\n' "$out"
    ;;
  create)
    exists && exit 4
    IFS= read -r hex || die "no key on stdin"
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "malformed key on stdin"
    # key=- : value read from stdin; -cas=0 : fail if the secret already exists
    printf '%s' "$hex" | "$CLI" kv put -mount="$MOUNT" -cas=0 "$KPATH" key=- >/dev/null \
      || { exists && exit 4; die "vault write failed"; }
    ;;
  *)
    die "usage: $0 get|create <key>"
    ;;
esac
