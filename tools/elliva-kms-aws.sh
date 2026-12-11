#!/usr/bin/env bash
# elliva-kms-aws.sh - AWS KMS envelope helper for elliva_tde (provider type awskms).
#
# The KMS key never leaves AWS KMS. elliva_tde makes a random 256-bit principal
# key, this helper has KMS encrypt ("wrap") it, and only the wrapped copy is kept
# in $PGDATA/elliva_tde/kms_<provider>.keys. Each fetch asks KMS to decrypt it.
#
# Register in PostgreSQL (key administrator):
#   SELECT elliva_tde_add_global_key_provider_awskms('aws-kms',
#          'arn:aws:kms:ap-south-1:111122223333:key/1234abcd-...',   -- or alias/elliva-tde
#          'ap-south-1');
#
# Configuration: /etc/elliva/aws.env (owner postgres, mode 0600), optional, e.g.
#   AWS_SHARED_CREDENTIALS_FILE=/etc/elliva/aws-credentials   # or an EC2 instance role (preferred)
#   AWS_CONFIG_FILE=/etc/elliva/aws-config
#   ELLIVA_AWS_CLI=/usr/local/bin/aws
#   ELLIVA_KMS_CONTEXT=app=elliva_tde                         # KMS encryption context
#
# IAM policy needed on the KMS key: kms:Encrypt, kms:Decrypt (optionally restricted with
#   "Condition": {"StringEquals": {"kms:EncryptionContext:app": "elliva_tde"}}).
#
# Protocol (called by the server):
#   wrap   --key K [--region R] [--profile P]   stdin: 64 hex digits   stdout: wrapped blob
#   unwrap --key K [--region R] [--profile P]   stdin: wrapped blob    stdout: 64 hex digits
# Plain keys travel on stdin/stdout only, never on a command line.

set -uo pipefail
die() { echo "elliva-kms-aws: $*" >&2; exit 1; }

op="${1:-}"; shift || true
KEY=""; REGION=""; PROFILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[ -n "$KEY" ] || die "--key is required"

ENV_FILE="${ELLIVA_AWS_ENV:-/etc/elliva/aws.env}"
if [ -r "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi
AWS="${ELLIVA_AWS_CLI:-aws}"
CONTEXT="${ELLIVA_KMS_CONTEXT:-app=elliva_tde}"
command -v "$AWS" >/dev/null || die "$AWS not found (install AWS CLI v2 or set ELLIVA_AWS_CLI)"

opts=(--encryption-context "$CONTEXT" --output text)
[ -n "$REGION" ] && opts+=(--region "$REGION")
[ -n "$PROFILE" ] && opts+=(--profile "$PROFILE")

hex2bin() { local h; h=$(sed 's/../\\x&/g' <<<"$1"); printf "$h"; }
bin2hex() { od -An -tx1 -v | tr -d ' \n'; }

case "$op" in
  wrap)
    IFS= read -r hex || die "no key on stdin"
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "malformed key on stdin"
    out=$(hex2bin "$hex" | "$AWS" kms encrypt --key-id "$KEY" --plaintext fileb:///dev/stdin \
            --query CiphertextBlob "${opts[@]}") || die "kms encrypt failed"
    [[ "$out" =~ ^[A-Za-z0-9+/=]+$ ]] || die "unexpected kms encrypt output"
    printf 'aws1:%s\n' "$out"
    ;;
  unwrap)
    IFS= read -r blob || die "no blob on stdin"
    [[ "$blob" =~ ^aws1:[A-Za-z0-9+/=]+$ ]] || die "not an AWS KMS blob"
    b64=$(printf '%s' "${blob#aws1:}" | base64 -d | "$AWS" kms decrypt --key-id "$KEY" \
            --ciphertext-blob fileb:///dev/stdin --query Plaintext "${opts[@]}") || die "kms decrypt failed"
    hex=$(printf '%s' "$b64" | base64 -d | bin2hex)
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "decrypted key is not 32 bytes"
    printf '%s\n' "$hex"
    ;;
  *) die "usage: $0 wrap|unwrap --key K [--region R] [--profile P]" ;;
esac
