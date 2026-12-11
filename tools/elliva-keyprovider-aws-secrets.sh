#!/usr/bin/env bash
# elliva-keyprovider-aws-secrets.sh - elliva_tde key provider storing principal keys
# in AWS Secrets Manager (secret-style; the secret itself is encrypted by KMS in AWS).
#
# Register in PostgreSQL (key administrator):
#   SELECT elliva_tde_add_global_key_provider_aws_secrets('aws-sm', 'ap-south-1');
# which is the same as
#   SELECT elliva_tde_add_global_key_provider_command('aws-sm',
#          '/usr/local/bin/elliva-keyprovider-aws-secrets.sh %o %k ap-south-1');
#
# Configuration: /etc/elliva/aws.env (see elliva-kms-aws.sh), plus optionally
#   ELLIVA_AWS_SECRET_PREFIX=elliva-tde/          # secrets are named <prefix><key name>
#   ELLIVA_AWS_SECRET_KMS_KEY=alias/elliva-tde    # KMS key protecting the secrets
#
# IAM: secretsmanager:CreateSecret, secretsmanager:GetSecretValue,
#      secretsmanager:DescribeSecret on arn:...:secret:elliva-tde/*  (no Put/Delete).
#
# Protocol: get <key> (exit 3 = not found), create <key> (exit 4 = exists); key on stdin/stdout.

set -uo pipefail
op="${1:-}"; key="${2:-}"; region="${3:-}"
die() { echo "elliva-keyprovider-aws-secrets: $*" >&2; exit "${2:-1}"; }
[[ "$key" =~ ^[A-Za-z0-9_.-]{1,63}$ ]] || die "invalid key name"

ENV_FILE="${ELLIVA_AWS_ENV:-/etc/elliva/aws.env}"
if [ -r "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi
AWS="${ELLIVA_AWS_CLI:-aws}"
NAME="${ELLIVA_AWS_SECRET_PREFIX:-elliva-tde/}$key"
command -v "$AWS" >/dev/null || die "$AWS not found"
opts=(--output text)
[ -n "$region" ] && opts+=(--region "$region")
[ -n "${ELLIVA_AWS_PROFILE:-}" ] && opts+=(--profile "$ELLIVA_AWS_PROFILE")

exists() { "$AWS" secretsmanager describe-secret --secret-id "$NAME" "${opts[@]}" >/dev/null 2>&1; }

case "$op" in
  get)
    errf=$(mktemp)
    if ! out=$("$AWS" secretsmanager get-secret-value --secret-id "$NAME" --query SecretString "${opts[@]}" 2>"$errf"); then
      err=$(<"$errf"); rm -f "$errf"
      grep -q ResourceNotFoundException <<<"$err" && exit 3
      die "get-secret-value failed: $err"
    fi
    rm -f "$errf"
    [[ "$out" =~ ^[0-9a-f]{64}$ ]] || die "secret $NAME is not 64 hex digits"
    printf '%s\n' "$out"
    ;;
  create)
    exists && exit 4
    IFS= read -r hex || die "no key on stdin"
    [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || die "malformed key on stdin"
    kms=(); [ -n "${ELLIVA_AWS_SECRET_KMS_KEY:-}" ] && kms=(--kms-key-id "$ELLIVA_AWS_SECRET_KMS_KEY")
    printf '%s' "$hex" | "$AWS" secretsmanager create-secret --name "$NAME" --secret-string file:///dev/stdin \
        --description "elliva_tde principal key" "${kms[@]}" "${opts[@]}" >/dev/null \
      || { exists && exit 4; die "create-secret failed"; }
    ;;
  *) die "usage: $0 get|create <key> [region]" ;;
esac
