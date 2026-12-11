#!/usr/bin/env bash
# mock_kms.sh - stand-in KMS for tests of the command key provider.
# Usage (as provider command):  /path/mock_kms.sh %o %k <directory>
# Keys are stored one per file in <directory>. Follows the provider protocol:
#   get:    print 64 hex digits, exit 0; exit 3 if the key does not exist
#   create: read 64 hex digits from stdin, exit 0; exit 4 if the key exists
set -u
op=$1; key=$2; dir=$3
[ "$op" = create ] && { [ -d "$dir" ] || { mkdir -p "$dir" && chmod 700 "$dir"; }; }
case "$op" in
  get)    [ -d "$dir" ] || { echo "mock_kms: KMS unreachable" >&2; exit 1; }
          [ -f "$dir/$key" ] || exit 3; cat "$dir/$key" ;;
  create) [ -f "$dir/$key" ] && exit 4
          IFS= read -r hex || exit 1
          [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || { echo "mock_kms: bad key on stdin" >&2; exit 1; }
          umask 077; printf '%s\n' "$hex" > "$dir/$key" ;;
  *)      echo "mock_kms: unknown operation $op" >&2; exit 1 ;;
esac
