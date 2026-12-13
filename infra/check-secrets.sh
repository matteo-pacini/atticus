#!/usr/bin/env bash
# Fails unless every encrypted file under infra/secrets/ is encrypted to
# post-quantum recipients only. Passes when there are none.
set -euo pipefail
shopt -s nullglob

cd "$(dirname "$0")"
files=(secrets/*.age)
echo "${#files[@]} encrypted file(s) under infra/secrets/"
fail=0
for f in "${files[@]}"; do
  pq=$(age-inspect --json "$f" | jq -r .postquantum)
  if [ "$pq" = yes ]; then
    echo "ok  $f"
  else
    echo "::error file=infra/$f::not encrypted to post-quantum recipients only (postquantum: $pq)"
    fail=1
  fi
done
exit "$fail"
