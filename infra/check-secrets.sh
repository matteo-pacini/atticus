#!/usr/bin/env bash
# Fails unless every *.age file that git tracks, anywhere in the repository,
# is encrypted to post-quantum recipients only (no passphrase, X25519 or SSH
# stanza), and unless infra/recipients.nix lists only post-quantum
# recipients. Passes when there are no such files.
set -euo pipefail

cd "$(dirname "$0")"
top=$(git rev-parse --show-toplevel)

# Evaluating the file runs its own check.
nix-instantiate --eval --strict --expr 'builtins.seq (import ./recipients.nix) true' >/dev/null
echo "ok  infra/recipients.nix"

mapfile -d '' files < <(git -C "$top" ls-files -z -- '*.age')
echo "${#files[@]} tracked .age file(s)"
fail=0
for f in "${files[@]}"; do
  if age-inspect --json "$top/$f" \
    | jq -e '.postquantum == "yes" and (.stanza_types | length > 0 and all(. == "mlkem768x25519"))' >/dev/null; then
    echo "ok  $f"
  else
    echo "::error file=$f::not encrypted to post-quantum (mlkem768x25519) recipients only"
    fail=1
  fi
done
exit "$fail"
