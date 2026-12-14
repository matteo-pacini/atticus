#!/usr/bin/env bash
# Usage: .ci/release-verify-assets.sh <owner/repo> <release-id> <dir>
#
# Fails unless the release's assets are exactly the files in <dir>: the same
# names, each with the SHA-256 digest GitHub computed on upload. Needs gh,
# authenticated through GH_TOKEN, with access to the release (a draft needs
# push access).
#
# Used by .github/workflows/release.yml before and after publishing.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <owner/repo> <release-id> <dir>" >&2
  exit 2
fi
repo=$1
id=$2
dir=$3

want=$(cd "$dir" && sha256sum -- * | LC_ALL=C sort)
# An asset whose digest is not computed yet has a null digest, and so fails
# the comparison.
have=$(gh api "repos/$repo/releases/$id" \
  --jq '.assets[] | "\(.digest // "none" | ltrimstr("sha256:"))  \(.name)"' | LC_ALL=C sort)
if [ "$want" != "$have" ]; then
  echo "::error::release $id's assets differ from $dir"
  diff <(echo "$want") <(echo "$have") || true
  exit 1
fi
echo "release $id has exactly the expected assets:"
echo "$have"
