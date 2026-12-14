#!/usr/bin/env bash
# Usage: .ci/release-checksums.sh <dir> <tag> <system>...
#
# Writes <dir>/SHA256SUMS, in the format `sha256sum -c` reads, over
# atticus-<tag>-<system>.tar.gz for each <system>, then verifies it. Fails if
# any of those tarballs is missing.
#
# Used by .github/workflows/release.yml and for local dry runs.
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: $0 <dir> <tag> <system>..." >&2
  exit 2
fi
cd "$1"
tag=$2
shift 2

files=()
for system in "$@"; do
  f=atticus-$tag-$system.tar.gz
  if [ ! -f "$f" ]; then
    echo "::error::$f is missing"
    exit 1
  fi
  files+=("$f")
done
sha256sum -- "${files[@]}" >SHA256SUMS
sha256sum -c SHA256SUMS
cat SHA256SUMS
