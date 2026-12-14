#!/usr/bin/env bash
# Usage: .ci/check-static.sh <binary>...
#
# Fails, with a GitHub Actions error annotation, unless every binary is fully
# static: no ELF interpreter and no NEEDED entry. Then runs each binary with
# --version, which must succeed. Needs readelf on PATH.
#
# On aarch64 a broken static link can still succeed, with an FHS interpreter
# that does not exist at run time.
#
# Shared by ci.yml's build-static job and release-package.sh.
set -eu

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <binary>..." >&2
  exit 2
fi

for bin in "$@"; do
  headers=$(readelf -lW "$bin")
  if grep -q INTERP <<<"$headers"; then
    echo "::error::$bin has an ELF interpreter"
    exit 1
  fi
  dynamic=$(readelf -dW "$bin")
  if grep -q '(NEEDED)' <<<"$dynamic"; then
    echo "::error::$bin needs shared libraries"
    exit 1
  fi
  "$bin" --version
done
