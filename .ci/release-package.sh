#!/usr/bin/env bash
# Usage: .ci/release-package.sh <tag> <system> <outdir>
#
# Builds .#atticus-client-static and .#atticus-server-static for <system>
# (x86_64-linux or aarch64-linux), checks every binary in them with
# check-static.sh, and writes <outdir>/atticus-<tag>-<system>.tar.gz. The
# tarball holds one directory, atticus-<tag>-<system>/, with exactly atticus,
# atticusd, atticusadm and LICENSE. Other files in the packages' bin/ are
# reported and left out. Prints the tarball's path on stdout.
#
# Runs from any directory inside the checkout, on a machine that can build
# <system>, with GNU tar, gzip and readelf on PATH. Packaging is reproducible:
# entries are sorted, owned by 0:0 and dated with HEAD's commit time, and gzip
# stores no name or time, so the same binaries and the same tar and gzip give
# the same bytes.
#
# Used by .github/workflows/release.yml for each system, and for local dry
# runs.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <tag> <system> <outdir>" >&2
  exit 2
fi
tag=$1
system=$2
outdir=$3

# The tag becomes part of file names.
if ! [[ $tag =~ ^v[0-9A-Za-z][0-9A-Za-z._-]*$ ]]; then
  echo "::error::invalid tag: $tag" >&2
  exit 2
fi
case "$system" in
  x86_64-linux | aarch64-linux) ;;
  *)
    echo "::error::unsupported system: $system" >&2
    exit 2
    ;;
esac

ci_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)
cd "$ci_dir/.."

epoch=$(git log -1 --format=%ct HEAD)

client_attr=".#packages.$system.atticus-client-static"
server_attr=".#packages.$system.atticus-server-static"
# One build for both, so they build in parallel; the lookups below are no-ops.
nix build -L --no-link "$client_attr" "$server_attr" >&2
client=$(nix build --no-link --print-out-paths "$client_attr")
server=$(nix build --no-link --print-out-paths "$server_attr")

bins=("$client"/bin/* "$server"/bin/*)
"$ci_dir/check-static.sh" "${bins[@]}" >&2

declare -A ship
for bin in "${bins[@]}"; do
  name=${bin##*/}
  case "$name" in
    atticus | atticusd | atticusadm) ship[$name]=$bin ;;
    *) echo "::notice::not shipped: $bin" >&2 ;;
  esac
done

name=atticus-$tag-$system
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -m 0755 "$work/$name"
for bin in atticus atticusd atticusadm; do
  if [ -z "${ship[$bin]:-}" ]; then
    echo "::error::$bin is missing from the packages" >&2
    exit 1
  fi
  # install copies the file a symlink points to.
  install -m 0755 "${ship[$bin]}" "$work/$name/$bin"
done
install -m 0644 LICENSE "$work/$name/LICENSE"

tarball=$outdir/$name.tar.gz
LC_ALL=C tar --create --format=gnu --sort=name \
  --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
  -C "$work" "$name" | gzip -9 -n >"$tarball.tmp"
mv "$tarball.tmp" "$tarball"
echo "$tarball"
