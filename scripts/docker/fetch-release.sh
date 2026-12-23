#!/bin/sh
# fetch-release.sh REPO TAG ASSET CHECKSUMS_FILE
# Downloads ASSET from a GitHub release and verifies it against the release's
# checksums file before printing its local path. Fails closed on any mismatch.
set -eu
repo="$1"; tag="$2"; asset="$3"; sums="$4"
base="https://github.com/${repo}/releases/download/${tag}"
dir="$(mktemp -d)"
curl -sSfL -o "${dir}/${asset}" "${base}/${asset}"
curl -sSfL -o "${dir}/${sums}" "${base}/${sums}"
expected="$(awk -v f="$asset" '{n=$2; sub(/^\*/,"",n)} n==f {print $1}' "${dir}/${sums}")"
[ -n "$expected" ] || { echo "no checksum for ${asset} in ${sums}" >&2; exit 1; }
echo "${expected}  ${dir}/${asset}" | sha256sum -c - >&2
echo "${dir}/${asset}"
