#!/bin/sh
# Signs a stable release on the maintainer's machine, where the release key lives:
#
#   packaging/sign-release.sh v1.0.0 [owner/repo]
#
# Downloads the draft release, checks every file against its SHA256SUMS, signs SHA256SUMS with the password-protected
# key (MINISIGN_SECRET_KEY, default ~/.minisign/minisign.key; minisign asks for the password), checks the signature
# against packaging/minisign.pub, uploads SHA256SUMS.minisig and only then publishes the release. Needs gh, signed in,
# and minisign.

set -eu

tag=${1:?usage: sign-release.sh <tag> [owner/repo]}
repo=${2:-Syntagma-OTEC/SynapSYS-Server}
key=${MINISIGN_SECRET_KEY:-$HOME/.minisign/minisign.key}
pub=$(cd "$(dirname "$0")" && pwd)/minisign.pub
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

gh release download "$tag" -R "$repo" -D "$work"
cd "$work"
sha256sum -c SHA256SUMS

# A release signed by an earlier run that stopped before publishing keeps its signature.
if [ -e SHA256SUMS.minisig ]; then
    uploaded=yes
else
    minisign -S -s "$key" -m SHA256SUMS -t "$repo $tag"
    uploaded=no
fi
minisign -V -p "$pub" -m SHA256SUMS
[ "$uploaded" = yes ] || gh release upload "$tag" -R "$repo" SHA256SUMS.minisig

if ! gh release view "$tag" -R "$repo" --json assets --jq '.assets[].name' | grep -qx 'SHA256SUMS\.minisig'; then
    echo "sign-release.sh: $tag has no SHA256SUMS.minisig; it stays a draft" >&2
    exit 1
fi
gh release edit "$tag" -R "$repo" --draft=false
echo "signed and published $repo $tag"
