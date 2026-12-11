#!/bin/sh
# Signs a stable release on the maintainer's machine, where the release key lives:
#
#   packaging/sign-release.sh v1.0.0 [owner/repo]
#
# Downloads the release, checks every file against its SHA256SUMS, signs SHA256SUMS with the password-protected key
# (MINISIGN_SECRET_KEY, default ~/.minisign/minisign.key; minisign asks for the password) and uploads
# SHA256SUMS.minisig. Needs gh, signed in, and minisign.

set -eu

tag=${1:?usage: sign-release.sh <tag> [owner/repo]}
repo=${2:-Syntagma-OTEC/SynapSYS-Server}
key=${MINISIGN_SECRET_KEY:-$HOME/.minisign/minisign.key}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

gh release download "$tag" -R "$repo" -D "$work"
cd "$work"
if [ -e SHA256SUMS.minisig ]; then
    echo "sign-release.sh: $tag is signed already" >&2
    exit 1
fi
sha256sum -c SHA256SUMS

minisign -S -s "$key" -m SHA256SUMS -t "$repo $tag"
gh release upload "$tag" -R "$repo" SHA256SUMS.minisig
echo "signed $repo $tag"
