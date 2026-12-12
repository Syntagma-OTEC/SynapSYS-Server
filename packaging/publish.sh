#!/bin/sh
# Publishes every file in DIR (default dist/) as the release lane.sh chose, with gh. Needs, in the environment:
#
#   LANE, VERSION, TAG   from lane.sh
#   NAME                 the release title's product name, e.g. "SynapSYS"
#   GH_TOKEN             a token that may write releases
#   MISSING              optional: a platform that did not build, said in the notes
#   NOTE                 optional: a paragraph added to the notes
#   MINISIGN_KEY         nightly only: the nightly secret key, without a password
#
# Writes SHA256SUMS over the files. A nightly signs it and replaces the last nightly; a stable release is made once,
# as a draft with SHA256SUMS unsigned: sign-release.sh signs it on the maintainer's machine, then publishes it.

set -eu
cd "$(dirname "$0")/.."
root=$PWD
dir=$(cd "${1:-dist}" && pwd)
notes=$(mktemp)

# The protocol range, from the header both repositories share.
proto=$(sed -n 's/.*constexpr quint8 kProtocolVersion = \([0-9]*\);.*/\1/p' src/shared/SecureProtocol.h)
proto_min=$(sed -n 's/.*constexpr quint8 kProtocolMin = \([0-9]*\);.*/\1/p' src/shared/SecureProtocol.h)

if [ "$LANE" = stable ]; then
    # This version's section of CHANGELOG.md: from its heading to the next one.
    awk -v v="$VERSION" '/^## / { on = ($2 == v) ; next } on' CHANGELOG.md | sed '/./,$!d' > "$notes"
    if ! grep -q '[^[:space:]]' "$notes"; then
        echo "publish.sh: CHANGELOG.md has no section for $VERSION" >&2
        exit 1
    fi
else
    previous=$(gh release view nightly --json targetCommitish --jq .targetCommitish 2>/dev/null || true)
    {
        echo "Built from $(git rev-parse HEAD) on a push to master, replaced by the next one. For testing, not a release."
        echo
        if [ -n "$previous" ] && git merge-base --is-ancestor "$previous" HEAD 2>/dev/null; then
            echo "Since the last nightly:"
            git log --no-merges --format='- %h %s' "$previous..HEAD"
        else
            echo "Latest commits:"
            git log --no-merges --format='- %h %s' -n 20
        fi
    } > "$notes"
fi

{
    echo
    echo "Protocol $proto; talks to peers back to protocol $proto_min. A client and a server work together when their major.minor versions and protocol numbers match."
    if [ -n "${NOTE:-}" ]; then
        echo
        echo "$NOTE"
    fi
    if [ -n "${MISSING:-}" ]; then
        echo
        echo "Not in this release: $MISSING, which did not build."
    fi
    echo
    echo "SHA256SUMS lists every file's hash; SHA256SUMS.minisig is its minisign signature (see SECURITY.md)."
} >> "$notes"

cd "$dir"
rm -f SHA256SUMS SHA256SUMS.minisig
sha256sum -- * > SHA256SUMS

if [ "$LANE" = stable ]; then
    gh release create "$TAG" --verify-tag --draft --title "$NAME $VERSION" --notes-file "$notes" -- *
else
    key=$(mktemp)
    printf '%s\n' "$MINISIGN_KEY" > "$key"
    minisign -S -s "$key" -m SHA256SUMS -t "$NAME $VERSION" < /dev/null
    rm -f "$key"

    gh release delete nightly --cleanup-tag --yes 2>/dev/null || true
    gh release create nightly --prerelease --target "$(git -C "$root" rev-parse HEAD)" \
        --title "$NAME nightly $VERSION" --notes-file "$notes" -- *
fi
rm -f "$notes"
