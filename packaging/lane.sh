#!/bin/sh
# Prints LANE, VERSION and TAG for the commit being built, as lines for $GITHUB_ENV:
#
#   a v* tag      stable: the tag must be v<project version>, or this fails
#   master        nightly: <project version>-nightly.<commit>, on the rolling "nightly" release
#
# Reads GITHUB_REF, as the workflow sets it.

set -eu
cd "$(dirname "$0")/.."

version=$(sed -n 's/^[[:space:]]*VERSION \([0-9][0-9.]*\)$/\1/p' CMakeLists.txt | head -n 1)

case ${GITHUB_REF:-} in
    refs/tags/v*)
        tag=${GITHUB_REF#refs/tags/}
        if [ "$tag" != "v$version" ]; then
            echo "lane.sh: tag $tag does not match the project version $version" >&2
            exit 1
        fi
        printf 'LANE=stable\nVERSION=%s\nTAG=%s\n' "$version" "$tag"
        ;;
    refs/heads/master)
        commit=$(git rev-parse --short=10 HEAD)
        printf 'LANE=nightly\nVERSION=%s-nightly.%s\nTAG=nightly\n' "$version" "$commit"
        ;;
    *)
        echo "lane.sh: releases come from master or a v* tag, not ${GITHUB_REF:-an unknown ref}" >&2
        exit 1
        ;;
esac
