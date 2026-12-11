#!/bin/sh
# Packs the source of every Alpine package named on stdin ("name-version-rN", one a line) whose licence is the GPL, the
# LGPL or the MPL: Alpine's build of it (APKBUILD and patches, from aports at the commit that made that very version)
# and the files it was built from (from Alpine's mirror of them, else where the APKBUILD fetches them). SOURCES.txt
# inside lists each package, its licence and the aports commit. A version no commit made stops it.
#
#   alpine-sources.sh OUT.tar.gz DB... < packages      each DB an apk installed database (/lib/apk/db/installed)
set -eu

out=$1
shift
release=$(cut -d. -f1,2 /etc/alpine-release)
work=$(mktemp -d)
mkdir -p "$work/src/aports" "$work/src/distfiles"
index=$work/src/SOURCES.txt

# "name-version<TAB>licence<TAB>origin<TAB>version" for every package the databases know.
awk -F: '/^P:/ { p = substr($0, 3) } /^V:/ { v = substr($0, 3) } /^L:/ { l = substr($0, 3) }
         /^o:/ { o = substr($0, 3) } /^$/ { if (p != "") print p "-" v "\t" l "\t" o "\t" v; p = "" }
         END { if (p != "") print p "-" v "\t" l "\t" o "\t" v }' "$@" | sort -u > "$work/known"

sort -u > "$work/list"
awk -F'\t' 'NR == FNR { want[$0] = 1; next } ($1 in want) && $2 ~ /GPL|MPL/ { print $3 "\t" $4 "\t" $2 }' \
    "$work/list" "$work/known" | sort -u > "$work/wanted"

# Alpine's own mirror on GitHub: its GitLab turns build services away (HTTP 418); the commits are the same.
git clone -q --filter=blob:none --no-checkout --single-branch --branch "$release-stable" \
    https://github.com/alpinelinux/aports.git "$work/aports"

echo "Alpine $release packages under the GPL, LGPL or MPL that this release carries, built from what is beside this file:" > "$index"
while IFS='	' read -r origin version licence; do
    repo=main
    git -C "$work/aports" cat-file -e "HEAD:$repo/$origin/APKBUILD" 2>/dev/null || repo=community

    # The commit whose APKBUILD says this very version and release.
    commit=
    for c in $(git -C "$work/aports" log --format=%H -- "$repo/$origin/APKBUILD"); do
        build=$(git -C "$work/aports" show "$c:$repo/$origin/APKBUILD")
        made=$(echo "$build" | sed -n 's/^pkgver=//p' | head -n 1)-r$(echo "$build" | sed -n 's/^pkgrel=//p' | head -n 1)
        [ "$made" != "$version" ] || { commit=$c; break; }
    done
    [ -n "$commit" ] || { echo "FATAL: no aports commit made $origin $version" >&2; exit 1; }
    git -C "$work/aports" archive "$commit" "$repo/$origin" | tar -x -C "$work/src/aports"

    # What it was built from: each remote entry of source=, under its own name.
    for entry in $(cd "$work/src/aports/$repo/$origin" && CARCH=x86_64 srcdir=. sh -c '. ./APKBUILD; echo $source'); do
        case $entry in *://*) ;; *) continue ;; esac
        url=${entry#*::}
        file=$(basename "$url")
        [ "$entry" = "$url" ] || file=${entry%%::*}
        [ -e "$work/src/distfiles/$file" ] || curl -fsSLo "$work/src/distfiles/$file" \
            "https://distfiles.alpinelinux.org/distfiles/v$release/$file" \
            || curl -fsSLo "$work/src/distfiles/$file" "$url"
    done
    echo "  $origin $version ($licence)  aports $commit $repo/$origin" >> "$index"
done < "$work/wanted"

mkdir -p "$(dirname "$out")"
tar -C "$work" --owner=0 --group=0 -czf "$out" src
rm -rf "$work"
