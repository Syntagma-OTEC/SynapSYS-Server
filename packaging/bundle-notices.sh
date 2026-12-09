#!/bin/sh
# Writes DIR/BUNDLED.txt and DIR/licenses/bundled/ for what DIR/lib and DIR/plugins hold: for each file, read as the
# path it was copied from (stdin, one a line), the package it came from and its licence. Fails when a file there has
# no line, so no package goes out with a library whose notice is missing.
#
#   bundle-notices.sh DIR < paths
#   bundle-notices.sh --image DIR < list   the image's Alpine packages (apk list -I) into DIR/PACKAGES.txt, texts beside it
#
# On Alpine the package is apk's and the texts are SPDX's (spdx-licenses-text); on Debian it is dpkg's and the text is
# the package's copyright file. A library no package owns is one this build makes, and THIRD_PARTY_LICENSES.md must
# have a heading for it; the notices its project installs (/usr/local/share/PROJECT) go into licenses/bundled/PROJECT/.
set -eu

# The text of every licence id named in file $1 (expressions too) into folder $2; one without a text stops the build.
copy_texts() {
    tr ' ()' '\n\n\n' < "$1" | grep -vE '^(AND|OR|WITH|Public-Domain|)$' | sort -u | while read -r id; do
        cp "/usr/share/spdx/text/$id.txt" "$2/"
    done
}

if [ "$1" = --image ]; then
    out=$2/PACKAGES.txt
    mkdir -p "$2"
    echo "The Alpine $(cat /etc/alpine-release) packages this image holds besides /opt/synapsys, and their licences:" > "$out"
    sed -n 's/^\([^ ]*\) [^ ]* {[^}]*} (\(.*\)) .*/  \1  (\2)/p' >> "$out"
    sed -n 's/.*  (\(.*\))$/\1/p' "$out" > "$2/.ids"
    copy_texts "$2/.ids" "$2"
    rm "$2/.ids"
    echo "The source of each one under the GPL, LGPL or MPL is in the release's -alpine-sources.tar.gz (/opt/synapsys/BUNDLED.txt names it)." >> "$out"
    exit 0
fi

dir=$1
notes=$dir/BUNDLED.txt
texts=$dir/licenses/bundled
ids=$(mktemp)
mkdir -p "$texts"

# "PROJECT;heading" of a library this build makes: the project it installs as, and its THIRD_PARTY_LICENSES.md heading.
made_here() {
    case $1 in
        libbson2*|libmongoc2*) echo "mongo-c-driver;MongoDB C driver" ;;
        libbsoncxx*|libmongocxx*) echo "mongo-cxx-driver;mongo-cxx-driver" ;;
    esac
}

if command -v apk > /dev/null; then
    echo "What lib/ and plugins/ hold, and the Alpine $(cat /etc/alpine-release) packages they came from:" > "$notes"
else
    echo "What lib/ holds, and the Debian $(cat /etc/debian_version) packages it came from:" > "$notes"
fi

while read -r path; do
    file=$(basename "$path")
    copy=$(find "$dir/lib" "$dir/plugins" -name "$file" 2>/dev/null | head -n 1)
    [ -n "$copy" ] || { echo "FATAL: $file is not in the package" >&2; exit 1; }
    [ ! -L "$copy" ] || continue

    if command -v apk > /dev/null; then
        owner=$(apk info --who-owns "$path" 2>/dev/null | sed -n 's/.* is owned by //p')
        licence=$(apk list -I "${owner%-*-r*}" 2>/dev/null | head -n 1 | sed -n 's/.*} (\(.*\)) .*/\1/p')
        [ -z "$owner" ] || echo "$licence" >> "$ids"
    else
        package=$(dpkg -S "$path" 2>/dev/null | head -n 1 | cut -d: -f1)
        owner=${package:+$package-$(dpkg-query -W -f='${Version}' "$package")}
        licence="licenses/bundled/$package.copyright"
        [ -z "$package" ] || cp "/usr/share/doc/$package/copyright" "$texts/$package.copyright"
    fi

    if [ -z "$owner" ]; then
        made=$(made_here "$file")
        project=${made%%;*}
        heading=${made#*;}
        grep -q "^## $heading " "$dir/THIRD_PARTY_LICENSES.md" 2>/dev/null && [ -n "$made" ] \
            || { echo "FATAL: $file comes from no package and THIRD_PARTY_LICENSES.md has no entry for it" >&2; exit 1; }
        mkdir -p "$texts/$project"
        find "/usr/local/share/$project" -type f \( -iname 'COPYING*' -o -iname 'LICENSE*' -o -iname '*NOTICE*' \) \
            -exec cp {} "$texts/$project/" \;
        [ -n "$(ls "$texts/$project")" ] || { echo "FATAL: $project installed no licence" >&2; exit 1; }
        owner="built here"
        licence="licenses/bundled/$project/, THIRD_PARTY_LICENSES.md: $heading"
    fi
    case $owner in libstdc++-*|libgcc-*|libgomp-*) echo "GPL-3.0-or-later GCC-exception-3.1" >> "$ids" ;; esac
    echo "  $file  $owner  ($licence)" >> "$notes"
done

copy_texts "$ids" "$texts"
if grep -q GCC-exception "$ids"; then
    echo "libstdc++, libgcc_s and libgomp are under GCC's runtime library exception (GCC-exception-3.1)." >> "$notes"
fi
rm -f "$ids"

for file in "$dir"/lib/* "$dir"/plugins/*/*; do
    [ -f "$file" ] && [ ! -L "$file" ] || continue
    grep -q "^  $(basename "$file")  " "$notes" \
        || { echo "FATAL: $(basename "$file") has no notice in BUNDLED.txt" >&2; exit 1; }
done
