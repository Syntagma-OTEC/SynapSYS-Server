#!/bin/sh
# Builds what a release carries, into dist/:
#
#   synapsys-server-VERSION-linux-ARCH.tar.gz        glibc: built on Debian 13, the MongoDB
#                                                    drivers and libsodium in lib/
#   synapsys-server-VERSION-linux-musl-ARCH.tar.gz   musl: built on Alpine, Qt and every
#                                                    other library in lib/
#   synapsys-server-VERSION-docker-ARCH.tar.gz       the image, which is the musl archive on
#                                                    Alpine, with compose.yaml, setup.sh,
#                                                    README.md and the backup, restore and
#                                                    upgrade scripts to run it
#   synapsys-server-VERSION-alpine-sources.tar.gz    the source of every GPL, LGPL or MPL
#                                                    package the musl archive and the image carry
#   SHA256SUMS
#
# Each is compiled once: the image is made from the musl build's cache.
# Needs only Docker with BuildKit. From anywhere in the source tree:
#
#   packaging/release.sh [VERSION]      (the project's version if left out)

set -eu
cd "$(dirname "$0")/.."

version=${1:-$(sed -n 's/^[[:space:]]*VERSION \([0-9][0-9.]*\)$/\1/p' CMakeLists.txt | head -n 1)}
machine=$(uname -m)
# Where the server says its source is: a nightly's commit; a release's tag, CMake's default.
case $version in *-nightly.*) ref=commit/${version##*.} ;; *) ref= ;; esac
dist=dist

rm -rf "$dist"
mkdir -p "$dist"

docker build -f packaging/linux/Dockerfile.tarball \
    --build-arg "SYNAPSYS_PACKAGE_VERSION=$version" --build-arg "SYNAPSYS_SOURCE_REF=$ref" \
    --output "type=local,dest=$dist" .

docker build -f packaging/docker/Dockerfile --target tarball \
    --build-arg "SYNAPSYS_PACKAGE_VERSION=$version" --build-arg "SYNAPSYS_SOURCE_REF=$ref" \
    --output "type=local,dest=$dist" .

docker build -f packaging/docker/Dockerfile --target sources \
    --build-arg "SYNAPSYS_PACKAGE_VERSION=$version" --build-arg "SYNAPSYS_SOURCE_REF=$ref" \
    --output "type=local,dest=$dist" .
docker build -f packaging/docker/Dockerfile --target image \
    --build-arg "SYNAPSYS_PACKAGE_VERSION=$version" --build-arg "SYNAPSYS_SOURCE_REF=$ref" \
    -t synapsys-server:latest -t "synapsys-server:$version" .

name=synapsys-server-$version-docker-$machine
stage=$(mktemp -d)
mkdir "$stage/$name"

cp packaging/docker/compose.yaml packaging/docker/setup.sh packaging/docker/README.md "$stage/$name/"
cp packaging/synapsys-ops.sh packaging/synapsys-backup packaging/synapsys-restore packaging/synapsys-upgrade "$stage/$name/"
docker save synapsys-server:latest -o "$stage/$name/synapsys-server.image.tar"
tar -C "$stage" --owner=0 --group=0 -czf "$dist/$name.tar.gz" "$name"
rm -rf "$stage"

cd "$dist"
sha256sum -- *.tar.gz > SHA256SUMS
cat SHA256SUMS
