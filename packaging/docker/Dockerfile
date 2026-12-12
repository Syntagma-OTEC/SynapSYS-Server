# SynapSYS-Server for musl, built on Alpine from this source tree, in two forms:
#
#   docker build -f packaging/docker/Dockerfile --target tarball --output type=local,dest=dist .
#   docker build -f packaging/docker/Dockerfile -t synapsys-server .
#
# The first writes the musl .tar.gz a release carries, for musl systems such
# as Alpine or Chimera Linux. Everything the server loads travels with it
# except musl itself: Qt (Core, Network, Sql) and its MariaDB and TLS plugins,
# the MariaDB connector, the MongoDB drivers, libstdc++ and the rest, so a
# system whose C++ library is another one (Chimera's libc++), or whose Qt has
# no MariaDB driver (Chimera's), runs it all the same. Qt's SQLite driver comes
# too: the relay's allowlist for calls across links is a SQLite file (TURN_DB). The second is the
# Docker image: that same tarball on Alpine, built from the same compile.
# compose.yaml beside this file runs the image; README.md there walks through
# the first start.
#
# SYNAPSYS_PACKAGE_VERSION names the archive (the project's version if empty).
# SYNAPSYS_SOURCE_REF is where the server says its source is: the commit for a nightly, the version's tag if empty.

ARG ALPINE_IMAGE=alpine:3.22

FROM ${ALPINE_IMAGE} AS build

RUN apk add --no-cache \
        build-base cmake samurai pkgconf curl patchelf tar spdx-licenses-text tzdata \
        qt6-qtbase-dev qt6-qtbase-mysql qt6-qtbase-sqlite libpng-dev libsodium-dev ncurses-dev openssl-dev zlib-dev

# Before the source, so a change to it does not build the drivers again.
COPY --chmod=755 packaging/docker/mongo-drivers.sh /usr/local/bin/
RUN mongo-drivers.sh

COPY . /src/server

# The unit tests run before the archive is made, as in the glibc build; tzdata holds the zones they use.
ARG SYNAPSYS_SOURCE_REF=
RUN cmake -S /src/server -B /src/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        ${SYNAPSYS_SOURCE_REF:+-DSYNAPSYS_SOURCE_REF=$SYNAPSYS_SOURCE_REF} \
        -DSYNAPSYS_BUILD_TESTS=ON -DENABLE_PACKAGING=ON \
        -DCMAKE_INSTALL_RPATH='$ORIGIN/lib' -DCMAKE_INSTALL_RPATH_USE_LINK_PATH=OFF \
 && cmake --build /src/build \
 && QT_QPA_PLATFORM=offscreen ctest --test-dir /src/build -LE protocol --output-on-failure -j"$(nproc)" \
 && cd /src/build \
 && cpack -G TGZ

ARG SYNAPSYS_PACKAGE_VERSION=

# lib/ holds every library the binary and the plugins load, found by ldd;
# each finds the next beside itself, the plugins two folders up. qt.conf tells
# Qt its plugins are beside the binary. BUNDLED.txt (bundle-notices.sh) says
# which package each file came from and under which licence, with the texts in
# licenses/bundled/, and stops the build at a file without one.
RUN cd /src/build \
 && built=$(basename "$(ls synapsys-server-*.tar.gz)" .tar.gz) \
 && version=${SYNAPSYS_PACKAGE_VERSION:-$(echo "$built" | cut -d- -f3)} \
 && name=synapsys-server-$version-linux-musl-$(uname -m) \
 && mkdir -p unpacked /out \
 && tar -C unpacked -xzf "$built.tar.gz" \
 && { [ "$built" = "$name" ] || mv "unpacked/$built" "unpacked/$name"; } \
 && dir="unpacked/$name" \
 && mkdir -p "$dir/lib" "$dir/plugins/sqldrivers" "$dir/plugins/tls" \
 && plugins="/usr/lib/qt6/plugins/sqldrivers/libqsqlmysql.so /usr/lib/qt6/plugins/sqldrivers/libqsqlite.so /usr/lib/qt6/plugins/tls/libqopensslbackend.so" \
 && for plugin in $plugins; do cp "$plugin" "$dir/plugins/$(basename "$(dirname "$plugin")")/"; done \
 && printf '[Paths]\nPlugins = plugins\n' > "$dir/qt.conf" \
 && for object in "$dir/SynapSYS-Server" "$dir"/plugins/*/*.so; do \
        ldd "$object" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'; \
    done | sort -u | grep -v 'ld-musl\|libc.musl' > /tmp/libs \
 && while read -r path; do cp -L "$path" "$dir/lib/$(basename "$path")"; done < /tmp/libs \
 && { cat /tmp/libs; printf '%s\n' $plugins; } | sh /src/server/packaging/bundle-notices.sh "$dir" \
 && echo "Qt is Alpine's own build of it, dynamically linked and replaceable. The source of every package above under the GPL, LGPL or MPL, at the version bundled, is in synapsys-server-$version-alpine-sources.tar.gz in the same release." >> "$dir/BUNDLED.txt" \
 && patchelf --set-rpath '$ORIGIN/lib' "$dir/SynapSYS-Server" \
 && for lib in "$dir"/lib/*; do patchelf --set-rpath '$ORIGIN' "$lib" && strip --strip-unneeded "$lib"; done \
 && for plugin in "$dir"/plugins/*/*.so; do patchelf --set-rpath '$ORIGIN/../../lib' "$plugin"; done \
 && tar -C unpacked --owner=0 --group=0 -czf "/out/$name.tar.gz" "$name" \
 && mv "$dir" /opt/synapsys


# The tarball alone: docker build --target tarball --output type=local,dest=dist .
FROM scratch AS tarball
COPY --from=build /out/ /


# The image: Alpine, and what the tarball holds, the very folder it was packed
# from. Nothing else of Alpine's runs the server; it brings certificates for
# the server's own HTTPS requests, time zones, and the terminal descriptions
# its console needs.
FROM ${ALPINE_IMAGE} AS image

COPY --from=build /opt/synapsys/ /opt/synapsys/
COPY packaging/bundle-notices.sh /tmp/
RUN apk add --no-cache ca-certificates tzdata ncurses-terminfo-base \
 && apk list -I 2>/dev/null > /tmp/installed \
 && apk add --no-cache --virtual .notices spdx-licenses-text \
 && sh /tmp/bundle-notices.sh --image /opt/synapsys/licenses/image < /tmp/installed \
 && apk del .notices && rm /tmp/bundle-notices.sh /tmp/installed
RUN ! ldd /opt/synapsys/SynapSYS-Server 2>&1 | grep -E 'not found|Error' \
 && mkdir -m 700 /data && chown 10001:10001 /data

COPY --chmod=755 packaging/docker/entrypoint.sh /usr/local/bin/synapsys-entrypoint

# A user of its own; compose.yaml runs it as the operator's user instead, so
# the files in data/server stay theirs.
USER 10001:10001
WORKDIR /data
VOLUME /data

EXPOSE 1644/tcp

ENTRYPOINT ["/usr/local/bin/synapsys-entrypoint"]


# The source of every package the musl tarball and the image carry under the
# GPL, LGPL or MPL, at the versions they carry (alpine-sources.sh):
#   docker build -f packaging/docker/Dockerfile --target sources --output type=local,dest=dist .
FROM ${ALPINE_IMAGE} AS fetch-sources

RUN apk add --no-cache curl git tar
COPY --from=image /lib/apk/db/installed /tmp/image.db
COPY --from=build /lib/apk/db/installed /tmp/build.db
COPY --from=build /opt/synapsys/BUNDLED.txt /tmp/
COPY --chmod=755 packaging/docker/alpine-sources.sh /usr/local/bin/
RUN name=$(sed -n 's/.* is in \(synapsys-server-.*-alpine-sources\.tar\.gz\) .*/\1/p' /tmp/BUNDLED.txt) \
 && [ -n "$name" ] \
 && { sed -n 's/^  [^ ]*  \([^ ]*\)  (.*/\1/p' /tmp/BUNDLED.txt; \
      awk '/^P:/ { p = substr($0, 3) } /^V:/ { print p "-" substr($0, 3) }' /tmp/image.db; } \
    | alpine-sources.sh "/out/$name" /tmp/image.db /tmp/build.db

FROM scratch AS sources
COPY --from=fetch-sources /out/ /
