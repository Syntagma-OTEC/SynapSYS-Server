#!/bin/sh
# Builds the MongoDB drivers into /usr/local, as docs/BUILD.md does, from release
# tarballs checked against these hashes. Used by the Dockerfiles; --cxx-only
# builds only the C++ driver, over a C driver the system packages.

set -eu

MONGOC_VERSION=2.3.0
MONGOC_SHA256=0ef2c33345482d444ef766ebf3f066b4596bd6867a24ab6889b76dd51cb23878
MONGOCXX_VERSION=4.3.1
MONGOCXX_SHA256=39cbb5010b27eb00b4e947ad5e7d368acd966cd773834a10923d4f008f85b0a2

# Downloads $2 as $1, checks it against $3 and unpacks it.
fetch() {
    curl -fsSLo "$1" "$2"
    echo "$3  $1" | sha256sum -c -
    tar xzf "$1"
}

cd /tmp

if [ "${1:-}" != "--cxx-only" ]; then
    fetch mongo-c.tar.gz \
        "https://github.com/mongodb/mongo-c-driver/releases/download/$MONGOC_VERSION/mongo-c-driver-$MONGOC_VERSION.tar.gz" \
        "$MONGOC_SHA256"

    cd "mongo-c-driver-$MONGOC_VERSION"
    sed -i.orig 's/"-Werror -DCMAKE_CXX_LINK_EXECUTABLE/"-DCMAKE_CXX_LINK_EXECUTABLE/' src/libmongoc/CMakeLists.txt
    cmake -S . -B _build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DENABLE_TESTS=OFF -DENABLE_EXAMPLES=OFF -DBUILD_TESTING=OFF
    cmake --build _build
    cmake --install _build
    cd /tmp
fi

# The server needs the standard library's string_view and optional (C++17),
# not the driver's own stand-ins.
fetch mongo-cxx.tar.gz \
    "https://github.com/mongodb/mongo-cxx-driver/releases/download/r$MONGOCXX_VERSION/mongo-cxx-driver-r$MONGOCXX_VERSION.tar.gz" \
    "$MONGOCXX_SHA256"

cd "mongo-cxx-driver-r$MONGOCXX_VERSION"
cmake -S . -B _build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_VERSION="$MONGOCXX_VERSION" -DENABLE_TESTS=OFF -DBUILD_TESTING=OFF \
    -DCMAKE_CXX_STANDARD=17 -DBSONCXX_POLY_USE_STD=ON
cmake --build _build
cmake --install _build

cd /
rm -rf /tmp/mongo-*
