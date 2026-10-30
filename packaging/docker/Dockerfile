# SynapSYS-Server in a container, built from this source tree:
#
#   docker build -f packaging/docker/Dockerfile -t synapsys-server .
#
# compose.yaml beside this file runs it with its databases, LiveKit and the
# TLS front before LiveKit; README.md there walks through the first start.

ARG DEBIAN_IMAGE=debian:13-slim

FROM ${DEBIAN_IMAGE} AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates curl build-essential cmake ninja-build pkg-config \
        qt6-base-dev libqt6sql6-mysql libsodium-dev libncurses-dev libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

# Debian does not package the MongoDB drivers new enough; built as BUILD.md
# builds them, from release tarballs checked against these hashes.
ARG MONGOC_VERSION=2.3.0
ARG MONGOC_SHA256=0ef2c33345482d444ef766ebf3f066b4596bd6867a24ab6889b76dd51cb23878
ARG MONGOCXX_VERSION=4.3.1
ARG MONGOCXX_SHA256=39cbb5010b27eb00b4e947ad5e7d368acd966cd773834a10923d4f008f85b0a2

WORKDIR /src

RUN curl -fsSLo mongo-c.tar.gz \
        https://github.com/mongodb/mongo-c-driver/releases/download/${MONGOC_VERSION}/mongo-c-driver-${MONGOC_VERSION}.tar.gz \
 && echo "${MONGOC_SHA256}  mongo-c.tar.gz" | sha256sum -c - \
 && tar xzf mongo-c.tar.gz \
 && cd mongo-c-driver-${MONGOC_VERSION} \
 && sed -i.orig 's/"-Werror -DCMAKE_CXX_LINK_EXECUTABLE/"-DCMAKE_CXX_LINK_EXECUTABLE/' src/libmongoc/CMakeLists.txt \
 && cmake -S . -B _build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DENABLE_TESTS=OFF -DENABLE_EXAMPLES=OFF -DBUILD_TESTING=OFF \
 && cmake --build _build \
 && cmake --install _build

RUN curl -fsSLo mongo-cxx.tar.gz \
        https://github.com/mongodb/mongo-cxx-driver/releases/download/r${MONGOCXX_VERSION}/mongo-cxx-driver-r${MONGOCXX_VERSION}.tar.gz \
 && echo "${MONGOCXX_SHA256}  mongo-cxx.tar.gz" | sha256sum -c - \
 && tar xzf mongo-cxx.tar.gz \
 && cd mongo-cxx-driver-r${MONGOCXX_VERSION} \
 && cmake -S . -B _build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_VERSION=${MONGOCXX_VERSION} -DENABLE_TESTS=OFF -DBUILD_TESTING=OFF \
        -DCMAKE_CXX_STANDARD=17 -DBSONCXX_POLY_USE_STD=ON \
 && cmake --build _build \
 && cmake --install _build

COPY . /src/server

RUN cmake -S /src/server -B /src/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DSYNAPSYS_BUILD_TESTS=OFF -DENABLE_PACKAGING=OFF \
 && cmake --build /src/build \
 && cmake --install /src/build --prefix /opt/synapsys


FROM ${DEBIAN_IMAGE}

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates libqt6core6t64 libqt6gui6 libqt6network6 libqt6sql6 libqt6sql6-mysql \
        libsodium23 libncursesw6 libssl3t64 zlib1g \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/lib/ /usr/local/lib/
COPY --from=build /opt/synapsys/ /opt/synapsys/
COPY --chmod=755 packaging/docker/entrypoint.sh /usr/local/bin/synapsys-entrypoint

# Every library found, or the build stops here rather than at the first start.
RUN ldconfig \
 && ! ldd /opt/synapsys/SynapSYS-Server | grep 'not found' \
 && mkdir -m 700 /data && chown 10001:10001 /data

# A user of its own; compose.yaml runs it as the operator's user instead, so
# the files in data/server stay theirs.
USER 10001:10001
WORKDIR /data
VOLUME /data

EXPOSE 1644/tcp

ENTRYPOINT ["/usr/local/bin/synapsys-entrypoint"]
