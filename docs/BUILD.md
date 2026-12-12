# Building & Packaging (server)

Linux only, on glibc or musl, with GCC or Clang, and GNU, BusyBox or BSD
userland tools alike.

| Preset                | What it does                         |
|-----------------------|--------------------------------------|
| `linux-release`       | Optimized build with the default C++ compiler |
| `linux-debug`         | Same, unoptimized, for debugging     |
| `linux-clang-release` | Optimized build with Clang           |
| `linux-clang-debug`   | Same, unoptimized                    |

List them any time with `cmake --list-presets`.

## Requirements

- CMake 3.21 or newer, and Ninja
- A C++17 compiler: GCC or Clang
- Qt 6.8 or newer: Core, Network, Sql, and at runtime its MySQL/MariaDB
  driver plugin (QMYSQL); Gui only for the tests
- libpng 1.6.24 or newer
- libsodium
- ncurses, the wide-character build (`ncursesw`)
- The MongoDB C++ driver, mongocxx/bsoncxx 4.x (tested with 4.3.1)
- pkg-config

Configure stops early if Qt is older than 6.8. Debian 13, Ubuntu 25.04,
Fedora 42, Alpine 3.22 and later, and Chimera Linux all have it. Ubuntu 24.04 LTS and Debian 12
ship Qt 6.4, which is too old.

## Dependencies

**Arch / Arch-based (pacman)**

```bash
sudo pacman -S --needed cmake ninja pkgconf qt6-base mariadb-libs \
                         libpng libsodium ncurses mongo-c-driver
```

Arch's own repositories carry the MongoDB C driver; the C++ driver comes from
the AUR (`mongo-cxx-driver`) or from source, as below.

`qt6-base` contains the QMYSQL plugin; `mariadb-libs` is what it loads.

**Debian 13 / Ubuntu 25.04 and later (apt)**

```bash
sudo apt install cmake ninja-build pkg-config qt6-base-dev libqt6sql6-mysql \
                  libpng-dev libsodium-dev libncurses-dev
```

**Fedora (dnf)**

```bash
sudo dnf install cmake ninja-build pkgconf qt6-qtbase-devel qt6-qtbase-mysql \
                  libpng-devel libsodium-devel ncurses-devel
```

**Alpine 3.22 and later (apk)**

```bash
sudo apk add build-base cmake samurai pkgconf qt6-qtbase-dev qt6-qtbase-mysql \
             libpng-dev libsodium-dev ncurses-dev openssl-dev zlib-dev
```

**Chimera Linux (apk, as root)**

```bash
apk add clang cmake ninja pkgconf qt6-qtbase-devel libpng-devel libsodium-devel ncurses-devel \
        openssl3-devel zlib-ng-compat-devel libarchive-progs
```

Chimera packages no MariaDB or MySQL client, and its Qt ships only the SQLite
driver. The server builds and its tests pass there, but it cannot reach
MariaDB until MariaDB Connector/C and Qt's QMYSQL plugin are built from
source. `libarchive-progs` provides `tar`, which Chimera's base system does
not have.

Add `clang` to any of these to build with Clang. On Chimera it is the only
compiler, and the default.

### The MongoDB C++ driver

Arch has a current one in the AUR, not in its own repositories. Debian, Ubuntu
and Fedora either do not package it or package an older major version; Alpine
and Chimera do not package it at all. Building it from source is the same
everywhere (on Arch, the C driver from `pacman` will do). Version 4.3.1 needs
version 2.3 or newer of the C driver, so build that first. The C++ driver must
use the standard library's `string_view` and `optional` (C++17), as the
server does, or the server does not compile against it:

```bash
wget https://github.com/mongodb/mongo-c-driver/releases/download/2.3.0/mongo-c-driver-2.3.0.tar.gz
tar xzf mongo-c-driver-2.3.0.tar.gz && cd mongo-c-driver-2.3.0
sed -i.orig 's/"-Werror -DCMAKE_CXX_LINK_EXECUTABLE/"-DCMAKE_CXX_LINK_EXECUTABLE/' \
    src/libmongoc/CMakeLists.txt
cmake -S . -B _build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DENABLE_TESTS=OFF -DENABLE_EXAMPLES=OFF -DBUILD_TESTING=OFF
cmake --build _build && sudo cmake --install _build
cd ..

wget https://github.com/mongodb/mongo-cxx-driver/releases/download/r4.3.1/mongo-cxx-driver-r4.3.1.tar.gz
tar xzf mongo-cxx-driver-r4.3.1.tar.gz && cd mongo-cxx-driver-r4.3.1
cmake -S . -B _build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_VERSION=4.3.1 -DENABLE_TESTS=OFF -DBUILD_TESTING=OFF \
      -DCMAKE_CXX_STANDARD=17 -DBSONCXX_POLY_USE_STD=ON
cmake --build _build && sudo cmake --install _build
```

Three things in there are not optional:

- The `sed` line: version 2.3.0 of the C driver passes `-Werror` where CMake
  only takes settings, and CMake 4 refuses it as an unknown warning category.
  CMake 3 ignored it. The line removes it and nothing else.
- `_build`, not `build`: the C driver keeps its own CMake modules in a source
  directory called `build`, so deleting a build directory of that name to
  start over deletes them too.
- `-DBUILD_VERSION`: the release tarball has no git history to work the
  version out from.

Both install into `/usr/local`. Chimera has neither `wget` nor `curl` in its
base system; fetch the two tarballs however you like.

`cmake/FindMongoCxx.cmake` finds the driver through its own CMake package
first, then pkg-config, then a manual search. For an install somewhere else
entirely, point at it with `-DMONGOCXX_ROOT_DIR=/path/to/prefix`. The
installed server binary keeps a run path to wherever the driver was linked
from, so a driver in `/usr/local/lib64`, which Fedora does not search, is
still found when the server starts.

## Build

```bash
cmake --preset linux-release
cmake --build --preset linux-release -j$(nproc)
```

This copies `assets/` and, if there is none yet, a starter `.env` (from
`env.example`) next to the binary. Edit `build/linux-release/.env` before
running. An existing `.env` is never overwritten.

Run the unit tests with `./runtest.sh` (debug preset), or
`./runtest.sh linux-clang-debug`. The release presets build no tests.

### With Clang

```bash
cmake --preset linux-clang-release
cmake --build --preset linux-clang-release -j$(nproc)
```

Or pass `-DCMAKE_CXX_COMPILER=clang++` to any configure. Two things to know:

- Clang must use the same C++ standard library as Qt and the MongoDB driver
  were built with: libstdc++ on most distributions, libc++ on Chimera, and in
  each case Clang's default there, so there is nothing to pass. Don't add
  `-stdlib=libc++` unless Qt and the driver were built with libc++ too.
- Release builds use ThinLTO under Clang. That needs `lld` or LLVM's gold
  plugin; with neither, configure reports that LTO is not supported and the
  build goes ahead without it.

### On musl (Alpine, Chimera)

Nothing in the code depends on glibc, so a musl build is an ordinary build.
Two things differ from glibc, and the build handles both:

- musl gives each thread a 128 KiB stack where glibc gives 8 MiB. The server
  links with `-z stack-size=8388608`, which musl honours for every thread
  and glibc ignores, so threads get the same 8 MiB on both.
- Alpine's compiler applies `_FORTIFY_SOURCE` through fortify-headers. The
  build sets its own level after undefining the default, so there is no
  redefinition warning.

A binary built against glibc does not run on musl, nor the other way round,
which is why the package name says which one it is for (see below).

### Hardening

Release, RelWithDebInfo and MinSizeRel builds get stack protector, stack
clash protection, control-flow protection (CET on x86, BTI/PAC on AArch64),
`_FORTIFY_SOURCE=3`, standard library assertions, full RELRO and a
non-executable stack. Every build is position-independent and gets the 8 MiB
thread stack. Each flag is checked against the compiler and linker first, so
a toolchain that lacks one builds without it instead of failing. The details
are in `cmake/Hardening.cmake`.

LTO is on by default for Release builds where supported (`-DENABLE_LTO=OFF`
to turn it off).

## Package

```bash
cpack --preset linux-release
```

This produces `build/linux-release/synapsys-server-<version>-linux-<cpu>.tar.gz`,
or `...-linux-musl-<cpu>.tar.gz` from a musl build. Binaries in it are
stripped.

A package runs on systems with the same C library, the same CPU architecture,
and libraries at least as new as the ones it was built against. To serve
older distributions, build the package on the oldest one you target, in a
container for example.

## Install & run

Extract it wherever you like (on Chimera, `tar` comes from
`libarchive-progs`):

```bash
tar -xzf synapsys-server-1.0.0-linux-x86_64.tar.gz
cd synapsys-server-1.0.0-linux-x86_64
```

That gives you a single flat directory:

```
synapsys-server-1.0.0-linux-x86_64/
├── SynapSYS-Server
├── env.example
├── assets/
│   └── icon.png
├── README.md              every .env setting, console commands, roles
├── SECURITY.md
├── LICENSE, ADDITIONAL_TERMS.md, TRADEMARKS.md, THIRD_PARTY_LICENSES.md
└── licenses/
```

Copy the template to a real `.env` and edit it before running:

```bash
cp env.example .env
chmod 600 .env
$EDITOR .env
```

No key is made here: on its first start the server makes the data key and
keeps it in `server.key`, wrapped under the passphrase you choose then, and
makes its identity key (the one clients pin) and keeps it in
`server.identity`, sealed under the data key. Keep both files wherever the
database backups are kept, and the passphrase somewhere safe; the backups
cannot be read without them.

### Running it

`.env` and `invite_codes.json` are both resolved as paths relative to the
process's **current working directory**, not `applicationDirPath()` (see
`dotenv.h` / `Server.cpp`). Since everything lives in one flat directory,
that's automatic as long as you run the binary from inside it:

```bash
./SynapSYS-Server
```

`invite_codes.json` is a runtime-generated *state* file, and it'll be
created right there next to `.env` the first time the server needs it.

It asks for the server passphrase before it does anything else, at every
start, so it never starts unattended: after a crash or a reboot it waits for
someone to type it. The simplest way to keep it running is a terminal that
stays open, such as tmux or screen, as the server's own user. Without a
terminal it reads the passphrase as the first line of its standard input;
feeding it from a file on the same machine works, but puts the passphrase
next to the data it protects.

Run it as a user of its own, never as root: it reads pictures and
everything else that anyone sends it, and whatever goes wrong in that
should have as little of the machine as possible to go wrong in. It refuses
to start as root unless `SYNAPSYS_ALLOW_ROOT=1` is set, for a container
that is itself the boundary. The directory should be that user's and
writable by nobody else; the server refuses a `.env` that is not.

An example systemd unit, with the directory in `/opt/synapsys` owned by a
`synapsys` user (`useradd --system --home /opt/synapsys synapsys`). It runs
the console on a virtual terminal of its own, where the passphrase is typed
after each start (switch to it with Ctrl+Alt+F6, or `chvt 6`). Keep the login
prompt off that terminal first, with `systemctl mask getty@tty6`:

```ini
[Unit]
Description=SynapSYS server
After=network-online.target mariadb.service mongod.service
Wants=network-online.target

[Service]
User=synapsys
Group=synapsys
WorkingDirectory=/opt/synapsys
ExecStart=/opt/synapsys/SynapSYS-Server
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty6
TTYReset=yes
TTYVHangup=yes
Restart=on-failure
TimeoutStopSec=30
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/opt/synapsys
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallArchitectures=native
UMask=0077

[Install]
WantedBy=multi-user.target
```

`systemctl stop synapsys` stops the server as `/shutdown 0` at its console
does: members are told, and connections close in order. `TimeoutStopSec=30`
gives it the time for that.

The default port (1644) needs no privileges. To listen on one address only,
such as the loopback behind a proxy, set `BIND_ADDRESS` in `.env`.

### Uninstalling

```bash
rm -rf synapsys-server-1.0.0-linux-x86_64
```

That's the whole footprint. Nothing else on the system gets touched.
