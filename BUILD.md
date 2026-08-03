# Building & Packaging (server)

Linux-only. Two presets: `linux-debug`, `linux-release`.

## Dependencies

```bash
sudo apt install cmake ninja-build qt6-base-dev libqt6sql6-mysql \
                  libncurses-dev libsodium-dev pkg-config
```

**MongoDB C++ driver (mongocxx/bsoncxx)** isn't packaged in the default Ubuntu
repos, so it needs to come from somewhere else - either built from source
(https://www.mongodb.com/docs/languages/cpp/cpp-driver/current/installation/)
or, if you're already running the old CMakeLists successfully, whatever
you've got installed already will keep working: `cmake/FindMongoCxx.cmake`
tries pkg-config first, then falls back to the same manual search
(`/usr/include/mongocxx/v_noabi`, `/usr/lib`) the old CMakeLists hardcoded.
If your install lives somewhere else entirely, point at it with
`-DMONGOCXX_ROOT_DIR=/path/to/install`.

## Build

```bash
cmake --preset linux-release
cmake --build --preset linux-release -j$(nproc)
```

This copies `assets/` and a starter `.env` (from `example-dotenv.txt`) next
to the binary, same as before - edit `build/linux-release/.env` before
running.

## Package & install

```bash
cpack --preset linux-release
```

This produces a single relocatable archive,
`build/linux-release/synapsys-server-0.1.0-Linux.tar.gz`. There's no
installer, no post-install hooks, and nothing touches your system outside
wherever you choose to extract it:

```bash
mkdir -p /opt/synapsys-server
tar -xzf build/linux-release/synapsys-server-0.1.0-Linux.tar.gz \
    -C /opt/synapsys-server --strip-components=1
```

You'll end up with:

```
/opt/synapsys-server/usr/bin/SynapSYS-Server
/opt/synapsys-server/usr/share/synapsys-server/assets/
/opt/synapsys-server/etc/synapsys-server/.env.example
```

Extract it wherever you like (`/opt`, your home directory, a container
image, it doesn't matter) - none of the paths inside are hardcoded to a
particular prefix.

There's no dedicated system user, no dependency auto-install, and no
service manager integration. If you want the server to survive reboots or
restart on crash, that's now entirely up to you: a systemd unit, a runit
service, a supervisord entry, tmux/screen, whatever your setup already
uses. Just point it at wherever you extracted the archive.

Set up a real `.env` before running:

```bash
cp /opt/synapsys-server/etc/synapsys-server/.env.example \
   /opt/synapsys-server/etc/synapsys-server/.env
$EDITOR /opt/synapsys-server/etc/synapsys-server/.env
chmod 600 /opt/synapsys-server/etc/synapsys-server/.env
```

`SERVER_IDENTITY_SEED_B64` needs a real value before the server will start -
generate one with the (opt-in) `idKeygen` tool:

```bash
cmake --preset linux-release -DBUILD_TOOLS=ON
cmake --build --preset linux-release --target idKeygen
./build/linux-release/idKeygen   # paste the printed line into .env, then discard the binary
```

### Running it

Unlike the client, this app resolves `.env` and `invite_codes.json` as
paths relative to the process's **current working directory**, not
`applicationDirPath()` (see `dotenv.h` / `Server.cpp`). So wherever you run
the binary from needs to actually contain (or symlink to) your real `.env`.
With nothing left to enforce a fixed working directory for you (no
systemd unit, no desktop launcher `cd`-ing first), that's now on you to get
right at invocation time. The simplest approach:

```bash
cd /opt/synapsys-server/etc/synapsys-server
/opt/synapsys-server/usr/bin/SynapSYS-Server
```

or wrap that in whatever service definition you end up writing.

One known wrinkle worth knowing about: `invite_codes.json` is a
runtime-generated *state* file but it'll land wherever you run the binary
from, because its path is hardcoded as `"invite_codes.json"` in
`Server.cpp` with no override, same as `.env`'s lookup. If you'd rather it
live somewhere like `/var/lib` instead of next to your config, that's a
small source change (accept a configurable path, or `chdir()` differently
before opening it) rather than a build system one.

### Uninstalling

```bash
rm -rf /opt/synapsys-server
```

Nothing else on the system was touched, so that's the whole thing.