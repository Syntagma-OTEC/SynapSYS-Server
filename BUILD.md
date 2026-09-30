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

This copies `assets/` and a starter `.env` (from `env.example`) next
to the binary, same as before - edit `build/linux-release/.env` before
running.

## Package & install

```bash
cpack --preset linux-release
```

This produces `build/linux-release/synapsys-server-0.1.0-Linux.tar.gz`.
Extract it wherever you like:

```bash
tar -xzf build/linux-release/synapsys-server-0.1.0-Linux.tar.gz
cd synapsys-server-0.1.0-Linux
```

That gives you a single flat directory:

```
synapsys-server-0.1.0-Linux/
├── SynapSYS-Server
├── idKeygen
├── assets/
│   ├── icon.png
│   └── user.png
└── .env.example
```

Copy the template to a real `.env` and edit it before running:

```bash
cp env.example .env
$EDITOR .env
chmod 600 .env
```

`SERVER_IDENTITY_SEED_B64` and `DATA_KEY_B64` need real values before the
server will start. `idKeygen` ships in the package for exactly this - run it
once, paste the printed lines into `.env`, then delete the binary (or leave
it, it's harmless idle):

```bash
./idKeygen   # paste the printed lines into .env
rm idKeygen  # optional, it has no further use after this
```

A server that already has its identity only needs the data key:
`./idKeygen --data-key` prints that line alone. Keep the data key wherever
the database backups are kept; they cannot be read without it.

If you're building from source directly rather than from the packaged
tarball, `idKeygen` is included by default (`BUILD_TOOLS` defaults to
`ON`) - build with `-DBUILD_TOOLS=OFF` if you specifically don't want it.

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

If you want this running as a long-lived service (survives reboots,
restarts on crash), that's on you to wire up with whatever your host
already uses, systemd, runit, supervisord, tmux, a container entrypoint.
Point it at this directory and run `SynapSYS-Server` from inside it.

### Uninstalling

```bash
rm -rf synapsys-server-0.1.0-Linux
```

That's the whole footprint. Nothing else on the system gets touched.