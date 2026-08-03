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
sudo dpkg -i build/linux-release/synapsys-server-0.1.0-Linux.deb
sudo apt install -f   # pulls in libqt6sql6-mysql etc. if missing
```

The postinst script creates a dedicated `synapsys` system user/group and
`/etc/synapsys-server` (mode 750, owned by that user). It does **not**
create or activate a live `.env` for you - copy the template and fill it in:

```bash
sudo cp /etc/synapsys-server/.env.example /etc/synapsys-server/.env
sudo $EDITOR /etc/synapsys-server/.env
sudo chown synapsys:synapsys /etc/synapsys-server/.env
sudo chmod 600 /etc/synapsys-server/.env
sudo systemctl enable --now synapsys-server
```

`SERVER_IDENTITY_SEED_B64` needs a real value before the server will start -
generate one with the (opt-in) `idKeygen` tool:

```bash
cmake --preset linux-release -DBUILD_TOOLS=ON
cmake --build --preset linux-release --target idKeygen
./build/linux-release/idKeygen   # paste the printed line into .env, then discard the binary
```

### Why `/etc/synapsys-server` and not next to the binary?

Unlike the client, this app resolves `.env` and `invite_codes.json` as
paths relative to the process's **current working directory**, not
`applicationDirPath()` (see `dotenv.h` / `Server.cpp`) - so "next to the
binary" (which is where the client's translations bug came from last time)
would've been wrong here too, just differently. The packaged systemd unit
sets `WorkingDirectory=/etc/synapsys-server` so both resolve there
consistently, and the desktop launcher `cd`s to the same place before
exec'ing, so running it by double-clicking the icon behaves the same as
running it as a service.

One known wrinkle worth knowing about: `invite_codes.json` is a
runtime-generated *state* file but it lands in `/etc` (a directory
conventionally reserved for config) because its path is hardcoded as
`"invite_codes.json"` in `Server.cpp` with no override, same as `.env`'s
lookup. Not incorrect, just a bit unconventional - if you want it under
`/var/lib` instead, that's a small source change (accept a configurable
path, or `chdir()` differently before opening it) rather than a build
system one.

### Desktop entry

Ships with `Terminal=true`, so the desktop environment opens whatever
terminal it's configured to use and runs the server in it - no hardcoded
`xterm`/`gnome-terminal`/etc. Requires `assets/icon.png` to exist at build
time for the launcher icon; until that's added, the package still builds
fine, just without an icon (`cmake` prints a warning at configure time as a
reminder).

### Uninstalling

```bash
sudo apt remove synapsys-server    # stops the service, leaves /etc/synapsys-server (and your .env) alone
sudo apt purge synapsys-server     # also removes /etc/synapsys-server and the synapsys user
```