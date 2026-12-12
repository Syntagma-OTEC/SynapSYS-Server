# SynapSYS-Server with Docker

`compose.yaml` here runs the server with everything it needs on one Linux
machine: MariaDB, MongoDB, LiveKit for voice and streaming calls, a TLS
front (Caddy) before LiveKit with a self-signed certificate the clients pin,
and coturn, the relay members' calls with people on linked servers go
through. No database, certificate, LiveKit or relay setup by hand.

You need Docker with the Compose plugin (`docker compose version`) and
OpenSSL; the backup scripts need bash and flock (util-linux) too. The server's image is Alpine Linux with the release's musl tarball
in it, about 60 MB.

## Getting the image

**From a release**: download `synapsys-server-VERSION-docker-x86_64.tar.gz`,
`SHA256SUMS` and `SHA256SUMS.minisig`. Check the signature with the project's
key, `packaging/minisign.pub` in the source (key id `6487FA8A575BC746`, also
published outside the repository: compare the two), and the archive against
`SHA256SUMS`, then

```bash
minisign -Vm SHA256SUMS -p minisign.pub
sha256sum --ignore-missing -c SHA256SUMS
tar xzf synapsys-server-*-docker-x86_64.tar.gz
cd synapsys-server-*-docker-x86_64
docker load -i synapsys-server.image.tar
```

and leave out `--build` below. **From the source**: work in this folder of
the source tree; `--build` below builds the image from it.

## First start

In that folder, as the user who will own the server's files (not root):

```bash
./setup.sh
```

It asks for the address clients reach this machine by (a public IP or a host
name) and the server's name, then writes `.env` with fresh database passwords,
LiveKit keys and the relay's secrets, the certificate in `data/livekit-tls`,
and the folders `data/server` and `data/turn`. The relay listens on all of
this machine's addresses and is announced by its public one,
`TURN_EXTERNAL_IP` (the address itself, or what the host name resolves to; it
asks when neither works). To bind it to one address, set `TURN_RELAY_IP` in
`.env` (with `TURN_EXTERNAL_IP` as the public one it maps to). Then:

```bash
docker compose up -d --build     # from a release: docker compose up -d
docker attach synapsys
```

The server waits at its console for a passphrase: choose one at the first
start; type it at every start after, a reboot or a restart included. It opens
the key everything stored encrypted is under, and is never written down.
The prompt was shown before you attached, so the screen may stay empty: type
the passphrase and press Enter anyway (twice at the first start). `docker logs
synapsys` shows what the server said so far. `Ctrl-P Ctrl-Q` leaves the
console with the server running; `docker attach synapsys` comes back to it.
`docker compose stop` stops the server as `/shutdown 0` at its console does:
members are told, and connections close in order, within 30 seconds.
Three wrong passphrases stop the server, and Docker starts it again at once,
asking anew.

Open the ports `.env` lists, on the firewall and on the router: the server's
`PORT`, LiveKit's TLS, TCP, UDP and TURN ports, and the relay's `TURN_PORT`
(UDP and TCP) and `TURN_MIN_PORT` to `TURN_MAX_PORT` (UDP). Everything else
answers only on `127.0.0.1`.

## Settings

Every setting is in `.env` here, one file. The server's own `.env`
(`data/server/.env`) is written from it at every start, with the database and
LiveKit addresses filled in, so edit `.env` here, never that one. Any setting
from `env.example` or the server's README can be added. After a change:

```bash
docker compose up -d
docker attach synapsys
```

Comments go on lines of their own: a `#` after a value becomes part of it.

## Backups

`synapsys-backup` (beside `compose.yaml` in a release, `../synapsys-backup`
in the source tree) backs up both databases (the volumes `synapsys_mariadb`
and `synapsys_mongodb`), `.env` and `data/`, sealed so that only a key kept
away from this machine opens them. Once:

```bash
./synapsys-backup --new-key /media/usb/synapsys-backup.key
```

asks for a passphrase for that key, writes it to the file and adds
`BACKUP_PUBLIC_KEY` to `.env`. Keep the file and its passphrase off this
machine. Then `./synapsys-backup` writes `backups/synapsys-DATE-TIME.backup`
and keeps the newest seven; it asks for nothing, so cron can run it while the
server runs. Copy the backups elsewhere. What a backup holds and leaves out:
the server's README, "Backups, restore and upgrades".

To restore, here or on a new machine: unpack the release (or take this folder
of the source tree) and `docker load` the image, then in that folder

```bash
./synapsys-restore synapsys-DATE-TIME.backup /media/usb/synapsys-backup.key
docker compose up -d
docker attach synapsys
```

and type the server passphrase it had then. No `setup.sh`: the backup brings
`.env`. Over a server that holds data, `--force` replaces it.
`docker compose down` keeps the volumes; `down -v` deletes them.

## Updating

In the folder the server was set up in, from a release or from the source:

```bash
./synapsys-upgrade ~/synapsys-server-VERSION-docker-x86_64.tar.gz
git pull && ../synapsys-upgrade --build
```

It does not check the release's signature yet: verify the archive as under
[Getting the image](#getting-the-image) first. It stops the server, backs up,
loads the new image (and puts the release's
`compose.yaml`, README and scripts in place), then starts the new server in
your terminal: type the passphrase as at any start. Once it takes connections
it is stopped again; then `docker compose up -d` and `docker attach synapsys`.
If it ends before that, you choose to start it again or roll back: the old
image, files and databases come back. A server from before these scripts:
unpack the new release elsewhere, `docker load` its image, and run its
`synapsys-backup --new-key` and `synapsys-upgrade` by their path in the
server's folder. `.env` and `data/` stay as they are; a new archive's own
`setup.sh` is only for a new server. A server set up before the relay existed runs without it
until `.env` has the lines `setup.sh` writes under "The relay for calls with
people on linked servers" (`COMPOSE_PROFILES=relay`, `TURN_RELAY_IP` (empty),
`TURN_EXTERNAL_IP`, `TURN_URLS`, and `TURN_SECRET` and `TURN_CLI_PASSWORD`
from `openssl rand -hex 32`) and the folder `data/turn` belongs to
`SYNAPSYS_UID`: run `sudo ./setup.sh` once in the server's folder, which on a
server set up already only makes `data/turn` and gives it to that user (the
server warns at start while it cannot write there).

## How it is put together

- The server, LiveKit and Caddy use the host's network, as a plain install
  does: clients' real addresses reach the server's limits, and LiveKit's media
  and relay ports need no mapping. This needs Docker on Linux.
- MariaDB and MongoDB sit on a network of their own and are published only on
  `127.0.0.1` (`MARIADB_PORT`, `MONGO_PORT`). The server uses an account of
  its own in each, limited to the `synapsys` database.
- The server runs as the user `setup.sh` recorded, with a read-only root file
  system, no capabilities, and no way to gain privileges.
- LiveKit's signalling port stays on `127.0.0.1`; clients reach it through
  Caddy at `wss://PUBLIC_HOST:LIVEKIT_TLS_PORT`, pinned to `LIVEKIT_TLS_PIN`.
- coturn runs as the same user as the server, with a read-only root file
  system and no capabilities; its user database is `data/turn/turndb`, whose
  list of allowed peers the server keeps to the media addresses linked servers
  announce, never this server's own addresses. Its console answers only on
  `127.0.0.1`, for the server to cut the relay sessions of every call that
  ends. Without the console (`TURN_CLI`), credentials already handed out stay
  usable until they run out (eight hours), within coturn's quotas.
- The passwords in `.env` reach the database containers as environment
  variables, which anyone who may use Docker on this machine can read; that
  is the same as root there.

**LiveKit on the local network only.** LiveKit finds its public address by
itself; for a test where everyone is on the same network, set
`LIVEKIT_USE_EXTERNAL_IP=false`, and `LIVEKIT_NODE_IP` and `PUBLIC_HOST` to
this machine's LAN address.

**A new certificate** for the TLS front (the one `setup.sh` makes lasts 825
days): make it in `data/livekit-tls` under another name, add its fingerprint
to `LIVEKIT_TLS_PIN` after a comma and restart, then move it over `cert.pem`
and `key.pem`, `docker compose restart livekit-tls`, and drop the old
fingerprint.
