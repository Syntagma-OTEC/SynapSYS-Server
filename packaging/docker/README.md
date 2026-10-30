# SynapSYS-Server with Docker

`compose.yaml` here runs the server with everything it needs on one Linux
machine: MariaDB, MongoDB, LiveKit for voice and streaming calls, and a TLS
front (Caddy) before LiveKit with a self-signed certificate the clients pin.
No database, certificate or LiveKit setup by hand.

You need Docker with the Compose plugin (`docker compose version`) and
OpenSSL. The server's image is Alpine Linux with the release's musl tarball
in it, about 60 MB.

## Getting the image

**From a release**: download `synapsys-server-VERSION-docker-x86_64.tar.gz`
and check it against `SHA256SUMS`, then

```bash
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
name) and the server's name, then writes `.env` with fresh database passwords
and LiveKit keys, the certificate in `data/livekit-tls`, and the folder
`data/server`. Then:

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
Three wrong passphrases stop the server, and Docker starts it again at once,
asking anew.

Open the ports `.env` lists, on the firewall and on the router: the server's
`PORT`, and LiveKit's TLS, TCP, UDP and TURN ports. Everything else answers
only on `127.0.0.1`.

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

## What to back up

- `data/server`: the server's key, its identity (what clients pin), the
  Second Apoptosis code, invite codes and the log. Without the key and the
  passphrase, the encrypted data cannot be read again.
- `.env`: the passwords and LiveKit's keys.
- The databases, in the Docker volumes `synapsys_mariadb` and
  `synapsys_mongodb`, e.g. with `mariadb-dump` and `mongodump` through
  `docker compose exec`. `docker compose down` keeps them; `down -v`
  deletes them.

## Updating

From a release: `docker load -i` the new archive's image, then, in the
folder the server was set up in, `docker compose up -d` and `docker attach
synapsys`; it picks up the new image by its name. From the source:

```bash
git pull
docker compose up -d --build
docker attach synapsys
```

Keep `.env` and `data/` from before; a new archive's own `setup.sh` is only
for a new server.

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
