# SynapSYS Server

Server for SynapSYS — a self-hosted chat platform for small, invite-only
communities. C++17 and Qt 6, Linux only.

**As the operator you can read every channel message on your instance. You
cannot read any direct message.** Both statements matter; see
[SECURITY.md](SECURITY.md) before running this for anyone but yourself.

**Status:** pre-1.0. Free software under the [AGPL-3.0](LICENSE).

## Requirements

| Component | Purpose |
|---|---|
| Qt 6 (Core, Network, Sql) | Framework |
| libpng | Reading and rewriting uploaded pictures |
| libsodium | Cryptography |
| MariaDB / MySQL | Accounts, roles and permissions, keys, DM mailboxes |
| MongoDB | Messages, channels, categories, attachments |
| mongo-cxx-driver | MongoDB access |
| ncurses | Operator console |
| Qt MySQL driver plugin | Runtime only (`libqt6sql6-mysql` on Debian/Ubuntu) |
| bash, flock (util-linux), MariaDB client, MongoDB Database Tools | The backup, restore and upgrade scripts (`mariadb-dump`, `mongodump`, `mongorestore` for a release archive install) |

That last one is a **runtime** dependency and is deliberately not bundled — see
[THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md) for why.

## Docker

The quickest start: [packaging/docker](packaging/docker/README.md) runs the
server with its databases, LiveKit and LiveKit's TLS front through Docker
Compose, from a release's image or from this source. One script writes every setting, password and certificate; you
choose the passphrase at the first start.

On Windows the server runs in WSL2, with Docker or the tarball: [WINDOWS.md](docs/WINDOWS.md).

## Building

See [BUILD.md](docs/BUILD.md). `packaging/release.sh` builds what a release
carries, with only Docker: two Linux `.tar.gz` archives, one for glibc
systems (Debian 13 and newer, Fedora, Arch and the like) and one for musl
systems (Alpine, Chimera), which carries its own Qt and libraries; and the
Docker image, which is the musl one on Alpine; the unit tests run first.
`.github/workflows/release.yml` puts them on the rolling "nightly" pre-release
on every push to master, and makes a release from every `v*` tag.

```bash
cmake --preset linux-release && cmake --build --preset linux-release
```

## Tests

```bash
./runtest.sh
```

## First run

**From a release tarball**, unpack it anywhere and run the server from that
folder. What it needs from the system besides MariaDB and MongoDB:

| Archive | Needs |
|---|---|
| `…-linux-x86_64` (glibc) | Qt 6.8 or newer (Core, Network, Sql) and its MySQL driver plugin, libpng, ncursesw, time zone data (`tzdata`) |
| `…-linux-musl-x86_64` | musl and time zone data (`tzdata`); Qt and every other library are in it (`BUNDLED.txt`) |

`…-alpine-sources.tar.gz` beside them holds the source of every GPL, LGPL or
MPL package the musl archive and the Docker image carry, at those versions.

1. **Configure `.env`** — copy `env.example` and fill it in, and make it
   readable by the server's user only (`chmod 600 .env`). The server refuses
   to start from a `.env` that other users can read; where access is
   controlled some other way, such as a container's secret mount, set
   `SYNAPSYS_ALLOW_SHARED_ENV=1` in the environment to start anyway.

2. **Start the server.** On its first start it asks you to choose a server
   passphrase (twice, at least 12 characters), makes a random data key and
   keeps it in `server.key`, wrapped under that passphrase, and makes the
   server's identity key, which clients pin, sealed under it in `server.identity`. From then on it
   asks for the passphrase at every start, before anything else happens. The
   schema is created and migrated automatically. The startup log prints your
   identity fingerprint — publish it so users can verify it on first connect.

3. **Log in as the owner.** On a first start with no accounts, the server
   creates the account `admin`, gives it the Owner role and prints a one-time
   password to the console — to the screen only, never to `LOG_FILE`. Run
   without a terminal (as a service), it writes the password to
   `console-secrets.txt` in its working directory instead, readable by the
   server's user alone: delete that file once you have logged in. Log in
   with it from the client; nothing else works until you have chosen your own
   password. Generate backup codes right after, from Settings → Profile &
   Settings → Security. The username can be changed like any other.

4. **Create invites.** Registration is invite-only. In the console:
   ```
   /invite [hours]
   ```
   or from the client, Administration → Create Invite, for anyone whose roles
   include Create Invites. Each member has at most 50 unused codes at a time
   (200 on the server in all), and may withdraw their own codes, or those of
   someone they outrank; the owner and Administrators may withdraw any.

## Configuration

| Key | Default | Notes |
|---|---|---|
| `PORT` | `1644` | Listen port |
| `WORKER_THREADS` | `16` | Threads that run logged-in members' requests. Above the core count on purpose: handlers block on the databases. |
| `LOGIN_THREADS` | password checks at once + 2 | Threads for connections that have not logged in yet, logins included. Password checks run at most half the cores at once, four at most; a crowd logging in waits on these and never in front of members who are already in. |
| `HEADLESS` | `0` | `1` runs without the ncurses console even with a terminal. Without one it goes headless on its own. |
| `MAX_CLIENTS` | `1000` | Concurrent connections, not members: a member on two devices holds two. Connections beyond it are refused with an error the client shows. Each one needs a file descriptor, so the open-file limit has to be above it. |
| `MAX_CONNECTIONS_PER_ADDRESS` | `32` | Connections one address may hold at once, so a single host cannot use up `MAX_CLIENTS` on its own. Raise it behind a proxy or NAT that many users share. |
| `ACCEPT_RATE_LIMIT` | `60` | New connections one address may open, at once and per ten seconds. Raise it behind a proxy or NAT that many users share. |
| `LOGIN_RATE_LIMIT` | `30` | Password logins one address may make, passed or failed, at once and per five minutes. Devices that logged in to their account before skip it. Raise it behind a proxy or NAT that many users share. |
| `LOGIN_NET_RATE_LIMIT` | `120` | The same for a whole /24 (IPv4) or /48 (IPv6). |
| `LOGIN_POW_THRESHOLD` | `100` | Password logins from devices new to their account, per ten seconds, server-wide, above which each one must carry a proof of work first, up to about a second of one core. `0` turns it off. |
| `PRELOGIN_TIMEOUT_SECS` | `30` | A connection that has not logged in by then is dropped. Logged-in connections are never timed out; TCP keepalive finds the dead ones. |
| `HANDSHAKE_TIMEOUT_SECS` | `5` | A connection that has not completed the handshake by then is dropped. A real client does it in one round trip. |
| `MAX_PRELOGIN_CONNECTIONS` | `MAX_CLIENTS / 4` | Connections that may be waiting to log in at once. Past it, the oldest of them is dropped to make room, so idle sockets cannot keep real clients out. |
| `MAX_PRELOGIN_PER_ADDRESS` | `4` | The same, per address. Raise it behind a proxy or NAT that many users share. |
| `SEND_STALL_SECS` | `15` | How long a client may take nothing at all of what is waiting for it before it is dropped (5 seconds at most before login). Sends never wait on a client: what it has not taken waits in its own queue, up to 8 MiB once logged in and 256 KiB before. |
| `SOCKET_SEND_BUFFER_KB` | `512` | Kernel send buffer per connection. Smaller means a client that stops reading is noticed sooner. |
| `CHAT_RATE_LIMIT` | `30` | Channel messages and other writes one account may make at once, and again every ten seconds, a few at a time: past it, a write waits for the next one to come back, about a third of a second. |
| `TYPING_RATE_LIMIT` | `20` | Typing and presence notices per account, at once and per ten seconds; past it they are dropped. |
| `QUERY_RATE_LIMIT` | `360` | Reads per account (history pages, unread queries, lists, pins and the like), at once and per minute. |
| `SEARCH_RATE_LIMIT` | `180` | Searches per account, at once and per minute. |
| `UPLOAD_RATE_LIMIT` | `60` | Uploads per account, at once and per ten minutes. |
| `GIF_RATE_LIMIT` | `120` | GIF searches per account, at once and per minute. |
| `TRANSFER_RATE_LIMIT` | `1200` | Attachment chunks of 256 KiB per account, at once and per minute. |
| `PREKEY_RATE_LIMIT` | `30` | Requests for others' direct-message keys per account, at once and per minute. |
| `PASSWORD_OP_RATE_LIMIT` | `6` | Actions that ask for an account's password again (a new password, new backup codes, setting or removing the Apoptosis Code, a recovery key, deleting the account) per account in ten minutes, correct passwords included. |
| `RECOVERY_RATE_LIMIT` | `10` | Account-recovery requests one address may make in ten minutes; past it, recovery is refused for ten minutes. |
| `MAX_SESSIONS_PER_ACCOUNT` | `5` | How many sessions one account may have at once, 1 to 50; a login past it is refused. |
| `RESUME_DAYS` | `30` | How many days a device stays logged in unused, 0 to 90, after which its password is asked again; it is asked after 90 days in any case. A device logs back in with a single-use token instead of its password, so a reconnect costs no password check. 0 turns this off. |
| `DB_POOL_SIZE` | `WORKER_THREADS + LOGIN_THREADS + 4` | MariaDB connections. Only threads borrow them, so more than that sits unused; fewer than the two thread counts together makes threads wait. |
| `MONGO_POOL_SIZE` | `WORKER_THREADS + LOGIN_THREADS + 4` | MongoDB connections, for each of the two pools (messages, attachments). A request that waits more than 30 seconds for one fails instead of hanging. |
| `USR_DB_*` | see `env.example` | MariaDB host, user, password, database, and driver options (`USR_DB_CONNECT_OPTIONS`). Once migrations and the seal pass are done, a read, a write or a reconnect that hears nothing back for 120 seconds fails (`MYSQL_OPT_READ_TIMEOUT`, `MYSQL_OPT_WRITE_TIMEOUT`, `MYSQL_OPT_CONNECT_TIMEOUT`); your own value for any of them here wins. |
| `MSG_DB_*` | see `env.example` | MongoDB URI, database, collections. An operation that hears nothing back for 120 seconds fails (`socketTimeoutMS=120000`); your own `socketTimeoutMS` in `MSG_DB_HOST` wins. |
| `MAX_ATTACHMENT_MB` | `25` | Largest file, video or image one message may carry, in MB, up to `4096`. Uploads are written to MongoDB a chunk at a time as they arrive, so this bounds disk, not memory; DM files wait there until their recipient collects them, so size the disk for it. Clients are told at login. |
| `MAX_ATTACHMENT_STORAGE_MB` | `2048` | Most attachment bytes one account may have stored at once, sent files and parked DM files together. Past it, uploads are refused with `STORAGE_QUOTA` until something of theirs is deleted. |
| `MAX_SYNC_LOG_MB` | `1024` | Most one account's sealed history on the server (the sync log its devices keep each other up to date with) may hold, entries and the direct-message files it keeps together, from `16` to `16384`. Past it the oldest kept files are let go of first, then appends are refused with `LOG_FULL` until a device folds the log. Each entry is up to 1 MB; MariaDB's `max_allowed_packet` must allow that (its default of 16 MB does). |
| `MAX_PLEXUS_LINKS` | `64` | How many Plexus links (other servers) this server may hold, `1` to `256`. |
| `PLEXUS_QUEUE_MAX_ITEMS` / `PLEXUS_QUEUE_MAX_MB` | `10000` / `256` | Most items and MB one link's queue may hold; a full queue refuses new items. One account may hold at most 1,000 items in it. |
| `PLEXUS_QUEUE_TTL_HOURS` | `168` | How long a queued item waits for its link before it is dropped. |
| `PLEXUS_LINK_RATE` / `PLEXUS_LINK_MB_PER_MIN` | `50` / `64` | What one linked server may send: frames a second (burst of four seconds' worth) and MB a minute (at least `8`). Five breaches in ten minutes pause the link until resumed by hand. |
| `PLEXUS_FILES_MAX_MB` | `2048` | Most MB of files pushed from one linked server that may be parked here at once. |
| `PLEXUS_ALLOW_PRIVATE` | `0` | `1` lets a link's name lead to a private address (a service record pointing inside your network). Off, such a link is refused; set it only when your linked servers really are on your own network. |
| `PLEXUS_MEDIA_ANY_ADDRESS` | `0` | `1` lets the relay send to any public address a linked server announces for its calls. Off, only addresses that link's own connections came from or went to are taken; the others show as refused on the Plexus page. |
| `MAX_HUBS_PER_SERVER` | `8` | Plexus Hubs this server may host, `1` to `64`. |
| `MAX_HUB_MEMBERS` | `5000` | Members one hosted hub may have, `1` to `50000`. |
| `MAX_HUB_SERVERS` | `32` | Servers one hosted hub may have, the host among them, `2` to `128`. |
| `MAX_HUB_FILES_MB` | `10240` | MB of files one hosted hub may hold (posts' files, and files parked for a post that has not come yet), `1` to `1048576`. Each file is also within `MAX_ATTACHMENT_MB` of the host and of the member's own server. |
| `MAX_HUB_CALL_MEMBERS` | `25` | People in one call of a hosted hub's voice or streaming channel at once, `2` to `100`. |
| `PLEXUS_HUB_CALL_SESSIONS_PER_LINK` | `32` | Hub call sessions over one link at once, each way (people of that server in calls hosted here; members here in calls hosted there), `1` to `128`; 128 in all on this server. Separate from `PLEXUS_CALLS_PER_LINK`. |
| `PLEXUS_TEST_HOOKS` | `0` | Test suite only: a test item kind, its request and short timers. Never on a real server. |
| `MAX_EMOJI` / `MAX_ANIMATED_EMOJI` / `MAX_STICKERS` | `50` / `50` / `30` | How many still emoji, animated emoji and stickers the server may keep, `0` to `500` each. Defaults only, like the pin limit: changed in the app under Server Settings → Limits. Emoji are up to 128 × 128 and 256 KB, stickers up to 320 × 320 and 512 KB. |
| `MSG_DELETE_MODE` | `soft` | `soft` keeps a tombstone (author id, channel, time), which clients are never sent; `hard` removes the document |
| `SERVER_KEY_FILE` | `server.key` | The data key, wrapped under the server passphrase. Made on the first start; needed, with the passphrase, to read the database or any backup of it. |
| `SERVER_IDENTITY_FILE` | `server.identity` beside `SERVER_KEY_FILE` | The server's identity key, which clients pin, sealed under the data key. Made on the first start; a `SERVER_IDENTITY_SEED_B64` from an older `.env` is moved into it then and its line taken out of the `.env`. Back it up with the key file: without it, every device sees an identity-changed warning. |
| `SYNAPSYS_APOPTOSIS` | `off` | `on` arms the Apoptosis Codes. Read once at start: changing it takes a restart. Clients are told before anyone registers. |
| `SECOND_APOPTOSIS_FILE` | `second-apoptosis` beside `SERVER_KEY_FILE` | The Argon2id hash of the console's Second Apoptosis code, set with `/second-apoptosis`. Mode 600, like the key file. |
| `SECOND_APOPTOSIS_DROP` | `off` | `on` makes Second Apoptosis also drop both databases (every MySQL table, the MongoDB database as a whole) once the key is destroyed, instead of leaving them sealed. Removes the readable leftovers (ids, times, names) along with the sealed data, at the cost of never being able to read them again, even with `server.key` restored from a backup. An invalid value refuses to start, like `SYNAPSYS_APOPTOSIS`. See SECURITY.md. |
| `CONSOLE_LOCK_MINUTES` | `15` | The console locks itself after this many minutes without a key, `1` to `1440`; the passphrase unlocks it. |
| `SERVER_NAME` | `Unnamed Server` | The server's name, shown to clients during the handshake. Only until the owner saves a profile in Server settings › Server profile; from then on the saved one is used and this line is not read. |
| `SERVER_ICON_PATH` | `assets/icon.png` | The server's picture, at most 256 KiB, sent to clients during the handshake. Only until the owner saves a profile, as above. |
| `MOTD` | `Welcome!` | Shown under the server's name after login. Only until the owner saves a profile, as above. |
| `SOURCE_URL` | this version's source | Where members find the source of this server: Source code in the server's menu opens it. An http:// or https:// address of at most 512 characters, or the server does not start. Leave it out unless you changed the server; see [Licence](#licence). |
| `SERVER_PROFILE_RATE_LIMIT` | `10` | Saves of the server profile (name, message of the day, picture) per hour, each sent to everyone online. |
| `KLIPY_API_KEY` | empty | GIF search via KLIPY; empty turns it off. Get one at klipy.com/developers |
| `KLIPY_CONTENT_FILTER` | `medium` | `off`, `low`, `medium` or `high` |
| `KLIPY_LOCALE` | empty | Regional results, e.g. `de_DE`; empty for KLIPY's default |
| `KLIPY_API_BASE` | `https://api.klipy.com/api/v1` | Where the KLIPY API is. Only for a stand-in during testing; anything not `https://` is refused unless it is on the loopback |
| `LIVEKIT_URL` | empty | Where clients reach LiveKit for calls, `wss://` with a host and port (e.g. `wss://203.0.113.7:7443`); `ws://` only on this machine or the local network. Empty turns voice and streaming off |
| `LIVEKIT_TLS_PIN` | empty | SHA-256 fingerprints of the certificate at `LIVEKIT_URL`, as `openssl x509 -noout -fingerprint -sha256 -in cert.pem` prints them, commas between them (up to 4, e.g. the next one before a change). Clients, and this server's own calls to that address, then accept that certificate and no other, so a self-signed one works. Needs `wss://` |
| `LIVEKIT_API_URL` | `LIVEKIT_URL` over `http`/`https` | Where this server reaches LiveKit's server API. Plain `http://` only on this machine or the local network, e.g. `http://127.0.0.1:7880` when LiveKit runs here |
| `LIVEKIT_API_KEY` | empty | The key from LiveKit's `keys:` setting |
| `LIVEKIT_API_SECRET` | empty | Its secret, at least 32 characters; never shared with clients |
| `LOG_FILE` | empty | Also log to this file; empty keeps logging to the console only |
| `LOG_MAX_MB` | `16` | Size at which the log file is rotated |
| `LOG_KEEP` | `5` | Rotated files kept, as `<LOG_FILE>.1` onwards |

## Voice and streaming calls

Calls run through [LiveKit](https://livekit.io), a media server beside this
one; this server only decides who may join and send. The steps below set up
LiveKit with Docker on the same machine, behind a small TLS front (Caddy) with
a self-signed certificate that this server pins, so no host name or
certificate authority is needed. Run them as a user who may use Docker.

**Any free ports will do.** The ports below (7880 to 7882, 3478, 7443) are only
examples. Pick whichever suit the machine; just use the same numbers
everywhere: `port`, `rtc.tcp_port`, `rtc.udp_port` and `turn.udp_port` in
`livekit.yaml`, the `:<port>` and `reverse_proxy` lines of the Caddyfile, the
ports in `LIVEKIT_URL` and `LIVEKIT_API_URL`, and the firewall and router.

**1. LiveKit.** Make a key pair and a config:

```bash
mkdir -p ~/livekit && cd ~/livekit
docker run --rm livekit/livekit-server:v1.13.10 generate-keys
```

Write `~/livekit/livekit.yaml`, with the generated key and secret:

```yaml
port: 7880                # signalling, reached only through the TLS front
bind_addresses: ["127.0.0.1"]
rtc:
  tcp_port: 7881          # media over TCP
  udp_port: 7882          # media over UDP
  use_external_ip: true   # behind a router: false, and node_ip: <public IP>
turn:
  enabled: true
  udp_port: 3478
keys:
  <API key>: <API secret>
room:
  empty_timeout: 300
  max_participants: 250
logging:
  level: info
```

```bash
docker run -d --name livekit --restart unless-stopped --network host \
  -v ~/livekit/livekit.yaml:/etc/livekit.yaml:ro livekit/livekit-server:v1.13.10 --config /etc/livekit.yaml
```

**2. The TLS front.** A certificate, a Caddyfile, and Caddy:

```bash
mkdir -p ~/livekit-tls/certs && cd ~/livekit-tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout certs/key.pem -out certs/cert.pem -days 825 -subj "/CN=livekit"
cat > Caddyfile <<'EOF'
{
	auto_https off
}

:7443 {
	tls /certs/cert.pem /certs/key.pem
	reverse_proxy 127.0.0.1:7880
}
EOF
docker run -d --name livekit-tls --restart unless-stopped --network host \
  -v ~/livekit-tls/Caddyfile:/etc/caddy/Caddyfile:ro -v ~/livekit-tls/certs:/certs:ro caddy:2
openssl x509 -in certs/cert.pem -noout -fingerprint -sha256
```

**3. This server's `.env`**, with the fingerprint the last command printed:

```
LIVEKIT_URL=wss://<public IP or host name>:7443
LIVEKIT_API_URL=http://127.0.0.1:7880
LIVEKIT_API_KEY=<API key>
LIVEKIT_API_SECRET=<API secret>
LIVEKIT_TLS_PIN=<AB:CD:… fingerprint>
```

Restart the server; its startup line says `Calls are on (LiveKit at wss://…)`,
or why they are off.
When LiveKit stops answering, this server stops waiting on it: after two
requests in a row go unanswered, calls are refused at once for five seconds,
then tried again.

**4. Ports.** Open, and forward on a router: TCP 7443 (signalling over TLS),
TCP 7881 and UDP 7882 (media), UDP 3478 (TURN). Port 7880 stays closed: only
Caddy and this server reach it, on 127.0.0.1. With ufw:

```bash
sudo ufw allow 7443/tcp && sudo ufw allow 7881/tcp && sudo ufw allow 7882/udp && sudo ufw allow 3478/udp
```

**A new certificate** (the one above lasts 825 days): add its fingerprint
first (`LIVEKIT_TLS_PIN=<old>,<new>`) and restart this server, then replace
`cert.pem` and `key.pem` and restart Caddy (`docker restart livekit-tls`),
then drop the old fingerprint. **With a host name** for LiveKit and ports
80 and 443 free, Caddy can get a trusted certificate instead: use
`livekit.example.org { reverse_proxy 127.0.0.1:7880 }` as the whole
Caddyfile, `LIVEKIT_URL=wss://livekit.example.org` and no `LIVEKIT_TLS_PIN`.

### Networks that let only port 443 through

Some networks (offices, schools, hotels, some mobile carriers) block
everything but web traffic, so calls cannot reach the ports above. LiveKit can
then carry the media as TURN over TLS on port 443, which looks like any other
secure web connection. Its clients are told about it when they join; nothing
changes in SynapSYS.

This needs **two host names** pointing at the machine (say
`livekit.example.org` and `turn.example.org`), **ports 80 and 443 free**, and
**certificates from a certificate authority**: the call engine checks the TURN
certificate against its own list of authorities, so a pinned self-signed one
does not work there. Caddy gets both certificates by itself. LiveKit always
names port 443 for TURN over TLS, so signalling and TURN share it, told apart
by host name; that takes Caddy's layer4 module, which LiveKit's own build of
Caddy has.

**1.** In `livekit.yaml`, give TURN the host name and a plain local port that
Caddy hands the TLS connections to:

```yaml
turn:
  enabled: true
  udp_port: 3478
  domain: turn.example.org
  tls_port: 5349          # plain TCP from Caddy; keep it closed
  external_tls: true      # Caddy does the TLS
```

Restart LiveKit (`docker restart livekit`).

**2.** Replace the TLS front with `~/livekit-tls/caddy.yaml`:

```yaml
storage:
  module: file_system
  root: /data
apps:
  tls:
    certificates:
      automate:
        - livekit.example.org
        - turn.example.org
  layer4:
    servers:
      main:
        listen: [":443"]
        routes:
          - match:
              - tls:
                  sni: ["turn.example.org"]
            handle:
              - handler: tls
              - handler: proxy
                upstreams:
                  - dial: ["127.0.0.1:5349"]
          - match:
              - tls:
                  sni: ["livekit.example.org"]
            handle:
              - handler: tls
                connection_policies:
                  - alpn: ["http/1.1"]
              - handler: proxy
                upstreams:
                  - dial: ["127.0.0.1:7880"]
```

```bash
docker rm -f livekit-tls
mkdir -p ~/livekit-tls/data
docker run -d --name livekit-tls --restart unless-stopped --network host \
  -v ~/livekit-tls/caddy.yaml:/etc/caddy.yaml:ro -v ~/livekit-tls/data:/data \
  livekit/caddyl4:v2.11.3 run --config /etc/caddy.yaml --adapter yaml
```

**3.** In this server's `.env`: `LIVEKIT_URL=wss://livekit.example.org` and no
`LIVEKIT_TLS_PIN`; restart the server.

**4. Ports:** TCP 443, TCP 80 (for Caddy to get and renew the
certificates), and TCP 7881, UDP 7882 and UDP 3478 as before; 7443 is no longer
used, and 5349 and 7880 stay closed. Devices on open networks still use UDP;
TURN over TLS is only the way out for the others, and slower.

### Calls with people on linked servers

Members can call the people on linked servers (Plexus) they have a
conversation with. A call lives on one server's LiveKit, the host's, which the
caller picks: their own when it has LiveKit and the other server relays, else
the other one when it hosts and their own relays. The member whose server does
not host never reaches the host directly: the call's signalling goes through
their own server and the link, and its media through their own server's TURN
relay, [coturn](https://github.com/coturn/coturn), which forwards only to the
addresses linked servers announce for their LiveKit. To relay its members, a
server needs coturn and these in its `.env` (Docker: `setup.sh` does all of
it, and `compose.yaml` runs coturn):

```
TURN_SECRET=<openssl rand -hex 32>
TURN_URLS=turn:chat.example.org:3479?transport=udp,turn:chat.example.org:3479?transport=tcp
TURN_DB=/var/lib/synapsys-turn/turndb
TURN_CLI=127.0.0.1:5766
TURN_CLI_PASSWORD=<openssl rand -hex 24>
```

and coturn (4.6 or later) with a configuration like this, `relay-ip` and
`external-ip` being this machine's address and the one the internet sees:

```
listening-port=3479
listening-ip=<this machine>
relay-ip=<this machine>
external-ip=<public>/<this machine>
min-port=49152
max-port=50175
realm=synapsys
use-auth-secret
static-auth-secret=<TURN_SECRET>
fingerprint
no-tls
no-dtls
no-tcp-relay
no-multicast-peers
denied-peer-ip=0.0.0.0-255.255.255.255
denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
userdb=/var/lib/synapsys-turn/turndb
user-quota=64
total-quota=1024
max-bps=1000000
stale-nonce=600
no-software-attribute
no-rfc5780
no-stun-backward-compatibility
response-origin-only-with-rfc5780
cli-ip=127.0.0.1
cli-port=5766
cli-password=<TURN_CLI_PASSWORD>
```

Run it without its own address detection (the image's default command asks
the internet), as the user this server runs as, so both read and write the
`userdb` file: this server keeps its `allowed_peer_ip` rows to the linked
servers' media addresses, which coturn reads again within seconds; every
other peer is denied. `max-bps` is bytes a second per session (about
8 Mbit/s). With `TURN_CLI`, the relay sessions of every call that ends are
cancelled at once; without it, a credential already handed out stays usable
until it runs out (eight hours), within coturn's quotas.

The relay never forwards to this machine: the server keeps its own addresses
out of the allowlist, whatever a linked server announces. They are those of
`LIVEKIT_URL`, `TURN_URLS`, `LIVEKIT_NODE_IP`, `PLEXUS_MEDIA_ADDRESSES`, and,
when set, `TURN_RELAY_IP`, `TURN_EXTERNAL_IP` and `PUBLIC_HOST` (host names
are looked up).

What this server announces to linked servers as its media addresses is
`PLEXUS_MEDIA_ADDRESSES` (public addresses only), by default `LIVEKIT_NODE_IP`
or what `LIVEKIT_URL`'s host resolves to. `PLEXUS_CALLS_PER_LINK` (4) and
`PLEXUS_CALL_MAX_HOURS` (8) bound the calls hosted here for one linked server.
The Plexus page shows what each linked server announced. Only announced
addresses that the link's own connections came from or went to reach the
relay's allowlist; the rest are refused and listed as such
(`PLEXUS_MEDIA_ANY_ADDRESS=1` takes every public one).

Voice and streaming channels of Plexus Hubs (17g-6c) use the same machinery:
a hub's calls live on its host's LiveKit, the host's own members connect
directly, members of other servers through their own server's tunnel and
relay, so a hub call with people of another server needs LiveKit on the
host and `TURN_SECRET`/`TURN_URLS` on that server. `MAX_HUB_CALL_MEMBERS` (25)
bounds one call, `PLEXUS_HUB_CALL_SESSIONS_PER_LINK` (32) the sessions over
one link, and `PLEXUS_CALL_MAX_HOURS` a session of another server's member. `SECURITY.md` ("Calls
across servers") says what each operator learns of such a call.

**Ports:** UDP and TCP 3479 and UDP 49152 to 50175 for coturn; and LiveKit's
UDP 7882 must be reachable from linked servers' relays. TURN over TLS on 443
works too (`turns:` in `TURN_URLS`, through Caddy's layer4 module as above,
with a certificate from an authority); plain `turn:` is the default.

## Console

| Command | Effect |
|---|---|
| `/help` | List commands |
| `/status` | Uptime, connections and workers |
| `/clients` | Connected clients |
| `/users [filter]` | Registered accounts |
| `/whois <user>` | One account in detail, with its roles |
| `/msg <user> <msg>` | System message to one user |
| `/broadcast <msg>` | Message every connected client |
| `/kick <user>` | Disconnect every session of a user |
| `/ban <user>`, `/unban <user>` | Deactivate or reactivate an account |
| `/roles` | The roles and their permissions |
| `/promote <user> <role>` | Give a user a role, by name |
| `/demote <user> <role>` | Take a role away |
| `/owner <user>` | Make a user the owner, taking it from the current one |
| `/restrict <user>`, `/unrestrict <user>` | Stop an account signing in, ending its sessions and keeping everything it wrote; let it back in |
| `/export <user>` | Write an account's data to a .zip in `exports/` beside the key (see [Answering data requests](#answering-data-requests)) |
| `/forcepw <user>` | Revoke the password and end every session; the member signs in again with a backup code or recovery phrase (or, without either, must change it at next login) |
| `/invite [hours]` | Single-use registration code |
| `/invites`, `/revoke <code>` | List codes; withdraw an unused one |
| `/lockouts`, `/unlock <key>` | Rate-limited usernames and addresses; clear one |
| `/channels` | The channel tree |
| `/second-apoptosis` | Set the Second Apoptosis code, after the passphrase |
| `/erase-server` | Destroy the server key and shut down for good: the passphrase, the code, a message to members, then the server's name |
| `/fingerprint` | The server identity fingerprint |
| `/clear` | Clear the log pane |
| `/shutdown [secs] [reason]` | Warn clients, then shut down |

The console acts with the server's own authority: it is not bound by the role
hierarchy below, and it is the way to hand the owner role on.

SIGTERM and SIGINT (`systemctl stop`, `docker compose stop`, `kill`) stop the
server as `/shutdown 0` does: members are told, and connections close in
order. Give it the time: the Docker setup waits 30 seconds
(`stop_grace_period`), and so does the systemd unit in
[docs/BUILD.md](docs/BUILD.md) (`TimeoutStopSec=30`).

## Roles and permissions

Every account holds `@everyone` plus any roles it has been given, and its
permissions are the union of theirs.

- **Owner** is held by exactly one account and holds every permission. Nobody
  can act on the owner, and the role cannot be given away from the client — only
  `/owner` moves it. Its holder may rename and recolour it; nothing else about
  it changes.
- **@everyone** is every account. Only its permissions can be edited; the
  default is view channels, send messages and attach files.
- **Administrator** and **Moderator** are seeded on first start. They are
  ordinary roles after that: edit, reorder or delete them.

Server-wide permissions: Administrator (everything, and channel overwrites stop
applying), Manage Roles, Manage Channels, Manage Permissions, Create Invites,
Kick, Ban, Delete Accounts, View Account IDs, View Audit Log, Manage
Expressions, Time Out Members, Manage Reflexes. Per channel: View Channel, Send
Messages, Attach Files, Mention @everyone, Manage Messages.

**Reflexes**, the server's built-in automations, act with the permissions of
whoever saved them last and pause themselves when that person loses what they
need. What they may do, their limits and what the server keeps of them are in
[SECURITY.md](SECURITY.md#reflexes).

**Overwrites** allow or deny the per-channel permissions for one role on a
category or a channel. A channel's overwrite outweighs its category's, and a
role's outweighs `@everyone`'s. Denying View Channel to `@everyone` and allowing
it to a role makes a private channel: the server leaves it, and its key, out of
everyone else's channel tree and sends them nothing from it.

**The hierarchy** is by position. An account acts only on people and roles below
its highest role, and grants only permissions it holds itself. Every rule is
checked on the server; the client hides what does not apply, but that is only
convenience.

## Operating notes

**Schema migrations** run at startup, in order, recorded in `schema_version`;
the first is the whole schema. Migrations are not atomic — MariaDB commits DDL
implicitly — so if one fails the server refuses to start rather than serve a
half-migrated schema. `synapsys-upgrade` backs up first and rolls back when
the new server does not come up (see below). Version 1 is the whole schema of
1.0. A database from a server before 1.0 opens at its last schema, 54, and is
renumbered as 1; an older one is refused: upgrade it with the last release
before 1.0 first, then with this one. A database newer than the server is
refused too, and nothing in it changes. Backups and upgrades ask the server
program the same question before they touch anything.

**The server key and passphrase.** Usernames, bios, statuses and recovery
salts, and in MongoDB everything people write (messages, posts, docs, list
items, events, rules, cards, answers, reflexes), are encrypted under a data
key that exists on disk only in
`server.key`, wrapped under the server passphrase (Argon2id and
XChaCha20-Poly1305). The passphrase is typed at the console at every start
and never stored, so the server cannot start unattended: after a crash or a
reboot it waits for it. Without a terminal it reads the passphrase as the
first line of its standard input. Back `server.key` up with the database and
keep the passphrase somewhere safe: without both, the database cannot be
read. `/passphrase` at the console changes it without touching the data;
`/lock` locks the console, which also locks itself after
`CONSOLE_LOCK_MINUTES`.

Second Apoptosis is protection against theft and robbery. While
`SYNAPSYS_APOPTOSIS=on` and a code is set with `/second-apoptosis`, typing
that code at the console's passphrase prompt, at start or at the lock,
destroys `server.key` at once, with no question asked, and the server stops.
`/erase-server` does the same at an unlocked console, as a willful shutdown,
after the passphrase, the code and the server's name. By default the
databases are left as they are, sealed under a key that no longer exists:
nothing in them can be read again. With `SECOND_APOPTOSIS_DROP=on`, firing
also drops both databases, removing the readable leftovers (ids, times,
names) as well, at the cost of never being able to read them again, even
with `server.key` restored from a backup; `/codes` shows whether the
configured database users are able to. With the setting off, or if a drop
fails, a later start refuses to run over them until both are cleared; after
a complete drop it comes up as a new server. It must never be used against a lawful seizure or a preservation
order, whichever setting is in use. Say in your server's rules that the
owner can erase the server.

A server from before this keeps `DATA_KEY_B64` in its `.env`. On its first
start after the update it asks for a new passphrase, moves that key into
`server.key` and takes the line out of the `.env`. Delete any other copies of
the old `.env`, which still hold the key. The same first start seals the text already stored in MongoDB, collection
by collection, printing its progress; an interrupted run picks up where it
stopped, and nothing is served until it is done. A server from before this update cannot read the sealed text, so there is no
going back to one on the same database.

A later update binds each sealed value to the document it belongs to as
well. The first start after that update seals every stored value again
in the bound format, field by field, picking up after an interruption, and
then notes in `sealed-text-v2` beside the key file that it is done. From then
on values in the older format, and plain text where sealed text belongs, are
never served, whatever the database says. Back up the database and
`server.key` before upgrading: there is no going back to a server from before
this update on the same database. Keep `sealed-text-v2` with `server.key`
when the server moves to another machine.

The update after that seals what decides what a reflex may do (whether it is
on, who saved it) together with it. Its first start adds that to every stored
reflex, picking up after an interruption, notes in `reflex-control-v1` beside
the key file that it is done (keep it with `server.key` too), and builds three
new indexes on the messages collection, which takes a while on a large one.

**Backups, restore and upgrades.** The release archive carries three scripts;
run them in the server's folder, as the user who owns it (`--help` lists their
options; Docker: [packaging/docker](packaging/docker/README.md)). A backup
holds both databases, the `.env` and the server's files beside the key file
(`server.key`, `server.identity`, `sealed-text-v2` and the other notes, the
invite codes, the assets), sealed to a public key: the machine that makes it
cannot open it. Once:

```bash
./synapsys-backup --new-key /media/usb/synapsys-backup.key
```

asks for a passphrase, writes the secret key to that file, wrapped under it,
and adds `BACKUP_PUBLIC_KEY` to the `.env`. Keep the file and its passphrase
away from the server: together they open every backup. From then on
`./synapsys-backup` writes `backups/synapsys-DATE-TIME.backup` (`BACKUP_DIR`)
and keeps the newest seven (`BACKUP_KEEP`). It asks for nothing, so cron can
run it while the server runs; copy the backups to another machine. A backup of
a running server is not one moment across both databases; the one
`synapsys-upgrade` makes, with the server stopped, is.

```
15 3 * * *  cd /opt/synapsys && ./synapsys-backup >/dev/null
```

Left out: `exports/`, the log, `console-secrets.txt`, and the integrity anchor
and journal (the first start after a restore pins the databases as restored).
Only regular files go in: links are neither followed nor kept. With
`SYNAPSYS_APOPTOSIS=on` (or `1`, `true`) the key files (`server.key`,
`server.identity`) are left out too, so that no backup undoes Second
Apoptosis; keep a copy of them yourself, or take them in with `--with-keys`.

`./synapsys-restore BACKUP KEYFILE` asks for the backup passphrase and puts
back the databases, the `.env` and the files. Stop the server first. On a new
machine: unpack the release, create the database users and the empty
databases the backup's `.env` names, restore, and start the server with the
passphrase it had when the backup was made. Over a server that holds data it
asks for `--force` and replaces everything; a `.env` that differed is kept as
`.env.before-restore`. A backup without key files takes them from
`--keys FOLDER`, or keeps the folder's own. A backup from a newer server than
the one in the folder is refused, and so is one that holds anything a real
backup never does: links or special files, absolute paths or `..`, the
program's own files or the backup folder.

Stop the server, then `./synapsys-upgrade NEW-RELEASE.tar.gz`. It backs up, swaps in the new release's files (data and
`assets/` stay), and starts the new server in your terminal: type the
passphrase as at any start. Once it takes connections it is stopped again, and
you start it the way you always do. If it ends before that (a migration that
failed, a wrong passphrase), you choose to start it again or roll back:
program, databases and files as they were. The copy a rollback needs is kept
unsealed only in a private folder beside the server's files during the run,
and deleted when the run ends, even if the rollback fails; one left by a
killed run is deleted by the next backup, restore or upgrade. A
server from before these scripts: unpack the new release elsewhere and run its
scripts by their path, in the server's folder.

**Deleting accounts.** An account holder can delete their own account from
Settings → Profile & Settings → Security, choosing whether their channel
messages and their metadata go with it; the owner has to hand the Owner role on
first. Someone with Delete Accounts can delete another account from the member
manager, which keeps its messages under its id. Either way every row the users
database holds about it goes. What stays is listed in SECURITY.md.

**Deleting channels.** A deleted channel takes its messages and their files
with it, and a deleted category takes every channel in it. The default
channel and its category are refused. The channel and its messages live in
different databases, so a server stopped between the two can leave messages
behind; they are removed at the next start and counted in the log.

**Presence broadcasts scale poorly.** The full roster is sent to every client
on every join, leave and profile or role change. It carries each account's
avatar and banner by hash only — clients fetch a picture once and cache it —
but the roster itself is still O(N²) in bandwidth, a known issue for larger
instances.

**Logs** go to the console, which keeps a 1000-line in-memory buffer. Set
`LOG_FILE` for a persistent, rotated copy.

**Connecting by name.** Members can add the server by its name alone, such as
`chat.example.org`. The client then looks up a DNS service record under that
exact name and connects where it points; without one it uses the name on
port 1644. On another port, publish the record so the port never has to be
typed:
```
_synapsys._tcp.chat.example.org.  SRV  10 5 1676  chat.example.org.
```
Several records spread members by priority and weight, and the next is tried
when one does not answer. A target of `.` says the name has no server. The
name has to reach the server directly: an HTTP proxy in front of it cannot
carry the connection. DNS only decides where to connect, never whom to trust:
the identity key pinned at the first connection is checked every time.

## Answering data requests

Members get a copy of their own data themselves, under Settings → Profile &
Settings → Privacy → Your data: once a day, after typing their password again,
built in the background and deleted from the server once their app has it or
after seven days. The app adds the files they sent in channels, which the
server cannot open. Their direct messages are not in it: they live on their
devices and are exported per conversation.

A request that reaches you another way, from someone who can no longer sign
in or by mail, is what `/export <user>` is for. It writes the same archive to
`exports/` beside `server.key`, readable by the server's user alone, and
records it in the audit log. It is not encrypted and holds no channel files:
check who is asking before you hand it over, send it by a safe way, and delete
it afterwards. Second Apoptosis empties the folder. README.html in the archive
says what each file holds, what is only counted and what is left out and why:
direct messages, mailboxes, key material, other people's data, reflex rows
that cannot be matched to the account, and what linked servers hold, which the
member asks of each server. For a request to restrict processing,
`/restrict <user>` ends the account's sessions and stops it signing in, keeping
the account and its messages as they are, until `/unrestrict <user>`.

## Repository layout

```
src/
  main.cpp
  app/             Server (assembly and start-up), ServerContext and ServerServices (what handlers
                   reach), ServerState (connections, signedInSessions), RateLimiters
  console/         ConsoleController (the operator's console), ConsoleWords, SecretFlow (passphrase,
                   Second Apoptosis, erase), PlexusCommands, LogStreamBuf
  network/         Reactor (sockets and workers), ClientConnection (one connection: handshake,
                   login, the frame table, link mode), OutboundQueue
  handlers/        One FrameHandler per request family, in folders named like the client's:
    base/          FrameHandler, FrameTable, ClientRequest, ErrorCode, AuditLog, Timers, HandlerSupport
    account/       sign-in, account, recovery, codes, the key log
    admin/         roles, moderation, the audit log, reflexes, template import
    channels/      the channel types: docs, lists, cards, forum, events, scheduling, media,
                   rules, role menus, posts (acks and schedules)
    chat/          messages, threads, channel batches, attachments, GIF search
    devices/       devices, device linking, the sync log
    dm/            direct messages: keys, mailboxes, controls
    plexus/        links, DMs with people on linked servers, hubs
    voice/         calls and watching a stream
  channels/        MessageController (the channel facade: broadcasts, per-user visibility),
                   ChannelDirectory (the channel tree and who sees what)
  reflexes/        ReflexEngine, the matcher, the runner and their steps
  plexus/          Linked servers:
    link/          PlexusLinks (links and their items), PlexusSession, PlexusWire, PlexusStore,
                   PlexusAddress, PlexusDialer, PlexusService (the hooks every Plexus service gets),
                   PeerRoute
    dm/            PlexusDm (PlexusDmPeople.cpp: files, profiles and blocks), PlexusDmStore:
                   DMs across links
    hubs/          PlexusHubs (PlexusHubs.cpp the member's side, PlexusHubHost.cpp the host's,
                   PlexusHubMove.cpp moving a hub), PlexusHubStore, PlexusHubSearch
    calls/         PlexusCalls (tickets, the tunnel, the relay), PlexusHubCalls
  voice/           CallService (call policy), CallRegistry, VoiceRooms, WatchSessions, LiveKit
  store/
    sql/           ConnectionPool, Transaction, SqlStore (the base of the SQL stores), UserDatabase,
                   SchemaMigrations, SyncStore, AccountData (every table and what deleting an
                   account does to it)
    mongo/         MongoStore (the pool, readers and IndexSpec helpers every Mongo store uses),
                   MongoInstance, MessageDatabase, AttachmentDatabase
  security/        ServerKey and its start-up, ServerIdentity, KeyPurpose, DerivedKey, KeyRegistry,
                   FieldCipher, ContentCipher, PrivateFile, CredentialVerifier, SecondApoptosis,
                   ApoptosisSwitch, StorageEraser
    integrity/     RowSeal, DocSeal, IntegrityAnchor, KeyLog, KeyAnswers, SealFlagFile, FailureLog
  services/        RoleService, RoleMenus, BlockList, MemberActions, PresenceController, InvitePause,
                   SlowMode, MediaAlbums, SearchIndex, Scheduler, RateLimiter, GifSearch,
                   ServerSettings, ServerProfile, InviteCodeService
  rules/           Input checks, no I/O: BoundedJson (the readers for untrusted JSON), CodeRules,
                   DeviceRules, SyncRules, CodeSet
    plexus/        What a linked server sends: link, DM, people, call, hub, hub call and move rules
  model/           Records and enums; the ones on the manifest are shared with the client repo
  shared/          Wire and crypto contract files, byte-identical with the client repo
  utils/           Helpers: dotenv, Clock, BlockingHttp, image and GIF checks, the file logger,
                   secret buffers, keyed mutexes
tests/             Qt Test suite, run via ctest; tests/data holds the snapshots and corpora they read
docs/              Build guide, licence and trademark terms, the protocol, the Windows guide and DEVELOPING.md
packaging/         Release builds, Docker and the Windows side of a WSL2 server
```

Names say what a class is. New code keeps to these suffixes; older names stay
as they are, since a rename alone deletes nothing:

| Suffix | What it is | Where |
|---|---|---|
| `Handler` | A FrameHandler: the frames of one request family, from one connection | handlers/\<area\>/ |
| `Store` | Owns tables or collections: a SQL store derives SqlStore, a Mongo store uses the MongoStore helpers | store/sql/, store/mongo/, or the Plexus folder whose data it holds |
| `Service` | Logic shared by every connection; PlexusService is the interface the Plexus services implement | services/, voice/, plexus/ |
| `Rules` | Input checks with no I/O; small counters (token buckets, strike counts) for what a linked server sends | rules/, rules/plexus/ for what a linked server sends |
| `Controller` | Only the three that exist: MessageController, PresenceController, ConsoleController | channels/, services/, console/ |

Older classes keep other names: UserDatabase, MessageDatabase and
AttachmentDatabase are stores, and RoleService, BlockList or KeyLog keep tables
of their own on SqlStore.

[DEVELOPING.md](docs/DEVELOPING.md) says where the pieces go when you add a
frame, a channel type, a Plexus item kind or a hub read, and what the words
link, relay, session and rules mean here.

The files listed in `src/shared/SHA256SUMS` are kept **byte-identical** to
their copies in the client repository: the wire and crypto headers, 17 model
headers, the transcript test, docs/PROTOCOL.md, CONTRIBUTING.md and docs/ADDITIONAL_TERMS.md. The
`shared_manifest` test fails when one of them changes without the manifest, and
CONTRIBUTING.md says how to change them. `tests/tst_transcripts.cpp` pins every
signed transcript byte for byte and `tests/tst_role.cpp` the permission rules,
in both repositories.
`src/model/Events.h`, `Message.h` and `User.h` exist on both sides but differ.

## Licence

**AGPL-3.0.** See [LICENSE](LICENSE).

If you run a modified version as a network service, the AGPL requires you to
offer its source to that service's users: publish your changed source and set
`SOURCE_URL` to it. The server sends that address to every client, which shows it
as Source code in the server's menu. Unmodified, there is nothing to do: a release
names its own tag, a nightly its commit (`--licenses` prints it).

- [ADDITIONAL_TERMS.md](docs/ADDITIONAL_TERMS.md) — warranty and liability under
  German law, as § 7(a) permits. It does not restrict any right the AGPL grants.
- [TRADEMARKS.md](docs/TRADEMARKS.md) — the code is AGPL, the names are not. Fork
  freely; call it something else.
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](docs/CLA.md) — if you want to send
  a patch.
- [THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md) — Qt, libsodium and the
  rest; a release archive adds `BUNDLED.txt` for every library it carries.