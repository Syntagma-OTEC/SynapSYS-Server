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
| Qt 6 (Core, Gui, Network, Sql) | Framework |
| libsodium | Cryptography |
| MariaDB / MySQL | Accounts, keys, DM mailboxes |
| MongoDB | Messages, channels, categories |
| mongo-cxx-driver | MongoDB access |
| ncurses | Operator console |
| Qt MySQL driver plugin | Runtime only (`libqt6sql6-mysql` on Debian/Ubuntu) |

That last one is a **runtime** dependency and is deliberately not bundled — see
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for why.

## Building

See [BUILD.md](BUILD.md).

```bash
cmake --preset linux-release && cmake --build --preset linux-release
```

## Tests

```bash
./runtest.sh
```

## First run

1. **Generate a server identity.** `idKeygen` ships next to the binary:
   ```bash
   ./idKeygen
   ```
   Put the printed seed in `.env` as `SERVER_IDENTITY_SEED_B64`. **Keep it
   secret.** It is what proves your server's identity to clients; losing it
   means every client sees an identity-changed warning and has to re-trust you.

2. **Configure `.env`** — copy `env.example` and fill it in.

3. **Start the server.** The schema is created and migrated automatically. The
   startup log prints your identity fingerprint — publish it so users can
   verify it on first connect.

4. **Create invites.** Registration is invite-only. In the console:
   ```
   /invite
   ```

## Configuration

| Key | Default | Notes |
|---|---|---|
| `PORT` | `1644` | Listen port |
| `MAX_CLIENTS` | `200` | Concurrent connections. Connections beyond it are refused with an error the client shows. |
| `MAX_CONNECTIONS_PER_ADDRESS` | `32` | Connections one address may hold at once, so a single host cannot use up `MAX_CLIENTS` on its own. Raise it behind a proxy or NAT that many users share. |
| `PRELOGIN_TIMEOUT_SECS` | `30` | A connection that has not logged in by then is dropped. Logged-in connections are never timed out; TCP keepalive finds the dead ones. |
| `SEND_STALL_SECS` | `15` | How long a frame waits for a client to take a single byte of it before that client is dropped. |
| `SOCKET_SEND_BUFFER_KB` | `512` | Kernel send buffer per connection. Smaller means a client that stops reading is noticed sooner. |
| `CHAT_RATE_LIMIT` | `30` | Channel messages one account may send in ten seconds; past it, messages are refused for ten seconds. |
| `DB_POOL_SIZE` | `4` | MariaDB connections. Size alongside `MAX_CLIENTS`: every logged-in action borrows one, and clients block when the pool is exhausted. |
| `USR_DB_*` | — | MariaDB host, user, password, database |
| `MSG_DB_*` | — | MongoDB URI, database, collections |
| `MSG_DELETE_MODE` | `soft` | `soft` keeps a tombstone; `hard` removes the document |
| `SERVER_IDENTITY_SEED_B64` | — | **Required.** From `idKeygen`. Secret. |
| `SERVER_NAME` | `Unnamed Server` | Shown to clients during handshake |
| `SERVER_ICON_PATH` | `assets/icon.png` | Sent to clients; keep it small |
| `MOTD` | `Welcome!` | Broadcast on login |
| `KLIPY_API_KEY` | empty | GIF search via KLIPY; empty turns it off. Get one at klipy.com/developers |
| `KLIPY_CONTENT_FILTER` | `medium` | `off`, `low`, `medium` or `high` |
| `KLIPY_LOCALE` | empty | Regional results, e.g. `de_DE`; empty for KLIPY's default |

## Console

| Command | Effect |
|---|---|
| `/help` | List commands |
| `/clients` | Show connected users |
| `/invite` | Generate a single-use registration code |
| `/broadcast <msg>` | Message every connected client |
| `/kick <user>` | Disconnect a user |
| `/shutdown` | Graceful shutdown |

## Operating notes

**Schema migrations** run at startup, in order, recorded in `schema_version`.
Existing databases adopt the baseline with no manual step. Migrations are not
atomic — MariaDB commits DDL implicitly — so if one fails the server refuses to
start rather than serve a half-migrated schema. Back up before upgrading.

**Presence broadcasts scale poorly.** The full roster, including base64 avatars,
is sent to every client on every join and leave. This is O(N²) in bandwidth and
is a known issue for larger instances.

**Logs are not persisted.** The console keeps a 1000-line in-memory buffer and
nothing else. Capture stdout if you need a record.

## Repository layout

```
src/
  controller/    ClientController (per-connection lifecycle), CommandController
                 (request handlers), ConsoleController (TUI), PresenceController
  network/       Sockets, secure transport, server identity
  services/      UserDatabase (MariaDB pool), MessageDatabase (MongoDB),
                 SchemaMigrations, RateLimiter, InviteCodeService
  model/         Shared data types (also mirrored in the client repo)
  utils/         Helpers, dotenv
tools/           idKeygen
tests/           Qt Test suite, run via ctest
```

`src/network/SecureProtocol.h`, `src/network/IdentityFingerprint.h` and
`src/utils/CoreUtils.h` are kept **byte-identical** to their copies in the
client repository. Change one, change the other.

## Licence

**AGPL-3.0.** See [LICENSE](LICENSE).

If you run a modified version as a network service, the AGPL requires you to
offer its source to that service's users. Unmodified, there is nothing to do.

- [ADDITIONAL_TERMS.md](ADDITIONAL_TERMS.md) — warranty and liability under
  German law, as § 7(a) permits. It does not restrict any right the AGPL grants.
- [TRADEMARKS.md](TRADEMARKS.md) — the code is AGPL, the names are not. Fork
  freely; call it something else.
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md) — if you want to send
  a patch.
- [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) — Qt, libsodium and the
  rest.
