# Adding to the server

Where the pieces go when you add a request, a channel type, or something linked
servers send each other, and which test tells you when one is missing. The
[repository layout](../README.md#repository-layout) shows the folders and the
naming rule. CONTRIBUTING.md says how to change a file both repositories share,
and what the client needs for a new channel type.

## A frame

1. **The magic.** Its row and its response's in `enum class Magic`
   (`src/shared/SecureProtocol.h`), under its category, each with a one-line
   comment: direction and what it carries. A response is, nearly always, the
   request with `0x10000000` set.
   The header is on the shared manifest: the same edit goes into the client
   repository, and the manifest is rewritten in both.
2. **The protocol document.** The frame under its category in
   [PROTOCOL.md](PROTOCOL.md), and a changelog entry with `kProtocolVersion`
   raised when what goes over the wire changes. Also on the manifest.
3. **The row.** In the handler of its family (`src/handlers/<area>/`), a method
   `void handleX(ClientRequest& r)` and a row in its `kFrames`:

   ```cpp
   { Magic::X, Magic::XResponse, 4 * KiB, Access::LoggedIn, on<&XHandler::handleX> },
   ```

   The largest body is checked before the handler runs. `Access` is one of
   `PreLogin`, `LoggedIn` or `DuringPasswordChange`, with no default. A new
   family is a new class on `FramesOf<XHandler>`: a member of `ClientConnection`
   and one more entry in the handler list of its constructor. Frames the
   connection answers itself, and the link frames, are `ClientConnection`'s
   `kOwnFrames` and `kLinkFrames`.
4. **The body.** Read every field with the readers in `src/rules/BoundedJson.h`
   (`json::idFrom`, `idListIn`, `textIn`, `intIn`, ...), passing a cap where
   they take one. Answer with `r.ok(...)` or `r.fail(ErrorCode::...)`, spend
   with `if (!r.budget(limiter)) return;`, and name in refusals what the request
   named with `r.echo` (or read and echo at once with `named` and `echoed`).
   Permission checks are written out in each handler, in the order that decides
   what a stranger learns.
5. **New refusals.** A value in `ErrorCode` (`src/handlers/base/ErrorCode.h`)
   and its string in the `kRows` table of ErrorCode.cpp, in the enum's order (a
   `static_assert` checks it). `tests/data/wire-strings.txt` lists every
   upper-case string literal in src/ outside src/shared, so a new code's
   string, or any other, is added there.
6. **The snapshots.** `tests/data/admission.txt` holds one row per magic: name,
   value, response, before login, largest body, link frame, during a password
   change. `tst_admission` fails until the new magics are there; it also lists
   every handler's `kFrames` and counts the magics and the families, so a new
   family or magic changes those lines too. An action an administrator should
   see is an `X(Name, "key")` row appended to `SYNAPSYS_AUDIT_ACTIONS` in
   `src/model/AuditEntry.h` (the key's prefix picks its group in
   `auditActionsIn`), and a row in `tests/data/audit-actions.txt`.
7. **The test.** The protocol tests run against real servers and live in the
   client repository, as `tst_protocol_<part>.cpp`, one or more parts per area.

## A channel type

The client's half, and the order of the two changes, are in CONTRIBUTING.md.
On the server:

1. **The type.** `src/model/ChannelType.h` (on the manifest): the value, its
   key, the list of types, and the switches each type answers: whether it can
   be made now, holds or lists messages, takes chat or calls, and which
   permissions it uses (`permissionsIn`, `createPermission`,
   `managePermission`).
2. **Its frames.** A handler in `src/handlers/channels/`, as above. Each request
   finds the channel with `ctx.channels.channelOfType(channel, ChannelType::X)`
   before its permission checks.
3. **Its data.** Messages and posts go through MessageDatabase. Data of its own
   goes into a store: a SQL one on SqlStore, a Mongo one with the MongoStore
   helpers, its indexes as `IndexSpec` rows. A Mongo collection that holds a
   channel's data gets its `{collection, field}` row in
   `MessageDatabase::removeChannelContent`, so deleting the channel deletes it;
   a SQL table needs its own delete there.
4. **Accounts.** Every new SQL table or Mongo collection gets rows in
   `src/store/sql/AccountData.h`, one per column that names an account: what
   deleting the account does, whether it is sealed, what an apoptosis-code wipe
   deletes by. `tst_accountdata` fails on a table without one.
5. **What else makes channels.** Template import takes any type
   `canCreateChannelType` allows, and the reflex create-channel step any type
   but Rules (`src/reflexes/ReflexChannels.cpp`). Exclude the new type there if
   it must not be made that way.

## A Plexus item kind or a hub read

Linked servers send each other **items** of a kind, over the link, kept until
acknowledged. A kind is a versioned string, such as `dm/keys/v1`.

1. **The kind.** Its name in a `kind` namespace of its rules header in
   `src/rules/plexus/`, with the checks for its body beside it: what a linked
   server sends is untrusted input.
2. **Receiving.** The service registers it at start, before any link is up,
   with `links_.registerKind(kind::X, ...)` and a handler wrapped by
   `whileRunning` (`PlexusService.h`). The handler answers `Taken`, `Dropped`
   (malformed, or for nobody here) or `Retry`. A server that does not know a
   kind acknowledges and drops it, so an older peer simply ignores a new kind;
   a changed body is a new version, so a new name.
3. **Sending.** `links_.enqueue(link, kind, body)`, and the service's own
   `EnqueueCodes` table turns the result into the code the member's client sees.
4. **Hooks.** A new service implements `PlexusService` (tick, peers changed,
   link dropping, dropped or cut, expired items) and is added with
   `addService` before `start()`.

A hub read (history, members, pins and the like) goes over the live lane
instead, one row per read. PlexusHubs is one class for both sides: the member's
side in PlexusHubs.cpp, the host's in PlexusHubHost.cpp.

1. **The row.** A `LiveOp` value and its row in `kLiveOps`
   (`src/rules/plexus/PlexusHubRules.h`), in the enum's order (a
   `static_assert` checks it): wire name, budget (a new `LiveBudget` if none
   fits), who may read, the list it pages, its longest page, cards per post.
2. **The member's side.** The request as a `Pending`, and what its refusals
   name (`Pending::naming`).
3. **The host's side.** `hostedPage` reads the frame and builds the answer, and
   `takePage` checks the answer's shape when it comes back.
4. **The frame.** The client asks with a `Magic::Hub*` frame: a row in
   `HubHandler`'s `kFrames` and its case in `HubHandler::handle`.
5. **The tests.** `tst_plexushub` holds a snapshot of `kLiveOps`; the hub
   protocol parts run it across three servers.

## Words

**Link.** A Plexus link: two servers whose operators agreed to peer, each
pinning the other's identity key. PlexusLinks holds them. Items, hub reads and
call signalling go over the link; call media does not. A device being added to
an account is *device linking* (DeviceLinkHandler), never "a link".

**Relay.** The TURN relay (coturn) a server runs for calls across links: it
carries a member's media to a call hosted on a linked server, and only to the
media addresses linked servers announce. Calls on the server itself use
LiveKit's own TURN. Separately, the server *relays* direct messages: it forwards
sealed frames between devices and cannot read them.

**Session.** A client's signed-in connection (`ServerState::signedInSessions`
reaches them, always for a stated audience); one connection of a link
(`plexus::Session`, PlexusSession.h); or, on the client, the DM ratchet between
two devices, which the server never sees.

**Rules.** `src/rules/` holds input checks with no I/O, and `rules/plexus/`
those for what a linked server sends. The *Rules channel* is a channel type:
the server's rules, which members agree to.
