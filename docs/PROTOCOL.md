# SynapSYS wire protocol

This document describes the protocol between a SynapSYS client and its server, and between two linked servers. The code
side is `src/shared/SecureProtocol.h` and `src/shared/SecureLayer.h`, which are byte-identical in the client and the
server repository, as this file is. Each section title below matches a `// --- <Section> (0xNN)` line of the header, so a
search for one finds the other. The current protocol version is the header's `kProtocolVersion`, and `kProtocolMin`
is the oldest one it still talks to (see Compatibility).

## Overview

### Connection and key agreement

A client opens a TCP connection and sends one line of plain JSON:
`{"type": "HANDSHAKE", "pubkey": <base64 X25519 key>, "nonce": <base64, 32 random bytes>}`. The key is fresh for this
connection. The server answers in plain JSON with `{"type": "HANDSHAKE_OK", "pubkey": <its fresh X25519 key>, "proto":
<protocol version>, "protoMin": <the oldest version it talks to>}`, or `{"type": "SERVER_FULL"}` when it takes no more
connections. A client goes on only when `protocolAccepts(proto, protoMin)` holds, and otherwise tells the user whether
the app or the server needs an update. A server that dials another for a Plexus link checks the same. Before the key is
agreed, a client drops a server that sends more than a handshake answer needs.

Both sides then compute the X25519 shared point and derive one XChaCha20-Poly1305 key per direction:

- transcript = framed(client public key) || framed(server public key), where framed(x) is a 32-bit big-endian length
  followed by x (`appendFramed`);
- client-to-server key = BLAKE2b-256, keyed with the shared point, of `"SynapSYS-transport-v2|client-to-server|"` ||
  transcript; server-to-client the same with `server-to-client`. The two keys are unrelated, so a frame captured in one
  direction cannot be replayed in the other. The private key is wiped once the keys exist.
- session binding = BLAKE2b-256 of `"SynapSYS/session-binding/v1"` || transcript. Signatures that must not travel to
  another connection (the Plexus link handshake) cover it.

### Server identity

The first frame under the new keys is `Magic::ServerInfoRequest`. The server answers with `Magic::ServerInfo`: its
long-term Ed25519 identity key, its name, its icon and a signature over `handshakeTranscript` (see Signed messages). The
signature covers both ephemeral keys, the client's nonce and the protocol version, so a relay can neither swap a key,
replay an old answer nor announce an older version. The client pins the identity key on first use and refuses a server
whose key changed. Nothing else is sent before this check. Unsigned beside it: whether Apoptosis Codes are armed,
and `source`, where the source of the running server is (an http:// or https:// address of at most 512 characters,
which the client offers as Source code; an older server sends none).

### Frames

On the wire a frame is its body length (4 bytes, big-endian), a 24-byte nonce and the ciphertext, nothing else. What kind
of frame it is travels inside. The plaintext is: sequence number (8 bytes), magic (4), status (1), body length (4), body,
then zero padding. Plaintexts are padded to at least 256 bytes, then to the next power of two up to 64 KiB, then to the
next multiple of 64 KiB, so a frame's size says only roughly how long its body is. The associated data of every frame is
`"SynapSYS-frame-v3"` with its terminating zero.

The nonce is 16 random bytes followed by the 8-byte sequence number, so it is unique per key whatever the random number
generator does. Each side counts its own frames from 0. A frame that does not open, is out of sequence, carries anything
but zeros as padding or declares a body longer than it holds ends the connection: it is an attack or a bug, never a
transient. A header declaring a body over 16 MiB ends the connection before any of it is read.

### Bodies

A frame's body is compact JSON (UTF-8), one object per frame. Binary values travel as base64 strings. Ids of accounts,
channels and messages are decimal strings, ids made by clients or hubs are lower-case hex. Times are milliseconds since
the epoch (UTC) unless a field says seconds. In the frame lists below, `{a, b?}` is an object with a required `a` and an
optional `b`, `x|y` is a choice of values and `[..]` a list.

## Magic values

A magic value is `0x[DIR][CATEGORY][SEQ_HI][SEQ_LO]`:

- DIR `0x00` is a request from the client, `0x10` the server's answer to one, `0x20` something the server sends unasked,
  to one session or to many. Server-to-server link frames reuse `0x00` and `0x10` in their own category.
- CATEGORY is one byte per feature area; the sections below are the categories.
- SEQ numbers the frames within one DIR and category. An answer keeps its request's SEQ.

`Magic::Error` (`0xFFFFFFFF`) is a fatal error or a kick, and `Magic::ErrorUnreachable` (`0xFFFFFFFE`) a local sentinel
that never travels. Both sit outside the layout.

## Common replies

- A request is answered with the same category and SEQ under DIR `0x10`. Success carries `status` (usually `"success"`), a
  failure `error`: an upper-case code such as `INVALID_FORMAT`, `NOT_FOUND`, `FORBIDDEN`, `NO_PERMISSION` or
  `RATE_LIMITED`. A failure echoes the request's identifying fields (a channel, a message, a `ref` or `requestId`) so the
  client can match it. The header's one-line comments leave this echo out.
- `RATE_LIMITED` may come with `retryAfterSeconds`. A client waits that long before asking again.
- `ref` and `requestId` are the client's own names for a request and come back unchanged.
- Pushes (DIR `0x20`) that say only "fetch again" carry an empty object. The client asks for the list again.
- A permission named in a frame's description is checked by the server on every request. The client hides what a role
  does not allow, but that is convenience.

## Frames by category

### Connection (0x00)

- `Magic::ServerInfoRequest` `0x00000001` client -> server, first frame after key agreement: {}
- `Magic::ServerInfo` `0x10000001` server -> client, {identityKey, signature, serverName, icon, apoptosis {armed}, source?}

### Auth (0x01)

- `Magic::Login` `0x00010001` client -> server, {username, password, resume, apoptosis?, apoptosisOwn?}; see LoginCredential.h
- `Magic::LoginResponse` `0x10010001` server -> client; with apoptosis {state, own, usedMs}, localPurge, wipeMark, erased
- `Magic::Logout` `0x00010002` client -> server
- `Magic::LoginSalt` `0x00010003` client -> server, before login: {username}
- `Magic::LoginSaltResponse` `0x10010003` server -> client, {salt}; a name nobody has gets a salt too
- `Magic::LoginResume` `0x00010004` client -> server, {token}: logs back in with a resume token; answered by Magic::LoginResponse

### Registration (0x02)

- `Magic::Register` `0x00020001` client -> server
- `Magic::RegisterResponse` `0x10020001` server -> client

### Profile / account (0x03)

- `Magic::Update` `0x00030001` client -> server, text-based profile update
- `Magic::UpdateBin` `0x00030002` client -> server, binary (avatar, etc.)
- `Magic::UpdateResponse` `0x10030001` server -> client, result of either update above
- `Magic::AccountDelete` `0x00030003` client -> server, {current, removeMessages, removeMetadata}: delete this account
- `Magic::AccountDeleteResponse` `0x10030003` server -> client, {status} or {error}; the session is logged out after success
- `Magic::BlockSet` `0x00030004` client -> server, {userId, blocked}: block or unblock someone
- `Magic::BlockSetResponse` `0x10030004` server -> client, {status, userId} or {error, userId}
- `Magic::BlocksChanged` `0x20030004` server -> every session of the account, {userId, blocked, at}
- `Magic::ApoptosisSet` `0x00030005` client -> server, {current, code, own}: sets the account's Apoptosis Code
- `Magic::ApoptosisSetResponse` `0x10030005` server -> client, {status, apoptosis} or {error}
- `Magic::ApoptosisRemove` `0x00030006` client -> server, {current}: removes the extra sign-in a used code left
- `Magic::ApoptosisRemoveResponse` `0x10030006` server -> client, {status, apoptosis} or {error}
- `Magic::DataExport` `0x00030007` client -> server, {current}: a copy of the account's own data, once a day
- `Magic::DataExportResponse` `0x10030007` server -> client, {status, building} or {status, exportId, size, chunkCount, expiresAt} (one still ready) or {error, retryAfterSeconds?}
- `Magic::DataExportNotice` `0x20030007` server -> every session of the account, {state: building|ready|failed}, ready with exportId, size, chunkCount, expiresAt; fetched by ATTACH_FETCH with the exportId, deleted by ATTACH_RELEASE or after 7 days

### Chat / messaging (0x04)

A forward (model/Forward.h) is Magic::ChatSend with forward: {messageId} for a channel's message or {dm: true} for a direct message's; the server checks the copy against its source and stamps the message's "forward". Refused: FORWARD_INVALID.

- `Magic::ChatSend` `0x00040001` client -> server, send a message
- `Magic::ChatMessage` `0x10040001` server -> client, single incoming message
- `Magic::ChatHistory` `0x10040002` server -> client, recent history push after login
- `Magic::ChannelHistory` `0x10040003` server -> client, message history for a channel

### Channels (0x05)

Magic::ChannelUpdate carries {ops: [...]}, applied in order. Besides making, renaming and deleting, the permission operations are:

```text
  set_permissions   {kind: channel|category, id|client_id, roleId|userId, allow, deny, required?}
  clear_permissions {kind, id|client_id, roleId|userId}
  sync_permissions  {id|client_id}: a channel follows its category's set again
  detach_permissions {id|client_id}: a channel takes a copy of its category's set to hold as its own
```

`required` (a role only, never a member or @everyone) is a role a member must hold to have any channel permission there; the owner and administrators pass, and a category or channel requires at most 10 (TOO_MANY_OVERWRITES). A synced channel that is changed takes that copy first. set_layout is {layout: [{category, channels}], sync?: [channel]}: a channel moved to another category keeps what applied to it unless sync names it. The tree gives managers each category's "overwrites" and each channel's "synced" and own "overwrites"; see Role.h. Moderation operations, Manage Channels in the channel:

```text
  set_slowmode {id, seconds}: 0 or one of model::isSlowModeChoice's lengths
  set_lock     {id, locked, minutes, exempt: [roleId]}: minutes 0 lasts until unlocked, else at most a day
```

Every channel in the tree carries "slowSeconds" while slow mode is on and "lock" {until (0: until unlocked), by, exempt} while a lock holds.

- `Magic::ChannelUpdate` `0x00050001` client -> server
- `Magic::ChannelUnreadQuery` `0x00050002` client -> server, per channel: what arrived after a given message. Nothing is stored
- `Magic::ChannelResponse` `0x10050001` server -> client
- `Magic::ChannelUnreadResponse` `0x10050002` server -> client, newest id and the messages after the given one, per channel
- `Magic::ChannelStructure` `0x10050003` server -> logged-in clients, the channel tree with keys, after it changed
- `Magic::ChannelViewers` `0x00050004` client -> server, {channelId}: who may see a channel the asker sees
- `Magic::ChannelViewersResponse` `0x10050004` server -> client, {channelId, all: true} or {channelId, viewers: [userId]} or {channelId, hidden: [userId]}

### Presence (0x06)

- `Magic::UserListUpdate` `0x10060001` server -> client, {activeUsers, inactiveUsers}: the whole roster, once per connection
- `Magic::UserStatusUpdate` `0x10060002` retired in never sent; the roster's changes say who came and went
- `Magic::UserListDelta` `0x10060004` server -> client, {changed, removed}: roster entries that changed, each with "online", and accounts gone
- `Magic::PresenceSet` `0x00060003` client -> server, {choice?, away?}; see Presence.h
- `Magic::PresenceChoice` `0x10060003` server -> every session of the account, {choice}
- `Magic::Viewing` `0x00060005` client -> server, {channelId}: the channel this session shows, "0" for none; typing there reaches it

### Typing indicators (0x07)

- `Magic::TypingStart` `0x00070001` client -> server
- `Magic::TypingStop` `0x00070002` client -> server
- `Magic::TypingIndicator` `0x10070001` server -> client, relayed to other participants

### System / errors (0x08)

- `Magic::SystemMessage` `0x10080001` server -> client, announcements, etc.
- `Magic::Error` `0xFFFFFFFF` generic fatal error / kick (sentinel, kept outside scheme)
- `Magic::ErrorUnreachable` `0xFFFFFFFE` server unreachable (sentinel, kept outside scheme)

### Attachments (0x09)

A file crosses as an opaque blob, encrypted on the client under a key of its own that travels only inside the message naming it, so the server stores bytes it cannot read. Uploads and downloads go in numbered chunks, each one answered, so no single frame is large and a transfer can show progress.

- `Magic::AttachBegin` `0x00090001` client -> server, {ref, size, scope: "channel"|"dm"|"hub", toUserId} (hub: hostFp, hub)
- `Magic::AttachBeginResponse` `0x10090001` server -> client, {ref, attachmentId, chunkSize, chunkCount} or {ref, error}
- `Magic::AttachChunk` `0x00090002` client -> server, {attachmentId, index, data}
- `Magic::AttachChunkResponse` `0x10090002` server -> client, {attachmentId, index}, plus stored: true after the last; or {attachmentId, error}
- `Magic::AttachFetch` `0x00090003` client -> server, {attachmentId, index}; an exportId of the asker's fetches its data export
- `Magic::AttachFetchResponse` `0x10090003` server -> client, {attachmentId, index, chunkCount, size, data} or {attachmentId, error}
- `Magic::AttachRelease` `0x00090004` client -> server, {attachmentId}: a DM file now held by its recipient, or an upload that will not be sent

### GIF search (0x0A)

Through the server, which holds the provider's key: the provider sees one server rather than every user's searches and address, and only ever hands out files it listed itself. A GIF that is sent becomes an attachment, so nobody who sees it in a message contacts the provider at all.

- `Magic::GifSearch` `0x000A0001` client -> server, {ref, q, page}; an empty q is trending
- `Magic::GifSearchResponse` `0x100A0001` server -> client, {ref, q, page, hasNext, results: [{id, title, width, height, size, previewWidth, previewHeight}]} or {ref, error}
- `Magic::GifMedia` `0x000A0002` client -> server, {ids: [...], full}: previews, or the file to send
- `Magic::GifMediaResponse` `0x100A0002` server -> client, one per id: {id, full, data} or {id, full, error}

### Roles and invites (0x0B)

Roles are defined in Role.h. The server pushes the whole list after login and again to everyone whenever it changes; the client never asks for it.

- `Magic::RoleManage` `0x000B0001` client -> server, {action: create|update|delete|reorder, ...}
- `Magic::RoleManageResponse` `0x100B0001` server -> client, {status, roleId} or {error}
- `Magic::RoleList` `0x100B0002` server -> client, {roles: [RoleDef...]}
- `Magic::InviteCreate` `0x000B0003` client -> server, {hours}
- `Magic::InviteCreateResponse` `0x100B0003` server -> client, {code, expiresAt} or {error}
- `Magic::AuditLogRequest` `0x000B0004` client -> server, {ref?, before?, limit?, group?, action?, actorId?}; View Audit Log only
- `Magic::AuditLogResponse` `0x100B0004` server -> client, {ref, entries: [...], hasMore} or {ref, error}
- `Magic::InvitePause` `0x000B0005` client -> server, Ban Members: {action: pause, minutes: 0 = until resumed, else at most a day} or {action: resume}
- `Magic::InvitePauseResponse` `0x100B0005` server -> client, {status, paused, until, indefinite, by} or {error}
- `Magic::InvitePauseChanged` `0x200B0005` server -> holders of Create Invites or Ban Members, {paused, until, indefinite, by}
- `Magic::InvitePauseGet` `0x000B0006` client -> server, Create Invites or Ban Members: {}
- `Magic::InvitePauseGetResponse` `0x100B0006` server -> client, {status, paused, until, indefinite, by} or {error}
- `Magic::InviteList` `0x000B0007` client -> server, Create Invites: {}
- `Magic::InviteListResponse` `0x100B0007` server -> client, {status, invites: [{code, createdAt, expiresAt, by}]} or {error}; unused, unexpired only
- `Magic::InvitesChanged` `0x200B0007` server -> holders of Create Invites, {invites: [...]} as the list answers it
- `Magic::InviteRevoke` `0x000B0008` client -> server, Create Invites: {code}
- `Magic::InviteRevokeResponse` `0x100B0008` server -> client, {status, code} or {error}

### Server settings (0x0C)

- `Magic::SettingsRequest` `0x000C0001` client -> server, administrators: {}
- `Magic::SettingsResponse` `0x100C0001` server -> client, {status, settings: {name: {value, min, max, default}}} or {error}
- `Magic::SettingsUpdate` `0x000C0002` client -> server, administrators: {name, value}
- `Magic::SettingsUpdateResponse` `0x100C0002` server -> client, {status, settings} or {error}
- `Magic::SettingsChanged` `0x200C0002` server -> all clients, {limits: {name: value}}
- `Magic::ServerProfileUpdate` `0x000C0003` client -> server, owner: {name?, motd?, picture? ("" removes), still? (with a GIF)}
- `Magic::ServerProfileUpdateResponse` `0x100C0003` server -> client, {status} or {error}
- `Magic::ServerProfileChanged` `0x200C0003` server -> all clients, {name, motd, icon?, animated (hash hex or "")}; no icon = unchanged
- `Magic::ServerPictureRequest` `0x000C0004` client -> server, logged in: {hash}
- `Magic::ServerPictureResponse` `0x100C0004` server -> client, {hash, gif} or {error}

### Server emoji and stickers (0x0D)

Everyone gets the list at login and again on every change; the pictures are fetched by hash with Magic::AvatarRequest, like avatars.

- `Magic::ExpressionAdd` `0x000D0001` client -> server, Manage Expressions: {kind, name, image}
- `Magic::ExpressionAddResponse` `0x100D0001` server -> client, {status, expression} or {error, max?}
- `Magic::ExpressionRename` `0x000D0002` client -> server, Manage Expressions: {id, name}
- `Magic::ExpressionRenameResponse` `0x100D0002` server -> client, {status, expression} or {error}
- `Magic::ExpressionDelete` `0x000D0003` client -> server, Manage Expressions: {id}
- `Magic::ExpressionDeleteResponse` `0x100D0003` server -> client, {status, id} or {error}
- `Magic::ExpressionsChanged` `0x200D0001` server -> all clients, {expressions: [...]}

### Threads (0x0E)

A thread is a conversation branching off a text channel: seen and written in by whoever may do so in the channel, its messages sent and read with the channel frames under the thread's id. The channel tree carries, per channel, the threads its list shows ("threads").

- `Magic::ThreadCreate` `0x000E0001` client -> server, Send Messages: {channelId, name, messageId?, private?, roles?, members?} PRIVATE_THREAD_LIMIT: 20 active private threads per member per channel; THREAD_LIMIT: 500 threads per member per channel, archived ones included, or 10,000 in the channel
- `Magic::ThreadCreateResponse` `0x100E0001` server -> client, {status, thread} or {error}
- `Magic::ThreadList` `0x000E0002` client -> server, {channelId, offset?} or {channelId, ids: [threadId, ...] (1..50)}
- `Magic::ThreadListResponse` `0x100E0002` server -> client, {status, channelId, offset, threads, more}, {status, channelId, byId: true, threads} or {error}
- `Magic::ThreadRename` `0x000E0003` client -> server, its starter or Manage public threads: {threadId, name}
- `Magic::ThreadRenameResponse` `0x100E0003` server -> client, {status, threadId} or {error}
- `Magic::ThreadDelete` `0x000E0004` client -> server, Manage public threads: {threadId}
- `Magic::ThreadDeleteResponse` `0x100E0004` server -> client, {status, threadId} or {error}
- `Magic::ThreadFollow` `0x000E0005` client -> server, {threadId, on}
- `Magic::ThreadFollowResponse` `0x100E0005` server -> client, {status, thread} or {error}
- `Magic::ThreadLock` `0x000E0006` client -> server, its starter or Manage public threads (a manager's lock: only them): {threadId, on}
- `Magic::ThreadLockResponse` `0x100E0006` server -> client, {status, threadId} or {threadId, error}
- `Magic::ThreadArchive` `0x000E0007` client -> server, as LOCK: {threadId, on}; archived, nobody writes in it
- `Magic::ThreadArchiveResponse` `0x100E0007` server -> client, {status, threadId} or {threadId, error}
- `Magic::ThreadToForum` `0x000E0008` client -> server, Manage public threads, and Create forum posts in the forum: {threadId, forumId, tags}
- `Magic::ThreadToForumResponse` `0x100E0008` server -> client, {status, threadId, forumId, postId} or {threadId, error}: NOTHING_TO_MOVE, TOO_LONG, ALREADY_MOVED, TAG_UNKNOWN, TAGS_REQUIRED, PRIVATE_THREAD
- `Magic::ThreadAudience` `0x000E0009` client -> server, a private thread's starter or Manage private threads: {threadId, roles, members}; one put in it by name: {threadId, leave: true}
- `Magic::ThreadAudienceResponse` `0x100E0009` server -> client, {status, threadId} or {threadId, error}: ROLE_NOT_FOUND, USER_NOT_FOUND
- `Magic::ThreadUpdate` `0x200E0001` server -> clients that see the channel, {op, thread} or {op: "deleted", threadId, channelId} A private thread goes to those let in; "created" from a message also goes, as {id, channelId, starterMessageId, private, hidden}, to the channel's other viewers; "removed" (hidden as well) to those no longer let in; "unreached" {threadId, userIds} to a sender whose mentions it did not reach.

### Polls and forms (0x0F)

A card is a message of kind "poll" or "form" (see model/Card.h): its words sealed in the content under the channel's key, its shape (the spec) beside them. Messages carry their card's state as "card", for whoever asked:

```text
  poll: {options, multiple, showVoters, closesAt?, closed, counts: [n], voters: n,
         picks?: [[userId]] (when showVoters), mine?: [i]}
  form: {questions: [{type, required, choices?}], closesAt?, closed, responses: n, answered?}
```

Voting and answering count as Send Messages; a card is closed by its author or by Manage Messages; a form's answers are read by the same.

- `Magic::CardCreate` `0x000F0001` client -> server, Send Messages: {channelId, kind, content, spec, closesIn}
- `Magic::CardCreateResponse` `0x100F0001` server -> client, {status, messageId} or {error}
- `Magic::CardVote` `0x000F0002` client -> server, {messageId, picks: [i]} ([] takes the vote back)
- `Magic::CardVoteResponse` `0x100F0002` server -> client, {status, messageId, channelId, card} or {messageId, error}
- `Magic::CardClose` `0x000F0003` client -> server, its author or Manage Messages: {messageId}
- `Magic::CardCloseResponse` `0x100F0003` server -> client, {status, messageId} or {messageId, error}
- `Magic::CardSubmit` `0x000F0004` client -> server, {messageId, answers: [{q, text|picks|number|date|scale}]}
- `Magic::CardSubmitResponse` `0x100F0004` server -> client, {status, messageId, channelId, card} or {messageId, error}
- `Magic::CardMine` `0x000F0005` client -> server, {messageId}
- `Magic::CardMineResponse` `0x100F0005` server -> client, {status, messageId, answers | null} or {messageId, error}
- `Magic::CardAnswers` `0x000F0006` client -> server, its author or Manage Messages: {messageId, offset?}
- `Magic::CardAnswersResponse` `0x100F0006` server -> client, {status, messageId, channelId, offset, responses: [{userId, at, answers}], more, total} or {messageId, error}
- `Magic::CardUpdate` `0x200F0001` server -> clients that see the channel, {channelId, messageId, card} (no "mine"/"answered")

### Rules and announcements (0x10)

The rules (model/Rules.h): their words sealed under the rules channel's key, each save a version. Until a member agrees to the version that last asked it, the channels they see carry no write permissions, and writing anywhere is refused with RULES_NOT_AGREED; the login payload says where they stand as "rules": {channelId, version, requiredVersion, agreedVersion, mustAgree}. Posts (model/Post.h) are Magic::ChatSend with kind "post", Create Posts in an announcements channel; plain messages go only in its threads.

- `Magic::RulesGet` `0x00100001` client -> server, View Channel on the rules channel: {}
- `Magic::RulesGetResponse` `0x10100001` server -> client, {status, channelId, version, requiredVersion, content, updatedBy, updatedAt, history: [{version, by, at, reagree}], agreedVersion, mustAgree, agreed} or {error}
- `Magic::RulesSave` `0x00100002` client -> server, Manage Channels on it: {channelId, content, reagree}
- `Magic::RulesSaveResponse` `0x10100002` server -> client, {status, version} or {error}
- `Magic::RulesAgree` `0x00100003` client -> server, {version} (the current one)
- `Magic::RulesAgreeResponse` `0x10100003` server -> client, {status, version} or {error}
- `Magic::PostArchive` `0x00100004` client -> server, View Channel: {channelId}
- `Magic::PostArchiveResponse` `0x10100004` server -> client, {status, channelId, months: [{month: "yyyy-MM", count, firstId}], posters: [roleId]} or {error}
- `Magic::PostSchedule` `0x00100005` client -> server, Create Posts in each: {groupId? (an edit), publishAt (ms), posts: [{channelId, content, attachments?, mentionRoles?, confirm?}]}
- `Magic::PostScheduleResponse` `0x10100005` server -> client, {status, groupId} or {error}
- `Magic::PostScheduled` `0x00100006` client -> server, View Channel: {channelId, groupId?}: its own waiting posts, every one for Manage Posts; with groupId every copy of one of its own
- `Magic::PostScheduledResponse` `0x10100006` server -> client, {status, channelId, posts: [ScheduledPost + channels: [channelId]]} or {channelId, error}
- `Magic::PostScheduleCancel` `0x00100007` client -> server, its author or Manage Posts in every channel: {groupId}
- `Magic::PostScheduleCancelResponse` `0x10100007` server -> client, {status, groupId} or {groupId, error}
- `Magic::PostAck` `0x00100008` client -> server, View Channel: {messageId}: Got it, on a post that asks for it
- `Magic::PostAckResponse` `0x10100008` server -> client, {status, messageId, count} or {messageId, error}
- `Magic::PostAcks` `0x00100009` client -> server, View Channel: {messageId}: how many got it, and who has not for its author or Manage Posts
- `Magic::PostAcksResponse` `0x10100009` server -> client, {status, messageId, channelId, count, total, mine, missing? [userId], remindedAt?} or {messageId, error}
- `Magic::PostRemind` `0x0010000A` client -> server, its author or Manage Posts: {messageId}: once every 12 h
- `Magic::PostRemindResponse` `0x1010000A` server -> client, {status, messageId, reminded} or {messageId, error, retryAfterSeconds?}
- `Magic::RulesUpdate` `0x20100001` server -> all clients, {channelId, version, requiredVersion} (channelId "0" once there are none)
- `Magic::PostScheduledUpdate` `0x20100002` server -> who may post or manage posts there, {channelId}; to the author alone {channelId, failed, reason} when one could not go out
- `Magic::PostAckUpdate` `0x20100003` server -> those who see the channel, {channelId, messageId, count}
- `Magic::PostReminder` `0x20100004` server -> a member reminded, {channelId, messageId, authorId, content}: a post they have not pressed Got it on

### Forums (0x11)

A forum post is Magic::ChatSend with kind "forum" at the top of a forum channel, by those with Create Posts there: {content (sealed {title, body}), channelId, kind, tags: [tagId] (at least one when the forum has tags, at most 5), threadName (its title, for the thread its replies go in), attachments?, mentionRoles?}. The thread starts with it, its author following. A forum post's message carries "card": its state (model/Forum.h PostState). Replies are messages in its thread. The forum's guidelines and tag names are sealed under its key; tags are known to the server by id.

- `Magic::ForumList` `0x00110001` client -> server, View Channel: {channelId, sort: activity|newest|unanswered, tag?, query?, offset?, for?: "pick"}
- `Magic::ForumListResponse` `0x10110001` server -> client, {status, channelId, sort, tag, query, offset, posts: [message], more, total, solved, for?} or {channelId, error} "for" is said back only as "pick": a picker's page, never the list's
- `Magic::ForumPost` `0x00110002` client -> server, View Channel: {postId}
- `Magic::ForumPostResponse` `0x10110002` server -> client, {status, post: message, thread: Thread, participants: [userId]} or {postId, error}
- `Magic::ForumSolve` `0x00110003` client -> server, its author or Manage Messages: {postId, solutionId} ("0" reopens)
- `Magic::ForumSolveResponse` `0x10110003` server -> client, {status, postId} or {postId, error}
- `Magic::ForumTags` `0x00110004` client -> server, its author or Manage Messages: {postId, tags: [tagId]}
- `Magic::ForumTagsResponse` `0x10110004` server -> client, {status, postId} or {postId, error}
- `Magic::ForumSettingsGet` `0x00110005` client -> server, View Channel: {channelId}
- `Magic::ForumSettingsGetResponse` `0x10110005` server -> client, {status, channelId, content ("" for none), tagIds, qa, posts, solved} or {channelId, error}
- `Magic::ForumSettingsSave` `0x00110006` client -> server, Manage Channels: {channelId, content, tagIds, qa}
- `Magic::ForumSettingsSaveResponse` `0x10110006` server -> client, {status, channelId} or {channelId, error}
- `Magic::ForumVote` `0x00110007` client -> server, Send Messages, question and answer forums: {replyId, on}
- `Magic::ForumVoteResponse` `0x10110007` server -> client, {status, replyId, votes, voted} or {replyId, error}
- `Magic::ForumLock` `0x00110008` client -> server, Manage Forum Posts: {postId, locked}
- `Magic::ForumLockResponse` `0x10110008` server -> client, {status, postId} or {postId, error}
- `Magic::ForumDuplicate` `0x00110009` client -> server, Manage Forum Posts: {postId, originalId ("0" reopens)}
- `Magic::ForumDuplicateResponse` `0x10110009` server -> client, {status, postId} or {postId, error}
- `Magic::ForumMerge` `0x0011000A` client -> server, Manage Forum Posts: {postId, intoId}
- `Magic::ForumMergeResponse` `0x1011000A` server -> client, {status, postId, intoId, moved} or {postId, error}
- `Magic::ForumSimilar` `0x0011000B` client -> server, View Channel: {channelId, title} (8..200 characters, never kept)
- `Magic::ForumSimilarResponse` `0x1011000B` server -> client, {status, channelId, title, posts: [message] (at most 5)} or {channelId, error}
- `Magic::ForumUpdate` `0x20110001` server -> those who see the forum, {channelId, postId, card: PostState}
- `Magic::ForumSettingsUpdate` `0x20110002` server -> those who see the forum, {channelId}: ask again
- `Magic::ForumVotes` `0x20110003` server -> those who see the forum, {channelId, postId, replyId, votes}

### Docs (0x12)

A docs channel's pages, in a tree (model/Docs.h). Titles and words are sealed under the channel's key, apart; a page's words are {body, media}. Writing takes Create Posts there, new files Attach Files as well; deleting a page, with the pages inside it, takes being its creator or Manage Messages. A page is saved only by whoever holds it (Magic::DocsLock) and only over the version they started from. Files are bound to their page.

- `Magic::DocsList` `0x00120001` client -> server, View Channel: {channelId}
- `Magic::DocsListResponse` `0x10120001` server -> client, {status, channelId, pages: [PageInfo], editors: [roleId]} or {channelId, error}
- `Magic::DocsPage` `0x00120002` client -> server, View Channel: {pageId}
- `Magic::DocsPageResponse` `0x10120002` server -> client, {status, page: PageInfo, content, versions: [VersionInfo] (newest few), versionCount} or {pageId, error}
- `Magic::DocsCreate` `0x00120003` client -> server, Create Posts: {channelId, parentId ("0" for the top), title, content, attachments?: [id]}
- `Magic::DocsCreateResponse` `0x10120003` server -> client, {status, channelId, pageId} or {channelId, error}
- `Magic::DocsSave` `0x00120004` client -> server, Create Posts and holding it: {pageId, baseVersion, title, content, attachments?: [id]}
- `Magic::DocsSaveResponse` `0x10120004` server -> client, {status, pageId, version} or {pageId, error}
- `Magic::DocsLock` `0x00120005` client -> server, Create Posts: {pageId, on}: take or renew the hold on a page, or let it go
- `Magic::DocsLockResponse` `0x10120005` server -> client, {status, pageId, on, seconds} or {pageId, error, lockedBy?}
- `Magic::DocsMove` `0x00120006` client -> server, Create Posts: {pageId, parentId, index}
- `Magic::DocsMoveResponse` `0x10120006` server -> client, {status, pageId} or {pageId, error}
- `Magic::DocsHistory` `0x00120007` client -> server, View Channel: {pageId, offset?}: newest first
- `Magic::DocsHistoryResponse` `0x10120007` server -> client, {status, pageId, offset, versions: [VersionInfo], more, total} or {pageId, error}
- `Magic::DocsVersion` `0x00120008` client -> server, View Channel: {pageId, version}
- `Magic::DocsVersionResponse` `0x10120008` server -> client, {status, pageId, version: VersionInfo, title, content} or {pageId, version, error}
- `Magic::DocsRestore` `0x00120009` client -> server, Create Posts, nobody else holding it: {pageId, version, baseVersion}
- `Magic::DocsRestoreResponse` `0x10120009` server -> client, {status, pageId, version} or {pageId, error}
- `Magic::DocsDelete` `0x0012000A` client -> server, its creator or Manage Messages: {pageId}
- `Magic::DocsDeleteResponse` `0x1012000A` server -> client, {status, pageId, removed} or {pageId, error}
- `Magic::DocsAccess` `0x0012000B` client -> server, Manage Channels: {pageId, rows: [AccessRow]}: the page's own rows, all of them
- `Magic::DocsAccessResponse` `0x1012000B` server -> client, {status, pageId} or {pageId, error}
- `Magic::DocsTemplates` `0x0012000C` client -> server, Create Pages: {channelId}
- `Magic::DocsTemplatesResponse` `0x1012000C` server -> client, {status, channelId, templates: [Template]} or {channelId, error}
- `Magic::DocsTemplateSave` `0x0012000D` client -> server, Manage Channels: {channelId, title, content}, both sealed
- `Magic::DocsTemplateSaveResponse` `0x1012000D` server -> client, {status, channelId, templateId} or {channelId, error}
- `Magic::DocsTemplateDelete` `0x0012000E` client -> server, Manage Channels: {templateId}
- `Magic::DocsTemplateDeleteResponse` `0x1012000E` server -> client, {status, templateId} or {templateId, error}
- `Magic::DocsComments` `0x0012000F` client -> server, page readers: {pageId, after?}: after a page's last thread id ("0" from the start)
- `Magic::DocsCommentsResponse` `0x1012000F` server -> client, {status, pageId, comments: [Comment], more, after} or {pageId, error} whole threads, at most half a frame per answer; COMMENT_LIMIT also past 2 MiB a page
- `Magic::DocsCommentAdd` `0x00120010` client -> server, page readers with Send Messages: {pageId, threadId ("0" for new), kind, content (sealed)}
- `Magic::DocsCommentAddResponse` `0x10120010` server -> client, {status, pageId, commentId} or {pageId, error}
- `Magic::DocsCommentResolve` `0x00120011` client -> server, the thread's author or the page's editors: {commentId, resolved}
- `Magic::DocsCommentResolveResponse` `0x10120011` server -> client, {status, commentId} or {commentId, error}
- `Magic::DocsCommentDelete` `0x00120012` client -> server, its author or Manage Pages: {commentId}
- `Magic::DocsCommentDeleteResponse` `0x10120012` server -> client, {status, commentId} or {commentId, error}
- `Magic::DocsSuggestionSettle` `0x00120013` client -> server, the page's editors: {commentId, accepted}; accepting saves the page first
- `Magic::DocsSuggestionSettleResponse` `0x10120013` server -> client, {status, commentId} or {commentId, error}
- `Magic::DocsUpdate` `0x20120001` server -> those who see the channel, {channelId, change, ...}: "created"/"saved": page: PageInfo; "moved": places: [{id, parentId, position}]; "deleted": pageIds; "locked"/"unlocked": pageId, lockedBy; "access": nothing, read the tree again. Pages are sent only to whoever may read them (model::docs::rightsFor()).

### Lists (0x13)

A list channel's items in its columns (model/Lists.h). An item's title is sealed apart from its words (description and checklist); its column, label, assignee, due date, done checklist entries and votes are not. Columns and labels are the list's, sealed, known to the server by id; a list never set up has the default columns. Items are added with Create Posts; changed, moved, checked off and deleted by their creator or assignee, or Manage Messages; voted for with Send Messages. An item's comments are a thread of the list's, made with the first.

- `Magic::ListGet` `0x00130001` client -> server, View Channel: {channelId}
- `Magic::ListGetResponse` `0x10130001` server -> client, {status, channelId, settings ("" for none), columnIds, labelIds, items: [ItemInfo]} or {channelId, error}
- `Magic::ListItem` `0x00130002` client -> server, View Channel: {itemId}
- `Magic::ListItemResponse` `0x10130002` server -> client, {status, channelId, item: ItemInfo, content, activity: [Activity]} or {itemId, error}
- `Magic::ListCreate` `0x00130003` client -> server, Create Posts: {channelId, column, title, content, checks: [bool], label?, assignee?, due?, repeat? (with due)}
- `Magic::ListCreateResponse` `0x10130003` server -> client, {status, channelId, itemId} or {channelId, error}
- `Magic::ListEdit` `0x00130004` client -> server: {itemId, title?, content? and checks?, label? ("" none), assignee? ("0" none), due? ("" none), repeat? (0 none), threadName?}
- `Magic::ListEditResponse` `0x10130004` server -> client, {status, itemId} or {itemId, error}
- `Magic::ListMove` `0x00130005` client -> server: {itemId, column, index}
- `Magic::ListMoveResponse` `0x10130005` server -> client, {status, itemId} or {itemId, error}
- `Magic::ListCheck` `0x00130006` client -> server: {itemId, index, done}
- `Magic::ListCheckResponse` `0x10130006` server -> client, {status, itemId} or {itemId, error}
- `Magic::ListVote` `0x00130007` client -> server, Send Messages: {itemId, on}
- `Magic::ListVoteResponse` `0x10130007` server -> client, {status, itemId} or {itemId, error}
- `Magic::ListDelete` `0x00130008` client -> server: {itemId}
- `Magic::ListDeleteResponse` `0x10130008` server -> client, {status, itemId} or {itemId, error}
- `Magic::ListThread` `0x00130009` client -> server, Send Messages: {itemId, name}: its comments' thread, made if need be
- `Magic::ListThreadResponse` `0x10130009` server -> client, {status, itemId, threadId} or {itemId, error}
- `Magic::ListSettingsSave` `0x0013000A` client -> server, Manage Channels: {channelId, content, columnIds, labelIds}
- `Magic::ListSettingsSaveResponse` `0x1013000A` server -> client, {status, channelId} or {channelId, error}
- `Magic::ListTemplates` `0x0013000B` client -> server, Manage Channels there: {channelId}
- `Magic::ListTemplatesResponse` `0x1013000B` server -> client, {status, channelId, templates: [{id, template, createdBy}]} or {channelId, error}
- `Magic::ListTemplateSave` `0x0013000C` client -> server, Manage Channels there: {channelId, template}: kept for the whole server
- `Magic::ListTemplateSaveResponse` `0x1013000C` server -> client, {status, templateId} or {channelId, error}
- `Magic::ListTemplateDelete` `0x0013000D` client -> server, Manage Channels there, its maker or server-wide: {channelId, templateId}
- `Magic::ListTemplateDeleteResponse` `0x1013000D` server -> client, {status, templateId} or {templateId, error}
- `Magic::ListTemplateApply` `0x0013000E` client -> server, Manage Channels and Create List Items: {channelId, content, columnIds, labelIds, items: [{column, label?, title, content, checks}]}
- `Magic::ListTemplateApplyResponse` `0x1013000E` server -> client, {status, channelId} or {channelId, error}
- `Magic::ListUpdate` `0x20130001` server -> those who see the list, {channelId, change, ...}: "item": item: ItemInfo without "voted"; "deleted": itemId; "moved": places: [{id, column, position}]; "vote": itemId, votes, userId, on; "settings": ask again

### Calendars (0x15)

A calendar channel's events (model/Events.h). An event's title and words are sealed; when it happens, how it repeats, its colour, the channel it is in and the shape of its questions are not. Times are UTC milliseconds. Events are added with Create Events, changed and cancelled by their organiser or Manage Events. Answers ("going", "maybe", "cant") are per occurrence, with Send Messages; what one said to the event's questions is read by its organiser and Manage Events.

- `Magic::EventList` `0x00150001` client -> server, View Channel: {channelId, from, to} (at most 62 days)
- `Magic::EventListResponse` `0x10150001` server -> client, {status, channelId, from, to, events: [EventInfo], rsvps: [{eventId, occurrence, going, maybe, cant}], mine: [{eventId, occurrence, status}]} or {channelId, error}
- `Magic::EventGet` `0x00150002` client -> server, View Channel: {eventId, occurrence}
- `Magic::EventGetResponse` `0x10150002` server -> client, {status, event: EventInfo, content, occurrence, going: [userId], maybe: [userId], cant: [userId], counts: {going, maybe, cant}, mine?: {status, answers}, mayReadAnswers, threadReplies?} or {eventId, error}
- `Magic::EventCreate` `0x00150003` client -> server, Create Events: {channelId, title, content, start, end, allDay, repeat, until?, zone, colour, placeChannelId?, placeRoomId? (a permanent room of that voice channel), spec?}
- `Magic::EventCreateResponse` `0x10150003` server -> client, {status, channelId, eventId} or {channelId, error}
- `Magic::EventEdit` `0x00150004` client -> server, its organiser or Manage Events: {eventId, and what CREATE takes but channelId}
- `Magic::EventEditResponse` `0x10150004` server -> client, {status, eventId} or {eventId, error}
- `Magic::EventDelete` `0x00150005` client -> server, its organiser or Manage Events: {eventId}
- `Magic::EventDeleteResponse` `0x10150005` server -> client, {status, eventId} or {eventId, error}
- `Magic::EventRsvp` `0x00150006` client -> server, Send Messages: {eventId, occurrence, status: going|maybe|cant|"" (taken back), answers?}
- `Magic::EventRsvpResponse` `0x10150006` server -> client, {status, eventId, occurrence} or {eventId, error}
- `Magic::EventAnswers` `0x00150007` client -> server, its organiser or Manage Events: {eventId, occurrence, offset?}
- `Magic::EventAnswersResponse` `0x10150007` server -> client, {status, eventId, occurrence, offset, responses: [{userId, status, answers, at}], total} or {eventId, error}
- `Magic::EventThread` `0x00150008` client -> server, View Channel (Send Messages to start it): {eventId, name}: its discussion, made if need be
- `Magic::EventThreadResponse` `0x10150008` server -> client, {status, eventId, threadId} or {eventId, error}
- `Magic::EventUpdate` `0x20150001` server -> those who see the calendar, {channelId, change, ...}: "event": event: EventInfo; "deleted": eventId; "rsvp": eventId, occurrence, going, maybe, cant, userId, status

### Scheduling (0x16)

A scheduling channel's availability poll (model/Scheduling.h): one open at a time, its slots worked out by the server when it is made. Its title is sealed; its slots and who is free in them are not. A poll is started with Create Events, closed or replaced by whoever started it or Manage Events, and answered with Send Messages. "Remind them" tells those who may answer and have not, at most once every 12 hours per poll.

- `Magic::SchedGet` `0x00160001` client -> server, View Channel: {channelId}
- `Magic::SchedGetResponse` `0x10160001` server -> client, {status, channelId, poll?: PollInfo, counts: [n per slot], answers: [{userId, free}], answersComplete, mine?: free, answered, notYet: [userId], notYetCount, history: [PastPoll], mayChange} or {channelId, error}
- `Magic::SchedCreate` `0x00160002` client -> server, Create Events: {channelId, title, zone, firstDay: yyyy-MM-dd, days, from, to (minutes of the day), closesAt?}; replaces the open poll
- `Magic::SchedCreateResponse` `0x10160002` server -> client, {status, channelId, pollId} or {channelId, error}
- `Magic::SchedAnswer` `0x00160003` client -> server, Send Messages: {pollId, free: base64 bitmap}
- `Magic::SchedAnswerResponse` `0x10160003` server -> client, {status, pollId} or {pollId, error}
- `Magic::SchedClose` `0x00160004` client -> server, its asker or Manage Events: {pollId}
- `Magic::SchedCloseResponse` `0x10160004` server -> client, {status, pollId} or {pollId, error}
- `Magic::SchedRemind` `0x00160005` client -> server, its asker or Manage Events: {pollId}
- `Magic::SchedRemindResponse` `0x10160005` server -> client, {status, pollId, remindedAt} or {pollId, error, retryAt?}
- `Magic::SchedUpdate` `0x20160001` server -> those who see the channel, {channelId, change, ...}: "poll": poll: PollInfo (new, closed or replaced: ask again); "answer": pollId, userId, free
- `Magic::SchedReminded` `0x20160002` server -> those who may answer in the channel and have not, {channelId, pollId, title, askedBy}

### Server templates (0x17)

The owner imports a server template made in another app. The client reads that app's JSON and sends what to make as a model::tmpl::Plan (Template.h): roles, categories, channels and their overwrites, named by references. The server checks it whole, applies it, and answers with the id each reference got. Replace, which removes the categories and channels there were, is only offered while no channel holds anything.

- `Magic::TemplateState` `0x00170001` client -> server, the owner: {}
- `Magic::TemplateStateResponse` `0x10170001` server -> client, {status, replaceAllowed} or {error}
- `Magic::TemplateImport` `0x00170002` client -> server, the owner: a Plan
- `Magic::TemplateImportResponse` `0x10170002` server -> client, {status, roles, categories, channels: {ref: id}, replaced} or {error, name?, retryAfterSeconds?}

### Reflexes (0x18)

Things the server does on its own when something happens (model/Reflex.h). Everything here needs Manage Reflexes. A reflex acts with the permissions of whoever saved it last; saving checks the saver may do every step, and every run checks again. A summary is a reflex without its message texts:

```text
  {id, name, persona, picture, enabled, trigger: {kind, role?, cooldown?},
   steps: [{kind, channel?, role?, seconds?}], saver, updatedAt,
   pausedUntil?, pause?: {reason, args}, lastRun?, runs7d}
```

pausedUntil is ms since the epoch, 0 for "until saved again"; a pause is absent while it runs normally. A reason is RATE (ran too often), FAILING (three failed runs in a row), SAVER_LEFT, SAVER_BANNED or SAVER_LOST (args: {permission} or {role}, what the saver can no longer do).

- `Magic::ReflexList` `0x00180001` client -> server, {}
- `Magic::ReflexListResponse` `0x10180001` server -> client, {status, reflexes: [summary], pausedAll, limit} or {error}
- `Magic::ReflexGet` `0x00180002` client -> server, {id}
- `Magic::ReflexGetResponse` `0x10180002` server -> client, {status, id, definition, summary} or {id, error}
- `Magic::ReflexSave` `0x00180003` client -> server, {id?, definition, enabled, picture?, confirmEveryone?, ref?}: no id makes one; picture is a PNG as base64, "" for the standard one, absent to keep it; ref, the client's own name for the request, comes back in the answer
- `Magic::ReflexSaveResponse` `0x10180003` server -> client, {status, id, ref?} or {error, where?, permission?, role?, channel?, ref?}
- `Magic::ReflexDelete` `0x00180004` client -> server, {id}
- `Magic::ReflexDeleteResponse` `0x10180004` server -> client, {status, id} or {id, error}
- `Magic::ReflexEnable` `0x00180005` client -> server, {id, enabled, confirmEveryone?}: switching one on also lifts its pause, and is checked as a save is (NEEDS_CONFIRM)
- `Magic::ReflexEnableResponse` `0x10180005` server -> client, {status, id, enabled} or {id, error, where?, ...}
- `Magic::ReflexPauseAll` `0x00180006` client -> server, {paused}
- `Magic::ReflexPauseAllResponse` `0x10180006` server -> client, {status, paused} or {error}
- `Magic::ReflexChanged` `0x20180001` server -> everyone online with Manage Reflexes, {reflexes: [summary], pausedAll, limit}
- `Magic::ReflexNotice` `0x20180002` server -> everyone online with Manage Reflexes, {id, name, reason, args}: one paused itself

Using them, for anyone: commands and actions are offered only to those who may use them, and every use is checked again. Option values are checked against the option's rules each time: {name: value}, value a string (text, choice, an id for member/role/channel), a number, or a bool (yes/no).

- `Magic::ReflexCommands` `0x00180007` client -> server, {channelId}
- `Magic::ReflexCommandsResponse` `0x10180007` server -> client, {status, channelId, commands: [{name, description, options}]} or {channelId, error}
- `Magic::ReflexCommand` `0x00180008` client -> server, {channelId, name, options: {}}
- `Magic::ReflexCommandResponse` `0x10180008` server -> client, {status, name} or {name, error, option?, retryAfter?}
- `Magic::ReflexActions` `0x00180009` client -> server, {}
- `Magic::ReflexActionsResponse` `0x10180009` server -> client, {status, messages: [{id, label}], members: [{id, label}]} or {error}; also sent to everyone online when reflexes change
- `Magic::ReflexAction` `0x0018000A` client -> server, {id, messageId} or {id, userId}
- `Magic::ReflexActionResponse` `0x1018000A` server -> client, {status, id} or {id, error, retryAfter?}
- `Magic::ReflexEphemeral` `0x20180003` server -> the one who used it, {channelId, reflex: {id, name, picture}, text, at, invocation?}: an answer only they see; never kept

#### Test runs, history, schedules, versions and saved values

Test runs and history, schedules, versions, saved values. Managers only (Manage Reflexes).

- `Magic::ReflexTest` `0x0018000B` client -> server, {definition, pretend: {member?, options?, text?}}: run dry
- `Magic::ReflexTestResponse` `0x1018000B` server -> client, {status, results: [{where, step?, what, args, text?}]} or {error, where?, ...}
- `Magic::ReflexHistory` `0x0018000C` client -> server, {id}; no id for the last runs of every reflex
- `Magic::ReflexHistoryResponse` `0x1018000C` server -> client, {status, id, runs: [{id, reflex, at, trigger, member, actor, state, step?, reason?, args?, due?}]} or {id, error}
- `Magic::ReflexStopRun` `0x0018000D` client -> server, {id, runId}: a waiting run stops
- `Magic::ReflexStopRunResponse` `0x1018000D` server -> client, {status, id, runId} or {error}
- `Magic::ReflexRunAgain` `0x0018000E` client -> server, {id, runId}: what set it off, once more
- `Magic::ReflexRunAgainResponse` `0x1018000E` server -> client, {status, id} or {error}
- `Magic::ReflexRunNow` `0x0018000F` client -> server, {id}: a schedule, now
- `Magic::ReflexRunNowResponse` `0x1018000F` server -> client, {status, id} or {error}
- `Magic::ReflexVersions` `0x00180010` client -> server, {id}
- `Magic::ReflexVersionsResponse` `0x10180010` server -> client, {status, id, versions: [{n, at, saver, enabled, changes}]} or {error}
- `Magic::ReflexVersion` `0x00180011` client -> server, {id, n}
- `Magic::ReflexVersionResponse` `0x10180011` server -> client, {status, id, n, definition, enabled} or {error}
- `Magic::ReflexRestore` `0x00180012` client -> server, {id, n, confirmEveryone?}: saved again as a new version
- `Magic::ReflexRestoreResponse` `0x10180012` server -> client, {status, id} or {error, where?, ...}
- `Magic::ReflexValues` `0x00180013` client -> server, {}
- `Magic::ReflexValuesResponse` `0x10180013` server -> client, {status, values: [{id, key, kind, scope, min, max, start, count, usedBy}], limit} or {error}
- `Magic::ReflexValueEntries` `0x00180014` client -> server, {id}
- `Magic::ReflexValueEntriesResponse` `0x10180014` server -> client, {status, id, entries: [{user, number?, lines?, changedMs, by}]} or {error}
- `Magic::ReflexValueSave` `0x00180015` client -> server, {id?, key, kind, scope, min?, max?, start?, ref?}
- `Magic::ReflexValueSaveResponse` `0x10180015` server -> client, {status, id, ref?} or {error, usedBy?, ref?}
- `Magic::ReflexValueDelete` `0x00180016` client -> server, {id}
- `Magic::ReflexValueDeleteResponse` `0x10180016` server -> client, {status, id} or {error, usedBy?}
- `Magic::ReflexValueSet` `0x00180017` client -> server, {id, user, number? | removeLine? | reset?}: by hand, audited
- `Magic::ReflexValueSetResponse` `0x10180017` server -> client, {status, id, user} or {error}

#### Buttons and forms

Buttons under reflex posts, forms a reflex asks with.

#### Named saves, and what switching a reflex on does

Saves name themselves (ref), switching a reflex on asks what saving it does (confirmEveryone).

- `Magic::ReflexButton` `0x00180018` client -> server, {messageId, button}: a press, checked against who may press
- `Magic::ReflexButtonResponse` `0x10180018` server -> client, {status, messageId} or {error, retryAfterSeconds?}
- `Magic::ReflexFormAnswer` `0x00180019` client -> server, {runId, answers: [{q, text|picks|number|date|scale}]}
- `Magic::ReflexFormAnswerResponse` `0x10180019` server -> client, {status, runId} or {error}
- `Magic::ReflexFormCancel` `0x0018001A` client -> server, {runId}: closed unanswered
- `Magic::ReflexFormCancelResponse` `0x1018001A` server -> client, {status, runId} or {error}
- `Magic::ReflexForm` `0x20180004` server -> whom it asks, {runId, reflex: {id, name, picture}, form, until}
- `Magic::ReflexPostUpdate` `0x20180005` server -> the channel's viewers, {channelId, messageId, card: {decided?}}

#### Role dropdowns under reflex posts

A dropdown of roles under a reflex post (card.menu {placeholder, multiple, roles, who}).

- `Magic::ReflexPick` `0x0018001B` client -> server, {messageId, roles: [ids]}: what they want of its roles now
- `Magic::ReflexPickResponse` `0x1018001B` server -> client, {status, messageId} or {error, messageId, retryAfterSeconds?}

#### A calendar's events to pick from

"A calendar event is about to start" may name events (trigger.events, up to 25 ids, empty for every event of the calendars it watches). EVENTS lists the events of a calendar that are not over (a repeating one until its end), the earliest first, at most 200; with ids it names those instead, the ones gone or from another calendar in missing. Titles are sealed with the calendar's key. Needs Manage Reflexes and View Channel of the calendar. Errors: FORBIDDEN, CHANNEL_NOT_FOUND, INVALID_FORMAT, RATE_LIMITED.

- `Magic::ReflexEvents` `0x0018001C` client -> server, {channelId, ids?: [eventId]}
- `Magic::ReflexEventsResponse` `0x1018001C` server -> client, {status, channelId, events: [{id, title, start, end, allDay, repeat, until, zone}], more?, missing?: [eventId]} or {channelId, error}

#### Channels reflexes make

Two steps, create_channel and delete_channel; a post or a lock may name the channel the run is in ("here") or the one it made ("new") with "into". A channel a reflex made is private to those it was made for, carries the reflex's id in the channel tree for those who manage channels ("reflex"), and has its permissions set by the reflex until it is taken over: permission edits on it are refused with REFLEX_CHANNEL. TAKEOVER hands it to the administrators for good (Manage Channels, and the channel seen): no reflex may then delete or lock it. Errors: FORBIDDEN, NOT_FOUND (also for a channel not seen), INVALID_FORMAT, RATE_LIMITED. The server settings reflexChannels (0 or 1, off), reflexChannelsServer (200), reflexChannelsPerReflex (50) and reflexChannelWait (30 s) may be changed by the owner alone. A private reply of a refused run carries notice (CHANNELS_OFF, ALREADY_OPEN, TOO_FAST, CHANNEL_LIMIT, NO_CHAIN) and, for ALREADY_OPEN, the open channel's id in channel.

- `Magic::ReflexChannelTakeover` `0x0018001D` client -> server, {channelId}
- `Magic::ReflexChannelTakeoverResponse` `0x1018001D` server -> client, {status, channelId} or {channelId, error}

#### Menu action icons

A menu action's icon (trigger.icon, a name from a fixed list; ACTIONS items carry it).

### Media (0x14)

A media channel's pictures, videos, sounds and links (model/Media.h). An item is Magic::ChatSend with kind "media" at the top of a media channel, with Create Posts: {content, channelId, kind, media: picture|video|audio|link, attachments}. Its content is sealed; what it is, the message's target, is not. New, edited, deleted and reacted-to items reach those who see the channel as any message does; an item's comments are a thread started from it.

- `Magic::MediaList` `0x00140001` client -> server, View Channel: {channelId, filter: all|picture|video|audio|link, before?, ref?}
- `Magic::MediaListResponse` `0x10140001` server -> client, {status, channelId, filter, before, items: [message], more, ref?} or {channelId, error, ref?}

#### Sounds and albums

Sounds (media: audio, the file and an optional cover) and albums. An album's name is sealed under the channel's key; what it holds, by item id and kind, is not. Making one needs Create media; changing or deleting it, being its maker or Manage media (audited when not its maker). 100 albums a channel, 200 items each; a deleted item leaves them all.

- `Magic::MediaAlbums` `0x00140002` client -> server, View Channel: {channelId}
- `Magic::MediaAlbumsResponse` `0x10140002` server -> client, {status, channelId, albums: [{id, name, makerId, coverId, count, counts: {picture, video, audio, link}}], mayCreate} or {channelId, error}
- `Magic::MediaAlbum` `0x00140003` client -> server, View Channel: {albumId}
- `Magic::MediaAlbumResponse` `0x10140003` server -> client, {status, album: {id, channelId, name, makerId, coverId, items: [id]}, items: [message], mayEdit} or {albumId, error}
- `Magic::MediaAlbumEdit` `0x00140004` client -> server, {op: create, channelId, name, itemIds? (sounds only)} | {op: rename, albumId, name} | {op: cover, albumId, itemId ("0" none) | attachmentId, picture} | {op: add, albumId, itemIds (sounds only)} | {op: remove, albumId, itemId} | {op: move, albumId, itemId, to} | {op: delete, albumId}
- `Magic::MediaAlbumEditResponse` `0x10140004` server -> client, {status, op, albumId} or {op, albumId?, error}
- `Magic::MediaAlbumUpdate` `0x10140005` server -> client, to those who see the channel: {channelId, albumId, gone?}: ask again

### Watch together (0x1B)

#### Watch sessions

A video from a media channel, played in step in a streaming channel's call. The server keeps {item, position, playing, host} and relays changes; every viewer downloads and decrypts its own copy, so no video goes through it. Starting one needs Share screen in the streaming channel and View there and in the media channel; only those in the call take part. One session a channel; it ends when its host stops it, leaves the call, or the item is deleted. Positions are the server's, with its time, so clients correct their drift.

- `Magic::WatchStart` `0x001B0001` client -> server, in the call: {channelId, sourceChannelId, itemId, durationMs}: the host picks, or picks another
- `Magic::WatchStartResponse` `0x101B0001` server -> client, {status, channelId} or {channelId, error}
- `Magic::WatchControl` `0x001B0002` client -> server, {channelId, action: play|pause|seek, positionMs?}: the host; play and pause by anyone while everyonePause
- `Magic::WatchControlResponse` `0x101B0002` server -> client, {status, channelId, action} or {channelId, action, error}
- `Magic::WatchSettings` `0x001B0003` client -> server, {channelId, everyonePause}: the host
- `Magic::WatchSettingsResponse` `0x101B0003` server -> client, {status, channelId} or {channelId, error}
- `Magic::WatchStatus` `0x001B0004` client -> server, {channelId, load: loading|ready|failed, percent}: how far one's own copy is
- `Magic::WatchStatusResponse` `0x101B0004` server -> client, {status, channelId} or {channelId, error}
- `Magic::WatchStop` `0x001B0005` client -> server, {channelId}: the host, or a moderator (Mute members there; audited)
- `Magic::WatchStopResponse` `0x101B0005` server -> client, {status, channelId} or {channelId, error}
- `Magic::WatchGet` `0x001B0006` client -> server, {channelId}: the session there, as Magic::WatchState has it
- `Magic::WatchGetResponse` `0x101B0006` server -> client, {status, ...state} or {channelId, error}
- `Magic::WatchState` `0x201B0001` server -> the call's members, {channelId, active, itemId, sourceChannelId, hostId, positionMs, atMs, serverNowMs, playing, everyonePause, durationMs, viewers: {userId: {load, percent}}, mayView, item?: message}; the item only to those who see its channel itemId and sourceChannelId only with mayView; a change of viewers' loading alone is {channelId, viewers, viewersOnly: true}

### Plexus (0x1C)

Server Settings › Plexus (Administrator or owner). Addresses are host[:port], resolved like the client's connect-by-name (_synapsys._tcp); fingerprints are the server identity fingerprint (identityFingerprint()).

- `Magic::PlexusLinksFetch` `0x001C0001` client -> server, {}
- `Magic::PlexusLinksFetchResponse` `0x101C0001` server -> client, {status, ownFingerprint, max, links:[{alias, address, fingerprint, state, since, lastError, features:[], queued, oldestQueuedMs, paused, autoPaused, pendingFingerprint}], blockedServers:[{fingerprint, alias, since}]} or {error}
- `Magic::PlexusLinkAdd` `0x001C0002` client -> server, {alias, address, fingerprint}
- `Magic::PlexusLinkAddResponse` `0x101C0002` server -> client, {status, alias} or {alias, error}
- `Magic::PlexusLinkRemove` `0x001C0003` client -> server, {alias}
- `Magic::PlexusLinkRemoveResponse` `0x101C0003` server -> client, {status, alias} or {alias, error}
- `Magic::PlexusLinkPause` `0x001C0004` client -> server, {alias, paused}
- `Magic::PlexusLinkPauseResponse` `0x101C0004` server -> client, {status, alias, paused} or {alias, error}
- `Magic::PlexusLinkApprove` `0x001C0005` client -> server, {alias, fingerprint}: the pending key, as compared with its operator, to take it; the pinned key to keep it and drop the pending one
- `Magic::PlexusLinkApproveResponse` `0x101C0005` server -> client, {status, alias} or {alias, error}
- `Magic::PlexusServerBlock` `0x001C0006` client -> server, {fingerprint, blocked}: cuts and refuses a server, linked or not
- `Magic::PlexusServerBlockResponse` `0x101C0006` server -> client, {status, fingerprint, blocked} or {fingerprint, error}
- `Magic::PlexusUserBlock` `0x001C0007` client -> server, {fingerprint|alias (one), name|userId (one), blocked}: an operator blocks one remote person
- `Magic::PlexusUserBlockResponse` `0x101C0007` server -> client, {status, blocked, fingerprint, userId} or {error, blocked} (INVALID_FORMAT, NOT_FOUND, NAME_UNKNOWN, NAME_AMBIGUOUS, TOO_MANY, NO_PERMISSION, RATE_LIMITED, NOT_CONNECTED, SERVER_ERROR); success → LINKS_CHANGED. On the console a person is a name or #userId.
- `Magic::PlexusLinksChanged` `0x201C0001` server -> those allowed to see the page, {}: fetch again

LINKS_FETCH_RESPONSE also carries blockedUsers:[{fingerprint, alias, userId, name, since}].

#### Cross-server DMs

A remote person is (their server's identity key, their userId) as binds it into the DM associated data; on the wire the server is named by its 64-hex fingerprint. The existing 0xEE frames take an optional `toServer` (client -> home server), `fromServer` (home server -> client) or `server` (fetches): a frame without one is local and keeps its local shape; a frame with one is remote and is never read as local. The home server adds `alias` (its operator's name for that server) on frames to the client, for display only. Remote sends and edits carry a required `sendId` (16 random bytes, base64) that the status below names; DM_REQUEST to a remote person carries `first` (the first message, one ciphertext per device, as DM_MESSAGE_SEND has them); remote DM_REQUEST and DM_ACCEPT reach the client with `fromName` (the sender's username on its server, as its home server vouches). Errors on remote frames: NOT_LINKED, NOT_SUPPORTED (the peer has no dm/v1), PEER_UNREACHABLE, NOT_FOUND, PEER_LOG_FORKED, NO_DM_SESSION, RATE_LIMITED. NOT_FOUND is the same for a name that does not exist and one that takes no requests from other servers.

- `Magic::PlexusPeersFetch` `0x001C0020` client -> server, {}
- `Magic::PlexusPeersFetchResponse` `0x101C0020` server -> client, {status, servers:[{alias, fingerprint, serverKey, up, dm, logForked}]}
- `Magic::PlexusPeersChanged` `0x201C0020` server -> every member online, {}: fetch again
- `Magic::PlexusDmLookup` `0x001C0021` client -> server, {server, name, knownSize}: a person by name on a linked server
- `Magic::PlexusDmLookupResponse` `0x101C0021` server -> client, {server, alias, name, status: found|notFound|notLinked|unreachable|notSupported| rateLimited|logForked, ...found: PREKEY_BUNDLE_RESPONSE's fields (userId, keys, list, devices, log proofs; no one-time prekeys for strangers), witness:{sth} (the peer's head as the home server holds it), consistency:{from, to, proof} (from knownSize), witnessConsistency:{proof}}
- `Magic::PlexusDmStatus` `0x201C0022` server -> client, {toServer, toUserId, sendId, state: delivered|expired|refused, error?}; kept in the sender's control mailbox until acked, like other controls
- `Magic::PlexusRequestsSet` `0x001C0023` client -> server, {mode?: linked|off, profile?: everyone|nobody} (at least one): User Settings › Privacy › Requests from other servers, and who on linked servers sees the banner, bio and custom status (everyone, the default, or nobody; name and picture always)
- `Magic::PlexusRequestsSetResponse` `0x101C0023` server -> client, {status, mode, profile} or {error}; the login profile carries plexusRequests and plexusProfile

#### Files, profiles, blocks and forgetting across links (link feature dm/v2)

- Files: ATTACH_BEGIN takes `toServer` (+ toUserId) for a remote person; remote DM_MESSAGE_SEND / EDIT take `files:[attachmentId]` (at most 10, finished uploads of the sender for that pair). The home server pushes each file before the message over the link; the person's server parks it under the id hex(BLAKE2b-128("SynapSYS/plexus/file/v1" || senderServerFingerprint (32 raw bytes) || fileId (16 raw bytes))) and the recipient's client rewrites the ids in the decrypted markup to that id before history (test vector:

```text
  fingerprint 00 01 .. 1f, fileId f0 .. ff -> fcf4e679abb16afc03d0ac570f003cf8). The remote limit is
  min(own MAX_ATTACHMENT_MB, the peer's, PLEXUS_QUEUE_MAX_MB / 4): PEERS servers carry `maxFileMb` (0 = no files).
```

- Blocks: BLOCK_SET / BLOCK_SET_RESPONSE / BLOCKS_CHANGED and the login `blocks` list take `server` (+ userId) for a remote person; PEERS servers carry `iconHash` (the server's icon, fetched like avatars) and `name`. BLOCK_SET_RESPONSE remote: {status, server, alias, userId} or {error, server, userId} (INVALID_FORMAT, RATE_LIMITED + retryAfterSeconds, NOT_LINKED, BLOCK_LIMIT, SERVER_ERROR); BLOCKS_CHANGED remote: {server, alias, userId, blocked, at}; login `blocks` remote entries {server, alias, userId, at} follow the local ones. AVATAR_REQUEST also answers remote profile avatars (only to members who began or accepted that conversation) and linked servers' icon hashes. - Errors: ATTACH_BEGIN with toServer: NOT_LINKED, NOT_SUPPORTED, NO_DM_SESSION, BLOCKED_BY_YOU, ATTACHMENT_TOO_LARGE, DEVICE_NOT_LINKED, INVALID_USER_ID; remote sends with `files`: ATTACHMENT_INVALID, NOT_SUPPORTED, PEER_UNREACHABLE (file budget), SERVER_BUSY; STATUS refused adds FILE_MISSING, FILE_TOO_LARGE, MAILBOX_FULL. - Remote DM_SESSION_END deliveries may carry `forgotten: true` (the person's account is gone there) or `by: "server"` (this server's operator blocked them); those two carry no fromDeviceId.

- `Magic::PlexusProfilesFetch` `0x001C0024` client -> server, {server, userIds:[≤100]}: cached profiles of remote people one has a conversation with
- `Magic::PlexusProfilesFetchResponse` `0x101C0024` server -> client, {status, server, alias, profiles:[{userId, username, displayName, avatarHash, bio?, customStatus?, bannerHash?}]} or {server, error: INVALID_FORMAT|NOT_LINKED}; bio, customStatus and bannerHash only from a link that agreed profile/v1 and a person who shares them (their PLEXUS_REQUESTS_SET profile everyone); the banner is fetched by its hash with Magic::AvatarRequest, as pictures are
- `Magic::PlexusProfileChanged` `0x201C0024` server -> members with a conversation, {server, alias, userId, username, displayName, avatarHash, bio?, customStatus?, bannerHash?}. Link feature profile/v1: the dm/profile/v1 item gains bio?, customStatus? and banner? (base64, at most a picture's 1 MiB), sent only for a person who shares them; the receiving server cleans bio and status as it cleans its own, rebuilds the banner and keeps only what hashes as sent

#### A canceled request

The sender ends it with DM_SESSION_END (local) or the remote END; the asked person's devices drop it without a word. An accept that finds no request left (canceled, or the requester gone) is answered Magic::Error {error:"NO_REQUEST", toUserId}, with toServer for a remote pair; the device drops the request quietly. An accept for a pair already accepted (by another device of the same person) still gets no answer.

#### DM calls across links (link feature call/v1)

A call lives on ONE server's LiveKit: the caller's when it has voice and the peer's server announces a relay, else the peer's when it hosts and the caller's has a relay; the ring (inside the conversation) carries host: caller|callee. The member whose server does not host never reaches the host: signalling goes client -> home server -> link (PLEXUS_LINK_LIVE) -> host's LiveKit, media only through the home server's TURN relay (coturn), which forwards only to linked servers' media addresses. The call key stays in the ring. CALL_DM_TICKET for a remote peer: {peerId, toServer, callId (32 hex), host: here|there}. here (this server hosts): {status, toServer, peerId, callId, url, token, expiresAt, tlsPins?}; room x<linkId>_<member>_<remote>. there (the peer's hosts): {status, toServer, peerId, callId, tunnel:true, relay:{urls:[turn:...], username, credential}, expiresAt}; the client gives LiveKit ws://127.0.0.1 through PLEXUS_CALL_TUNNEL, a placeholder token, single_peer_connection off, RELAY only with exactly these ICE servers. The host mints the real token per tunnel connection (60 s); the tunnel carries LiveKit's own refreshed tokens back unread, so the host removes any r... participant in an x... room that has no live call on every sweep (a token taken out of the tunnel buys at most one sweep). TURN REST credentials: username "<expiry>:<callId>", credential base64(HMAC-SHA1(TURN_SECRET, username)), 8 h. Test vector: secret "synapsys-17g4-test-secret", username "2524608000:0123456789abcdef0123456789abcdef" -> "pO89MyA1AN1H4FTILHyMfBsi8Yc=". A remote participant's identity at the host is r<serverTag hex32>-<userId>.<slot hex32> (the DM store key plus a per-call slot); the host's member keeps u<id>.<deviceId>. Errors besides the DM call ones: NOT_LINKED, NOT_SUPPORTED (no call/v1, or the needed host/relay is missing), PEER_UNREACHABLE (link down), CALL_UNAVAILABLE (no accepted conversation, a block either way, or the host refuses: one answer for all), RELAY_UNAVAILABLE, CALLS_FULL, RATE_LIMITED. PEERS_FETCH servers gain calls:{host, relay} (what that server offers to this one); the login profile carries this server's own calls:{host, relay}.

- `Magic::PlexusCallTunnel` `0x001C0025` either way, {callId, conn: 1-4, op: open|data|close, data?: base64 ≤48 KiB}: one LiveKit signal connection of a call hosted elsewhere; open carries the request head (only GET /rtc and /rtc/validate; /rtc/v1 is refused; os, os_version, device_model, sdk details are dropped by the client and again by the host)
- `Magic::PlexusCallEnded` `0x201C0025` server -> client, {server, callId, reason: link|host|blocked|time|relay}: the call hosted elsewhere is gone; its tunnel connections are closed

#### Server to server

On a link only, never from a client. The dialing server is the SecureLayer client and pins the other's identity key by its fingerprint. The dialer signs first, so an answerer reveals nothing to a server that cannot prove a pinned key: its HELLO signature is plexusLinkMessage(dialerKey, answererKey, dialerNonce, binding). The answerer signs over the dialer's nonce, the dialer then over the answerer's.

- `Magic::PlexusLinkHello` `0x001C0010` dialer -> answerer, {serverKey, nonce, epoch, signature, linkVersions:[min, max], features:[], maxAttachmentMb, limits:{itemsPerSecond, mbPerMinute}}: what this side takes in; each paces to the lower of both
- `Magic::PlexusLinkHelloResponse` `0x101C0010` answerer -> dialer, {serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits}; an unpinned, blocked or paused dialer, or a bad signature, gets no answer: the connection closes as for a malformed frame. epoch (16 bytes) changes when a side removes and adds the link again.
- `Magic::PlexusLinkConfirm` `0x001C0011` dialer -> answerer, {signature}: the link is up
- `Magic::PlexusLinkFrame` `0x001C0012` either way, {seq, kind, body, jump?}: one queued item; kinds per feature; jump: the first on a connection or after expired ones, taken past the gap
- `Magic::PlexusLinkAck` `0x101C0012` either way, {upTo}: every seq up to it is taken and may leave the sender's queue
- `Magic::PlexusLinkPing` `0x001C0013` either way, {nonce}
- `Magic::PlexusLinkPong` `0x101C0013` either way, {nonce}
- `Magic::PlexusLinkLive` `0x001C0014` either way, only to a peer announcing call/v1: {callId, op, ...}, never queued, dropped with the connection, before queued frames on the wire. ops: ticket {fromUserId, toUserId, slot} -> ticketAnswer {ok} or {error: CALL_UNAVAILABLE|CALLS_FULL|RATE_LIMITED}; open {conn, head}; data {conn, data}; close {conn}; end {reason}. While a call is live the link pings every 5 s and is dead after 15 s. Queued kind call/media/v1 {host, relay, ips:[public unicast, ≤4 v4 + ≤4 v6]}: sent at link up and on change; the relay allows exactly these.

### Plexus Hub (0x1D)

One shared space of channels that members of linked servers use together, each from their home server. The server that creates a hub (the host) holds its only copy: it orders posts, checks rights and keeps history, sealed like any channel. Taking-part servers keep no content on disk: only which hubs they take part in and which of their own members joined. A client only ever talks to its home server; for a hub hosted elsewhere the home server forwards over the link. Names: hub and channel ids are 32 lower-case hex digits, chosen by the host; postId and opId are 32 hex digits chosen by the author's client. A hub is named by (hostFp, hub): hostFp is the host's identity key fingerprint (64 hex), the empty string for "this server" (only in hostFp). A member is (fp, userId): fp = their home server's fingerprint, always 64 hex (the host's own fingerprint for its own members). Member cards: the home server signs hubMemberMessage() with its identity key when a member joins, so other clients can check the author key of every post against the author's server key (own server: known; linked servers: PEERS serverKey; any other server in the hub: the key the host reports for it, servers[].viaHost = true). Posts: the author's client signs hubPostMessage() with the account's identity signing key for post, edit, delete, react and unreact. The host checks every signature and stores it; every viewer's client checks posts, edits and deletes again and shows a failing one as one quiet row. Reaction counts are the host's (checked there, not shown signed). Post object: {seq, postId, author:{fp, userId}, time, stored, text, sig, edit?:{time, text, sig}, del?:{time, sig}, reactions:[{emoji, count, mine}]} (mine: for the member who asked, also in history pages fetched over a link); a deleted post keeps seq, postId, author and del, nothing else. Card object: {fp, userId, username, displayName, avatarHash, signPub (base64), issuedAt, cardSig (base64), bannerHash?, bio?, customStatus?}; cardSig covers username, displayName and avatarHash (and, version 2, bannerHash, bio and customStatus), so a client shows only what the card signs. Version 2 fields are set only for a member who shares them (PLEXUS_REQUESTS_SET profile everyone) and only for a host that agreed profile/v1 (or this server); each as the home server cleans it, else the card is refused; the host keeps the banner beside the picture and serves either by hash with HUB_AVATAR. Channel object: {id, name, type: text|announcement, position, last (newest seq, 0 for none)}; announcement channels take posts only from hub admins (: the hub's creator; see Hub roles below). Errors: INVALID_FORMAT, NOT_FOUND (no such hub, or not visible to this member), NOT_MEMBER, NOT_ALLOWED, CLOSED, HUB_FULL (MAX_HUB_MEMBERS), HUBS_FULL (MAX_HUBS_PER_SERVER), SERVERS_FULL (MAX_HUB_SERVERS), NOT_LINKED, NOT_SUPPORTED (no hub/v1 on that link), HOST_OFFLINE (a live fetch while the link is down, or no answer in 10 s), BAD_SIGNATURE, TOO_LONG, RATE_LIMITED, JOINS_STOPPED (the member's own server stopped its members joining that hub), PEER_UNREACHABLE (the link's queue to the host is full).

- `Magic::HubList` `0x001D0001` client -> server, {}: hubs this server takes part in or hosts, as this member sees them
- `Magic::HubListResponse` `0x101D0001` server -> client, {status, hubs:[{hub, hostFp, hostAlias, name, description, servers, members, channelCount, joined, joining, mayJoin, up, since, channels:[channel] (joined only)}]}
- `Magic::HubChanged` `0x201D0001` server -> members online, {}: the list, a joined hub's channels or a host's state changed
- `Magic::HubJoin` `0x001D0002` client -> server, {hostFp, hub}: queued to the host; HUB_CHANGED when it answers
- `Magic::HubJoinResponse` `0x101D0002` server -> client, {status: joined|queued, hostFp, hub} or {hostFp, hub, error}; also pushed later with {hostFp, hub, error} when the host refuses a queued join
- `Magic::HubLeave` `0x001D0003` client -> server, {hostFp, hub}
- `Magic::HubLeaveResponse` `0x101D0003` server -> client, {status, hostFp, hub} or {hostFp, hub, error}
- `Magic::HubHistory` `0x001D0004` client -> server, {hostFp, hub, channel, before?: seq, limit ≤50}: newest first
- `Magic::HubHistoryResponse` `0x101D0004` server -> client, {status, hostFp, hub, channel, posts:[post], cards:[card] (one per signing key of a post, edit or delete on the page: a member may appear more than once), more, oldest?} or {.., error}; a page may hold fewer than limit with more true (link frames are capped at 96 KiB); oldest: the seq of the page's last post as the host sent it, when the member's own server hid posts of it (an operator's block of their author), so the next page is asked for before it
- `Magic::HubMembers` `0x001D0005` client -> server, {hostFp, hub, offset, limit ≤200}; a page may come back shorter: continue from offset + members.size() until total
- `Magic::HubMembersResponse` `0x101D0005` server -> client, {status, hostFp, hub, total, admins:[{fp, userId}], servers:[{fp, alias, serverKey, name, iconHash, members, host, viaHost}], members:[card]}
- `Magic::HubOp` `0x001D0006` client -> server, {hostFp, hub, opId, op: post|edit|delete|react|unreact, channel, postId, time, text? (post, edit; ≤4000 chars), emoji? (react, unreact), sig}
- `Magic::HubOpResponse` `0x101D0006` server -> client, {status: stored|queued, hostFp, hub, opId, seq?} or {hostFp, hub, opId, error}
- `Magic::HubOpState` `0x201D0006` server -> the author's devices, {hostFp, hub, opId, state: stored|refused|expired, seq?, error?}
- `Magic::HubUnsend` `0x001D0007` client -> server, {hostFp, hub, opId}: drops an op still waiting in the link queue
- `Magic::HubUnsendResponse` `0x101D0007` server -> client, {status, hostFp, hub, opId} or {.., error: NOT_FOUND (already sent)}
- `Magic::HubEvent` `0x201D0007` server -> joined members online, {hostFp, hub, channel, kind: post|edit|delete|react, post, cards:[card] (the post's signing keys), card (this act's key), react: actor:{fp, userId}, emoji, on}; reactions[].mine is exact only for the host's own members (remote: false, set it from actor)
- `Magic::HubAvatar` `0x001D0008` client -> server, {hostFp, hub, fp, userId, hash}: a member's picture, from the host
- `Magic::HubAvatarResponse` `0x101D0008` server -> client, {status, hostFp, hub, fp, userId, hash, data (base64)} or {.., error}

Server Settings › Plexus › Hubs (Administrator or owner of this server). A taking-part operator answers invites, leaves, stops its members joining; the host operator creates, invites, removes servers, closes, and keeps the channels.

- `Magic::HubAdminFetch` `0x001D0020` client -> server, {}
- `Magic::HubAdminFetchResponse` `0x101D0020` server -> client, {status, maxHosted, maxMembers, maxServers, invites:[{hostFp, hostAlias, hub, name, servers, invitedAt}], taking:[{hostFp, hostAlias, hub, name, servers, localMembers, mayJoin, up}], hosted:[{hub, name, description, members, channels:[channel], servers:[{fp, alias, state: host|invited|member, members, since}]}]}
- `Magic::HubAdminChanged` `0x201D0020` server -> those allowed to see the page, {}: fetch again
- `Magic::HubNew` `0x001D0021` client -> server, {name ≤64, description ≤300}: hosted here, with one text channel "lobby"
- `Magic::HubNewResponse` `0x101D0021` server -> client, {status, hub} or {error}
- `Magic::HubInvite` `0x001D0022` client -> server, {hub, alias}: invite a linked server announcing hub/v1
- `Magic::HubInviteResponse` `0x101D0022` server -> client, {status, hub, alias} or {hub, alias, error}
- `Magic::HubAnswer` `0x001D0023` client -> server, {hostFp, hub, accept}
- `Magic::HubAnswerResponse` `0x101D0023` server -> client, {status, hostFp, hub, accept} or {.., error}
- `Magic::HubWithdraw` `0x001D0024` client -> server, {hostFp, hub}: this server leaves the hub; all its members leave
- `Magic::HubWithdrawResponse` `0x101D0024` server -> client, {status, hostFp, hub} or {.., error}
- `Magic::HubRemoveServer` `0x001D0025` client -> server (host), {hub, fp}: removes a taking-part server or withdraws an invite
- `Magic::HubRemoveServerResponse` `0x101D0025` server -> client, {status, hub, fp} or {.., error}
- `Magic::HubClose` `0x001D0026` client -> server (host), {hub}: deletes the hub and everything in it, everywhere
- `Magic::HubCloseResponse` `0x101D0026` server -> client, {status, hub} or {hub, error}
- `Magic::HubMayJoin` `0x001D0027` client -> server, {hostFp, hub, on}: whether this server's members may join
- `Magic::HubMayJoinResponse` `0x101D0027` server -> client, {status, hostFp, hub, on} or {.., error}
- `Magic::HubChannel` `0x001D0028` client -> server (host), {hub, op: add|rename|remove|move, channel?, name? (≤32), type?, position?}
- `Magic::HubChannelResponse` `0x101D0028` server -> client, {status, hub, channel} or {hub, error}

Between servers, only on a link whose peer announces hub/v1. Queued kinds (persistent, in order, 7 days):

```text
  hub/invite {hub, name, description, servers}           host -> server
  hub/answer {hub, accept}                               server -> host
  hub/withdraw {hub}                                     server -> host (the server leaves; also on unlink, by both ends)
  hub/removed {hub, reason: removed|closed}              host -> server
  hub/info {hub, name, description, servers, members, channels:[channel]}   host -> server, on any change (channelCount
  = channels.size() for members who have not joined)
  hub/join {hub, card, avatar?, banner? (base64, rebuilt by the host)}      home -> host
  hub/joined {hub, userId, ok, error?}                   host -> home
  hub/leave {hub, userId, reason?, removePosts?, removeReactions?}  home -> host (also on account deletion or a ban at home)
  hub/op {hub, opId, userId, op, channel, postId, time, text?, emoji?, sig, signPub? (base64: the key home checked)}  home -> host
  hub/opstate {hub, opId, userId, state, seq?, error?}   host -> home
```

Live (PLEXUS_LINK_LIVE with "hub" instead of "callId", own budget, never queued):

```text
  {hub, op: history, req, userId, channel, before?, limit} -> {hub, op: historyAnswer, req, posts, cards, more} or {.., error}
  {hub, op: members, req, userId, offset, limit}           -> {hub, op: membersAnswer, req, total, admins, servers, members}
  {hub, op: avatar, req, userId, fp, memberId, hash}       -> {hub, op: avatarAnswer, req, data, part, parts} (in pieces) or {.., error}
  {hub, op: event, channel, kind, post}                    host -> every member server, for its members online
```

#### Hub roles, moderation, pins, threads

Roles live on the host, held by member (fp, userId): owner (the hub's creator, one), admin, moderator; everyone else is a member. Ranks owner > admin > moderator > member. Admins and the owner post in announcement channels and keep the channels; the owner (and the host's operator through HUB_ADMIN_ROLE) makes and unmakes admins; admins make and unmake moderators and ban; moderators remove posts, pin and remove members from the hub. One acts only on members of a lower rank (own posts too). A removed member may join again; a banned one gets BANNED until unbanned. Roles from home servers never count in a hub. HUB_OP gains ops (all signed with hubPostMessage like the others; payload = the UTF-8 bytes below, hashed as before):

```text
  reply   {channel, postId (new), thread (root postId), text}  payload = thread (32 hex) followed by text
  remove  {channel, postId (target)}                          payload empty: a moderator takes another's post down
  pin | unpin {channel, postId (target)}                      payload empty; main channel posts only, ≤50 pins a channel
  role    {channel = hub, postId = opId, target:{fp, userId}, role: admin|moderator|member}  payload "<fp>:<userId>:<role>"
  kick    {channel = hub, postId = opId, target}              payload "<fp>:<userId>"
  ban     {channel = hub, postId = opId, target, removePosts} payload "<fp>:<userId>:<1|0>"
  unban   {channel = hub, postId = opId, target}              payload "<fp>:<userId>"
  channel {channel = hub, postId = opId, sub: add|rename|remove|move, target? (channel id string; not for add), name?,
          type?, position?}
          payload "<sub>\n<channel or empty>\n<type or empty>\n<position or empty>\n<name or empty>"
```

Replies live in their root's thread with their own seq (1, 2, ...), never in the channel's history and never move the channel's last; a reply cannot start a thread; edit, delete, react and remove work on replies as on posts. Post object gains: thread? (root postId, on replies), replies?: {count, last (ms)} (on roots), pinned?: true, removed?: {time, by:{fp, userId}, sig?} (text gone as with del; sig only when one moderator removed this one post: a client names the remover only when the sig checks against the remover's card, which the page's cards then carry). HUB_HISTORY takes thread? (root postId): that thread's replies, newest first, same paging. HUB_MEMBERS_RESPONSE gains roles:[{fp, userId, role}] (owner, admins, moderators; on every page); admins stays (owner and admins). HUB_MEMBERS_RESPONSE echoes offset (two readers of one hub on one client tell their pages apart). HUB_EVENT kinds gain remove, pin, unpin (post), reply events are kind post with post.thread and root:{postId, replies}, role {target, role}, out {target, reason: removed|banned}, channels {} (the hub's channels changed: fetch the list). Member changes: joined {card, server} (server as in HUB_MEMBERS servers[], viaHost for the receiving server), left {target, reason: left|deleted} (a member left on their own or their account went), members {} (many changed at once, e.g. a server left or was removed: fetch the list again). out also takes the member out of the list. The same act sent again (same opId and sig) changes nothing and is answered stored; the same opId with another sig is NOT_ALLOWED. HUB_HISTORY_RESPONSE echoes thread; HUB_EVENT carries actor:{fp, userId} on remove, pin and unpin and root:{postId, replies} on delete or remove of a reply; deleted or removed replies keep thread; a root keeps replies once it had one (count may drop to 0). Errors gain BANNED. NOT_ALLOWED also for a rank too low, a target of equal or higher rank, the 51st pin or role holder.

- `Magic::HubPins` `0x001D0009` client -> server, {hostFp, hub, channel, offset}: the channel's pinned posts, newest pin first
- `Magic::HubPinsResponse` `0x101D0009` server -> client, {status, hostFp, hub, channel, posts:[post], cards, more} or {.., error}; continue from offset + posts.size()
- `Magic::HubThreads` `0x001D000A` client -> server, {hostFp, hub, channel, before?: replies.last ms, limit ≤50}
- `Magic::HubThreadsResponse` `0x101D000A` server -> client, {status, hostFp, hub, channel, roots:[post], cards, more}: newest reply first
- `Magic::HubRoles` `0x001D000B` client -> server, {hostFp, hub}: moderators and up only
- `Magic::HubRolesResponse` `0x101D000B` server -> client, {status, hostFp, hub, roles:[{fp, userId, role}], bans:[{fp, userId, by, at}] (admins and up; else empty; newest first, at most 400), bansTotal, cards:[card]} or {.., error}
- `Magic::HubOut` `0x201D0008` server -> the member's devices, {hostFp, hub, reason: removed|banned}: taken out of a hub

Host operator (Administrator or owner of the host), unsigned and audited: the final say over any hub hosted here.

- `Magic::HubAdminRole` `0x001D0029` client -> server (host), {hub, fp, userId, op: role|kick|ban|unban, role?, removePosts?}
- `Magic::HubAdminRoleResponse` `0x101D0029` server -> client, {status, hub, fp, userId, op} or {.., error}

Between servers: hub/op carries the new ops' fields (thread, target, role, removePosts, sub, name, type, position); queued kind hub/out {hub, userId, reason: removed|banned} host -> home (the member's rows go, HUB_OUT to them); live ops {hub, op: pins, req, userId, channel, offset} -> {op: pinsAnswer, posts, cards, more}, {hub, op: threads, req, userId, channel, before?, limit} -> {op: threadsAnswer, roots, cards, more}, {hub, op: roles, req, userId} -> {op: rolesAnswer, roles, bans, cards}; history takes thread. A server's operator block of a remote user (PLEXUS block-user) bans that person from every hub hosted here and, on a taking-part server, keeps their posts out of what this server passes to its members.

#### Files and search in hubs

Files: the author's client encrypts each file under a key of its own, as in channels (the key rides in the post text, so the host, which stores that text, can read hub files; hubs are not end-to-end encrypted), and uploads it to its home server with ATTACH_BEGIN {ref, size, scope: "hub", hostFp, hub}. On the host (hostFp "") the file is stored for the hub at once. Elsewhere the home server keeps the chunks until a HUB_OP names the file, then queues them right before that op (queued hub/file items, all or nothing with the op), and the host parks the file under id = parkedFileId(home server fp, attachmentId), the parked file id of cross-server DM files. The client signs with the id the host will use: the attachmentId on its own host, else the derived id, which it computes itself. HUB_OP post, reply and edit gain files:[{id, hash}] (≤10; hash = BLAKE2b-256, hex, of the encrypted blob as uploaded; an edit may only keep or drop the post's files). Payload = the payload above, then, only when files is not empty, one 0x00 byte and for each file "<id>:<hash>\n" in order. Post object gains files:[{id, hash, size}]. A viewer checks the hash of the blob it fetched before decrypting it and shows a file that fails as not available. ATTACH_FETCH takes {attachmentId, index, hostFp, hub} for hub files: the home server fetches that chunk from the host over the link (live, in pieces) and answers as for channel files. A file goes with its post (delete, drop by edit, remove, ban with removePosts, account deletion with its messages, close). Limits: a file ≤ min(host MAX_ATTACHMENT_MB, home MAX_ATTACHMENT_MB, the link's file cap); a hub's files ≤ MAX_HUB_FILES_MB (host env). Errors gain FILE_TOO_LARGE, HUB_STORAGE_FULL; HOST_OFFLINE for a fetch while the host is away. HUB_LIST_RESPONSE hubs[] gain maxFileMb (the file cap for this member's posts there, 0: no files). Post object: files as posted, edit.files as kept by the newest edit (an edit's files = the files it keeps; none drops them all), so both signatures verify. ATTACH_BEGIN scope hub errors: FILE_TOO_LARGE, HUB_STORAGE_FULL, NOT_MEMBER, BANNED, NOT_LINKED, NOT_SUPPORTED, HOST_OFFLINE. Hub ATTACH_FETCH answers and errors echo hostFp and hub; RATE_LIMITED comes with retryAfterSeconds (retry the chunk). HUB_OP file refusals: NOT_FOUND (not whole, not the author's, on another post), INVALID_FORMAT (hash or size), NOT_ALLOWED (an edit adding a file). A remote post's files leave the home server once queued: a Retry uploads again. HUB_SEARCH: offset + limit ≤ 500, text ≤ 300 characters, before/after exclusive, against stored. HUB_SEARCH and hub ATTACH_FETCH may answer RATE_LIMITED with retryAfterSeconds (an index still building, a spent file lane): wait and ask again. Live file op: fileId is the parked id, pieces are 48 KiB raw, one req for all parts of a chunk; the hub/file item header's fileId is the home attachmentId and userId a decimal string. Search runs on the host over the hub's posts and replies the member can read; newest first.

- `Magic::HubSearch` `0x001D000C` client -> server, {hostFp, hub, text?, channel?, author?:{fp, userId}, has?: file|image|link, before?: ms, after?: ms, offset, limit ≤25}: at least one of text, author, has
- `Magic::HubSearchResponse` `0x101D000C` server -> client, {status, hostFp, hub, offset, total, posts:[post + channel] (each carries its channel id; replies carry thread), cards, more} or {.., error}

Between servers: queued hub/file, binary: "SPH1" | u16 header length | header JSON {hub, fileId, userId, index, count, size} | chunk ≤2 MiB, home -> host, right before the hub/op that names it; hub/op carries files. Live {hub, op: file, req, userId, fileId, index, part} -> {op: fileAnswer, req, data (base64 ≤64 KiB), part, parts, chunkCount, size} (files have their own live budget beside the hub lane's); {hub, op: search, req, userId, text?, channel?, author?, has?, before?, after?, offset, limit} -> {op: searchAnswer, req, total, posts, cards, more}.

#### Voice and streaming channels in hubs

A hub call lives on the host's LiveKit, exactly as a DM call hosted elsewhere: a member of another server never reaches the host; signalling goes through the home server and the link (PLEXUS_CALL_TUNNEL with the callId the ticket gives), media only through the home server's TURN relay. The host's own members connect to LiveKit directly. Channel types gain voice and streaming (HUB_CHANNEL and the channel act take them); a voice channel is one room with one screen share at a time (the voice room share rules); a streaming channel has watchers and voice, and up to maxStreams screens or cameras (the streaming rules). No rooms, talk modes or stage in hubs. A streaming channel's maxStreams is 4 unless the host's operator sets it (HUB_CHANNEL {op: settings, channel, maxStreams 1-16}); Channel objects carry maxStreams for streaming channels. The call key: the host makes a random 32-byte key per call and seals it to each participant's card key (crypto_box_seal to the X25519 form of the card's signPub), so the member's home server, which carries it, cannot read it; the host can (hubs are not end-to-end encrypted). A new key goes out when anyone leaves. Every sealed key comes with keySig: the host's identity key signs hubCallKeyMessage(hostKey, hub, channel, callId, keyIndex, BLAKE2b-256(sealedKey)); a client takes a key only when keySig checks against the host's key (its own server's key when hostFp is "", else the linked host's PEERS serverKey) and callId is its current session's, so a home server that carries the key can neither read it nor swap in one of its own. JOINED and HUB_CALL_KEY (and callKey's keys[]) carry keySig beside sealedKey. Who: joined members, not banned or blocked; hub moderators and up may mute, disconnect and stop a stream (live, not signed: the home server vouches for its member as for every live read). Needs: the host announces calls host and, for a member of another server, that server a relay (PEERS calls); else NOT_SUPPORTED. A participant is {fp, userId, muted, deafened, serverMuted, voice, screen, camera, title?, liveSince?, watching?} (fields only when not their default). Errors besides the cross-server call ones: NOT_MEMBER, BANNED, CHANNEL_NOT_FOUND, CALL_FULL (MAX_HUB_CALL_MEMBERS on the host), STREAMS_FULL, ROOM_SHARE_TAKEN, HOST_OFFLINE, NOT_ALLOWED. Also NO_TICKET, NOT_IN_CALL, VOICE_UNAVAILABLE, DEVICE_NOT_LINKED, CALLS_FULL, SERVER_BUSY, TOO_LONG (title ≤64). watching is a boolean (a voice channel has at most one screen). The ticket answer also carries identity; JOINED echoes callId; MODERATE echoes target and action. Members lists hold only participants LiveKit confirmed. keyIndex runs 0-15 as for channel calls. Posts are allowed in voice and streaming channels (their chat). HUB_CALL_ENDED reasons on the home side: host = the host's link was down over 20 s, link = the link was cut.

- `Magic::HubCallTicket` `0x001D000D` client -> server, {hostFp, hub, channel, voice? (false: only watch a streaming channel)}
- `Magic::HubCallTicketResponse` `0x101D000D` server -> client, host's member: {status, hostFp, hub, channel, callId, url, token, expiresAt, tlsPins?}; others: {status, hostFp, hub, channel, callId, tunnel: true, relay:{urls, username, credential}, expiresAt} (then PLEXUS_CALL_TUNNEL with callId); or {.., error}
- `Magic::HubCallJoined` `0x001D000E` client -> server, {hostFp, hub, channel, callId}: connected to LiveKit
- `Magic::HubCallJoinedResponse` `0x101D000E` server -> client, {status, hostFp, hub, channel, sealedKey (base64), keyIndex, members} or {.., error}
- `Magic::HubCallLeave` `0x001D000F` client -> server, {hostFp, hub, channel}
- `Magic::HubCallLeaveResponse` `0x101D000F` server -> client, {status, ..} or {.., error}
- `Magic::HubCallSet` `0x001D0010` client -> server, {hostFp, hub, channel, muted?, deafened?, voice?, screen?, camera?, title?, watching?}: one's own state; screen/camera ask for a stream (granted by the host, then LiveKit permissions follow)
- `Magic::HubCallSetResponse` `0x101D0010` server -> client, {status, ..} or {.., error}
- `Magic::HubCallModerate` `0x001D0011` client -> server, {hostFp, hub, channel, target:{fp, userId}, action: mute|unmute|disconnect|stopstream}
- `Magic::HubCallModerateResponse` `0x101D0011` server -> client, {status, ..} or {.., error}
- `Magic::HubCallList` `0x001D0012` client -> server, {hostFp, hub}: who is in each call of the hub (for the voice rows)
- `Magic::HubCallListResponse` `0x101D0012` server -> client, {status, hostFp, hub, calls:[{channel, members}]} or {.., error}
- `Magic::HubCallUpdate` `0x201D0009` server -> joined members online, {hostFp, hub, channel, members}: everyone in that call now
- `Magic::HubCallKey` `0x201D000A` server -> a call's participants, {hostFp, hub, channel, callId, sealedKey, keySig, keyIndex}
- `Magic::HubCallEnded` `0x201D000B` server -> whom it took out, {hostFp, hub, channel, callId, reason: disconnected|left|banned|host|link|time|channel}

Between servers, live only: {hub, op: callTicket, req, userId, channel, voice, slot} -> {op: callTicketAnswer, req, callId} or {.., error}; {hub, op: callJoined | callLeave | callSet | callModerate | callList, req, userId, ...} -> {op: <op>Answer, req, ...}; host -> member servers {hub, op: callUpdate | callKey | callEnded, channel, userIds?, ...} (callKey carries keyIndex and keys:[{userId, callId, sealedKey}], callEnded reason and ended:[{userId, callId}]: the home server delivers each only to the device holding that session; callLeave is not waited for). The tunnel is the cross-server call tunnel: LIVE open/data/ close with the hub call's callId; the host mints tokens for room h<hub>_<channel>, identity r<serverTag hex32>-<userId>.<slot>.

#### Moving a hub to another host

The hub keeps its id, channels, members, roles, bans, posts, replies, edits, reactions, pins and files; it changes its host, so everywhere it is named (hostFp, hub) the hostFp changes. Calls end (reason moved), server mutes and the search index do not move (the new host builds its index on first search). Who starts: the hub's owner (HUB_OP op move, signed) or the host's operator (HUB_ADMIN_MOVE, audited). The target is one of the hub's taking-part servers or, for the operator, any linked server announcing hub/v1; its operator must accept (HUB_ADMIN_MOVE_ANSWER). The owner or the host's operator may cancel until the switch, the target's operator too. While a move runs the hub is read-only on the old host (ops answer MOVING; reading, history, search and files work). Servers of the hub with no link to the target cannot follow: the start answer lists them (unlinked) and they leave the hub at the switch (hub/removed reason moved). Copy: the target pulls the hub from the old host over the link (live moveExport pages and the hub file op), in order meta, channels, servers, cards, members, roles, bans, posts (with replies), pins, files; it checks every page against the limits and the counts the old host announced, keeps it apart from live hubs, and asks for the switch (hub/moveready) only when everything is in. The switch: the old host signs hubMovedMessage(oldHostKey, hub, newHostKey, time) and queues hub/moved to the target and every taking-part server; the target opens the hub; the old host keeps a pointer for 30 days (anything sent there for the hub answers MOVED with the new host) and deletes the hub's content. Its own members who had joined stay members: the old host now takes part through its link to the target. Signatures under a former host: posts (hubPostMessage) and cards (hubMemberMessage) bind the host key they were made for, so moved ones keep verifying under that key. Post and card objects gain host? (64 hex: the fingerprint of the host key the signature binds; absent = the current host). Pages that carry any such object (HUB_HISTORY, HUB_PINS, HUB_THREADS, HUB_SEARCH, HUB_MEMBERS, HUB_ROLES responses and HUB_EVENT) gain hosts:[{fp, key (base64), next (64 hex), time, sig}]: the hub's former hosts, oldest first; each sig is that host's signature over hubMovedMessage(key, hub, key of next, time), and the last next is the current host. A client checks fp = fingerprint(key), each sig, that the chain ends at the current host's key, and then a post or card with host = fp against that key. A post's edit and del carry their own host? the same way (an edit or delete made under another host than the post). Ops are always signed for the current host: an op signed for a former host answers MOVED, and a client signs it again for the new host when the member retries. HUB_LIST_RESPONSE hubs[] gain moving?: {to (fp), alias, state: asked|copying|switching, done, total, leaving?} (done/total: items copied, files counted by chunks; leaving: this server has no link to the target, its members leave at the switch) while a move runs. HUB_ADMIN_FETCH_RESPONSE gains moves:{outgoing:[{hub, name, to, alias, state, done, total, by: owner|operator, unlinked:[fp]}], incoming:[{hostFp, hostAlias, hub, name, members, posts, bytes, servers, state, done, total}]}; hosted[] gain posts and bytes (files) for the estimate. HUB_OP gains ops (signed with hubPostMessage like the others): move {channel = hub, postId = opId, target: fp} payload "move:<fp>"; movecancel {channel = hub, postId = opId} payload "movecancel". Owner only. HUB_OP_RESPONSE / HUB_OP_STATE for a stored move carry unlinked:[fp] (servers that will leave at the switch). Errors gain MOVING (the hub is being moved: read-only), MOVED (with newHostFp: the hub lives there now), MOVE_PENDING (a move already runs for this hub or this link), NOT_LINKED (no link from the host to the target), TOO_LARGE (the target's limits: MAX_HUBS_PER_SERVER, MAX_HUB_MEMBERS, MAX_HUB_SERVERS, MAX_HUB_FILES_MB), MOVE_FAILED (with reason: refused|cancelled| stalled|limits|invalid|collision: the hub stays where it was and opens again). HUB_CALL_ENDED reasons gain moved.

- `Magic::HubMoved` `0x201D000C` server -> members online, {oldHostFp, hub, newHostFp, newHostAlias}: the hub lives elsewhere now; re-key everything held for (oldHostFp, hub) to (newHostFp, hub) ("" when it is this server)
- `Magic::HubAdminMove` `0x001D002A` client -> server (host), {hub, target: fp} or {hub, cancel: true}
- `Magic::HubAdminMoveResponse` `0x101D002A` server -> client, {status, hub, target?, unlinked:[fp]} or {hub, target?, error}: a start's answer always names its target, a cancel's never
- `Magic::HubAdminMoveAnswer` `0x001D002B` client -> server (target), {hostFp, hub, accept} (accept false after accepting: cancel)
- `Magic::HubAdminMoveAnswerResponse` `0x101D002B` server -> client, {status, hostFp, hub, accept} or {.., error}

Between servers. Live, before the ask (old host -> target): {hub, op: moveProbe, req, servers:[fp]} -> {op: moveProbeAnswer, req, linked:[fp]} or {.., error: MOVE_PENDING | MOVE_FAILED (reason collision)}; a start needs the target online (PEER_UNREACHABLE otherwise). Queued:

```text
  hub/moveask {hub, name, description, members, posts, bytes, servers:[fp], counts, by: owner|operator}   old host -> target
    (counts here are an estimate; the counts the copy must match are frozen at acceptance and come in the meta page)
  hub/moveanswer {hub, accept, unlinked:[fp]}                                                    target -> old host
  hub/moveready {hub, counts}                                                                    target -> old host
  hub/moved {hub, newFp, newKey (base64), time, sig, hosts:[former hosts as above], servers:[fp]}   old host -> target and
    every taking-part server (a taking-part server checks sig with the old host's PEERS key, re-keys its rows, tells its
    members HUB_MOVED, and leaves the hub when it has no link to the new host; its queued hub items for the old host
    answer MOVED with newHostFp to their authors)
  hub/movecancel {hub, reason}                                                                   either way
  hub/info gains moving?: {to, name?, state, done, total} (name: the target's own; taking-part servers answer their
  members' writes MOVING from it, and send HUB_CHANGED when it goes); hub/removed and HUB_OUT take reason moved (a
  server that cannot follow).
```

Counts: {channels, servers, cards, members, roles, bans, posts, replies, pins, reactions, avatars, files, chunks}. Live (target -> old host, on the files' lane budget): {hub, op: moveExport, req, section, cursor} -> {op:

```text
  moveExportAnswer, req, section, items:[...], next (cursor, empty when the section is done)} or {.., error,
  retryAfterSeconds?}. Sections in order: meta (hub record, chain, frozen counts), channels, servers, cards, members,
  roles, bans, posts (replies and pins inside), reactions, avatars, files (the hub file op with userId empty and
  move true: only the move's target may ask, only this hub's files). The opIds kept against replayed acts do not move.
```

Posts gain removed.host as edit.host and del.host. Cards gain serverKey? (the home server's key, which its fingerprint names): the host keeps it from the join and a move's export carries it, so a card still verifies once its server left. HUB_OP_STATE (and hub/opstate) refused MOVED carry newHostFp. newHostFp with MOVED is the old host's unsigned word: a client marks the act and fetches HUB_LIST; it re-keys a hub only on HUB_MOVED or when its home server's list names the new host. Limits: one move at a time per hub and per link; a move fails (stalled) when no page or chunk arrives for 15 minutes, and the hub opens again on the old host; pages ≤96 KiB; the target refuses any item beyond the frozen counts; the chain holds at most 16 former hosts.

#### Friends

Nothing new is stored on any server; the list lives sealed in the sync log (item friends:list, with optional rq/rt removal watermarks) on the account's devices. Presence is paced on the client (at most 10 a 10 s per device, one device per account refreshing), so it never starves the DM rate limit. Magic::DmRequest (a request to someone on this server) may carry first: {sendId, timestamp, body: {ciphertext, nonce}, keys:[], listVersion, ownListVersion}, the sealed first message (a friend request); the server relays first {sendId, timestamp, body, key} with only the receiving device's key, at most 16 KiB; an unreadable one drops the frame. Never on device sessions. PLEXUS_PEERS_FETCH_RESPONSE servers[] gain friends (bool): the link agreed friend/v1. Link feature friend/v1 has no item kinds of its own: the friend request and answer travel as sealed DM kinds on dm/v1. Sealed DM kinds (inside the encrypted plaintext; no frame changes): friend/request, friend/accept, and presence {state: online|away|offline, until: ms} for friends on other servers who opted in, each valid 25 minutes.

#### The Plexus security pass

HUB_ROLES gains bansOffset? (0..10000, default 0): bans[] is the page of at most 400 from there, newest first; the answer adds bansOffset, bansTotal as before. The host's roles answer over the link (op roles) carries the same page (a host older than 69 answers offset 0). Hub events gain {kind: "reload"}: content of the hub was removed in bulk (a ban's posts beyond the first events, an account's posts on deletion); a client drops what it holds of that hub and fetches the open channel again. Errors on existing frames: hub/op unban NOT_ALLOWED unless the actor set the ban or outranks its setter (operator > owner > setter); an admin's channel remove NOT_ALLOWED while the channel holds posts; react NOT_ALLOWED past 40 per member and post; hub/join HUB_FULL at 2 x MAX_HUB_MEMBERS member records per server; HUB_CALL ticket RATE_LIMITED on the relay credential budget; moveProbe RATE_LIMITED {retryAfterSeconds: 60}. A move fails limits when the frozen counts go well past the accepted estimate, and is no longer cancelled once switching. PLEXUS_LINKS_FETCH_RESPONSE links[] gain mediaRefused:[ip]: announced media addresses the relay does not take (only addresses the link's own connections came from or went to are taken, unless PLEXUS_MEDIA_ANY_ADDRESS=1). call/media/v1 is taken only on links with call/v1: 6 changes at once, then 12 an hour (the latest held), more than 10 a minute is a strike. Audit plexus.media_changed: {alias, fingerprint, host, relay, ips, refused}. Other limits and checks are in SECURITY.md.

### Calls (0x19)

#### Channel calls

Voice and streaming channels' calls. Sound and pictures go through LiveKit beside this server, never through it: the server only says who may join and send, in a short-lived ticket LiveKit checks, and hands out the key every frame is encrypted with once LiveKit confirms the join. LiveKit knows people as "u<account id>" and calls as "c<channel id>". A member is {id, muted, deafened, serverMuted, serverDeafened}; muted and deafened are their own, the server ones a moderator's, for every call. Errors: VOICE_UNAVAILABLE (no LiveKit, or it did not answer), CHANNEL_NOT_FOUND, FORBIDDEN, TIMED_OUT, CALL_FULL, NO_TICKET (none, used, or too old), NOT_IN_CALL (LiveKit has not seen them join), CANNOT_TARGET_SELF.

#### Rooms and talk modes

A voice channel has a lobby (room "0") and up to 25 rooms; a member also carries {room, broadcasting, priority}. A room is {id, name, limit, roles, pttOnly, temporary, createdBy}; settings are {bitrate (64|96|128|256 kbps), tempRooms, maxRooms, defaultLimit}. Each member is told in CALL_ROUTE whom their microphone may reach (audience) and whom they may hear (sources): a client allows its microphone only to its audience and plays only its sources. Errors besides the above: ROOM_NOT_FOUND, ROOM_FULL, TOO_MANY_ROOMS, TEMPORARY_ROOMS_OFF, INVALID_NAME, INVALID_LIMIT, INVALID_SETTINGS, TOO_MANY_ROLES, ROLE_NOT_FOUND, INSUFFICIENT_RANK.

#### Certificate pins

The ticket may carry tlsPins, SHA-256 fingerprints (64 hex digits) of the certificate LiveKit's wss:// address presents. With them the client accepts that certificate and no other, whoever signed it; without them a wss:// address needs a certificate the system trusts. A ws:// address is used only on this machine or the local network.

#### Streaming

A ticket may ask only to watch (voice false: no microphone); CALL_VOICE joins the talk later. Showing a screen or a camera is granted by CALL_STREAM, never by the ticket: it needs Share screen or Camera, no moderator's mute, and a free place under the channel's maxStreams. A member also carries {voice, screen, camera, title, liveSince}; settings gain {videoCap (0: 720p30, 1: 1080p30, 2: 1080p60), maxStreams (1-16)}. CALL_MODERATE gains stopstream (Mute members). Errors besides the above: STREAMS_FULL.

#### DM calls

CALL_DM_TICKET gives a ticket for the call room of the conversation with peerId, shared by the two of them only, with the microphone, camera and screen allowed. It needs a conversation both have accepted and no block either way. The server keeps no state of the call: the ring, the answer and the call's key go inside the conversation, sealed end to end, and the server never has the key. Errors besides the above: NO_DM_SESSION, BLOCKED, BLOCKED_BY_YOU.

#### Frames

- `Magic::CallTicket` `0x00190001` client -> server, Connect: {channelId, voice?}: voice false only watches (streaming)
- `Magic::CallTicketResponse` `0x10190001` server -> client, {status, channelId, url, token, expiresAt, tlsPins?} or {channelId, error}
- `Magic::CallJoined` `0x00190002` client -> server, once connected to LiveKit with the ticket: {channelId, roomId?}
- `Magic::CallJoinedResponse` `0x10190002` server -> client, {status, channelId, key, keyIndex, members, roomError?} or {channelId, error}; key is 32 bytes, base64
- `Magic::CallLeave` `0x00190003` client -> server, {}: out of whatever call they are in
- `Magic::CallLeaveResponse` `0x10190003` server -> client, {status} or {error}
- `Magic::CallSelf` `0x00190004` client -> server, {muted, deafened}: their own, shown to the others
- `Magic::CallSelfResponse` `0x10190004` server -> client, {status} or {error}
- `Magic::CallModerate` `0x00190005` client -> server, {channelId, userId, action: mute|unmute|deafen|undeafen|disconnect}
- `Magic::CallModerateResponse` `0x10190005` server -> client, {status, channelId, userId, action} or {error, channelId, userId, action}
- `Magic::CallList` `0x00190006` client -> server, {}
- `Magic::CallListResponse` `0x10190006` server -> client, {status, calls: [{channelId, members}]}: the calls of channels they see
- `Magic::CallRooms` `0x00190007` client -> server, {channelId}: its rooms and voice settings
- `Magic::CallRoomsResponse` `0x10190007` server -> client, {status, channelId, settings, rooms} or {channelId, error}
- `Magic::CallRoomSave` `0x00190008` client -> server, {channelId, roomId ("0" new), name, limit, roles, pttOnly, temporary}
- `Magic::CallRoomSaveResponse` `0x10190008` server -> client, {status, channelId, roomId} or {channelId, error}
- `Magic::CallRoomDelete` `0x00190009` client -> server, {channelId, roomId}: its people go to the lobby
- `Magic::CallRoomDeleteResponse` `0x10190009` server -> client, {status, channelId, roomId} or {channelId, error}
- `Magic::CallMove` `0x0019000A` client -> server, {channelId, roomId, userId ("0" themselves)}
- `Magic::CallMoveResponse` `0x1019000A` server -> client, {status, channelId, roomId, userId} or {channelId, error}
- `Magic::CallTalk` `0x0019000B` client -> server, {mode: normal|priority|whisper|broadcast, users, rooms}: while a key is held
- `Magic::CallTalkResponse` `0x1019000B` server -> client, {status, mode} or {mode, error}
- `Magic::CallVoiceSettings` `0x0019000C` client -> server, {channelId, bitrate, tempRooms, maxRooms, defaultLimit}: Manage Channels
- `Magic::CallVoiceSettingsResponse` `0x1019000C` server -> client, {status, channelId} or {channelId, error}
- `Magic::CallVoice` `0x0019000D` client -> server, {on}: join voice in a streaming channel's call, or only watch
- `Magic::CallVoiceResponse` `0x1019000D` server -> client, {status, on} or {error}
- `Magic::CallStream` `0x0019000E` client -> server, {screen, camera, title?}: what one shows; both false ends it
- `Magic::CallStreamResponse` `0x1019000E` server -> client, {status, screen, camera, title} or {error}
- `Magic::CallDmTicket` `0x0019000F` client -> server, {peerId}: a ticket for the call room of a DM conversation

#### Stage rooms

A room save takes {stage, speakerRoles, maxSpeakers, hands} (a stage's limit is its audience, 1-200); rooms carry them; members carry {stage, stageRole, hand}; moderate takes stage_up, stage_down, lower_hand (Mute members).

- `Magic::CallHand` `0x00190010` client -> server, {action: raise|lower|leave}: in a stage room, one's own hand, or off its stage
- `Magic::CallHandResponse` `0x10190010` server -> client, {status, action} or {action, error}

#### Screen sharing in voice rooms

CALL_STREAM takes {screen} in a voice channel too: one screen per room, for the people in it (else ROOM_SHARE_TAKEN), gone when its sharer moves; members carry {watching}.

- `Magic::CallWatch` `0x00190011` client -> server, {userId ("0" none)}: whose screen one watches in one's voice room
- `Magic::CallWatchResponse` `0x10190011` server -> client, {status, userId} or {error}
- `Magic::CallDmTicketResponse` `0x1019000F` server -> client, {status, peerId, url, token, expiresAt, tlsPins?} or {peerId, error}
- `Magic::CallUpdate` `0x20190001` server -> the channel's viewers, {channelId, members}: everyone in its call now a member's fields only when not their default (false, 0, empty; voice true)
- `Magic::CallKey` `0x20190002` server -> a call's members, {channelId, key, keyIndex}: encrypt with this from now on
- `Magic::CallEnded` `0x20190003` server -> whom it took out, {channelId, reason: disconnected|permissions|channel}
- `Magic::CallRoomsUpdate` `0x20190004` server -> the channel's viewers, {channelId, settings, rooms}
- `Magic::CallRoute` `0x20190005` server -> a call's member, {channelId, audience, sources, whisperers, priority}

### Roles channels (0x1A)

A Roles channel holds no messages: a page of groups of self-assignable roles. RoleDef carries selfAssignable; role manage update takes {selfAssignable} (Manage Roles, everyday permissions only: NOT_EVERYDAY).

- `Magic::RolemenuGet` `0x001A0001` client -> server, View Channel: {channelId}
- `Magic::RolemenuGetResponse` `0x101A0001` server -> client, {status, channelId, title?, description, groups: [{name, mode: one|many|upto, max?, roles: [{id, about?}]}], counts: {roleId: n}, mayPick, canEdit} or {channelId, error}
- `Magic::RolemenuSave` `0x001A0002` client -> server, Manage Channels there and Manage Roles: {channelId, title?, description, groups}
- `Magic::RolemenuSaveResponse` `0x101A0002` server -> client, {status, channelId} or {channelId, error, roleId?}
- `Magic::RolemenuPick` `0x001A0003` client -> server, {channelId, roleId, on}: a member picks or drops a role for themselves
- `Magic::RolemenuPickResponse` `0x101A0003` server -> client, {status, channelId, roleId, on, dropped: [roleId]} or {channelId, roleId, error}
- `Magic::RolemenuUpdate` `0x201A0001` server -> the channel's viewers, {channelId, counts?}: counts after a pick, none after a save (ask again)

### Message edit/delete (0xCC)

- `Magic::MsgEdit` `0x00CC0001` client -> server, {messageId, channelId, content, attachments?, dropAttachments?}: a media item's own pictures
- `Magic::MsgDelete` `0x00CC0002` client -> server
- `Magic::MsgEditBroadcast` `0x20CC0001` server -> clients
- `Magic::MsgDeleteBroadcast` `0x20CC0002` server -> clients
- `Magic::MsgBulkDelete` `0x00CC0003` client -> server
- `Magic::MsgBulkMove` `0x00CC0004` client -> server
- `Magic::MsgBulkDeleteBroadcast` `0x20CC0003` server -> clients
- `Magic::MsgBulkMoveBroadcast` `0x20CC0004` server -> clients
- `Magic::MsgLookup` `0x00CC0005` client -> server, messages by id, for reply previews
- `Magic::MsgLookupResponse` `0x10CC0005` server -> client
- `Magic::PinSet` `0x00CC0006` client -> server, {messageId, pinned}
- `Magic::PinSetResponse` `0x10CC0006` server -> client, {messageId, status} or {messageId, error}
- `Magic::PinBroadcast` `0x20CC0006` server -> clients that see the channel, {channelId, messageId, pinned, pinnedBy?, pinnedAt?}
- `Magic::PinList` `0x00CC0007` client -> server, {channelId, beforeAt?, beforeId?}: a page, newest pin first
- `Magic::PinListResponse` `0x10CC0007` server -> client, {status, channelId, messages, more, total, first} or {error}
- `Magic::ReactionSet` `0x00CC0009` client -> server, {messageId, key, on}
- `Magic::ReactionSetResponse` `0x10CC0009` server -> client, {messageId, status} or {messageId, error, max?}
- `Magic::ReactionBroadcast` `0x20CC0009` server -> clients that see the channel, {channelId, messageId, key, userId, on}
- `Magic::Search` `0x00CC0008` client -> server, {requestId, text?, channelIds?, authorIds?, mentionIds?, has?, pinned?, after?, before?, olderThan?}
- `Magic::SearchResponse` `0x10CC0008` server -> client, {requestId, status, total, messages, more, threads} or {requestId, error, progress?}
- `Magic::Inbox` `0x00CC000A` client -> server, {requestId, pings, skipChannelIds?, olderThan?, after?}: messages that ping the asker
- `Magic::InboxResponse` `0x10CC000A` server -> client, as Magic::SearchResponse; the first page adds reminders: [{message, at}]

### Recovery: seed phrase flow (0xAA)

- `Magic::RecoveryRequest` `0x00AA0001` client requests challenge by account ID
- `Magic::RecoveryVerify` `0x00AA0002` client sends signed challenge + new login credential and salt
- `Magic::RecoveryChallenge` `0x10AA0001` server sends 32-byte random challenge
- `Magic::RecoveryResponse` `0x10AA0002` server confirms recovery ok/fail
- `Magic::RecoveryProvision` `0x00AA0003` client -> server, authenticated: a new recovery key and backup-code verifiers
- `Magic::RecoveryProvisionResponse` `0x10AA0003` server -> client, {status} or {error}

### Recovery: backup code flow (0xBB)

- `Magic::BackupRecovery` `0x00BB0001` client -> server, {accountId, verifier, newPassword, newSalt}
- `Magic::BackupRecoveryResponse` `0x10BB0001` server -> client
- `Magic::BackupRegenerate` `0x00BB0002` client -> server, authenticated: the verifiers of a fresh set
- `Magic::BackupRegenerateResponse` `0x10BB0002` server -> client, {status} or {error}
- `Magic::BackupCodeOpen` `0x00BB0003` client -> server, authenticated: {verifier}; spends that code
- `Magic::BackupCodeOpenResponse` `0x10BB0003` server -> client, {codeWrap:{salt, blob, slot}, keyring:{version, blob}, admit} or {error}
- `Magic::CodeWrapsSet` `0x00BB0004` linked device -> server, {wraps:[{salt, blob}] x8, keyring:{version, blob}}
- `Magic::CodeWrapsSetResponse` `0x10BB0004` server -> client, {status} or {error}
- `Magic::KeyringSet` `0x00BB0005` linked device -> server, {version, blob}
- `Magic::KeyringSetResponse` `0x10BB0005` server -> client, {status} or {error}

### User management, admin only (0xDD)

- `Magic::UserMgmtAction` `0x00DD0001` client -> server, kick/ban/unban/delete/add_role/remove_role/timeout/end_timeout, {action, userId, roleId?, seconds?, reason?}
- `Magic::UserMgmtActionResponse` `0x10DD0001` server -> acting admin

### DM / E2E crypto (0xEE)

#### Key upload / lookup

- `Magic::DmKeyUpload` `0x00EE0001` client uploads its DM public key after login
- `Magic::DmKeyRequest` `0x00EE0002` client asks for another user's DM public key
- `Magic::DmKeyResponse` `0x10EE0002` server -> client

#### PreKey management

- `Magic::PrekeyUpload` `0x00EE0003` upload signed prekey + one-time prekeys; replace: true drops those on file first
- `Magic::PrekeyBundleRequest` `0x00EE0004` request another user's prekey bundle
- `Magic::PrekeyCount` `0x00EE0005` request remaining one-time prekey count
- `Magic::PrekeyBundleResponse` `0x10EE0004` identity key, signed prekey, signature, one-time prekey

#### Identity

- `Magic::DmIdentityRequest` `0x00EE0006` client -> server
- `Magic::DmIdentityResponse` `0x10EE0006` server -> client

#### Direct messages

- `Magic::DmMessageSend` `0x00EE0008` client -> server
- `Magic::DmMessageReceive` `0x10EE0008` server -> recipient
- `Magic::DmMessageSendResponse` `0x10EE0009` server -> sender, delivery ack
- `Magic::DmMailboxPrefUpdate` `0x00EE000A` client -> server

#### DM session lifecycle

- `Magic::DmRequest` `0x00EE000B` client -> server, request to open a DM session
- `Magic::DmRequestAccept` `0x00EE000C` client -> server, accept an incoming DM request
- `Magic::DmRequestReject` `0x00EE000D` client -> server, reject an incoming DM request; reason: KEYS when it could not be answered
- `Magic::DmSessionEnd` `0x00EE000E` client -> server, close a DM session

#### DM message edit

A deletion is sealed inside the conversation (see DmControl.h).

- `Magic::DmMessageEdit` `0x00EE000F` client -> server
- `Magic::DmMessageEditReceive` `0x10EE000F` server -> recipient

#### Mailbox acknowledgement

Mailbox frames carry "mailboxId"; the client names the highest it has handled, and only those rows are deleted.

- `Magic::DmMailboxAck` `0x00EE0010` client -> server, {"messages":"<id>","controls":"<id>"}

#### Linked devices

One account on up to MAX_DEVICES devices sharing the identity key. A connection names its device after login; DM frames, mailboxes and prekeys are per device. The device list is signed by the identity key; the server stores it and cannot add a device.

- `Magic::DeviceHello` `0x00EE0011` client -> server, {deviceId, devicePub, signature}
- `Magic::DeviceHelloResponse` `0x10EE0011` server -> client, {state: linked|first|unlinked, version?, devices?, signature?, maxDevices}
- `Magic::DeviceListPublish` `0x00EE0012` client -> server, {version, devices, signature, removed?}
- `Magic::DeviceListPublishResponse` `0x10EE0012` server -> client, {status} or {error, version?}
- `Magic::DeviceListFetch` `0x00EE0013` client -> server, {userId}
- `Magic::DeviceListFetchResponse` `0x10EE0013` server -> client, {userId, version, devices, signature, timestamp, serverSignature}
- `Magic::DeviceListChanged` `0x20EE0013` server -> the account's sessions and its contacts', {userId, version}
- `Magic::DmMessageSentCopy` `0x10EE0014` server -> the sender's other devices, {toUserId, fromDeviceId, timestamp, body, key, edit?}
- `Magic::LinkWait` `0x00EE0015` unlinked device -> server, {sid, platform}
- `Magic::LinkWaitResponse` `0x10EE0015` server -> client, {status} or {error}
- `Magic::LinkJoin` `0x00EE0016` linked device -> server, {}
- `Magic::LinkJoinResponse` `0x10EE0016` server -> client, {status} or {error, retryAfterSeconds?}
- `Magic::LinkPaired` `0x20EE0016` server -> both devices, {role: new|old, sid, platform, peerDeviceId}
- `Magic::LinkMsg` `0x00EE0017` either device -> server, relayed as the same magic: {payload} or {ack}
- `Magic::LinkEnd` `0x00EE0018` either device -> server, relayed as the same magic: {reason?}

#### Sync log

The account's sealed log on the server, and catch-up between its devices.

- `Magic::SyncAppend` `0x00EE0019` linked device -> server, {entries:[{skv, tag, once, kind, blob, pins?}]}
- `Magic::SyncAppendResponse` `0x10EE0019` server -> client, {status, results:[{seq} | {error}], used, cap}
- `Magic::SyncAppended` `0x20EE0019` server -> the account's other linked devices, {seq, device}
- `Magic::SyncRead` `0x00EE001A` linked device -> server, {after, max}
- `Magic::SyncReadResponse` `0x10EE001A` server -> client, {entries:[{seq, skv, tag, kind, blob, device}], more, used, cap, enabled}
- `Magic::SyncCompactBegin` `0x00EE001B` linked device -> server, {}
- `Magic::SyncCompactBeginResponse` `0x10EE001B` server -> client, {compactionId} or {error}
- `Magic::SyncCompactCommit` `0x00EE001C` linked device -> server, {compactionId, uptoSeq, pageSeqs, unpin?}
- `Magic::SyncCompactCommitResponse` `0x10EE001C` server -> client, {status, used, cap} or {error}
- `Magic::SyncSetEnabled` `0x00EE001D` linked device -> server, {enabled}
- `Magic::SyncSetEnabledResponse` `0x10EE001D` server -> client, {status, enabled, used, cap} or {error}
- `Magic::SyncPeerOffer` `0x00EE001E` linked device -> server, {toDeviceId}
- `Magic::SyncPeerOfferResponse` `0x10EE001E` server -> client, {status} or {error}
- `Magic::SyncPeerPaired` `0x20EE001E` server -> both devices, {pairId, role: asker|giver, peerDeviceId}
- `Magic::SyncPeerMsg` `0x00EE001F` either device -> server, relayed as the same magic: {pairId, payload} or {pairId, ack}
- `Magic::SyncPeerEnd` `0x00EE0020` either device -> server, relayed as the same magic: {pairId, reason?}

#### Key log

Every identity key and device list the server hands out, in an append-only Merkle log.

- `Magic::KeylogHead` `0x00EE0021` client -> server, {}
- `Magic::KeylogHeadResponse` `0x10EE0021` server -> client, {sth:{size, root, timestamp, signature}} or {error}
- `Magic::KeylogConsistency` `0x00EE0022` client -> server, {from, to}
- `Magic::KeylogConsistencyResponse` `0x10EE0022` server -> client, {from, to, proof:[hash]} or {error}

#### Global broadcast

Goes to every connected client, not just one.

- `Magic::ServerBroadcast` `0x20EE0001` server -> all clients

### Avatars (0xFA)

The roster names avatars by content hash instead of carrying them. A client asks here for the images behind hashes it has never seen; everything it has seen before it already holds on disk.

- `Magic::AvatarRequest` `0x00FA0001` client -> server, {"hashes":[...]}
- `Magic::AvatarResponse` `0x10FA0001` server -> client, {"avatars":{hash: base64}}

## Signed messages

Every signed or derived transcript is a domain label followed by framed fields (a 32-bit big-endian length, then the
bytes). Numbers are framed as their decimal text. The label keeps one kind of signature from being read as another, and
the framing keeps two fields of varying length from being split differently by the two sides. `tests/tst_transcripts.cpp`
pins every one of them with golden vectors.

| Builder | Label | Fields, in order | Signed by |
|---|---|---|---|
| `handshakeTranscript` | `SynapSYS-handshake-v3` | protocol version (one byte), client nonce, client ephemeral key, server ephemeral key, server name (UTF-8), icon hash (empty for none) | the server's identity key, in `Magic::ServerInfo` |
| `dmIdentityTranscript` | `SynapSYS-dm-identity-v1` | userId, X25519 identity key, Ed25519 identity key, timestamp | the server, when it hands out someone's DM identity keys |
| `dmBundleTranscript` | `SynapSYS-dm-bundle-v2` | userId, X25519 key, Ed25519 key, device list version, device list signature, device count, then per device (sorted by id): deviceId, signed prekey, its signature, its key id, one-time prekey, its key id (two empty fields when there is none), timestamp | the server, when it hands out a prekey bundle |
| `signedPrekeyMessage` | `SynapSYS-dm-signed-prekey-v2` | server identity key, userId, deviceId, key id (its creation time), signed prekey | the account's DM identity key, per device |
| `deviceListMessage` | `SynapSYS/dm/device-list/v1` | server identity key, userId, version, device count, the device ids in sorted order | the account's DM identity key |
| `deviceListTranscript` | `SynapSYS-dm-device-list-v1` | userId, version, device count, device ids, the identity key's list signature, timestamp | the server, when it hands out a device list |
| `deviceHelloMessage` | `SynapSYS/dm/device-hello/v1` | server identity key, userId, deviceId, the connection's device nonce (32 bytes) | the device's own key, good for that connection only |
| `keyLogHeadMessage` | `SynapSYS/keylog/sth/v1` | server identity key, log size, Merkle root (32 bytes), timestamp | the server, for each head of its key log |
| `plexusLinkMessage` | `SynapSYS/plexus/link/v1` | signer's key, peer's key, peer's nonce, session binding | each end of a Plexus link; the dialer first |
| `hubMemberMessage` | `SynapSYS/plexus/hub/member/v1` (`/v2` when banner hash, bio or status is set) | host key, hub, member's server key, userId, username, display name, avatar hash, signing key, issue time; v2: banner hash, bio, status | the member's home server (the member card) |
| `hubPostMessage` | `SynapSYS/plexus/hub/post/v1` | host key, hub, channel, author's server key, author's userId, op, postId, time, BLAKE2b-256 of the payload | the author, for every act in a hub |
| `hubCallKeyMessage` | `SynapSYS/plexus/hub/callkey/v1` | host key, hub, channel, callId, key index, BLAKE2b-256 of the sealed key | the hub's host, for each sealed call key |
| `hubMovedMessage` | `SynapSYS/plexus/hub/moved/v1` | old host key, hub, new host key, time | the old host, when a hub moves |

The transport keys and the session binding (see Overview) are derived the same way, from labels in `SecureLayer.h`.
Parked files of cross-server DMs are named `hex(BLAKE2b-128("SynapSYS/plexus/file/v1" || sender server fingerprint (32
raw bytes) || fileId (16 raw bytes)))` (test vector: fingerprint 00 01 .. 1f, fileId f0 .. ff gives
fcf4e679abb16afc03d0ac570f003cf8).

## Limits

| Limit | Value | Why |
|---|---|---|
| Frame body | 16 MiB | a larger declared size is an attack on the parser, never a frame |
| Padding | 256 bytes, powers of two to 64 KiB, then multiples of 64 KiB | a frame's length says only roughly how long its body is |
| Frames on a Plexus link | 96 KiB | link pages and answers are cut to fit |
| Call tunnel data | 48 KiB of base64 per frame, connections 1-4 | one media server signalling connection per frame stream |
| Hub post text | 4,000 characters | |
| Hub history and threads pages | 50 | |
| Hub member pages | 200 | |
| Hub search | 25 a page, offset + limit 500, text 300 characters | |
| Hub pins | 50 a channel | |
| Hub files | 10 a post; size the lowest of both servers' caps and the link's | |
| Hub name, description, channel name | 64, 300, 32 characters | |
| Hub bans page | 400 | |
| Former hosts in a hub's chain | 16 | |
| Private threads | 20 active per member and channel | |
| Threads | 500 per member and channel, archived included; 10,000 a channel | one member cannot take a channel's whole ceiling |
| Forum tags | 5 a post | |
| Calendar range | 62 days per request | |
| Media albums | 100 a channel, 200 items each | |
| Voice rooms | 25 a channel | |
| Streams | `maxStreams` 1-16 | |
| Profiles fetched at once | 100 | |

Server-side limits that an operator sets (attachment size, hub counts, call sizes) are in the server's README.

## Compatibility

Every 1.x client talks to every 1.x server, and every 1.x server to every other over a link.

- A new feature adds a new magic or an optional field. A field never changes its meaning, and a frame never loses one.
- A side ignores magics and fields it does not know. A server answers nothing to an unknown request and drops a
  connection only after eight of them. A 1.0 server never forgets them, so they add up over the connection's life.
  Reflex definitions are the exception: the server refuses a field it does not know with `UNKNOWN_FIELD`, because it
  could not run the reflex.
- A newer side checks the other side's version, which the handshake signature covers, before it uses a newer frame.
  A 1.x release that adds a request raises `kProtocolVersion`, and its client sends that request only to a server
  whose `proto` is at least that version.
- `kProtocolMin` goes up only with a breaking change, and a breaking change waits for 2.0.
- Links agree on `linkVersions` and on features in their hello. Calls and hubs across servers arrive as new features,
  never as a changed meaning.

## Changelog

| Version | Change |
|---|---|
| 1 | SynapSYS 1.0: the protocol as this document describes it. Versions before 1.0 are not compatible with it. |
