# SynapSYS wire protocol

This document describes the protocol between a SynapSYS client and its server, and between two linked servers. The code
side is `src/shared/SecureProtocol.h` and `src/shared/SecureLayer.h`, which are byte-identical in the client and the
server repository, as this file is. Each section title below matches a `// --- <Section> (0xNN)` line of the header, so a
search for one finds the other. The current protocol version is the header's `kProtocolVersion`.

## Overview

### Connection and key agreement

A client opens a TCP connection and sends one line of plain JSON:
`{"type": "HANDSHAKE", "pubkey": <base64 X25519 key>, "nonce": <base64, 32 random bytes>}`. The key is fresh for this
connection. The server answers in plain JSON with `{"type": "HANDSHAKE_OK", "pubkey": <its fresh X25519 key>, "proto":
<protocol version>}`, or `{"type": "SERVER_FULL"}` when it takes no more connections. A client refuses a server that
speaks another version. Before the key is agreed, a client drops a server that sends more than a handshake answer needs.

Both sides then compute the X25519 shared point and derive one XChaCha20-Poly1305 key per direction:

- transcript = framed(client public key) || framed(server public key), where framed(x) is a 32-bit big-endian length
  followed by x (`appendFramed`);
- client-to-server key = BLAKE2b-256, keyed with the shared point, of `"SynapSYS-transport-v2|client-to-server|"` ||
  transcript; server-to-client the same with `server-to-client`. The two keys are unrelated, so a frame captured in one
  direction cannot be replayed in the other. The private key is wiped once the keys exist.
- session binding = BLAKE2b-256 of `"SynapSYS/session-binding/v1"` || transcript. Signatures that must not travel to
  another connection (the Plexus link handshake) cover it.

### Server identity

The first frame under the new keys is `MAGIC_SERVER_INFO_REQUEST`. The server answers with `MAGIC_SERVER_INFO`: its
long-term Ed25519 identity key, its name, its icon and a signature over `handshakeTranscript` (see Signed messages). The
signature covers both ephemeral keys, the client's nonce and the protocol version, so a relay can neither swap a key,
replay an old answer nor announce an older version. The client pins the identity key on first use and refuses a server
whose key changed. Nothing else is sent before this check.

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

`MAGIC_ERROR` (`0xFFFFFFFF`) is a fatal error or a kick, and `MAGIC_ERROR_UNREACHABLE` (`0xFFFFFFFE`) a local sentinel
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

- `MAGIC_SERVER_INFO_REQUEST` `0x00000001` client -> server, first frame after key agreement: {}
- `MAGIC_SERVER_INFO` `0x10000001` server -> client, {identityKey, signature, serverName, icon}

### Auth (0x01)

- `MAGIC_LOGIN` `0x00010001` client -> server, {username, password, resume, apoptosis?, apoptosisOwn?}; see LoginCredential.h
- `MAGIC_LOGIN_RESPONSE` `0x10010001` server -> client; with apoptosis {state, own, usedMs}, localPurge, wipeMark, erased
- `MAGIC_LOGOUT` `0x00010002` client -> server
- `MAGIC_LOGIN_SALT` `0x00010003` client -> server, before login: {username}
- `MAGIC_LOGIN_SALT_RESPONSE` `0x10010003` server -> client, {salt}; a name nobody has gets a salt too
- `MAGIC_LOGIN_RESUME` `0x00010004` client -> server, {token}: logs back in with a resume token; answered by MAGIC_LOGIN_RESPONSE

### Registration (0x02)

- `MAGIC_REGISTER` `0x00020001` client -> server
- `MAGIC_REGISTER_RESPONSE` `0x10020001` server -> client

### Profile / account (0x03)

- `MAGIC_UPDATE` `0x00030001` client -> server, text-based profile update
- `MAGIC_UPDATE_BIN` `0x00030002` client -> server, binary (avatar, etc.)
- `MAGIC_UPDATE_RESPONSE` `0x10030001` server -> client, result of either update above
- `MAGIC_ACCOUNT_DELETE` `0x00030003` client -> server, {current, removeMessages, removeMetadata}: delete this account
- `MAGIC_ACCOUNT_DELETE_RESPONSE` `0x10030003` server -> client, {status} or {error}; the session is logged out after success
- `MAGIC_BLOCK_SET` `0x00030004` client -> server, {userId, blocked}: block or unblock someone
- `MAGIC_BLOCK_SET_RESPONSE` `0x10030004` server -> client, {status, userId} or {error, userId}
- `MAGIC_BLOCKS_CHANGED` `0x20030004` server -> every session of the account, {userId, blocked, at}
- `MAGIC_APOPTOSIS_SET` `0x00030005` client -> server, {current, code, own}: sets the account's Apoptosis Code
- `MAGIC_APOPTOSIS_SET_RESPONSE` `0x10030005` server -> client, {status, apoptosis} or {error}
- `MAGIC_APOPTOSIS_REMOVE` `0x00030006` client -> server, {current}: removes the extra sign-in a used code left
- `MAGIC_APOPTOSIS_REMOVE_RESPONSE` `0x10030006` server -> client, {status, apoptosis} or {error}

### Chat / messaging (0x04)

A forward (model/Forward.h) is MAGIC_CHAT_SEND with forward: {messageId} for a channel's message or {dm: true} for a direct message's; the server checks the copy against its source and stamps the message's "forward". Refused: FORWARD_INVALID.

- `MAGIC_CHAT_SEND` `0x00040001` client -> server, send a message
- `MAGIC_CHAT_MESSAGE` `0x10040001` server -> client, single incoming message
- `MAGIC_CHAT_HISTORY` `0x10040002` server -> client, recent history push after login
- `MAGIC_CHANNEL_HISTORY` `0x10040003` server -> client, message history for a channel

### Channels (0x05)

MAGIC_CHANNEL_UPDATE carries {ops: [...]}, applied in order. Besides making, renaming and deleting, the permission operations are:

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

- `MAGIC_CHANNEL_UPDATE` `0x00050001` client -> server
- `MAGIC_CHANNEL_UNREAD_QUERY` `0x00050002` client -> server, per channel: what arrived after a given message. Nothing is stored
- `MAGIC_CHANNEL_RESPONSE` `0x10050001` server -> client
- `MAGIC_CHANNEL_UNREAD_RESPONSE` `0x10050002` server -> client, newest id and the messages after the given one, per channel
- `MAGIC_CHANNEL_STRUCTURE` `0x10050003` server -> logged-in clients, the channel tree with keys, after it changed
- `MAGIC_CHANNEL_VIEWERS` `0x00050004` client -> server, {channelId}: who may see a channel the asker sees
- `MAGIC_CHANNEL_VIEWERS_RESPONSE` `0x10050004` server -> client, {channelId, all: true} or {channelId, viewers: [userId]} or {channelId, hidden: [userId]}

### Presence (0x06)

- `MAGIC_USER_LIST_UPDATE` `0x10060001` server -> client, {activeUsers, inactiveUsers}: the whole roster, once per connection
- `MAGIC_USER_STATUS_UPDATE` `0x10060002` retired in never sent; the roster's changes say who came and went
- `MAGIC_USER_LIST_DELTA` `0x10060004` server -> client, {changed, removed}: roster entries that changed, each with "online", and accounts gone
- `MAGIC_PRESENCE_SET` `0x00060003` client -> server, {choice?, away?}; see Presence.h
- `MAGIC_PRESENCE_CHOICE` `0x10060003` server -> every session of the account, {choice}
- `MAGIC_VIEWING` `0x00060005` client -> server, {channelId}: the channel this session shows, "0" for none; typing there reaches it

### Typing indicators (0x07)

- `MAGIC_TYPING_START` `0x00070001` client -> server
- `MAGIC_TYPING_STOP` `0x00070002` client -> server
- `MAGIC_TYPING_INDICATOR` `0x10070001` server -> client, relayed to other participants

### System / errors (0x08)

- `MAGIC_SYSTEM_MESSAGE` `0x10080001` server -> client, announcements, etc.
- `MAGIC_ERROR` `0xFFFFFFFF` generic fatal error / kick (sentinel, kept outside scheme)
- `MAGIC_ERROR_UNREACHABLE` `0xFFFFFFFE` server unreachable (sentinel, kept outside scheme)

### Attachments (0x09)

A file crosses as an opaque blob, encrypted on the client under a key of its own that travels only inside the message naming it, so the server stores bytes it cannot read. Uploads and downloads go in numbered chunks, each one answered, so no single frame is large and a transfer can show progress.

- `MAGIC_ATTACH_BEGIN` `0x00090001` client -> server, {ref, size, scope: "channel"|"dm"|"hub", toUserId} (hub: hostFp, hub)
- `MAGIC_ATTACH_BEGIN_RESPONSE` `0x10090001` server -> client, {ref, attachmentId, chunkSize, chunkCount} or {ref, error}
- `MAGIC_ATTACH_CHUNK` `0x00090002` client -> server, {attachmentId, index, data}
- `MAGIC_ATTACH_CHUNK_RESPONSE` `0x10090002` server -> client, {attachmentId, index}, plus stored: true after the last; or {attachmentId, error}
- `MAGIC_ATTACH_FETCH` `0x00090003` client -> server, {attachmentId, index}
- `MAGIC_ATTACH_FETCH_RESPONSE` `0x10090003` server -> client, {attachmentId, index, chunkCount, size, data} or {attachmentId, error}
- `MAGIC_ATTACH_RELEASE` `0x00090004` client -> server, {attachmentId}: a DM file now held by its recipient, or an upload that will not be sent

### GIF search (0x0A)

Through the server, which holds the provider's key: the provider sees one server rather than every user's searches and address, and only ever hands out files it listed itself. A GIF that is sent becomes an attachment, so nobody who sees it in a message contacts the provider at all.

- `MAGIC_GIF_SEARCH` `0x000A0001` client -> server, {ref, q, page}; an empty q is trending
- `MAGIC_GIF_SEARCH_RESPONSE` `0x100A0001` server -> client, {ref, q, page, hasNext, results: [{id, title, width, height, size, previewWidth, previewHeight}]} or {ref, error}
- `MAGIC_GIF_MEDIA` `0x000A0002` client -> server, {ids: [...], full}: previews, or the file to send
- `MAGIC_GIF_MEDIA_RESPONSE` `0x100A0002` server -> client, one per id: {id, full, data} or {id, full, error}

### Roles and invites (0x0B)

Roles are defined in Role.h. The server pushes the whole list after login and again to everyone whenever it changes; the client never asks for it.

- `MAGIC_ROLE_MANAGE` `0x000B0001` client -> server, {action: create|update|delete|reorder, ...}
- `MAGIC_ROLE_MANAGE_RESPONSE` `0x100B0001` server -> client, {status, roleId} or {error}
- `MAGIC_ROLE_LIST` `0x100B0002` server -> client, {roles: [RoleDef...]}
- `MAGIC_INVITE_CREATE` `0x000B0003` client -> server, {hours}
- `MAGIC_INVITE_CREATE_RESPONSE` `0x100B0003` server -> client, {code, expiresAt} or {error}
- `MAGIC_AUDIT_LOG_REQUEST` `0x000B0004` client -> server, {ref?, before?, limit?, group?, action?, actorId?}; View Audit Log only
- `MAGIC_AUDIT_LOG_RESPONSE` `0x100B0004` server -> client, {ref, entries: [...], hasMore} or {ref, error}
- `MAGIC_INVITE_PAUSE` `0x000B0005` client -> server, Ban Members: {action: pause, minutes: 0 = until resumed, else at most a day} or {action: resume}
- `MAGIC_INVITE_PAUSE_RESPONSE` `0x100B0005` server -> client, {status, paused, until, indefinite, by} or {error}
- `MAGIC_INVITE_PAUSE_CHANGED` `0x200B0005` server -> holders of Create Invites or Ban Members, {paused, until, indefinite, by}
- `MAGIC_INVITE_PAUSE_GET` `0x000B0006` client -> server, Create Invites or Ban Members: {}
- `MAGIC_INVITE_PAUSE_GET_RESPONSE` `0x100B0006` server -> client, {status, paused, until, indefinite, by} or {error}
- `MAGIC_INVITE_LIST` `0x000B0007` client -> server, Create Invites: {}
- `MAGIC_INVITE_LIST_RESPONSE` `0x100B0007` server -> client, {status, invites: [{code, createdAt, expiresAt, by}]} or {error}; unused, unexpired only
- `MAGIC_INVITES_CHANGED` `0x200B0007` server -> holders of Create Invites, {invites: [...]} as the list answers it
- `MAGIC_INVITE_REVOKE` `0x000B0008` client -> server, Create Invites: {code}
- `MAGIC_INVITE_REVOKE_RESPONSE` `0x100B0008` server -> client, {status, code} or {error}

### Server settings (0x0C)

- `MAGIC_SETTINGS_REQUEST` `0x000C0001` client -> server, administrators: {}
- `MAGIC_SETTINGS_RESPONSE` `0x100C0001` server -> client, {status, settings: {name: {value, min, max, default}}} or {error}
- `MAGIC_SETTINGS_UPDATE` `0x000C0002` client -> server, administrators: {name, value}
- `MAGIC_SETTINGS_UPDATE_RESPONSE` `0x100C0002` server -> client, {status, settings} or {error}
- `MAGIC_SETTINGS_CHANGED` `0x200C0002` server -> all clients, {limits: {name: value}}
- `MAGIC_SERVER_PROFILE_UPDATE` `0x000C0003` client -> server, owner: {name?, motd?, picture? ("" removes), still? (with a GIF)}
- `MAGIC_SERVER_PROFILE_UPDATE_RESPONSE` `0x100C0003` server -> client, {status} or {error}
- `MAGIC_SERVER_PROFILE_CHANGED` `0x200C0003` server -> all clients, {name, motd, icon?, animated (hash hex or "")}; no icon = unchanged
- `MAGIC_SERVER_PICTURE_REQUEST` `0x000C0004` client -> server, logged in: {hash}
- `MAGIC_SERVER_PICTURE_RESPONSE` `0x100C0004` server -> client, {hash, gif} or {error}

### Server emoji and stickers (0x0D)

Everyone gets the list at login and again on every change; the pictures are fetched by hash with MAGIC_AVATAR_REQUEST, like avatars.

- `MAGIC_EXPRESSION_ADD` `0x000D0001` client -> server, Manage Expressions: {kind, name, image}
- `MAGIC_EXPRESSION_ADD_RESPONSE` `0x100D0001` server -> client, {status, expression} or {error, max?}
- `MAGIC_EXPRESSION_RENAME` `0x000D0002` client -> server, Manage Expressions: {id, name}
- `MAGIC_EXPRESSION_RENAME_RESPONSE` `0x100D0002` server -> client, {status, expression} or {error}
- `MAGIC_EXPRESSION_DELETE` `0x000D0003` client -> server, Manage Expressions: {id}
- `MAGIC_EXPRESSION_DELETE_RESPONSE` `0x100D0003` server -> client, {status, id} or {error}
- `MAGIC_EXPRESSIONS_CHANGED` `0x200D0001` server -> all clients, {expressions: [...]}

### Threads (0x0E)

A thread is a conversation branching off a text channel: seen and written in by whoever may do so in the channel, its messages sent and read with the channel frames under the thread's id. The channel tree carries, per channel, the threads its list shows ("threads").

- `MAGIC_THREAD_CREATE` `0x000E0001` client -> server, Send Messages: {channelId, name, messageId?, private?, roles?, members?} PRIVATE_THREAD_LIMIT: 20 active private threads per member per channel
- `MAGIC_THREAD_CREATE_RESPONSE` `0x100E0001` server -> client, {status, thread} or {error}
- `MAGIC_THREAD_LIST` `0x000E0002` client -> server, {channelId, offset?} or {channelId, ids: [threadId, ...] (1..50)}
- `MAGIC_THREAD_LIST_RESPONSE` `0x100E0002` server -> client, {status, channelId, offset, threads, more}, {status, channelId, byId: true, threads} or {error}
- `MAGIC_THREAD_RENAME` `0x000E0003` client -> server, its starter or Manage public threads: {threadId, name}
- `MAGIC_THREAD_RENAME_RESPONSE` `0x100E0003` server -> client, {status, threadId} or {error}
- `MAGIC_THREAD_DELETE` `0x000E0004` client -> server, Manage public threads: {threadId}
- `MAGIC_THREAD_DELETE_RESPONSE` `0x100E0004` server -> client, {status, threadId} or {error}
- `MAGIC_THREAD_FOLLOW` `0x000E0005` client -> server, {threadId, on}
- `MAGIC_THREAD_FOLLOW_RESPONSE` `0x100E0005` server -> client, {status, thread} or {error}
- `MAGIC_THREAD_LOCK` `0x000E0006` client -> server, its starter or Manage public threads (a manager's lock: only them): {threadId, on}
- `MAGIC_THREAD_LOCK_RESPONSE` `0x100E0006` server -> client, {status, threadId} or {threadId, error}
- `MAGIC_THREAD_ARCHIVE` `0x000E0007` client -> server, as LOCK: {threadId, on}; archived, nobody writes in it
- `MAGIC_THREAD_ARCHIVE_RESPONSE` `0x100E0007` server -> client, {status, threadId} or {threadId, error}
- `MAGIC_THREAD_TO_FORUM` `0x000E0008` client -> server, Manage public threads, and Create forum posts in the forum: {threadId, forumId, tags}
- `MAGIC_THREAD_TO_FORUM_RESPONSE` `0x100E0008` server -> client, {status, threadId, forumId, postId} or {threadId, error}: NOTHING_TO_MOVE, TOO_LONG, ALREADY_MOVED, TAG_UNKNOWN, TAGS_REQUIRED, PRIVATE_THREAD
- `MAGIC_THREAD_AUDIENCE` `0x000E0009` client -> server, a private thread's starter or Manage private threads: {threadId, roles, members}; one put in it by name: {threadId, leave: true}
- `MAGIC_THREAD_AUDIENCE_RESPONSE` `0x100E0009` server -> client, {status, threadId} or {threadId, error}: ROLE_NOT_FOUND, USER_NOT_FOUND
- `MAGIC_THREAD_UPDATE` `0x200E0001` server -> clients that see the channel, {op, thread} or {op: "deleted", threadId, channelId} A private thread goes to those let in; "created" from a message also goes, as {id, channelId, starterMessageId, private, hidden}, to the channel's other viewers; "removed" (hidden as well) to those no longer let in; "unreached" {threadId, userIds} to a sender whose mentions it did not reach.

### Polls and forms (0x0F)

A card is a message of kind "poll" or "form" (see model/Card.h): its words sealed in the content under the channel's key, its shape (the spec) beside them. Messages carry their card's state as "card", for whoever asked:

```text
  poll: {options, multiple, showVoters, closesAt?, closed, counts: [n], voters: n,
         picks?: [[userId]] (when showVoters), mine?: [i]}
  form: {questions: [{type, required, choices?}], closesAt?, closed, responses: n, answered?}
```

Voting and answering count as Send Messages; a card is closed by its author or by Manage Messages; a form's answers are read by the same.

- `MAGIC_CARD_CREATE` `0x000F0001` client -> server, Send Messages: {channelId, kind, content, spec, closesIn}
- `MAGIC_CARD_CREATE_RESPONSE` `0x100F0001` server -> client, {status, messageId} or {error}
- `MAGIC_CARD_VOTE` `0x000F0002` client -> server, {messageId, picks: [i]} ([] takes the vote back)
- `MAGIC_CARD_VOTE_RESPONSE` `0x100F0002` server -> client, {status, messageId, channelId, card} or {messageId, error}
- `MAGIC_CARD_CLOSE` `0x000F0003` client -> server, its author or Manage Messages: {messageId}
- `MAGIC_CARD_CLOSE_RESPONSE` `0x100F0003` server -> client, {status, messageId} or {messageId, error}
- `MAGIC_CARD_SUBMIT` `0x000F0004` client -> server, {messageId, answers: [{q, text|picks|number|date|scale}]}
- `MAGIC_CARD_SUBMIT_RESPONSE` `0x100F0004` server -> client, {status, messageId, channelId, card} or {messageId, error}
- `MAGIC_CARD_MINE` `0x000F0005` client -> server, {messageId}
- `MAGIC_CARD_MINE_RESPONSE` `0x100F0005` server -> client, {status, messageId, answers | null} or {messageId, error}
- `MAGIC_CARD_ANSWERS` `0x000F0006` client -> server, its author or Manage Messages: {messageId, offset?}
- `MAGIC_CARD_ANSWERS_RESPONSE` `0x100F0006` server -> client, {status, messageId, channelId, offset, responses: [{userId, at, answers}], more, total} or {messageId, error}
- `MAGIC_CARD_UPDATE` `0x200F0001` server -> clients that see the channel, {channelId, messageId, card} (no "mine"/"answered")

### Rules and announcements (0x10)

The rules (model/Rules.h): their words sealed under the rules channel's key, each save a version. Until a member agrees to the version that last asked it, the channels they see carry no write permissions, and writing anywhere is refused with RULES_NOT_AGREED; the login payload says where they stand as "rules": {channelId, version, requiredVersion, agreedVersion, mustAgree}. Posts (model/Post.h) are MAGIC_CHAT_SEND with kind "post", Create Posts in an announcements channel; plain messages go only in its threads.

- `MAGIC_RULES_GET` `0x00100001` client -> server, View Channel on the rules channel: {}
- `MAGIC_RULES_GET_RESPONSE` `0x10100001` server -> client, {status, channelId, version, requiredVersion, content, updatedBy, updatedAt, history: [{version, by, at, reagree}], agreedVersion, mustAgree, agreed} or {error}
- `MAGIC_RULES_SAVE` `0x00100002` client -> server, Manage Channels on it: {channelId, content, reagree}
- `MAGIC_RULES_SAVE_RESPONSE` `0x10100002` server -> client, {status, version} or {error}
- `MAGIC_RULES_AGREE` `0x00100003` client -> server, {version} (the current one)
- `MAGIC_RULES_AGREE_RESPONSE` `0x10100003` server -> client, {status, version} or {error}
- `MAGIC_POST_ARCHIVE` `0x00100004` client -> server, View Channel: {channelId}
- `MAGIC_POST_ARCHIVE_RESPONSE` `0x10100004` server -> client, {status, channelId, months: [{month: "yyyy-MM", count, firstId}], posters: [roleId]} or {error}
- `MAGIC_POST_SCHEDULE` `0x00100005` client -> server, Create Posts in each: {groupId? (an edit), publishAt (ms), posts: [{channelId, content, attachments?, mentionRoles?, confirm?}]}
- `MAGIC_POST_SCHEDULE_RESPONSE` `0x10100005` server -> client, {status, groupId} or {error}
- `MAGIC_POST_SCHEDULED` `0x00100006` client -> server, View Channel: {channelId, groupId?}: its own waiting posts, every one for Manage Posts; with groupId every copy of one of its own
- `MAGIC_POST_SCHEDULED_RESPONSE` `0x10100006` server -> client, {status, channelId, posts: [ScheduledPost + channels: [channelId]]} or {channelId, error}
- `MAGIC_POST_SCHEDULE_CANCEL` `0x00100007` client -> server, its author or Manage Posts in every channel: {groupId}
- `MAGIC_POST_SCHEDULE_CANCEL_RESPONSE` `0x10100007` server -> client, {status, groupId} or {groupId, error}
- `MAGIC_POST_ACK` `0x00100008` client -> server, View Channel: {messageId}: Got it, on a post that asks for it
- `MAGIC_POST_ACK_RESPONSE` `0x10100008` server -> client, {status, messageId, count} or {messageId, error}
- `MAGIC_POST_ACKS` `0x00100009` client -> server, View Channel: {messageId}: how many got it, and who has not for its author or Manage Posts
- `MAGIC_POST_ACKS_RESPONSE` `0x10100009` server -> client, {status, messageId, channelId, count, total, mine, missing? [userId], remindedAt?} or {messageId, error}
- `MAGIC_POST_REMIND` `0x0010000A` client -> server, its author or Manage Posts: {messageId}: once every 12 h
- `MAGIC_POST_REMIND_RESPONSE` `0x1010000A` server -> client, {status, messageId, reminded} or {messageId, error, retryAfterSeconds?}
- `MAGIC_RULES_UPDATE` `0x20100001` server -> all clients, {channelId, version, requiredVersion} (channelId "0" once there are none)
- `MAGIC_POST_SCHEDULED_UPDATE` `0x20100002` server -> who may post or manage posts there, {channelId}; to the author alone {channelId, failed, reason} when one could not go out
- `MAGIC_POST_ACK_UPDATE` `0x20100003` server -> those who see the channel, {channelId, messageId, count}
- `MAGIC_POST_REMINDER` `0x20100004` server -> a member reminded, {channelId, messageId, authorId, content}: a post they have not pressed Got it on

### Forums (0x11)

A forum post is MAGIC_CHAT_SEND with kind "forum" at the top of a forum channel, by those with Create Posts there: {content (sealed {title, body}), channelId, kind, tags: [tagId] (at least one when the forum has tags, at most 5), threadName (its title, for the thread its replies go in), attachments?, mentionRoles?}. The thread starts with it, its author following. A forum post's message carries "card": its state (model/Forum.h PostState). Replies are messages in its thread. The forum's guidelines and tag names are sealed under its key; tags are known to the server by id.

- `MAGIC_FORUM_LIST` `0x00110001` client -> server, View Channel: {channelId, sort: activity|newest|unanswered, tag?, query?, offset?, for?: "pick"}
- `MAGIC_FORUM_LIST_RESPONSE` `0x10110001` server -> client, {status, channelId, sort, tag, query, offset, posts: [message], more, total, solved, for?} or {channelId, error} "for" is said back only as "pick": a picker's page, never the list's
- `MAGIC_FORUM_POST` `0x00110002` client -> server, View Channel: {postId}
- `MAGIC_FORUM_POST_RESPONSE` `0x10110002` server -> client, {status, post: message, thread: Thread, participants: [userId]} or {postId, error}
- `MAGIC_FORUM_SOLVE` `0x00110003` client -> server, its author or Manage Messages: {postId, solutionId} ("0" reopens)
- `MAGIC_FORUM_SOLVE_RESPONSE` `0x10110003` server -> client, {status, postId} or {postId, error}
- `MAGIC_FORUM_TAGS` `0x00110004` client -> server, its author or Manage Messages: {postId, tags: [tagId]}
- `MAGIC_FORUM_TAGS_RESPONSE` `0x10110004` server -> client, {status, postId} or {postId, error}
- `MAGIC_FORUM_SETTINGS_GET` `0x00110005` client -> server, View Channel: {channelId}
- `MAGIC_FORUM_SETTINGS_GET_RESPONSE` `0x10110005` server -> client, {status, channelId, content ("" for none), tagIds, qa, posts, solved} or {channelId, error}
- `MAGIC_FORUM_SETTINGS_SAVE` `0x00110006` client -> server, Manage Channels: {channelId, content, tagIds, qa}
- `MAGIC_FORUM_SETTINGS_SAVE_RESPONSE` `0x10110006` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_FORUM_VOTE` `0x00110007` client -> server, Send Messages, question and answer forums: {replyId, on}
- `MAGIC_FORUM_VOTE_RESPONSE` `0x10110007` server -> client, {status, replyId, votes, voted} or {replyId, error}
- `MAGIC_FORUM_LOCK` `0x00110008` client -> server, Manage Forum Posts: {postId, locked}
- `MAGIC_FORUM_LOCK_RESPONSE` `0x10110008` server -> client, {status, postId} or {postId, error}
- `MAGIC_FORUM_DUPLICATE` `0x00110009` client -> server, Manage Forum Posts: {postId, originalId ("0" reopens)}
- `MAGIC_FORUM_DUPLICATE_RESPONSE` `0x10110009` server -> client, {status, postId} or {postId, error}
- `MAGIC_FORUM_MERGE` `0x0011000A` client -> server, Manage Forum Posts: {postId, intoId}
- `MAGIC_FORUM_MERGE_RESPONSE` `0x1011000A` server -> client, {status, postId, intoId, moved} or {postId, error}
- `MAGIC_FORUM_SIMILAR` `0x0011000B` client -> server, View Channel: {channelId, title} (8..200 characters, never kept)
- `MAGIC_FORUM_SIMILAR_RESPONSE` `0x1011000B` server -> client, {status, channelId, title, posts: [message] (at most 5)} or {channelId, error}
- `MAGIC_FORUM_UPDATE` `0x20110001` server -> those who see the forum, {channelId, postId, card: PostState}
- `MAGIC_FORUM_SETTINGS_UPDATE` `0x20110002` server -> those who see the forum, {channelId}: ask again
- `MAGIC_FORUM_VOTES` `0x20110003` server -> those who see the forum, {channelId, postId, replyId, votes}

### Docs (0x12)

A docs channel's pages, in a tree (model/Docs.h). Titles and words are sealed under the channel's key, apart; a page's words are {body, media}. Writing takes Create Posts there, new files Attach Files as well; deleting a page, with the pages inside it, takes being its creator or Manage Messages. A page is saved only by whoever holds it (MAGIC_DOCS_LOCK) and only over the version they started from. Files are bound to their page.

- `MAGIC_DOCS_LIST` `0x00120001` client -> server, View Channel: {channelId}
- `MAGIC_DOCS_LIST_RESPONSE` `0x10120001` server -> client, {status, channelId, pages: [PageInfo], editors: [roleId]} or {channelId, error}
- `MAGIC_DOCS_PAGE` `0x00120002` client -> server, View Channel: {pageId}
- `MAGIC_DOCS_PAGE_RESPONSE` `0x10120002` server -> client, {status, page: PageInfo, content, versions: [VersionInfo] (newest few), versionCount} or {pageId, error}
- `MAGIC_DOCS_CREATE` `0x00120003` client -> server, Create Posts: {channelId, parentId ("0" for the top), title, content, attachments?: [id]}
- `MAGIC_DOCS_CREATE_RESPONSE` `0x10120003` server -> client, {status, channelId, pageId} or {channelId, error}
- `MAGIC_DOCS_SAVE` `0x00120004` client -> server, Create Posts and holding it: {pageId, baseVersion, title, content, attachments?: [id]}
- `MAGIC_DOCS_SAVE_RESPONSE` `0x10120004` server -> client, {status, pageId, version} or {pageId, error}
- `MAGIC_DOCS_LOCK` `0x00120005` client -> server, Create Posts: {pageId, on}: take or renew the hold on a page, or let it go
- `MAGIC_DOCS_LOCK_RESPONSE` `0x10120005` server -> client, {status, pageId, on, seconds} or {pageId, error, lockedBy?}
- `MAGIC_DOCS_MOVE` `0x00120006` client -> server, Create Posts: {pageId, parentId, index}
- `MAGIC_DOCS_MOVE_RESPONSE` `0x10120006` server -> client, {status, pageId} or {pageId, error}
- `MAGIC_DOCS_HISTORY` `0x00120007` client -> server, View Channel: {pageId, offset?}: newest first
- `MAGIC_DOCS_HISTORY_RESPONSE` `0x10120007` server -> client, {status, pageId, offset, versions: [VersionInfo], more, total} or {pageId, error}
- `MAGIC_DOCS_VERSION` `0x00120008` client -> server, View Channel: {pageId, version}
- `MAGIC_DOCS_VERSION_RESPONSE` `0x10120008` server -> client, {status, pageId, version: VersionInfo, title, content} or {pageId, version, error}
- `MAGIC_DOCS_RESTORE` `0x00120009` client -> server, Create Posts, nobody else holding it: {pageId, version, baseVersion}
- `MAGIC_DOCS_RESTORE_RESPONSE` `0x10120009` server -> client, {status, pageId, version} or {pageId, error}
- `MAGIC_DOCS_DELETE` `0x0012000A` client -> server, its creator or Manage Messages: {pageId}
- `MAGIC_DOCS_DELETE_RESPONSE` `0x1012000A` server -> client, {status, pageId, removed} or {pageId, error}
- `MAGIC_DOCS_ACCESS` `0x0012000B` client -> server, Manage Channels: {pageId, rows: [AccessRow]}: the page's own rows, all of them
- `MAGIC_DOCS_ACCESS_RESPONSE` `0x1012000B` server -> client, {status, pageId} or {pageId, error}
- `MAGIC_DOCS_TEMPLATES` `0x0012000C` client -> server, Create Pages: {channelId}
- `MAGIC_DOCS_TEMPLATES_RESPONSE` `0x1012000C` server -> client, {status, channelId, templates: [Template]} or {channelId, error}
- `MAGIC_DOCS_TEMPLATE_SAVE` `0x0012000D` client -> server, Manage Channels: {channelId, title, content}, both sealed
- `MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE` `0x1012000D` server -> client, {status, channelId, templateId} or {channelId, error}
- `MAGIC_DOCS_TEMPLATE_DELETE` `0x0012000E` client -> server, Manage Channels: {templateId}
- `MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE` `0x1012000E` server -> client, {status, templateId} or {templateId, error}
- `MAGIC_DOCS_COMMENTS` `0x0012000F` client -> server, page readers: {pageId, after?}: after a page's last thread id ("0" from the start)
- `MAGIC_DOCS_COMMENTS_RESPONSE` `0x1012000F` server -> client, {status, pageId, comments: [Comment], more, after} or {pageId, error} whole threads, at most half a frame per answer; COMMENT_LIMIT also past 2 MiB a page
- `MAGIC_DOCS_COMMENT_ADD` `0x00120010` client -> server, page readers with Send Messages: {pageId, threadId ("0" for new), kind, content (sealed)}
- `MAGIC_DOCS_COMMENT_ADD_RESPONSE` `0x10120010` server -> client, {status, pageId, commentId} or {pageId, error}
- `MAGIC_DOCS_COMMENT_RESOLVE` `0x00120011` client -> server, the thread's author or the page's editors: {commentId, resolved}
- `MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE` `0x10120011` server -> client, {status, commentId} or {commentId, error}
- `MAGIC_DOCS_COMMENT_DELETE` `0x00120012` client -> server, its author or Manage Pages: {commentId}
- `MAGIC_DOCS_COMMENT_DELETE_RESPONSE` `0x10120012` server -> client, {status, commentId} or {commentId, error}
- `MAGIC_DOCS_SUGGESTION_SETTLE` `0x00120013` client -> server, the page's editors: {commentId, accepted}; accepting saves the page first
- `MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE` `0x10120013` server -> client, {status, commentId} or {commentId, error}
- `MAGIC_DOCS_UPDATE` `0x20120001` server -> those who see the channel, {channelId, change, ...}: "created"/"saved": page: PageInfo; "moved": places: [{id, parentId, position}]; "deleted": pageIds; "locked"/"unlocked": pageId, lockedBy; "access": nothing, read the tree again. Pages are sent only to whoever may read them (model::docs::rightsFor()).

### Lists (0x13)

A list channel's items in its columns (model/Lists.h). An item's title is sealed apart from its words (description and checklist); its column, label, assignee, due date, done checklist entries and votes are not. Columns and labels are the list's, sealed, known to the server by id; a list never set up has the default columns. Items are added with Create Posts; changed, moved, checked off and deleted by their creator or assignee, or Manage Messages; voted for with Send Messages. An item's comments are a thread of the list's, made with the first.

- `MAGIC_LIST_GET` `0x00130001` client -> server, View Channel: {channelId}
- `MAGIC_LIST_GET_RESPONSE` `0x10130001` server -> client, {status, channelId, settings ("" for none), columnIds, labelIds, items: [ItemInfo]} or {channelId, error}
- `MAGIC_LIST_ITEM` `0x00130002` client -> server, View Channel: {itemId}
- `MAGIC_LIST_ITEM_RESPONSE` `0x10130002` server -> client, {status, channelId, item: ItemInfo, content, activity: [Activity]} or {itemId, error}
- `MAGIC_LIST_CREATE` `0x00130003` client -> server, Create Posts: {channelId, column, title, content, checks: [bool], label?, assignee?, due?, repeat? (with due)}
- `MAGIC_LIST_CREATE_RESPONSE` `0x10130003` server -> client, {status, channelId, itemId} or {channelId, error}
- `MAGIC_LIST_EDIT` `0x00130004` client -> server: {itemId, title?, content? and checks?, label? ("" none), assignee? ("0" none), due? ("" none), repeat? (0 none), threadName?}
- `MAGIC_LIST_EDIT_RESPONSE` `0x10130004` server -> client, {status, itemId} or {itemId, error}
- `MAGIC_LIST_MOVE` `0x00130005` client -> server: {itemId, column, index}
- `MAGIC_LIST_MOVE_RESPONSE` `0x10130005` server -> client, {status, itemId} or {itemId, error}
- `MAGIC_LIST_CHECK` `0x00130006` client -> server: {itemId, index, done}
- `MAGIC_LIST_CHECK_RESPONSE` `0x10130006` server -> client, {status, itemId} or {itemId, error}
- `MAGIC_LIST_VOTE` `0x00130007` client -> server, Send Messages: {itemId, on}
- `MAGIC_LIST_VOTE_RESPONSE` `0x10130007` server -> client, {status, itemId} or {itemId, error}
- `MAGIC_LIST_DELETE` `0x00130008` client -> server: {itemId}
- `MAGIC_LIST_DELETE_RESPONSE` `0x10130008` server -> client, {status, itemId} or {itemId, error}
- `MAGIC_LIST_THREAD` `0x00130009` client -> server, Send Messages: {itemId, name}: its comments' thread, made if need be
- `MAGIC_LIST_THREAD_RESPONSE` `0x10130009` server -> client, {status, itemId, threadId} or {itemId, error}
- `MAGIC_LIST_SETTINGS_SAVE` `0x0013000A` client -> server, Manage Channels: {channelId, content, columnIds, labelIds}
- `MAGIC_LIST_SETTINGS_SAVE_RESPONSE` `0x1013000A` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_LIST_TEMPLATES` `0x0013000B` client -> server, Manage Channels there: {channelId}
- `MAGIC_LIST_TEMPLATES_RESPONSE` `0x1013000B` server -> client, {status, channelId, templates: [{id, template, createdBy}]} or {channelId, error}
- `MAGIC_LIST_TEMPLATE_SAVE` `0x0013000C` client -> server, Manage Channels there: {channelId, template}: kept for the whole server
- `MAGIC_LIST_TEMPLATE_SAVE_RESPONSE` `0x1013000C` server -> client, {status, templateId} or {channelId, error}
- `MAGIC_LIST_TEMPLATE_DELETE` `0x0013000D` client -> server, Manage Channels there, its maker or server-wide: {channelId, templateId}
- `MAGIC_LIST_TEMPLATE_DELETE_RESPONSE` `0x1013000D` server -> client, {status, templateId} or {templateId, error}
- `MAGIC_LIST_TEMPLATE_APPLY` `0x0013000E` client -> server, Manage Channels and Create List Items: {channelId, content, columnIds, labelIds, items: [{column, label?, title, content, checks}]}
- `MAGIC_LIST_TEMPLATE_APPLY_RESPONSE` `0x1013000E` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_LIST_UPDATE` `0x20130001` server -> those who see the list, {channelId, change, ...}: "item": item: ItemInfo without "voted"; "deleted": itemId; "moved": places: [{id, column, position}]; "vote": itemId, votes, userId, on; "settings": ask again

### Calendars (0x15)

A calendar channel's events (model/Events.h). An event's title and words are sealed; when it happens, how it repeats, its colour, the channel it is in and the shape of its questions are not. Times are UTC milliseconds. Events are added with Create Events, changed and cancelled by their organiser or Manage Events. Answers ("going", "maybe", "cant") are per occurrence, with Send Messages; what one said to the event's questions is read by its organiser and Manage Events.

- `MAGIC_EVENT_LIST` `0x00150001` client -> server, View Channel: {channelId, from, to} (at most 62 days)
- `MAGIC_EVENT_LIST_RESPONSE` `0x10150001` server -> client, {status, channelId, from, to, events: [EventInfo], rsvps: [{eventId, occurrence, going, maybe, cant}], mine: [{eventId, occurrence, status}]} or {channelId, error}
- `MAGIC_EVENT_GET` `0x00150002` client -> server, View Channel: {eventId, occurrence}
- `MAGIC_EVENT_GET_RESPONSE` `0x10150002` server -> client, {status, event: EventInfo, content, occurrence, going: [userId], maybe: [userId], cant: [userId], counts: {going, maybe, cant}, mine?: {status, answers}, mayReadAnswers, threadReplies?} or {eventId, error}
- `MAGIC_EVENT_CREATE` `0x00150003` client -> server, Create Events: {channelId, title, content, start, end, allDay, repeat, until?, zone, colour, placeChannelId?, placeRoomId? (a permanent room of that voice channel), spec?}
- `MAGIC_EVENT_CREATE_RESPONSE` `0x10150003` server -> client, {status, channelId, eventId} or {channelId, error}
- `MAGIC_EVENT_EDIT` `0x00150004` client -> server, its organiser or Manage Events: {eventId, and what CREATE takes but channelId}
- `MAGIC_EVENT_EDIT_RESPONSE` `0x10150004` server -> client, {status, eventId} or {eventId, error}
- `MAGIC_EVENT_DELETE` `0x00150005` client -> server, its organiser or Manage Events: {eventId}
- `MAGIC_EVENT_DELETE_RESPONSE` `0x10150005` server -> client, {status, eventId} or {eventId, error}
- `MAGIC_EVENT_RSVP` `0x00150006` client -> server, Send Messages: {eventId, occurrence, status: going|maybe|cant|"" (taken back), answers?}
- `MAGIC_EVENT_RSVP_RESPONSE` `0x10150006` server -> client, {status, eventId, occurrence} or {eventId, error}
- `MAGIC_EVENT_ANSWERS` `0x00150007` client -> server, its organiser or Manage Events: {eventId, occurrence, offset?}
- `MAGIC_EVENT_ANSWERS_RESPONSE` `0x10150007` server -> client, {status, eventId, occurrence, offset, responses: [{userId, status, answers, at}], total} or {eventId, error}
- `MAGIC_EVENT_THREAD` `0x00150008` client -> server, View Channel (Send Messages to start it): {eventId, name}: its discussion, made if need be
- `MAGIC_EVENT_THREAD_RESPONSE` `0x10150008` server -> client, {status, eventId, threadId} or {eventId, error}
- `MAGIC_EVENT_UPDATE` `0x20150001` server -> those who see the calendar, {channelId, change, ...}: "event": event: EventInfo; "deleted": eventId; "rsvp": eventId, occurrence, going, maybe, cant, userId, status

### Scheduling (0x16)

A scheduling channel's availability poll (model/Scheduling.h): one open at a time, its slots worked out by the server when it is made. Its title is sealed; its slots and who is free in them are not. A poll is started with Create Events, closed or replaced by whoever started it or Manage Events, and answered with Send Messages. "Remind them" tells those who may answer and have not, at most once every 12 hours per poll.

- `MAGIC_SCHED_GET` `0x00160001` client -> server, View Channel: {channelId}
- `MAGIC_SCHED_GET_RESPONSE` `0x10160001` server -> client, {status, channelId, poll?: PollInfo, counts: [n per slot], answers: [{userId, free}], answersComplete, mine?: free, answered, notYet: [userId], notYetCount, history: [PastPoll], mayChange} or {channelId, error}
- `MAGIC_SCHED_CREATE` `0x00160002` client -> server, Create Events: {channelId, title, zone, firstDay: yyyy-MM-dd, days, from, to (minutes of the day), closesAt?}; replaces the open poll
- `MAGIC_SCHED_CREATE_RESPONSE` `0x10160002` server -> client, {status, channelId, pollId} or {channelId, error}
- `MAGIC_SCHED_ANSWER` `0x00160003` client -> server, Send Messages: {pollId, free: base64 bitmap}
- `MAGIC_SCHED_ANSWER_RESPONSE` `0x10160003` server -> client, {status, pollId} or {pollId, error}
- `MAGIC_SCHED_CLOSE` `0x00160004` client -> server, its asker or Manage Events: {pollId}
- `MAGIC_SCHED_CLOSE_RESPONSE` `0x10160004` server -> client, {status, pollId} or {pollId, error}
- `MAGIC_SCHED_REMIND` `0x00160005` client -> server, its asker or Manage Events: {pollId}
- `MAGIC_SCHED_REMIND_RESPONSE` `0x10160005` server -> client, {status, pollId, remindedAt} or {pollId, error, retryAt?}
- `MAGIC_SCHED_UPDATE` `0x20160001` server -> those who see the channel, {channelId, change, ...}: "poll": poll: PollInfo (new, closed or replaced: ask again); "answer": pollId, userId, free
- `MAGIC_SCHED_REMINDED` `0x20160002` server -> those who may answer in the channel and have not, {channelId, pollId, title, askedBy}

### Server templates (0x17)

The owner imports a server template made in another app. The client reads that app's JSON and sends what to make as a model::tmpl::Plan (Template.h): roles, categories, channels and their overwrites, named by references. The server checks it whole, applies it, and answers with the id each reference got. Replace, which removes the categories and channels there were, is only offered while no channel holds anything.

- `MAGIC_TEMPLATE_STATE` `0x00170001` client -> server, the owner: {}
- `MAGIC_TEMPLATE_STATE_RESPONSE` `0x10170001` server -> client, {status, replaceAllowed} or {error}
- `MAGIC_TEMPLATE_IMPORT` `0x00170002` client -> server, the owner: a Plan
- `MAGIC_TEMPLATE_IMPORT_RESPONSE` `0x10170002` server -> client, {status, roles, categories, channels: {ref: id}, replaced} or {error, name?, retryAfterSeconds?}

### Reflexes (0x18)

Things the server does on its own when something happens (model/Reflex.h). Everything here needs Manage Reflexes. A reflex acts with the permissions of whoever saved it last; saving checks the saver may do every step, and every run checks again. A summary is a reflex without its message texts:

```text
  {id, name, persona, picture, enabled, trigger: {kind, role?, cooldown?},
   steps: [{kind, channel?, role?, seconds?}], saver, updatedAt,
   pausedUntil?, pause?: {reason, args}, lastRun?, runs7d}
```

pausedUntil is ms since the epoch, 0 for "until saved again"; a pause is absent while it runs normally. A reason is RATE (ran too often), FAILING (three failed runs in a row), SAVER_LEFT, SAVER_BANNED or SAVER_LOST (args: {permission} or {role}, what the saver can no longer do).

- `MAGIC_REFLEX_LIST` `0x00180001` client -> server, {}
- `MAGIC_REFLEX_LIST_RESPONSE` `0x10180001` server -> client, {status, reflexes: [summary], pausedAll, limit} or {error}
- `MAGIC_REFLEX_GET` `0x00180002` client -> server, {id}
- `MAGIC_REFLEX_GET_RESPONSE` `0x10180002` server -> client, {status, id, definition, summary} or {id, error}
- `MAGIC_REFLEX_SAVE` `0x00180003` client -> server, {id?, definition, enabled, picture?, confirmEveryone?, ref?}: no id makes one; picture is a PNG as base64, "" for the standard one, absent to keep it; ref, the client's own name for the request, comes back in the answer
- `MAGIC_REFLEX_SAVE_RESPONSE` `0x10180003` server -> client, {status, id, ref?} or {error, where?, permission?, role?, channel?, ref?}
- `MAGIC_REFLEX_DELETE` `0x00180004` client -> server, {id}
- `MAGIC_REFLEX_DELETE_RESPONSE` `0x10180004` server -> client, {status, id} or {id, error}
- `MAGIC_REFLEX_ENABLE` `0x00180005` client -> server, {id, enabled, confirmEveryone?}: switching one on also lifts its pause, and is checked as a save is (NEEDS_CONFIRM)
- `MAGIC_REFLEX_ENABLE_RESPONSE` `0x10180005` server -> client, {status, id, enabled} or {id, error, where?, ...}
- `MAGIC_REFLEX_PAUSE_ALL` `0x00180006` client -> server, {paused}
- `MAGIC_REFLEX_PAUSE_ALL_RESPONSE` `0x10180006` server -> client, {status, paused} or {error}
- `MAGIC_REFLEX_CHANGED` `0x20180001` server -> everyone online with Manage Reflexes, {reflexes: [summary], pausedAll, limit}
- `MAGIC_REFLEX_NOTICE` `0x20180002` server -> everyone online with Manage Reflexes, {id, name, reason, args}: one paused itself

Using them, for anyone: commands and actions are offered only to those who may use them, and every use is checked again. Option values are checked against the option's rules each time: {name: value}, value a string (text, choice, an id for member/role/channel), a number, or a bool (yes/no).

- `MAGIC_REFLEX_COMMANDS` `0x00180007` client -> server, {channelId}
- `MAGIC_REFLEX_COMMANDS_RESPONSE` `0x10180007` server -> client, {status, channelId, commands: [{name, description, options}]} or {channelId, error}
- `MAGIC_REFLEX_COMMAND` `0x00180008` client -> server, {channelId, name, options: {}}
- `MAGIC_REFLEX_COMMAND_RESPONSE` `0x10180008` server -> client, {status, name} or {name, error, option?, retryAfter?}
- `MAGIC_REFLEX_ACTIONS` `0x00180009` client -> server, {}
- `MAGIC_REFLEX_ACTIONS_RESPONSE` `0x10180009` server -> client, {status, messages: [{id, label}], members: [{id, label}]} or {error}; also sent to everyone online when reflexes change
- `MAGIC_REFLEX_ACTION` `0x0018000A` client -> server, {id, messageId} or {id, userId}
- `MAGIC_REFLEX_ACTION_RESPONSE` `0x1018000A` server -> client, {status, id} or {id, error, retryAfter?}
- `MAGIC_REFLEX_EPHEMERAL` `0x20180003` server -> the one who used it, {channelId, reflex: {id, name, picture}, text, at, invocation?}: an answer only they see; never kept

#### Test runs, history, schedules, versions and saved values

Test runs and history, schedules, versions, saved values. Managers only (Manage Reflexes).

- `MAGIC_REFLEX_TEST` `0x0018000B` client -> server, {definition, pretend: {member?, options?, text?}}: run dry
- `MAGIC_REFLEX_TEST_RESPONSE` `0x1018000B` server -> client, {status, results: [{where, step?, what, args, text?}]} or {error, where?, ...}
- `MAGIC_REFLEX_HISTORY` `0x0018000C` client -> server, {id}; no id for the last runs of every reflex
- `MAGIC_REFLEX_HISTORY_RESPONSE` `0x1018000C` server -> client, {status, id, runs: [{id, reflex, at, trigger, member, actor, state, step?, reason?, args?, due?}]} or {id, error}
- `MAGIC_REFLEX_STOP_RUN` `0x0018000D` client -> server, {id, runId}: a waiting run stops
- `MAGIC_REFLEX_STOP_RUN_RESPONSE` `0x1018000D` server -> client, {status, id, runId} or {error}
- `MAGIC_REFLEX_RUN_AGAIN` `0x0018000E` client -> server, {id, runId}: what set it off, once more
- `MAGIC_REFLEX_RUN_AGAIN_RESPONSE` `0x1018000E` server -> client, {status, id} or {error}
- `MAGIC_REFLEX_RUN_NOW` `0x0018000F` client -> server, {id}: a schedule, now
- `MAGIC_REFLEX_RUN_NOW_RESPONSE` `0x1018000F` server -> client, {status, id} or {error}
- `MAGIC_REFLEX_VERSIONS` `0x00180010` client -> server, {id}
- `MAGIC_REFLEX_VERSIONS_RESPONSE` `0x10180010` server -> client, {status, id, versions: [{n, at, saver, enabled, changes}]} or {error}
- `MAGIC_REFLEX_VERSION` `0x00180011` client -> server, {id, n}
- `MAGIC_REFLEX_VERSION_RESPONSE` `0x10180011` server -> client, {status, id, n, definition, enabled} or {error}
- `MAGIC_REFLEX_RESTORE` `0x00180012` client -> server, {id, n, confirmEveryone?}: saved again as a new version
- `MAGIC_REFLEX_RESTORE_RESPONSE` `0x10180012` server -> client, {status, id} or {error, where?, ...}
- `MAGIC_REFLEX_VALUES` `0x00180013` client -> server, {}
- `MAGIC_REFLEX_VALUES_RESPONSE` `0x10180013` server -> client, {status, values: [{id, key, kind, scope, min, max, start, count, usedBy}], limit} or {error}
- `MAGIC_REFLEX_VALUE_ENTRIES` `0x00180014` client -> server, {id}
- `MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE` `0x10180014` server -> client, {status, id, entries: [{user, number?, lines?, changedMs, by}]} or {error}
- `MAGIC_REFLEX_VALUE_SAVE` `0x00180015` client -> server, {id?, key, kind, scope, min?, max?, start?, ref?}
- `MAGIC_REFLEX_VALUE_SAVE_RESPONSE` `0x10180015` server -> client, {status, id, ref?} or {error, usedBy?, ref?}
- `MAGIC_REFLEX_VALUE_DELETE` `0x00180016` client -> server, {id}
- `MAGIC_REFLEX_VALUE_DELETE_RESPONSE` `0x10180016` server -> client, {status, id} or {error, usedBy?}
- `MAGIC_REFLEX_VALUE_SET` `0x00180017` client -> server, {id, user, number? | removeLine? | reset?}: by hand, audited
- `MAGIC_REFLEX_VALUE_SET_RESPONSE` `0x10180017` server -> client, {status, id, user} or {error}

#### Buttons and forms

Buttons under reflex posts, forms a reflex asks with.

#### Named saves, and what switching a reflex on does

Saves name themselves (ref), switching a reflex on asks what saving it does (confirmEveryone).

- `MAGIC_REFLEX_BUTTON` `0x00180018` client -> server, {messageId, button}: a press, checked against who may press
- `MAGIC_REFLEX_BUTTON_RESPONSE` `0x10180018` server -> client, {status, messageId} or {error, retryAfterSeconds?}
- `MAGIC_REFLEX_FORM_ANSWER` `0x00180019` client -> server, {runId, answers: [{q, text|picks|number|date|scale}]}
- `MAGIC_REFLEX_FORM_ANSWER_RESPONSE` `0x10180019` server -> client, {status, runId} or {error}
- `MAGIC_REFLEX_FORM_CANCEL` `0x0018001A` client -> server, {runId}: closed unanswered
- `MAGIC_REFLEX_FORM_CANCEL_RESPONSE` `0x1018001A` server -> client, {status, runId} or {error}
- `MAGIC_REFLEX_FORM` `0x20180004` server -> whom it asks, {runId, reflex: {id, name, picture}, form, until}
- `MAGIC_REFLEX_POST_UPDATE` `0x20180005` server -> the channel's viewers, {channelId, messageId, card: {decided?}}

#### Role dropdowns under reflex posts

A dropdown of roles under a reflex post (card.menu {placeholder, multiple, roles, who}).

- `MAGIC_REFLEX_PICK` `0x0018001B` client -> server, {messageId, roles: [ids]}: what they want of its roles now
- `MAGIC_REFLEX_PICK_RESPONSE` `0x1018001B` server -> client, {status, messageId} or {error, messageId, retryAfterSeconds?}

#### A calendar's events to pick from

"A calendar event is about to start" may name events (trigger.events, up to 25 ids, empty for every event of the calendars it watches). EVENTS lists the events of a calendar that are not over (a repeating one until its end), the earliest first, at most 200; with ids it names those instead, the ones gone or from another calendar in missing. Titles are sealed with the calendar's key. Needs Manage Reflexes and View Channel of the calendar. Errors: FORBIDDEN, CHANNEL_NOT_FOUND, INVALID_FORMAT, RATE_LIMITED.

- `MAGIC_REFLEX_EVENTS` `0x0018001C` client -> server, {channelId, ids?: [eventId]}
- `MAGIC_REFLEX_EVENTS_RESPONSE` `0x1018001C` server -> client, {status, channelId, events: [{id, title, start, end, allDay, repeat, until, zone}], more?, missing?: [eventId]} or {channelId, error}

#### Channels reflexes make

Two steps, create_channel and delete_channel; a post or a lock may name the channel the run is in ("here") or the one it made ("new") with "into". A channel a reflex made is private to those it was made for, carries the reflex's id in the channel tree for those who manage channels ("reflex"), and has its permissions set by the reflex until it is taken over: permission edits on it are refused with REFLEX_CHANNEL. TAKEOVER hands it to the administrators for good (Manage Channels, and the channel seen): no reflex may then delete or lock it. Errors: FORBIDDEN, NOT_FOUND (also for a channel not seen), INVALID_FORMAT, RATE_LIMITED. The server settings reflexChannels (0 or 1, off), reflexChannelsServer (200), reflexChannelsPerReflex (50) and reflexChannelWait (30 s) may be changed by the owner alone. A private reply of a refused run carries notice (CHANNELS_OFF, ALREADY_OPEN, TOO_FAST, CHANNEL_LIMIT, NO_CHAIN) and, for ALREADY_OPEN, the open channel's id in channel.

- `MAGIC_REFLEX_CHANNEL_TAKEOVER` `0x0018001D` client -> server, {channelId}
- `MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE` `0x1018001D` server -> client, {status, channelId} or {channelId, error}

#### Menu action icons

A menu action's icon (trigger.icon, a name from a fixed list; ACTIONS items carry it).

### Media (0x14)

A media channel's pictures, videos, sounds and links (model/Media.h). An item is MAGIC_CHAT_SEND with kind "media" at the top of a media channel, with Create Posts: {content, channelId, kind, media: picture|video|audio|link, attachments}. Its content is sealed; what it is, the message's target, is not. New, edited, deleted and reacted-to items reach those who see the channel as any message does; an item's comments are a thread started from it.

- `MAGIC_MEDIA_LIST` `0x00140001` client -> server, View Channel: {channelId, filter: all|picture|video|audio|link, before?, ref?}
- `MAGIC_MEDIA_LIST_RESPONSE` `0x10140001` server -> client, {status, channelId, filter, before, items: [message], more, ref?} or {channelId, error, ref?}

#### Sounds and albums

Sounds (media: audio, the file and an optional cover) and albums. An album's name is sealed under the channel's key; what it holds, by item id and kind, is not. Making one needs Create media; changing or deleting it, being its maker or Manage media (audited when not its maker). 100 albums a channel, 200 items each; a deleted item leaves them all.

- `MAGIC_MEDIA_ALBUMS` `0x00140002` client -> server, View Channel: {channelId}
- `MAGIC_MEDIA_ALBUMS_RESPONSE` `0x10140002` server -> client, {status, channelId, albums: [{id, name, makerId, coverId, count, counts: {picture, video, audio, link}}], mayCreate} or {channelId, error}
- `MAGIC_MEDIA_ALBUM` `0x00140003` client -> server, View Channel: {albumId}
- `MAGIC_MEDIA_ALBUM_RESPONSE` `0x10140003` server -> client, {status, album: {id, channelId, name, makerId, coverId, items: [id]}, items: [message], mayEdit} or {albumId, error}
- `MAGIC_MEDIA_ALBUM_EDIT` `0x00140004` client -> server, {op: create, channelId, name, itemIds? (sounds only)} | {op: rename, albumId, name} | {op: cover, albumId, itemId ("0" none) | attachmentId, picture} | {op: add, albumId, itemIds (sounds only)} | {op: remove, albumId, itemId} | {op: move, albumId, itemId, to} | {op: delete, albumId}
- `MAGIC_MEDIA_ALBUM_EDIT_RESPONSE` `0x10140004` server -> client, {status, op, albumId} or {op, albumId?, error}
- `MAGIC_MEDIA_ALBUM_UPDATE` `0x10140005` server -> client, to those who see the channel: {channelId, albumId, gone?}: ask again

### Watch together (0x1B)

#### Watch sessions

A video from a media channel, played in step in a streaming channel's call. The server keeps {item, position, playing, host} and relays changes; every viewer downloads and decrypts its own copy, so no video goes through it. Starting one needs Share screen in the streaming channel and View there and in the media channel; only those in the call take part. One session a channel; it ends when its host stops it, leaves the call, or the item is deleted. Positions are the server's, with its time, so clients correct their drift.

- `MAGIC_WATCH_START` `0x001B0001` client -> server, in the call: {channelId, sourceChannelId, itemId, durationMs}: the host picks, or picks another
- `MAGIC_WATCH_START_RESPONSE` `0x101B0001` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_WATCH_CONTROL` `0x001B0002` client -> server, {channelId, action: play|pause|seek, positionMs?}: the host; play and pause by anyone while everyonePause
- `MAGIC_WATCH_CONTROL_RESPONSE` `0x101B0002` server -> client, {status, channelId, action} or {channelId, action, error}
- `MAGIC_WATCH_SETTINGS` `0x001B0003` client -> server, {channelId, everyonePause}: the host
- `MAGIC_WATCH_SETTINGS_RESPONSE` `0x101B0003` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_WATCH_STATUS` `0x001B0004` client -> server, {channelId, load: loading|ready|failed, percent}: how far one's own copy is
- `MAGIC_WATCH_STATUS_RESPONSE` `0x101B0004` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_WATCH_STOP` `0x001B0005` client -> server, {channelId}: the host, or a moderator (Mute members there; audited)
- `MAGIC_WATCH_STOP_RESPONSE` `0x101B0005` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_WATCH_GET` `0x001B0006` client -> server, {channelId}: the session there, as MAGIC_WATCH_STATE has it
- `MAGIC_WATCH_GET_RESPONSE` `0x101B0006` server -> client, {status, ...state} or {channelId, error}
- `MAGIC_WATCH_STATE` `0x201B0001` server -> the call's members, {channelId, active, itemId, sourceChannelId, hostId, positionMs, atMs, serverNowMs, playing, everyonePause, durationMs, viewers: {userId: {load, percent}}, mayView, item?: message}; the item only to those who see its channel itemId and sourceChannelId only with mayView; a change of viewers' loading alone is {channelId, viewers, viewersOnly: true}

### Plexus (0x1C)

Server Settings › Plexus (Administrator or owner). Addresses are host[:port], resolved like the client's connect-by-name (_synapsys._tcp); fingerprints are the server identity fingerprint (identityFingerprint()).

- `MAGIC_PLEXUS_LINKS_FETCH` `0x001C0001` client -> server, {}
- `MAGIC_PLEXUS_LINKS_FETCH_RESPONSE` `0x101C0001` server -> client, {status, ownFingerprint, max, links:[{alias, address, fingerprint, state, since, lastError, features:[], queued, oldestQueuedMs, paused, autoPaused, pendingFingerprint}], blockedServers:[{fingerprint, alias, since}]} or {error}
- `MAGIC_PLEXUS_LINK_ADD` `0x001C0002` client -> server, {alias, address, fingerprint}
- `MAGIC_PLEXUS_LINK_ADD_RESPONSE` `0x101C0002` server -> client, {status, alias} or {alias, error}
- `MAGIC_PLEXUS_LINK_REMOVE` `0x001C0003` client -> server, {alias}
- `MAGIC_PLEXUS_LINK_REMOVE_RESPONSE` `0x101C0003` server -> client, {status, alias} or {alias, error}
- `MAGIC_PLEXUS_LINK_PAUSE` `0x001C0004` client -> server, {alias, paused}
- `MAGIC_PLEXUS_LINK_PAUSE_RESPONSE` `0x101C0004` server -> client, {status, alias, paused} or {alias, error}
- `MAGIC_PLEXUS_LINK_APPROVE` `0x001C0005` client -> server, {alias, fingerprint}: the pending key, as compared with its operator, to take it; the pinned key to keep it and drop the pending one
- `MAGIC_PLEXUS_LINK_APPROVE_RESPONSE` `0x101C0005` server -> client, {status, alias} or {alias, error}
- `MAGIC_PLEXUS_SERVER_BLOCK` `0x001C0006` client -> server, {fingerprint, blocked}: cuts and refuses a server, linked or not
- `MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE` `0x101C0006` server -> client, {status, fingerprint, blocked} or {fingerprint, error}
- `MAGIC_PLEXUS_USER_BLOCK` `0x001C0007` client -> server, {fingerprint|alias (one), name|userId (one), blocked}: an operator blocks one remote person
- `MAGIC_PLEXUS_USER_BLOCK_RESPONSE` `0x101C0007` server -> client, {status, blocked, fingerprint, userId} or {error, blocked} (INVALID_FORMAT, NOT_FOUND, NAME_UNKNOWN, NAME_AMBIGUOUS, TOO_MANY, NO_PERMISSION, RATE_LIMITED, NOT_CONNECTED, SERVER_ERROR); success → LINKS_CHANGED. On the console a person is a name or #userId.
- `MAGIC_PLEXUS_LINKS_CHANGED` `0x201C0001` server -> those allowed to see the page, {}: fetch again

LINKS_FETCH_RESPONSE also carries blockedUsers:[{fingerprint, alias, userId, name, since}].

#### Cross-server DMs

A remote person is (their server's identity key, their userId) as binds it into the DM associated data; on the wire the server is named by its 64-hex fingerprint. The existing 0xEE frames take an optional `toServer` (client -> home server), `fromServer` (home server -> client) or `server` (fetches): a frame without one is local and keeps its local shape; a frame with one is remote and is never read as local. The home server adds `alias` (its operator's name for that server) on frames to the client, for display only. Remote sends and edits carry a required `sendId` (16 random bytes, base64) that the status below names; DM_REQUEST to a remote person carries `first` (the first message, one ciphertext per device, as DM_MESSAGE_SEND has them); remote DM_REQUEST and DM_ACCEPT reach the client with `fromName` (the sender's username on its server, as its home server vouches). Errors on remote frames: NOT_LINKED, NOT_SUPPORTED (the peer has no dm/v1), PEER_UNREACHABLE, NOT_FOUND, PEER_LOG_FORKED, NO_DM_SESSION, RATE_LIMITED. NOT_FOUND is the same for a name that does not exist and one that takes no requests from other servers.

- `MAGIC_PLEXUS_PEERS_FETCH` `0x001C0020` client -> server, {}
- `MAGIC_PLEXUS_PEERS_FETCH_RESPONSE` `0x101C0020` server -> client, {status, servers:[{alias, fingerprint, serverKey, up, dm, logForked}]}
- `MAGIC_PLEXUS_PEERS_CHANGED` `0x201C0020` server -> every member online, {}: fetch again
- `MAGIC_PLEXUS_DM_LOOKUP` `0x001C0021` client -> server, {server, name, knownSize}: a person by name on a linked server
- `MAGIC_PLEXUS_DM_LOOKUP_RESPONSE` `0x101C0021` server -> client, {server, alias, name, status: found|notFound|notLinked|unreachable|notSupported| rateLimited|logForked, ...found: PREKEY_BUNDLE_RESPONSE's fields (userId, keys, list, devices, log proofs; no one-time prekeys for strangers), witness:{sth} (the peer's head as the home server holds it), consistency:{from, to, proof} (from knownSize), witnessConsistency:{proof}}
- `MAGIC_PLEXUS_DM_STATUS` `0x201C0022` server -> client, {toServer, toUserId, sendId, state: delivered|expired|refused, error?}; kept in the sender's control mailbox until acked, like other controls
- `MAGIC_PLEXUS_REQUESTS_SET` `0x001C0023` client -> server, {mode?: linked|off, profile?: everyone|nobody} (at least one): User Settings › Privacy › Requests from other servers, and who on linked servers sees the banner, bio and custom status (everyone, the default, or nobody; name and picture always)
- `MAGIC_PLEXUS_REQUESTS_SET_RESPONSE` `0x101C0023` server -> client, {status, mode, profile} or {error}; the login profile carries plexusRequests and plexusProfile

#### Files, profiles, blocks and forgetting across links (link feature dm/v2)

- Files: ATTACH_BEGIN takes `toServer` (+ toUserId) for a remote person; remote DM_MESSAGE_SEND / EDIT take `files:[attachmentId]` (at most 10, finished uploads of the sender for that pair). The home server pushes each file before the message over the link; the person's server parks it under the id hex(BLAKE2b-128("SynapSYS/plexus/file/v1" || senderServerFingerprint (32 raw bytes) || fileId (16 raw bytes))) and the recipient's client rewrites the ids in the decrypted markup to that id before history (test vector:

```text
  fingerprint 00 01 .. 1f, fileId f0 .. ff -> fcf4e679abb16afc03d0ac570f003cf8). The remote limit is
  min(own MAX_ATTACHMENT_MB, the peer's, PLEXUS_QUEUE_MAX_MB / 4): PEERS servers carry `maxFileMb` (0 = no files).
```

- Blocks: BLOCK_SET / BLOCK_SET_RESPONSE / BLOCKS_CHANGED and the login `blocks` list take `server` (+ userId) for a remote person; PEERS servers carry `iconHash` (the server's icon, fetched like avatars) and `name`. BLOCK_SET_RESPONSE remote: {status, server, alias, userId} or {error, server, userId} (INVALID_FORMAT, RATE_LIMITED + retryAfterSeconds, NOT_LINKED, BLOCK_LIMIT, SERVER_ERROR); BLOCKS_CHANGED remote: {server, alias, userId, blocked, at}; login `blocks` remote entries {server, alias, userId, at} follow the local ones. AVATAR_REQUEST also answers remote profile avatars (only to members who began or accepted that conversation) and linked servers' icon hashes. - Errors: ATTACH_BEGIN with toServer: NOT_LINKED, NOT_SUPPORTED, NO_DM_SESSION, BLOCKED_BY_YOU, ATTACHMENT_TOO_LARGE, DEVICE_NOT_LINKED, INVALID_USER_ID; remote sends with `files`: ATTACHMENT_INVALID, NOT_SUPPORTED, PEER_UNREACHABLE (file budget), SERVER_BUSY; STATUS refused adds FILE_MISSING, FILE_TOO_LARGE, MAILBOX_FULL. - Remote DM_SESSION_END deliveries may carry `forgotten: true` (the person's account is gone there) or `by: "server"` (this server's operator blocked them); those two carry no fromDeviceId.

- `MAGIC_PLEXUS_PROFILES_FETCH` `0x001C0024` client -> server, {server, userIds:[≤100]}: cached profiles of remote people one has a conversation with
- `MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE` `0x101C0024` server -> client, {status, server, alias, profiles:[{userId, username, displayName, avatarHash, bio?, customStatus?, bannerHash?}]} or {server, error: INVALID_FORMAT|NOT_LINKED}; bio, customStatus and bannerHash only from a link that agreed profile/v1 and a person who shares them (their PLEXUS_REQUESTS_SET profile everyone); the banner is fetched by its hash with MAGIC_AVATAR_REQUEST, as pictures are
- `MAGIC_PLEXUS_PROFILE_CHANGED` `0x201C0024` server -> members with a conversation, {server, alias, userId, username, displayName, avatarHash, bio?, customStatus?, bannerHash?}. Link feature profile/v1: the dm/profile/v1 item gains bio?, customStatus? and banner? (base64, at most a picture's 1 MiB), sent only for a person who shares them; the receiving server cleans bio and status as it cleans its own, rebuilds the banner and keeps only what hashes as sent

#### A canceled request

The sender ends it with DM_SESSION_END (local) or the remote END; the asked person's devices drop it without a word. An accept that finds no request left (canceled, or the requester gone) is answered MAGIC_ERROR {error:"NO_REQUEST", toUserId}, with toServer for a remote pair; the device drops the request quietly. An accept for a pair already accepted (by another device of the same person) still gets no answer.

#### DM calls across links (link feature call/v1)

A call lives on ONE server's LiveKit: the caller's when it has voice and the peer's server announces a relay, else the peer's when it hosts and the caller's has a relay; the ring (inside the conversation) carries host: caller|callee. The member whose server does not host never reaches the host: signalling goes client -> home server -> link (PLEXUS_LINK_LIVE) -> host's LiveKit, media only through the home server's TURN relay (coturn), which forwards only to linked servers' media addresses. The call key stays in the ring. CALL_DM_TICKET for a remote peer: {peerId, toServer, callId (32 hex), host: here|there}. here (this server hosts): {status, toServer, peerId, callId, url, token, expiresAt, tlsPins?}; room x<linkId>_<member>_<remote>. there (the peer's hosts): {status, toServer, peerId, callId, tunnel:true, relay:{urls:[turn:...], username, credential}, expiresAt}; the client gives LiveKit ws://127.0.0.1 through PLEXUS_CALL_TUNNEL, a placeholder token, single_peer_connection off, RELAY only with exactly these ICE servers. The host mints the real token per tunnel connection (60 s); the tunnel carries LiveKit's own refreshed tokens back unread, so the host removes any r... participant in an x... room that has no live call on every sweep (a token taken out of the tunnel buys at most one sweep). TURN REST credentials: username "<expiry>:<callId>", credential base64(HMAC-SHA1(TURN_SECRET, username)), 8 h. Test vector: secret "synapsys-17g4-test-secret", username "2524608000:0123456789abcdef0123456789abcdef" -> "pO89MyA1AN1H4FTILHyMfBsi8Yc=". A remote participant's identity at the host is r<serverTag hex32>-<userId>.<slot hex32> (the DM store key plus a per-call slot); the host's member keeps u<id>.<deviceId>. Errors besides the DM call ones: NOT_LINKED, NOT_SUPPORTED (no call/v1, or the needed host/relay is missing), PEER_UNREACHABLE (link down), CALL_UNAVAILABLE (no accepted conversation, a block either way, or the host refuses: one answer for all), RELAY_UNAVAILABLE, CALLS_FULL, RATE_LIMITED. PEERS_FETCH servers gain calls:{host, relay} (what that server offers to this one); the login profile carries this server's own calls:{host, relay}.

- `MAGIC_PLEXUS_CALL_TUNNEL` `0x001C0025` either way, {callId, conn: 1-4, op: open|data|close, data?: base64 ≤48 KiB}: one LiveKit signal connection of a call hosted elsewhere; open carries the request head (only GET /rtc and /rtc/validate; /rtc/v1 is refused; os, os_version, device_model, sdk details are dropped by the client and again by the host)
- `MAGIC_PLEXUS_CALL_ENDED` `0x201C0025` server -> client, {server, callId, reason: link|host|blocked|time|relay}: the call hosted elsewhere is gone; its tunnel connections are closed

#### Server to server

On a link only, never from a client. The dialing server is the SecureLayer client and pins the other's identity key by its fingerprint. The dialer signs first, so an answerer reveals nothing to a server that cannot prove a pinned key: its HELLO signature is plexusLinkMessage(dialerKey, answererKey, dialerNonce, binding). The answerer signs over the dialer's nonce, the dialer then over the answerer's.

- `MAGIC_PLEXUS_LINK_HELLO` `0x001C0010` dialer -> answerer, {serverKey, nonce, epoch, signature, linkVersions:[min, max], features:[], maxAttachmentMb, limits:{itemsPerSecond, mbPerMinute}}: what this side takes in; each paces to the lower of both
- `MAGIC_PLEXUS_LINK_HELLO_RESPONSE` `0x101C0010` answerer -> dialer, {serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits}; an unpinned, blocked or paused dialer, or a bad signature, gets no answer: the connection closes as for a malformed frame. epoch (16 bytes) changes when a side removes and adds the link again.
- `MAGIC_PLEXUS_LINK_CONFIRM` `0x001C0011` dialer -> answerer, {signature}: the link is up
- `MAGIC_PLEXUS_LINK_FRAME` `0x001C0012` either way, {seq, kind, body, jump?}: one queued item; kinds per feature; jump: the first on a connection or after expired ones, taken past the gap
- `MAGIC_PLEXUS_LINK_ACK` `0x101C0012` either way, {upTo}: every seq up to it is taken and may leave the sender's queue
- `MAGIC_PLEXUS_LINK_PING` `0x001C0013` either way, {nonce}
- `MAGIC_PLEXUS_LINK_PONG` `0x101C0013` either way, {nonce}
- `MAGIC_PLEXUS_LINK_LIVE` `0x001C0014` either way, only to a peer announcing call/v1: {callId, op, ...}, never queued, dropped with the connection, before queued frames on the wire. ops: ticket {fromUserId, toUserId, slot} -> ticketAnswer {ok} or {error: CALL_UNAVAILABLE|CALLS_FULL|RATE_LIMITED}; open {conn, head}; data {conn, data}; close {conn}; end {reason}. While a call is live the link pings every 5 s and is dead after 15 s. Queued kind call/media/v1 {host, relay, ips:[public unicast, ≤4 v4 + ≤4 v6]}: sent at link up and on change; the relay allows exactly these.

### Plexus Hub (0x1D)

One shared space of channels that members of linked servers use together, each from their home server. The server that creates a hub (the host) holds its only copy: it orders posts, checks rights and keeps history, sealed like any channel. Taking-part servers keep no content on disk: only which hubs they take part in and which of their own members joined. A client only ever talks to its home server; for a hub hosted elsewhere the home server forwards over the link. Names: hub and channel ids are 32 lower-case hex digits, chosen by the host; postId and opId are 32 hex digits chosen by the author's client. A hub is named by (hostFp, hub): hostFp is the host's identity key fingerprint (64 hex), the empty string for "this server" (only in hostFp). A member is (fp, userId): fp = their home server's fingerprint, always 64 hex (the host's own fingerprint for its own members). Member cards: the home server signs hubMemberMessage() with its identity key when a member joins, so other clients can check the author key of every post against the author's server key (own server: known; linked servers: PEERS serverKey; any other server in the hub: the key the host reports for it, servers[].viaHost = true). Posts: the author's client signs hubPostMessage() with the account's identity signing key for post, edit, delete, react and unreact. The host checks every signature and stores it; every viewer's client checks posts, edits and deletes again and shows a failing one as one quiet row. Reaction counts are the host's (checked there, not shown signed). Post object: {seq, postId, author:{fp, userId}, time, stored, text, sig, edit?:{time, text, sig}, del?:{time, sig}, reactions:[{emoji, count, mine}]} (mine: for the member who asked, also in history pages fetched over a link); a deleted post keeps seq, postId, author and del, nothing else. Card object: {fp, userId, username, displayName, avatarHash, signPub (base64), issuedAt, cardSig (base64), bannerHash?, bio?, customStatus?}; cardSig covers username, displayName and avatarHash (and, version 2, bannerHash, bio and customStatus), so a client shows only what the card signs. Version 2 fields are set only for a member who shares them (PLEXUS_REQUESTS_SET profile everyone) and only for a host that agreed profile/v1 (or this server); each as the home server cleans it, else the card is refused; the host keeps the banner beside the picture and serves either by hash with HUB_AVATAR. Channel object: {id, name, type: text|announcement, position, last (newest seq, 0 for none)}; announcement channels take posts only from hub admins (: the hub's creator; see Hub roles below). Errors: INVALID_FORMAT, NOT_FOUND (no such hub, or not visible to this member), NOT_MEMBER, NOT_ALLOWED, CLOSED, HUB_FULL (MAX_HUB_MEMBERS), HUBS_FULL (MAX_HUBS_PER_SERVER), SERVERS_FULL (MAX_HUB_SERVERS), NOT_LINKED, NOT_SUPPORTED (no hub/v1 on that link), HOST_OFFLINE (a live fetch while the link is down, or no answer in 10 s), BAD_SIGNATURE, TOO_LONG, RATE_LIMITED, JOINS_STOPPED (the member's own server stopped its members joining that hub), PEER_UNREACHABLE (the link's queue to the host is full).

- `MAGIC_HUB_LIST` `0x001D0001` client -> server, {}: hubs this server takes part in or hosts, as this member sees them
- `MAGIC_HUB_LIST_RESPONSE` `0x101D0001` server -> client, {status, hubs:[{hub, hostFp, hostAlias, name, description, servers, members, channelCount, joined, joining, mayJoin, up, since, channels:[channel] (joined only)}]}
- `MAGIC_HUB_CHANGED` `0x201D0001` server -> members online, {}: the list, a joined hub's channels or a host's state changed
- `MAGIC_HUB_JOIN` `0x001D0002` client -> server, {hostFp, hub}: queued to the host; HUB_CHANGED when it answers
- `MAGIC_HUB_JOIN_RESPONSE` `0x101D0002` server -> client, {status: joined|queued, hostFp, hub} or {hostFp, hub, error}; also pushed later with {hostFp, hub, error} when the host refuses a queued join
- `MAGIC_HUB_LEAVE` `0x001D0003` client -> server, {hostFp, hub}
- `MAGIC_HUB_LEAVE_RESPONSE` `0x101D0003` server -> client, {status, hostFp, hub} or {hostFp, hub, error}
- `MAGIC_HUB_HISTORY` `0x001D0004` client -> server, {hostFp, hub, channel, before?: seq, limit ≤50}: newest first
- `MAGIC_HUB_HISTORY_RESPONSE` `0x101D0004` server -> client, {status, hostFp, hub, channel, posts:[post], cards:[card] (one per signing key of a post, edit or delete on the page: a member may appear more than once), more, oldest?} or {.., error}; a page may hold fewer than limit with more true (link frames are capped at 96 KiB); oldest: the seq of the page's last post as the host sent it, when the member's own server hid posts of it (an operator's block of their author), so the next page is asked for before it
- `MAGIC_HUB_MEMBERS` `0x001D0005` client -> server, {hostFp, hub, offset, limit ≤200}; a page may come back shorter: continue from offset + members.size() until total
- `MAGIC_HUB_MEMBERS_RESPONSE` `0x101D0005` server -> client, {status, hostFp, hub, total, admins:[{fp, userId}], servers:[{fp, alias, serverKey, name, iconHash, members, host, viaHost}], members:[card]}
- `MAGIC_HUB_OP` `0x001D0006` client -> server, {hostFp, hub, opId, op: post|edit|delete|react|unreact, channel, postId, time, text? (post, edit; ≤4000 chars), emoji? (react, unreact), sig}
- `MAGIC_HUB_OP_RESPONSE` `0x101D0006` server -> client, {status: stored|queued, hostFp, hub, opId, seq?} or {hostFp, hub, opId, error}
- `MAGIC_HUB_OP_STATE` `0x201D0006` server -> the author's devices, {hostFp, hub, opId, state: stored|refused|expired, seq?, error?}
- `MAGIC_HUB_UNSEND` `0x001D0007` client -> server, {hostFp, hub, opId}: drops an op still waiting in the link queue
- `MAGIC_HUB_UNSEND_RESPONSE` `0x101D0007` server -> client, {status, hostFp, hub, opId} or {.., error: NOT_FOUND (already sent)}
- `MAGIC_HUB_EVENT` `0x201D0007` server -> joined members online, {hostFp, hub, channel, kind: post|edit|delete|react, post, cards:[card] (the post's signing keys), card (this act's key), react: actor:{fp, userId}, emoji, on}; reactions[].mine is exact only for the host's own members (remote: false, set it from actor)
- `MAGIC_HUB_AVATAR` `0x001D0008` client -> server, {hostFp, hub, fp, userId, hash}: a member's picture, from the host
- `MAGIC_HUB_AVATAR_RESPONSE` `0x101D0008` server -> client, {status, hostFp, hub, fp, userId, hash, data (base64)} or {.., error}

Server Settings › Plexus › Hubs (Administrator or owner of this server). A taking-part operator answers invites, leaves, stops its members joining; the host operator creates, invites, removes servers, closes, and keeps the channels.

- `MAGIC_HUB_ADMIN_FETCH` `0x001D0020` client -> server, {}
- `MAGIC_HUB_ADMIN_FETCH_RESPONSE` `0x101D0020` server -> client, {status, maxHosted, maxMembers, maxServers, invites:[{hostFp, hostAlias, hub, name, servers, invitedAt}], taking:[{hostFp, hostAlias, hub, name, servers, localMembers, mayJoin, up}], hosted:[{hub, name, description, members, channels:[channel], servers:[{fp, alias, state: host|invited|member, members, since}]}]}
- `MAGIC_HUB_ADMIN_CHANGED` `0x201D0020` server -> those allowed to see the page, {}: fetch again
- `MAGIC_HUB_NEW` `0x001D0021` client -> server, {name ≤64, description ≤300}: hosted here, with one text channel "lobby"
- `MAGIC_HUB_NEW_RESPONSE` `0x101D0021` server -> client, {status, hub} or {error}
- `MAGIC_HUB_INVITE` `0x001D0022` client -> server, {hub, alias}: invite a linked server announcing hub/v1
- `MAGIC_HUB_INVITE_RESPONSE` `0x101D0022` server -> client, {status, hub, alias} or {hub, alias, error}
- `MAGIC_HUB_ANSWER` `0x001D0023` client -> server, {hostFp, hub, accept}
- `MAGIC_HUB_ANSWER_RESPONSE` `0x101D0023` server -> client, {status, hostFp, hub, accept} or {.., error}
- `MAGIC_HUB_WITHDRAW` `0x001D0024` client -> server, {hostFp, hub}: this server leaves the hub; all its members leave
- `MAGIC_HUB_WITHDRAW_RESPONSE` `0x101D0024` server -> client, {status, hostFp, hub} or {.., error}
- `MAGIC_HUB_REMOVE_SERVER` `0x001D0025` client -> server (host), {hub, fp}: removes a taking-part server or withdraws an invite
- `MAGIC_HUB_REMOVE_SERVER_RESPONSE` `0x101D0025` server -> client, {status, hub, fp} or {.., error}
- `MAGIC_HUB_CLOSE` `0x001D0026` client -> server (host), {hub}: deletes the hub and everything in it, everywhere
- `MAGIC_HUB_CLOSE_RESPONSE` `0x101D0026` server -> client, {status, hub} or {hub, error}
- `MAGIC_HUB_MAY_JOIN` `0x001D0027` client -> server, {hostFp, hub, on}: whether this server's members may join
- `MAGIC_HUB_MAY_JOIN_RESPONSE` `0x101D0027` server -> client, {status, hostFp, hub, on} or {.., error}
- `MAGIC_HUB_CHANNEL` `0x001D0028` client -> server (host), {hub, op: add|rename|remove|move, channel?, name? (≤32), type?, position?}
- `MAGIC_HUB_CHANNEL_RESPONSE` `0x101D0028` server -> client, {status, hub, channel} or {hub, error}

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

- `MAGIC_HUB_PINS` `0x001D0009` client -> server, {hostFp, hub, channel, offset}: the channel's pinned posts, newest pin first
- `MAGIC_HUB_PINS_RESPONSE` `0x101D0009` server -> client, {status, hostFp, hub, channel, posts:[post], cards, more} or {.., error}; continue from offset + posts.size()
- `MAGIC_HUB_THREADS` `0x001D000A` client -> server, {hostFp, hub, channel, before?: replies.last ms, limit ≤50}
- `MAGIC_HUB_THREADS_RESPONSE` `0x101D000A` server -> client, {status, hostFp, hub, channel, roots:[post], cards, more}: newest reply first
- `MAGIC_HUB_ROLES` `0x001D000B` client -> server, {hostFp, hub}: moderators and up only
- `MAGIC_HUB_ROLES_RESPONSE` `0x101D000B` server -> client, {status, hostFp, hub, roles:[{fp, userId, role}], bans:[{fp, userId, by, at}] (admins and up; else empty; newest first, at most 400), bansTotal, cards:[card]} or {.., error}
- `MAGIC_HUB_OUT` `0x201D0008` server -> the member's devices, {hostFp, hub, reason: removed|banned}: taken out of a hub

Host operator (Administrator or owner of the host), unsigned and audited: the final say over any hub hosted here.

- `MAGIC_HUB_ADMIN_ROLE` `0x001D0029` client -> server (host), {hub, fp, userId, op: role|kick|ban|unban, role?, removePosts?}
- `MAGIC_HUB_ADMIN_ROLE_RESPONSE` `0x101D0029` server -> client, {status, hub, fp, userId, op} or {.., error}

Between servers: hub/op carries the new ops' fields (thread, target, role, removePosts, sub, name, type, position); queued kind hub/out {hub, userId, reason: removed|banned} host -> home (the member's rows go, HUB_OUT to them); live ops {hub, op: pins, req, userId, channel, offset} -> {op: pinsAnswer, posts, cards, more}, {hub, op: threads, req, userId, channel, before?, limit} -> {op: threadsAnswer, roots, cards, more}, {hub, op: roles, req, userId} -> {op: rolesAnswer, roles, bans, cards}; history takes thread. A server's operator block of a remote user (PLEXUS block-user) bans that person from every hub hosted here and, on a taking-part server, keeps their posts out of what this server passes to its members.

#### Files and search in hubs

Files: the author's client encrypts each file under a key of its own, as in channels (the key rides in the post text, so the host, which stores that text, can read hub files; hubs are not end-to-end encrypted), and uploads it to its home server with ATTACH_BEGIN {ref, size, scope: "hub", hostFp, hub}. On the host (hostFp "") the file is stored for the hub at once. Elsewhere the home server keeps the chunks until a HUB_OP names the file, then queues them right before that op (queued hub/file items, all or nothing with the op), and the host parks the file under id = parkedFileId(home server fp, attachmentId), the parked file id of cross-server DM files. The client signs with the id the host will use: the attachmentId on its own host, else the derived id, which it computes itself. HUB_OP post, reply and edit gain files:[{id, hash}] (≤10; hash = BLAKE2b-256, hex, of the encrypted blob as uploaded; an edit may only keep or drop the post's files). Payload = the payload above, then, only when files is not empty, one 0x00 byte and for each file "<id>:<hash>\n" in order. Post object gains files:[{id, hash, size}]. A viewer checks the hash of the blob it fetched before decrypting it and shows a file that fails as not available. ATTACH_FETCH takes {attachmentId, index, hostFp, hub} for hub files: the home server fetches that chunk from the host over the link (live, in pieces) and answers as for channel files. A file goes with its post (delete, drop by edit, remove, ban with removePosts, account deletion with its messages, close). Limits: a file ≤ min(host MAX_ATTACHMENT_MB, home MAX_ATTACHMENT_MB, the link's file cap); a hub's files ≤ MAX_HUB_FILES_MB (host env). Errors gain FILE_TOO_LARGE, HUB_STORAGE_FULL; HOST_OFFLINE for a fetch while the host is away. HUB_LIST_RESPONSE hubs[] gain maxFileMb (the file cap for this member's posts there, 0: no files). Post object: files as posted, edit.files as kept by the newest edit (an edit's files = the files it keeps; none drops them all), so both signatures verify. ATTACH_BEGIN scope hub errors: FILE_TOO_LARGE, HUB_STORAGE_FULL, NOT_MEMBER, BANNED, NOT_LINKED, NOT_SUPPORTED, HOST_OFFLINE. Hub ATTACH_FETCH answers and errors echo hostFp and hub; RATE_LIMITED comes with retryAfterSeconds (retry the chunk). HUB_OP file refusals: NOT_FOUND (not whole, not the author's, on another post), INVALID_FORMAT (hash or size), NOT_ALLOWED (an edit adding a file). A remote post's files leave the home server once queued: a Retry uploads again. HUB_SEARCH: offset + limit ≤ 500, text ≤ 300 characters, before/after exclusive, against stored. HUB_SEARCH and hub ATTACH_FETCH may answer RATE_LIMITED with retryAfterSeconds (an index still building, a spent file lane): wait and ask again. Live file op: fileId is the parked id, pieces are 48 KiB raw, one req for all parts of a chunk; the hub/file item header's fileId is the home attachmentId and userId a decimal string. Search runs on the host over the hub's posts and replies the member can read; newest first.

- `MAGIC_HUB_SEARCH` `0x001D000C` client -> server, {hostFp, hub, text?, channel?, author?:{fp, userId}, has?: file|image|link, before?: ms, after?: ms, offset, limit ≤25}: at least one of text, author, has
- `MAGIC_HUB_SEARCH_RESPONSE` `0x101D000C` server -> client, {status, hostFp, hub, offset, total, posts:[post + channel] (each carries its channel id; replies carry thread), cards, more} or {.., error}

Between servers: queued hub/file, binary: "SPH1" | u16 header length | header JSON {hub, fileId, userId, index, count, size} | chunk ≤2 MiB, home -> host, right before the hub/op that names it; hub/op carries files. Live {hub, op: file, req, userId, fileId, index, part} -> {op: fileAnswer, req, data (base64 ≤64 KiB), part, parts, chunkCount, size} (files have their own live budget beside the hub lane's); {hub, op: search, req, userId, text?, channel?, author?, has?, before?, after?, offset, limit} -> {op: searchAnswer, req, total, posts, cards, more}.

#### Voice and streaming channels in hubs

A hub call lives on the host's LiveKit, exactly as a DM call hosted elsewhere: a member of another server never reaches the host; signalling goes through the home server and the link (PLEXUS_CALL_TUNNEL with the callId the ticket gives), media only through the home server's TURN relay. The host's own members connect to LiveKit directly. Channel types gain voice and streaming (HUB_CHANNEL and the channel act take them); a voice channel is one room with one screen share at a time (the voice room share rules); a streaming channel has watchers and voice, and up to maxStreams screens or cameras (the streaming rules). No rooms, talk modes or stage in hubs. A streaming channel's maxStreams is 4 unless the host's operator sets it (HUB_CHANNEL {op: settings, channel, maxStreams 1-16}); Channel objects carry maxStreams for streaming channels. The call key: the host makes a random 32-byte key per call and seals it to each participant's card key (crypto_box_seal to the X25519 form of the card's signPub), so the member's home server, which carries it, cannot read it; the host can (hubs are not end-to-end encrypted). A new key goes out when anyone leaves. Every sealed key comes with keySig: the host's identity key signs hubCallKeyMessage(hostKey, hub, channel, callId, keyIndex, BLAKE2b-256(sealedKey)); a client takes a key only when keySig checks against the host's key (its own server's key when hostFp is "", else the linked host's PEERS serverKey) and callId is its current session's, so a home server that carries the key can neither read it nor swap in one of its own. JOINED and HUB_CALL_KEY (and callKey's keys[]) carry keySig beside sealedKey. Who: joined members, not banned or blocked; hub moderators and up may mute, disconnect and stop a stream (live, not signed: the home server vouches for its member as for every live read). Needs: the host announces calls host and, for a member of another server, that server a relay (PEERS calls); else NOT_SUPPORTED. A participant is {fp, userId, muted, deafened, serverMuted, voice, screen, camera, title?, liveSince?, watching?} (fields only when not their default). Errors besides the cross-server call ones: NOT_MEMBER, BANNED, CHANNEL_NOT_FOUND, CALL_FULL (MAX_HUB_CALL_MEMBERS on the host), STREAMS_FULL, ROOM_SHARE_TAKEN, HOST_OFFLINE, NOT_ALLOWED. Also NO_TICKET, NOT_IN_CALL, VOICE_UNAVAILABLE, DEVICE_NOT_LINKED, CALLS_FULL, SERVER_BUSY, TOO_LONG (title ≤64). watching is a boolean (a voice channel has at most one screen). The ticket answer also carries identity; JOINED echoes callId; MODERATE echoes target and action. Members lists hold only participants LiveKit confirmed. keyIndex runs 0-15 as for channel calls. Posts are allowed in voice and streaming channels (their chat). HUB_CALL_ENDED reasons on the home side: host = the host's link was down over 20 s, link = the link was cut.

- `MAGIC_HUB_CALL_TICKET` `0x001D000D` client -> server, {hostFp, hub, channel, voice? (false: only watch a streaming channel)}
- `MAGIC_HUB_CALL_TICKET_RESPONSE` `0x101D000D` server -> client, host's member: {status, hostFp, hub, channel, callId, url, token, expiresAt, tlsPins?}; others: {status, hostFp, hub, channel, callId, tunnel: true, relay:{urls, username, credential}, expiresAt} (then PLEXUS_CALL_TUNNEL with callId); or {.., error}
- `MAGIC_HUB_CALL_JOINED` `0x001D000E` client -> server, {hostFp, hub, channel, callId}: connected to LiveKit
- `MAGIC_HUB_CALL_JOINED_RESPONSE` `0x101D000E` server -> client, {status, hostFp, hub, channel, sealedKey (base64), keyIndex, members} or {.., error}
- `MAGIC_HUB_CALL_LEAVE` `0x001D000F` client -> server, {hostFp, hub, channel}
- `MAGIC_HUB_CALL_LEAVE_RESPONSE` `0x101D000F` server -> client, {status, ..} or {.., error}
- `MAGIC_HUB_CALL_SET` `0x001D0010` client -> server, {hostFp, hub, channel, muted?, deafened?, voice?, screen?, camera?, title?, watching?}: one's own state; screen/camera ask for a stream (granted by the host, then LiveKit permissions follow)
- `MAGIC_HUB_CALL_SET_RESPONSE` `0x101D0010` server -> client, {status, ..} or {.., error}
- `MAGIC_HUB_CALL_MODERATE` `0x001D0011` client -> server, {hostFp, hub, channel, target:{fp, userId}, action: mute|unmute|disconnect|stopstream}
- `MAGIC_HUB_CALL_MODERATE_RESPONSE` `0x101D0011` server -> client, {status, ..} or {.., error}
- `MAGIC_HUB_CALL_LIST` `0x001D0012` client -> server, {hostFp, hub}: who is in each call of the hub (for the voice rows)
- `MAGIC_HUB_CALL_LIST_RESPONSE` `0x101D0012` server -> client, {status, hostFp, hub, calls:[{channel, members}]} or {.., error}
- `MAGIC_HUB_CALL_UPDATE` `0x201D0009` server -> joined members online, {hostFp, hub, channel, members}: everyone in that call now
- `MAGIC_HUB_CALL_KEY` `0x201D000A` server -> a call's participants, {hostFp, hub, channel, callId, sealedKey, keySig, keyIndex}
- `MAGIC_HUB_CALL_ENDED` `0x201D000B` server -> whom it took out, {hostFp, hub, channel, callId, reason: disconnected|left|banned|host|link|time|channel}

Between servers, live only: {hub, op: callTicket, req, userId, channel, voice, slot} -> {op: callTicketAnswer, req, callId} or {.., error}; {hub, op: callJoined | callLeave | callSet | callModerate | callList, req, userId, ...} -> {op: <op>Answer, req, ...}; host -> member servers {hub, op: callUpdate | callKey | callEnded, channel, userIds?, ...} (callKey carries keyIndex and keys:[{userId, callId, sealedKey}], callEnded reason and ended:[{userId, callId}]: the home server delivers each only to the device holding that session; callLeave is not waited for). The tunnel is the cross-server call tunnel: LIVE open/data/ close with the hub call's callId; the host mints tokens for room h<hub>_<channel>, identity r<serverTag hex32>-<userId>.<slot>.

#### Moving a hub to another host

The hub keeps its id, channels, members, roles, bans, posts, replies, edits, reactions, pins and files; it changes its host, so everywhere it is named (hostFp, hub) the hostFp changes. Calls end (reason moved), server mutes and the search index do not move (the new host builds its index on first search). Who starts: the hub's owner (HUB_OP op move, signed) or the host's operator (HUB_ADMIN_MOVE, audited). The target is one of the hub's taking-part servers or, for the operator, any linked server announcing hub/v1; its operator must accept (HUB_ADMIN_MOVE_ANSWER). The owner or the host's operator may cancel until the switch, the target's operator too. While a move runs the hub is read-only on the old host (ops answer MOVING; reading, history, search and files work). Servers of the hub with no link to the target cannot follow: the start answer lists them (unlinked) and they leave the hub at the switch (hub/removed reason moved). Copy: the target pulls the hub from the old host over the link (live moveExport pages and the hub file op), in order meta, channels, servers, cards, members, roles, bans, posts (with replies), pins, files; it checks every page against the limits and the counts the old host announced, keeps it apart from live hubs, and asks for the switch (hub/moveready) only when everything is in. The switch: the old host signs hubMovedMessage(oldHostKey, hub, newHostKey, time) and queues hub/moved to the target and every taking-part server; the target opens the hub; the old host keeps a pointer for 30 days (anything sent there for the hub answers MOVED with the new host) and deletes the hub's content. Its own members who had joined stay members: the old host now takes part through its link to the target. Signatures under a former host: posts (hubPostMessage) and cards (hubMemberMessage) bind the host key they were made for, so moved ones keep verifying under that key. Post and card objects gain host? (64 hex: the fingerprint of the host key the signature binds; absent = the current host). Pages that carry any such object (HUB_HISTORY, HUB_PINS, HUB_THREADS, HUB_SEARCH, HUB_MEMBERS, HUB_ROLES responses and HUB_EVENT) gain hosts:[{fp, key (base64), next (64 hex), time, sig}]: the hub's former hosts, oldest first; each sig is that host's signature over hubMovedMessage(key, hub, key of next, time), and the last next is the current host. A client checks fp = fingerprint(key), each sig, that the chain ends at the current host's key, and then a post or card with host = fp against that key. A post's edit and del carry their own host? the same way (an edit or delete made under another host than the post). Ops are always signed for the current host: an op signed for a former host answers MOVED, and a client signs it again for the new host when the member retries. HUB_LIST_RESPONSE hubs[] gain moving?: {to (fp), alias, state: asked|copying|switching, done, total, leaving?} (done/total: items copied, files counted by chunks; leaving: this server has no link to the target, its members leave at the switch) while a move runs. HUB_ADMIN_FETCH_RESPONSE gains moves:{outgoing:[{hub, name, to, alias, state, done, total, by: owner|operator, unlinked:[fp]}], incoming:[{hostFp, hostAlias, hub, name, members, posts, bytes, servers, state, done, total}]}; hosted[] gain posts and bytes (files) for the estimate. HUB_OP gains ops (signed with hubPostMessage like the others): move {channel = hub, postId = opId, target: fp} payload "move:<fp>"; movecancel {channel = hub, postId = opId} payload "movecancel". Owner only. HUB_OP_RESPONSE / HUB_OP_STATE for a stored move carry unlinked:[fp] (servers that will leave at the switch). Errors gain MOVING (the hub is being moved: read-only), MOVED (with newHostFp: the hub lives there now), MOVE_PENDING (a move already runs for this hub or this link), NOT_LINKED (no link from the host to the target), TOO_LARGE (the target's limits: MAX_HUBS_PER_SERVER, MAX_HUB_MEMBERS, MAX_HUB_SERVERS, MAX_HUB_FILES_MB), MOVE_FAILED (with reason: refused|cancelled| stalled|limits|invalid|collision: the hub stays where it was and opens again). HUB_CALL_ENDED reasons gain moved.

- `MAGIC_HUB_MOVED` `0x201D000C` server -> members online, {oldHostFp, hub, newHostFp, newHostAlias}: the hub lives elsewhere now; re-key everything held for (oldHostFp, hub) to (newHostFp, hub) ("" when it is this server)
- `MAGIC_HUB_ADMIN_MOVE` `0x001D002A` client -> server (host), {hub, target: fp} or {hub, cancel: true}
- `MAGIC_HUB_ADMIN_MOVE_RESPONSE` `0x101D002A` server -> client, {status, hub, target?, unlinked:[fp]} or {hub, target?, error}: a start's answer always names its target, a cancel's never
- `MAGIC_HUB_ADMIN_MOVE_ANSWER` `0x001D002B` client -> server (target), {hostFp, hub, accept} (accept false after accepting: cancel)
- `MAGIC_HUB_ADMIN_MOVE_ANSWER_RESPONSE` `0x101D002B` server -> client, {status, hostFp, hub, accept} or {.., error}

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

Nothing new is stored on any server; the list lives sealed in the sync log (item friends:list, with optional rq/rt removal watermarks) on the account's devices. Presence is paced on the client (at most 10 a 10 s per device, one device per account refreshing), so it never starves the DM rate limit. MAGIC_DM_REQUEST (a request to someone on this server) may carry first: {sendId, timestamp, body: {ciphertext, nonce}, keys:[], listVersion, ownListVersion}, the sealed first message (a friend request); the server relays first {sendId, timestamp, body, key} with only the receiving device's key, at most 16 KiB; an unreadable one drops the frame. Never on device sessions. PLEXUS_PEERS_FETCH_RESPONSE servers[] gain friends (bool): the link agreed friend/v1. Link feature friend/v1 has no item kinds of its own: the friend request and answer travel as sealed DM kinds on dm/v1. Sealed DM kinds (inside the encrypted plaintext; no frame changes): friend/request, friend/accept, and presence {state: online|away|offline, until: ms} for friends on other servers who opted in, each valid 25 minutes.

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

- `MAGIC_CALL_TICKET` `0x00190001` client -> server, Connect: {channelId, voice?}: voice false only watches (streaming)
- `MAGIC_CALL_TICKET_RESPONSE` `0x10190001` server -> client, {status, channelId, url, token, expiresAt, tlsPins?} or {channelId, error}
- `MAGIC_CALL_JOINED` `0x00190002` client -> server, once connected to LiveKit with the ticket: {channelId, roomId?}
- `MAGIC_CALL_JOINED_RESPONSE` `0x10190002` server -> client, {status, channelId, key, keyIndex, members, roomError?} or {channelId, error}; key is 32 bytes, base64
- `MAGIC_CALL_LEAVE` `0x00190003` client -> server, {}: out of whatever call they are in
- `MAGIC_CALL_LEAVE_RESPONSE` `0x10190003` server -> client, {status} or {error}
- `MAGIC_CALL_SELF` `0x00190004` client -> server, {muted, deafened}: their own, shown to the others
- `MAGIC_CALL_SELF_RESPONSE` `0x10190004` server -> client, {status} or {error}
- `MAGIC_CALL_MODERATE` `0x00190005` client -> server, {channelId, userId, action: mute|unmute|deafen|undeafen|disconnect}
- `MAGIC_CALL_MODERATE_RESPONSE` `0x10190005` server -> client, {status, channelId, userId, action} or {error, channelId, userId, action}
- `MAGIC_CALL_LIST` `0x00190006` client -> server, {}
- `MAGIC_CALL_LIST_RESPONSE` `0x10190006` server -> client, {status, calls: [{channelId, members}]}: the calls of channels they see
- `MAGIC_CALL_ROOMS` `0x00190007` client -> server, {channelId}: its rooms and voice settings
- `MAGIC_CALL_ROOMS_RESPONSE` `0x10190007` server -> client, {status, channelId, settings, rooms} or {channelId, error}
- `MAGIC_CALL_ROOM_SAVE` `0x00190008` client -> server, {channelId, roomId ("0" new), name, limit, roles, pttOnly, temporary}
- `MAGIC_CALL_ROOM_SAVE_RESPONSE` `0x10190008` server -> client, {status, channelId, roomId} or {channelId, error}
- `MAGIC_CALL_ROOM_DELETE` `0x00190009` client -> server, {channelId, roomId}: its people go to the lobby
- `MAGIC_CALL_ROOM_DELETE_RESPONSE` `0x10190009` server -> client, {status, channelId, roomId} or {channelId, error}
- `MAGIC_CALL_MOVE` `0x0019000A` client -> server, {channelId, roomId, userId ("0" themselves)}
- `MAGIC_CALL_MOVE_RESPONSE` `0x1019000A` server -> client, {status, channelId, roomId, userId} or {channelId, error}
- `MAGIC_CALL_TALK` `0x0019000B` client -> server, {mode: normal|priority|whisper|broadcast, users, rooms}: while a key is held
- `MAGIC_CALL_TALK_RESPONSE` `0x1019000B` server -> client, {status, mode} or {mode, error}
- `MAGIC_CALL_VOICE_SETTINGS` `0x0019000C` client -> server, {channelId, bitrate, tempRooms, maxRooms, defaultLimit}: Manage Channels
- `MAGIC_CALL_VOICE_SETTINGS_RESPONSE` `0x1019000C` server -> client, {status, channelId} or {channelId, error}
- `MAGIC_CALL_VOICE` `0x0019000D` client -> server, {on}: join voice in a streaming channel's call, or only watch
- `MAGIC_CALL_VOICE_RESPONSE` `0x1019000D` server -> client, {status, on} or {error}
- `MAGIC_CALL_STREAM` `0x0019000E` client -> server, {screen, camera, title?}: what one shows; both false ends it
- `MAGIC_CALL_STREAM_RESPONSE` `0x1019000E` server -> client, {status, screen, camera, title} or {error}
- `MAGIC_CALL_DM_TICKET` `0x0019000F` client -> server, {peerId}: a ticket for the call room of a DM conversation

#### Stage rooms

A room save takes {stage, speakerRoles, maxSpeakers, hands} (a stage's limit is its audience, 1-200); rooms carry them; members carry {stage, stageRole, hand}; moderate takes stage_up, stage_down, lower_hand (Mute members).

- `MAGIC_CALL_HAND` `0x00190010` client -> server, {action: raise|lower|leave}: in a stage room, one's own hand, or off its stage
- `MAGIC_CALL_HAND_RESPONSE` `0x10190010` server -> client, {status, action} or {action, error}

#### Screen sharing in voice rooms

CALL_STREAM takes {screen} in a voice channel too: one screen per room, for the people in it (else ROOM_SHARE_TAKEN), gone when its sharer moves; members carry {watching}.

- `MAGIC_CALL_WATCH` `0x00190011` client -> server, {userId ("0" none)}: whose screen one watches in one's voice room
- `MAGIC_CALL_WATCH_RESPONSE` `0x10190011` server -> client, {status, userId} or {error}
- `MAGIC_CALL_DM_TICKET_RESPONSE` `0x1019000F` server -> client, {status, peerId, url, token, expiresAt, tlsPins?} or {peerId, error}
- `MAGIC_CALL_UPDATE` `0x20190001` server -> the channel's viewers, {channelId, members}: everyone in its call now a member's fields only when not their default (false, 0, empty; voice true)
- `MAGIC_CALL_KEY` `0x20190002` server -> a call's members, {channelId, key, keyIndex}: encrypt with this from now on
- `MAGIC_CALL_ENDED` `0x20190003` server -> whom it took out, {channelId, reason: disconnected|permissions|channel}
- `MAGIC_CALL_ROOMS_UPDATE` `0x20190004` server -> the channel's viewers, {channelId, settings, rooms}
- `MAGIC_CALL_ROUTE` `0x20190005` server -> a call's member, {channelId, audience, sources, whisperers, priority}

### Roles channels (0x1A)

A Roles channel holds no messages: a page of groups of self-assignable roles. RoleDef carries selfAssignable; role manage update takes {selfAssignable} (Manage Roles, everyday permissions only: NOT_EVERYDAY).

- `MAGIC_ROLEMENU_GET` `0x001A0001` client -> server, View Channel: {channelId}
- `MAGIC_ROLEMENU_GET_RESPONSE` `0x101A0001` server -> client, {status, channelId, title?, description, groups: [{name, mode: one|many|upto, max?, roles: [{id, about?}]}], counts: {roleId: n}, mayPick, canEdit} or {channelId, error}
- `MAGIC_ROLEMENU_SAVE` `0x001A0002` client -> server, Manage Channels there and Manage Roles: {channelId, title?, description, groups}
- `MAGIC_ROLEMENU_SAVE_RESPONSE` `0x101A0002` server -> client, {status, channelId} or {channelId, error, roleId?}
- `MAGIC_ROLEMENU_PICK` `0x001A0003` client -> server, {channelId, roleId, on}: a member picks or drops a role for themselves
- `MAGIC_ROLEMENU_PICK_RESPONSE` `0x101A0003` server -> client, {status, channelId, roleId, on, dropped: [roleId]} or {channelId, roleId, error}
- `MAGIC_ROLEMENU_UPDATE` `0x201A0001` server -> the channel's viewers, {channelId, counts?}: counts after a pick, none after a save (ask again)

### Message edit/delete (0xCC)

- `MAGIC_MSG_EDIT` `0x00CC0001` client -> server, {messageId, channelId, content, attachments?, dropAttachments?}: a media item's own pictures
- `MAGIC_MSG_DELETE` `0x00CC0002` client -> server
- `MAGIC_MSG_EDIT_BROADCAST` `0x20CC0001` server -> clients
- `MAGIC_MSG_DELETE_BROADCAST` `0x20CC0002` server -> clients
- `MAGIC_MSG_BULK_DELETE` `0x00CC0003` client -> server
- `MAGIC_MSG_BULK_MOVE` `0x00CC0004` client -> server
- `MAGIC_MSG_BULK_DELETE_BROADCAST` `0x20CC0003` server -> clients
- `MAGIC_MSG_BULK_MOVE_BROADCAST` `0x20CC0004` server -> clients
- `MAGIC_MSG_LOOKUP` `0x00CC0005` client -> server, messages by id, for reply previews
- `MAGIC_MSG_LOOKUP_RESPONSE` `0x10CC0005` server -> client
- `MAGIC_PIN_SET` `0x00CC0006` client -> server, {messageId, pinned}
- `MAGIC_PIN_SET_RESPONSE` `0x10CC0006` server -> client, {messageId, status} or {messageId, error}
- `MAGIC_PIN_BROADCAST` `0x20CC0006` server -> clients that see the channel, {channelId, messageId, pinned, pinnedBy?, pinnedAt?}
- `MAGIC_PIN_LIST` `0x00CC0007` client -> server, {channelId, beforeAt?, beforeId?}: a page, newest pin first
- `MAGIC_PIN_LIST_RESPONSE` `0x10CC0007` server -> client, {status, channelId, messages, more, total, first} or {error}
- `MAGIC_REACTION_SET` `0x00CC0009` client -> server, {messageId, key, on}
- `MAGIC_REACTION_SET_RESPONSE` `0x10CC0009` server -> client, {messageId, status} or {messageId, error, max?}
- `MAGIC_REACTION_BROADCAST` `0x20CC0009` server -> clients that see the channel, {channelId, messageId, key, userId, on}
- `MAGIC_SEARCH` `0x00CC0008` client -> server, {requestId, text?, channelIds?, authorIds?, mentionIds?, has?, pinned?, after?, before?, olderThan?}
- `MAGIC_SEARCH_RESPONSE` `0x10CC0008` server -> client, {requestId, status, total, messages, more, threads} or {requestId, error, progress?}
- `MAGIC_INBOX` `0x00CC000A` client -> server, {requestId, pings, skipChannelIds?, olderThan?, after?}: messages that ping the asker
- `MAGIC_INBOX_RESPONSE` `0x10CC000A` server -> client, as MAGIC_SEARCH_RESPONSE; the first page adds reminders: [{message, at}]

### Recovery: seed phrase flow (0xAA)

- `MAGIC_RECOVERY_REQUEST` `0x00AA0001` client requests challenge by account ID
- `MAGIC_RECOVERY_VERIFY` `0x00AA0002` client sends signed challenge + new login credential and salt
- `MAGIC_RECOVERY_CHALLENGE` `0x10AA0001` server sends 32-byte random challenge
- `MAGIC_RECOVERY_RESPONSE` `0x10AA0002` server confirms recovery ok/fail
- `MAGIC_RECOVERY_PROVISION` `0x00AA0003` client -> server, authenticated: a new recovery key and backup-code verifiers
- `MAGIC_RECOVERY_PROVISION_RESPONSE` `0x10AA0003` server -> client, {status} or {error}

### Recovery: backup code flow (0xBB)

- `MAGIC_BACKUP_RECOVERY` `0x00BB0001` client -> server, {accountId, verifier, newPassword, newSalt}
- `MAGIC_BACKUP_RECOVERY_RESPONSE` `0x10BB0001` server -> client
- `MAGIC_BACKUP_REGENERATE` `0x00BB0002` client -> server, authenticated: the verifiers of a fresh set
- `MAGIC_BACKUP_REGENERATE_RESPONSE` `0x10BB0002` server -> client, {status} or {error}
- `MAGIC_BACKUP_CODE_OPEN` `0x00BB0003` client -> server, authenticated: {verifier}; spends that code
- `MAGIC_BACKUP_CODE_OPEN_RESPONSE` `0x10BB0003` server -> client, {codeWrap:{salt, blob, slot}, keyring:{version, blob}, admit} or {error}
- `MAGIC_CODE_WRAPS_SET` `0x00BB0004` linked device -> server, {wraps:[{salt, blob}] x8, keyring:{version, blob}}
- `MAGIC_CODE_WRAPS_SET_RESPONSE` `0x10BB0004` server -> client, {status} or {error}
- `MAGIC_KEYRING_SET` `0x00BB0005` linked device -> server, {version, blob}
- `MAGIC_KEYRING_SET_RESPONSE` `0x10BB0005` server -> client, {status} or {error}

### User management, admin only (0xDD)

- `MAGIC_USER_MGMT_ACTION` `0x00DD0001` client -> server, kick/ban/unban/delete/add_role/remove_role/timeout/end_timeout, {action, userId, roleId?, seconds?, reason?}
- `MAGIC_USER_MGMT_ACTION_RESPONSE` `0x10DD0001` server -> acting admin

### DM / E2E crypto (0xEE)

#### Key upload / lookup

- `MAGIC_DM_KEY_UPLOAD` `0x00EE0001` client uploads its DM public key after login
- `MAGIC_DM_KEY_REQUEST` `0x00EE0002` client asks for another user's DM public key
- `MAGIC_DM_KEY_RESPONSE` `0x10EE0002` server -> client

#### PreKey management

- `MAGIC_PREKEY_UPLOAD` `0x00EE0003` upload signed prekey + one-time prekeys; replace: true drops those on file first
- `MAGIC_PREKEY_BUNDLE_REQUEST` `0x00EE0004` request another user's prekey bundle
- `MAGIC_PREKEY_COUNT` `0x00EE0005` request remaining one-time prekey count
- `MAGIC_PREKEY_BUNDLE_RESPONSE` `0x10EE0004` identity key, signed prekey, signature, one-time prekey

#### Identity

- `MAGIC_DM_IDENTITY_REQUEST` `0x00EE0006` client -> server
- `MAGIC_DM_IDENTITY_RESPONSE` `0x10EE0006` server -> client

#### Direct messages

- `MAGIC_DM_MESSAGE_SEND` `0x00EE0008` client -> server
- `MAGIC_DM_MESSAGE_RECEIVE` `0x10EE0008` server -> recipient
- `MAGIC_DM_MESSAGE_SEND_RESPONSE` `0x10EE0009` server -> sender, delivery ack
- `MAGIC_DM_MAILBOX_PREF_UPDATE` `0x00EE000A` client -> server

#### DM session lifecycle

- `MAGIC_DM_REQUEST` `0x00EE000B` client -> server, request to open a DM session
- `MAGIC_DM_REQUEST_ACCEPT` `0x00EE000C` client -> server, accept an incoming DM request
- `MAGIC_DM_REQUEST_REJECT` `0x00EE000D` client -> server, reject an incoming DM request; reason: KEYS when it could not be answered
- `MAGIC_DM_SESSION_END` `0x00EE000E` client -> server, close a DM session

#### DM message edit

A deletion is sealed inside the conversation (see DmControl.h).

- `MAGIC_DM_MESSAGE_EDIT` `0x00EE000F` client -> server
- `MAGIC_DM_MESSAGE_EDIT_RECEIVE` `0x10EE000F` server -> recipient

#### Mailbox acknowledgement

Mailbox frames carry "mailboxId"; the client names the highest it has handled, and only those rows are deleted.

- `MAGIC_DM_MAILBOX_ACK` `0x00EE0010` client -> server, {"messages":"<id>","controls":"<id>"}

#### Linked devices

One account on up to MAX_DEVICES devices sharing the identity key. A connection names its device after login; DM frames, mailboxes and prekeys are per device. The device list is signed by the identity key; the server stores it and cannot add a device.

- `MAGIC_DEVICE_HELLO` `0x00EE0011` client -> server, {deviceId, devicePub, signature}
- `MAGIC_DEVICE_HELLO_RESPONSE` `0x10EE0011` server -> client, {state: linked|first|unlinked, version?, devices?, signature?, maxDevices}
- `MAGIC_DEVICE_LIST_PUBLISH` `0x00EE0012` client -> server, {version, devices, signature, removed?}
- `MAGIC_DEVICE_LIST_PUBLISH_RESPONSE` `0x10EE0012` server -> client, {status} or {error, version?}
- `MAGIC_DEVICE_LIST_FETCH` `0x00EE0013` client -> server, {userId}
- `MAGIC_DEVICE_LIST_FETCH_RESPONSE` `0x10EE0013` server -> client, {userId, version, devices, signature, timestamp, serverSignature}
- `MAGIC_DEVICE_LIST_CHANGED` `0x20EE0013` server -> the account's sessions and its contacts', {userId, version}
- `MAGIC_DM_MESSAGE_SENT_COPY` `0x10EE0014` server -> the sender's other devices, {toUserId, fromDeviceId, timestamp, body, key, edit?}
- `MAGIC_LINK_WAIT` `0x00EE0015` unlinked device -> server, {sid, platform}
- `MAGIC_LINK_WAIT_RESPONSE` `0x10EE0015` server -> client, {status} or {error}
- `MAGIC_LINK_JOIN` `0x00EE0016` linked device -> server, {}
- `MAGIC_LINK_JOIN_RESPONSE` `0x10EE0016` server -> client, {status} or {error, retryAfterSeconds?}
- `MAGIC_LINK_PAIRED` `0x20EE0016` server -> both devices, {role: new|old, sid, platform, peerDeviceId}
- `MAGIC_LINK_MSG` `0x00EE0017` either device -> server, relayed as the same magic: {payload} or {ack}
- `MAGIC_LINK_END` `0x00EE0018` either device -> server, relayed as the same magic: {reason?}

#### Sync log

The account's sealed log on the server, and catch-up between its devices.

- `MAGIC_SYNC_APPEND` `0x00EE0019` linked device -> server, {entries:[{skv, tag, once, kind, blob, pins?}]}
- `MAGIC_SYNC_APPEND_RESPONSE` `0x10EE0019` server -> client, {status, results:[{seq} | {error}], used, cap}
- `MAGIC_SYNC_APPENDED` `0x20EE0019` server -> the account's other linked devices, {seq, device}
- `MAGIC_SYNC_READ` `0x00EE001A` linked device -> server, {after, max}
- `MAGIC_SYNC_READ_RESPONSE` `0x10EE001A` server -> client, {entries:[{seq, skv, tag, kind, blob, device}], more, used, cap, enabled}
- `MAGIC_SYNC_COMPACT_BEGIN` `0x00EE001B` linked device -> server, {}
- `MAGIC_SYNC_COMPACT_BEGIN_RESPONSE` `0x10EE001B` server -> client, {compactionId} or {error}
- `MAGIC_SYNC_COMPACT_COMMIT` `0x00EE001C` linked device -> server, {compactionId, uptoSeq, pageSeqs, unpin?}
- `MAGIC_SYNC_COMPACT_COMMIT_RESPONSE` `0x10EE001C` server -> client, {status, used, cap} or {error}
- `MAGIC_SYNC_SET_ENABLED` `0x00EE001D` linked device -> server, {enabled}
- `MAGIC_SYNC_SET_ENABLED_RESPONSE` `0x10EE001D` server -> client, {status, enabled, used, cap} or {error}
- `MAGIC_SYNC_PEER_OFFER` `0x00EE001E` linked device -> server, {toDeviceId}
- `MAGIC_SYNC_PEER_OFFER_RESPONSE` `0x10EE001E` server -> client, {status} or {error}
- `MAGIC_SYNC_PEER_PAIRED` `0x20EE001E` server -> both devices, {pairId, role: asker|giver, peerDeviceId}
- `MAGIC_SYNC_PEER_MSG` `0x00EE001F` either device -> server, relayed as the same magic: {pairId, payload} or {pairId, ack}
- `MAGIC_SYNC_PEER_END` `0x00EE0020` either device -> server, relayed as the same magic: {pairId, reason?}

#### Key log

Every identity key and device list the server hands out, in an append-only Merkle log.

- `MAGIC_KEYLOG_HEAD` `0x00EE0021` client -> server, {}
- `MAGIC_KEYLOG_HEAD_RESPONSE` `0x10EE0021` server -> client, {sth:{size, root, timestamp, signature}} or {error}
- `MAGIC_KEYLOG_CONSISTENCY` `0x00EE0022` client -> server, {from, to}
- `MAGIC_KEYLOG_CONSISTENCY_RESPONSE` `0x10EE0022` server -> client, {from, to, proof:[hash]} or {error}

#### Global broadcast

Goes to every connected client, not just one.

- `MAGIC_SERVER_BROADCAST` `0x20EE0001` server -> all clients

### Avatars (0xFA)

The roster names avatars by content hash instead of carrying them. A client asks here for the images behind hashes it has never seen; everything it has seen before it already holds on disk.

- `MAGIC_AVATAR_REQUEST` `0x00FA0001` client -> server, {"hashes":[...]}
- `MAGIC_AVATAR_RESPONSE` `0x10FA0001` server -> client, {"avatars":{hash: base64}}

## Signed messages

Every signed or derived transcript is a domain label followed by framed fields (a 32-bit big-endian length, then the
bytes). Numbers are framed as their decimal text. The label keeps one kind of signature from being read as another, and
the framing keeps two fields of varying length from being split differently by the two sides. `tests/tst_transcripts.cpp`
pins every one of them with golden vectors.

| Builder | Label | Fields, in order | Signed by |
|---|---|---|---|
| `handshakeTranscript` | `SynapSYS-handshake-v3` | protocol version (one byte), client nonce, client ephemeral key, server ephemeral key, server name (UTF-8), icon hash (empty for none) | the server's identity key, in `MAGIC_SERVER_INFO` |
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
| Forum tags | 5 a post | |
| Calendar range | 62 days per request | |
| Media albums | 100 a channel, 200 items each | |
| Voice rooms | 25 a channel | |
| Streams | `maxStreams` 1-16 | |
| Profiles fetched at once | 100 | |

Server-side limits that an operator sets (attachment size, hub counts, call sizes) are in the server's README.

## Changelog

The header keeps no history. This is when each part of the protocol appeared.

| Version | Change |
|---|---|
| 4 | `MAGIC_USER_STATUS_UPDATE` retired: the roster's changes say who came and went |
| 13 | Buttons under reflex posts, forms a reflex asks with |
| 14 | Reflex saves name themselves (`ref`); switching a reflex on is checked as a save (`confirmEveryone`) |
| 15 | Role dropdowns under reflex posts |
| 16 | Menu action icons |
| 24 | Mailbox acknowledgement |
| 25 | Voice and streaming channel calls |
| 26 | Rooms and talk modes |
| 27 | Certificate pins for the media server (`tlsPins`) |
| 28 | Streaming: watch only, screens and cameras |
| 29 | DM calls |
| 30 | Calendar events for reflexes |
| 31 | Channels that reflexes make |
| 32 | Roles channels |
| 33 | Stage rooms |
| 34 | Sounds and albums in media channels |
| 35 | Watch together |
| 47 | Private thread limit, picker pages in forums, docs comment pages, call members sent with defaults left out, watch state for viewers only |
| 51 | Screen sharing in voice rooms |
| 54 | Linked devices |
| 59 | Plexus links |
| 60 | Cross-server DMs |
| 61 | Files, profiles, blocks and forgetting across links (link feature dm/v2) |
| 62 | Canceled requests |
| 63 | DM calls across links (link feature call/v1) |
| 64 | Plexus Hub (link feature hub/v1) |
| 65 | Hub roles, moderation, pins and threads |
| 66 | Files and search in hubs |
| 67 | Voice and streaming channels in hubs |
| 68 | Moving a hub to another host |
| 69 | The Plexus security pass |
| 70 | Friends |
| 71 | Required roles: a category or channel role entry can be `required` |
