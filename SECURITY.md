# Security

## Reporting a vulnerability

Email **security@syntagma.site** with a description, affected version, and
reproduction steps if you have them. Please do not open a public issue for
anything that could affect running instances.

Expect an acknowledgement within 72 hours. If a fix is warranted, you will be
told when it ships. Credit is offered unless you'd rather stay anonymous.

## Supported versions

Security fixes go to the **latest release** and to the previous minor release
for **90 days** after it is superseded. Older releases get nothing. Before 1.0
that window is the intention rather than a commitment — SynapSYS is pre-1.0 and
maintained by one person, which is worth knowing before you deploy it somewhere
that matters.

If you run a server, watch the repository for releases. Nothing phones home to
tell you an update exists.

## Verifying a release

Every release carries `SHA256SUMS`, the hash of each of its files, and
`SHA256SUMS.minisig`, a minisign signature over it. A stable release is signed
with the maintainer's key, which never touches the build service:
`packaging/minisign.pub`. A nightly is signed with a separate nightly key that
the build service holds, `packaging/minisign-nightly.pub`; it says only that
the files came from this project's builds.

```bash
minisign -Vm SHA256SUMS -p minisign.pub
sha256sum -c --ignore-missing SHA256SUMS
```

The stable key's id is `6487FA8A575BC746`, as `minisign.pub` names it. The id
is also published outside this repository: compare the two, so that a key
swapped in the repository does not go unnoticed. `synapsys-upgrade` does not
check the signature yet, so verify a release before you upgrade to it.

## The source is the specification

SynapSYS is AGPL-3.0. Everything claimed below is checkable against the code at
<https://github.com/Syntagma-OTEC/SynapSYS> and
<https://github.com/Syntagma-OTEC/SynapSYS-Server>, and you are encouraged to
check rather than take it on trust. That is most of the reason the project is
open.

---

## What the server can and cannot see

This is the part worth reading carefully. SynapSYS is **not uniformly
end-to-end encrypted**, and the difference matters.

### Direct messages — the server cannot read them

DMs are end-to-end encrypted between the two clients. The server relays
ciphertext and has no key material capable of decrypting it.

- Session keys are agreed with an X3DH-style handshake (X25519 identity key,
  signed prekey, and a one-time prekey where available), run entirely between
  the two clients. The derived key never crosses the wire. Both identity keys
  and the mode the conversation was asked for are mixed into it, so a request
  relayed with another mode than it was sent with leaves the two sides with
  keys that read nothing. A request answered once is not answered again, and
  one that would replace a conversation already under way is put to you first.
- Your signed prekey is signed together with your account and your server, so
  a server cannot hand out one person's prekey as someone else's, nor take it
  to another server. The server checks that signature when you upload it, and
  the other person's client checks it again.
- That agreed key is not used to encrypt anything. It seeds a Double Ratchet,
  which gives every single message its own key. The per-message step is
  one-way, so a key taken off a device today does not decrypt yesterday's
  messages — that is forward secrecy. Each change of direction also mixes in a
  fresh Diffie-Hellman exchange, so an attacker holding a complete copy of the
  state loses the conversation again once the other side replies twice — that
  is post-compromise recovery.
- Message content is sealed with XChaCha20-Poly1305 under that per-message key.
  Sender, recipient, timestamp and the ratchet header are bound in as
  associated data, so the server cannot replay a message into a different
  conversation, alter its timestamp, or renumber it within its chain without
  the recipient's client rejecting it. Sender and recipient are named by
  their server's identity key as well as their account there, so the same
  account number on another server is never the same person.
- Sealed with every message are its sender's random id for it and whether the
  sender keeps it. An edit or a deletion names that id and is applied only to
  a message by the same author, so the other side of a conversation cannot
  reach yours whatever it sends.
- Messages that arrive out of order — the mailbox delivers a backlog alongside
  live traffic — are handled by keeping the keys they skipped past. That store
  is bounded, so a peer cannot make a client derive unlimited keys on demand;
  once it is full the oldest key goes, and with it any chance of reading the
  message it was kept for.
- What is said *about* a conversation travels inside it too. Whether a side
  keeps history, an edit and the message it replaces, a deletion, and the end
  of the conversation are all sealed under the ratchet like any text, so the
  server can neither make one up nor aim one at a different message. The
  plain notices it also relays are for its own mailbox; a client acts on the
  sealed word alone.
- When the recipient is offline and has mailbox delivery enabled, the
  ciphertext is queued server-side and deleted once delivered. It is a queue,
  not a log — it drains to empty.
- The server does learn **metadata**: who is messaging whom, when, and how
  large each message is. What it keeps of that, and for how long, is listed
  under [What the server keeps](#what-the-server-keeps).

### Linked devices

One account runs on up to five devices (MAX_DEVICES). They share the
account's identity key; each has its own prekeys, its own sessions with each
of the other person's devices and with its own siblings, and its own mailbox.

- **The account's identity key decides which devices are its own.** The list
  of device ids is signed by that key, at a version that only goes up. The
  server stores the list, checks the signature against the key it has on file
  and refuses any other; it cannot add a device to an account, and a client
  checks the signature again against the key it pinned for that person.
- **Each device proves which device it is.** Besides the shared identity key,
  every device has a signing key of its own that never leaves it, and its id
  is a hash of that key's public half. After login a device names itself by
  signing a fresh random value the server handed that connection, so a
  signature works once, on that connection only. It is served direct messages
  only if the list holds its id. The password alone names no device: it
  cannot take a device's place, its waiting messages or its connection.
- **Linking happens between your devices, not on the server.** The new device
  shows six words; you type them on one of your linked devices. The two agree
  on a key from those words (CPace) and send everything a new device needs,
  identity key included, sealed under it through a relay that keeps nothing
  and sees only sizes. A wrong word makes the key differ and the transfer
  fails; five tries an hour per account, then a quarter of an hour's pause.
  The linked device then signs the list with the new device in it.
- **What the server stores** for this: each device's id (the hash), the signed
  list, when each device was last active (shown only to the account's own
  devices), each device's prekeys and mailbox, and which device each remembered
  login belongs to. Device names and platforms never reach it; they travel
  sealed between your own devices.
- **Removing a device** publishes a list without it. The server deletes that
  device's prekeys, waiting messages and remembered logins, and ends its
  connections at once; contacts are told the list changed and stop sealing
  messages for it. Adding or removing a device does not change your safety
  words, which stay on the identity key.
- **Residual: a removed device still holds the identity key.** It cannot get
  back in by itself: the server takes a new list only from a device the
  current list holds, and a removed device cannot pass for one that is still
  listed, because each device proves its own key and the removed one holds
  only its own. With the server's help it could: whoever controls the
  server and has a removed device's copy of the key can sign a list naming it
  again. Your other devices would see that list. Start over (a new identity
  key, asked twice) makes every old copy of the key worthless. Anyone who can
  sign in with the password can start over too, from any device: that ends
  every other device's connection and its sessions, which none of them can
  miss, and gives nobody the old conversations.

### The key log: every key the server hands out, on the record

A server that wanted to read someone's direct messages could hand you a key
of its own making in place of theirs, and everyone else the real one. The
key log makes that visible instead of silent.

- **What it holds.** Every DM identity key the server stores (an account's
  first keys, and the new ones of every Start over) and every device list it
  accepts is a leaf of an append-only Merkle tree (RFC 6962's shape, with
  BLAKE2b-256): the account id, the public keys or the list of device ids with
  its version and the identity key's signature, and the day (UTC, not the
  time of day). Public keys and lists only; nothing secret and nothing about
  messages. A leaf is never removed, not even when its account is deleted.
  Anyone signed in can fetch leaves, so the log shows which day an account
  set or reset its keys or changed its devices.
- **Every answer proves its key is in it.** An answer that hands out an
  identity key or a device list (an identity fetch, a prekey bundle, a device
  list fetch, a device's own list at sign-in) carries the leaf's place in the
  log and the proof, a few hashes, that it is there under a head the server
  signed with its identity key: the log's size, its root and the time. A
  client refuses a key or list without a proof that checks out, as it refuses
  a wrong signature.
- **The log only grows.** Clients keep the latest head they saw and ask the
  server to prove each larger one extends it; in verified conversations the
  two sides also send each other their heads. Two heads that cannot both be
  true (two roots for one size, both signed, or a proof that does not check
  out) are the server's own signature on having shown different people
  different logs. The app shows that in every conversation with that server's
  people and keeps the two heads, so it can be shown to anyone.
- **What it does not do.** It does not stop a substituted key. It puts the
  substitution on the record: a key handed out is in the one log everyone is
  shown, or the server has shown someone a log of their own, which apps that
  compare heads catch. Comparing safety words, or opening a contact link, is
  still what proves a first key is the right one.
- **On the server**, the log is three sealed tables (its leaves, the hashes
  of its complete subtrees, and the newest 16 heads it signed). A head is
  signed at most once a second while keys come in, and an answer whose key is
  newer than the latest head waits for the next one (briefly) rather than
  having one signed for it. A head is handed out only after the integrity
  anchor's file holds it, written and synced to disk, so a crash cannot take
  back a head someone already saw. A log found shorter than the anchored
  head, or with another root at that size (a backup put back, rows cut
  outside the server), makes the log's tables read-only at start, as for any
  part the anchor finds changed: the server keeps running, the console says
  why, the log signs no new head and hands out only the head it had stored,
  new DM setups (first keys, Start over) and device-list changes are refused,
  and members' apps that saw the later head report a split log until the
  operator decides (`/integrity accept`). At every start, any identity key or
  device list on file that the log does not hold as that account's newest
  leaf goes in (at the first start of the version that brought it, all of
  them).
- **The database must not lose a commit.** Run MariaDB with
  `innodb_flush_log_at_trx_commit=1` and, if the binary log is on,
  `sync_binlog=1` (the Docker setup sets both). A key's leaf is committed
  before a head covering it is signed and handed out; a database that drops
  the last commits in a crash comes back with a log shorter than heads
  members already hold, and their apps cannot tell that from a server
  showing them a split log.

### Your sealed history on the server (sync log)

Your devices keep each other up to date through a log on the server that
only they can read: settings and state (read positions, saved messages,
favourites, member notes, notification settings, device names, which keys
you verified) always, and, while "Keep a sealed history on the server" is on,
the conversations whose agreement keeps history on both sides. A device that
was away, or is new, reads what it missed from there. A device back after a
while may also ask one of your other devices that is online for it directly,
through a relay that keeps nothing.

- **Every entry is sealed on your device** (XChaCha20-Poly1305) under a key
  derived from a secret only your devices share, which the server never
  holds, and bound to this server, your account, the key's version, the
  entry's tag and its kind. The server cannot open an entry, change one
  without your devices noticing, or move one to another account.
- **What the server learns:** how many entries your account has and when each
  was written, by which of your devices; each entry's size, rounded up to one
  of seven sizes (256 bytes up to 1 MiB); its kind (a setting, a message, a
  snapshot page or a deletion); whether two entries have the same tag, that
  is, are about the same thing (a tag is a keyed hash, so it does not say
  what that thing is); which of your direct-message files the log keeps
  (pins); how much the log holds in all; whether the switch is on; and when a
  device folds the log into snapshot pages.
- **What it cannot learn:** what any entry says, which setting or which
  message it is about, which conversation or which person a message entry
  belongs to, or the keys of the files it keeps.
- **Files.** A message entry carries the message, and with it each file's
  key; the file itself is not copied. Instead the server keeps that
  direct-message file for your account (a pin): it is not deleted after every
  device fetched it, nor after 30 days, and any of your linked devices may
  fetch it, a device linked later among them. Only a file your account sent or
  received can be pinned.
- **Bounds.** Each account's log holds at most MAX_SYNC_LOG_MB (1024 by
  default), entries and pinned files together. Past it the oldest pins are let
  go of first; then nothing more is taken until a device folds the log, which
  drops the oldest messages. Settings are never dropped. Each device may write
  only so much a second.
- **Switching it off** (asked first) deletes every message entry and every pin
  of your account at once; settings stay. Starting over, or deleting the
  account, deletes the whole log, its pins and its state. The audit log
  records that the switch was turned on or off, by the account itself.
- **Residual:** whoever controls the server can withhold or delete entries;
  your devices notice a gap in another device's numbered chain and show it,
  but cannot get the entry back from the server. They can delete the log
  outright as they can any other data.

### Recovering on any device with a backup code

A backup code brings the account back on any device, with its history,
including one that never held it: the code opens the account's code key, the
code key opens every sync key the account has had, and those open the sealed
history, which holds the identity key and everything else.

- **What the server stores** for this: for each code, a wrap of the code key
  (24-byte nonce, the key sealed with XChaCha20-Poly1305, 72 bytes in all)
  and the 16-byte salt of the key that seals it, in the code's slot and tied
  to the set the code belongs to; once per account, a wrap of the keyring
  (every sync key, sealed under the code key) and its version; and, for
  15 minutes after a code opened its wrap, the hash of an admit token.
- **What that means:** the server cannot open a wrap without the code. The
  key that seals a code's wrap is Argon2id over the code with a random salt
  of its own, under a domain of its own; the verifier the server is given is
  made under another salt and domain, so neither it nor its hash opens a
  wrap. A code is 60 random bits and every guess costs an Argon2id, so the
  wraps are not worth guessing at offline, as a password-sealed copy would
  be; that is why the password never wraps these keys. Whoever learns a code
  and the account's name can do what its holder can with it: set a new
  password (as before) and bring the account up on a new device with its
  history. Keep the codes as you would the password.
- **The admit token** lets the device the code was typed on add itself to
  the device list once: a list that is exactly the one on file and that
  device, at the next version, still signed by the identity key, which that
  device took from the history. When the list is full, the same list may
  also leave out exactly one of its devices to make room (the device picks
  the one longest inactive), named as removed; that device is cut off as
  any removed one is, and the recovering device then gives the account new
  keys and new codes, as a removal does. The token is 32 random bytes; the
  server keeps only its hash, compares it in constant time, and deletes it
  on use, on expiry, or when a fifth is made (the oldest goes). Nothing else
  changes how a list is accepted: the server still cannot add a device.
- **Spending.** Recovering with a code sets a new password and spends every
  code, as before; their wraps go with them. Opening a code while signed in
  (the password known, no other device at hand) spends that code alone and
  its wrap. Both count against the recovery limits, per address and, signed
  in, per account. The audit log records each opening (codes.opened) and
  each device a code let in (device.recovered), by the account itself.
- **Who makes them:** once an account has a device list, only a device on
  it makes new codes, gives codes their wraps or replaces the keyring wrap.
  A removed device knows the password still; codes of its own would open a
  wrap of its own and let it back in. The one exception is the recovery key
  and codes a recovered account sets up at its first sign-in, before its
  device is linked, while the recovery has left it without a recovery key.
  The server notes which device wrote the current codes; a device list that
  removes that device deletes the codes and their wraps with it (the device
  that published it is told, and makes new ones), so codes a device made
  just before it was removed do not let it back in. A keyring wrap is never
  newer than the device list's version plus one.
- **When they go:** a new set of codes replaces every wrap; a recovery
  clears the codes, their wraps and the keyring wrap; starting over clears
  the codes themselves too, with their wraps, the keyring wrap and any admit
  token, so codes from before it no longer work and new ones are made;
  Apoptosis and deleting the account delete all of it. Codes made before
  this version have no wraps: they work only on a device that is already
  linked, until new codes are made.

### Channel messages — the server CAN read them

Messages in channels are **not** end-to-end encrypted.

- They are encrypted in transit: every connection runs X25519 key agreement
  and XChaCha20-Poly1305. What kind of request or answer each frame is travels
  inside it, frames are padded to a few fixed sizes, and the server's name,
  icon and identity key are sent only once the connection is encrypted. A
  network observer sees that a client connected, when, and roughly how much
  went each way.
- Message content is additionally obfuscated with an internal transform keyed
  per channel — but **the server issues that key**, so the server can reverse
  it. That transform is obfuscation, not a security boundary, and is not
  intended as one.
- Channel messages are stored server-side in MongoDB, sealed at rest with
  XChaCha20-Poly1305 under a key derived from the server's data key, which
  exists on disk only wrapped under the operator's passphrase. The same goes
  for forum posts, docs and their versions, comments and suggestions, list
  items, saved page and list templates, scheduled announcements, events,
  rules, cards and their answers, scheduling answers, thread names and
  reflexes. What the
  database uses to find and order things stays readable to it: ids, times,
  kinds, channel and category names. Attachments were encrypted on the
  sender's device already, under keys that travel inside the sealed message.
  Each sealed value is bound to its collection, its field and the document it
  belongs to, so a value copied into another document does not open there, and
  plain text written where sealed text belongs is not served. This protects the
  database's files, dumps, backups and a copy of the disk;
  the running server reads everything, as it must to search and to send it.

A forward into a channel is a copy of another message, and the server checks
it before keeping it: the forwarder must be able to see the source, and the
copy must be the source word for word, its files sealed again under new keys
and uploaded again by the forwarder. Only then is it stamped with where it
came from, which is what readers are shown. A forward out of a direct message
cannot be checked by anyone but the two people in it, so it only ever says it
came "from a direct message"; the client warns before one goes into a channel,
since that copies it out of the end-to-end encrypted conversation and the
server can read it from then on. A forward pings nobody.

**A forum's votes stay counts.** In a forum set to questions and answers,
anyone who may write there can vote a reply up, once, and never their own;
the server keeps who voted for which answer, so that a vote counts once and
can be taken back, and tells everyone else only how many. Only the post's
author or someone with Manage forum posts accepts an answer. Whoever manages
a forum's posts, and outranks their author, can lock a post (no new replies
but from those who manage its posts; reactions and votes stay), close it as a
duplicate of another post of the same forum, or merge it into another of the
same forum: its replies move with their authors and times, encoded again
under the other post's thread, its followers follow that one, and it is
deleted. Each of these is in the audit log. Similar questions, offered while
a new post's title is typed, are looked up in the search index the server
keeps anyway: the title is matched and forgotten, never stored or logged,
and the answer names at most five posts of that forum the person can see.

**Docs pages can be narrowed, never widened.** Whoever manages a docs channel
(Manage Channels there) can say for each page which roles may read it and
which may edit it. A page's rows hold for the pages below it too, and only
ever take away what the channel allows. The server checks them on every read
and write: a page someone may not read is left out of the page tree, and so
are its versions, comments, files, the links to it and every change to it.
Moving a page out from under rows that keep people out takes Manage Channels
too, since it would let them in. Holders of Manage Channels see every page.
Anyone who may read a page and send messages in the channel may comment on it
or suggest a change; only those who may edit it accept a suggestion, which
saves the page anew. A page holds at most 100 open and 100 resolved
discussions of 50 replies each, and 2 MiB of comment text.

**Announcements can wait, and ask for a "Got it".** A scheduled announcement
waits on the server, sealed, until its time: at most 20 per channel and 5 per
author, up to a year ahead. When the time comes, the server checks again that
its author may still post there; a banned author's announcements are not
published. Its author sees and edits it; those with Manage Announcements see
it and may cancel it, which is in the audit log. A post that asks readers to
confirm keeps who pressed "Got it": everyone sees how many have; its author,
while they may still post announcements there, and those with Manage
Announcements see who has not, and may remind them, once every 12 hours for
each post and at most 20 times in 12 hours in all.

**Threads can be locked, archived and kept private.** Manage threads (given
by an upgrade to every role that had Manage Messages) locks, archives,
renames and deletes threads; a thread's starter may lock or archive their
own, and only a manager undoes what a manager did. Nobody but managers
writes in a locked thread, and nobody in an archived one: messages, edits,
poll votes and form answers alike. A locked forum post takes no edit to its
body but from those with Manage forum posts. A thread may become a forum
post: the server seals a copy of its messages under the forum's key, and its
files stay where they were.
A private thread is seen only by its starter, the roles and members they let
in, and holders of Manage private threads (given by an upgrade to every role
that had Manage Channels); Manage Messages and Manage threads alone do not open
it, Administrator does. Everyone else learns only that a message started a
private thread: never its name, messages, people or activity, which search,
the inbox, thread lists, the member list and every push leave out. A mention
of someone not let in notifies nobody, and only its writer is told. A member
keeps at most 20 active private threads in a channel, and at most 500
threads of their own there in all, archived ones included. The audit log
records what moderators do to a private thread without its name. Like a
private channel, a private thread is private from members, not from the
operator.

**A channel can be private from its first moment.** Made from a category's
"+" in the channel list, a private channel and who may see it go in one
request, which the server checks and applies as a whole: it is never public,
not even for a moment.

**In plain terms: the operator of a SynapSYS server can read every channel
message on it, and cannot read any direct message.** If you are self-hosting,
you are that operator. If you are joining someone else's server, you are
trusting them with your channel messages.

### Private channels are private from members, not from the operator

Roles decide who sees which channel, and the server enforces it: a channel an
account may not view is left out of its channel tree, key included, and its
messages, history, unread counts, typing and files are never sent to that
account. The client hides what a role does not allow as well, but that is
convenience; the server's check is the one that counts.

None of this changes the encryption. A private channel is exactly as readable
to the operator as a public one, and so it is to anyone holding the
Administrator permission, to which overwrites do not apply.

**Manage Roles and Manage Permissions together amount to access to every
channel.** A holder of both can allow a role below their own into a private
channel and then give themselves that role. Give that pair only to people you
would let read everything.

**The audit log shows only what its reader may see.** Reading it needs
View Audit Log, checked by the server for every page. A channel or category
the reader cannot see is shown as hidden, with nothing of what changed in
it, and the name a deleted one had is shown to administrators only.
People are named as they are called now, looked up when the log is read, so
the log holds no usernames of its own.

**Moving a channel to another category is a permission change.** A channel
takes on its category's permissions, so moving it out of a private category
can open it to everyone. The server treats such a move like editing those
permissions by hand: it needs Manage Permissions as well as Manage Channels,
sight of the channel and of where it goes, and the mover must hold every
permission the move changes. Putting channels in order within a category
needs Manage Channels only.

**Moving messages needs sight of both channels.** Manage Messages alone does
not let a moderator move messages out of, or into, a channel they cannot see.
Likewise the rules channel and the place of an event are named only to those
who can see that channel, and a role that a lock lets through is given only by
someone who could lift that lock themselves.

### Calls go through LiveKit, which sees who talks with whom, not what is said

Sound, screens and cameras go through LiveKit, a media server the
operator runs beside this server. This server never carries them: it decides
who may join and send, in a ticket valid for 60 seconds, and hands out the
call's key. The server takes each ticket for one join; LiveKit itself takes
the token in it until it expires.

**The operator can listen to channel calls**, as they can read channel text.
The server makes a key for each call and gives it to members over the
encrypted connection, only once LiveKit confirms they joined. Every frame is
encrypted with it (AES-GCM) inside WebRTC's own encryption, so LiveKit forwards
frames it cannot decode. Every leave brings a new key: someone who left stops
hearing.

**DM calls are end to end; the operator cannot listen.** The caller's device
makes the call's key and sends it inside the conversation, sealed by its
Double Ratchet together with the ring, as a message is; the answer, a refusal
and the end go the same way. This server only gives each of the two a ticket
for their room, and only for a conversation both accepted with no block
either way; it never has the key, and keeps nothing of the call. A ticket it
makes for itself, or for anyone else, joins the room and hears nothing: the
frames do not decrypt. Each call leaves one line in the conversation, kept or
not with its history.

**What LiveKit sees and keeps.** Each participant's IP address and port; who is
in which call and when they join and leave, as account and channel numbers
(`u12`, `c34`) and never a name; who sends and who listens, and when a
microphone is muted; the size and timing of every packet. Nothing is recorded.
Its log, at the default level, holds joins and leaves with those numbers and
addresses. Someone who runs both LiveKit and this server can put names to the
numbers.

**Packet sizes do not show when someone speaks.** Voice goes out at a constant
bitrate: every voice packet has the same size whether someone speaks or
pauses, and packets keep their pace while the microphone is open (between
words, and while push to talk is let go, it sends silence). The client checks
that LiveKit agreed to the constant bitrate and keeps the microphone off
otherwise. What still shows is whether a microphone is open at all (muting
stops its packets; mute is shown to the channel anyway) and how much traffic a
call makes. A modified client can send at a variable bitrate; that exposes
only its own user.

**Streams are encrypted as voice is.** A shared screen, window or camera, and
a stream's sound, are encrypted on the sending device under the call's key;
each viewer receives only the pictures it shows (none it paused) and a
stream's sound only while it has not muted it.
A shared window brings only its own program's sound; a whole screen brings
what the device plays except this app's own, so the call's voices never go
back into the call. The client reads that sound only while it is being sent.
LiveKit sees that a stream exists, its sizes and its traffic, not the picture.

**A voice room's screen stays in its room.** In a voice channel, someone with
Share screen may share one screen or window, with its sound, with the room
they are in; a room has one at a time. The sharer's device lets only the
people in that room receive it, track by track, whoever its voice reaches by
whisper or broadcast, and sets that before the picture goes out. A viewer
receives nothing until it chooses Watch. The server ends the share when its
sharer moves to another room or leaves a stage, and a moderator's mute or
Stop screen share ends it too. Who watches is shown with the call, as who is
in which room is. The frames
are encrypted under the call's key, which everyone in the call holds: a
modified client could send its own screen beyond its room, as it could its
voice.

**Signalling is encrypted, and pinned when asked.** The client reaches LiveKit
over `wss://`; plain `ws://` is used only on the same machine or the local
network, and both sides refuse it otherwise. With `LIVEKIT_TLS_PIN` this
server names the certificate's SHA-256 fingerprint over its own trusted
connection, and the client accepts that certificate and no other, whoever
signed it; that is how a self-signed certificate works for a LiveKit reached
by IP address. Nothing, not even the ticket, is sent before the check.
Without a pin, the system's certificate authorities decide.

**Media goes straight between each device and LiveKit**, over UDP or TCP. On
the way, anyone sees the addresses and the traffic described above, not the
sound.

**Networks that let only port 443 through** are reached by TURN over TLS,
when the operator sets it up (the server's README): the media then goes
inside a TLS connection to LiveKit on port 443, under a certificate from a
certificate authority that the call engine checks. It changes what is seen on
the way, not what is protected: inside it, the media is encrypted as always,
end to end.

**Moderation in calls follows rank and blocks.** A whisper never reaches
someone who blocked its sender or whom the sender blocked, whether it names
them or their room. Lifting a server mute or deafen needs rank over whoever
set it (the owner and Administrators excepted), and someone ranked lower
adding to it does not take it over. A room kept to roles stays closed to all
but those who manage rooms once every one of its roles is deleted, also after a
restart, until a manager saves it again.

**A stage's audience cannot be heard.** In a voice room set to Stage, the
server gives a microphone only to the people on its stage; everyone else in
the room gets no right to send sound from LiveKit, so a modified client has
no microphone to open. Its speakers are holders of the room's speaker roles
(with Speak) and whoever a moderator brings up; a moderator is anyone with
Mute members there, who could already silence anyone. Someone brought up
starts muted. Going down, leaving the room, or losing Speak or the speaker
role takes the microphone away at once. The audience cannot whisper,
broadcast or take priority; a raised hand is only a request, one every five
seconds at most, and sends no sound. A stage holds 1 to 8 speakers and an
audience of up to 200; a call holds at most 250 people. Every stage change a
moderator makes is in the audit log.

**Watch together never sends a video through the server or the call.** In a
streaming channel's call, someone with Share screen picks a video from a media
channel they see; the server checks that it is one, keeps only which item it
is, where it is and whether it plays, and tells everyone in the call. Each of
them is given the item only if they see its channel too, and fetches and
decrypts their own copy as from that channel; whoever does not see it is told
there is a video, not what it is, and listens in the call only. Nothing is
fetched, decoded or played on a viewer's device until they press Watch. Only
those in the call take part, only its host steers (and, if the host allows, pauses for
everyone), and the session ends when the host stops it, leaves the call, or the
item is deleted. A moderator stopping someone else's session is in the audit
log.

**The device guards a call's keys and pictures.** The keys of a call are
wiped from memory when it ends; a DM call's key is only ever the caller's,
and a key the server sends during a DM call is ignored. The pinned tunnel to
LiveKit listens on this device's loopback only and serves only connections
that carry the current call's random token. A picture larger than 4K
(3840 × 2160) is dropped unseen, and one that keeps coming that large is no
longer received. While the app is locked, an incoming DM call neither rings
nor shows: it becomes a missed call.

### What is stored on your own device

Under your user data directory, sealed at rest with XSalsa20-Poly1305 under a
random 32-byte master key, except where the table says otherwise:

| File | Contents |
|---|---|
| `dm_vault_<accountId>.json` | The master key, wrapped with Argon2id from your password, at the moderate setting, wrapped once more under a random device key while the login is remembered, and which server the account is on; while a new master key replaces the old one, the keys it replaced, sealed under the new one |
| `dm_identity_<accountId>.json` | Your long-term DM keypairs |
| `dm_prekeys_<accountId>.json` | Signed and one-time prekeys |
| `dm_peers_<accountId>.json` | Pinned DM identity keys of people you have messaged |
| `dm_session_<accountId>_<peer>.json` | Ratchet state per conversation |
| `dm_history_<accountId>_<peer>.json` | Message history while history is on, when it was switched on or off, and which messages are pinned; at most 50,000 messages or 32 million characters per conversation, the oldest dropped first |
| `dm_unread_<accountId>.json` | How many messages each conversation has waiting |
| `known_servers.json` | Pinned server identity keys (not secret, not sealed) |
| `known_accounts.json` | Which account id each user you logged in as had on each server, by user id and by name: your usernames per server (not secret, not sealed) |
| `saved_servers.json` | Saved connections (not secret, not sealed) |
| `read_state_<accountId>.json` | Where you stopped reading in each channel (not sealed) |
| `wallpaper.jpg` | Your wallpaper, re-encoded when you chose it (not secret, not sealed) |
| `gifs/<accountId>/` | Your favourite GIFs and their list |
| `saved_messages_<accountId>.json` | The messages you saved, each with a copy of its words, where and by whom it was, and its reminder |
| `attachments/files/`, `attachments/cache/` | Channel files and pictures you opened, kept as the sealed blobs the server holds; each opens only under the key its message carries (sealed per file, not under the master key) |
| `attachments/dm/<accountId>/` | Files and pictures of your direct messages, kept the same way; their keys are in the sealed DM history. They are fetched without a click up to 16 MB each and 1 GB in all; past that one waits on the server until you open it |
| `attachments/ephemeral/`, `attachments/outgoing/` | Files of ephemeral conversations, kept for one login only, and sealed files on their way out, emptied at every start (sealed per file) |
| `avatars/` | Avatars, banners, emoji and stickers of the servers you use, named by the hash of their contents (not secret, not sealed) |
| `profilePictures/<server>.cch` | Which avatar each username in your message history had, one file per server, for showing history offline (not secret, not sealed) |
| `themes/` | Themes you added (not secret, not sealed) |
| `<name>.unreadable-<time>` | A vault, DM file or folder that no longer opened and was set aside rather than deleted; removed by a seed-phrase recovery or the account's deletion like the rest |
| `client.lock` | Keeps a second copy of the app from running for the same user (not secret) |

Settings are kept apart from these, by Qt's settings store: on Linux a file
under your configuration directory, on Windows the registry under
HKEY_CURRENT_USER. They hold the theme and language, whether
link previews and notifications are on, the folders you last saved to and
attached from, the player's volume, and which channel was last open on each
server. They also hold the username you last logged in with, which server it
was on and whether to log in by itself, the reminders you set on events and
which channels notify you. Nothing else in them is secret, and they are not
sealed. On Windows the remembered login is kept there too, sealed by the
system (DPAPI) so that only your Windows account on this machine can open it.
Deleting the account removes its last channel and its reminders from them.

Outside your data directory the app keeps its notification icon in your cache
directory and the theme's drawings in your temporary directory, neither of
them secret. The credentials page offers to save your backup codes and seed
phrase to a file of your choosing, readable by you alone; that file is plain
text and yours to keep safe.

What you have written but not sent is kept for each channel and conversation
in memory only, until you log out, and is never written to disk.

A remembered login is kept in your operating system's credential store, not in
these files: the resume token that logs this device back in (see
[Your password](#your-password)) and a random device key, made when you tick
"remember me", that opens a wrap of the vault's own. Nothing derived from your
password is kept, so the store holds nothing to guess the password from.
Whoever can read that store can use the account and open its direct messages
on this device until the token is used up or ended, so leave "remember me"
unticked on a machine you share. Forgetting the login, or the server ending
it, removes the device wrap; a device key that no longer opens the vault signs
you out and asks for the password once.

The indirection matters: the password wraps the master key, and the master key
seals everything else. A password change, a backup-code recovery and "Replace
local keys" in Settings → Security each make a new master key. The vault keeps
the keys it replaced, sealed under the new one, and every file is sealed again
under the new key in the background, oldest first, through a temporary file and
a rename. Each sealed file names the key it is sealed under by a short hash of
it, so the app opens it either way meanwhile, and closing the app or signing
out only pauses the work until the next sign-in. Once no file names an old key,
the old keys leave the vault. A copy of the vault taken before, with the old
password, then opens only what was in that copy: nothing written or sealed
again since. What was copied stays readable to whoever copied it. A remembered
login is wrapped again for the new key. Personal notebooks and My calendar are sealed under a key of their own,
which every account on the device that opens them wraps; a rotation wraps that
key again under the new master key but does not replace it, so an old copy of
the vault and the notes keyring, with the old password, still opens them. The
password's wrap stores the Argon2id setting it was made with, so the
setting can be raised later; a wrap from an older version is made again under
today's setting at the next login with the password. While a password change
waits for the server's answer, the vault holds a wrap for both passwords, each
opening its own key; the answer, or the next login, settles which one stays, so
a dropped connection never leaves the vault under a password the server does
not know.

The account id in these names is the server's to choose. A vault records the
server it belongs to, by its identity key, when it is made, and is
opened, set aside or deleted only for that server: a server cannot reach the
direct messages this device keeps for an account on another.

Nor can a server quietly make you somebody else. The device remembers which
account id each user had on each server the first time it logged in as them,
and refuses a login where the server now names another one, names no user,
names an account id it already holds for someone else, or answers for another
name than the one typed; a new registration is checked the same way: that would start
a fresh vault, a new DM identity and an empty list of verified contacts, and
any key the server then handed out for a peer would look like a first contact.
Only removing the server from the list, or clearing its trust, forgets what was
remembered for it. Whenever a vault does not open and is set aside, and a new
DM identity is made, the app says so, rather than leaving it to the log. Saved
messages, member notes, favourites and notification settings are set aside
with it, as everything sealed under the same key. A pinned-contacts file
that no longer opens is set aside too, and said so: those contacts then look
like first contacts until they are verified again. Messages waiting in the
mailbox are only acknowledged once this device could open them; until then
they stay on the server. A DM identity the server hands out is only taken for
a request you accepted.

**The app lock** covers what is on this device: at a start it keeps the
local vault (direct messages, the remembered login's wrap) closed until the
password is typed, and while you are away it covers the window. It is not a
sign-out: behind it the connection stays open, the master key stays in memory,
channels keep arriving, and the remembered login stays valid. After three
wrong passwords each further try waits, from 5 seconds doubling up to 15
minutes; this is counted in memory, so a restart starts it again. DM requests
and questions that arrive while it is up wait until it is unlocked; none is
answered for you.

On Linux the client keeps itself out of core files in release builds;
on Windows, the system's error reporting can still write a dump of it. Release
builds print no debug output. The client runs once per user at a time, so two
copies never write the same files.

### The two recovery paths do different things, on purpose

**Backup codes keep your messages.** Each code wraps the account's code key on
the server, which opens the sealed history your devices keep there, so
recovering with one brings the account back with its history on any device,
the one you lost or a new one (see [Recovering on any device with a backup
code](#recovering-on-any-device-with-a-backup-code)). A device whose vault the
old password sealed starts a new vault. The recovery spends every code; the
next sign-in issues new ones, with wraps of their own.

The codes are made on your device and never sent. The server is given a
verifier for each, Argon2id over the code, and keeps a hash of that; what
wraps the code key is derived from the code with another salt under another
domain, so nothing the server holds or is sent opens a wrap. Codes no longer
wrap a device's master key. Codes are twelve
characters, shown as XXXX-XXXX-XXXX; case, spaces and dashes do not matter,
and O, I and L read as 0, 1 and 1.

**The seed phrase signs for one recovery only.** What it signs names the
server, the account, the server's challenge and the new password's
credential, so a signature is good for that recovery and nothing else.

**The seed phrase destroys them.** It is the nuclear option, and that is what the
word means: it always works and it always costs you the history. On a successful
seed-phrase recovery the client deletes the vault and every DM file for that
account, copies set aside earlier included, and a new DM identity is generated at next login. Your peers will see a
changed fingerprint.

**Either one spends the other.** A recovery of either kind leaves the account
with no seed phrase and no backup codes on the server. The next login with the
password makes a new set of both and shows it once, saying that the old ones no
longer work.

Use a backup code if you have one. Use the seed phrase when you do not.

**Either recovery ends the old ones.** Whoever forced a recovery may have set
up a seed phrase or backup codes of their own first, so a recovery voids the
account's seed phrase and every backup code it had. At the next login with the
new password, the app makes a new phrase and new codes and shows them once;
until then, the account has no way back in but its password.

**Formulas** in messages are LaTeX from whoever wrote them, laid out on your
device by MicroTeX; nothing is fetched to draw them. Commands that would
define macros, change settings for every other formula, or read files are
refused before the parser sees them, as are formulas past a length, nesting
or size limit; a refused formula shows as the code it was written as.

**Link previews** are fetched by the sender's client when a link is pasted,
and travel inside the message: title, description and a picture, the picture as
an ordinary encrypted attachment. Readers never contact the site, so a link
cannot be used to learn who read a message, and in a DM the preview is as
end-to-end encrypted as the rest. The site does see the sender's address,
which is the one person who chose to share it; previews are never fetched in
ephemeral conversations, or when the client cannot tell whether a
conversation is ephemeral, or for local and non-https addresses, and can be
turned off under Chat → Link previews, which covers links added to a media
channel too. Before the site is asked, its name has to be a public one and
every address it resolves to a public address, and so for each redirect and
for the picture; the connection then makes a lookup of its own, so a name
that gives a public answer to the first and a local one to the second is not
caught. A preview is only the sender's word for what the page is, so the card
shows the link's real host first, in ASCII, is shown only for a link the
message itself carries, and opening it asks first.

**Template import** by code asks the service the template was made with for
it, from your own computer, when you import one that way: that service sees
your address and the code, and nothing else. The SynapSYS server is not
involved. Pasting the template's JSON or opening it from a file contacts
nobody.

**Files and videos** are encrypted on your device like images, each under a
key of its own that only the message carries, and sealed in 64 KiB segments,
so a file of any size is never held in memory whole, by the client or by the
server, which stores the sealed chunks and cannot open them. How large a file
may be is the server operator's setting, 25 MB unless they change it. The app
never opens a file it received: it is decrypted only to where you choose with
Save As, and the card then offers to show it in its folder, nothing more. A
file or picture saved this way gets the extension of what it is and the
system's mark for downloaded files (on Windows its zone), and a name that would run when opened is warned about first. A
video shows a poster, a still frame the sender's client took, decoded like any
other image. The video itself is decoded, by Qt Multimedia's FFmpeg backend,
only when you press play, and it plays straight from the sealed file, so
nothing decrypted is written to disk. Files in an ephemeral conversation are
kept sealed in a folder emptied at every login and logout, their keys only in
memory.

**Sounds**, in a message or a media channel, are files like these, and the
server cannot see inside them either, so the client does the checking. A sound is handed to the
decoder only if its own first bytes are one of the formats sounds are played
in (Ogg with Opus or Vorbis, FLAC, MP3, WAV with plain samples, M4A); a
playlist or anything else is refused whatever it is called, and the name the
decoder is told is chosen from those bytes, never the sender's. An ID3 tag at
either end of the file is cut off before the decoder sees it, nothing a file
says about itself is shown, and any picture track it claims is turned off, so
a cover inside it is never decoded; a sound's cover is a separate picture its
uploader added. The sender's client runs the same checks before sending: in a
message, a file that fails them goes as an ordinary file to save, never as a
sound; in a media channel it is not sent. Like a video, a sound is decoded
only once you press play, straight from the sealed file, and nothing is sent
to the server while you listen. An album's name is sealed under the channel's
key like an item's title; the server knows which items it holds and what kind
each is, so it can count them, and takes only the channel's own items, from
whoever may add them; changing somebody else's album needs Manage media and is
in the audit log.

**Profile pictures and banners** are public to the server, like the rest of a
profile, and every member's client draws them. A still one is decoded by the
server, PNG only and under strict limits, and stored as a PNG the server made
itself. An animated one is never decoded by the server: it is read block by
block, its comments and any other application's data are dropped, and it is
written out again from the frames, their timing and the loop count, within a
fixed size, frame count and picture size (256 by 256 for an avatar, 600 by 240
for a banner). Every client then decodes it under the same limits as an
animated image in a message, and plays it only while it is on screen. In a
conversation, a picture moves only up to 1024 pixels a side and one megapixel;
a larger one is shown still.

**Desktop notifications** are handed to your desktop's notification service,
outside the encryption, and it may keep a history. A notification for a direct
message therefore only ever says who wrote, never what; channel notifications,
reminders and assignments show an excerpt or a title unless you turn that off
under Chat → Notifications.

Messages in **ephemeral mode** are never written to disk — they exist only in
memory for the lifetime of the session, at most the newest 5,000 per
conversation. That means "not persisted", not
"cryptographically unrecoverable from RAM".

A direct conversation starts with its history saved, on both sides. **Switching
history on or off mid-conversation takes both people.** One asks,
the other agrees or declines; neither can change it alone. The request, the
answer and the switch itself travel as messages inside the conversation's own
end-to-end encryption, so the server can neither read nor forge them, nor tell
whether a conversation keeps its history. Each direction switches at a
marker in its own stream of messages. Whatever happens to those markers, every
message carries its sender's word on whether it is kept, sealed with it, and
is kept by the other side only if the sender keeps it and that side agreed:
nothing is kept on one side that the other treated as ephemeral, and a side
that has not agreed keeps nothing of the other's. If the two disagree, the
conversation says so. What was
already saved stays when history is turned off, and turning it back on does
not bring back what was said while it was off. The history file records that
a switch happened, and when, so the gap still shows after a restart.

**Exporting** saves a conversation's saved history as one HTML file wherever
you choose, images included; files and videos are named, not included. That
file is **not encrypted** — anyone who can open it can read it, and the page
says so. Only what is saved can be exported: not while any of the conversation
is ephemeral, and never the messages of an ephemeral stretch, even after
history has been turned back on. The other person is always told, with a line
in the conversation, and an export is only possible while they can be told:
if telling them fails, the file is deleted again and you are told.
Nothing prevents a screenshot or a modified client from keeping a copy
silently: the notice is honesty between people who use the app as it is, not a
guarantee.

---

## Reflexes

Reflexes are the server's own automations: a welcome when someone joins, a
command anyone may use, a button that hands out a role, a guard against
floods and raids. They are made in the client under Server Settings →
Reflexes by anyone holding **Manage Reflexes**, and the server runs them.

**A reflex acts with the permissions of whoever saved it last, as they are
now.** It cannot do anything that person could not do by hand: every step is
checked again against their permissions at the moment it runs, in the channel
it acts in, and against their place in the role hierarchy. If they lose a
permission a step needs, leave the server or are banned, the reflex pauses
itself and tells everyone who manages reflexes why. Saving it again makes the
new saver the one it acts as. **Manage Reflexes is therefore as strong as the
other permissions of the people who hold it**: give it only to people you
would trust with what their own roles allow, done automatically.

**Letting anyone hand out roles needs saying so.** A reflex anyone may use,
press or pick from that gives or takes a role, or moderates, is refused unless
its saver confirms it, and so is switching such a reflex on. A dropdown of
roles offers only roles its saver may give and take, checked when it is saved
and again at every pick, which runs as the saver's own role steps. Reflexes that come with a
template arrive switched off, and switching one on asks the same question,
checked by the server.

**Administrator goes past a reflex's roles.** A command, a menu action, a
button or a dropdown limited to roles is for those roles, the server's owner
and anyone holding Administrator, as Administrator allows everything else.

**Old posts answer to the saver of today.** A button or a dropdown runs the
steps it was posted with, but every press and pick checks them again against
the permissions of whoever saved the reflex last, as a save would, and only
that press is refused if they fall short. A press or a pick never pauses the
reflex, and a role deleted since can no longer be picked.

**What a reflex is sent is what its saver could read.** A reflex listening to
messages hears only channels its saver can see, and quotes nothing from any
other. A test run names only channels the tester can see.

**Nothing in what a reflex writes becomes markup of its own.** Names, words
quoted from a message and answers to its forms are escaped, and stripped of
characters that reorder or hide text, before they go into a post; the same
goes for the labels, placeholders and questions a reflex is saved with; only the mentions and channel links its author wrote in the
template are kept, and a link only to a channel its saver can see.

**A reflex is bounded.** At most 50 per server; each at most 40 steps, three
levels deep, and 64 KB as a whole. One that runs more than 30 times a minute
by itself, from messages, joins or a schedule, pauses for ten minutes. A
command or an action runs at most 120 times a minute; past that, members are
asked to try again shortly and it does not pause. Buttons and dropdowns are
limited per member instead: one press on a post every three seconds and 20 a
minute. One member sets off one reflex at most 8 times a minute through messages,
reactions, mentions or links, and all reflexes together at most 40 times a
minute; past that, their runs are dropped and nothing pauses, so no single
member can pause a reflex meant to protect the server. A member may have three
runs of one reflex waiting at once, and one open form. An event made by a
reflex that an event soon set off sets no reflex off in turn, so reflexes
cannot keep each other running through a calendar. The whole server runs at most 600 a minute, of which what members
set off may use 450, so protection and schedules always have room; at most 256
wait at any moment, and past that, runs are dropped.

**A reflex's pictures and videos are files like any other.** Its editor
prepares, seals and uploads them as the composer does, and their keys are kept
in the definition, sealed with it. A reflex takes only uploads its saver made
and sent nowhere, and its saver must be allowed to attach files where it shows
them. They are kept while the reflex, or one of its kept versions, shows them,
and after that while a post still does; then they are deleted. Anyone who
manages reflexes may fetch them, and so may anyone who can see a channel where
a post showed them, or who was answered with them in words only they saw.
Templates never carry them.

**The operator sees reflexes as they see channels.** Definitions, their
versions, what set each run off and the answers given to a reflex's forms are
sealed in the database with the server's data key, like usernames, so a
database copy without the key file and its passphrase does not show them; the running server opens
them to run them. Rows that name members carry keyed tags of their accounts,
under a key kept sealed among the server's settings, so that the rows naming
someone can be found without opening every row. Every change to a reflex, switching it on or off, pressing a
button on one of its posts, stopping a run and running one again is in the
audit log.

**What decides what a reflex may do is sealed with it.** Whether it is on,
who saved it and whether it was deleted, and for a waiting run or a posted
button which reflex and version it belongs to, are sealed into a note bound to
the document, so someone who can write to the database but has no key cannot
switch a reflex on or make it run as somebody else: a reflex whose fields no
longer match its note is served switched off with no saver, and such a run or
post is ignored. The note was added to existing reflexes at the first start of
this version, from their fields as they stood then; a file `reflex-control-v1`
beside the key file records that it is done. Keep it with the key file, as
`sealed-text-v2`. A pause, the members a run names and whether a post was
answered are not sealed this way.

**Channels reflexes make are the owner's to allow, and closed to everyone else.**
A reflex may make a channel for a member and close it again, which is a way
round Manage Channels unless it is fenced. It is, by the server, at every run:

- *Off until the owner turns it on.* Only the owner can switch on "Let reflexes
  create channels", and only they can change its caps; an Administrator cannot.
  Turning it off stops new channels; existing ones stay.
- *Its own channels only.* Every channel a reflex makes is recorded with the
  reflex that made it. Only that reflex may close it, whatever a hand-edited
  definition says: any other channel is refused, and the run is ended without
  pausing the reflex. Until the administrators **take it over**, which is
  final and in the audit log, the channel's permissions are the reflex's and
  every edit of them is refused.
- *Fixed when written.* The category and the kind of channel are chosen when the
  reflex is saved, never from anything a member typed, and a rules channel is
  never made. The name is built from a template and cleaned: lower case,
  letters, digits and single dashes, so a member's name can carry no mention,
  no space and no mark; a name taken gets a number.
- *A short list of rights.* The member it is for and the named roles get
  View, Send, Attach and the kind's own "create" right (Connect, and Speak in
  voice channels), nothing from the Manage group, never Administrator.
  @everyone is denied View, so the channel is private. The saver must hold
  every right it hands out in that category, and Manage Channels, checked when
  it is saved and again at every run; if lost, the reflex pauses itself.
  A channel is never left open to everyone: if it cannot be closed to them the
  moment it is made, it is taken back.
- *Capped.* One open per member by default (at most five), 50 per reflex, 200
  for the server and 30 seconds between two made for one member; the owner may
  set these, within limits, and the server's own limit on channels still
  applies. A member refused is told privately and no reflex pauses because of
  them.
- *No loops, no chains.* What happens in a channel a reflex made never sets that
  reflex off, and no run in such a channel can make another channel.
- *Everything is in the audit log:* each channel made, closed, locked and taken
  over, with the reflex and, for the ones made, the member. A channel can close
  by itself after quiet days or a delay; that too is logged, as the reflex's.

**Protection keeps working under load.** Flood, mention and new-link guards
are never paused by the reflexes' run limit: runs past it are dropped
instead. A reflex kept to channels also watches their threads, and its
commands work there. The key the tagged rows are made with is held in
locked memory and wiped when the server stops. When an account is erased,
the text it gave reflex commands goes from the replies, and its pending
timed steps go too.

## Roles channels

A Roles channel is a page of groups of roles members pick for themselves. Each
pick changes the member's own roles, so the server treats it as a role change
and checks every one; a modified client can take no role it was not offered.

- *Only everyday roles.* A role can be flagged "Members can pick this role" by
  someone with Manage Roles who outranks it, and only while it allows
  everyday things alone (view, send, attach, connect, speak, share), on itself
  and in every channel overwrite that names it. Administrator never. When the
  role is later given anything more, on itself or in an overwrite, the flag is
  dropped in the same change, and members keep the role they already picked.
- *No rank.* A picked role counts for nothing in the hierarchy: holding one
  never puts a member out of a moderator's reach, however high it sits.
- *Checked at every pick.* The role is on this page and still qualifies, the
  member can see the channel, has agreed to the current rules and is not
  timed out, the group's limit holds (pick one replaces the old pick; up to N
  refuses the next one), and no active channel lock is open to the role, so a
  pick can never get anyone past a lock.
- *Who edits.* A page is saved by someone with Manage Channels in the channel
  and Manage Roles, and a role new to the page must be one they could give by
  hand. Up to 20 groups and 100 roles a page; a role in one group of a page.
  Imported roles are never flagged.
- *Bounded and logged.* Thirty picks a minute per member. Picks and drops are in
  the audit log under their own filter, left out of the whole log so they do
  not bury the rest; saving a page is logged with the channels.

## What the server keeps

Encryption covers what is said, not the facts around it: to deliver a message
at all, a server has to know who sent it, who it is for and when. This is the
complete list of what a SynapSYS server stores, how long it keeps it, and what
it is for.

It describes the server as shipped. An operator runs their own copy and can
change it, keep database backups for as long as they like, or record traffic
at the network level, and none of that is visible from outside. What follows
is what the software does, not a promise about any particular server.

### Kept until deleted

| What | How long | What for |
|---|---|---|
| Your account: user id, account id, username (encrypted, see below), a keyed hash of your login credential and the salt it is derived with (see [Your password](#your-password)), hashes of your backup codes' verifiers (a code opened on its own stays in its place, marked spent) and the id of the device that wrote them, your recovery public key and the salt it was derived with (encrypted, see below), when the account was created, whether it is banned or restricted, and whether direct messages may wait for you | Until the account is deleted | Logging in, recovery and moderation. A ban marks the account, pauses the reflexes it saved last and starts the 30-day forgetting of its saved values; nothing else is removed |
| Your profile: display name, avatar, banner, bio and status (display name, bio and status encrypted, see below) | Until you change it, or the account is deleted | Shown to every account on the server |
| The roles you hold | Until they are changed | Deciding what you may do. Visible to every account |
| Your conversations with people on linked servers (Plexus): the link, their id there, requested or accepted, and who asked; whether you take requests from other servers | Until the conversation ends, the link is removed or given a new key, or the account is deleted or erased | Letting only agreed conversations through, both ways. Never shown to anyone else |
| The profile of a person on a linked server you talk with: their username, display name as this server cleaned it, the avatar as it rebuilt it | Until nobody here talks with them, they are forgotten or blocked by the operator, or the link goes | Showing their name and picture to those who talk with them, and only to them |
| Your blocks of people on linked servers; the operator's blocks of people on other servers (that server's fingerprint, their id, the name and alias then) | Until lifted (yours also with your account) | Dropping what they send without a word; refusing them |
| Which profile of yours went to which linked server (a hash) | Until the link goes or the account is deleted or erased | Not sending an unchanged one again |
| A hub this server hosts (Plexus Hubs): its name, description, channels, the servers in it, and for each member the card their server signed (server fingerprint, account id, username, display name, identity signing key), their picture as this server rebuilt it, when they joined; every post and reply with its author, times, signature and words (encrypted, as channel messages are), its thread, its edit and deletion, its pin (when, the moderator's signature), and each reaction with who and their signature | Until the hub is closed; a member who leaves stays as the author of their posts; an account deleted at home takes its posts and reactions as that server took its messages; a deleted or removed post keeps no words | Keeping the hub's only copy, checking every act |
| A hosted hub's files (Plexus Hubs, protocol 66): each file's bytes as its author's client encrypted them (the key rides in the post's words, which the host reads, so the host can open them), its size and hash, the hub, the author (server fingerprint, account id) and the post it is on; a file parked from a linked server waits for the post that names it | With its post: a post deleted, an edit dropping the file, a moderator's removal, a ban with "remove posts", an account deleted at home with its messages, the channel removed or the hub closed take it (a server leaving the hub does not; its posts stay); a file no post names goes after an hour (uploaded here) or a day (parked from a link) | Serving the hub's members their files |
| A member's upload for a hub hosted elsewhere (Plexus Hubs, protocol 66): the encrypted file, its size and hash | Until the post naming it is queued for the host (then only the queued copy, as any queued item, until the host takes it, it expires, or the author unsends the post), or an hour if no post names it | Carrying it to the hub's host |
| A move of a hub (Plexus Hubs, protocol 68): the hub, the other server, who started it (owner or operator), its state, the counts and estimate, the servers that cannot follow; on the target, the copy kept apart until the switch | Until the move switches, fails or is called off (a failed or cancelled copy is deleted at once) | Moving the hub, telling the operators how far it is |
| Where a moved hub went (Plexus Hubs, protocol 68): the hub's id, the host it left, the host it went to, when | 30 days | Telling members and servers who still ask the old host where the hub lives now |
| A hosted hub's ranks and bans (Plexus Hubs): who is an admin or moderator (server fingerprint, account id) and who gave it, when; who is banned, by whom, when; a post a moderator removed: who removed it, when, and their signature | A role until it is changed or its holder leaves (removed, banned, their server out of the hub) or their account is deleted; a ban until lifted, the hub is closed, or the account is deleted at home (a ban outlives its server leaving the hub, so a server that comes back brings no banned person back in) | Deciding who may act on whom; keeping a banned person out |
| The ids of acts on a hosted hub (roles, removals from the hub, bans, unbans, channel changes): the act's id, a hash of its signature, when | Nine days | Refusing a replayed act (acts older than eight days are refused anyway) |
| A hub hosted elsewhere this server takes part in or is invited to: its id there, name, description, counts and channels as the host last told them, whether its members may join; which of its own members joined | Until the server withdraws or is removed, the hub is closed, the link goes, or the member leaves (an account deleted takes its rows) | Showing members the hub, forwarding their acts and reads. Nothing of its posts is kept |
| A linked server's largest file, its own name and its icon as this server rebuilt it | Until the link goes or takes a new key | Telling members what they may send there; its badge |
| A file pushed to you from a linked server: the sealed blob, its size, who sent it over which link | 30 days, or until every one of your devices has it | Your devices fetching it |
| Each linked server's key log head as this server verified it, and two that contradicted each other, as evidence | Until the link is removed or given a new key | Checking that its log only grows; showing a contradiction to members |
| The ids of the items each linked server delivered, and the ids of the sends queued for one that it has not answered yet (with the two user ids) | A day past the queue's time to live (`PLEXUS_QUEUE_TTL_HOURS`); a send also until it is answered | Delivering a resent item once; telling a sender only about its own sends |
| A media channel's album: its sealed name, who made it, its cover (one of its items, a picture of the channel, or a picture uploaded for it, whose file is the album's own and whose token is sealed) and the items it holds in order, each with its kind | Until deleted, or the channel is. A deleted item leaves every album, and stops being a cover; an uploaded cover goes when it is replaced or the album goes | Showing albums. Visible to everyone who can see the channel; the name and an uploaded cover only to those who hold its key |
| A forum answer's votes: how many, and the accounts that gave them | Until the reply, its post or the forum is deleted; an account deleted without its metadata is taken off them | Counting each vote once and letting it be taken back. Others are shown only the count |
| A docs page's access rows (which roles may read and edit it) and the ids of the pages it links to | Until changed, or the page is deleted | Deciding who may read and edit it, and showing which pages link to it, to those who may read both |
| A docs comment or suggestion: its sealed text, the passage it is about, its author and time, whether it is resolved and by whom | Until deleted, or its page is. A page keeps its newest 100 resolved discussions | Showing them beside the page, to those who may read it |
| A saved page template of a docs channel, or a saved list template: sealed, with who made it | Until deleted, or its channel is | Starting pages and lists from them. At most 20 page templates per channel; 20 list templates per server, 5 per person |
| A scheduled announcement: the sealed post, its author, its channels and when it goes out | Until it goes out or is cancelled, or its author or channel is deleted | Publishing it on time. Seen by its author and those who manage the channel's announcements |
| Who pressed "Got it" on a post that asks for it, and when its readers were last reminded; a reminder waiting in someone's inbox | As long as the post; a reminder until "Got it" or 30 days | Counting confirmations and reminding those who have not. Others see only the count |
| A private thread's roles and members, besides its starter | Until changed, or the thread is deleted | Deciding who sees it. Shown only to those in it |
| A Roles channel's page: its description, its groups and each group's rule, the roles in them and the line under each; and which roles members may pick | Until changed, or the channel is deleted. A deleted role goes from every page | Showing the page and checking picks. Visible to everyone who can see the channel; whether a role may be picked, to every account |
| Server settings changed from the app, such as how many pins a channel may hold | Until changed again | Limits that outlast a restart. Every account is told the values |
| The presence you chose: online, idle, do not disturb or invisible | Until you change it, or the account is deleted | The same presence on every device and at every login. Nobody else is told the choice, only what it shows |
| Your public DM keys: identity key, and for each device a signed prekey (the current one and the one before) and a stock of one-time prekeys | Until replaced, or the device is removed. A one-time prekey is deleted as soon as it is handed out | Letting someone start an encrypted conversation with each of your devices while you are offline. These are public keys, nothing secret |
| Your device list: each device's random id, the version, the identity key's signature over them, and when each device was last active | Until changed, starting over, or the account is deleted | Deciding which devices are yours. The list is served to anyone who may fetch your keys; when each was last active, only to your own devices |
| The key log: for every DM identity key stored and every device list accepted, the account id, those public keys or that list (device ids, version, signature) and the day (UTC) it happened, which anyone signed in can see; the hashes of the log's subtrees; and the newest 16 heads the server signed (size, root, time, signature) | For good: a leaf outlives a key that replaced it and the account it belongs to | Proving that every key and list the server hands out is the one everyone else is shown (see [The key log](#the-key-log-every-key-the-server-hands-out-on-the-record)). Public keys only |
| Your backup codes' wraps of the account's code key (each a nonce, the sealed key and the salt of the key that seals it, by the code's place in the set and the set's hash) and the keyring wrap (every sync key, sealed under the code key) with its version | Until new codes replace them, a recovery spends the codes, starting over, Apoptosis, or the account is deleted; a code opened on its own takes its wrap with it | Recovering on any device (see [Recovering on any device with a backup code](#recovering-on-any-device-with-a-backup-code)). The server cannot open them without a code |
| An admit token's hash, after a backup code opened its wrap | Until used, 15 minutes, or a fifth is made | Letting the device the code was typed on add itself to the device list once |
| Your sync log: sealed entries, each with its number, the device that wrote it, when, its size (one of seven), its kind, its key version and its tag (a keyed hash); which direct-message files it keeps (pins) and their sizes; whether the history switch is on; and, while a device folds the log, which device and until when | Until a fold replaces entries, the switch is turned off (message entries and pins), you start over, or the account is deleted. At most MAX_SYNC_LOG_MB per account, pins included | Keeping your devices up to date with each other (see [Your sealed history on the server](#your-sealed-history-on-the-server-sync-log)). The server cannot open an entry |
| Direct conversation pairs: that two accounts have one, which of them asked, whether it was accepted, and when that last changed | Until the request is declined or the conversation is ended | The server relays direct messages only between accepted pairs, which is what stops a stranger filling your mailbox. It is also the server's record of who talks to whom |
| Channel messages: text, author, channel, time sent, whether and when it was edited, whom it mentions, whether, when and by whom it was pinned, and who reacted to it with what. A pin also leaves a notice in the channel saying who pinned which message | Until the message is deleted; its notices and reactions go with it. Reactions with a server emoji go when the emoji is removed | Channel history, pins and reactions |
| The server's emoji and stickers: each picture, its name, whether it moves, who uploaded it (by user id) and when | Until removed; the uploader is forgotten when that account is deleted | Shown to every account on the server, which fetches the pictures by hash |
| Channel attachments: the encrypted file, who uploaded it, when, its size and the message it belongs to | Until the message is deleted | Channel history. The file's key travels in the message text, so the server can open a channel attachment just as it can read the message |
| A reflex's pictures and videos: the encrypted file, who uploaded it, when, its size, the reflex, and which messages show it in which channels (and whom it answered in words only they saw) | While the reflex or one of its last 20 versions shows it, then until the last message showing it is deleted | Reflex posts. The key is in the reflex's sealed definition and in the posts' text, so the server can open it as it can a channel attachment |
| Channels, categories, roles and their permissions | Until deleted | The server's structure |
| The audit log: what was done to the server, when, by which account (by user id) and to what: registrations, kicks, bans, role changes, channel and permission changes, invites made, moderators deleting or moving other people's messages, pins and unpins (which message, by id), the server's emoji and stickers added, renamed or removed (by name), and changes to the server's limits. Channel, category and role names as they were, and words people chose for what they did: the reason given for a time-out, thread and forum titles, template names, reflex button labels and saved-value names; never a username, an invite code, a password, an address or what a message said | 90 days, or as AUDIT_LOG_DAYS sets, swept every hour; an account deleted without its metadata is taken out of every entry at once | Letting those with View Audit Log see who changed what. Nothing in the protocol edits or removes an entry |
| Resume tokens: for each device that stays logged in, a random id, the account it belongs to, digests of its current token and of the next one handed out, and when it logged in with its password and last came back | Until it goes unused for 30 days (RESUME_DAYS), 90 days after the password was typed, or until it is ended (expired ones are swept every hour): by a password change on another device, a recovery, a kick, a ban, the account's deletion, or a used-up token presented again | Logging a device back in without its password |
| Reflexes: each one's definition, whether it is switched on, who saved it last, its name and picture, and its last 20 versions | Until the reflex is deleted; its name and picture stay after that, for the posts it made | Running it, and showing how it changed. Sealed with the server's data key |
| A reflex's last 50 runs: when, what set it off (who, where, the words it quoted, up to 300 characters) and how it ended | Until newer runs replace them, or the reflex is deleted; a member who deletes their account without its metadata has their names, ids and words taken out of every one at once | The reflex's history, for those who manage reflexes. Sealed with the server's data key |
| A run that waits, for a while or for an answer to a form: what set it off, where it got to, and the answers once given | Until it goes on, or is stopped; a form not answered within an hour ends it | Carrying it on, also across a restart. Sealed with the server's data key |
| A reflex post with buttons or a dropdown of roles: what its buttons run and which roles it offers, as it was posted (each version of a reflex stored once for all its posts), what set it off, and who decided it | Until the post or the reflex is deleted | Running a press as the post was made. Sealed with the server's data key |
| Saved values: numbers and lists reflexes keep, per member or for the server, and who last changed each | Until changed or reset; a member's are forgotten 30 days after they leave, and who changed one by hand when that person deletes their account without its metadata | What reflexes count and remember, such as points or warnings |
| Invite codes, in `invite_codes.json` beside the server: the code, when it was made and when it expires, and the user id of the account that used it | 30 days after it expires, swept every hour; the user id is forgotten as soon as that account is deleted | So that a code works once. Who made a code is in the audit log, by user id |
| Usernames given up, by a rename or an account's deletion: a keyed hash of the name's look-alike form, the account that gave it up (none once deleted) and when | 30 days | Nobody else takes a name people know for that long; the account that gave it up may take it back |
| Time-outs, slow mode, channel locks and a pause on invites: whom or where, until when, why, and which moderator | Until they end; the moderator's id is forgotten when that account is deleted without its metadata | Enforcing them, also across a restart |
| Who agreed to the server's rules, to which version and when | Until the account is deleted or the rules are removed | Letting in only those who agreed |
| Docs pages: every page's text, title and its last 200 versions, by whom and when | Until the page or its channel is deleted; a file neither the page nor a version it keeps names goes within a day, the rest with the page | Shared pages and their history. A member may write at most about 32 million characters an hour |

Pins and reactions in a direct conversation travel inside its encryption like
edits do: the server never learns that anything was pinned or reacted to, or
which message, or with what.

Editing a message replaces its text; the earlier version is not kept. Deleting
one wipes its text and its attachments, and it disappears from the
conversation for everyone. In the default soft-delete mode the server keeps a
marker of it, holding only the author's id, the channel, the thread it was in
and the time, which no client is ever sent. If the operator has turned on hard delete, there is no
marker either.

**Usernames, display names, bios, statuses and recovery salts are encrypted in the database**, with
XChaCha20-Poly1305 under the server's data key, each
value bound to its own column and row so it cannot be moved to another
account. The data key is on disk only in the server's key file, wrapped under
a passphrase the operator types at every start (Argon2id), and never stored.
Finding an account by name at login goes through a keyed hash of the
lower-cased name, which reveals nothing without the key. This protects the
database whenever it travels without the key file and its passphrase: a dump,
a backup, a database host run apart from the server, a copy of the server's
disk. It does not hide anything from the server
itself, which holds the key and has to read names to show them, nor from the
operator.

While it runs, the server keeps every account's name, display name, bio and
status opened in memory, with its avatar and banner hashes, to list members and
to name the authors of messages without reading the database for each.
Passwords, keys and recovery data are not among them. A copy of the running
server's memory holds these in the clear, as it already held the key that opens
them.

**A display name can be anything, so it is never what decides who someone
is.** The server refuses one that would pass for another account's username,
compared after folding case, spacing, punctuation, accents and the letters of
other scripts that look like Latin ones; and one that would read as a mention
of everyone. Your username stays under your display name on your card and shows
when the pointer rests on your name in a conversation. Questions about who
someone is, such as a safety number, a changed identity or a direct message
request, name them by username, which nobody else can take: a username given
up stays reserved for its old holder for 30 days, look-alikes included.

### Kept until delivered

| What | How long | What for |
|---|---|---|
| A direct message sent while one of your devices was offline: the ciphertext, sender and sending device, recipient device, time sent, and that device's sealed key and ratchet header; a copy of a message you sent from another of your devices likewise | Until that device has handled it and says so, then deleted; one it has not acknowledged when a connection drops comes again at its next sign-in. It does not otherwise expire | Delivering it when the device is back. At most 1,000 wait per device, 200 of them from any one person |
| Conversation requests, acceptances, declines, edits, deletions and endings sent while one of your devices was offline | Until delivered to that device. A new request from the same device replaces the old one | The same. At most 2,000 or 32 MB wait per device, and at most 200 edits, or 2 MB of them, from any one person |
| A direct message, request or receipt queued for a linked server (Plexus): ciphertext, the user ids, the sender's username, ephemeral public keys and device ids (a lookup: the typed name), never a private key or plaintext; a file's sealed chunks; a profile (username, display name, avatar) | Until that server acknowledges it, or it expires (`PLEXUS_QUEUE_TTL_HOURS`, a week; a key question a minute); a deleted, erased or banned account's at once | Carrying it there; what became of it is told to the sender |
| A hub act or membership change queued for a hub's host (Plexus Hubs): a post's or edit's words, an emoji, the member's card and picture at a join, the author's signature; like every queued item, encrypted at rest under the content key (bound to its link and number) | Until the host acknowledges it, or it expires (a week; a deletion's leave is queued again until it goes); unsent by its author, left with its hub, or a deleted, erased or banned account's, at once | Carrying it to the host; what became of it is told to the author |
| A file you uploaded for a person on a linked server | An hour until its message is sent; then until your other devices have it and a send that carried it is delivered, at most 30 days | Pushing it with the message; your other devices; a Retry |
| What became of a send to someone on a linked server (delivered, expired, refused) | Until a device of the sender acknowledges it | Telling the sender |
| A direct-message attachment: the encrypted file, who sent it and from which device, which devices may fetch it (the recipient's and the sender's others), which of them have, its size, and which accounts' sync logs keep it | Until every one of those devices has released it after fetching it, or 30 days; while a sync log keeps it, until that log lets go of it | The same. The server has no key for it. At most 200 wait per account, 40 of them from any one person |
| An upload that never made it into a message | One hour; one cut off by a restart, a day | Files are uploaded before the message that carries them is sent |

The mailbox is handed over a page at a time, and a row goes only once your
client has stored what it held and acknowledged it, never one another
account's client names. With mailbox delivery on, a message sent while you are
online waits there too until your client acknowledges it, so one written into
a connection that is just dropping is not lost; your client knows one it has
already handled and drops the copy.

With mailbox delivery turned off, no direct message waits for you: one sent
while you are offline is refused, and the sender is told, and an edit to one
is not held either. Ephemeral
conversations use the mailbox like any other; ephemeral means your client
never writes them to disk, and a waiting message is ciphertext either way.

### Held in memory only

Gone when you disconnect or, at the latest, when the server restarts. None of
it is written to disk or to the log.

- **Your IP address.** It is used to cap connections per address, how fast
  one address may open them and how many password logins it may make, and to
  slow down guessing at passwords, invite codes and recovery. Wrong passwords
  lock a username out only for the address they came from, so a stranger can
  never keep the name's holder out; each such lockout is twice as long as the
  one before, up to an hour, and the count is forgotten a day after the last.
  A username guessed at from many addresses is never locked: past ten wrong
  passwords in five minutes, each further try waits a second before it is
  checked. A lockout lasts until it runs out, a recovery of the account
  succeeds or the server restarts; a crowd of other names never pushes one out.
- **Presence and typing.** Who is online, idle or not to be disturbed is shown
  to every account, and who is typing to everyone who has that channel open and
  may see it. For that, each session tells the server which channel it has
  open, and the server holds only the latest, until the session ends.
  Your client tells the server when nobody has touched your computer for five
  minutes, and again when somebody does; that is all it says of what you do.
  None of it is recorded: there is no "last seen" time anyone else is shown
  and no login history. Your own devices are shown when each of them was last
  active, from the device list (see [Linked devices](#linked-devices)).
- **Invisible** shows you to everyone else exactly as an account that is not
  connected, and your logins and logouts are not announced. The server still
  knows you are connected, and what you do still shows as always: a message
  you send, or your typing in a channel. With direct messages not held for
  you while you are away, someone you have a conversation with can tell you
  are connected: their message reaches you instead of being refused.
- **Direct messages to someone who is online** pass straight through as
  ciphertext and are not stored.
- **GIF searches.** The server asks KLIPY on your behalf, so KLIPY sees the
  server's address and the search words, never yours. Results are cached for
  ten minutes, without a record of who searched.

### Never on the server

- **What you have read.** Your client keeps its place in each channel on your
  own device and asks the server only for what is newer, so the server does
  not know what you have read. There are no read receipts.
- **Link previews.** The sender's client fetches them; the server never
  contacts the linked site.
- **Your direct-message history and private keys.** They stay on your device,
  as listed under [What is stored on your own device](#what-is-stored-on-your-own-device).

### The log

The server prints a log to its console, and writes it to a file only if the
operator sets `LOG_FILE`, which is empty by default. The file is rotated by
size (16 MB, keeping five older files, unless configured otherwise), so how
far back it reaches depends on how busy the server is. It records:

- each login, by username;
- moderation actions, role changes and new invite codes, with who made them;
- that an account deleted itself, without naming it;
- each console command the operator types, by its name only, and its outcome:
  its arguments, which can be names, addresses, invite codes and the text of
  a broadcast, are shown on the console and not kept;
- errors, which can name the account ids involved, such as the two sides of
  a direct message that could not be held.

It never records message text, direct-message ciphertext, passwords or IP
addresses. The log is not in the database and not encrypted with it: a name
written to it before an account was deleted stays there until the file is
rotated away. The file is made readable by the server's own user alone from the
moment it is created, in a folder only that user may enter.

A server run without a terminal writes the owner's one-time password, at first
start, to `console-secrets.txt` in its working directory, readable by the
server's user alone. Delete it once the owner has logged in.

### When things are deleted

- **Your account** is yours to delete, under Settings → Profile & Settings →
  Security, with your password. Every row the users database holds about it
  goes: the account, profile, roles, public keys, conversation pairs, and
  anything waiting in its mailboxes in either direction, with their files.
  Invite codes forget that it used them. Two choices decide what happens to
  what you wrote:

  | Delete my messages | Delete my metadata | Your channel messages |
  |---|---|---|
  | no | no | Stay under your account's id, shown as Deleted User |
  | no | yes | Stay with no author at all, shown as Deleted User; markers of messages you deleted earlier go, and nothing else names you either: who pinned a message, started or followed a thread, marked a forum answer, voted for one, changed the rules, timed someone out, locked a channel, paused invites, or set off, pressed or was named by a reflex |
  | yes | no | Go, with their files. In soft-delete mode a marker of each stays: your account's id, the channel and the time. A forum post or media item someone else replied under stays, with its replies, shown as Deleted User |
  | yes | yes | Go entirely, markers included |

  The device you delete from then forgets the account too: its DM vault, keys,
  history and images, its read positions, its last channels and reminders, and a
  remembered login. Your other
  devices are logged out but keep what they hold until you remove it: a server
  able to wipe a device's end-to-end history by saying so would be a server
  able to destroy it at will. The people you wrote to keep their own copies of
  your direct messages.

  The server's owner cannot delete their account until the Owner role has
  been moved to someone else from the console, so a server is never left
  without one.
- **Someone else's account** can be deleted by anyone holding Delete Accounts
  who outranks it. The account goes as above; its messages stay under its id.
- **Your own forum post, media item or list item** you may delete alone only
  while every reply or comment under it is yours. Once someone else has
  answered, it takes the channel's Manage permission for its kind, and the
  deletion is in the audit log. Someone assigned an item may not delete it.
  The same holds for a docs page others have edited.
- **A channel** takes every message in it along when it is deleted, markers
  and files included, and a category takes all of its channels. The default
  channel, and the category holding it, cannot be deleted.


### A copy of your data

Settings → Profile & Settings → Privacy → Your data asks the server for a copy
of what it keeps about the account. The app asks for the password again, and
the server checks it as it checks a password change, under the same limit on
tries. There is one copy a day: a second request within 24 hours of the last
is told how long to wait. Each request goes into the audit log as
`member.export`, made by the account itself.

The server builds the copy in the background, into a file in `exports/` beside
its key, sealed with XChaCha20-Poly1305 under a key made for that copy and held
only in memory. Every signed-in device of the account is told that a copy is
being made. A device that did not ask shows a notice with a way to change the
password, in case someone else did. The app fetches the file in pieces, as it
fetches an attachment. The server deletes it once the app has it, after seven
days if the app never fetches it, when the account is deleted, and at every
start, because its key is gone with the run that made it.

The copy is a .zip. README.html says what each file holds; `data/*.json` hold
the account's rows and documents as the server keeps them, opened from their
sealed form. Files the account sent in channels were encrypted on its devices,
and the server cannot open them: `data/files.json` lists them. The app fetches
each one, opens it with the key from the message that carried it and adds it
under `files/` before it saves the .zip. A file the server no longer has is
left out, and the app says how many.

Left out, each with its reason in README.html:

- **Direct messages and their files.** They live on the devices, not on the
  server. Each conversation has its own export, which tells the other person.
- **What waits in the mailboxes.** It is ciphertext only the devices can read;
  the copy counts it.
- **Key material and the sealed sync log** between the account's own devices.
- **Other people's data.** Rows that name other people as well are counted,
  and records someone else keeps about the account, such as a moderator's, are
  left out.
- **Reflex rows kept under keyed tags or inside sealed data**, which cannot be
  matched to the account without opening every one.
- **What linked servers hold.** Ask each of them.

The saved .zip is not encrypted. Keep it as carefully as the account itself.

An operator can write the same copy at the console with `/export <user>`, for
a request that comes some other way, such as from someone who can no longer
sign in. That file is not sealed and has no `files/`, since only the account's
own app can open those. It is readable by the server's user alone, in a folder
only that user may enter, and stays there until the operator deletes it;
Second Apoptosis empties the folder. `/restrict <user>` ends an account's
sessions and stops it signing in, and leaves everything it wrote where it was,
visible as before, until `/unrestrict <user>`. Both are in the audit log.
---

## Your password

The password never leaves your device. What the server is sent is a
credential derived from it with Argon2id at the moderate setting (256 MiB),
salted with a salt of the account's own mixed with the server's identity key.
The server keeps only a keyed hash of that credential, under a key derived
from its data key: checking it costs the server almost nothing, so many
addresses cannot crowd out logins, and a copy of the database without the key
is no help in guessing passwords. The salt is
chosen by your client when the account is made or recovered, and the server
tells it to a login before the password is checked; for a name nobody has, it
answers with a salt too, so the answer does not say whether an account exists.

Because the server's key is in it, what one server is sent logs in nowhere
else, not even to an account with the same name and password on another
server, and anyone who has it still has to pay an Argon2 for every guess at
the password behind it. Accounts made before this kept an Argon2 hash of an
older credential; the first login after the update sends both, and the server
replaces the old hash with the keyed one. The server checks the older
credential, at the cost of an Argon2, only for an account that still holds
such a hash; for any other name, unknown ones included, it costs nothing. So
on a server upgraded from a version before 1.0, a slower answer tells that a
name has not signed in since before protocol 53. A server that started on 1.0
holds no such names.

**Logging in from your own device.** After a password login the server hands
your device a cookie that says it has logged in to this account before. It is
not a credential and opens nothing; it only lets that device's next password
login skip the limits that strangers' attempts share, so a flood of logins
from elsewhere never locks you out. While such a flood is going on, logins
from devices without one are asked to do a little work first, up to about a
second, before the password is checked.

**If the operator thinks your password was learned** by someone else, they can
take it away (`/forcepw` in the server console). Every session and remembered
login ends, and the old password opens nothing any more: you sign in again
with a backup code or your recovery phrase, which sets a new password. An
account with neither keeps its password and must change it at its next login.

**What a new password has to be.** At least 8 characters, an upper-case and a
lower-case letter, a digit, a character that is neither (a space counts), not
the username inside it, and not a commonly used password, however it is
dressed up: capitals, digits and symbols around a common word, letters written
as digits ("P@ssw0rd"), rows of keys and passwords of few different characters
all count as common. The app holds every new password to this, at
registration, in the settings, for a new owner's first password and in both
kinds of recovery, and tells you after signing in when an older password falls
short. Only the app can: the server never sees the password, only the
credential made from it, so it cannot tell how long or varied it was. A
modified app could skip the rules, which weakens only its own user's account.

**Actions that ask for your password again** (a new password, new backup
codes, setting or removing your Apoptosis Code, a recovery key, deleting the
account) are limited to 6 per 10 minutes per account (PASSWORD_OP_RATE_LIMIT),
correct passwords included, and hash on a slot of their own, so one account
cannot keep the server busy enough to hold up everyone else's sign-in.

**Staying logged in.** A login is handed a resume token: 48 random bytes that
log the device back in once, without the password, after a dropped connection
or at the next start when the login is remembered. The device keeps the token
instead of the credential, so it holds nothing that is worth the password.
Each use hands out the next token, and once that one is used every token
before it is used up. A used-up token presented again ends the device's whole
chain of tokens and every session it opened: either the device or someone
holding a copy used it, and the server cannot tell which. The server keeps
only digests of the tokens. Changing the password ends every other device's
chain; a recovery, a kick, a ban or deleting the account ends all of them.
Disconnecting a login that is not remembered ends its chain on the server
too, so a token copied from that device is worth nothing afterwards. A
device is asked for the password again after 30 days unused (RESUME_DAYS) and
90 days after it was last typed in any case.

## Apoptosis Codes

Apoptosis Codes protect against theft, robbery and coercion: someone who takes
your device, or forces you to sign in, gets an empty account instead of your
history. They are never meant to defeat a lawful seizure, a preservation order
or an investigation. Destroying data once you know of one is a crime in most
countries, and nothing here is offered for that.

**Every account has one.** A new account gets a random 16-character code at
registration, shown once, and an older account gets one at its next sign-in.
You can replace it with a code of your own, or a new random one, at any time
under Settings → Privacy. Choosing your own is recommended, because a code
you made up is easier to type from memory under pressure. It can't be your
password or close to it. Like the password, the code never leaves your device.
The server is sent a credential derived from it in the same way, and keeps only
a keyed hash of that.

**They do nothing until the operator arms them.** `SYNAPSYS_APOPTOSIS=on` in
the server's settings file arms them. It is read once at start, so arming or
disarming them takes a restart and can never be done from a client, not even
the owner's. While codes are off, a code is a wrong password like any other.
The register screen says whether codes are armed before anyone joins, and so
does About this server in the server menu. The owner sees the same under
Server Settings → Security.

**Typed in place of your password while armed**, your code:

- ends your other sessions;
- deletes for good what you wrote in channels, and your files, whatever the
  server's delete setting otherwise keeps;
- deletes your direct-message keys and the messages waiting for you, your
  remembered sign-ins and your blocks, and resets your profile (display name,
  bio, status and pictures);
- takes your name out of the audit log's entries;
- erases this device's copy: the sealed local store and everything in it
  (your direct-message history among it), cached files and pictures, your
  settings and the remembered sign-in.

Then you are signed in to the now-empty account, as after any sign-in. Someone
watching the screen sees an ordinary sign-in. The server does the same
password-hashing work for every sign-in, whichever of the two matched or
neither, and its answer has the same shape either way. It answers before it
erases, so the erase does not show in how long the sign-in takes either;
other members' apps reload the channels you wrote in at a random moment a
few seconds later. Should the erase fail, the sign-in is withdrawn and the
code stays armed for the next one. After that, the code
is only a second password for the empty account, and it erases nothing more:
get a new code under Privacy if you want one again. Your account id, backup
codes and recovery phrase stay, so you can still recover the account. An
owner stays the owner.

**What no code can reach:**

- copies other people hold: direct messages already delivered to their devices,
  their caches, files they saved and screenshots;
- backups of the server made before;
- other devices of yours. Each one erases its own copy the next time it signs
  in, because the server tells it the account was erased.

**Your device takes the server's word that the account was erased.** It
erases its copy when the server says the account was erased since it last
looked, or when its own sign-in with the code is answered that way. A hostile
server could say so falsely and make the device erase its copy of that
server's account, your direct-message history with its members included. It
can't reach what the device keeps for other servers, and a resumed sign-in
never erases anything on the server's word about that sign-in.

Rows deleted from the database can linger in its files until they are
overwritten. What people write is sealed there under the server's data key
(see What the server keeps), so those leftovers can't be read without it.

### Second Apoptosis, for the operator

Second Apoptosis is the operator's code for the whole server. It lives at the
server console only, never in a client. It is set at the console with
`/second-apoptosis`, after the passphrase, and only an Argon2id hash of it is
kept, in a file beside the key file. While codes are armed:

- **Typed at the console's passphrase prompt**, at start or at the console's
  lock screen, it destroys the key file at once, with no question asked, and
  the server stops. Someone who forces the operator to unlock the console gets
  a server that stops instead.
- **`/erase-server`**, at an unlocked console, does the same as a deliberate
  shutdown, after the passphrase, the code, an optional message to members and
  the server's name typed to confirm.

Firing it overwrites the key file and the identity file (`server.identity`)
with random bytes and removes them, wipes the keys made from them from the
server's memory at once (the identity's signing key and the reflexes' tag key
among them), then disconnects
everyone and stops. Without a drop to wait for, the server ends within 10
seconds whatever it was still doing. At the start prompt the code is answered
as a wrong passphrase is, and the tries left are asked for as before (with
`SECOND_APOPTOSIS_DROP=on` it ends at once instead, so the drop is not kept
waiting). Messages, files, profiles and names can't be
read again by anyone, the operator included, from the moment the key is gone.

By default the databases are left exactly where they are, sealed under a key
that no longer exists. Ids, times, permissions and the names of channels and
categories are not sealed and stay readable there, since the database needs
them to find and order things. A later start refuses to run over that data
until both databases are cleared by hand.

With `SECOND_APOPTOSIS_DROP=on` in the server's settings, firing also drops
both databases — every MySQL table, and the MongoDB database as a whole — right
after the key is gone. This removes the readable leftovers (ids, timestamps,
roles, channel and category names, who wrote what and when) along with
everything sealed, and the next start comes up as a brand-new server instead
of refusing to run over sealed data. It costs you any chance of getting the
old data back: with the key only destroyed, restoring `server.key` from a
backup and the old passphrase still opens the old databases; once they are
dropped, that is gone too, same as the key itself. Dropping removes rows from
the database's live tables, not necessarily their bytes on disk — a dropped
table's or dropped database's files can persist until the storage engine
overwrites them, the same caveat as for the key file below. It also needs the
database users to hold `DROP` (MySQL) and `dropDatabase` (MongoDB); where they
don't, the server falls back quietly to leaving the databases sealed, the same
as with the setting off. `/codes` tells the owner at the console whether the
configured database users are able to drop, checked once at start.

Whichever way the databases are left, a later start refuses to run over
sealed data until both are cleared.

Overwriting the key file does not reach other copies of it. A copy in a
backup, a snapshot, or older blocks kept by a copy-on-write filesystem or an
SSD still opens the data together with the passphrase. Keep `server.key`
only where Second Apoptosis is meant to reach.

Like every Apoptosis Code, Second Apoptosis is for theft and robbery. It
must never be used against a lawful seizure, a preservation order or an
investigation — this applies exactly the same whether `SECOND_APOPTOSIS_DROP`
is on or off; dropping the databases destroys data just as firing the code
does, and the same law applies to both. Operators should say in their
server's rules that the owner can erase the server.

### Running a server with them

- **Encrypt the disk.** The key file is safe without the passphrase, but logs,
  swap and the databases' own files are not sealed by the server.
- **Backups:** a database backup without the key file and the passphrase can't
  be read. One kept with the key file is protected by the passphrase alone.
  `synapsys-backup` seals each backup, key file included, to a public key (a
  file key sealed with X25519, the data in XChaCha20-Poly1305 records): the
  server can make backups but not open them. The secret key is in a file of
  its own, wrapped under a passphrase of its own (Argon2id), kept off the
  server. While Apoptosis Codes are on, the key files stay out of backups
  unless the operator takes them in, so a backup does not bring back what
  Second Apoptosis destroyed. During an upgrade an unsealed copy waits in a
  private folder beside the server's files, for a rollback, and is deleted
  when the upgrade ends, even if the rollback fails. One left by a killed run
  is deleted by the next backup, restore or upgrade.
- **Swap:** the passphrase and the data key are kept in memory that is never
  swapped out, but the keys made from it and what the server reads from the
  databases are not. Encrypt or turn off swap.
- **No unattended restarts.** After a crash or a reboot the server waits at
  the console for the passphrase (see docs/BUILD.md for running it on a terminal
  of its own).
- **`SECOND_APOPTOSIS_DROP`** is an operator choice, not a client one: decide
  before you need it whether you'd rather Second Apoptosis also drop the
  databases, or leave them sealed and keep the option of restoring `server.key`
  from a backup later.

## Server identity and trust

Each server has a long-term Ed25519 identity key and signs a client-supplied
nonce during the handshake, so the connection cannot be silently
man-in-the-middled by someone who does not hold that key. The signature, the
key and the server's name come inside the encrypted connection, and the
client sends nothing but the question for them until it has checked them.

The name, the message of the day and the picture are the server's profile,
which its owner, and only its owner, can change from the app (Server settings
› Server profile). Each connection signs and sends one snapshot of it, so the
picture a client is sent always matches the hash it checked. A profile save
changes neither the identity key nor anything a client pinned: clients take
the new name and picture at their next handshake. The name and the line are
cleaned like role and channel names (one line, no format characters) and
bounded (40 and 200 characters); a picture is replaced by one the server makes
(a PNG re-encoded from a strict decode, at most 256 KiB, or a GIF rebuilt
without decoding a frame, at most 1 MiB). Before sign-in only the still
picture is sent; a GIF goes, by its hash, only to members who are signed in.
Saves are limited to ten an hour (SERVER_PROFILE_RATE_LIMIT) and recorded in
the audit log.

Every login credential is bound to that key. **A server whose identity key is
replaced cannot check any password made under the old one**: its users get
back in with a backup code or their recovery phrase, which set a new password
under the new key.

**The identity key is sealed like the data.** It is kept in `server.identity`
beside the key file, sealed under a key made from the data key, so without the
passphrase it cannot be read, and in locked memory while the server runs. A
server set up before this kept it in the `.env` as `SERVER_IDENTITY_SEED_B64`:
on its first start it moves into `server.identity`, the line is taken out of the
`.env`, and copies of the old `.env` (backups) should be deleted. Keep
`server.identity` backed up with the key file and the database; Second
Apoptosis destroys it with the key file.

**A new identity is a new server to every device.** There is no rotation:
with `server.identity` lost or moved away, the server makes a new identity at
its next start, every device warns that the server changed, and every
password stops working until its holder recovers with a backup code or the
recovery phrase. An operator who has to do this should tell their users some
other way than SynapSYS first, with the new fingerprint (`/fingerprint` at
the console), so they know the warning is expected.

Trust is **trust-on-first-use**: the first time you connect, the client shows
the server's fingerprint and asks you to confirm it. It is pinned from then on,
and the client refuses to connect and warns loudly if it ever changes. Compare
that fingerprint out-of-band with the operator the first time if you can.

## Plexus links

A Plexus link joins this server to another SynapSYS server its operator chose,
so the two can carry items for each other (from 17g-2 on: direct messages
between their members). In this version a link carries only opaque queued
items; nothing a member does reaches another server yet.

**Linking is curated and pinned.** Each operator adds the other server by a
name of their own (the alias), its address and its identity fingerprint, which
they get from the other operator some way other than SynapSYS. The link comes
up only once both did. There is no discovery and no trust passed along: a
server linked with two others links neither of them with the other, and it
never tells one about the other. Only an Administrator or the owner can see
or change the links (Server Settings › Plexus, or `/plexus` at the console),
and every change goes to the audit log under who made it.

**Who is on the other end is proven, not assumed.** Both servers dial each
link. The dialing server checks the other's identity signature over this very
connection and compares the key's fingerprint with the pinned one, wherever DNS
pointed it; a different key cuts the link (`keyChanged`), warns the operator
and carries nothing until the operator compares the new fingerprint with the
other operator and approves it. The dialer signs first: the answering server
takes the hello only from a key it has pinned for an active link, signed by
that key over this connection's binding, and checks that before it sends
anything back. A server that is not linked, or that names a linked server's
key without holding it, gets a closed connection and no answer, as for a
malformed frame, and so learns nothing about which servers are linked. While
a link waits for a key decision it dials nothing, but still takes an inbound
connection that proves the pinned key: the operator then sees the link up with
the other key still shown, and either keeps the pinned key or takes the new
one. A service record that leads to a loopback, private, shared
(carrier-grade NAT) or otherwise internal address, an IPv4 address inside NAT64
or 6to4 included, is not followed unless the operator sets `PLEXUS_ALLOW_PRIVATE=1`,
so a stranger's DNS cannot make the server dial into its own network. An
address the operator typed is dialed, and so is a typed name without a service
record, wherever it resolves: the operator chose them. Blocking a server (`/plexus block-server`) cuts and refuses
it, linked or not, until it is unblocked.

**What a link carries, and for how long.** Each link has a queue on the
sending server: items in order, each sent until the other server acknowledges
it, so a server that is down gets them in order, once each, when it is back.
The queue is bounded per link (`PLEXUS_QUEUE_MAX_ITEMS`, `PLEXUS_QUEUE_MAX_MB`;
a full queue refuses new items, and one account may hold at most 1,000 items
in it) and items expire after
`PLEXUS_QUEUE_TTL_HOURS` (a week by default). The links, the queues and the
list of blocked servers are sealed rows like the rest of the database (17a; a
blocked-server row that fails its seal still blocks, and a queued row that
fails its seal is dropped rather than holding up the queue),
held by the integrity anchor, and go with the databases when Second Apoptosis
drops them; Second Apoptosis also cuts every link at once, and without the
identity key no link can come up again.

**Limits on what a linked server may send.** Per link, `PLEXUS_LINK_RATE`
items a second (a burst of four seconds' worth) and `PLEXUS_LINK_MB_PER_MIN`,
each frame at most the 4 MiB every request is held to; acknowledgements and
liveness frames have a budget of their own, four times the item rate. Each
side's hello says what it takes in, and each paces what it sends to 80 % of the
lower of its own and the other's limits, so two servers set differently do
not strike each other. A frame over a limit is
dropped and the connection cut (items are resent in order after it comes back);
five such strikes within ten minutes pause the link by itself, warn at the
console, enter the audit log, and it stays paused until resumed by hand. A
link that sends nothing for 90 seconds is cut and dialed again.

**What the operator sees.** For each link: its alias, address, fingerprint,
state and since when, the agreed link version and features, how many items are
queued and how old the oldest is, the last dial error, and whether it was paused
automatically. Addresses are not written to the audit log.

`PLEXUS_TEST_HOOKS=1` adds a test-only item kind, a request to queue it, and
short timers. It is for the test suite alone and must never be set on a real
server; the server warns at start when it is. Under it, an Administrator can
also shorten the life of queued direct messages, so a test can see one expire.
The test console line it adds runs for the owner alone.

### Direct messages with people on linked servers

Two members of linked servers can write to each other as two members of one
server do: end to end, with the same keys, sessions and device lists. A person
on another server is named by that server's identity key and their id there;
the key is the one pinned for the link, and it is bound into every message's
associated data, so a message cannot be moved to another conversation or
server. Each server enforces its own members' side: the home server of the
sender checks the sender, the sender's own devices and their conversation, and
makes the copies for the sender's other devices; the recipient's server checks
its member's settings, its rate limits, its own record of the conversation and
the member's devices, holds the message in each device's mailbox and pushes it
live. Neither trusts the other: everything that comes over a link is read as if
it were hostile, every field bounded and checked, and an item is delivered to a
member at most once (its id is recorded with what it delivers).

**What a linked server learns.** It never reads a direct message: it carries
ciphertext it has no key for, as this server does. What it does learn: which of
its members talk with which of ours, when, and how much (bodies are padded by
the clients, so roughly); the usernames of the people who ask or accept (a
request and an acceptance carry the sender's username as their own server
vouches for it); and, by looking people up by name (rate limited, below), for
each of our members who takes requests from other servers: that they exist,
their user id, their identity keys, their device list and their devices' signed
prekeys. It never learns addresses, presence, typing, or anything about members
who take no requests from other servers and never wrote to its side. What this
server keeps of a person over there is the record of the conversation (who,
which link, requested or accepted), the sends it is waiting to hear about (their
ids and the two user ids), and what waits in the queue until it is acknowledged
or expires; no keys, device lists, profiles or plaintext of theirs. The queued
items themselves hold ciphertext, user ids, the sender's username, ephemeral
public keys, device ids, and, for a lookup, the typed name for up to a minute;
the names typed in a lookup are never written to a log.

**Requests from other servers.** Each member chooses, in User Settings ›
Privacy: from linked servers (the default) or off. Off drops every lookup,
request and key fetch from another server without a word, except from a person
the member wrote to first or already accepted. Requests nobody answered wait at
most 30 days, at most 500 per member; a person sending again within a round
spends from the same request budget as a new request, and a request from a
person the member blocked is answered like any other.

**Strangers learn little they did not ask about by name.** A lookup by name
gets the same "not found" for a name nobody has, a member who takes no
requests from other servers and a banned account. A fetch by id for a person
the asker has no conversation with is "not found" too, and a request to a
device nobody has is dropped without a word whether the id names someone or
not, so ids cannot be walked without first knowing one of the person's devices.
Strangers get a member's signed prekeys only, never one-time prekeys. The
residual: anyone on a linked server can tell that a member who does take
requests exists, by looking them up by name; that is what being reachable
means.

**Keys, and the key log across servers.** The recipient's server answers a key
fetch itself, signed with its identity key and with the proofs of its key log
(above), under a head of its log. The home server hands that answer to its
member as it is, with the head it last verified for that server (its witness)
and consistency proofs from the member's last known head and from the witness:
the member's client checks the signature with the key pinned for the link, the
inclusion proofs, and that the log only grew. Each pair of linked servers also
swaps heads when the link comes up and when a log grows (at most once a minute,
at least every ten minutes), each checking the other's with a consistency
proof. Two heads of one server that contradict each other are kept as evidence,
warned of at the console and in the audit log (`plexus.peer_log_forked`), shown
to members, and key fetches from that server are refused from then on;
conversations already open go on.

**What the home server could still do.** A member's own server is the one that
pins the other server's key and passes its answers on. A malicious home server
could substitute both, and so put itself in the middle of a first contact with
a person elsewhere. Comparing safety words (and contact links that carry the
other server's fingerprint) catches that, which is why the clients
nudge harder for conversations with people on other servers.

**What happens to a send.** The home server answers a send at once (queued) and
tells the sender later what became of it: delivered, expired (the other server
did not take it within the queue's time to live) or refused (and why: also when
the link is removed or takes a new key while it waits); that status waits in the
sender's control mailbox until a device acknowledges it, like other controls, one
per send. A send reported expired whose acknowledgement was only lost on the way
is reported delivered when the other server's receipt comes. Only a send this
server queued and has no answer for yet becomes a status, so the other server
cannot fill anyone's mailbox with made-up receipts. A larger head of the other
server's key log that it never proves (no answer to three questions, two minutes
apart) is treated like a contradiction until a proof comes.

**Limits.** At the recipient's server, per remote person an hour: 20 lookups,
10 requests, 120 key fetches by id, 120 device sessions, 60 "keys gone"
answers, and messages as the chat limit; per member from one linked server: 20
requests an hour; per link an hour: 600 lookups, 300 requests, 3,600 key
fetches by id and 36,000 receipts; one-time prekeys go to remote people at most
60 an hour per member. The requests one person sends to each device of another
count once. What one linked server holds in a device's control mailbox is at
most a quarter of it (500 rows, 8 MB). At the home server, per member: 30
lookups and 20 requests to other servers an hour, on top of the local budgets.
Past a limit an item is dropped (never held against the link) and a lookup is
answered as rate limited. Removing a link, or approving a new key for it (which
makes it another server), drops its conversations, its heads and whatever came
over it.

### Files, profiles, blocks and forgetting across links

These need the link feature `dm/v2` on both sides; a linked server with only
`dm/v1` gets none of them (members are offered no files for it).

**Files.** A file for a person on a linked server is sealed end to end exactly
as a local one: the client encrypts it under a key that only travels inside the
message, so neither server can read it. The sender uploads it to the home
server, which pushes it with the message that names it, every chunk and then
the message in one batch of the link's queue (all of it is queued or none), so
the message never arrives before its file. The other server parks it for the
person's devices under an id both sides derive from the sender's server and the
file (the recipient's client finds it by the same derivation), writes its record
only once every chunk is there, and refuses a message that names a file it does
not hold whole. What the servers do see: that a file went, its size (padded only
as far as the encryption pads it), when, from whom to whom. The largest file is
the lower of both servers' `MAX_ATTACHMENT_MB` and a quarter of the queue
(`PLEXUS_QUEUE_MAX_MB` / 4). Bounds: files queued for one link take at most half
its queue and twice that limit per sender, at most two pushes are queued at once;
the receiving server takes 100 MB an hour per remote person and 2 GB an hour per
link, and holds at most `PLEXUS_FILES_MAX_MB` (2048 by default) from one link,
200 files per member and 40 per remote person, counting files still arriving as
well as whole ones and checked at every chunk, so a server that pushes chunks and
never the message is bounded too. Past one of them the file is dropped and the
message naming it refused; the refusal is remembered half an hour at most, so a
Retry can push it again once the budget has refilled. A file whose message is
refused or never held keeps only an orphan's day, not a file's thirty days. A parked file lives as a direct-message file does (30
days, or until every device of the recipient has it); the sender's copy stays
for the sender's other devices and, for a Retry, until a send that carried it is
delivered. A file and its message share the link with everyone else's messages
in order: while a 25 MB file is on the wire, at the default pacing (80 % of
`PLEXUS_LINK_MB_PER_MIN`), messages queued after it wait about half a minute.

**Profiles.** A member's username, display name and avatar go to a linked
server only for the people there the member talks with: when a conversation is
accepted (either way), and again when the member changes them, only to people
the member has an accepted conversation with (at most once in five minutes per
link). The receiving server keeps a profile only for its members
who began or accepted that conversation, never for a stranger's request, and
gives it (and the avatar, by its hash) only to them. It rebuilds the avatar
itself, as it rebuilds its own members' (a PNG it made, or a GIF put back
together without decoding a frame), hashes it itself, and cleans the display
name by its own rules (one line, nothing invisible, never one that reads as
everyone or here or mixes look-alike scripts): it never stores or serves what
came as it came. A profile is forgotten with the last conversation, on a forget,
on an operator's block and when the link goes. Linked servers also send their
own name and still icon (rebuilt likewise) for the badges members see. Bounds:
600 profiles an hour per link, 12 per remote person, 12 server profiles per link.

**Blocks.** A member's block of a person on a linked server is known to the
member's own server only, and local and remote blocks share one cap (1,000).
What that person sends the member is taken and dropped without a word: a message
gets exactly the answer it would get were the member not blocking (the same
checks of devices, files and reachability, refused where those refuse it), and
where it would have been delivered it is answered as delivered and dropped, so
the sender cannot tell; a request is dropped as if requests were off, a lookup
answers "not found" exactly as for a name nobody has, a pushed file is kept
only until its message is checked and then discarded, a profile ignored; what they had left in
the member's mailboxes, their parked files and their open request go when the
block is made. The other server learns nothing of the block. An operator can
block one person on another server (`/plexus block-user`, or Server Settings ›
Plexus), by that server's fingerprint, so the block outlives removing and adding
the link: every member's conversation with them ends (members are told it was
the server's doing), what they left here goes, and from then on their messages
are refused, lookups find nobody and requests reach nobody. Blocks and unblocks
are in the audit log (`plexus.user_block`, `plexus.user_unblock`).

**Forgetting.** When an account is deleted, or erased by an Apoptosis code, its
items still queued for linked servers leave the queues and each linked server it
had a conversation with (or sent a profile or a message to) is told to forget
it, the same way in both cases. The server told drops, in one transaction, every
conversation with that person, what they left in the mailboxes, the sends to
them it was waiting to hear about and their profile, then their parked files,
and tells its members the conversation ended; blocks of them stay. A parked file
one of its members' own devices still keep in their synced history (a picture
that person sent, saved with the conversation) stays as long as that history
names it, as for a local account that is deleted: it is the member's copy of
their own conversation, not the other server's data. A server can
only make the other forget its own members, and a forget is taken once (600 an
hour per link). A ban only drops the banned account's queued items; nothing is
told. An Apoptosis erase also drops the account's conversations with people on
linked servers, its waiting sends, its blocks of them and the profiles it sent,
and resets its requests setting, as a deletion does; the cached profiles of the
people it talked with go once nobody else here talks with them. Items queued by
a server from before this version name no member (they were queued before the
queue recorded one), so a deletion, erase or ban made right after an upgrade does
not take them out: they still leave as before, when the other server takes them
or when they expire (`PLEXUS_QUEUE_TTL_HOURS`).

### Calls across servers

DM calls with people on linked servers need the link feature `call/v1` on both
sides. The call's sound and pictures are encrypted end to end by the two
devices, under a key that travels only inside the conversation, as for a local
DM call: neither server, nor any LiveKit, can hear or see them. What follows is
what the servers can learn.

**One server hosts.** A call lives on one server's LiveKit, the host's; which
one is the caller's choice, carried in the ring inside the conversation. Each
server checks its own member: a conversation both accepted, no block by the
member or by the operator (one answer for all, so a refusal says nothing of
which it was), a linked device, and its caps.

**The member whose server does not host never reaches the host.** Their
device's signalling to LiveKit goes to their own server, which carries it over
the link to the host as live frames (never stored, gone with the connection).
The host opens each such connection to its LiveKit itself, lets only the
signalling request through (`/rtc` and `/rtc/validate`; the variant that would
carry the device's details inside it is refused), drops the device and
software details the SDK sends (operating system, its version, the device
model, the SDK and its version; the device's client drops them first, and the
host again), writes the connection's own headers itself (never the client's
Connection, Upgrade, Content-Length, Transfer-Encoding or Expect), and puts in
a token it mints for that one connection, valid a minute. Nothing more of the
client's reaches LiveKit until LiveKit has switched the connection to a
WebSocket; any other answer, and every answer to `/rtc/validate`, closes it,
so no second request can ride behind the first. The token never leaves the host; the member's device and their own
server only ever hold a placeholder. The device's media goes only through its
own server's TURN relay (coturn), with credentials its server makes for that
call (eight hours, `<expiry>:<callId>` and an HMAC under `TURN_SECRET`), and
the device is told to use that relay and nothing else, so its address reaches
neither LiveKit nor the other server.

**What the host's operator learns:** the home server's relay address, the
person's account id there (with a per-call slot), when the call starts and
ends, which kinds of tracks are sent (microphone, camera, screen), their sizes
and timing, and the signalling's contents (track and codec descriptions, as
for any LiveKit call). Never the person's own IP address, operating system or
device. **What the home server's operator learns:** the same signalling, as it
passes, and the relay's byte counts; never the token. Calls hosted for a
linked server are in the audit log (`plexus.call_ticket`, counts only).

**The relay is not an open relay.** coturn denies every peer
(`denied-peer-ip` for all of IPv4 and IPv6) but the media addresses linked
servers announce (queued kind `call/media/v1`, public unicast only, at most
four of each family, and only on links that agreed calls) and that the link's
own verified connections came from or went to (`PLEXUS_MEDIA_ANY_ADDRESS=1`
takes every public one; the others are listed as refused on the Plexus page),
which the server keeps in coturn's `allowed_peer_ip`
table; a server unlinked, paused or blocked, or one that stops hosting, leaves
it, and this server's own addresses (`TURN_RELAY_IP`, `TURN_EXTERNAL_IP`,
`PUBLIC_HOST`, LiveKit's and the relay's addresses and what they resolve to,
its own announced media) are never in it. Permissions are per address: someone holding a call's credentials could
send to any UDP port at a linked server's media address for as long as they
last, within `max-bps` (about 8 Mbit/s) and the allocation quotas. Every end of
such a call (unlinked, blocked, the host's end, a new call from the same
device, a block found by the sweep, its time) cancels its relay sessions at
once with `TURN_CLI`; without it, a credential already handed out stays usable
until it runs out (eight hours), within coturn's per-user and total quotas.
A member gets three relay tickets at once and six an hour after that, for calls
across servers and hub calls together, holds at most two such calls at a time,
and one per device: a new ticket from a device ends the call it held. A ban or
account deletion ends the member's calls across servers at once.
Changes to the announced addresses are audited (`plexus.media_changed`, with
the addresses taken and refused); a linked server may change them six times at
once and twelve times an hour after that (the latest held), and more than ten
changes a minute counts against the link.

**LiveKit's own TURN credentials.** The host's LiveKit puts its own embedded
TURN server's credentials in the answer to every join, including the remote
person's. Their device never uses them (it is given its own relay and only
that), and that TURN server only relays to that LiveKit, so this is left as
LiveKit sends it rather than rewritten.

**Limits.** At the host: one call per remote person and link, four per link
(`PLEXUS_CALLS_PER_LINK`), 32 in all, ten tickets per remote person in ten
minutes and sixty per link an hour, at most four signal connections per call
at 64 KiB/s each, eight hours at most (`PLEXUS_CALL_MAX_HOURS`). A call whose
member stays away for two minutes, whose link is down for twenty seconds, or
whose conversation or a block changes, is ended by a sweep every fifteen
seconds; the home server's sweep ends its member's side the same way when a
block comes between them. The host's sweep also takes out every remote
participant of its call rooms (and of the rooms of calls it ended in the last
fifteen minutes) that no call holds, so a token LiveKit refreshes through the
tunnel buys at most one sweep. A device sends at most 100 tunnel frames a
second (a burst of 200) and opens eight connections in ten seconds; past that
the frame is dropped and its connection closed. The live frames have their own budget per link (200 a second, 4 MB a
minute), and while a call is live the link checks its connection every five
seconds and gives it up after fifteen silent ones.

**Friends (17h).** Nothing about friends is stored on any server. A friend
request and its answer are sealed kinds inside an ordinary direct message, so
they pass every request gate and rate limit a request does; a shared status is
a sealed direct message too, about every ten minutes to each friend on another
server the member shares it with. A request to someone on this server may now
carry its first message (`first` on `DM_REQUEST`, at most 16 KiB, relayed with
only the receiving device's key); the server learns that a first message came
and its size, never what it is. Links announce `friend/v1` so clients offer
friends only where the other side understands them.

---

### Plexus Hubs

A hub is one shared space of channels for members of linked servers (link
feature `hub/v1` on both sides). The server that creates it, the host, keeps
its only copy; members of the servers taking part use it through their own
server, which forwards over the link. **A hub is not end-to-end encrypted:**
the host stores every post and can read it, exactly as any server reads its
own channels, and seals the words in its database as it seals channel
messages. Each taking-part server sees its own members' acts as they pass, and
keeps them only while they wait in the link's queue, where every item's body
(of any kind) is encrypted under the server's content key, bound to its link and
number, so the database alone does not show it.

**What the host learns** of every server in a hub: its fingerprint and key
(as the link proved it), and of each member who joins: the card their server
signed (account id, username, display name, the account's identity signing
key) and their picture; every post, edit, deletion and reaction with its time;
and, as live requests, who reads which channel's history, the members list or
a picture, and when. **What a taking-part server learns:** which hubs it takes
part in (name, description, channels, counts) and which of its own members
joined; its members' own acts and reads as they pass; the posts it hands to
its members as live events and history pages (never stored); of other
servers in the hub, their fingerprint, key, alias and name as the host
reports them. Members of other servers see a member's card, picture, posts
and reactions.

**Author keys (D5).** At a join the member's home server signs a card
(`hubMemberMessage()`) with its identity key; the author's client signs every
post, edit, deletion and reaction (`hubPostMessage()`) with the account's
identity signing key, which the card names. The host checks every card and
every act before it stores it; a home server checks its own members' acts
before it queues them; every viewer's client checks posts, edits and
deletions again and shows one that fails as one quiet row. A viewer checks a
card against its own server's key, a linked server's key from its own
links, or, for a server its own server does not link with, the key **the host
reports** (`viaHost`): for those servers the host is trusted to report the
right key, so a host could make up members of a server only its members do
not link with. A host can drop or delay an act, never forge or move one: the
signature binds the host, hub, channel, author and post. An act or card from
a link that fails its signature, or does not read, is refused and strikes
the link; the fifth strike in ten minutes pauses it, as for any breach.

A card names the account's identity signing key, and is signed over the
member's username, display name and picture hash too, so a host cannot show
one member's posts under another's name or picture (the host serves the
picture only when its own rebuild hashes as the card says; a changed profile
reaches a hub at the member's next join). Every card a member had is kept by
its signing key, and each post, edit and deletion keeps the key that signed
it, so history and live events carry the card each one verifies under, even
after the member started over with new keys. Cards issued under an old
**server** key do not verify after that server's key changes: its members'
earlier posts then show as failing their signature check. When the member starts over
with new keys, their server sends each host a new card ahead of any act signed
with the new key, and refuses acts under a key the member's card does not name;
a server whose key changes (approved by the other operator) keeps its hubs
under its new fingerprint, and cards are issued again. Edits and reactions
carry the author's time: one not newer than what it would replace is refused,
so a host cannot replay an older one.

**Reaction counts (D6)** are the host's: it checks each reaction's signature
and keeps it with its reactor, but clients are shown counts and whether they
reacted themselves, not the signatures, so they trust the host for the counts.

**Ranks (protocol 65).** A hub has fixed ranks, held on the host by member
(server fingerprint, account id): the **owner** (the account that created the
hub on the host; none once that account is gone), **admins** and
**moderators** (at most 50 together), and everyone else, **members**. Ranks
given at a member's home server never count in a hub. Moderators remove
posts and replies of lower ranks, pin and unpin, and remove lower ranks from
the hub (they may join again). Admins also ban and unban lower ranks (a ban is
lifted only by whoever set it or someone above them, the operator above all),
make and unmake moderators, post in announcement channels, and keep the
channels (add, rename, move, and remove an empty one). The owner also makes and unmakes admins. One acts only
on a member of a strictly lower rank, own posts included (own posts are
deleted, not removed). Every such act is signed by the actor's client with the
same `hubPostMessage()` as posts, over the target and the change, and checked
by the host against the actor's card and rank, so neither the host nor any
server can act in a member's name; an act on the hub is taken once (its id is
kept nine days), a pin change only when newer than the last one. The host's
**operator** (Administrator or owner of the host) has the final say from
Settings or the console (`/plexus hub role|kick|ban|unban`): any role but
owner, removing, banning and unbanning any member; unsigned, audited
(`plexus.hub_role`, `hub_kick`, `hub_ban`, `hub_unban`; a moderator's removal
`hub_remove`; a staff member's signed act names them as name@server in the
entry). The operator also reads a hosted hub's members and ranks without
joining it. A member removed or banned is told on their devices by their
home server (`HUB_OUT`). A ban with "remove posts" takes every post of theirs
in the hub down with no signature of its own (the host's word that the ban
did it), and their reactions with them; a moderator's single removal carries the moderator's signature,
which clients check before naming them. Removed posts keep no words, like
deleted ones. Pins and threads (replies under a post, numbered apart, never in
the channel's history) are stored as posts are.

**Operator blocks.** A server operator's block of a person on another server
(`/plexus block-user`, 17g-3a) is, on the host, a ban from every hub hosted
there: they are taken out at once and their joins and acts refused (`BANNED`)
while it stands; their earlier posts stay. On a server taking part (and on the
host, for its own members) nothing of that person reaches the server's members:
their posts, replies and pins are left out of history, thread and pin pages
and their cards, and events by or about their posts are dropped. A member's
own blocks of people on linked servers hide those people's hub posts in that
member's client, as for local channels.

**Limits.** `MAX_HUBS_PER_SERVER` (8) hubs hosted, `MAX_HUB_MEMBERS` (5000)
members and `MAX_HUB_SERVERS` (32, the host among them) servers per hub; 32
hubs taken part in, 50 channels, names of 64 and channel names of 32
characters, descriptions of 300, posts of 4000, emoji of 32 bytes and 20
distinct emoji on a post; 50 pins a channel, 50 admins and moderators and
10,000 bans a hub; 10 files a post, `MAX_HUB_FILES_MB` (10240) of files a hub. On the host, 10 acts per member (moderation included) and
200 per server in ten seconds, and 30 joins per server a minute; on a home server its
members' acts and joins are held to the chat limiter as messages are.

**Files (protocol 66).** A member's client encrypts each file under a key
of its own, as in channels, and puts the key in the post's words; the host,
which stores the words, can therefore open the hub's files, as it can read
its posts. The member uploads to their own server. For a hub hosted there the
file is the hub's at once; for one hosted elsewhere their server keeps it
until the post naming it is sent, then queues its chunks right before the
post (all or nothing) and deletes its own copy, so a taking-part server keeps
a member's hub file only while it waits in the queue. The host parks the
chunks under an id both ends derive (17g-3a), and takes the post only when
each named file is whole, the author's own upload for that hub, on no other
post, no larger than `MAX_ATTACHMENT_MB` (its own, and the member's server's
as its hello says), and its BLAKE2b hash is the one the author signed: the
files and their hashes are part of the signed post, so neither a server in
between nor the host can swap a file, and every viewer's client checks the
hash of what it fetched before it decrypts it. An edit may keep or drop a
post's files, never add one; a dropped file is deleted. A hub's files go
with their post on every path a post goes (see the retention rows); one of
a server that left stays with its posts. `MAX_HUB_FILES_MB` (10240) bounds
what one hub holds, counted with files parked and not whole yet; past it
uploads and posts with files are refused (`HUB_STORAGE_FULL`). Members of
other servers fetch through their own server, which asks the host over the
link in pieces of 48 KB and keeps nothing (pieces only in memory while it
answers); files have a live budget of their own on each link (64 MB a minute,
50 frames a second, each way), and a member at most four files, twelve
chunks at once, a link 32 chunks; the host serves only members who joined
and are not banned or blocked, at most 200 pieces per member in ten seconds,
and parks at most 100 MB an hour per member of a linked server and 2 GB an
hour per link. **What is new for the host:** nothing beyond the files
themselves (which it can open, like the words). **For a member's own
server:** its member's files in transit, as with DM files.

**Search (protocol 66).** Members search a hub on its host: by words (the
same words and matching as channel search), channel, author, what a post
holds (file, image, link) and time, 25 a page, newest first, replies
included. The host builds a word index of a hub **in memory** the first time
it is searched (words in the clear, as for its own channels; never written
anywhere), keeps it up to date as posts come, change and go, and takes a
deleted or removed post out at once. At most four hubs' indexes and 100,000
posts in all are kept (a larger hub is searched over its newest 100,000),
each with at most 100,000 distinct words; the hub searched least recently is
dropped first, and built again when searched (bounded at about 125 MB at
worst, about 30 MB for 100,000 posts of 30 words). A search costs the member
their server's query budget and at most 10 searches in ten seconds on the
host. A taking-part server drops results by people its operator blocked; the
host learns what each member searches for, as it learns what they read.

**Leaving.** A server that withdraws, is removed, unlinked or blocked takes
its members out of the hub at both ends; their posts stay, with their server.
Closing a hub deletes everything in it on the host and tells every server.
An account deleted at home leaves every hub; when the deletion took its
messages (or asked for no trace) the host deletes its posts too, and on no
trace its reactions: a signed post cannot be made nobody's, so asking for no
trace takes the posts rather than leaving them named; a post of theirs others replied under stays as an unsigned stub
without words, so the replies stay readable. An account erased by
an Apoptosis code is told alike. A ban at home takes the member out; its
posts stay. Operator changes are audited (`plexus.hub_new`, `hub_invite`,
`hub_answer`, `hub_withdraw`, `hub_remove_server`, `hub_close`,
`hub_may_join`, `hub_channel`).

**Voice and streaming channels (protocol 67).** A hub's voice and streaming
channels hold calls, and every call of a hub lives on its **host's** LiveKit.
The host's own members connect to it as to a channel call; a member of another
server reaches it only as in a DM call hosted elsewhere ("Calls across
servers" above): their device's signalling goes through their own server and
the link, the host lets only the signalling request through and mints a token
of its own for each connection (for what that person may send now: a watcher
of a streaming channel has no microphone, a moderator's mute takes it, a
screen or camera only once the host granted it), and their media goes only
through their own server's TURN relay. Taking part needs LiveKit on the host
and a relay on the member's server. Nothing is recorded and nothing mixed on
any server; a hub call has no rooms, talk modes or stage.

The call's key is made by the host, 32 random bytes per call, and given to
each participant only once LiveKit reports them connected, **sealed to the key
of their member card** (an anonymous box to the X25519 form of the card's
Ed25519 signing key), so the member's own server, which carries it, cannot
open it. Each sealed key also carries the host's identity-key signature over
the call, the member's session, the key's index and the sealed bytes, which
the member's server and client check, so the server in between can neither
put in a key of its own nor replay an older one. A new key goes to the others whenever anyone leaves, so someone who
left cannot follow what is said after. **The host can decrypt a hub call's
media**: it makes the key. Hubs are not end-to-end encrypted, and their calls
are no exception; a member who must keep a conversation from the host uses a
DM call instead.

**What the host learns of a hub call:** everything it learns of a DM call it
hosts (the relay addresses of members' servers, each person's account id with
a per-session slot, when they join and leave, the kinds, sizes and timing of
their tracks, the signalling's contents), who is in which call, their muted,
deafened, watching and streaming flags and stream titles, and, holding the
key, what is said and shown. Never a remote member's own IP address, operating
system or device. **What a member's own server learns:** its member's
signalling and relay traffic in transit (timing, sizes, track descriptions),
who is in each call of hubs it takes part in (the host tells every member
server, for the voice rows its members see), and moderation of its member;
**never the key**. Other taking-part servers learn who is in each call and
their flags, as their members see them.

**Who may take part.** Joined members of the hub who are not banned and not
blocked by the host's operator (a taking-part server's own operator blocks
hide that person from its members' lists, as for posts). Hub moderators and up
mute, unmute, disconnect and stop the stream of members of a lower rank; the
host audits each (`plexus.hub_call_moderate`, with who did it). A mute is the
member's in that hub, not their session's: it holds for every later session,
device and channel of the hub until a moderator unmutes them, the hub closes
or they are banned (in memory: a host restart lifts it). What a participant
may send is told to LiveKit by the identity it knows them by, again when they
join (whatever their token said) and at every sweep until LiveKit confirms it. A member
leaving, removed or banned from the hub, or whose server leaves it, is taken
out of its call at once (and out of LiveKit); a channel removed or changed to
another type ends its call; the people of a member server whose link stays
down for 20 seconds are taken out, and a member whose host stays away that
long sees their call end. Participants LiveKit has in a hub call's room whom
no session holds (a token LiveKit refreshed through a tunnel, a restart) are
taken out at the next sweep.

**Limits.** `MAX_HUB_CALL_MEMBERS` (25) people per call; one hub call per
member at a time; `PLEXUS_HUB_CALL_SESSIONS_PER_LINK` (32) sessions over one
link each way and 128 in all (apart from DM calls' `PLEXUS_CALLS_PER_LINK`);
ten tickets per member in ten minutes, at home and on the host; 20 changes of
one's own state, 10 moderations and 20 reads (joins confirmed, call lists) per
member in ten seconds, and 400 requests per member server in ten seconds on
the host; `PLEXUS_CALL_MAX_HOURS` (8) for a session of another server's member
(the relay credentials of a hub session last as long, 1 to 24 hours; a DM
call's eight); up to `maxStreams` screens or cameras at
once in a streaming channel (4, or 1 to 16 as the host's operator sets it), one
screen at a time in a voice channel. Call state is memory only, on both ends.

**Moving a hub (protocol 68).** The hub's owner (a signed act) or the host's
operator moves a hub to another server: one of the hub's servers for the
owner, any linked server with hubs for the operator; the target's operator
must accept. The target first says which of the hub's servers it has links to;
those without one leave the hub at the switch. From the acceptance on the old
host answers every write MOVING (posts, joins, leaves, channel, role and ban
acts, uploads, call tickets; calls end), and the target pulls the hub page by
page and its files chunk by chunk over the link. It checks every page as a
fresh write (ids, sizes, signatures' and keys' lengths, files' hashes) and
against the counts the old host froze at the acceptance, keeps the copy apart
from the hubs it hosts (nobody reads or writes it) and asks for the switch only
when every count matches; a page beyond the counts, a hub id or file id it
holds already, its own limits, a cancel by either operator or the owner, or 15
minutes without a page (stalled) end the move, delete the copy and open the
hub again where it was. At the switch the old host signs, with its identity
key, that it hands the hub to the target's key (hubMovedMessage()), queues that
to the target and every server that stays, deletes everything of the hub, and
keeps for 30 days only where it went (anything sent for the hub there is
answered MOVED); its own members stay members through its link to the new
host. The target learns everything the old host kept of the hub (as its host
would: words, cards, pictures, files, ranks, bans, who reacted), not the old
host's audit entries, mutes or search index. Signatures stay as they were made:
posts and cards signed for a former host say so (host), and pages carry the
chain of former hosts, each signed by the one before, which clients check up to
the current host's key, so a new host cannot pass off what it did not get
from the old one under the old one's name.

## Known limitations

These are real and currently unaddressed. They are listed because you should
be able to make an informed decision, not because they are acceptable forever.

**Someone who can write to the databases is caught, not stopped.**
Every row of the account database (MariaDB) and every document of the
message database (MongoDB) carries a seal over what it says. In MariaDB that
is accounts and their bans, passwords and remembered logins, roles, who holds
them, permission overrides, time-outs, locks, voice and role-menu settings,
blocks and the audit log; in MongoDB, channels and categories, messages and
who wrote them, threads and who may see them, rules, forums, docs, lists,
calendars, polls, reflexes, and files and who may fetch them. A row or
document changed, moved or made up there by someone without the key is
ignored by the server, and named in its console. Left out are the bytes of
files (the clients seal those), reminders, and a few counts the server keeps
up itself: how many messages a thread has, when it was last active and who
follows it.

Deletions and old copies put back are caught too. The server keeps an
anchor beside its key file, `integrity.anchor`: for every table, and for
every channel's documents, how many seals live there and their keyed sum. It
adds everything up again at start, every six hours and when the operator
types `/integrity check`. A part that no longer matches (rows deleted, a
document put back as an earlier version the server once wrote, rows added)
becomes read-only: its writes are refused, members see a notice, the console
and the audit log name it. One window is left: a MariaDB row put back to its
previous version within about two minutes of the server writing it reads as
a write that never finished. Keep the databases where only the server can
write to them.

The seals were added to existing rows and documents at the first start of
the version that brought them; the files `integrity-rows-v1`,
`integrity-docs-v1`, `integrity.anchor` and `integrity.journal` beside the
key file record what was sealed, for which databases, and what they should
hold. Back them up with the key file. If a database is not the one its flag
file names (replaced, or restored from a backup made before seals), the
server does not start; to put such a database back on purpose, remove that
file, and everything in it is sealed again as it stands at the next start. A
backup restored with its seals but not its anchor makes the server read-only
where it differs; `/integrity` shows where, and `/integrity accept all`, or
removing `integrity.anchor` while the server is stopped (a running server
writes it again when it stops), takes what the databases hold as what they
should.

**DM identities are pinned, but first contact is unverified.** The client
remembers each peer's DM identity key the first time it sees it and refuses
to agree a new session key if it ever changes without you approving the change —
the same trust-on-first-use rule it applies to the server's own identity. A server that substitutes a key after you have talked to someone is
caught.

What pinning cannot catch is a substitution present from the very first
exchange — there is nothing to compare the first key against. Every conversation
therefore has a **safety number**, reachable from the conversation's context
menu. It covers both of you: your servers, your accounts and your identity
keys. Read it to the other person over something the server does not control; if
you both see the same number, no key was substituted, and you can mark the
conversation verified. Verified conversations show a tick in the list, and
accepting a key change clears it.

The key log (see [The key log](#the-key-log-every-key-the-server-hands-out-on-the-record))
narrows this: a key substituted at first contact has to be in the log, under
heads the server signed, that everyone is shown. It does not prevent the
substitution, and a server that keeps one person on a log of their own is
caught only once that person's app compares heads with someone on the real
one, which happens in verified conversations.

**Channel messages are readable by the operator.** Covered above. This is a
design property, not a bug, but it is easy to assume otherwise.

**One password guards two things.** What unwraps your local master key is
derived from your password separately from what is sent to the server, so the
server never holds the value that opens your device files. But it is still the
one password: somebody who learns it and has your device files has everything.
Replacing the local keys (Settings → Security) shuts out a copy of the files
taken before, not one taken after.

**Seed-phrase recovery destroys your direct messages.** By design — see above.
It is documented here rather than under a heading that implies it will be fixed,
because it will not be.

**Backup codes from before recovery on any device stay local.** Codes made
before this version carry no wraps, so they reset the password but bring no
history to a new device. Making new codes (Settings → Security) gives them
wraps. A recovery into a full device list removes the device that was
inactive longest to make room for the recovering one.

**Usernames are only encrypted at rest.** The server decrypts them to use them,
sends every account's name to every other account, and writes names to its log
at login. The encryption is for the database's copies, not a way to be
anonymous on a server.

**Search sees a bounded part of each message.** The server indexes at most 200
different words and 20 mentions of a message, takes at most 5,000 words it has
never seen from one author a day, and stops adding new words once it knows two
million; a search with no words looks through the newest 400,000 messages. Past those, older or longer content is not found by search, though
it is still there. A search word of one ASCII letter or digit matches only
that whole word, not every word that starts with it.

**Metadata is not protected.** Encryption hides what is said, not who says it
to whom. The server knows every account, who has a direct conversation with
whom, when each message is sent and how large it is, who is online, and who
holds which role. Presence and roles are visible to every other account as
well. What is kept, for how long and why is listed in full under
[What the server keeps](#what-the-server-keeps).

**Plexus, as of 1.0.** Linked servers are trusted only as far as their
signatures go; within that, these remain:

- A link row that fails its seal is left out with a warning; its queued items stay in the database until the operator
  removes the row by hand.
- A server that restarts sends its first burst at full pace; if the other side is still drained from a burst just
  before, that costs one strike.
- When a member's whole mailbox is full, a message from a person they blocked is still answered delivered, while an
  unblocked sender gets MAILBOX_FULL.
- A member's picture is kept in a hub only while they are in it: a left member's posts show no picture.
- A linked server may keep at most 2 x MAX_HUB_MEMBERS member records per hub, left members included; past that its
  joins are refused HUB_FULL (left members without posts, reactions or bans are pruned first).
- Hub admins remove only empty channels; a channel with posts is removed by the hub owner or the host's operator.
- A file parked on a hub's host from a linked server waits one hour for its act.
- A hub move fails when the old host's frozen counts go well past the accepted estimate.
- A leave or withdraw that reaches a hub's old host after its switch reaches the new host when the move notice arrives,
  unless the member's home server restarted in between (that memory is not kept on disk).
- Relay credentials for calls hosted elsewhere, calls across servers and hub calls together: three at once, six an
  hour per member; each lives up to PLEXUS_CALL_MAX_HOURS and cannot be revoked without TURN_CLI.
- A hub that changed hosts while a device was away is followed there only once the new host's signed chain names the
  old one; until then, posts waiting for the old host stay Not sent.
- The Hub roles pop-up lists at most 1000 bans; more are kept and enforced, and lifted from the console.
- A hub call's client remembers its last 4096 call keys against replay.

**Smaller limits, as of 1.0.** Known, and left as they are for this release:

- Anyone who knows a username can keep new-device sign-ins for it locked, 5 minutes at a time. Known devices, resume
  tokens and recovery are unaffected.
- On a server upgraded from a database before 1.0, a slow sign-in answer can tell that a name has not signed in since
  before protocol 53. Servers that started on 1.0 have no such names.
- Test hooks (`PLEXUS_TEST_HOOKS`) are never for a real server.
- A 1.0 server drops a connection after 8 unknown requests. A 1.x client raises `proto` and gates new frames on the
  server's value (docs/PROTOCOL.md).
- The server listens on IPv4 only.
- A database that stops answering fails a request after 120 seconds of silence (MariaDB reads, writes and reconnects,
  MongoDB operations), or a few times that where the driver retries a read. A value the operator set for the same option in
  `USR_DB_CONNECT_OPTIONS` or `MSG_DB_HOST` wins.
- Removing the seal flag file reseals the database as it stands at the next start.
- When one of a person's devices has a full mailbox, it misses messages that their other devices get.
- A hub event dropped by the link budget reaches remote members only when the host next shows as up again, or when
  they load the hub anew.
- Typed Plexus addresses, and typed names that resolve to private addresses, are dialed. Only service records that
  lead to private addresses are refused.
- After a crash between the two steps of a delete, a file's chunks can stay on disk without their record. Nothing
  serves them, and they stay sealed as the file was.
- A restore after a rollback to an older program can keep collections the backup lacks.
- A backup of a running server is not a consistent snapshot. The backup `synapsys-upgrade` makes is.
- A backup is trusted input. Anyone with `BACKUP_PUBLIC_KEY` can make a file that restore accepts, and a backup made
  after a break-in can carry what the intruder left. Restore refuses unexpected files and runs the database client in
  binary mode. Signed backups are planned for 1.1.
- A call ticket is single use in the server's registry. The token itself is valid at LiveKit until it expires.
- Video size and bitrate limits are kept by clients, not enforced by the server.
- A search word of one ASCII letter or digit matches whole words only, and the total for a very common word is
  counted in full. Many searches for one- or two-letter words slow chat delivery: ten a second on a server with 200
  members online add about 40% to its slowest deliveries, a few milliseconds.
- Container images are pulled by tag, and bundled libraries are frozen at build time.
- Verify a download with `SHA256SUMS` and minisign. The key id is published outside the repository.
  `synapsys-upgrade` does not check the signature yet.
- The server container can read the database root passwords. The LiveKit and Caddy containers are not hardened.

---

## Out of scope

- A compromised or malicious **device**. If someone controls your machine, they
  have your keys.
- A **malicious server operator reading channel messages** — that is documented
  behaviour, not a vulnerability.
- Denial of service through resource exhaustion by an authenticated user on an
  instance you control. Report it anyway if it is trivial to trigger.
- A large botnet slowing down logins for devices that never logged in to their
  account before. Devices that have, and remembered logins, are not held up.
- Anything requiring physical access to the server host.
