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

## The source is the specification

SynapSYS is AGPL-3.0. Everything claimed below is checkable against the code at
<https://git.syntagma.site/sashex/SynapSYS-Client> and
<https://git.syntagma.site/sashex/SynapSYS-Server>, and you are encouraged to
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
  the two clients. The derived key never crosses the wire.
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
  the recipient's client rejecting it.
- Messages that arrive out of order — the mailbox delivers a backlog alongside
  live traffic — are handled by keeping the keys they skipped past. That store
  is bounded, so a peer cannot make a client derive unlimited keys on demand.
- When the recipient is offline and has mailbox delivery enabled, the
  ciphertext is queued server-side and deleted once delivered. It is a queue,
  not a log — it drains to empty.
- The server does learn **metadata**: who is messaging whom, when, and roughly
  how much. This is not hidden.

### Channel messages — the server CAN read them

Messages in channels are **not** end-to-end encrypted.

- They are encrypted in transit: every connection runs X25519 key agreement
  and XChaCha20-Poly1305, so a network observer sees nothing useful.
- Message content is additionally obfuscated with an internal transform keyed
  per channel — but **the server issues that key**, so the server can reverse
  it. That transform is obfuscation, not a security boundary, and is not
  intended as one.
- Channel messages are stored server-side in MongoDB.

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

### What is stored on your own device

Under your user data directory, sealed at rest with XSalsa20-Poly1305 under a
random 32-byte master key:

| File | Contents |
|---|---|
| `dm_vault_<accountId>.json` | The master key, wrapped with Argon2id — once from your password, once per unused backup code |
| `dm_identity_<accountId>.json` | Your long-term DM keypairs |
| `dm_prekeys_<accountId>.json` | Signed and one-time prekeys |
| `dm_peers_<accountId>.json` | Pinned DM identity keys of people you have messaged |
| `dm_session_<accountId>_<peer>.json` | Ratchet state per conversation |
| `dm_history_<accountId>_<peer>.json` | Message history, if the conversation is not ephemeral |
| `known_servers.json` | Pinned server identity keys (not secret) |
| `saved_servers.json` | Saved connections (not secret) |
| `wallpaper.jpg` | Your wallpaper, re-encoded when you chose it (not secret, not sealed) |

The indirection matters: the password wraps the master key, and the master key
seals everything else. Changing your password rewrites only the vault file.
Before this existed, every file was sealed directly from the password and a
password change silently orphaned all of it.

### The two recovery paths do different things, on purpose

**Backup codes keep your messages.** Each unused code wraps the same master key,
so recovering with one reopens it and everything sealed under it stays readable.
The code's wrap is deleted as it is used, in step with the server consuming it —
a spent code stops working locally too.

**The seed phrase destroys them.** It is the nuclear option, and that is what the
word means: it always works and it always costs you the history. On a successful
seed-phrase recovery the client deletes the vault and every DM file for that
account, and a new DM identity is generated at next login. Your peers will see a
changed fingerprint.

Use a backup code if you have one. Use the seed phrase when you do not.

Accounts registered before this shipped have no backup-code wraps, so for them
both paths behave like the seed phrase. Generating a new set of codes from
Settings -> Profile & Settings -> Security fixes that: the wraps are written from the fresh codes,
and backup-code recovery starts preserving messages from then on.

**Link previews** are fetched by the sender's client when a link is pasted,
and travel inside the message: title, description and a picture, the picture as
an ordinary encrypted attachment. Readers never contact the site, so a link
cannot be used to learn who read a message, and in a DM the preview is as
end-to-end encrypted as the rest. The site does see the sender's address,
which is the one person who chose to share it; previews are never fetched in
ephemeral conversations, or for local and non-https addresses, and can be
turned off under Chat → Link previews. A preview is only the sender's word
for what the page is, so the card shows the link's real host and opening it
asks first.

**Desktop notifications** are handed to your desktop's notification service,
outside the encryption, and it may keep a history. A notification for a direct
message therefore only ever says who wrote, never what; channel notifications
show an excerpt unless you turn that off under Chat → Notifications.

Conversations opened in **ephemeral mode** are never written to disk — they
exist only in memory for the lifetime of the session. That means "not
persisted", not "cryptographically unrecoverable from RAM".

---

## Server identity and trust

Each server has a long-term Ed25519 identity key and signs a client-supplied
nonce during the handshake, so the connection cannot be silently
man-in-the-middled by someone who does not hold that key.

Trust is **trust-on-first-use**: the first time you connect, the client shows
the server's fingerprint and asks you to confirm it. It is pinned from then on,
and the client refuses to connect and warns loudly if it ever changes. Compare
that fingerprint out-of-band with the operator the first time if you can.

---

## Known limitations

These are real and currently unaddressed. They are listed because you should
be able to make an informed decision, not because they are acceptable forever.

**DM identities are pinned, but first contact is still unverified.** The client
now remembers each peer's DM identity key the first time it sees it and refuses
to agree a new session key if it ever changes without you approving the change —
the same trust-on-first-use rule it already applies to the server's own
identity. A server that substitutes a key after you have talked to someone is
caught.

What pinning cannot catch is a substitution present from the very first
exchange — there is nothing to compare the first key against. Every conversation
therefore has a **safety number**, reachable from the conversation's context
menu. Read it to the other person over something the server does not control; if
you both see the same number, no key was substituted, and you can mark the
conversation verified. Verified conversations show a tick in the list, and
accepting a key change clears it.

**Channel messages are readable by the operator.** Covered above. This is a
design property, not a bug, but it is easy to assume otherwise.

**Password material is reused across purposes.** The value sent to the server
at login is also what unwraps your local master key. A compromised server plus
access to your device files is therefore a full compromise, where it should
require only one of the two.

**Seed-phrase recovery destroys your direct messages.** By design — see above.
It is documented here rather than under a heading that implies it will be fixed,
because it will not be.

**Regenerating backup codes only rewraps this device.** The vault lives on the
device you were logged in on when you generated them, so the new codes can only
restore direct messages there. On any other device a recovery still starts from
an empty vault - there is no cross-device sync of DM history.

**Metadata is not protected.** Who talks to whom, when, how often, presence,
and channel membership are all visible to the server. Every account's roles are
visible to every other account.

---

## Out of scope

- A compromised or malicious **device**. If someone controls your machine, they
  have your keys.
- A **malicious server operator reading channel messages** — that is documented
  behaviour, not a vulnerability.
- Denial of service through resource exhaustion by an authenticated user on an
  instance you control. Report it anyway if it is trivial to trigger.
- Anything requiring physical access to the server host.
