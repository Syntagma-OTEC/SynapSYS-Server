/**
 * @file SecureProtocol.h
 * @brief Defines packet headers, magic constants, and secure request serialization for the client-server protocol.
 * @author SashexSRB
 *
 * Contains request/response magic numbers, layer flags, AEAD nonce size, and helper structs for sending and
 * receiving encrypted requests. Kept byte-identical between the server and the client.
 */

#pragma once

#include <QByteArray>
#include <QList>
#include <QDataStream>
#include <QtGlobal>
#include <QIODevice>
#include <cstring>
#include <QtEndian>

// ============================================================================
// Protocol magic values
//
// Layout: 0x[DIR][CATEGORY][SEQ_HI][SEQ_LO]
//   DIR      - 0x00 = client -> server request
//              0x10 = server -> client response / push
//              0x20 = server -> ALL clients broadcast (reserved, see below)
//   CATEGORY - one byte per feature area (see list below)
//   SEQ      - 2-byte sequence number, unique within DIR+CATEGORY
//
// Categories:
//   0x00 connection       0x06 presence          0xBB backup recovery
//   0x01 auth
//   0x02 registration     0x07 typing            0xCC message edit/delete
//   0x03 profile/account  0x08 system/errors     0xDD user management (admin)
//   0x04 chat/messaging   0xAA recovery (seed)   0xEE DM / E2E crypto
//   0x05 channels         0xFA avatars
//   0x09 attachments      0x0A GIF search        0x0B roles and invites
//   0x0C server settings  0x0D server emoji and stickers
//   0x0E threads          0x0F polls and forms     0x10 rules and announcements
//   0x11 forums  0x12 docs  0x13 lists  0x14 media  0x15 calendars  0x16 scheduling
//   0x17 server templates  0x18 reflexes  0x19 calls
// ============================================================================

// --- Connection (0x00) --------------------------------------------------------
#define MAGIC_SERVER_INFO_REQUEST       0x00000001  // client -> server, first frame after key agreement: {}
#define MAGIC_SERVER_INFO               0x10000001  // server -> client, {identityKey, signature, serverName, icon}

// --- Auth (0x01) ------------------------------------------------------------
#define MAGIC_LOGIN                     0x00010001  // client -> server, {username, password, resume, apoptosis?, apoptosisOwn?}; see LoginCredential.h
#define MAGIC_LOGIN_RESPONSE            0x10010001  // server -> client; with apoptosis {state, own, usedMs}, localPurge, wipeMark, erased
#define MAGIC_LOGOUT                    0x00010002  // client -> server
#define MAGIC_LOGIN_SALT                0x00010003  // client -> server, before login: {username}
#define MAGIC_LOGIN_SALT_RESPONSE       0x10010003  // server -> client, {salt}; a name nobody has gets a salt too
#define MAGIC_LOGIN_RESUME              0x00010004  // client -> server, {token}: logs back in with a resume token; answered by MAGIC_LOGIN_RESPONSE

// --- Registration (0x02) -----------------------------------------------------
#define MAGIC_REGISTER                  0x00020001  // client -> server
#define MAGIC_REGISTER_RESPONSE         0x10020001  // server -> client

// --- Profile / account (0x03) ------------------------------------------------
#define MAGIC_UPDATE                    0x00030001  // client -> server, text-based profile update
#define MAGIC_UPDATE_BIN                0x00030002  // client -> server, binary (avatar, etc.)
#define MAGIC_UPDATE_RESPONSE           0x10030001  // server -> client, result of either update above
#define MAGIC_ACCOUNT_DELETE            0x00030003  // client -> server, {current, removeMessages, removeMetadata}: delete this account
#define MAGIC_ACCOUNT_DELETE_RESPONSE   0x10030003  // server -> client, {status} or {error}; the session is logged out after success
#define MAGIC_BLOCK_SET                 0x00030004  // client -> server, {userId, blocked}: block or unblock someone
#define MAGIC_BLOCK_SET_RESPONSE        0x10030004  // server -> client, {status, userId} or {error, userId}
#define MAGIC_BLOCKS_CHANGED            0x20030004  // server -> every session of the account, {userId, blocked, at}
#define MAGIC_APOPTOSIS_SET             0x00030005  // client -> server, {current, code, own}: sets the account's Apoptosis Code
#define MAGIC_APOPTOSIS_SET_RESPONSE    0x10030005  // server -> client, {status, apoptosis} or {error}
#define MAGIC_APOPTOSIS_REMOVE          0x00030006  // client -> server, {current}: removes the extra sign-in a used code left
#define MAGIC_APOPTOSIS_REMOVE_RESPONSE 0x10030006  // server -> client, {status, apoptosis} or {error}

// --- Chat / messaging (0x04) --------------------------------------------------
// A forward (model/Forward.h) is MAGIC_CHAT_SEND with forward: {messageId} for
// a channel's message or {dm: true} for a direct message's; the server checks the
// copy against its source and stamps the message's "forward". Refused: FORWARD_INVALID.
#define MAGIC_CHAT_SEND                 0x00040001  // client -> server, send a message
#define MAGIC_CHAT_MESSAGE              0x10040001  // server -> client, single incoming message
#define MAGIC_CHAT_HISTORY              0x10040002  // server -> client, recent history push after login
#define MAGIC_CHANNEL_HISTORY           0x10040003  // server -> client, message history for a channel

// --- Channels (0x05) ----------------------------------------------------------
// MAGIC_CHANNEL_UPDATE carries {ops: [...]}, applied in order. Besides making,
// renaming and deleting, the permission operations are:
//   set_permissions   {kind: channel|category, id|client_id, roleId|userId, allow, deny}
//   clear_permissions {kind, id|client_id, roleId|userId}
//   sync_permissions  {id|client_id}: a channel follows its category's set again
//   detach_permissions {id|client_id}: a channel takes a copy of its category's set to hold as its own
// A synced channel that is changed takes that copy first. set_layout is
// {layout: [{category, channels}], sync?: [channel]}: a channel moved to
// another category keeps what applied to it unless sync names it.
// The tree gives managers each category's "overwrites" and each channel's
// "synced" and own "overwrites"; see Role.h.
// Moderation operations, Manage Channels in the channel:
//   set_slowmode {id, seconds}: 0 or one of model::isSlowModeChoice's lengths
//   set_lock     {id, locked, minutes, exempt: [roleId]}: minutes 0 lasts until unlocked, else at most a day
// Every channel in the tree carries "slowSeconds" while slow mode is on and
// "lock" {until (0: until unlocked), by, exempt} while a lock holds.
#define MAGIC_CHANNEL_UPDATE            0x00050001  // client -> server
#define MAGIC_CHANNEL_UNREAD_QUERY      0x00050002  // client -> server, per channel: what arrived after a given message. Nothing is stored
#define MAGIC_CHANNEL_RESPONSE          0x10050001  // server -> client
#define MAGIC_CHANNEL_UNREAD_RESPONSE   0x10050002  // server -> client, newest id and the messages after the given one, per channel
#define MAGIC_CHANNEL_STRUCTURE         0x10050003  // server -> logged-in clients, the channel tree with keys, after it changed
#define MAGIC_CHANNEL_VIEWERS           0x00050004  // client -> server, {channelId}: who may see a channel the asker sees
#define MAGIC_CHANNEL_VIEWERS_RESPONSE  0x10050004  // server -> client, {channelId, all: true} or {channelId, viewers: [userId]} or {channelId, hidden: [userId]}

// --- Presence (0x06) -----------------------------------------------------------
#define MAGIC_USER_LIST_UPDATE          0x10060001  // server -> client, {activeUsers, inactiveUsers}: the whole roster, once per connection
#define MAGIC_USER_STATUS_UPDATE        0x10060002  // retired in protocol 4: never sent; the roster's changes say who came and went
#define MAGIC_USER_LIST_DELTA           0x10060004  // server -> client, {changed, removed}: roster entries that changed, each with "online", and accounts gone
#define MAGIC_PRESENCE_SET              0x00060003  // client -> server, {choice?, away?}; see Presence.h
#define MAGIC_PRESENCE_CHOICE           0x10060003  // server -> every session of the account, {choice}
#define MAGIC_VIEWING                   0x00060005  // client -> server, {channelId}: the channel this session shows, "0" for none; typing there reaches it

// --- Typing indicators (0x07) ---------------------------------------------------
#define MAGIC_TYPING_START              0x00070001  // client -> server
#define MAGIC_TYPING_STOP               0x00070002  // client -> server
#define MAGIC_TYPING_INDICATOR          0x10070001  // server -> client, relayed to other participants

// --- System / errors (0x08) -----------------------------------------------------
#define MAGIC_SYSTEM_MESSAGE            0x10080001  // server -> client, announcements, etc.
#define MAGIC_ERROR                     0xFFFFFFFF  // generic fatal error / kick (sentinel, kept outside scheme)
#define MAGIC_ERROR_UNREACHABLE         0xFFFFFFFE  // server unreachable (sentinel, kept outside scheme)

// --- Attachments (0x09) --------------------------------------------------------
// A file crosses as an opaque blob, encrypted on the client under a key of its
// own that travels only inside the message naming it, so the server stores
// bytes it cannot read. Uploads and downloads go in numbered chunks, each one
// answered, so no single frame is large and a transfer can show progress.
#define MAGIC_ATTACH_BEGIN               0x00090001  // client -> server, {ref, size, scope: "channel"|"dm"|"hub", toUserId} (hub: hostFp, hub; protocol 66)
#define MAGIC_ATTACH_BEGIN_RESPONSE      0x10090001  // server -> client, {ref, attachmentId, chunkSize, chunkCount} or {ref, error}
#define MAGIC_ATTACH_CHUNK               0x00090002  // client -> server, {attachmentId, index, data}
#define MAGIC_ATTACH_CHUNK_RESPONSE      0x10090002  // server -> client, {attachmentId, index}, plus stored: true after the last; or {attachmentId, error}
#define MAGIC_ATTACH_FETCH               0x00090003  // client -> server, {attachmentId, index}
#define MAGIC_ATTACH_FETCH_RESPONSE      0x10090003  // server -> client, {attachmentId, index, chunkCount, size, data} or {attachmentId, error}
#define MAGIC_ATTACH_RELEASE             0x00090004  // client -> server, {attachmentId}: a DM file now held by its recipient, or an upload that will not be sent

// --- GIF search (0x0A) ----------------------------------------------------------
// Through the server, which holds the provider's key: the provider sees one
// server rather than every user's searches and address, and only ever hands
// out files it listed itself. A GIF that is sent becomes an attachment, so
// nobody who sees it in a message contacts the provider at all.
#define MAGIC_GIF_SEARCH                 0x000A0001  // client -> server, {ref, q, page}; an empty q is trending
#define MAGIC_GIF_SEARCH_RESPONSE        0x100A0001  // server -> client, {ref, q, page, hasNext, results: [{id, title, width, height, size, previewWidth, previewHeight}]} or {ref, error}
#define MAGIC_GIF_MEDIA                  0x000A0002  // client -> server, {ids: [...], full}: previews, or the file to send
#define MAGIC_GIF_MEDIA_RESPONSE         0x100A0002  // server -> client, one per id: {id, full, data} or {id, full, error}

// --- Roles and invites (0x0B) --------------------------------------------------
// Roles are defined in Role.h. The server pushes the whole list after login
// and again to everyone whenever it changes; the client never asks for it.
#define MAGIC_ROLE_MANAGE                0x000B0001  // client -> server, {action: create|update|delete|reorder, ...}
#define MAGIC_ROLE_MANAGE_RESPONSE       0x100B0001  // server -> client, {status, roleId} or {error}
#define MAGIC_ROLE_LIST                  0x100B0002  // server -> client, {roles: [RoleDef...]}
#define MAGIC_INVITE_CREATE              0x000B0003  // client -> server, {hours}
#define MAGIC_INVITE_CREATE_RESPONSE     0x100B0003  // server -> client, {code, expiresAt} or {error}
#define MAGIC_AUDIT_LOG_REQUEST          0x000B0004  // client -> server, {ref?, before?, limit?, group?, action?, actorId?}; View Audit Log only
#define MAGIC_AUDIT_LOG_RESPONSE         0x100B0004  // server -> client, {ref, entries: [...], hasMore} or {ref, error}
#define MAGIC_INVITE_PAUSE               0x000B0005  // client -> server, Ban Members: {action: pause, minutes: 0 = until resumed, else at most a day} or {action: resume}
#define MAGIC_INVITE_PAUSE_RESPONSE      0x100B0005  // server -> client, {status, paused, until, indefinite, by} or {error}
#define MAGIC_INVITE_PAUSE_CHANGED       0x200B0005  // server -> holders of Create Invites or Ban Members, {paused, until, indefinite, by}
#define MAGIC_INVITE_PAUSE_GET           0x000B0006  // client -> server, Create Invites or Ban Members: {}
#define MAGIC_INVITE_PAUSE_GET_RESPONSE  0x100B0006  // server -> client, {status, paused, until, indefinite, by} or {error}
#define MAGIC_INVITE_LIST                0x000B0007  // client -> server, Create Invites: {}
#define MAGIC_INVITE_LIST_RESPONSE       0x100B0007  // server -> client, {status, invites: [{code, createdAt, expiresAt, by}]} or {error}; unused, unexpired only
#define MAGIC_INVITES_CHANGED            0x200B0007  // server -> holders of Create Invites, {invites: [...]} as the list answers it
#define MAGIC_INVITE_REVOKE              0x000B0008  // client -> server, Create Invites: {code}
#define MAGIC_INVITE_REVOKE_RESPONSE     0x100B0008  // server -> client, {status, code} or {error}

// --- Server settings (0x0C) ------------------------------------------------------
#define MAGIC_SETTINGS_REQUEST           0x000C0001  // client -> server, administrators: {}
#define MAGIC_SETTINGS_RESPONSE          0x100C0001  // server -> client, {status, settings: {name: {value, min, max, default}}} or {error}
#define MAGIC_SETTINGS_UPDATE            0x000C0002  // client -> server, administrators: {name, value}
#define MAGIC_SETTINGS_UPDATE_RESPONSE   0x100C0002  // server -> client, {status, settings} or {error}
#define MAGIC_SETTINGS_CHANGED           0x200C0002  // server -> all clients, {limits: {name: value}}
#define MAGIC_SERVER_PROFILE_UPDATE          0x000C0003  // client -> server, owner: {name?, motd?, picture? ("" removes), still? (with a GIF)}
#define MAGIC_SERVER_PROFILE_UPDATE_RESPONSE 0x100C0003  // server -> client, {status} or {error}
#define MAGIC_SERVER_PROFILE_CHANGED         0x200C0003  // server -> all clients, {name, motd, icon?, animated (hash hex or "")}; no icon = unchanged
#define MAGIC_SERVER_PICTURE_REQUEST         0x000C0004  // client -> server, logged in: {hash}
#define MAGIC_SERVER_PICTURE_RESPONSE        0x100C0004  // server -> client, {hash, gif} or {error}

// --- Server emoji and stickers (0x0D) ----------------------------------------
// Everyone gets the list at login and again on every change; the pictures
// are fetched by hash with MAGIC_AVATAR_REQUEST, like avatars.
#define MAGIC_EXPRESSION_ADD             0x000D0001  // client -> server, Manage Expressions: {kind, name, image}
#define MAGIC_EXPRESSION_ADD_RESPONSE    0x100D0001  // server -> client, {status, expression} or {error, max?}
#define MAGIC_EXPRESSION_RENAME          0x000D0002  // client -> server, Manage Expressions: {id, name}
#define MAGIC_EXPRESSION_RENAME_RESPONSE 0x100D0002  // server -> client, {status, expression} or {error}
#define MAGIC_EXPRESSION_DELETE          0x000D0003  // client -> server, Manage Expressions: {id}
#define MAGIC_EXPRESSION_DELETE_RESPONSE 0x100D0003  // server -> client, {status, id} or {error}
#define MAGIC_EXPRESSIONS_CHANGED        0x200D0001  // server -> all clients, {expressions: [...]}

// --- Threads (0x0E) ------------------------------------------------------------
// A thread is a conversation branching off a text channel: seen and written
// in by whoever may do so in the channel, its messages sent and read with the
// channel frames under the thread's id. The channel tree carries, per channel,
// the threads its list shows ("threads").
#define MAGIC_THREAD_CREATE              0x000E0001  // client -> server, Send Messages: {channelId, name, messageId?, private?, roles?, members?}
                                                     //   PRIVATE_THREAD_LIMIT: 20 active private threads per member per channel (protocol 47)
#define MAGIC_THREAD_CREATE_RESPONSE     0x100E0001  // server -> client, {status, thread} or {error}
#define MAGIC_THREAD_LIST                0x000E0002  // client -> server, {channelId, offset?} or {channelId, ids: [threadId, ...] (1..50)}
#define MAGIC_THREAD_LIST_RESPONSE       0x100E0002  // server -> client, {status, channelId, offset, threads, more}, {status, channelId, byId: true, threads} or {error}
#define MAGIC_THREAD_RENAME              0x000E0003  // client -> server, its starter or Manage public threads: {threadId, name}
#define MAGIC_THREAD_RENAME_RESPONSE     0x100E0003  // server -> client, {status, threadId} or {error}
#define MAGIC_THREAD_DELETE              0x000E0004  // client -> server, Manage public threads: {threadId}
#define MAGIC_THREAD_DELETE_RESPONSE     0x100E0004  // server -> client, {status, threadId} or {error}
#define MAGIC_THREAD_FOLLOW              0x000E0005  // client -> server, {threadId, on}
#define MAGIC_THREAD_FOLLOW_RESPONSE     0x100E0005  // server -> client, {status, thread} or {error}
#define MAGIC_THREAD_LOCK                0x000E0006  // client -> server, its starter or Manage public threads (a manager's lock: only them): {threadId, on}
#define MAGIC_THREAD_LOCK_RESPONSE       0x100E0006  // server -> client, {status, threadId} or {threadId, error}
#define MAGIC_THREAD_ARCHIVE             0x000E0007  // client -> server, as LOCK: {threadId, on}; archived, nobody writes in it
#define MAGIC_THREAD_ARCHIVE_RESPONSE    0x100E0007  // server -> client, {status, threadId} or {threadId, error}
#define MAGIC_THREAD_TO_FORUM            0x000E0008  // client -> server, Manage public threads, and Create forum posts in the forum: {threadId, forumId, tags}
#define MAGIC_THREAD_TO_FORUM_RESPONSE   0x100E0008  // server -> client, {status, threadId, forumId, postId} or {threadId, error}: NOTHING_TO_MOVE, TOO_LONG, ALREADY_MOVED, TAG_UNKNOWN, TAGS_REQUIRED, PRIVATE_THREAD
#define MAGIC_THREAD_AUDIENCE            0x000E0009  // client -> server, a private thread's starter or Manage private threads: {threadId, roles, members}; one put in it by name: {threadId, leave: true}
#define MAGIC_THREAD_AUDIENCE_RESPONSE   0x100E0009  // server -> client, {status, threadId} or {threadId, error}: ROLE_NOT_FOUND, USER_NOT_FOUND
#define MAGIC_THREAD_UPDATE              0x200E0001  // server -> clients that see the channel, {op, thread} or {op: "deleted", threadId, channelId}
                                                     // A private thread goes to those let in; "created" from a message also goes, as {id, channelId,
                                                     // starterMessageId, private, hidden}, to the channel's other viewers; "removed" (hidden as well)
                                                     // to those no longer let in; "unreached" {threadId, userIds} to a sender whose mentions it did not reach.

// --- Polls and forms (0x0F) -----------------------------------------------------
// A card is a message of kind "poll" or "form" (see model/Card.h): its words
// sealed in the content under the channel's key, its shape (the spec) beside
// them. Messages carry their card's state as "card", for whoever asked:
//   poll: {options, multiple, showVoters, closesAt?, closed, counts: [n], voters: n,
//          picks?: [[userId]] (when showVoters), mine?: [i]}
//   form: {questions: [{type, required, choices?}], closesAt?, closed, responses: n, answered?}
// Voting and answering count as Send Messages; a card is closed by its author
// or by Manage Messages; a form's answers are read by the same.
#define MAGIC_CARD_CREATE                0x000F0001  // client -> server, Send Messages: {channelId, kind, content, spec, closesIn}
#define MAGIC_CARD_CREATE_RESPONSE       0x100F0001  // server -> client, {status, messageId} or {error}
#define MAGIC_CARD_VOTE                  0x000F0002  // client -> server, {messageId, picks: [i]} ([] takes the vote back)
#define MAGIC_CARD_VOTE_RESPONSE         0x100F0002  // server -> client, {status, messageId, channelId, card} or {messageId, error}
#define MAGIC_CARD_CLOSE                 0x000F0003  // client -> server, its author or Manage Messages: {messageId}
#define MAGIC_CARD_CLOSE_RESPONSE        0x100F0003  // server -> client, {status, messageId} or {messageId, error}
#define MAGIC_CARD_SUBMIT                0x000F0004  // client -> server, {messageId, answers: [{q, text|picks|number|date|scale}]}
#define MAGIC_CARD_SUBMIT_RESPONSE       0x100F0004  // server -> client, {status, messageId, channelId, card} or {messageId, error}
#define MAGIC_CARD_MINE                  0x000F0005  // client -> server, {messageId}
#define MAGIC_CARD_MINE_RESPONSE         0x100F0005  // server -> client, {status, messageId, answers | null} or {messageId, error}
#define MAGIC_CARD_ANSWERS               0x000F0006  // client -> server, its author or Manage Messages: {messageId, offset?}
#define MAGIC_CARD_ANSWERS_RESPONSE      0x100F0006  // server -> client, {status, messageId, channelId, offset, responses: [{userId, at, answers}], more, total} or {messageId, error}
#define MAGIC_CARD_UPDATE                0x200F0001  // server -> clients that see the channel, {channelId, messageId, card} (no "mine"/"answered")

// --- Rules and announcements (0x10) ---------------------------------------------
// The rules (model/Rules.h): their words sealed under the rules channel's key,
// each save a version. Until a member agrees to the version that last asked
// it, the channels they see carry no write permissions, and writing anywhere
// is refused with RULES_NOT_AGREED; the login payload says where they stand
// as "rules": {channelId, version, requiredVersion, agreedVersion, mustAgree}.
// Posts (model/Post.h) are MAGIC_CHAT_SEND with kind "post", Create Posts
// in an announcements channel; plain messages go only in its threads.
#define MAGIC_RULES_GET                  0x00100001  // client -> server, View Channel on the rules channel: {}
#define MAGIC_RULES_GET_RESPONSE         0x10100001  // server -> client, {status, channelId, version, requiredVersion, content, updatedBy, updatedAt, history: [{version, by, at, reagree}], agreedVersion, mustAgree, agreed} or {error}
#define MAGIC_RULES_SAVE                 0x00100002  // client -> server, Manage Channels on it: {channelId, content, reagree}
#define MAGIC_RULES_SAVE_RESPONSE        0x10100002  // server -> client, {status, version} or {error}
#define MAGIC_RULES_AGREE                0x00100003  // client -> server, {version} (the current one)
#define MAGIC_RULES_AGREE_RESPONSE       0x10100003  // server -> client, {status, version} or {error}
#define MAGIC_POST_ARCHIVE               0x00100004  // client -> server, View Channel: {channelId}
#define MAGIC_POST_ARCHIVE_RESPONSE      0x10100004  // server -> client, {status, channelId, months: [{month: "yyyy-MM", count, firstId}], posters: [roleId]} or {error}
#define MAGIC_POST_SCHEDULE              0x00100005  // client -> server, Create Posts in each: {groupId? (an edit), publishAt (ms), posts: [{channelId, content, attachments?, mentionRoles?, confirm?}]}
#define MAGIC_POST_SCHEDULE_RESPONSE     0x10100005  // server -> client, {status, groupId} or {error}
#define MAGIC_POST_SCHEDULED             0x00100006  // client -> server, View Channel: {channelId, groupId?}: its own waiting posts, every one for Manage Posts; with groupId every copy of one of its own
#define MAGIC_POST_SCHEDULED_RESPONSE    0x10100006  // server -> client, {status, channelId, posts: [ScheduledPost + channels: [channelId]]} or {channelId, error}
#define MAGIC_POST_SCHEDULE_CANCEL       0x00100007  // client -> server, its author or Manage Posts in every channel: {groupId}
#define MAGIC_POST_SCHEDULE_CANCEL_RESPONSE 0x10100007 // server -> client, {status, groupId} or {groupId, error}
#define MAGIC_POST_ACK                   0x00100008  // client -> server, View Channel: {messageId}: Got it, on a post that asks for it
#define MAGIC_POST_ACK_RESPONSE          0x10100008  // server -> client, {status, messageId, count} or {messageId, error}
#define MAGIC_POST_ACKS                  0x00100009  // client -> server, View Channel: {messageId}: how many got it, and who has not for its author or Manage Posts
#define MAGIC_POST_ACKS_RESPONSE         0x10100009  // server -> client, {status, messageId, channelId, count, total, mine, missing? [userId], remindedAt?} or {messageId, error}
#define MAGIC_POST_REMIND                0x0010000A  // client -> server, its author or Manage Posts: {messageId}: once every 12 h
#define MAGIC_POST_REMIND_RESPONSE       0x1010000A  // server -> client, {status, messageId, reminded} or {messageId, error, retryAfterSeconds?}
#define MAGIC_RULES_UPDATE               0x20100001  // server -> all clients, {channelId, version, requiredVersion} (channelId "0" once there are none)
#define MAGIC_POST_SCHEDULED_UPDATE      0x20100002  // server -> who may post or manage posts there, {channelId}; to the author alone {channelId, failed, reason} when one could not go out
#define MAGIC_POST_ACK_UPDATE            0x20100003  // server -> those who see the channel, {channelId, messageId, count}
#define MAGIC_POST_REMINDER              0x20100004  // server -> a member reminded, {channelId, messageId, authorId, content}: a post they have not pressed Got it on

// --- Forums (0x11) ---------------------------------------------------------------
// A forum post is MAGIC_CHAT_SEND with kind "forum" at the top of a forum
// channel, by those with Create Posts there: {content (sealed {title, body}),
// channelId, kind, tags: [tagId] (at least one when the forum has tags, at
// most 5), threadName (its title, for the thread its replies go in),
// attachments?, mentionRoles?}. The thread starts with it, its author
// following. A forum post's message carries "card": its state (model/Forum.h
// PostState). Replies are messages in its thread. The forum's guidelines and
// tag names are sealed under its key; tags are known to the server by id.
#define MAGIC_FORUM_LIST                 0x00110001  // client -> server, View Channel: {channelId, sort: activity|newest|unanswered, tag?, query?, offset?, for?: "pick"}
#define MAGIC_FORUM_LIST_RESPONSE        0x10110001  // server -> client, {status, channelId, sort, tag, query, offset, posts: [message], more, total, solved, for?} or {channelId, error}
                                                     //   "for" is said back only as "pick": a picker's page, never the list's (protocol 47)
#define MAGIC_FORUM_POST                 0x00110002  // client -> server, View Channel: {postId}
#define MAGIC_FORUM_POST_RESPONSE        0x10110002  // server -> client, {status, post: message, thread: Thread, participants: [userId]} or {postId, error}
#define MAGIC_FORUM_SOLVE                0x00110003  // client -> server, its author or Manage Messages: {postId, solutionId} ("0" reopens)
#define MAGIC_FORUM_SOLVE_RESPONSE       0x10110003  // server -> client, {status, postId} or {postId, error}
#define MAGIC_FORUM_TAGS                 0x00110004  // client -> server, its author or Manage Messages: {postId, tags: [tagId]}
#define MAGIC_FORUM_TAGS_RESPONSE        0x10110004  // server -> client, {status, postId} or {postId, error}
#define MAGIC_FORUM_SETTINGS_GET         0x00110005  // client -> server, View Channel: {channelId}
#define MAGIC_FORUM_SETTINGS_GET_RESPONSE 0x10110005 // server -> client, {status, channelId, content ("" for none), tagIds, qa, posts, solved} or {channelId, error}
#define MAGIC_FORUM_SETTINGS_SAVE        0x00110006  // client -> server, Manage Channels: {channelId, content, tagIds, qa}
#define MAGIC_FORUM_SETTINGS_SAVE_RESPONSE 0x10110006 // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_FORUM_VOTE                 0x00110007  // client -> server, Send Messages, question and answer forums: {replyId, on}
#define MAGIC_FORUM_VOTE_RESPONSE        0x10110007  // server -> client, {status, replyId, votes, voted} or {replyId, error}
#define MAGIC_FORUM_LOCK                 0x00110008  // client -> server, Manage Forum Posts: {postId, locked}
#define MAGIC_FORUM_LOCK_RESPONSE        0x10110008  // server -> client, {status, postId} or {postId, error}
#define MAGIC_FORUM_DUPLICATE            0x00110009  // client -> server, Manage Forum Posts: {postId, originalId ("0" reopens)}
#define MAGIC_FORUM_DUPLICATE_RESPONSE   0x10110009  // server -> client, {status, postId} or {postId, error}
#define MAGIC_FORUM_MERGE                0x0011000A  // client -> server, Manage Forum Posts: {postId, intoId}
#define MAGIC_FORUM_MERGE_RESPONSE       0x1011000A  // server -> client, {status, postId, intoId, moved} or {postId, error}
#define MAGIC_FORUM_SIMILAR              0x0011000B  // client -> server, View Channel: {channelId, title} (8..200 characters, never kept)
#define MAGIC_FORUM_SIMILAR_RESPONSE     0x1011000B  // server -> client, {status, channelId, title, posts: [message] (at most 5)} or {channelId, error}
#define MAGIC_FORUM_UPDATE               0x20110001  // server -> those who see the forum, {channelId, postId, card: PostState}
#define MAGIC_FORUM_SETTINGS_UPDATE      0x20110002  // server -> those who see the forum, {channelId}: ask again
#define MAGIC_FORUM_VOTES                0x20110003  // server -> those who see the forum, {channelId, postId, replyId, votes}

// --- Docs (0x12) -------------------------------------------------------------------
// A docs channel's pages, in a tree (model/Docs.h). Titles and words are
// sealed under the channel's key, apart; a page's words are {body, media}.
// Writing takes Create Posts there, new files Attach Files as well; deleting
// a page, with the pages inside it, takes being its creator or Manage
// Messages. A page is saved only by whoever holds it (MAGIC_DOCS_LOCK) and
// only over the version they started from. Files are bound to their page.
#define MAGIC_DOCS_LIST                  0x00120001  // client -> server, View Channel: {channelId}
#define MAGIC_DOCS_LIST_RESPONSE         0x10120001  // server -> client, {status, channelId, pages: [PageInfo], editors: [roleId]} or {channelId, error}
#define MAGIC_DOCS_PAGE                  0x00120002  // client -> server, View Channel: {pageId}
#define MAGIC_DOCS_PAGE_RESPONSE         0x10120002  // server -> client, {status, page: PageInfo, content, versions: [VersionInfo] (newest few), versionCount} or {pageId, error}
#define MAGIC_DOCS_CREATE                0x00120003  // client -> server, Create Posts: {channelId, parentId ("0" for the top), title, content, attachments?: [id]}
#define MAGIC_DOCS_CREATE_RESPONSE       0x10120003  // server -> client, {status, channelId, pageId} or {channelId, error}
#define MAGIC_DOCS_SAVE                  0x00120004  // client -> server, Create Posts and holding it: {pageId, baseVersion, title, content, attachments?: [id]}
#define MAGIC_DOCS_SAVE_RESPONSE         0x10120004  // server -> client, {status, pageId, version} or {pageId, error}
#define MAGIC_DOCS_LOCK                  0x00120005  // client -> server, Create Posts: {pageId, on}: take or renew the hold on a page, or let it go
#define MAGIC_DOCS_LOCK_RESPONSE         0x10120005  // server -> client, {status, pageId, on, seconds} or {pageId, error, lockedBy?}
#define MAGIC_DOCS_MOVE                  0x00120006  // client -> server, Create Posts: {pageId, parentId, index}
#define MAGIC_DOCS_MOVE_RESPONSE         0x10120006  // server -> client, {status, pageId} or {pageId, error}
#define MAGIC_DOCS_HISTORY               0x00120007  // client -> server, View Channel: {pageId, offset?}: newest first
#define MAGIC_DOCS_HISTORY_RESPONSE      0x10120007  // server -> client, {status, pageId, offset, versions: [VersionInfo], more, total} or {pageId, error}
#define MAGIC_DOCS_VERSION               0x00120008  // client -> server, View Channel: {pageId, version}
#define MAGIC_DOCS_VERSION_RESPONSE      0x10120008  // server -> client, {status, pageId, version: VersionInfo, title, content} or {pageId, version, error}
#define MAGIC_DOCS_RESTORE               0x00120009  // client -> server, Create Posts, nobody else holding it: {pageId, version, baseVersion}
#define MAGIC_DOCS_RESTORE_RESPONSE      0x10120009  // server -> client, {status, pageId, version} or {pageId, error}
#define MAGIC_DOCS_DELETE                0x0012000A  // client -> server, its creator or Manage Messages: {pageId}
#define MAGIC_DOCS_DELETE_RESPONSE       0x1012000A  // server -> client, {status, pageId, removed} or {pageId, error}
#define MAGIC_DOCS_ACCESS                0x0012000B  // client -> server, Manage Channels: {pageId, rows: [AccessRow]}: the page's own rows, all of them
#define MAGIC_DOCS_ACCESS_RESPONSE       0x1012000B  // server -> client, {status, pageId} or {pageId, error}
#define MAGIC_DOCS_TEMPLATES             0x0012000C  // client -> server, Create Pages: {channelId}
#define MAGIC_DOCS_TEMPLATES_RESPONSE    0x1012000C  // server -> client, {status, channelId, templates: [Template]} or {channelId, error}
#define MAGIC_DOCS_TEMPLATE_SAVE         0x0012000D  // client -> server, Manage Channels: {channelId, title, content}, both sealed
#define MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE 0x1012000D // server -> client, {status, channelId, templateId} or {channelId, error}
#define MAGIC_DOCS_TEMPLATE_DELETE       0x0012000E  // client -> server, Manage Channels: {templateId}
#define MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE 0x1012000E // server -> client, {status, templateId} or {templateId, error}
#define MAGIC_DOCS_COMMENTS              0x0012000F  // client -> server, page readers: {pageId, after?}: after a page's last thread id ("0" from the start)
#define MAGIC_DOCS_COMMENTS_RESPONSE     0x1012000F  // server -> client, {status, pageId, comments: [Comment], more, after} or {pageId, error}
                                                     //   whole threads, at most half a frame per answer; COMMENT_LIMIT also past 2 MiB a page (protocol 47)
#define MAGIC_DOCS_COMMENT_ADD           0x00120010  // client -> server, page readers with Send Messages: {pageId, threadId ("0" for new), kind, content (sealed)}
#define MAGIC_DOCS_COMMENT_ADD_RESPONSE  0x10120010  // server -> client, {status, pageId, commentId} or {pageId, error}
#define MAGIC_DOCS_COMMENT_RESOLVE       0x00120011  // client -> server, the thread's author or the page's editors: {commentId, resolved}
#define MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE 0x10120011 // server -> client, {status, commentId} or {commentId, error}
#define MAGIC_DOCS_COMMENT_DELETE        0x00120012  // client -> server, its author or Manage Pages: {commentId}
#define MAGIC_DOCS_COMMENT_DELETE_RESPONSE 0x10120012 // server -> client, {status, commentId} or {commentId, error}
#define MAGIC_DOCS_SUGGESTION_SETTLE     0x00120013  // client -> server, the page's editors: {commentId, accepted}; accepting saves the page first
#define MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE 0x10120013 // server -> client, {status, commentId} or {commentId, error}
#define MAGIC_DOCS_UPDATE                0x20120001  // server -> those who see the channel, {channelId, change, ...}:
                                                     //   "created"/"saved": page: PageInfo; "moved": places: [{id, parentId, position}];
                                                     //   "deleted": pageIds; "locked"/"unlocked": pageId, lockedBy;
                                                     //   "access": nothing, read the tree again. Pages are sent only to
                                                     //   whoever may read them (model::docs::rightsFor()).

// --- Lists (0x13) ------------------------------------------------------------------
// A list channel's items in its columns (model/Lists.h). An item's title is
// sealed apart from its words (description and checklist); its column, label,
// assignee, due date, done checklist entries and votes are not. Columns and
// labels are the list's, sealed, known to the server by id; a list never set
// up has the default columns. Items are added with Create Posts; changed,
// moved, checked off and deleted by their creator or assignee, or Manage
// Messages; voted for with Send Messages. An item's comments are a thread of
// the list's, made with the first.
#define MAGIC_LIST_GET                   0x00130001  // client -> server, View Channel: {channelId}
#define MAGIC_LIST_GET_RESPONSE          0x10130001  // server -> client, {status, channelId, settings ("" for none), columnIds, labelIds, items: [ItemInfo]} or {channelId, error}
#define MAGIC_LIST_ITEM                  0x00130002  // client -> server, View Channel: {itemId}
#define MAGIC_LIST_ITEM_RESPONSE         0x10130002  // server -> client, {status, channelId, item: ItemInfo, content, activity: [Activity]} or {itemId, error}
#define MAGIC_LIST_CREATE                0x00130003  // client -> server, Create Posts: {channelId, column, title, content, checks: [bool], label?, assignee?, due?, repeat? (with due)}
#define MAGIC_LIST_CREATE_RESPONSE       0x10130003  // server -> client, {status, channelId, itemId} or {channelId, error}
#define MAGIC_LIST_EDIT                  0x00130004  // client -> server: {itemId, title?, content? and checks?, label? ("" none), assignee? ("0" none), due? ("" none), repeat? (0 none), threadName?}
#define MAGIC_LIST_EDIT_RESPONSE         0x10130004  // server -> client, {status, itemId} or {itemId, error}
#define MAGIC_LIST_MOVE                  0x00130005  // client -> server: {itemId, column, index}
#define MAGIC_LIST_MOVE_RESPONSE         0x10130005  // server -> client, {status, itemId} or {itemId, error}
#define MAGIC_LIST_CHECK                 0x00130006  // client -> server: {itemId, index, done}
#define MAGIC_LIST_CHECK_RESPONSE        0x10130006  // server -> client, {status, itemId} or {itemId, error}
#define MAGIC_LIST_VOTE                  0x00130007  // client -> server, Send Messages: {itemId, on}
#define MAGIC_LIST_VOTE_RESPONSE         0x10130007  // server -> client, {status, itemId} or {itemId, error}
#define MAGIC_LIST_DELETE                0x00130008  // client -> server: {itemId}
#define MAGIC_LIST_DELETE_RESPONSE       0x10130008  // server -> client, {status, itemId} or {itemId, error}
#define MAGIC_LIST_THREAD                0x00130009  // client -> server, Send Messages: {itemId, name}: its comments' thread, made if need be
#define MAGIC_LIST_THREAD_RESPONSE       0x10130009  // server -> client, {status, itemId, threadId} or {itemId, error}
#define MAGIC_LIST_SETTINGS_SAVE         0x0013000A  // client -> server, Manage Channels: {channelId, content, columnIds, labelIds}
#define MAGIC_LIST_SETTINGS_SAVE_RESPONSE 0x1013000A // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_LIST_TEMPLATES             0x0013000B  // client -> server, Manage Channels there: {channelId}
#define MAGIC_LIST_TEMPLATES_RESPONSE    0x1013000B  // server -> client, {status, channelId, templates: [{id, template, createdBy}]} or {channelId, error}
#define MAGIC_LIST_TEMPLATE_SAVE         0x0013000C  // client -> server, Manage Channels there: {channelId, template}: kept for the whole server
#define MAGIC_LIST_TEMPLATE_SAVE_RESPONSE 0x1013000C // server -> client, {status, templateId} or {channelId, error}
#define MAGIC_LIST_TEMPLATE_DELETE       0x0013000D  // client -> server, Manage Channels there, its maker or server-wide: {channelId, templateId}
#define MAGIC_LIST_TEMPLATE_DELETE_RESPONSE 0x1013000D // server -> client, {status, templateId} or {templateId, error}
#define MAGIC_LIST_TEMPLATE_APPLY        0x0013000E  // client -> server, Manage Channels and Create List Items: {channelId, content, columnIds, labelIds, items: [{column, label?, title, content, checks}]}
#define MAGIC_LIST_TEMPLATE_APPLY_RESPONSE 0x1013000E // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_LIST_UPDATE                0x20130001  // server -> those who see the list, {channelId, change, ...}:
                                                     //   "item": item: ItemInfo without "voted"; "deleted": itemId;
                                                     //   "moved": places: [{id, column, position}]; "vote": itemId, votes, userId, on;
                                                     //   "settings": ask again

// --- Calendars (0x15) ---------------------------------------------------------
// A calendar channel's events (model/Events.h). An event's title and words are
// sealed; when it happens, how it repeats, its colour, the channel it is in and
// the shape of its questions are not. Times are UTC milliseconds. Events are
// added with Create Events, changed and cancelled by their organiser or Manage
// Events. Answers ("going", "maybe", "cant") are per occurrence, with Send
// Messages; what one said to the event's questions is read by its organiser and
// Manage Events.
#define MAGIC_EVENT_LIST                 0x00150001  // client -> server, View Channel: {channelId, from, to} (at most 62 days)
#define MAGIC_EVENT_LIST_RESPONSE        0x10150001  // server -> client, {status, channelId, from, to, events: [EventInfo], rsvps: [{eventId, occurrence, going, maybe, cant}], mine: [{eventId, occurrence, status}]} or {channelId, error}
#define MAGIC_EVENT_GET                  0x00150002  // client -> server, View Channel: {eventId, occurrence}
#define MAGIC_EVENT_GET_RESPONSE         0x10150002  // server -> client, {status, event: EventInfo, content, occurrence, going: [userId], maybe: [userId], cant: [userId], counts: {going, maybe, cant}, mine?: {status, answers}, mayReadAnswers, threadReplies?} or {eventId, error}
#define MAGIC_EVENT_CREATE               0x00150003  // client -> server, Create Events: {channelId, title, content, start, end, allDay, repeat, until?, zone, colour, placeChannelId?, placeRoomId? (a permanent room of that voice channel), spec?}
#define MAGIC_EVENT_CREATE_RESPONSE      0x10150003  // server -> client, {status, channelId, eventId} or {channelId, error}
#define MAGIC_EVENT_EDIT                 0x00150004  // client -> server, its organiser or Manage Events: {eventId, and what CREATE takes but channelId}
#define MAGIC_EVENT_EDIT_RESPONSE        0x10150004  // server -> client, {status, eventId} or {eventId, error}
#define MAGIC_EVENT_DELETE               0x00150005  // client -> server, its organiser or Manage Events: {eventId}
#define MAGIC_EVENT_DELETE_RESPONSE      0x10150005  // server -> client, {status, eventId} or {eventId, error}
#define MAGIC_EVENT_RSVP                 0x00150006  // client -> server, Send Messages: {eventId, occurrence, status: going|maybe|cant|"" (taken back), answers?}
#define MAGIC_EVENT_RSVP_RESPONSE        0x10150006  // server -> client, {status, eventId, occurrence} or {eventId, error}
#define MAGIC_EVENT_ANSWERS              0x00150007  // client -> server, its organiser or Manage Events: {eventId, occurrence, offset?}
#define MAGIC_EVENT_ANSWERS_RESPONSE     0x10150007  // server -> client, {status, eventId, occurrence, offset, responses: [{userId, status, answers, at}], total} or {eventId, error}
#define MAGIC_EVENT_THREAD               0x00150008  // client -> server, View Channel (Send Messages to start it): {eventId, name}: its discussion, made if need be
#define MAGIC_EVENT_THREAD_RESPONSE      0x10150008  // server -> client, {status, eventId, threadId} or {eventId, error}
#define MAGIC_EVENT_UPDATE               0x20150001  // server -> those who see the calendar, {channelId, change, ...}:
                                                     //   "event": event: EventInfo; "deleted": eventId;
                                                     //   "rsvp": eventId, occurrence, going, maybe, cant, userId, status

// --- Scheduling (0x16) --------------------------------------------------------
// A scheduling channel's availability poll (model/Scheduling.h): one open at a
// time, its slots worked out by the server when it is made. Its title is
// sealed; its slots and who is free in them are not. A poll is started with
// Create Events, closed or replaced by whoever started it or Manage Events, and
// answered with Send Messages. "Remind them" tells those who may answer and have
// not, at most once every 12 hours per poll.
#define MAGIC_SCHED_GET                  0x00160001  // client -> server, View Channel: {channelId}
#define MAGIC_SCHED_GET_RESPONSE         0x10160001  // server -> client, {status, channelId, poll?: PollInfo, counts: [n per slot], answers: [{userId, free}], answersComplete, mine?: free, answered, notYet: [userId], notYetCount, history: [PastPoll], mayChange} or {channelId, error}
#define MAGIC_SCHED_CREATE               0x00160002  // client -> server, Create Events: {channelId, title, zone, firstDay: yyyy-MM-dd, days, from, to (minutes of the day), closesAt?}; replaces the open poll
#define MAGIC_SCHED_CREATE_RESPONSE      0x10160002  // server -> client, {status, channelId, pollId} or {channelId, error}
#define MAGIC_SCHED_ANSWER               0x00160003  // client -> server, Send Messages: {pollId, free: base64 bitmap}
#define MAGIC_SCHED_ANSWER_RESPONSE      0x10160003  // server -> client, {status, pollId} or {pollId, error}
#define MAGIC_SCHED_CLOSE                0x00160004  // client -> server, its asker or Manage Events: {pollId}
#define MAGIC_SCHED_CLOSE_RESPONSE       0x10160004  // server -> client, {status, pollId} or {pollId, error}
#define MAGIC_SCHED_REMIND               0x00160005  // client -> server, its asker or Manage Events: {pollId}
#define MAGIC_SCHED_REMIND_RESPONSE      0x10160005  // server -> client, {status, pollId, remindedAt} or {pollId, error, retryAt?}
#define MAGIC_SCHED_UPDATE               0x20160001  // server -> those who see the channel, {channelId, change, ...}:
                                                     //   "poll": poll: PollInfo (new, closed or replaced: ask again);
                                                     //   "answer": pollId, userId, free
#define MAGIC_SCHED_REMINDED             0x20160002  // server -> those who may answer in the channel and have not, {channelId, pollId, title, askedBy}

// --- Server templates (0x17) ---------------------------------------------------
// The owner imports a server template made in another app. The client reads
// that app's JSON and sends what to make as a model::tmpl::Plan (Template.h):
// roles, categories, channels and their overwrites, named by references. The
// server checks it whole, applies it, and answers with the id each reference
// got. Replace, which removes the categories and channels there were, is only
// offered while no channel holds anything.
#define MAGIC_TEMPLATE_STATE             0x00170001  // client -> server, the owner: {}
#define MAGIC_TEMPLATE_STATE_RESPONSE    0x10170001  // server -> client, {status, replaceAllowed} or {error}
#define MAGIC_TEMPLATE_IMPORT            0x00170002  // client -> server, the owner: a Plan
#define MAGIC_TEMPLATE_IMPORT_RESPONSE   0x10170002  // server -> client, {status, roles, categories, channels: {ref: id}, replaced} or {error, name?, retryAfterSeconds?}

// --- Reflexes (0x18) ---------------------------------------------------------
// Things the server does on its own when something happens (model/Reflex.h).
// Everything here needs Manage Reflexes. A reflex acts with the permissions of
// whoever saved it last; saving checks the saver may do every step, and every
// run checks again. A summary is a reflex without its message texts:
//   {id, name, persona, picture, enabled, trigger: {kind, role?, cooldown?},
//    steps: [{kind, channel?, role?, seconds?}], saver, updatedAt,
//    pausedUntil?, pause?: {reason, args}, lastRun?, runs7d}
// pausedUntil is ms since the epoch, 0 for "until saved again"; a pause is
// absent while it runs normally. A reason is RATE (ran too often), FAILING
// (three failed runs in a row), SAVER_LEFT, SAVER_BANNED or SAVER_LOST (args:
// {permission} or {role}, what the saver can no longer do).
#define MAGIC_REFLEX_LIST                0x00180001  // client -> server, {}
#define MAGIC_REFLEX_LIST_RESPONSE       0x10180001  // server -> client, {status, reflexes: [summary], pausedAll, limit} or {error}
#define MAGIC_REFLEX_GET                 0x00180002  // client -> server, {id}
#define MAGIC_REFLEX_GET_RESPONSE        0x10180002  // server -> client, {status, id, definition, summary} or {id, error}
#define MAGIC_REFLEX_SAVE                0x00180003  // client -> server, {id?, definition, enabled, picture?, confirmEveryone?, ref?}: no id makes one;
                                                     //   picture is a PNG as base64, "" for the standard one, absent to keep it;
                                                     //   ref, the client's own name for the request, comes back in the answer
#define MAGIC_REFLEX_SAVE_RESPONSE       0x10180003  // server -> client, {status, id, ref?} or {error, where?, permission?, role?, channel?, ref?}
#define MAGIC_REFLEX_DELETE              0x00180004  // client -> server, {id}
#define MAGIC_REFLEX_DELETE_RESPONSE     0x10180004  // server -> client, {status, id} or {id, error}
#define MAGIC_REFLEX_ENABLE              0x00180005  // client -> server, {id, enabled, confirmEveryone?}: switching one on also lifts its pause,
                                                     //   and is checked as a save is (NEEDS_CONFIRM)
#define MAGIC_REFLEX_ENABLE_RESPONSE     0x10180005  // server -> client, {status, id, enabled} or {id, error, where?, ...}
#define MAGIC_REFLEX_PAUSE_ALL           0x00180006  // client -> server, {paused}
#define MAGIC_REFLEX_PAUSE_ALL_RESPONSE  0x10180006  // server -> client, {status, paused} or {error}
#define MAGIC_REFLEX_CHANGED             0x20180001  // server -> everyone online with Manage Reflexes, {reflexes: [summary], pausedAll, limit}
#define MAGIC_REFLEX_NOTICE              0x20180002  // server -> everyone online with Manage Reflexes, {id, name, reason, args}: one paused itself
// Using them, for anyone: commands and actions are offered only to those who
// may use them, and every use is checked again. Option values are checked
// against the option's rules each time: {name: value}, value a string (text,
// choice, an id for member/role/channel), a number, or a bool (yes/no).
#define MAGIC_REFLEX_COMMANDS            0x00180007  // client -> server, {channelId}
#define MAGIC_REFLEX_COMMANDS_RESPONSE   0x10180007  // server -> client, {status, channelId, commands: [{name, description, options}]} or {channelId, error}
#define MAGIC_REFLEX_COMMAND             0x00180008  // client -> server, {channelId, name, options: {}}
#define MAGIC_REFLEX_COMMAND_RESPONSE    0x10180008  // server -> client, {status, name} or {name, error, option?, retryAfter?}
#define MAGIC_REFLEX_ACTIONS             0x00180009  // client -> server, {}
#define MAGIC_REFLEX_ACTIONS_RESPONSE    0x10180009  // server -> client, {status, messages: [{id, label}], members: [{id, label}]} or {error}; also sent to everyone online when reflexes change
#define MAGIC_REFLEX_ACTION              0x0018000A  // client -> server, {id, messageId} or {id, userId}
#define MAGIC_REFLEX_ACTION_RESPONSE     0x1018000A  // server -> client, {status, id} or {id, error, retryAfter?}
#define MAGIC_REFLEX_EPHEMERAL           0x20180003  // server -> the one who used it, {channelId, reflex: {id, name, picture}, text, at, invocation?}:
                                                     //   an answer only they see; never kept

// Phase 11d: test runs and history, schedules, versions, saved values. Managers only (Manage Reflexes).
#define MAGIC_REFLEX_TEST                0x0018000B  // client -> server, {definition, pretend: {member?, options?, text?}}: run dry
#define MAGIC_REFLEX_TEST_RESPONSE       0x1018000B  // server -> client, {status, results: [{where, step?, what, args, text?}]} or {error, where?, ...}
#define MAGIC_REFLEX_HISTORY             0x0018000C  // client -> server, {id}; no id for the last runs of every reflex
#define MAGIC_REFLEX_HISTORY_RESPONSE    0x1018000C  // server -> client, {status, id, runs: [{id, reflex, at, trigger, member, actor, state, step?, reason?, args?, due?}]} or {id, error}
#define MAGIC_REFLEX_STOP_RUN            0x0018000D  // client -> server, {id, runId}: a waiting run stops
#define MAGIC_REFLEX_STOP_RUN_RESPONSE   0x1018000D  // server -> client, {status, id, runId} or {error}
#define MAGIC_REFLEX_RUN_AGAIN           0x0018000E  // client -> server, {id, runId}: what set it off, once more
#define MAGIC_REFLEX_RUN_AGAIN_RESPONSE  0x1018000E  // server -> client, {status, id} or {error}
#define MAGIC_REFLEX_RUN_NOW             0x0018000F  // client -> server, {id}: a schedule, now
#define MAGIC_REFLEX_RUN_NOW_RESPONSE    0x1018000F  // server -> client, {status, id} or {error}
#define MAGIC_REFLEX_VERSIONS            0x00180010  // client -> server, {id}
#define MAGIC_REFLEX_VERSIONS_RESPONSE   0x10180010  // server -> client, {status, id, versions: [{n, at, saver, enabled, changes}]} or {error}
#define MAGIC_REFLEX_VERSION             0x00180011  // client -> server, {id, n}
#define MAGIC_REFLEX_VERSION_RESPONSE    0x10180011  // server -> client, {status, id, n, definition, enabled} or {error}
#define MAGIC_REFLEX_RESTORE             0x00180012  // client -> server, {id, n, confirmEveryone?}: saved again as a new version
#define MAGIC_REFLEX_RESTORE_RESPONSE    0x10180012  // server -> client, {status, id} or {error, where?, ...}
#define MAGIC_REFLEX_VALUES              0x00180013  // client -> server, {}
#define MAGIC_REFLEX_VALUES_RESPONSE     0x10180013  // server -> client, {status, values: [{id, key, kind, scope, min, max, start, count, usedBy}], limit} or {error}
#define MAGIC_REFLEX_VALUE_ENTRIES       0x00180014  // client -> server, {id}
#define MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE 0x10180014  // server -> client, {status, id, entries: [{user, number?, lines?, changedMs, by}]} or {error}
#define MAGIC_REFLEX_VALUE_SAVE          0x00180015  // client -> server, {id?, key, kind, scope, min?, max?, start?, ref?}
#define MAGIC_REFLEX_VALUE_SAVE_RESPONSE 0x10180015  // server -> client, {status, id, ref?} or {error, usedBy?, ref?}
#define MAGIC_REFLEX_VALUE_DELETE        0x00180016  // client -> server, {id}
#define MAGIC_REFLEX_VALUE_DELETE_RESPONSE 0x10180016  // server -> client, {status, id} or {error, usedBy?}
#define MAGIC_REFLEX_VALUE_SET           0x00180017  // client -> server, {id, user, number? | removeLine? | reset?}: by hand, audited
#define MAGIC_REFLEX_VALUE_SET_RESPONSE  0x10180017  // server -> client, {status, id, user} or {error}
// Protocol 13: buttons under reflex posts, forms a reflex asks with.
// Protocol 14: saves name themselves (ref), switching a reflex on asks what saving it does (confirmEveryone).
#define MAGIC_REFLEX_BUTTON              0x00180018  // client -> server, {messageId, button}: a press, checked against who may press
#define MAGIC_REFLEX_BUTTON_RESPONSE     0x10180018  // server -> client, {status, messageId} or {error, retryAfterSeconds?}
#define MAGIC_REFLEX_FORM_ANSWER         0x00180019  // client -> server, {runId, answers: [{q, text|picks|number|date|scale}]}
#define MAGIC_REFLEX_FORM_ANSWER_RESPONSE 0x10180019 // server -> client, {status, runId} or {error}
#define MAGIC_REFLEX_FORM_CANCEL         0x0018001A  // client -> server, {runId}: closed unanswered
#define MAGIC_REFLEX_FORM_CANCEL_RESPONSE 0x1018001A // server -> client, {status, runId} or {error}
#define MAGIC_REFLEX_FORM                0x20180004  // server -> whom it asks, {runId, reflex: {id, name, picture}, form, until}
#define MAGIC_REFLEX_POST_UPDATE         0x20180005  // server -> the channel's viewers, {channelId, messageId, card: {decided?}}
// Protocol 15: a dropdown of roles under a reflex post (card.menu {placeholder, multiple, roles, who}).
#define MAGIC_REFLEX_PICK                0x0018001B  // client -> server, {messageId, roles: [ids]}: what they want of its roles now
#define MAGIC_REFLEX_PICK_RESPONSE       0x1018001B  // server -> client, {status, messageId} or {error, messageId, retryAfterSeconds?}
// Protocol 30: a calendar's events to pick from. "A calendar event is about to start" may name events (trigger.events,
// up to 25 ids, empty for every event of the calendars it watches). EVENTS lists the events of a calendar that are
// not over (a repeating one until its end), the earliest first, at most 200; with ids it names those instead, the
// ones gone or from another calendar in missing. Titles are sealed with the calendar's key. Needs Manage Reflexes
// and View Channel of the calendar. Errors: FORBIDDEN, CHANNEL_NOT_FOUND, INVALID_FORMAT, RATE_LIMITED.
#define MAGIC_REFLEX_EVENTS              0x0018001C  // client -> server, {channelId, ids?: [eventId]}
#define MAGIC_REFLEX_EVENTS_RESPONSE     0x1018001C  // server -> client, {status, channelId, events: [{id, title, start, end, allDay, repeat, until, zone}], more?, missing?: [eventId]} or {channelId, error}
// Protocol 31: channels reflexes make. Two steps, create_channel and delete_channel; a post or a lock may name the channel
// the run is in ("here") or the one it made ("new") with "into". A channel a reflex made is private to those it was made for,
// carries the reflex's id in the channel tree for those who manage channels ("reflex"), and has its permissions set by the
// reflex until it is taken over: permission edits on it are refused with REFLEX_CHANNEL. TAKEOVER hands it to the
// administrators for good (Manage Channels, and the channel seen): no reflex may then delete or lock it. Errors: FORBIDDEN,
// NOT_FOUND (also for a channel not seen), INVALID_FORMAT, RATE_LIMITED. The server settings reflexChannels (0 or 1, off),
// reflexChannelsServer (200), reflexChannelsPerReflex (50) and reflexChannelWait (30 s) may be changed by the owner alone.
// A private reply of a refused run carries notice (CHANNELS_OFF, ALREADY_OPEN, TOO_FAST, CHANNEL_LIMIT, NO_CHAIN) and, for
// ALREADY_OPEN, the open channel's id in channel.
#define MAGIC_REFLEX_CHANNEL_TAKEOVER    0x0018001D  // client -> server, {channelId}
#define MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE 0x1018001D // server -> client, {status, channelId} or {channelId, error}
// Protocol 16: a menu action's icon (trigger.icon, a name from a fixed list; ACTIONS items carry it).

// --- Media (0x14) ------------------------------------------------------------
// A media channel's pictures, videos, sounds and links (model/Media.h). An item is
// MAGIC_CHAT_SEND with kind "media" at the top of a media channel, with Create
// Posts: {content, channelId, kind, media: picture|video|audio|link, attachments}.
// Its content is sealed; what it is, the message's target, is not. New,
// edited, deleted and reacted-to items reach those who see the channel as any
// message does; an item's comments are a thread started from it.
#define MAGIC_MEDIA_LIST                 0x00140001  // client -> server, View Channel: {channelId, filter: all|picture|video|audio|link, before?, ref?}
#define MAGIC_MEDIA_LIST_RESPONSE        0x10140001  // server -> client, {status, channelId, filter, before, items: [message], more, ref?} or {channelId, error, ref?}
// Protocol 34: sounds (media: audio, the file and an optional cover) and albums. An album's
// name is sealed under the channel's key; what it holds, by item id and kind, is not. Making
// one needs Create media; changing or deleting it, being its maker or Manage media (audited
// when not its maker). 100 albums a channel, 200 items each; a deleted item leaves them all.
#define MAGIC_MEDIA_ALBUMS               0x00140002  // client -> server, View Channel: {channelId}
#define MAGIC_MEDIA_ALBUMS_RESPONSE      0x10140002  // server -> client, {status, channelId, albums: [{id, name, makerId, coverId, count, counts: {picture, video, audio, link}}], mayCreate} or {channelId, error}
#define MAGIC_MEDIA_ALBUM                0x00140003  // client -> server, View Channel: {albumId}
#define MAGIC_MEDIA_ALBUM_RESPONSE       0x10140003  // server -> client, {status, album: {id, channelId, name, makerId, coverId, items: [id]}, items: [message], mayEdit} or {albumId, error}
#define MAGIC_MEDIA_ALBUM_EDIT           0x00140004  // client -> server, {op: create, channelId, name, itemIds? (sounds only)} | {op: rename, albumId, name} | {op: cover, albumId, itemId ("0" none) | attachmentId, picture}
                                                     //   | {op: add, albumId, itemIds (sounds only)} | {op: remove, albumId, itemId} | {op: move, albumId, itemId, to} | {op: delete, albumId}
#define MAGIC_MEDIA_ALBUM_EDIT_RESPONSE  0x10140004  // server -> client, {status, op, albumId} or {op, albumId?, error}
#define MAGIC_MEDIA_ALBUM_UPDATE         0x10140005  // server -> client, to those who see the channel: {channelId, albumId, gone?}: ask again

// --- Watch together (0x1B) -----------------------------------------------------
// Protocol 35: a video from a media channel, played in step in a streaming channel's call.
// The server keeps {item, position, playing, host} and relays changes; every viewer downloads
// and decrypts its own copy, so no video goes through it. Starting one needs Share screen in
// the streaming channel and View there and in the media channel; only those in the call take
// part. One session a channel; it ends when its host stops it, leaves the call, or the item
// is deleted. Positions are the server's, with its time, so clients correct their drift.
#define MAGIC_WATCH_START                0x001B0001  // client -> server, in the call: {channelId, sourceChannelId, itemId, durationMs}: the host picks, or picks another
#define MAGIC_WATCH_START_RESPONSE       0x101B0001  // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_WATCH_CONTROL              0x001B0002  // client -> server, {channelId, action: play|pause|seek, positionMs?}: the host; play and pause by anyone while everyonePause
#define MAGIC_WATCH_CONTROL_RESPONSE     0x101B0002  // server -> client, {status, channelId, action} or {channelId, action, error}
#define MAGIC_WATCH_SETTINGS             0x001B0003  // client -> server, {channelId, everyonePause}: the host
#define MAGIC_WATCH_SETTINGS_RESPONSE    0x101B0003  // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_WATCH_STATUS               0x001B0004  // client -> server, {channelId, load: loading|ready|failed, percent}: how far one's own copy is
#define MAGIC_WATCH_STATUS_RESPONSE      0x101B0004  // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_WATCH_STOP                 0x001B0005  // client -> server, {channelId}: the host, or a moderator (Mute members there; audited)
#define MAGIC_WATCH_STOP_RESPONSE        0x101B0005  // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_WATCH_GET                  0x001B0006  // client -> server, {channelId}: the session there, as MAGIC_WATCH_STATE has it
#define MAGIC_WATCH_GET_RESPONSE         0x101B0006  // server -> client, {status, ...state} or {channelId, error}
#define MAGIC_WATCH_STATE                0x201B0001  // server -> the call's members, {channelId, active, itemId, sourceChannelId, hostId, positionMs, atMs, serverNowMs,
                                                     //   playing, everyonePause, durationMs, viewers: {userId: {load, percent}}, mayView, item?: message}; the item only to those who see its channel
                                                     //   protocol 47: itemId and sourceChannelId only with mayView; a change of viewers' loading alone is
                                                     //   {channelId, viewers, viewersOnly: true}

// --- Plexus (0x1C), protocol 59 -------------------------------------------------
// Server Settings › Plexus (Administrator or owner). Addresses are host[:port], resolved like the client's
// connect-by-name (_synapsys._tcp); fingerprints are the server identity fingerprint (identityFingerprint()).
#define MAGIC_PLEXUS_LINKS_FETCH          0x001C0001  // client -> server, {}
#define MAGIC_PLEXUS_LINKS_FETCH_RESPONSE 0x101C0001  // server -> client, {status, ownFingerprint, max, links:[{alias, address, fingerprint, state, since,
                                                      //   lastError, features:[], queued, oldestQueuedMs, paused, autoPaused, pendingFingerprint}],
                                                      //   blockedServers:[{fingerprint, alias, since}]} or {error}
#define MAGIC_PLEXUS_LINK_ADD             0x001C0002  // client -> server, {alias, address, fingerprint}
#define MAGIC_PLEXUS_LINK_ADD_RESPONSE    0x101C0002  // server -> client, {status, alias} or {alias, error}
#define MAGIC_PLEXUS_LINK_REMOVE          0x001C0003  // client -> server, {alias}
#define MAGIC_PLEXUS_LINK_REMOVE_RESPONSE 0x101C0003  // server -> client, {status, alias} or {alias, error}
#define MAGIC_PLEXUS_LINK_PAUSE           0x001C0004  // client -> server, {alias, paused}
#define MAGIC_PLEXUS_LINK_PAUSE_RESPONSE  0x101C0004  // server -> client, {status, alias, paused} or {alias, error}
#define MAGIC_PLEXUS_LINK_APPROVE         0x001C0005  // client -> server, {alias, fingerprint}: the pending key, as compared with its operator, to take it;
                                                      //   the pinned key to keep it and drop the pending one
#define MAGIC_PLEXUS_LINK_APPROVE_RESPONSE 0x101C0005 // server -> client, {status, alias} or {alias, error}
#define MAGIC_PLEXUS_SERVER_BLOCK         0x001C0006  // client -> server, {fingerprint, blocked}: cuts and refuses a server, linked or not
#define MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE 0x101C0006 // server -> client, {status, fingerprint, blocked} or {fingerprint, error}
#define MAGIC_PLEXUS_USER_BLOCK           0x001C0007  // client -> server, {fingerprint|alias (one), name|userId (one), blocked}: an operator blocks one remote person
#define MAGIC_PLEXUS_USER_BLOCK_RESPONSE  0x101C0007  // server -> client, {status, blocked, fingerprint, userId} or {error, blocked} (INVALID_FORMAT, NOT_FOUND,
                                                      //   NAME_UNKNOWN, NAME_AMBIGUOUS, TOO_MANY, NO_PERMISSION, RATE_LIMITED, NOT_CONNECTED, SERVER_ERROR);
                                                      //   success → LINKS_CHANGED. On the console a person is a name or #userId.
#define MAGIC_PLEXUS_LINKS_CHANGED        0x201C0001  // server -> those allowed to see the page, {}: fetch again
// protocol 61: LINKS_FETCH_RESPONSE also carries blockedUsers:[{fingerprint, alias, userId, name, since}].

// Cross-server DMs (protocol 60, 17g-2). A remote person is (their server's identity key, their userId) as 17f binds it
// into the DM associated data; on the wire the server is named by its 64-hex fingerprint. The existing 0xEE frames take
// an optional `toServer` (client -> home server), `fromServer` (home server -> client) or `server` (fetches): a frame
// without one is local and keeps its pre-60 shape; a frame with one is remote and is never read as local. The home server
// adds `alias` (its operator's name for that server) on frames to the client, for display only. Remote sends and edits
// carry a required `sendId` (16 random bytes, base64) that the status below names; DM_REQUEST to a remote person carries
// `first` (the first message, one ciphertext per device, as DM_MESSAGE_SEND has them); remote DM_REQUEST and DM_ACCEPT
// reach the client with `fromName` (the sender's username on its server, as its home server vouches). Errors on remote frames:
// NOT_LINKED, NOT_SUPPORTED (the peer has no dm/v1), PEER_UNREACHABLE, NOT_FOUND, PEER_LOG_FORKED, NO_DM_SESSION,
// RATE_LIMITED. NOT_FOUND is the same for a name that does not exist and one that takes no requests from other servers.
#define MAGIC_PLEXUS_PEERS_FETCH          0x001C0020  // client -> server, {}
#define MAGIC_PLEXUS_PEERS_FETCH_RESPONSE 0x101C0020  // server -> client, {status, servers:[{alias, fingerprint, serverKey, up, dm, logForked}]}
#define MAGIC_PLEXUS_PEERS_CHANGED        0x201C0020  // server -> every member online, {}: fetch again
#define MAGIC_PLEXUS_DM_LOOKUP            0x001C0021  // client -> server, {server, name, knownSize}: a person by name on a linked server
#define MAGIC_PLEXUS_DM_LOOKUP_RESPONSE   0x101C0021  // server -> client, {server, alias, name, status: found|notFound|notLinked|unreachable|notSupported|
                                                      //   rateLimited|logForked, ...found: PREKEY_BUNDLE_RESPONSE's fields (userId, keys, list, devices,
                                                      //   log proofs; no one-time prekeys for strangers), witness:{sth} (the peer's head as the home server
                                                      //   holds it), consistency:{from, to, proof} (from knownSize), witnessConsistency:{proof}}
#define MAGIC_PLEXUS_DM_STATUS            0x201C0022  // server -> client, {toServer, toUserId, sendId, state: delivered|expired|refused, error?}; kept in the
                                                      //   sender's control mailbox until acked, like other controls
#define MAGIC_PLEXUS_REQUESTS_SET         0x001C0023  // client -> server, {mode: linked|off}: User Settings › Privacy › Requests from other servers
#define MAGIC_PLEXUS_REQUESTS_SET_RESPONSE 0x101C0023 // server -> client, {status, mode} or {error}; the login profile carries plexusRequests

// Protocol 61 (17g-3, link feature "dm/v2"): files, profiles, blocks and forgetting across links.
// - Files: ATTACH_BEGIN takes `toServer` (+ toUserId) for a remote person; remote DM_MESSAGE_SEND / EDIT take
//   `files:[attachmentId]` (at most 10, finished uploads of the sender for that pair). The home server pushes each file
//   before the message over the link; the person's server parks it under the id
//   hex(BLAKE2b-128("SynapSYS/plexus/file/v1" || senderServerFingerprint (32 raw bytes) || fileId (16 raw bytes)))
//   and the recipient's client rewrites the ids in the decrypted markup to that id before history (test vector:
//   fingerprint 00 01 .. 1f, fileId f0 .. ff -> fcf4e679abb16afc03d0ac570f003cf8). The remote limit is
//   min(own MAX_ATTACHMENT_MB, the peer's, PLEXUS_QUEUE_MAX_MB / 4): PEERS servers carry `maxFileMb` (0 = no files).
// - Blocks: BLOCK_SET / BLOCK_SET_RESPONSE / BLOCKS_CHANGED and the login `blocks` list take `server` (+ userId) for a
//   remote person; PEERS servers carry `iconHash` (the server's icon, fetched like avatars) and `name`.
//   BLOCK_SET_RESPONSE remote: {status, server, alias, userId} or {error, server, userId} (INVALID_FORMAT, RATE_LIMITED +
//   retryAfterSeconds, NOT_LINKED, BLOCK_LIMIT, SERVER_ERROR); BLOCKS_CHANGED remote: {server, alias, userId, blocked,
//   at}; login `blocks` remote entries {server, alias, userId, at} follow the local ones. AVATAR_REQUEST also answers
//   remote profile avatars (only to members who began or accepted that conversation) and linked servers' icon hashes.
// - Errors: ATTACH_BEGIN with toServer: NOT_LINKED, NOT_SUPPORTED, NO_DM_SESSION, BLOCKED_BY_YOU, ATTACHMENT_TOO_LARGE,
//   DEVICE_NOT_LINKED, INVALID_USER_ID; remote sends with `files`: ATTACHMENT_INVALID, NOT_SUPPORTED, PEER_UNREACHABLE (file
//   budget), SERVER_BUSY; STATUS refused adds FILE_MISSING, FILE_TOO_LARGE, MAILBOX_FULL.
// - Remote DM_SESSION_END deliveries may carry `forgotten: true` (the person's account is gone there) or `by: "server"`
//   (this server's operator blocked them); those two carry no fromDeviceId.
#define MAGIC_PLEXUS_PROFILES_FETCH       0x001C0024  // client -> server, {server, userIds:[≤100]}: cached profiles of remote people one has a conversation with
#define MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE 0x101C0024 // server -> client, {status, server, alias, profiles:[{userId, username, displayName, avatarHash}]}
                                                      //   or {server, error: INVALID_FORMAT|NOT_LINKED}
#define MAGIC_PLEXUS_PROFILE_CHANGED      0x201C0024  // server -> members with a conversation, {server, alias, userId, username, displayName, avatarHash}

// Protocol 62 (17g-3b): a canceled request. The sender ends it with DM_SESSION_END (local) or the remote END; the asked
// person's devices drop it without a word. An accept that finds no request left (canceled, or the requester gone) is
// answered MAGIC_ERROR {error:"NO_REQUEST", toUserId}, with toServer for a remote pair; the device drops the request
// quietly. An accept for a pair already accepted (by another device of the same person) still gets no answer.

// Protocol 63 (17g-4, link feature "call/v1"): DM calls across links. A call lives on ONE server's LiveKit: the caller's
// when it has voice and the peer's server announces a relay, else the peer's when it hosts and the caller's has a relay;
// the ring (inside the conversation) carries host: caller|callee. The member whose server does not host never reaches the
// host: signalling goes client -> home server -> link (PLEXUS_LINK_LIVE) -> host's LiveKit, media only through the home
// server's TURN relay (coturn), which forwards only to linked servers' media addresses. The call key stays in the ring.
// CALL_DM_TICKET for a remote peer: {peerId, toServer, callId (32 hex), host: here|there}.
//   here  (this server hosts): {status, toServer, peerId, callId, url, token, expiresAt, tlsPins?}; room x<linkId>_<member>_<remote>.
//   there (the peer's hosts):  {status, toServer, peerId, callId, tunnel:true, relay:{urls:[turn:...], username, credential},
//                               expiresAt}; the client gives LiveKit ws://127.0.0.1 through PLEXUS_CALL_TUNNEL, a placeholder
//                               token, single_peer_connection off, RELAY only with exactly these ICE servers. The host mints
//                               the real token per tunnel connection (60 s); the tunnel carries LiveKit's own refreshed
//                               tokens back unread, so the host removes any r... participant in an x... room that has no
//                               live call on every sweep (a token taken out of the tunnel buys at most one sweep).
//   TURN REST credentials: username "<expiry>:<callId>", credential base64(HMAC-SHA1(TURN_SECRET, username)), 8 h.
//   Test vector: secret "synapsys-17g4-test-secret", username "2524608000:0123456789abcdef0123456789abcdef" ->
//   "pO89MyA1AN1H4FTILHyMfBsi8Yc=".
//   A remote participant's identity at the host is r<serverTag hex32>-<userId>.<slot hex32> (the DM store key plus a per-call
//   slot); the host's member keeps u<id>.<deviceId>.
//   Errors besides protocol 29's: NOT_LINKED, NOT_SUPPORTED (no call/v1, or the needed host/relay is missing),
//   PEER_UNREACHABLE (link down), CALL_UNAVAILABLE (no accepted conversation, a block either way, or the host refuses: one
//   answer for all), RELAY_UNAVAILABLE, CALLS_FULL, RATE_LIMITED.
// PEERS_FETCH servers gain calls:{host, relay} (what that server offers to this one); the login profile carries this
// server's own calls:{host, relay}.
#define MAGIC_PLEXUS_CALL_TUNNEL          0x001C0025  // either way, {callId, conn: 1-4, op: open|data|close, data?: base64 ≤48 KiB}: one LiveKit
                                                      //   signal connection of a call hosted elsewhere; open carries the request head
                                                      //   (only GET /rtc and /rtc/validate; /rtc/v1 is refused; os, os_version,
                                                      //   device_model, sdk details are dropped by the client and again by the host)
#define MAGIC_PLEXUS_CALL_ENDED           0x201C0025  // server -> client, {server, callId, reason: link|host|blocked|time|relay}: the
                                                      //   call hosted elsewhere is gone; its tunnel connections are closed

// Server to server, on a link only (never from a client). The dialing server is the SecureLayer client and pins the
// other's identity key by its fingerprint. The dialer signs first, so an answerer reveals nothing to a server that
// cannot prove a pinned key: its HELLO signature is plexusLinkMessage(dialerKey, answererKey, dialerNonce, binding).
// The answerer signs over the dialer's nonce, the dialer then over the answerer's.
#define MAGIC_PLEXUS_LINK_HELLO           0x001C0010  // dialer -> answerer, {serverKey, nonce, epoch, signature, linkVersions:[min, max], features:[], maxAttachmentMb,
                                                      //   limits:{itemsPerSecond, mbPerMinute}}: what this side takes in; each paces to the lower of both
#define MAGIC_PLEXUS_LINK_HELLO_RESPONSE  0x101C0010  // answerer -> dialer, {serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits}; an
                                                      //   unpinned, blocked or paused dialer, or a bad signature, gets no answer: the connection closes as
                                                      //   for a malformed frame. epoch (16 bytes) changes when a side removes and adds the link again.
#define MAGIC_PLEXUS_LINK_CONFIRM         0x001C0011  // dialer -> answerer, {signature}: the link is up
#define MAGIC_PLEXUS_LINK_FRAME           0x001C0012  // either way, {seq, kind, body, jump?}: one queued item; kinds per feature; jump: the first on a
                                                      //   connection or after expired ones, taken past the gap
#define MAGIC_PLEXUS_LINK_ACK             0x101C0012  // either way, {upTo}: every seq up to it is taken and may leave the sender's queue
#define MAGIC_PLEXUS_LINK_PING            0x001C0013  // either way, {nonce}
#define MAGIC_PLEXUS_LINK_PONG            0x101C0013  // either way, {nonce}
#define MAGIC_PLEXUS_LINK_LIVE            0x001C0014  // either way, only to a peer announcing call/v1: {callId, op, ...}, never queued, dropped with
                                                      //   the connection, before queued frames on the wire. ops: ticket {fromUserId, toUserId, slot} ->
                                                      //   ticketAnswer {ok} or {error: CALL_UNAVAILABLE|CALLS_FULL|RATE_LIMITED}; open {conn, head};
                                                      //   data {conn, data}; close {conn}; end {reason}. While a call is live the link pings
                                                      //   every 5 s and is dead after 15 s. Queued kind call/media/v1 {host, relay, ips:[public
                                                      //   unicast, ≤4 v4 + ≤4 v6]}: sent at link up and on change; the relay allows exactly these.

// --- Plexus Hub (0x1D), protocol 64 (17g-5, link feature "hub/v1") -----------------------------------------------
// One shared space of channels that members of linked servers use together, each from their home server. The server that
// creates a hub (the host) holds its only copy: it orders posts, checks rights and keeps history, sealed like any channel.
// Taking-part servers keep no content on disk: only which hubs they take part in and which of their own members joined.
// A client only ever talks to its home server; for a hub hosted elsewhere the home server forwards over the link.
// Names: hub and channel ids are 32 lower-case hex digits, chosen by the host; postId and opId are 32 hex digits chosen by
// the author's client. A hub is named by (hostFp, hub): hostFp is the host's identity key fingerprint (64 hex), the empty
// string for "this server" (only in hostFp). A member is (fp, userId): fp = their home server's fingerprint, always 64 hex
// (the host's own fingerprint for its own members).
// Member cards: the home server signs hubMemberMessage() with its identity key when a member joins, so other clients can
// check the author key of every post against the author's server key (own server: known; linked servers: PEERS serverKey;
// any other server in the hub: the key the host reports for it, servers[].viaHost = true).
// Posts: the author's client signs hubPostMessage() with the account's identity signing key for post, edit, delete, react
// and unreact. The host checks every signature and stores it; every viewer's client checks posts, edits and deletes again
// and shows a failing one as one quiet row. Reaction counts are the host's (checked there, not shown signed).
// Post object: {seq, postId, author:{fp, userId}, time, stored, text, sig, edit?:{time, text, sig}, del?:{time, sig},
//   reactions:[{emoji, count, mine}]} (mine: for the member who asked, also in history pages fetched over a link); a deleted
//   post keeps seq, postId, author and del, nothing else.
// Card object: {fp, userId, username, displayName, avatarHash, signPub (base64), issuedAt, cardSig (base64)}; cardSig covers
// username, displayName and avatarHash, so a client shows only what the card signs.
// Channel object: {id, name, type: text|announcement, position, last (newest seq, 0 for none)}; announcement channels take
// posts only from hub admins (17g-5: the hub's creator; hub roles come in 17g-6).
// Errors: INVALID_FORMAT, NOT_FOUND (no such hub, or not visible to this member), NOT_MEMBER, NOT_ALLOWED, CLOSED,
// HUB_FULL (MAX_HUB_MEMBERS), HUBS_FULL (MAX_HUBS_PER_SERVER), SERVERS_FULL (MAX_HUB_SERVERS), NOT_LINKED, NOT_SUPPORTED
// (no hub/v1 on that link), HOST_OFFLINE (a live fetch while the link is down, or no answer in 10 s), BAD_SIGNATURE,
// TOO_LONG, RATE_LIMITED, JOINS_STOPPED (the member's own server stopped its members joining that hub), PEER_UNREACHABLE
// (the link's queue to the host is full).
#define MAGIC_HUB_LIST                    0x001D0001  // client -> server, {}: hubs this server takes part in or hosts, as this member sees them
#define MAGIC_HUB_LIST_RESPONSE           0x101D0001  // server -> client, {status, hubs:[{hub, hostFp, hostAlias, name, description, servers,
                                                      //   members, channelCount, joined, joining, mayJoin, up, since, channels:[channel]
                                                      //   (joined only)}]}
#define MAGIC_HUB_CHANGED                 0x201D0001  // server -> members online, {}: the list, a joined hub's channels or a host's state changed
#define MAGIC_HUB_JOIN                    0x001D0002  // client -> server, {hostFp, hub}: queued to the host; HUB_CHANGED when it answers
#define MAGIC_HUB_JOIN_RESPONSE           0x101D0002  // server -> client, {status: joined|queued, hostFp, hub} or {hostFp, hub, error}; also
                                                      //   pushed later with {hostFp, hub, error} when the host refuses a queued join
#define MAGIC_HUB_LEAVE                   0x001D0003  // client -> server, {hostFp, hub}
#define MAGIC_HUB_LEAVE_RESPONSE          0x101D0003  // server -> client, {status, hostFp, hub} or {hostFp, hub, error}
#define MAGIC_HUB_HISTORY                 0x001D0004  // client -> server, {hostFp, hub, channel, before?: seq, limit ≤50}: newest first
#define MAGIC_HUB_HISTORY_RESPONSE        0x101D0004  // server -> client, {status, hostFp, hub, channel, posts:[post], cards:[card] (one per signing
                                                      //   key of a post, edit or delete on the page: a member may appear more than once), more} or {.., error}; a page may hold fewer than limit with more
                                                      //   true (link frames are capped at 96 KiB)
#define MAGIC_HUB_MEMBERS                 0x001D0005  // client -> server, {hostFp, hub, offset, limit ≤200}; a page may come back shorter:
                                                      //   continue from offset + members.size() until total
#define MAGIC_HUB_MEMBERS_RESPONSE        0x101D0005  // server -> client, {status, hostFp, hub, total, admins:[{fp, userId}],
                                                      //   servers:[{fp, alias, serverKey, name, iconHash, members, host, viaHost}], members:[card]}
#define MAGIC_HUB_OP                      0x001D0006  // client -> server, {hostFp, hub, opId, op: post|edit|delete|react|unreact, channel, postId,
                                                      //   time, text? (post, edit; ≤4000 chars), emoji? (react, unreact), sig}
#define MAGIC_HUB_OP_RESPONSE             0x101D0006  // server -> client, {status: stored|queued, hostFp, hub, opId, seq?} or {hostFp, hub, opId, error}
#define MAGIC_HUB_OP_STATE                0x201D0006  // server -> the author's devices, {hostFp, hub, opId, state: stored|refused|expired, seq?, error?}
#define MAGIC_HUB_UNSEND                  0x001D0007  // client -> server, {hostFp, hub, opId}: drops an op still waiting in the link queue
#define MAGIC_HUB_UNSEND_RESPONSE         0x101D0007  // server -> client, {status, hostFp, hub, opId} or {.., error: NOT_FOUND (already sent)}
#define MAGIC_HUB_EVENT                   0x201D0007  // server -> joined members online, {hostFp, hub, channel, kind: post|edit|delete|react, post,
                                                      //   cards:[card] (the post's signing keys), card (this act's key), react: actor:{fp, userId}, emoji, on}; reactions[].mine is exact only for
                                                      //   the host's own members (remote: false, set it from actor)
#define MAGIC_HUB_AVATAR                  0x001D0008  // client -> server, {hostFp, hub, fp, userId, hash}: a member's picture, from the host
#define MAGIC_HUB_AVATAR_RESPONSE         0x101D0008  // server -> client, {status, hostFp, hub, fp, userId, hash, data (base64)} or {.., error}
// Server Settings › Plexus › Hubs (Administrator or owner of this server). A taking-part operator answers invites, leaves,
// stops its members joining; the host operator creates, invites, removes servers, closes, and keeps the channels.
#define MAGIC_HUB_ADMIN_FETCH             0x001D0020  // client -> server, {}
#define MAGIC_HUB_ADMIN_FETCH_RESPONSE    0x101D0020  // server -> client, {status, maxHosted, maxMembers, maxServers,
                                                      //   invites:[{hostFp, hostAlias, hub, name, servers, invitedAt}],
                                                      //   taking:[{hostFp, hostAlias, hub, name, servers, localMembers, mayJoin, up}],
                                                      //   hosted:[{hub, name, description, members, channels:[channel],
                                                      //            servers:[{fp, alias, state: host|invited|member, members, since}]}]}
#define MAGIC_HUB_ADMIN_CHANGED           0x201D0020  // server -> those allowed to see the page, {}: fetch again
#define MAGIC_HUB_NEW                     0x001D0021  // client -> server, {name ≤64, description ≤300}: hosted here, with one text channel "lobby"
#define MAGIC_HUB_NEW_RESPONSE            0x101D0021  // server -> client, {status, hub} or {error}
#define MAGIC_HUB_INVITE                  0x001D0022  // client -> server, {hub, alias}: invite a linked server announcing hub/v1
#define MAGIC_HUB_INVITE_RESPONSE         0x101D0022  // server -> client, {status, hub, alias} or {hub, alias, error}
#define MAGIC_HUB_ANSWER                  0x001D0023  // client -> server, {hostFp, hub, accept}
#define MAGIC_HUB_ANSWER_RESPONSE         0x101D0023  // server -> client, {status, hostFp, hub, accept} or {.., error}
#define MAGIC_HUB_WITHDRAW                0x001D0024  // client -> server, {hostFp, hub}: this server leaves the hub; all its members leave
#define MAGIC_HUB_WITHDRAW_RESPONSE       0x101D0024  // server -> client, {status, hostFp, hub} or {.., error}
#define MAGIC_HUB_REMOVE_SERVER           0x001D0025  // client -> server (host), {hub, fp}: removes a taking-part server or withdraws an invite
#define MAGIC_HUB_REMOVE_SERVER_RESPONSE  0x101D0025  // server -> client, {status, hub, fp} or {.., error}
#define MAGIC_HUB_CLOSE                   0x001D0026  // client -> server (host), {hub}: deletes the hub and everything in it, everywhere
#define MAGIC_HUB_CLOSE_RESPONSE          0x101D0026  // server -> client, {status, hub} or {hub, error}
#define MAGIC_HUB_MAY_JOIN                0x001D0027  // client -> server, {hostFp, hub, on}: whether this server's members may join
#define MAGIC_HUB_MAY_JOIN_RESPONSE       0x101D0027  // server -> client, {status, hostFp, hub, on} or {.., error}
#define MAGIC_HUB_CHANNEL                 0x001D0028  // client -> server (host), {hub, op: add|rename|remove|move, channel?, name? (≤32), type?, position?}
#define MAGIC_HUB_CHANNEL_RESPONSE        0x101D0028  // server -> client, {status, hub, channel} or {hub, error}
// Between servers, only on a link whose peer announces hub/v1. Queued kinds (persistent, in order, 7 days):
//   hub/invite {hub, name, description, servers}           host -> server
//   hub/answer {hub, accept}                               server -> host
//   hub/withdraw {hub}                                     server -> host (the server leaves; also on unlink, by both ends)
//   hub/removed {hub, reason: removed|closed}              host -> server
//   hub/info {hub, name, description, servers, members, channels:[channel]}   host -> server, on any change (channelCount
//   = channels.size() for members who have not joined)
//   hub/join {hub, card, avatar? (base64, rebuilt by the host)}               home -> host
//   hub/joined {hub, userId, ok, error?}                   host -> home
//   hub/leave {hub, userId, reason?, removePosts?, removeReactions?}  home -> host (also on account deletion or a ban at home)
//   hub/op {hub, opId, userId, op, channel, postId, time, text?, emoji?, sig, signPub? (base64: the key home checked)}  home -> host
//   hub/opstate {hub, opId, userId, state, seq?, error?}   host -> home
// Live (PLEXUS_LINK_LIVE with "hub" instead of "callId", own budget, never queued):
//   {hub, op: history, req, userId, channel, before?, limit} -> {hub, op: historyAnswer, req, posts, cards, more} or {.., error}
//   {hub, op: members, req, userId, offset, limit}           -> {hub, op: membersAnswer, req, total, admins, servers, members}
//   {hub, op: avatar, req, userId, fp, memberId, hash}       -> {hub, op: avatarAnswer, req, data, part, parts} (in pieces) or {.., error}
//   {hub, op: event, channel, kind, post}                    host -> every member server, for its members online
//
// Protocol 65 (17g-6a): hub roles, moderation, pins, threads.
// Roles live on the host, held by member (fp, userId): owner (the hub's creator, one), admin, moderator; everyone else is a
// member. Ranks owner > admin > moderator > member. Admins and the owner post in announcement channels and keep the channels;
// the owner (and the host's operator through HUB_ADMIN_ROLE) makes and unmakes admins; admins make and unmake moderators and
// ban; moderators remove posts, pin and remove members from the hub. One acts only on members of a lower rank (own posts too).
// A removed member may join again; a banned one gets BANNED until unbanned. Roles from home servers never count in a hub.
// HUB_OP gains ops (all signed with hubPostMessage like the others; payload = the UTF-8 bytes below, hashed as before):
//   reply   {channel, postId (new), thread (root postId), text}  payload = thread (32 hex) followed by text
//   remove  {channel, postId (target)}                          payload empty: a moderator takes another's post down
//   pin | unpin {channel, postId (target)}                      payload empty; main channel posts only, ≤50 pins a channel
//   role    {channel = hub, postId = opId, target:{fp, userId}, role: admin|moderator|member}  payload "<fp>:<userId>:<role>"
//   kick    {channel = hub, postId = opId, target}              payload "<fp>:<userId>"
//   ban     {channel = hub, postId = opId, target, removePosts} payload "<fp>:<userId>:<1|0>"
//   unban   {channel = hub, postId = opId, target}              payload "<fp>:<userId>"
//   channel {channel = hub, postId = opId, sub: add|rename|remove|move, target? (channel id string; not for add), name?,
//           type?, position?}
//           payload "<sub>\n<channel or empty>\n<type or empty>\n<position or empty>\n<name or empty>"
// Replies live in their root's thread with their own seq (1, 2, ...), never in the channel's history and never move the
// channel's last; a reply cannot start a thread; edit, delete, react and remove work on replies as on posts.
// Post object gains: thread? (root postId, on replies), replies?: {count, last (ms)} (on roots), pinned?: true,
//   removed?: {time, by:{fp, userId}, sig?} (text gone as with del; sig only when one moderator removed this one post: a
//   client names the remover only when the sig checks against the remover's card, which the page's cards then carry).
// HUB_HISTORY takes thread? (root postId): that thread's replies, newest first, same paging. HUB_MEMBERS_RESPONSE gains
// roles:[{fp, userId, role}] (owner, admins, moderators; on every page); admins stays (owner and admins).
// HUB_MEMBERS_RESPONSE echoes offset (two readers of one hub on one client tell their pages apart).
// HUB_EVENT kinds gain remove, pin, unpin (post), reply events are kind post with post.thread and root:{postId, replies},
// role {target, role}, out {target, reason: removed|banned}, channels {} (the hub's channels changed: fetch the list).
// Member changes: joined {card, server} (server as in HUB_MEMBERS servers[], viaHost for the receiving server), left
// {target, reason: left|deleted} (a member left on their own or their account went), members {} (many changed at once,
// e.g. a server left or was removed: fetch the list again). out also takes the member out of the list.
// The same act sent again (same opId and sig) changes nothing and is answered stored; the same opId with another sig is
// NOT_ALLOWED. HUB_HISTORY_RESPONSE echoes thread; HUB_EVENT carries actor:{fp, userId} on remove, pin and unpin and
// root:{postId, replies} on delete or remove of a reply; deleted or removed replies keep thread; a root keeps replies once
// it had one (count may drop to 0).
// Errors gain BANNED. NOT_ALLOWED also for a rank too low, a target of equal or higher rank, the 51st pin or role holder.
#define MAGIC_HUB_PINS                    0x001D0009  // client -> server, {hostFp, hub, channel, offset}: the channel's pinned posts, newest pin first
#define MAGIC_HUB_PINS_RESPONSE           0x101D0009  // server -> client, {status, hostFp, hub, channel, posts:[post], cards, more} or {.., error};
                                                      //   continue from offset + posts.size()
#define MAGIC_HUB_THREADS                 0x001D000A  // client -> server, {hostFp, hub, channel, before?: replies.last ms, limit ≤50}
#define MAGIC_HUB_THREADS_RESPONSE        0x101D000A  // server -> client, {status, hostFp, hub, channel, roots:[post], cards, more}: newest reply first
#define MAGIC_HUB_ROLES                   0x001D000B  // client -> server, {hostFp, hub}: moderators and up only
#define MAGIC_HUB_ROLES_RESPONSE          0x101D000B  // server -> client, {status, hostFp, hub, roles:[{fp, userId, role}], bans:[{fp, userId, by,
                                                      //   at}] (admins and up; else empty; newest first, at most 400), bansTotal, cards:[card]} or {.., error}
#define MAGIC_HUB_OUT                     0x201D0008  // server -> the member's devices, {hostFp, hub, reason: removed|banned}: taken out of a hub
// Host operator (Administrator or owner of the host), unsigned and audited: the final say over any hub hosted here.
#define MAGIC_HUB_ADMIN_ROLE              0x001D0029  // client -> server (host), {hub, fp, userId, op: role|kick|ban|unban, role?, removePosts?}
#define MAGIC_HUB_ADMIN_ROLE_RESPONSE     0x101D0029  // server -> client, {status, hub, fp, userId, op} or {.., error}
// Between servers (protocol 65): hub/op carries the new ops' fields (thread, target, role, removePosts, sub, name, type,
// position); queued kind hub/out {hub, userId, reason: removed|banned} host -> home (the member's rows go, HUB_OUT to them);
// live ops {hub, op: pins, req, userId, channel, offset} -> {op: pinsAnswer, posts, cards, more},
// {hub, op: threads, req, userId, channel, before?, limit} -> {op: threadsAnswer, roots, cards, more},
// {hub, op: roles, req, userId} -> {op: rolesAnswer, roles, bans, cards}; history takes thread.
// A server's operator block of a remote user (PLEXUS block-user) bans that person from every hub hosted here and, on a
// taking-part server, keeps their posts out of what this server passes to its members.
//
// Protocol 66 (17g-6b): files and search in hubs.
// Files: the author's client encrypts each file under a key of its own, as in channels (the key rides in the post text,
// so the host, which stores that text, can read hub files; hubs are not end-to-end encrypted), and uploads it to its home
// server with ATTACH_BEGIN {ref, size, scope: "hub", hostFp, hub}. On the host (hostFp "") the file is stored for the hub at
// once. Elsewhere the home server keeps the chunks until a HUB_OP names the file, then queues them right before that op
// (queued hub/file items, all or nothing with the op), and the host parks the file under
// id = parkedFileId(home server fp, attachmentId), the 17g-3a derivation. The client signs with the id the host will use:
// the attachmentId on its own host, else the derived id, which it computes itself.
// HUB_OP post, reply and edit gain files:[{id, hash}] (≤10; hash = BLAKE2b-256, hex, of the encrypted blob as uploaded; an
// edit may only keep or drop the post's files). Payload = the 17g-5/6a payload, then, only when files is not empty, one 0x00
// byte and for each file "<id>:<hash>\n" in order. Post object gains files:[{id, hash, size}]. A viewer checks the hash of
// the blob it fetched before decrypting it and shows a file that fails as not available.
// ATTACH_FETCH takes {attachmentId, index, hostFp, hub} for hub files: the home server fetches that chunk from the host over
// the link (live, in pieces) and answers as for channel files. A file goes with its post (delete, drop by edit, remove, ban
// with removePosts, account deletion with its messages, close). Limits: a file ≤ min(host MAX_ATTACHMENT_MB, home
// MAX_ATTACHMENT_MB, the link's file cap); a hub's files ≤ MAX_HUB_FILES_MB (host env). Errors gain FILE_TOO_LARGE,
// HUB_STORAGE_FULL; HOST_OFFLINE for a fetch while the host is away.
// HUB_LIST_RESPONSE hubs[] gain maxFileMb (the file cap for this member's posts there, 0: no files).
// Post object: files as posted, edit.files as kept by the newest edit (an edit's files = the files it keeps; none drops
// them all), so both signatures verify. ATTACH_BEGIN scope hub errors: FILE_TOO_LARGE, HUB_STORAGE_FULL, NOT_MEMBER, BANNED,
// NOT_LINKED, NOT_SUPPORTED, HOST_OFFLINE. Hub ATTACH_FETCH answers and errors echo hostFp and hub; RATE_LIMITED comes with
// retryAfterSeconds (retry the chunk). HUB_OP file refusals: NOT_FOUND (not whole, not the author's, on another post),
// INVALID_FORMAT (hash or size), NOT_ALLOWED (an edit adding a file). A remote post's files leave the home server once
// queued: a Retry uploads again. HUB_SEARCH: offset + limit ≤ 500, text ≤ 300 characters, before/after exclusive, against
// stored. HUB_SEARCH and hub ATTACH_FETCH may answer RATE_LIMITED with retryAfterSeconds (an index still building, a
// spent file lane): wait and ask again. Live file op: fileId is the parked id, pieces are 48 KiB raw, one req for all parts of a chunk; the hub/file
// item header's fileId is the home attachmentId and userId a decimal string.
// Search runs on the host over the hub's posts and replies the member can read; newest first.
#define MAGIC_HUB_SEARCH                  0x001D000C  // client -> server, {hostFp, hub, text?, channel?, author?:{fp, userId}, has?: file|image|link,
                                                      //   before?: ms, after?: ms, offset, limit ≤25}: at least one of text, author, has
#define MAGIC_HUB_SEARCH_RESPONSE         0x101D000C  // server -> client, {status, hostFp, hub, offset, total, posts:[post + channel] (each
                                                      //   carries its channel id; replies carry thread),
                                                      //   cards, more} or {.., error}
// Between servers (protocol 66): queued hub/file, binary: "SPH1" | u16 header length | header JSON {hub, fileId, userId,
// index, count, size} | chunk ≤2 MiB, home -> host, right before the hub/op that names it; hub/op carries files.
// Live {hub, op: file, req, userId, fileId, index, part} -> {op: fileAnswer, req, data (base64 ≤64 KiB), part, parts,
// chunkCount, size} (files have their own live budget beside the hub lane's);
// {hub, op: search, req, userId, text?, channel?, author?, has?, before?, after?, offset, limit} -> {op: searchAnswer, req,
// total, posts, cards, more}.
//
// Protocol 67 (17g-6c): voice and streaming channels in hubs. A hub call lives on the host's LiveKit, exactly as a DM call
// hosted elsewhere (protocol 63): a member of another server never reaches the host; signalling goes through the home
// server and the link (PLEXUS_CALL_TUNNEL with the callId the ticket gives), media only through the home server's TURN
// relay. The host's own members connect to LiveKit directly. Channel types gain voice and streaming (HUB_CHANNEL and the
// channel act take them); a voice channel is one room with one screen share at a time (protocol 51 rules); a streaming
// channel has watchers and voice, and up to maxStreams screens or cameras (protocol 28 rules). No rooms, talk modes or stage
// in hubs. A streaming channel's maxStreams is 4 unless the host's operator sets it (HUB_CHANNEL {op: settings, channel,
// maxStreams 1-16}); Channel objects carry maxStreams for streaming channels. The call key: the host makes a random 32-byte key per call and seals it to each participant's card key
// (crypto_box_seal to the X25519 form of the card's signPub), so the member's home server, which carries it, cannot read it;
// the host can (hubs are not end-to-end encrypted). A new key goes out when anyone leaves.
// Every sealed key comes with keySig: the host's identity key signs hubCallKeyMessage(hostKey, hub, channel, callId,
// keyIndex, BLAKE2b-256(sealedKey)); a client takes a key only when keySig checks against the host's key (its own server's
// key when hostFp is "", else the linked host's PEERS serverKey) and callId is its current session's, so a home server
// that carries the key can neither read it nor swap in one of its own. JOINED and HUB_CALL_KEY (and callKey's keys[]) carry
// keySig beside sealedKey.
// Who: joined members, not banned or blocked; hub moderators and up may mute, disconnect and stop a stream (live, not signed:
// the home server vouches for its member as for every live read). Needs: the host announces calls host and, for a member of
// another server, that server a relay (PEERS calls); else NOT_SUPPORTED. A participant is {fp, userId, muted, deafened,
// serverMuted, voice, screen, camera, title?, liveSince?, watching?} (fields only when not their default).
// Errors besides protocol 63's: NOT_MEMBER, BANNED, CHANNEL_NOT_FOUND, CALL_FULL (MAX_HUB_CALL_MEMBERS on the host),
// STREAMS_FULL, ROOM_SHARE_TAKEN, HOST_OFFLINE, NOT_ALLOWED.
// Also NO_TICKET, NOT_IN_CALL, VOICE_UNAVAILABLE, DEVICE_NOT_LINKED, CALLS_FULL, SERVER_BUSY, TOO_LONG (title ≤64).
// watching is a boolean (a voice channel has at most one screen). The ticket answer also carries identity; JOINED echoes
// callId; MODERATE echoes target and action. Members lists hold only participants LiveKit confirmed. keyIndex runs 0-15
// as for channel calls. Posts are allowed in voice and streaming channels (their chat). HUB_CALL_ENDED reasons on the home
// side: host = the host's link was down over 20 s, link = the link was cut.
#define MAGIC_HUB_CALL_TICKET             0x001D000D  // client -> server, {hostFp, hub, channel, voice? (false: only watch a streaming channel)}
#define MAGIC_HUB_CALL_TICKET_RESPONSE    0x101D000D  // server -> client, host's member: {status, hostFp, hub, channel, callId, url, token, expiresAt,
                                                      //   tlsPins?}; others: {status, hostFp, hub, channel, callId, tunnel: true, relay:{urls, username,
                                                      //   credential}, expiresAt} (then PLEXUS_CALL_TUNNEL with callId); or {.., error}
#define MAGIC_HUB_CALL_JOINED             0x001D000E  // client -> server, {hostFp, hub, channel, callId}: connected to LiveKit
#define MAGIC_HUB_CALL_JOINED_RESPONSE    0x101D000E  // server -> client, {status, hostFp, hub, channel, sealedKey (base64), keyIndex, members} or {.., error}
#define MAGIC_HUB_CALL_LEAVE              0x001D000F  // client -> server, {hostFp, hub, channel}
#define MAGIC_HUB_CALL_LEAVE_RESPONSE     0x101D000F  // server -> client, {status, ..} or {.., error}
#define MAGIC_HUB_CALL_SET                0x001D0010  // client -> server, {hostFp, hub, channel, muted?, deafened?, voice?, screen?, camera?, title?, watching?}:
                                                      //   one's own state; screen/camera ask for a stream (granted by the host, then LiveKit permissions follow)
#define MAGIC_HUB_CALL_SET_RESPONSE       0x101D0010  // server -> client, {status, ..} or {.., error}
#define MAGIC_HUB_CALL_MODERATE           0x001D0011  // client -> server, {hostFp, hub, channel, target:{fp, userId}, action: mute|unmute|disconnect|stopstream}
#define MAGIC_HUB_CALL_MODERATE_RESPONSE  0x101D0011  // server -> client, {status, ..} or {.., error}
#define MAGIC_HUB_CALL_LIST               0x001D0012  // client -> server, {hostFp, hub}: who is in each call of the hub (for the voice rows)
#define MAGIC_HUB_CALL_LIST_RESPONSE      0x101D0012  // server -> client, {status, hostFp, hub, calls:[{channel, members}]} or {.., error}
#define MAGIC_HUB_CALL_UPDATE             0x201D0009  // server -> joined members online, {hostFp, hub, channel, members}: everyone in that call now
#define MAGIC_HUB_CALL_KEY                0x201D000A  // server -> a call's participants, {hostFp, hub, channel, callId, sealedKey, keySig, keyIndex}
#define MAGIC_HUB_CALL_ENDED              0x201D000B  // server -> whom it took out, {hostFp, hub, channel, callId, reason: disconnected|left|banned|host|link|time|channel}
// Between servers (protocol 67), live only: {hub, op: callTicket, req, userId, channel, voice, slot} -> {op: callTicketAnswer,
// req, callId} or {.., error}; {hub, op: callJoined | callLeave | callSet | callModerate | callList, req, userId, ...} ->
// {op: <op>Answer, req, ...}; host -> member servers {hub, op: callUpdate | callKey | callEnded, channel, userIds?, ...}
// (callKey carries keyIndex and keys:[{userId, callId, sealedKey}], callEnded reason and ended:[{userId, callId}]: the home server
// delivers each only to the device holding that session; callLeave is not waited for). The tunnel is protocol 63's: LIVE open/data/
// close with the hub call's callId; the host mints tokens for room h<hub>_<channel>, identity r<serverTag hex32>-<userId>.<slot>.

// Protocol 68 (17g-6d): moving a hub to another host. The hub keeps its id, channels, members, roles, bans, posts, replies,
// edits, reactions, pins and files; it changes its host, so everywhere it is named (hostFp, hub) the hostFp changes. Calls
// end (reason moved), server mutes and the search index do not move (the new host builds its index on first search).
// Who starts: the hub's owner (HUB_OP op move, signed) or the host's operator (HUB_ADMIN_MOVE, audited). The target is one of
// the hub's taking-part servers or, for the operator, any linked server announcing hub/v1; its operator must accept
// (HUB_ADMIN_MOVE_ANSWER). The owner or the host's operator may cancel until the switch, the target's operator too.
// While a move runs the hub is read-only on the old host (ops answer MOVING; reading, history, search and files work).
// Servers of the hub with no link to the target cannot follow: the start answer lists them (unlinked) and they leave the
// hub at the switch (hub/removed reason moved).
// Copy: the target pulls the hub from the old host over the link (live moveExport pages and the protocol 66 file op), in
// order meta, channels, servers, cards, members, roles, bans, posts (with replies), pins, files; it checks every page against
// the limits and the counts the old host announced, keeps it apart from live hubs, and asks for the switch (hub/moveready)
// only when everything is in. The switch: the old host signs hubMovedMessage(oldHostKey, hub, newHostKey, time) and queues
// hub/moved to the target and every taking-part server; the target opens the hub; the old host keeps a pointer for 30 days
// (anything sent there for the hub answers MOVED with the new host) and deletes the hub's content. Its own members who had
// joined stay members: the old host now takes part through its link to the target.
// Signatures under a former host: posts (hubPostMessage) and cards (hubMemberMessage) bind the host key they were made for,
// so moved ones keep verifying under that key. Post and card objects gain host? (64 hex: the fingerprint of the host key the
// signature binds; absent = the current host). Pages that carry any such object (HUB_HISTORY, HUB_PINS, HUB_THREADS,
// HUB_SEARCH, HUB_MEMBERS, HUB_ROLES responses and HUB_EVENT) gain hosts:[{fp, key (base64), next (64 hex), time, sig}]: the
// hub's former hosts, oldest first; each sig is that host's signature over hubMovedMessage(key, hub, key of next, time), and
// the last next is the current host. A client checks fp = fingerprint(key), each sig, that the chain ends at the current
// host's key, and then a post or card with host = fp against that key. A post's edit and del carry their own host? the same
// way (an edit or delete made under another host than the post). Ops are always signed for the current host: an op
// signed for a former host answers MOVED, and a client signs it again for the new host when the member retries.
// HUB_LIST_RESPONSE hubs[] gain moving?: {to (fp), alias, state: asked|copying|switching, done, total, leaving?} (done/total:
// items copied, files counted by chunks; leaving: this server has no link to the target, its members leave at the switch)
// while a move runs. HUB_ADMIN_FETCH_RESPONSE gains moves:{outgoing:[{hub, name, to, alias,
// state, done, total, by: owner|operator, unlinked:[fp]}], incoming:[{hostFp, hostAlias, hub, name, members, posts, bytes,
// servers, state, done, total}]}; hosted[] gain posts and bytes (files) for the estimate.
// HUB_OP gains ops (signed with hubPostMessage like the others): move {channel = hub, postId = opId, target: fp} payload
// "move:<fp>"; movecancel {channel = hub, postId = opId} payload "movecancel". Owner only.
// HUB_OP_RESPONSE / HUB_OP_STATE for a stored move carry unlinked:[fp] (servers that will leave at the switch).
// Errors gain MOVING (the hub is being moved: read-only), MOVED (with newHostFp: the hub lives there now), MOVE_PENDING (a move
// already runs for this hub or this link), NOT_LINKED (no link from the host to the target), TOO_LARGE (the target's limits:
// MAX_HUBS_PER_SERVER, MAX_HUB_MEMBERS, MAX_HUB_SERVERS, MAX_HUB_FILES_MB), MOVE_FAILED (with reason: refused|cancelled|
// stalled|limits|invalid|collision: the hub stays where it was and opens again).
// HUB_CALL_ENDED reasons gain moved.
#define MAGIC_HUB_MOVED                   0x201D000C  // server -> members online, {oldHostFp, hub, newHostFp, newHostAlias}: the hub lives elsewhere
                                                      //   now; re-key everything held for (oldHostFp, hub) to (newHostFp, hub) ("" when it is this server)
#define MAGIC_HUB_ADMIN_MOVE              0x001D002A  // client -> server (host), {hub, target: fp} or {hub, cancel: true}
#define MAGIC_HUB_ADMIN_MOVE_RESPONSE     0x101D002A  // server -> client, {status, hub, target?, unlinked:[fp]} or {hub, target?, error}: a start's
                                                      //   answer always names its target, a cancel's never
#define MAGIC_HUB_ADMIN_MOVE_ANSWER       0x001D002B  // client -> server (target), {hostFp, hub, accept} (accept false after accepting: cancel)
#define MAGIC_HUB_ADMIN_MOVE_ANSWER_RESPONSE 0x101D002B // server -> client, {status, hostFp, hub, accept} or {.., error}
// Between servers (protocol 68). Live, before the ask (old host -> target): {hub, op: moveProbe, req, servers:[fp]} ->
//   {op: moveProbeAnswer, req, linked:[fp]} or {.., error: MOVE_PENDING | MOVE_FAILED (reason collision)}; a start needs
//   the target online (PEER_UNREACHABLE otherwise). Queued:
//   hub/moveask {hub, name, description, members, posts, bytes, servers:[fp], counts, by: owner|operator}   old host -> target
//     (counts here are an estimate; the counts the copy must match are frozen at acceptance and come in the meta page)
//   hub/moveanswer {hub, accept, unlinked:[fp]}                                                    target -> old host
//   hub/moveready {hub, counts}                                                                    target -> old host
//   hub/moved {hub, newFp, newKey (base64), time, sig, hosts:[former hosts as above], servers:[fp]}   old host -> target and
//     every taking-part server (a taking-part server checks sig with the old host's PEERS key, re-keys its rows, tells its
//     members HUB_MOVED, and leaves the hub when it has no link to the new host; its queued hub items for the old host
//     answer MOVED with newHostFp to their authors)
//   hub/movecancel {hub, reason}                                                                   either way
//   hub/info gains moving?: {to, name?, state, done, total} (name: the target's own; taking-part servers answer their
//   members' writes MOVING from it, and send HUB_CHANGED when it goes); hub/removed and HUB_OUT take reason moved (a
//   server that cannot follow).
// Counts: {channels, servers, cards, members, roles, bans, posts, replies, pins, reactions, avatars, files, chunks}.
// Live (target -> old host, on the files' lane budget): {hub, op: moveExport, req, section, cursor} -> {op:
//   moveExportAnswer, req, section, items:[...], next (cursor, empty when the section is done)} or {.., error,
//   retryAfterSeconds?}. Sections in order: meta (hub record, chain, frozen counts), channels, servers, cards, members,
//   roles, bans, posts (replies and pins inside), reactions, avatars, files (the protocol 66 file op with userId empty and
//   move true: only the move's target may ask, only this hub's files). The opIds kept against replayed acts do not move.
// Posts gain removed.host as edit.host and del.host. Cards gain serverKey? (the home server's key, which its fingerprint
// names): the host keeps it from the join and a move's export carries it, so a card still verifies once its server left. HUB_OP_STATE (and hub/opstate) refused MOVED carry newHostFp.
// newHostFp with MOVED is the old host's unsigned word: a client marks the act and fetches HUB_LIST; it re-keys a hub only
// on HUB_MOVED or when its home server's list names the new host.
// Limits: one move at a time per hub and per link; a move fails (stalled) when no page or chunk arrives for 15 minutes, and
// the hub opens again on the old host; pages ≤96 KiB; the target refuses any item beyond the frozen counts; the chain holds
// at most 16 former hosts.

// Protocol 70 (17h): friends. Nothing new is stored on any server; the list lives sealed in the sync log (item
//   friends:list, with optional rq/rt removal watermarks) on the account's devices. Presence is paced on the client (at
//   most 10 a 10 s per device, one device per account refreshing), so it never starves the DM rate limit.
// MAGIC_DM_REQUEST (a request to someone on this server) may carry first: {sendId, timestamp, body: {ciphertext, nonce},
//   keys:[], listVersion, ownListVersion}, the sealed first message (a friend request); the server relays first {sendId,
//   timestamp, body, key} with only the receiving device's key, at most 16 KiB; an unreadable one drops the frame. Never
//   on device sessions.
// PLEXUS_PEERS_FETCH_RESPONSE servers[] gain friends (bool): the link agreed friend/v1. Link feature friend/v1 has no
//   item kinds of its own: the friend request and answer travel as sealed DM kinds on dm/v1.
// Sealed DM kinds (inside the encrypted plaintext; no frame changes): friend/request, friend/accept, and presence
//   {state: online|away|offline, until: ms} for friends on other servers who opted in, each valid 25 minutes.

// Protocol 69 (17g-7): the Plexus security pass.
// HUB_ROLES gains bansOffset? (0..10000, default 0): bans[] is the page of at most 400 from there, newest first; the answer
//   adds bansOffset, bansTotal as before. The host's roles answer over the link (op roles) carries the same page (a host
//   older than 69 answers offset 0).
// Hub events gain {kind: "reload"}: content of the hub was removed in bulk (a ban's posts beyond the first events, an
//   account's posts on deletion); a client drops what it holds of that hub and fetches the open channel again.
// Errors on existing frames: hub/op unban NOT_ALLOWED unless the actor set the ban or outranks its setter (operator >
//   owner > setter); an admin's channel remove NOT_ALLOWED while the channel holds posts; react NOT_ALLOWED past 40 per
//   member and post; hub/join HUB_FULL at 2 x MAX_HUB_MEMBERS member records per server; HUB_CALL ticket RATE_LIMITED on
//   the relay credential budget; moveProbe RATE_LIMITED {retryAfterSeconds: 60}. A move fails limits when the frozen
//   counts go well past the accepted estimate, and is no longer cancelled once switching.
// PLEXUS_LINKS_FETCH_RESPONSE links[] gain mediaRefused:[ip]: announced media addresses the relay does not take (only
//   addresses the link's own connections came from or went to are taken, unless PLEXUS_MEDIA_ANY_ADDRESS=1).
//   call/media/v1 is taken only on links with call/v1: 6 changes at once, then 12 an hour (the latest held), more than 10
//   a minute is a strike. Audit plexus.media_changed: {alias, fingerprint, host, relay, ips, refused}.
// The remaining 17g-7 changes keep their frames; limits and checks are in SECURITY.md.

// --- Calls (0x19) -------------------------------------------------------------
// Protocol 25: voice and streaming channels' calls. Sound and pictures go
// through LiveKit beside this server, never through it: the server only says
// who may join and send, in a short-lived ticket LiveKit checks, and hands out
// the key every frame is encrypted with once LiveKit confirms the join.
// LiveKit knows people as "u<account id>" and calls as "c<channel id>".
// A member is {id, muted, deafened, serverMuted, serverDeafened}; muted and
// deafened are their own, the server ones a moderator's, for every call.
// Errors: VOICE_UNAVAILABLE (no LiveKit, or it did not answer),
// CHANNEL_NOT_FOUND, FORBIDDEN, TIMED_OUT, CALL_FULL, NO_TICKET (none, used, or
// too old), NOT_IN_CALL (LiveKit has not seen them join), CANNOT_TARGET_SELF.
//
// Protocol 26: rooms and talk modes. A voice channel has a lobby (room "0")
// and up to 25 rooms; a member also carries {room, broadcasting, priority}.
// A room is {id, name, limit, roles, pttOnly, temporary, createdBy}; settings
// are {bitrate (64|96|128|256 kbps), tempRooms, maxRooms, defaultLimit}.
// Each member is told in CALL_ROUTE whom their microphone may reach
// (audience) and whom they may hear (sources): a client allows its microphone
// only to its audience and plays only its sources. Errors besides the above:
// ROOM_NOT_FOUND, ROOM_FULL, TOO_MANY_ROOMS, TEMPORARY_ROOMS_OFF,
// INVALID_NAME, INVALID_LIMIT, INVALID_SETTINGS, TOO_MANY_ROLES, ROLE_NOT_FOUND,
// INSUFFICIENT_RANK.
//
// Protocol 27: the ticket may carry tlsPins, SHA-256 fingerprints (64 hex
// digits) of the certificate LiveKit's wss:// address presents. With them the
// client accepts that certificate and no other, whoever signed it; without
// them a wss:// address needs a certificate the system trusts. A ws:// address
// is used only on this machine or the local network.
//
// Protocol 28: streaming. A ticket may ask only to watch (voice false: no
// microphone); CALL_VOICE joins the talk later. Showing a screen or a camera is
// granted by CALL_STREAM, never by the ticket: it needs Share screen or Camera,
// no moderator's mute, and a free place under the channel's maxStreams. A
// member also carries {voice, screen, camera, title, liveSince}; settings gain
// {videoCap (0: 720p30, 1: 1080p30, 2: 1080p60), maxStreams (1-16)}.
// CALL_MODERATE gains stopstream (Mute members). Errors besides the above:
// STREAMS_FULL.
//
// Protocol 29: DM calls. CALL_DM_TICKET gives a ticket for the call room of
// the conversation with peerId, shared by the two of them only, with the
// microphone, camera and screen allowed. It needs a conversation both have
// accepted and no block either way. The server keeps no state of the call: the
// ring, the answer and the call's key go inside the conversation, sealed end to
// end, and the server never has the key. Errors besides the above:
// NO_DM_SESSION, BLOCKED, BLOCKED_BY_YOU.
#define MAGIC_CALL_TICKET                0x00190001  // client -> server, Connect: {channelId, voice?}: voice false only watches (streaming)
#define MAGIC_CALL_TICKET_RESPONSE       0x10190001  // server -> client, {status, channelId, url, token, expiresAt, tlsPins?} or {channelId, error}
#define MAGIC_CALL_JOINED                0x00190002  // client -> server, once connected to LiveKit with the ticket: {channelId, roomId?}
#define MAGIC_CALL_JOINED_RESPONSE       0x10190002  // server -> client, {status, channelId, key, keyIndex, members, roomError?} or {channelId, error}; key is 32 bytes, base64
#define MAGIC_CALL_LEAVE                 0x00190003  // client -> server, {}: out of whatever call they are in
#define MAGIC_CALL_LEAVE_RESPONSE        0x10190003  // server -> client, {status} or {error}
#define MAGIC_CALL_SELF                  0x00190004  // client -> server, {muted, deafened}: their own, shown to the others
#define MAGIC_CALL_SELF_RESPONSE         0x10190004  // server -> client, {status} or {error}
#define MAGIC_CALL_MODERATE              0x00190005  // client -> server, {channelId, userId, action: mute|unmute|deafen|undeafen|disconnect}
#define MAGIC_CALL_MODERATE_RESPONSE     0x10190005  // server -> client, {status, channelId, userId, action} or {error, channelId, userId, action}
#define MAGIC_CALL_LIST                  0x00190006  // client -> server, {}
#define MAGIC_CALL_LIST_RESPONSE         0x10190006  // server -> client, {status, calls: [{channelId, members}]}: the calls of channels they see
#define MAGIC_CALL_ROOMS                 0x00190007  // client -> server, {channelId}: its rooms and voice settings
#define MAGIC_CALL_ROOMS_RESPONSE        0x10190007  // server -> client, {status, channelId, settings, rooms} or {channelId, error}
#define MAGIC_CALL_ROOM_SAVE             0x00190008  // client -> server, {channelId, roomId ("0" new), name, limit, roles, pttOnly, temporary}
#define MAGIC_CALL_ROOM_SAVE_RESPONSE    0x10190008  // server -> client, {status, channelId, roomId} or {channelId, error}
#define MAGIC_CALL_ROOM_DELETE           0x00190009  // client -> server, {channelId, roomId}: its people go to the lobby
#define MAGIC_CALL_ROOM_DELETE_RESPONSE  0x10190009  // server -> client, {status, channelId, roomId} or {channelId, error}
#define MAGIC_CALL_MOVE                  0x0019000A  // client -> server, {channelId, roomId, userId ("0" themselves)}
#define MAGIC_CALL_MOVE_RESPONSE         0x1019000A  // server -> client, {status, channelId, roomId, userId} or {channelId, error}
#define MAGIC_CALL_TALK                  0x0019000B  // client -> server, {mode: normal|priority|whisper|broadcast, users, rooms}: while a key is held
#define MAGIC_CALL_TALK_RESPONSE         0x1019000B  // server -> client, {status, mode} or {mode, error}
#define MAGIC_CALL_VOICE_SETTINGS        0x0019000C  // client -> server, {channelId, bitrate, tempRooms, maxRooms, defaultLimit}: Manage Channels
#define MAGIC_CALL_VOICE_SETTINGS_RESPONSE 0x1019000C  // server -> client, {status, channelId} or {channelId, error}
#define MAGIC_CALL_VOICE                 0x0019000D  // client -> server, {on}: join voice in a streaming channel's call, or only watch
#define MAGIC_CALL_VOICE_RESPONSE        0x1019000D  // server -> client, {status, on} or {error}
#define MAGIC_CALL_STREAM                0x0019000E  // client -> server, {screen, camera, title?}: what one shows; both false ends it
#define MAGIC_CALL_STREAM_RESPONSE       0x1019000E  // server -> client, {status, screen, camera, title} or {error}
#define MAGIC_CALL_DM_TICKET             0x0019000F  // client -> server, {peerId}: a ticket for the call room of a DM conversation
// Protocol 33: stage rooms. A room save takes {stage, speakerRoles, maxSpeakers, hands} (a stage's limit is its audience,
// 1-200); rooms carry them; members carry {stage, stageRole, hand}; moderate takes stage_up, stage_down, lower_hand (Mute members).
#define MAGIC_CALL_HAND                  0x00190010  // client -> server, {action: raise|lower|leave}: in a stage room, one's own hand, or off its stage (protocol 33)
#define MAGIC_CALL_HAND_RESPONSE         0x10190010  // server -> client, {status, action} or {action, error}
// Protocol 51: screen sharing in voice rooms. CALL_STREAM takes {screen} in a voice channel too: one screen per room,
// for the people in it (else ROOM_SHARE_TAKEN), gone when its sharer moves; members carry {watching}.
#define MAGIC_CALL_WATCH                 0x00190011  // client -> server, {userId ("0" none)}: whose screen one watches in one's voice room
#define MAGIC_CALL_WATCH_RESPONSE        0x10190011  // server -> client, {status, userId} or {error}
#define MAGIC_CALL_DM_TICKET_RESPONSE    0x1019000F  // server -> client, {status, peerId, url, token, expiresAt, tlsPins?} or {peerId, error}
#define MAGIC_CALL_UPDATE                0x20190001  // server -> the channel's viewers, {channelId, members}: everyone in its call now
                                                     //   protocol 47: a member's fields only when not their default (false, 0, empty; voice true)
#define MAGIC_CALL_KEY                   0x20190002  // server -> a call's members, {channelId, key, keyIndex}: encrypt with this from now on
#define MAGIC_CALL_ENDED                 0x20190003  // server -> whom it took out, {channelId, reason: disconnected|permissions|channel}
#define MAGIC_CALL_ROOMS_UPDATE          0x20190004  // server -> the channel's viewers, {channelId, settings, rooms}
#define MAGIC_CALL_ROUTE                 0x20190005  // server -> a call's member, {channelId, audience, sources, whisperers, priority}

// --- Roles channels (0x1A, protocol 32) ----------------------------------------
// A Roles channel holds no messages: a page of groups of self-assignable roles. RoleDef carries selfAssignable;
// role manage update takes {selfAssignable} (Manage Roles, everyday permissions only: NOT_EVERYDAY).
#define MAGIC_ROLEMENU_GET               0x001A0001  // client -> server, View Channel: {channelId}
#define MAGIC_ROLEMENU_GET_RESPONSE      0x101A0001  // server -> client, {status, channelId, title?, description, groups: [{name, mode: one|many|upto, max?, roles: [{id, about?}]}], counts: {roleId: n}, mayPick, canEdit} or {channelId, error}
#define MAGIC_ROLEMENU_SAVE              0x001A0002  // client -> server, Manage Channels there and Manage Roles: {channelId, title?, description, groups}
#define MAGIC_ROLEMENU_SAVE_RESPONSE     0x101A0002  // server -> client, {status, channelId} or {channelId, error, roleId?}
#define MAGIC_ROLEMENU_PICK              0x001A0003  // client -> server, {channelId, roleId, on}: a member picks or drops a role for themselves
#define MAGIC_ROLEMENU_PICK_RESPONSE     0x101A0003  // server -> client, {status, channelId, roleId, on, dropped: [roleId]} or {channelId, roleId, error}
#define MAGIC_ROLEMENU_UPDATE            0x201A0001  // server -> the channel's viewers, {channelId, counts?}: counts after a pick, none after a save (ask again)

// --- Message edit/delete (0xCC) --------------------------------------------------
#define MAGIC_MSG_EDIT                   0x00CC0001  // client -> server, {messageId, channelId, content, attachments?, dropAttachments?}: a media item's own pictures
#define MAGIC_MSG_DELETE                 0x00CC0002  // client -> server
#define MAGIC_MSG_EDIT_BROADCAST         0x20CC0001  // server -> clients
#define MAGIC_MSG_DELETE_BROADCAST       0x20CC0002  // server -> clients
#define MAGIC_MSG_BULK_DELETE            0x00CC0003  // client -> server
#define MAGIC_MSG_BULK_MOVE              0x00CC0004  // client -> server
#define MAGIC_MSG_BULK_DELETE_BROADCAST  0x20CC0003  // server -> clients
#define MAGIC_MSG_BULK_MOVE_BROADCAST    0x20CC0004  // server -> clients
#define MAGIC_MSG_LOOKUP                 0x00CC0005  // client -> server, messages by id, for reply previews
#define MAGIC_MSG_LOOKUP_RESPONSE        0x10CC0005  // server -> client
#define MAGIC_PIN_SET                    0x00CC0006  // client -> server, {messageId, pinned}
#define MAGIC_PIN_SET_RESPONSE           0x10CC0006  // server -> client, {messageId, status} or {messageId, error}
#define MAGIC_PIN_BROADCAST              0x20CC0006  // server -> clients that see the channel, {channelId, messageId, pinned, pinnedBy?, pinnedAt?}
#define MAGIC_PIN_LIST                   0x00CC0007  // client -> server, {channelId, beforeAt?, beforeId?}: a page, newest pin first
#define MAGIC_PIN_LIST_RESPONSE          0x10CC0007  // server -> client, {status, channelId, messages, more, total, first} or {error}
#define MAGIC_REACTION_SET               0x00CC0009  // client -> server, {messageId, key, on}
#define MAGIC_REACTION_SET_RESPONSE      0x10CC0009  // server -> client, {messageId, status} or {messageId, error, max?}
#define MAGIC_REACTION_BROADCAST         0x20CC0009  // server -> clients that see the channel, {channelId, messageId, key, userId, on}
#define MAGIC_SEARCH                     0x00CC0008  // client -> server, {requestId, text?, channelIds?, authorIds?, mentionIds?, has?, pinned?, after?, before?, olderThan?}
#define MAGIC_SEARCH_RESPONSE            0x10CC0008  // server -> client, {requestId, status, total, messages, more, threads} or {requestId, error, progress?}
#define MAGIC_INBOX                      0x00CC000A  // client -> server, {requestId, pings, skipChannelIds?, olderThan?, after?}: messages that ping the asker
#define MAGIC_INBOX_RESPONSE             0x10CC000A  // server -> client, as MAGIC_SEARCH_RESPONSE; the first page adds reminders: [{message, at}]

// --- Recovery: seed phrase flow (0xAA) ---------------------------------------------
#define MAGIC_RECOVERY_REQUEST           0x00AA0001  // client requests challenge by account ID
#define MAGIC_RECOVERY_VERIFY            0x00AA0002  // client sends signed challenge + new login credential and salt
#define MAGIC_RECOVERY_CHALLENGE         0x10AA0001  // server sends 32-byte random challenge
#define MAGIC_RECOVERY_RESPONSE          0x10AA0002  // server confirms recovery ok/fail
#define MAGIC_RECOVERY_PROVISION         0x00AA0003  // client -> server, authenticated: a new recovery key and backup-code verifiers
#define MAGIC_RECOVERY_PROVISION_RESPONSE 0x10AA0003 // server -> client, {status} or {error}

// --- Recovery: backup code flow (0xBB) -----------------------------------------------
#define MAGIC_BACKUP_RECOVERY            0x00BB0001  // client -> server, {accountId, verifier, newPassword, newSalt}
#define MAGIC_BACKUP_RECOVERY_RESPONSE   0x10BB0001  // server -> client
#define MAGIC_BACKUP_REGENERATE          0x00BB0002  // client -> server, authenticated: the verifiers of a fresh set
#define MAGIC_BACKUP_REGENERATE_RESPONSE 0x10BB0002  // server -> client, {status} or {error}
#define MAGIC_BACKUP_CODE_OPEN           0x00BB0003  // client -> server, authenticated: {verifier}; spends that code (17d-3)
#define MAGIC_BACKUP_CODE_OPEN_RESPONSE  0x10BB0003  // server -> client, {codeWrap:{salt, blob, slot}, keyring:{version, blob}, admit} or {error}
#define MAGIC_CODE_WRAPS_SET             0x00BB0004  // linked device -> server, {wraps:[{salt, blob}] x8, keyring:{version, blob}}
#define MAGIC_CODE_WRAPS_SET_RESPONSE    0x10BB0004  // server -> client, {status} or {error}
#define MAGIC_KEYRING_SET                0x00BB0005  // linked device -> server, {version, blob}
#define MAGIC_KEYRING_SET_RESPONSE       0x10BB0005  // server -> client, {status} or {error}

// --- User management, admin only (0xDD) -----------------------------------------------
#define MAGIC_USER_MGMT_ACTION           0x00DD0001  // client -> server, kick/ban/unban/delete/add_role/remove_role/timeout/end_timeout, {action, userId, roleId?, seconds?, reason?}
#define MAGIC_USER_MGMT_ACTION_RESPONSE  0x10DD0001  // server -> acting admin

// --- DM / E2E crypto (0xEE) --------------------------------------------------------
// Key upload / lookup
#define MAGIC_DM_KEY_UPLOAD               0x00EE0001  // client uploads its DM public key after login
#define MAGIC_DM_KEY_REQUEST              0x00EE0002  // client asks for another user's DM public key
#define MAGIC_DM_KEY_RESPONSE             0x10EE0002  // server -> client

// PreKey management
#define MAGIC_PREKEY_UPLOAD               0x00EE0003  // upload signed prekey + one-time prekeys; replace: true drops those on file first
#define MAGIC_PREKEY_BUNDLE_REQUEST       0x00EE0004  // request another user's prekey bundle
#define MAGIC_PREKEY_COUNT                0x00EE0005  // request remaining one-time prekey count
#define MAGIC_PREKEY_BUNDLE_RESPONSE      0x10EE0004  // identity key, signed prekey, signature, one-time prekey

// Identity
#define MAGIC_DM_IDENTITY_REQUEST         0x00EE0006  // client -> server
#define MAGIC_DM_IDENTITY_RESPONSE        0x10EE0006  // server -> client

// Direct messages
#define MAGIC_DM_MESSAGE_SEND             0x00EE0008  // client -> server
#define MAGIC_DM_MESSAGE_RECEIVE          0x10EE0008  // server -> recipient
#define MAGIC_DM_MESSAGE_SEND_RESPONSE    0x10EE0009  // server -> sender, delivery ack
#define MAGIC_DM_MAILBOX_PREF_UPDATE      0x00EE000A  // client -> server

// DM session lifecycle
#define MAGIC_DM_REQUEST                  0x00EE000B  // client -> server, request to open a DM session
#define MAGIC_DM_REQUEST_ACCEPT           0x00EE000C  // client -> server, accept an incoming DM request
#define MAGIC_DM_REQUEST_REJECT           0x00EE000D  // client -> server, reject an incoming DM request; reason: KEYS when it could not be answered
#define MAGIC_DM_SESSION_END              0x00EE000E  // client -> server, close a DM session

// DM message edit (a deletion is sealed inside the conversation, see DmControl.h)
#define MAGIC_DM_MESSAGE_EDIT             0x00EE000F  // client -> server
#define MAGIC_DM_MESSAGE_EDIT_RECEIVE     0x10EE000F  // server -> recipient

// Mailbox acknowledgement (protocol 24): mailbox frames carry "mailboxId"; the client
// names the highest it has handled, and only those rows are deleted.
#define MAGIC_DM_MAILBOX_ACK              0x00EE0010  // client -> server, {"messages":"<id>","controls":"<id>"}

// Linked devices (protocol 54): one account on up to MAX_DEVICES devices sharing the identity key. A connection
// names its device after login; DM frames, mailboxes and prekeys are per device. The device list is signed by the
// identity key; the server stores it and cannot add a device.
#define MAGIC_DEVICE_HELLO                0x00EE0011  // client -> server, {deviceId, devicePub, signature}
#define MAGIC_DEVICE_HELLO_RESPONSE       0x10EE0011  // server -> client, {state: linked|first|unlinked, version?, devices?, signature?, maxDevices}
#define MAGIC_DEVICE_LIST_PUBLISH         0x00EE0012  // client -> server, {version, devices, signature, removed?}
#define MAGIC_DEVICE_LIST_PUBLISH_RESPONSE 0x10EE0012 // server -> client, {status} or {error, version?}
#define MAGIC_DEVICE_LIST_FETCH           0x00EE0013  // client -> server, {userId}
#define MAGIC_DEVICE_LIST_FETCH_RESPONSE  0x10EE0013  // server -> client, {userId, version, devices, signature, timestamp, serverSignature}
#define MAGIC_DEVICE_LIST_CHANGED         0x20EE0013  // server -> the account's sessions and its contacts', {userId, version}
#define MAGIC_DM_MESSAGE_SENT_COPY        0x10EE0014  // server -> the sender's other devices, {toUserId, fromDeviceId, timestamp, body, key, edit?}
#define MAGIC_LINK_WAIT                   0x00EE0015  // unlinked device -> server, {sid, platform}
#define MAGIC_LINK_WAIT_RESPONSE          0x10EE0015  // server -> client, {status} or {error}
#define MAGIC_LINK_JOIN                   0x00EE0016  // linked device -> server, {}
#define MAGIC_LINK_JOIN_RESPONSE          0x10EE0016  // server -> client, {status} or {error, retryAfterSeconds?}
#define MAGIC_LINK_PAIRED                 0x20EE0016  // server -> both devices, {role: new|old, sid, platform, peerDeviceId}
#define MAGIC_LINK_MSG                    0x00EE0017  // either device -> server, relayed as the same magic: {payload} or {ack}
#define MAGIC_LINK_END                    0x00EE0018  // either device -> server, relayed as the same magic: {reason?}

// Sync log (17d-2): the account's sealed log on the server, and catch-up between its devices.
#define MAGIC_SYNC_APPEND                 0x00EE0019  // linked device -> server, {entries:[{skv, tag, once, kind, blob, pins?}]}
#define MAGIC_SYNC_APPEND_RESPONSE        0x10EE0019  // server -> client, {status, results:[{seq} | {error}], used, cap}
#define MAGIC_SYNC_APPENDED               0x20EE0019  // server -> the account's other linked devices, {seq, device}
#define MAGIC_SYNC_READ                   0x00EE001A  // linked device -> server, {after, max}
#define MAGIC_SYNC_READ_RESPONSE          0x10EE001A  // server -> client, {entries:[{seq, skv, tag, kind, blob, device}], more, used, cap, enabled}
#define MAGIC_SYNC_COMPACT_BEGIN          0x00EE001B  // linked device -> server, {}
#define MAGIC_SYNC_COMPACT_BEGIN_RESPONSE 0x10EE001B  // server -> client, {compactionId} or {error}
#define MAGIC_SYNC_COMPACT_COMMIT         0x00EE001C  // linked device -> server, {compactionId, uptoSeq, pageSeqs, unpin?}
#define MAGIC_SYNC_COMPACT_COMMIT_RESPONSE 0x10EE001C // server -> client, {status, used, cap} or {error}
#define MAGIC_SYNC_SET_ENABLED            0x00EE001D  // linked device -> server, {enabled}
#define MAGIC_SYNC_SET_ENABLED_RESPONSE   0x10EE001D  // server -> client, {status, enabled, used, cap} or {error}
#define MAGIC_SYNC_PEER_OFFER             0x00EE001E  // linked device -> server, {toDeviceId}
#define MAGIC_SYNC_PEER_OFFER_RESPONSE    0x10EE001E  // server -> client, {status} or {error}
#define MAGIC_SYNC_PEER_PAIRED            0x20EE001E  // server -> both devices, {pairId, role: asker|giver, peerDeviceId}
#define MAGIC_SYNC_PEER_MSG               0x00EE001F  // either device -> server, relayed as the same magic: {pairId, payload} or {pairId, ack}
#define MAGIC_SYNC_PEER_END               0x00EE0020  // either device -> server, relayed as the same magic: {pairId, reason?}

// Key log (17b-2): every identity key and device list the server hands out, in an append-only Merkle log.
#define MAGIC_KEYLOG_HEAD                 0x00EE0021  // client -> server, {}
#define MAGIC_KEYLOG_HEAD_RESPONSE        0x10EE0021  // server -> client, {sth:{size, root, timestamp, signature}} or {error}
#define MAGIC_KEYLOG_CONSISTENCY          0x00EE0022  // client -> server, {from, to}
#define MAGIC_KEYLOG_CONSISTENCY_RESPONSE 0x10EE0022  // server -> client, {from, to, proof:[hash]} or {error}

// Global broadcast (distinct DIR tier: goes to every connected client, not just one)
#define MAGIC_SERVER_BROADCAST            0x20EE0001  // server -> all clients

// --- Avatars (0xFA) ---------------------------------------------------------
// The roster names avatars by content hash instead of carrying them. A client
// asks here for the images behind hashes it has never seen; everything it has
// seen before it already holds on disk.
#define MAGIC_AVATAR_REQUEST              0x00FA0001  // client -> server, {"hashes":[...]}
#define MAGIC_AVATAR_RESPONSE             0x10FA0001  // server -> client, {"avatars":{hash: base64}}


/**
 * @brief Maximum size for ChaCha20-Poly1305 AEAD nonce.
 */
constexpr int AEAD_NONCE_SIZE = 24;
/**
 * @brief Layer flags for encryption layers.
 *
 * Can be combined as a bitmask.
 */
enum LayerFlags : quint8 {
    LAYER_NONE = 0x00,
    LAYER_AEAD = 0x01,
    LAYER_PGP =  0x02
};

namespace synapsys::network {

    /** @brief Version of the handshake and framing both sides implement. */
    constexpr quint8 kProtocolVersion = 70;

    /**
     * @brief Largest body a frame may declare.
     *
     * Bounds the header arithmetic before it is trusted: a body size near the
     * top of the 32-bit range is not a large frame, it is an attack on the
     * parser.
     */
    constexpr quint32 kMaxFrameBody = 16u * 1024u * 1024u;

    /**
     * @brief Appends @p field to @p out with a 32-bit big-endian length in front.
     *
     * Every transcript that is signed or fed to a KDF is framed this way, so
     * two fields of varying length cannot be split differently by the two
     * sides and still concatenate to the same bytes.
     *
     * @param out Buffer being built.
     * @param field Bytes to append.
     */
    inline void appendFramed(QByteArray& out, const QByteArray& field) {
        quint32 length = qToBigEndian(static_cast<quint32>(field.size()));
        out.append(reinterpret_cast<const char*>(&length), sizeof(length));
        out.append(field);
    }

    /**
     * @brief The bytes the server signs during the handshake.
     *
     * Covers both ephemeral public keys, so a peer cannot swap the client's
     * half without the signature failing, and the client's nonce, so a
     * signature cannot be replayed from an earlier connection.
     *
     * @param clientNonce The 32 random bytes the client opened with.
     * @param clientPublicKey The client's ephemeral X25519 public key.
     * @param serverPublicKey The server's ephemeral X25519 public key.
     * @param serverName The name the server presents, as UTF-8.
     * @param iconHash Hash of the server icon, empty for none.
     * @param protocolVersion The version the server announces, so a relay
     *        cannot announce a lower one in its place.
     * @return The transcript to sign or verify.
     */
    inline QByteArray handshakeTranscript(const QByteArray& clientNonce,
                                          const QByteArray& clientPublicKey,
                                          const QByteArray& serverPublicKey,
                                          const QByteArray& serverName,
                                          const QByteArray& iconHash,
                                          quint8 protocolVersion = kProtocolVersion) {
        QByteArray out = QByteArrayLiteral("SynapSYS-handshake-v3");
        appendFramed(out, QByteArray(1, static_cast<char>(protocolVersion)));
        appendFramed(out, clientNonce);
        appendFramed(out, clientPublicKey);
        appendFramed(out, serverPublicKey);
        appendFramed(out, serverName);
        appendFramed(out, iconHash);
        return out;
    }

    /**
     * @brief The bytes the server signs when it hands out someone's DM identity keys.
     *
     * Under its own domain and framed field by field, so nothing else the
     * identity key signs, the handshake included, can be read as one of these.
     *
     * @param userId The account the keys belong to, as its decimal id.
     * @param dhPublicKey Their X25519 identity key.
     * @param signPublicKey Their Ed25519 identity key.
     * @param timestampMs When the server signed it.
     * @return The transcript to sign or verify.
     */
    inline QByteArray dmIdentityTranscript(const QByteArray& userId,
                                           const QByteArray& dhPublicKey,
                                           const QByteArray& signPublicKey,
                                           qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS-dm-identity-v1");
        appendFramed(out, userId);
        appendFramed(out, dhPublicKey);
        appendFramed(out, signPublicKey);
        appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    /**
     * @brief One device's part of a prekey bundle, as dmBundleTranscript() frames it.
     */
    struct DmDeviceBundle {
        QByteArray deviceId;      ///< 32 lower-case hex digits.
        QByteArray spkPublicKey;  ///< The device's signed prekey.
        QByteArray spkSignature;  ///< The identity key's signature over signedPrekeyMessage().
        qint64 spkKeyId = 0;      ///< The signed prekey's id.
        QByteArray opkPublicKey;  ///< A one-time prekey, empty for none.
        qint64 opkKeyId = 0;      ///< Its id, ignored when there is none.
    };

    /**
     * @brief The bytes the server signs when it hands out someone's prekey bundle.
     *
     * As dmIdentityTranscript(), under a domain of its own: the identity keys,
     * the device list the bundle was made from, then each device's part, in
     * the order given (the server sorts them by device id). A device without
     * a one-time key frames two empty fields in its place.
     *
     * @param userId The account the bundle belongs to, as its decimal id.
     * @param dhPublicKey Their X25519 identity key.
     * @param signPublicKey Their Ed25519 identity key.
     * @param listVersion The device list's version.
     * @param listSignature The identity key's signature over the list.
     * @param devices Each device's part.
     * @param timestampMs When the server signed it.
     * @return The transcript to sign or verify.
     */
    inline QByteArray dmBundleTranscript(const QByteArray& userId,
                                         const QByteArray& dhPublicKey,
                                         const QByteArray& signPublicKey,
                                         quint32 listVersion,
                                         const QByteArray& listSignature,
                                         const QList<DmDeviceBundle>& devices,
                                         qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS-dm-bundle-v2");
        appendFramed(out, userId);
        appendFramed(out, dhPublicKey);
        appendFramed(out, signPublicKey);
        appendFramed(out, QByteArray::number(listVersion));
        appendFramed(out, listSignature);
        appendFramed(out, QByteArray::number(devices.size()));
        for (const DmDeviceBundle& d : devices) {
            appendFramed(out, d.deviceId);
            appendFramed(out, d.spkPublicKey);
            appendFramed(out, d.spkSignature);
            appendFramed(out, QByteArray::number(d.spkKeyId));
            appendFramed(out, d.opkPublicKey);
            appendFramed(out, d.opkPublicKey.isEmpty() ? QByteArray() : QByteArray::number(d.opkKeyId));
        }
        appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    /**
     * @brief The bytes a person's DM identity key signs for one device's signed prekey.
     *
     * Bound to the server, the account and the device it is published for, so
     * one device's signed prekey cannot be replayed as another's, here or on
     * another server. The key id is its creation time, so that is bound too.
     *
     * @param serverIdentityKey The Ed25519 identity key of the account's server.
     * @param userId The account, as its decimal id.
     * @param deviceId The device, 32 lower-case hex digits.
     * @param keyId The signed prekey's id.
     * @param spkPublicKey The signed prekey's X25519 public key.
     * @return The message to sign or verify.
     */
    inline QByteArray signedPrekeyMessage(const QByteArray& serverIdentityKey,
                                          const QByteArray& userId,
                                          const QByteArray& deviceId,
                                          qint64 keyId,
                                          const QByteArray& spkPublicKey) {
        QByteArray out = QByteArrayLiteral("SynapSYS-dm-signed-prekey-v2");
        appendFramed(out, serverIdentityKey);
        appendFramed(out, userId);
        appendFramed(out, deviceId);
        appendFramed(out, QByteArray::number(keyId));
        appendFramed(out, spkPublicKey);
        return out;
    }

    /**
     * @brief The bytes an account's identity key signs for its device list.
     *
     * The list is the set of devices the account runs on, at a version that
     * only goes up. Bound to the server and the account, so a list cannot be
     * replayed for another; the ids are framed in sorted order, so one set has
     * one signature.
     *
     * @param serverIdentityKey The Ed25519 identity key of the account's server.
     * @param userId The account, as its decimal id.
     * @param version The list's version, from 1.
     * @param deviceIds The devices, 32 lower-case hex digits each, sorted.
     * @return The message to sign or verify.
     */
    inline QByteArray deviceListMessage(const QByteArray& serverIdentityKey,
                                        const QByteArray& userId,
                                        quint32 version,
                                        const QList<QByteArray>& deviceIds) {
        QByteArray out = QByteArrayLiteral("SynapSYS/dm/device-list/v1");
        appendFramed(out, serverIdentityKey);
        appendFramed(out, userId);
        appendFramed(out, QByteArray::number(version));
        appendFramed(out, QByteArray::number(deviceIds.size()));
        for (const QByteArray& id : deviceIds) appendFramed(out, id);
        return out;
    }

    /**
     * @brief The bytes each end of a Plexus link signs with its server identity key (protocol 59).
     *
     * Bound to the session (SecureLayer::sessionBinding()), so a signature cannot be replayed on another
     * connection, and to both keys, so it says who links with whom.
     * @param signerKey The signing server's identity key.
     * @param peerKey The other server's identity key.
     * @param peerNonce The nonce the other server sent.
     * @param sessionBinding This connection's SecureLayer::sessionBinding().
     */
    inline QByteArray plexusLinkMessage(const QByteArray& signerKey, const QByteArray& peerKey, const QByteArray& peerNonce,
                                        const QByteArray& sessionBinding) {
        QByteArray out = QByteArrayLiteral("SynapSYS/plexus/link/v1");
        appendFramed(out, signerKey);
        appendFramed(out, peerKey);
        appendFramed(out, peerNonce);
        appendFramed(out, sessionBinding);
        return out;
    }

    /**
     * @brief The bytes a member's home server signs for their card in a Plexus Hub (protocol 64).
     *
     * Says that this account on this server joined this hub with this identity signing key, so a client
     * that knows the server's key can check every post of the member without asking anyone else.
     * @param hostKey The hub host's identity key.
     * @param hubId The hub, 32 lower-case hex digits.
     * @param serverKey The member's home server's identity key (the signer).
     * @param userId The member's account on that server, as its decimal id.
     * @param username The member's username, UTF-8.
     * @param displayName The member's display name, UTF-8 (empty for none): signed, so the host cannot dress one
     *        member's posts in another's name.
     * @param avatarHash The hash of the member's picture as the card carries it (empty for none), for the same reason.
     * @param signPublicKey The member's identity signing key (Ed25519).
     * @param issuedAtMs When the home server signed it.
     */
    inline QByteArray hubMemberMessage(const QByteArray& hostKey, const QByteArray& hubId, const QByteArray& serverKey,
                                       quint64 userId, const QByteArray& username, const QByteArray& displayName,
                                       const QByteArray& avatarHash, const QByteArray& signPublicKey,
                                       qint64 issuedAtMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS/plexus/hub/member/v1");
        appendFramed(out, hostKey);
        appendFramed(out, hubId);
        appendFramed(out, serverKey);
        appendFramed(out, QByteArray::number(userId));
        appendFramed(out, username);
        appendFramed(out, displayName);
        appendFramed(out, avatarHash);
        appendFramed(out, signPublicKey);
        appendFramed(out, QByteArray::number(issuedAtMs));
        return out;
    }

    /**
     * @brief The bytes an author's identity signing key signs for one act in a Plexus Hub (protocol 64).
     *
     * One message for post, edit, delete, react and unreact, bound to the hub, the channel, the author and the
     * post, so the host can drop or delay an act but never make one up or move it elsewhere.
     * @param hostKey The hub host's identity key.
     * @param hubId The hub, 32 lower-case hex digits.
     * @param channelId The channel, 32 lower-case hex digits.
     * @param authorServerKey The author's home server's identity key.
     * @param authorUserId The author's account on that server.
     * @param op post, edit, delete, react or unreact.
     * @param postId The post, 32 lower-case hex digits (for post: the new post's own id).
     * @param timeMs The author's clock when acting.
     * @param payloadHash BLAKE2b-256 (32 bytes, no key) of the UTF-8 text (post, edit), of the emoji (react, unreact),
     *        or of nothing (delete).
     */
    inline QByteArray hubPostMessage(const QByteArray& hostKey, const QByteArray& hubId, const QByteArray& channelId,
                                     const QByteArray& authorServerKey, quint64 authorUserId, const QByteArray& op,
                                     const QByteArray& postId, qint64 timeMs, const QByteArray& payloadHash) {
        QByteArray out = QByteArrayLiteral("SynapSYS/plexus/hub/post/v1");
        appendFramed(out, hostKey);
        appendFramed(out, hubId);
        appendFramed(out, channelId);
        appendFramed(out, authorServerKey);
        appendFramed(out, QByteArray::number(authorUserId));
        appendFramed(out, op);
        appendFramed(out, postId);
        appendFramed(out, QByteArray::number(timeMs));
        appendFramed(out, payloadHash);
        return out;
    }

    /**
     * @brief The bytes a hub's host signs for a sealed call key (protocol 67).
     *
     * Binds the sealed key to the hub, channel, the participant's call session and the key's index, so the home server
     * that carries it cannot replace it or replay one from another call.
     *
     * @param hostKey The host's Ed25519 identity key.
     * @param hubId The hub id (32 hex).
     * @param channelId The call's channel id (32 hex).
     * @param callId The participant's call session id (32 hex).
     * @param keyIndex The key's index (0-15).
     * @param sealedKeyHash BLAKE2b-256 of the sealed key as sent.
     * @return The message to sign or verify.
     */
    inline QByteArray hubCallKeyMessage(const QByteArray& hostKey, const QByteArray& hubId, const QByteArray& channelId,
                                        const QByteArray& callId, quint32 keyIndex, const QByteArray& sealedKeyHash) {
        QByteArray out = QByteArrayLiteral("SynapSYS/plexus/hub/callkey/v1");
        appendFramed(out, hostKey);
        appendFramed(out, hubId);
        appendFramed(out, channelId);
        appendFramed(out, callId);
        appendFramed(out, QByteArray::number(keyIndex));
        appendFramed(out, sealedKeyHash);
        return out;
    }

    /**
     * @brief The bytes a hub's former host signs when it hands the hub to a new host (protocol 68).
     *
     * Chains the old host key to the new one, so posts and cards signed for a former host keep verifying after a move.
     *
     * @param oldHostKey The handing-over host's Ed25519 identity key.
     * @param hubId The hub id (32 hex).
     * @param newHostKey The new host's Ed25519 identity key.
     * @param time When the hub moved (ms since the epoch).
     * @return The message to sign or verify.
     */
    inline QByteArray hubMovedMessage(const QByteArray& oldHostKey, const QByteArray& hubId, const QByteArray& newHostKey,
                                      qint64 time) {
        QByteArray out = QByteArrayLiteral("SynapSYS/plexus/hub/moved/v1");
        appendFramed(out, oldHostKey);
        appendFramed(out, hubId);
        appendFramed(out, newHostKey);
        appendFramed(out, QByteArray::number(time));
        return out;
    }

    /**
     * @brief The bytes the server signs for a head of its key log.
     *
     * Bound to the server, so a head of one server's log cannot pass for
     * another's; framed field by field like every signed transcript here.
     *
     * @param serverIdentityKey The Ed25519 identity key of the server.
     * @param size How many leaves the log holds.
     * @param root The log's Merkle root, 32 bytes.
     * @param timestampMs When the server signed it.
     * @return The message to sign or verify.
     */
    inline QByteArray keyLogHeadMessage(const QByteArray& serverIdentityKey, quint64 size, const QByteArray& root,
                                        qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS/keylog/sth/v1");
        appendFramed(out, serverIdentityKey);
        appendFramed(out, QByteArray::number(size));
        appendFramed(out, root);
        appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    /**
     * @brief The bytes a device signs with its own key to say it is the device it names.
     *
     * A device id is the hash of the device's own Ed25519 key, so naming an
     * id proves nothing; signing this does. The nonce is the one the server
     * handed this connection with its login or resume answer, so a signature
     * is good for that connection only.
     *
     * @param serverIdentityKey The Ed25519 identity key of the account's server.
     * @param userId The account, as its decimal id.
     * @param deviceId The device, 32 lower-case hex digits.
     * @param nonce The connection's device nonce, 32 bytes.
     * @return The message to sign or verify.
     */
    inline QByteArray deviceHelloMessage(const QByteArray& serverIdentityKey,
                                         const QByteArray& userId,
                                         const QByteArray& deviceId,
                                         const QByteArray& nonce) {
        QByteArray out = QByteArrayLiteral("SynapSYS/dm/device-hello/v1");
        appendFramed(out, serverIdentityKey);
        appendFramed(out, userId);
        appendFramed(out, deviceId);
        appendFramed(out, nonce);
        return out;
    }

    /**
     * @brief The bytes the server signs when it hands out someone's device list.
     *
     * The list carries the identity key's own signature already; the server's
     * says it was the one on file when it answered.
     *
     * @param userId The account, as its decimal id.
     * @param version The list's version.
     * @param deviceIds The devices, sorted.
     * @param signature The identity key's signature over deviceListMessage().
     * @param timestampMs When the server signed it.
     * @return The transcript to sign or verify.
     */
    inline QByteArray deviceListTranscript(const QByteArray& userId,
                                           quint32 version,
                                           const QList<QByteArray>& deviceIds,
                                           const QByteArray& signature,
                                           qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS-dm-device-list-v1");
        appendFramed(out, userId);
        appendFramed(out, QByteArray::number(version));
        appendFramed(out, QByteArray::number(deviceIds.size()));
        for (const QByteArray& id : deviceIds) appendFramed(out, id);
        appendFramed(out, signature);
        appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    /**
     * @brief How a frame is laid out, inside and out.
     *
     * On the wire a frame is its length, its nonce and its ciphertext, and
     * nothing else: what kind of request or answer it is, its status and its
     * sequence number are sealed with its body. Sealed too is padding, so a
     * frame's length says only roughly how long its body is: at least
     * kMinPaddedPlaintext, then the next power of two up to kPadQuantum, then
     * the next multiple of kPadQuantum.
     *
     * The plaintext is: sequence number (8 bytes), magic (4), status (1),
     * body length (4), body, zeros. Big-endian throughout.
     */
    namespace frame {
        /** @brief Bytes before the body inside a frame. */
        constexpr int kInnerHeaderSize = 8 + 4 + 1 + 4;

        /** @brief The least a frame's plaintext is padded to. */
        constexpr quint32 kMinPaddedPlaintext = 256;

        /** @brief Past this, plaintexts are padded to a multiple of it. */
        constexpr quint32 kPadQuantum = 64u * 1024u;

        /**
         * @brief How long a plaintext of @p length bytes is once padded.
         * @param length Inner header and body together.
         */
        inline quint64 paddedLength(quint64 length) {
            if (length <= kMinPaddedPlaintext) return kMinPaddedPlaintext;
            if (length <= kPadQuantum) {
                quint64 size = kMinPaddedPlaintext;
                while (size < length) size <<= 1;
                return size;
            }
            return (length + kPadQuantum - 1) / kPadQuantum * kPadQuantum;
        }

        /** @brief What every frame binds as associated data: the version it was sealed under. */
        inline QByteArray associatedData() { return QByteArray("SynapSYS-frame-v3", 18); }   // with its terminating zero
    }

    /**
     * @struct RequestHeader
     * @brief The header of one frame.
     *
     * Only bodySize and the nonce travel in clear. Magic and status are read
     * from inside the frame when it is opened, and flags says that it was.
     */
    struct RequestHeader {
        quint32 magic;                  ///< Request type (login, chat, register...); known once opened
        quint8  status;                 ///< Status code for request or response; known once opened
        quint32 bodySize;				///< Size of encrypted body in bytes
        quint8  flags;					///< LAYER_AEAD once the frame has been opened
        quint8  nonce[AEAD_NONCE_SIZE];	///< Nonce used for AEAD encryption

        /**
         * @brief Default constructor initializes all fields to zero.
         */
        RequestHeader() : magic(0), status(0), bodySize(0), flags(0) {
            memset(nonce, 0, AEAD_NONCE_SIZE);
        }
    };

    /**
     * @struct SecureRequest
     * @brief Represents a complete encrypted request with header and body.
     */
    struct SecureRequest {
        RequestHeader header;   ///< Request header
        QByteArray body;        ///< Encrypted payload

        /** @brief Bytes of header in front of the nonce: the body's length. */
        static constexpr int kHeaderSize = sizeof(quint32);

        /**
         * @brief Serializes the SecureRequest to a QByteArray for sending over a socket.
         * @return The body's length, the nonce and the encrypted body.
         */
        QByteArray serialize() const {
            QByteArray data(kHeaderSize + AEAD_NONCE_SIZE + body.size(), Qt::Uninitialized);
            uchar* p = reinterpret_cast<uchar*>(data.data());
            qToBigEndian<quint32>(static_cast<quint32>(body.size()), p);
            memcpy(p + kHeaderSize, header.nonce, AEAD_NONCE_SIZE);
            memcpy(p + kHeaderSize + AEAD_NONCE_SIZE, body.constData(), static_cast<size_t>(body.size()));
            return data;
        }

        /**
         * @brief Parses one SecureRequest starting at a given offset in buffer,
         *        without mutating the buffer.
         *
         * Used to drain several complete requests out of one TCP read without
         * paying for a QByteArray::remove() shift after every single message:
         * callers loop advancing `offset` themselves and do one remove() at the end.
         *
         * @param buffer Buffer containing (potentially several) requests. Not modified.
         * @param offset Byte offset to start parsing at.
         * @param req Output request, populated on success; magic and status
         *        are not known until SecureLayer::openFrame().
         * @param bytesConsumed Set to the byte length of the parsed request on
         *        success. Set to -1 if the header declares a body larger than
         *        @ref kMaxFrameBody, which no amount of further input can fix:
         *        the caller must drop the connection.
         * @return true if a full request was found at offset; false if not enough data yet.
         */
        static bool deserializeAt(const QByteArray& buffer, int offset, SecureRequest& req, int& bytesConsumed) {
            bytesConsumed = 0;
            if (offset < 0 || offset > buffer.size()) return false;

            const qint64 available = static_cast<qint64>(buffer.size()) - offset;
            if (available < kHeaderSize + AEAD_NONCE_SIZE) return false; // header + nonce

            const uchar* data = reinterpret_cast<const uchar*>(buffer.constData()) + offset;
            const quint32 bodySize = qFromBigEndian<quint32>(data);

            // Checked in 64 bits, before the cast: a body size in the top half
            // of the range would otherwise go negative and pass the check below.
            if (bodySize > kMaxFrameBody) {
                bytesConsumed = -1;
                return false;
            }

            const qint64 frameSize = static_cast<qint64>(kHeaderSize) + AEAD_NONCE_SIZE + bodySize;
            if (available < frameSize) return false; // full body not yet available

            req.header = RequestHeader();
            req.header.bodySize = bodySize;
            memcpy(req.header.nonce, data + kHeaderSize, AEAD_NONCE_SIZE);

            req.body = buffer.mid(offset + kHeaderSize + AEAD_NONCE_SIZE, static_cast<int>(bodySize));

            bytesConsumed = static_cast<int>(frameSize);
            return true;
        }

        /**
         * @brief Attempts to deserialize a single SecureRequest from the front of a buffer,
         *        removing the consumed bytes. Unchanged signature and behaviour: kept for any
         *        existing single-message call sites (and to stay compatible with any
         *        server-side copy of this header that calls it directly).
         * @param buffer QByteArray containing incoming data (may contain multiple requests).
         * @param req Output SecureRequest object populated if a full request is present.
         * @return True if a full request was deserialized; false if not enough data yet.
         */
        static bool deserialize(QByteArray &buffer, SecureRequest &req) {
            int consumed = 0;
            if (!deserializeAt(buffer, 0, req, consumed)) return false;
            buffer.remove(0, consumed);
            return true;
        }
    };
}
