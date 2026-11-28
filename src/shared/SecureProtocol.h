/**
 * @file SecureProtocol.h
 * @brief Wire protocol shared by client and server: magic values, signed transcripts, frames.
 *
 * Byte-identical in both repositories (src/shared/SHA256SUMS). Frame shapes and rules: docs/PROTOCOL.md.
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
//              0x10 = server -> client response
//              0x20 = server -> one or more clients, unasked (a push or a broadcast)
//   CATEGORY - one byte per feature area (see list below)
//   SEQ      - 2-byte sequence number, unique within DIR+CATEGORY
// Each define's comment is "direction | values carried"; docs/PROTOCOL.md has the rest.
//
// Categories:
//   0x00 connection        0x01 auth              0x02 registration      0x03 profile/account
//   0x04 chat/messaging    0x05 channels          0x06 presence          0x07 typing
//   0x08 system/errors     0x09 attachments       0x0A GIF search        0x0B roles and invites
//   0x0C server settings   0x0D emoji/stickers    0x0E threads           0x0F polls and forms
//   0x10 rules/announce    0x11 forums            0x12 docs              0x13 lists
//   0x14 media             0x15 calendars         0x16 scheduling        0x17 server templates
//   0x18 reflexes          0x19 calls             0x1A roles channels    0x1B watch together
//   0x1C plexus            0x1D plexus hub        0xAA recovery (seed)   0xBB backup recovery
//   0xCC message edit/delete                      0xDD user management   0xEE DM / E2E crypto
//   0xFA avatars
// ============================================================================

// --- Connection (0x00) -------------------------------------------------------
#define MAGIC_SERVER_INFO_REQUEST       0x00000001  // client -> server | first frame after key agreement: empty
#define MAGIC_SERVER_INFO               0x10000001  // server -> client | identityKey, signature, serverName, icon

// --- Auth (0x01) -------------------------------------------------------------
#define MAGIC_LOGIN                     0x00010001  // client -> server | username, password, resume, apoptosis?, apoptosisOwn?; see LoginCredential.h
#define MAGIC_LOGIN_RESPONSE            0x10010001  // server -> client | with apoptosis {state, own, usedMs}, localPurge, wipeMark, erased
#define MAGIC_LOGOUT                    0x00010002  // client -> server
#define MAGIC_LOGIN_SALT                0x00010003  // client -> server | username
#define MAGIC_LOGIN_SALT_RESPONSE       0x10010003  // server -> client | salt; a name nobody has gets a salt too
#define MAGIC_LOGIN_RESUME              0x00010004  // client -> server | token

// --- Registration (0x02) -----------------------------------------------------
#define MAGIC_REGISTER                  0x00020001  // client -> server
#define MAGIC_REGISTER_RESPONSE         0x10020001  // server -> client

// --- Profile / account (0x03) ------------------------------------------------
#define MAGIC_UPDATE                    0x00030001  // client -> server | text-based profile update
#define MAGIC_UPDATE_BIN                0x00030002  // client -> server | binary (avatar, etc.)
#define MAGIC_UPDATE_RESPONSE           0x10030001  // server -> client | result of either update above
#define MAGIC_ACCOUNT_DELETE            0x00030003  // client -> server | current, removeMessages, removeMetadata
#define MAGIC_ACCOUNT_DELETE_RESPONSE   0x10030003  // server -> client | status; the session is logged out after success
#define MAGIC_BLOCK_SET                 0x00030004  // client -> server | userId, blocked
#define MAGIC_BLOCK_SET_RESPONSE        0x10030004  // server -> client | status, userId
#define MAGIC_BLOCKS_CHANGED            0x20030004  // server -> every session of the account | userId, blocked, at
#define MAGIC_APOPTOSIS_SET             0x00030005  // client -> server | current, code, own
#define MAGIC_APOPTOSIS_SET_RESPONSE    0x10030005  // server -> client | status, apoptosis
#define MAGIC_APOPTOSIS_REMOVE          0x00030006  // client -> server | current
#define MAGIC_APOPTOSIS_REMOVE_RESPONSE 0x10030006  // server -> client | status, apoptosis

// --- Chat / messaging (0x04) -------------------------------------------------
#define MAGIC_CHAT_SEND                 0x00040001  // client -> server | send a message
#define MAGIC_CHAT_MESSAGE              0x10040001  // server -> client | single incoming message
#define MAGIC_CHAT_HISTORY              0x10040002  // server -> client | recent history push after login
#define MAGIC_CHANNEL_HISTORY           0x10040003  // server -> client | message history for a channel

// --- Channels (0x05) ---------------------------------------------------------
#define MAGIC_CHANNEL_UPDATE            0x00050001  // client -> server
#define MAGIC_CHANNEL_UNREAD_QUERY      0x00050002  // client -> server | per channel: what arrived after a given message. Nothing is stored
#define MAGIC_CHANNEL_RESPONSE          0x10050001  // server -> client
#define MAGIC_CHANNEL_UNREAD_RESPONSE   0x10050002  // server -> client | newest id and the messages after the given one, per channel
#define MAGIC_CHANNEL_STRUCTURE         0x10050003  // server -> logged-in clients | the channel tree with keys, after it changed
#define MAGIC_CHANNEL_VIEWERS           0x00050004  // client -> server | channelId
#define MAGIC_CHANNEL_VIEWERS_RESPONSE  0x10050004  // server -> client | channelId, all: true or channelId, viewers: [...] or channelId, hidden: [...]

// --- Presence (0x06) ---------------------------------------------------------
#define MAGIC_USER_LIST_UPDATE          0x10060001  // server -> client | activeUsers, inactiveUsers
#define MAGIC_USER_STATUS_UPDATE        0x10060002  // retired, never sent
#define MAGIC_USER_LIST_DELTA           0x10060004  // server -> client | changed, removed
#define MAGIC_PRESENCE_SET              0x00060003  // client -> server | choice?, away?; see Presence.h
#define MAGIC_PRESENCE_CHOICE           0x10060003  // server -> every session of the account | choice
#define MAGIC_VIEWING                   0x00060005  // client -> server | channelId

// --- Typing indicators (0x07) ------------------------------------------------
#define MAGIC_TYPING_START              0x00070001  // client -> server
#define MAGIC_TYPING_STOP               0x00070002  // client -> server
#define MAGIC_TYPING_INDICATOR          0x10070001  // server -> client | relayed to other participants

// --- System / errors (0x08) --------------------------------------------------
#define MAGIC_SYSTEM_MESSAGE            0x10080001  // server -> client | announcements, etc.
#define MAGIC_ERROR                     0xFFFFFFFF  // server -> client | error (fatal, or a kick; a sentinel outside the layout)
#define MAGIC_ERROR_UNREACHABLE         0xFFFFFFFE  // local | server unreachable (a sentinel outside the layout)

// --- Attachments (0x09) ------------------------------------------------------
#define MAGIC_ATTACH_BEGIN               0x00090001  // client -> server | ref, size, scope: "channel"|"dm"|"hub", toUserId
#define MAGIC_ATTACH_BEGIN_RESPONSE      0x10090001  // server -> client | ref, attachmentId, chunkSize, chunkCount
#define MAGIC_ATTACH_CHUNK               0x00090002  // client -> server | attachmentId, index, data
#define MAGIC_ATTACH_CHUNK_RESPONSE      0x10090002  // server -> client | attachmentId, index, stored? (true after the last)
#define MAGIC_ATTACH_FETCH               0x00090003  // client -> server | attachmentId, index
#define MAGIC_ATTACH_FETCH_RESPONSE      0x10090003  // server -> client | attachmentId, index, chunkCount, size, data
#define MAGIC_ATTACH_RELEASE             0x00090004  // client -> server | attachmentId

// --- GIF search (0x0A) -------------------------------------------------------
#define MAGIC_GIF_SEARCH                 0x000A0001  // client -> server | ref, q, page; an empty q is trending
#define MAGIC_GIF_SEARCH_RESPONSE        0x100A0001  // server -> client | ref, q, page, hasNext, results: [{...}]
#define MAGIC_GIF_MEDIA                  0x000A0002  // client -> server | ids: [...], full: previews, or the file to send
#define MAGIC_GIF_MEDIA_RESPONSE         0x100A0002  // server -> client | id, full, data

// --- Roles and invites (0x0B) ------------------------------------------------
#define MAGIC_ROLE_MANAGE                0x000B0001  // client -> server | action: create|update|delete|reorder, ...
#define MAGIC_ROLE_MANAGE_RESPONSE       0x100B0001  // server -> client | status, roleId
#define MAGIC_ROLE_LIST                  0x100B0002  // server -> client | roles: [RoleDef...]
#define MAGIC_INVITE_CREATE              0x000B0003  // client -> server | hours
#define MAGIC_INVITE_CREATE_RESPONSE     0x100B0003  // server -> client | code, expiresAt
#define MAGIC_AUDIT_LOG_REQUEST          0x000B0004  // client -> server | ref?, before?, limit?, group?, action?, actorId?; View Audit Log only
#define MAGIC_AUDIT_LOG_RESPONSE         0x100B0004  // server -> client | ref, entries: [...], hasMore
#define MAGIC_INVITE_PAUSE               0x000B0005  // client -> server | action: pause, minutes: 0 = until resumed, else at most a day or action: resume
#define MAGIC_INVITE_PAUSE_RESPONSE      0x100B0005  // server -> client | status, paused, until, indefinite, by
#define MAGIC_INVITE_PAUSE_CHANGED       0x200B0005  // server -> holders of Create Invites or Ban Members | paused, until, indefinite, by
#define MAGIC_INVITE_PAUSE_GET           0x000B0006  // client -> server | Create Invites or Ban Members: empty
#define MAGIC_INVITE_PAUSE_GET_RESPONSE  0x100B0006  // server -> client | status, paused, until, indefinite, by
#define MAGIC_INVITE_LIST                0x000B0007  // client -> server | Create Invites: empty
#define MAGIC_INVITE_LIST_RESPONSE       0x100B0007  // server -> client | status, invites: [{code, createdAt, expiresAt, by}]; unused, unexpired only
#define MAGIC_INVITES_CHANGED            0x200B0007  // server -> holders of Create Invites | invites: [...] as the list answers it
#define MAGIC_INVITE_REVOKE              0x000B0008  // client -> server | code
#define MAGIC_INVITE_REVOKE_RESPONSE     0x100B0008  // server -> client | status, code

// --- Server settings (0x0C) --------------------------------------------------
#define MAGIC_SETTINGS_REQUEST           0x000C0001  // client -> server | administrators: empty
#define MAGIC_SETTINGS_RESPONSE          0x100C0001  // server -> client | status, settings: {name: {value, min, max, default}}
#define MAGIC_SETTINGS_UPDATE            0x000C0002  // client -> server | name, value
#define MAGIC_SETTINGS_UPDATE_RESPONSE   0x100C0002  // server -> client | status, settings
#define MAGIC_SETTINGS_CHANGED           0x200C0002  // server -> all clients | limits: {name: value}
#define MAGIC_SERVER_PROFILE_UPDATE          0x000C0003  // client -> server | name?, motd?, picture? ("" removes), still? (with a GIF)
#define MAGIC_SERVER_PROFILE_UPDATE_RESPONSE 0x100C0003  // server -> client | status
#define MAGIC_SERVER_PROFILE_CHANGED         0x200C0003  // server -> all clients | name, motd, icon?, animated (hash hex or ""); no icon = unchanged
#define MAGIC_SERVER_PICTURE_REQUEST         0x000C0004  // client -> server | hash
#define MAGIC_SERVER_PICTURE_RESPONSE        0x100C0004  // server -> client | hash, gif

// --- Server emoji and stickers (0x0D) ----------------------------------------
#define MAGIC_EXPRESSION_ADD             0x000D0001  // client -> server | kind, name, image
#define MAGIC_EXPRESSION_ADD_RESPONSE    0x100D0001  // server -> client | status, expression
#define MAGIC_EXPRESSION_RENAME          0x000D0002  // client -> server | id, name
#define MAGIC_EXPRESSION_RENAME_RESPONSE 0x100D0002  // server -> client | status, expression
#define MAGIC_EXPRESSION_DELETE          0x000D0003  // client -> server | id
#define MAGIC_EXPRESSION_DELETE_RESPONSE 0x100D0003  // server -> client | status, id
#define MAGIC_EXPRESSIONS_CHANGED        0x200D0001  // server -> all clients | expressions: [...]

// --- Threads (0x0E) ----------------------------------------------------------
#define MAGIC_THREAD_CREATE              0x000E0001  // client -> server | channelId, name, messageId?, private?, roles?, members?
#define MAGIC_THREAD_CREATE_RESPONSE     0x100E0001  // server -> client | status, thread
#define MAGIC_THREAD_LIST                0x000E0002  // client -> server | channelId, offset? or channelId, ids: [threadId, ...] (1..50)
#define MAGIC_THREAD_LIST_RESPONSE       0x100E0002  // server -> client | status, channelId, offset, threads, more or status, channelId, byId: true, threads
#define MAGIC_THREAD_RENAME              0x000E0003  // client -> server | threadId, name
#define MAGIC_THREAD_RENAME_RESPONSE     0x100E0003  // server -> client | status, threadId
#define MAGIC_THREAD_DELETE              0x000E0004  // client -> server | threadId
#define MAGIC_THREAD_DELETE_RESPONSE     0x100E0004  // server -> client | status, threadId
#define MAGIC_THREAD_FOLLOW              0x000E0005  // client -> server | threadId, on
#define MAGIC_THREAD_FOLLOW_RESPONSE     0x100E0005  // server -> client | status, thread
#define MAGIC_THREAD_LOCK                0x000E0006  // client -> server | threadId, on
#define MAGIC_THREAD_LOCK_RESPONSE       0x100E0006  // server -> client | status, threadId
#define MAGIC_THREAD_ARCHIVE             0x000E0007  // client -> server | threadId, on; archived, nobody writes in it
#define MAGIC_THREAD_ARCHIVE_RESPONSE    0x100E0007  // server -> client | status, threadId
#define MAGIC_THREAD_TO_FORUM            0x000E0008  // client -> server | threadId, forumId, tags
#define MAGIC_THREAD_TO_FORUM_RESPONSE   0x100E0008  // server -> client | status, threadId, forumId, postId
#define MAGIC_THREAD_AUDIENCE            0x000E0009  // client -> server | threadId, roles, members; one put in it by name: {threadId, leave: true}
#define MAGIC_THREAD_AUDIENCE_RESPONSE   0x100E0009  // server -> client | status, threadId: ROLE_NOT_FOUND, USER_NOT_FOUND
#define MAGIC_THREAD_UPDATE              0x200E0001  // server -> clients that see the channel | op, thread or op: "deleted", threadId, channelId

// --- Polls and forms (0x0F) --------------------------------------------------
#define MAGIC_CARD_CREATE                0x000F0001  // client -> server | channelId, kind, content, spec, closesIn
#define MAGIC_CARD_CREATE_RESPONSE       0x100F0001  // server -> client | status, messageId
#define MAGIC_CARD_VOTE                  0x000F0002  // client -> server | messageId, picks: [i] ([] takes the vote back)
#define MAGIC_CARD_VOTE_RESPONSE         0x100F0002  // server -> client | status, messageId, channelId, card
#define MAGIC_CARD_CLOSE                 0x000F0003  // client -> server | messageId
#define MAGIC_CARD_CLOSE_RESPONSE        0x100F0003  // server -> client | status, messageId
#define MAGIC_CARD_SUBMIT                0x000F0004  // client -> server | messageId, answers: [{q, text|picks|number|date|scale}]
#define MAGIC_CARD_SUBMIT_RESPONSE       0x100F0004  // server -> client | status, messageId, channelId, card
#define MAGIC_CARD_MINE                  0x000F0005  // client -> server | messageId
#define MAGIC_CARD_MINE_RESPONSE         0x100F0005  // server -> client | status, messageId, answers | null
#define MAGIC_CARD_ANSWERS               0x000F0006  // client -> server | messageId, offset?
#define MAGIC_CARD_ANSWERS_RESPONSE      0x100F0006  // server -> client | status, messageId, channelId, offset, responses: [{...}], more, total
#define MAGIC_CARD_UPDATE                0x200F0001  // server -> clients that see the channel | channelId, messageId, card (no "mine"/"answered")

// --- Rules and announcements (0x10) ------------------------------------------
#define MAGIC_RULES_GET                  0x00100001  // client -> server | View Channel on the rules channel: empty
#define MAGIC_RULES_GET_RESPONSE         0x10100001  // server -> client | status, channelId, version, requiredVersion, content, updatedBy, updatedAt, history, agreedVersion, mustAgree, agreed
#define MAGIC_RULES_SAVE                 0x00100002  // client -> server | channelId, content, reagree
#define MAGIC_RULES_SAVE_RESPONSE        0x10100002  // server -> client | status, version
#define MAGIC_RULES_AGREE                0x00100003  // client -> server | version (the current one)
#define MAGIC_RULES_AGREE_RESPONSE       0x10100003  // server -> client | status, version
#define MAGIC_POST_ARCHIVE               0x00100004  // client -> server | channelId
#define MAGIC_POST_ARCHIVE_RESPONSE      0x10100004  // server -> client | status, channelId, months: [{...}], posters: [roleId]
#define MAGIC_POST_SCHEDULE              0x00100005  // client -> server | groupId? (an edit), publishAt (ms), posts: [{...}]
#define MAGIC_POST_SCHEDULE_RESPONSE     0x10100005  // server -> client | status, groupId
#define MAGIC_POST_SCHEDULED             0x00100006  // client -> server | channelId, groupId?
#define MAGIC_POST_SCHEDULED_RESPONSE    0x10100006  // server -> client | status, channelId, posts: [ScheduledPost + channels: [channelId]]
#define MAGIC_POST_SCHEDULE_CANCEL       0x00100007  // client -> server | groupId
#define MAGIC_POST_SCHEDULE_CANCEL_RESPONSE 0x10100007 // server -> client | status, groupId
#define MAGIC_POST_ACK                   0x00100008  // client -> server | messageId
#define MAGIC_POST_ACK_RESPONSE          0x10100008  // server -> client | status, messageId, count
#define MAGIC_POST_ACKS                  0x00100009  // client -> server | messageId
#define MAGIC_POST_ACKS_RESPONSE         0x10100009  // server -> client | status, messageId, channelId, count, total, mine, missing? [...], remindedAt?
#define MAGIC_POST_REMIND                0x0010000A  // client -> server | messageId
#define MAGIC_POST_REMIND_RESPONSE       0x1010000A  // server -> client | status, messageId, reminded
#define MAGIC_RULES_UPDATE               0x20100001  // server -> all clients | channelId, version, requiredVersion
#define MAGIC_POST_SCHEDULED_UPDATE      0x20100002  // server -> who may post or manage posts there | channelId
#define MAGIC_POST_ACK_UPDATE            0x20100003  // server -> those who see the channel | channelId, messageId, count
#define MAGIC_POST_REMINDER              0x20100004  // server -> a member reminded | channelId, messageId, authorId, content

// --- Forums (0x11) -----------------------------------------------------------
#define MAGIC_FORUM_LIST                 0x00110001  // client -> server | channelId, sort: activity|newest|unanswered, tag?, query?, offset?, for?: "pick"
#define MAGIC_FORUM_LIST_RESPONSE        0x10110001  // server -> client | status, channelId, sort, tag, query, offset, posts: [...], more, total, solved, for?
#define MAGIC_FORUM_POST                 0x00110002  // client -> server | postId
#define MAGIC_FORUM_POST_RESPONSE        0x10110002  // server -> client | status, post: message, thread: Thread, participants: [userId]
#define MAGIC_FORUM_SOLVE                0x00110003  // client -> server | postId, solutionId ("0" reopens)
#define MAGIC_FORUM_SOLVE_RESPONSE       0x10110003  // server -> client | status, postId
#define MAGIC_FORUM_TAGS                 0x00110004  // client -> server | postId, tags: [tagId]
#define MAGIC_FORUM_TAGS_RESPONSE        0x10110004  // server -> client | status, postId
#define MAGIC_FORUM_SETTINGS_GET         0x00110005  // client -> server | channelId
#define MAGIC_FORUM_SETTINGS_GET_RESPONSE 0x10110005 // server -> client | status, channelId, content ("" for none), tagIds, qa, posts, solved
#define MAGIC_FORUM_SETTINGS_SAVE        0x00110006  // client -> server | channelId, content, tagIds, qa
#define MAGIC_FORUM_SETTINGS_SAVE_RESPONSE 0x10110006 // server -> client | status, channelId
#define MAGIC_FORUM_VOTE                 0x00110007  // client -> server | replyId, on
#define MAGIC_FORUM_VOTE_RESPONSE        0x10110007  // server -> client | status, replyId, votes, voted
#define MAGIC_FORUM_LOCK                 0x00110008  // client -> server | postId, locked
#define MAGIC_FORUM_LOCK_RESPONSE        0x10110008  // server -> client | status, postId
#define MAGIC_FORUM_DUPLICATE            0x00110009  // client -> server | postId, originalId ("0" reopens)
#define MAGIC_FORUM_DUPLICATE_RESPONSE   0x10110009  // server -> client | status, postId
#define MAGIC_FORUM_MERGE                0x0011000A  // client -> server | postId, intoId
#define MAGIC_FORUM_MERGE_RESPONSE       0x1011000A  // server -> client | status, postId, intoId, moved
#define MAGIC_FORUM_SIMILAR              0x0011000B  // client -> server | channelId, title (8..200 characters, never kept)
#define MAGIC_FORUM_SIMILAR_RESPONSE     0x1011000B  // server -> client | status, channelId, title, posts: [message] (at most 5)
#define MAGIC_FORUM_UPDATE               0x20110001  // server -> those who see the forum | channelId, postId, card: PostState
#define MAGIC_FORUM_SETTINGS_UPDATE      0x20110002  // server -> those who see the forum | channelId
#define MAGIC_FORUM_VOTES                0x20110003  // server -> those who see the forum | channelId, postId, replyId, votes

// --- Docs (0x12) -------------------------------------------------------------
#define MAGIC_DOCS_LIST                  0x00120001  // client -> server | channelId
#define MAGIC_DOCS_LIST_RESPONSE         0x10120001  // server -> client | status, channelId, pages: [PageInfo], editors: [roleId]
#define MAGIC_DOCS_PAGE                  0x00120002  // client -> server | pageId
#define MAGIC_DOCS_PAGE_RESPONSE         0x10120002  // server -> client | status, page: PageInfo, content, versions: [...] (newest few), versionCount
#define MAGIC_DOCS_CREATE                0x00120003  // client -> server | channelId, parentId ("0" for the top), title, content, attachments?: [id]
#define MAGIC_DOCS_CREATE_RESPONSE       0x10120003  // server -> client | status, channelId, pageId
#define MAGIC_DOCS_SAVE                  0x00120004  // client -> server | pageId, baseVersion, title, content, attachments?: [id]
#define MAGIC_DOCS_SAVE_RESPONSE         0x10120004  // server -> client | status, pageId, version
#define MAGIC_DOCS_LOCK                  0x00120005  // client -> server | pageId, on
#define MAGIC_DOCS_LOCK_RESPONSE         0x10120005  // server -> client | status, pageId, on, seconds
#define MAGIC_DOCS_MOVE                  0x00120006  // client -> server | pageId, parentId, index
#define MAGIC_DOCS_MOVE_RESPONSE         0x10120006  // server -> client | status, pageId
#define MAGIC_DOCS_HISTORY               0x00120007  // client -> server | pageId, offset?
#define MAGIC_DOCS_HISTORY_RESPONSE      0x10120007  // server -> client | status, pageId, offset, versions: [VersionInfo], more, total
#define MAGIC_DOCS_VERSION               0x00120008  // client -> server | pageId, version
#define MAGIC_DOCS_VERSION_RESPONSE      0x10120008  // server -> client | status, pageId, version: VersionInfo, title, content
#define MAGIC_DOCS_RESTORE               0x00120009  // client -> server | pageId, version, baseVersion
#define MAGIC_DOCS_RESTORE_RESPONSE      0x10120009  // server -> client | status, pageId, version
#define MAGIC_DOCS_DELETE                0x0012000A  // client -> server | pageId
#define MAGIC_DOCS_DELETE_RESPONSE       0x1012000A  // server -> client | status, pageId, removed
#define MAGIC_DOCS_ACCESS                0x0012000B  // client -> server | pageId, rows: [AccessRow]
#define MAGIC_DOCS_ACCESS_RESPONSE       0x1012000B  // server -> client | status, pageId
#define MAGIC_DOCS_TEMPLATES             0x0012000C  // client -> server | channelId
#define MAGIC_DOCS_TEMPLATES_RESPONSE    0x1012000C  // server -> client | status, channelId, templates: [Template]
#define MAGIC_DOCS_TEMPLATE_SAVE         0x0012000D  // client -> server | channelId, title, content, both sealed
#define MAGIC_DOCS_TEMPLATE_SAVE_RESPONSE 0x1012000D // server -> client | status, channelId, templateId
#define MAGIC_DOCS_TEMPLATE_DELETE       0x0012000E  // client -> server | templateId
#define MAGIC_DOCS_TEMPLATE_DELETE_RESPONSE 0x1012000E // server -> client | status, templateId
#define MAGIC_DOCS_COMMENTS              0x0012000F  // client -> server | pageId, after?
#define MAGIC_DOCS_COMMENTS_RESPONSE     0x1012000F  // server -> client | status, pageId, comments: [Comment], more, after
#define MAGIC_DOCS_COMMENT_ADD           0x00120010  // client -> server | pageId, threadId ("0" for new), kind, content (sealed)
#define MAGIC_DOCS_COMMENT_ADD_RESPONSE  0x10120010  // server -> client | status, pageId, commentId
#define MAGIC_DOCS_COMMENT_RESOLVE       0x00120011  // client -> server | commentId, resolved
#define MAGIC_DOCS_COMMENT_RESOLVE_RESPONSE 0x10120011 // server -> client | status, commentId
#define MAGIC_DOCS_COMMENT_DELETE        0x00120012  // client -> server | commentId
#define MAGIC_DOCS_COMMENT_DELETE_RESPONSE 0x10120012 // server -> client | status, commentId
#define MAGIC_DOCS_SUGGESTION_SETTLE     0x00120013  // client -> server | commentId, accepted; accepting saves the page first
#define MAGIC_DOCS_SUGGESTION_SETTLE_RESPONSE 0x10120013 // server -> client | status, commentId
#define MAGIC_DOCS_UPDATE                0x20120001  // server -> those who see the channel | channelId, change, ...

// --- Lists (0x13) ------------------------------------------------------------
#define MAGIC_LIST_GET                   0x00130001  // client -> server | channelId
#define MAGIC_LIST_GET_RESPONSE          0x10130001  // server -> client | status, channelId, settings, columnIds, labelIds, items: [...]
#define MAGIC_LIST_ITEM                  0x00130002  // client -> server | itemId
#define MAGIC_LIST_ITEM_RESPONSE         0x10130002  // server -> client | status, channelId, item: ItemInfo, content, activity: [Activity]
#define MAGIC_LIST_CREATE                0x00130003  // client -> server | channelId, column, title, content, checks: [...], label?, assignee?, due?, repeat?
#define MAGIC_LIST_CREATE_RESPONSE       0x10130003  // server -> client | status, channelId, itemId
#define MAGIC_LIST_EDIT                  0x00130004  // client -> server | itemId, title?, content? and checks?, label?, assignee?, due?, repeat?, threadName?
#define MAGIC_LIST_EDIT_RESPONSE         0x10130004  // server -> client | status, itemId
#define MAGIC_LIST_MOVE                  0x00130005  // client -> server | itemId, column, index
#define MAGIC_LIST_MOVE_RESPONSE         0x10130005  // server -> client | status, itemId
#define MAGIC_LIST_CHECK                 0x00130006  // client -> server | itemId, index, done
#define MAGIC_LIST_CHECK_RESPONSE        0x10130006  // server -> client | status, itemId
#define MAGIC_LIST_VOTE                  0x00130007  // client -> server | itemId, on
#define MAGIC_LIST_VOTE_RESPONSE         0x10130007  // server -> client | status, itemId
#define MAGIC_LIST_DELETE                0x00130008  // client -> server | itemId
#define MAGIC_LIST_DELETE_RESPONSE       0x10130008  // server -> client | status, itemId
#define MAGIC_LIST_THREAD                0x00130009  // client -> server | itemId, name
#define MAGIC_LIST_THREAD_RESPONSE       0x10130009  // server -> client | status, itemId, threadId
#define MAGIC_LIST_SETTINGS_SAVE         0x0013000A  // client -> server | channelId, content, columnIds, labelIds
#define MAGIC_LIST_SETTINGS_SAVE_RESPONSE 0x1013000A // server -> client | status, channelId
#define MAGIC_LIST_TEMPLATES             0x0013000B  // client -> server | channelId
#define MAGIC_LIST_TEMPLATES_RESPONSE    0x1013000B  // server -> client | status, channelId, templates: [{id, template, createdBy}]
#define MAGIC_LIST_TEMPLATE_SAVE         0x0013000C  // client -> server | channelId, template
#define MAGIC_LIST_TEMPLATE_SAVE_RESPONSE 0x1013000C // server -> client | status, templateId
#define MAGIC_LIST_TEMPLATE_DELETE       0x0013000D  // client -> server | channelId, templateId
#define MAGIC_LIST_TEMPLATE_DELETE_RESPONSE 0x1013000D // server -> client | status, templateId
#define MAGIC_LIST_TEMPLATE_APPLY        0x0013000E  // client -> server | channelId, content, columnIds, labelIds, items: [{...}]
#define MAGIC_LIST_TEMPLATE_APPLY_RESPONSE 0x1013000E // server -> client | status, channelId
#define MAGIC_LIST_UPDATE                0x20130001  // server -> those who see the list | channelId, change, ...

// --- Calendars (0x15) --------------------------------------------------------
#define MAGIC_EVENT_LIST                 0x00150001  // client -> server | channelId, from, to (at most 62 days)
#define MAGIC_EVENT_LIST_RESPONSE        0x10150001  // server -> client | status, channelId, from, to, events: [...], rsvps: [{...}], mine: [{...}]
#define MAGIC_EVENT_GET                  0x00150002  // client -> server | eventId, occurrence
#define MAGIC_EVENT_GET_RESPONSE         0x10150002  // server -> client | status, event, content, occurrence, going, maybe, cant, counts, mine?, mayReadAnswers, threadReplies?
#define MAGIC_EVENT_CREATE               0x00150003  // client -> server | channelId, title, content, start, end, allDay, repeat, until?, zone, colour, placeChannelId?, placeRoomId?, spec?
#define MAGIC_EVENT_CREATE_RESPONSE      0x10150003  // server -> client | status, channelId, eventId
#define MAGIC_EVENT_EDIT                 0x00150004  // client -> server | eventId, and what CREATE takes but channelId
#define MAGIC_EVENT_EDIT_RESPONSE        0x10150004  // server -> client | status, eventId
#define MAGIC_EVENT_DELETE               0x00150005  // client -> server | eventId
#define MAGIC_EVENT_DELETE_RESPONSE      0x10150005  // server -> client | status, eventId
#define MAGIC_EVENT_RSVP                 0x00150006  // client -> server | eventId, occurrence, status: going|maybe|cant|"" (taken back), answers?
#define MAGIC_EVENT_RSVP_RESPONSE        0x10150006  // server -> client | status, eventId, occurrence
#define MAGIC_EVENT_ANSWERS              0x00150007  // client -> server | eventId, occurrence, offset?
#define MAGIC_EVENT_ANSWERS_RESPONSE     0x10150007  // server -> client | status, eventId, occurrence, offset, responses: [{...}], total
#define MAGIC_EVENT_THREAD               0x00150008  // client -> server | eventId, name
#define MAGIC_EVENT_THREAD_RESPONSE      0x10150008  // server -> client | status, eventId, threadId
#define MAGIC_EVENT_UPDATE               0x20150001  // server -> those who see the calendar | channelId, change, ...

// --- Scheduling (0x16) -------------------------------------------------------
#define MAGIC_SCHED_GET                  0x00160001  // client -> server | channelId
#define MAGIC_SCHED_GET_RESPONSE         0x10160001  // server -> client | status, channelId, poll?, counts, answers, answersComplete, mine?, answered, notYet, notYetCount, history, mayChange
#define MAGIC_SCHED_CREATE               0x00160002  // client -> server | channelId, title, zone, firstDay: yyyy-MM-dd, days, from, to, closesAt?
#define MAGIC_SCHED_CREATE_RESPONSE      0x10160002  // server -> client | status, channelId, pollId
#define MAGIC_SCHED_ANSWER               0x00160003  // client -> server | pollId, free: base64 bitmap
#define MAGIC_SCHED_ANSWER_RESPONSE      0x10160003  // server -> client | status, pollId
#define MAGIC_SCHED_CLOSE                0x00160004  // client -> server | pollId
#define MAGIC_SCHED_CLOSE_RESPONSE       0x10160004  // server -> client | status, pollId
#define MAGIC_SCHED_REMIND               0x00160005  // client -> server | pollId
#define MAGIC_SCHED_REMIND_RESPONSE      0x10160005  // server -> client | status, pollId, remindedAt
#define MAGIC_SCHED_UPDATE               0x20160001  // server -> those who see the channel | channelId, change, ...
#define MAGIC_SCHED_REMINDED             0x20160002  // server -> those who may answer in the channel and have not | channelId, pollId, title, askedBy

// --- Server templates (0x17) -------------------------------------------------
#define MAGIC_TEMPLATE_STATE             0x00170001  // client -> server | the owner: empty
#define MAGIC_TEMPLATE_STATE_RESPONSE    0x10170001  // server -> client | status, replaceAllowed
#define MAGIC_TEMPLATE_IMPORT            0x00170002  // client -> server | a Plan (Template.h)
#define MAGIC_TEMPLATE_IMPORT_RESPONSE   0x10170002  // server -> client | status, roles, categories, channels: {ref: id}, replaced

// --- Reflexes (0x18) ---------------------------------------------------------
#define MAGIC_REFLEX_LIST                0x00180001  // client -> server | empty
#define MAGIC_REFLEX_LIST_RESPONSE       0x10180001  // server -> client | status, reflexes: [summary], pausedAll, limit
#define MAGIC_REFLEX_GET                 0x00180002  // client -> server | id
#define MAGIC_REFLEX_GET_RESPONSE        0x10180002  // server -> client | status, id, definition, summary
#define MAGIC_REFLEX_SAVE                0x00180003  // client -> server | id?, definition, enabled, picture?, confirmEveryone?, ref?
#define MAGIC_REFLEX_SAVE_RESPONSE       0x10180003  // server -> client | status, id, ref?
#define MAGIC_REFLEX_DELETE              0x00180004  // client -> server | id
#define MAGIC_REFLEX_DELETE_RESPONSE     0x10180004  // server -> client | status, id
#define MAGIC_REFLEX_ENABLE              0x00180005  // client -> server | id, enabled, confirmEveryone?
#define MAGIC_REFLEX_ENABLE_RESPONSE     0x10180005  // server -> client | status, id, enabled
#define MAGIC_REFLEX_PAUSE_ALL           0x00180006  // client -> server | paused
#define MAGIC_REFLEX_PAUSE_ALL_RESPONSE  0x10180006  // server -> client | status, paused
#define MAGIC_REFLEX_CHANGED             0x20180001  // server -> everyone online with Manage Reflexes | reflexes: [summary], pausedAll, limit
#define MAGIC_REFLEX_NOTICE              0x20180002  // server -> everyone online with Manage Reflexes | id, name, reason, args
#define MAGIC_REFLEX_COMMANDS            0x00180007  // client -> server | channelId
#define MAGIC_REFLEX_COMMANDS_RESPONSE   0x10180007  // server -> client | status, channelId, commands: [{name, description, options}]
#define MAGIC_REFLEX_COMMAND             0x00180008  // client -> server | channelId, name, options: empty
#define MAGIC_REFLEX_COMMAND_RESPONSE    0x10180008  // server -> client | status, name
#define MAGIC_REFLEX_ACTIONS             0x00180009  // client -> server | empty
#define MAGIC_REFLEX_ACTIONS_RESPONSE    0x10180009  // server -> client | status, messages: [{id, label}], members: [{id, label}]
#define MAGIC_REFLEX_ACTION              0x0018000A  // client -> server | id, messageId or id, userId
#define MAGIC_REFLEX_ACTION_RESPONSE     0x1018000A  // server -> client | status, id
#define MAGIC_REFLEX_EPHEMERAL           0x20180003  // server -> the one who used it | channelId, reflex: {id, name, picture}, text, at, invocation?
#define MAGIC_REFLEX_TEST                0x0018000B  // client -> server | definition, pretend: {member?, options?, text?}
#define MAGIC_REFLEX_TEST_RESPONSE       0x1018000B  // server -> client | status, results: [{where, step?, what, args, text?}]
#define MAGIC_REFLEX_HISTORY             0x0018000C  // client -> server | id; no id for the last runs of every reflex
#define MAGIC_REFLEX_HISTORY_RESPONSE    0x1018000C  // server -> client | status, id, runs: [{...}]
#define MAGIC_REFLEX_STOP_RUN            0x0018000D  // client -> server | id, runId
#define MAGIC_REFLEX_STOP_RUN_RESPONSE   0x1018000D  // server -> client | status, id, runId
#define MAGIC_REFLEX_RUN_AGAIN           0x0018000E  // client -> server | id, runId
#define MAGIC_REFLEX_RUN_AGAIN_RESPONSE  0x1018000E  // server -> client | status, id
#define MAGIC_REFLEX_RUN_NOW             0x0018000F  // client -> server | id
#define MAGIC_REFLEX_RUN_NOW_RESPONSE    0x1018000F  // server -> client | status, id
#define MAGIC_REFLEX_VERSIONS            0x00180010  // client -> server | id
#define MAGIC_REFLEX_VERSIONS_RESPONSE   0x10180010  // server -> client | status, id, versions: [{n, at, saver, enabled, changes}]
#define MAGIC_REFLEX_VERSION             0x00180011  // client -> server | id, n
#define MAGIC_REFLEX_VERSION_RESPONSE    0x10180011  // server -> client | status, id, n, definition, enabled
#define MAGIC_REFLEX_RESTORE             0x00180012  // client -> server | id, n, confirmEveryone?
#define MAGIC_REFLEX_RESTORE_RESPONSE    0x10180012  // server -> client | status, id
#define MAGIC_REFLEX_VALUES              0x00180013  // client -> server | empty
#define MAGIC_REFLEX_VALUES_RESPONSE     0x10180013  // server -> client | status, values: [{...}], limit
#define MAGIC_REFLEX_VALUE_ENTRIES       0x00180014  // client -> server | id
#define MAGIC_REFLEX_VALUE_ENTRIES_RESPONSE 0x10180014  // server -> client | status, id, entries: [{user, number?, lines?, changedMs, by}]
#define MAGIC_REFLEX_VALUE_SAVE          0x00180015  // client -> server | id?, key, kind, scope, min?, max?, start?, ref?
#define MAGIC_REFLEX_VALUE_SAVE_RESPONSE 0x10180015  // server -> client | status, id, ref?
#define MAGIC_REFLEX_VALUE_DELETE        0x00180016  // client -> server | id
#define MAGIC_REFLEX_VALUE_DELETE_RESPONSE 0x10180016  // server -> client | status, id
#define MAGIC_REFLEX_VALUE_SET           0x00180017  // client -> server | id, user, number? | removeLine? | reset?
#define MAGIC_REFLEX_VALUE_SET_RESPONSE  0x10180017  // server -> client | status, id, user
#define MAGIC_REFLEX_BUTTON              0x00180018  // client -> server | messageId, button
#define MAGIC_REFLEX_BUTTON_RESPONSE     0x10180018  // server -> client | status, messageId
#define MAGIC_REFLEX_FORM_ANSWER         0x00180019  // client -> server | runId, answers: [{q, text|picks|number|date|scale}]
#define MAGIC_REFLEX_FORM_ANSWER_RESPONSE 0x10180019 // server -> client | status, runId
#define MAGIC_REFLEX_FORM_CANCEL         0x0018001A  // client -> server | runId
#define MAGIC_REFLEX_FORM_CANCEL_RESPONSE 0x1018001A // server -> client | status, runId
#define MAGIC_REFLEX_FORM                0x20180004  // server -> whom it asks | runId, reflex: {id, name, picture}, form, until
#define MAGIC_REFLEX_POST_UPDATE         0x20180005  // server -> the channel's viewers | channelId, messageId, card: {decided?}
#define MAGIC_REFLEX_PICK                0x0018001B  // client -> server | messageId, roles: [ids]
#define MAGIC_REFLEX_PICK_RESPONSE       0x1018001B  // server -> client | status, messageId
#define MAGIC_REFLEX_EVENTS              0x0018001C  // client -> server | channelId, ids?: [eventId]
#define MAGIC_REFLEX_EVENTS_RESPONSE     0x1018001C  // server -> client | status, channelId, events: [{...}], more?, missing?: [eventId]
#define MAGIC_REFLEX_CHANNEL_TAKEOVER    0x0018001D  // client -> server | channelId
#define MAGIC_REFLEX_CHANNEL_TAKEOVER_RESPONSE 0x1018001D // server -> client | status, channelId

// --- Media (0x14) ------------------------------------------------------------
#define MAGIC_MEDIA_LIST                 0x00140001  // client -> server | channelId, filter: all|picture|video|audio|link, before?, ref?
#define MAGIC_MEDIA_LIST_RESPONSE        0x10140001  // server -> client | status, channelId, filter, before, items: [message], more, ref?
#define MAGIC_MEDIA_ALBUMS               0x00140002  // client -> server | channelId
#define MAGIC_MEDIA_ALBUMS_RESPONSE      0x10140002  // server -> client | status, channelId, albums: [{...}], mayCreate
#define MAGIC_MEDIA_ALBUM                0x00140003  // client -> server | albumId
#define MAGIC_MEDIA_ALBUM_RESPONSE       0x10140003  // server -> client | status, album: {...}, items: [message], mayEdit
#define MAGIC_MEDIA_ALBUM_EDIT           0x00140004  // client -> server | op: create|rename|cover|add|remove|move|delete, with that op's fields
#define MAGIC_MEDIA_ALBUM_EDIT_RESPONSE  0x10140004  // server -> client | status, op, albumId
#define MAGIC_MEDIA_ALBUM_UPDATE         0x10140005  // server -> client | channelId, albumId, gone?

// --- Watch together (0x1B) ---------------------------------------------------
#define MAGIC_WATCH_START                0x001B0001  // client -> server | channelId, sourceChannelId, itemId, durationMs
#define MAGIC_WATCH_START_RESPONSE       0x101B0001  // server -> client | status, channelId
#define MAGIC_WATCH_CONTROL              0x001B0002  // client -> server | channelId, action: play|pause|seek, positionMs?
#define MAGIC_WATCH_CONTROL_RESPONSE     0x101B0002  // server -> client | status, channelId, action
#define MAGIC_WATCH_SETTINGS             0x001B0003  // client -> server | channelId, everyonePause
#define MAGIC_WATCH_SETTINGS_RESPONSE    0x101B0003  // server -> client | status, channelId
#define MAGIC_WATCH_STATUS               0x001B0004  // client -> server | channelId, load: loading|ready|failed, percent
#define MAGIC_WATCH_STATUS_RESPONSE      0x101B0004  // server -> client | status, channelId
#define MAGIC_WATCH_STOP                 0x001B0005  // client -> server | channelId
#define MAGIC_WATCH_STOP_RESPONSE        0x101B0005  // server -> client | status, channelId
#define MAGIC_WATCH_GET                  0x001B0006  // client -> server | channelId
#define MAGIC_WATCH_GET_RESPONSE         0x101B0006  // server -> client | status, ...state
#define MAGIC_WATCH_STATE                0x201B0001  // server -> the call's members | channelId, active, itemId, sourceChannelId, hostId, positionMs, atMs, serverNowMs, playing, everyonePause, durationMs, viewers: {...}, mayView, item?: message

// --- Plexus (0x1C) -----------------------------------------------------------
#define MAGIC_PLEXUS_LINKS_FETCH          0x001C0001  // client -> server | empty
#define MAGIC_PLEXUS_LINKS_FETCH_RESPONSE 0x101C0001  // server -> client | status, ownFingerprint, max, links:[{...}], blockedServers:[{...}]
#define MAGIC_PLEXUS_LINK_ADD             0x001C0002  // client -> server | alias, address, fingerprint
#define MAGIC_PLEXUS_LINK_ADD_RESPONSE    0x101C0002  // server -> client | status, alias
#define MAGIC_PLEXUS_LINK_REMOVE          0x001C0003  // client -> server | alias
#define MAGIC_PLEXUS_LINK_REMOVE_RESPONSE 0x101C0003  // server -> client | status, alias
#define MAGIC_PLEXUS_LINK_PAUSE           0x001C0004  // client -> server | alias, paused
#define MAGIC_PLEXUS_LINK_PAUSE_RESPONSE  0x101C0004  // server -> client | status, alias, paused
#define MAGIC_PLEXUS_LINK_APPROVE         0x001C0005  // client -> server | alias, fingerprint
#define MAGIC_PLEXUS_LINK_APPROVE_RESPONSE 0x101C0005 // server -> client | status, alias
#define MAGIC_PLEXUS_SERVER_BLOCK         0x001C0006  // client -> server | fingerprint, blocked
#define MAGIC_PLEXUS_SERVER_BLOCK_RESPONSE 0x101C0006 // server -> client | status, fingerprint, blocked
#define MAGIC_PLEXUS_USER_BLOCK           0x001C0007  // client -> server | fingerprint|alias (one), name|userId (one), blocked
#define MAGIC_PLEXUS_USER_BLOCK_RESPONSE  0x101C0007  // server -> client | status, blocked, fingerprint, userId
#define MAGIC_PLEXUS_LINKS_CHANGED        0x201C0001  // server -> those allowed to see the page | empty: fetch again
#define MAGIC_PLEXUS_PEERS_FETCH          0x001C0020  // client -> server | empty
#define MAGIC_PLEXUS_PEERS_FETCH_RESPONSE 0x101C0020  // server -> client | status, servers:[{alias, fingerprint, serverKey, up, dm, logForked}]
#define MAGIC_PLEXUS_PEERS_CHANGED        0x201C0020  // server -> every member online | empty: fetch again
#define MAGIC_PLEXUS_DM_LOOKUP            0x001C0021  // client -> server | server, name, knownSize
#define MAGIC_PLEXUS_DM_LOOKUP_RESPONSE   0x101C0021  // server -> client | server, alias, name, status; when found the bundle fields, witness, consistency
#define MAGIC_PLEXUS_DM_STATUS            0x201C0022  // server -> client | toServer, toUserId, sendId, state: delivered|expired|refused, error?
#define MAGIC_PLEXUS_REQUESTS_SET         0x001C0023  // client -> server | mode?: linked|off, profile?: everyone|nobody
#define MAGIC_PLEXUS_REQUESTS_SET_RESPONSE 0x101C0023 // server -> client | status, mode, profile; the login profile carries plexusRequests, plexusProfile
#define MAGIC_PLEXUS_PROFILES_FETCH       0x001C0024  // client -> server | server, userIds:[≤100]
#define MAGIC_PLEXUS_PROFILES_FETCH_RESPONSE 0x101C0024 // server -> client | status, server, alias, profiles:[{...}]
#define MAGIC_PLEXUS_PROFILE_CHANGED      0x201C0024  // server -> members with a conversation | server, alias, userId, username, displayName, avatarHash, bio?, customStatus?, bannerHash?
#define MAGIC_PLEXUS_CALL_TUNNEL          0x001C0025  // either way | callId, conn: 1-4, op: open|data|close, data?: base64 ≤48 KiB
#define MAGIC_PLEXUS_CALL_ENDED           0x201C0025  // server -> client | server, callId, reason: link|host|blocked|time|relay
#define MAGIC_PLEXUS_LINK_HELLO           0x001C0010  // dialer -> answerer | serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits
#define MAGIC_PLEXUS_LINK_HELLO_RESPONSE  0x101C0010  // answerer -> dialer | serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits
#define MAGIC_PLEXUS_LINK_CONFIRM         0x001C0011  // dialer -> answerer | signature
#define MAGIC_PLEXUS_LINK_FRAME           0x001C0012  // either way | seq, kind, body, jump?
#define MAGIC_PLEXUS_LINK_ACK             0x101C0012  // either way | upTo
#define MAGIC_PLEXUS_LINK_PING            0x001C0013  // either way | nonce
#define MAGIC_PLEXUS_LINK_PONG            0x101C0013  // either way | nonce
#define MAGIC_PLEXUS_LINK_LIVE            0x001C0014  // either way | callId, op, ..., never queued, dropped with

// --- Plexus Hub (0x1D) -------------------------------------------------------
#define MAGIC_HUB_LIST                    0x001D0001  // client -> server | empty: hubs this server takes part in or hosts, as this member sees them
#define MAGIC_HUB_LIST_RESPONSE           0x101D0001  // server -> client | status, hubs:[{...}]
#define MAGIC_HUB_CHANGED                 0x201D0001  // server -> members online | empty: the list, a joined hub's channels or a host's state changed
#define MAGIC_HUB_JOIN                    0x001D0002  // client -> server | hostFp, hub
#define MAGIC_HUB_JOIN_RESPONSE           0x101D0002  // server -> client | status: joined|queued, hostFp, hub
#define MAGIC_HUB_LEAVE                   0x001D0003  // client -> server | hostFp, hub
#define MAGIC_HUB_LEAVE_RESPONSE          0x101D0003  // server -> client | status, hostFp, hub
#define MAGIC_HUB_HISTORY                 0x001D0004  // client -> server | hostFp, hub, channel, before?: seq, limit ≤50
#define MAGIC_HUB_HISTORY_RESPONSE        0x101D0004  // server -> client | status, hostFp, hub, channel, posts:[...], cards:[...], more, oldest?
#define MAGIC_HUB_MEMBERS                 0x001D0005  // client -> server | hostFp, hub, offset, limit ≤200
#define MAGIC_HUB_MEMBERS_RESPONSE        0x101D0005  // server -> client | status, hostFp, hub, total, admins:[...], servers:[{...}], members:[card]
#define MAGIC_HUB_OP                      0x001D0006  // client -> server | hostFp, hub, opId, op: post|edit|delete|react|unreact, channel, postId, time, text?, emoji?, sig
#define MAGIC_HUB_OP_RESPONSE             0x101D0006  // server -> client | status: stored|queued, hostFp, hub, opId, seq?
#define MAGIC_HUB_OP_STATE                0x201D0006  // server -> the author's devices | hostFp, hub, opId, state: stored|refused|expired, seq?, error?
#define MAGIC_HUB_UNSEND                  0x001D0007  // client -> server | hostFp, hub, opId
#define MAGIC_HUB_UNSEND_RESPONSE         0x101D0007  // server -> client | status, hostFp, hub, opId
#define MAGIC_HUB_EVENT                   0x201D0007  // server -> joined members online | hostFp, hub, channel, kind, post, cards:[...], card, react: actor, emoji, on
#define MAGIC_HUB_AVATAR                  0x001D0008  // client -> server | hostFp, hub, fp, userId, hash
#define MAGIC_HUB_AVATAR_RESPONSE         0x101D0008  // server -> client | status, hostFp, hub, fp, userId, hash, data (base64)
#define MAGIC_HUB_ADMIN_FETCH             0x001D0020  // client -> server | empty
#define MAGIC_HUB_ADMIN_FETCH_RESPONSE    0x101D0020  // server -> client | status, maxHosted, maxMembers, maxServers, invites:[...], taking:[...], hosted:[...]
#define MAGIC_HUB_ADMIN_CHANGED           0x201D0020  // server -> those allowed to see the page | empty: fetch again
#define MAGIC_HUB_NEW                     0x001D0021  // client -> server | name ≤64, description ≤300
#define MAGIC_HUB_NEW_RESPONSE            0x101D0021  // server -> client | status, hub
#define MAGIC_HUB_INVITE                  0x001D0022  // client -> server | hub, alias
#define MAGIC_HUB_INVITE_RESPONSE         0x101D0022  // server -> client | status, hub, alias
#define MAGIC_HUB_ANSWER                  0x001D0023  // client -> server | hostFp, hub, accept
#define MAGIC_HUB_ANSWER_RESPONSE         0x101D0023  // server -> client | status, hostFp, hub, accept
#define MAGIC_HUB_WITHDRAW                0x001D0024  // client -> server | hostFp, hub
#define MAGIC_HUB_WITHDRAW_RESPONSE       0x101D0024  // server -> client | status, hostFp, hub
#define MAGIC_HUB_REMOVE_SERVER           0x001D0025  // client -> server (host) | hub, fp
#define MAGIC_HUB_REMOVE_SERVER_RESPONSE  0x101D0025  // server -> client | status, hub, fp
#define MAGIC_HUB_CLOSE                   0x001D0026  // client -> server (host) | hub
#define MAGIC_HUB_CLOSE_RESPONSE          0x101D0026  // server -> client | status, hub
#define MAGIC_HUB_MAY_JOIN                0x001D0027  // client -> server | hostFp, hub, on
#define MAGIC_HUB_MAY_JOIN_RESPONSE       0x101D0027  // server -> client | status, hostFp, hub, on
#define MAGIC_HUB_CHANNEL                 0x001D0028  // client -> server (host) | hub, op: add|rename|remove|move, channel?, name?, type?, position?
#define MAGIC_HUB_CHANNEL_RESPONSE        0x101D0028  // server -> client | status, hub, channel
#define MAGIC_HUB_PINS                    0x001D0009  // client -> server | hostFp, hub, channel, offset
#define MAGIC_HUB_PINS_RESPONSE           0x101D0009  // server -> client | status, hostFp, hub, channel, posts:[post], cards, more
#define MAGIC_HUB_THREADS                 0x001D000A  // client -> server | hostFp, hub, channel, before?: replies.last ms, limit ≤50
#define MAGIC_HUB_THREADS_RESPONSE        0x101D000A  // server -> client | status, hostFp, hub, channel, roots:[post], cards, more
#define MAGIC_HUB_ROLES                   0x001D000B  // client -> server | hostFp, hub
#define MAGIC_HUB_ROLES_RESPONSE          0x101D000B  // server -> client | status, hostFp, hub, roles:[...], bans:[...], bansTotal, cards:[...]
#define MAGIC_HUB_OUT                     0x201D0008  // server -> the member's devices | hostFp, hub, reason: removed|banned
#define MAGIC_HUB_ADMIN_ROLE              0x001D0029  // client -> server (host) | hub, fp, userId, op: role|kick|ban|unban, role?, removePosts?
#define MAGIC_HUB_ADMIN_ROLE_RESPONSE     0x101D0029  // server -> client | status, hub, fp, userId, op
#define MAGIC_HUB_SEARCH                  0x001D000C  // client -> server | hostFp, hub, text?, channel?, author?:{...}, has?: file|image|link, before?: ms, after?: ms, offset, limit ≤25
#define MAGIC_HUB_SEARCH_RESPONSE         0x101D000C  // server -> client | status, hostFp, hub, offset, total, posts:[...], cards, more
#define MAGIC_HUB_CALL_TICKET             0x001D000D  // client -> server | hostFp, hub, channel, voice? (false: only watch a streaming channel)
#define MAGIC_HUB_CALL_TICKET_RESPONSE    0x101D000D  // server -> client | status, hostFp, hub, channel, callId, url, token, expiresAt, tlsPins?
#define MAGIC_HUB_CALL_JOINED             0x001D000E  // client -> server | hostFp, hub, channel, callId
#define MAGIC_HUB_CALL_JOINED_RESPONSE    0x101D000E  // server -> client | status, hostFp, hub, channel, sealedKey (base64), keyIndex, members
#define MAGIC_HUB_CALL_LEAVE              0x001D000F  // client -> server | hostFp, hub, channel
#define MAGIC_HUB_CALL_LEAVE_RESPONSE     0x101D000F  // server -> client | status, ..
#define MAGIC_HUB_CALL_SET                0x001D0010  // client -> server | hostFp, hub, channel, muted?, deafened?, voice?, screen?, camera?, title?, watching?
#define MAGIC_HUB_CALL_SET_RESPONSE       0x101D0010  // server -> client | status, ..
#define MAGIC_HUB_CALL_MODERATE           0x001D0011  // client -> server | hostFp, hub, channel, target:{...}, action: mute|unmute|disconnect|stopstream
#define MAGIC_HUB_CALL_MODERATE_RESPONSE  0x101D0011  // server -> client | status, ..
#define MAGIC_HUB_CALL_LIST               0x001D0012  // client -> server | hostFp, hub
#define MAGIC_HUB_CALL_LIST_RESPONSE      0x101D0012  // server -> client | status, hostFp, hub, calls:[{channel, members}]
#define MAGIC_HUB_CALL_UPDATE             0x201D0009  // server -> joined members online | hostFp, hub, channel, members
#define MAGIC_HUB_CALL_KEY                0x201D000A  // server -> a call's participants | hostFp, hub, channel, callId, sealedKey, keySig, keyIndex
#define MAGIC_HUB_CALL_ENDED              0x201D000B  // server -> whom it took out | hostFp, hub, channel, callId, reason: disconnected|left|banned|host|link|time|channel
#define MAGIC_HUB_MOVED                   0x201D000C  // server -> members online | oldHostFp, hub, newHostFp, newHostAlias
#define MAGIC_HUB_ADMIN_MOVE              0x001D002A  // client -> server (host) | hub, target: fp or hub, cancel: true
#define MAGIC_HUB_ADMIN_MOVE_RESPONSE     0x101D002A  // server -> client | status, hub, target?, unlinked:[fp]
#define MAGIC_HUB_ADMIN_MOVE_ANSWER       0x001D002B  // client -> server (target) | hostFp, hub, accept (accept false after accepting: cancel)
#define MAGIC_HUB_ADMIN_MOVE_ANSWER_RESPONSE 0x101D002B // server -> client | status, hostFp, hub, accept

// --- Calls (0x19) ------------------------------------------------------------
#define MAGIC_CALL_TICKET                0x00190001  // client -> server | channelId, voice?
#define MAGIC_CALL_TICKET_RESPONSE       0x10190001  // server -> client | status, channelId, url, token, expiresAt, tlsPins?
#define MAGIC_CALL_JOINED                0x00190002  // client -> server | channelId, roomId?
#define MAGIC_CALL_JOINED_RESPONSE       0x10190002  // server -> client | status, channelId, key, keyIndex, members, roomError?
#define MAGIC_CALL_LEAVE                 0x00190003  // client -> server | empty: out of whatever call they are in
#define MAGIC_CALL_LEAVE_RESPONSE        0x10190003  // server -> client | status
#define MAGIC_CALL_SELF                  0x00190004  // client -> server | muted, deafened
#define MAGIC_CALL_SELF_RESPONSE         0x10190004  // server -> client | status
#define MAGIC_CALL_MODERATE              0x00190005  // client -> server | channelId, userId, action: mute|unmute|deafen|undeafen|disconnect
#define MAGIC_CALL_MODERATE_RESPONSE     0x10190005  // server -> client | status, channelId, userId, action
#define MAGIC_CALL_LIST                  0x00190006  // client -> server | empty
#define MAGIC_CALL_LIST_RESPONSE         0x10190006  // server -> client | status, calls: [{channelId, members}]
#define MAGIC_CALL_ROOMS                 0x00190007  // client -> server | channelId
#define MAGIC_CALL_ROOMS_RESPONSE        0x10190007  // server -> client | status, channelId, settings, rooms
#define MAGIC_CALL_ROOM_SAVE             0x00190008  // client -> server | channelId, roomId ("0" new), name, limit, roles, pttOnly, temporary
#define MAGIC_CALL_ROOM_SAVE_RESPONSE    0x10190008  // server -> client | status, channelId, roomId
#define MAGIC_CALL_ROOM_DELETE           0x00190009  // client -> server | channelId, roomId
#define MAGIC_CALL_ROOM_DELETE_RESPONSE  0x10190009  // server -> client | status, channelId, roomId
#define MAGIC_CALL_MOVE                  0x0019000A  // client -> server | channelId, roomId, userId ("0" themselves)
#define MAGIC_CALL_MOVE_RESPONSE         0x1019000A  // server -> client | status, channelId, roomId, userId
#define MAGIC_CALL_TALK                  0x0019000B  // client -> server | mode: normal|priority|whisper|broadcast, users, rooms
#define MAGIC_CALL_TALK_RESPONSE         0x1019000B  // server -> client | status, mode
#define MAGIC_CALL_VOICE_SETTINGS        0x0019000C  // client -> server | channelId, bitrate, tempRooms, maxRooms, defaultLimit
#define MAGIC_CALL_VOICE_SETTINGS_RESPONSE 0x1019000C  // server -> client | status, channelId
#define MAGIC_CALL_VOICE                 0x0019000D  // client -> server | on
#define MAGIC_CALL_VOICE_RESPONSE        0x1019000D  // server -> client | status, on
#define MAGIC_CALL_STREAM                0x0019000E  // client -> server | screen, camera, title?
#define MAGIC_CALL_STREAM_RESPONSE       0x1019000E  // server -> client | status, screen, camera, title
#define MAGIC_CALL_DM_TICKET             0x0019000F  // client -> server | peerId
#define MAGIC_CALL_HAND                  0x00190010  // client -> server | action: raise|lower|leave
#define MAGIC_CALL_HAND_RESPONSE         0x10190010  // server -> client | status, action
#define MAGIC_CALL_WATCH                 0x00190011  // client -> server | userId ("0" none)
#define MAGIC_CALL_WATCH_RESPONSE        0x10190011  // server -> client | status, userId
#define MAGIC_CALL_DM_TICKET_RESPONSE    0x1019000F  // server -> client | status, peerId, url, token, expiresAt, tlsPins?
#define MAGIC_CALL_UPDATE                0x20190001  // server -> the channel's viewers | channelId, members
#define MAGIC_CALL_KEY                   0x20190002  // server -> a call's members | channelId, key, keyIndex
#define MAGIC_CALL_ENDED                 0x20190003  // server -> whom it took out | channelId, reason: disconnected|permissions|channel
#define MAGIC_CALL_ROOMS_UPDATE          0x20190004  // server -> the channel's viewers | channelId, settings, rooms
#define MAGIC_CALL_ROUTE                 0x20190005  // server -> a call's member | channelId, audience, sources, whisperers, priority

// --- Roles channels (0x1A) ---------------------------------------------------
#define MAGIC_ROLEMENU_GET               0x001A0001  // client -> server | channelId
#define MAGIC_ROLEMENU_GET_RESPONSE      0x101A0001  // server -> client | status, channelId, title?, description, groups: [...], counts: {...}, mayPick, canEdit
#define MAGIC_ROLEMENU_SAVE              0x001A0002  // client -> server | channelId, title?, description, groups
#define MAGIC_ROLEMENU_SAVE_RESPONSE     0x101A0002  // server -> client | status, channelId
#define MAGIC_ROLEMENU_PICK              0x001A0003  // client -> server | channelId, roleId, on
#define MAGIC_ROLEMENU_PICK_RESPONSE     0x101A0003  // server -> client | status, channelId, roleId, on, dropped: [roleId]
#define MAGIC_ROLEMENU_UPDATE            0x201A0001  // server -> the channel's viewers | channelId, counts?

// --- Message edit/delete (0xCC) ----------------------------------------------
#define MAGIC_MSG_EDIT                   0x00CC0001  // client -> server | messageId, channelId, content, attachments?, dropAttachments?
#define MAGIC_MSG_DELETE                 0x00CC0002  // client -> server
#define MAGIC_MSG_EDIT_BROADCAST         0x20CC0001  // server -> clients
#define MAGIC_MSG_DELETE_BROADCAST       0x20CC0002  // server -> clients
#define MAGIC_MSG_BULK_DELETE            0x00CC0003  // client -> server
#define MAGIC_MSG_BULK_MOVE              0x00CC0004  // client -> server
#define MAGIC_MSG_BULK_DELETE_BROADCAST  0x20CC0003  // server -> clients
#define MAGIC_MSG_BULK_MOVE_BROADCAST    0x20CC0004  // server -> clients
#define MAGIC_MSG_LOOKUP                 0x00CC0005  // client -> server | messages by id, for reply previews
#define MAGIC_MSG_LOOKUP_RESPONSE        0x10CC0005  // server -> client
#define MAGIC_PIN_SET                    0x00CC0006  // client -> server | messageId, pinned
#define MAGIC_PIN_SET_RESPONSE           0x10CC0006  // server -> client | messageId, status
#define MAGIC_PIN_BROADCAST              0x20CC0006  // server -> clients that see the channel | channelId, messageId, pinned, pinnedBy?, pinnedAt?
#define MAGIC_PIN_LIST                   0x00CC0007  // client -> server | channelId, beforeAt?, beforeId?
#define MAGIC_PIN_LIST_RESPONSE          0x10CC0007  // server -> client | status, channelId, messages, more, total, first
#define MAGIC_REACTION_SET               0x00CC0009  // client -> server | messageId, key, on
#define MAGIC_REACTION_SET_RESPONSE      0x10CC0009  // server -> client | messageId, status
#define MAGIC_REACTION_BROADCAST         0x20CC0009  // server -> clients that see the channel | channelId, messageId, key, userId, on
#define MAGIC_SEARCH                     0x00CC0008  // client -> server | requestId, text?, channelIds?, authorIds?, mentionIds?, has?, pinned?, after?, before?, olderThan?
#define MAGIC_SEARCH_RESPONSE            0x10CC0008  // server -> client | requestId, status, total, messages, more, threads
#define MAGIC_INBOX                      0x00CC000A  // client -> server | requestId, pings, skipChannelIds?, olderThan?, after?
#define MAGIC_INBOX_RESPONSE             0x10CC000A  // server -> client | as MAGIC_SEARCH_RESPONSE; the first page adds reminders: [{message, at}]

// --- Recovery: seed phrase flow (0xAA) ---------------------------------------
#define MAGIC_RECOVERY_REQUEST           0x00AA0001  // client -> server | account id, to get a challenge
#define MAGIC_RECOVERY_VERIFY            0x00AA0002  // client -> server | signed challenge, new login credential and salt
#define MAGIC_RECOVERY_CHALLENGE         0x10AA0001  // server -> client | 32 random bytes to sign
#define MAGIC_RECOVERY_RESPONSE          0x10AA0002  // server -> client | recovery ok or failed
#define MAGIC_RECOVERY_PROVISION         0x00AA0003  // client -> server | authenticated: a new recovery key and backup-code verifiers
#define MAGIC_RECOVERY_PROVISION_RESPONSE 0x10AA0003 // server -> client | status

// --- Recovery: backup code flow (0xBB) ---------------------------------------
#define MAGIC_BACKUP_RECOVERY            0x00BB0001  // client -> server | accountId, verifier, newPassword, newSalt
#define MAGIC_BACKUP_RECOVERY_RESPONSE   0x10BB0001  // server -> client
#define MAGIC_BACKUP_REGENERATE          0x00BB0002  // client -> server | authenticated: the verifiers of a fresh set
#define MAGIC_BACKUP_REGENERATE_RESPONSE 0x10BB0002  // server -> client | status
#define MAGIC_BACKUP_CODE_OPEN           0x00BB0003  // client -> server | verifier; spends that code
#define MAGIC_BACKUP_CODE_OPEN_RESPONSE  0x10BB0003  // server -> client | codeWrap:{salt, blob, slot}, keyring:{version, blob}, admit
#define MAGIC_CODE_WRAPS_SET             0x00BB0004  // linked device -> server | wraps:[{salt, blob}] x8, keyring:{version, blob}
#define MAGIC_CODE_WRAPS_SET_RESPONSE    0x10BB0004  // server -> client | status
#define MAGIC_KEYRING_SET                0x00BB0005  // linked device -> server | version, blob
#define MAGIC_KEYRING_SET_RESPONSE       0x10BB0005  // server -> client | status

// --- User management, admin only (0xDD) --------------------------------------
#define MAGIC_USER_MGMT_ACTION           0x00DD0001  // client -> server | action (kick, ban, unban, delete, add_role, remove_role, timeout, end_timeout), userId, roleId?, seconds?, reason?
#define MAGIC_USER_MGMT_ACTION_RESPONSE  0x10DD0001  // server -> acting admin

// --- DM / E2E crypto (0xEE) --------------------------------------------------
#define MAGIC_DM_KEY_UPLOAD               0x00EE0001  // client -> server | own DM public key, after login
#define MAGIC_DM_KEY_REQUEST              0x00EE0002  // client -> server | whose DM public key
#define MAGIC_DM_KEY_RESPONSE             0x10EE0002  // server -> client
#define MAGIC_PREKEY_UPLOAD               0x00EE0003  // client -> server | signed prekey, one-time prekeys, replace?
#define MAGIC_PREKEY_BUNDLE_REQUEST       0x00EE0004  // client -> server | whose prekey bundle
#define MAGIC_PREKEY_COUNT                0x00EE0005  // client -> server | how many one-time prekeys are left
#define MAGIC_PREKEY_BUNDLE_RESPONSE      0x10EE0004  // server -> client | identity key, signed prekey, signature, one-time prekey
#define MAGIC_DM_IDENTITY_REQUEST         0x00EE0006  // client -> server
#define MAGIC_DM_IDENTITY_RESPONSE        0x10EE0006  // server -> client
#define MAGIC_DM_MESSAGE_SEND             0x00EE0008  // client -> server
#define MAGIC_DM_MESSAGE_RECEIVE          0x10EE0008  // server -> recipient
#define MAGIC_DM_MESSAGE_SEND_RESPONSE    0x10EE0009  // server -> sender | delivery ack
#define MAGIC_DM_MAILBOX_PREF_UPDATE      0x00EE000A  // client -> server
#define MAGIC_DM_REQUEST                  0x00EE000B  // client -> server | request to open a DM session
#define MAGIC_DM_REQUEST_ACCEPT           0x00EE000C  // client -> server | accept an incoming DM request
#define MAGIC_DM_REQUEST_REJECT           0x00EE000D  // client -> server | reject an incoming DM request; reason: KEYS when it could not be answered
#define MAGIC_DM_SESSION_END              0x00EE000E  // client -> server | close a DM session
#define MAGIC_DM_MESSAGE_EDIT             0x00EE000F  // client -> server
#define MAGIC_DM_MESSAGE_EDIT_RECEIVE     0x10EE000F  // server -> recipient
#define MAGIC_DM_MAILBOX_ACK              0x00EE0010  // client -> server | "messages":"<id>","controls":"<id>"
#define MAGIC_DEVICE_HELLO                0x00EE0011  // client -> server | deviceId, devicePub, signature
#define MAGIC_DEVICE_HELLO_RESPONSE       0x10EE0011  // server -> client | state: linked|first|unlinked, version?, devices?, signature?, maxDevices
#define MAGIC_DEVICE_LIST_PUBLISH         0x00EE0012  // client -> server | version, devices, signature, removed?
#define MAGIC_DEVICE_LIST_PUBLISH_RESPONSE 0x10EE0012 // server -> client | status
#define MAGIC_DEVICE_LIST_FETCH           0x00EE0013  // client -> server | userId
#define MAGIC_DEVICE_LIST_FETCH_RESPONSE  0x10EE0013  // server -> client | userId, version, devices, signature, timestamp, serverSignature
#define MAGIC_DEVICE_LIST_CHANGED         0x20EE0013  // server -> the account's sessions and its contacts' | userId, version
#define MAGIC_DM_MESSAGE_SENT_COPY        0x10EE0014  // server -> the sender's other devices | toUserId, fromDeviceId, timestamp, body, key, edit?
#define MAGIC_LINK_WAIT                   0x00EE0015  // unlinked device -> server | sid, platform
#define MAGIC_LINK_WAIT_RESPONSE          0x10EE0015  // server -> client | status
#define MAGIC_LINK_JOIN                   0x00EE0016  // linked device -> server | empty
#define MAGIC_LINK_JOIN_RESPONSE          0x10EE0016  // server -> client | status
#define MAGIC_LINK_PAIRED                 0x20EE0016  // server -> both devices | role: new|old, sid, platform, peerDeviceId
#define MAGIC_LINK_MSG                    0x00EE0017  // either device -> server | payload or ack
#define MAGIC_LINK_END                    0x00EE0018  // either device -> server | reason?
#define MAGIC_SYNC_APPEND                 0x00EE0019  // linked device -> server | entries:[{skv, tag, once, kind, blob, pins?}]
#define MAGIC_SYNC_APPEND_RESPONSE        0x10EE0019  // server -> client | status, results:[{seq} | {error}], used, cap
#define MAGIC_SYNC_APPENDED               0x20EE0019  // server -> the account's other linked devices | seq, device
#define MAGIC_SYNC_READ                   0x00EE001A  // linked device -> server | after, max
#define MAGIC_SYNC_READ_RESPONSE          0x10EE001A  // server -> client | entries:[{seq, skv, tag, kind, blob, device}], more, used, cap, enabled
#define MAGIC_SYNC_COMPACT_BEGIN          0x00EE001B  // linked device -> server | empty
#define MAGIC_SYNC_COMPACT_BEGIN_RESPONSE 0x10EE001B  // server -> client | compactionId
#define MAGIC_SYNC_COMPACT_COMMIT         0x00EE001C  // linked device -> server | compactionId, uptoSeq, pageSeqs, unpin?
#define MAGIC_SYNC_COMPACT_COMMIT_RESPONSE 0x10EE001C // server -> client | status, used, cap
#define MAGIC_SYNC_SET_ENABLED            0x00EE001D  // linked device -> server | enabled
#define MAGIC_SYNC_SET_ENABLED_RESPONSE   0x10EE001D  // server -> client | status, enabled, used, cap
#define MAGIC_SYNC_PEER_OFFER             0x00EE001E  // linked device -> server | toDeviceId
#define MAGIC_SYNC_PEER_OFFER_RESPONSE    0x10EE001E  // server -> client | status
#define MAGIC_SYNC_PEER_PAIRED            0x20EE001E  // server -> both devices | pairId, role: asker|giver, peerDeviceId
#define MAGIC_SYNC_PEER_MSG               0x00EE001F  // either device -> server | pairId, payload or pairId, ack
#define MAGIC_SYNC_PEER_END               0x00EE0020  // either device -> server | pairId, reason?
#define MAGIC_KEYLOG_HEAD                 0x00EE0021  // client -> server | empty
#define MAGIC_KEYLOG_HEAD_RESPONSE        0x10EE0021  // server -> client | sth:{size, root, timestamp, signature}
#define MAGIC_KEYLOG_CONSISTENCY          0x00EE0022  // client -> server | from, to
#define MAGIC_KEYLOG_CONSISTENCY_RESPONSE 0x10EE0022  // server -> client | from, to, proof:[hash]
#define MAGIC_SERVER_BROADCAST            0x20EE0001  // server -> all clients

// --- Avatars (0xFA) ----------------------------------------------------------
#define MAGIC_AVATAR_REQUEST              0x00FA0001  // client -> server | "hashes":[...]
#define MAGIC_AVATAR_RESPONSE             0x10FA0001  // server -> client | "avatars":{hash: base64}


/** @brief XChaCha20-Poly1305 nonce length. */
constexpr int AEAD_NONCE_SIZE = 24;
/** @brief Layer flags, combinable as a bitmask. */
enum LayerFlags : quint8 {
    LAYER_NONE = 0x00,
    LAYER_AEAD = 0x01,
    LAYER_PGP =  0x02
};

namespace synapsys::network {

    /** @brief Version of the handshake and framing both sides implement. */
    constexpr quint8 kProtocolVersion = 70;

    /**
     * @brief Largest body a frame may declare: a size near the top of 32 bits is an attack on the parser, not a frame.
     */
    constexpr quint32 kMaxFrameBody = 16u * 1024u * 1024u;

    /**
     * @brief Appends field with a 32-bit big-endian length in front, so two fields cannot be split differently and
     * still match.
     */
    inline void appendFramed(QByteArray& out, const QByteArray& field) {
        quint32 length = qToBigEndian(static_cast<quint32>(field.size()));
        out.append(reinterpret_cast<const char*>(&length), sizeof(length));
        out.append(field);
    }

    /**
     * @brief "SynapSYS-handshake-v3", then framed: version, client nonce, client key, server key, server name, icon
     * hash. The server signs it. It covers both ephemeral keys and the nonce, so no key swap or replay passes.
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
     * @brief "SynapSYS-dm-identity-v1", then framed: userId, X25519 key, Ed25519 key, timestamp. The server signs it.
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

    /** @brief One device's part of a prekey bundle, as dmBundleTranscript() frames it. */
    struct DmDeviceBundle {
        QByteArray deviceId;      ///< 32 lower-case hex digits.
        QByteArray spkPublicKey;  ///< The device's signed prekey.
        QByteArray spkSignature;  ///< The identity key's signature over signedPrekeyMessage().
        qint64 spkKeyId = 0;      ///< The signed prekey's id.
        QByteArray opkPublicKey;  ///< A one-time prekey, empty for none.
        qint64 opkKeyId = 0;      ///< Its id, ignored when there is none.
    };

    /**
     * @brief "SynapSYS-dm-bundle-v2", then framed: userId, both identity keys, list version, list signature, device
     * count, and per device its id, signed prekey, signature, key id, one-time key and id (two empty fields without
     * one), timestamp.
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
     * @brief "SynapSYS-dm-signed-prekey-v2", then framed: server key, userId, deviceId, keyId, prekey. The identity key
     * signs it.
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

    /** @brief "SynapSYS/dm/device-list/v1", then framed: server key, userId, version, count, the sorted device ids. */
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

    /** @brief "SynapSYS/plexus/link/v1", then framed: signer key, peer key, peer nonce, session binding. */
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
     * @brief "SynapSYS/plexus/hub/member/v1", then framed: host key, hub, server key, userId, username, display name,
     * avatar hash, signing key, issue time; "/v2" when any of banner hash, bio, status is set, which then follow. The member's home server signs it.
     */
    inline QByteArray hubMemberMessage(const QByteArray& hostKey, const QByteArray& hubId, const QByteArray& serverKey,
                                       quint64 userId, const QByteArray& username, const QByteArray& displayName,
                                       const QByteArray& avatarHash, const QByteArray& signPublicKey,
                                       qint64 issuedAtMs, const QByteArray& bannerHash = {}, const QByteArray& bio = {},
                                       const QByteArray& customStatus = {}) {
        const bool about = !bannerHash.isEmpty() || !bio.isEmpty() || !customStatus.isEmpty();
        QByteArray out = about ? QByteArrayLiteral("SynapSYS/plexus/hub/member/v2") : QByteArrayLiteral("SynapSYS/plexus/hub/member/v1");
        appendFramed(out, hostKey);
        appendFramed(out, hubId);
        appendFramed(out, serverKey);
        appendFramed(out, QByteArray::number(userId));
        appendFramed(out, username);
        appendFramed(out, displayName);
        appendFramed(out, avatarHash);
        appendFramed(out, signPublicKey);
        appendFramed(out, QByteArray::number(issuedAtMs));
        if (about)
            for (const QByteArray* field : { &bannerHash, &bio, &customStatus }) appendFramed(out, *field);
        return out;
    }

    /**
     * @brief "SynapSYS/plexus/hub/post/v1", then framed: host key, hub, channel, author server key, author id, op,
     * postId, time, payload hash. The author signs it for every act.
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
     * @brief "SynapSYS/plexus/hub/callkey/v1", then framed: host key, hub, channel, callId, key index, sealed key hash.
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

    /** @brief "SynapSYS/plexus/hub/moved/v1", then framed: old host key, hub, new host key, time. */
    inline QByteArray hubMovedMessage(const QByteArray& oldHostKey, const QByteArray& hubId, const QByteArray& newHostKey,
                                      qint64 time) {
        QByteArray out = QByteArrayLiteral("SynapSYS/plexus/hub/moved/v1");
        appendFramed(out, oldHostKey);
        appendFramed(out, hubId);
        appendFramed(out, newHostKey);
        appendFramed(out, QByteArray::number(time));
        return out;
    }

    /** @brief "SynapSYS/keylog/sth/v1", then framed: server key, size, root, timestamp. */
    inline QByteArray keyLogHeadMessage(const QByteArray& serverIdentityKey, quint64 size, const QByteArray& root,
                                        qint64 timestampMs) {
        QByteArray out = QByteArrayLiteral("SynapSYS/keylog/sth/v1");
        appendFramed(out, serverIdentityKey);
        appendFramed(out, QByteArray::number(size));
        appendFramed(out, root);
        appendFramed(out, QByteArray::number(timestampMs));
        return out;
    }

    /** @brief "SynapSYS/dm/device-hello/v1", then framed: server key, userId, deviceId, the connection's nonce. */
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
     * @brief "SynapSYS-dm-device-list-v1", then framed: userId, version, count, device ids, list signature, timestamp.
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
     * @brief On the wire a frame is its length, nonce and ciphertext. Inside, big-endian: sequence (8), magic (4),
     * status (1), body length (4), body, zeros up to kMinPaddedPlaintext, then the next power of two, then multiples of
     * kPadQuantum.
     */
    namespace frame {
        constexpr int kInnerHeaderSize = 8 + 4 + 1 + 4;
        constexpr quint32 kMinPaddedPlaintext = 256;
        constexpr quint32 kPadQuantum = 64u * 1024u;

        /** @brief Padded length of a plaintext of length bytes, inner header and body together. */
        inline quint64 paddedLength(quint64 length) {
            if (length <= kMinPaddedPlaintext) return kMinPaddedPlaintext;
            if (length <= kPadQuantum) {
                quint64 size = kMinPaddedPlaintext;
                while (size < length) size <<= 1;
                return size;
            }
            return (length + kPadQuantum - 1) / kPadQuantum * kPadQuantum;
        }

        inline QByteArray associatedData() { return QByteArray("SynapSYS-frame-v3", 18); }   // with its terminating zero
    }

    /**
     * @brief One frame's header. Only bodySize and the nonce travel in clear. Magic and status are known once opened.
     */
    struct RequestHeader {
        quint32 magic;                  ///< Request type (login, chat, register...); known once opened
        quint8  status;                 ///< Status code for request or response; known once opened
        quint32 bodySize;				///< Size of encrypted body in bytes
        quint8  flags;					///< LAYER_AEAD once the frame has been opened
        quint8  nonce[AEAD_NONCE_SIZE];	///< Nonce used for AEAD encryption

        RequestHeader() : magic(0), status(0), bodySize(0), flags(0) {
            memset(nonce, 0, AEAD_NONCE_SIZE);
        }
    };

    struct SecureRequest {
        RequestHeader header;   ///< Request header
        QByteArray body;        ///< Encrypted payload

        /** @brief Bytes in front of the nonce: the body's length. */
        static constexpr int kHeaderSize = sizeof(quint32);

        /** @brief The body's length, the nonce and the encrypted body. */
        QByteArray serialize() const {
            QByteArray data(kHeaderSize + AEAD_NONCE_SIZE + body.size(), Qt::Uninitialized);
            uchar* p = reinterpret_cast<uchar*>(data.data());
            qToBigEndian<quint32>(static_cast<quint32>(body.size()), p);
            memcpy(p + kHeaderSize, header.nonce, AEAD_NONCE_SIZE);
            memcpy(p + kHeaderSize + AEAD_NONCE_SIZE, body.constData(), static_cast<size_t>(body.size()));
            return data;
        }

        /**
         * @brief Parses one frame at offset without changing buffer, so one read drains several frames with a single
         * remove(). bytesConsumed is -1 when the header declares more than kMaxFrameBody: the caller must drop the
         * connection.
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

        /** @brief Parses one frame from the front of buffer and removes it. */
        static bool deserialize(QByteArray &buffer, SecureRequest &req) {
            int consumed = 0;
            if (!deserializeAt(buffer, 0, req, consumed)) return false;
            buffer.remove(0, consumed);
            return true;
        }
    };
}
