/**
 * @file SecureProtocol.h
 * @brief Wire protocol shared by client and server: magic values, signed transcripts, frames.
 * Byte-identical in both repositories (src/shared/SHA256SUMS). Frame shapes and rules: docs/PROTOCOL.md.
 */

#pragma once

#include <QByteArray>
#include <QDebug>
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
// Each value's comment is "direction | values carried"; docs/PROTOCOL.md has the rest.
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

enum class Magic : quint32 {
    None                          = 0,           // no frame: what a row nothing answers says

    // --- Connection (0x00) -------------------------------------------------------
    ServerInfoRequest             = 0x00000001,  // client -> server | first frame after key agreement: empty
    ServerInfo                    = 0x10000001,  // server -> client | identityKey, signature, serverName, icon

    // --- Auth (0x01) -------------------------------------------------------------
    Login                         = 0x00010001,  // client -> server | username, password, resume, apoptosis?, apoptosisOwn?; see LoginCredential.h
    LoginResponse                 = 0x10010001,  // server -> client | with apoptosis {state, own, usedMs}, localPurge, wipeMark, erased
    Logout                        = 0x00010002,  // client -> server
    LoginSalt                     = 0x00010003,  // client -> server | username
    LoginSaltResponse             = 0x10010003,  // server -> client | salt; a name nobody has gets a salt too
    LoginResume                   = 0x00010004,  // client -> server | token

    // --- Registration (0x02) -----------------------------------------------------
    Register                      = 0x00020001,  // client -> server
    RegisterResponse              = 0x10020001,  // server -> client

    // --- Profile / account (0x03) ------------------------------------------------
    Update                        = 0x00030001,  // client -> server | text-based profile update
    UpdateBin                     = 0x00030002,  // client -> server | binary (avatar, etc.)
    UpdateResponse                = 0x10030001,  // server -> client | result of either update above
    AccountDelete                 = 0x00030003,  // client -> server | current, removeMessages, removeMetadata
    AccountDeleteResponse         = 0x10030003,  // server -> client | status; the session is logged out after success
    BlockSet                      = 0x00030004,  // client -> server | userId, blocked
    BlockSetResponse              = 0x10030004,  // server -> client | status, userId
    BlocksChanged                 = 0x20030004,  // server -> every session of the account | userId, blocked, at
    ApoptosisSet                  = 0x00030005,  // client -> server | current, code, own
    ApoptosisSetResponse          = 0x10030005,  // server -> client | status, apoptosis
    ApoptosisRemove               = 0x00030006,  // client -> server | current
    ApoptosisRemoveResponse       = 0x10030006,  // server -> client | status, apoptosis
    DataExport                    = 0x00030007,  // client -> server | current; a copy of the account's own data
    DataExportResponse            = 0x10030007,  // server -> client | status, building or exportId, size, chunkCount, expiresAt
    DataExportNotice              = 0x20030007,  // server -> every session of the account | state: building|ready|failed, the ready fields

    // --- Chat / messaging (0x04) -------------------------------------------------
    ChatSend                      = 0x00040001,  // client -> server | send a message
    ChatMessage                   = 0x10040001,  // server -> client | single incoming message
    ChatHistory                   = 0x10040002,  // server -> client | recent history push after login
    ChannelHistory                = 0x10040003,  // server -> client | message history for a channel

    // --- Channels (0x05) ---------------------------------------------------------
    ChannelUpdate                 = 0x00050001,  // client -> server
    ChannelUnreadQuery            = 0x00050002,  // client -> server | per channel: what arrived after a given message. Nothing is stored
    ChannelResponse               = 0x10050001,  // server -> client
    ChannelUnreadResponse         = 0x10050002,  // server -> client | newest id and the messages after the given one, per channel
    ChannelStructure              = 0x10050003,  // server -> logged-in clients | the channel tree with keys, after it changed
    ChannelViewers                = 0x00050004,  // client -> server | channelId
    ChannelViewersResponse        = 0x10050004,  // server -> client | channelId, all: true or channelId, viewers: [...] or channelId, hidden: [...]

    // --- Presence (0x06) ---------------------------------------------------------
    UserListUpdate                = 0x10060001,  // server -> client | activeUsers, inactiveUsers
    UserStatusUpdate              = 0x10060002,  // retired, never sent
    UserListDelta                 = 0x10060004,  // server -> client | changed, removed
    PresenceSet                   = 0x00060003,  // client -> server | choice?, away?; see Presence.h
    PresenceChoice                = 0x10060003,  // server -> every session of the account | choice
    Viewing                       = 0x00060005,  // client -> server | channelId

    // --- Typing indicators (0x07) ------------------------------------------------
    TypingStart                   = 0x00070001,  // client -> server
    TypingStop                    = 0x00070002,  // client -> server
    TypingIndicator               = 0x10070001,  // server -> client | relayed to other participants

    // --- System / errors (0x08) --------------------------------------------------
    SystemMessage                 = 0x10080001,  // server -> client | announcements, etc.
    Error                         = 0xFFFFFFFF,  // server -> client | error (fatal, or a kick; a sentinel outside the layout)
    ErrorUnreachable              = 0xFFFFFFFE,  // local | server unreachable (a sentinel outside the layout)

    // --- Attachments (0x09) ------------------------------------------------------
    AttachBegin                   = 0x00090001,  // client -> server | ref, size, scope: "channel"|"dm"|"hub", toUserId
    AttachBeginResponse           = 0x10090001,  // server -> client | ref, attachmentId, chunkSize, chunkCount
    AttachChunk                   = 0x00090002,  // client -> server | attachmentId, index, data
    AttachChunkResponse           = 0x10090002,  // server -> client | attachmentId, index, stored? (true after the last)
    AttachFetch                   = 0x00090003,  // client -> server | attachmentId (or a DataExport's exportId), index
    AttachFetchResponse           = 0x10090003,  // server -> client | attachmentId, index, chunkCount, size, data
    AttachRelease                 = 0x00090004,  // client -> server | attachmentId (or a DataExport's exportId)

    // --- GIF search (0x0A) -------------------------------------------------------
    GifSearch                     = 0x000A0001,  // client -> server | ref, q, page; an empty q is trending
    GifSearchResponse             = 0x100A0001,  // server -> client | ref, q, page, hasNext, results: [{...}]
    GifMedia                      = 0x000A0002,  // client -> server | ids: [...], full: previews, or the file to send
    GifMediaResponse              = 0x100A0002,  // server -> client | id, full, data

    // --- Roles and invites (0x0B) ------------------------------------------------
    RoleManage                    = 0x000B0001,  // client -> server | action: create|update|delete|reorder, ...
    RoleManageResponse            = 0x100B0001,  // server -> client | status, roleId
    RoleList                      = 0x100B0002,  // server -> client | roles: [RoleDef...]
    InviteCreate                  = 0x000B0003,  // client -> server | hours
    InviteCreateResponse          = 0x100B0003,  // server -> client | code, expiresAt
    AuditLogRequest               = 0x000B0004,  // client -> server | ref?, before?, limit?, group?, action?, actorId?; View Audit Log only
    AuditLogResponse              = 0x100B0004,  // server -> client | ref, entries: [...], hasMore
    InvitePause                   = 0x000B0005,  // client -> server | action: pause, minutes: 0 = until resumed, else at most a day or action: resume
    InvitePauseResponse           = 0x100B0005,  // server -> client | status, paused, until, indefinite, by
    InvitePauseChanged            = 0x200B0005,  // server -> holders of Create Invites or Ban Members | paused, until, indefinite, by
    InvitePauseGet                = 0x000B0006,  // client -> server | Create Invites or Ban Members: empty
    InvitePauseGetResponse        = 0x100B0006,  // server -> client | status, paused, until, indefinite, by
    InviteList                    = 0x000B0007,  // client -> server | Create Invites: empty
    InviteListResponse            = 0x100B0007,  // server -> client | status, invites: [{code, createdAt, expiresAt, by}]; unused, unexpired only
    InvitesChanged                = 0x200B0007,  // server -> holders of Create Invites | invites: [...] as the list answers it
    InviteRevoke                  = 0x000B0008,  // client -> server | code
    InviteRevokeResponse          = 0x100B0008,  // server -> client | status, code

    // --- Server settings (0x0C) --------------------------------------------------
    SettingsRequest               = 0x000C0001,  // client -> server | administrators: empty
    SettingsResponse              = 0x100C0001,  // server -> client | status, settings: {name: {value, min, max, default}}
    SettingsUpdate                = 0x000C0002,  // client -> server | name, value
    SettingsUpdateResponse        = 0x100C0002,  // server -> client | status, settings
    SettingsChanged               = 0x200C0002,  // server -> all clients | limits: {name: value}
    ServerProfileUpdate           = 0x000C0003,  // client -> server | name?, motd?, picture? ("" removes), still? (with a GIF)
    ServerProfileUpdateResponse   = 0x100C0003,  // server -> client | status
    ServerProfileChanged          = 0x200C0003,  // server -> all clients | name, motd, icon?, animated (hash hex or ""); no icon = unchanged
    ServerPictureRequest          = 0x000C0004,  // client -> server | hash
    ServerPictureResponse         = 0x100C0004,  // server -> client | hash, gif

    // --- Server emoji and stickers (0x0D) ----------------------------------------
    ExpressionAdd                 = 0x000D0001,  // client -> server | kind, name, image
    ExpressionAddResponse         = 0x100D0001,  // server -> client | status, expression
    ExpressionRename              = 0x000D0002,  // client -> server | id, name
    ExpressionRenameResponse      = 0x100D0002,  // server -> client | status, expression
    ExpressionDelete              = 0x000D0003,  // client -> server | id
    ExpressionDeleteResponse      = 0x100D0003,  // server -> client | status, id
    ExpressionsChanged            = 0x200D0001,  // server -> all clients | expressions: [...]

    // --- Threads (0x0E) ----------------------------------------------------------
    ThreadCreate                  = 0x000E0001,  // client -> server | channelId, name, messageId?, private?, roles?, members?
    ThreadCreateResponse          = 0x100E0001,  // server -> client | status, thread
    ThreadList                    = 0x000E0002,  // client -> server | channelId, offset? or channelId, ids: [threadId, ...] (1..50)
    ThreadListResponse            = 0x100E0002,  // server -> client | status, channelId, offset, threads, more or status, channelId, byId: true, threads
    ThreadRename                  = 0x000E0003,  // client -> server | threadId, name
    ThreadRenameResponse          = 0x100E0003,  // server -> client | status, threadId
    ThreadDelete                  = 0x000E0004,  // client -> server | threadId
    ThreadDeleteResponse          = 0x100E0004,  // server -> client | status, threadId
    ThreadFollow                  = 0x000E0005,  // client -> server | threadId, on
    ThreadFollowResponse          = 0x100E0005,  // server -> client | status, thread
    ThreadLock                    = 0x000E0006,  // client -> server | threadId, on
    ThreadLockResponse            = 0x100E0006,  // server -> client | status, threadId
    ThreadArchive                 = 0x000E0007,  // client -> server | threadId, on; archived, nobody writes in it
    ThreadArchiveResponse         = 0x100E0007,  // server -> client | status, threadId
    ThreadToForum                 = 0x000E0008,  // client -> server | threadId, forumId, tags
    ThreadToForumResponse         = 0x100E0008,  // server -> client | status, threadId, forumId, postId
    ThreadAudience                = 0x000E0009,  // client -> server | threadId, roles, members; one put in it by name: {threadId, leave: true}
    ThreadAudienceResponse        = 0x100E0009,  // server -> client | status, threadId: ROLE_NOT_FOUND, USER_NOT_FOUND
    ThreadUpdate                  = 0x200E0001,  // server -> clients that see the channel | op, thread or op: "deleted", threadId, channelId

    // --- Polls and forms (0x0F) --------------------------------------------------
    CardCreate                    = 0x000F0001,  // client -> server | channelId, kind, content, spec, closesIn
    CardCreateResponse            = 0x100F0001,  // server -> client | status, messageId
    CardVote                      = 0x000F0002,  // client -> server | messageId, picks: [i] ([] takes the vote back)
    CardVoteResponse              = 0x100F0002,  // server -> client | status, messageId, channelId, card
    CardClose                     = 0x000F0003,  // client -> server | messageId
    CardCloseResponse             = 0x100F0003,  // server -> client | status, messageId
    CardSubmit                    = 0x000F0004,  // client -> server | messageId, answers: [{q, text|picks|number|date|scale}]
    CardSubmitResponse            = 0x100F0004,  // server -> client | status, messageId, channelId, card
    CardMine                      = 0x000F0005,  // client -> server | messageId
    CardMineResponse              = 0x100F0005,  // server -> client | status, messageId, answers | null
    CardAnswers                   = 0x000F0006,  // client -> server | messageId, offset?
    CardAnswersResponse           = 0x100F0006,  // server -> client | status, messageId, channelId, offset, responses: [{...}], more, total
    CardUpdate                    = 0x200F0001,  // server -> clients that see the channel | channelId, messageId, card (no "mine"/"answered")

    // --- Rules and announcements (0x10) ------------------------------------------
    RulesGet                      = 0x00100001,  // client -> server | View Channel on the rules channel: empty
    RulesGetResponse              = 0x10100001,  // server -> client | status, channelId, version, requiredVersion, content, updatedBy, updatedAt, history, agreedVersion, mustAgree, agreed
    RulesSave                     = 0x00100002,  // client -> server | channelId, content, reagree
    RulesSaveResponse             = 0x10100002,  // server -> client | status, version
    RulesAgree                    = 0x00100003,  // client -> server | version (the current one)
    RulesAgreeResponse            = 0x10100003,  // server -> client | status, version
    PostArchive                   = 0x00100004,  // client -> server | channelId
    PostArchiveResponse           = 0x10100004,  // server -> client | status, channelId, months: [{...}], posters: [roleId]
    PostSchedule                  = 0x00100005,  // client -> server | groupId? (an edit), publishAt (ms), posts: [{...}]
    PostScheduleResponse          = 0x10100005,  // server -> client | status, groupId
    PostScheduled                 = 0x00100006,  // client -> server | channelId, groupId?
    PostScheduledResponse         = 0x10100006,  // server -> client | status, channelId, posts: [ScheduledPost + channels: [channelId]]
    PostScheduleCancel            = 0x00100007,  // client -> server | groupId
    PostScheduleCancelResponse    = 0x10100007,  // server -> client | status, groupId
    PostAck                       = 0x00100008,  // client -> server | messageId
    PostAckResponse               = 0x10100008,  // server -> client | status, messageId, count
    PostAcks                      = 0x00100009,  // client -> server | messageId
    PostAcksResponse              = 0x10100009,  // server -> client | status, messageId, channelId, count, total, mine, missing? [...], remindedAt?
    PostRemind                    = 0x0010000A,  // client -> server | messageId
    PostRemindResponse            = 0x1010000A,  // server -> client | status, messageId, reminded
    RulesUpdate                   = 0x20100001,  // server -> all clients | channelId, version, requiredVersion
    PostScheduledUpdate           = 0x20100002,  // server -> who may post or manage posts there | channelId
    PostAckUpdate                 = 0x20100003,  // server -> those who see the channel | channelId, messageId, count
    PostReminder                  = 0x20100004,  // server -> a member reminded | channelId, messageId, authorId, content

    // --- Forums (0x11) -----------------------------------------------------------
    ForumList                     = 0x00110001,  // client -> server | channelId, sort: activity|newest|unanswered, tag?, query?, offset?, for?: "pick"
    ForumListResponse             = 0x10110001,  // server -> client | status, channelId, sort, tag, query, offset, posts: [...], more, total, solved, for?
    ForumPost                     = 0x00110002,  // client -> server | postId
    ForumPostResponse             = 0x10110002,  // server -> client | status, post: message, thread: Thread, participants: [userId]
    ForumSolve                    = 0x00110003,  // client -> server | postId, solutionId ("0" reopens)
    ForumSolveResponse            = 0x10110003,  // server -> client | status, postId
    ForumTags                     = 0x00110004,  // client -> server | postId, tags: [tagId]
    ForumTagsResponse             = 0x10110004,  // server -> client | status, postId
    ForumSettingsGet              = 0x00110005,  // client -> server | channelId
    ForumSettingsGetResponse      = 0x10110005,  // server -> client | status, channelId, content ("" for none), tagIds, qa, posts, solved
    ForumSettingsSave             = 0x00110006,  // client -> server | channelId, content, tagIds, qa
    ForumSettingsSaveResponse     = 0x10110006,  // server -> client | status, channelId
    ForumVote                     = 0x00110007,  // client -> server | replyId, on
    ForumVoteResponse             = 0x10110007,  // server -> client | status, replyId, votes, voted
    ForumLock                     = 0x00110008,  // client -> server | postId, locked
    ForumLockResponse             = 0x10110008,  // server -> client | status, postId
    ForumDuplicate                = 0x00110009,  // client -> server | postId, originalId ("0" reopens)
    ForumDuplicateResponse        = 0x10110009,  // server -> client | status, postId
    ForumMerge                    = 0x0011000A,  // client -> server | postId, intoId
    ForumMergeResponse            = 0x1011000A,  // server -> client | status, postId, intoId, moved
    ForumSimilar                  = 0x0011000B,  // client -> server | channelId, title (8..200 characters, never kept)
    ForumSimilarResponse          = 0x1011000B,  // server -> client | status, channelId, title, posts: [message] (at most 5)
    ForumUpdate                   = 0x20110001,  // server -> those who see the forum | channelId, postId, card: PostState
    ForumSettingsUpdate           = 0x20110002,  // server -> those who see the forum | channelId
    ForumVotes                    = 0x20110003,  // server -> those who see the forum | channelId, postId, replyId, votes

    // --- Docs (0x12) -------------------------------------------------------------
    DocsList                      = 0x00120001,  // client -> server | channelId
    DocsListResponse              = 0x10120001,  // server -> client | status, channelId, pages: [PageInfo], editors: [roleId]
    DocsPage                      = 0x00120002,  // client -> server | pageId
    DocsPageResponse              = 0x10120002,  // server -> client | status, page: PageInfo, content, versions: [...] (newest few), versionCount
    DocsCreate                    = 0x00120003,  // client -> server | channelId, parentId ("0" for the top), title, content, attachments?: [id]
    DocsCreateResponse            = 0x10120003,  // server -> client | status, channelId, pageId
    DocsSave                      = 0x00120004,  // client -> server | pageId, baseVersion, title, content, attachments?: [id]
    DocsSaveResponse              = 0x10120004,  // server -> client | status, pageId, version
    DocsLock                      = 0x00120005,  // client -> server | pageId, on
    DocsLockResponse              = 0x10120005,  // server -> client | status, pageId, on, seconds
    DocsMove                      = 0x00120006,  // client -> server | pageId, parentId, index
    DocsMoveResponse              = 0x10120006,  // server -> client | status, pageId
    DocsHistory                   = 0x00120007,  // client -> server | pageId, offset?
    DocsHistoryResponse           = 0x10120007,  // server -> client | status, pageId, offset, versions: [VersionInfo], more, total
    DocsVersion                   = 0x00120008,  // client -> server | pageId, version
    DocsVersionResponse           = 0x10120008,  // server -> client | status, pageId, version: VersionInfo, title, content
    DocsRestore                   = 0x00120009,  // client -> server | pageId, version, baseVersion
    DocsRestoreResponse           = 0x10120009,  // server -> client | status, pageId, version
    DocsDelete                    = 0x0012000A,  // client -> server | pageId
    DocsDeleteResponse            = 0x1012000A,  // server -> client | status, pageId, removed
    DocsAccess                    = 0x0012000B,  // client -> server | pageId, rows: [AccessRow]
    DocsAccessResponse            = 0x1012000B,  // server -> client | status, pageId
    DocsTemplates                 = 0x0012000C,  // client -> server | channelId
    DocsTemplatesResponse         = 0x1012000C,  // server -> client | status, channelId, templates: [Template]
    DocsTemplateSave              = 0x0012000D,  // client -> server | channelId, title, content, both sealed
    DocsTemplateSaveResponse      = 0x1012000D,  // server -> client | status, channelId, templateId
    DocsTemplateDelete            = 0x0012000E,  // client -> server | templateId
    DocsTemplateDeleteResponse    = 0x1012000E,  // server -> client | status, templateId
    DocsComments                  = 0x0012000F,  // client -> server | pageId, after?
    DocsCommentsResponse          = 0x1012000F,  // server -> client | status, pageId, comments: [Comment], more, after
    DocsCommentAdd                = 0x00120010,  // client -> server | pageId, threadId ("0" for new), kind, content (sealed)
    DocsCommentAddResponse        = 0x10120010,  // server -> client | status, pageId, commentId
    DocsCommentResolve            = 0x00120011,  // client -> server | commentId, resolved
    DocsCommentResolveResponse    = 0x10120011,  // server -> client | status, commentId
    DocsCommentDelete             = 0x00120012,  // client -> server | commentId
    DocsCommentDeleteResponse     = 0x10120012,  // server -> client | status, commentId
    DocsSuggestionSettle          = 0x00120013,  // client -> server | commentId, accepted; accepting saves the page first
    DocsSuggestionSettleResponse  = 0x10120013,  // server -> client | status, commentId
    DocsUpdate                    = 0x20120001,  // server -> those who see the channel | channelId, change, ...

    // --- Lists (0x13) ------------------------------------------------------------
    ListGet                       = 0x00130001,  // client -> server | channelId
    ListGetResponse               = 0x10130001,  // server -> client | status, channelId, settings, columnIds, labelIds, items: [...]
    ListItem                      = 0x00130002,  // client -> server | itemId
    ListItemResponse              = 0x10130002,  // server -> client | status, channelId, item: ItemInfo, content, activity: [Activity]
    ListCreate                    = 0x00130003,  // client -> server | channelId, column, title, content, checks: [...], label?, assignee?, due?, repeat?
    ListCreateResponse            = 0x10130003,  // server -> client | status, channelId, itemId
    ListEdit                      = 0x00130004,  // client -> server | itemId, title?, content? and checks?, label?, assignee?, due?, repeat?, threadName?
    ListEditResponse              = 0x10130004,  // server -> client | status, itemId
    ListMove                      = 0x00130005,  // client -> server | itemId, column, index
    ListMoveResponse              = 0x10130005,  // server -> client | status, itemId
    ListCheck                     = 0x00130006,  // client -> server | itemId, index, done
    ListCheckResponse             = 0x10130006,  // server -> client | status, itemId
    ListVote                      = 0x00130007,  // client -> server | itemId, on
    ListVoteResponse              = 0x10130007,  // server -> client | status, itemId
    ListDelete                    = 0x00130008,  // client -> server | itemId
    ListDeleteResponse            = 0x10130008,  // server -> client | status, itemId
    ListThread                    = 0x00130009,  // client -> server | itemId, name
    ListThreadResponse            = 0x10130009,  // server -> client | status, itemId, threadId
    ListSettingsSave              = 0x0013000A,  // client -> server | channelId, content, columnIds, labelIds
    ListSettingsSaveResponse      = 0x1013000A,  // server -> client | status, channelId
    ListTemplates                 = 0x0013000B,  // client -> server | channelId
    ListTemplatesResponse         = 0x1013000B,  // server -> client | status, channelId, templates: [{id, template, createdBy}]
    ListTemplateSave              = 0x0013000C,  // client -> server | channelId, template
    ListTemplateSaveResponse      = 0x1013000C,  // server -> client | status, templateId
    ListTemplateDelete            = 0x0013000D,  // client -> server | channelId, templateId
    ListTemplateDeleteResponse    = 0x1013000D,  // server -> client | status, templateId
    ListTemplateApply             = 0x0013000E,  // client -> server | channelId, content, columnIds, labelIds, items: [{...}]
    ListTemplateApplyResponse     = 0x1013000E,  // server -> client | status, channelId
    ListUpdate                    = 0x20130001,  // server -> those who see the list | channelId, change, ...

    // --- Calendars (0x15) --------------------------------------------------------
    EventList                     = 0x00150001,  // client -> server | channelId, from, to (at most 62 days)
    EventListResponse             = 0x10150001,  // server -> client | status, channelId, from, to, events: [...], rsvps: [{...}], mine: [{...}]
    EventGet                      = 0x00150002,  // client -> server | eventId, occurrence
    EventGetResponse              = 0x10150002,  // server -> client | status, event, content, occurrence, going, maybe, cant, counts, mine?, mayReadAnswers, threadReplies?
    EventCreate                   = 0x00150003,  // client -> server | channelId, title, content, start, end, allDay, repeat, until?, zone, colour, placeChannelId?, placeRoomId?, spec?
    EventCreateResponse           = 0x10150003,  // server -> client | status, channelId, eventId
    EventEdit                     = 0x00150004,  // client -> server | eventId, and what CREATE takes but channelId
    EventEditResponse             = 0x10150004,  // server -> client | status, eventId
    EventDelete                   = 0x00150005,  // client -> server | eventId
    EventDeleteResponse           = 0x10150005,  // server -> client | status, eventId
    EventRsvp                     = 0x00150006,  // client -> server | eventId, occurrence, status: going|maybe|cant|"" (taken back), answers?
    EventRsvpResponse             = 0x10150006,  // server -> client | status, eventId, occurrence
    EventAnswers                  = 0x00150007,  // client -> server | eventId, occurrence, offset?
    EventAnswersResponse          = 0x10150007,  // server -> client | status, eventId, occurrence, offset, responses: [{...}], total
    EventThread                   = 0x00150008,  // client -> server | eventId, name
    EventThreadResponse           = 0x10150008,  // server -> client | status, eventId, threadId
    EventUpdate                   = 0x20150001,  // server -> those who see the calendar | channelId, change, ...

    // --- Scheduling (0x16) -------------------------------------------------------
    SchedGet                      = 0x00160001,  // client -> server | channelId
    SchedGetResponse              = 0x10160001,  // server -> client | status, channelId, poll?, counts, answers, answersComplete, mine?, answered, notYet, notYetCount, history, mayChange
    SchedCreate                   = 0x00160002,  // client -> server | channelId, title, zone, firstDay: yyyy-MM-dd, days, from, to, closesAt?
    SchedCreateResponse           = 0x10160002,  // server -> client | status, channelId, pollId
    SchedAnswer                   = 0x00160003,  // client -> server | pollId, free: base64 bitmap
    SchedAnswerResponse           = 0x10160003,  // server -> client | status, pollId
    SchedClose                    = 0x00160004,  // client -> server | pollId
    SchedCloseResponse            = 0x10160004,  // server -> client | status, pollId
    SchedRemind                   = 0x00160005,  // client -> server | pollId
    SchedRemindResponse           = 0x10160005,  // server -> client | status, pollId, remindedAt
    SchedUpdate                   = 0x20160001,  // server -> those who see the channel | channelId, change, ...
    SchedReminded                 = 0x20160002,  // server -> those who may answer in the channel and have not | channelId, pollId, title, askedBy

    // --- Server templates (0x17) -------------------------------------------------
    TemplateState                 = 0x00170001,  // client -> server | the owner: empty
    TemplateStateResponse         = 0x10170001,  // server -> client | status, replaceAllowed
    TemplateImport                = 0x00170002,  // client -> server | a Plan (Template.h)
    TemplateImportResponse        = 0x10170002,  // server -> client | status, roles, categories, channels: {ref: id}, replaced

    // --- Reflexes (0x18) ---------------------------------------------------------
    ReflexList                    = 0x00180001,  // client -> server | empty
    ReflexListResponse            = 0x10180001,  // server -> client | status, reflexes: [summary], pausedAll, limit
    ReflexGet                     = 0x00180002,  // client -> server | id
    ReflexGetResponse             = 0x10180002,  // server -> client | status, id, definition, summary
    ReflexSave                    = 0x00180003,  // client -> server | id?, definition, enabled, picture?, confirmEveryone?, ref?
    ReflexSaveResponse            = 0x10180003,  // server -> client | status, id, ref?
    ReflexDelete                  = 0x00180004,  // client -> server | id
    ReflexDeleteResponse          = 0x10180004,  // server -> client | status, id
    ReflexEnable                  = 0x00180005,  // client -> server | id, enabled, confirmEveryone?
    ReflexEnableResponse          = 0x10180005,  // server -> client | status, id, enabled
    ReflexPauseAll                = 0x00180006,  // client -> server | paused
    ReflexPauseAllResponse        = 0x10180006,  // server -> client | status, paused
    ReflexChanged                 = 0x20180001,  // server -> everyone online with Manage Reflexes | reflexes: [summary], pausedAll, limit
    ReflexNotice                  = 0x20180002,  // server -> everyone online with Manage Reflexes | id, name, reason, args
    ReflexCommands                = 0x00180007,  // client -> server | channelId
    ReflexCommandsResponse        = 0x10180007,  // server -> client | status, channelId, commands: [{name, description, options}]
    ReflexCommand                 = 0x00180008,  // client -> server | channelId, name, options: empty
    ReflexCommandResponse         = 0x10180008,  // server -> client | status, name
    ReflexActions                 = 0x00180009,  // client -> server | empty
    ReflexActionsResponse         = 0x10180009,  // server -> client | status, messages: [{id, label}], members: [{id, label}]
    ReflexAction                  = 0x0018000A,  // client -> server | id, messageId or id, userId
    ReflexActionResponse          = 0x1018000A,  // server -> client | status, id
    ReflexEphemeral               = 0x20180003,  // server -> the one who used it | channelId, reflex: {id, name, picture}, text, at, invocation?
    ReflexTest                    = 0x0018000B,  // client -> server | definition, pretend: {member?, options?, text?}
    ReflexTestResponse            = 0x1018000B,  // server -> client | status, results: [{where, step?, what, args, text?}]
    ReflexHistory                 = 0x0018000C,  // client -> server | id; no id for the last runs of every reflex
    ReflexHistoryResponse         = 0x1018000C,  // server -> client | status, id, runs: [{...}]
    ReflexStopRun                 = 0x0018000D,  // client -> server | id, runId
    ReflexStopRunResponse         = 0x1018000D,  // server -> client | status, id, runId
    ReflexRunAgain                = 0x0018000E,  // client -> server | id, runId
    ReflexRunAgainResponse        = 0x1018000E,  // server -> client | status, id
    ReflexRunNow                  = 0x0018000F,  // client -> server | id
    ReflexRunNowResponse          = 0x1018000F,  // server -> client | status, id
    ReflexVersions                = 0x00180010,  // client -> server | id
    ReflexVersionsResponse        = 0x10180010,  // server -> client | status, id, versions: [{n, at, saver, enabled, changes}]
    ReflexVersion                 = 0x00180011,  // client -> server | id, n
    ReflexVersionResponse         = 0x10180011,  // server -> client | status, id, n, definition, enabled
    ReflexRestore                 = 0x00180012,  // client -> server | id, n, confirmEveryone?
    ReflexRestoreResponse         = 0x10180012,  // server -> client | status, id
    ReflexValues                  = 0x00180013,  // client -> server | empty
    ReflexValuesResponse          = 0x10180013,  // server -> client | status, values: [{...}], limit
    ReflexValueEntries            = 0x00180014,  // client -> server | id
    ReflexValueEntriesResponse    = 0x10180014,  // server -> client | status, id, entries: [{user, number?, lines?, changedMs, by}]
    ReflexValueSave               = 0x00180015,  // client -> server | id?, key, kind, scope, min?, max?, start?, ref?
    ReflexValueSaveResponse       = 0x10180015,  // server -> client | status, id, ref?
    ReflexValueDelete             = 0x00180016,  // client -> server | id
    ReflexValueDeleteResponse     = 0x10180016,  // server -> client | status, id
    ReflexValueSet                = 0x00180017,  // client -> server | id, user, number? | removeLine? | reset?
    ReflexValueSetResponse        = 0x10180017,  // server -> client | status, id, user
    ReflexButton                  = 0x00180018,  // client -> server | messageId, button
    ReflexButtonResponse          = 0x10180018,  // server -> client | status, messageId
    ReflexFormAnswer              = 0x00180019,  // client -> server | runId, answers: [{q, text|picks|number|date|scale}]
    ReflexFormAnswerResponse      = 0x10180019,  // server -> client | status, runId
    ReflexFormCancel              = 0x0018001A,  // client -> server | runId
    ReflexFormCancelResponse      = 0x1018001A,  // server -> client | status, runId
    ReflexForm                    = 0x20180004,  // server -> whom it asks | runId, reflex: {id, name, picture}, form, until
    ReflexPostUpdate              = 0x20180005,  // server -> the channel's viewers | channelId, messageId, card: {decided?}
    ReflexPick                    = 0x0018001B,  // client -> server | messageId, roles: [ids]
    ReflexPickResponse            = 0x1018001B,  // server -> client | status, messageId
    ReflexEvents                  = 0x0018001C,  // client -> server | channelId, ids?: [eventId]
    ReflexEventsResponse          = 0x1018001C,  // server -> client | status, channelId, events: [{...}], more?, missing?: [eventId]
    ReflexChannelTakeover         = 0x0018001D,  // client -> server | channelId
    ReflexChannelTakeoverResponse = 0x1018001D,  // server -> client | status, channelId

    // --- Media (0x14) ------------------------------------------------------------
    MediaList                     = 0x00140001,  // client -> server | channelId, filter: all|picture|video|audio|link, before?, ref?
    MediaListResponse             = 0x10140001,  // server -> client | status, channelId, filter, before, items: [message], more, ref?
    MediaAlbums                   = 0x00140002,  // client -> server | channelId
    MediaAlbumsResponse           = 0x10140002,  // server -> client | status, channelId, albums: [{...}], mayCreate
    MediaAlbum                    = 0x00140003,  // client -> server | albumId
    MediaAlbumResponse            = 0x10140003,  // server -> client | status, album: {...}, items: [message], mayEdit
    MediaAlbumEdit                = 0x00140004,  // client -> server | op: create|rename|cover|add|remove|move|delete, with that op's fields
    MediaAlbumEditResponse        = 0x10140004,  // server -> client | status, op, albumId
    MediaAlbumUpdate              = 0x10140005,  // server -> client | channelId, albumId, gone?

    // --- Watch together (0x1B) ---------------------------------------------------
    WatchStart                    = 0x001B0001,  // client -> server | channelId, sourceChannelId, itemId, durationMs
    WatchStartResponse            = 0x101B0001,  // server -> client | status, channelId
    WatchControl                  = 0x001B0002,  // client -> server | channelId, action: play|pause|seek, positionMs?
    WatchControlResponse          = 0x101B0002,  // server -> client | status, channelId, action
    WatchSettings                 = 0x001B0003,  // client -> server | channelId, everyonePause
    WatchSettingsResponse         = 0x101B0003,  // server -> client | status, channelId
    WatchStatus                   = 0x001B0004,  // client -> server | channelId, load: loading|ready|failed, percent
    WatchStatusResponse           = 0x101B0004,  // server -> client | status, channelId
    WatchStop                     = 0x001B0005,  // client -> server | channelId
    WatchStopResponse             = 0x101B0005,  // server -> client | status, channelId
    WatchGet                      = 0x001B0006,  // client -> server | channelId
    WatchGetResponse              = 0x101B0006,  // server -> client | status, ...state
    WatchState                    = 0x201B0001,  // server -> the call's members | channelId, active, itemId, sourceChannelId, hostId, positionMs, atMs, serverNowMs, playing, everyonePause, durationMs, viewers: {...}, mayView, item?: message

    // --- Plexus (0x1C) -----------------------------------------------------------
    PlexusLinksFetch              = 0x001C0001,  // client -> server | empty
    PlexusLinksFetchResponse      = 0x101C0001,  // server -> client | status, ownFingerprint, max, links:[{...}], blockedServers:[{...}]
    PlexusLinkAdd                 = 0x001C0002,  // client -> server | alias, address, fingerprint
    PlexusLinkAddResponse         = 0x101C0002,  // server -> client | status, alias
    PlexusLinkRemove              = 0x001C0003,  // client -> server | alias
    PlexusLinkRemoveResponse      = 0x101C0003,  // server -> client | status, alias
    PlexusLinkPause               = 0x001C0004,  // client -> server | alias, paused
    PlexusLinkPauseResponse       = 0x101C0004,  // server -> client | status, alias, paused
    PlexusLinkApprove             = 0x001C0005,  // client -> server | alias, fingerprint
    PlexusLinkApproveResponse     = 0x101C0005,  // server -> client | status, alias
    PlexusServerBlock             = 0x001C0006,  // client -> server | fingerprint, blocked
    PlexusServerBlockResponse     = 0x101C0006,  // server -> client | status, fingerprint, blocked
    PlexusUserBlock               = 0x001C0007,  // client -> server | fingerprint|alias (one), name|userId (one), blocked
    PlexusUserBlockResponse       = 0x101C0007,  // server -> client | status, blocked, fingerprint, userId
    PlexusLinksChanged            = 0x201C0001,  // server -> those allowed to see the page | empty: fetch again
    PlexusPeersFetch              = 0x001C0020,  // client -> server | empty
    PlexusPeersFetchResponse      = 0x101C0020,  // server -> client | status, servers:[{alias, fingerprint, serverKey, up, dm, logForked}]
    PlexusPeersChanged            = 0x201C0020,  // server -> every member online | empty: fetch again
    PlexusDmLookup                = 0x001C0021,  // client -> server | server, name, knownSize
    PlexusDmLookupResponse        = 0x101C0021,  // server -> client | server, alias, name, status; when found the bundle fields, witness, consistency
    PlexusDmStatus                = 0x201C0022,  // server -> client | toServer, toUserId, sendId, state: delivered|expired|refused, error?
    PlexusRequestsSet             = 0x001C0023,  // client -> server | mode?: linked|off, profile?: everyone|nobody
    PlexusRequestsSetResponse     = 0x101C0023,  // server -> client | status, mode, profile; the login profile carries plexusRequests, plexusProfile
    PlexusProfilesFetch           = 0x001C0024,  // client -> server | server, userIds:[≤100]
    PlexusProfilesFetchResponse   = 0x101C0024,  // server -> client | status, server, alias, profiles:[{...}]
    PlexusProfileChanged          = 0x201C0024,  // server -> members with a conversation | server, alias, userId, username, displayName, avatarHash, bio?, customStatus?, bannerHash?
    PlexusCallTunnel              = 0x001C0025,  // either way | callId, conn: 1-4, op: open|data|close, data?: base64 ≤48 KiB
    PlexusCallEnded               = 0x201C0025,  // server -> client | server, callId, reason: link|host|blocked|time|relay
    PlexusLinkHello               = 0x001C0010,  // dialer -> answerer | serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits
    PlexusLinkHelloResponse       = 0x101C0010,  // answerer -> dialer | serverKey, nonce, epoch, signature, linkVersions, features, maxAttachmentMb, limits
    PlexusLinkConfirm             = 0x001C0011,  // dialer -> answerer | signature
    PlexusLinkFrame               = 0x001C0012,  // either way | seq, kind, body, jump?
    PlexusLinkAck                 = 0x101C0012,  // either way | upTo
    PlexusLinkPing                = 0x001C0013,  // either way | nonce
    PlexusLinkPong                = 0x101C0013,  // either way | nonce
    PlexusLinkLive                = 0x001C0014,  // either way | callId or hub, op, ...; never queued, dropped with the connection

    // --- Plexus Hub (0x1D) -------------------------------------------------------
    HubList                       = 0x001D0001,  // client -> server | empty: hubs this server takes part in or hosts, as this member sees them
    HubListResponse               = 0x101D0001,  // server -> client | status, hubs:[{...}]
    HubChanged                    = 0x201D0001,  // server -> members online | empty: the list, a joined hub's channels or a host's state changed
    HubJoin                       = 0x001D0002,  // client -> server | hostFp, hub
    HubJoinResponse               = 0x101D0002,  // server -> client | status: joined|queued, hostFp, hub
    HubLeave                      = 0x001D0003,  // client -> server | hostFp, hub
    HubLeaveResponse              = 0x101D0003,  // server -> client | status, hostFp, hub
    HubHistory                    = 0x001D0004,  // client -> server | hostFp, hub, channel, before?: seq, limit ≤50
    HubHistoryResponse            = 0x101D0004,  // server -> client | status, hostFp, hub, channel, posts:[...], cards:[...], more, oldest?
    HubMembers                    = 0x001D0005,  // client -> server | hostFp, hub, offset, limit ≤200
    HubMembersResponse            = 0x101D0005,  // server -> client | status, hostFp, hub, total, admins:[...], servers:[{...}], members:[card]
    HubOp                         = 0x001D0006,  // client -> server | hostFp, hub, opId, op: post|edit|delete|react|unreact, channel, postId, time, text?, emoji?, sig
    HubOpResponse                 = 0x101D0006,  // server -> client | status: stored|queued, hostFp, hub, opId, seq?
    HubOpState                    = 0x201D0006,  // server -> the author's devices | hostFp, hub, opId, state: stored|refused|expired, seq?, error?
    HubUnsend                     = 0x001D0007,  // client -> server | hostFp, hub, opId
    HubUnsendResponse             = 0x101D0007,  // server -> client | status, hostFp, hub, opId
    HubEvent                      = 0x201D0007,  // server -> joined members online | hostFp, hub, channel, kind, post, cards:[...], card, react: actor, emoji, on
    HubAvatar                     = 0x001D0008,  // client -> server | hostFp, hub, fp, userId, hash
    HubAvatarResponse             = 0x101D0008,  // server -> client | status, hostFp, hub, fp, userId, hash, data (base64)
    HubAdminFetch                 = 0x001D0020,  // client -> server | empty
    HubAdminFetchResponse         = 0x101D0020,  // server -> client | status, maxHosted, maxMembers, maxServers, invites:[...], taking:[...], hosted:[...]
    HubAdminChanged               = 0x201D0020,  // server -> those allowed to see the page | empty: fetch again
    HubNew                        = 0x001D0021,  // client -> server | name ≤64, description ≤300
    HubNewResponse                = 0x101D0021,  // server -> client | status, hub
    HubInvite                     = 0x001D0022,  // client -> server | hub, alias
    HubInviteResponse             = 0x101D0022,  // server -> client | status, hub, alias
    HubAnswer                     = 0x001D0023,  // client -> server | hostFp, hub, accept
    HubAnswerResponse             = 0x101D0023,  // server -> client | status, hostFp, hub, accept
    HubWithdraw                   = 0x001D0024,  // client -> server | hostFp, hub
    HubWithdrawResponse           = 0x101D0024,  // server -> client | status, hostFp, hub
    HubRemoveServer               = 0x001D0025,  // client -> server (host) | hub, fp
    HubRemoveServerResponse       = 0x101D0025,  // server -> client | status, hub, fp
    HubClose                      = 0x001D0026,  // client -> server (host) | hub
    HubCloseResponse              = 0x101D0026,  // server -> client | status, hub
    HubMayJoin                    = 0x001D0027,  // client -> server | hostFp, hub, on
    HubMayJoinResponse            = 0x101D0027,  // server -> client | status, hostFp, hub, on
    HubChannel                    = 0x001D0028,  // client -> server (host) | hub, op: add|rename|remove|move, channel?, name?, type?, position?
    HubChannelResponse            = 0x101D0028,  // server -> client | status, hub, channel
    HubPins                       = 0x001D0009,  // client -> server | hostFp, hub, channel, offset
    HubPinsResponse               = 0x101D0009,  // server -> client | status, hostFp, hub, channel, posts:[post], cards, more
    HubThreads                    = 0x001D000A,  // client -> server | hostFp, hub, channel, before?: replies.last ms, limit ≤50
    HubThreadsResponse            = 0x101D000A,  // server -> client | status, hostFp, hub, channel, roots:[post], cards, more
    HubRoles                      = 0x001D000B,  // client -> server | hostFp, hub
    HubRolesResponse              = 0x101D000B,  // server -> client | status, hostFp, hub, roles:[...], bans:[...], bansTotal, cards:[...]
    HubOut                        = 0x201D0008,  // server -> the member's devices | hostFp, hub, reason: removed|banned
    HubAdminRole                  = 0x001D0029,  // client -> server (host) | hub, fp, userId, op: role|kick|ban|unban, role?, removePosts?
    HubAdminRoleResponse          = 0x101D0029,  // server -> client | status, hub, fp, userId, op
    HubSearch                     = 0x001D000C,  // client -> server | hostFp, hub, text?, channel?, author?:{...}, has?: file|image|link, before?: ms, after?: ms, offset, limit ≤25
    HubSearchResponse             = 0x101D000C,  // server -> client | status, hostFp, hub, offset, total, posts:[...], cards, more
    HubCallTicket                 = 0x001D000D,  // client -> server | hostFp, hub, channel, voice? (false: only watch a streaming channel)
    HubCallTicketResponse         = 0x101D000D,  // server -> client | status, hostFp, hub, channel, callId, url, token, expiresAt, tlsPins?
    HubCallJoined                 = 0x001D000E,  // client -> server | hostFp, hub, channel, callId
    HubCallJoinedResponse         = 0x101D000E,  // server -> client | status, hostFp, hub, channel, sealedKey (base64), keyIndex, members
    HubCallLeave                  = 0x001D000F,  // client -> server | hostFp, hub, channel
    HubCallLeaveResponse          = 0x101D000F,  // server -> client | status, ..
    HubCallSet                    = 0x001D0010,  // client -> server | hostFp, hub, channel, muted?, deafened?, voice?, screen?, camera?, title?, watching?
    HubCallSetResponse            = 0x101D0010,  // server -> client | status, ..
    HubCallModerate               = 0x001D0011,  // client -> server | hostFp, hub, channel, target:{...}, action: mute|unmute|disconnect|stopstream
    HubCallModerateResponse       = 0x101D0011,  // server -> client | status, ..
    HubCallList                   = 0x001D0012,  // client -> server | hostFp, hub
    HubCallListResponse           = 0x101D0012,  // server -> client | status, hostFp, hub, calls:[{channel, members}]
    HubCallUpdate                 = 0x201D0009,  // server -> joined members online | hostFp, hub, channel, members
    HubCallKey                    = 0x201D000A,  // server -> a call's participants | hostFp, hub, channel, callId, sealedKey, keySig, keyIndex
    HubCallEnded                  = 0x201D000B,  // server -> whom it took out | hostFp, hub, channel, callId, reason: disconnected|left|banned|host|link|time|channel
    HubMoved                      = 0x201D000C,  // server -> members online | oldHostFp, hub, newHostFp, newHostAlias
    HubAdminMove                  = 0x001D002A,  // client -> server (host) | hub, target: fp or hub, cancel: true
    HubAdminMoveResponse          = 0x101D002A,  // server -> client | status, hub, target?, unlinked:[fp]
    HubAdminMoveAnswer            = 0x001D002B,  // client -> server (target) | hostFp, hub, accept (accept false after accepting: cancel)
    HubAdminMoveAnswerResponse    = 0x101D002B,  // server -> client | status, hostFp, hub, accept

    // --- Calls (0x19) ------------------------------------------------------------
    CallTicket                    = 0x00190001,  // client -> server | channelId, voice?
    CallTicketResponse            = 0x10190001,  // server -> client | status, channelId, url, token, expiresAt, tlsPins?
    CallJoined                    = 0x00190002,  // client -> server | channelId, roomId?
    CallJoinedResponse            = 0x10190002,  // server -> client | status, channelId, key, keyIndex, members, roomError?
    CallLeave                     = 0x00190003,  // client -> server | empty: out of whatever call they are in
    CallLeaveResponse             = 0x10190003,  // server -> client | status
    CallSelf                      = 0x00190004,  // client -> server | muted, deafened
    CallSelfResponse              = 0x10190004,  // server -> client | status
    CallModerate                  = 0x00190005,  // client -> server | channelId, userId, action: mute|unmute|deafen|undeafen|disconnect
    CallModerateResponse          = 0x10190005,  // server -> client | status, channelId, userId, action
    CallList                      = 0x00190006,  // client -> server | empty
    CallListResponse              = 0x10190006,  // server -> client | status, calls: [{channelId, members}]
    CallRooms                     = 0x00190007,  // client -> server | channelId
    CallRoomsResponse             = 0x10190007,  // server -> client | status, channelId, settings, rooms
    CallRoomSave                  = 0x00190008,  // client -> server | channelId, roomId ("0" new), name, limit, roles, pttOnly, temporary
    CallRoomSaveResponse          = 0x10190008,  // server -> client | status, channelId, roomId
    CallRoomDelete                = 0x00190009,  // client -> server | channelId, roomId
    CallRoomDeleteResponse        = 0x10190009,  // server -> client | status, channelId, roomId
    CallMove                      = 0x0019000A,  // client -> server | channelId, roomId, userId ("0" themselves)
    CallMoveResponse              = 0x1019000A,  // server -> client | status, channelId, roomId, userId
    CallTalk                      = 0x0019000B,  // client -> server | mode: normal|priority|whisper|broadcast, users, rooms
    CallTalkResponse              = 0x1019000B,  // server -> client | status, mode
    CallVoiceSettings             = 0x0019000C,  // client -> server | channelId, bitrate, tempRooms, maxRooms, defaultLimit
    CallVoiceSettingsResponse     = 0x1019000C,  // server -> client | status, channelId
    CallVoice                     = 0x0019000D,  // client -> server | on
    CallVoiceResponse             = 0x1019000D,  // server -> client | status, on
    CallStream                    = 0x0019000E,  // client -> server | screen, camera, title?
    CallStreamResponse            = 0x1019000E,  // server -> client | status, screen, camera, title
    CallDmTicket                  = 0x0019000F,  // client -> server | peerId
    CallHand                      = 0x00190010,  // client -> server | action: raise|lower|leave
    CallHandResponse              = 0x10190010,  // server -> client | status, action
    CallWatch                     = 0x00190011,  // client -> server | userId ("0" none)
    CallWatchResponse             = 0x10190011,  // server -> client | status, userId
    CallDmTicketResponse          = 0x1019000F,  // server -> client | status, peerId, url, token, expiresAt, tlsPins?
    CallUpdate                    = 0x20190001,  // server -> the channel's viewers | channelId, members
    CallKey                       = 0x20190002,  // server -> a call's members | channelId, key, keyIndex
    CallEnded                     = 0x20190003,  // server -> whom it took out | channelId, reason: disconnected|permissions|channel
    CallRoomsUpdate               = 0x20190004,  // server -> the channel's viewers | channelId, settings, rooms
    CallRoute                     = 0x20190005,  // server -> a call's member | channelId, audience, sources, whisperers, priority

    // --- Roles channels (0x1A) ---------------------------------------------------
    RolemenuGet                   = 0x001A0001,  // client -> server | channelId
    RolemenuGetResponse           = 0x101A0001,  // server -> client | status, channelId, title?, description, groups: [...], counts: {...}, mayPick, canEdit
    RolemenuSave                  = 0x001A0002,  // client -> server | channelId, title?, description, groups
    RolemenuSaveResponse          = 0x101A0002,  // server -> client | status, channelId
    RolemenuPick                  = 0x001A0003,  // client -> server | channelId, roleId, on
    RolemenuPickResponse          = 0x101A0003,  // server -> client | status, channelId, roleId, on, dropped: [roleId]
    RolemenuUpdate                = 0x201A0001,  // server -> the channel's viewers | channelId, counts?

    // --- Message edit/delete (0xCC) ----------------------------------------------
    MsgEdit                       = 0x00CC0001,  // client -> server | messageId, channelId, content, attachments?, dropAttachments?
    MsgDelete                     = 0x00CC0002,  // client -> server
    MsgEditBroadcast              = 0x20CC0001,  // server -> clients
    MsgDeleteBroadcast            = 0x20CC0002,  // server -> clients
    MsgBulkDelete                 = 0x00CC0003,  // client -> server
    MsgBulkMove                   = 0x00CC0004,  // client -> server
    MsgBulkDeleteBroadcast        = 0x20CC0003,  // server -> clients
    MsgBulkMoveBroadcast          = 0x20CC0004,  // server -> clients
    MsgLookup                     = 0x00CC0005,  // client -> server | messages by id, for reply previews
    MsgLookupResponse             = 0x10CC0005,  // server -> client
    PinSet                        = 0x00CC0006,  // client -> server | messageId, pinned
    PinSetResponse                = 0x10CC0006,  // server -> client | messageId, status
    PinBroadcast                  = 0x20CC0006,  // server -> clients that see the channel | channelId, messageId, pinned, pinnedBy?, pinnedAt?
    PinList                       = 0x00CC0007,  // client -> server | channelId, beforeAt?, beforeId?
    PinListResponse               = 0x10CC0007,  // server -> client | status, channelId, messages, more, total, first
    ReactionSet                   = 0x00CC0009,  // client -> server | messageId, key, on
    ReactionSetResponse           = 0x10CC0009,  // server -> client | messageId, status
    ReactionBroadcast             = 0x20CC0009,  // server -> clients that see the channel | channelId, messageId, key, userId, on
    Search                        = 0x00CC0008,  // client -> server | requestId, text?, channelIds?, authorIds?, mentionIds?, has?, pinned?, after?, before?, olderThan?
    SearchResponse                = 0x10CC0008,  // server -> client | requestId, status, total, messages, more, threads
    Inbox                         = 0x00CC000A,  // client -> server | requestId, pings, skipChannelIds?, olderThan?, after?
    InboxResponse                 = 0x10CC000A,  // server -> client | as Magic::SearchResponse; the first page adds reminders: [{message, at}]

    // --- Recovery: seed phrase flow (0xAA) ---------------------------------------
    RecoveryRequest               = 0x00AA0001,  // client -> server | account id, to get a challenge
    RecoveryVerify                = 0x00AA0002,  // client -> server | signed challenge, new login credential and salt
    RecoveryChallenge             = 0x10AA0001,  // server -> client | 32 random bytes to sign
    RecoveryResponse              = 0x10AA0002,  // server -> client | recovery ok or failed
    RecoveryProvision             = 0x00AA0003,  // client -> server | authenticated: a new recovery key and backup-code verifiers
    RecoveryProvisionResponse     = 0x10AA0003,  // server -> client | status

    // --- Recovery: backup code flow (0xBB) ---------------------------------------
    BackupRecovery                = 0x00BB0001,  // client -> server | accountId, verifier, newPassword, newSalt
    BackupRecoveryResponse        = 0x10BB0001,  // server -> client
    BackupRegenerate              = 0x00BB0002,  // client -> server | authenticated: the verifiers of a fresh set
    BackupRegenerateResponse      = 0x10BB0002,  // server -> client | status
    BackupCodeOpen                = 0x00BB0003,  // client -> server | verifier; spends that code
    BackupCodeOpenResponse        = 0x10BB0003,  // server -> client | codeWrap:{salt, blob, slot}, keyring:{version, blob}, admit
    CodeWrapsSet                  = 0x00BB0004,  // linked device -> server | wraps:[{salt, blob}] x8, keyring:{version, blob}
    CodeWrapsSetResponse          = 0x10BB0004,  // server -> client | status
    KeyringSet                    = 0x00BB0005,  // linked device -> server | version, blob
    KeyringSetResponse            = 0x10BB0005,  // server -> client | status

    // --- User management, admin only (0xDD) --------------------------------------
    UserMgmtAction                = 0x00DD0001,  // client -> server | action (kick, ban, unban, delete, add_role, remove_role, timeout, end_timeout), userId, roleId?, seconds?, reason?
    UserMgmtActionResponse        = 0x10DD0001,  // server -> acting admin

    // --- DM / E2E crypto (0xEE) --------------------------------------------------
    DmKeyUpload                   = 0x00EE0001,  // client -> server | own DM public key, after login
    DmKeyRequest                  = 0x00EE0002,  // client -> server | whose DM public key
    DmKeyResponse                 = 0x10EE0002,  // server -> client
    PrekeyUpload                  = 0x00EE0003,  // client -> server | signed prekey, one-time prekeys, replace?
    PrekeyBundleRequest           = 0x00EE0004,  // client -> server | whose prekey bundle
    PrekeyCount                   = 0x00EE0005,  // client -> server | how many one-time prekeys are left
    PrekeyBundleResponse          = 0x10EE0004,  // server -> client | identity key, signed prekey, signature, one-time prekey
    DmIdentityRequest             = 0x00EE0006,  // client -> server
    DmIdentityResponse            = 0x10EE0006,  // server -> client
    DmMessageSend                 = 0x00EE0008,  // client -> server
    DmMessageReceive              = 0x10EE0008,  // server -> recipient
    DmMessageSendResponse         = 0x10EE0009,  // server -> sender | delivery ack
    DmMailboxPrefUpdate           = 0x00EE000A,  // client -> server
    DmRequest                     = 0x00EE000B,  // client -> server | request to open a DM session
    DmRequestAccept               = 0x00EE000C,  // client -> server | accept an incoming DM request
    DmRequestReject               = 0x00EE000D,  // client -> server | reject an incoming DM request; reason: KEYS when it could not be answered
    DmSessionEnd                  = 0x00EE000E,  // client -> server | close a DM session
    DmMessageEdit                 = 0x00EE000F,  // client -> server
    DmMessageEditReceive          = 0x10EE000F,  // server -> recipient
    DmMailboxAck                  = 0x00EE0010,  // client -> server | "messages":"<id>","controls":"<id>"
    DeviceHello                   = 0x00EE0011,  // client -> server | deviceId, devicePub, signature
    DeviceHelloResponse           = 0x10EE0011,  // server -> client | state: linked|first|unlinked, version?, devices?, signature?, maxDevices
    DeviceListPublish             = 0x00EE0012,  // client -> server | version, devices, signature, removed?
    DeviceListPublishResponse     = 0x10EE0012,  // server -> client | status
    DeviceListFetch               = 0x00EE0013,  // client -> server | userId
    DeviceListFetchResponse       = 0x10EE0013,  // server -> client | userId, version, devices, signature, timestamp, serverSignature
    DeviceListChanged             = 0x20EE0013,  // server -> the account's sessions and its contacts' | userId, version
    DmMessageSentCopy             = 0x10EE0014,  // server -> the sender's other devices | toUserId, fromDeviceId, timestamp, body, key, edit?
    LinkWait                      = 0x00EE0015,  // unlinked device -> server | sid, platform
    LinkWaitResponse              = 0x10EE0015,  // server -> client | status
    LinkJoin                      = 0x00EE0016,  // linked device -> server | empty
    LinkJoinResponse              = 0x10EE0016,  // server -> client | status
    LinkPaired                    = 0x20EE0016,  // server -> both devices | role: new|old, sid, platform, peerDeviceId
    LinkMsg                       = 0x00EE0017,  // either device -> server | payload or ack
    LinkEnd                       = 0x00EE0018,  // either device -> server | reason?
    SyncAppend                    = 0x00EE0019,  // linked device -> server | entries:[{skv, tag, once, kind, blob, pins?}]
    SyncAppendResponse            = 0x10EE0019,  // server -> client | status, results:[{seq} | {error}], used, cap
    SyncAppended                  = 0x20EE0019,  // server -> the account's other linked devices | seq, device
    SyncRead                      = 0x00EE001A,  // linked device -> server | after, max
    SyncReadResponse              = 0x10EE001A,  // server -> client | entries:[{seq, skv, tag, kind, blob, device}], more, used, cap, enabled
    SyncCompactBegin              = 0x00EE001B,  // linked device -> server | empty
    SyncCompactBeginResponse      = 0x10EE001B,  // server -> client | compactionId
    SyncCompactCommit             = 0x00EE001C,  // linked device -> server | compactionId, uptoSeq, pageSeqs, unpin?
    SyncCompactCommitResponse     = 0x10EE001C,  // server -> client | status, used, cap
    SyncSetEnabled                = 0x00EE001D,  // linked device -> server | enabled
    SyncSetEnabledResponse        = 0x10EE001D,  // server -> client | status, enabled, used, cap
    SyncPeerOffer                 = 0x00EE001E,  // linked device -> server | toDeviceId
    SyncPeerOfferResponse         = 0x10EE001E,  // server -> client | status
    SyncPeerPaired                = 0x20EE001E,  // server -> both devices | pairId, role: asker|giver, peerDeviceId
    SyncPeerMsg                   = 0x00EE001F,  // either device -> server | pairId, payload or pairId, ack
    SyncPeerEnd                   = 0x00EE0020,  // either device -> server | pairId, reason?
    KeylogHead                    = 0x00EE0021,  // client -> server | empty
    KeylogHeadResponse            = 0x10EE0021,  // server -> client | sth:{size, root, timestamp, signature}
    KeylogConsistency             = 0x00EE0022,  // client -> server | from, to
    KeylogConsistencyResponse     = 0x10EE0022,  // server -> client | from, to, proof:[hash]
    ServerBroadcast               = 0x20EE0001,  // server -> all clients

    // --- Avatars (0xFA) ----------------------------------------------------------
    AvatarRequest                 = 0x00FA0001,  // client -> server | "hashes":[...]
    AvatarResponse                = 0x10FA0001,  // server -> client | "avatars":{hash: base64}
};

/** @brief A magic in a log line: its number. */
inline QDebug operator<<(QDebug debug, Magic magic) { return debug << static_cast<quint32>(magic); }


/** @brief XChaCha20-Poly1305 nonce length. */
constexpr int AEAD_NONCE_SIZE = 24;
/** @brief Layer flags, combinable as a bitmask. */
enum LayerFlags : quint8 {
    LAYER_NONE = 0x00,
    LAYER_AEAD = 0x01,
    LAYER_PGP =  0x02
};

namespace synapsys::network {

    /** @brief Version of the handshake and framing both sides implement; 1.x only adds frames and optional fields. */
    constexpr quint8 kProtocolVersion = 1;

    constexpr quint8 kProtocolMin = 1;  ///< The oldest peer version this side still talks to.

    /** @brief Whether a peer that speaks @p version and talks down to @p min can talk with this side. */
    constexpr bool protocolAccepts(int version, int min) {
        return min >= 1 && min <= version && version <= 0xFF && min <= kProtocolVersion && version >= kProtocolMin;
    }

    /** @brief Largest body a frame may declare: a size near the top of 32 bits is an attack on the parser, not a frame. */
    constexpr quint32 kMaxFrameBody = 16u * 1024u * 1024u;

    /** @brief Appends field behind its 32-bit big-endian length, so two fields cannot be split differently and still match. */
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

    /** @brief "SynapSYS-dm-identity-v1", then framed: userId, X25519 key, Ed25519 key, timestamp. The server signs it. */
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

    /** @brief "SynapSYS-dm-signed-prekey-v2", then framed: server key, userId, deviceId, keyId, prekey; the identity key signs it. */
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

    /** @brief "SynapSYS/plexus/hub/callkey/v1", then framed: host key, hub, channel, callId, key index, sealed key hash. */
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

    /** @brief "SynapSYS-dm-device-list-v1", then framed: userId, version, count, device ids, list signature, timestamp. */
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

    /** @brief One frame's header. Only bodySize and the nonce travel in clear; magic and status are known once opened. */
    struct RequestHeader {
        Magic magic;                    ///< Request type (login, chat, register...); known once opened
        quint8  status;                 ///< Status code for request or response; known once opened
        quint32 bodySize;				///< Size of encrypted body in bytes
        quint8  flags;					///< LAYER_AEAD once the frame has been opened
        quint8  nonce[AEAD_NONCE_SIZE];	///< Nonce used for AEAD encryption

        RequestHeader() : magic(), status(0), bodySize(0), flags(0) {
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
         * remove(). bytesConsumed is -1 above kMaxFrameBody: the caller must drop the connection.
         */
        static bool deserializeAt(const QByteArray& buffer, int offset, SecureRequest& req, int& bytesConsumed) {
            bytesConsumed = 0;
            if (offset < 0 || offset > buffer.size()) return false;

            const qint64 available = static_cast<qint64>(buffer.size()) - offset;
            if (available < kHeaderSize + AEAD_NONCE_SIZE) return false; // header + nonce

            const uchar* data = reinterpret_cast<const uchar*>(buffer.constData()) + offset;
            const quint32 bodySize = qFromBigEndian<quint32>(data);

            // Checked before any cast: a body size in the top half of the range would go negative and pass below.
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
