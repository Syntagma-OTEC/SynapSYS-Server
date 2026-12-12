#include "src/handlers/chat/ChatHandler.h"
#include "src/channels/MessageController.h"
#include "src/model/Card.h"
#include "src/model/Forum.h"
#include "src/model/Media.h"
#include "src/model/Post.h"

#include "src/handlers/chat/AttachmentHandler.h"
#include "src/shared/NCCrypt.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/ChannelType.h"
#include "src/model/Forward.h"
#include "src/model/Role.h"
#include "src/model/SearchText.h"
#include "src/model/Expressions.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <algorithm>
#include <mutex>
#include <cmath>
#include <optional>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPair>
#include <QSet>
#include <QVector>
#include <unordered_set>

using namespace synapsys::model;

namespace synapsys::controller {

namespace {

    /** @brief An id exactly as the server writes ids; "07" or " 7" name the row "7" but would key caches and audit apart. */
    bool isMessageId(const QString& s) {
        if (s.isEmpty() || s.size() > 19 || s.front() == u'0') return false;
        for (const QChar c : s)
            if (c < u'0' || c > u'9') return false;

        bool ok = false;
        return s.toLongLong(&ok) > 0 && ok;
    }

    /** @return @p sealed opened with the key of @p channelId; empty when it does not open. */
    QString opened(ServerContext& ctx, uint64_t channelId, const QString& sealed) {
        try {
            NCCrypt crypt(ctx.messages.getChannelKey(channelId));
            return QString::fromStdString(crypt.msgDecrypt(sealed.toStdString()));
        } catch (const std::exception&) {
            return QString();
        }
    }

    /**
     * @brief Checks a forward into a channel and returns its stamp, or nothing when it is not a true copy.
     * Only the server holds both channels' keys, so only it can check the copy word for word and file for file
     * (model/Forward.h). One from a direct message cannot be checked and is stamped as only that.
     */
    std::optional<QJsonObject> checkedForward(ServerContext& ctx, const QJsonValue& asked, const QString& sealed,
                                              uint64_t channelId, uint64_t authorId, const QVector<QString>& attachmentIds) {
        namespace fwd = synapsys::model::forward;
        if (!asked.isObject() || asked.toObject().size() != 1) return std::nullopt;
        const QJsonObject o = asked.toObject();

        const QString copy = opened(ctx, channelId, sealed);
        const auto written = fwd::header(copy);
        if (!written) return std::nullopt;

        // Exactly the ids the message carries.
        const auto namesItsFiles = [&attachmentIds](const QStringList& named) {
            return named.size() == attachmentIds.size()
                && QSet<QString>(named.begin(), named.end()) == QSet<QString>(attachmentIds.begin(), attachmentIds.end());
        };

        if (o.value("dm").toBool(false)) {
            if (!written->dm) return std::nullopt;

            const fwd::Parts parts = fwd::parts(copy);
            QStringList named;
            for (const QStringList& image : parts.images) named << image.value(1);
            for (const QStringList& file : parts.files) named << file.value(2);
            if (!namesItsFiles(named)) return std::nullopt;
            return fwd::stamp(*written);
        }

        // A person's plain message the author can see.
        const QString sourceId = o.value("messageId").toString();
        if (!isMessageId(sourceId)) return std::nullopt;
        const auto source = ctx.messages.messageById(sourceId.toULongLong());
        if (!source || source->deleted() || !source->kind().isEmpty() || source->userId() == Message::kReflexAuthorId)
            return std::nullopt;

        const uint64_t sourceChannel = source->channelId().toULongLong();
        if (sourceChannel == 0 || !ctx.channels.canView(authorId, sourceChannel)) return std::nullopt;

        QStringList named;
        const QString original = opened(ctx, sourceChannel, source->content());
        if (original.isEmpty() || !fwd::isCopyOf(copy, original, &named) || !namesItsFiles(named)) return std::nullopt;

        // A forward of a forward keeps the first origin.
        fwd::Header from;
        if (const auto earlier = fwd::fromStamp(source->forward())) {
            from = *earlier;
        } else {
            from.channelId = sourceChannel;
            from.messageId = sourceId.toULongLong();
            from.authorId = source->userId();
            from.sentMs = source->timestamp().toMSecsSinceEpoch();
        }
        if (!fwd::agree(from, *written)) return std::nullopt;
        return fwd::stamp(from);
    }

    /** @brief The permission that lets an author delete an item together with others' replies in it. */
    model::Permission takesOthersWith(ServerContext& ctx, uint64_t channel) {
        return ctx.channels.channelType(channel) == model::ChannelType::Media ? ManageMedia : ManageForumPosts;
    }

    /** @brief Puts the others' threads an author's delete took along on the record, thread by thread. */
    void auditThreadsTaken(ServerContext& ctx, uint64_t actor, const std::vector<model::Thread>& threads) {
        for (const model::Thread& t : threads)
            recordAudit(ctx, actor, model::AuditAction::ThreadDelete, model::AuditTarget::Channel, t.channelId,
                        withThread({ {"name", ctx.messages.itemName(t.channelId, false)}, {"messages", t.messageCount} }, t));
    }
}

void ChatHandler::handleChat(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(Magic::Error);
    if (!r.wellFormed) return;
    const QJsonObject& obj = r.body;

    // Every message counts, accepted or not: the limit bounds how often one account makes the server store and broadcast.
    const QString limiterKey = QString::number(r.client.user.userId());
    if (!ctx.services.limiters[app::Limit::Chat].take(limiterKey)) return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", ctx.services.limiters[app::Limit::Chat].secondsUntilUnlocked(limiterKey)}});

    // A forward's header may take it past the usual length (model/Forward.h).
    const bool forwarding = obj.contains("forward");
    const int longest = kMaxChatContentLength + (forwarding ? model::forward::kHeaderMax : 0);
    const QString content = obj["content"].toString();
    if (!isAcceptableChatContent(content, longest))
        return r.fail(content.size() > longest ? ErrorCode::MessageTooLong : ErrorCode::ContentInvalid);

    // A channel that exists, in canonical form so "007" and "7" cannot land in two channels.
    const QString givenChannel = obj["channelId"].toString();
    if (!isMessageId(givenChannel) || !ctx.channels.channelExists(givenChannel.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);
    const QString channelId = QString::number(givenChannel.toULongLong());

    // Decided once and stamped: the text is opaque, so whether "@everyone" pings is recorded now, not guessed later.
    const uint64_t authorId = r.userId;
    const quint64 perms = channelPermissions(ctx, authorId, channelId);
    if (hasPermission(perms, ViewChannel) && ctx.channels.mustAgreeToRules(authorId)) return r.fail(ErrorCode::RulesNotAgreed);

    // Posts and items go only where their kind belongs; anything else there goes in a post's thread.
    // Read with value(): the operator would add the key to the request.
    const QString kind = obj.value("kind").toString();
    const bool post = kind == model::posts::kPost;
    const bool forumPost = kind == model::forum::kForum;
    const bool mediaItem = kind == model::media::kMedia;
    const uint64_t channelNumber = channelId.toULongLong();
    const bool topLevel = ctx.channels.parentOf(channelNumber) == 0;
    const model::ChannelType type = ctx.channels.channelType(channelNumber);
    const bool mayWrite = post      ? topLevel && type == model::ChannelType::Announcements && hasPermission(perms, CreateAnnouncements)
                        : forumPost ? topLevel && type == model::ChannelType::Forum && hasPermission(perms, CreateForumPosts)
                        : mediaItem ? topLevel && type == model::ChannelType::Media && hasPermission(perms, CreateMedia)
                                    : hasPermission(perms, SendMessages) && (!topLevel || model::takesChat(type));
    if (!hasPermission(perms, ViewChannel) || !mayWrite || (obj.contains("kind") && !post && !forumPost && !mediaItem)
        || (forwarding && obj.contains("kind"))) {
        // A time-out or lock is named so the client can say until when; anything else is just forbidden.
        const QString held = hasPermission(perms, ViewChannel) ? interactionRefusal(ctx, authorId, channelId) : QString();
        return r.fail(held.isEmpty() ? text(ErrorCode::Forbidden) : held);
    }

    // The same closed-thread gate for every writer in a thread.
    if (const char* closed = threadWriteRefusal(ctx, channelNumber, perms)) return r.fail(closed);

    // The gallery's filters go only by the item's stated kind.
    std::optional<model::media::Kind> mediaKind;
    if (mediaItem) {
        mediaKind = model::media::kindFromKey(obj.value("media").toString());
        if (!mediaKind) return r.fail(ErrorCode::InvalidFormat);
    }

    // A forum post: the forum's tags, at least one when it has any, and a thread name.
    QStringList forumTags;
    QString forumThreadName;
    if (forumPost) {
        const auto tags = model::ids::shortIdsFrom(obj.value("tags"), 0, model::forum::kMaxTagsPerPost);
        forumThreadName = cleanName(obj.value("threadName").toString());
        if (!tags || !obj.value("threadName").isString() || forumThreadName.isEmpty()
            || forumThreadName.size() > model::kThreadNameMax)
            return r.fail(ErrorCode::InvalidFormat);

        const auto settings = ctx.messages.forumSettings(channelNumber);
        const QStringList offered = settings ? settings->tagIds : QStringList();
        for (const QString& tag : *tags)
            if (!offered.contains(tag)) return r.fail(ErrorCode::TagUnknown);

        if (!offered.isEmpty() && tags->isEmpty()) return r.fail(ErrorCode::TagsRequired);
        forumTags = *tags;
    }

    // Files by id only, their keys inside the encrypted text. Each must be the author's own unsent upload, so a
    // message cannot claim someone else's file or keep one alive that another message owns.
    const QJsonArray named = obj["attachments"].toArray();
    QVector<QString> attachmentIds;
    for (const QJsonValue& v : named) {
        const QString id = v.toString();
        if (!AttachmentHandler::isAttachmentId(id) || attachmentIds.contains(id)) {
            attachmentIds.clear();
            break;
        }
        attachmentIds.append(id);
    }

    if (!attachmentIds.isEmpty() && !hasPermission(perms, AttachFiles)) return r.fail(ErrorCode::Forbidden);
    if (attachmentIds.size() != named.size() || attachmentIds.size() > kMaxAttachmentsPerMessage
        || !ctx.messageController.attachments().areUnsentChannelUploads(attachmentIds, authorId))
        return r.fail(ErrorCode::AttachmentInvalid);

    if (mediaKind) {
        const auto [least, most] = model::media::fileCount(*mediaKind);
        if (attachmentIds.size() < least || attachmentIds.size() > most) return r.fail(ErrorCode::AttachmentInvalid);
    }

    // A forward is a true copy of something its author can see, or refused.
    std::optional<QJsonObject> forwardStamp;
    if (forwarding) {
        forwardStamp = checkedForward(ctx, obj.value("forward"), content, channelNumber, authorId, attachmentIds);
        if (!forwardStamp) return r.fail(ErrorCode::ForwardInvalid);
    }

    // Named roles must exist and be mentionable unless the author may ping everyone: the text is opaque, so
    // this is the server's only say. A forward pings nobody: its mentions were someone else's.
    static constexpr int kMaxRoleMentions = 20;
    QVector<quint64> mentionRoles;
    const bool mayPingAny = hasPermission(perms, MentionEveryone) && !forwarding;
    for (const QJsonValue& v : forwarding ? QJsonArray() : obj["mentionRoles"].toArray()) {
        if (mentionRoles.size() >= kMaxRoleMentions) break;
        const quint64 id = json::idFrom(v);
        if (id == 0 || mentionRoles.contains(id)) continue;
        const auto role = ctx.roles.role(id);
        if (!role || role->isEveryone()) continue;
        if (role->mentionable || mayPingAny) mentionRoles.append(id);
    }

    // Last, once nothing else refuses: a turn is used up when taken.
    const int slowWait = takeSlowModeTurn(ctx, authorId, channelId, perms);
    if (slowWait > 0) return r.fail(ErrorCode::SlowMode, {{"retryAfterSeconds", slowWait}});

    Message msg(r.client.user.username(), content, channelId);
    if (post) msg.setKind(model::posts::kPost, QString());
    if (forumPost) msg.setKind(model::forum::kForum, QString());
    if (mediaKind) msg.setKind(model::media::kMedia, model::media::kindKey(*mediaKind));
    msg.setUserId(authorId);
    msg.setAuthorRole(ctx.roles.topRole(authorId).name);
    msg.setMentionEveryone(mayPingAny);
    msg.setMentionRoles(mentionRoles);
    if (forwardStamp) msg.setForward(*forwardStamp);

    if (forumPost) {
        switch (ctx.messageController.createForumPost(msg, attachmentIds, forumTags, forumThreadName, nullptr)) {
            case MessageController::ForumPostResult::Done:
                break;
            case MessageController::ForumPostResult::AttachmentInvalid:
                r.fail(ErrorCode::AttachmentInvalid);
                break;
            case MessageController::ForumPostResult::ThreadLimit:
                r.fail(ErrorCode::ThreadLimit);
                break;
        }
        return;
    }

    // Two sends can race for one upload; the loser is told, not stored.
    uint64_t made = 0;
    if (!ctx.messageController.handleClientMessage(msg, attachmentIds, &made)) return r.fail(ErrorCode::AttachmentInvalid);

    // A post that asks readers to confirm records who presses Got it.
    if (post && obj.value("confirm").toBool()) ctx.messages.createPostAck(made, channelId.toULongLong(), authorId);

    // In a private thread a mention of someone not let in reaches nobody; the sender is told whom.
    if (!topLevel && !forwarding && ctx.channels.isPrivateThread(channelNumber))
        tellUnreached(r.socket, r.layer, channelNumber, content);

    // Reflexes hear plain chat messages in channels only, not posts, items, forwards or threads.
    const uint64_t where = channelId.toULongLong();
    if (ctx.reflexes && !post && !mediaKind && !forwarding && ctx.channels.channelExists(where)
        && model::takesChat(ctx.channels.channelType(where)))
        ctx.reflexes->messagePosted(authorId, where, made, content);
}

uint64_t ChatHandler::readableParent(uint64_t userId, uint64_t channel) {
    const uint64_t parent = ctx.channels.parentOf(channel);
    return parent != 0 && ctx.channels.letsIn(userId, channel) ? parent : 0;
}

void ChatHandler::tellUnreached(SocketType clientSocket, SecureLayer* secureLayer, uint64_t threadId, const QString& sealedContent) {
    static const QRegularExpression mention(QStringLiteral("<@([0-9]{1,20})>"));
    static constexpr size_t kMostTold = 20;
    const QString plain = opened(ctx, threadId, sealedContent);

    std::vector<uint64_t> named;
    for (auto it = mention.globalMatch(plain); it.hasNext() && named.size() < kMostTold;) {
        const uint64_t id = it.next().captured(1).toULongLong();
        if (id != 0 && std::find(named.begin(), named.end(), id) == named.end()) named.push_back(id);
    }
    if (named.empty()) return;

    // One lookup in memory, not one query per name.
    const QSet<uint64_t> reached = ctx.channels.whoSees(named, threadId);
    QSet<uint64_t> notReached;
    for (uint64_t id : named)
        if (!reached.contains(id)) notReached.insert(id);
    if (notReached.isEmpty()) return;

    const QHash<uint64_t, User> known = ctx.userDatabase.getUsersByIds(notReached);
    QJsonArray missed;
    for (uint64_t id : named) {
        const auto it = known.constFind(id);
        if (it != known.constEnd() && it->isActive() && notReached.contains(id)) missed.append(QString::number(id));
    }
    if (missed.isEmpty()) return;

    secureLayer->sendSecure(clientSocket, Magic::ThreadUpdate, 0,
                            {{"op", "unreached"}, {"threadId", QString::number(threadId)}, {"userIds", missed}});
}

void ChatHandler::handleMessageHistoryRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(Magic::ChannelHistory);

    if (!r.wellFormed || !r.body.contains("channelId")) return r.fail(ErrorCode::NoChannelid);

    const QJsonObject& obj = r.body;
    QString channelId = obj["channelId"].toString();
    QString before = obj["before"].toString();
    // Zero would mean "no limit" to the database.
    const int limit = std::clamp(obj.value("limit").toInt(50), 1, 100);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    if (!hasChannelPermission(ctx, userId, channelId, ViewChannel)) return r.fail(ErrorCode::Forbidden, {{"channelId", channelId}});

    QJsonObject payload;
    payload["channelId"] = channelId;

    const QString around = obj["around"].toString();
    const QString after  = obj["after"].toString();
    std::vector<Message> messages;
    if (isMessageId(around)) {
        // A window around the message, as many older as newer, to page both ways.
        const QString through = QString::number(around.toULongLong() + 1);
        messages = ctx.messages.fetchMessagesByChannel(channelId, through, limit / 2 + 1);
        const bool older = static_cast<int>(messages.size()) == limit / 2 + 1;
        bool newer = false;
        auto later = ctx.messages.fetchMessagesAfter(channelId, around, limit / 2, newer);
        messages.insert(messages.end(), later.begin(), later.end());
        payload["around"] = around;
        payload["hasMore"] = older;
        payload["hasNewer"] = newer;
    } else if (isMessageId(after)) {
        bool newer = false;
        messages = ctx.messages.fetchMessagesAfter(channelId, after, limit, newer);
        payload["after"] = after;
        payload["hasNewer"] = newer;
    } else {
        messages = ctx.messages.fetchMessagesByChannel(channelId, before, limit);
        payload["hasMore"] = (static_cast<int>(messages.size()) == std::min(limit, 100));
        payload["before"] = before;
    }
    payload["messages"] = messagesToJson(ctx, messages, userId);

    r.ok(payload);
}

void ChatHandler::handleChannelUnreadQuery(ClientRequest& r) {
    if (!r.loggedIn()) return;

    static constexpr int kMaxChannels   = 200;
    static constexpr int kMaxPerChannel = 100;

    // The whole answer is bounded well under a frame; a channel cut short says "more" and the client asks again.
    static constexpr int kMaxMessages = 1000;
    static constexpr qsizetype kMaxAnswerBytes = network::kMaxFrameBody / 2;

    if (!r.body["channels"].isArray()) return r.fail(ErrorCode::InvalidFormat);

    const QJsonArray requested = r.body["channels"].toArray();
    if (requested.size() > kMaxChannels) return r.fail(ErrorCode::TooManyChannels);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    QJsonArray result;
    QSet<QString> answered;
    int messagesLeft = kMaxMessages;
    qsizetype bytesLeft = kMaxAnswerBytes;
    for (const QJsonValue& v : requested) {
        const QJsonObject entry = v.toObject();
        const QString channelId = entry["channelId"].toString();
        const QString after     = entry["after"].toString();
        if (!isMessageId(channelId)) continue;

        // The same channel two hundred times is one answer.
        if (answered.contains(channelId)) continue;
        answered.insert(channelId);

        QJsonObject out;
        out["channelId"] = channelId;

        // A hidden channel answers exactly like a missing one.
        if (!ctx.channels.canView(userId, channelId.toULongLong())) {
            out["newestId"] = QString();
            out["messages"] = QJsonArray();
            out["more"]     = false;
            result.append(out);
            continue;
        }

        const QString newest = ctx.messages.newestMessageId(channelId);
        out["newestId"] = newest;

        // No position, or read up to the newest: only the newest id is needed.
        bool more = false;
        std::vector<Message> messages;
        const bool behind = isMessageId(after) && !newest.isEmpty() && newest.toULongLong() > after.toULongLong();
        if (behind && messagesLeft > 0)
            messages = ctx.messages.fetchMessagesAfter(channelId, after, std::min(kMaxPerChannel, messagesLeft), more);
        else if (behind)
            more = true;   // nothing read for want of room

        QJsonArray asJson = messagesToJson(ctx, messages, userId);
        const qsizetype bytes = QJsonDocument(asJson).toJson(QJsonDocument::Compact).size();
        if (bytes > bytesLeft) {
            asJson = QJsonArray();
            more = true;
        } else {
            bytesLeft -= bytes;
            messagesLeft -= static_cast<int>(messages.size());
        }

        out["messages"] = asJson;
        out["more"]     = more;
        result.append(out);
    }

    r.ok({{"channels", result}});
}

void ChatHandler::handleChannelViewers(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString channelId = r.echoed("channelId");
    if (!isMessageId(channelId)) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // Hidden answers as missing.
    const uint64_t channel = channelId.toULongLong();
    if (!ctx.channels.canView(userId, channel)) return r.fail(ErrorCode::ChannelNotFound);

    // One answer per channel, shared until roles, channels or accounts change; a private thread's is worked
    // out each time, since who is in it changes on its own.
    const uint64_t membersAt = ctx.userDatabase.membersGeneration();
    QJsonObject answer = ctx.channels.isPrivateThread(channel)
        ? ctx.channels.privateThreadViewers(channel, ctx.userDatabase.memberIds())
        : ctx.channels.channelViewers(channel, membersAt, [this] { return ctx.userDatabase.memberIds(); });
    answer["status"] = "success";
    answer["channelId"] = channelId;

    r.ok(answer);
}

void ChatHandler::handleMessageLookup(ClientRequest& r) {
    if (!r.loggedIn()) return;

    static constexpr int kMaxIds = 50;

    if (!r.body["ids"].isArray()) return r.fail(ErrorCode::InvalidFormat);

    const QJsonArray requested = r.body["ids"].toArray();
    if (requested.size() > kMaxIds) return r.fail(ErrorCode::TooManyIds);

    QVector<int64_t> ids;
    QSet<QString> wanted;
    for (const QJsonValue& v : requested) {
        const QString id = v.toString();
        if (!isMessageId(id) || wanted.contains(id)) continue;
        wanted.insert(id);
        ids.append(id.toLongLong());
    }

    // Hidden or deleted messages are reported missing; a deleted one's marker says whose it was, so is sent to nobody.
    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    auto all = ctx.messages.fetchMessagesByIds(ids);
    std::vector<Message> messages;
    for (auto& msg : all) {
        if (msg.deleted() || !ctx.channels.canView(userId, msg.channelId().toULongLong())) continue;
        wanted.remove(msg.id());
        messages.push_back(std::move(msg));
    }

    QJsonArray missing;
    for (const QString& id : wanted) missing.append(id);

    QJsonObject payload;
    payload["messages"] = messagesToJson(ctx, messages, userId);
    payload["missing"]  = missing;
    r.ok(payload);
}

void ChatHandler::handleMessageEdit(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(Magic::MsgEdit);

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const QJsonObject& obj = r.body;
    QString messageId  = obj["messageId"].toString();
    QString newContent = obj["content"].toString();
    QString channelId  = obj["channelId"].toString();

    if (!isMessageId(messageId) || newContent.isEmpty() || channelId.isEmpty()) return r.fail(ErrorCode::MissingFields);
    if (!isAcceptableChatContent(newContent))
        return r.fail(newContent.size() > kMaxChatContentLength ? ErrorCode::MessageTooLong : ErrorCode::ContentInvalid);

    const uint64_t requesterUserId = r.userId;
    if (requesterUserId == 0) return r.fail(ErrorCode::NotLoggedIn);

    // An edit is a write and a broadcast.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Where the message actually is, not what the request named: the broadcast tells clients where to apply it.
    const QString actualChannel = ctx.messages.getChannelIdForMessage(messageId);
    if (actualChannel.isEmpty()) return r.fail(ErrorCode::MessageNotFound);

    // Only the author (the database checks) who may still write here; a post or item only while they may still make one.
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

    const QString kind = ctx.messages.getMessageKind(messageId);
    if (kind == QLatin1String("post") || kind == QLatin1String("forum") || kind == QLatin1String("media")) {
        const quint64 creates = createPermission(ctx.channels.channelType(actualChannel.toULongLong()));
        if (creates != 0 && (perms & creates) != creates) return r.fail(ErrorCode::Forbidden);
    }

    // A closed thread takes no edits, nor a locked forum post, whose body is in the forum channel itself.
    if (const char* closed = threadWriteRefusal(ctx, actualChannel.toULongLong(), perms)) return r.fail(closed);
    if (kind == QLatin1String("forum") && !hasPermission(perms, ManageForumPosts)) {
        const auto post = ctx.messages.forumPost(messageId.toULongLong());
        if (post && post->state.locked) return r.fail(QStringLiteral("POST_LOCKED"));
    }

    // A media item's pictures: at most two added (the editor's unsent uploads) and two dropped (theirs and this item's).
    QVector<QString> adding, dropping;
    auto attachmentIds = [](const QJsonValue& v, QVector<QString>& out) {
        if (v.isUndefined()) return true;
        if (!v.isArray() || v.toArray().size() > 2) return false;
        for (const QJsonValue& x : v.toArray()) {
            if (!AttachmentHandler::isAttachmentId(x.toString())) return false;
            if (!out.contains(x.toString())) out.append(x.toString());
        }
        return true;
    };
    if (!attachmentIds(obj.value("attachments"), adding) || !attachmentIds(obj.value("dropAttachments"), dropping)) return r.fail(ErrorCode::InvalidFormat);
    if ((!adding.isEmpty() || !dropping.isEmpty()) && kind != QLatin1String("media")) return r.fail(ErrorCode::Forbidden);
    if (!adding.isEmpty() && !ctx.messageController.attachments().areUnsentChannelUploads(adding, requesterUserId)) return r.fail(ErrorCode::AttachmentInvalid);

    // The result must still fit the item's kind; counted before anything is written.
    if (!adding.isEmpty() || !dropping.isEmpty()) {
        const std::vector<Message> stored = ctx.messages.fetchMessagesByIds({ messageId.toLongLong() });
        const auto itemKind = stored.empty() ? std::nullopt : model::media::kindFromKey(stored.front().target());
        const int have = ctx.messageController.attachments().countOfMessage(messageId.toULongLong());
        const int letGo = dropping.isEmpty() ? 0
            : ctx.messageController.attachments().countOfMessage(messageId.toULongLong(), dropping, requesterUserId);
        if (!itemKind || have < 0 || letGo < 0) return r.fail(ErrorCode::AttachmentInvalid);
        const auto [least, most] = model::media::fileCount(*itemKind);
        const int after = have - letGo + static_cast<int>(adding.size());
        if (after < least || after > most) return r.fail(ErrorCode::AttachmentInvalid);
    }

    // New files are bound first, all or none: one taken meanwhile refuses the whole edit.
    if (!adding.isEmpty() && !ctx.messageController.attachments().bindToMessage(adding, requesterUserId, messageId.toULongLong())) return r.fail(ErrorCode::AttachmentInvalid);
    if (!ctx.messages.editMessage(messageId, newContent, requesterUserId)) {
        // A failed edit leaves nothing bound to the item.
        if (!adding.isEmpty()) ctx.messageController.attachments().removeOwnedOfMessage(adding, requesterUserId, messageId.toULongLong());
        return r.fail(ErrorCode::EditFailed);
    }
    if (!dropping.isEmpty()) ctx.messageController.attachments().removeOwnedOfMessage(dropping, requesterUserId, messageId.toULongLong());

    QJsonObject broadcast;
    broadcast["messageId"]  = messageId;
    broadcast["channelId"]  = actualChannel;
    broadcast["content"]    = newContent;
    broadcast["editedAt"]   = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    ctx.messageController.broadcastMessageEdit(broadcast);
}

void ChatHandler::handleMessageDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(Magic::MsgDelete);

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const QJsonObject& obj = r.body;
    QString messageId = obj["messageId"].toString();
    QString channelId = obj["channelId"].toString();

    if (!isMessageId(messageId) || channelId.isEmpty()) return r.fail(ErrorCode::MissingFields);

    const uint64_t requesterUserId = r.userId;
    if (requesterUserId == 0) return r.fail(ErrorCode::NotLoggedIn);
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const std::vector<Message> stored = ctx.messages.fetchMessagesByIds({ messageId.toLongLong() });
    const uint64_t authorUserId = stored.empty() ? 0 : stored.front().userId();
    if (authorUserId == 0) return r.fail(ErrorCode::MessageNotFound);
    const QString actualChannel = stored.front().channelId();

    // One's own anywhere still seen; another's only with Manage there. Identity from the connection, authority from roles.
    const bool isOwnMessage = (authorUserId == requesterUserId);
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    const model::Permission moderates = isOwnMessage ? ManageMessages : moderationFor(stored.front().kind());
    if (!hasPermission(perms, ViewChannel) || (!isOwnMessage && !hasPermission(perms, moderates))
        || !mayModerateAuthor(ctx, requesterUserId, authorUserId))
        return r.fail(ErrorCode::Forbidden);

    // A post or item takes its replies with it. With others' replies in it, an author's delete is moderation: it
    // needs the channel's Manage permission and is audited. Either way only words the deleter outranks go.
    const uint64_t channelNumber = actualChannel.toULongLong();
    bool mayTake = true;
    std::vector<model::Thread> othersThreads = threadsTakenBy(ctx, requesterUserId, messageId, channelNumber, authorUserId, mayTake);
    if (!mayTake || (isOwnMessage && !othersThreads.empty() && !hasPermission(perms, takesOthersWith(ctx, channelNumber)))) return r.fail(ErrorCode::Forbidden);

    if (!ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete, actualChannel)) return r.fail(ErrorCode::DeleteFailed);

    if (isOwnMessage) auditThreadsTaken(ctx, requesterUserId, othersThreads);

    // Someone else's is moderation; one's own is nobody's business.
    if (!isOwnMessage) {
        const uint64_t place = auditPlaceOf(ctx, actualChannel.toULongLong());
        recordAudit(ctx, requesterUserId, model::AuditAction::MessageDelete, model::AuditTarget::User, authorUserId,
              { {"inChannel", QJsonObject{ {"id", QString::number(place)},
                                           {"name", ctx.messages.itemName(place, false)} }} });
    }

    QJsonObject broadcast;
    broadcast["messageId"] = messageId;
    broadcast["channelId"] = actualChannel.isEmpty() ? channelId : actualChannel;
    broadcast["hard"]      = ctx.state.hardDelete;
    ctx.messageController.broadcastMessageDelete(broadcast);
}

void ChatHandler::handleTypingStatus(ClientRequest& r, bool isTyping) {
    if (!r.loggedIn()) return;

    const QString channelId = r.body["channelId"].toString();
    if (channelId.isEmpty()) return;

    // Dropped silently past the limit: nobody waits on a typing notice, and a flood is a broadcast flood.
    const QString limiterKey = QString::number(r.client.user.userId());
    if (!ctx.services.limiters[app::Limit::Typing].take(limiterKey)) return;

    // Only where they could actually write, as handleChat() asks.
    const uint64_t typist = r.userId;
    if (!hasChannelPermission(ctx, typist, channelId, ViewChannel)
        || !hasChannelPermission(ctx, typist, channelId, SendMessages)) return;

    QJsonObject payload;
    // Canonical id form.
    payload["channelId"] = QString::number(channelId.toULongLong());
    payload["username"]  = r.client.user.username();
    payload["userId"]    = QString::number(typist);
    payload["isTyping"]  = isTyping;
    ctx.messageController.broadcastTypingStatus(payload);
}

void ChatHandler::handlePinSet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const QString messageId = r.echoed("messageId");
    if (!isMessageId(messageId) || !obj.value("pinned").isBool()) return r.fail(ErrorCode::MissingFields);
    const bool pin = obj.value("pinned").toBool();

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const QString where = ctx.messages.getChannelIdForMessage(messageId);
    const quint64 perms = where.isEmpty() ? 0 : channelPermissions(ctx, actorId, where);
    // Hidden answers as missing.
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);
    if (!hasPermission(perms, PinMessages)) return r.fail(ErrorCode::Forbidden);

    QString channelId;
    switch (ctx.messageController.setPinned(messageId, pin, actorId, &channelId)) {
        case services::MessageDatabase::PinResult::NotFound:
            return r.fail(ErrorCode::MessageNotFound);
        case services::MessageDatabase::PinResult::Unchanged:
            // Already as asked: no broadcast.
            r.ok({{"messageId", messageId}, {"status", "success"}});
            return;
        case services::MessageDatabase::PinResult::Done:
            break;
    }

    r.ok({{"messageId", messageId}, {"status", "success"}});

    QJsonObject told{ {"channelId", channelId}, {"messageId", messageId}, {"pinned", pin} };
    if (pin) {
        told["pinnedBy"] = QString::number(actorId);
        told["pinnedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    }
    ctx.messageController.broadcastToChannel(told, Magic::PinBroadcast, channelId.toULongLong());
    if (pin) ctx.messageController.postPinNotice(channelId, actorId, r.client.user.username(), messageId);

    // The audit names the message, never its text.
    const uint64_t place = auditPlaceOf(ctx, channelId.toULongLong());
    recordAudit(ctx, actorId, pin ? model::AuditAction::MessagePin : model::AuditAction::MessageUnpin, model::AuditTarget::Channel,
                place, { {"name", ctx.messages.itemName(place, false)}, {"messageId", messageId} });
}

void ChatHandler::handlePinList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const QString given = obj.value("channelId").toString();
    if (!isMessageId(given)) return r.fail(ErrorCode::MissingFields);
    const QString channelId = QString::number(given.toULongLong());

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    r.echo("channelId", channelId);
    if (!hasChannelPermission(ctx, userId, channelId, ViewChannel)) return r.fail(ErrorCode::Forbidden);

    // Pages newest first, since pins are unbounded; a page continues after (pinned at, id), and the first one has the count.
    QDateTime beforeAt;
    QString beforeId;
    if (obj.contains("beforeAt") || obj.contains("beforeId")) {
        beforeAt = QDateTime::fromString(obj.value("beforeAt").toString(), Qt::ISODateWithMs);
        beforeId = obj.value("beforeId").toString();
        if (!beforeAt.isValid() || !isMessageId(beforeId)) return r.fail(ErrorCode::InvalidFormat);
    }

    static constexpr int kPinPage = 50;
    bool more = false;
    auto messages = ctx.messages.pinnedMessages(channelId, kPinPage, beforeAt, beforeId, &more);
    QJsonObject answer{
        {"status", "success"},
        {"channelId", channelId},
        {"messages", messagesToJson(ctx, messages, userId)},
        {"more", more},
        {"first", !beforeAt.isValid()},
    };
    if (!beforeAt.isValid()) answer["total"] = ctx.messages.pinnedCount(channelId);

    r.ok(answer);
}

void ChatHandler::handleReactionSet(ClientRequest& r) {
    if (!r.loggedIn()) return;
    namespace ex = model::expressions;

    const QJsonObject& obj = r.body;
    const QString messageId = r.echoed("messageId");
    const QString key = obj.value("key").toString();
    if (!isMessageId(messageId) || !obj.value("on").isBool()) return r.fail(ErrorCode::MissingFields);
    const bool on = obj.value("on").toBool();
    const bool everyones = obj.value("all").toBool(false);
    // Clearing for everyone accepts any key, since its emoji may no longer be allowed.
    if (everyones ? (on || key.isEmpty() || key.size() > 64) : !ex::isReactionKey(key)) return r.fail(ErrorCode::BadKey);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    if (everyones) return clearReaction(r, messageId, key);
    // Reacting is writing, so not before agreeing to the rules.
    if (on && ctx.channels.mustAgreeToRules(userId)) return r.fail(ErrorCode::RulesNotAgreed);

    // Adding needs an existing server emoji; taking one back always works.
    if (on) {
        if (const quint64 custom = ex::customReactionId(key)) {
            const auto kind = ctx.userDatabase.expressionKind(custom);
            if (!kind || *kind != ex::Kind::Emoji) return r.fail(ErrorCode::BadKey);
        }
    }

    // Hidden answers as missing.
    const QString channelId = ctx.messages.getChannelIdForMessage(messageId);
    if (channelId.isEmpty() || !hasChannelPermission(ctx, userId, channelId, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);

    // A time-out or lock stops adding, never taking one's own back.
    if (on) {
        const QString held = interactionRefusal(ctx, userId, channelId);
        if (!held.isEmpty()) return r.fail(held);
    }

    QString where;
    using Result = services::MessageDatabase::ReactionResult;
    const Result result = ctx.messages.setReaction(messageId, key, userId, on, ex::kMaxReactionsPerMessage,
                                                            ex::kMaxOwnReactionsPerMessage, &where);
    if (result == Result::NotFound) return r.fail(ErrorCode::MessageNotFound);
    if (result == Result::Full) return r.fail(ErrorCode::ReactionLimit, {{"max", ex::kMaxReactionsPerMessage}});
    if (result == Result::OwnFull) return r.fail(ErrorCode::TooManyOwnReactions, {{"max", ex::kMaxOwnReactionsPerMessage}});

    r.ok({ {"messageId", messageId}, {"status", "success"} });
    if (result == Result::Unchanged) return;

    ctx.messageController.broadcastToChannel(QJsonObject{
        {"channelId", where}, {"messageId", messageId}, {"key", key},
        {"userId", QString::number(userId)}, {"on", on} }, Magic::ReactionBroadcast, where.toULongLong());

    if (on && ctx.reflexes) ctx.reflexes->reactionAdded(userId, where.toULongLong(), messageId.toULongLong(), key);
}

void ChatHandler::clearReaction(ClientRequest& r, const QString& messageId, const QString& key) {
    const uint64_t actorId = r.userId;

    // Moderation in the message's own channel; hidden answers as missing.
    const QString channelId = ctx.messages.getChannelIdForMessage(messageId);
    const quint64 perms = channelId.isEmpty() ? 0 : channelPermissions(ctx, actorId, channelId);
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);
    if (!hasPermission(perms, ManageMessages)) return r.fail(ErrorCode::Forbidden);

    QString where;
    using Result = services::MessageDatabase::ReactionResult;
    const Result result = ctx.messages.clearReaction(messageId, key, &where);
    if (result == Result::NotFound) return r.fail(ErrorCode::MessageNotFound);

    r.ok({ {"messageId", messageId}, {"status", "success"} });
    if (result == Result::Unchanged) return;

    ctx.messageController.broadcastToChannel(QJsonObject{
        {"channelId", where}, {"messageId", messageId}, {"key", key}, {"cleared", true} },
        Magic::ReactionBroadcast, where.toULongLong());

    // Audited like other moderation.
    const uint64_t place = auditPlaceOf(ctx, where.toULongLong());
    recordAudit(ctx, actorId, model::AuditAction::MessageReactionClear, model::AuditTarget::Channel, place,
                { {"name", ctx.messages.itemName(place, false)}, {"messageId", messageId}, {"key", key} });
}

void ChatHandler::handleSearch(ClientRequest& r) {
    if (!r.loggedIn()) return;

    static constexpr int kMaxChannels = 200;
    static constexpr int kMaxPeople   = 25;

    const QJsonObject& obj = r.body;
    // Echoed so the client can match the answer to its latest query.
    const int requestId = obj.value("requestId").toInt();
    r.echo("requestId", requestId);

    // Real ids, not too many.
    auto idList = [](const QJsonValue& v, int max, std::vector<uint64_t>& out) {
        if (v.isUndefined() || v.isNull()) return true;
        if (!v.isArray() || v.toArray().size() > max) return false;
        for (const QJsonValue& e : v.toArray()) {
            const QString s = e.toString();
            if (!isMessageId(s)) return false;
            out.push_back(s.toULongLong());
        }
        return true;
    };

    services::SearchIndex::Query query;
    query.text = obj.value("text").toString();
    std::vector<uint64_t> wanted;
    if (query.text.size() > 4 * search::kMaxQueryChars
        || !idList(obj.value("channelIds"), kMaxChannels, wanted)
        || !idList(obj.value("authorIds"), kMaxPeople, query.authors)
        || !idList(obj.value("mentionIds"), kMaxPeople, query.mentions))
        return r.fail(ErrorCode::BadQuery);

    query.has = static_cast<uint8_t>(obj.value("has").toInt() & (search::HasLink | search::HasImage
                                                                  | search::HasFile | search::HasVideo));
    if (obj.value("pinned").isBool()) query.pinned = obj.value("pinned").toBool();
    // Epoch milliseconds within a date's range; anything wider does not fit the integer.
    const auto millis = [](const QJsonValue& v) -> std::optional<int64_t> {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d < 0 || d > 1e15) return std::nullopt;
        return static_cast<int64_t>(d);
    };
    if (const auto after = millis(obj.value("after")))   query.afterMs  = *after;
    if (const auto before = millis(obj.value("before"))) query.beforeMs = *before;
    const QString olderThan = obj.value("olderThan").toString();
    if (isMessageId(olderThan)) query.olderThan = olderThan.toULongLong();
    query.limit = search::kPageSize;

    // An empty query would list every message.
    const bool filtered = !query.authors.empty() || !query.mentions.empty() || query.has != 0
                       || query.pinned.has_value() || obj.value("after").isDouble() || obj.value("before").isDouble();
    if (search::terms(query.text).isEmpty() && !filtered)
        return r.fail(ErrorCode::EmptyQuery);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Search])) return;

    // Only where they may read now (unreadable and missing hold nothing alike); threads are read through their channel.
    if (!wanted.empty()) {
        for (uint64_t channel : wanted)
            if (ctx.channels.canView(userId, channel)) query.channels.insert(channel);
    } else {
        for (uint64_t channel : ctx.channels.topLevelChannels())
            if (ctx.channels.canView(userId, channel)) query.channels.insert(channel);
        query.parentOf = [this, userId](uint64_t channel) { return readableParent(userId, channel); };
    }

    services::SearchIndex& index = ctx.messages.searchIndex();
    const auto found = index.search(query);
    if (!found) return r.fail(ErrorCode::Indexing, {{"progress", index.progress()}});

    sendFound(r, requestId, *found, query, userId);
}

void ChatHandler::handleInbox(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    // Echoed so the client can match the answer to its latest question.
    const int requestId = obj.value("requestId").toInt();
    r.echo("requestId", requestId);

    // Places muted on the asker's device are left out.
    const int pings = obj.value("pings").toInt() & search::PingAll;
    const QJsonValue skipped = obj.value("skipChannelIds");
    std::unordered_set<uint64_t> skip;
    if (!skipped.isUndefined() && !skipped.isNull()) {
        if (!skipped.isArray() || skipped.toArray().size() > search::kInboxMaxSkipped) return r.fail(ErrorCode::BadQuery);
        for (const QJsonValue& v : skipped.toArray()) {
            const QString id = v.toString();
            if (!isMessageId(id)) return r.fail(ErrorCode::BadQuery);
            skip.insert(id.toULongLong());
        }
    }
    if (pings == 0) return r.fail(ErrorCode::EmptyQuery);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Search])) return;

    // Pings of the asker, their roles as the server has them, or @everyone.
    services::SearchIndex::Query query;
    services::SearchIndex::Pings wanted;
    if (pings & search::PingYou) wanted.user = userId;
    if (pings & search::PingRoles)
        for (quint64 role : ctx.roles.rolesOf(userId)) wanted.roles.push_back(role);
    wanted.everyone = pings & search::PingEveryone;
    query.pings = std::move(wanted);

    query.skipAuthors.insert(userId);
    for (const auto& blocked : ctx.services.blocks.blockedBy(userId)) query.skipAuthors.insert(blocked);
    query.afterMs = QDateTime::currentMSecsSinceEpoch() - static_cast<int64_t>(search::kInboxDays) * 24 * 3600 * 1000;

    // "after" counts what is new, never past the window.
    if (const QJsonValue after = obj.value("after"); after.isDouble()) {
        const double d = after.toDouble();
        if (!std::isfinite(d) || d < 0 || d > 1e15) return r.fail(ErrorCode::BadQuery);
        query.afterMs = std::max<int64_t>(query.afterMs, static_cast<int64_t>(d));
    }
    const QString olderThan = obj.value("olderThan").toString();
    if (isMessageId(olderThan)) query.olderThan = olderThan.toULongLong();
    query.limit = search::kPageSize;

    // Only where they may read now; a skipped channel takes its threads with it.
    for (uint64_t channel : ctx.channels.topLevelChannels())
        if (!skip.count(channel) && ctx.channels.canView(userId, channel)) query.channels.insert(channel);
    query.notChannels = skip;
    query.parentOf = [this, userId](uint64_t channel) { return readableParent(userId, channel); };

    services::SearchIndex& index = ctx.messages.searchIndex();
    const auto found = index.search(query);
    if (!found) return r.fail(ErrorCode::Indexing, {{"progress", index.progress()}});

    // Unconfirmed post reminders, first page only, counted with what is new.
    QJsonArray reminders;
    if (query.olderThan == 0) {
        const auto kept = ctx.messages.postReminders(userId, query.afterMs, search::kPageSize);
        QVector<int64_t> ids;
        for (const auto& reminder : kept)
            if (!skip.count(reminder.channelId) && ctx.channels.canView(userId, reminder.channelId))
                ids.append(static_cast<int64_t>(reminder.messageId));
        std::vector<Message> posts;
        for (Message& m : ctx.messages.fetchMessagesByIds(ids))
            if (!m.deleted()) posts.push_back(std::move(m));
        const QJsonArray shown = messagesToJson(ctx, posts, userId);
        for (const QJsonValue& v : shown) {
            const QString id = v.toObject().value("id").toString();
            for (const auto& reminder : kept)
                if (QString::number(reminder.messageId) == id)
                    reminders.append(QJsonObject{ {"message", v}, {"at", static_cast<double>(reminder.atMs)} });
        }
    }

    sendFound(r, requestId, *found, query, userId, reminders);
}

void ChatHandler::sendFound(ClientRequest& r, int requestId,
                            const services::SearchIndex::Result& found, const services::SearchIndex::Query& where,
                            uint64_t userId, const QJsonArray& reminders) {
    // Any deleted since the query are left out.
    QVector<int64_t> ids;
    for (uint64_t id : found.ids) ids.append(static_cast<int64_t>(id));
    std::vector<Message> fetched = ctx.messages.fetchMessagesByIds(ids);
    QHash<QString, size_t> at;
    for (size_t i = 0; i < fetched.size(); ++i) at.insert(fetched[i].id(), i);

    std::vector<Message> messages;
    messages.reserve(fetched.size());
    for (uint64_t id : found.ids) {
        const auto it = at.constFind(QString::number(id));
        if (it == at.constEnd()) continue;
        const Message& m = fetched[*it];
        if (m.deleted() || !where.reads(m.channelId().toULongLong())) continue;
        messages.push_back(m);
    }

    // Threads among the places found, so a result opens it; each is in a channel the asker reads.
    QJsonObject threads;
    for (const Message& m : messages) {
        const uint64_t channel = m.channelId().toULongLong();
        if (threads.contains(m.channelId()) || ctx.channels.parentOf(channel) == 0) continue;
        if (const auto t = ctx.messages.thread(channel)) threads[m.channelId()] = t->toJson();
    }

    QJsonObject answer{
        {"requestId", requestId},
        {"status", "success"},
        {"total", static_cast<double>(found.total + static_cast<size_t>(reminders.size()))},
        {"more", found.more},
        {"messages", messagesToJson(ctx, messages, userId)},
        {"threads", threads}
    };
    if (!reminders.isEmpty()) answer["reminders"] = reminders;
    r.ok(answer);
}

void ChatHandler::handleMessageBulkDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(Magic::MsgBulkDelete);

    if (!r.wellFormed) return;

    const QJsonArray idsArray = r.body["messageIds"].toArray();
    if (idsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (idsArray.size() > kMaxBulk) return r.fail(ErrorCode::TooManyIds);

    const uint64_t requesterUserId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Each message is judged where it actually is, each channel asked once.
    QHash<QString, quint64> permsByChannel;
    auto permsIn = [&](const QString& ch) {
        auto it = permsByChannel.constFind(ch);
        if (it == permsByChannel.constEnd()) it = permsByChannel.insert(ch, channelPermissions(ctx, requesterUserId, ch));
        return *it;
    };

    // Only channels that lost something are told: nobody makes one channel reload over a deletion elsewhere.
    QSet<QString> touched;
    QHash<QString, int> othersDeleted;

    // One read, not three per id.
    QVector<int64_t> wanted;
    QSet<int64_t> seenIds;
    for (const auto& v : idsArray) {
        const QString id = v.toString();
        if (!isMessageId(id) || seenIds.contains(id.toLongLong())) continue;
        seenIds.insert(id.toLongLong());
        wanted.append(id.toLongLong());
    }
    const std::vector<Message> stored = ctx.messages.fetchMessagesByIds(wanted);

    for (const Message& m : stored) {
        const QString messageId = m.id();
        const uint64_t authorUserId = m.userId();
        if (authorUserId == 0) continue;

        const QString channel = m.channelId();
        if (channel.isEmpty()) continue;

        const quint64 perms = permsIn(channel);
        if (!hasPermission(perms, ViewChannel)) continue;
        if (authorUserId != requesterUserId && !hasPermission(perms, moderationFor(m.kind()))) continue;
        if (!mayModerateAuthor(ctx, requesterUserId, authorUserId)) continue;

        // The single-delete rule for posts with others' replies.
        const uint64_t channelNumber = channel.toULongLong();
        bool mayTake = true;
        std::vector<model::Thread> othersThreads = threadsTakenBy(ctx, requesterUserId, messageId, channelNumber, authorUserId, mayTake);
        if (!mayTake) continue;
        if (authorUserId == requesterUserId && !othersThreads.empty() && !hasPermission(perms, takesOthersWith(ctx, channelNumber))) continue;

        if (ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete, channel)) {
            touched.insert(channel);
            if (authorUserId != requesterUserId) ++othersDeleted[channel];
            else auditThreadsTaken(ctx, requesterUserId, othersThreads);
        }
    }

    // One audit entry per channel for others' messages.
    for (auto it = othersDeleted.constBegin(); it != othersDeleted.constEnd(); ++it) {
        const uint64_t place = auditPlaceOf(ctx, it.key().toULongLong());
        recordAudit(ctx, requesterUserId, model::AuditAction::MessageBulkDelete, model::AuditTarget::Channel, place,
              { {"name", ctx.messages.itemName(place, false)}, {"count", it.value()} });
    }

    for (const QString& channel : touched) {
        QJsonObject broadcast;
        broadcast["channelId"] = channel;
        broadcast["hard"]      = ctx.state.hardDelete;
        ctx.messageController.broadcastBulkDelete(broadcast);
    }
}

void ChatHandler::handleMessageBulkMove(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(Magic::MsgBulkMove);

    if (!r.wellFormed) return;

    const QString givenTarget = r.body["targetChannelId"].toString();
    const QJsonArray itemsArray = r.body["items"].toArray();
    if (!isMessageId(givenTarget) || itemsArray.isEmpty()) return;

    // Canonical form, and only somewhere that exists.
    const QString targetChannelId = QString::number(givenTarget.toULongLong());
    if (!ctx.channels.channelExists(targetChannelId.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);

    constexpr int kMaxBulk = 200;
    if (itemsArray.size() > kMaxBulk) return r.fail(ErrorCode::TooManyIds);

    // Manage Messages and sight at both ends: a server-wide Manage Messages survives an overwrite that only hides
    // a channel, and must not carry messages across it. Hidden answers as missing.
    const uint64_t requesterUserId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;
    if (!ctx.channels.canView(requesterUserId, targetChannelId.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasChannelPermission(ctx, requesterUserId, targetChannelId, ManageMessages)) return r.fail(ErrorCode::Forbidden);

    // Never among posts, where nothing would show them.
    const uint64_t target = targetChannelId.toULongLong();
    if (ctx.channels.parentOf(target) == 0 && !model::takesChat(ctx.channels.channelType(target))) return r.fail(ErrorCode::Forbidden);

    // A move is a write, so not into a closed thread.
    if (const char* closed = threadWriteRefusal(ctx, target, channelPermissions(ctx, requesterUserId, targetChannelId))) return r.fail(closed);

    // Re-encoded from storage under the target's key, never the content sent, so nobody puts words in another's mouth.
    QVector<int64_t> ids;
    for (const auto& v : itemsArray) {
        const QString id = v.isObject() ? v.toObject()["messageId"].toString() : QString();
        if (!isMessageId(id)) continue;
        const int64_t asNumber = id.toLongLong();
        if (!ids.contains(asNumber)) ids.append(asNumber);
    }

    std::vector<Message> stored = ctx.messages.fetchMessagesByIds(ids);
    // The first one asked for decides the source channel.
    std::sort(stored.begin(), stored.end(), [&ids](const Message& a, const Message& b) {
        return ids.indexOf(a.id().toLongLong()) < ids.indexOf(b.id().toLongLong());
    });

    uint32_t targetKey = 0;
    try { targetKey = ctx.messages.getChannelKey(targetChannelId.toULongLong()); }
    catch (const std::exception&) {
        return r.fail(ErrorCode::ChannelNotFound);
    }

    QVector<QPair<QString, QString>> items; // messageId -> its text under the target channel's key
    QString sourceChannelId;
    uint32_t sourceKey = 0;
    for (const Message& m : stored) {
        if (m.deleted()) continue;
        const QString from = m.channelId();
        if (from.isEmpty() || from == targetChannelId) continue;

        // One source per move: the broadcast names one, so others would show stale history.
        if (sourceChannelId.isEmpty()) {
            if (!ctx.channels.canView(requesterUserId, from.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);
            if (!hasChannelPermission(ctx, requesterUserId, from, ManageMessages)) return r.fail(ErrorCode::Forbidden);
            try { sourceKey = ctx.messages.getChannelKey(from.toULongLong()); }
            catch (const std::exception&) { return; }
            sourceChannelId = from;
        }

        if (from != sourceChannelId) continue;
        // Another's only if the mover outranks them.
        if (!mayModerateAuthor(ctx, requesterUserId, m.userId())) continue;

        QString moved;
        try {
            const std::string plain = NCCrypt(sourceKey).msgDecrypt(m.content().toStdString());
            moved = QString::fromStdString(NCCrypt(targetKey).msgEncrypt(plain));
        } catch (const std::exception&) {
            continue;
        }
        if (!isAcceptableChatContent(moved)) continue;
        items.push_back({ m.id(), moved });
    }
    if (items.isEmpty()) return;

    auto movedIds = ctx.messages.bulkMoveMessages(items, targetChannelId);
    if (movedIds.empty()) return;

    const uint64_t fromPlace = auditPlaceOf(ctx, sourceChannelId.toULongLong());
    const uint64_t toPlace = auditPlaceOf(ctx, targetChannelId.toULongLong());
    recordAudit(ctx, requesterUserId, model::AuditAction::MessageBulkMove, model::AuditTarget::Channel, fromPlace, {
        {"name", ctx.messages.itemName(fromPlace, false)},
        {"toChannel", QJsonObject{ {"id", QString::number(toPlace)},
                                   {"name", ctx.messages.itemName(toPlace, false)} }},
        {"count", static_cast<int>(movedIds.size())},
    });

    QJsonObject broadcast;
    broadcast["sourceChannelId"] = sourceChannelId;
    broadcast["targetChannelId"] = targetChannelId;
    ctx.messageController.broadcastBulkMove(broadcast);
}

} // namespace synapsys::controller
