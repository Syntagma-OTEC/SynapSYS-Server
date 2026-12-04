#include "src/handlers/chat/ChatHandler.h"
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

    /**
     * @brief An id exactly as the server writes ids: decimal digits, no sign,
     *        no space, no leading zero. "07" or " 7" name the same row as "7"
     *        but would key caches, broadcasts and audit entries apart.
     */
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
            NCCrypt crypt(ctx.messageController.channelKey(channelId));
            return QString::fromStdString(crypt.msgDecrypt(sealed.toStdString()));
        } catch (const std::exception&) {
            return QString();
        }
    }

    /**
     * @brief Checks a forward into a channel, and says what to stamp it with.
     *
     * Only the server holds both channels' keys, so only it can tell that the
     * copy is the message it says it is (model/Forward.h): one the author can
     * see, word for word and file for file, its files their own new uploads.
     * One from a direct message cannot be checked against anything; it is
     * stamped as only that, and shows no more.
     *
     * @param asked The request's "forward".
     * @param sealed The copy, as sent.
     * @return The stamp; nothing when it is not a true forward.
     */
    std::optional<QJsonObject> checkedForward(ServerContext& ctx, const QJsonValue& asked, const QString& sealed,
                                              uint64_t channelId, uint64_t authorId, const QVector<QString>& attachmentIds) {
        namespace fwd = synapsys::model::forward;
        if (!asked.isObject() || asked.toObject().size() != 1) return std::nullopt;
        const QJsonObject o = asked.toObject();

        const QString copy = opened(ctx, channelId, sealed);
        const auto written = fwd::header(copy);
        if (!written) return std::nullopt;

        // The ids it names must be the ones the message carries, no more and no fewer.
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

        // A person's plain message, there to see for the author.
        const QString sourceId = o.value("messageId").toString();
        if (!isMessageId(sourceId)) return std::nullopt;
        const auto source = ctx.messageController.message(sourceId.toULongLong());
        if (!source || source->deleted() || !source->kind().isEmpty() || source->userId() == Message::kReflexAuthorId)
            return std::nullopt;

        const uint64_t sourceChannel = source->channelId().toULongLong();
        if (sourceChannel == 0 || !ctx.messageController.canView(authorId, sourceChannel)) return std::nullopt;

        QStringList named;
        const QString original = opened(ctx, sourceChannel, source->content());
        if (original.isEmpty() || !fwd::isCopyOf(copy, original, &named) || !namesItsFiles(named)) return std::nullopt;

        // Where it came from: this message, or, for a forward of a forward, where that one did.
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
        return ctx.messageController.channelType(channel) == model::ChannelType::Media ? ManageMedia : ManageForumPosts;
    }

    /** @brief Puts the others' threads an author's delete took along on the record, thread by thread. */
    void auditThreadsTaken(ServerContext& ctx, uint64_t actor, const std::vector<model::Thread>& threads) {
        for (const model::Thread& t : threads)
            recordAudit(ctx, actor, model::AuditAction::ThreadDelete, model::AuditTarget::Channel, t.channelId,
                        withThread({ {"name", ctx.messageController.itemName(t.channelId, false)}, {"messages", t.messageCount} }, t));
    }
}

void ChatHandler::handleChat(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(MAGIC_ERROR);
    if (!r.wellFormed) return;
    const QJsonObject& obj = r.body;

    // Every message counts, accepted or not: what is being bounded is how
    // often one account can make the server store and broadcast.
    const QString limiterKey = QString::number(r.client.user.userId());
    if (!ctx.services.limiters[app::Limit::Chat].take(limiterKey)) return r.fail(ErrorCode::RateLimited, {{"retryAfterSeconds", ctx.services.limiters[app::Limit::Chat].secondsUntilUnlocked(limiterKey)}});

    // A forward's header may take it past the usual length (model/Forward.h).
    const bool forwarding = obj.contains("forward");
    const int longest = kMaxChatContentLength + (forwarding ? model::forward::kHeaderMax : 0);
    const QString content = obj["content"].toString();
    if (!isAcceptableChatContent(content, longest))
        return r.fail(content.size() > longest ? ErrorCode::MessageTooLong : ErrorCode::ContentInvalid);

    // A channel that exists. Anything else would be stored under a name no
    // client can open and broadcast to everyone regardless.
    // The id is stored in the form every other message has it, so "007"
    // and "7" cannot land in two channels.
    const QString givenChannel = obj["channelId"].toString();
    if (!isMessageId(givenChannel) || !ctx.messageController.channelExists(givenChannel.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);
    const QString channelId = QString::number(givenChannel.toULongLong());

    // What this account may do here, decided once and stamped on the message
    // where it matters: the text is opaque, so whether "@everyone" in it is a
    // ping or a word is recorded now rather than guessed at later.
    const uint64_t authorId = r.userId;
    const quint64 perms = channelPermissions(ctx, authorId, channelId);
    if (hasPermission(perms, ViewChannel) && ctx.messageController.mustAgreeToRules(authorId)) return r.fail(ErrorCode::RulesNotAgreed);

    // A post goes in an announcements channel or a forum, and an item in a
    // media channel, by those who may post there; anything else into one goes
    // in the thread of one of its posts or items.
    // Read with value(): the operator would add the key to the request it looks in.
    const QString kind = obj.value("kind").toString();
    const bool post = kind == model::posts::kPost;
    const bool forumPost = kind == model::forum::kForum;
    const bool mediaItem = kind == model::media::kMedia;
    const uint64_t channelNumber = channelId.toULongLong();
    const bool topLevel = ctx.messageController.parentOf(channelNumber) == 0;
    const model::ChannelType type = ctx.messageController.channelType(channelNumber);
    const bool mayWrite = post      ? topLevel && type == model::ChannelType::Announcements && hasPermission(perms, CreateAnnouncements)
                        : forumPost ? topLevel && type == model::ChannelType::Forum && hasPermission(perms, CreateForumPosts)
                        : mediaItem ? topLevel && type == model::ChannelType::Media && hasPermission(perms, CreateMedia)
                                    : hasPermission(perms, SendMessages) && (!topLevel || model::takesChat(type));
    if (!hasPermission(perms, ViewChannel) || !mayWrite || (obj.contains("kind") && !post && !forumPost && !mediaItem)
        || (forwarding && obj.contains("kind"))) {
        // Told why when a time-out or a lock is what stands in the way, so the
        // client can say until when; anything else is just forbidden.
        const QString held = hasPermission(perms, ViewChannel) ? interactionRefusal(ctx, authorId, channelId) : QString();
        return r.fail(held.isEmpty() ? text(ErrorCode::Forbidden) : held);
    }

    // A forum post locked, or closed as a duplicate; any other thread archived, or locked: the same gate for every
    // creator of messages in a thread.
    if (const char* closed = threadWriteRefusal(ctx, channelNumber, perms)) return r.fail(closed);

    // An item says what it is, which is all the gallery's filters go by.
    std::optional<model::media::Kind> mediaKind;
    if (mediaItem) {
        mediaKind = model::media::kindFromKey(obj.value("media").toString());
        if (!mediaKind) return r.fail(ErrorCode::InvalidFormat);
    }

    // A forum post: tags the forum has, at least one when it has any, and a
    // name for the thread its replies go in.
    QStringList forumTags;
    QString forumThreadName;
    if (forumPost) {
        const auto tags = model::forum::tagIdsFrom(obj.value("tags"), model::forum::kMaxTagsPerPost);
        forumThreadName = cleanName(obj.value("threadName").toString());
        if (!tags || !obj.value("threadName").isString() || forumThreadName.isEmpty()
            || forumThreadName.size() > model::kThreadNameMax)
            return r.fail(ErrorCode::InvalidFormat);

        const auto settings = ctx.messageController.forumSettings(channelNumber);
        const QStringList offered = settings ? settings->tagIds : QStringList();
        for (const QString& tag : *tags)
            if (!offered.contains(tag)) return r.fail(ErrorCode::TagUnknown);

        if (!offered.isEmpty() && tags->isEmpty()) return r.fail(ErrorCode::TagsRequired);
        forumTags = *tags;
    }

    // The files the message shows, by id only: their keys are inside the
    // encrypted text. Each must be one of this author's own uploads, not yet
    // sent, so a message cannot claim somebody else's file or keep one alive
    // that another message already owns.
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

    // An item carries the files its kind does, and no more.
    if (mediaKind) {
        const auto [least, most] = model::media::fileCount(*mediaKind);
        if (attachmentIds.size() < least || attachmentIds.size() > most) return r.fail(ErrorCode::AttachmentInvalid);
    }

    // A forward is a true copy of something its author can see, or nothing.
    std::optional<QJsonObject> forwardStamp;
    if (forwarding) {
        forwardStamp = checkedForward(ctx, obj.value("forward"), content, channelNumber, authorId, attachmentIds);
        if (!forwardStamp) return r.fail(ErrorCode::ForwardInvalid);
    }

    // The roles it may ping, out of the ones it says it names: each must
    // exist and be mentionable, unless the author may ping everyone here.
    // The text is opaque to the server, so this is the only say it has.
    // A forward pings nobody: its mentions were someone else's.
    static constexpr int kMaxRoleMentions = 20;
    QVector<quint64> mentionRoles;
    const bool mayPingAny = hasPermission(perms, MentionEveryone) && !forwarding;
    for (const QJsonValue& v : forwarding ? QJsonArray() : obj["mentionRoles"].toArray()) {
        if (mentionRoles.size() >= kMaxRoleMentions) break;
        const quint64 id = v.toString().toULongLong();
        if (id == 0 || mentionRoles.contains(id)) continue;
        const auto role = ctx.roles.role(id);
        if (!role || role->isEveryone()) continue;
        if (role->mentionable || mayPingAny) mentionRoles.append(id);
    }

    // Last, once nothing else refuses it: a turn is used up when taken.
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

    // A post that asks its readers to confirm: who presses Got it is kept from now on.
    if (post && obj.value("confirm").toBool()) ctx.messageController.createPostAck(made, channelId.toULongLong(), authorId);

    // In a private thread, a mention of somebody not let in reaches nobody: the sender is told whom.
    if (!topLevel && !forwarding && ctx.messageController.isPrivateThread(channelNumber))
        tellUnreached(r.socket, r.layer, channelNumber, content);

    // What reflexes listen for: a chat message in a channel of its own, not a post, an item, a forward or a thread's.
    const uint64_t where = channelId.toULongLong();
    if (ctx.reflexes && !post && !mediaKind && !forwarding && ctx.messageController.channelExists(where)
        && model::takesChat(ctx.messageController.channelType(where)))
        ctx.reflexes->messagePosted(authorId, where, made, content);
}

uint64_t ChatHandler::readableParent(uint64_t userId, uint64_t channel) {
    const uint64_t parent = ctx.messageController.parentOf(channel);
    return parent != 0 && ctx.messageController.letsIn(userId, channel) ? parent : 0;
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

    // Those not reached, looked up together from memory: one lookup, not one query for each name.
    const QSet<uint64_t> reached = ctx.messageController.whoSees(named, threadId);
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

    secureLayer->sendSecure(clientSocket, MAGIC_THREAD_UPDATE, 0,
                            {{"op", "unreached"}, {"threadId", QString::number(threadId)}, {"userIds", missed}});
}

void ChatHandler::handleMessageHistoryRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(MAGIC_CHANNEL_HISTORY);

    if (!r.wellFormed || !r.body.contains("channelId")) return r.fail(ErrorCode::NoChannelid);

    const QJsonObject& obj = r.body;
    QString channelId = obj["channelId"].toString();
    QString before = obj["before"].toString();
    // Zero would mean "no limit" to the database.
    const int limit = std::clamp(obj.value("limit").toInt(50), 1, 100);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // A channel one may not view has no history, as far as they are concerned.
    if (!hasChannelPermission(ctx, userId, channelId, ViewChannel)) return r.fail(ErrorCode::Forbidden, {{"channelId", channelId}});

    QJsonObject payload;
    payload["channelId"] = channelId;

    const QString around = obj["around"].toString();
    const QString after  = obj["after"].toString();
    std::vector<Message> messages;
    if (isMessageId(around)) {
        // A window with the message in it: as many older as newer, to be
        // paged from in both directions. Up to and including it, then after it.
        const QString through = QString::number(around.toULongLong() + 1);
        messages = ctx.messageController.returnChannelHistory(channelId, through, limit / 2 + 1);
        const bool older = static_cast<int>(messages.size()) == limit / 2 + 1;
        bool newer = false;
        auto later = ctx.messageController.returnMessagesAfter(channelId, around, limit / 2, newer);
        messages.insert(messages.end(), later.begin(), later.end());
        payload["around"] = around;
        payload["hasMore"] = older;
        payload["hasNewer"] = newer;
    } else if (isMessageId(after)) {
        bool newer = false;
        messages = ctx.messageController.returnMessagesAfter(channelId, after, limit, newer);
        payload["after"] = after;
        payload["hasNewer"] = newer;
    } else {
        messages = ctx.messageController.returnChannelHistory(channelId, before, limit);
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

    // The whole answer is bounded too, in messages and in bytes, well under
    // what a frame can carry: a channel cut short says "more", as one past
    // kMaxPerChannel does, and the client asks again from there.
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

        // Once each: the same channel two hundred times is not two hundred answers.
        if (answered.contains(channelId)) continue;
        answered.insert(channelId);

        QJsonObject out;
        out["channelId"] = channelId;

        // A channel this account may not see answers exactly like one that
        // does not exist, so the answer says nothing about which it is.
        if (!ctx.messageController.canView(userId, channelId.toULongLong())) {
            out["newestId"] = QString();
            out["messages"] = QJsonArray();
            out["more"]     = false;
            result.append(out);
            continue;
        }

        const QString newest = ctx.messageController.returnNewestMessageId(channelId);
        out["newestId"] = newest;

        // No position means the client has never read this channel; it only
        // needs the newest id to start from. Nor is anything read for one
        // read up to its newest message, which is most of them.
        bool more = false;
        std::vector<Message> messages;
        const bool behind = isMessageId(after) && !newest.isEmpty() && newest.toULongLong() > after.toULongLong();
        if (behind && messagesLeft > 0)
            messages = ctx.messageController.returnMessagesAfter(channelId, after, std::min(kMaxPerChannel, messagesLeft), more);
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

    // One the asker cannot see answers as one that is not there.
    const uint64_t channel = channelId.toULongLong();
    if (!ctx.messageController.canView(userId, channel)) return r.fail(ErrorCode::ChannelNotFound);

    // Every account the member list can show; one answer per channel, shared
    // by everyone asking until the roles, the channels or the accounts change.
    // A private thread's is worked out each time: who is in it changes on its own.
    const uint64_t membersAt = ctx.userDatabase.membersGeneration();
    QJsonObject answer = ctx.messageController.isPrivateThread(channel)
        ? ctx.messageController.privateThreadViewers(channel, ctx.userDatabase.memberIds())
        : ctx.messageController.channelViewers(channel, membersAt, [this] { return ctx.userDatabase.memberIds(); });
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

    // A message in a channel the asker may not view is reported missing,
    // which is what it is to them; so is a deleted one, whose marker says
    // whose it was and is sent to nobody.
    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    auto all = ctx.messageController.returnMessagesByIds(ids);
    std::vector<Message> messages;
    for (auto& msg : all) {
        if (msg.deleted() || !ctx.messageController.canView(userId, msg.channelId().toULongLong())) continue;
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
    r.answersOn(MAGIC_MSG_EDIT);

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

    // An edit is a write and a broadcast, like a message.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // The channel the message is actually in, not the one the request
    // named: the broadcast tells every client where to apply the change.
    const QString actualChannel = ctx.messageController.getChannelIdForMessage(messageId);
    if (actualChannel.isEmpty()) return r.fail(ErrorCode::MessageNotFound);

    // Only the author edits (the database checks that); and only somewhere
    // they may still see and write. A post, a forum post or a media item
    // only while they may still make one there: rewriting an announcement
    // is announcing.
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

    const QString kind = ctx.messageController.getMessageKind(messageId);
    if (kind == QLatin1String("post") || kind == QLatin1String("forum") || kind == QLatin1String("media")) {
        const quint64 creates = createPermission(ctx.messageController.channelType(actualChannel.toULongLong()));
        if (creates != 0 && (perms & creates) != creates) return r.fail(ErrorCode::Forbidden);
    }

    // A media item's own pictures, changed with it: a cover uploaded for it now, the one it had let go of.
    // At most two of each; the new ones the editor's unsent uploads, the old ones theirs and this item's.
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

    // An item keeps the files its kind carries, as posting makes it: what it has, less what is let go, plus what is
    // added, must still be within them. Counted before anything is written.
    if (!adding.isEmpty() || !dropping.isEmpty()) {
        const std::vector<Message> stored = ctx.messageController.returnMessagesByIds({ messageId.toLongLong() });
        const auto itemKind = stored.empty() ? std::nullopt : model::media::kindFromKey(stored.front().target());
        const int have = ctx.messageController.attachments().countOfMessage(messageId.toULongLong());
        const int letGo = dropping.isEmpty() ? 0
            : ctx.messageController.attachments().countOfMessage(messageId.toULongLong(), dropping, requesterUserId);
        if (!itemKind || have < 0 || letGo < 0) return r.fail(ErrorCode::AttachmentInvalid);
        const auto [least, most] = model::media::fileCount(*itemKind);
        const int after = have - letGo + static_cast<int>(adding.size());
        if (after < least || after > most) return r.fail(ErrorCode::AttachmentInvalid);
    }

    // The new files are taken first, all or none: one that someone else took meanwhile refuses the whole edit.
    if (!adding.isEmpty() && !ctx.messageController.attachments().bindToMessage(adding, requesterUserId, messageId.toULongLong())) return r.fail(ErrorCode::AttachmentInvalid);
    if (!ctx.messageController.editMessage(messageId, newContent, requesterUserId)) {
        // The files taken for it go again, so a failed edit leaves nothing bound to the item.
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
    r.answersOn(MAGIC_MSG_DELETE);

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const QJsonObject& obj = r.body;
    QString messageId = obj["messageId"].toString();
    QString channelId = obj["channelId"].toString();

    if (!isMessageId(messageId) || channelId.isEmpty()) return r.fail(ErrorCode::MissingFields);

    const uint64_t requesterUserId = r.userId;
    if (requesterUserId == 0) return r.fail(ErrorCode::NotLoggedIn);
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Author, channel and kind from one read of the message.
    const std::vector<Message> stored = ctx.messageController.returnMessagesByIds({ messageId.toLongLong() });
    const uint64_t authorUserId = stored.empty() ? 0 : stored.front().userId();
    if (authorUserId == 0) return r.fail(ErrorCode::MessageNotFound);
    const QString actualChannel = stored.front().channelId();

    // Your own, anywhere you can still see; anyone else's, only where you
    // may manage messages, or the kind of item it is. Identity comes from
    // the connection, authority from the role service.
    const bool isOwnMessage = (authorUserId == requesterUserId);
    const quint64 perms = channelPermissions(ctx, requesterUserId, actualChannel);
    const model::Permission moderates = isOwnMessage ? ManageMessages : moderationFor(stored.front().kind());
    if (!hasPermission(perms, ViewChannel) || (!isOwnMessage && !hasPermission(perms, moderates))
        || !mayModerateAuthor(ctx, requesterUserId, authorUserId))
        return r.fail(ErrorCode::Forbidden);

    // A forum post or a media item takes its replies or comments with it.
    // Its author takes it alone only while all of those are theirs too;
    // past that it is moderation: it needs the channel's own Manage
    // permission, and goes on the record. A moderator deleting someone
    // else's item already holds that permission. Either way it takes only
    // words the deleter outranks: every starter and author in those threads.
    const uint64_t channelNumber = actualChannel.toULongLong();
    bool mayTake = true;
    std::vector<model::Thread> othersThreads = threadsTakenBy(ctx, requesterUserId, messageId, channelNumber, authorUserId, mayTake);
    if (!mayTake || (isOwnMessage && !othersThreads.empty() && !hasPermission(perms, takesOthersWith(ctx, channelNumber)))) return r.fail(ErrorCode::Forbidden);

    if (!ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete, actualChannel)) return r.fail(ErrorCode::DeleteFailed);

    // Others' replies gone with one's own post: on the record, thread by thread.
    if (isOwnMessage) auditThreadsTaken(ctx, requesterUserId, othersThreads);

    // Someone else's is moderation; one's own is nobody's business.
    if (!isOwnMessage) {
        const uint64_t place = auditPlaceOf(ctx, actualChannel.toULongLong());
        recordAudit(ctx, requesterUserId, model::AuditAction::MessageDelete, model::AuditTarget::User, authorUserId,
              { {"inChannel", QJsonObject{ {"id", QString::number(place)},
                                           {"name", ctx.messageController.itemName(place, false)} }} });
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

    // Dropped past the limit, without an answer: a typing notice is not
    // something a client waits on, and a flood of them is a broadcast flood.
    const QString limiterKey = QString::number(r.client.user.userId());
    if (!ctx.services.limiters[app::Limit::Typing].take(limiterKey)) return;

    // Only where they could actually type: where they see the channel and
    // may write in it, as handleChat() asks. A hidden channel's typing bar
    // is not somewhere to put one's name.
    const uint64_t typist = r.userId;
    if (!hasChannelPermission(ctx, typist, channelId, ViewChannel)
        || !hasChannelPermission(ctx, typist, channelId, SendMessages)) return;

    QJsonObject payload;
    // In the form every message has it, so it names the channel and nothing else.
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

    // Where the message is now, not where the request says it is.
    const QString where = ctx.messageController.getChannelIdForMessage(messageId);
    const quint64 perms = where.isEmpty() ? 0 : channelPermissions(ctx, actorId, where);
    // One unseen is one that is not there, as far as the asker is concerned.
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);
    if (!hasPermission(perms, PinMessages)) return r.fail(ErrorCode::Forbidden);

    QString channelId;
    switch (ctx.messageController.setPinned(messageId, pin, actorId, &channelId)) {
        case services::MessageDatabase::PinResult::NotFound:
            return r.fail(ErrorCode::MessageNotFound);
        case services::MessageDatabase::PinResult::Unchanged:
            // Already as asked: nothing to tell anyone else.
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
    ctx.messageController.broadcastToChannel(told, MAGIC_PIN_BROADCAST, channelId.toULongLong());
    if (pin) ctx.messageController.postPinNotice(channelId, actorId, r.client.user.username(), messageId);

    // Which message, never what it says.
    const uint64_t place = auditPlaceOf(ctx, channelId.toULongLong());
    recordAudit(ctx, actorId, pin ? model::AuditAction::MessagePin : model::AuditAction::MessageUnpin, model::AuditTarget::Channel,
                place, { {"name", ctx.messageController.itemName(place, false)}, {"messageId", messageId} });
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

    // A page at a time, newest pin first: a channel may pin as many as it
    // likes. The next page starts after the last one of the page before,
    // named by when it was pinned and its id; a first page also says how
    // many there are.
    QDateTime beforeAt;
    QString beforeId;
    if (obj.contains("beforeAt") || obj.contains("beforeId")) {
        beforeAt = QDateTime::fromString(obj.value("beforeAt").toString(), Qt::ISODateWithMs);
        beforeId = obj.value("beforeId").toString();
        if (!beforeAt.isValid() || !isMessageId(beforeId)) return r.fail(ErrorCode::InvalidFormat);
    }

    static constexpr int kPinPage = 50;
    bool more = false;
    auto messages = ctx.messageController.pinnedMessages(channelId, kPinPage, beforeAt, beforeId, &more);
    QJsonObject answer{
        {"status", "success"},
        {"channelId", channelId},
        {"messages", messagesToJson(ctx, messages, userId)},
        {"more", more},
        {"first", !beforeAt.isValid()},
    };
    if (!beforeAt.isValid()) answer["total"] = ctx.messageController.pinnedCount(channelId);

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
    // Taking one off for everyone needs no more than that it is there to take:
    // an emoji a reaction was made with may be one no longer allowed.
    if (everyones ? (on || key.isEmpty() || key.size() > 64) : !ex::isReactionKey(key)) return r.fail(ErrorCode::BadKey);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    if (everyones) return clearReaction(r, messageId, key);
    // Reacting is writing: not before agreeing to the rules.
    if (on && ctx.messageController.mustAgreeToRules(userId)) return r.fail(ErrorCode::RulesNotAgreed);

    // One of the server's emoji, and only while it is there. Taking a
    // reaction back always works, whatever became of its emoji.
    if (on) {
        if (const quint64 custom = ex::customReactionId(key)) {
            const auto kind = ctx.userDatabase.expressionKind(custom);
            if (!kind || *kind != ex::Kind::Emoji) return r.fail(ErrorCode::BadKey);
        }
    }

    // A message in a channel one cannot see is one that is not there.
    const QString channelId = ctx.messageController.getChannelIdForMessage(messageId);
    if (channelId.isEmpty() || !hasChannelPermission(ctx, userId, channelId, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);

    // Adding one is writing; a time-out or a lock stops it. Taking one's own
    // back stays possible: it only removes.
    if (on) {
        const QString held = interactionRefusal(ctx, userId, channelId);
        if (!held.isEmpty()) return r.fail(held);
    }

    QString where;
    using Result = services::MessageDatabase::ReactionResult;
    const Result result = ctx.messageController.setReaction(messageId, key, userId, on, ex::kMaxReactionsPerMessage,
                                                            ex::kMaxOwnReactionsPerMessage, &where);
    if (result == Result::NotFound) return r.fail(ErrorCode::MessageNotFound);
    if (result == Result::Full) return r.fail(ErrorCode::ReactionLimit, {{"max", ex::kMaxReactionsPerMessage}});
    if (result == Result::OwnFull) return r.fail(ErrorCode::TooManyOwnReactions, {{"max", ex::kMaxOwnReactionsPerMessage}});

    r.ok({ {"messageId", messageId}, {"status", "success"} });
    if (result == Result::Unchanged) return;

    ctx.messageController.broadcastToChannel(QJsonObject{
        {"channelId", where}, {"messageId", messageId}, {"key", key},
        {"userId", QString::number(userId)}, {"on", on} }, MAGIC_REACTION_BROADCAST, where.toULongLong());

    // A reaction added is something reflexes listen for; one taken back is not.
    if (on && ctx.reflexes) ctx.reflexes->reactionAdded(userId, where.toULongLong(), messageId.toULongLong(), key);
}

void ChatHandler::clearReaction(ClientRequest& r, const QString& messageId, const QString& key) {
    const uint64_t actorId = r.userId;

    // A moderator's, in the message's own channel; one they cannot see is not there.
    const QString channelId = ctx.messageController.getChannelIdForMessage(messageId);
    const quint64 perms = channelId.isEmpty() ? 0 : channelPermissions(ctx, actorId, channelId);
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::MessageNotFound);
    if (!hasPermission(perms, ManageMessages)) return r.fail(ErrorCode::Forbidden);

    QString where;
    using Result = services::MessageDatabase::ReactionResult;
    const Result result = ctx.messageController.clearReaction(messageId, key, &where);
    if (result == Result::NotFound) return r.fail(ErrorCode::MessageNotFound);

    r.ok({ {"messageId", messageId}, {"status", "success"} });
    if (result == Result::Unchanged) return;

    ctx.messageController.broadcastToChannel(QJsonObject{
        {"channelId", where}, {"messageId", messageId}, {"key", key}, {"cleared", true} },
        MAGIC_REACTION_BROADCAST, where.toULongLong());

    // Other people's reactions, taken off: on the record, as other moderation is.
    const uint64_t place = auditPlaceOf(ctx, where.toULongLong());
    recordAudit(ctx, actorId, model::AuditAction::MessageReactionClear, model::AuditTarget::Channel, place,
                { {"name", ctx.messageController.itemName(place, false)}, {"messageId", messageId}, {"key", key} });
}

void ChatHandler::handleSearch(ClientRequest& r) {
    if (!r.loggedIn()) return;

    static constexpr int kMaxChannels = 200;
    static constexpr int kMaxPeople   = 25;

    const QJsonObject& obj = r.body;
    // Echoed, so the client can tell the answer to its latest query from older ones.
    const int requestId = obj.value("requestId").toInt();
    r.echo("requestId", requestId);

    // Ids as the protocol sends them, each a real one, and not too many.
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
    // Milliseconds since the epoch, within what a date can be: anything wider
    // does not fit the integer it becomes.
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

    // Something to look for: a query of nothing would list every message.
    const bool filtered = !query.authors.empty() || !query.mentions.empty() || query.has != 0
                       || query.pinned.has_value() || obj.value("after").isDouble() || obj.value("before").isDouble();
    if (search::terms(query.text).isEmpty() && !filtered)
        return r.fail(ErrorCode::EmptyQuery);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Search])) return;

    // Only where they may read, decided now. A channel asked for that they
    // may not read, or that is not there, is the same: nothing is in it.
    // Those asked for, each looked at once; else every channel, and a thread
    // is read where its channel is, so the threads are never listed.
    if (!wanted.empty()) {
        for (uint64_t channel : wanted)
            if (ctx.messageController.canView(userId, channel)) query.channels.insert(channel);
    } else {
        for (uint64_t channel : ctx.messageController.topLevelChannels())
            if (ctx.messageController.canView(userId, channel)) query.channels.insert(channel);
        query.parentOf = [this, userId](uint64_t channel) { return readableParent(userId, channel); };
    }

    services::SearchIndex& index = ctx.messageController.searchIndex();
    const auto found = index.search(query);
    if (!found) return r.fail(ErrorCode::Indexing, {{"progress", index.progress()}});

    sendFound(r, requestId, *found, query, userId);
}

void ChatHandler::handleInbox(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    // Echoed, so the client can tell the answer to its latest question from older ones.
    const int requestId = obj.value("requestId").toInt();
    r.echo("requestId", requestId);

    // Which pings, and the places left out (muted on the asker's device): real ids, not too many.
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

    // Whom it pings: the asker, their roles as the server has them, @everyone.
    services::SearchIndex::Query query;
    services::SearchIndex::Pings wanted;
    if (pings & search::PingYou) wanted.user = userId;
    if (pings & search::PingRoles)
        for (quint64 role : ctx.roles.rolesOf(userId)) wanted.roles.push_back(role);
    wanted.everyone = pings & search::PingEveryone;
    query.pings = std::move(wanted);

    // Never their own, nor anyone they blocked; the last 30 days, a page at a time.
    query.skipAuthors.insert(userId);
    for (const auto& blocked : ctx.services.blocks.blockedBy(userId)) query.skipAuthors.insert(blocked);
    query.afterMs = QDateTime::currentMSecsSinceEpoch() - static_cast<int64_t>(search::kInboxDays) * 24 * 3600 * 1000;

    // Only those since a moment, for how many are new: never further back than the window.
    if (const QJsonValue after = obj.value("after"); after.isDouble()) {
        const double d = after.toDouble();
        if (!std::isfinite(d) || d < 0 || d > 1e15) return r.fail(ErrorCode::BadQuery);
        query.afterMs = std::max<int64_t>(query.afterMs, static_cast<int64_t>(d));
    }
    const QString olderThan = obj.value("olderThan").toString();
    if (isMessageId(olderThan)) query.olderThan = olderThan.toULongLong();
    query.limit = search::kPageSize;

    // Only where they may read, decided now; a skipped channel takes its threads with it.
    for (uint64_t channel : ctx.messageController.topLevelChannels())
        if (!skip.count(channel) && ctx.messageController.canView(userId, channel)) query.channels.insert(channel);
    query.notChannels = skip;
    query.parentOf = [this, userId](uint64_t channel) { return readableParent(userId, channel); };

    services::SearchIndex& index = ctx.messageController.searchIndex();
    const auto found = index.search(query);
    if (!found) return r.fail(ErrorCode::Indexing, {{"progress", index.progress()}});

    // Reminders of posts not yet confirmed, on the first page and newest first: counted with what is new.
    QJsonArray reminders;
    if (query.olderThan == 0) {
        const auto kept = ctx.messageController.postReminders(userId, query.afterMs, search::kPageSize);
        QVector<int64_t> ids;
        for (const auto& reminder : kept)
            if (!skip.count(reminder.channelId) && ctx.messageController.canView(userId, reminder.channelId))
                ids.append(static_cast<int64_t>(reminder.messageId));
        std::vector<Message> posts;
        for (Message& m : ctx.messageController.returnMessagesByIds(ids))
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
    // In the order found; any deleted between the query and now are left out.
    QVector<int64_t> ids;
    for (uint64_t id : found.ids) ids.append(static_cast<int64_t>(id));
    std::vector<Message> fetched = ctx.messageController.returnMessagesByIds(ids);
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

    // The threads among the places found, so a result in one opens it: each
    // one's in a channel the asker reads, or it would not have been searched.
    QJsonObject threads;
    for (const Message& m : messages) {
        const uint64_t channel = m.channelId().toULongLong();
        if (threads.contains(m.channelId()) || ctx.messageController.parentOf(channel) == 0) continue;
        if (const auto t = ctx.messageController.thread(channel)) threads[m.channelId()] = t->toJson();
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
    r.answersOn(MAGIC_MSG_BULK_DELETE);

    if (!r.wellFormed) return;

    const QJsonArray idsArray = r.body["messageIds"].toArray();
    if (idsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (idsArray.size() > kMaxBulk) return r.fail(ErrorCode::TooManyIds);

    const uint64_t requesterUserId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Each message is judged in the channel it is actually in; the same
    // channel is asked about once.
    QHash<QString, quint64> permsByChannel;
    auto permsIn = [&](const QString& ch) {
        auto it = permsByChannel.constFind(ch);
        if (it == permsByChannel.constEnd()) it = permsByChannel.insert(ch, channelPermissions(ctx, requesterUserId, ch));
        return *it;
    };

    // The channels that lost something are the ones told, and only those:
    // the request's own idea of the channel is not consulted, so nobody can
    // make one channel's readers reload over a deletion somewhere else.
    QSet<QString> touched;
    QHash<QString, int> othersDeleted;

    // Every author, channel and kind from one read, not three per id.
    QVector<int64_t> wanted;
    QSet<int64_t> seenIds;
    for (const auto& v : idsArray) {
        const QString id = v.toString();
        if (!isMessageId(id) || seenIds.contains(id.toLongLong())) continue;
        seenIds.insert(id.toLongLong());
        wanted.append(id.toLongLong());
    }
    const std::vector<Message> stored = ctx.messageController.returnMessagesByIds(wanted);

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

        // The same rule as deleting one: an author takes a post with others'
        // replies in it only where they could moderate those, a moderator only
        // words they outrank, and an author's is on the record.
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

    // One entry per channel, for the messages that were not the requester's own.
    for (auto it = othersDeleted.constBegin(); it != othersDeleted.constEnd(); ++it) {
        const uint64_t place = auditPlaceOf(ctx, it.key().toULongLong());
        recordAudit(ctx, requesterUserId, model::AuditAction::MessageBulkDelete, model::AuditTarget::Channel, place,
              { {"name", ctx.messageController.itemName(place, false)}, {"count", it.value()} });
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
    r.answersOn(MAGIC_MSG_BULK_MOVE);

    if (!r.wellFormed) return;

    const QString givenTarget = r.body["targetChannelId"].toString();
    const QJsonArray itemsArray = r.body["items"].toArray();
    if (!isMessageId(givenTarget) || itemsArray.isEmpty()) return;

    // Stored in the form every message has it, and only somewhere that exists.
    const QString targetChannelId = QString::number(givenTarget.toULongLong());
    if (!ctx.messageController.channelExists(targetChannelId.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);

    constexpr int kMaxBulk = 200;
    if (itemsArray.size() > kMaxBulk) return r.fail(ErrorCode::TooManyIds);

    // Moving is managing messages at both ends, and seeing both: a server-wide
    // Manage Messages survives an overwrite that only hides a channel, and
    // must not carry hidden messages out of it or public ones into it. A
    // channel the mover cannot see answers as one that does not exist.
    const uint64_t requesterUserId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;
    if (!ctx.messageController.canView(requesterUserId, targetChannelId.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasChannelPermission(ctx, requesterUserId, targetChannelId, ManageMessages)) return r.fail(ErrorCode::Forbidden);

    // Into a channel that takes plain messages, or a thread: never in among an
    // announcements channel's posts or a forum's, where nothing shows them.
    const uint64_t target = targetChannelId.toULongLong();
    if (ctx.messageController.parentOf(target) == 0 && !model::takesChat(ctx.messageController.channelType(target))) return r.fail(ErrorCode::Forbidden);

    // Nor into a thread that is archived, or locked to whoever does not manage it: a move is a write there too.
    if (const char* closed = threadWriteRefusal(ctx, target, channelPermissions(ctx, requesterUserId, targetChannelId))) return r.fail(closed);

    // The messages as stored, not as the request says they read: re-encoded
    // here under the target channel's key, so that moving never lets anyone
    // put words in somebody else's mouth. The content a client sends is not used.
    QVector<int64_t> ids;
    for (const auto& v : itemsArray) {
        const QString id = v.isObject() ? v.toObject()["messageId"].toString() : QString();
        if (!isMessageId(id)) continue;
        const int64_t asNumber = id.toLongLong();
        if (!ids.contains(asNumber)) ids.append(asNumber);
    }

    std::vector<Message> stored = ctx.messageController.returnMessagesByIds(ids);
    // In the order asked for, so the first one decides the source channel.
    std::sort(stored.begin(), stored.end(), [&ids](const Message& a, const Message& b) {
        return ids.indexOf(a.id().toLongLong()) < ids.indexOf(b.id().toLongLong());
    });

    uint32_t targetKey = 0;
    try { targetKey = ctx.messageController.channelKey(targetChannelId.toULongLong()); }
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

        // One source channel per move. The broadcast names a single source,
        // so a batch drawn from several would leave clients showing stale
        // history for all but one of them.
        if (sourceChannelId.isEmpty()) {
            if (!ctx.messageController.canView(requesterUserId, from.toULongLong())) return r.fail(ErrorCode::ChannelNotFound);
            if (!hasChannelPermission(ctx, requesterUserId, from, ManageMessages)) return r.fail(ErrorCode::Forbidden);
            try { sourceKey = ctx.messageController.channelKey(from.toULongLong()); }
            catch (const std::exception&) { return; }
            sourceChannelId = from;
        }

        if (from != sourceChannelId) continue;
        // Someone else's only if the mover outranks them, as for a delete.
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

    auto movedIds = ctx.messageController.bulkMoveMessages(items, targetChannelId);
    if (movedIds.empty()) return;

    const uint64_t fromPlace = auditPlaceOf(ctx, sourceChannelId.toULongLong());
    const uint64_t toPlace = auditPlaceOf(ctx, targetChannelId.toULongLong());
    recordAudit(ctx, requesterUserId, model::AuditAction::MessageBulkMove, model::AuditTarget::Channel, fromPlace, {
        {"name", ctx.messageController.itemName(fromPlace, false)},
        {"toChannel", QJsonObject{ {"id", QString::number(toPlace)},
                                   {"name", ctx.messageController.itemName(toPlace, false)} }},
        {"count", static_cast<int>(movedIds.size())},
    });

    QJsonObject broadcast;
    broadcast["sourceChannelId"] = sourceChannelId;
    broadcast["targetChannelId"] = targetChannelId;
    ctx.messageController.broadcastBulkMove(broadcast);
}

} // namespace synapsys::controller
