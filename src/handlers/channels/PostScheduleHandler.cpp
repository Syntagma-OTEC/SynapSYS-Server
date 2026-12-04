#include "src/handlers/channels/PostScheduleHandler.h"

#include "src/handlers/chat/AttachmentHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Post.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/CoreUtils.h"
#include "src/rules/BoundedJson.h"
#include "src/utils/Clock.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
namespace posts = synapsys::model::posts;

namespace {
    using synapsys::json::idFrom;

    using synapsys::utils::nowMs;

    QString jobKey(uint64_t id) { return QStringLiteral("post:") + QString::number(id); }

    /** @return Where a write's budget is kept: the account's posts, apart from its messages. */
    QString writeKey(uint64_t userId) { return QStringLiteral("posts:") + QString::number(userId); }

    /** @brief The most posts waiting in one channel that one author has: the rest of its places are for others. */
    constexpr int kMaxScheduledPerAuthor = 5;

    /** @return Why @p userId may not post in @p channel now; empty when they may. */
    QString postRefusal(ServerContext& ctx, uint64_t userId, uint64_t channel) {
        const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Announcements) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
        if (!hasPermission(perms, ViewChannel)) return text(ErrorCode::ChannelNotFound);
        if (ctx.messageController.mustAgreeToRules(userId)) return text(ErrorCode::RulesNotAgreed);
        if (const QString refused = interactionRefusal(ctx, userId, QString::number(channel)); !refused.isEmpty()) return refused;
        if (!hasPermission(perms, CreateAnnouncements)) return text(ErrorCode::Forbidden);
        return {};
    }

    /** @brief One copy as sent: its channel, sealed words, cover and the roles it names. */
    struct Copy {
        uint64_t channel = 0;
        QString content;
        QStringList attachments;
        QVector<quint64> mentionRoles;
        bool confirm = false;
    };

    std::optional<Copy> copyFrom(const QJsonValue& v) {
        const QJsonObject o = v.toObject();
        Copy c;
        c.channel = idFrom(o["channelId"]);
        c.content = o["content"].toString();
        if (c.channel == 0 || !isAcceptableChatContent(c.content)) return std::nullopt;

        const QJsonArray attachments = o["attachments"].toArray();
        if (attachments.size() > kMaxAttachmentsPerMessage) return std::nullopt;
        for (const QJsonValue& a : attachments) {
            if (!AttachmentHandler::isAttachmentId(a.toString()) || c.attachments.contains(a.toString())) return std::nullopt;
            c.attachments << a.toString();
        }

        c.confirm = o["confirm"].toBool();
        const QJsonArray roles = o["mentionRoles"].toArray();
        if (roles.size() > 20) return std::nullopt;
        for (const QJsonValue& r : roles)
            if (const quint64 id = r.toString().toULongLong(); id != 0 && !c.mentionRoles.contains(id)) c.mentionRoles << id;
        return c;
    }

    /** @brief Sends one waiting post, as its author, if they still may; tells them when it could not go. */
    void publish(ServerContext& ctx, uint64_t id) {
        const auto post = ctx.messageController.scheduledPost(id);
        if (!post) return;

        // Gone from the waiting ones first: a restart halfway sends it once, not twice. Taken only if it was still
        // there: one cancelled meanwhile, or sent by another run, is not sent again.
        if (!ctx.messageController.removeScheduledPost(id)) return;
        const uint64_t channel = post->channelId;
        const auto failed = [&](const QString& reason) {
            ctx.messageController.attachments().removeForMessages({ id });
            sendToUser(ctx, post->authorId, MAGIC_POST_SCHEDULED_UPDATE,
                       { {"channelId", QString::number(channel)}, {"failed", true}, {"reason", reason} });
            ctx.messageController.announceScheduled(channel);
        };

        const User author = ctx.userDatabase.getUsersByIds(QSet<uint64_t>{ post->authorId }).value(post->authorId);
        if (author.userId() == 0) { failed(text(ErrorCode::Forbidden)); return; }
        if (const QString refused = postRefusal(ctx, post->authorId, channel); !refused.isEmpty()) { failed(refused); return; }

        // The roles it pings, as the author may ping now.
        const quint64 perms = channelPermissions(ctx, post->authorId, QString::number(channel));
        const bool mayPingAny = hasPermission(perms, MentionEveryone);
        QVector<quint64> mentionRoles;
        for (quint64 roleId : post->mentionRoles) {
            const auto role = ctx.roles.role(roleId);
            if (role && !role->isEveryone() && (role->mentionable || mayPingAny)) mentionRoles.append(roleId);
        }

        Message msg(author.username(), post->content, QString::number(channel));
        msg.setKind(posts::kPost, QString());
        msg.setUserId(post->authorId);
        msg.setAuthorRole(ctx.roles.topRole(post->authorId).name);
        msg.setMentionEveryone(mayPingAny);
        msg.setMentionRoles(mentionRoles);

        uint64_t made = 0;
        if (!ctx.messageController.publishPost(msg, id, &made)) { failed(text(ErrorCode::ActionFailed)); return; }
        if (post->confirm) ctx.messageController.createPostAck(made, channel, post->authorId);
        ctx.messageController.announceScheduled(channel);
        if (ctx.reflexes) ctx.reflexes->postPublished(post->authorId, channel, made, post->content);
    }

    void scheduleOne(ServerContext& ctx, const posts::ScheduledPost& post) {
        const uint64_t id = post.id;
        ctx.services.scheduler.at(post.publishAtMs, jobKey(id), [&ctx, id] { publish(ctx, id); });
    }
}

void scheduleWaitingPosts(ServerContext& ctx) {
    for (const posts::ScheduledPost& post : ctx.messageController.scheduledPosts(0)) scheduleOne(ctx, post);
}

void PostScheduleHandler::handleSchedule(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // Each copy whole, one per channel, the first and at most kMaxAlsoPostIn more.
    const QJsonArray given = r.body["posts"].toArray();
    if (!r.body["posts"].isArray() || given.isEmpty() || given.size() > 1 + posts::kMaxAlsoPostIn) return r.fail(ErrorCode::InvalidFormat);
    std::vector<Copy> copies;
    QSet<uint64_t> channels;
    for (const QJsonValue& v : given) {
        const auto copy = copyFrom(v);
        if (!copy || channels.contains(copy->channel)) return r.fail(ErrorCode::InvalidFormat);
        channels.insert(copy->channel);
        copies.push_back(*copy);
    }

    // A minute from now at the soonest, a year at the latest.
    const qint64 at = r.body["publishAt"].toInteger(0);
    if (at < nowMs() + posts::kMinScheduleAheadMs || at > nowMs() + posts::kMaxScheduleAheadMs) return r.fail(ErrorCode::InvalidTime);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    for (const Copy& c : copies)
        if (const QString refused = postRefusal(ctx, r.userId, c.channel); !refused.isEmpty()) return r.fail(refused);

    // A change: its author's own, to the same channels, with no files it did not have.
    uint64_t groupId = idFrom(r.body["groupId"]);
    std::vector<posts::ScheduledPost> before;
    if (r.body.contains("groupId")) {
        before = groupId != 0 ? ctx.messageController.scheduledGroup(groupId) : before;
        if (before.empty()) return r.fail(ErrorCode::ScheduleNotFound);
        if (before.front().authorId != r.userId) return r.fail(ErrorCode::Forbidden);
        QSet<uint64_t> had;
        for (const auto& b : before) had.insert(b.channelId);
        if (had != channels) return r.fail(ErrorCode::InvalidFormat);
        for (const Copy& c : copies)
            for (const auto& b : before)
                if (b.channelId == c.channel)
                    for (const QString& a : c.attachments)
                        if (!b.attachments.contains(a)) return r.fail(ErrorCode::AttachmentInvalid);
    } else {
        QVector<QString> uploads;
        for (const Copy& c : copies) for (const QString& a : c.attachments) uploads << a;
        if (!ctx.messageController.attachments().areUnsentChannelUploads(uploads, r.userId)) return r.fail(ErrorCode::AttachmentInvalid);
    }

    // So many in a channel, and so many of them one author's: one announcer cannot take every place.
    for (const Copy& c : copies) {
        if (ctx.messageController.scheduledCount(c.channel, groupId) >= posts::kMaxScheduledPerChannel
            || ctx.messageController.scheduledCount(c.channel, groupId, r.userId) >= kMaxScheduledPerAuthor)
            return r.fail(ErrorCode::ScheduleLimit);
    }

    // Kept, each copy's cover held for it from now on, and set to go.
    if (groupId == 0) groupId = generateSnowflake();
    std::vector<posts::ScheduledPost> kept;
    for (const Copy& c : copies) {
        posts::ScheduledPost post;
        post.groupId = groupId;
        post.channelId = c.channel;
        post.authorId = r.userId;
        post.publishAtMs = at;
        post.content = c.content;
        post.attachments = c.attachments;
        post.mentionRoles = c.mentionRoles;
        post.confirm = c.confirm;

        const auto old = std::find_if(before.begin(), before.end(), [&c](const auto& b) { return b.channelId == c.channel; });
        if (old != before.end()) {
            // The cover it had and no longer names goes.
            post.id = old->id;
            QVector<QString> dropped;
            for (const QString& a : old->attachments) if (!c.attachments.contains(a)) dropped << a;
            if (!dropped.isEmpty()) ctx.messageController.attachments().removeOwnedOfMessage(dropped, r.userId, post.id);
        } else {
            post.id = generateSnowflake();
            if (!ctx.messageController.attachments().bindToMessage(QVector<QString>(c.attachments.begin(), c.attachments.end()), r.userId, post.id)) {
                for (const auto& k : kept) {
                    ctx.messageController.removeScheduledPost(k.id);
                    ctx.messageController.attachments().removeForMessages({ k.id });
                }
                return r.fail(ErrorCode::AttachmentInvalid);
            }
        }
        // A change lands only on a post still waiting; one sent or cancelled meanwhile is not made again.
        if (!ctx.messageController.saveScheduledPost(post, old != before.end())) return r.fail(ErrorCode::ScheduleNotFound);
        kept.push_back(post);
    }
    for (const auto& post : kept) {
        scheduleOne(ctx, post);
        ctx.messageController.announceScheduled(post.channelId);
    }

    r.ok({{"status", "success"}, {"groupId", QString::number(groupId)}});
}

void PostScheduleHandler::handleScheduled(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Announcements) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);

    // Every copy of one, for its author to change: each sealed under its own channel's key.
    if (r.body.contains("groupId")) {
        const uint64_t groupId = idFrom(r.body["groupId"]);
        const auto group = groupId != 0 ? ctx.messageController.scheduledGroup(groupId) : std::vector<posts::ScheduledPost>();
        const bool here = std::any_of(group.begin(), group.end(), [channel](const auto& p) { return p.channelId == channel; });
        if (!here || group.front().authorId != r.userId) return r.fail(ErrorCode::ScheduleNotFound);
        QJsonArray copies;
        for (const auto& post : group) copies.append(post.toJson());
        r.ok({
            {"status", "success"}, {"channelId", QString::number(channel)}, {"groupId", QString::number(groupId)}, {"posts", copies}
        });
        return;
    }

    // Its own, or every one for whoever manages posts here; each with where its copies go.
    const bool manager = hasPermission(perms, ManageAnnouncements);
    QJsonArray out;
    for (const posts::ScheduledPost& post : ctx.messageController.scheduledPosts(channel)) {
        if (post.authorId != r.userId && !manager) continue;
        QJsonArray copies;
        // Only the channels they see: the ids of private ones are not theirs to learn.
        for (const auto& other : ctx.messageController.scheduledGroup(post.groupId))
            if (ctx.messageController.canView(r.userId, other.channelId)) copies.append(QString::number(other.channelId));
        QJsonObject o = post.toJson();
        o["channels"] = copies;
        out.append(o);
    }
    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"posts", out}
    });
}

void PostScheduleHandler::handleCancel(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t groupId = r.named("groupId");
    if (groupId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;

    // Its author; or whoever manages posts in every channel it goes to, over an author they outrank.
    const auto group = ctx.messageController.scheduledGroup(groupId);
    if (group.empty()) return r.fail(ErrorCode::ScheduleNotFound);
    const uint64_t author = group.front().authorId;
    bool sees = true, manages = mayModerateAuthor(ctx, r.userId, author);
    for (const auto& post : group) {
        const quint64 perms = ctx.messageController.channelOfType(post.channelId, ChannelType::Announcements) ? channelPermissions(ctx, r.userId, QString::number(post.channelId)) : 0;
        sees = sees && hasPermission(perms, ViewChannel);
        manages = manages && hasPermission(perms, ManageAnnouncements);
    }
    if (author != r.userId && !sees) return r.fail(ErrorCode::ScheduleNotFound);
    if (author != r.userId && !manages) return r.fail(ErrorCode::Forbidden);

    for (const auto& post : group) ctx.services.scheduler.cancel(jobKey(post.id));
    ctx.messageController.cancelScheduledGroup(groupId);
    for (const auto& post : group) ctx.messageController.announceScheduled(post.channelId);

    r.ok({{"status", "success"}, {"groupId", QString::number(groupId)}});
    if (author != r.userId)
        recordAudit(ctx, r.userId, AuditAction::MessagePostScheduleCancel, AuditTarget::Channel, group.front().channelId,
                    { {"name", ctx.messageController.itemName(group.front().channelId, false)}, {"copies", static_cast<int>(group.size())} });
}
}
