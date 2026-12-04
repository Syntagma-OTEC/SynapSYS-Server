#include "src/handlers/channels/PostAckHandler.h"
#include "src/channels/MessageController.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/ChannelType.h"
#include "src/model/Post.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <memory>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
namespace posts = synapsys::model::posts;

namespace {
    using synapsys::json::idFrom;

    /** @brief The most names of those who have not that one answer carries. */
    constexpr int kMaxMissingListed = 500;

    /** @brief A post that asks, as one reader finds it: the post, its record, and what the reader may do. */
    struct Found {
        std::optional<Message> post;
        std::optional<services::MessageDatabase::PostAck> ack;
        uint64_t channel = 0;
        bool manages = false;   ///< Its author, or whoever manages posts there.
    };

    /** @return The post @p messageId as @p userId may see it: nothing of it unless they see its channel and it asks. */
    Found find(ServerContext& ctx, uint64_t messageId, uint64_t userId) {
        Found f;
        const std::vector<Message> found = ctx.messages.fetchMessagesByIds({ static_cast<int64_t>(messageId) });
        if (found.empty() || found.front().deleted() || found.front().kind() != posts::kPost) return f;

        const uint64_t channel = found.front().channelId().toULongLong();
        const quint64 perms = channelPermissions(ctx, userId, QString::number(channel));
        if (!hasPermission(perms, ViewChannel)) return f;

        f.post = found.front();
        f.channel = channel;
        f.ack = ctx.messages.postAck(messageId);
        // Its author only while they may still make posts here: past that, the list of who has not read it is not theirs.
        f.manages = (found.front().userId() == userId && hasPermission(perms, CreateAnnouncements)) || hasPermission(perms, ManageAnnouncements);
        return f;
    }

    /** @brief Who could press Got it on a post: everyone who sees its channel, its author left out. */
    struct Readers {
        std::shared_ptr<const std::vector<uint64_t>> ids;   ///< Sorted, from an answer kept while nothing changes.
        uint64_t author = 0;

        bool contains(uint64_t user) const { return user != author && std::binary_search(ids->begin(), ids->end(), user); }
        int size() const { return static_cast<int>(ids->size()) - (std::binary_search(ids->begin(), ids->end(), author) ? 1 : 0); }
    };

    Readers readersOf(ServerContext& ctx, uint64_t channel, uint64_t author) {
        // One answer for the channel, shared by every asker until the roles, channels or accounts change.
        const uint64_t membersAt = ctx.userDatabase.membersGeneration();
        return Readers{ ctx.channels.membersWho(ChannelDirectory::Reach::Reads, channel, membersAt, [&ctx] { return ctx.userDatabase.memberIds(); }), author };
    }

    /** @return How many of @p ackers are among @p readers: those who no longer see the channel count for nothing. */
    int countAmong(const Readers& readers, const QSet<uint64_t>& ackers) {
        int count = 0;
        for (uint64_t acker : ackers) count += readers.contains(acker) ? 1 : 0;
        return count;
    }

    /** @brief How long a burst of Got it presses waits to be told as one count. */
    constexpr qint64 kAckPushDelayMs = 2000;

    /**
     * @brief Tells whoever sees the channel how many have pressed Got it, once for a burst of presses.
     *
     * Each press would otherwise push to every viewer: a post read by R members costs R times R frames. The first
     * press of a burst schedules the push; the ones after it, inside its delay, are in the count it reads then.
     */
    void announceAckSoon(ServerContext& ctx, uint64_t channel, uint64_t messageId, uint64_t author) {
        const QString key = QStringLiteral("postack:") + QString::number(messageId);
        if (ctx.services.scheduler.has(key)) return;

        ServerContext* context = &ctx;
        ctx.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + kAckPushDelayMs, key, [context, channel, messageId, author]() {
            const auto ack = context->messages.postAck(messageId);
            if (!ack) return;
            context->messageController.announcePostAck(channel, messageId, countAmong(readersOf(*context, channel, author), ack->ackers));
        });
    }

    /** @brief The most Remind them presses one account has in 12 hours, over all its posts. */
    constexpr int kRemindsPer12Hours = 20;

    services::RateLimiter& reminds() {
        static services::RateLimiter budget = services::RateLimiter::refilling(kRemindsPer12Hours, 12 * 3600);
        return budget;
    }

    /** @brief The post an ack or a reminder names, with its ack: refused as malformed, over budget, missing or unasked. */
    std::optional<Found> asked(ClientRequest& r, uint64_t messageId) {
        if (messageId == 0) { r.fail(ErrorCode::InvalidFormat); return std::nullopt; }
        if (!r.budget(r.ctx.services.limiters[app::Limit::Chat])) return std::nullopt;
        Found f = find(r.ctx, messageId, r.userId);
        if (!f.post) { r.fail(ErrorCode::MessageNotFound); return std::nullopt; }
        if (!f.ack) { r.fail(ErrorCode::NotAsked); return std::nullopt; }
        return f;
    }

}

void PostAckHandler::handleAck(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t messageId = r.named("messageId");
    const auto f = asked(r, messageId);
    if (!f) return;

    // Once each. The count is read again after the press, from what is kept, so two presses at once are both in
    // it, and counts only those who still see the channel, as the list of who read does.
    const bool added = f->post->userId() != r.userId && ctx.messages.addPostAcker(messageId, r.userId);
    const auto now = added ? ctx.messages.postAck(messageId) : f->ack;
    const int count = countAmong(readersOf(ctx, f->channel, f->post->userId()), (now ? now : f->ack)->ackers);
    r.ok({
        {"status", "success"}, {"messageId", QString::number(messageId)}, {"count", count}
    });
    if (added) announceAckSoon(ctx, f->channel, messageId, f->post->userId());
}

void PostAckHandler::handleAcks(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t messageId = r.named("messageId");
    if (messageId == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const Found f = find(ctx, messageId, r.userId);
    if (!f.post) return r.fail(ErrorCode::MessageNotFound);
    if (!f.ack) return r.fail(ErrorCode::NotAsked);

    // Of those who could, how many did: those who no longer see the channel count for neither.
    const Readers readers = readersOf(ctx, f.channel, f.post->userId());
    const int count = countAmong(readers, f.ack->ackers);

    QJsonObject answer{ {"status", "success"}, {"messageId", QString::number(messageId)}, {"channelId", QString::number(f.channel)},
                        {"count", count}, {"total", readers.size()}, {"mine", f.ack->ackers.contains(r.userId)} };

    // Who has not, for its author and managers, and when they were last reminded.
    if (f.manages) {
        QJsonArray missing;
        for (uint64_t reader : *readers.ids) {
            if (!readers.contains(reader) || f.ack->ackers.contains(reader)) continue;
            if (missing.size() >= kMaxMissingListed) break;
            missing.append(QString::number(reader));
        }
        answer["missing"] = missing;
        answer["remindedAt"] = f.ack->remindedAtMs;
    }
    r.ok(answer);
}

void PostAckHandler::handleRemind(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t messageId = r.named("messageId");
    const auto f = asked(r, messageId);
    if (!f) return;
    if (!f->manages) return r.fail(ErrorCode::Forbidden);

    // Once every 12 hours, whoever asks.
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (f->ack->remindedAtMs + posts::kRemindEveryMs > now) {
        const qint64 wait = std::max<qint64>(1, (f->ack->remindedAtMs + posts::kRemindEveryMs - now) / 1000);
        return r.fail(ErrorCode::RemindTooSoon, { {"retryAfterSeconds", static_cast<double>(wait)} });
    }

    // And each account a few times in 12 hours over all its posts: every post has its own turn, and one announcer
    // with many of them could otherwise remind everyone for each, back to back.
    int budgetWait = 0;
    if (!reminds().trySpend(QString::number(r.userId), 1.0, &budgetWait))
        return r.fail(ErrorCode::RemindTooSoon, { {"retryAfterSeconds", static_cast<double>(std::max(1, budgetWait))} });

    if (!ctx.messages.takeRemindTurn(messageId, now, posts::kRemindEveryMs)) {
        const qint64 wait = std::max<qint64>(1, (f->ack->remindedAtMs + posts::kRemindEveryMs - now) / 1000);
        return r.fail(ErrorCode::RemindTooSoon, { {"retryAfterSeconds", static_cast<double>(wait)} });
    }

    // Each who has not: kept for their inbox, and told now if they are here.
    QVector<uint64_t> missing;
    const Readers readers = readersOf(ctx, f->channel, f->post->userId());
    for (uint64_t reader : *readers.ids)
        if (readers.contains(reader) && !f->ack->ackers.contains(reader)) missing.append(reader);
    ctx.messages.addPostReminders(messageId, f->channel, missing, now);

    std::vector<std::pair<uint64_t, QJsonObject>> notes;
    const QJsonObject note{ {"channelId", QString::number(f->channel)}, {"messageId", QString::number(messageId)},
                            {"authorId", QString::number(f->post->userId())}, {"content", f->post->content()} };
    notes.reserve(static_cast<size_t>(missing.size()));
    for (uint64_t reader : missing) notes.emplace_back(reader, note);
    sendToUsers(ctx, MAGIC_POST_REMINDER, notes);

    r.ok({
        {"status", "success"}, {"messageId", QString::number(messageId)}, {"reminded", static_cast<int>(missing.size())}
    });
}
}
