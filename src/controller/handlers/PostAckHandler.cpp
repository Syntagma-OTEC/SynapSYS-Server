#include "PostAckHandler.h"

#include "HandlerSupport.h"
#include "../../model/ChannelType.h"
#include "../../model/Post.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
namespace posts = synapsys::model::posts;

namespace {
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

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
        const std::vector<Message> found = ctx.messageController.returnMessagesByIds({ static_cast<int64_t>(messageId) });
        if (found.empty() || found.front().deleted() || found.front().kind() != posts::kPost) return f;

        const uint64_t channel = found.front().channelId().toULongLong();
        const quint64 perms = channelPermissions(ctx, userId, QString::number(channel));
        if (!hasPermission(perms, ViewChannel)) return f;

        f.post = found.front();
        f.channel = channel;
        f.ack = ctx.messageController.postAck(messageId);
        f.manages = found.front().userId() == userId || hasPermission(perms, ManageAnnouncements);
        return f;
    }

    /** @return Who could press Got it on a post: everyone who sees its channel, its author left out. */
    QSet<uint64_t> readersOf(ServerContext& ctx, uint64_t channel, uint64_t author) {
        QSet<uint64_t> readers = ctx.messageController.whoSees(ctx.userDatabase.memberIds(), channel);
        readers.remove(author);
        return readers;
    }
}

PostAckHandler::PostAckHandler(ServerContext& context) : ctx(context) {}

void PostAckHandler::handleAck(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_POST_ACK_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t messageId = idFrom(obj["messageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_POST_ACK_RESPONSE, 1, {{"messageId", QString::number(messageId)}, {"error", error}});
    };
    if (messageId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_POST_ACK_RESPONSE)) return;

    const Found f = find(ctx, messageId, userId);
    if (!f.post) { fail("MESSAGE_NOT_FOUND"); return; }
    if (!f.ack) { fail("NOT_ASKED"); return; }

    // Once each; the count everyone sees goes up with it.
    const bool added = f.post->userId() != userId && ctx.messageController.addPostAcker(messageId, userId);
    const int count = static_cast<int>(f.ack->ackers.size()) + (added ? 1 : 0);
    secureLayer->sendSecure(clientSocket, MAGIC_POST_ACK_RESPONSE, 0, {
        {"status", "success"}, {"messageId", QString::number(messageId)}, {"count", count}
    });
    if (added) ctx.messageController.announcePostAck(f.channel, messageId, count);
}

void PostAckHandler::handleAcks(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_POST_ACKS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t messageId = idFrom(obj["messageId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_POST_ACKS_RESPONSE, 1, {{"messageId", QString::number(messageId)}, {"error", error}});
    };
    if (messageId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_POST_ACKS_RESPONSE)) return;

    const Found f = find(ctx, messageId, userId);
    if (!f.post) { fail("MESSAGE_NOT_FOUND"); return; }
    if (!f.ack) { fail("NOT_ASKED"); return; }

    // Of those who could, how many did: those who no longer see the channel count for neither.
    const QSet<uint64_t> readers = readersOf(ctx, f.channel, f.post->userId());
    int count = 0;
    for (uint64_t acker : f.ack->ackers) count += readers.contains(acker) ? 1 : 0;

    QJsonObject answer{ {"status", "success"}, {"messageId", QString::number(messageId)}, {"channelId", QString::number(f.channel)},
                        {"count", count}, {"total", static_cast<int>(readers.size())}, {"mine", f.ack->ackers.contains(userId)} };

    // Who has not, for its author and managers, and when they were last reminded.
    if (f.manages) {
        QJsonArray missing;
        for (uint64_t reader : readers) {
            if (f.ack->ackers.contains(reader)) continue;
            if (missing.size() >= kMaxMissingListed) break;
            missing.append(QString::number(reader));
        }
        answer["missing"] = missing;
        answer["remindedAt"] = f.ack->remindedAtMs;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_POST_ACKS_RESPONSE, 0, answer);
}

void PostAckHandler::handleRemind(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_POST_REMIND_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t messageId = idFrom(obj["messageId"]);
    auto fail = [&](const char* error, QJsonObject extra = {}) {
        extra["messageId"] = QString::number(messageId);
        extra["error"] = error;
        secureLayer->sendSecure(clientSocket, MAGIC_POST_REMIND_RESPONSE, 1, extra);
    };
    if (messageId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_POST_REMIND_RESPONSE)) return;

    const Found f = find(ctx, messageId, userId);
    if (!f.post) { fail("MESSAGE_NOT_FOUND"); return; }
    if (!f.ack) { fail("NOT_ASKED"); return; }
    if (!f.manages) { fail("FORBIDDEN"); return; }

    // Once every 12 hours, whoever asks.
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (!ctx.messageController.takeRemindTurn(messageId, now, posts::kRemindEveryMs)) {
        const qint64 wait = std::max<qint64>(1, (f.ack->remindedAtMs + posts::kRemindEveryMs - now) / 1000);
        fail("REMIND_TOO_SOON", { {"retryAfterSeconds", static_cast<double>(wait)} });
        return;
    }

    // Each who has not: kept for their inbox, and told now if they are here.
    QVector<uint64_t> missing;
    for (uint64_t reader : readersOf(ctx, f.channel, f.post->userId()))
        if (!f.ack->ackers.contains(reader)) missing.append(reader);
    ctx.messageController.addPostReminders(messageId, f.channel, missing, now);

    std::vector<std::pair<uint64_t, QJsonObject>> notes;
    const QJsonObject note{ {"channelId", QString::number(f.channel)}, {"messageId", QString::number(messageId)},
                            {"authorId", QString::number(f.post->userId())}, {"content", f.post->content()} };
    notes.reserve(static_cast<size_t>(missing.size()));
    for (uint64_t reader : missing) notes.emplace_back(reader, note);
    sendToUsers(ctx, MAGIC_POST_REMINDER, notes);

    secureLayer->sendSecure(clientSocket, MAGIC_POST_REMIND_RESPONSE, 0, {
        {"status", "success"}, {"messageId", QString::number(messageId)}, {"reminded", static_cast<int>(missing.size())}
    });
}
}
