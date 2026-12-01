#include "src/controller/handlers/SchedulingHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Events.h"
#include "src/model/Role.h"
#include "src/model/Scheduling.h"
#include "src/shared/SecureProtocol.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <cmath>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
namespace sc = synapsys::model::scheduling;

namespace {
    /** @brief How far back and ahead a poll's first day may be. */
    constexpr int kEarliestDay = -1;
    constexpr int kLatestDay = 366;

    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @return A whole number given as one, within [@p low, @p high]; nothing for anything else. */
    std::optional<int> intFrom(const QJsonValue& v, int low, int high) {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d != std::floor(d) || d < low || d > high) return std::nullopt;
        return static_cast<int>(d);
    }

    /** @return Whether @p channel is a scheduling channel: a channel of that kind, not a thread. */
    bool isScheduling(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && ctx.messageController.channelType(channel) == ChannelType::Scheduling;
    }

    /** @return Where a write's budget is kept: the same as a calendar's, apart from the account's messages. */
    QString writeKey(uint64_t userId) {
        return QStringLiteral("events:") + QString::number(userId);
    }

    /** @return Whether @p userId may close, replace or remind about @p poll, holding @p perms in its channel. */
    bool mayChange(ServerContext& ctx, const sc::PollInfo& poll, uint64_t userId, quint64 perms) {
        return (poll.createdBy == userId && hasPermission(perms, CreateEvents))
            || (hasPermission(perms, ManageEvents) && mayModerateAuthor(ctx, userId, poll.createdBy));
    }

    /** @brief A poll as one account finds it: the poll, and what it may do in its channel. */
    struct Access {
        std::optional<sc::PollInfo> poll;
        quint64 perms = 0;
    };

    Access accessTo(ServerContext& ctx, uint64_t pollId, uint64_t userId) {
        Access a;
        a.poll = ctx.messageController.poll(pollId);
        if (!a.poll || !isScheduling(ctx, a.poll->channelId)) {
            a.poll.reset();
            return a;
        }
        a.perms = channelPermissions(ctx, userId, QString::number(a.poll->channelId));
        if (!hasPermission(a.perms, ViewChannel)) a.poll.reset();
        return a;
    }
}

SchedulingHandler::SchedulingHandler(ServerContext& context) : ctx(context) {}

void SchedulingHandler::handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SCHED_GET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_SCHED_GET_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_SCHED_GET_RESPONSE)) return;
    const quint64 perms = isScheduling(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }

    QJsonArray history;
    for (const sc::PastPoll& p : ctx.messageController.pastPolls(channel)) history.append(p.toJson());
    QJsonObject answer{ {"status", "success"}, {"channelId", QString::number(channel)}, {"history", history} };

    const std::optional<sc::PollInfo> poll = ctx.messageController.currentPoll(channel);
    if (!poll) {
        secureLayer->sendSecure(clientSocket, MAGIC_SCHED_GET_RESPONSE, 0, answer);
        return;
    }

    // How many are free in each slot, from every answer; the answers themselves up to a point.
    const int total = sc::slotCount(poll->runs);
    QVector<int> counts(total, 0);
    QJsonArray answers;
    QSet<uint64_t> answered;
    for (const auto& a : ctx.messageController.pollAnswers(poll->id)) {
        if (a.free.size() != sc::bitmapBytes(total) || answered.contains(a.userId)) continue;
        answered.insert(a.userId);
        for (int i = 0; i < total; ++i)
            if (sc::isSet(a.free, i)) ++counts[i];
        if (a.userId == userId) answer["mine"] = sc::bitmapToString(a.free);
        if (answers.size() < sc::kMaxAnswersListed)
            answers.append(QJsonObject{ {"userId", QString::number(a.userId)}, {"free", sc::bitmapToString(a.free)} });
    }
    QJsonArray countsJson;
    for (int c : std::as_const(counts)) countsJson.append(c);

    // Who may answer and has not; the first so many by name. Everyone who may answer is worked
    // out once until the roles, the channels or the accounts change, not for every opening.
    const uint64_t membersAt = ctx.userDatabase.membersGeneration();
    const auto writers = ctx.messageController.writersOf(channel, membersAt, [this] {
        std::vector<uint64_t> active;
        for (const User& u : ctx.userDatabase.getUsers())
            if (u.isActive()) active.push_back(static_cast<uint64_t>(u.userId()));
        return active;
    });

    int notYetCount = 0;
    QJsonArray notYet;
    for (const uint64_t id : *writers) {
        if (answered.contains(id)) continue;
        ++notYetCount;
        if (notYet.size() < sc::kMaxNotYetNamed) notYet.append(QString::number(id));
    }

    answer["poll"] = poll->toJson();
    answer["counts"] = countsJson;
    answer["answers"] = answers;
    answer["answersComplete"] = answers.size() == answered.size();
    answer["answered"] = static_cast<int>(answered.size());
    answer["notYet"] = notYet;
    answer["notYetCount"] = notYetCount;
    answer["mayChange"] = mayChange(ctx, *poll, userId, perms);
    secureLayer->sendSecure(clientSocket, MAGIC_SCHED_GET_RESPONSE, 0, answer);
}

void SchedulingHandler::handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SCHED_CREATE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_SCHED_CREATE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_SCHED_CREATE_RESPONSE)) return;
    const quint64 perms = isScheduling(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) { fail("CHANNEL_NOT_FOUND"); return; }
    if (!hasPermission(perms, CreateEvents)) { fail("FORBIDDEN"); return; }

    // What it asks, sealed; and which days, between which times, where.
    const QJsonValue title = obj["title"];
    if (!title.isString() || title.toString().isEmpty() || title.toString().size() > sc::kMaxSealedTitle) { fail("INVALID_FORMAT"); return; }
    const QString zone = obj["zone"].toString();
    const QString dayText = obj["firstDay"].toString();
    const QDate firstDay = dayText.size() == 10 ? QDate::fromString(dayText, Qt::ISODate) : QDate();
    const QDate today = QDateTime::currentDateTimeUtc().date();
    const auto days = intFrom(obj["days"], 1, sc::kMaxDays);
    const auto from = intFrom(obj["from"], 0, 24 * 60);
    const auto to = intFrom(obj["to"], 0, 24 * 60);
    if (!events::isZone(zone) || !firstDay.isValid() || firstDay < today.addDays(kEarliestDay) || firstDay > today.addDays(kLatestDay)
        || !days || !from || !to) {
        fail("INVALID_FORMAT");
        return;
    }

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    qint64 closesAt = 0;
    if (obj.contains("closesAt")) {
        const QJsonValue v = obj["closesAt"];
        const double d = v.toDouble();
        if (!v.isDouble() || !std::isfinite(d) || d != std::floor(d) || d <= double(now) || d > double(now + sc::kMaxOpenMs)) {
            fail("INVALID_FORMAT");
            return;
        }
        closesAt = static_cast<qint64>(d);
    }

    sc::PollInfo poll;
    poll.runs = sc::runsFor(firstDay, *days, *from, *to, QTimeZone(zone.toUtf8()));
    if (poll.runs.isEmpty() || sc::slotCount(poll.runs) > sc::kMaxSlots) { fail("INVALID_FORMAT"); return; }
    poll.channelId = channel;
    poll.title = title.toString();
    poll.zone = zone;
    poll.closesAtMs = closesAt;
    poll.createdBy = userId;
    poll.createdAtMs = now;

    // The one before goes, if it is over or this account may end it.
    std::optional<sc::PollInfo> replaced;
    const uint64_t id = ctx.messageController.startPoll(poll, [&](const sc::PollInfo& current) {
        return !current.open(now) || mayChange(ctx, current, userId, perms);
    }, &replaced);
    if (id == 0) { fail("FORBIDDEN"); return; }
    poll.id = id;

    secureLayer->sendSecure(clientSocket, MAGIC_SCHED_CREATE_RESPONSE, 0,
                            {{"status", "success"}, {"channelId", QString::number(channel)}, {"pollId", QString::number(id)}});
    ctx.messageController.broadcastScheduling(channel, QStringLiteral("poll"), QJsonObject{ {"poll", poll.toJson()} });

    // Somebody else's, still open, ended by whoever manages events, is something to account for.
    if (replaced && replaced->createdBy != userId && replaced->open(now))
        recordAudit(ctx, userId, audit::EventPollReplace, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)} });
}

void SchedulingHandler::handleAnswer(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SCHED_ANSWER_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pollId = idFrom(obj["pollId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_SCHED_ANSWER_RESPONSE, 1, {{"pollId", QString::number(pollId)}, {"error", error}});
    };
    if (pollId == 0 || !obj["free"].isString()) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_SCHED_ANSWER_RESPONSE)) return;
    const Access access = accessTo(ctx, pollId, userId);
    if (!access.poll) { fail("POLL_NOT_FOUND"); return; }
    if (!hasPermission(access.perms, SendMessages)) { fail("FORBIDDEN"); return; }

    // Only the channel's poll, while it is open.
    const std::optional<sc::PollInfo> current = ctx.messageController.currentPoll(access.poll->channelId);
    if (!current || current->id != pollId || !current->open(QDateTime::currentMSecsSinceEpoch())) { fail("POLL_CLOSED"); return; }

    bool ok = false;
    const QByteArray free = sc::bitmapFrom(obj["free"].toString(), sc::slotCount(current->runs), &ok);
    if (!ok) { fail("INVALID_FORMAT"); return; }

    ctx.messageController.setPollAnswer(pollId, current->channelId, userId, free);
    secureLayer->sendSecure(clientSocket, MAGIC_SCHED_ANSWER_RESPONSE, 0, {{"status", "success"}, {"pollId", QString::number(pollId)}});
    ctx.messageController.broadcastScheduling(current->channelId, QStringLiteral("answer"), QJsonObject{
        {"pollId", QString::number(pollId)}, {"userId", QString::number(userId)}, {"free", sc::bitmapToString(free)} });
}

void SchedulingHandler::handleClose(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SCHED_CLOSE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pollId = idFrom(obj["pollId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_SCHED_CLOSE_RESPONSE, 1, {{"pollId", QString::number(pollId)}, {"error", error}});
    };
    if (pollId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_SCHED_CLOSE_RESPONSE)) return;
    const Access access = accessTo(ctx, pollId, userId);
    if (!access.poll) { fail("POLL_NOT_FOUND"); return; }
    if (!mayChange(ctx, *access.poll, userId, access.perms)) { fail("FORBIDDEN"); return; }

    // Closed already is closed.
    sc::PollInfo poll = *access.poll;
    const bool wasOpen = poll.open(QDateTime::currentMSecsSinceEpoch());
    if (!poll.closed && !ctx.messageController.closePoll(pollId)) { fail("POLL_NOT_FOUND"); return; }
    poll.closed = true;

    secureLayer->sendSecure(clientSocket, MAGIC_SCHED_CLOSE_RESPONSE, 0, {{"status", "success"}, {"pollId", QString::number(pollId)}});
    if (!wasOpen) return;
    ctx.messageController.broadcastScheduling(poll.channelId, QStringLiteral("poll"), QJsonObject{ {"poll", poll.toJson()} });

    if (poll.createdBy != userId)
        recordAudit(ctx, userId, audit::EventPollClose, AuditTarget::Channel, poll.channelId,
                    { {"name", ctx.messageController.itemName(poll.channelId, false)} });
}

void SchedulingHandler::handleRemind(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_SCHED_REMIND_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t pollId = idFrom(obj["pollId"]);
    auto fail = [&](const char* error, qint64 retryAt = 0) {
        QJsonObject o{ {"pollId", QString::number(pollId)}, {"error", error} };
        if (retryAt > 0) o["retryAt"] = retryAt;
        secureLayer->sendSecure(clientSocket, MAGIC_SCHED_REMIND_RESPONSE, 1, o);
    };
    if (pollId == 0) { fail("INVALID_FORMAT"); return; }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, writeKey(userId), clientSocket, secureLayer, MAGIC_SCHED_REMIND_RESPONSE)) return;
    const Access access = accessTo(ctx, pollId, userId);
    if (!access.poll) { fail("POLL_NOT_FOUND"); return; }
    if (!mayChange(ctx, *access.poll, userId, access.perms)) { fail("FORBIDDEN"); return; }

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const std::optional<sc::PollInfo> current = ctx.messageController.currentPoll(access.poll->channelId);
    if (!current || current->id != pollId || !current->open(now)) { fail("POLL_CLOSED"); return; }

    // Once in twelve hours, however many ask at once.
    if (!ctx.messageController.markPollReminded(pollId, now, sc::kRemindEveryMs)) {
        const std::optional<sc::PollInfo> latest = ctx.messageController.poll(pollId);
        fail("TOO_SOON", latest ? latest->remindedAtMs + sc::kRemindEveryMs : 0);
        return;
    }

    QSet<uint64_t> answered;
    for (const auto& a : ctx.messageController.pollAnswers(pollId)) answered.insert(a.userId);
    ctx.messageController.remindAboutPoll(current->channelId, QJsonObject{
        {"channelId", QString::number(current->channelId)}, {"pollId", QString::number(pollId)}, {"title", current->title},
        {"askedBy", QString::number(current->createdBy)} }, answered);

    secureLayer->sendSecure(clientSocket, MAGIC_SCHED_REMIND_RESPONSE, 0,
                            {{"status", "success"}, {"pollId", QString::number(pollId)}, {"remindedAt", now}});
}

}
