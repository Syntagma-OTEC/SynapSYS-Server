#include "src/handlers/channels/SchedulingHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Events.h"
#include "src/model/Role.h"
#include "src/model/Scheduling.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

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

    using synapsys::json::idFrom;

    using synapsys::json::intIn;
    using synapsys::json::textIn;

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
    struct PollAccess {
        std::optional<sc::PollInfo> poll;
        quint64 perms = 0;
    };

    PollAccess accessTo(ServerContext& ctx, uint64_t pollId, uint64_t userId) {
        PollAccess a;
        a.poll = ctx.messageController.poll(pollId);
        if (!a.poll || !ctx.messageController.channelOfType(a.poll->channelId, ChannelType::Scheduling)) {
            a.poll.reset();
            return a;
        }
        a.perms = channelPermissions(ctx, userId, QString::number(a.poll->channelId));
        if (!hasPermission(a.perms, ViewChannel)) a.poll.reset();
        return a;
    }

    /** @brief The poll a close or a reminder names: refused as malformed, over budget, missing or not theirs. */
    std::optional<PollAccess> changeable(ClientRequest& r, uint64_t pollId) {
        if (pollId == 0) { r.fail(ErrorCode::InvalidFormat); return std::nullopt; }
        if (!r.budget(r.ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return std::nullopt;
        const PollAccess access = accessTo(r.ctx, pollId, r.userId);
        if (!access.poll) { r.fail(ErrorCode::PollNotFound); return std::nullopt; }
        if (!mayChange(r.ctx, *access.poll, r.userId, access.perms)) { r.fail(ErrorCode::Forbidden); return std::nullopt; }
        return access;
    }

}

void SchedulingHandler::handleGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Scheduling) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);

    QJsonArray history;
    for (const sc::PastPoll& p : ctx.messageController.pastPolls(channel)) history.append(p.toJson());
    QJsonObject answer{ {"status", "success"}, {"channelId", QString::number(channel)}, {"history", history} };

    const std::optional<sc::PollInfo> poll = ctx.messageController.currentPoll(channel);
    if (!poll) return r.ok(answer);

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
        if (a.userId == r.userId) answer["mine"] = sc::bitmapToString(a.free);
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
    answer["mayChange"] = mayChange(ctx, *poll, r.userId, perms);
    r.ok(answer);
}

void SchedulingHandler::handleCreate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;
    const quint64 perms = ctx.messageController.channelOfType(channel, ChannelType::Scheduling) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, CreateEvents)) return r.fail(ErrorCode::Forbidden);

    // What it asks, sealed; and which days, between which times, where.
    const QJsonValue title = r.body["title"];
    if (!textIn(title, sc::kMaxSealedTitle)) return r.fail(ErrorCode::InvalidFormat);
    const QString zone = r.body["zone"].toString();
    const QString dayText = r.body["firstDay"].toString();
    const QDate firstDay = dayText.size() == 10 ? QDate::fromString(dayText, Qt::ISODate) : QDate();
    const QDate today = QDateTime::currentDateTimeUtc().date();
    const auto days = intIn(r.body["days"], 1, sc::kMaxDays);
    const auto from = intIn(r.body["from"], 0, 24 * 60);
    const auto to = intIn(r.body["to"], 0, 24 * 60);
    if (!events::isZone(zone) || !firstDay.isValid() || firstDay < today.addDays(kEarliestDay) || firstDay > today.addDays(kLatestDay)
        || !days || !from || !to)
        return r.fail(ErrorCode::InvalidFormat);

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    qint64 closesAt = 0;
    if (r.body.contains("closesAt")) {
        const QJsonValue v = r.body["closesAt"];
        const double d = v.toDouble();
        if (!v.isDouble() || !std::isfinite(d) || d != std::floor(d) || d <= double(now) || d > double(now + sc::kMaxOpenMs))
            return r.fail(ErrorCode::InvalidFormat);
        closesAt = static_cast<qint64>(d);
    }

    sc::PollInfo poll;
    poll.runs = sc::runsFor(firstDay, *days, *from, *to, QTimeZone(zone.toUtf8()));
    if (poll.runs.isEmpty() || sc::slotCount(poll.runs) > sc::kMaxSlots) return r.fail(ErrorCode::InvalidFormat);
    poll.channelId = channel;
    poll.title = title.toString();
    poll.zone = zone;
    poll.closesAtMs = closesAt;
    poll.createdBy = r.userId;
    poll.createdAtMs = now;

    // The one before goes, if it is over or this account may end it.
    std::optional<sc::PollInfo> replaced;
    const uint64_t id = ctx.messageController.startPoll(poll, [&](const sc::PollInfo& current) {
        return !current.open(now) || mayChange(ctx, current, r.userId, perms);
    }, &replaced);
    if (id == 0) return r.fail(ErrorCode::Forbidden);
    poll.id = id;

    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}, {"pollId", QString::number(id)}});
    ctx.messageController.broadcastScheduling(channel, QStringLiteral("poll"), QJsonObject{ {"poll", poll.toJson()} });

    // Somebody else's, still open, ended by whoever manages events, is something to account for.
    if (replaced && replaced->createdBy != r.userId && replaced->open(now))
        recordAudit(ctx, r.userId, AuditAction::EventPollReplace, AuditTarget::Channel, channel,
                    { {"name", ctx.messageController.itemName(channel, false)} });
}

void SchedulingHandler::handleAnswer(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pollId = r.named("pollId");
    if (pollId == 0 || !r.body["free"].isString()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat], writeKey(r.userId))) return;
    const PollAccess access = accessTo(ctx, pollId, r.userId);
    if (!access.poll) return r.fail(ErrorCode::PollNotFound);
    if (!hasPermission(access.perms, SendMessages)) return r.fail(ErrorCode::Forbidden);

    // Only the channel's poll, while it is open.
    const std::optional<sc::PollInfo> current = ctx.messageController.currentPoll(access.poll->channelId);
    if (!current || current->id != pollId || !current->open(QDateTime::currentMSecsSinceEpoch())) return r.fail(ErrorCode::PollClosed);

    bool ok = false;
    const QByteArray free = sc::bitmapFrom(r.body["free"].toString(), sc::slotCount(current->runs), &ok);
    if (!ok) return r.fail(ErrorCode::InvalidFormat);

    ctx.messageController.setPollAnswer(pollId, current->channelId, r.userId, free);
    r.ok({{"status", "success"}, {"pollId", QString::number(pollId)}});
    ctx.messageController.broadcastScheduling(current->channelId, QStringLiteral("answer"), QJsonObject{
        {"pollId", QString::number(pollId)}, {"userId", QString::number(r.userId)}, {"free", sc::bitmapToString(free)} });
}

void SchedulingHandler::handleClose(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pollId = r.named("pollId");
    const auto access = changeable(r, pollId);
    if (!access) return;

    // Closed already is closed.
    sc::PollInfo poll = *access->poll;
    const bool wasOpen = poll.open(QDateTime::currentMSecsSinceEpoch());
    if (!poll.closed && !ctx.messageController.closePoll(pollId)) return r.fail(ErrorCode::PollNotFound);
    poll.closed = true;

    r.ok({{"status", "success"}, {"pollId", QString::number(pollId)}});
    if (!wasOpen) return;
    ctx.messageController.broadcastScheduling(poll.channelId, QStringLiteral("poll"), QJsonObject{ {"poll", poll.toJson()} });

    if (poll.createdBy != r.userId)
        recordAudit(ctx, r.userId, AuditAction::EventPollClose, AuditTarget::Channel, poll.channelId,
                    { {"name", ctx.messageController.itemName(poll.channelId, false)} });
}

void SchedulingHandler::handleRemind(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t pollId = r.named("pollId");
    const auto access = changeable(r, pollId);
    if (!access) return;

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const std::optional<sc::PollInfo> current = ctx.messageController.currentPoll(access->poll->channelId);
    if (!current || current->id != pollId || !current->open(now)) return r.fail(ErrorCode::PollClosed);

    // Once in twelve hours, however many ask at once.
    if (!ctx.messageController.markPollReminded(pollId, now, sc::kRemindEveryMs)) {
        const std::optional<sc::PollInfo> latest = ctx.messageController.poll(pollId);
        const qint64 retryAt = latest ? latest->remindedAtMs + sc::kRemindEveryMs : 0;
        if (retryAt > 0) return r.fail(ErrorCode::TooSoon, QJsonObject{{"retryAt", retryAt}});
        return r.fail(ErrorCode::TooSoon);
    }

    QSet<uint64_t> answered;
    for (const auto& a : ctx.messageController.pollAnswers(pollId)) answered.insert(a.userId);
    ctx.messageController.remindAboutPoll(current->channelId, QJsonObject{
        {"channelId", QString::number(current->channelId)}, {"pollId", QString::number(pollId)}, {"title", current->title},
        {"askedBy", QString::number(current->createdBy)} }, answered);

    r.ok({{"status", "success"}, {"pollId", QString::number(pollId)}, {"remindedAt", now}});
}

}
