#include "WatchHandler.h"

#include "HandlerSupport.h"
#include "../CallService.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Media.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"
#include "../../services/CallRegistry.h"
#include "../../services/RateLimiter.h"
#include "../../services/WatchSessions.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;
using services::WatchSessions;

namespace {
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    qint64 now() { return QDateTime::currentMSecsSinceEpoch(); }

    /** @return Whether @p userId is in @p channelId's call, and it is a streaming channel's. */
    bool inStreamCall(ServerContext& ctx, uint64_t userId, uint64_t channelId) {
        return ctx.calls && channelId != 0 && ctx.messageController.channelExists(channelId)
            && ctx.messageController.parentOf(channelId) == 0
            && ctx.messageController.channelType(channelId) == ChannelType::Streaming
            && ctx.calls->registry().callOf(userId) == channelId;
    }

    /** @return Whether @p channelId is a media channel @p userId sees. */
    bool seesMedia(ServerContext& ctx, uint64_t userId, uint64_t channelId) {
        return channelId != 0 && ctx.messageController.channelExists(channelId) && ctx.messageController.parentOf(channelId) == 0
            && ctx.messageController.channelType(channelId) == ChannelType::Media
            && hasChannelPermission(ctx, userId, QString::number(channelId), ViewChannel);
    }

    const char* loadKey(WatchSessions::Load l) {
        switch (l) {
            case WatchSessions::Load::Ready:  return "ready";
            case WatchSessions::Load::Failed: return "failed";
            case WatchSessions::Load::Loading: break;
        }
        return "loading";
    }

    /** @brief A session as one member is told it: the item itself only if they see where it is. */
    QJsonObject stateFor(ServerContext& ctx, uint64_t channelId, const std::optional<WatchSessions::Session>& s, uint64_t viewer) {
        QJsonObject state{ {"channelId", QString::number(channelId)}, {"active", s.has_value()}, {"serverNowMs", now()} };
        if (!s) return state;

        QJsonObject viewers;
        for (auto it = s->viewers.constBegin(); it != s->viewers.constEnd(); ++it)
            viewers[QString::number(it.key())] = QJsonObject{ {"load", loadKey(it->load)}, {"percent", it->percent} };
        state["itemId"] = QString::number(s->itemId);
        state["sourceChannelId"] = QString::number(s->sourceChannelId);
        state["hostId"] = QString::number(s->hostId);
        state["positionMs"] = static_cast<double>(s->positionMs);
        state["atMs"] = static_cast<double>(s->atMs);
        state["durationMs"] = static_cast<double>(s->durationMs);
        state["playing"] = s->playing;
        state["everyonePause"] = s->everyonePause;
        state["viewers"] = viewers;

        const bool mayView = seesMedia(ctx, viewer, s->sourceChannelId);
        state["mayView"] = mayView;
        if (mayView) {
            std::vector<Message> item;
            if (const std::optional<Message> m = ctx.messageController.message(s->itemId); m && !m->deleted()) item.push_back(*m);
            const QJsonArray shown = messagesToJson(ctx, item, viewer);
            if (!shown.isEmpty()) state["item"] = shown.first();
        }
        return state;
    }

    services::RateLimiter& controlLimiter() {
        static services::RateLimiter limiter = services::RateLimiter::refilling(20, 10);
        return limiter;
    }

    services::RateLimiter& statusLimiter() {
        static services::RateLimiter limiter = services::RateLimiter::refilling(10, 5);
        return limiter;
    }
}

namespace watch {

void broadcast(ServerContext& ctx, uint64_t channelId) {
    if (!ctx.calls || !ctx.watchSessions) return;
    const std::optional<WatchSessions::Session> s = ctx.watchSessions->session(channelId);

    std::vector<std::pair<uint64_t, QJsonObject>> bodies;
    for (const services::CallRegistry::Member& m : ctx.calls->registry().members(channelId))
        bodies.emplace_back(m.userId, stateFor(ctx, channelId, s, m.userId));
    if (!bodies.empty()) sendToUsers(ctx, MAGIC_WATCH_STATE, bodies);
}

void departed(ServerContext& ctx, uint64_t channelId, uint64_t userId) {
    if (!ctx.watchSessions || channelId == 0) return;
    const auto [changed, ended] = ctx.watchSessions->left(channelId, userId);
    if (changed || ended) broadcast(ctx, channelId);
}

void itemsGone(ServerContext& ctx, const std::vector<uint64_t>& itemIds) {
    if (!ctx.watchSessions || itemIds.empty()) return;
    for (uint64_t channel : ctx.watchSessions->endShowing(itemIds)) broadcast(ctx, channel);
}

}

WatchHandler::WatchHandler(ServerContext& context) : ctx(context) {}

void WatchHandler::handleStart(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_WATCH_START_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_WATCH_START_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_WATCH_START_RESPONSE)) return;
    if (!ctx.watchSessions) return fail("SERVER_ERROR");

    const uint64_t source = idFrom(obj["sourceChannelId"]);
    const uint64_t item = idFrom(obj["itemId"]);
    const double duration = obj["durationMs"].toDouble(-1);
    if (source == 0 || item == 0 || !obj["durationMs"].isDouble() || duration < 0 || duration > WatchSessions::kMaxDurationMs)
        return fail("INVALID_FORMAT");

    // From inside the call, by someone who may show something there.
    if (!inStreamCall(ctx, userId, channel)) return fail("NOT_IN_CALL");
    if (!hasChannelPermission(ctx, userId, QString::number(channel), ShareScreen)) return fail("FORBIDDEN");

    // A video of a media channel they see, and nothing else.
    if (!seesMedia(ctx, userId, source)) return fail("CHANNEL_NOT_FOUND");
    const std::optional<Message> m = ctx.messageController.message(item);
    if (!m || m->deleted() || m->channelId().toULongLong() != source || m->kind() != media::kMedia
        || m->target() != media::kindKey(media::Kind::Video))
        return fail("ITEM_NOT_FOUND");

    // One a channel: its host may pick another; nobody else may take it over.
    if (const auto running = ctx.watchSessions->session(channel); running && running->hostId != userId) return fail("SESSION_EXISTS");

    WatchSessions::Session s;
    s.channelId = channel;
    s.sourceChannelId = source;
    s.itemId = item;
    s.hostId = userId;
    s.durationMs = static_cast<qint64>(duration);
    s.atMs = now();
    s.playing = true;
    ctx.watchSessions->start(s);

    secureLayer->sendSecure(clientSocket, MAGIC_WATCH_START_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
    watch::broadcast(ctx, channel);
}

void WatchHandler::handleControl(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_WATCH_CONTROL_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const QString action = obj["action"].toString();
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_WATCH_CONTROL_RESPONSE, 1,
                                {{"channelId", QString::number(channel)}, {"action", action.left(8)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(controlLimiter(), QString::number(userId), clientSocket, secureLayer, MAGIC_WATCH_CONTROL_RESPONSE)) return;
    if (action != QLatin1String("play") && action != QLatin1String("pause") && action != QLatin1String("seek")) return fail("INVALID_FORMAT");
    if (!ctx.watchSessions || !inStreamCall(ctx, userId, channel)) return fail("NOT_IN_CALL");

    const std::optional<WatchSessions::Session> s = ctx.watchSessions->session(channel);
    if (!s) return fail("NO_SESSION");

    // The host steers; with the switch on, anyone watching pauses and plays, but only the host seeks.
    const bool host = s->hostId == userId;
    if (!host && (action == QLatin1String("seek") || !s->everyonePause)) return fail("FORBIDDEN");

    qint64 to = -1;
    if (action == QLatin1String("seek")) {
        const double at = obj["positionMs"].toDouble(-1);
        if (!obj["positionMs"].isDouble() || at < 0 || at > WatchSessions::kMaxDurationMs) return fail("INVALID_FORMAT");
        to = static_cast<qint64>(at);
    }
    std::optional<bool> playing;
    if (action == QLatin1String("play")) playing = true;
    if (action == QLatin1String("pause")) playing = false;
    if (!ctx.watchSessions->control(channel, playing, to, now())) return fail("NO_SESSION");

    secureLayer->sendSecure(clientSocket, MAGIC_WATCH_CONTROL_RESPONSE, 0,
                            {{"status", "success"}, {"channelId", QString::number(channel)}, {"action", action}});
    watch::broadcast(ctx, channel);
}

void WatchHandler::handleSettings(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_WATCH_SETTINGS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_WATCH_SETTINGS_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(controlLimiter(), QString::number(userId), clientSocket, secureLayer, MAGIC_WATCH_SETTINGS_RESPONSE)) return;
    if (!obj["everyonePause"].isBool()) return fail("INVALID_FORMAT");
    if (!ctx.watchSessions || !inStreamCall(ctx, userId, channel)) return fail("NOT_IN_CALL");

    const std::optional<WatchSessions::Session> s = ctx.watchSessions->session(channel);
    if (!s) return fail("NO_SESSION");
    if (s->hostId != userId) return fail("FORBIDDEN");
    ctx.watchSessions->setEveryonePause(channel, obj["everyonePause"].toBool());

    secureLayer->sendSecure(clientSocket, MAGIC_WATCH_SETTINGS_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
    watch::broadcast(ctx, channel);
}

void WatchHandler::handleStatus(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_WATCH_STATUS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_WATCH_STATUS_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(statusLimiter(), QString::number(userId), clientSocket, secureLayer, MAGIC_WATCH_STATUS_RESPONSE)) return;

    const QString load = obj["load"].toString();
    WatchSessions::Viewer v;
    if (load == QLatin1String("loading")) v.load = WatchSessions::Load::Loading;
    else if (load == QLatin1String("ready")) v.load = WatchSessions::Load::Ready;
    else if (load == QLatin1String("failed")) v.load = WatchSessions::Load::Failed;
    else return fail("INVALID_FORMAT");
    v.percent = std::clamp(obj["percent"].toInt(0), 0, 100);
    if (!ctx.watchSessions || !inStreamCall(ctx, userId, channel)) return fail("NOT_IN_CALL");

    // Told only when it says something new: a percent at a time is not news to everyone.
    const std::optional<WatchSessions::Session> before = ctx.watchSessions->session(channel);
    if (!before) return fail("NO_SESSION");
    const auto was = before->viewers.constFind(userId);
    const bool changed = was == before->viewers.constEnd() || was->load != v.load || std::abs(was->percent - v.percent) >= 10;
    ctx.watchSessions->setViewer(channel, userId, v);

    secureLayer->sendSecure(clientSocket, MAGIC_WATCH_STATUS_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
    if (changed) watch::broadcast(ctx, channel);
}

void WatchHandler::handleStop(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_WATCH_STOP_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const char* error) {
        secureLayer->sendSecure(clientSocket, MAGIC_WATCH_STOP_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(controlLimiter(), QString::number(userId), clientSocket, secureLayer, MAGIC_WATCH_STOP_RESPONSE)) return;
    if (!ctx.watchSessions || !inStreamCall(ctx, userId, channel)) return fail("NOT_IN_CALL");

    const std::optional<WatchSessions::Session> s = ctx.watchSessions->session(channel);
    if (!s) return fail("NO_SESSION");

    // Its host, or whoever may already stop someone's stream there; the latter on the record.
    const bool host = s->hostId == userId;
    if (!host && !hasChannelPermission(ctx, userId, QString::number(channel), MuteMembers)) return fail("FORBIDDEN");
    ctx.watchSessions->end(channel);
    if (!host)
        recordAudit(ctx, userId, audit::MemberCallStopStream, AuditTarget::User, s->hostId,
                    { {"channelId", QString::number(channel)}, {"name", ctx.messageController.itemName(channel, false)},
                      {"what", QStringLiteral("watch")} });

    secureLayer->sendSecure(clientSocket, MAGIC_WATCH_STOP_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
    watch::broadcast(ctx, channel);
}

void WatchHandler::handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_WATCH_GET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_WATCH_GET_RESPONSE)) return;

    // Only from inside the call: what plays there is the call's business.
    if (!ctx.watchSessions || !inStreamCall(ctx, userId, channel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_WATCH_GET_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", "NOT_IN_CALL"}});
        return;
    }

    QJsonObject state = stateFor(ctx, channel, ctx.watchSessions->session(channel), userId);
    state["status"] = "success";
    secureLayer->sendSecure(clientSocket, MAGIC_WATCH_GET_RESPONSE, 0, state);
}

}
