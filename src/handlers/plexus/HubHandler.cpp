#include "src/handlers/plexus/HubHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/calls/PlexusHubCalls.h"
#include "src/rules/plexus/PlexusHubRules.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <memory>
#include <optional>
#include <unordered_set>
#include <vector>

using namespace synapsys::model;
using namespace synapsys::services::plexushub;

namespace synapsys::controller {

namespace {
    QJsonObject parse(const std::string& message) { return QJsonDocument::fromJson(QByteArray::fromStdString(message)).object(); }

    /** @brief A hub's host as a frame names it: empty for this server, else 64 hex digits (any case, read as lower). */
    std::optional<QString> hostFpIn(const QJsonObject& o) {
        const QJsonValue v = o.value(QLatin1String("hostFp"));
        if (v.isUndefined() || v.isNull()) return QString();
        if (!v.isString()) return std::nullopt;
        const QString fp = v.toString().toLower();
        if (fp.isEmpty()) return QString();
        return isFp(fp) ? std::optional<QString>(fp) : std::nullopt;
    }

    /** @brief A refusal or an answer, the request's naming fields kept. */
    void answer(SecureLayer* layer, SocketType socket, quint32 magic, QJsonObject naming, const QString& error) {
        if (error.isEmpty()) {
            if (!naming.contains(QLatin1String("status"))) naming.insert(QStringLiteral("status"), QStringLiteral("success"));
            layer->sendSecure(socket, magic, 0, naming);
            return;
        }
        naming.remove(QStringLiteral("status"));
        naming.insert(QStringLiteral("error"), error);
        layer->sendSecure(socket, magic, 1, naming);
    }

    /** @brief Spends one of @p limiter's budget for @p key; false (and RATE_LIMITED answered) when it is spent. */
    bool within(RateLimiter& limiter, const QString& key, SecureLayer* layer, SocketType socket, quint32 magic, QJsonObject naming) {
        if (!limiter.isAllowed(key)) {
            naming.insert(QStringLiteral("retryAfterSeconds"), std::max(1, limiter.secondsUntilUnlocked(key)));
            answer(layer, socket, magic, naming, QStringLiteral("RATE_LIMITED"));
            return false;
        }
        limiter.recordFailure(key);
        return true;
    }

    quint32 responseOf(quint32 magic) {
        switch (magic) {
            case MAGIC_HUB_LIST:          return MAGIC_HUB_LIST_RESPONSE;
            case MAGIC_HUB_JOIN:          return MAGIC_HUB_JOIN_RESPONSE;
            case MAGIC_HUB_LEAVE:         return MAGIC_HUB_LEAVE_RESPONSE;
            case MAGIC_HUB_HISTORY:       return MAGIC_HUB_HISTORY_RESPONSE;
            case MAGIC_HUB_MEMBERS:       return MAGIC_HUB_MEMBERS_RESPONSE;
            case MAGIC_HUB_OP:            return MAGIC_HUB_OP_RESPONSE;
            case MAGIC_HUB_UNSEND:        return MAGIC_HUB_UNSEND_RESPONSE;
            case MAGIC_HUB_AVATAR:        return MAGIC_HUB_AVATAR_RESPONSE;
            case MAGIC_HUB_PINS:          return MAGIC_HUB_PINS_RESPONSE;
            case MAGIC_HUB_THREADS:       return MAGIC_HUB_THREADS_RESPONSE;
            case MAGIC_HUB_ROLES:         return MAGIC_HUB_ROLES_RESPONSE;
            case MAGIC_HUB_SEARCH:        return MAGIC_HUB_SEARCH_RESPONSE;
            case MAGIC_HUB_CALL_TICKET:   return MAGIC_HUB_CALL_TICKET_RESPONSE;
            case MAGIC_HUB_CALL_JOINED:   return MAGIC_HUB_CALL_JOINED_RESPONSE;
            case MAGIC_HUB_CALL_LEAVE:    return MAGIC_HUB_CALL_LEAVE_RESPONSE;
            case MAGIC_HUB_CALL_SET:      return MAGIC_HUB_CALL_SET_RESPONSE;
            case MAGIC_HUB_CALL_MODERATE: return MAGIC_HUB_CALL_MODERATE_RESPONSE;
            case MAGIC_HUB_CALL_LIST:     return MAGIC_HUB_CALL_LIST_RESPONSE;
            case MAGIC_HUB_ADMIN_ROLE:    return MAGIC_HUB_ADMIN_ROLE_RESPONSE;
            case MAGIC_HUB_ADMIN_FETCH:   return MAGIC_HUB_ADMIN_FETCH_RESPONSE;
            case MAGIC_HUB_NEW:           return MAGIC_HUB_NEW_RESPONSE;
            case MAGIC_HUB_INVITE:        return MAGIC_HUB_INVITE_RESPONSE;
            case MAGIC_HUB_ANSWER:        return MAGIC_HUB_ANSWER_RESPONSE;
            case MAGIC_HUB_WITHDRAW:      return MAGIC_HUB_WITHDRAW_RESPONSE;
            case MAGIC_HUB_REMOVE_SERVER: return MAGIC_HUB_REMOVE_SERVER_RESPONSE;
            case MAGIC_HUB_CLOSE:         return MAGIC_HUB_CLOSE_RESPONSE;
            case MAGIC_HUB_MAY_JOIN:      return MAGIC_HUB_MAY_JOIN_RESPONSE;
            case MAGIC_HUB_CHANNEL:       return MAGIC_HUB_CHANNEL_RESPONSE;
            case MAGIC_HUB_ADMIN_MOVE:    return MAGIC_HUB_ADMIN_MOVE_RESPONSE;
            case MAGIC_HUB_ADMIN_MOVE_ANSWER: return MAGIC_HUB_ADMIN_MOVE_ANSWER_RESPONSE;
            default:                      return 0;
        }
    }

    /** @brief Everyone online who may see Server Settings › Plexus, and every connection signed in. */
    void sendToSignedIn(ServerContext& ctx, quint32 magic, bool adminsOnly) {
        std::vector<std::pair<uint64_t, std::shared_ptr<model::ClientChannel>>> online;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            std::unordered_set<SocketType> seen;
            for (const auto& c : ctx.state.clients) {
                if (!seen.insert(c.socket).second) continue;
                const auto it = ctx.state.channels.find(c.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable())
                    online.emplace_back(static_cast<uint64_t>(c.user.userId()), it->second);
            }
        }
        QHash<uint64_t, bool> sees;
        for (const auto& [userId, channel] : online) {
            if (userId == 0) continue;
            if (adminsOnly) {
                auto it = sees.find(userId);
                if (it == sees.end()) it = sees.insert(userId, ctx.roles.isOwner(userId) || hasServerPermission(ctx, userId, Administrator));
                if (!*it) continue;
            }
            channel->layer->sendSecure(channel->socket(), magic, 0, QJsonObject{});
        }
    }
}

HubHandler::HubHandler(ServerContext& context) : ctx(context) {}

bool HubHandler::handles(quint32 magic) { return responseOf(magic) != 0; }

quint32 HubHandler::responseFor(quint32 magic) { return responseOf(magic); }

services::PlexusHubs::Reply HubHandler::replyOn(SocketType socket, quint32 magic) {
    std::weak_ptr<model::ClientChannel> weak;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        const auto it = ctx.state.channels.find(socket);
        if (it != ctx.state.channels.end()) weak = it->second;
    }
    // Answered on the connection that asked, if it is still the same one; a closed one is not answered.
    return [weak, magic](quint8 status, const QJsonObject& payload) {
        const auto channel = weak.lock();
        if (channel && channel->usable()) channel->layer->sendSecure(channel->socket(), magic, status, payload);
    };
}

void HubHandler::handle(quint32 magic, const std::string& message, SocketType socket, Client& client, SecureLayer* layer) {
    const quint32 response = responseOf(magic);
    if (!requireLogin(ctx, socket, layer, response)) return;
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!ctx.plexusHubs || !ctx.plexusHubs->ready()) {
        layer->sendSecure(socket, response, 1, { {"error", "SERVER_ERROR"} });
        return;
    }

    const QJsonObject o = parse(message);

    // A hub that left the host the frame names (protocol 68): MOVED, with where it lives now, whatever was asked.
    if (magic != MAGIC_HUB_LIST && o.contains(QLatin1String("hub")) && o.contains(QLatin1String("hostFp")) && magic != MAGIC_HUB_ADMIN_MOVE_ANSWER) {
        const auto hostFp = hostFpIn(o);
        const QString hub = o.value(QLatin1String("hub")).toString();
        if (hostFp && isId(hub))
            if (const auto to = ctx.plexusHubs->movedTo(*hostFp, hub)) {
                QJsonObject naming{ {"hostFp", *hostFp}, {"hub", hub}, {"newHostFp", *to} };
                for (const char* key : { "opId", "channel", "thread", "offset", "fp", "userId", "hash" })
                    if (o.value(QLatin1String(key)).isString() || o.value(QLatin1String(key)).isDouble())
                        naming.insert(QLatin1String(key), o.value(QLatin1String(key)).isString() ? QJsonValue(o.value(QLatin1String(key)).toString().left(64))
                                                                                                 : o.value(QLatin1String(key)));
                return answer(layer, socket, response, naming, QStringLiteral("MOVED"));
            }
    }

    switch (magic) {
        case MAGIC_HUB_LIST:    list(socket, userId, layer); break;
        case MAGIC_HUB_JOIN:    join(o, socket, userId, layer); break;
        case MAGIC_HUB_LEAVE:   leave(o, socket, userId, layer); break;
        case MAGIC_HUB_HISTORY: history(o, socket, userId, layer); break;
        case MAGIC_HUB_MEMBERS: members(o, socket, userId, layer); break;
        case MAGIC_HUB_OP:      op(o, socket, userId, layer); break;
        case MAGIC_HUB_UNSEND:  unsend(o, socket, userId, layer); break;
        case MAGIC_HUB_AVATAR:  avatar(o, socket, userId, layer); break;
        case MAGIC_HUB_PINS:    pins(o, socket, userId, layer); break;
        case MAGIC_HUB_THREADS: threads(o, socket, userId, layer); break;
        case MAGIC_HUB_ROLES:   roles(o, socket, userId, layer); break;
        case MAGIC_HUB_SEARCH:  search(o, socket, userId, layer); break;
        case MAGIC_HUB_CALL_TICKET:
        case MAGIC_HUB_CALL_JOINED:
        case MAGIC_HUB_CALL_LEAVE:
        case MAGIC_HUB_CALL_SET:
        case MAGIC_HUB_CALL_MODERATE:
        case MAGIC_HUB_CALL_LIST:
            call(magic, o, socket, client, layer);
            break;
        default:                admin(magic, o, socket, userId, layer); break;
    }
}

// --- Members ----------------------------------------------------------------------------------------------

void HubHandler::list(SocketType socket, uint64_t userId, SecureLayer* layer) {
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_LIST_RESPONSE, {})) return;
    layer->sendSecure(socket, MAGIC_HUB_LIST_RESPONSE, 0, { {"status", "success"}, {"hubs", ctx.plexusHubs->listFor(userId)} });
}

void HubHandler::join(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} };
    if (!hostFp || !isId(hub)) return answer(layer, socket, MAGIC_HUB_JOIN_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.chatLimiter, QStringLiteral("hub:%1").arg(userId), layer, socket, MAGIC_HUB_JOIN_RESPONSE, naming)) return;

    QString status;
    const QString error = ctx.plexusHubs->join(userId, *hostFp, hub, &status);
    if (error.isEmpty()) naming.insert(QStringLiteral("status"), status);
    answer(layer, socket, MAGIC_HUB_JOIN_RESPONSE, naming, error);
}

void HubHandler::leave(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} };
    if (!hostFp || !isId(hub)) return answer(layer, socket, MAGIC_HUB_LEAVE_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.chatLimiter, QStringLiteral("hub:%1").arg(userId), layer, socket, MAGIC_HUB_LEAVE_RESPONSE, naming)) return;
    answer(layer, socket, MAGIC_HUB_LEAVE_RESPONSE, naming, ctx.plexusHubs->leave(userId, *hostFp, hub));
}

void HubHandler::history(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"channel", channel.left(32)} };
    const auto limit = countIn(o.value(QLatin1String("limit")), kMaxHistoryPage);
    qint64 before = 0;
    bool beforeOk = true;
    if (o.contains(QLatin1String("before")) && !o.value(QLatin1String("before")).isNull()) {
        const auto b = timeIn(o.value(QLatin1String("before")));
        beforeOk = b.has_value();
        before = b.value_or(0);
    }
    // A thread's replies (protocol 65): its root post.
    const QJsonValue threadValue = o.value(QLatin1String("thread"));
    const bool threadGiven = !threadValue.isUndefined() && !threadValue.isNull();
    const QString thread = threadGiven ? threadValue.toString() : QString();
    if (threadGiven) naming.insert(QStringLiteral("thread"), thread.left(32));
    if (!hostFp || !isId(hub) || !isId(channel) || !limit || *limit < 1 || !beforeOk || (threadGiven && !isId(thread)))
        return answer(layer, socket, MAGIC_HUB_HISTORY_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_HISTORY_RESPONSE, naming)) return;
    ctx.plexusHubs->history(userId, *hostFp, hub, channel, before, *limit, replyOn(socket, MAGIC_HUB_HISTORY_RESPONSE), thread);
}

void HubHandler::members(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} };
    const auto offset = o.contains(QLatin1String("offset")) ? countIn(o.value(QLatin1String("offset")), kMaxMembersCeiling) : std::optional<int>(0);
    const auto limit = countIn(o.value(QLatin1String("limit")), kMaxMembersPage);
    if (offset) naming.insert(QStringLiteral("offset"), *offset);
    if (!hostFp || !isId(hub) || !offset || !limit || *limit < 1)
        return answer(layer, socket, MAGIC_HUB_MEMBERS_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_MEMBERS_RESPONSE, naming)) return;
    ctx.plexusHubs->members(userId, *hostFp, hub, *offset, *limit, replyOn(socket, MAGIC_HUB_MEMBERS_RESPONSE),
                            hostFp->isEmpty() && isOperator(userId));
}

void HubHandler::pins(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"channel", channel.left(32)} };
    const auto offset = o.contains(QLatin1String("offset")) ? countIn(o.value(QLatin1String("offset")), kMaxPins) : std::optional<int>(0);
    if (!hostFp || !isId(hub) || !isId(channel) || !offset)
        return answer(layer, socket, MAGIC_HUB_PINS_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_PINS_RESPONSE, naming)) return;
    ctx.plexusHubs->pins(userId, *hostFp, hub, channel, *offset, replyOn(socket, MAGIC_HUB_PINS_RESPONSE));
}

void HubHandler::threads(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"channel", channel.left(32)} };
    const auto limit = o.contains(QLatin1String("limit")) ? countIn(o.value(QLatin1String("limit")), kMaxThreadsPage)
                                                          : std::optional<int>(kMaxThreadsPage);
    qint64 before = 0;
    bool beforeOk = true;
    if (o.contains(QLatin1String("before")) && !o.value(QLatin1String("before")).isNull()) {
        const auto b = timeIn(o.value(QLatin1String("before")));
        beforeOk = b.has_value();
        before = b.value_or(0);
    }
    if (!hostFp || !isId(hub) || !isId(channel) || !limit || *limit < 1 || !beforeOk)
        return answer(layer, socket, MAGIC_HUB_THREADS_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_THREADS_RESPONSE, naming)) return;
    ctx.plexusHubs->threads(userId, *hostFp, hub, channel, before, *limit, replyOn(socket, MAGIC_HUB_THREADS_RESPONSE));
}

void HubHandler::roles(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} };
    // Protocol 69: the bans page from bansOffset (none: the first).
    const auto bansOffset = o.contains(QLatin1String("bansOffset")) ? countIn(o.value(QLatin1String("bansOffset")), kMaxBans) : std::optional<int>(0);
    if (!hostFp || !isId(hub) || !bansOffset) return answer(layer, socket, MAGIC_HUB_ROLES_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_ROLES_RESPONSE, naming)) return;
    ctx.plexusHubs->roles(userId, *hostFp, hub, replyOn(socket, MAGIC_HUB_ROLES_RESPONSE), hostFp->isEmpty() && isOperator(userId), *bansOffset);
}

void HubHandler::search(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)},
                        {"offset", countIn(o.value(QLatin1String("offset")), kMaxSearchReach).value_or(0)} };
    QString why;
    const auto query = SearchQuery::parse(o, &why);
    if (!hostFp || !isId(hub)) return answer(layer, socket, MAGIC_HUB_SEARCH_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!query) return answer(layer, socket, MAGIC_HUB_SEARCH_RESPONSE, naming, why);
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_SEARCH_RESPONSE, naming)) return;
    ctx.plexusHubs->search(userId, *hostFp, hub, *query, replyOn(socket, MAGIC_HUB_SEARCH_RESPONSE));
}

// --- Calls (protocol 67) ------------------------------------------------------------------------------------

void HubHandler::call(quint32 magic, const QJsonObject& o, SocketType socket, Client& client, SecureLayer* layer) {
    const quint32 response = responseOf(magic);
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    const bool needsChannel = magic != MAGIC_HUB_CALL_LIST;

    // Every answer names the hub and the channel as they were sent, when they read.
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} };
    if (needsChannel) naming.insert(QStringLiteral("channel"), channel.left(32));
    if (!ctx.plexusHubCalls) return answer(layer, socket, response, naming, QStringLiteral("NOT_SUPPORTED"));
    if (!hostFp || !isId(hub) || (needsChannel && !isId(channel))) return answer(layer, socket, response, naming, QStringLiteral("INVALID_FORMAT"));

    services::PlexusHubCalls& calls = *ctx.plexusHubCalls;
    const bool linked = client.deviceState == model::DeviceState::Linked && !client.deviceId.isEmpty();
    switch (magic) {
        case MAGIC_HUB_CALL_TICKET: {
            const QJsonValue voice = o.value(QLatin1String("voice"));
            if (!voice.isUndefined() && !voice.isNull() && !voice.isBool()) return answer(layer, socket, response, naming, QStringLiteral("INVALID_FORMAT"));
            // LiveKit knows each device as itself, and a tunnel is its device's alone.
            if (!linked) return answer(layer, socket, response, naming, QStringLiteral("DEVICE_NOT_LINKED"));
            if (!within(ctx.services.chatLimiter, QStringLiteral("hubcall:%1").arg(userId), layer, socket, response, naming)) return;
            calls.ticket(userId, client.deviceId, *hostFp, hub, channel, voice.toBool(true), replyOn(socket, response));
            return;
        }
        case MAGIC_HUB_CALL_JOINED: {
            const QString callId = o.value(QLatin1String("callId")).toString();
            naming.insert(QStringLiteral("callId"), callId.left(32));
            if (!services::plexuscall::isHex32(callId)) return answer(layer, socket, response, naming, QStringLiteral("INVALID_FORMAT"));
            if (!linked) return answer(layer, socket, response, naming, QStringLiteral("DEVICE_NOT_LINKED"));
            if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, response, naming)) return;
            calls.joined(userId, client.deviceId, *hostFp, hub, channel, callId,
                         [reply = replyOn(socket, response), callId](quint8 status, const QJsonObject& payload) {
                             QJsonObject out = payload;
                             out.insert(QStringLiteral("callId"), callId);
                             reply(status, out);
                         });
            return;
        }
        case MAGIC_HUB_CALL_LEAVE:
            if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, response, naming)) return;
            calls.leave(userId, client.deviceId, *hostFp, hub, channel, replyOn(socket, response));
            return;
        case MAGIC_HUB_CALL_SET: {
            QString why;
            const auto request = services::plexushubcall::SetRequest::parse(o, &why);
            if (!request) return answer(layer, socket, response, naming, why);
            if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, response, naming)) return;
            calls.set(userId, *hostFp, hub, channel, *request, replyOn(socket, response));
            return;
        }
        case MAGIC_HUB_CALL_MODERATE: {
            const QJsonObject target = o.value(QLatin1String("target")).toObject();
            const QString fp = target.value(QLatin1String("fp")).toString().toLower();
            const auto member = services::plexusdm::userIdIn(target.value(QLatin1String("userId")));
            const QString action = o.value(QLatin1String("action")).toString();
            naming.insert(QStringLiteral("target"), QJsonObject{ {"fp", fp.left(64)}, {"userId", member ? QString::number(*member) : QString()} });
            naming.insert(QStringLiteral("action"), action.left(16));
            if (!isFp(fp) || !member || !services::plexushubcall::validAction(action))
                return answer(layer, socket, response, naming, QStringLiteral("INVALID_FORMAT"));
            if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, response, naming)) return;
            calls.moderate(userId, *hostFp, hub, channel, fp, *member, action, replyOn(socket, response));
            return;
        }
        case MAGIC_HUB_CALL_LIST:
            if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, response, naming)) return;
            calls.list(userId, *hostFp, hub, replyOn(socket, response));
            return;
        default:
            return;
    }
}

bool HubHandler::isOperator(uint64_t userId) { return ctx.roles.isOwner(userId) || hasServerPermission(ctx, userId, Administrator); }

void HubHandler::op(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"opId", o.value(QLatin1String("opId")).toString().left(32)} };

    QString why;
    const auto act = Act::parse(o, &why);
    if (!hostFp || !isId(hub)) return answer(layer, socket, MAGIC_HUB_OP_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!act) return answer(layer, socket, MAGIC_HUB_OP_RESPONSE, naming, why);
    if (!within(ctx.services.chatLimiter, QStringLiteral("hub:%1").arg(userId), layer, socket, MAGIC_HUB_OP_RESPONSE, naming)) return;

    // The owner moves a hub hosted here (protocol 68): the target is asked first, the answer comes when it has said.
    if (act->op == QLatin1String("move") && hostFp->isEmpty()) {
        const auto reply = replyOn(socket, MAGIC_HUB_OP_RESPONSE);
        ctx.plexusHubs->ownerMove(userId, hub, *act, [reply, naming](const QString& error, const QStringList& unlinked) {
            QJsonObject out = naming;
            if (!error.isEmpty()) {
                out.insert(QStringLiteral("error"), error);
                reply(1, out);
                return;
            }
            out.insert(QStringLiteral("status"), QStringLiteral("stored"));
            out.insert(QStringLiteral("unlinked"), QJsonArray::fromStringList(unlinked));
            reply(0, out);
        });
        return;
    }

    const auto outcome = ctx.plexusHubs->op(userId, *hostFp, hub, *act);
    if (outcome.error.isEmpty()) {
        naming.insert(QStringLiteral("status"), outcome.status);
        if (outcome.seq > 0) naming.insert(QStringLiteral("seq"), static_cast<double>(outcome.seq));
    }
    answer(layer, socket, MAGIC_HUB_OP_RESPONSE, naming, outcome.error);
}

void HubHandler::unsend(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString opId = o.value(QLatin1String("opId")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"opId", opId.left(32)} };
    if (!hostFp || !isId(hub) || !isId(opId)) return answer(layer, socket, MAGIC_HUB_UNSEND_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.chatLimiter, QStringLiteral("hub:%1").arg(userId), layer, socket, MAGIC_HUB_UNSEND_RESPONSE, naming)) return;
    answer(layer, socket, MAGIC_HUB_UNSEND_RESPONSE, naming, ctx.plexusHubs->unsend(userId, *hostFp, hub, opId));
}

void HubHandler::avatar(const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString fp = o.value(QLatin1String("fp")).toString().toLower();
    const auto memberId = services::plexusdm::userIdIn(o.value(QLatin1String("userId")));
    const QString hash = o.value(QLatin1String("hash")).toString();
    QJsonObject naming{ {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"fp", fp.left(64)},
                        {"userId", o.value(QLatin1String("userId")).toString().left(20)}, {"hash", hash.left(128)} };
    if (!hostFp || !isId(hub) || !isFp(fp) || !memberId || hash.isEmpty() || hash.size() > 128)
        return answer(layer, socket, MAGIC_HUB_AVATAR_RESPONSE, naming, QStringLiteral("INVALID_FORMAT"));
    if (!within(ctx.services.queryLimiter, QStringLiteral("hubq:%1").arg(userId), layer, socket, MAGIC_HUB_AVATAR_RESPONSE, naming)) return;
    ctx.plexusHubs->avatar(userId, *hostFp, hub, fp, *memberId, hash, replyOn(socket, MAGIC_HUB_AVATAR_RESPONSE));
}

// --- The operator -------------------------------------------------------------------------------------------

void HubHandler::admin(quint32 magic, const QJsonObject& o, SocketType socket, uint64_t userId, SecureLayer* layer) {
    const quint32 response = responseOf(magic);
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();

    // What the answer names, so the page knows which of its buttons to give back.
    QJsonObject naming;
    switch (magic) {
        case MAGIC_HUB_INVITE:        naming = { {"hub", hub.left(32)}, {"alias", o.value(QLatin1String("alias")).toString().left(64)} }; break;
        case MAGIC_HUB_ANSWER:        naming = { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)},
                                                 {"accept", o.value(QLatin1String("accept")).toBool()} }; break;
        case MAGIC_HUB_WITHDRAW:      naming = { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} }; break;
        case MAGIC_HUB_REMOVE_SERVER: naming = { {"hub", hub.left(32)}, {"fp", o.value(QLatin1String("fp")).toString().left(64)} }; break;
        case MAGIC_HUB_CLOSE:         naming = { {"hub", hub.left(32)} }; break;
        case MAGIC_HUB_MAY_JOIN:      naming = { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)},
                                                 {"on", o.value(QLatin1String("on")).toBool()} }; break;
        case MAGIC_HUB_CHANNEL:       naming = { {"hub", hub.left(32)} }; break;
        case MAGIC_HUB_ADMIN_ROLE:    naming = { {"hub", hub.left(32)}, {"fp", o.value(QLatin1String("fp")).toString().left(64)},
                                                 {"userId", o.value(QLatin1String("userId")).toString().left(20)},
                                                 {"op", o.value(QLatin1String("op")).toString().left(16)} }; break;
        case MAGIC_HUB_ADMIN_MOVE:    naming = { {"hub", hub.left(32)} };
                                      if (o.value(QLatin1String("target")).isString())
                                          naming.insert(QStringLiteral("target"), o.value(QLatin1String("target")).toString().toLower().left(64));
                                      break;
        case MAGIC_HUB_ADMIN_MOVE_ANSWER: naming = { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)},
                                                     {"accept", o.value(QLatin1String("accept")).toBool()} }; break;
        default:                      break;
    }

    // The Administrator's or the owner's alone, within the query budget.
    if (!isOperator(userId)) return answer(layer, socket, response, naming, QStringLiteral("NOT_ALLOWED"));
    if (!within(ctx.services.queryLimiter, QString::number(userId), layer, socket, response, naming)) return;

    services::PlexusHubs& hubs = *ctx.plexusHubs;
    QString error;
    switch (magic) {
        case MAGIC_HUB_ADMIN_FETCH: {
            QJsonObject page = hubs.adminPage();
            page.insert(QStringLiteral("status"), QStringLiteral("success"));
            layer->sendSecure(socket, response, 0, page);
            return;
        }
        case MAGIC_HUB_NEW: {
            const QJsonValue name = o.value(QLatin1String("name"));
            const QJsonValue description = o.value(QLatin1String("description"));
            if (!name.isString() || (!description.isUndefined() && !description.isString()))
                return answer(layer, socket, response, {}, QStringLiteral("INVALID_FORMAT"));
            QString id;
            error = hubs.create(userId, userId, name.toString(), description.toString(), &id);
            if (error.isEmpty()) naming.insert(QStringLiteral("hub"), id);
            break;
        }
        case MAGIC_HUB_INVITE: {
            const QJsonValue alias = o.value(QLatin1String("alias"));
            if (!isId(hub) || !alias.isString() || alias.toString().size() > 64) error = QStringLiteral("INVALID_FORMAT");
            else error = hubs.invite(userId, hub, alias.toString());
            break;
        }
        case MAGIC_HUB_ANSWER:
            if (!hostFp || hostFp->isEmpty() || !isId(hub) || !o.value(QLatin1String("accept")).isBool()) error = QStringLiteral("INVALID_FORMAT");
            else error = hubs.answer(userId, *hostFp, hub, o.value(QLatin1String("accept")).toBool());
            break;
        case MAGIC_HUB_WITHDRAW:
            if (!hostFp || hostFp->isEmpty() || !isId(hub)) error = QStringLiteral("INVALID_FORMAT");
            else error = hubs.withdraw(userId, *hostFp, hub);
            break;
        case MAGIC_HUB_REMOVE_SERVER: {
            const QString fp = o.value(QLatin1String("fp")).toString().toLower();
            if (!isId(hub) || !isFp(fp)) error = QStringLiteral("INVALID_FORMAT");
            else error = hubs.removeServer(userId, hub, fp);
            break;
        }
        case MAGIC_HUB_CLOSE:
            error = isId(hub) ? hubs.close(userId, hub) : QStringLiteral("INVALID_FORMAT");
            break;
        case MAGIC_HUB_MAY_JOIN:
            if (!hostFp || !isId(hub) || !o.value(QLatin1String("on")).isBool()) error = QStringLiteral("INVALID_FORMAT");
            else error = hubs.setMayJoin(userId, *hostFp, hub, o.value(QLatin1String("on")).toBool());
            break;
        case MAGIC_HUB_CHANNEL: {
            const QString op = o.value(QLatin1String("op")).toString();
            const QString channel = o.value(QLatin1String("channel")).toString();
            const QJsonValue name = o.value(QLatin1String("name"));
            const QJsonValue type = o.value(QLatin1String("type"));
            const QJsonValue position = o.value(QLatin1String("position"));
            const bool positionOk = position.isUndefined() || position.isNull() || countIn(position, 10000).has_value();
            const bool settings = op == QLatin1String("settings");
            const bool needsChannel = op == QLatin1String("rename") || op == QLatin1String("remove") || op == QLatin1String("move") || settings;
            // A streaming channel's streams at once (protocol 67): 1 to 16, the operator's setting alone.
            const auto maxStreams = countIn(o.value(QLatin1String("maxStreams")), kMaxStreamsCeiling);
            if (!isId(hub) || (needsChannel && !isId(channel)) || (!name.isUndefined() && !name.isString())
                || (!type.isUndefined() && !type.isString()) || !positionOk || (settings && (!maxStreams || *maxStreams < 1))) {
                error = QStringLiteral("INVALID_FORMAT");
                break;
            }
            QString touched;
            error = hubs.channelOp(userId, hub, op, channel, name.toString(), type.toString(),
                                   position.isDouble() ? position.toInt(-1) : -1, &touched, maxStreams.value_or(0));
            if (error.isEmpty()) naming.insert(QStringLiteral("channel"), touched);
            break;
        }
        case MAGIC_HUB_ADMIN_ROLE: {
            // role | kick | ban | unban of a member of a hub hosted here, the operator's final say (E2).
            const QString fp = o.value(QLatin1String("fp")).toString().toLower();
            const auto member = services::plexusdm::userIdIn(o.value(QLatin1String("userId")));
            const QString op = o.value(QLatin1String("op")).toString();
            const QJsonValue role = o.value(QLatin1String("role"));
            const QJsonValue removePosts = o.value(QLatin1String("removePosts"));
            const bool roleOk = op != QLatin1String("role") || (role.isString() && validRole(role.toString()));
            const bool removeOk = removePosts.isUndefined() || removePosts.isNull() || removePosts.isBool();
            if (!isId(hub) || !isFp(fp) || !member || !roleOk || !removeOk) {
                error = QStringLiteral("INVALID_FORMAT");
                break;
            }
            error = hubs.adminRole(userId, hub, fp, *member, op, role.toString(), removePosts.toBool(false));
            break;
        }
        case MAGIC_HUB_ADMIN_MOVE: {
            // Move a hub hosted here to a linked server (protocol 68), or call the move off; the target is asked first.
            const QJsonValue cancel = o.value(QLatin1String("cancel"));
            if (!isId(hub) || (!cancel.isUndefined() && !cancel.isBool())) {
                error = QStringLiteral("INVALID_FORMAT");
                break;
            }
            if (cancel.toBool(false)) {
                error = hubs.adminMoveCancel(userId, hub);
                break;
            }
            const QString target = o.value(QLatin1String("target")).toString().toLower();
            if (!isFp(target)) {
                error = QStringLiteral("INVALID_FORMAT");
                break;
            }
            const auto reply = replyOn(socket, response);
            hubs.adminMove(userId, hub, target, [reply, naming](const QString& failure, const QStringList& unlinked) {
                QJsonObject out = naming;
                if (!failure.isEmpty()) {
                    out.insert(QStringLiteral("error"), failure);
                    reply(1, out);
                    return;
                }
                out.insert(QStringLiteral("status"), QStringLiteral("success"));
                out.insert(QStringLiteral("unlinked"), QJsonArray::fromStringList(unlinked));
                reply(0, out);
            });
            return;
        }
        case MAGIC_HUB_ADMIN_MOVE_ANSWER:
            if (!hostFp || hostFp->isEmpty() || !isId(hub) || !o.value(QLatin1String("accept")).isBool()) error = QStringLiteral("INVALID_FORMAT");
            else error = hubs.answerMove(userId, *hostFp, hub, o.value(QLatin1String("accept")).toBool());
            break;
        default:
            return;
    }
    answer(layer, socket, response, naming, error);
}

void HubHandler::handleTestTtl(const std::string& message, SocketType socket, Client& client, SecureLayer* layer) {
    if (!requireLogin(ctx, socket, layer, kPlexusTestHubTtlResponse)) return;
    const uint64_t actor = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actor) && !hasServerPermission(ctx, actor, Administrator)) {
        layer->sendSecure(socket, kPlexusTestHubTtlResponse, 1, { {"error", "NO_PERMISSION"} });
        return;
    }
    const QJsonValue ttl = parse(message).value(QLatin1String("ttlSeconds"));
    const int seconds = ttl.isDouble() ? ttl.toInt(-1) : -1;
    if (seconds < 0 || seconds > 86400 || !ctx.plexusHubs) {
        layer->sendSecure(socket, kPlexusTestHubTtlResponse, 1, { {"error", "INVALID_FORMAT"} });
        return;
    }
    ctx.plexusHubs->setTestTtl(static_cast<qint64>(seconds) * 1000);
    layer->sendSecure(socket, kPlexusTestHubTtlResponse, 0, { {"status", "success"}, {"ttlSeconds", seconds} });
}

void HubHandler::handleTestMove(const std::string& message, SocketType socket, Client& client, SecureLayer* layer) {
    if (!requireLogin(ctx, socket, layer, kPlexusTestHubMoveResponse)) return;
    const uint64_t actor = static_cast<uint64_t>(client.user.userId());
    if (!ctx.roles.isOwner(actor) && !hasServerPermission(ctx, actor, Administrator)) {
        layer->sendSecure(socket, kPlexusTestHubMoveResponse, 1, { {"error", "NO_PERMISSION"} });
        return;
    }
    const QJsonObject o = parse(message);
    const QJsonValue stall = o.value(QLatin1String("stallSeconds"));
    const QJsonValue hold = o.value(QLatin1String("holdPull"));
    const int seconds = stall.isDouble() ? stall.toInt(-1) : -1;
    if (seconds < 0 || seconds > 3600 || !hold.isBool() || !ctx.plexusHubs) {
        layer->sendSecure(socket, kPlexusTestHubMoveResponse, 1, { {"error", "INVALID_FORMAT"} });
        return;
    }
    ctx.plexusHubs->setTestMove(static_cast<qint64>(seconds) * 1000, hold.toBool());
    layer->sendSecure(socket, kPlexusTestHubMoveResponse, 0, { {"status", "success"}, {"stallSeconds", seconds}, {"holdPull", hold.toBool()} });
}

// --- Wiring ---------------------------------------------------------------------------------------------------

services::PlexusHubs::Host plexusHubsHost(ServerContext& ctx) {
    services::PlexusHubs::Host host;
    host.toAccounts = [&ctx](const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload) {
        return deliverToAccounts(ctx, userIds, magic, payload);
    };
    host.hubsChanged = [&ctx] { sendToSignedIn(ctx, MAGIC_HUB_CHANGED, false); };
    host.adminChanged = [&ctx] { sendToSignedIn(ctx, MAGIC_HUB_ADMIN_CHANGED, true); };
    host.audit = [&ctx](uint64_t actor, const QString& action, const QJsonObject& details) {
        recordAudit(ctx, actor, action, model::AuditTarget::None, 0, details);
    };
    // The operator's blocks of people on other servers: a ban in every hub hosted here, hidden from this server's members.
    host.operatorBlocked = [&ctx](const QByteArray& fingerprint, uint64_t userId) {
        return ctx.plexusDm && ctx.plexusDm->operatorBlocked(fingerprint, userId);
    };
    return host;
}

}
