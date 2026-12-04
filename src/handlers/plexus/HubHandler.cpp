#include "src/handlers/plexus/HubHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/calls/PlexusHubCalls.h"
#include "src/rules/plexus/PlexusHubRules.h"
#include "src/rules/BoundedJson.h"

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
    /** @brief A hub's host as a frame names it: empty for this server, else 64 hex digits (any case, read as lower). */
    std::optional<QString> hostFpIn(const QJsonObject& o) {
        const QJsonValue v = o.value(QLatin1String("hostFp"));
        if (v.isUndefined() || v.isNull()) return QString();
        if (!v.isString()) return std::nullopt;
        const QString fp = v.toString().toLower();
        if (fp.isEmpty()) return QString();
        return isFp(fp) ? std::optional<QString>(fp) : std::nullopt;
    }

    /** @brief Every answer names the request by @p naming, as it was sent: echoed on its refusals. @return @p naming. */
    QJsonObject echoAll(ClientRequest& r, const QJsonObject& naming) {
        for (auto it = naming.constBegin(); it != naming.constEnd(); ++it) r.echo(it.key().toLatin1().constData(), it.value());
        return naming;
    }

    /** @brief A refusal or an answer, the request's naming fields kept. */
    void answer(ClientRequest& r, QJsonObject naming, const QString& error) {
        if (!error.isEmpty()) return r.fail(error);
        if (!naming.contains(QLatin1String("status"))) naming.insert(QStringLiteral("status"), QStringLiteral("success"));
        r.ok(naming);
    }

    /** @brief Spends one of @p limiter's budget for @p key; false (and RATE_LIMITED answered) when it is spent. */
    bool within(ClientRequest& r, RateLimiter& limiter, const QString& key) {
        if (limiter.take(key)) return true;
        r.fail(ErrorCode::RateLimited, { {"retryAfterSeconds", std::max(1, limiter.secondsUntilUnlocked(key))} });
        return false;
    }

    /** @brief Everyone online who may see Server Settings › Plexus, and every connection signed in. */
    void sendToSignedIn(ServerContext& ctx, quint32 magic, bool adminsOnly) {
        QHash<uint64_t, bool> sees;
        for (const auto& [channel, userId] : ctx.state.signedInSessions(model::everyone())) {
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

void HubHandler::handle(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!ctx.plexusHubs || !ctx.plexusHubs->ready()) return r.fail(ErrorCode::ServerError);

    const QJsonObject& o = r.body;

    // A hub that left the host the frame names (protocol 68): MOVED, with where it lives now, whatever was asked.
    if (r.magic != MAGIC_HUB_LIST && o.contains(QLatin1String("hub")) && o.contains(QLatin1String("hostFp")) && r.magic != MAGIC_HUB_ADMIN_MOVE_ANSWER) {
        const auto hostFp = hostFpIn(o);
        const QString hub = o.value(QLatin1String("hub")).toString();
        if (hostFp && isId(hub))
            if (const auto to = ctx.plexusHubs->movedTo(*hostFp, hub)) {
                echoAll(r, { {"hostFp", *hostFp}, {"hub", hub}, {"newHostFp", *to} });
                for (const char* key : { "opId", "channel", "thread", "offset", "fp", "userId", "hash" })
                    if (o.value(QLatin1String(key)).isString() || o.value(QLatin1String(key)).isDouble())
                        r.echo(key, o.value(QLatin1String(key)).isString() ? QJsonValue(o.value(QLatin1String(key)).toString().left(64))
                                                                           : o.value(QLatin1String(key)));
                return r.fail(ErrorCode::Moved);
            }
    }

    switch (r.magic) {
        case MAGIC_HUB_LIST:    list(r); break;
        case MAGIC_HUB_JOIN:    join(r); break;
        case MAGIC_HUB_LEAVE:   leave(r); break;
        case MAGIC_HUB_HISTORY: history(r); break;
        case MAGIC_HUB_MEMBERS: members(r); break;
        case MAGIC_HUB_OP:      op(r); break;
        case MAGIC_HUB_UNSEND:  unsend(r); break;
        case MAGIC_HUB_AVATAR:  avatar(r); break;
        case MAGIC_HUB_PINS:    pins(r); break;
        case MAGIC_HUB_THREADS: threads(r); break;
        case MAGIC_HUB_ROLES:   roles(r); break;
        case MAGIC_HUB_SEARCH:  search(r); break;
        case MAGIC_HUB_CALL_TICKET:
        case MAGIC_HUB_CALL_JOINED:
        case MAGIC_HUB_CALL_LEAVE:
        case MAGIC_HUB_CALL_SET:
        case MAGIC_HUB_CALL_MODERATE:
        case MAGIC_HUB_CALL_LIST:
            call(r);
            break;
        default:                admin(r); break;
    }
}

// --- Members ----------------------------------------------------------------------------------------------

void HubHandler::list(ClientRequest& r) {
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    r.ok({ {"status", "success"}, {"hubs", ctx.plexusHubs->listFor(r.userId)} });
}

void HubHandler::join(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming = echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} });
    if (!hostFp || !isId(hub)) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Chat], QStringLiteral("hub:%1").arg(r.userId))) return;

    QString status;
    const QString error = ctx.plexusHubs->join(r.userId, *hostFp, hub, &status);
    if (error.isEmpty()) naming.insert(QStringLiteral("status"), status);
    answer(r, naming, error);
}

void HubHandler::leave(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QJsonObject naming = echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} });
    if (!hostFp || !isId(hub)) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Chat], QStringLiteral("hub:%1").arg(r.userId))) return;
    answer(r, naming, ctx.plexusHubs->leave(r.userId, *hostFp, hub));
}

void HubHandler::history(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"channel", channel.left(32)} });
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
    if (threadGiven) r.echo("thread", thread.left(32));
    if (!hostFp || !isId(hub) || !isId(channel) || !limit || *limit < 1 || !beforeOk || (threadGiven && !isId(thread)))
        return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->history(r.userId, *hostFp, hub, channel, before, *limit, replyOn(r.socket, r.response), thread);
}

void HubHandler::members(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} });
    const auto offset = o.contains(QLatin1String("offset")) ? countIn(o.value(QLatin1String("offset")), kMaxMembersCeiling) : std::optional<int>(0);
    const auto limit = countIn(o.value(QLatin1String("limit")), kMaxMembersPage);
    if (offset) r.echo("offset", *offset);
    if (!hostFp || !isId(hub) || !offset || !limit || *limit < 1) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->members(r.userId, *hostFp, hub, *offset, *limit, replyOn(r.socket, r.response),
                            hostFp->isEmpty() && isOperator(r.userId));
}

void HubHandler::pins(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"channel", channel.left(32)} });
    const auto offset = o.contains(QLatin1String("offset")) ? countIn(o.value(QLatin1String("offset")), kMaxPins) : std::optional<int>(0);
    if (!hostFp || !isId(hub) || !isId(channel) || !offset) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->pins(r.userId, *hostFp, hub, channel, *offset, replyOn(r.socket, r.response));
}

void HubHandler::threads(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"channel", channel.left(32)} });
    const auto limit = o.contains(QLatin1String("limit")) ? countIn(o.value(QLatin1String("limit")), kMaxThreadsPage)
                                                          : std::optional<int>(kMaxThreadsPage);
    qint64 before = 0;
    bool beforeOk = true;
    if (o.contains(QLatin1String("before")) && !o.value(QLatin1String("before")).isNull()) {
        const auto b = timeIn(o.value(QLatin1String("before")));
        beforeOk = b.has_value();
        before = b.value_or(0);
    }
    if (!hostFp || !isId(hub) || !isId(channel) || !limit || *limit < 1 || !beforeOk) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->threads(r.userId, *hostFp, hub, channel, before, *limit, replyOn(r.socket, r.response));
}

void HubHandler::roles(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} });
    // Protocol 69: the bans page from bansOffset (none: the first).
    const auto bansOffset = o.contains(QLatin1String("bansOffset")) ? countIn(o.value(QLatin1String("bansOffset")), kMaxBans) : std::optional<int>(0);
    if (!hostFp || !isId(hub) || !bansOffset) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->roles(r.userId, *hostFp, hub, replyOn(r.socket, r.response), hostFp->isEmpty() && isOperator(r.userId), *bansOffset);
}

void HubHandler::search(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)},
                 {"offset", countIn(o.value(QLatin1String("offset")), kMaxSearchReach).value_or(0)} });
    QString why;
    const auto query = SearchQuery::parse(o, &why);
    if (!hostFp || !isId(hub)) return r.fail(ErrorCode::InvalidFormat);
    if (!query) return r.fail(why);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->search(r.userId, *hostFp, hub, *query, replyOn(r.socket, r.response));
}

// --- Calls (protocol 67) ------------------------------------------------------------------------------------

void HubHandler::call(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString channel = o.value(QLatin1String("channel")).toString();
    const bool needsChannel = r.magic != MAGIC_HUB_CALL_LIST;

    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)} });
    if (needsChannel) r.echo("channel", channel.left(32));
    if (!ctx.plexusHubCalls) return r.fail(ErrorCode::NotSupported);
    if (!hostFp || !isId(hub) || (needsChannel && !isId(channel))) return r.fail(ErrorCode::InvalidFormat);

    services::PlexusHubCalls& calls = *ctx.plexusHubCalls;
    const bool linked = r.client.deviceState == model::DeviceState::Linked && !r.client.deviceId.isEmpty();
    switch (r.magic) {
        case MAGIC_HUB_CALL_TICKET: {
            const QJsonValue voice = o.value(QLatin1String("voice"));
            if (!voice.isUndefined() && !voice.isNull() && !voice.isBool()) return r.fail(ErrorCode::InvalidFormat);
            // LiveKit knows each device as itself, and a tunnel is its device's alone.
            if (!linked) return r.fail(ErrorCode::DeviceNotLinked);
            if (!within(r, ctx.services.limiters[app::Limit::Chat], QStringLiteral("hubcall:%1").arg(r.userId))) return;
            calls.ticket(r.userId, r.client.deviceId, *hostFp, hub, channel, voice.toBool(true), replyOn(r.socket, r.response));
            return;
        }
        case MAGIC_HUB_CALL_JOINED: {
            const QString callId = o.value(QLatin1String("callId")).toString();
            r.echo("callId", callId.left(32));
            if (!services::plexuscall::isHex32(callId)) return r.fail(ErrorCode::InvalidFormat);
            if (!linked) return r.fail(ErrorCode::DeviceNotLinked);
            if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
            calls.joined(r.userId, r.client.deviceId, *hostFp, hub, channel, callId,
                         [reply = replyOn(r.socket, r.response), callId](quint8 status, const QJsonObject& payload) {
                             QJsonObject out = payload;
                             out.insert(QStringLiteral("callId"), callId);
                             reply(status, out);
                         });
            return;
        }
        case MAGIC_HUB_CALL_LEAVE:
            if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
            calls.leave(r.userId, r.client.deviceId, *hostFp, hub, channel, replyOn(r.socket, r.response));
            return;
        case MAGIC_HUB_CALL_SET: {
            QString why;
            const auto request = services::plexushubcall::SetRequest::parse(o, &why);
            if (!request) return r.fail(why);
            if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
            calls.set(r.userId, *hostFp, hub, channel, *request, replyOn(r.socket, r.response));
            return;
        }
        case MAGIC_HUB_CALL_MODERATE: {
            const QJsonObject target = o.value(QLatin1String("target")).toObject();
            const QString fp = target.value(QLatin1String("fp")).toString().toLower();
            const auto member = synapsys::json::userIdIn(target.value(QLatin1String("userId")));
            const QString action = o.value(QLatin1String("action")).toString();
            r.echo("target", QJsonObject{ {"fp", fp.left(64)}, {"userId", member ? QString::number(*member) : QString()} });
            r.echo("action", action.left(16));
            if (!isFp(fp) || !member || !services::plexushubcall::validAction(action)) return r.fail(ErrorCode::InvalidFormat);
            if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
            calls.moderate(r.userId, *hostFp, hub, channel, fp, *member, action, replyOn(r.socket, r.response));
            return;
        }
        case MAGIC_HUB_CALL_LIST:
            if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
            calls.list(r.userId, *hostFp, hub, replyOn(r.socket, r.response));
            return;
        default:
            return;
    }
}

bool HubHandler::isOperator(uint64_t userId) { return ctx.roles.isOwner(userId) || hasServerPermission(ctx, userId, Administrator); }

void HubHandler::op(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    QJsonObject naming = echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)},
                                      {"opId", o.value(QLatin1String("opId")).toString().left(32)} });

    QString why;
    const auto act = Act::parse(o, &why);
    if (!hostFp || !isId(hub)) return r.fail(ErrorCode::InvalidFormat);
    if (!act) return r.fail(why);
    if (!within(r, ctx.services.limiters[app::Limit::Chat], QStringLiteral("hub:%1").arg(r.userId))) return;

    // The owner moves a hub hosted here (protocol 68): the target is asked first, the answer comes when it has said.
    if (act->op == QLatin1String("move") && hostFp->isEmpty()) {
        const auto reply = replyOn(r.socket, r.response);
        ctx.plexusHubs->ownerMove(r.userId, hub, *act, [reply, naming](const QString& error, const QStringList& unlinked) {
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

    const auto outcome = ctx.plexusHubs->op(r.userId, *hostFp, hub, *act);
    if (outcome.error.isEmpty()) {
        naming.insert(QStringLiteral("status"), outcome.status);
        if (outcome.seq > 0) naming.insert(QStringLiteral("seq"), static_cast<double>(outcome.seq));
    }
    answer(r, naming, outcome.error);
}

void HubHandler::unsend(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString opId = o.value(QLatin1String("opId")).toString();
    const QJsonObject naming = echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"opId", opId.left(32)} });
    if (!hostFp || !isId(hub) || !isId(opId)) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Chat], QStringLiteral("hub:%1").arg(r.userId))) return;
    answer(r, naming, ctx.plexusHubs->unsend(r.userId, *hostFp, hub, opId));
}

void HubHandler::avatar(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();
    const QString fp = o.value(QLatin1String("fp")).toString().toLower();
    const auto memberId = synapsys::json::userIdIn(o.value(QLatin1String("userId")));
    const QString hash = o.value(QLatin1String("hash")).toString();
    echoAll(r, { {"hostFp", hostFp.value_or(QString())}, {"hub", hub.left(32)}, {"fp", fp.left(64)},
                 {"userId", o.value(QLatin1String("userId")).toString().left(20)}, {"hash", hash.left(128)} });
    if (!hostFp || !isId(hub) || !isFp(fp) || !memberId || hash.isEmpty() || hash.size() > 128) return r.fail(ErrorCode::InvalidFormat);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QStringLiteral("hubq:%1").arg(r.userId))) return;
    ctx.plexusHubs->avatar(r.userId, *hostFp, hub, fp, *memberId, hash, replyOn(r.socket, r.response));
}

// --- The operator -------------------------------------------------------------------------------------------

void HubHandler::admin(ClientRequest& r) {
    const QJsonObject& o = r.body;
    const auto hostFp = hostFpIn(o);
    const QString hub = o.value(QLatin1String("hub")).toString();

    // What the answer names, so the page knows which of its buttons to give back.
    QJsonObject naming;
    switch (r.magic) {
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
    echoAll(r, naming);

    // The Administrator's or the owner's alone, within the query budget.
    if (!isOperator(r.userId)) return r.fail(ErrorCode::NotAllowed);
    if (!within(r, ctx.services.limiters[app::Limit::Query], QString::number(r.userId))) return;

    services::PlexusHubs& hubs = *ctx.plexusHubs;
    QString error;
    switch (r.magic) {
        case MAGIC_HUB_ADMIN_FETCH: {
            QJsonObject page = hubs.adminPage();
            page.insert(QStringLiteral("status"), QStringLiteral("success"));
            r.ok(page);
            return;
        }
        case MAGIC_HUB_NEW: {
            const QJsonValue name = o.value(QLatin1String("name"));
            const QJsonValue description = o.value(QLatin1String("description"));
            if (!name.isString() || (!description.isUndefined() && !description.isString())) return r.fail(ErrorCode::InvalidFormat);
            QString id;
            error = hubs.create(r.userId, r.userId, name.toString(), description.toString(), &id);
            if (error.isEmpty()) naming.insert(QStringLiteral("hub"), id);
            break;
        }
        case MAGIC_HUB_INVITE: {
            const QJsonValue alias = o.value(QLatin1String("alias"));
            if (!isId(hub) || !alias.isString() || alias.toString().size() > 64) error = text(ErrorCode::InvalidFormat);
            else error = hubs.invite(r.userId, hub, alias.toString());
            break;
        }
        case MAGIC_HUB_ANSWER:
            if (!hostFp || hostFp->isEmpty() || !isId(hub) || !o.value(QLatin1String("accept")).isBool()) error = text(ErrorCode::InvalidFormat);
            else error = hubs.answer(r.userId, *hostFp, hub, o.value(QLatin1String("accept")).toBool());
            break;
        case MAGIC_HUB_WITHDRAW:
            if (!hostFp || hostFp->isEmpty() || !isId(hub)) error = text(ErrorCode::InvalidFormat);
            else error = hubs.withdraw(r.userId, *hostFp, hub);
            break;
        case MAGIC_HUB_REMOVE_SERVER: {
            const QString fp = o.value(QLatin1String("fp")).toString().toLower();
            if (!isId(hub) || !isFp(fp)) error = text(ErrorCode::InvalidFormat);
            else error = hubs.removeServer(r.userId, hub, fp);
            break;
        }
        case MAGIC_HUB_CLOSE:
            error = isId(hub) ? hubs.close(r.userId, hub) : text(ErrorCode::InvalidFormat);
            break;
        case MAGIC_HUB_MAY_JOIN:
            if (!hostFp || !isId(hub) || !o.value(QLatin1String("on")).isBool()) error = text(ErrorCode::InvalidFormat);
            else error = hubs.setMayJoin(r.userId, *hostFp, hub, o.value(QLatin1String("on")).toBool());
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
                error = text(ErrorCode::InvalidFormat);
                break;
            }
            QString touched;
            error = hubs.channelOp(r.userId, hub, op, channel, name.toString(), type.toString(),
                                   position.isDouble() ? position.toInt(-1) : -1, &touched, maxStreams.value_or(0));
            if (error.isEmpty()) naming.insert(QStringLiteral("channel"), touched);
            break;
        }
        case MAGIC_HUB_ADMIN_ROLE: {
            // role | kick | ban | unban of a member of a hub hosted here, the operator's final say (E2).
            const QString fp = o.value(QLatin1String("fp")).toString().toLower();
            const auto member = synapsys::json::userIdIn(o.value(QLatin1String("userId")));
            const QString op = o.value(QLatin1String("op")).toString();
            const QJsonValue role = o.value(QLatin1String("role"));
            const QJsonValue removePosts = o.value(QLatin1String("removePosts"));
            const bool roleOk = op != QLatin1String("role") || (role.isString() && validRole(role.toString()));
            const bool removeOk = removePosts.isUndefined() || removePosts.isNull() || removePosts.isBool();
            if (!isId(hub) || !isFp(fp) || !member || !roleOk || !removeOk) {
                error = text(ErrorCode::InvalidFormat);
                break;
            }
            error = hubs.adminRole(r.userId, hub, fp, *member, op, role.toString(), removePosts.toBool(false));
            break;
        }
        case MAGIC_HUB_ADMIN_MOVE: {
            // Move a hub hosted here to a linked server (protocol 68), or call the move off; the target is asked first.
            const QJsonValue cancel = o.value(QLatin1String("cancel"));
            if (!isId(hub) || (!cancel.isUndefined() && !cancel.isBool())) {
                error = text(ErrorCode::InvalidFormat);
                break;
            }
            if (cancel.toBool(false)) {
                error = hubs.adminMoveCancel(r.userId, hub);
                break;
            }
            const QString target = o.value(QLatin1String("target")).toString().toLower();
            if (!isFp(target)) {
                error = text(ErrorCode::InvalidFormat);
                break;
            }
            const auto reply = replyOn(r.socket, r.response);
            hubs.adminMove(r.userId, hub, target, [reply, naming](const QString& failure, const QStringList& unlinked) {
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
            if (!hostFp || hostFp->isEmpty() || !isId(hub) || !o.value(QLatin1String("accept")).isBool()) error = text(ErrorCode::InvalidFormat);
            else error = hubs.answerMove(r.userId, *hostFp, hub, o.value(QLatin1String("accept")).toBool());
            break;
        default:
            return;
    }
    answer(r, naming, error);
}

void HubHandler::handleTestTtl(ClientRequest& r) {
    r.answersOn(kPlexusTestHubTtlResponse);
    if (!r.loggedIn()) return;
    if (!isOperator(r.userId)) return r.fail(ErrorCode::NoPermission);
    const QJsonValue ttl = r.body.value(QLatin1String("ttlSeconds"));
    const int seconds = ttl.isDouble() ? ttl.toInt(-1) : -1;
    if (seconds < 0 || seconds > 86400 || !ctx.plexusHubs) return r.fail(ErrorCode::InvalidFormat);
    ctx.plexusHubs->setTestTtl(static_cast<qint64>(seconds) * 1000);
    r.ok({ {"status", "success"}, {"ttlSeconds", seconds} });
}

void HubHandler::handleTestMove(ClientRequest& r) {
    r.answersOn(kPlexusTestHubMoveResponse);
    if (!r.loggedIn()) return;
    if (!isOperator(r.userId)) return r.fail(ErrorCode::NoPermission);
    const QJsonValue stall = r.body.value(QLatin1String("stallSeconds"));
    const QJsonValue hold = r.body.value(QLatin1String("holdPull"));
    const int seconds = stall.isDouble() ? stall.toInt(-1) : -1;
    if (seconds < 0 || seconds > 3600 || !hold.isBool() || !ctx.plexusHubs) return r.fail(ErrorCode::InvalidFormat);
    ctx.plexusHubs->setTestMove(static_cast<qint64>(seconds) * 1000, hold.toBool());
    r.ok({ {"status", "success"}, {"stallSeconds", seconds}, {"holdPull", hold.toBool()} });
}

// --- Wiring ---------------------------------------------------------------------------------------------------

services::PlexusHubs::Host plexusHubsHost(ServerContext& ctx) {
    services::PlexusHubs::Host host;
    host.toAccounts = [&ctx](const QSet<uint64_t>& userIds, quint32 magic, const QJsonObject& payload) {
        return deliverToAccounts(ctx, userIds, magic, payload);
    };
    host.hubsChanged = [&ctx] { sendToSignedIn(ctx, MAGIC_HUB_CHANGED, false); };
    host.adminChanged = [&ctx] { sendToSignedIn(ctx, MAGIC_HUB_ADMIN_CHANGED, true); };
    host.audit = [&ctx](uint64_t actor, model::AuditAction action, const QJsonObject& details) {
        recordAudit(ctx, actor, action, model::AuditTarget::None, 0, details);
    };
    // The operator's blocks of people on other servers: a ban in every hub hosted here, hidden from this server's members.
    host.operatorBlocked = [&ctx](const QByteArray& fingerprint, uint64_t userId) {
        return ctx.plexusDm && ctx.plexusDm->operatorBlocked(fingerprint, userId);
    };
    return host;
}

}
