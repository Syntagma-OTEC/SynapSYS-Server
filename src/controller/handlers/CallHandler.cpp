#include "CallHandler.h"

#include "HandlerSupport.h"
#include "../CallService.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;
using services::CallRegistry;
using services::LiveKit;

namespace {
    /** @return A positive id given as text, or 0. */
    uint64_t idFrom(const QJsonValue& v) {
        bool ok = false;
        const qint64 id = v.toString().toLongLong(&ok);
        return ok && id > 0 ? static_cast<uint64_t>(id) : 0;
    }

    /** @return Whether @p channel holds calls: a voice or streaming channel, not a thread. */
    bool isCallChannel(ServerContext& ctx, uint64_t channel) {
        return channel != 0 && ctx.messageController.channelExists(channel) && ctx.messageController.parentOf(channel) == 0
            && holdsCalls(ctx.messageController.channelType(channel));
    }

    /** @return Whether calls are on: LiveKit configured. */
    bool callsOn(ServerContext& ctx) {
        return ctx.calls && ctx.calls->liveKit().enabled();
    }
}

CallHandler::CallHandler(ServerContext& context) : ctx(context) {}

void CallHandler::handleTicket(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_TICKET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_TICKET_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_TICKET_RESPONSE)) return;

    // One answer for a channel that is not there and one this account may not see.
    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }
    const QString timedOut = timeoutRefusal(ctx, userId);
    if (!timedOut.isEmpty()) {
        fail(timedOut);
        return;
    }
    if (!hasPermission(perms, Connect)) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }

    // Someone already in it may always come back; a newcomer needs a free place.
    CallService& calls = *ctx.calls;
    if (calls.registry().callOf(userId) != channel && calls.registry().size(channel) >= CallRegistry::kMaxMembers) {
        fail(QStringLiteral("CALL_FULL"));
        return;
    }

    CallRegistry::Grant grant;
    grant.sources = calls.grantsFor(userId, channel, perms, grant.canSubscribe);
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const QString token = calls.liveKit().joinToken(LiveKit::roomFor(channel), LiveKit::identityFor(userId),
                                                    grant.sources, grant.canSubscribe, now);
    calls.registry().issueTicket(userId, channel, grant, now * 1000);

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_TICKET_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"url", calls.liveKit().clientUrl()},
        {"token", token}, {"expiresAt", (now + LiveKit::kTicketSeconds) * 1000}
    });
}

void CallHandler::handleJoined(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_JOINED_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_JOINED_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    // How they join, muted or not, may come along; if it does, it is two booleans.
    const bool badSelf = (obj.contains("muted") && !obj["muted"].isBool()) || (obj.contains("deafened") && !obj["deafened"].isBool());
    if (channel == 0 || badSelf) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_JOINED_RESPONSE)) return;

    CallService& calls = *ctx.calls;
    const std::optional<CallRegistry::Grant> grant =
        calls.registry().takeTicket(userId, channel, QDateTime::currentMSecsSinceEpoch());
    if (!grant) {
        fail(QStringLiteral("NO_TICKET"));
        return;
    }

    // Still theirs to join: the ticket may be older than a change of roles.
    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }
    if (!hasPermission(perms, Connect)) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }

    // The key goes only to someone LiveKit has seen come in with the ticket.
    const QString room = LiveKit::roomFor(channel);
    const QString identity = LiveKit::identityFor(userId);
    switch (calls.liveKit().presence(room, identity)) {
        case LiveKit::Presence::Present:     break;
        case LiveKit::Presence::Absent:      fail(QStringLiteral("NOT_IN_CALL")); return;
        case LiveKit::Presence::Unreachable: fail(QStringLiteral("VOICE_UNAVAILABLE")); return;
    }

    CallRegistry::Member member;
    member.userId = userId;
    member.socket = clientSocket;
    member.muted = obj["muted"].toBool(false);
    member.deafened = obj["deafened"].toBool(false);
    member.sources = grant->sources;
    member.canSubscribe = grant->canSubscribe;

    CallRegistry::Key key;
    CallRegistry::Departure left;
    if (!calls.registry().join(channel, member, key, left)) {
        calls.liveKit().remove(room, identity);
        fail(QStringLiteral("CALL_FULL"));
        return;
    }

    // One call at a time: the one they were in goes on without them.
    if (left.channelId != 0) {
        calls.liveKit().remove(LiveKit::roomFor(left.channelId), identity);
        calls.afterDeparture(left);
    }

    // What changed between ticket and join reaches LiveKit now.
    calls.refreshGrants(userId);

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_JOINED_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"key", QString::fromLatin1(key.bytes.toBase64())}, {"keyIndex", key.index},
        {"members", calls.membersJson(channel)}
    });
    calls.announce(channel);
}

void CallHandler::handleLeave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    Q_UNUSED(message);
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_LEAVE_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_LEAVE_RESPONSE)) return;

    // Leaving a call they are not in is already done.
    if (ctx.calls) ctx.calls->takeOut(userId, -1, QString());
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_LEAVE_RESPONSE, 0, {{"status", "success"}});
}

void CallHandler::handleSelf(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_SELF_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_SELF_RESPONSE, 1, {{"error", error}});
    };
    if (!obj["muted"].isBool() || !obj["deafened"].isBool()) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_SELF_RESPONSE)) return;

    const uint64_t channel = ctx.calls ? ctx.calls->registry().setSelf(userId, obj["muted"].toBool(), obj["deafened"].toBool()) : 0;
    if (channel == 0) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_SELF_RESPONSE, 0, {{"status", "success"}});
    ctx.calls->announce(channel);
}

void CallHandler::handleModerate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_MODERATE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const uint64_t target = idFrom(obj["userId"]);
    const QString action = obj["action"].toString();
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_MODERATE_RESPONSE, 1, {
            {"channelId", QString::number(channel)}, {"userId", QString::number(target)},
            {"action", action.left(16)}, {"error", error}
        });
    };

    // What each action needs, and what it is recorded as.
    struct Kind { const char* name; Permission needs; const QString* audited; };
    static const Kind kinds[] = {
        { "mute",       MuteMembers,   &audit::MemberCallMute },
        { "unmute",     MuteMembers,   &audit::MemberCallUnmute },
        { "deafen",     DeafenMembers, &audit::MemberCallDeafen },
        { "undeafen",   DeafenMembers, &audit::MemberCallUndeafen },
        { "disconnect", MoveMembers,   &audit::MemberCallDisconnect },
    };
    const Kind* kind = nullptr;
    for (const Kind& k : kinds)
        if (action == QLatin1String(k.name)) kind = &k;
    if (channel == 0 || target == 0 || !kind) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CALL_MODERATE_RESPONSE)) return;
    if (target == actorId) {
        fail(QStringLiteral("CANNOT_TARGET_SELF"));
        return;
    }

    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }
    if (!hasPermission(perms, kind->needs)) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }
    if (!mayModerateAuthor(ctx, actorId, target)) {
        fail(QStringLiteral("INSUFFICIENT_RANK"));
        return;
    }

    // Muting, deafening and disconnecting reach someone in this call; lifting
    // a mute or a deafen reaches them wherever they are, as it was set for all.
    CallService& calls = *ctx.calls;
    const bool lifting = action == QLatin1String("unmute") || action == QLatin1String("undeafen");
    if (!lifting && calls.registry().callOf(target) != channel) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }

    bool changed = true;
    if (action == QLatin1String("disconnect")) {
        calls.takeOut(target, -1, QStringLiteral("disconnected"));
    } else {
        CallRegistry::Moderation mod = calls.registry().moderation(target);
        const CallRegistry::Moderation before = mod;
        if (action == QLatin1String("mute") || action == QLatin1String("unmute")) mod.muted = !lifting;
        else mod.deafened = !lifting;

        changed = mod.muted != before.muted || mod.deafened != before.deafened;
        if (changed) {
            const QString error = calls.setModeration(target, mod, actorId);
            if (!error.isEmpty()) {
                fail(error);
                return;
            }

            calls.refreshGrants(target);
            const uint64_t where = calls.registry().callOf(target);
            if (where != 0) calls.announce(where);
        }
    }

    // Asking for what already holds changes nothing, and records nothing. The
    // channel goes in as a deleted message's does, hidden from who cannot see it.
    if (changed) {
        recordAudit(ctx, actorId, *kind->audited, AuditTarget::User, target,
                    { {"inChannel", QJsonObject{ {"id", QString::number(channel)},
                                                 {"name", ctx.messageController.itemName(channel, false)} }} });
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_MODERATE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"userId", QString::number(target)}, {"action", action}
    });
}

void CallHandler::handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    Q_UNUSED(message);
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_LIST_RESPONSE)) return;

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_LIST_RESPONSE)) return;

    // Only the calls of channels they see; with calls off, there are none.
    QJsonArray out;
    if (ctx.calls) {
        for (const auto& [channel, members] : ctx.calls->registry().calls()) {
            if (members.empty() || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) continue;
            out.append(QJsonObject{ {"channelId", QString::number(channel)}, {"members", ctx.calls->membersJson(channel)} });
        }
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_LIST_RESPONSE, 0, {{"status", "success"}, {"calls", out}});
}

}
