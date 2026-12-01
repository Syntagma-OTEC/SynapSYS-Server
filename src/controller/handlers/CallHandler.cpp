#include "src/controller/handlers/CallHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/CallService.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/PlexusCalls.h"
#include "src/utils/CoreUtils.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
using services::CallRegistry;
using services::LiveKit;
using services::VoiceRooms;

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

    /** @return Whether @p channel is a voice channel, the kind that has rooms. */
    bool isVoiceChannel(ServerContext& ctx, uint64_t channel) {
        return isCallChannel(ctx, channel) && ctx.messageController.channelType(channel) == ChannelType::Voice;
    }

    /** @return An id given as text, 0 included; nothing for anything else. */
    std::optional<uint64_t> idOrZero(const QJsonValue& v) {
        if (v.toString() == QLatin1String("0")) return 0;
        const uint64_t id = idFrom(v);
        return id == 0 ? std::nullopt : std::optional<uint64_t>(id);
    }

    /** @return A whole number given as one, within [@p low, @p high]; nothing otherwise. */
    std::optional<int> intIn(const QJsonValue& v, int low, int high) {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();

        // The range first: a number past int's is not converted at all.
        if (!(d >= low && d <= high) || d != static_cast<double>(static_cast<int>(d))) return std::nullopt;
        return static_cast<int>(d);
    }

    /** @return Distinct ids from an array of at most @p most texts; nothing when it is not that. */
    std::optional<std::vector<uint64_t>> idList(const QJsonValue& v, int most, bool zeroAllowed) {
        if (!v.isArray() || v.toArray().size() > most) return std::nullopt;
        std::vector<uint64_t> out;
        for (const QJsonValue& item : v.toArray()) {
            const std::optional<uint64_t> id = zeroAllowed ? idOrZero(item) : std::optional<uint64_t>(idFrom(item));
            if (!id || (!zeroAllowed && *id == 0)) return std::nullopt;
            if (std::find(out.begin(), out.end(), *id) == out.end()) out.push_back(*id);
        }
        return out;
    }

    /** @return The audit details naming a room in its channel. */
    QJsonObject roomDetails(ServerContext& ctx, uint64_t channel, const QString& room) {
        return { {"inChannel", QJsonObject{ {"id", QString::number(channel)}, {"name", ctx.messageController.itemName(channel, false)} }},
                 {"room", room} };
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
    if (channel == 0 || (obj.contains("voice") && !obj["voice"].isBool())) {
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

    // In a streaming channel one may only watch; a voice channel's call is for talking.
    CallRegistry::Grant grant;
    grant.voice = ctx.messageController.channelType(channel) != ChannelType::Streaming || obj["voice"].toBool(true);
    grant.sources = calls.grantsFor(userId, channel, perms, grant.canSubscribe, { grant.voice, false, false });
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const QString token = calls.liveKit().joinToken(LiveKit::roomFor(channel), LiveKit::identityFor(userId),
                                                    grant.sources, grant.canSubscribe, now);
    calls.registry().issueTicket(userId, channel, grant, now * 1000);

    QJsonObject answer{
        {"status", "success"}, {"channelId", QString::number(channel)}, {"url", calls.liveKit().clientUrl()},
        {"token", token}, {"expiresAt", (now + LiveKit::kTicketSeconds) * 1000}
    };
    const QStringList pins = calls.liveKit().tlsPins();
    if (!pins.isEmpty()) answer["tlsPins"] = QJsonArray::fromStringList(pins);
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_TICKET_RESPONSE, 0, answer);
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

    // A room to go straight into may come along too: 0 or none is the lobby.
    const std::optional<uint64_t> roomId = obj.contains("roomId") ? idOrZero(obj["roomId"]) : std::optional<uint64_t>(0);
    if (channel == 0 || badSelf || !roomId) {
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
    member.voice = grant->voice;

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
        calls.afterDeparture(left, userId);
    }

    // Straight into the room asked for, as a move of their own would: never seen in the lobby on the way.
    // Refused, they stay in the lobby and are told why.
    QString roomError;
    if (*roomId != 0) {
        const std::optional<VoiceRooms::Room> found = isVoiceChannel(ctx, channel) ? calls.rooms().room(channel, *roomId) : std::nullopt;
        if (!found) {
            roomError = QStringLiteral("ROOM_NOT_FOUND");
        } else if (!calls.mayEnter(userId, *found, perms)) {
            roomError = QStringLiteral("FORBIDDEN");
        } else {
            const bool speaker = found->stage && calls.isSpeakerOf(userId, *found, perms);
            if (calls.registry().move(userId, channel, found->id, speaker ? 0 : found->limit, found->stage) == CallRegistry::Move::Full)
                roomError = QStringLiteral("ROOM_FULL");
        }
    }

    // What changed between ticket and join, and the room they are in, reaches LiveKit now.
    calls.refreshGrants(userId);

    QJsonObject joined{
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"key", QString::fromLatin1(key.bytes.toBase64())}, {"keyIndex", key.index},
        {"members", calls.membersJson(channel)}
    };
    if (!roomError.isEmpty()) joined["roomError"] = roomError;
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_JOINED_RESPONSE, 0, joined);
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
        { "stopstream", MuteMembers,   &audit::MemberCallStopStream },
        { "stage_up",   MuteMembers,   &audit::MemberCallStageUp },
        { "stage_down", MuteMembers,   &audit::MemberCallStageDown },
        { "lower_hand", MuteMembers,   &audit::MemberCallLowerHand },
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
    // A moderator may take the stage themselves; nothing else here is done to oneself.
    const bool stageAction = action.startsWith(QLatin1String("stage_")) || action == QLatin1String("lower_hand");
    if (target == actorId && action != QLatin1String("stage_up")) {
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
    if (target != actorId && !mayModerateAuthor(ctx, actorId, target)) {
        fail(QStringLiteral("INSUFFICIENT_RANK"));
        return;
    }

    if (stageAction) {
        const QString error = moderateStage(channel, target, action);
        if (error == QLatin1String("UNCHANGED")) {
            secureLayer->sendSecure(clientSocket, MAGIC_CALL_MODERATE_RESPONSE, 0, {
                {"status", "success"}, {"channelId", QString::number(channel)}, {"userId", QString::number(target)}, {"action", action}
            });
            return;
        }
        if (!error.isEmpty()) {
            fail(error);
            return;
        }
        recordAudit(ctx, actorId, *kind->audited, AuditTarget::User, target,
                    { {"inChannel", QJsonObject{ {"id", QString::number(channel)},
                                                 {"name", ctx.messageController.itemName(channel, false)} }} });
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_MODERATE_RESPONSE, 0, {
            {"status", "success"}, {"channelId", QString::number(channel)}, {"userId", QString::number(target)}, {"action", action}
        });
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

    // What a higher moderator set stays: lifting needs rank over whoever set it too, unless the owner or an Administrator does.
    if (lifting) {
        const CallRegistry::Moderation held = calls.registry().moderation(target);
        const bool actorFree = ctx.roles.isOwner(actorId) || hasPermission(ctx.roles.serverPermissions(actorId), Administrator);
        if ((held.muted || held.deafened) && !actorFree && !mayModerateAuthor(ctx, actorId, held.setBy)) {
            fail(QStringLiteral("INSUFFICIENT_RANK"));
            return;
        }
    }

    bool changed = true;
    if (action == QLatin1String("disconnect")) {
        calls.takeOut(target, -1, QStringLiteral("disconnected"));
    } else if (action == QLatin1String("stopstream")) {
        const std::optional<CallRegistry::Member> m = calls.registry().member(target);
        changed = m && m->live();
        if (changed) {
            // With the target's own permissions: they still speak, only the picture ends.
            const quint64 targetPerms = channelPermissions(ctx, target, QString::number(channel));
            const QString error = calls.setStream(target, channel, false, false, QString(), targetPerms);
            if (!error.isEmpty()) {
                fail(error);
                return;
            }
        }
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

QString CallHandler::moderateStage(uint64_t channel, uint64_t target, const QString& action) {
    CallService& calls = *ctx.calls;
    const std::optional<CallRegistry::Member> m = calls.registry().member(target);
    if (!m || calls.registry().callOf(target) != channel) return QStringLiteral("NOT_IN_CALL");
    const std::optional<VoiceRooms::Room> room = m->roomId == 0 ? std::nullopt : calls.rooms().room(channel, m->roomId);
    if (!room || !room->stage) return QStringLiteral("NOT_STAGE");

    if (action == QLatin1String("lower_hand")) {
        if (m->handSinceMs == 0) return QStringLiteral("UNCHANGED");
        calls.registry().setHand(target, 0);
    } else if (action == QLatin1String("stage_up")) {
        // Up only with Speak and a free seat; they start muted, which their own app does on seeing it.
        if (m->onStage) return QStringLiteral("UNCHANGED");
        if (!hasPermission(channelPermissions(ctx, target, QString::number(channel)), Speak)) return QStringLiteral("CANNOT_SPEAK");
        if (!calls.registry().trySetStage(target, channel, room->id, room->maxSpeakers, false, false)) return QStringLiteral("STAGE_FULL");
    } else {
        if (!m->onStage) return QStringLiteral("UNCHANGED");
        calls.registry().setStage(target, false, false, true);
    }

    calls.refreshGrants(target);
    calls.announce(channel);
    return {};
}

void CallHandler::handleHand(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_HAND_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const QString action = obj["action"].toString();
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_HAND_RESPONSE, 1, {{"action", action.left(16)}, {"error", error}});
    };
    if (action != QLatin1String("raise") && action != QLatin1String("lower") && action != QLatin1String("leave")) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }

    // A raised hand reaches every moderator's screen: one a few seconds, whatever the button is pressed like.
    static services::RateLimiter hands = services::RateLimiter::refilling(1, 5);
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(action == QLatin1String("raise") ? hands : ctx.services.chatLimiter, QString::number(userId), clientSocket,
                       secureLayer, MAGIC_CALL_HAND_RESPONSE))
        return;

    CallService& calls = *ctx.calls;
    const uint64_t channel = calls.registry().callOf(userId);
    const std::optional<CallRegistry::Member> m = calls.registry().member(userId);
    if (channel == 0 || !m) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }
    const std::optional<VoiceRooms::Room> room = m->roomId == 0 ? std::nullopt : calls.rooms().room(channel, m->roomId);
    if (!room || !room->stage) {
        fail(QStringLiteral("NOT_STAGE"));
        return;
    }

    if (action == QLatin1String("raise")) {
        // From the floor, while the room takes hands; one hand each, its place in line kept.
        if (m->onStage) {
            fail(QStringLiteral("ON_STAGE"));
            return;
        }
        if (!room->hands) {
            fail(QStringLiteral("HANDS_OFF"));
            return;
        }
        if (m->handSinceMs == 0) calls.registry().setHand(userId, QDateTime::currentMSecsSinceEpoch());
    } else if (action == QLatin1String("lower")) {
        calls.registry().setHand(userId, 0);
    } else {
        // Off the stage of their own accord; their role does not take them back up until they come in again.
        if (!m->onStage) {
            fail(QStringLiteral("NOT_ON_STAGE"));
            return;
        }
        calls.registry().setStage(userId, false, false, true);
        calls.refreshGrants(userId);
    }

    calls.announce(channel);
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_HAND_RESPONSE, 0, {{"status", "success"}, {"action", action}});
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

void CallHandler::handleRooms(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_ROOMS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_ROOMS_RESPONSE)) return;

    // Rooms are readable without calls on: they are the channel's, not a call's.
    if (!ctx.calls || !isCallChannel(ctx, channel) || !hasChannelPermission(ctx, userId, QString::number(channel), ViewChannel)) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_ROOMS_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", "CHANNEL_NOT_FOUND"}});
        return;
    }

    QJsonObject body = ctx.calls->roomsJson(channel);
    body["status"] = "success";
    body["channelId"] = QString::number(channel);
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_ROOMS_RESPONSE, 0, body);
}

void CallHandler::handleRoomSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_ROOM_SAVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_ROOM_SAVE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const std::optional<uint64_t> roomId = idOrZero(obj["roomId"]);
    const std::optional<int> limit = intIn(obj["limit"], 0, VoiceRooms::kMaxLimit);
    const std::optional<std::vector<uint64_t>> roles = idList(obj["roles"], VoiceRooms::kMaxRoles, false);
    // A stage's own: its speaker roles, how many on its stage, and whether hands go up. Its limit is its audience's.
    const bool stage = obj["stage"].toBool(false);
    const std::optional<int> stageLimit = intIn(obj["limit"], 1, VoiceRooms::kMaxAudience);
    const std::optional<std::vector<uint64_t>> speakers =
        obj.contains("speakerRoles") ? idList(obj["speakerRoles"], VoiceRooms::kMaxRoles, false) : std::vector<uint64_t>{};
    const std::optional<int> maxSpeakers =
        obj.contains("maxSpeakers") ? intIn(obj["maxSpeakers"], 1, VoiceRooms::kMaxSpeakers) : VoiceRooms::kDefaultSpeakers;
    const bool badStage = (obj.contains("stage") && !obj["stage"].isBool()) || (obj.contains("hands") && !obj["hands"].isBool())
        || !speakers || !maxSpeakers || (stage && !stageLimit);
    if (channel == 0 || !roomId || !obj["name"].isString() || (!stage && !limit) || !roles || badStage
        || !obj["pttOnly"].isBool() || (obj.contains("temporary") && !obj["temporary"].isBool())) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CALL_ROOM_SAVE_RESPONSE)) return;

    const quint64 perms = ctx.calls && isVoiceChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }

    CallService& calls = *ctx.calls;
    const VoiceRooms::Settings settings = calls.rooms().settings(channel);
    const bool isNew = *roomId == 0;
    const bool manages = hasPermission(perms, ManageChannels);

    // A new room is permanent with Manage Channels, else temporary with
    // Create rooms; a room keeps the kind it was made as.
    VoiceRooms::Room room;
    if (isNew) {
        room.temporary = obj["temporary"].toBool(!manages);
        if (room.temporary) {
            if (!callsOn(ctx)) {
                fail(QStringLiteral("VOICE_UNAVAILABLE"));
                return;
            }
            if (!hasPermission(perms, CreateRooms) || !hasPermission(perms, Connect)) {
                fail(QStringLiteral("FORBIDDEN"));
                return;
            }
            if (!settings.temporaryRooms) {
                fail(QStringLiteral("TEMPORARY_ROOMS_OFF"));
                return;
            }
        } else if (!manages) {
            fail(QStringLiteral("FORBIDDEN"));
            return;
        }

        // The room limit and one temporary room each are checked in saveRoom(), with the write.
        room.id = generateSnowflake();
        room.channelId = channel;
        room.createdBy = actorId;
    } else {
        const std::optional<VoiceRooms::Room> found = calls.rooms().room(channel, *roomId);
        if (!found) {
            fail(QStringLiteral("ROOM_NOT_FOUND"));
            return;
        }
        room = *found;
        if (!manages && !(room.temporary && room.createdBy == actorId)) {
            fail(QStringLiteral("FORBIDDEN"));
            return;
        }
    }

    room.name = cleanName(obj["name"].toString());
    const bool flipsStage = !isNew && room.stage != stage;
    room.limit = stage ? *stageLimit : *limit;
    room.pushToTalkOnly = obj["pttOnly"].toBool();
    room.stage = stage;
    room.maxSpeakers = *maxSpeakers;
    room.hands = obj["hands"].toBool(true);
    room.speakerRoles.clear();
    for (uint64_t role : *speakers) {
        const std::optional<model::RoleDef> def = ctx.roles.role(role);
        if (!def || def->divider || def->isEveryone()) {
            fail(QStringLiteral("ROLE_NOT_FOUND"));
            return;
        }
        room.speakerRoles.append(role);
    }
    room.roles.clear();
    room.rolesGone = false;  // Saved by a manager: its roles are what they chose, none included.
    for (uint64_t role : *roles) {
        const std::optional<model::RoleDef> def = ctx.roles.role(role);
        if (!def || def->divider || def->isEveryone()) {
            fail(QStringLiteral("ROLE_NOT_FOUND"));
            return;
        }
        room.roles.append(role);
    }
    if (const QString invalid = VoiceRooms::checkRoom(room); !invalid.isEmpty()) {
        fail(invalid);
        return;
    }

    // Switching a stage on or off changes what everyone in the room may send: not in a loop.
    if (flipsStage && !calls.allowStageFlip(room.id)) {
        fail(QStringLiteral("RATE_LIMITED"));
        return;
    }

    if (const QString error = calls.saveRoom(room, isNew); !error.isEmpty()) {
        fail(error);
        return;
    }

    // The one who made a temporary room goes into it, if they are in the call;
    // whoever the room's roles no longer take goes to the lobby.
    // Its mode may have changed too: everyone still in it is placed on its stage or its floor again.
    if (isNew && room.temporary) calls.registry().move(actorId, channel, room.id, 0);
    // Their grants are worked out on a worker, each one a call to LiveKit that may wait; the room itself is announced now.
    std::vector<uint64_t> inRoom;
    for (const CallRegistry::Member& m : calls.registry().members(channel)) {
        if (m.roomId != room.id) continue;
        if (!calls.mayEnter(m.userId, room, channelPermissions(ctx, m.userId, QString::number(channel))))
            calls.registry().move(m.userId, channel, 0, 0);
        inRoom.push_back(m.userId);
    }
    calls.refreshGrantsLater(std::move(inRoom), channel);
    calls.announceRooms(channel);
    calls.announce(channel);

    if (!room.temporary)
        recordAudit(ctx, actorId, isNew ? audit::ChannelRoomCreate : audit::ChannelRoomUpdate, AuditTarget::Channel, channel,
                    roomDetails(ctx, channel, room.name));

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_ROOM_SAVE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"roomId", QString::number(room.id)}
    });
}

void CallHandler::handleRoomDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_ROOM_DELETE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const uint64_t roomId = idFrom(obj["roomId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_ROOM_DELETE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0 || roomId == 0) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CALL_ROOM_DELETE_RESPONSE)) return;

    const quint64 perms = ctx.calls && isVoiceChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }

    CallService& calls = *ctx.calls;
    const std::optional<VoiceRooms::Room> room = calls.rooms().room(channel, roomId);
    if (!room) {
        fail(QStringLiteral("ROOM_NOT_FOUND"));
        return;
    }
    if (!hasPermission(perms, ManageChannels) && !(room->temporary && room->createdBy == actorId)) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }

    if (const QString error = calls.deleteRoom(channel, roomId); !error.isEmpty()) {
        fail(error);
        return;
    }
    if (!room->temporary) recordAudit(ctx, actorId, audit::ChannelRoomDelete, AuditTarget::Channel, channel, roomDetails(ctx, channel, room->name));

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_ROOM_DELETE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"roomId", QString::number(roomId)}
    });
}

void CallHandler::handleMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_MOVE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    const std::optional<uint64_t> roomId = idOrZero(obj["roomId"]);
    const std::optional<uint64_t> named = obj.contains("userId") ? idOrZero(obj["userId"]) : std::optional<uint64_t>(0);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_MOVE_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };
    if (channel == 0 || !roomId || !named) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CALL_MOVE_RESPONSE)) return;

    const quint64 perms = isVoiceChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }

    CallService& calls = *ctx.calls;
    VoiceRooms::Room room;  // The lobby, unless a room is named.
    room.channelId = channel;
    if (*roomId != 0) {
        const std::optional<VoiceRooms::Room> found = calls.rooms().room(channel, *roomId);
        if (!found) {
            fail(QStringLiteral("ROOM_NOT_FOUND"));
            return;
        }
        room = *found;
    }

    // Anyone moves themselves where they may go and there is room; a
    // moderator moves someone else past the limit, never past the roles.
    const uint64_t target = *named == 0 ? actorId : *named;
    const bool self = target == actorId;
    if (!self) {
        if (!hasPermission(perms, MoveMembers)) {
            fail(QStringLiteral("FORBIDDEN"));
            return;
        }
        if (!mayModerateAuthor(ctx, actorId, target)) {
            fail(QStringLiteral("INSUFFICIENT_RANK"));
            return;
        }
    }
    const quint64 targetPerms = self ? perms : channelPermissions(ctx, target, QString::number(channel));
    if (!calls.mayEnter(target, room, targetPerms)) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }

    // A stage's limit is its audience's: a speaker (the owner, or a speaker role with Speak) is let in past it.
    const bool speaker = room.stage && calls.isSpeakerOf(target, room, targetPerms);
    const int limit = self && !speaker ? room.limit : 0;

    switch (calls.registry().move(target, channel, room.id, limit, room.stage)) {
        case CallRegistry::Move::NotInCall: fail(QStringLiteral("NOT_IN_CALL")); return;
        case CallRegistry::Move::Full:      fail(QStringLiteral("ROOM_FULL")); return;
        case CallRegistry::Move::AlreadyThere: break;
        case CallRegistry::Move::Moved:
            // The room decides their microphone now: a stage's floor has none.
            calls.refreshGrants(target);
            calls.announce(channel);
            if (!self)
                recordAudit(ctx, actorId, audit::MemberCallMove, AuditTarget::User, target,
                            roomDetails(ctx, channel, room.id == 0 ? QStringLiteral("lobby") : room.name));
            break;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_MOVE_RESPONSE, 0, {
        {"status", "success"}, {"channelId", QString::number(channel)}, {"roomId", QString::number(room.id)}, {"userId", QString::number(target)}
    });
}

void CallHandler::handleTalk(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_TALK_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const QString mode = obj["mode"].toString();
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_TALK_RESPONSE, 1, {{"mode", mode.left(16)}, {"error", error}});
    };

    struct Kind { const char* name; CallRegistry::Talk talk; std::optional<Permission> needs; };
    static const Kind kinds[] = {
        { "normal",    CallRegistry::Talk::Normal,    std::nullopt },
        { "priority",  CallRegistry::Talk::Priority,  PrioritySpeaker },
        { "whisper",   CallRegistry::Talk::Whisper,   Whisper },
        { "broadcast", CallRegistry::Talk::Broadcast, Broadcast },
    };
    const Kind* kind = nullptr;
    for (const Kind& k : kinds)
        if (mode == QLatin1String(k.name)) kind = &k;

    const bool whisper = kind && kind->talk == CallRegistry::Talk::Whisper;
    const auto users = whisper ? idList(obj["users"], CallRegistry::kMaxWhisperTargets, false) : std::optional<std::vector<uint64_t>>{};
    const auto rooms = whisper ? idList(obj["rooms"], CallRegistry::kMaxWhisperTargets, true) : std::optional<std::vector<uint64_t>>{};
    if (!kind || (whisper && (!users || !rooms || (users->empty() && rooms->empty())))) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }

    // Keys go up and down often: a budget of their own, not the chat's.
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    CallService& calls = *ctx.calls;
    if (!requestBudget(calls.talkBudget(), QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_TALK_RESPONSE)) return;

    const uint64_t channel = calls.registry().callOf(userId);
    if (channel == 0) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }
    // A stage's audience only listens: no whisper, broadcast or priority from the floor.
    if (kind->talk != CallRegistry::Talk::Normal && calls.inAudience(userId, channel)) {
        fail(QStringLiteral("NOT_ON_STAGE"));
        return;
    }
    if (kind->needs) {
        const quint64 perms = isVoiceChannel(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
        if (!hasPermission(perms, *kind->needs)) {
            fail(QStringLiteral("FORBIDDEN"));
            return;
        }
    }

    // Whispers stay in the call: other people's rooms and accounts elsewhere reach nobody.
    std::vector<uint64_t> toUsers, toRooms;
    if (whisper) {
        for (uint64_t id : *users)
            if (id != userId && calls.registry().callOf(id) == channel) toUsers.push_back(id);
        for (uint64_t id : *rooms)
            if (id == 0 || calls.rooms().room(channel, id)) toRooms.push_back(id);
    }

    // Only a broadcast or a priority speaker shows to the channel; a whisper
    // and its end reach only the routes.
    const std::optional<CallRegistry::Member> before = calls.registry().member(userId);
    calls.registry().setTalk(userId, kind->talk, toUsers, toRooms);
    auto shown = [](CallRegistry::Talk t) { return t == CallRegistry::Talk::Broadcast || t == CallRegistry::Talk::Priority; };
    if (before && (shown(before->talk) || shown(kind->talk)) && before->talk != kind->talk) calls.announce(channel);
    else calls.sendRoutes(channel);

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_TALK_RESPONSE, 0, {{"status", "success"}, {"mode", mode}});
}

void CallHandler::handleVoiceSettings(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_VOICE_SETTINGS_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t channel = idFrom(obj["channelId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_VOICE_SETTINGS_RESPONSE, 1, {{"channelId", QString::number(channel)}, {"error", error}});
    };

    const std::optional<int> bitrate = intIn(obj["bitrate"], 1, 1000);
    const std::optional<int> maxRooms = intIn(obj["maxRooms"], 0, 1000);
    const std::optional<int> defaultLimit = intIn(obj["defaultLimit"], 0, 1000);
    const std::optional<int> videoCap = obj.contains("videoCap") ? intIn(obj["videoCap"], 0, 1000) : std::optional<int>(-1);
    const std::optional<int> maxStreams = obj.contains("maxStreams") ? intIn(obj["maxStreams"], 0, 1000) : std::optional<int>(-1);
    if (channel == 0 || !bitrate || !maxRooms || !defaultLimit || !obj["tempRooms"].isBool() || !videoCap || !maxStreams) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t actorId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(actorId), clientSocket, secureLayer, MAGIC_CALL_VOICE_SETTINGS_RESPONSE)) return;

    const quint64 perms = ctx.calls && isCallChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) {
        fail(QStringLiteral("CHANNEL_NOT_FOUND"));
        return;
    }
    if (!hasPermission(perms, ManageChannels)) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }

    // Left out, the video settings stay as they are (a client from before streaming).
    const VoiceRooms::Settings current = ctx.calls->rooms().settings(channel);
    const VoiceRooms::Settings settings{ *bitrate, obj["tempRooms"].toBool(), *maxRooms, *defaultLimit,
                                         *videoCap < 0 ? current.videoCap : *videoCap,
                                         *maxStreams < 0 ? current.maxStreams : *maxStreams };
    if (!VoiceRooms::validSettings(settings)) {
        fail(QStringLiteral("INVALID_SETTINGS"));
        return;
    }

    // Saving what already holds changes nothing, and records nothing.
    CallService& calls = *ctx.calls;
    if (!(calls.rooms().settings(channel) == settings)) {
        if (const QString error = calls.saveSettings(channel, settings); !error.isEmpty()) {
            fail(error);
            return;
        }
        calls.announceRooms(channel);
        recordAudit(ctx, actorId, audit::ChannelVoiceSettings, AuditTarget::Channel, channel, {
            {"name", ctx.messageController.itemName(channel, false)},
            {"bitrate", settings.bitrateKbps}, {"tempRooms", settings.temporaryRooms},
            {"maxRooms", settings.maxRooms}, {"defaultLimit", settings.defaultLimit},
            {"videoCap", settings.videoCap}, {"maxStreams", settings.maxStreams}
        });
    }

    secureLayer->sendSecure(clientSocket, MAGIC_CALL_VOICE_SETTINGS_RESPONSE, 0, {{"status", "success"}, {"channelId", QString::number(channel)}});
}

void CallHandler::handleVoice(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_VOICE_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_VOICE_RESPONSE, 1, {{"error", error}});
    };
    if (!obj["on"].isBool()) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_VOICE_RESPONSE)) return;

    // Only a streaming channel's call can be watched without talking.
    const uint64_t channel = ctx.calls ? ctx.calls->registry().callOf(userId) : 0;
    if (channel == 0) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }
    if (ctx.messageController.channelType(channel) != ChannelType::Streaming) {
        fail(QStringLiteral("FORBIDDEN"));
        return;
    }

    if (const QString error = ctx.calls->setVoice(userId, channel, obj["on"].toBool()); !error.isEmpty()) {
        fail(error);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_VOICE_RESPONSE, 0, {{"status", "success"}, {"on", obj["on"].toBool()}});
}

void CallHandler::handleStream(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_STREAM_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_STREAM_RESPONSE, 1, {{"error", error}});
    };
    if (!obj["screen"].isBool() || !obj["camera"].isBool() || (obj.contains("title") && !obj["title"].isString())) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const QString title = cleanName(obj["title"].toString());
    if (title.size() > kMaxStreamTitle) {
        fail(QStringLiteral("INVALID_NAME"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_STREAM_RESPONSE)) return;

    const uint64_t channel = ctx.calls ? ctx.calls->registry().callOf(userId) : 0;
    if (channel == 0) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }

    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    const bool screen = obj["screen"].toBool();
    const bool camera = obj["camera"].toBool();
    if (const QString error = ctx.calls->setStream(userId, channel, screen, camera, title, perms); !error.isEmpty()) {
        fail(error);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_STREAM_RESPONSE, 0, {
        {"status", "success"}, {"screen", screen}, {"camera", camera}, {"title", title}
    });
}

void CallHandler::handleWatch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_WATCH_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const std::optional<uint64_t> watched = idOrZero(obj["userId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_WATCH_RESPONSE, 1, {{"error", error}});
    };
    if (!watched) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_WATCH_RESPONSE)) return;
    if (!ctx.calls) {
        fail(QStringLiteral("NOT_IN_CALL"));
        return;
    }

    if (const QString error = ctx.calls->setWatching(userId, *watched); !error.isEmpty()) {
        fail(error);
        return;
    }
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_WATCH_RESPONSE, 0, {{"status", "success"}, {"userId", QString::number(*watched)}});
}

void CallHandler::handleDmTicket(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_DM_TICKET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();

    // A person on a linked server: their own form, never read as a local id.
    if (obj.contains(QLatin1String("toServer"))) {
        handleRemoteDmTicket(obj, clientSocket, client, secureLayer);
        return;
    }

    const uint64_t peer = idFrom(obj["peerId"]);
    auto fail = [&](const QString& error) {
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_DM_TICKET_RESPONSE, 1, {{"peerId", QString::number(peer)}, {"error", error}});
    };
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (peer == 0 || peer == userId) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }
    if (!callsOn(ctx)) {
        fail(QStringLiteral("VOICE_UNAVAILABLE"));
        return;
    }
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_DM_TICKET_RESPONSE)) return;

    // As for the conversation's messages: two people who agreed to talk, neither blocking the other.
    switch (ctx.services.blocks.between(userId, peer)) {
        case services::BlockList::Between::First:  fail(QStringLiteral("BLOCKED_BY_YOU")); return;
        case services::BlockList::Between::Second: fail(QStringLiteral("BLOCKED")); return;
        case services::BlockList::Between::None:   break;
    }
    if (!ctx.userDatabase.dmSessionAccepted(userId, peer)) {
        fail(QStringLiteral("NO_DM_SESSION"));
        return;
    }

    // Joined as the device, not the account: two devices of one account in the call are two participants.
    if (client.deviceState != model::DeviceState::Linked) {
        fail(QStringLiteral("DEVICE_NOT_LINKED"));
        return;
    }

    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const quint8 sources = LiveKit::Microphone | LiveKit::ScreenShare | LiveKit::CameraVideo;
    const QString identity = LiveKit::identityForDevice(userId, client.deviceId);
    const QString token = ctx.calls->liveKit().joinToken(LiveKit::roomForDm(userId, peer), identity, sources, true, now);
    QJsonObject answer{
        {"status", "success"}, {"peerId", QString::number(peer)}, {"url", ctx.calls->liveKit().clientUrl()},
        {"token", token}, {"expiresAt", (now + LiveKit::kTicketSeconds) * 1000}, {"deviceId", client.deviceId},
        {"identity", identity}
    };
    const QStringList pins = ctx.calls->liveKit().tlsPins();
    if (!pins.isEmpty()) answer["tlsPins"] = QJsonArray::fromStringList(pins);
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_DM_TICKET_RESPONSE, 0, answer);
}


void CallHandler::handleRemoteDmTicket(const QJsonObject& obj, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const auto server = services::plexusdm::serverIn(obj.value(QLatin1String("toServer")));
    const auto peer = services::plexusdm::userIdIn(obj.value(QLatin1String("peerId")));
    const auto callId = services::plexuscall::hex32In(obj.value(QLatin1String("callId")));
    const QString host = obj.value(QLatin1String("host")).toString();

    // Every refusal names the conversation and the call, as sent when they read.
    const QJsonValue sentServer = obj.value(QLatin1String("toServer"));
    const QJsonObject naming{ {"toServer", sentServer.isString() ? sentServer.toString().left(64).toLower() : QString()},
                              {"peerId", peer ? QString::number(*peer) : QString()}, {"callId", callId.value_or(QString())} };
    const auto fail = [&](const QString& error) {
        QJsonObject out = naming;
        out.insert(QStringLiteral("error"), error);
        secureLayer->sendSecure(clientSocket, MAGIC_CALL_DM_TICKET_RESPONSE, 1, out);
    };

    // Exactly the four fields, each as it must be.
    bool onlyKnown = true;
    for (const QString& key : obj.keys())
        onlyKnown = onlyKnown && (key == QLatin1String("peerId") || key == QLatin1String("toServer") || key == QLatin1String("callId")
                                  || key == QLatin1String("host"));
    if (!server || !peer || !callId || (host != QLatin1String("here") && host != QLatin1String("there")) || !onlyKnown) {
        fail(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.chatLimiter, QString::number(userId), clientSocket, secureLayer, MAGIC_CALL_DM_TICKET_RESPONSE)) return;

    // Joined as the device, and the answer of a call hosted there comes later to this very device.
    if (client.deviceState != model::DeviceState::Linked) {
        fail(QStringLiteral("DEVICE_NOT_LINKED"));
        return;
    }
    if (!ctx.plexusCalls || !ctx.plexusDm) {
        fail(QStringLiteral("NOT_SUPPORTED"));
        return;
    }
    const auto route = ctx.plexusDm->route(*server);
    if (!route) {
        fail(QStringLiteral("NOT_LINKED"));
        return;
    }

    const auto answer = ctx.plexusCalls->ticket(*route, userId, client.deviceId, *peer, *callId, host == QLatin1String("here"));
    if (!answer.error.isEmpty()) {
        fail(answer.error);
        return;
    }
    if (!answer.pending) secureLayer->sendSecure(clientSocket, MAGIC_CALL_DM_TICKET_RESPONSE, 0, answer.payload);
}

void CallHandler::handleCallTunnel(const std::string& message, SocketType, Client& client, SecureLayer*) {
    // Only a linked device holds a ticket a tunnel could be for; anything else is nobody's.
    if (!ctx.plexusCalls || client.deviceState != model::DeviceState::Linked || client.user.userId() <= 0) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (!doc.isObject()) return;
    ctx.plexusCalls->tunnel(static_cast<uint64_t>(client.user.userId()), client.deviceId, doc.object());
}

}
