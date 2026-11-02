#include "CallHandler.h"

#include "HandlerSupport.h"
#include "../CallService.h"
#include "../../model/AuditEntry.h"
#include "../../model/ChannelType.h"
#include "../../model/Role.h"
#include "../../network/SecureProtocol.h"
#include "../../utils/CoreUtils.h"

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
        { "stopstream", MuteMembers,   &audit::MemberCallStopStream },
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
    if (channel == 0 || !roomId || !obj["name"].isString() || !limit || !roles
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
    room.limit = *limit;
    room.pushToTalkOnly = obj["pttOnly"].toBool();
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

    if (const QString error = calls.saveRoom(room, isNew); !error.isEmpty()) {
        fail(error);
        return;
    }

    // The one who made a temporary room goes into it, if they are in the call;
    // whoever the room's roles no longer take goes to the lobby.
    if (isNew && room.temporary) calls.registry().move(actorId, channel, room.id, 0);
    for (const CallRegistry::Member& m : calls.registry().members(channel)) {
        if (m.roomId == room.id && !calls.mayEnter(m.userId, room, channelPermissions(ctx, m.userId, QString::number(channel))))
            calls.registry().move(m.userId, channel, 0, 0);
    }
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

    switch (calls.registry().move(target, channel, room.id, self ? room.limit : 0)) {
        case CallRegistry::Move::NotInCall: fail(QStringLiteral("NOT_IN_CALL")); return;
        case CallRegistry::Move::Full:      fail(QStringLiteral("ROOM_FULL")); return;
        case CallRegistry::Move::AlreadyThere: break;
        case CallRegistry::Move::Moved:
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

void CallHandler::handleDmTicket(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_CALL_DM_TICKET_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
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

    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const quint8 sources = LiveKit::Microphone | LiveKit::ScreenShare | LiveKit::CameraVideo;
    const QString token = ctx.calls->liveKit().joinToken(LiveKit::roomForDm(userId, peer), LiveKit::identityFor(userId),
                                                         sources, true, now);
    QJsonObject answer{
        {"status", "success"}, {"peerId", QString::number(peer)}, {"url", ctx.calls->liveKit().clientUrl()},
        {"token", token}, {"expiresAt", (now + LiveKit::kTicketSeconds) * 1000}
    };
    const QStringList pins = ctx.calls->liveKit().tlsPins();
    if (!pins.isEmpty()) answer["tlsPins"] = QJsonArray::fromStringList(pins);
    secureLayer->sendSecure(clientSocket, MAGIC_CALL_DM_TICKET_RESPONSE, 0, answer);
}

}
