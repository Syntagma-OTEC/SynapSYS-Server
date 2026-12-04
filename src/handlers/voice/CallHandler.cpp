#include "src/handlers/voice/CallHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/voice/CallService.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/utils/CoreUtils.h"
#include "src/rules/BoundedJson.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>

#include <algorithm>
#include <optional>

namespace synapsys::controller {

using namespace synapsys::model;
using services::CallRegistry;
using services::LiveKit;
using services::VoiceRooms;

namespace {
    using synapsys::json::idFrom;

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

    using synapsys::json::intIn;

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

void CallHandler::handleTicket(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0 || (r.body.contains("voice") && !r.body["voice"].isBool())) return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // One answer for a channel that is not there and one this account may not see.
    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    const QString timedOut = timeoutRefusal(ctx, r.userId);
    if (!timedOut.isEmpty()) return r.fail(timedOut);
    if (!hasPermission(perms, Connect)) return r.fail(ErrorCode::Forbidden);

    // Someone already in it may always come back; a newcomer needs a free place.
    CallService& calls = *ctx.calls;
    if (calls.registry().callOf(r.userId) != channel && calls.registry().size(channel) >= CallRegistry::kMaxMembers)
        return r.fail(ErrorCode::CallFull);

    // In a streaming channel one may only watch; a voice channel's call is for talking.
    CallRegistry::Grant grant;
    grant.voice = ctx.messageController.channelType(channel) != ChannelType::Streaming || r.body["voice"].toBool(true);
    grant.sources = calls.grantsFor(r.userId, channel, perms, grant.canSubscribe, { grant.voice, false, false });
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const QString token = calls.liveKit().joinToken(LiveKit::roomFor(channel), LiveKit::identityFor(r.userId),
                                                    grant.sources, grant.canSubscribe, now);
    calls.registry().issueTicket(r.userId, channel, grant, now * 1000);

    QJsonObject answer{
        {"status", "success"}, {"channelId", QString::number(channel)}, {"url", calls.liveKit().clientUrl()},
        {"token", token}, {"expiresAt", (now + LiveKit::kTicketSeconds) * 1000}
    };
    const QStringList pins = calls.liveKit().tlsPins();
    if (!pins.isEmpty()) answer["tlsPins"] = QJsonArray::fromStringList(pins);
    r.ok(answer);
}

void CallHandler::handleJoined(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");

    // How they join, muted or not, may come along; if it does, it is two booleans.
    const bool badSelf = (r.body.contains("muted") && !r.body["muted"].isBool()) || (r.body.contains("deafened") && !r.body["deafened"].isBool());

    // A room to go straight into may come along too: 0 or none is the lobby.
    const std::optional<uint64_t> roomId = r.body.contains("roomId") ? idOrZero(r.body["roomId"]) : std::optional<uint64_t>(0);
    if (channel == 0 || badSelf || !roomId) return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t userId = r.userId;
    CallService& calls = *ctx.calls;
    const std::optional<CallRegistry::Grant> grant =
        calls.registry().takeTicket(userId, channel, QDateTime::currentMSecsSinceEpoch());
    if (!grant) return r.fail(ErrorCode::NoTicket);

    // Still theirs to join: the ticket may be older than a change of roles.
    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, Connect)) return r.fail(ErrorCode::Forbidden);

    // The key goes only to someone LiveKit has seen come in with the ticket.
    const QString room = LiveKit::roomFor(channel);
    const QString identity = LiveKit::identityFor(userId);
    switch (calls.liveKit().presence(room, identity)) {
        case LiveKit::Presence::Present:     break;
        case LiveKit::Presence::Absent:      return r.fail(ErrorCode::NotInCall);
        case LiveKit::Presence::Unreachable: return r.fail(ErrorCode::VoiceUnavailable);
    }

    CallRegistry::Member member;
    member.userId = userId;
    member.socket = r.socket;
    member.muted = r.body["muted"].toBool(false);
    member.deafened = r.body["deafened"].toBool(false);
    member.sources = grant->sources;
    member.canSubscribe = grant->canSubscribe;
    member.voice = grant->voice;

    CallRegistry::Key key;
    CallRegistry::Departure left;
    if (!calls.registry().join(channel, member, key, left)) {
        calls.liveKit().remove(room, identity);
        return r.fail(ErrorCode::CallFull);
    }

    // One call at a time: the one they were in goes on without them.
    if (left.channelId != 0) {
        calls.liveKit().remove(LiveKit::roomFor(left.channelId), identity);
        calls.afterDeparture(left, userId);
    }

    // Straight into the room asked for, as a move of their own would: never seen in the lobby on the way.
    // Refused, they stay in the lobby and are told why.
    std::optional<ErrorCode> roomError;
    if (*roomId != 0) {
        const std::optional<VoiceRooms::Room> found = isVoiceChannel(ctx, channel) ? calls.rooms().room(channel, *roomId) : std::nullopt;
        if (!found) {
            roomError = ErrorCode::RoomNotFound;
        } else if (!calls.mayEnter(userId, *found, perms)) {
            roomError = ErrorCode::Forbidden;
        } else {
            const bool speaker = found->stage && calls.isSpeakerOf(userId, *found, perms);
            if (calls.registry().move(userId, channel, found->id, speaker ? 0 : found->limit, found->stage) == CallRegistry::Move::Full)
                roomError = ErrorCode::RoomFull;
        }
    }

    // What changed between ticket and join, and the room they are in, reaches LiveKit now.
    calls.refreshGrants(userId);

    QJsonObject joined{
        {"status", "success"}, {"channelId", QString::number(channel)},
        {"key", QString::fromLatin1(key.bytes.toBase64())}, {"keyIndex", key.index},
        {"members", calls.membersJson(channel)}
    };
    if (roomError) joined["roomError"] = text(*roomError);
    r.ok(joined);
    calls.announce(channel);
}

void CallHandler::handleLeave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Leaving a call they are not in is already done.
    if (ctx.calls) ctx.calls->takeOut(r.userId, -1, QString());
    r.ok({{"status", "success"}});
}

void CallHandler::handleSelf(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.body["muted"].isBool() || !r.body["deafened"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t channel = ctx.calls ? ctx.calls->registry().setSelf(r.userId, r.body["muted"].toBool(), r.body["deafened"].toBool()) : 0;
    if (channel == 0) return r.fail(ErrorCode::NotInCall);

    r.ok({{"status", "success"}});
    ctx.calls->announce(channel);
}

void CallHandler::handleModerate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    const uint64_t target = r.named("userId");
    const QString action = r.body["action"].toString();
    r.echo("action", action.left(16));

    // What each action needs, and what it is recorded as.
    struct Kind { const char* name; Permission needs; model::AuditAction audited; };
    static const Kind kinds[] = {
        { "mute",       MuteMembers,   AuditAction::MemberCallMute },
        { "unmute",     MuteMembers,   AuditAction::MemberCallUnmute },
        { "deafen",     DeafenMembers, AuditAction::MemberCallDeafen },
        { "undeafen",   DeafenMembers, AuditAction::MemberCallUndeafen },
        { "disconnect", MoveMembers,   AuditAction::MemberCallDisconnect },
        { "stopstream", MuteMembers,   AuditAction::MemberCallStopStream },
        { "stage_up",   MuteMembers,   AuditAction::MemberCallStageUp },
        { "stage_down", MuteMembers,   AuditAction::MemberCallStageDown },
        { "lower_hand", MuteMembers,   AuditAction::MemberCallLowerHand },
    };
    const Kind* kind = nullptr;
    for (const Kind& k : kinds)
        if (action == QLatin1String(k.name)) kind = &k;
    if (channel == 0 || target == 0 || !kind) return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;
    // A moderator may take the stage themselves; nothing else here is done to oneself.
    const bool stageAction = action.startsWith(QLatin1String("stage_")) || action == QLatin1String("lower_hand");
    if (target == actorId && action != QLatin1String("stage_up")) return r.fail(ErrorCode::CannotTargetSelf);

    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, kind->needs)) return r.fail(ErrorCode::Forbidden);
    if (target != actorId && !mayModerateAuthor(ctx, actorId, target)) return r.fail(ErrorCode::InsufficientRank);

    if (stageAction) {
        const std::optional<ErrorCode> error = moderateStage(channel, target, action);
        if (error && *error != ErrorCode::Unchanged) return r.fail(*error);
        if (!error)
            recordAudit(ctx, actorId, kind->audited, AuditTarget::User, target,
                        { {"inChannel", QJsonObject{ {"id", QString::number(channel)},
                                                     {"name", ctx.messageController.itemName(channel, false)} }} });
        r.ok({ {"status", "success"}, {"channelId", QString::number(channel)}, {"userId", QString::number(target)}, {"action", action} });
        return;
    }

    // Muting, deafening and disconnecting reach someone in this call; lifting
    // a mute or a deafen reaches them wherever they are, as it was set for all.
    CallService& calls = *ctx.calls;
    const bool lifting = action == QLatin1String("unmute") || action == QLatin1String("undeafen");
    if (!lifting && calls.registry().callOf(target) != channel) return r.fail(ErrorCode::NotInCall);

    // What a higher moderator set stays: lifting needs rank over whoever set it too, unless the owner or an Administrator does.
    if (lifting) {
        const CallRegistry::Moderation held = calls.registry().moderation(target);
        const bool actorFree = ctx.roles.isOwner(actorId) || hasPermission(ctx.roles.serverPermissions(actorId), Administrator);
        if ((held.muted || held.deafened) && !actorFree && !mayModerateAuthor(ctx, actorId, held.setBy))
            return r.fail(ErrorCode::InsufficientRank);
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
            if (!error.isEmpty()) return r.fail(error);
        }
    } else {
        CallRegistry::Moderation mod = calls.registry().moderation(target);
        const CallRegistry::Moderation before = mod;
        if (action == QLatin1String("mute") || action == QLatin1String("unmute")) mod.muted = !lifting;
        else mod.deafened = !lifting;

        changed = mod.muted != before.muted || mod.deafened != before.deafened;
        if (changed) {
            const QString error = calls.setModeration(target, mod, actorId);
            if (!error.isEmpty()) return r.fail(error);

            calls.refreshGrants(target);
            const uint64_t where = calls.registry().callOf(target);
            if (where != 0) calls.announce(where);
        }
    }

    // Asking for what already holds changes nothing, and records nothing. The
    // channel goes in as a deleted message's does, hidden from who cannot see it.
    if (changed) {
        recordAudit(ctx, actorId, kind->audited, AuditTarget::User, target,
                    { {"inChannel", QJsonObject{ {"id", QString::number(channel)},
                                                 {"name", ctx.messageController.itemName(channel, false)} }} });
    }

    r.ok({ {"status", "success"}, {"channelId", QString::number(channel)}, {"userId", QString::number(target)}, {"action", action} });
}

std::optional<ErrorCode> CallHandler::moderateStage(uint64_t channel, uint64_t target, const QString& action) {
    CallService& calls = *ctx.calls;
    const std::optional<CallRegistry::Member> m = calls.registry().member(target);
    if (!m || calls.registry().callOf(target) != channel) return ErrorCode::NotInCall;
    const std::optional<VoiceRooms::Room> room = m->roomId == 0 ? std::nullopt : calls.rooms().room(channel, m->roomId);
    if (!room || !room->stage) return ErrorCode::NotStage;

    if (action == QLatin1String("lower_hand")) {
        if (m->handSinceMs == 0) return ErrorCode::Unchanged;
        calls.registry().setHand(target, 0);
    } else if (action == QLatin1String("stage_up")) {
        // Up only with Speak and a free seat; they start muted, which their own app does on seeing it.
        if (m->onStage) return ErrorCode::Unchanged;
        if (!hasPermission(channelPermissions(ctx, target, QString::number(channel)), Speak)) return ErrorCode::CannotSpeak;
        if (!calls.registry().trySetStage(target, channel, room->id, room->maxSpeakers, false, false)) return ErrorCode::StageFull;
    } else {
        if (!m->onStage) return ErrorCode::Unchanged;
        calls.registry().setStage(target, false, false, true);
    }

    calls.refreshGrants(target);
    calls.announce(channel);
    return std::nullopt;
}

void CallHandler::handleHand(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString action = r.body["action"].toString();
    r.echo("action", action.left(16));
    if (action != QLatin1String("raise") && action != QLatin1String("lower") && action != QLatin1String("leave"))
        return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);

    // A raised hand reaches every moderator's screen: one a few seconds, whatever the button is pressed like.
    static services::RateLimiter hands = services::RateLimiter::refilling(1, 5);
    if (!r.budget(action == QLatin1String("raise") ? hands : ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t userId = r.userId;
    CallService& calls = *ctx.calls;
    const uint64_t channel = calls.registry().callOf(userId);
    const std::optional<CallRegistry::Member> m = calls.registry().member(userId);
    if (channel == 0 || !m) return r.fail(ErrorCode::NotInCall);
    const std::optional<VoiceRooms::Room> room = m->roomId == 0 ? std::nullopt : calls.rooms().room(channel, m->roomId);
    if (!room || !room->stage) return r.fail(ErrorCode::NotStage);

    if (action == QLatin1String("raise")) {
        // From the floor, while the room takes hands; one hand each, its place in line kept.
        if (m->onStage) return r.fail(ErrorCode::OnStage);
        if (!room->hands) return r.fail(ErrorCode::HandsOff);
        if (m->handSinceMs == 0) calls.registry().setHand(userId, QDateTime::currentMSecsSinceEpoch());
    } else if (action == QLatin1String("lower")) {
        calls.registry().setHand(userId, 0);
    } else {
        // Off the stage of their own accord; their role does not take them back up until they come in again.
        if (!m->onStage) return r.fail(ErrorCode::NotOnStage);
        calls.registry().setStage(userId, false, false, true);
        calls.refreshGrants(userId);
    }

    calls.announce(channel);
    r.ok({{"status", "success"}, {"action", action}});
}

void CallHandler::handleList(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // Only the calls of channels they see; with calls off, there are none.
    QJsonArray out;
    if (ctx.calls) {
        for (const auto& [channel, members] : ctx.calls->registry().calls()) {
            if (members.empty() || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel)) continue;
            out.append(QJsonObject{ {"channelId", QString::number(channel)}, {"members", ctx.calls->membersJson(channel)} });
        }
    }

    r.ok({{"status", "success"}, {"calls", out}});
}

void CallHandler::handleRooms(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // Rooms are readable without calls on: they are the channel's, not a call's.
    if (!ctx.calls || !isCallChannel(ctx, channel) || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    QJsonObject body = ctx.calls->roomsJson(channel);
    body["status"] = "success";
    body["channelId"] = QString::number(channel);
    r.ok(body);
}

void CallHandler::handleRoomSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t channel = r.named("channelId");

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
        || !obj["pttOnly"].isBool() || (obj.contains("temporary") && !obj["temporary"].isBool()))
        return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const quint64 perms = ctx.calls && isVoiceChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);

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
            if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);
            if (!hasPermission(perms, CreateRooms) || !hasPermission(perms, Connect)) return r.fail(ErrorCode::Forbidden);
            if (!settings.temporaryRooms) return r.fail(ErrorCode::TemporaryRoomsOff);
        } else if (!manages) {
            return r.fail(ErrorCode::Forbidden);
        }

        // The room limit and one temporary room each are checked in saveRoom(), with the write.
        room.id = generateSnowflake();
        room.channelId = channel;
        room.createdBy = actorId;
    } else {
        const std::optional<VoiceRooms::Room> found = calls.rooms().room(channel, *roomId);
        if (!found) return r.fail(ErrorCode::RoomNotFound);
        room = *found;
        if (!manages && !(room.temporary && room.createdBy == actorId)) return r.fail(ErrorCode::Forbidden);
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
        if (!def || def->divider || def->isEveryone()) return r.fail(ErrorCode::RoleNotFound);
        room.speakerRoles.append(role);
    }
    room.roles.clear();
    room.rolesGone = false;  // Saved by a manager: its roles are what they chose, none included.
    for (uint64_t role : *roles) {
        const std::optional<model::RoleDef> def = ctx.roles.role(role);
        if (!def || def->divider || def->isEveryone()) return r.fail(ErrorCode::RoleNotFound);
        room.roles.append(role);
    }
    if (const QString invalid = VoiceRooms::checkRoom(room); !invalid.isEmpty()) return r.fail(invalid);

    // Switching a stage on or off changes what everyone in the room may send: not in a loop.
    if (flipsStage && !calls.allowStageFlip(room.id)) return r.fail(ErrorCode::RateLimited);

    if (const QString error = calls.saveRoom(room, isNew); !error.isEmpty()) return r.fail(error);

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
        recordAudit(ctx, actorId, isNew ? AuditAction::ChannelRoomCreate : AuditAction::ChannelRoomUpdate, AuditTarget::Channel, channel,
                    roomDetails(ctx, channel, room.name));

    r.ok({ {"status", "success"}, {"channelId", QString::number(channel)}, {"roomId", QString::number(room.id)} });
}

void CallHandler::handleRoomDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    const uint64_t roomId = idFrom(r.body["roomId"]);
    if (channel == 0 || roomId == 0) return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const quint64 perms = ctx.calls && isVoiceChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);

    CallService& calls = *ctx.calls;
    const std::optional<VoiceRooms::Room> room = calls.rooms().room(channel, roomId);
    if (!room) return r.fail(ErrorCode::RoomNotFound);
    if (!hasPermission(perms, ManageChannels) && !(room->temporary && room->createdBy == actorId)) return r.fail(ErrorCode::Forbidden);

    if (const QString error = calls.deleteRoom(channel, roomId); !error.isEmpty()) return r.fail(error);
    if (!room->temporary) recordAudit(ctx, actorId, AuditAction::ChannelRoomDelete, AuditTarget::Channel, channel, roomDetails(ctx, channel, room->name));

    r.ok({ {"status", "success"}, {"channelId", QString::number(channel)}, {"roomId", QString::number(roomId)} });
}

void CallHandler::handleMove(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    const std::optional<uint64_t> roomId = idOrZero(r.body["roomId"]);
    const std::optional<uint64_t> named = r.body.contains("userId") ? idOrZero(r.body["userId"]) : std::optional<uint64_t>(0);
    if (channel == 0 || !roomId || !named) return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const quint64 perms = isVoiceChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);

    CallService& calls = *ctx.calls;
    VoiceRooms::Room room;  // The lobby, unless a room is named.
    room.channelId = channel;
    if (*roomId != 0) {
        const std::optional<VoiceRooms::Room> found = calls.rooms().room(channel, *roomId);
        if (!found) return r.fail(ErrorCode::RoomNotFound);
        room = *found;
    }

    // Anyone moves themselves where they may go and there is room; a
    // moderator moves someone else past the limit, never past the roles.
    const uint64_t target = *named == 0 ? actorId : *named;
    const bool self = target == actorId;
    if (!self) {
        if (!hasPermission(perms, MoveMembers)) return r.fail(ErrorCode::Forbidden);
        if (!mayModerateAuthor(ctx, actorId, target)) return r.fail(ErrorCode::InsufficientRank);
    }
    const quint64 targetPerms = self ? perms : channelPermissions(ctx, target, QString::number(channel));
    if (!calls.mayEnter(target, room, targetPerms)) return r.fail(ErrorCode::Forbidden);

    // A stage's limit is its audience's: a speaker (the owner, or a speaker role with Speak) is let in past it.
    const bool speaker = room.stage && calls.isSpeakerOf(target, room, targetPerms);
    const int limit = self && !speaker ? room.limit : 0;

    switch (calls.registry().move(target, channel, room.id, limit, room.stage)) {
        case CallRegistry::Move::NotInCall: return r.fail(ErrorCode::NotInCall);
        case CallRegistry::Move::Full:      return r.fail(ErrorCode::RoomFull);
        case CallRegistry::Move::AlreadyThere: break;
        case CallRegistry::Move::Moved:
            // The room decides their microphone now: a stage's floor has none.
            calls.refreshGrants(target);
            calls.announce(channel);
            if (!self)
                recordAudit(ctx, actorId, AuditAction::MemberCallMove, AuditTarget::User, target,
                            roomDetails(ctx, channel, room.id == 0 ? QStringLiteral("lobby") : room.name));
            break;
    }

    r.ok({ {"status", "success"}, {"channelId", QString::number(channel)}, {"roomId", QString::number(room.id)}, {"userId", QString::number(target)} });
}

void CallHandler::handleTalk(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString mode = r.body["mode"].toString();
    r.echo("mode", mode.left(16));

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
    const auto users = whisper ? idList(r.body["users"], CallRegistry::kMaxWhisperTargets, false) : std::optional<std::vector<uint64_t>>{};
    const auto rooms = whisper ? idList(r.body["rooms"], CallRegistry::kMaxWhisperTargets, true) : std::optional<std::vector<uint64_t>>{};
    if (!kind || (whisper && (!users || !rooms || (users->empty() && rooms->empty())))) return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);

    // Keys go up and down often: a budget of their own, not the chat's.
    const uint64_t userId = r.userId;
    CallService& calls = *ctx.calls;
    if (!r.budget(calls.talkBudget())) return;

    const uint64_t channel = calls.registry().callOf(userId);
    if (channel == 0) return r.fail(ErrorCode::NotInCall);
    // A stage's audience only listens: no whisper, broadcast or priority from the floor.
    if (kind->talk != CallRegistry::Talk::Normal && calls.inAudience(userId, channel)) return r.fail(ErrorCode::NotOnStage);
    if (kind->needs) {
        const quint64 perms = isVoiceChannel(ctx, channel) ? channelPermissions(ctx, userId, QString::number(channel)) : 0;
        if (!hasPermission(perms, *kind->needs)) return r.fail(ErrorCode::Forbidden);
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

    r.ok({{"status", "success"}, {"mode", mode}});
}

void CallHandler::handleVoiceSettings(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t channel = r.named("channelId");

    const std::optional<int> bitrate = intIn(obj["bitrate"], 1, 1000);
    const std::optional<int> maxRooms = intIn(obj["maxRooms"], 0, 1000);
    const std::optional<int> defaultLimit = intIn(obj["defaultLimit"], 0, 1000);
    const std::optional<int> videoCap = obj.contains("videoCap") ? intIn(obj["videoCap"], 0, 1000) : std::optional<int>(-1);
    const std::optional<int> maxStreams = obj.contains("maxStreams") ? intIn(obj["maxStreams"], 0, 1000) : std::optional<int>(-1);
    if (channel == 0 || !bitrate || !maxRooms || !defaultLimit || !obj["tempRooms"].isBool() || !videoCap || !maxStreams)
        return r.fail(ErrorCode::InvalidFormat);

    const uint64_t actorId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const quint64 perms = ctx.calls && isCallChannel(ctx, channel) ? channelPermissions(ctx, actorId, QString::number(channel)) : 0;
    if (!hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    // Left out, the video settings stay as they are (a client from before streaming).
    const VoiceRooms::Settings current = ctx.calls->rooms().settings(channel);
    const VoiceRooms::Settings settings{ *bitrate, obj["tempRooms"].toBool(), *maxRooms, *defaultLimit,
                                         *videoCap < 0 ? current.videoCap : *videoCap,
                                         *maxStreams < 0 ? current.maxStreams : *maxStreams };
    if (!VoiceRooms::validSettings(settings)) return r.fail(ErrorCode::InvalidSettings);

    // Saving what already holds changes nothing, and records nothing.
    CallService& calls = *ctx.calls;
    if (!(calls.rooms().settings(channel) == settings)) {
        if (const QString error = calls.saveSettings(channel, settings); !error.isEmpty()) return r.fail(error);
        calls.announceRooms(channel);
        recordAudit(ctx, actorId, AuditAction::ChannelVoiceSettings, AuditTarget::Channel, channel, {
            {"name", ctx.messageController.itemName(channel, false)},
            {"bitrate", settings.bitrateKbps}, {"tempRooms", settings.temporaryRooms},
            {"maxRooms", settings.maxRooms}, {"defaultLimit", settings.defaultLimit},
            {"videoCap", settings.videoCap}, {"maxStreams", settings.maxStreams}
        });
    }

    r.ok({{"status", "success"}, {"channelId", QString::number(channel)}});
}

void CallHandler::handleVoice(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.body["on"].isBool()) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Only a streaming channel's call can be watched without talking.
    const uint64_t channel = ctx.calls ? ctx.calls->registry().callOf(r.userId) : 0;
    if (channel == 0) return r.fail(ErrorCode::NotInCall);
    if (ctx.messageController.channelType(channel) != ChannelType::Streaming) return r.fail(ErrorCode::Forbidden);

    if (const QString error = ctx.calls->setVoice(r.userId, channel, r.body["on"].toBool()); !error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"on", r.body["on"].toBool()}});
}

void CallHandler::handleStream(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.body["screen"].isBool() || !r.body["camera"].isBool() || (r.body.contains("title") && !r.body["title"].isString()))
        return r.fail(ErrorCode::InvalidFormat);

    const QString title = cleanName(r.body["title"].toString());
    if (title.size() > kMaxStreamTitle) return r.fail(ErrorCode::InvalidName);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t channel = ctx.calls ? ctx.calls->registry().callOf(r.userId) : 0;
    if (channel == 0) return r.fail(ErrorCode::NotInCall);

    const quint64 perms = isCallChannel(ctx, channel) ? channelPermissions(ctx, r.userId, QString::number(channel)) : 0;
    const bool screen = r.body["screen"].toBool();
    const bool camera = r.body["camera"].toBool();
    if (const QString error = ctx.calls->setStream(r.userId, channel, screen, camera, title, perms); !error.isEmpty()) return r.fail(error);
    r.ok({ {"status", "success"}, {"screen", screen}, {"camera", camera}, {"title", title} });
}

void CallHandler::handleWatch(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const std::optional<uint64_t> watched = idOrZero(r.body["userId"]);
    if (!watched) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;
    if (!ctx.calls) return r.fail(ErrorCode::NotInCall);

    if (const QString error = ctx.calls->setWatching(r.userId, *watched); !error.isEmpty()) return r.fail(error);
    r.ok({{"status", "success"}, {"userId", QString::number(*watched)}});
}

void CallHandler::handleDmTicket(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // A person on a linked server: their own form, never read as a local id.
    if (r.body.contains(QLatin1String("toServer"))) return handleRemoteDmTicket(r);

    const uint64_t peer = r.named("peerId");
    const uint64_t userId = r.userId;
    if (peer == 0 || peer == userId) return r.fail(ErrorCode::InvalidFormat);
    if (!callsOn(ctx)) return r.fail(ErrorCode::VoiceUnavailable);
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // As for the conversation's messages: two people who agreed to talk, neither blocking the other.
    if (const std::optional<ErrorCode> blocked = blockRefusal(ctx, userId, peer)) return r.fail(*blocked);
    if (!ctx.userDatabase.dmSessionAccepted(userId, peer)) return r.fail(ErrorCode::NoDmSession);

    // Joined as the device, not the account: two devices of one account in the call are two participants.
    if (r.client.deviceState != model::DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);

    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const quint8 sources = LiveKit::Microphone | LiveKit::ScreenShare | LiveKit::CameraVideo;
    const QString identity = LiveKit::identityForDevice(userId, r.client.deviceId);
    const QString token = ctx.calls->liveKit().joinToken(LiveKit::roomForDm(userId, peer), identity, sources, true, now);
    QJsonObject answer{
        {"status", "success"}, {"peerId", QString::number(peer)}, {"url", ctx.calls->liveKit().clientUrl()},
        {"token", token}, {"expiresAt", (now + LiveKit::kTicketSeconds) * 1000}, {"deviceId", r.client.deviceId},
        {"identity", identity}
    };
    const QStringList pins = ctx.calls->liveKit().tlsPins();
    if (!pins.isEmpty()) answer["tlsPins"] = QJsonArray::fromStringList(pins);
    r.ok(answer);
}


void CallHandler::handleRemoteDmTicket(ClientRequest& r) {
    const QJsonObject& obj = r.body;
    const auto server = services::plexusdm::serverIn(obj.value(QLatin1String("toServer")));
    const auto peer = services::plexusdm::userIdIn(obj.value(QLatin1String("peerId")));
    const auto callId = services::plexuscall::hex32In(obj.value(QLatin1String("callId")));
    const QString host = obj.value(QLatin1String("host")).toString();

    // Every refusal names the conversation and the call, as sent when they read.
    const QJsonValue sentServer = obj.value(QLatin1String("toServer"));
    r.echo("toServer", sentServer.isString() ? sentServer.toString().left(64).toLower() : QString());
    r.echo("peerId", peer ? QString::number(*peer) : QString());
    r.echo("callId", callId.value_or(QString()));

    // Exactly the four fields, each as it must be.
    bool onlyKnown = true;
    for (const QString& key : obj.keys())
        onlyKnown = onlyKnown && (key == QLatin1String("peerId") || key == QLatin1String("toServer") || key == QLatin1String("callId")
                                  || key == QLatin1String("host"));
    if (!server || !peer || !callId || (host != QLatin1String("here") && host != QLatin1String("there")) || !onlyKnown)
        return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    // Joined as the device, and the answer of a call hosted there comes later to this very device.
    if (r.client.deviceState != model::DeviceState::Linked) return r.fail(ErrorCode::DeviceNotLinked);
    if (!ctx.plexusCalls || !ctx.plexusDm) return r.fail(ErrorCode::NotSupported);
    const auto route = ctx.plexusDm->route(*server);
    if (!route) return r.fail(ErrorCode::NotLinked);

    const auto answer = ctx.plexusCalls->ticket(*route, r.userId, r.client.deviceId, *peer, *callId, host == QLatin1String("here"));
    if (!answer.error.isEmpty()) return r.fail(answer.error);
    if (!answer.pending) r.ok(answer.payload);
}

void CallHandler::handleCallTunnel(ClientRequest& r) {
    // Only a linked device holds a ticket a tunnel could be for; anything else is nobody's.
    if (!ctx.plexusCalls || r.client.deviceState != model::DeviceState::Linked || r.client.user.userId() <= 0) return;

    if (!r.wellFormed) return;
    ctx.plexusCalls->tunnel(r.userId, r.client.deviceId, r.body);
}

}
