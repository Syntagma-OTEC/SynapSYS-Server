#include "CallService.h"

#include "handlers/HandlerSupport.h"
#include "../model/ChannelType.h"
#include "../model/Role.h"
#include "../network/SecureProtocol.h"

#include <QDateTime>
#include <QDebug>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QThread>
#include <QThreadPool>
#include <stdexcept>

namespace synapsys::controller {

using namespace synapsys::model;
using services::CallRegistry;
using services::LiveKit;
using services::VoiceRooms;

namespace {
    const QString kSweepKey = QStringLiteral("calls.sweep");
}

CallService::CallService(ServerContext& ctx, services::UserDatabase& db)
    : ctx_(ctx),
      db_(db),
      liveKit_(std::make_unique<LiveKit>()),
      registry_(std::make_unique<CallRegistry>()),
      rooms_(std::make_unique<VoiceRooms>()) {
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    if (!q.exec(QStringLiteral("SELECT user_id, muted, deafened FROM call_moderation")))
        throw std::runtime_error("Calls: cannot read call_moderation: " + q.lastError().text().toStdString());

    while (q.next())
        registry_->setModeration(q.value(0).toULongLong(), { q.value(1).toBool(), q.value(2).toBool() });

    // Voice settings and rooms. What is out of bounds was not written by this
    // server: such settings fall back to the defaults, such rooms are left out.
    if (!q.exec(QStringLiteral("SELECT channel_id, bitrate_kbps, temp_rooms, max_rooms, default_limit, video_cap, max_streams "
                               "FROM voice_settings")))
        throw std::runtime_error("Calls: cannot read voice_settings: " + q.lastError().text().toStdString());

    while (q.next()) {
        const VoiceRooms::Settings settings{ q.value(1).toInt(), q.value(2).toBool(), q.value(3).toInt(), q.value(4).toInt(),
                                             q.value(5).toInt(), q.value(6).toInt() };
        if (VoiceRooms::validSettings(settings)) rooms_->setSettings(q.value(0).toULongLong(), settings);
    }

    QHash<uint64_t, QVector<quint64>> roomRoles;
    if (!q.exec(QStringLiteral("SELECT room_id, role_id FROM voice_room_roles")))
        throw std::runtime_error("Calls: cannot read voice_room_roles: " + q.lastError().text().toStdString());

    while (q.next()) roomRoles[q.value(0).toULongLong()].append(q.value(1).toULongLong());

    if (!q.exec(QStringLiteral("SELECT room_id, channel_id, name, people_limit, ptt_only, position, created_by FROM voice_rooms")))
        throw std::runtime_error("Calls: cannot read voice_rooms: " + q.lastError().text().toStdString());

    while (q.next()) {
        VoiceRooms::Room room;
        room.id = q.value(0).toULongLong();
        room.channelId = q.value(1).toULongLong();
        room.name = q.value(2).toString();
        room.limit = q.value(3).toInt();
        room.pushToTalkOnly = q.value(4).toBool();
        room.position = q.value(5).toInt();
        room.createdBy = q.value(6).toULongLong();
        room.roles = roomRoles.value(room.id);
        if (VoiceRooms::checkRoom(room).isEmpty()) rooms_->put(room);
    }
}

CallService::~CallService() {
    stop();
}

void CallService::start() {
    pruneRooms();
    if (liveKit_->enabled()) scheduleSweep();
}

void CallService::stop() {
    if (stopping_.exchange(true)) return;
    ctx_.services.scheduler.cancel(kSweepKey);

    // A sweep or a leave already on a worker finishes before what it uses goes.
    for (int waited = 0; (sweeping_.load() || leaving_.load() > 0) && waited < 200; ++waited) QThread::msleep(50);
}

quint8 CallService::grantsFor(uint64_t userId, uint64_t channelId, quint64 perms, bool& canSubscribe, const Wants& wants) const {
    const CallRegistry::Moderation mod = registry_->moderation(userId);
    canSubscribe = !mod.deafened;

    // A moderator's mute stops everything they send, streams included.
    if (mod.muted) return 0;

    // Only what they asked for: a stream is granted when it starts (setStream()), never with the ticket.
    quint8 sources = 0;
    if (wants.voice && hasPermission(perms, Speak)) sources |= LiveKit::Microphone;
    if (ctx_.messageController.channelType(channelId) == ChannelType::Streaming) {
        if (wants.screen && hasPermission(perms, ShareScreen)) sources |= LiveKit::ScreenShare;
        if (wants.camera && hasPermission(perms, Camera)) sources |= LiveKit::CameraVideo;
    }
    return sources;
}

QString CallService::setStream(uint64_t userId, uint64_t channelId, bool screen, bool camera, const QString& title, quint64 perms) {
    std::lock_guard<std::mutex> order(streamWrites_);
    const std::optional<CallRegistry::Member> m = registry_->member(userId);
    if (!m || registry_->callOf(userId) != channelId) return QStringLiteral("NOT_IN_CALL");

    // Each part needs its permission, and a moderator's mute stops both.
    const bool live = screen || camera;
    if (ctx_.messageController.channelType(channelId) != ChannelType::Streaming
        || (screen && !hasPermission(perms, ShareScreen)) || (camera && !hasPermission(perms, Camera))
        || (live && registry_->moderation(userId).muted))
        return QStringLiteral("FORBIDDEN");

    // A newcomer to the live ones needs a free place.
    if (live && !m->live() && registry_->liveCount(channelId) >= rooms_->settings(channelId).maxStreams)
        return QStringLiteral("STREAMS_FULL");

    // LiveKit first: what it refuses is not shown as live.
    bool canSubscribe = true;
    const quint8 sources = grantsFor(userId, channelId, perms, canSubscribe, { m->voice, screen, camera });
    if ((sources != m->sources || canSubscribe != m->canSubscribe)
        && !liveKit_->setPermissions(LiveKit::roomFor(channelId), LiveKit::identityFor(userId), sources, canSubscribe))
        return QStringLiteral("VOICE_UNAVAILABLE");

    registry_->setGrants(userId, sources, canSubscribe);
    registry_->setStream(userId, screen, camera, title, QDateTime::currentMSecsSinceEpoch());
    announce(channelId);
    return {};
}

QString CallService::setVoice(uint64_t userId, uint64_t channelId, bool voice) {
    const std::optional<CallRegistry::Member> m = registry_->member(userId);
    if (!m || registry_->callOf(userId) != channelId) return QStringLiteral("NOT_IN_CALL");
    if (m->voice == voice) return {};

    registry_->setVoice(userId, voice);
    refreshGrants(userId);
    announce(channelId);
    return {};
}

QJsonArray CallService::membersJson(uint64_t channelId) const {
    QJsonArray out;
    for (const CallRegistry::Member& m : registry_->members(channelId)) {
        const CallRegistry::Moderation mod = registry_->moderation(m.userId);
        out.append(QJsonObject{
            { "id", QString::number(m.userId) },
            { "muted", m.muted },
            { "deafened", m.deafened },
            { "serverMuted", mod.muted },
            { "serverDeafened", mod.deafened },
            { "room", QString::number(m.roomId) },
            { "broadcasting", m.talk == CallRegistry::Talk::Broadcast },
            { "priority", m.talk == CallRegistry::Talk::Priority },
            { "voice", m.voice },
            { "screen", m.screen },
            { "camera", m.camera },
            { "title", m.title },
            { "liveSince", m.liveSinceMs },
        });
    }
    return out;
}

void CallService::announce(uint64_t channelId) {
    ctx_.messageController.broadcastToChannel({
        { "channelId", QString::number(channelId) },
        { "members", membersJson(channelId) },
    }, MAGIC_CALL_UPDATE, channelId);
    sendRoutes(channelId);

    // A temporary room's time starts once nobody is in it.
    QSet<uint64_t> occupied;
    for (const CallRegistry::Member& m : registry_->members(channelId)) occupied.insert(m.roomId);
    rooms_->noteOccupied(channelId, occupied, QDateTime::currentMSecsSinceEpoch());
}

void CallService::sendRoutes(uint64_t channelId) {
    auto ids = [](const std::vector<uint64_t>& list) {
        QJsonArray out;
        for (uint64_t id : list) out.append(QString::number(id));
        return out;
    };

    for (const auto& [userId, route] : registry_->reroute(channelId)) {
        sendToUser(ctx_, userId, MAGIC_CALL_ROUTE, {
            { "channelId", QString::number(channelId) },
            { "audience", ids(route.audience) },
            { "sources", ids(route.sources) },
            { "whisperers", ids(route.whisperers) },
            { "priority", ids(route.priority) },
        });
    }
}

QJsonObject CallService::roomsJson(uint64_t channelId) const {
    const VoiceRooms::Settings settings = rooms_->settings(channelId);
    QJsonArray rooms;
    for (const VoiceRooms::Room& r : rooms_->rooms(channelId)) {
        QJsonArray roles;
        for (quint64 role : r.roles) roles.append(QString::number(role));
        rooms.append(QJsonObject{
            { "id", QString::number(r.id) },
            { "name", r.name },
            { "limit", r.limit },
            { "roles", roles },
            { "pttOnly", r.pushToTalkOnly },
            { "temporary", r.temporary },
            { "createdBy", QString::number(r.createdBy) },
        });
    }

    return {
        { "settings", QJsonObject{
            { "bitrate", settings.bitrateKbps },
            { "tempRooms", settings.temporaryRooms },
            { "maxRooms", settings.maxRooms },
            { "defaultLimit", settings.defaultLimit },
            { "videoCap", settings.videoCap },
            { "maxStreams", settings.maxStreams },
        } },
        { "rooms", rooms },
    };
}

void CallService::announceRooms(uint64_t channelId) {
    QJsonObject body = roomsJson(channelId);
    body["channelId"] = QString::number(channelId);
    ctx_.messageController.broadcastToChannel(body, MAGIC_CALL_ROOMS_UPDATE, channelId);
}

bool CallService::mayEnter(uint64_t userId, const VoiceRooms::Room& room, quint64 perms) const {
    if (room.id == 0 || room.roles.isEmpty() || hasPermission(perms, ManageChannels)) return true;

    const QVector<quint64> held = ctx_.roles.rolesOf(userId);
    for (quint64 role : room.roles)
        if (held.contains(role)) return true;
    return false;
}

QString CallService::saveRoom(const VoiceRooms::Room& room, bool isNew) {
    std::lock_guard<std::mutex> order(roomWrites_);

    if (!room.temporary) {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        q.prepare(isNew
            ? QStringLiteral("INSERT INTO voice_rooms (room_id, channel_id, name, people_limit, ptt_only, position, created_by) "
                             "VALUES (:id, :c, :n, :l, :p, :pos, :by)")
            : QStringLiteral("UPDATE voice_rooms SET name = :n, people_limit = :l, ptt_only = :p WHERE room_id = :id AND channel_id = :c"));
        q.bindValue(":id", QVariant::fromValue<quint64>(room.id));
        q.bindValue(":c", QVariant::fromValue<quint64>(room.channelId));
        q.bindValue(":n", room.name);
        q.bindValue(":l", room.limit);
        q.bindValue(":p", room.pushToTalkOnly ? 1 : 0);
        if (isNew) {
            q.bindValue(":pos", room.position);
            q.bindValue(":by", QVariant::fromValue<quint64>(room.createdBy));
        }
        bool ok = q.exec();

        QSqlQuery drop(db);
        drop.prepare(QStringLiteral("DELETE FROM voice_room_roles WHERE room_id = :id"));
        drop.bindValue(":id", QVariant::fromValue<quint64>(room.id));
        ok = ok && drop.exec();

        for (quint64 role : room.roles) {
            QSqlQuery add(db);
            add.prepare(QStringLiteral("INSERT INTO voice_room_roles (room_id, role_id) VALUES (:id, :r)"));
            add.bindValue(":id", QVariant::fromValue<quint64>(room.id));
            add.bindValue(":r", QVariant::fromValue<quint64>(role));
            ok = ok && add.exec();
        }

        if (!ok || !db.commit()) {
            qWarning() << "Calls: a room was not saved:" << q.lastError().text() << drop.lastError().text();
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    rooms_->put(room, QDateTime::currentMSecsSinceEpoch());
    return {};
}

QString CallService::deleteRoom(uint64_t channelId, uint64_t roomId) {
    {
        std::lock_guard<std::mutex> order(roomWrites_);
        const std::optional<VoiceRooms::Room> room = rooms_->room(channelId, roomId);
        if (!room) return QStringLiteral("ROOM_NOT_FOUND");

        if (!room->temporary) {
            auto guard = db_.acquire();
            QSqlQuery q(guard.db());
            q.prepare(QStringLiteral("DELETE FROM voice_rooms WHERE room_id = :id"));
            q.bindValue(":id", QVariant::fromValue<quint64>(roomId));
            if (!q.exec()) {
                qWarning() << "Calls: a room was not removed:" << q.lastError().text();
                return QStringLiteral("SERVER_ERROR");
            }
        }
        rooms_->remove(channelId, roomId);
    }

    // Nobody stays in a room that is gone, nor whispers to it.
    registry_->emptyRoom(channelId, roomId);
    announce(channelId);
    announceRooms(channelId);
    return {};
}

QString CallService::saveSettings(uint64_t channelId, const VoiceRooms::Settings& s) {
    std::lock_guard<std::mutex> order(roomWrites_);
    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        q.prepare(QStringLiteral(
            "INSERT INTO voice_settings (channel_id, bitrate_kbps, temp_rooms, max_rooms, default_limit, video_cap, max_streams) "
            "VALUES (:c, :b, :t, :m, :d, :v, :s) ON DUPLICATE KEY UPDATE bitrate_kbps = VALUES(bitrate_kbps), "
            "temp_rooms = VALUES(temp_rooms), max_rooms = VALUES(max_rooms), default_limit = VALUES(default_limit), "
            "video_cap = VALUES(video_cap), max_streams = VALUES(max_streams)"));
        q.bindValue(":c", QVariant::fromValue<quint64>(channelId));
        q.bindValue(":b", s.bitrateKbps);
        q.bindValue(":t", s.temporaryRooms ? 1 : 0);
        q.bindValue(":m", s.maxRooms);
        q.bindValue(":d", s.defaultLimit);
        q.bindValue(":v", s.videoCap);
        q.bindValue(":s", s.maxStreams);
        if (!q.exec()) {
            qWarning() << "Calls: voice settings were not saved:" << q.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    rooms_->setSettings(channelId, s);
    return {};
}

void CallService::sendKey(uint64_t channelId, const CallRegistry::Key& key, const std::vector<uint64_t>& to) {
    const QJsonObject body{
        { "channelId", QString::number(channelId) },
        { "key", QString::fromLatin1(key.bytes.toBase64()) },
        { "keyIndex", key.index },
    };
    for (uint64_t userId : to) sendToUser(ctx_, userId, MAGIC_CALL_KEY, body);
}

void CallService::afterDeparture(const CallRegistry::Departure& left) {
    if (left.channelId == 0) return;

    if (!left.remaining.empty()) sendKey(left.channelId, left.key, left.remaining);
    announce(left.channelId);
}

uint64_t CallService::takeOut(uint64_t userId, SocketType onlySocket, const QString& reason) {
    const CallRegistry::Departure left = registry_->leave(userId, onlySocket);
    if (left.channelId == 0) return 0;

    // Out at LiveKit before the rest move to a key they never get.
    if (!liveKit_->remove(LiveKit::roomFor(left.channelId), LiveKit::identityFor(userId)))
        qWarning() << "Calls: LiveKit did not confirm taking someone out of a call.";

    if (!reason.isEmpty())
        sendToUser(ctx_, userId, MAGIC_CALL_ENDED, { { "channelId", QString::number(left.channelId) }, { "reason", reason } });

    afterDeparture(left);
    return left.channelId;
}

QString CallService::setModeration(uint64_t userId, const CallRegistry::Moderation& m, uint64_t byUserId) {
    std::lock_guard<std::mutex> order(moderationWrites_);

    // Kept first, so memory never says more than the database.
    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        if (m.muted || m.deafened) {
            q.prepare(QStringLiteral(
                "INSERT INTO call_moderation (user_id, muted, deafened, set_by, set_ms) VALUES (:u, :m, :d, :by, :at) "
                "ON DUPLICATE KEY UPDATE muted = VALUES(muted), deafened = VALUES(deafened), "
                "set_by = VALUES(set_by), set_ms = VALUES(set_ms)"));
            q.bindValue(":m", m.muted ? 1 : 0);
            q.bindValue(":d", m.deafened ? 1 : 0);
            q.bindValue(":by", QVariant::fromValue<quint64>(byUserId));
            q.bindValue(":at", QDateTime::currentMSecsSinceEpoch());
        } else {
            q.prepare(QStringLiteral("DELETE FROM call_moderation WHERE user_id = :u"));
        }
        q.bindValue(":u", QVariant::fromValue<quint64>(userId));
        if (!q.exec()) {
            qWarning() << "Calls: could not save a mute:" << q.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    registry_->setModeration(userId, m);
    return {};
}

bool CallService::refreshGrants(uint64_t userId) {
    std::optional<CallRegistry::Member> m = registry_->member(userId);
    const uint64_t channelId = registry_->callOf(userId);
    if (!m || channelId == 0) return false;

    // What they show and may no longer: a lost permission, or a moderator's mute.
    const quint64 perms = channelPermissions(ctx_, userId, QString::number(channelId));
    const bool muted = registry_->moderation(userId).muted;
    const bool screen = m->screen && !muted && hasPermission(perms, ShareScreen);
    const bool camera = m->camera && !muted && hasPermission(perms, Camera);
    const bool trimmed = screen != m->screen || camera != m->camera;
    if (trimmed) registry_->setStream(userId, screen, camera, m->title, QDateTime::currentMSecsSinceEpoch());

    bool canSubscribe = true;
    const quint8 sources = grantsFor(userId, channelId, perms, canSubscribe, { m->voice, screen, camera });
    if (sources == m->sources && canSubscribe == m->canSubscribe) return trimmed;

    if (liveKit_->setPermissions(LiveKit::roomFor(channelId), LiveKit::identityFor(userId), sources, canSubscribe))
        registry_->setGrants(userId, sources, canSubscribe);
    else
        qWarning() << "Calls: LiveKit did not take a change of what someone may send.";
    return trimmed;
}

void CallService::connectionClosed(uint64_t userId, SocketType socket) {
    if (userId == 0 || registry_->callOf(userId) == 0 || stopping_.load()) return;

    leaving_.fetch_add(1);
    QThreadPool::globalInstance()->start([this, userId, socket] {
        if (!stopping_.load()) takeOut(userId, socket, QString());
        leaving_.fetch_sub(1);
    });
}

void CallService::scheduleSweep() {
    if (stopping_.load()) return;

    ctx_.services.scheduler.at(QDateTime::currentMSecsSinceEpoch() + kSweepMs, kSweepKey, [this] {
        // Never two at once: one that is slow (LiveKit not answering) makes the next wait.
        if (!stopping_.load() && !sweeping_.exchange(true)) {
            QThreadPool::globalInstance()->start([this] {
                sweep();
                sweeping_.store(false);
            });
        }
        scheduleSweep();
    });
}

void CallService::expireRooms() {
    for (const VoiceRooms::Room& room : rooms_->expired(QDateTime::currentMSecsSinceEpoch())) {
        // Someone may have come in since the list was taken.
        if (registry_->roomSize(room.channelId, room.id) > 0) continue;
        deleteRoom(room.channelId, room.id);
    }
}

void CallService::pruneRooms() {
    // No channels known at all is a cache that failed to load, not a server
    // whose channels all went: nothing is removed on its word.
    if (ctx_.messageController.allChannels().empty()) return;

    const QVector<model::RoleDef> roles = ctx_.roles.roles();
    QSet<quint64> roleIds;
    for (const model::RoleDef& r : roles) roleIds.insert(r.id);

    for (uint64_t channelId : rooms_->channels()) {
        const bool stands = ctx_.messageController.channelExists(channelId) && ctx_.messageController.parentOf(channelId) == 0
            && ctx_.messageController.channelType(channelId) == ChannelType::Voice;
        if (!stands) {
            {
                auto guard = db_.acquire();
                QSqlQuery q(guard.db());
                for (const QString& statement : { QStringLiteral("DELETE FROM voice_rooms WHERE channel_id = :c"),
                                                  QStringLiteral("DELETE FROM voice_settings WHERE channel_id = :c") }) {
                    q.prepare(statement);
                    q.bindValue(":c", QVariant::fromValue<quint64>(channelId));
                    if (!q.exec()) qWarning() << "Calls: a gone channel's rooms were not removed:" << q.lastError().text();
                }
            }
            rooms_->dropChannel(channelId);
            continue;
        }

        // The database lets a deleted role go from its rooms; memory follows.
        for (VoiceRooms::Room room : rooms_->rooms(channelId)) {
            const qsizetype before = room.roles.size();
            room.roles.removeIf([&roleIds](quint64 role) { return !roleIds.contains(role); });
            if (room.roles.size() != before) rooms_->put(room);
        }
    }
}

void CallService::sweep() {
    expireRooms();

    const uint64_t generation = ctx_.roles.generation();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const bool full = now - lastFullSweepMs_ >= kFullSweepMs;
    if (generation == sweptGeneration_ && !full) return;
    sweptGeneration_ = generation;
    lastFullSweepMs_ = now;
    pruneRooms();

    for (const auto& [channelId, members] : registry_->calls()) {
        const bool channelStands = ctx_.messageController.channelExists(channelId)
            && ctx_.messageController.parentOf(channelId) == 0 && holdsCalls(ctx_.messageController.channelType(channelId));

        bool changed = false;
        for (const CallRegistry::Member& m : members) {
            if (stopping_.load()) return;
            if (registry_->callOf(m.userId) != channelId) continue;  // Moved on since the list was taken.

            const quint64 perms = channelStands ? channelPermissions(ctx_, m.userId, QString::number(channelId)) : 0;
            if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, Connect)) {
                takeOut(m.userId, -1, channelStands ? QStringLiteral("permissions") : QStringLiteral("channel"));
                continue;
            }
            if (refreshGrants(m.userId)) changed = true;

            // A room they may no longer be in: back to the lobby.
            if (m.roomId != 0) {
                const std::optional<VoiceRooms::Room> room = rooms_->room(channelId, m.roomId);
                if (!room || !mayEnter(m.userId, *room, perms)) {
                    registry_->move(m.userId, channelId, 0, 0);
                    changed = true;
                }
            }

            // A talk mode no longer theirs ends.
            const Permission needs = m.talk == CallRegistry::Talk::Broadcast ? Broadcast
                                   : m.talk == CallRegistry::Talk::Whisper   ? Whisper
                                   : PrioritySpeaker;
            if (m.talk != CallRegistry::Talk::Normal && !hasPermission(perms, needs)) {
                registry_->setTalk(m.userId, CallRegistry::Talk::Normal, {}, {});
                changed = true;
            }
        }
        if (changed) announce(channelId);
    }
}

}
