#include "src/controller/CallService.h"
#include "src/controller/handlers/WatchHandler.h"

#include "src/controller/handlers/HandlerSupport.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/shared/SecureProtocol.h"
#include "src/services/RowSeal.h"

#include <QDateTime>
#include <QDebug>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QThread>
#include <QThreadPool>
#include <algorithm>
#include <stdexcept>

namespace synapsys::controller {

using namespace synapsys::model;
using services::CallRegistry;
using services::LiveKit;
using services::VoiceRooms;
namespace rowseal = services::rowseal;

namespace {
    const QString kSweepKey = QStringLiteral("calls.sweep");

    /** @return The scheduler's key for the folded announcement of @p channelId's roster. */
    QString foldKey(uint64_t channelId) {
        return QStringLiteral("calls.announce:") + QString::number(channelId);
    }
}

CallService::CallService(ServerContext& ctx, services::UserDatabase& db)
    : ctx_(ctx),
      db_(db),
      liveKit_(std::make_unique<LiveKit>()),
      registry_(std::make_unique<CallRegistry>()),
      rooms_(std::make_unique<VoiceRooms>()) {
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    const auto select = [](const QString& table) {
        return QStringLiteral("SELECT %1 FROM %2").arg(rowseal::selectList(table), table);
    };

    // A row without the server's seal is left out, as if it were not there:
    // a room whose own row fails is gone, and a role row that fails is one
    // role fewer on its room.
    if (!q.exec(select(QStringLiteral("call_moderation"))))
        throw std::runtime_error("Calls: cannot read call_moderation: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("call_moderation"), q.record())) continue;
        registry_->setModeration(q.value("user_id").toULongLong(),
                                 { q.value("muted").toBool(), q.value("deafened").toBool(), q.value("set_by").toULongLong() });
    }

    // Voice settings and rooms. What is out of bounds was not written by this
    // server: such settings fall back to the defaults, such rooms are left out.
    if (!q.exec(select(QStringLiteral("voice_settings"))))
        throw std::runtime_error("Calls: cannot read voice_settings: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("voice_settings"), q.record())) continue;
        const VoiceRooms::Settings settings{ q.value("bitrate_kbps").toInt(), q.value("temp_rooms").toBool(),
                                             q.value("max_rooms").toInt(), q.value("default_limit").toInt(),
                                             q.value("video_cap").toInt(), q.value("max_streams").toInt() };
        if (VoiceRooms::validSettings(settings)) rooms_->setSettings(q.value("channel_id").toULongLong(), settings);
    }

    QHash<uint64_t, QVector<quint64>> roomRoles;
    if (!q.exec(select(QStringLiteral("voice_room_roles"))))
        throw std::runtime_error("Calls: cannot read voice_room_roles: " + q.lastError().text().toStdString());

    while (q.next())
        if (rowseal::verify(QStringLiteral("voice_room_roles"), q.record()))
            roomRoles[q.value("room_id").toULongLong()].append(q.value("role_id").toULongLong());

    QHash<uint64_t, QVector<quint64>> speakerRoles;
    if (!q.exec(select(QStringLiteral("voice_room_speakers"))))
        throw std::runtime_error("Calls: cannot read voice_room_speakers: " + q.lastError().text().toStdString());

    while (q.next())
        if (rowseal::verify(QStringLiteral("voice_room_speakers"), q.record()))
            speakerRoles[q.value("room_id").toULongLong()].append(q.value("role_id").toULongLong());

    if (!q.exec(select(QStringLiteral("voice_rooms"))))
        throw std::runtime_error("Calls: cannot read voice_rooms: " + q.lastError().text().toStdString());

    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("voice_rooms"), q.record())) continue;
        VoiceRooms::Room room;
        room.id = q.value("room_id").toULongLong();
        room.channelId = q.value("channel_id").toULongLong();
        room.name = q.value("name").toString();
        room.limit = q.value("people_limit").toInt();
        room.pushToTalkOnly = q.value("ptt_only").toBool();
        room.position = q.value("position").toInt();
        room.createdBy = q.value("created_by").toULongLong();
        room.rolesGone = q.value("roles_gone").toBool();
        room.roles = roomRoles.value(room.id);
        room.stage = q.value("stage").toBool();
        room.maxSpeakers = q.value("max_speakers").toInt();
        room.hands = q.value("raise_hands").toBool();
        room.speakerRoles = speakerRoles.value(room.id);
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

    // Announcements waiting out their fold are dropped: nobody is left to tell.
    {
        std::lock_guard<std::mutex> lock(announceMutex_);
        for (auto it = folds_.cbegin(); it != folds_.cend(); ++it)
            if (it->pending) ctx_.services.scheduler.cancel(foldKey(it.key()));
    }

    // A sweep or a leave already on a worker finishes before what it uses goes.
    for (int waited = 0; (sweeping_.load() || leaving_.load() > 0) && waited < 200; ++waited) QThread::msleep(50);
}

quint8 CallService::grantsFor(uint64_t userId, uint64_t channelId, quint64 perms, bool& canSubscribe, const Wants& wants) const {
    const CallRegistry::Moderation mod = registry_->moderation(userId);
    canSubscribe = !mod.deafened;

    // A moderator's mute stops everything they send, streams included.
    if (mod.muted) return 0;

    // Only what they asked for: a stream is granted when it starts (setStream()), never with the ticket.
    // On a stage room's floor nobody is heard: only its speakers get a microphone.
    quint8 sources = 0;
    if (wants.voice && hasPermission(perms, Speak) && !inAudience(userId, channelId)) sources |= LiveKit::Microphone;
    const ChannelType type = ctx_.messageController.channelType(channelId);
    if (type == ChannelType::Streaming) {
        if (wants.screen && hasPermission(perms, ShareScreen)) sources |= LiveKit::ScreenShare;
        if (wants.camera && hasPermission(perms, Camera)) sources |= LiveKit::CameraVideo;
    } else if (type == ChannelType::Voice) {
        // A voice room's one screen, from someone its room hears.
        if (wants.screen && hasPermission(perms, ShareScreen) && !inAudience(userId, channelId)) sources |= LiveKit::ScreenShare;
    }
    return sources;
}

QString CallService::setStream(uint64_t userId, uint64_t channelId, bool screen, bool camera, const QString& title, quint64 perms) {
    // The cap is the channel's: a slow LiveKit holds up its streams, not every channel's.
    const std::shared_ptr<std::mutex> channelLock = streamLock(channelId);
    std::lock_guard<std::mutex> order(*channelLock);
    const std::optional<CallRegistry::Member> m = registry_->member(userId);
    if (!m || registry_->callOf(userId) != channelId) return QStringLiteral("NOT_IN_CALL");

    // Each part needs its permission, and a moderator's mute stops both. A voice channel takes a screen only.
    const bool live = screen || camera;
    const ChannelType type = ctx_.messageController.channelType(channelId);
    const bool voiceRoom = type == ChannelType::Voice;
    if ((type != ChannelType::Streaming && !voiceRoom) || (voiceRoom && camera)
        || (screen && !hasPermission(perms, ShareScreen)) || (camera && !hasPermission(perms, Camera))
        || (live && registry_->moderation(userId).muted))
        return QStringLiteral("FORBIDDEN");

    if (voiceRoom) {
        // One screen per room, from someone its room hears: a stage's audience only listens.
        if (screen && inAudience(userId, channelId)) return QStringLiteral("FORBIDDEN");
        if (screen && !m->screen && registry_->roomSharer(channelId, m->roomId, userId) != 0)
            return QStringLiteral("ROOM_SHARE_TAKEN");
    } else if (live && !m->live() && registry_->liveCount(channelId) >= rooms_->settings(channelId).maxStreams) {
        // A newcomer to the live ones needs a free place.
        return QStringLiteral("STREAMS_FULL");
    }

    // LiveKit first: what it refuses is not shown as live.
    bool canSubscribe = true;
    const quint8 sources = grantsFor(userId, channelId, perms, canSubscribe, { m->voice, screen, camera });
    if ((sources != m->sources || canSubscribe != m->canSubscribe)
        && !liveKit_->setPermissions(LiveKit::roomFor(channelId), LiveKit::identityFor(userId), sources, canSubscribe))
        return QStringLiteral("VOICE_UNAVAILABLE");

    registry_->setGrants(userId, sources, canSubscribe);

    // A room's screen starts only if its sharer is still in the room checked and it is still free:
    // a move during the wait for LiveKit could have brought them where someone else shares.
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (voiceRoom && screen && !m->screen) {
        if (!registry_->startRoomScreen(userId, m->roomId, now)) {
            refreshGrants(userId);  // The grant just given goes again.
            return QStringLiteral("ROOM_SHARE_TAKEN");
        }

        // Sent down to a stage's audience meanwhile: they only listen there.
        if (inAudience(userId, channelId)) {
            registry_->setStream(userId, false, false, QString(), now);
            refreshGrants(userId);
            return QStringLiteral("FORBIDDEN");
        }
        announce(channelId);
        return {};
    }
    registry_->setStream(userId, screen, camera, voiceRoom ? QString() : title, now);
    announce(channelId);
    return {};
}

QString CallService::setWatching(uint64_t userId, uint64_t watched) {
    const uint64_t channelId = registry_->callOf(userId);
    if (channelId == 0) return QStringLiteral("NOT_IN_CALL");
    if (ctx_.messageController.channelType(channelId) != ChannelType::Voice) return QStringLiteral("FORBIDDEN");

    // Only a screen shown in one's own room.
    if (watched != 0) {
        const std::optional<CallRegistry::Member> me = registry_->member(userId);
        const std::optional<CallRegistry::Member> them = registry_->member(watched);
        if (watched == userId || !me || !them || registry_->callOf(watched) != channelId || !them->screen
            || them->roomId != me->roomId)
            return QStringLiteral("NOT_SHARING");
    }
    if (registry_->setWatching(userId, watched)) announce(channelId);
    return {};
}

std::shared_ptr<std::mutex> CallService::streamLock(uint64_t channelId) {
    std::lock_guard<std::mutex> lock(streamLocksMutex_);

    // A lock nobody holds or waits on goes, so the table is as big as the starts going on.
    for (auto it = streamLocks_.begin(); it != streamLocks_.end();)
        it = it.value().use_count() == 1 && it.key() != channelId ? streamLocks_.erase(it) : std::next(it);

    std::shared_ptr<std::mutex>& own = streamLocks_[channelId];
    if (!own) own = std::make_shared<std::mutex>();
    return own;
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
    const std::vector<CallRegistry::Member> members = registry_->members(channelId);

    // Watching counts only while that screen is still shown in the watcher's room.
    QHash<uint64_t, uint64_t> sharedIn;
    for (const CallRegistry::Member& m : members)
        if (m.screen) sharedIn.insert(m.userId, m.roomId);

    for (const CallRegistry::Member& m : members) {
        const CallRegistry::Moderation mod = registry_->moderation(m.userId);
        // Only what differs from the default a reader takes (false, 0, empty; voice on): the list goes to everyone
        // who sees the channel on every change, and with a full call most of each entry would say nothing.
        QJsonObject o{ { "id", QString::number(m.userId) } };
        const auto flag = [&o](const char* key, bool on) { if (on) o[QLatin1String(key)] = true; };
        flag("muted", m.muted);
        flag("deafened", m.deafened);
        flag("serverMuted", mod.muted);
        flag("serverDeafened", mod.deafened);
        if (m.roomId != 0) o["room"] = QString::number(m.roomId);
        flag("broadcasting", m.talk == CallRegistry::Talk::Broadcast);
        flag("priority", m.talk == CallRegistry::Talk::Priority);
        if (!m.voice) o["voice"] = false;
        flag("screen", m.screen);
        flag("camera", m.camera);
        if (!m.title.isEmpty()) o["title"] = m.title;
        if (m.liveSinceMs != 0) o["liveSince"] = m.liveSinceMs;
        if (const auto shared = sharedIn.constFind(m.watching); m.watching != 0 && shared != sharedIn.cend() && *shared == m.roomId)
            o["watching"] = QString::number(m.watching);
        flag("stage", m.onStage);
        flag("stageRole", m.stageByRole);
        if (m.handSinceMs != 0) o["hand"] = m.handSinceMs;
        out.append(o);
    }
    return out;
}

void CallService::announce(uint64_t channelId) {
    if (!stopping_.load()) {
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        std::lock_guard<std::mutex> lock(announceMutex_);

        // Calls that went quiet are forgotten, so the table is as big as the calls going on.
        if (folds_.size() > 32) {
            for (auto it = folds_.begin(); it != folds_.end();)
                it = !it->pending && now - it->lastMs > 10000 ? folds_.erase(it) : std::next(it);
        }

        // A burst (a key held down, a room filling) is one roster, not one for each change.
        Fold& fold = folds_[channelId];
        if (fold.pending) return;

        if (now - fold.lastMs < kAnnounceFoldMs) {
            fold.pending = true;
            ctx_.services.scheduler.at(fold.lastMs + kAnnounceFoldMs, foldKey(channelId), [this, channelId] {
                leaving_.fetch_add(1);
                if (stopping_.load()) {
                    leaving_.fetch_sub(1);
                    return;
                }

                {
                    std::lock_guard<std::mutex> lock(announceMutex_);
                    Fold& due = folds_[channelId];
                    due.pending = false;
                    due.lastMs = QDateTime::currentMSecsSinceEpoch();
                }

                // On a worker: the scheduler's one thread has other jobs to keep.
                QThreadPool::globalInstance()->start([this, channelId] {
                    if (!stopping_.load()) sendAnnounce(channelId);
                    leaving_.fetch_sub(1);
                });
            });
            return;
        }
        fold.lastMs = now;
    }

    sendAnnounce(channelId);
}

void CallService::sendAnnounce(uint64_t channelId) {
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

    // A whisper never reaches someone who blocked the whisperer, or was blocked by them.
    const auto blocked = [this](uint64_t a, uint64_t b) {
        return ctx_.services.blocks.between(a, b) != services::BlockList::Between::None;
    };

    std::vector<std::pair<uint64_t, QJsonObject>> routes;
    for (const auto& [userId, route] : registry_->reroute(channelId, blocked)) {
        routes.emplace_back(userId, QJsonObject{
            { "channelId", QString::number(channelId) },
            { "audience", ids(route.audience) },
            { "sources", ids(route.sources) },
            { "whisperers", ids(route.whisperers) },
            { "priority", ids(route.priority) },
        });
    }
    sendToUsers(ctx_, MAGIC_CALL_ROUTE, routes);
}

QJsonObject CallService::roomsJson(uint64_t channelId) const {
    const VoiceRooms::Settings settings = rooms_->settings(channelId);
    QJsonArray rooms;
    for (const VoiceRooms::Room& r : rooms_->rooms(channelId)) {
        QJsonArray roles;
        for (quint64 role : r.roles) roles.append(QString::number(role));
        QJsonObject room{
            { "id", QString::number(r.id) },
            { "name", r.name },
            { "limit", r.limit },
            { "roles", roles },
            { "pttOnly", r.pushToTalkOnly },
            { "temporary", r.temporary },
            { "createdBy", QString::number(r.createdBy) },
        };
        if (r.stage) {
            QJsonArray speakers;
            for (quint64 role : r.speakerRoles) speakers.append(QString::number(role));
            room["stage"] = true;
            room["speakerRoles"] = speakers;
            room["maxSpeakers"] = r.maxSpeakers;
            room["hands"] = r.hands;
        }
        rooms.append(room);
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
    if (room.id == 0 || hasPermission(perms, ManageChannels)) return true;

    // A room kept to roles that are all gone stays shut, not open to everyone.
    if (room.rolesGone) return false;
    if (room.roles.isEmpty()) return true;

    const QVector<quint64> held = ctx_.roles.rolesOf(userId);
    for (quint64 role : room.roles)
        if (held.contains(role)) return true;
    return false;
}

QString CallService::saveRoom(const VoiceRooms::Room& wanted, bool isNew) {
    std::lock_guard<std::mutex> order(roomWrites_);

    // The limits are checked with the write, so saves at the same moment cannot all pass them.
    VoiceRooms::Room room = wanted;
    if (isNew) {
        const std::vector<VoiceRooms::Room> existing = rooms_->rooms(room.channelId);
        const bool ownTemporary = std::any_of(existing.cbegin(), existing.cend(), [&room](const VoiceRooms::Room& r) {
            return r.temporary && r.createdBy == room.createdBy;
        });
        const int most = std::min(rooms_->settings(room.channelId).maxRooms, VoiceRooms::kMaxRooms);
        if (static_cast<int>(existing.size()) >= most || (room.temporary && ownTemporary)) return QStringLiteral("TOO_MANY_ROOMS");

        if (!room.temporary) room.position = rooms_->nextPosition(room.channelId);
    }

    if (!room.temporary) {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        // An update leaves the room's place and maker as they are: sealed again only if the row held.
        const QVariantMap byRoom{ { QStringLiteral(":id"), QVariant::fromValue<quint64>(room.id) } };
        rowseal::Hold hold;
        const bool held = isNew || hold.read(db, QStringLiteral("voice_rooms"), QStringLiteral("room_id = :id"), byRoom);

        QSqlQuery q(db);
        q.prepare(isNew
            ? QStringLiteral("INSERT INTO voice_rooms (room_id, channel_id, name, people_limit, ptt_only, position, created_by, roles_gone, "
                             "stage, max_speakers, raise_hands) VALUES (:id, :c, :n, :l, :p, :pos, :by, :gone, :st, :ms, :h)")
            : QStringLiteral("UPDATE voice_rooms SET name = :n, people_limit = :l, ptt_only = :p, roles_gone = :gone, "
                             "stage = :st, max_speakers = :ms, raise_hands = :h WHERE room_id = :id AND channel_id = :c"));
        q.bindValue(":id", QVariant::fromValue<quint64>(room.id));
        q.bindValue(":c", QVariant::fromValue<quint64>(room.channelId));
        q.bindValue(":n", room.name);
        q.bindValue(":l", room.limit);
        q.bindValue(":p", room.pushToTalkOnly ? 1 : 0);
        q.bindValue(":gone", room.rolesGone ? 1 : 0);
        q.bindValue(":st", room.stage ? 1 : 0);
        q.bindValue(":ms", room.maxSpeakers);
        q.bindValue(":h", room.hands ? 1 : 0);
        if (isNew) {
            q.bindValue(":pos", room.position);
            q.bindValue(":by", QVariant::fromValue<quint64>(room.createdBy));
        }
        bool ok = held && q.exec();

        ok = ok && rowseal::deleteRows(db, QStringLiteral("voice_room_roles"), QStringLiteral("room_id = :id"), byRoom);

        for (quint64 role : room.roles) {
            QSqlQuery add(db);
            add.prepare(QStringLiteral("INSERT INTO voice_room_roles (room_id, role_id) VALUES (:id, :r)"));
            add.bindValue(":id", QVariant::fromValue<quint64>(room.id));
            add.bindValue(":r", QVariant::fromValue<quint64>(role));
            ok = ok && add.exec();
        }

        // The roles that go straight on its stage, likewise replaced whole.
        ok = ok && rowseal::deleteRows(db, QStringLiteral("voice_room_speakers"), QStringLiteral("room_id = :id"), byRoom);
        for (quint64 role : room.speakerRoles) {
            QSqlQuery add(db);
            add.prepare(QStringLiteral("INSERT INTO voice_room_speakers (room_id, role_id) VALUES (:id, :r)"));
            add.bindValue(":id", QVariant::fromValue<quint64>(room.id));
            add.bindValue(":r", QVariant::fromValue<quint64>(role));
            ok = ok && add.exec();
        }

        // The room and its role rows are sealed by its id before anyone else sees them.
        ok = ok && (isNew ? rowseal::reseal(db, QStringLiteral("voice_rooms"), QStringLiteral("room_id = :id"), byRoom)
                          : hold.reseal(db));
        for (const char* table : { "voice_room_roles", "voice_room_speakers" })
            ok = ok && rowseal::reseal(db, QString::fromLatin1(table), QStringLiteral("room_id = :id"), byRoom);

        if (!ok || !db.commit()) {
            qWarning() << "Calls: a room was not saved:" << q.lastError().text();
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
            // Its role rows go with it by cascade: deleteRows tells the anchor of them too.
            auto guard = db_.acquire();
            QSqlDatabase& db = guard.db();
            const bool removed = db.transaction()
                                 && rowseal::deleteRows(db, QStringLiteral("voice_rooms"), QStringLiteral("room_id = :id"),
                                                        { { QStringLiteral(":id"), QVariant::fromValue<quint64>(roomId) } })
                                 && db.commit();
            if (!removed) {
                db.rollback();
                qWarning() << "Calls: a room was not removed";
                return QStringLiteral("SERVER_ERROR");
            }
        }
        rooms_->remove(channelId, roomId);
    }

    // Nobody stays in a room that is gone, nor whispers to it; off a stage's floor, the lobby gives back their microphone.
    for (uint64_t moved : registry_->emptyRoom(channelId, roomId)) refreshGrants(moved);
    announce(channelId);
    announceRooms(channelId);
    return {};
}

QString CallService::saveSettings(uint64_t channelId, const VoiceRooms::Settings& s) {
    std::lock_guard<std::mutex> order(roomWrites_);
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) {
            qWarning() << "Calls: voice settings were not saved:" << db.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }

        QSqlQuery q(db);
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
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }

        // Every sealed column is written, so the row is sealed whole.
        if (!rowseal::reseal(db, QStringLiteral("voice_settings"), QStringLiteral("channel_id = :c"),
                             { { QStringLiteral(":c"), QVariant::fromValue<quint64>(channelId) } })
            || !db.commit()) {
            db.rollback();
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

    // One pass over the connections for all of them, not one for each.
    std::vector<std::pair<uint64_t, QJsonObject>> bodies;
    bodies.reserve(to.size());
    for (uint64_t userId : to) bodies.emplace_back(userId, body);
    sendToUsers(ctx_, MAGIC_CALL_KEY, bodies);
}

void CallService::afterDeparture(const CallRegistry::Departure& left, uint64_t userId) {
    if (left.channelId == 0) return;

    // Out of its Watch together too: the host leaving ends it.
    watch::departed(ctx_, left.channelId, userId);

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

    afterDeparture(left, userId);
    return left.channelId;
}

QString CallService::setModeration(uint64_t userId, const CallRegistry::Moderation& wanted, uint64_t byUserId) {
    std::lock_guard<std::mutex> order(moderationWrites_);

    // Whoever outranks the other stays the setter: adding to a higher one's mute must not let the lower lift it.
    const CallRegistry::Moderation before = registry_->moderation(userId);
    CallRegistry::Moderation m = wanted;
    m.setBy = (before.muted || before.deafened) && before.setBy != 0 && !mayModerateAuthor(ctx_, byUserId, before.setBy)
                  ? before.setBy : byUserId;

    // Kept first, so memory never says more than the database.
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) {
            qWarning() << "Calls: could not save a mute:" << db.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }

        const bool keeping = m.muted || m.deafened;
        const QVariantMap byUser{ { QStringLiteral(":u"), QVariant::fromValue<quint64>(userId) } };
        bool saved;
        if (keeping) {
            QSqlQuery q(db);
            q.prepare(QStringLiteral(
                "INSERT INTO call_moderation (user_id, muted, deafened, set_by, set_ms) VALUES (:u, :m, :d, :by, :at) "
                "ON DUPLICATE KEY UPDATE muted = VALUES(muted), deafened = VALUES(deafened), "
                "set_by = VALUES(set_by), set_ms = VALUES(set_ms)"));
            q.bindValue(":m", m.muted ? 1 : 0);
            q.bindValue(":d", m.deafened ? 1 : 0);
            q.bindValue(":by", QVariant::fromValue<quint64>(m.setBy));
            q.bindValue(":at", QDateTime::currentMSecsSinceEpoch());
            q.bindValue(":u", QVariant::fromValue<quint64>(userId));
            saved = q.exec();
            if (!saved) qWarning() << "Calls: could not save a mute:" << q.lastError().text();

            // Every sealed column is written, so the row is sealed whole.
            saved = saved && rowseal::reseal(db, QStringLiteral("call_moderation"), QStringLiteral("user_id = :u"), byUser);
        } else {
            // A lifted mute is a deleted row, told to the anchor before it goes.
            saved = rowseal::deleteRows(db, QStringLiteral("call_moderation"), QStringLiteral("user_id = :u"), byUser);
            if (!saved) qWarning() << "Calls: could not lift a mute";
        }

        if (!saved || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    registry_->setModeration(userId, m);
    return {};
}

bool CallService::inAudience(uint64_t userId, uint64_t channelId) const {
    const std::optional<CallRegistry::Member> m = registry_->member(userId);
    if (!m || m->roomId == 0 || m->onStage) return false;
    const std::optional<VoiceRooms::Room> room = rooms_->room(channelId, m->roomId);
    return room && room->stage;
}

bool CallService::isSpeakerOf(uint64_t userId, const VoiceRooms::Room& room, quint64 perms) const {
    if (!hasPermission(perms, Speak)) return false;
    if (ctx_.roles.isOwner(userId)) return true;

    const QVector<quint64> held = ctx_.roles.rolesOf(userId);
    return std::any_of(room.speakerRoles.cbegin(), room.speakerRoles.cend(), [&held](quint64 r) { return held.contains(r); });
}

bool CallService::settleStage(uint64_t userId, uint64_t channelId, const CallRegistry::Member& m, quint64 perms) {
    const std::optional<VoiceRooms::Room> room = m.roomId == 0 ? std::nullopt : rooms_->room(channelId, m.roomId);

    // Out of a stage room, nothing of one stays.
    if (!room || !room->stage) {
        if (!m.onStage && m.handSinceMs == 0) return false;
        registry_->setStage(userId, false, false, false);
        return true;
    }

    // A speaker role, with Speak, is a seat on the stage: taken while one is free, unless they went down since coming in.
    // The owner is a speaker of every stage, whatever its roles, and has a seat even on a full one: no setting changes that.
    const bool owner = ctx_.roles.isOwner(userId);
    const bool byRole = isSpeakerOf(userId, *room, perms);

    if (m.onStage) {
        // Without Speak nobody stays up; without the role, nobody who was up for it.
        if (!hasPermission(perms, Speak) || (m.stageByRole && !byRole)) {
            registry_->setStage(userId, false, false, false);
            return true;
        }
        return false;
    }
    if (byRole && !m.keptDown && registry_->trySetStage(userId, channelId, room->id, room->maxSpeakers, true, owner)) return true;
    return false;
}

CallService::GrantRefresh CallService::refreshGrants(uint64_t userId) {
    GrantRefresh result;
    std::optional<CallRegistry::Member> m = registry_->member(userId);
    const uint64_t channelId = registry_->callOf(userId);
    if (!m || channelId == 0) return result;

    // What they show and may no longer: a lost permission, or a moderator's mute.
    const quint64 perms = channelPermissions(ctx_, userId, QString::number(channelId));
    if (settleStage(userId, channelId, *m, perms)) {
        result.changed = true;
        m = registry_->member(userId);
        if (!m) return result;
    }
    const bool muted = registry_->moderation(userId).muted;
    const bool screen = m->screen && !muted && hasPermission(perms, ShareScreen) && !inAudience(userId, channelId);
    const bool camera = m->camera && !muted && hasPermission(perms, Camera);
    const bool trimmed = screen != m->screen || camera != m->camera;
    if (trimmed) registry_->setStream(userId, screen, camera, m->title, QDateTime::currentMSecsSinceEpoch());
    result.changed = result.changed || trimmed;

    bool canSubscribe = true;
    const quint8 sources = grantsFor(userId, channelId, perms, canSubscribe, { m->voice, screen, camera });
    if (sources == m->sources && canSubscribe == m->canSubscribe) return result;

    // A mute LiveKit never heard of is no mute: once more at once, then the sweep keeps trying.
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (liveKit_->setPermissions(LiveKit::roomFor(channelId), LiveKit::identityFor(userId), sources, canSubscribe)) {
            registry_->setGrants(userId, sources, canSubscribe);
            return result;
        }
    }

    qWarning() << "Calls: LiveKit did not take a change of what someone may send.";
    result.told = false;
    retryGrantsSoon(userId);
    return result;
}

void CallService::refreshGrantsLater(std::vector<uint64_t> userIds, uint64_t channelId) {
    if (userIds.empty() || stopping_.load()) return;

    // The sweep's wait on workers covers this too, so nothing runs on what stop() takes away.
    leaving_.fetch_add(1);
    QThreadPool::globalInstance()->start([this, userIds = std::move(userIds), channelId] {
        for (uint64_t userId : userIds) {
            if (stopping_.load()) break;
            refreshGrants(userId);
        }
        if (!stopping_.load()) announce(channelId);
        leaving_.fetch_sub(1);
    });
}

bool CallService::allowStageFlip(uint64_t roomId) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    std::lock_guard<std::mutex> lock(flipMutex_);

    // Entries older than the wait are of no use: the table is as big as the switches of the last few seconds.
    for (auto it = stageFlips_.begin(); it != stageFlips_.end();)
        it = now - it.value() >= kStageFlipMs ? stageFlips_.erase(it) : std::next(it);

    if (stageFlips_.contains(roomId)) return false;
    stageFlips_.insert(roomId, now);
    return true;
}

void CallService::retryGrantsSoon(uint64_t userId) {
    std::lock_guard<std::mutex> lock(retryMutex_);
    if (grantRetries_.size() < 4096) grantRetries_.insert(userId, grantRetries_.value(userId, 0));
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

    // Not while a room is being saved: a copy taken here must not replace what the save just put.
    std::lock_guard<std::mutex> order(roomWrites_);

    for (uint64_t channelId : rooms_->channels()) {
        // A streaming channel holds calls too, and keeps its settings; only a voice channel has rooms.
        const bool exists = ctx_.messageController.channelExists(channelId) && ctx_.messageController.parentOf(channelId) == 0;
        const ChannelType type = exists ? ctx_.messageController.channelType(channelId) : ChannelType::Text;
        const bool stands = exists && holdsCalls(type);
        const bool hasRooms = stands && type == ChannelType::Voice;

        if (!stands || (!hasRooms && rooms_->count(channelId) > 0)) {
            {
                auto guard = db_.acquire();
                QSqlDatabase& db = guard.db();
                const QVariantMap byChannel{ { QStringLiteral(":c"), QVariant::fromValue<quint64>(channelId) } };
                const bool removed = db.transaction()
                                     && rowseal::deleteRows(db, QStringLiteral("voice_rooms"), QStringLiteral("channel_id = :c"), byChannel)
                                     && (stands || rowseal::deleteRows(db, QStringLiteral("voice_settings"), QStringLiteral("channel_id = :c"), byChannel))
                                     && db.commit();
                if (!removed) {
                    db.rollback();
                    qWarning() << "Calls: a gone channel's rooms were not removed";
                }
            }

            if (!stands) {
                rooms_->dropChannel(channelId);
            } else {
                for (const VoiceRooms::Room& room : rooms_->rooms(channelId)) rooms_->remove(channelId, room.id);
            }
            continue;
        }
        if (!hasRooms) continue;

        // The database lets a deleted role go from its rooms; memory follows. A room whose
        // every role went must not become everyone's: it stays shut until it is saved again.
        for (VoiceRooms::Room room : rooms_->rooms(channelId)) {
            const qsizetype before = room.roles.size();
            room.roles.removeIf([&roleIds](quint64 role) { return !roleIds.contains(role); });
            if (room.roles.size() == before) continue;

            // Kept first, so memory never says more than the database: a restart must not open the room.
            if (room.roles.isEmpty()) {
                if (!room.temporary) {
                    auto guard = db_.acquire();
                    QSqlDatabase& db = guard.db();
                    const QVariant id = QVariant::fromValue<quint64>(room.id);
                    const QVariantMap byRoom{ { QStringLiteral(":id"), id } };
                    QSqlQuery mark(db);
                    mark.prepare(QStringLiteral("UPDATE voice_rooms SET roles_gone = 1 WHERE room_id = :id"));
                    mark.bindValue(":id", id);
                    rowseal::Hold hold;
                    const bool marked = db.transaction()
                                     && hold.read(db, QStringLiteral("voice_rooms"), QStringLiteral("room_id = :id"), byRoom)
                                     && mark.exec() && hold.reseal(db) && db.commit();
                    if (!marked) {
                        qWarning() << "Calls: a room left without roles was not marked:" << mark.lastError().text();
                        db.rollback();
                        continue;  // Memory keeps the old roles, which nobody holds: shut all the same; tried again at the next sweep.
                    }
                }
                room.rolesGone = true;
            }
            rooms_->put(room);
        }
    }
}

void CallService::sweep() {
    expireRooms();

    // Whoever LiveKit did not take a change for gets another try, a few in all, before the full sweep's turn.
    QHash<uint64_t, int> retries;
    {
        std::lock_guard<std::mutex> lock(retryMutex_);
        retries.swap(grantRetries_);
    }
    for (auto it = retries.cbegin(); it != retries.cend(); ++it) {
        if (stopping_.load()) return;

        const uint64_t channelId = registry_->callOf(it.key());
        if (channelId == 0) continue;

        const GrantRefresh refreshed = refreshGrants(it.key());
        if (!refreshed.told) {
            std::lock_guard<std::mutex> lock(retryMutex_);
            if (it.value() + 1 < kGrantRetries) grantRetries_.insert(it.key(), it.value() + 1);
            else grantRetries_.remove(it.key());
        }
        if (refreshed.changed) announce(channelId);
    }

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
            if (refreshGrants(m.userId).changed) changed = true;

            // A room they may no longer be in: back to the lobby.
            if (m.roomId != 0) {
                const std::optional<VoiceRooms::Room> room = rooms_->room(channelId, m.roomId);
                if (!room || !mayEnter(m.userId, *room, perms)) {
                    registry_->move(m.userId, channelId, 0, 0);
                    refreshGrants(m.userId);
                    changed = true;
                }
            }

            // A talk mode no longer theirs ends; nobody in a stage's audience has any.
            const Permission needs = m.talk == CallRegistry::Talk::Broadcast ? Broadcast
                                   : m.talk == CallRegistry::Talk::Whisper   ? Whisper
                                   : PrioritySpeaker;
            if (m.talk != CallRegistry::Talk::Normal && (!hasPermission(perms, needs) || inAudience(m.userId, channelId))) {
                registry_->setTalk(m.userId, CallRegistry::Talk::Normal, {}, {});
                changed = true;
            }
        }
        if (changed) announce(channelId);
    }
}

}
