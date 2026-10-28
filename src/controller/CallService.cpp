#include "CallService.h"

#include "handlers/HandlerSupport.h"
#include "../model/ChannelType.h"
#include "../model/Role.h"
#include "../network/SecureProtocol.h"

#include <QDateTime>
#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QThread>
#include <QThreadPool>
#include <stdexcept>

namespace synapsys::controller {

using namespace synapsys::model;
using services::CallRegistry;
using services::LiveKit;

namespace {
    const QString kSweepKey = QStringLiteral("calls.sweep");
}

CallService::CallService(ServerContext& ctx, services::UserDatabase& db)
    : ctx_(ctx),
      db_(db),
      liveKit_(std::make_unique<LiveKit>()),
      registry_(std::make_unique<CallRegistry>()) {
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    if (!q.exec(QStringLiteral("SELECT user_id, muted, deafened FROM call_moderation")))
        throw std::runtime_error("Calls: cannot read call_moderation: " + q.lastError().text().toStdString());

    while (q.next())
        registry_->setModeration(q.value(0).toULongLong(), { q.value(1).toBool(), q.value(2).toBool() });
}

CallService::~CallService() {
    stop();
}

void CallService::start() {
    if (liveKit_->enabled()) scheduleSweep();
}

void CallService::stop() {
    if (stopping_.exchange(true)) return;
    ctx_.services.scheduler.cancel(kSweepKey);

    // A sweep or a leave already on a worker finishes before what it uses goes.
    for (int waited = 0; (sweeping_.load() || leaving_.load() > 0) && waited < 200; ++waited) QThread::msleep(50);
}

quint8 CallService::grantsFor(uint64_t userId, uint64_t channelId, quint64 perms, bool& canSubscribe) const {
    const CallRegistry::Moderation mod = registry_->moderation(userId);
    canSubscribe = !mod.deafened;

    // A moderator's mute stops everything they send, streams included.
    if (mod.muted) return 0;

    quint8 sources = 0;
    if (hasPermission(perms, Speak)) sources |= LiveKit::Microphone;
    if (ctx_.messageController.channelType(channelId) == ChannelType::Streaming) {
        if (hasPermission(perms, ShareScreen)) sources |= LiveKit::ScreenShare;
        if (hasPermission(perms, Camera)) sources |= LiveKit::CameraVideo;
    }
    return sources;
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
        });
    }
    return out;
}

void CallService::announce(uint64_t channelId) {
    ctx_.messageController.broadcastToChannel({
        { "channelId", QString::number(channelId) },
        { "members", membersJson(channelId) },
    }, MAGIC_CALL_UPDATE, channelId);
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

void CallService::refreshGrants(uint64_t userId) {
    const std::optional<CallRegistry::Member> m = registry_->member(userId);
    const uint64_t channelId = registry_->callOf(userId);
    if (!m || channelId == 0) return;

    bool canSubscribe = true;
    const quint64 perms = channelPermissions(ctx_, userId, QString::number(channelId));
    const quint8 sources = grantsFor(userId, channelId, perms, canSubscribe);
    if (sources == m->sources && canSubscribe == m->canSubscribe) return;

    if (liveKit_->setPermissions(LiveKit::roomFor(channelId), LiveKit::identityFor(userId), sources, canSubscribe))
        registry_->setGrants(userId, sources, canSubscribe);
    else
        qWarning() << "Calls: LiveKit did not take a change of what someone may send.";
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

void CallService::sweep() {
    const uint64_t generation = ctx_.roles.generation();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (generation == sweptGeneration_ && now - lastFullSweepMs_ < kFullSweepMs) return;
    sweptGeneration_ = generation;
    lastFullSweepMs_ = now;

    for (const auto& [channelId, members] : registry_->calls()) {
        const bool channelStands = ctx_.messageController.channelExists(channelId)
            && ctx_.messageController.parentOf(channelId) == 0 && holdsCalls(ctx_.messageController.channelType(channelId));

        for (const CallRegistry::Member& m : members) {
            if (stopping_.load()) return;
            if (registry_->callOf(m.userId) != channelId) continue;  // Moved on since the list was taken.

            const quint64 perms = channelStands ? channelPermissions(ctx_, m.userId, QString::number(channelId)) : 0;
            if (!hasPermission(perms, ViewChannel) || !hasPermission(perms, Connect)) {
                takeOut(m.userId, -1, channelStands ? QStringLiteral("permissions") : QStringLiteral("channel"));
                continue;
            }
            refreshGrants(m.userId);
        }
    }
}

}
