#include "PresenceController.h"
#include "../model/Role.h"
#include "../network/SecureProtocol.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QTimer>
#include <set>
#include <utility>
#include <vector>

using synapsys::controller::PresenceController;
using namespace synapsys::model;

std::string PresenceController::cachedJson = "";
std::mutex PresenceController::cacheMtx;

PresenceController::PresenceController(ServerContext& context, QObject* parent)
    : QObject(parent), context(context) {}

void PresenceController::moveToWorkerThread(QThread* thread) {
    this->moveToThread(thread);
    thread->start();
}

void PresenceController::userConnected(const User& user) {
    emit userConnectedSignal(user);
    // A new connection has no roster at all, so the next one goes out even if
    // it matches the last one sent. With rosters folded together that is a
    // real case: a departure and an arrival of the same account inside one
    // interval leave the roster as it was.
    {
        std::lock_guard<std::mutex> lock(cacheMtx);
        cachedJson.clear();
    }
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}

void PresenceController::userDisconnected(const QString& username) {
    emit userDisconnectedSignal(username);
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}

void PresenceController::scheduleRoster() {
    // A roster is one read of every account and a frame to every connection.
    // The first change after a quiet spell goes out at once, so one login is
    // seen at once; the rest of a burst, a crowd arriving after a restart or
    // leaving together, is folded into one more at the end of the interval.
    if (!rosterTimer_) {
        rosterTimer_ = new QTimer(this);
        rosterTimer_->setSingleShot(true);
        connect(rosterTimer_, &QTimer::timeout, this, &PresenceController::sendRosterNow);
    }
    if (rosterTimer_->isActive()) return;

    const qint64 since = sinceLastRoster_.isValid() ? sinceLastRoster_.elapsed() : kRosterIntervalMs;
    if (since >= kRosterIntervalMs) sendRosterNow();
    else rosterTimer_->start(static_cast<int>(kRosterIntervalMs - since));
}

void PresenceController::sendRosterNow() {
    sinceLastRoster_.start();
    broadcastActiveUsers();
}

void PresenceController::broadcastActiveUsers() const {
    // Qt cannot carry an exception out of a queued slot: it aborts the process.
    // getUsers() below throws when the connection pool is saturated, so a
    // database that stops answering used to take the whole server with it. A
    // missed roster is recoverable; the next presence change sends a fresh one.
    try {
        broadcastActiveUsersOrThrow();
    } catch (const std::exception& e) {
        qWarning() << "Roster broadcast skipped:" << e.what();
    } catch (...) {
        qWarning() << "Roster broadcast skipped: non-standard exception";
    }
}

QJsonObject PresenceController::rosterEntry(const User& user) const {
    User decorated = user;
    const uint64_t id = static_cast<uint64_t>(user.userId());
    decorated.setRoles(context.roles.rolesOf(id));
    decorated.setRole(context.roles.topRole(id).name);
    QJsonObject entry = decorated.toJsonObject();
    // Which accounts are waiting to choose a password is between the server
    // and those accounts; the roster is everyone's.
    entry.remove("mustChangePassword");
    return entry;
}

void PresenceController::broadcastActiveUsersOrThrow() const {
    QJsonArray activeUsersArray;
    QJsonArray inactiveUsersArray;
    std::set<std::string> activeUsersSet;

    // Copied out under the lock and decorated after it: every entry asks the
    // role service for its roles, and the accept thread and every connection
    // ending need this mutex meanwhile.
    std::vector<User> live;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            if (!client.user.username().isEmpty() && client.user.isActive())
                live.push_back(client.user);
        }
    }
    for (const User& user : live) {
        activeUsersArray.append(rosterEntry(user));
        activeUsersSet.insert(user.username().toStdString());
    }

    for (const auto& user : context.userDatabase.getUsers()) {
        if (activeUsersSet.find(user.username().toStdString()) == activeUsersSet.end()) {
            inactiveUsersArray.append(rosterEntry(user));
        }
    }

    QJsonObject fullObj;
    fullObj["activeUsers"]   = activeUsersArray;
    fullObj["inactiveUsers"] = inactiveUsersArray;

    std::string fullJson = QJsonDocument(fullObj).toJson(QJsonDocument::Compact).toStdString();

    {
        std::lock_guard<std::mutex> lock(cacheMtx);
        if (fullJson == cachedJson) return;
        cachedJson = fullJson;
    }

    auto redact = [](const QJsonArray& arr) {
        QJsonArray out;
        for (const auto& v : arr) {
            QJsonObject o = v.toObject();
            o.remove("accountId");
            out.append(o);
        }
        return out;
    };

    QJsonObject redactedObj;
    redactedObj["activeUsers"]   = redact(activeUsersArray);
    redactedObj["inactiveUsers"] = redact(inactiveUsersArray);

    // Held by shared_ptr for the same reason broadcastPayload does: these are
    // used after the lock is released, and a connection may end meanwhile.
    std::vector<std::pair<std::shared_ptr<model::ClientChannel>, uint64_t>> targets;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            auto it = context.state.channels.find(client.socket);
            if (it == context.state.channels.end() || !it->second || !it->second->usable()) continue;
            targets.emplace_back(it->second, static_cast<uint64_t>(client.user.userId()));
        }
    }

    // Live, from memory: who may see account ids is a permission. Asked after
    // the lock is dropped, for the same reason as the entries above.
    std::vector<std::shared_ptr<model::ClientChannel>> admins, others;
    for (const auto& [channel, userId] : targets) {
        if (hasPermission(context.roles.serverPermissions(userId), ViewAccountIds))
            admins.push_back(channel);
        else
            others.push_back(channel);
    }

    for (auto& channel : admins)
        context.messageController.sendSecure(channel->socket(), channel->layer.get(), MAGIC_USER_LIST_UPDATE, 0, fullObj);
    for (auto& channel : others)
        context.messageController.sendSecure(channel->socket(), channel->layer.get(), MAGIC_USER_LIST_UPDATE, 0, redactedObj);
}

void PresenceController::refreshUserList() {
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}