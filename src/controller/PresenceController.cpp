#include "PresenceController.h"
#include "../model/Role.h"
#include "../network/SecureProtocol.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QTimer>
#include <algorithm>
#include <optional>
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

void PresenceController::userConnected(const User& user, model::SocketType socket) {
    emit userConnectedSignal(user);

    // A new connection has no roster at all, so it is sent one even if it
    // matches the last one sent. With rosters folded together that is a real
    // case: a departure and an arrival of the same account inside one
    // interval leave the roster as it was, and so does an invisible login.
    {
        std::lock_guard<std::mutex> lock(cacheMtx);
        freshSockets_.insert(socket);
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

void PresenceController::broadcastActiveUsers() {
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

void PresenceController::broadcastActiveUsersOrThrow() {
    QJsonArray activeUsersArray;
    QJsonArray inactiveUsersArray;
    std::set<uint64_t> shownOnline;

    // Copied out under the lock and decorated after it: every entry asks the
    // role service for its roles, and the accept thread and every connection
    // ending need this mutex meanwhile. One entry per account, however many
    // sessions it has: away only if every one of them is.
    struct Live { User user; bool everySessionAway; };
    std::vector<Live> live;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            if (client.user.username().isEmpty() || !client.user.isActive()) continue;
            const auto same = std::find_if(live.begin(), live.end(), [&client](const Live& l) {
                return l.user.userId() == client.user.userId();
            });
            if (same == live.end()) live.push_back({ client.user, client.away });
            else same->everySessionAway = same->everySessionAway && client.away;
        }
    }

    for (const Live& l : live) {
        // Invisible is listed below with everyone who is not connected,
        // exactly as they are: from the database, with nothing added.
        const std::optional<Presence> shown = shownPresence(l.user.presence(), l.everySessionAway);
        if (!shown) continue;

        QJsonObject entry = rosterEntry(l.user);
        entry["presence"] = presenceName(*shown);
        activeUsersArray.append(entry);
        shownOnline.insert(static_cast<uint64_t>(l.user.userId()));
    }

    for (const auto& user : context.userDatabase.getUsers()) {
        if (shownOnline.find(static_cast<uint64_t>(user.userId())) == shownOnline.end()) {
            inactiveUsersArray.append(rosterEntry(user));
        }
    }

    QJsonObject fullObj;
    fullObj["activeUsers"]   = activeUsersArray;
    fullObj["inactiveUsers"] = inactiveUsersArray;

    std::string fullJson = QJsonDocument(fullObj).toJson(QJsonDocument::Compact).toStdString();

    // Unchanged, it goes only to connections that have none yet.
    std::set<SocketType> onlyTo;
    bool unchanged = false;
    {
        std::lock_guard<std::mutex> lock(cacheMtx);
        unchanged = fullJson == cachedJson;
        if (unchanged && freshSockets_.empty()) return;
        if (unchanged) onlyTo = freshSockets_;
        cachedJson = fullJson;
        freshSockets_.clear();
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
            if (unchanged && onlyTo.find(client.socket) == onlyTo.end()) continue;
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

    // Each version serialised once, sealed for each recipient.
    const QByteArray adminJson = QByteArray::fromStdString(fullJson);
    const QByteArray otherJson = QJsonDocument(redactedObj).toJson(QJsonDocument::Compact);
    for (auto& channel : admins)
        if (channel->layer) channel->layer->sendSecureJson(channel->socket(), MAGIC_USER_LIST_UPDATE, 0, adminJson);
    for (auto& channel : others)
        if (channel->layer) channel->layer->sendSecureJson(channel->socket(), MAGIC_USER_LIST_UPDATE, 0, otherJson);
}

void PresenceController::refreshUserList() {
    QMetaObject::invokeMethod(this, "scheduleRoster", Qt::QueuedConnection);
}