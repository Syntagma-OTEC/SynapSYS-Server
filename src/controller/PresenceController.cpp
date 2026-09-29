#include "PresenceController.h"
#include "../model/Role.h"
#include "../network/SecureProtocol.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <set>

using synapsys::controller::PresenceController;
using synapsys::model::Role;
using synapsys::model::roleFromString;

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
    QMetaObject::invokeMethod(this, "broadcastActiveUsers", Qt::QueuedConnection);
}

void PresenceController::userDisconnected(const QString& username) {
    emit userDisconnectedSignal(username);
    QMetaObject::invokeMethod(this, "broadcastActiveUsers", Qt::QueuedConnection);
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

QJsonObject PresenceController::rosterEntry(const User& user) {
    QJsonObject entry = user.toJsonObject();
    // Which accounts are waiting to choose a password is between the server
    // and those accounts; the roster is everyone's.
    entry.remove("mustChangePassword");
    return entry;
}

void PresenceController::broadcastActiveUsersOrThrow() const {
    QJsonArray activeUsersArray;
    QJsonArray inactiveUsersArray;
    std::set<std::string> activeUsersSet;

    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            if (!client.user.username().isEmpty() && client.user.isActive()) {
                activeUsersArray.append(rosterEntry(client.user));
                activeUsersSet.insert(client.user.username().toStdString());
            }
        }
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
    std::vector<std::shared_ptr<model::ClientChannel>> admins, others;
    {
        std::lock_guard<std::mutex> lock(context.state.mutex);
        for (const auto& client : context.state.clients) {
            auto it = context.state.channels.find(client.socket);
            if (it == context.state.channels.end() || !it->second || !it->second->usable()) continue;

            // The cached copy is fine here, and a database read per recipient
            // per broadcast would not be: syncRoleToLiveClients keeps these
            // entries current, and both it and this loop hold state.mutex.
            Role role = roleFromString(client.user.role());

            if (role == Role::Administrator)
                admins.push_back(it->second);
            else
                others.push_back(it->second);
        }
    }

    for (auto& channel : admins)
        context.messageController.sendSecure(channel->socket(), channel->layer.get(), MAGIC_USER_LIST_UPDATE, 0, fullObj);
    for (auto& channel : others)
        context.messageController.sendSecure(channel->socket(), channel->layer.get(), MAGIC_USER_LIST_UPDATE, 0, redactedObj);
}

void PresenceController::refreshUserList() {
    QMetaObject::invokeMethod(this, "broadcastActiveUsers", Qt::QueuedConnection);
}