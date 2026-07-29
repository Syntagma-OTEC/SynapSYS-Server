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

PresenceController::PresenceController(ServerState& ctx, MessageController* handler, UserDatabase* userDb, QObject* parent)
    : QObject(parent), context(ctx), messageHandler(handler), userDatabase(userDb) {}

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
    QJsonArray activeUsersArray;
    QJsonArray inactiveUsersArray;
    std::set<std::string> activeUsersSet;

    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& client : context.clients) {
            if (!client.user.username().isEmpty() && client.user.isActive()) {
                activeUsersArray.append(client.user.toJsonObject());
                activeUsersSet.insert(client.user.username().toStdString());
            }
        }
    }

    for (const auto& user : userDatabase->getUsers()) {
        if (activeUsersSet.find(user.username().toStdString()) == activeUsersSet.end()) {
            inactiveUsersArray.append(user.toJsonObject());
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

    std::vector<std::pair<SocketType, SecureLayer*>> admins, others;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& client : context.clients) {
            auto it = context.secureLayers.find(client.socket);
            if (it == context.secureLayers.end() || !it->second) continue;

            Role role = roleFromString(client.user.role());

            if (role == Role::Administrator)
                admins.emplace_back(client.socket, it->second.get());
            else
                others.emplace_back(client.socket, it->second.get());
        }
    }

    for (auto& [sock, sl] : admins)
        messageHandler->sendSecure(sock, sl, MAGIC_USER_LIST_UPDATE, 0, fullObj);
    for (auto& [sock, sl] : others)
        messageHandler->sendSecure(sock, sl, MAGIC_USER_LIST_UPDATE, 0, redactedObj);
}

void PresenceController::refreshUserList() {
    QMetaObject::invokeMethod(this, "broadcastActiveUsers", Qt::QueuedConnection);
}