#include "PresenceController.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <set>

using nerv::controller::PresenceController;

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

    QJsonObject jsonObj;
    jsonObj["activeUsers"] = activeUsersArray;
    jsonObj["inactiveUsers"] = inactiveUsersArray;

    QJsonDocument doc(jsonObj);
    std::string newJson = doc.toJson(QJsonDocument::Compact).toStdString();

    {
        std::lock_guard<std::mutex> lock(cacheMtx);
        if (newJson != cachedJson) {
            cachedJson = std::move(newJson);
            messageHandler->handleClientSystemMessage(cachedJson);
        }
    }
}

void PresenceController::refreshUserList() {
    QMetaObject::invokeMethod(this, "broadcastActiveUsers", Qt::QueuedConnection);
}