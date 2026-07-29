#include "MessageController.h"
#include "../services/MessageDatabase.h"
#include "../model/Message.h"
#include "../network/SecureProtocol.h"
#include <iostream>
#include <sys/socket.h>
#include <QJsonArray>

#include "src/utils/CoreUtils.h"

using synapsys::controller::MessageController;
using synapsys::services::MessageDatabase;
using synapsys::model::Message;

// Global instance of MsgDatabase to store chat messages
MessageDatabase msgDb;

// Constructor for MessageController
MessageController::MessageController(ServerState& ctx) : context(ctx) {}

// Send chat history to a newly connected client (encrypted)
void MessageController::sendChatHistoryToClients(SocketType clientSocket, SecureLayer* secureLayer) {
    std::vector<Message> messages = msgDb.fetchMessages();

    for (const auto& msg : messages) {
        QJsonObject payload;
        payload["message"] = QJsonDocument::fromJson(msg.toJson()).object();

        if (!sendSecure(clientSocket, secureLayer, MAGIC_CHAT_HISTORY, 0, payload)) {
            std::cerr << "Failed sending history message" << std::endl;
            break;
        }
    }

    std::cout << "Sent encrypted chat history (" << messages.size() << " messages) to " << clientSocket << '\n';
}

// Broadcast a message to all connected clients (now encrypted)
void MessageController::broadcastMessage(const std::string& message) {
    QJsonObject payload;
    payload["message"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_SYSTEM_MESSAGE);
}

// Handle a new chat message from a client (now encrypted broadcast)
void MessageController::handleClientMessage(const Message& incoming) {
    if (incoming.username().isEmpty() || incoming.content().isEmpty()) {
        std::cerr << "Invalid message received\n";
        return;
    }

    Message msg = incoming;
    uint64_t msgId = generateSnowflake();
    msg.setId(QString::number(msgId));

    msgDb.insertMessageWithId(msg, msgId);

    QJsonObject payload;
    payload["message"] = QJsonDocument::fromJson(msg.toJson()).object();
    broadcastPayload(payload, MAGIC_CHAT_MESSAGE);
}

// Handle a login notification message from a client (now encrypted broadcast)
void MessageController::handleClientLoginMessage(const std::string& message) {
    QJsonObject payload;
    payload["message"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_USER_STATUS_UPDATE);
}

// Handle active users update (now encrypted broadcast)
void MessageController::handleClientSystemMessage(const std::string& rawMessage) {
    if (rawMessage.empty()) return;

    QByteArray jsonBytes = QByteArray::fromStdString(rawMessage);
    QJsonDocument doc = QJsonDocument::fromJson(jsonBytes);

    if (doc.isNull() || !doc.isObject()) {
        qWarning() << "Invalid activity status JSON received in handler";
        return;
    }

    QJsonObject payload = doc.object();

    if (!payload.contains("activeUsers") || !payload["activeUsers"].isArray() ||
        !payload.contains("inactiveUsers") || !payload["inactiveUsers"].isArray()) {
        qWarning() << "Activity payload missing required arrays";
        return;
    }

    broadcastPayload(payload, MAGIC_USER_LIST_UPDATE);
}

bool MessageController::applyChannelBatch(const QJsonArray& ops, QHash<QString, uint64_t>& outTempToReal, QString& outError) {
    outTempToReal.clear();
    outError.clear();

    try {
        for (const QJsonValue& v : ops) {
            if (!v.isObject()) continue;

            QJsonObject op = v.toObject();
            QString type = op["type"].toString();

            ChannelOpType opType = toChannelOpType(type);

            switch (opType) {
            case ChannelOpType::CreateCategory:
                if (!applyCreateCategory(op, outTempToReal, outError)) {
                    return false;
                }
                break;

            case ChannelOpType::CreateChannel:
                if (!applyCreateChannel(op, outTempToReal, outError)) {
                    return false;
                }
                break;

            case ChannelOpType::UpdateItem:
                if (!applyUpdateItem(op, outTempToReal, outError)) {
                    return false;
                }
                break;

            case ChannelOpType::DeleteItem:
                if (!applyDeleteItem(op, outTempToReal, outError)) {
                    return false;
                }
                break;

            case ChannelOpType::SetDefaultChannel:
                if (!applySetDefaultChannel(op, outError)) {
                    return false;
                }
                break;

            case ChannelOpType::Unknown:
                outError = "Unknown operation type: " + type;
                return false;
            }
        }

        return true;
    }
    catch (const std::exception& e) {
        outError = QString("Batch apply failed: %1").arg(e.what());
        return false;
    }
}



// HELPERS

bool MessageController::applyCreateCategory(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error) {
    QString name     = op["name"].toString().trimmed();
    QString clientId = op["client_id"].toString();

    if (name.isEmpty() || clientId.isEmpty()) {
        error = "Missing name or client_id in create_category";
        return false;
    }

    uint64_t newId = msgDb.createCategory(name.toStdString());
    mappings[clientId] = newId;
    return true;
}

bool MessageController::applyCreateChannel(const QJsonObject& op, QHash<QString, uint64_t>& mappings, QString& error) {
    QString name     = op["name"].toString().trimmed();
    QString clientId = op["client_id"].toString();
    QString catIdStr = op["category_id"].toString();

    if (name.isEmpty() || clientId.isEmpty() || catIdStr.isEmpty()) {
        error = "Missing name, client_id or category_id in create_channel";
        return false;
    }

    uint64_t catId;
    if (catIdStr.startsWith("temp-")) {
        if (!mappings.contains(catIdStr)) {
            error = QString("Parent category temp ID not resolved: %1").arg(catIdStr);
            return false;
        }
        catId = mappings[catIdStr];
    } else {
        bool ok = false;
        catId = catIdStr.toULongLong(&ok);
        if (!ok) {
            error = "Invalid category_id format";
            return false;
        }
    }

    uint64_t newId = msgDb.createChannel(catId, name.toStdString());
    mappings[clientId] = newId;
    return true;
}

bool MessageController::applyUpdateItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error) {
    QString idStr    = op["id"].toString();
    QString clientId = op["client_id"].toString();
    QString name     = op["name"].toString().trimmed();

    uint64_t id = 0;

    if (!clientId.isEmpty()) {
        if (!mappings.contains(clientId)) {
            error = QString("Cannot update: client_id %1 not resolved yet").arg(clientId);
            return false;
        }
        id = mappings[clientId];
    }
    else if (!idStr.isEmpty()) {
        bool ok = false;
        id = idStr.toULongLong(&ok);
        if (!ok || id == 0) {
            error = "Invalid or zero id in update";
            return false;
        }
    }
    else {
        error = "Update operation missing both id and client_id";
        return false;
    }

    if (name.isEmpty()) {
        error = "Update missing or empty name";
        return false;
    }

    bool isCategory = (op["type"].toString() == "update_category");

    if (!msgDb.updateItemName(id, name.toStdString(), isCategory)) {
        error = QString("Update failed for id %1 (item not found?)").arg(id);
        return false;
    }

    return true;
}

bool MessageController::applyDeleteItem(const QJsonObject& op, const QHash<QString, uint64_t>& mappings, QString& error) {
    QString idStr    = op["id"].toString();
    QString clientId = op["client_id"].toString();

    uint64_t id = 0;

    if (!clientId.isEmpty()) {
        if (!mappings.contains(clientId)) {
            error = QString("Cannot delete: client_id %1 not resolved").arg(clientId);
            return false;
        }
        id = mappings[clientId];
    }
    else if (!idStr.isEmpty()) {
        bool ok = false;
        id = idStr.toULongLong(&ok);
        if (!ok || id == 0) {
            error = "Invalid or zero id in delete";
            return false;
        }
    }
    else {
        error = "Delete operation missing both id and client_id";
        return false;
    }

    bool isCategory = (op["type"].toString() == "delete_category");

    if (!msgDb.deleteItem(id, isCategory)) {
        error = QString("Delete failed for id %1 (item not found?)").arg(id);
        return false;
    }

    return true;
}

bool MessageController::applySetDefaultChannel(const QJsonObject& op, QString& error) {
    QString idStr = op["id"].toString();
    if (idStr.isEmpty()) {
        error = "Missing id in set_default_channel";
        return false;
    }

    uint64_t newDefaultId = idStr.toULongLong();

    if (!msgDb.setDefaultChannel(newDefaultId)) {
        error = QString("Setting default channel failed for id %1 (item not found?)").arg(newDefaultId);
        return false;
    }

    return true;
};

uint64_t MessageController::getDefaultChannelId() {
    return msgDb.getDefaultChannelId();
}

QJsonArray MessageController::returnChannelStructure() {
    return msgDb.getChannelStructure();
}

std::vector<Message> MessageController::returnChannelHistory(const QString& channelIdStr, const QString& before, int limit) {
    return msgDb.fetchMessagesByChannel(channelIdStr, before, limit);
}

bool MessageController::sendSecure(SocketType clientSocket, SecureLayer* secureLayer, quint32 magic, quint8 status, const QJsonObject& payload) {
    if (!secureLayer) {
        qWarning() << "No SecureLayer for socket" << clientSocket << "- skipping send";
        return false;
    }
    return secureLayer->sendSecure(clientSocket, magic, status, payload);
}

void MessageController::broadcastPayload(const QJsonObject& payload, quint32 magic) {
    std::vector<std::pair<SocketType, SecureLayer*>> clientsSnapshot;

    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (auto& [sock, slPtr] : context.secureLayers) {
            if (slPtr) clientsSnapshot.emplace_back(sock, slPtr.get());
        }
    }

    for (auto& [sock, sl] : clientsSnapshot) {
        if (!sendSecure(sock, sl, magic, 0, payload)) {
            std::cerr << "Failed sending message to socket " << sock << std::endl;
        }
    }
}

void MessageController::saveMessage(const std::string& message) {
    QByteArray jsonBytes = QByteArray::fromStdString(message);

    Message msg = Message::fromJson(jsonBytes);

    if (msg.username().isEmpty() || msg.content().isEmpty()) {
        std::cerr << "Failed to parse message for MongoDB storage: " << message << std::endl;
        return;
    }

    msgDb.insertMessage(msg);
}

bool MessageController::editMessage(const QString& messageId, const QString& newContent, uint64_t authorUserId) {
    return msgDb.editMessage(messageId, newContent, authorUserId);
}

bool MessageController::deleteMessage(const QString& messageId, uint64_t authorUserId, bool hardDelete) {
    return msgDb.deleteMessage(messageId, authorUserId, hardDelete);
}

void MessageController::broadcastMessageEdit(const QJsonObject& payload) {
    broadcastPayload(payload, MAGIC_MSG_EDIT_BROADCAST);
}

void MessageController::broadcastMessageDelete(const QJsonObject& payload) {
    broadcastPayload(payload, MAGIC_MSG_DELETE_BROADCAST);
}

void MessageController::broadcastTypingStatus(const QJsonObject &payload) {
     broadcastPayload(payload, MAGIC_TYPING_INDICATOR);
}

uint64_t MessageController::getMessageAuthorUserId(const QString& messageId) {
    return msgDb.getMessageAuthorUserId(messageId);
}