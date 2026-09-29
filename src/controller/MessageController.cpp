#include "MessageController.h"
#include "../model/Message.h"
#include "../network/SecureProtocol.h"
#include <iostream>
#include <unordered_set>
#include <sys/socket.h>
#include <QJsonArray>

#include "src/utils/CoreUtils.h"

using synapsys::controller::MessageController;
using synapsys::model::Message;

// Constructor for MessageController
MessageController::MessageController(ServerState& ctx) : context(ctx) {}

// Broadcast a message to all connected clients (now encrypted)
void MessageController::broadcastMessage(const std::string& message) {
    QJsonObject payload;
    payload["message"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_SYSTEM_MESSAGE);
}

// Handle a new chat message from a client (now encrypted broadcast)
void MessageController::handleClientMessage(const Message& incoming, const QVector<QString>& attachmentIds) {
    if (incoming.username().isEmpty() || incoming.content().isEmpty()) {
        std::cerr << "Invalid message received\n";
        return;
    }

    Message msg = incoming;
    uint64_t msgId = generateSnowflake();
    msg.setId(QString::number(msgId));

    msgDb.insertMessageWithId(msg, msgId);
    attachmentDb.bindToMessage(attachmentIds, msg.userId(), msgId);

    QJsonObject payload;
    payload["message"] = msg.toJsonObject();
    broadcastPayload(payload, MAGIC_CHAT_MESSAGE);
}

// Handle a login notification message from a client (now encrypted broadcast)
void MessageController::handleClientLoginMessage(const std::string& message) {
    QJsonObject payload;
    payload["event"] = "login";
    payload["username"] = QString::fromStdString(message);

    broadcastPayload(payload, MAGIC_USER_STATUS_UPDATE);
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

std::vector<Message> MessageController::returnMessagesAfter(const QString& channelIdStr, const QString& after, int limit, bool& more) {
    return msgDb.fetchMessagesAfter(channelIdStr, after, limit, more);
}

QString MessageController::returnNewestMessageId(const QString& channelIdStr) {
    return msgDb.newestMessageId(channelIdStr);
}

std::vector<Message> MessageController::returnMessagesByIds(const QVector<int64_t>& ids) {
    return msgDb.fetchMessagesByIds(ids);
}

bool MessageController::sendSecure(SocketType clientSocket, SecureLayer* secureLayer, quint32 magic, quint8 status, const QJsonObject& payload) {
    if (!secureLayer) {
        qWarning() << "No SecureLayer for socket" << clientSocket << "- skipping send";
        return false;
    }
    return secureLayer->sendSecure(clientSocket, magic, status, payload);
}

void MessageController::broadcastPayload(const QJsonObject& payload, quint32 magic) {
    // The whole channel, not the raw pointers inside it. The send happens after
    // the lock is dropped, and a connection ending in between would otherwise
    // free the SecureLayer and close the descriptor this is about to use.
    std::vector<std::shared_ptr<model::ClientChannel>> clientsSnapshot;

    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (!seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable())
                clientsSnapshot.push_back(it->second);
        }
    }

    for (auto& channel : clientsSnapshot) {
        if (!sendSecure(channel->socket(), channel->layer.get(), magic, 0, payload)) {
            std::cerr << "Failed sending message to socket " << channel->socket() << std::endl;
        }
    }
}

void MessageController::broadcastChannelStructure() {
    broadcastPayload(QJsonObject{ {"channels", returnChannelStructure()} }, MAGIC_CHANNEL_STRUCTURE);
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
    if (!msgDb.deleteMessage(messageId, authorUserId, hardDelete)) return false;
    // A soft delete keeps the tombstone, not what it showed.
    attachmentDb.removeForMessages({ messageId.toULongLong() });
    return true;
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

void MessageController::broadcastBulkDelete(const QJsonObject& payload) {
    broadcastPayload(payload, MAGIC_MSG_BULK_DELETE_BROADCAST);
}

void MessageController::broadcastBulkMove(const QJsonObject& payload) {
    broadcastPayload(payload, MAGIC_MSG_BULK_MOVE_BROADCAST);
}

QString MessageController::getChannelIdForMessage(const QString& messageId) {
    return msgDb.getChannelIdForMessage(messageId);
}

bool MessageController::channelExists(uint64_t channelId) {
    return msgDb.channelExists(channelId);
}

std::vector<QString> MessageController::bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId) {
    return msgDb.bulkMoveMessages(items, targetChannelId);
}