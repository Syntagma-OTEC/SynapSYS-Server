#include "CommandController.h"
#include "handlers/HandlerSupport.h"
#include "handlers/AuthHandler.h"
#include "handlers/DMHandler.h"
#include "handlers/RecoveryHandler.h"
#include "handlers/ModerationHandler.h"

#include "../network/SecureProtocol.h"
#include "../utils/AuthUtils.h"
#include "../model/User.h"
#include "../model/Role.h"
#include "../utils/CoreUtils.h"
#include "../utils/ImageUtils.h"
#include <sys/socket.h>
#include <cstring>
#include <iostream>
#include <mutex>
#include <QUuid>
#include <unistd.h>
#include <QJsonArray>
#include <QDateTime>
#include <QSet>
#include <QHash>

using synapsys::controller::CommandController;
using synapsys::services::InviteResult;

CommandController::CommandController(ServerContext& context)
    : ctx(context), recovery_(context), moderation_(context), auth_(context), dm_(context) {}

void CommandController::handleLogin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    auth_.handleLogin(message, clientSocket, client, secureLayer);
}

void CommandController::handleRegister(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer) {
    auth_.handleRegister(message, clientSocket, peerIp, secureLayer);
}

void CommandController::handleUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    auth_.handleUpdate(message, clientSocket, client, secureLayer);
}

void CommandController::handleChat(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    Message msg(client.user.username(), obj["content"].toString(), obj["channelId"].toString());
    msg.setUserId(static_cast<uint64_t>(client.user.userId()));
    msg.setAuthorRole(client.user.role());

    ctx.messageController.handleClientMessage(msg);
}

void CommandController::handleChannelUpdates(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("ops") || !doc.object()["ops"].isArray()) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
        return;
    }

    QJsonArray opsArray = doc.object()["ops"].toArray();
    QHash<QString, uint64_t> tempToReal;
    QString errorReason;

    bool success = ctx.messageController.applyChannelBatch(opsArray, tempToReal, errorReason);

    QJsonObject res;
    if (success) {
        res["success"] = true;
        QJsonObject mappings;
        for (auto it = tempToReal.constBegin(); it != tempToReal.constEnd(); ++it) {
            mappings[it.key()] = QString::number(it.value());
        }
        res["mappings"] = mappings;
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 0, res);
    } else {
        res["success"] = false;
        res["error"] = errorReason;
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_RESPONSE, 1, res);
    }
}

void CommandController::handleMessageHistoryRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject() || !doc.object().contains("channelId")) {
        secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 1, {{"error", "NO_CHANNELID"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString channelId = obj["channelId"].toString();
    QString before = obj["before"].toString();
    int limit = obj.value("limit").toInt(50);

    auto messages = ctx.messageController.returnChannelHistory(channelId, before, limit);

    // Resolve display usernames from user_id at read time, one batched lookup insteadl of one getUserAnyStatus per message.
    QSet<uint64_t> authorIds;
    for (const auto& msg : messages)
        if (msg.userId() != 0) authorIds.insert(msg.userId());

    QHash<uint64_t, User> authors = ctx.userDatabase.getUsersByIds(authorIds);

    QJsonArray msgArray;
    for (auto& msg : messages) {
        auto it = authors.find(msg.userId());
        if (it != authors.end()) {
            msg.setUsername(it->username());
            msg.setAuthorRole(it->role());
        }
        msgArray.append(msg.toJsonObject());
    }

    QJsonObject payload;
    payload["channelId"] = channelId;
    payload["messages"] = msgArray;
    payload["hasMore"] = (static_cast<int>(messages.size()) == std::min(limit, 100));
    payload["before"] = before;

    secureLayer->sendSecure(clientSocket, MAGIC_CHANNEL_HISTORY, 0, payload);
}

void CommandController::handleMessageEdit(
    const std::string& message,
    SocketType clientSocket,
    SecureLayer* secureLayer)
{
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj    = doc.object();
    QString messageId  = obj["messageId"].toString();
    QString newContent = obj["content"].toString();
    QString channelId  = obj["channelId"].toString();

    if (messageId.isEmpty() || newContent.isEmpty() || channelId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    uint64_t requesterUserId = 0;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (c.socket == clientSocket) {
                requesterUserId = static_cast<uint64_t>(c.user.userId());
                break;
            }
        }
    }
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }

    if (!ctx.messageController.editMessage(messageId, newContent, requesterUserId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_EDIT, 1, {{"error", "EDIT_FAILED"}});
        return;
    }

    QJsonObject broadcast;
    broadcast["messageId"]  = messageId;
    broadcast["channelId"]  = channelId;
    broadcast["content"]    = newContent;
    broadcast["editedAt"]   = QDateTime::currentDateTime().toString(Qt::ISODate);
    ctx.messageController.broadcastMessageEdit(broadcast);
}

void CommandController::handleMessageDelete(
    const std::string& message,
    SocketType clientSocket,
    SecureLayer* secureLayer)
{
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj   = doc.object();
    QString messageId = obj["messageId"].toString();
    QString channelId = obj["channelId"].toString();

    if (messageId.isEmpty() || channelId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    uint64_t requesterUserId = 0;
    QString requesterRoleStr;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (c.socket == clientSocket) {
                requesterUserId  = static_cast<uint64_t>(c.user.userId());
                requesterRoleStr = c.user.role();
                break;
            }
        }
    }
    if (requesterUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "NOT_LOGGED_IN"}});
        return;
    }

    uint64_t authorUserId = ctx.messageController.getMessageAuthorUserId(messageId);
    if (authorUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MESSAGE_NOT_FOUND"}});
        return;
    }

    bool isOwnMessage = (authorUserId == requesterUserId);

    if (!isOwnMessage) {
        User author = ctx.userDatabase.getUserAnyStatus(authorUserId);
        if (author.userId() == 0) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "MESSAGE_NOT_FOUND"}});
            return;
        }

        using namespace synapsys::model;
        Role requesterRole = roleFromString(requesterRoleStr);
        Role authorRole    = roleFromString(author.role());

        if (!roleCanTarget(requesterRole, authorRole)) {
            secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "FORBIDDEN"}});
            return;
        }
    }

    if (!ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_DELETE, 1, {{"error", "DELETE_FAILED"}});
        return;
    }

    QJsonObject broadcast;
    broadcast["messageId"] = messageId;
    broadcast["channelId"] = channelId;
    broadcast["hard"]      = ctx.state.hardDelete;
    ctx.messageController.broadcastMessageDelete(broadcast);
}

// HELPERS
bool CommandController::loginCheck(SocketType clientSocket, SecureLayer* secureLayer) {
    return requireLogin(ctx, clientSocket, secureLayer);
}


void CommandController::handleRecoveryRequest(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
    recovery_.handleRecoveryRequest(message, clientSocket, secureLayer);
}

void CommandController::handleRecoveryVerify(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
    recovery_.handleRecoveryVerify(message, clientSocket, secureLayer);
}

void CommandController::handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    recovery_.handleBackupCodeRecovery(message, clientSocket, secureLayer);
}

void CommandController::handleUserManagementAction(
    const std::string& message,
    SocketType clientSocket,
    Client& client,
    SecureLayer* secureLayer)
{
    moderation_.handleUserManagementAction(message, clientSocket, client, secureLayer);
}

void CommandController::handleTypingStatus(const std::string &message, SocketType clientSocket, Client &client, SecureLayer *secureLayer, bool isTyping) {
     if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    QString channelId = doc.object()["channelId"].toString();
    if (channelId.isEmpty()) return;

    QJsonObject payload;
    payload["channelId"] = channelId;
    payload["username"]  = client.user.username();
    payload["isTyping"]  = isTyping;
    ctx.messageController.broadcastTypingStatus(payload);
}

void CommandController::handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmIdentityUpload(message, clientSocket, client, secureLayer);
}

void CommandController::handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handlePrekeyUpload(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmIdentityRequest(message, clientSocket, client, secureLayer);
}

void CommandController::handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handlePrekeyBundleRequest(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMessageSend(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMailboxPrefUpdate(message, clientSocket, client, secureLayer);
}

void CommandController::sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.sendDmPostLoginData(clientSocket, client, secureLayer);
}


// Shared by all four DM control handlers below.

void CommandController::handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmRequest(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmRequestAccept(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmRequestReject(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmSessionEnd(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMessageEdit(message, clientSocket, client, secureLayer);
}

void CommandController::handleDmMessageDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    dm_.handleDmMessageDelete(message, clientSocket, client, secureLayer);
}

void CommandController::handleMessageBulkDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString channelId = obj["channelId"].toString();
    QJsonArray idsArray = obj["messageIds"].toArray();
    if (channelId.isEmpty() || idsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (idsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_DELETE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    using namespace synapsys::model;
    Role requesterRole = roleFromString(client.user.role());
    uint64_t requesterUserId = static_cast<uint64_t>(client.user.userId());

    for (const auto& v : idsArray) {
        QString messageId = v.toString();
        if (messageId.isEmpty()) continue;

        uint64_t authorUserId = ctx.messageController.getMessageAuthorUserId(messageId);
        if (authorUserId == 0) continue;

        if (authorUserId != requesterUserId) {
            User author = ctx.userDatabase.getUserAnyStatus(authorUserId);
            if (author.userId() == 0 || !roleCanTarget(requesterRole, roleFromString(author.role())))
                continue;
        }

        ctx.messageController.deleteMessage(messageId, authorUserId, ctx.state.hardDelete);
    }

    QJsonObject broadcast;
    broadcast["channelId"] = channelId;
    broadcast["hard"]      = ctx.state.hardDelete;
    ctx.messageController.broadcastBulkDelete(broadcast);
}

void CommandController::handleMessageBulkMove(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString targetChannelId = obj["targetChannelId"].toString();
    QJsonArray itemsArray = obj["items"].toArray();
    if (targetChannelId.isEmpty() || itemsArray.isEmpty()) return;

    constexpr int kMaxBulk = 200;
    if (itemsArray.size() > kMaxBulk) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "TOO_MANY_IDS"}});
        return;
    }

    using namespace synapsys::model;
    if (!roleAtLeast(roleFromString(client.user.role()), Role::Moderator)) {
        secureLayer->sendSecure(clientSocket, MAGIC_MSG_BULK_MOVE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    QVector<QPair<QString, QString>> items; // messageId -> new (target-channel) ciphertext
    for (const auto& v : itemsArray) {
        if (!v.isObject()) continue;
        QJsonObject itemObj = v.toObject();
        QString id      = itemObj["messageId"].toString();
        QString content = itemObj["content"].toString();
        if (id.isEmpty() || content.isEmpty()) continue;
        items.push_back({id, content});
    }
    if (items.isEmpty()) return;

    QString sourceChannelId = ctx.messageController.getChannelIdForMessage(items.first().first);
    auto movedIds = ctx.messageController.bulkMoveMessages(items, targetChannelId);
    if (movedIds.empty()) return;

    QJsonObject broadcast;
    broadcast["sourceChannelId"] = sourceChannelId;
    broadcast["targetChannelId"] = targetChannelId;
    ctx.messageController.broadcastBulkMove(broadcast);
}