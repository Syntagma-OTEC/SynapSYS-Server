#include "CommandController.h"
#include "handlers/HandlerSupport.h"
#include "handlers/AuthHandler.h"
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
    : ctx(context), recovery_(context), moderation_(context), auth_(context) {}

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
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    QString dhPubKeyHex   = doc.object()["publicKey"].toString().trimmed();
    QString signPubKeyB64 = doc.object()["signPublicKey"].toString().trimmed();
    if (dhPubKeyHex.isEmpty() || signPubKeyB64.isEmpty()) return;

    ctx.userDatabase.setDmIdentityKeys(static_cast<uint64_t>(client.user.userId()), dhPubKeyHex, signPubKeyB64);
}

void CommandController::handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    uint64_t userId = static_cast<uint64_t>(client.user.userId());

    if (obj.contains("spk") && obj["spk"].isObject()) {
        QJsonObject spkObj = obj["spk"].toObject();
        qint64 keyId       = spkObj["keyId"].toString().toLongLong();
        QString pubKey     = spkObj["publicKey"].toString();
        QString sig        = spkObj["signature"].toString();
        qint64 createdAtMs = spkObj["createdAtMs"].toString().toLongLong();
        if (keyId != 0 && !pubKey.isEmpty() && !sig.isEmpty())
            ctx.userDatabase.upsertSignedPrekey(userId, keyId, pubKey, sig, createdAtMs);
    }

    if (obj.contains("opks") && obj["opks"].isArray()) {
        QVector<QPair<qint64, QString>> keys;
        for (const QJsonValue& v : obj["opks"].toArray()) {
            if (!v.isObject()) continue;
            QJsonObject o = v.toObject();
            qint64 keyId   = o["keyId"].toString().toLongLong();
            QString pubKey = o["publicKey"].toString();
            if (keyId != 0 && !pubKey.isEmpty())
                keys.push_back({keyId, pubKey});
        }
        if (!keys.isEmpty())
            ctx.userDatabase.insertOneTimePrekeys(userId, keys);
    }
}

void CommandController::handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QString requesterKey = QString::number(client.user.userId());
    if (!ctx.services.prekeyLimiter.isAllowed(requesterKey)) {
        int wait = ctx.services.prekeyLimiter.secondsUntilUnlocked(requesterKey);
        secureLayer->sendSecure(clientSocket, MAGIC_DM_IDENTITY_RESPONSE, 1,
            {{"error", "RATE_LIMITED"}, {"retryAfter", wait}});
        return;
    }
    ctx.services.prekeyLimiter.recordFailure(requesterKey);   // count this request toward the window


    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_IDENTITY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QString userIdStr = doc.object()["userId"].toString().trimmed();
    bool ok = false;
    uint64_t targetUserId = userIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_IDENTITY_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }

    auto identity = ctx.userDatabase.getDmIdentityKeys(targetUserId);
    if (!identity.found) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_IDENTITY_RESPONSE, 1, {{"error", "NO_DM_IDENTITY"}});
        return;
    }

    qint64 timestampMs = QDateTime::currentMSecsSinceEpoch();

    QByteArray payload;
    payload += userIdStr.toUtf8();
    payload += QByteArray::fromHex(identity.dhPublicKey.toLatin1());
    payload += QByteArray::fromBase64(identity.signPublicKey.toLatin1());
    payload += QByteArray::number(timestampMs);
    QByteArray signature = ctx.services.identity.sign(payload);

    QJsonObject out;
    out["status"]          = "success";
    out["userId"]          = userIdStr;
    out["dhPublicKey"]     = identity.dhPublicKey;               // hex, matches legacy format
    out["signPublicKey"]   = identity.signPublicKey;              // base64
    out["timestamp"]       = QString::number(timestampMs);
    out["serverSignature"] = QString::fromLatin1(signature.toBase64());

    secureLayer->sendSecure(clientSocket, MAGIC_DM_IDENTITY_RESPONSE, 0, out);
}

void CommandController::handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QString requesterKey = QString::number(client.user.userId());
    if (!ctx.services.prekeyLimiter.isAllowed(requesterKey)) {
        int wait = ctx.services.prekeyLimiter.secondsUntilUnlocked(requesterKey);
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1,
            {{"error", "RATE_LIMITED"}, {"retryAfter", wait}});
        return;
    }
    ctx.services.prekeyLimiter.recordFailure(requesterKey);

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QString userIdStr = doc.object()["userId"].toString().trimmed();
    bool ok = false;
    uint64_t targetUserId = userIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }

    auto bundle = ctx.userDatabase.fetchDmBundleAndConsumeOpk(targetUserId);
    if (!bundle.found) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "NO_PREKEY_BUNDLE"}});
        return;
    }

    qint64 timestampMs = QDateTime::currentMSecsSinceEpoch();

    QByteArray payload;
    payload += userIdStr.toUtf8();
    payload += QByteArray::fromHex(bundle.dhPublicKey.toLatin1());
    payload += QByteArray::fromBase64(bundle.signPublicKey.toLatin1());
    payload += QByteArray::fromBase64(bundle.spkPublicKey.toLatin1());
    payload += QByteArray::fromBase64(bundle.spkSignature.toLatin1());
    payload += QByteArray::number(bundle.spkKeyId);
    if (bundle.hasOpk) {
        payload += QByteArray::fromBase64(bundle.opkPublicKey.toLatin1());
        payload += QByteArray::number(bundle.opkKeyId);
    }
    payload += QByteArray::number(timestampMs);
    QByteArray signature = ctx.services.identity.sign(payload);

    QJsonObject spkOut;
    spkOut["keyId"]     = QString::number(bundle.spkKeyId);
    spkOut["publicKey"] = bundle.spkPublicKey;
    spkOut["signature"] = bundle.spkSignature;

    QJsonObject out;
    out["status"]        = "success";
    out["userId"]        = userIdStr;
    out["dhPublicKey"]   = bundle.dhPublicKey;
    out["signPublicKey"] = bundle.signPublicKey;
    out["spk"]           = spkOut;
    if (bundle.hasOpk) {
        QJsonObject opkOut;
        opkOut["keyId"]     = QString::number(bundle.opkKeyId);
        opkOut["publicKey"] = bundle.opkPublicKey;
        out["opk"] = opkOut;
    }
    out["timestamp"]       = QString::number(timestampMs);
    out["serverSignature"] = QString::fromLatin1(signature.toBase64());

    secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 0, out);
}

void CommandController::handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    QString ciphertext   = obj["ciphertext"].toString();
    QString nonce        = obj["nonce"].toString();
    qint64 timestampMs   = obj["timestamp"].toString().toLongLong();

    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0 || ciphertext.isEmpty() || nonce.isEmpty()) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);
    relayPayload["ciphertext"] = ciphertext;
    relayPayload["nonce"]      = nonce;
    relayPayload["timestamp"]  = QString::number(timestampMs);

    bool delivered = false;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) != toUserId) continue;
            auto it = ctx.state.secureLayers.find(c.socket);
            if (it == ctx.state.secureLayers.end()) break;
            it->second->sendSecure(c.socket, MAGIC_DM_MESSAGE_RECEIVE, 0, relayPayload);
            delivered = true;
            break;
        }
    }

    if (!delivered) {
        if (ctx.userDatabase.getDmMailboxPreference(toUserId)) {
            ctx.userDatabase.queueDmMessageMailbox(toUserId, fromUserId, ciphertext, nonce, timestampMs);
        } else {
            secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
                {{"error", "RECIPIENT_OFFLINE_NO_MAILBOX"}, {"toUserId", toUserIdStr}});
        }
    }
}

void CommandController::handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    bool enabled = doc.object()["enabled"].toBool(true);
    ctx.userDatabase.setDmMailboxPreference(static_cast<uint64_t>(client.user.userId()), enabled);
    client.user.setDmMailboxEnabled(enabled);   // keep the in-memory Client copy in sync too
}

void CommandController::sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    uint64_t userId = static_cast<uint64_t>(client.user.userId());

    int opkCount = ctx.userDatabase.countOneTimePrekeys(userId);
    secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_COUNT, 0, {{"count", opkCount}});

    auto pendingControl = ctx.userDatabase.drainDmControlMailbox(userId);
    for (const auto& m : pendingControl) {
        quint32 magic = MAGIC_DM_REQUEST;
        if (m.kind == "ACCEPT")      magic = MAGIC_DM_REQUEST_ACCEPT;
        else if (m.kind == "REJECT") magic = MAGIC_DM_REQUEST_REJECT;
        else if (m.kind == "END")    magic = MAGIC_DM_SESSION_END;
        else if (m.kind == "EDIT")   magic = MAGIC_DM_MESSAGE_EDIT_RECEIVE;
        else if (m.kind == "DELETE") magic = MAGIC_DM_MESSAGE_DELETE_RECEIVE;
        secureLayer->sendSecure(clientSocket, magic, 0, m.payload);
    }

    auto pendingMessages = ctx.userDatabase.drainDmMessageMailbox(userId);
    for (const auto& m : pendingMessages) {
        QJsonObject relayPayload;
        relayPayload["fromUserId"] = QString::number(m.fromUserId);
        relayPayload["ciphertext"] = m.ciphertext;
        relayPayload["nonce"]      = m.nonce;
        relayPayload["timestamp"]  = QString::number(m.timestampMs);
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_RECEIVE, 0, relayPayload);
    }
}


// Shared by all four DM control handlers below.
void CommandController::relayOrQueueDmControl(uint64_t toUserId, uint64_t fromUserId,
                                               const QString& kind, quint32 liveMagic,
                                               const QJsonObject& relayPayload) {
    bool delivered = false;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) != toUserId) continue;
            auto it = ctx.state.secureLayers.find(c.socket);
            if (it == ctx.state.secureLayers.end()) break;
            it->second->sendSecure(c.socket, liveMagic, 0, relayPayload);
            delivered = true;
            break;
        }
    }
    if (!delivered) {
        ctx.userDatabase.queueDmControl(toUserId, fromUserId, kind, relayPayload);
    }
}

void CommandController::handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;
    if (!obj.contains("ephemeralPublicKey") || !obj.contains("spkKeyId")) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"]          = QString::number(fromUserId);
    relayPayload["ephemeralPublicKey"]  = obj["ephemeralPublicKey"].toString();
    relayPayload["spkKeyId"]            = obj["spkKeyId"].toString();
    if (obj.contains("opkKeyId")) relayPayload["opkKeyId"] = obj["opkKeyId"].toString();
    relayPayload["ephemeral"]           = obj["ephemeral"].toBool(false);

    relayOrQueueDmControl(toUserId, fromUserId, "REQUEST", MAGIC_DM_REQUEST, relayPayload);
}

void CommandController::handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);

    relayOrQueueDmControl(toUserId, fromUserId, "ACCEPT", MAGIC_DM_REQUEST_ACCEPT, relayPayload);
}

void CommandController::handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);

    relayOrQueueDmControl(toUserId, fromUserId, "REJECT", MAGIC_DM_REQUEST_REJECT, relayPayload);
}

void CommandController::handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);

    relayOrQueueDmControl(toUserId, fromUserId, "END", MAGIC_DM_SESSION_END, relayPayload);
}

void CommandController::handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    QString messageId   = obj["messageId"].toString().trimmed();
    QString ciphertext  = obj["ciphertext"].toString();
    QString nonce       = obj["nonce"].toString();

    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0 || messageId.isEmpty() || ciphertext.isEmpty() || nonce.isEmpty()) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);
    relayPayload["messageId"]  = messageId;
    relayPayload["ciphertext"] = ciphertext;
    relayPayload["nonce"]      = nonce;
    relayPayload["timestamp"]  = obj["timestamp"].toString();

    relayOrQueueDmControl(toUserId, fromUserId, "EDIT", MAGIC_DM_MESSAGE_EDIT_RECEIVE, relayPayload);
}

void CommandController::handleDmMessageDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    QString messageId   = obj["messageId"].toString().trimmed();

    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0 || messageId.isEmpty()) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);
    relayPayload["messageId"]  = messageId;

    relayOrQueueDmControl(toUserId, fromUserId, "DELETE", MAGIC_DM_MESSAGE_DELETE_RECEIVE, relayPayload);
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