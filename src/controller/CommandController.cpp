#include "CommandController.h"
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
    : ctx(context) {}

void CommandController::handleLogin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    QByteArray jsonData = QByteArray::fromStdString(message);
    QJsonDocument doc = QJsonDocument::fromJson(jsonData);

    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 3, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    qint64 id = obj["id"].toInteger();
    QString username = obj["username"].toString().trimmed();
    QString passwordHash = obj["password"].toString().trimmed();

    if (username.isEmpty() || passwordHash.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 3, {{"error", "MISSING_FILEDS"}});
        return;
    }

    if (!ctx.services.loginLimiter.isAllowed(username)) {
        int wait = ctx.services.loginLimiter.secondsUntilUnlocked(username);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return;
    }

    User storedUser = ctx.userDatabase.getUser(id, username.toStdString());
    if (storedUser.username().isEmpty() || !storedUser.isActive()) {
        ctx.services.loginLimiter.recordFailure(username);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 3, {{"error", "USER_NOT_FOUND"}});
        return;
    }

    if (!validateUser(passwordHash.toStdString(), storedUser.hashedPassword().toStdString())) {
        ctx.services.loginLimiter.recordFailure(username);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "CREDENTIALS"}});
        return;
    }

    ctx.services.loginLimiter.recordSuccess(username);

    client.user = storedUser;
    QJsonObject payload;
    payload["status"] = "success";
    payload["user"] = storedUser.toJsonObject();

    QJsonArray channelsArray = buildChannelsArray();
    payload["channels"] = channelsArray;

    secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 0, payload);

    payload["message"] = QString("[SERVER]: ") + QString::fromStdString(dotenv::config.get<std::string>("MOTD", "Welcome!"));
    secureLayer->sendSecure(clientSocket, MAGIC_SERVER_BROADCAST, 0, payload);

    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        ctx.state.clients.push_back(client);
    }

    qInfo() << username << " has logged in.";
    ctx.messageController.handleClientLoginMessage(username.toStdString());
}

void CommandController::handleRegister(const std::string& message, SocketType clientSocket, const QString& peerIp, SecureLayer* secureLayer) {
    QByteArray jsonData = QByteArray::fromStdString(message);
    QJsonDocument doc = QJsonDocument::fromJson(jsonData);

    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 3, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString username     = obj["username"].toString().trimmed();
    QString passwordHash = obj["password"].toString().trimmed();
    QString inviteCode   = obj["inviteCode"].toString().trimmed();

    if (username.isEmpty() || passwordHash.isEmpty() || inviteCode.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 3, {{"error", "MISSING_FIELDS"}});
        return;
    }

    if (!ctx.services.inviteLimiter.isAllowed(peerIp)) {
        int wait = ctx.services.inviteLimiter.secondsUntilUnlocked(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return;
    }

    auto inviteResult = ctx.services.invites.validateAndConsume(inviteCode, username);
    if (inviteResult != InviteResult::Valid) {
        ctx.services.inviteLimiter.recordFailure(peerIp);
        QString reason;
        switch (inviteResult) {
            case InviteResult::Expired:     reason = "INVITE_EXPIRED";     break;
            case InviteResult::AlreadyUsed: reason = "INVITE_ALREADY_USED"; break;
            case InviteResult::NotFound:    reason = "INVITE_INVALID";     break;
            default: reason = "INVITE_INVALID"; break;
        }
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", reason}});
        return;
    }

    ctx.services.inviteLimiter.recordSuccess(peerIp);

    // Hash password with Argon2 for storage
    std::string argon2Hash;
    try {
        argon2Hash = hashPassword(passwordHash.toStdString());
    } catch (const std::exception& e) {
        qWarning() << "Password hashing failed: " << e.what() << "\n";
        ctx.services.invites.release(inviteCode);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // Generate account ID — 16 random bytes as 32 hex chars
    unsigned char rawId[16];
    randombytes_buf(rawId, sizeof(rawId));
    QString accountId;
    for (int i = 0; i < 16; i++)
        accountId += QString("%1").arg(rawId[i], 2, 16, QLatin1Char('0'));
    accountId = accountId.toUpper();

    // Generate 8 base32 backup codes, hash each with Argon2
    static const char* base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    QStringList plainCodes;
    QStringList hashedCodes;

    for (int i = 0; i < 8; i++) {
        QString code;
        unsigned char buf[10];
        randombytes_buf(buf, sizeof(buf));
        for (int j = 0; j < 10; j++)
            code += base32Chars[buf[j] % 32];
        // Format as XXXXX-XXXXX for readability
        code.insert(5, '-');
        plainCodes << code;

        char hash[crypto_pwhash_STRBYTES];
        std::string codeStd = code.toStdString();
        if (crypto_pwhash_str(
                hash,
                codeStd.c_str(), codeStd.size(),
                crypto_pwhash_OPSLIMIT_INTERACTIVE,
                crypto_pwhash_MEMLIMIT_INTERACTIVE
            ) != 0) {
            ctx.services.invites.release(inviteCode);
            secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
            return;
        }
        hashedCodes << QString::fromStdString(std::string(hash));
    }

    uint64_t userId = generateSnowflake();

    // assets/users.png does not change at runtime, so encode/decode once and reuse cached string instead of hitting disk on every registration.
    static const QString defaultPfpBase64 = [] {
        QByteArray encoded = imageFileToBase64("assets/user.png");
        return encoded.isEmpty() ? QString() : QString::fromLatin1(encoded);
    }();

    User user(
        0, userId,
        username,
        accountId,
        defaultPfpBase64,
        QString::fromStdString(argon2Hash),
        "member",
        QDateTime::currentDateTime(),
        true,
        hashedCodes
    );

    if (ctx.userDatabase.insertUser(user)) {
        // Store recovery public key
        QString recoveryKey = obj["recoveryKey"].toString().trimmed();
        if (!recoveryKey.isEmpty()) {
            ctx.userDatabase.storeRecoveryKey(userId, recoveryKey);
        }

        QJsonObject payload;
        payload["status"]    = "success";
        payload["user"]      = user.toJsonObject();
        payload["accountId"] = accountId;

        // Send plain codes to client — shown once, never stored
        QJsonArray codesArray;
        for (const QString& c : plainCodes)
            codesArray.append(c);
        payload["backupCodes"] = codesArray;

        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 0, payload);
    } else {
        ctx.services.invites.release(inviteCode);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "USER_EXISTS"}});
        close(clientSocket);
    }
}

void CommandController::handleUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    QJsonDocument doc = QJsonDocument::fromJson(QString::fromStdString(message).toUtf8());
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "UPDATE_FAIL INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString userIdStr = obj.value("userId").toString();
    QString username = obj.value("username").toString();
    QString currentPwd = obj.value("current").toString();
    QString newPwd = obj.value("new").toString();
    QString avatar = obj.value("avatar").toString();

    bool ok = false;
    qint64 userId = userIdStr.toLongLong(&ok);
    if (!ok) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "UPDATE_FAIL BAD_USERID"}});
        return;
    }

    std::string argon2NewPwd = "";
    if (!newPwd.isEmpty()) {
        try {
            argon2NewPwd = hashPassword(newPwd.toStdString());
        } catch (const std::exception& e) {
            qWarning() << "Password hashing failed: " << e.what() << "\n";
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
            return;
        }
    }

    bool success = ctx.userDatabase.updateUser(
       userId,
       currentPwd.toStdString(),
       username.isEmpty()  ? "" : username.toStdString(),
       newPwd.isEmpty()    ? "" : argon2NewPwd,
       avatar.isEmpty()    ? "" : avatar.toStdString()
    );

    if (success) {
        client.user = ctx.userDatabase.getUser(userId);
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 0, {{"status", "success"}, {"user", client.user.toJsonObject()}});
    } else {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "UPDATE_FAIL"}});
    }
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
    bool isClientLoggedIn = false;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (c.socket == clientSocket && c.user.isActive()) {
                isClientLoggedIn = true;
                break;
            }
        }
    }

    if (!isClientLoggedIn) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "NOT_CONNECTED"}});
        return false;
    }

    return true;
}

QJsonArray CommandController::buildChannelsArray() {
    return ctx.messageController.returnChannelStructure();
}

void CommandController::handleRecoveryRequest(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QString accountId = doc.object()["accountId"].toString().trimmed().toUpper();
    if (accountId.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "MISSING_ACCOUNT_ID"}});
        return;
    }

    // Check account exists and has a recovery key
    QString pubKeyHex = ctx.userDatabase.getRecoveryKey(accountId);
    if (pubKeyHex.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "ACCOUNT_NOT_FOUND"}});
        return;
    }

    // Generate 32-byte random challenge
    unsigned char challengeBytes[32];
    randombytes_buf(challengeBytes, sizeof(challengeBytes));
    QString challengeHex;
    for (int i = 0; i < 32; i++)
        challengeHex += QString("%1").arg(challengeBytes[i], 2, 16, QLatin1Char('0'));

    // Store pending challenge keyed by accountId;
    pendingChallenges[accountId] = challengeHex;

    QJsonObject payload;
    payload["challenge"] = challengeHex;
    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_CHALLENGE, 0, payload);

}

void CommandController::handleRecoveryVerify(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString accountId = obj["accountId"].toString().trimmed().toUpper();
    QString signatureHex = obj["signature"].toString().trimmed();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();

    if (accountId.isEmpty() || signatureHex.isEmpty() || newPasswordHash.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    // check we have a pending challenge for this account
    if (!pendingChallenges.contains(accountId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "NO_PENDING_CHALLENGE"}});
        return;
    }

    QString challengeHex = pendingChallenges.take(accountId);

    // Retrieve stored public key
    QString pubKeyHex = ctx.userDatabase.getRecoveryKey(accountId);
    if (pubKeyHex.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "ACCOUNT_NOT_FOUND"}});
        return;
    }

    // Decode hex strings to bytes
    QByteArray pubKey      = QByteArray::fromHex(pubKeyHex.toLatin1());
    QByteArray signature   = QByteArray::fromHex(signatureHex.toLatin1());
    QByteArray challenge   = QByteArray::fromHex(challengeHex.toLatin1());

    if (pubKey.size() != crypto_sign_PUBLICKEYBYTES ||
        signature.size() != crypto_sign_BYTES) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_KEY_OR_SIG"}});
        return;
    }

    // Verify Ed25519 signature
    if (crypto_sign_verify_detached(
        reinterpret_cast<const unsigned char*>(signature.constData()),
        reinterpret_cast<const unsigned char*>(challenge.constData()), challenge.size(),
        reinterpret_cast<const unsigned char*>(pubKey.constData())
    ) != 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_SIGNATURE"}});
        return;
    }

    // Signature valid — hash new password with Argon2 and update
    std::string argon2Hash;
    try {
        argon2Hash = hashPassword(newPasswordHash.toStdString());
    } catch (const std::exception& e) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // Get user by accountId to obtain userId for updateUser
    User user = ctx.userDatabase.getUser(0, accountId.toStdString());
    if (user.userId() == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "ACCOUNT_NOT_FOUND"}});
        return;
    }

    bool updated = ctx.userDatabase.updateUser(
        user.userId(),
        "",                          // no old password required for recovery
        "",                          // no username change
        QString::fromStdString(argon2Hash).toStdString(),
        "",                          // no avatar change
        true
    );

    if (!updated) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "UPDATE_FAILED"}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 0, {{"status", "success"}});
}

void CommandController::handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString accountId       = obj["accountId"].toString().trimmed().toUpper();
    QString code            = obj["code"].toString().trimmed().toUpper();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();

    if (accountId.isEmpty() || code.isEmpty() || newPasswordHash.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    // Verify and consume the backup code
    if (!ctx.userDatabase.verifyAndConsumeBackupCode(accountId, code)) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "INVALID_CODE"}});
        return;
    }

    // Hash new password with Argon2
    std::string argon2Hash;
    try {
        argon2Hash = hashPassword(newPasswordHash.toStdString());
    } catch (const std::exception& e) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // Get user by accountId
    User user = ctx.userDatabase.getUser(0, accountId.toStdString());
    if (user.userId() == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "ACCOUNT_NOT_FOUND"}});
        return;
    }

    bool updated = ctx.userDatabase.updateUser(
        user.userId(),
        "",
        "",
        QString::fromStdString(argon2Hash).toStdString(),
        "",
        true  // skip password verification
    );

    if (!updated) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "UPDATE_FAILED"}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 0, {{"status", "success"}});
}

void CommandController::handleUserManagementAction(
    const std::string& message,
    SocketType clientSocket,
    Client& client,
    SecureLayer* secureLayer)
{
    using namespace synapsys::model;

    if (!loginCheck(clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString actionStr = obj["action"].toString();
    QString targetUserIdStr = obj["userId"].toString();

    UserAction action = userActionFromString(actionStr);
    if (action == UserAction::Unknown) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "UNKNOWN_ACTION"}});
        return;
    }

    Role requesterRole = roleFromString(client.user.role());
    if (!roleCanPerform(requesterRole, action)) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "FORBIDDEN"}});
        return;
    }

    bool ok = false;
    uint64_t targetUserId = targetUserIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }

    if (targetUserId == static_cast<uint64_t>(client.user.userId()) && isSelfLockoutAction(action)) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "CANNOT_TARGET_SELF"}});
        return;
    }

    // Every action targets someone — resolve them once, up front, so we
    // can rank-check before doing anything (also covers kick, which
    // previously never looked the target up at all).
    User target = ctx.userDatabase.getUserAnyStatus(targetUserId);
    if (target.userId() == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "USER_NOT_FOUND"}});
        return;
    }

    Role targetRole = roleFromString(target.role());
    if (!roleCanTarget(requesterRole, targetRole)) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "INSUFFICIENT_RANK"}});
        return;
    }

    bool success = false;
    bool shouldDisconnectTarget = false;
    QString reasonCode;

    switch (action) {
        case UserAction::Promote:
            success = ctx.userDatabase.setUserRole(targetUserId, roleToString(Role::Moderator));
            break;

        case UserAction::Demote:
            success = ctx.userDatabase.setUserRole(targetUserId, roleToString(Role::Member));
            break;

        case UserAction::Kick:
            success = true;
            shouldDisconnectTarget = true;
            reasonCode = "KICKED_BY_ADMIN";
            break;

        case UserAction::Ban:
            success = ctx.userDatabase.deactivateUser(target.id());
            shouldDisconnectTarget = success;
            reasonCode = "BANNED_BY_ADMIN";
            break;

        case UserAction::Unban:
            success = ctx.userDatabase.reactivateUser(target.id());
            break;

        case UserAction::Delete:
            success = ctx.userDatabase.deleteUser(target.id());
            shouldDisconnectTarget = success;
            reasonCode = "ACCOUNT_DELETED";
            break;

        case UserAction::Unknown:
            break; // unreachable — filtered above
    }

    if (!success) {
        secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 1, {{"error", "ACTION_FAILED"}});
        return;
    }

    if (shouldDisconnectTarget) {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        for (const auto& c : ctx.state.clients) {
            if (static_cast<uint64_t>(c.user.userId()) == targetUserId) {
                auto it = ctx.state.secureLayers.find(c.socket);
                if (it != ctx.state.secureLayers.end() && it->second) {
                    it->second->sendSecure(c.socket, MAGIC_ERROR, 1, {{"error", reasonCode}});
                }
                shutdown(c.socket, SHUT_RDWR);
                break;
            }
        }
    }

    QJsonObject res;
    res["status"] = "success";
    res["action"] = actionStr;
    res["userId"] = targetUserIdStr;
    secureLayer->sendSecure(clientSocket, MAGIC_USER_MGMT_ACTION_RESPONSE, 0, res);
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