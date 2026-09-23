#include "RecoveryHandler.h"

#include "../../network/SecureProtocol.h"
#include "../../utils/AuthUtils.h"

#include <sodium.h>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

RecoveryHandler::RecoveryHandler(ServerContext& context)
    : ctx(context) {}

void RecoveryHandler::handleRecoveryRequest(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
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

void RecoveryHandler::handleRecoveryVerify(const std::string &message, SocketType clientSocket, SecureLayer *secureLayer) {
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

    // Signature checks out, so hash the new password and store it.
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

    const bool updated = UserDatabase::UpdateResult::Updated == ctx.userDatabase.updateUser(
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

void RecoveryHandler::handleBackupCodeRecovery(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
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

    const bool updated = UserDatabase::UpdateResult::Updated == ctx.userDatabase.updateUser(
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

} // namespace synapsys::controller
