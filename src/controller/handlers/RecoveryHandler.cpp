#include "RecoveryHandler.h"

#include "HandlerSupport.h"
#include "../../network/SecureProtocol.h"
#include "../../utils/AuthUtils.h"

#include <sodium.h>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

namespace {
    // Every recovery request costs the budget, not only failures: these run
    // before any login, and each guess makes the server do an Argon2.
    bool withinRecoveryBudget(ServerContext& ctx, const QString& peerIp, SocketType clientSocket,
                              SecureLayer* secureLayer, quint32 responseMagic) {
        if (ctx.services.recoveryLimiter.isAllowed(peerIp)) return true;
        const int wait = ctx.services.recoveryLimiter.secondsUntilUnlocked(peerIp);
        secureLayer->sendSecure(clientSocket, responseMagic, 1,
                                {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return false;
    }

    /** @brief Whether a string has the shape of an account id: 32 upper-case hex characters. */
    bool isAccountId(const QString& s) {
        if (s.size() != 32) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'F'))) return false;
        return true;
    }

    QString randomChallengeHex() {
        unsigned char challengeBytes[32];
        randombytes_buf(challengeBytes, sizeof(challengeBytes));
        QString hex;
        for (int i = 0; i < 32; i++)
            hex += QString("%1").arg(challengeBytes[i], 2, 16, QLatin1Char('0'));
        return hex;
    }
}

RecoveryHandler::RecoveryHandler(ServerContext& context)
    : ctx(context) {}

void RecoveryHandler::handleRecoveryRequest(const std::string &message, SocketType clientSocket,
                                            const QString& peerIp, SecureLayer *secureLayer) {
    if (!withinRecoveryBudget(ctx, peerIp, clientSocket, secureLayer, MAGIC_RECOVERY_RESPONSE)) return;
    ctx.services.recoveryLimiter.recordFailure(peerIp);

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QString accountId = doc.object()["accountId"].toString().trimmed().toUpper();
    // The shape every account id has; anything else is nobody's, and says so
    // without a lookup.
    if (!isAccountId(accountId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "MISSING_ACCOUNT_ID"}});
        return;
    }

    // Issued whether or not the account exists. Answering differently would
    // make this endpoint an oracle for which account ids are real; an unknown
    // account simply fails at verify, like a wrong key would.
    // A connection asking about account after account is not recovering
    // anything; what it may make this side remember is kept small.
    static constexpr int kMaxPendingChallenges = 16;
    if (pendingChallenges.size() >= kMaxPendingChallenges && !pendingChallenges.contains(accountId))
        pendingChallenges.clear();
    const QString challengeHex = randomChallengeHex();
    pendingChallenges[accountId] = challengeHex;

    // The salt the recovery key was derived with. Stored at registration, so
    // a later rename cannot change it out from under the seed phrase.
    // A stable, unguessable one for an account that has none, so the
    // answer is the same shape whether or not the account exists.
    QString salt = ctx.userDatabase.getRecoverySalt(accountId);
    if (salt.size() != 32) salt = ctx.userDatabase.decoyRecoverySalt(accountId);

    QJsonObject payload;
    payload["challenge"] = challengeHex;
    payload["salt"]      = salt;
    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_CHALLENGE, 0, payload);
}

void RecoveryHandler::handleRecoveryVerify(const std::string &message, SocketType clientSocket,
                                           const QString& peerIp, SecureLayer *secureLayer) {
    if (!withinRecoveryBudget(ctx, peerIp, clientSocket, secureLayer, MAGIC_RECOVERY_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString accountId = obj["accountId"].toString().trimmed().toUpper();
    QString signatureHex = obj["signature"].toString().trimmed();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();

    if (!isAccountId(accountId) || signatureHex.isEmpty() || !isTransportHash(newPasswordHash)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    if (!pendingChallenges.contains(accountId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "NO_PENDING_CHALLENGE"}});
        return;
    }

    QString challengeHex = pendingChallenges.take(accountId);

    QString pubKeyHex = ctx.userDatabase.getRecoveryKey(accountId);
    QByteArray pubKey    = QByteArray::fromHex(pubKeyHex.toLatin1());
    QByteArray signature = QByteArray::fromHex(signatureHex.toLatin1());
    QByteArray challenge = QByteArray::fromHex(challengeHex.toLatin1());

    const bool verified =
        pubKey.size() == crypto_sign_PUBLICKEYBYTES &&
        signature.size() == crypto_sign_BYTES &&
        crypto_sign_verify_detached(
            reinterpret_cast<const unsigned char*>(signature.constData()),
            reinterpret_cast<const unsigned char*>(challenge.constData()), challenge.size(),
            reinterpret_cast<const unsigned char*>(pubKey.constData())
        ) == 0;

    if (!verified) {
        ctx.services.recoveryLimiter.recordFailure(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_SIGNATURE"}});
        return;
    }

    std::string argon2Hash;
    try {
        argon2Hash = hashPassword(newPasswordHash.toStdString());
    } catch (const std::exception& e) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // By account id only. getUser() also matches usernames, and a username can
    // be registered that looks exactly like someone else's account id.
    User user = ctx.userDatabase.getUserByAccountId(accountId);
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

    // The address's budget is not given back: recovering one's own account
    // must not buy guesses at everybody else's.
    // Recovery means the account was lost. Whoever still holds a session has it
    // on the old password.
    disconnectUserSessions(ctx, static_cast<uint64_t>(user.userId()), QStringLiteral("PASSWORD_CHANGED"));
    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 0, {{"status", "success"}});
}

void RecoveryHandler::handleBackupCodeRecovery(const std::string& message, SocketType clientSocket,
                                               const QString& peerIp, SecureLayer* secureLayer) {
    if (!withinRecoveryBudget(ctx, peerIp, clientSocket, secureLayer, MAGIC_BACKUP_RECOVERY_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString accountId       = obj["accountId"].toString().trimmed().toUpper();
    QString code            = obj["code"].toString().trimmed().toUpper();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();

    if (!isAccountId(accountId) || code.isEmpty() || code.size() > 16 || !isTransportHash(newPasswordHash)) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    // Same answer for an unknown account and a wrong code.
    if (!ctx.userDatabase.verifyAndConsumeBackupCode(accountId, code)) {
        ctx.services.recoveryLimiter.recordFailure(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "INVALID_CODE"}});
        return;
    }

    std::string argon2Hash;
    try {
        argon2Hash = hashPassword(newPasswordHash.toStdString());
    } catch (const std::exception& e) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    User user = ctx.userDatabase.getUserByAccountId(accountId);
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

    disconnectUserSessions(ctx, static_cast<uint64_t>(user.userId()), QStringLiteral("PASSWORD_CHANGED"));
    secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 0, {{"status", "success"}});
}

} // namespace synapsys::controller
