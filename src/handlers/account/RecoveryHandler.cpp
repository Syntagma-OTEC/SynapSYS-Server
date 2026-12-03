#include "src/handlers/account/RecoveryHandler.h"

#include "src/handlers/account/CodesHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/AuthUtils.h"
#include "src/shared/LoginCredential.h"
#include "src/security/CredentialVerifier.h"

#include <sodium.h>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

namespace {
    // Every recovery request costs the budget, not only failures: these run
    // before any login, and each guess makes the server do an Argon2.
    bool withinRecoveryBudget(ServerContext& ctx, const QString& peerIp, SocketType clientSocket,
                              SecureLayer* secureLayer, quint32 responseMagic) {
        if (ctx.services.limiters[app::Limit::Recovery].isAllowed(peerIp)) return true;
        const int wait = ctx.services.limiters[app::Limit::Recovery].secondsUntilUnlocked(peerIp);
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

    /**
     * @brief Ends the login lockouts on a name, from every address, and its slow-down.
     *
     * Keyed as AuthHandler counts password guesses: "<address>|<name>", the
     * name trimmed and lower-cased.
     */
    void clearLoginLockoutsOf(ServerContext& ctx, const QString& name) {
        const QString key = name.trimmed().toLower();
        if (key.isEmpty()) return;

        const QString suffix = QLatin1Char('|') + key;
        ctx.services.limiters[app::Limit::Login].recordSuccessWhere([&suffix](const QString& k) { return k.endsWith(suffix); });
        ctx.services.limiters[app::Limit::LoginName].recordSuccess(key);
    }

    /** @brief The same, under each name a login may give for the account: its name and its id. */
    void clearLoginLockouts(ServerContext& ctx, const User& user) {
        clearLoginLockoutsOf(ctx, user.username());
        clearLoginLockoutsOf(ctx, user.accountId());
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
    ctx.services.limiters[app::Limit::Recovery].recordFailure(peerIp);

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
    // Chosen by the client, which derived the new credential with it.
    const QString newSalt = obj["newSalt"].toString().trimmed().toLower();

    if (!isAccountId(accountId) || signatureHex.isEmpty() || !isTransportHash(newPasswordHash)
        || !synapsys::auth::isLoginSalt(newSalt)) {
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

    // Not the bare challenge: under a domain of its own, naming this server,
    // the account and the credential being set, so the signature is good for
    // this recovery and for nothing else the key could be made to sign.
    const QByteArray signedMessage = synapsys::auth::recoveryMessage(
        ctx.services.identity.publicKeyBytes(), accountId, challenge, newSalt, newPasswordHash);
    const bool verified =
        pubKey.size() == crypto_sign_PUBLICKEYBYTES &&
        signature.size() == crypto_sign_BYTES &&
        crypto_sign_verify_detached(
            reinterpret_cast<const unsigned char*>(signature.constData()),
            reinterpret_cast<const unsigned char*>(signedMessage.constData()), static_cast<unsigned long long>(signedMessage.size()),
            reinterpret_cast<const unsigned char*>(pubKey.constData())
        ) == 0;

    if (!verified) {
        ctx.services.limiters[app::Limit::Recovery].recordFailure(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "INVALID_SIGNATURE"}});
        return;
    }

    std::string argon2Hash;
    try {
        argon2Hash = synapsys::auth::keyedVerifier(accountId, newPasswordHash).toStdString();
    } catch (const std::exception& e) {
        qWarning() << "A recovered credential could not be kept:" << e.what();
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

    if (!ctx.userDatabase.resetCredential(static_cast<uint64_t>(user.userId()), QString::fromStdString(argon2Hash), newSalt)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 1, {{"error", "UPDATE_FAILED"}});
        return;
    }

    // The address's budget is not given back: recovering one's own account
    // must not buy guesses at everybody else's.
    // Recovery means the account was lost. Whoever still holds a session has it
    // on the old password.
    disconnectUserSessions(ctx, static_cast<uint64_t>(user.userId()), QStringLiteral("PASSWORD_CHANGED"));

    // Whoever kept the name locked out by guessing at it no longer keeps its
    // holder out: the new password works at once.
    clearLoginLockouts(ctx, user);

    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_RESPONSE, 0, {{"status", "success"}});

    // A recovery is a new password nobody logged in to choose: if it was not
    // the account's holder, this is where an administrator can see it.
    recordAudit(ctx, static_cast<uint64_t>(user.userId()), synapsys::model::audit::MemberRecover,
                synapsys::model::AuditTarget::User, static_cast<uint64_t>(user.userId()), { {"by", "seed"} });
}

void RecoveryHandler::handleBackupCodeRecovery(const std::string& message, SocketType clientSocket,
                                               const QString& peerIp, SecureLayer* secureLayer) {
    // Counted as it comes in, as a recovery request is: each one makes the
    // server hash, or wait for a slot to, whatever comes of it.
    if (!withinRecoveryBudget(ctx, peerIp, clientSocket, secureLayer, MAGIC_BACKUP_RECOVERY_RESPONSE)) return;
    ctx.services.limiters[app::Limit::Recovery].recordFailure(peerIp);

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QJsonObject obj = doc.object();
    QString accountId       = obj["accountId"].toString().trimmed().toUpper();
    // The code itself stays on the device; this is its verifier.
    const QString verifier  = obj["verifier"].toString().trimmed().toLower();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();
    const QString newSalt   = obj["newSalt"].toString().trimmed().toLower();

    if (!isAccountId(accountId) || UserDatabase::backupCodeDigest(verifier).isEmpty() || !isTransportHash(newPasswordHash)
        || !synapsys::auth::isLoginSalt(newSalt)) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    // Before the code is spent, so a server too busy to hash cannot cost
    // the user one of their codes for nothing.
    std::string argon2Hash;
    try {
        argon2Hash = synapsys::auth::keyedVerifier(accountId, newPasswordHash).toStdString();
    } catch (const std::exception& e) {
        qWarning() << "A recovered credential could not be kept:" << e.what();
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // The check and the reset are one transaction: whatever fails on the way,
    // the code is not spent. Same answer for an unknown account and a wrong code.
    // A code with a wrap opens it too, in the same transaction: its
    // wrap of the code key, the keyring wrap and an admit token come back.
    uint64_t userId = 0;
    UserDatabase::CodeOpening opening;
    switch (ctx.userDatabase.resetWithBackupCode(accountId, verifier, QString::fromStdString(argon2Hash), newSalt, userId,
                                                 &opening)) {
    case UserDatabase::BackupReset::Done:
        break;
    case UserDatabase::BackupReset::InvalidCode:
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "INVALID_CODE"}});
        return;
    case UserDatabase::BackupReset::Failed:
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 1, {{"error", "UPDATE_FAILED"}});
        return;
    }

    // The password is changed by now: nothing below may keep the old sessions
    // alive, or leave the reply unsent, if a read fails.
    disconnectUserSessions(ctx, userId, QStringLiteral("PASSWORD_CHANGED"));

    try {
        const User user = ctx.userDatabase.getUserByAccountId(accountId);
        if (user.userId() != 0) clearLoginLockouts(ctx, user);
    } catch (const std::exception&) {
        // The account id's own lockout, at least; the name's expires by itself.
        clearLoginLockoutsOf(ctx, accountId);
    }

    QJsonObject answer{ {"status", "success"} };
    if (opening.opened) addOpening(answer, opening);
    secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_RECOVERY_RESPONSE, 0, answer);

    recordAudit(ctx, userId, synapsys::model::audit::MemberRecover,
                synapsys::model::AuditTarget::User, userId, { {"by", "backupCode"} });
}

} // namespace synapsys::controller
