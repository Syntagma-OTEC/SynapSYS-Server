#include "src/handlers/account/RecoveryHandler.h"

#include "src/handlers/account/CodesHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/utils/AuthUtils.h"
#include "src/shared/LoginCredential.h"
#include "src/security/CredentialVerifier.h"

#include <sodium.h>
#include <QJsonObject>

namespace synapsys::controller {

namespace {
    // Requests and code recoveries cost the budget as they come in (each guess an Argon2); a verify only checks it.
    bool withinRecoveryBudget(ClientRequest& r, bool spend) {
        RateLimiter& limiter = r.ctx.services.limiters[app::Limit::Recovery];
        if (spend ? limiter.take(r.peerIp) : limiter.isAllowed(r.peerIp)) return true;
        r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", limiter.secondsUntilUnlocked(r.peerIp)}});
        return false;
    }

    /** @brief Whether a string has the shape of an account id: 32 upper-case hex characters. */
    bool isAccountId(const QString& s) {
        if (s.size() != 32) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'F'))) return false;
        return true;
    }

    /** @brief Ends the login lockouts on a name from every address, and its slow-down; keyed as AuthHandler counts guesses. */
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

void RecoveryHandler::handleRecoveryRequest(ClientRequest& r) {
    if (!withinRecoveryBudget(r, true)) return;

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    QString accountId = r.body["accountId"].toString().trimmed().toUpper();
    // The shape every account id has; anything else is nobody's, and says so without a lookup.
    if (!isAccountId(accountId)) return r.fail(ErrorCode::MissingAccountId);

    // Issued whether or not the account exists, or this would be an oracle for real account ids; an unknown
    // account fails at verify like a wrong key. What one connection can make this side remember is kept small.
    static constexpr int kMaxPendingChallenges = 16;
    if (pendingChallenges.size() >= kMaxPendingChallenges && !pendingChallenges.contains(accountId))
        pendingChallenges.clear();
    const QString challengeHex = randomChallengeHex();
    pendingChallenges[accountId] = challengeHex;

    // The recovery key's salt, stored at registration so a rename cannot change it under the seed phrase.
    // An account without one gets a stable, unguessable one, so the answer has one shape either way.
    QString salt = ctx.userDatabase.getRecoverySalt(accountId);
    if (salt.size() != 32) salt = ctx.userDatabase.decoyRecoverySalt(accountId);

    QJsonObject payload;
    payload["challenge"] = challengeHex;
    payload["salt"]      = salt;
    r.layer->sendSecure(r.socket, Magic::RecoveryChallenge, 0, payload);
}

void RecoveryHandler::handleRecoveryVerify(ClientRequest& r) {
    if (!withinRecoveryBudget(r, false)) return;

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const QJsonObject& obj = r.body;
    QString accountId = obj["accountId"].toString().trimmed().toUpper();
    QString signatureHex = obj["signature"].toString().trimmed();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();
    // Chosen by the client, which derived the new credential with it.
    const QString newSalt = obj["newSalt"].toString().trimmed().toLower();

    if (!isAccountId(accountId) || signatureHex.isEmpty() || !isTransportHash(newPasswordHash)
        || !synapsys::auth::isLoginSalt(newSalt)) return r.fail(ErrorCode::MissingFields);

    if (!pendingChallenges.contains(accountId)) return r.fail(ErrorCode::NoPendingChallenge);

    QString challengeHex = pendingChallenges.take(accountId);

    QString pubKeyHex = ctx.userDatabase.getRecoveryKey(accountId);
    QByteArray pubKey    = QByteArray::fromHex(pubKeyHex.toLatin1());
    QByteArray signature = QByteArray::fromHex(signatureHex.toLatin1());
    QByteArray challenge = QByteArray::fromHex(challengeHex.toLatin1());

    // Not the bare challenge: its own domain, naming this server, the account and the new credential,
    // so the signature is good for this recovery and nothing else.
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
        ctx.services.limiters[app::Limit::Recovery].recordFailure(r.peerIp);
        return r.fail(ErrorCode::InvalidSignature);
    }

    std::string argon2Hash;
    try {
        argon2Hash = synapsys::auth::keyedVerifier(accountId, newPasswordHash).toStdString();
    } catch (const std::exception& e) {
        qWarning() << "A recovered credential could not be kept:" << e.what();
        return r.fail(ErrorCode::ServerError);
    }

    // By account id only: getUser() also matches usernames, and a username can look like someone else's account id.
    User user = ctx.userDatabase.getUserByAccountId(accountId);
    if (user.userId() == 0 || user.isRestricted()) return r.fail(ErrorCode::AccountNotFound);

    if (!ctx.userDatabase.resetCredential(static_cast<uint64_t>(user.userId()), QString::fromStdString(argon2Hash), newSalt))
        return r.fail(ErrorCode::UpdateFailed);

    // The address's budget is not given back: recovering one's own account must not buy guesses at others'.
    // Recovery means the account was lost, so sessions on the old password end.
    disconnectUserSessions(ctx, static_cast<uint64_t>(user.userId()), QStringLiteral("PASSWORD_CHANGED"));

    // Whoever kept the name locked out by guessing no longer keeps its holder out: the new password works at once.
    clearLoginLockouts(ctx, user);

    r.ok({{"status", "success"}});

    // A new password nobody logged in to choose: if it was not the holder, an administrator sees it here.
    recordAudit(ctx, static_cast<uint64_t>(user.userId()), synapsys::model::AuditAction::MemberRecover,
                synapsys::model::AuditTarget::User, static_cast<uint64_t>(user.userId()), { {"by", "seed"} });
}

void RecoveryHandler::handleBackupCodeRecovery(ClientRequest& r) {
    // Counted as it comes in, as a recovery request is: each makes the server hash, or wait for a slot to, whatever comes of it.
    if (!withinRecoveryBudget(r, true)) return;

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const QJsonObject& obj = r.body;
    QString accountId       = obj["accountId"].toString().trimmed().toUpper();
    // The code itself stays on the device; this is its verifier.
    const QString verifier  = obj["verifier"].toString().trimmed().toLower();
    QString newPasswordHash = obj["newPassword"].toString().trimmed();
    const QString newSalt   = obj["newSalt"].toString().trimmed().toLower();

    if (!isAccountId(accountId) || UserDatabase::backupCodeDigest(verifier).isEmpty() || !isTransportHash(newPasswordHash)
        || !synapsys::auth::isLoginSalt(newSalt)) return r.fail(ErrorCode::MissingFields);

    // Before the code is spent, so a server too busy to hash cannot cost the user a code for nothing.
    std::string argon2Hash;
    try {
        argon2Hash = synapsys::auth::keyedVerifier(accountId, newPasswordHash).toStdString();
    } catch (const std::exception& e) {
        qWarning() << "A recovered credential could not be kept:" << e.what();
        return r.fail(ErrorCode::ServerError);
    }

    // Check and reset are one transaction, so a failure never spends the code. Same answer for an unknown account
    // and a wrong code. A code with a wrap also hands back its wraps and an admit token.
    uint64_t userId = 0;
    UserDatabase::CodeOpening opening;
    switch (ctx.userDatabase.resetWithBackupCode(accountId, verifier, QString::fromStdString(argon2Hash), newSalt, userId,
                                                 &opening)) {
    case UserDatabase::BackupReset::Done:
        break;
    case UserDatabase::BackupReset::InvalidCode:
        return r.fail(ErrorCode::InvalidCode);
    case UserDatabase::BackupReset::Failed:
        return r.fail(ErrorCode::UpdateFailed);
    }

    // The password is changed: a failed read below must not keep old sessions alive or leave the reply unsent.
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
    r.ok(answer);

    recordAudit(ctx, userId, synapsys::model::AuditAction::MemberRecover,
                synapsys::model::AuditTarget::User, userId, { {"by", "backupCode"} });
}

} // namespace synapsys::controller
