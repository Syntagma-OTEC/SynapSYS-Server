#include "src/handlers/account/PasswordCheck.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/security/CredentialVerifier.h"
#include "src/shared/LoginCredential.h"
#include "src/utils/AuthUtils.h"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <QSet>

namespace synapsys::controller {

namespace {
    std::mutex& checksMutex() { static std::mutex m; return m; }
    std::condition_variable& checkReleased() { static std::condition_variable cv; return cv; }
    QSet<QString>& keysChecked() { static QSet<QString> held; return held; }
}

bool opens(const QString& stored, const QString& accountId, const QString& credential, const QString& legacy) {
    // After Second Apoptosis nothing opens, the old hashes included.
    if (synapsys::auth::keysWiped()) return false;

    // What this costs depends on the request alone, never on the account:
    // an old credential sent costs one Argon2, against the account's old
    // hash or, for anything else, a hash of nothing. Otherwise a slow
    // answer would tell which names exist unconverted, or keep an old code.
    bool legacyMatch = false;
    if (isTransportHash(legacy)) {
        static const std::string decoyArgon2 = hashPassword(std::string());
        const bool old = synapsys::auth::isLegacyHash(stored);
        legacyMatch = validateUser(legacy.toStdString(), old ? stored.toStdString() : decoyArgon2) && old;
    }
    const bool keyedMatch = synapsys::auth::keyedMatches(stored, accountId, credential);
    return legacyMatch || keyedMatch;
}

QString sessionLimiterKeyFor(const model::Client& client) {
    return QStringLiteral("session:") + QString::number(client.user.userId());
}

OneCheckAtATime::OneCheckAtATime(const QString& key) : key_(key) {
    std::unique_lock<std::mutex> lock(checksMutex());
    held_ = checkReleased().wait_for(lock, std::chrono::seconds(2), [this] { return !keysChecked().contains(key_); });
    if (held_) keysChecked().insert(key_);
}

OneCheckAtATime::~OneCheckAtATime() {
    if (!held_) return;
    {
        std::lock_guard<std::mutex> lock(checksMutex());
        keysChecked().remove(key_);
    }
    checkReleased().notify_all();
}

bool spendPasswordOp(ClientRequest& r) {
    int retryAfter = 0;
    if (r.ctx.services.limiters[app::Limit::PasswordOp].trySpend(QStringLiteral("pw:") + QString::number(r.client.user.userId()), 1.0, &retryAfter))
        return true;

    r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", retryAfter}});
    return false;
}

bool verifyCurrentPassword(ClientRequest& r) {
    const QString currentPwd = r.body.value("current").toString();
    const QString currentLegacy = r.body.value("currentLegacy").toString();
    const QString limiterKey = sessionLimiterKeyFor(r.client);
    const OneCheckAtATime oneAtATime(limiterKey);
    if (!oneAtATime.held()) {
        r.fail(ErrorCode::ServerBusy);
        return false;
    }

    services::RateLimiter& login = r.ctx.services.limiters[app::Limit::Login];
    if (!login.isAllowed(limiterKey)) {
        r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", login.secondsUntilUnlocked(limiterKey)}});
        return false;
    }

    // Before the hash, whether or not the password turns out right.
    if (!spendPasswordOp(r)) return false;

    // Read fresh: the login snapshot predates a password changed on this session.
    const User current = r.ctx.userDatabase.getUserForLogin(static_cast<qint64>(r.client.user.userId()));
    if (!isTransportHash(currentPwd) || current.hashedPassword().isEmpty()
        || !opens(current.hashedPassword(), current.accountId(), currentPwd, currentLegacy)) {
        login.recordFailure(limiterKey);
        r.fail(ErrorCode::WrongPassword);
        return false;
    }

    // An account still on its password from before protocol 53, signed in by a
    // remembered login: converted here, as a login would have.
    if (synapsys::auth::isLegacyHash(current.hashedPassword())) {
        try {
            r.ctx.userDatabase.replaceHashedPassword(static_cast<uint64_t>(current.userId()), current.hashedPassword(),
                                                     synapsys::auth::keyedVerifier(current.accountId(), currentPwd));
        } catch (const std::exception& e) {
            qWarning() << "A password from before protocol 53 was not converted:" << e.what();
        }
    }

    login.recordSuccess(limiterKey);
    return true;
}

}
