#include "src/handlers/account/AuthHandler.h"

#include "src/handlers/chat/AttachmentHandler.h"
#include "src/handlers/account/CodesHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/network/OutboundQueue.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/security/CredentialVerifier.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/utils/NetworkKeys.h"
#include "src/utils/AuthUtils.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/GifSanitizer.h"
#include "src/utils/ImageUtils.h"
#include "src/utils/UploadedPicture.h"
#include "src/shared/LoginCredential.h"
#include "src/shared/UsernamePolicy.h"

#include <sodium.h>
#include <sys/socket.h>
#include <algorithm>
#include <memory>
#include <mutex>
#include <chrono>
#include <thread>
#include <condition_variable>
#include <optional>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

#include <array>
#include <cmath>

using synapsys::services::InviteResult;

namespace synapsys::controller {

namespace {
    // The users table compares names case-insensitively, so "Alice" and
    // "alice" are one account. The limiter has to see them as one key too,
    // or every spelling of a name gets a budget of its own.
    QString limiterKeyFor(const QString& username) {
        return username.trimmed().toLower();
    }

    /**
     * @brief The login lockout's key: a name, as guessed at from one address.
     *
     * Per address, so a stranger guessing at a name locks out only themselves
     * and never the name's holder; the name over every address only slows
     * turns strangers away for a while (app::Limit::LoginName).
     */
    QString lockoutKeyFor(const QString& name, const QString& address) {
        return address + QLatin1Char('|') + name;
    }


    /** @brief The budget key for password checks made from inside a session. */
    QString sessionLimiterKeyFor(const Client& client) {
        return QStringLiteral("session:") + QString::number(client.user.userId());
    }

    /**
     * @brief What an account's profile becomes when its Apoptosis Code erases it.
     * @param slot The code that was typed, as read for the login.
     * @param keepChain The resume chain of the sign-in doing the erasing.
     */
    UserDatabase::ErasedProfile erasedProfileFor(const UserDatabase::ApoptosisSlot& slot, const QString& keepChain) {
        // No picture: the client makes one of the initial, as for anyone without one.
        UserDatabase::ErasedProfile profile;
        profile.extraHash = slot.hash;
        profile.own = slot.own;
        profile.usedMs = QDateTime::currentMSecsSinceEpoch();
        profile.keepChain = keepChain;

        unsigned char raw[16];
        randombytes_buf(raw, sizeof(raw));
        profile.wipeMark = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(raw), sizeof(raw)).toHex());
        return profile;
    }

    /**
     * @brief Whether @p credential opens what an account keeps of a secret.
     *
     * A keyed verifier is checked against the credential; an Argon2 hash from
     * before protocol 53 against the legacy one the client sent beside it, if
     * any. Only the second costs a turn at the hash slots.
     *
     * @param stored What the account keeps: its password, or its Apoptosis Code.
     * @param accountId The account, which a keyed verifier is bound to.
     */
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

    /**
     * @brief Whether @p cookie is a known device of the account named @p username, under its present password.
     *
     * The database is asked only for a cookie that carries this server's MAC.
     */
    bool isKnownDevice(ServerContext& ctx, const QString& cookie, const QString& username) {
        const auto known = synapsys::auth::readKnownDevice(cookie);
        if (!known) return false;
        const User owner = ctx.userDatabase.getUserForLogin(0, username.toStdString());
        return owner.userId() != 0 && known->isFor(static_cast<uint64_t>(owner.userId()), owner.hashedPassword());
    }

    /** @brief What an unknown name is checked against: as much work as a real account, and never a match. */
    const QString& decoyVerifier() {
        static const QString decoy = synapsys::auth::kVerifierPrefix + QString(2 * crypto_generichash_BYTES, QLatin1Char('0'));
        return decoy;
    }

    /**
     * @brief How many password logins from devices not known to their account came in lately.
     *
     * Over the last ten seconds, server-wide. Above LOGIN_POW_THRESHOLD (100 by
     * default, 0 for never) such logins carry a proof of work, harder the more
     * there are, so a crowd of strangers pays for the logins it crowds.
     */
    class StrangerLogins {
    public:
        static void note() {
            std::lock_guard<std::mutex> lock(mutex());
            bucketFor(nowSeconds()) += 1;
        }

        /** @return The leading zero bits to ask for now; 0 for none. */
        static int powBits() {
            static const int threshold = std::clamp(dotenv::config.get<int>("LOGIN_POW_THRESHOLD", 100), 0, 1000000);
            if (threshold == 0) return 0;

            int total = 0;
            {
                std::lock_guard<std::mutex> lock(mutex());
                const qint64 now = nowSeconds();
                for (int i = 0; i < kSeconds; ++i)
                    if (now - seconds()[i] < kSeconds) total += counts()[i];
            }
            if (total < threshold) return 0;

            // 16 bits at the threshold, two more each time it doubles, up to the cap.
            const int doublings = static_cast<int>(std::log2(double(total) / threshold));
            return std::min(synapsys::auth::kMaxPowBits, 16 + 2 * doublings);
        }

    private:
        static constexpr int kSeconds = 10;
        static qint64 nowSeconds() { return QDateTime::currentSecsSinceEpoch(); }
        static std::mutex& mutex() { static std::mutex m; return m; }
        static std::array<int, kSeconds>& counts() { static std::array<int, kSeconds> c{}; return c; }
        static std::array<qint64, kSeconds>& seconds() { static std::array<qint64, kSeconds> s{}; return s; }
        static int& bucketFor(qint64 now) {
            const int i = static_cast<int>(now % kSeconds);
            if (seconds()[i] != now) { seconds()[i] = now; counts()[i] = 0; }
            return counts()[i];
        }
    };

    /** @brief Longer than any account's name: the policy allows 32, an account id is 32. */
    constexpr int kMaxLoginNameLength = 64;

    /**
     * @brief The backup-code verifiers a request carries, if they are a full set.
     * @param value The request's "verifiers".
     * @return kBackupCodeCount distinct verifiers, or nothing.
     */
    std::optional<QStringList> backupVerifiersIn(const QJsonValue& value) {
        const QJsonArray array = value.toArray();
        if (array.size() != synapsys::auth::kBackupCodeCount) return std::nullopt;
        QStringList out;
        for (const QJsonValue& v : array) {
            const QString verifier = v.toString();
            if (UserDatabase::backupCodeDigest(verifier).isEmpty() || out.contains(verifier)) return std::nullopt;
            out << verifier;
        }
        return out;
    }
}

namespace {
    /**
     * @brief One password check at a time for one account.
     *
     * The limiter is asked before a check and told after it, so checks run
     * side by side would all be let through before the first failure counted,
     * as many guesses as there are workers. Held from asking the limiter to
     * telling it, this keeps its count exact. A second check for the same
     * account waits its turn, briefly, rather than being turned away: two
     * devices logging in at once is ordinary.
     */
    class OneCheckAtATime {
    public:
        /** @param key The account, as the limiter knows it. */
        explicit OneCheckAtATime(const QString& key) : key_(key) {
            std::unique_lock<std::mutex> lock(mutex());
            held_ = released().wait_for(lock, std::chrono::seconds(2), [this] { return !keys().contains(key_); });
            if (held_) keys().insert(key_);
        }
        ~OneCheckAtATime() {
            if (!held_) return;
            {
                std::lock_guard<std::mutex> lock(mutex());
                keys().remove(key_);
            }
            released().notify_all();
        }
        OneCheckAtATime(const OneCheckAtATime&) = delete;
        OneCheckAtATime& operator=(const OneCheckAtATime&) = delete;

        /** @return false when another check for the account ran on for too long. */
        bool held() const { return held_; }

    private:
        static std::mutex& mutex() { static std::mutex m; return m; }
        static std::condition_variable& released() { static std::condition_variable cv; return cv; }
        static QSet<QString>& keys() { static QSet<QString> held; return held; }
        QString key_;
        bool held_ = false;
    };

    /**
     * @brief Held from a name's last check to its write.
     *
     * Two accounts claiming names that pass for each other at the same moment
     * would otherwise both find the other's not there yet.
     */
    std::mutex& nameClaims() {
        static std::mutex claims;
        return claims;
    }

    /**
     * @brief Most sessions one account may have at once, from MAX_SESSIONS_PER_ACCOUNT (5 by default).
     *
     * Never fewer than its devices may be: each linked device keeps a session open.
     */
    int maxSessionsPerAccount() {
        static const int cap = std::max(std::clamp(dotenv::config.get<int>("MAX_SESSIONS_PER_ACCOUNT", 5), 1, 50), maxDevices());
        return cap;
    }

}

int AuthHandler::sessionsOf(uint64_t userId) const {
    std::lock_guard<std::mutex> lock(ctx.state.mutex);
    int n = 0;
    for (const auto& c : ctx.state.clients)
        if (static_cast<uint64_t>(c.user.userId()) == userId) ++n;
    return n;
}

AuthHandler::AuthHandler(ServerContext& context)
    : ctx(context) {}

void AuthHandler::handleLoginSalt(const std::string& message, SocketType clientSocket, const QString& peerIp,
                                  Client& client, SecureLayer* secureLayer) {
    // Asked before anyone has logged in, so budgeted by address.
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QStringLiteral("salt:") + peerIp, clientSocket, secureLayer, MAGIC_LOGIN_SALT_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    // Trimmed as a login trims it, so both find the same account.
    const QString username = doc.isObject() ? doc.object().value("username").toString().trimmed() : QString();
    if (username.isEmpty() || username.size() > kMaxLoginNameLength) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_SALT_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    QJsonObject answer{ {"salt", ctx.userDatabase.loginSaltFor(username)} };

    // While strangers crowd the logins, the next one on this connection carries
    // a proof of work. A known device of the account named is spared, as its
    // login is (see handleLogin()).
    client.powChallenge.clear();
    client.powBits = 0;
    const int bits = isKnownDevice(ctx, doc.object().value("device").toString(), username) ? 0 : StrangerLogins::powBits();
    if (bits > 0) {
        client.powChallenge = QByteArray(synapsys::auth::kPowChallengeBytes, 0);
        randombytes_buf(client.powChallenge.data(), client.powChallenge.size());
        client.powBits = bits;
        answer["pow"] = QJsonObject{ {"challenge", QString::fromLatin1(client.powChallenge.toBase64())}, {"bits", bits} };
    }

    secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_SALT_RESPONSE, 0, answer);
}

bool AuthHandler::handleLogin(const std::string& message, SocketType clientSocket, const QString& peerIp,
                               Client& client, SecureLayer* secureLayer) {
    QByteArray jsonData = QByteArray::fromStdString(message);
    QJsonDocument doc = QJsonDocument::fromJson(jsonData);

    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 3, {{"error", "INVALID_JSON"}});
        return false;
    }

    // One identity per connection. A second login would leave the first one's
    // entry in ServerState with nothing to take it out again.
    if (!client.user.username().isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "ALREADY_LOGGED_IN"}});
        return false;
    }

    QJsonObject obj = doc.object();
    QString username = obj["username"].toString().trimmed();
    QString passwordHash = obj["password"].toString().trimmed();
    // The credential from before protocol 53, beside it while the account may still hold a hash of that one.
    const QString legacyHash = obj["legacy"].toString().trimmed();
    // Whether the device wants to log back in later without the password.
    const bool wantsResume = obj["resume"].toBool(false);
    // The Apoptosis Code a new account chose before it first signed in, set
    // if the account has none yet; see setFirstApoptosisCode().
    const QString firstCode = obj["apoptosis"].toString().trimmed();
    const bool firstCodeOwn = obj["apoptosisOwn"].toBool(false);

    if (username.isEmpty() || passwordHash.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 3, {{"error", "MISSING_FIELDS"}});
        return false;
    }

    // A name longer than any account's, or a password that is not a hash,
    // belongs to nobody, and neither is worth a lookup or a limiter entry.
    // Refused as credentials, so the answer says nothing more than that.
    if (username.size() > kMaxLoginNameLength || !isTransportHash(passwordHash)) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "CREDENTIALS"}});
        return false;
    }

    const QString nameKey = limiterKeyFor(username);
    const synapsys::net::NetworkKeys network = synapsys::net::networkKeysFor(peerIp);

    // A device this account logged in on before, by the cookie it was handed
    // then: it skips the budgets strangers share and any proof of work, so a
    // crowd of them never locks a member out. Only a cookie of this server's,
    // for the account named, makes a known device; the lookup is spent only
    // on a cookie that is that.
    // A changed, revoked or recovered password makes every cookie handed out before useless.
    const bool knownDevice = isKnownDevice(ctx, obj["device"].toString(), username);

    // The proof of work this connection was asked for, spent either way: each
    // guess needs a fresh one. Asked for now and never fetched, it is still
    // owed: a login sent without asking for the salt first does not skip it.
    // POW_REQUIRED sends the client back for the salt, which carries one.
    const QByteArray challenge = client.powChallenge;
    const int powBits = client.powBits;
    client.powChallenge.clear();
    client.powBits = 0;
    if (!knownDevice && (powBits > 0 || StrangerLogins::powBits() > 0)) {
        const QByteArray nonce = QByteArray::fromBase64(obj["pow"].toString().toLatin1());
        if (powBits == 0 || nonce.size() != synapsys::auth::kPowNonceBytes
            || synapsys::auth::powZeroBits(challenge, nonce) < powBits) {
            // Not counted as a login: refused before anything was checked, it costs
            // nothing, and counting it would let junk keep the work at its hardest.
            secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "POW_REQUIRED"}});
            return false;
        }
    }

    if (!knownDevice) {
        StrangerLogins::note();

        // Wrong passwords, by host and by its network.
        for (auto* limiter : { &ctx.services.limiters[app::Limit::LoginIp], &ctx.services.limiters[app::Limit::LoginNet] }) {
            const QString& key = limiter == &ctx.services.limiters[app::Limit::LoginIp] ? network.host : network.net;
            if (!limiter->isAllowed(key)) {
                secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1,
                    {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", limiter->secondsUntilUnlocked(key)}});
                return false;
            }
        }

        // Every password check, passed or failed, by host and by its network.
        if (!ctx.services.limiters[app::Limit::LoginAttempt].isAllowed(network.host)
            || !ctx.services.limiters[app::Limit::LoginAttemptNet].isAllowed(network.net)) {
            const int wait = std::max(ctx.services.limiters[app::Limit::LoginAttempt].secondsUntilUnlocked(network.host),
                                      ctx.services.limiters[app::Limit::LoginAttemptNet].secondsUntilUnlocked(network.net));
            secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
            return false;
        }
        ctx.services.limiters[app::Limit::LoginAttempt].recordFailure(network.host);
        ctx.services.limiters[app::Limit::LoginAttemptNet].recordFailure(network.net);
    }

    // The account's known devices share one budget of their own, wherever they are.
    const QString limiterKey = lockoutKeyFor(nameKey, knownDevice ? QStringLiteral("known-devices") : network.host);

    // By name only. Naming the account by id as well would let the limiter's
    // key, the name, be varied freely while the guesses all land on one account.
    //
    // A name guessed at from many addresses: further tries from devices it
    // does not know are turned away for a while, at once. Waiting instead would
    // hold a login worker per try, and a crowd holding them all keeps everyone
    // out, the account's own devices included. Those, and remembered logins,
    // still get in: the account's holder is not locked out.
    if (!knownDevice && !ctx.services.limiters[app::Limit::LoginName].isAllowed(nameKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1,
            {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", ctx.services.limiters[app::Limit::LoginName].secondsUntilUnlocked(nameKey)}});
        return false;
    }
    //
    // One answer for an unknown name and a wrong password, and one cost: an
    // unknown name is checked against a hash of nothing, so the time taken
    // does not say which of the two it was either.
    // What has been revoked so far; compared again when the connection
    // becomes the account, below.
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        epoch = revocationEpochLocked();
    }

    User storedUser;
    UserDatabase::ApoptosisSlot slot;
    Proof proof;
    proof.password = true;
    {
        // Asking the limiter, checking the password and telling the limiter
        // happen as one step per account.
        const OneCheckAtATime oneAtATime(nameKey);
        if (!oneAtATime.held()) {
            secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "SERVER_BUSY"}});
            return false;
        }
        if (!ctx.services.limiters[app::Limit::Login].isAllowed(limiterKey)) {
            int wait = ctx.services.limiters[app::Limit::Login].secondsUntilUnlocked(limiterKey);
            secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
            return false;
        }

        // Without the avatar and the rest: what is read, and so the time it
        // takes, must not depend on what the account keeps.
        storedUser = ctx.userDatabase.getUserForLogin(0, username.toStdString());
        const bool known = !storedUser.username().isEmpty() && storedUser.isActive();
        const QString accountId = known ? storedUser.accountId() : QString();

        // Read before either hash, so nothing between them depends on the account.
        // An unknown name reads a row that is not there, so both cost one query.
        bool slotRead = true;
        if (known) slot = ctx.userDatabase.apoptosisOf(static_cast<uint64_t>(storedUser.userId()), &slotRead);
        else ctx.userDatabase.apoptosisOf(0);
        const bool hasCode = known && slot.kind != UserDatabase::ApoptosisSlot::Kind::None;

        // Waiting too long for a turn at the hash counts against the address
        // as a failure would: otherwise it is a way to hold a worker for free.
        //
        // Armed, every login checks two hashes in the same order, the
        // password's and then the code's, or a hash of nothing for an
        // account without one: what the time taken shows is the same for
        // every account, whichever of the two matched or neither.
        bool valid = false;
        bool codeMatched = false;
        try {
            valid = opens(known ? storedUser.hashedPassword() : decoyVerifier(), accountId, passwordHash, legacyHash) && known;
            if (synapsys::services::apoptosis::armed())
                codeMatched = opens(hasCode ? slot.hash : decoyVerifier(), accountId, passwordHash, legacyHash) && hasCode;
        } catch (const synapsys::auth_detail::HashGateBusy&) {
            ctx.services.limiters[app::Limit::LoginIp].recordFailure(network.host);
            throw;
        }

        // The password wins if both ever matched; the code is never set to it.
        if (!valid && codeMatched) {
            // Unread, the code cannot be known to be armed: refused, as the database is busy.
            if (!slotRead) {
                secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "SERVER_BUSY"}});
                return false;
            }
            valid = true;
            proof.viaCode = true;
            proof.erased  = slot.kind == UserDatabase::ApoptosisSlot::Kind::Code;

            // A code from before protocol 53, right once more: kept from now on as
            // the keyed verifier of the new credential, in the slot or, when it
            // erases, in what the erase leaves (erasedProfileFor() takes slot.hash).
            if (synapsys::auth::isLegacyHash(slot.hash)) {
                try {
                    const QString keyed = synapsys::auth::keyedVerifier(accountId, passwordHash);
                    if (!proof.erased)
                        ctx.userDatabase.replaceApoptosisHash(static_cast<uint64_t>(storedUser.userId()), slot.hash, keyed);
                    slot.hash = keyed;
                } catch (const std::exception& e) {
                    qWarning() << "An Apoptosis Code from before protocol 53 was not converted:" << e.what();
                }
            }
        }

        if (!valid) {
            ctx.services.limiters[app::Limit::Login].recordFailure(limiterKey);
            ctx.services.limiters[app::Limit::LoginName].recordFailure(nameKey);
            if (!knownDevice) {
                ctx.services.limiters[app::Limit::LoginIp].recordFailure(network.host);
                ctx.services.limiters[app::Limit::LoginNet].recordFailure(network.net);
            }
            secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "CREDENTIALS"}});
            return false;
        }

        // A password from before protocol 53, right once more: what is kept of
        // it is replaced by the keyed verifier of the new credential. Only if
        // nothing changed it meanwhile; not converted, it is checked the old
        // way again next time.
        if (!proof.viaCode && synapsys::auth::isLegacyHash(storedUser.hashedPassword())) {
            try {
                ctx.userDatabase.replaceHashedPassword(static_cast<uint64_t>(storedUser.userId()), storedUser.hashedPassword(),
                                                       synapsys::auth::keyedVerifier(accountId, passwordHash));
            } catch (const std::exception& e) {
                qWarning() << "A password from before protocol 53 was not converted:" << e.what();
            }
        }

        // The account's own budget is cleared by its holder logging in; the
        // address's is not. An address that guesses at other accounts between
        // its own logins would otherwise never run out of guesses.
        ctx.services.limiters[app::Limit::Login].recordSuccess(limiterKey);
        ctx.services.limiters[app::Limit::LoginName].recordSuccess(nameKey);
    }

    const uint64_t userId = static_cast<uint64_t>(storedUser.userId());

    // The password held, the whole account is read, for the session.
    storedUser = ctx.userDatabase.getUser(userId);
    if (storedUser.userId() == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "SERVER_BUSY"}});
        return false;
    }

    // The code ends the account's other sessions first, before anything else
    // is asked: the other sessions it ends do not count against this one, and
    // a refusal for too many sessions would otherwise tell that the account
    // is not empty. Every one goes as a revoked one would, so nothing is
    // written as the account while it is erased. This one stays.
    if (proof.erased) {
        disconnectUserSessions(ctx, userId, QStringLiteral("SESSION_REVOKED"), clientSocket);

        // The revocation that was this login's own.
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        epoch = revocationEpochLocked();
    }

    // A few sessions per account, so one account cannot hold every slot.
    if (sessionsOf(userId) >= maxSessionsPerAccount()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_SESSIONS"}});
        return false;
    }

    // A new account's first code, chosen before it could sign in. Only with
    // the password, and only into an empty slot: any other change of code
    // goes through MAGIC_APOPTOSIS_SET.
    if (!proof.viaCode && slot.kind == UserDatabase::ApoptosisSlot::Kind::None && isTransportHash(firstCode)
        && firstCode != passwordHash) {
        try {
            if (!ctx.userDatabase.setFirstApoptosisCode(userId, synapsys::auth::keyedVerifier(storedUser.accountId(), firstCode),
                                                        firstCodeOwn))
                qWarning() << "A first Apoptosis Code was not stored";
        } catch (const std::exception& e) {
            // Not stored: the account is asked for one again at its next sign-in.
            qWarning() << "A first Apoptosis Code could not be hashed:" << e.what();
        }
    }

    // A device that asks is handed the first of a chain of resume tokens, to
    // log back in with instead of its password. None if resuming is off.
    Resuming resuming;
    if (wantsResume) {
        resuming.token   = ctx.userDatabase.startResumeChain(userId, resuming.chain, proof.viaCode);
        resuming.started = !resuming.chain.isEmpty();
    }

    // The erase is answered before it is done: what the account is to look
    // like after it is known already (a new account's profile, the code as an
    // extra sign-in under the mark chosen here), and the answer is made from
    // that. The erase runs once the answer has gone, so an erase that takes
    // seconds is not seconds a login takes.
    if (proof.erased) {
        const UserDatabase::ErasedProfile profile = erasedProfileFor(slot, resuming.chain);

        UserDatabase::ApoptosisSlot after;
        after.kind     = UserDatabase::ApoptosisSlot::Kind::Extra;
        after.hash     = profile.extraHash;
        after.own      = profile.own;
        after.usedMs   = profile.usedMs;
        after.wipeMark = profile.wipeMark;
        proof.slotAfter = after;

        storedUser.setProfilePicture(profile.avatarBase64);
        storedUser.setBannerHash(QString());
        storedUser.setBio(QString());
        storedUser.setCustomStatus(QString());
        storedUser.setDisplayName(QString());
        storedUser.setPresence(model::Presence::Online);
        storedUser.setDmMailboxEnabled(true);

        // By value: it runs inside completeLogin, and nothing it holds is borrowed past that.
        proof.erase = [this, userId, profile] { return eraseForApoptosis(userId, profile); };
    }

    return completeLogin(storedUser, epoch, resuming, proof, clientSocket, client, secureLayer);
}

bool AuthHandler::handleResume(const std::string& message, SocketType clientSocket, const QString& peerIp,
                               Client& client, SecureLayer* secureLayer) {
    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 3, {{"error", "INVALID_JSON"}});
        return false;
    }

    // One identity per connection, as for a login.
    if (!client.user.username().isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "ALREADY_LOGGED_IN"}});
        return false;
    }

    // The address's budget is the one a wrong password spends. A token cannot
    // be guessed, but one that is refused still costs, so trying is no cheaper
    // here than at the password.
    const synapsys::net::NetworkKeys network = synapsys::net::networkKeysFor(peerIp);
    for (auto* limiter : { &ctx.services.limiters[app::Limit::LoginIp], &ctx.services.limiters[app::Limit::LoginNet] }) {
        const QString& key = limiter == &ctx.services.limiters[app::Limit::LoginIp] ? network.host : network.net;
        if (!limiter->isAllowed(key)) {
            secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1,
                {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", limiter->secondsUntilUnlocked(key)}});
            return false;
        }
    }

    const auto refuse = [&] {
        ctx.services.limiters[app::Limit::LoginIp].recordFailure(network.host);
        ctx.services.limiters[app::Limit::LoginNet].recordFailure(network.net);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "RESUME_REFUSED"}});
        return false;
    };

    const QString token = doc.object().value("token").toString();
    if (!synapsys::auth::isResumeToken(token)) return refuse();

    // Read before the token is, as a login reads it before the password.
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        epoch = revocationEpochLocked();
    }

    const UserDatabase::Resumption resumption = ctx.userDatabase.resume(token);

    // An old token used again: the chain is ended, and so is every session it
    // opened, as one of them may be someone else's.
    if (resumption.outcome == UserDatabase::Resumption::Outcome::Replayed) {
        qWarning() << "A resume token of account" << resumption.userId
                   << "was used again; its chain and the sessions it opened are ended";
        disconnectResumeChain(ctx, resumption.chain, QStringLiteral("SESSION_REVOKED"));
        return refuse();
    }
    // Nothing decided: the device asks again later with the same token.
    if (resumption.outcome == UserDatabase::Resumption::Outcome::Unavailable) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "SERVER_BUSY"}});
        return false;
    }
    if (resumption.outcome != UserDatabase::Resumption::Outcome::Resumed) return refuse();

    const uint64_t userId = resumption.userId;
    User storedUser = ctx.userDatabase.getUserAnyStatus(userId);

    // A chain outlives nothing about its account: closed, it ends.
    if (storedUser.userId() == 0 || storedUser.username().isEmpty() || !storedUser.isActive()) {
        ctx.userDatabase.endResumeChain(resumption.chain);
        return refuse();
    }

    // The chain stands and its next token is not handed out: the device
    // logs back in later with the one it has.
    if (sessionsOf(userId) >= maxSessionsPerAccount()) {
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_SESSIONS"}});
        return false;
    }

    Resuming resuming;
    resuming.chain = resumption.chain;
    resuming.token = resumption.nextToken;

    // A device that came in with the code goes on as one that did.
    Proof proof;
    proof.viaCode = resumption.viaCode;
    return completeLogin(storedUser, epoch, resuming, proof, clientSocket, client, secureLayer);
}

bool AuthHandler::completeLogin(User storedUser, uint64_t epoch, const Resuming& resuming, const Proof& proof,
                                SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const uint64_t userId = static_cast<uint64_t>(storedUser.userId());

    decorateWithRoles(ctx, storedUser);
    // Read before the connection counts as the account's, so an invisible
    // one is never in a roster as online, not even for an instant.
    // An erased account is Online, as a new one: what it chose is gone.
    const model::Presence chosen = ctx.userDatabase.presenceOf(userId);
    storedUser.setPresence(proof.slotAfter ? model::Presence::Online : chosen);

    QJsonObject payload;
    payload["status"] = "success";
    payload["user"] = storedUser.toJsonObject(User::AvatarField::Inline);
    // What the client derives this account's credential with, for the
    // password checks a session makes: a remembered login never asked.
    payload["loginSalt"] = storedUser.loginSalt();
    // What the account chose, which only its own sessions are told.
    payload["presence"] = model::presenceName(storedUser.presence());
    // Requests from people on linked servers: linked or off.
    payload["plexusRequests"] = ctx.userDatabase.plexusRequestsOn(userId) ? QStringLiteral("linked") : QStringLiteral("off");
    payload["plexusProfile"] = ctx.userDatabase.plexusProfileShared(userId) ? QStringLiteral("everyone") : QStringLiteral("nobody");
    // How this server takes part in DM calls across links: hosting them, relaying its members into others'.
    payload["calls"] = ctx.plexusCalls ? ctx.plexusCalls->ownCallsJson() : QJsonObject{ {"host", false}, {"relay", false} };
    // What this account may do, and every role there is; the tree carries
    // what it may do in each channel it is allowed to see.
    payload["permissions"] = QString::number(ctx.roles.serverPermissions(userId));
    payload["roles"]       = ctx.roles.rolesJson();
    payload["channels"]    = ctx.messageController.structureFor(userId);
    // Whether the GIF picker can search, so it only credits KLIPY where KLIPY is there.
    payload["gifSearch"] = ctx.services.gifs.enabled();
    // The largest file this server takes, so a client can say so before uploading.
    payload["attachmentMaxBytes"] = maxAttachmentFileBytes();
    // The limits the owner can change, such as how many pins a channel holds.
    payload["limits"] = ctx.services.settings.values();
    // The server's emoji and stickers; their pictures are fetched by hash, as avatars are.
    QJsonArray expressions;
    for (const auto& e : ctx.userDatabase.expressions()) expressions.append(e.toJson());
    payload["expressions"] = expressions;
    // The message of the day, shown under the server's name.
    // The profile as it is now; the animated picture only by its hash, fetched by those who show it.
    const auto profile = ctx.services.profile.current();
    payload["motd"] = profile->motd;
    payload["serverPicture"] = QJsonObject{ {"animated", profile->animatedHash} };
    // Whom this account blocked, before any history arrives that would show them.
    // People on linked servers come after, with the server they are on.
    {
        QJsonArray blocks = proof.slotAfter ? QJsonArray() : ctx.services.blocks.json(userId);
        if (!proof.slotAfter && ctx.plexusDm)
            for (const QJsonValue& v : ctx.plexusDm->memberBlocksJson(static_cast<uint64_t>(userId))) blocks.append(v);
        payload["blocks"] = blocks;
    }
    // Where this account stands with the rules: whether it must agree before writing.
    {
        // Which channel holds them, only to one who sees it.
        const auto rules = ctx.messageController.rulesState();
        const bool seesRules = rules.channel != 0 && ctx.messageController.canView(static_cast<uint64_t>(userId), rules.channel);
        payload["rules"] = QJsonObject{
            {"channelId", seesRules ? QString::number(rules.channel) : QStringLiteral("0")},
            {"version", rules.version}, {"requiredVersion", rules.required},
            {"agreedVersion", ctx.messageController.agreedVersion(userId)},
            {"mustAgree", ctx.messageController.mustAgreeToRules(userId)},
        };
    }

    // An account with no way back in, such as one just recovered: the client
    // makes a new seed phrase and backup codes and shows them.
    if (!ctx.userDatabase.hasRecoveryKey(userId)) payload["recoveryUnset"] = true;

    // The account's Apoptosis Code as this session may know it, and whether
    // this device is to erase its own copy: just now, or because its account
    // was erased since it last saw the mark. Every field is in every answer,
    // the same size, however the login was proved.
    const UserDatabase::ApoptosisSlot slot = proof.slotAfter ? *proof.slotAfter : ctx.userDatabase.apoptosisOf(userId);
    payload["apoptosis"]  = apoptosisJson(slot, proof.viaCode);
    payload["localPurge"] = proof.erased ? 1 : 0;
    payload["wipeMark"]   = slot.wipeMark.isEmpty() ? QString(32, QLatin1Char('0')) : slot.wipeMark;
    // Whether the account was erased by its code, which then signs in as the
    // password does: a device's vault is under whichever was typed last, and
    // one that does not open holds nothing worth keeping. Told to every
    // session alike, for the client's files; it is never shown.
    payload["erased"]     = slot.kind == UserDatabase::ApoptosisSlot::Kind::Extra ? 1 : 0;

    // What the device logs back in with next time, instead of its password.
    if (!resuming.token.isEmpty()) payload["resumeToken"] = resuming.token;

    // What this connection's MAGIC_DEVICE_HELLO is to sign with the device's
    // own key: fresh per connection, so a hello is good on this one only.
    payload["deviceNonce"] = issueDeviceNonce(client);

    // Whether the account still keeps something from before protocol 53, its
    // password or its code: until it does not, the device sends the old
    // credential beside the new one. Told only to the account's own session.
    payload["legacyCredential"] = synapsys::auth::isLegacyHash(storedUser.hashedPassword())
                               || synapsys::auth::isLegacyHash(slot.hash);

    // A device that proved the password is known from now on; see handleLogin().
    if (proof.password) {
        const QString cookie = synapsys::auth::issueKnownDevice(userId, storedUser.hashedPassword());
        if (!cookie.isEmpty()) payload["knownDevice"] = cookie;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 0, payload);

    // The erase of an account whose code was typed: after the answer, and
    // before the connection is the account's, so nothing it sends is taken
    // as the account's until the account is empty. Not done, the login goes
    // and the code stays armed for the next one.
    if (proof.erase && !proof.erase()) {
        if (resuming.started) ctx.userDatabase.endResumeChain(resuming.chain);
        client.deviceNonce.clear();
        qWarning() << "A login was withdrawn: the account could not be erased";
        ::shutdown(clientSocket, SHUT_RDWR);
        return false;
    }

    // The connection becomes the account only now, with everything above
    // done: a failure part way must not leave it half logged in, refusing a
    // second attempt and yet unknown to every handler.
    // Registered only if nothing was revoked meanwhile. If something was,
    // the account is read again, and the login stands only if it is still
    // active, with the same password and the same gate, and still within its
    // sessions, and its chain if it resumed one. Otherwise the connection
    // goes: the answer above is not worth a session that a ban or a password
    // change has already taken away.
    client.user = storedUser;
    client.resumeChain = resuming.chain;
    client.viaCode = proof.viaCode;
    bool registered = false;
    for (int attempt = 0; attempt < 3 && !registered; ++attempt) {
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            if (revocationEpochLocked() == epoch) {
                int sessions = 0;
                for (const auto& c : ctx.state.clients)
                    if (static_cast<uint64_t>(c.user.userId()) == userId) ++sessions;
                if (sessions >= maxSessionsPerAccount()) break;
                ctx.state.addClient(client);
                registered = true;
                break;
            }
            epoch = revocationEpochLocked();
        }

        const User fresh = ctx.userDatabase.getUserAnyStatus(userId);
        if (fresh.userId() == 0 || !fresh.isActive() || fresh.hashedPassword() != storedUser.hashedPassword()
            || fresh.mustChangePassword() != storedUser.mustChangePassword()) break;
        if (!resuming.chain.isEmpty() && !ctx.userDatabase.resumeChainStands(resuming.chain, userId)) break;
    }

    if (!registered) {
        // A chain this login started goes with it: its first token was in
        // the answer above.
        if (resuming.started) ctx.userDatabase.endResumeChain(resuming.chain);
        client.user = User();
        client.resumeChain.clear();
        client.viaCode = false;
        client.deviceNonce.clear();
        qInfo() << "A login was withdrawn: the account changed while it was being checked";
        ::shutdown(clientSocket, SHUT_RDWR);
        return false;
    }

    // The name as the account has it, not as it was typed. Everyone else
    // learns of it from the roster, which lists an invisible account as not connected.
    qInfo() << storedUser.username() << " has logged in.";
    return true;
}

QJsonObject AuthHandler::apoptosisJson(const UserDatabase::ApoptosisSlot& slot, bool viaCode) {
    using Kind = UserDatabase::ApoptosisSlot::Kind;

    // Came in with the code: as the account looked before it was used.
    const Kind kind = viaCode && slot.kind == Kind::Extra ? Kind::Code : slot.kind;

    QString state;
    switch (kind) {
        case Kind::Code:  state = QStringLiteral("code");  break;
        case Kind::Extra: state = QStringLiteral("extra"); break;
        case Kind::None:  state = QStringLiteral("none");  break;
    }
    // The same size whatever the slot holds: the time at its full 13 digits,
    // and a filler for the one or two characters "code", "none" and true
    // are shorter than "extra" and false.
    const qint64 usedMs = kind == Kind::Extra ? std::clamp<qint64>(slot.usedMs, 0, 9999999999999LL) : 0;
    const int filler = (5 - static_cast<int>(state.size())) + (slot.own ? 1 : 0);
    return QJsonObject{
        {"state", state},
        {"own", slot.own},
        {"usedMs", QStringLiteral("%1").arg(usedMs, 13, 10, QLatin1Char('0'))},
        {"pad", QString(filler, QLatin1Char('.'))},
    };
}

bool AuthHandler::eraseForApoptosis(uint64_t userId, const UserDatabase::ErasedProfile& profile) {
    if (userId == 0) return false;

    // What it wrote in the channels, and its files: gone outright, whatever
    // the server keeps of deleted messages otherwise. Others' words stay.
    QSet<QString> changedChannels;
    try {
        changedChannels = ctx.messageController.purgeAuthor(userId, true, true, true);
    } catch (const std::exception& e) {
        qWarning() << "An account could not be erased: its messages could not be removed:" << e.what();
        return false;
    }

    // Where people on linked servers know it, read before its rows go.
    const auto plexusPlan = ctx.plexusDm ? ctx.plexusDm->forgetPlan(userId) : services::PlexusDm::ForgetPlan{};
    const auto hubPlan = ctx.plexusHubs ? ctx.plexusHubs->leavePlan(userId) : services::PlexusHubs::LeavePlan{};

    // Then what the users database holds, the code last.
    if (!ctx.userDatabase.eraseAccountData(userId, profile)) return false;

    // Each linked server it talked with forgets it, exactly as for a deleted account: nothing says which it was.
    if (ctx.plexusDm) ctx.plexusDm->forget(plexusPlan);

    // Out of every hub, as a deleted account that left no trace: its posts and reactions there go too.
    if (ctx.plexusHubs) ctx.plexusHubs->leaveAll(hubPlan, QStringLiteral("deleted"), true, true);

    // Its calls across servers end now, not at the next sweep.
    if (ctx.plexusCalls) ctx.plexusCalls->memberGone(userId);

    // Memory follows the rows: whom it blocked, the invites it made.
    ctx.services.blocks.forgetBlocksBy(userId);
    ctx.services.invites.forgetUser(QString::number(userId));

    // Everyone else sees an account like a new one, and channels that lost
    // messages reload. Nothing names why, and not all at the same moment:
    // each channel is told at a time of its own within a few seconds, so
    // members' screens do not show when the erase happened.
    ServerContext& context = ctx;
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (const QString& channelId : changedChannels) {
        if (channelId.isEmpty()) continue;

        const qint64 due = now + 1000 + static_cast<qint64>(randombytes_uniform(4001));
        context.services.scheduler.at(due, QStringLiteral("apoptosis-reload:%1:%2").arg(userId).arg(channelId),
                                      [&context, channelId] {
            context.messageController.broadcastBulkDelete({{"channelId", channelId}, {"hard", true}});
        });
    }
    return true;
}

void AuthHandler::handleApoptosisSet(const std::string& message, SocketType clientSocket, Client& client,
                                     SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_APOPTOSIS_SET_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const QJsonObject obj = doc.isObject() ? doc.object() : QJsonObject();
    const QString current = obj.value("current").toString();
    const QString code = obj.value("code").toString();
    if (!isTransportHash(current) || !isTransportHash(code) || !obj.value("own").isBool()) {
        secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_SET_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_APOPTOSIS_SET_RESPONSE)) return;
    if (!verifyCurrentPassword(obj, clientSocket, client, secureLayer, MAGIC_APOPTOSIS_SET_RESPONSE)) return;

    // The password just checked is the account's: a code equal to it would
    // never be told apart at sign-in. Both credentials are derived the same
    // way, so equal codes give equal credentials.
    if (code == current) {
        secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_SET_RESPONSE, 1, {{"error", "CODE_IS_PASSWORD"}});
        return;
    }

    QString hash;
    try {
        hash = synapsys::auth::keyedVerifier(client.user.accountId(), code);
    } catch (const std::exception& e) {
        qWarning() << "An Apoptosis Code could not be kept:" << e.what();
        secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_SET_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    if (!ctx.userDatabase.setApoptosisCode(userId, hash, obj.value("own").toBool())) {
        secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_SET_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // Set with the password, so this session knows the account as it is.
    client.viaCode = false;
    secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_SET_RESPONSE, 0,
                            {{"status", "success"}, {"apoptosis", apoptosisJson(ctx.userDatabase.apoptosisOf(userId), false)}});
}

void AuthHandler::handleApoptosisRemove(const std::string& message, SocketType clientSocket, Client& client,
                                        SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_APOPTOSIS_REMOVE_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const QString current = doc.isObject() ? doc.object().value("current").toString() : QString();
    if (!isTransportHash(current)) {
        secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_REMOVE_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_APOPTOSIS_REMOVE_RESPONSE)) return;
    if (!verifyCurrentPassword(doc.object(), clientSocket, client, secureLayer, MAGIC_APOPTOSIS_REMOVE_RESPONSE)) return;

    if (!ctx.userDatabase.removeApoptosisExtra(userId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_REMOVE_RESPONSE, 1, {{"error", "NOTHING_TO_REMOVE"}});
        return;
    }

    client.viaCode = false;
    secureLayer->sendSecure(clientSocket, MAGIC_APOPTOSIS_REMOVE_RESPONSE, 0,
                            {{"status", "success"}, {"apoptosis", apoptosisJson(ctx.userDatabase.apoptosisOf(userId), false)}});
}

void AuthHandler::handleRegister(const std::string& message, SocketType clientSocket,
                                  const QString& peerIp, SecureLayer* secureLayer) {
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
    // Chosen by the client, which derived the credential with it.
    const QString loginSalt = obj["salt"].toString().trimmed().toLower();
    // The backup codes stay on the device; the server is given their verifiers.
    const std::optional<QStringList> verifiers = backupVerifiersIn(obj["verifiers"]);

    if (username.isEmpty() || passwordHash.isEmpty() || inviteCode.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 3, {{"error", "MISSING_FIELDS"}});
        return;
    }

    if (!utils::isValidUsername(username)) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "INVALID_USERNAME"}});
        return;
    }
    if (!isTransportHash(passwordHash)) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "INVALID_PASSWORD"}});
        return;
    }
    if (!synapsys::auth::isLoginSalt(loginSalt) || !verifiers) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    if (!ctx.services.limiters[app::Limit::InviteIp].isAllowed(peerIp)) {
        int wait = ctx.services.limiters[app::Limit::InviteIp].secondsUntilUnlocked(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return;
    }

    // Paused by a moderator, often against a raid: refused before the invite
    // is looked at, so it is neither spent nor counted as a wrong guess.
    if (ctx.services.invitePause.paused()) {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "INVITES_PAUSED"}});
        return;
    }

    // Chosen before the invite is spent, so the invite records the account by
    // id: a name is personal data, and the invite file is not sealed.
    const uint64_t userId = generateSnowflake();

    auto inviteResult = ctx.services.invites.validateAndConsume(inviteCode, QString::number(userId));
    if (inviteResult != InviteResult::Valid) {
        ctx.services.limiters[app::Limit::InviteIp].recordFailure(peerIp);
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

    // From here the invite is given back on every way out but an account
    // made, a thrown error included (a database too busy to answer): a
    // single-use code must not be burned on a registration that never was.
    struct GiveBackUnlessUsed {
        InviteCodeService& invites;
        const QString& code;
        bool used = false;
        ~GiveBackUnlessUsed() {
            if (used) return;
            try { invites.release(code); } catch (...) {}
        }
    } inviteBack{ ctx.services.invites, inviteCode };

    // A taken name gives the invite back, but not the address's budget: a
    // valid code is not a way to probe names for free.
    // A name that passes for one already taken counts as taken.
    if (ctx.userDatabase.getUserForLogin(0, username.toStdString()).userId() != 0
        || ctx.userDatabase.usernameLooksTaken(username, 0) || ctx.userDatabase.usernameLooksLikeADisplayName(username, 0)) {
        ctx.services.limiters[app::Limit::InviteIp].recordFailure(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "USER_EXISTS"}});
        return;
    }

    // Account id: 16 random bytes as 32 hex characters.
    unsigned char rawId[16];
    randombytes_buf(rawId, sizeof(rawId));
    QString accountId;
    for (int i = 0; i < 16; i++)
        accountId += QString("%1").arg(rawId[i], 2, 16, QLatin1Char('0'));
    accountId = accountId.toUpper();

    // What is kept of the credential: a keyed hash, bound to the account; see CredentialVerifier.h.
    std::string argon2Hash;
    try {
        argon2Hash = synapsys::auth::keyedVerifier(accountId, passwordHash).toStdString();
    } catch (const std::exception& e) {
        qWarning() << "A new account's credential could not be kept:" << e.what();
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    QStringList storedCodes;
    for (const QString& verifier : *verifiers) storedCodes << UserDatabase::backupCodeDigest(verifier);

    // No picture: the client makes one of the initial until its holder picks one.
    User user(
        userId,
        username,
        accountId,
        QString(),
        QString::fromStdString(argon2Hash),
        QString(),
        QDateTime::currentDateTime(),
        true,
        storedCodes
    );
    user.setLoginSalt(loginSalt);

    // Checked again, now that nothing else can claim a name in between.
    std::unique_lock<std::mutex> claim(nameClaims());
    const bool nameFree = ctx.userDatabase.getUserForLogin(0, username.toStdString()).userId() == 0
                          && !ctx.userDatabase.usernameLooksTaken(username, 0)
                          && !ctx.userDatabase.usernameLooksLikeADisplayName(username, 0);
    const bool inserted = nameFree && ctx.userDatabase.insertUser(user);
    claim.unlock();
    inviteBack.used = inserted;

    // One code fewer waiting, on every inviter's list.
    if (inserted) broadcastInvites(ctx);

    if (inserted) {
        // Store recovery public key
        // 32 bytes of Ed25519 public key as 64 hex characters, or nothing:
        // anything else could never verify and would only mislead later.
        static const QRegularExpression recoveryKeyShape(QStringLiteral("\\A[0-9a-fA-F]{64}\\z"));
        static const QRegularExpression recoverySaltShape(QStringLiteral("\\A[0-9a-fA-F]{32}\\z"));
        QString recoveryKey  = obj["recoveryKey"].toString().trimmed();
        QString recoverySalt = obj["recoverySalt"].toString().trimmed().toLower();
        if (recoveryKeyShape.match(recoveryKey).hasMatch() && recoverySaltShape.match(recoverySalt).hasMatch()) {
            ctx.userDatabase.storeRecoveryKey(userId, recoveryKey, recoverySalt);
        } else if (!recoveryKey.isEmpty()) {
            // Without its own random salt a key is not stored: one derived
            // with the username would hand that name to anyone who asks for
            // the account's salt. The account can set recovery up again.
            qWarning() << "Ignoring a malformed recovery key from" << username;
        }

        QJsonObject payload;
        payload["status"]    = "success";
        payload["user"]      = user.toJsonObject(User::AvatarField::Inline);
        payload["accountId"] = accountId;
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 0, payload);
        // By id: the name is looked up when the log is read. Not the invite
        // code, which someone reading the log could otherwise try elsewhere.
        recordAudit(ctx, static_cast<uint64_t>(userId), synapsys::model::audit::MemberRegister,
                    synapsys::model::AuditTarget::User, static_cast<uint64_t>(userId));

        // The reflexes waiting for a member to join hear of it now, with the account in place.
        if (ctx.reflexes) ctx.reflexes->memberJoined(static_cast<uint64_t>(userId));
    } else {
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "USER_EXISTS"}});
        // No close() here: ClientConnection owns this socket and closes it once
        // its loop ends. Closing it from under itself risks a double close, and
        // with it a close() on a descriptor another thread has since reused.
    }
}

bool AuthHandler::handleUpdate(const std::string& message, SocketType clientSocket,
                                Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_UPDATE_RESPONSE)) return false;

    QJsonDocument doc = QJsonDocument::fromJson(QString::fromStdString(message).toUtf8());
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "UPDATE_FAIL INVALID_JSON"}});
        return false;
    }

    QJsonObject obj = doc.object();

    const qint64 userId = client.user.userId();
    // Each one ends in a roster rebuilt and sent to everyone, and may carry
    // two images to decode.
    if (!requestBudget(ctx.services.limiters[app::Limit::Chat], QString::number(userId), clientSocket, secureLayer, MAGIC_UPDATE_RESPONSE)) return false;

    QString username = obj.value("username").toString();
    QString currentPwd = obj.value("current").toString();
    QString newPwd = obj.value("new").toString();
    QString avatar = obj.value("avatar").toString();
    const bool clearAvatar = obj.value("clearAvatar").toBool(false);
    if (clearAvatar) avatar.clear();

    // What everyone sees of an account is writing too: a timed-out member
    // changes none of it until the time-out ends. Their password, and
    // clearing what they had, stay possible.
    if (!timeoutRefusal(ctx, static_cast<uint64_t>(userId)).isEmpty()) {
        const auto setsText = [&](const char* key) { return !obj.value(key).toString().isEmpty(); };
        const bool renames = !username.isEmpty() && username != client.user.username();
        if (renames || !avatar.isEmpty() || setsText("banner") || setsText("bio") || setsText("customStatus")
            || setsText("displayName")) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "TIMED_OUT"}});
            return false;
        }
    }

    // An account that still has to choose its password does that first.
    if (client.user.mustChangePassword() && newPwd.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "PASSWORD_CHANGE_REQUIRED"}});
        return false;
    }
    if (!username.isEmpty() && !utils::isValidUsername(username)) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "INVALID_USERNAME"}});
        return false;
    }
    // Nor a name that passes for somebody else's.
    if (!username.isEmpty() && (ctx.userDatabase.usernameLooksTaken(username, static_cast<uint64_t>(userId))
                                || ctx.userDatabase.usernameLooksLikeADisplayName(username, static_cast<uint64_t>(userId)))) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "USER_EXISTS"}});
        return false;
    }
    if ((!newPwd.isEmpty() && !isTransportHash(newPwd)) || (!currentPwd.isEmpty() && !isTransportHash(currentPwd))) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "INVALID_PASSWORD"}});
        return false;
    }

    // Unbounded avatars are a denial of service any account can mount, and
    // none is stored as uploaded: what every other client decodes is what
    // this server produced or put back together, within fixed bounds.
    if (!avatar.isEmpty()) {
        const picture::Result result = picture::normalize(avatar, picture::avatar());
        if (result != picture::Result::Ok) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
                {{"error", result == picture::Result::TooLarge ? "AVATAR_TOO_LARGE" : "AVATAR_INVALID"}});
            return false;
        }
    }

    // The member card's fields. A bio and a custom status are text, bounded
    // and stripped of control characters; a banner is an image, normalised
    // like the avatar.
    UserDatabase::ProfileExtras extras;
    if (obj.contains("bio")) {
        const QString bio = User::cleanBio(obj.value("bio").toString());
        if (bio.size() > User::kBioMaxLength) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "BIO_TOO_LONG"}});
            return false;
        }
        extras.bio = bio;
    }

    if (obj.contains("customStatus")) {
        const QString status = User::cleanStatus(obj.value("customStatus").toString());
        if (status.size() > User::kStatusMaxLength) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "STATUS_TOO_LONG"}});
            return false;
        }
        extras.customStatus = status;
    }

    if (obj.contains("displayName")) {
        if (!obj.value("displayName").isString()) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "INVALID_FORMAT"}});
            return false;
        }

        // One line with nothing invisible in it, as any name is kept.
        const QString displayName = cleanName(obj.value("displayName").toString());
        if (displayName.size() > User::kDisplayNameMaxLength) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "DISPLAY_NAME_TOO_LONG"}});
            return false;
        }

        // Shown wherever the account is named, so never what a mention of everyone
        // reads as, nor anything that passes for another member's username.
        if (!displayName.isEmpty()) {
            const QString key = utils::lookAlikeKey(displayName);
            if (key.isEmpty() || key == QLatin1String("everyone") || key == QLatin1String("here")
                || utils::mixesLookAlikeScripts(displayName)) {
                secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "DISPLAY_NAME_INVALID"}});
                return false;
            }
            if (ctx.userDatabase.displayNameLooksLikeSomeone(displayName, static_cast<uint64_t>(userId))) {
                secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "DISPLAY_NAME_TAKEN"}});
                return false;
            }
        }

        extras.displayName = displayName;
    }

    extras.clearAvatar = clearAvatar;
    extras.clearBanner = obj.value("clearBanner").toBool(false);
    QString banner = obj.value("banner").toString();
    if (!banner.isEmpty() && !extras.clearBanner) {
        const picture::Result result = picture::normalize(banner, picture::banner());
        if (result != picture::Result::Ok) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
                {{"error", result == picture::Result::TooLarge ? "BANNER_TOO_LARGE" : "BANNER_INVALID"}});
            return false;
        }
        extras.banner = banner;
    }

    // A password change is a password guess with a session attached. It
    // shares the login limiter's budget, under a key of the session's own:
    // a session somebody else got hold of cannot be turned into the password
    // by trying, and a stranger locking the name out at the door cannot stop
    // its holder changing the password from inside.
    const QString limiterKey = sessionLimiterKeyFor(client);

    // One guess at a time per account, as verifyCurrentPassword() has it:
    // otherwise every session the account holds could each have one in
    // flight before the first failure counted.
    std::optional<OneCheckAtATime> oneAtATime;
    if (!newPwd.isEmpty()) {
        oneAtATime.emplace(limiterKey);
        if (!oneAtATime->held()) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "SERVER_BUSY"}});
            return false;
        }
    }

    if (!newPwd.isEmpty() && !ctx.services.limiters[app::Limit::Login].isAllowed(limiterKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
            {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", ctx.services.limiters[app::Limit::Login].secondsUntilUnlocked(limiterKey)}});
        return false;
    }

    if (!newPwd.isEmpty() && !spendPasswordOp(client, clientSocket, secureLayer, MAGIC_UPDATE_RESPONSE)) return false;

    // The current password is checked before the new one is hashed, and
    // before the database is touched: a wrong guess costs one hash, and no
    // pooled connection or row lock waits on a hashing slot. updateUser()
    // then writes only while the hash checked here is still the stored one.
    std::string checkedHash;
    QString accountId;
    if (!newPwd.isEmpty()) {
        const User current = ctx.userDatabase.getUserForLogin(userId);
        accountId = current.accountId();
        bool matches = false;
        try {
            matches = !currentPwd.isEmpty() && !current.hashedPassword().isEmpty()
                      && opens(current.hashedPassword(), accountId, currentPwd, obj.value("currentLegacy").toString());
        } catch (const std::exception& e) {
            const bool busy = dynamic_cast<const synapsys::auth_detail::HashGateBusy*>(&e) != nullptr;
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", busy ? "SERVER_BUSY" : "SERVER_ERROR"}});
            return false;
        }
        if (!matches) {
            ctx.services.limiters[app::Limit::Login].recordFailure(limiterKey);
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "WRONG_PASSWORD"}});
            return false;
        }
        checkedHash = current.hashedPassword().toStdString();
    }

    std::string argon2NewPwd = "";
    if (!newPwd.isEmpty()) {
        try {
            argon2NewPwd = synapsys::auth::keyedVerifier(accountId, newPwd).toStdString();

            // A password equal to the account's Apoptosis Code would leave the
            // code unable to be told apart at sign-in, and so do nothing. A code
            // from before protocol 53 is compared with the new password's old credential.
            const UserDatabase::ApoptosisSlot slot = ctx.userDatabase.apoptosisOf(static_cast<uint64_t>(userId));
            if (slot.kind != UserDatabase::ApoptosisSlot::Kind::None
                && opens(slot.hash, accountId, newPwd, obj.value("newLegacy").toString())) {
                secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "PASSWORD_IS_CODE"}});
                return false;
            }
        } catch (const std::exception& e) {
            qWarning() << "Password hashing failed: " << e.what() << "\n";
            const bool busy = dynamic_cast<const synapsys::auth_detail::HashGateBusy*>(&e) != nullptr;
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", busy ? "SERVER_BUSY" : "SERVER_ERROR"}});
            return false;
        }
    }

    // A new name is checked again and written with nothing claiming one in between.
    std::unique_lock<std::mutex> claim(nameClaims(), std::defer_lock);
    if (!username.isEmpty() || extras.displayName) {
        claim.lock();

        const uint64_t self = static_cast<uint64_t>(userId);
        const bool usernameTaken = !username.isEmpty() && (ctx.userDatabase.usernameLooksTaken(username, self)
                                                           || ctx.userDatabase.usernameLooksLikeADisplayName(username, self));
        const bool displayNameTaken = extras.displayName && !extras.displayName->isEmpty()
                                      && ctx.userDatabase.displayNameLooksLikeSomeone(*extras.displayName, self);
        if (usernameTaken || displayNameTaken) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
                {{"error", usernameTaken ? "USER_EXISTS" : "DISPLAY_NAME_TAKEN"}});
            return false;
        }
    }

    const UserDatabase::UpdateResult result = ctx.userDatabase.updateUser(
       userId,
       checkedHash,
       username.isEmpty()  ? "" : username.toStdString(),
       newPwd.isEmpty()    ? "" : argon2NewPwd,
       avatar.isEmpty()    ? "" : avatar.toStdString(),
       extras
    );

    switch (result) {
        case UserDatabase::UpdateResult::Updated: {
            // A new password ends the other sessions on the old one, before the sync below copies the new hash into them.
            if (!newPwd.isEmpty()) {
                ctx.services.limiters[app::Limit::Login].recordSuccess(limiterKey);
                disconnectUserSessions(ctx, static_cast<uint64_t>(userId), QStringLiteral("PASSWORD_CHANGED"), clientSocket,
                                       QString::fromStdString(argon2NewPwd));
            }

            const model::Presence presence = client.user.presence();

            // Read without the picture, which is megabytes and mostly
            // unchanged by an edit of the bio or the status: this session's
            // copy is kept while the hash still names it.
            User fresh = ctx.userDatabase.getUserWithoutAvatar(static_cast<uint64_t>(userId));
            if (fresh.userId() != 0 && !fresh.profilePictureHash().isEmpty()
                && fresh.profilePictureHash() == client.user.profilePictureHash() && !client.user.profilePicture().isEmpty())
                fresh.setProfilePicture(client.user.profilePicture());
            else
                fresh = ctx.userDatabase.getUser(userId);
            const bool cardChanged = fresh.username() != client.user.username() || fresh.displayName() != client.user.displayName()
                                     || fresh.profilePictureHash() != client.user.profilePictureHash() || fresh.bannerHash() != client.user.bannerHash()
                                     || fresh.bio() != client.user.bio() || fresh.customStatus() != client.user.customStatus();

            client.user = fresh;
            client.user.setPresence(presence);
            decorateWithRoles(ctx, client.user);
            // ServerState holds a separate copy per login, and that is what
            // the roster is built from, so it has to be updated too.
            syncUserToLiveClients(ctx, static_cast<uint64_t>(userId), client.user);
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 0,
                {{"status", "success"}, {"user", client.user.toJsonObject(User::AvatarField::Inline)}});

            // People on linked servers who talk with them see the new name or picture; unchanged, nothing goes.
            if (ctx.plexusDm) ctx.plexusDm->profileChanged(static_cast<uint64_t>(userId));
            if (cardChanged && ctx.plexusHubs) ctx.plexusHubs->cardChanged(static_cast<uint64_t>(userId));
            return true;
        }

        case UserDatabase::UpdateResult::NoChange:
            // Nothing to persist and nothing wrong - report the record we
            // already hold rather than an error the user cannot act on, and
            // skip the pointless re-read.
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 0,
                {{"status", "success"},{"user", client.user.toJsonObject(User::AvatarField::Inline)}});
            break;

        case UserDatabase::UpdateResult::WrongPassword:
            ctx.services.limiters[app::Limit::Login].recordFailure(limiterKey);
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
                {{"error", "WRONG_PASSWORD"}});
            break;

        case UserDatabase::UpdateResult::NotFound:
        case UserDatabase::UpdateResult::Failed:
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
                {{"error", "UPDATE_FAIL"}});
            break;
    }

    return false;
}

namespace {
    // An animated picture is megabytes, so an answer is read a few at a time
    // and sent in frames of about kAvatarFrameBytes. Past kAvatarRequestBytes
    // the rest are named as deferred, for the client to ask for again,
    // instead of all of them riding on one request.
    constexpr qsizetype kAvatarReadBatch    = 8;
    constexpr qsizetype kAvatarFrameBytes   = 2 * 1024 * 1024;
    constexpr qsizetype kAvatarRequestBytes = 32 * 1024 * 1024;

    /** @brief An avatar answer on its way: what it is to carry and how far it has got. */
    struct AvatarAnswer {
        QStringList order;      ///< The hashes asked for, in the order they are read.
        qsizetype next = 0;     ///< The first not read yet.
        qsizetype total = 0;    ///< Bytes of pictures sent so far.
        QJsonArray deferred;    ///< Left for the client to ask for again.
        uint64_t userId = 0;    ///< Who asks: pictures of people on linked servers only reach those who talk with them.
    };

    /**
     * @brief Sends what is left of an avatar answer, or hands the rest over while the peer is behind.
     *
     * Its peer may be slow to take megabytes: once the connection is ahead
     * of it, the rest goes from the connection's own worker after the peer
     * has caught up, and the worker serves others meanwhile. The context
     * outlives every connection; the layer lives as long as this one.
     */
    void sendAvatars(ServerContext& ctx, const std::shared_ptr<AvatarAnswer>& answer, SocketType clientSocket,
                     SecureLayer* secureLayer) {
        QJsonObject frame;
        qsizetype frameBytes = 0;

        while (answer->next < answer->order.size()) {
            if (answer->total >= kAvatarRequestBytes) {
                for (qsizetype i = answer->next; i < answer->order.size(); ++i) answer->deferred.append(answer->order[i]);
                answer->next = answer->order.size();
                break;
            }

            // Behind: what is gathered goes now, the rest once the peer has taken it.
            if (network::OutboundQueue::ownerAhead()) {
                if (!frame.isEmpty()) {
                    secureLayer->sendSecure(clientSocket, MAGIC_AVATAR_RESPONSE, 0, {{"avatars", frame}});
                    frame = QJsonObject();
                    frameBytes = 0;
                }

                if (network::OutboundQueue::finishLaterIfAhead([&ctx, answer, clientSocket, secureLayer] {
                        sendAvatars(ctx, answer, clientSocket, secureLayer);
                    }))
                    return;
            }

            const QStringList batch = answer->order.mid(answer->next, kAvatarReadBatch);
            answer->next += batch.size();

            const QSet<QString> asked(batch.cbegin(), batch.cend());
            QHash<QString, QString> found = ctx.userDatabase.getAvatarsByHash(asked);

            // A reflex's picture is asked for the same way, by the hash its posts carry.
            if (ctx.reflexes && found.size() < asked.size()) found.insert(ctx.reflexes->picturesByHash(asked));

            // People on linked servers: only those the asker talks with; and linked servers' icons.
            if (ctx.plexusDm && answer->userId != 0 && found.size() < asked.size()) {
                QSet<QString> rest = asked;
                for (auto it = found.constBegin(); it != found.constEnd(); ++it) rest.remove(it.key());
                found.insert(ctx.plexusDm->avatarsFor(answer->userId, rest));
            }

            for (const QString& hash : batch) {
                const auto it = found.constFind(hash);
                if (it == found.constEnd()) continue;

                const qsizetype size = it.value().size();
                if (answer->total > 0 && answer->total + size > kAvatarRequestBytes) {
                    answer->deferred.append(hash);
                    continue;
                }

                if (!frame.isEmpty() && frameBytes + size > kAvatarFrameBytes) {
                    secureLayer->sendSecure(clientSocket, MAGIC_AVATAR_RESPONSE, 0, {{"avatars", frame}});
                    frame = QJsonObject();
                    frameBytes = 0;
                }
                frame[hash] = it.value();
                frameBytes += size;
                answer->total += size;
            }
        }

        // Hashes with no row are simply left out. The client records what it asked
        // for and does not ask again, so an avatar that has since been replaced
        // costs one unanswered request rather than a loop.
        QJsonObject last{{"avatars", frame}};
        if (!answer->deferred.isEmpty()) last["deferred"] = answer->deferred;
        secureLayer->sendSecure(clientSocket, MAGIC_AVATAR_RESPONSE, 0, last);
    }
}

void AuthHandler::handleAvatarRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_AVATAR_RESPONSE)) return;

    // Each answer can carry kMaxAvatarRequest pictures.
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userIdOn(ctx, clientSocket)), clientSocket, secureLayer, MAGIC_AVATAR_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QString::fromStdString(message).toUtf8());
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_AVATAR_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    QSet<QString> wanted;
    for (const QJsonValue& v : doc.object().value("hashes").toArray()) {
        const QString hash = v.toString();

        // 64 lowercase hex characters and nothing else, so the IN list only
        // ever holds values the index can match.
        static const QRegularExpression hex(QStringLiteral("\\A[0-9a-f]{64}\\z"));
        if (!hex.match(hash).hasMatch()) continue;

        wanted.insert(hash);
        if (wanted.size() >= kMaxAvatarRequest) break;
    }

    auto answer = std::make_shared<AvatarAnswer>();
    answer->order = QStringList(wanted.cbegin(), wanted.cend());
    answer->userId = userIdOn(ctx, clientSocket);
    sendAvatars(ctx, answer, clientSocket, secureLayer);
}

bool AuthHandler::spendPasswordOp(const Client& client, SocketType clientSocket, SecureLayer* secureLayer, quint32 responseMagic) {
    int retryAfter = 0;
    if (ctx.services.limiters[app::Limit::PasswordOp].trySpend(QStringLiteral("pw:") + QString::number(client.user.userId()), 1.0, &retryAfter))
        return true;

    secureLayer->sendSecure(clientSocket, responseMagic, 1,
        {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", retryAfter}});
    return false;
}

bool AuthHandler::verifyCurrentPassword(const QJsonObject& request, SocketType clientSocket, Client& client,
                                        SecureLayer* secureLayer, quint32 responseMagic) {
    const QString currentPwd = request.value("current").toString();
    const QString currentLegacy = request.value("currentLegacy").toString();
    const QString limiterKey = sessionLimiterKeyFor(client);
    const OneCheckAtATime oneAtATime(limiterKey);
    if (!oneAtATime.held()) {
        secureLayer->sendSecure(clientSocket, responseMagic, 1, {{"error", "SERVER_BUSY"}});
        return false;
    }

    if (!ctx.services.limiters[app::Limit::Login].isAllowed(limiterKey)) {
        secureLayer->sendSecure(clientSocket, responseMagic, 1,
            {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", ctx.services.limiters[app::Limit::Login].secondsUntilUnlocked(limiterKey)}});
        return false;
    }

    // Before the hash, whether or not the password turns out right.
    if (!spendPasswordOp(client, clientSocket, secureLayer, responseMagic)) return false;

    // Read fresh: the login snapshot predates a password changed on this session.
    const User current = ctx.userDatabase.getUserForLogin(static_cast<qint64>(client.user.userId()));
    if (!isTransportHash(currentPwd) || current.hashedPassword().isEmpty()
        || !opens(current.hashedPassword(), current.accountId(), currentPwd, currentLegacy)) {
        ctx.services.limiters[app::Limit::Login].recordFailure(limiterKey);
        secureLayer->sendSecure(clientSocket, responseMagic, 1, {{"error", "WRONG_PASSWORD"}});
        return false;
    }

    // An account still on its password from before protocol 53, signed in by a
    // remembered login: converted here, as a login would have.
    if (synapsys::auth::isLegacyHash(current.hashedPassword())) {
        try {
            ctx.userDatabase.replaceHashedPassword(static_cast<uint64_t>(current.userId()), current.hashedPassword(),
                                                   synapsys::auth::keyedVerifier(current.accountId(), currentPwd));
        } catch (const std::exception& e) {
            qWarning() << "A password from before protocol 53 was not converted:" << e.what();
        }
    }

    ctx.services.limiters[app::Limit::Login].recordSuccess(limiterKey);
    return true;
}

void AuthHandler::handleAccountDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_ACCOUNT_DELETE_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (!doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_ACCOUNT_DELETE_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }
    const QJsonObject obj = doc.object();

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (ctx.roles.isOwner(userId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ACCOUNT_DELETE_RESPONSE, 1, {{"error", "OWNER_CANNOT_DELETE"}});
        return;
    }
    if (!verifyCurrentPassword(obj, clientSocket, client, secureLayer, MAGIC_ACCOUNT_DELETE_RESPONSE)) return;

    AccountDeletion options;
    options.removeMessages = obj.value("removeMessages").toBool(false);
    options.removeMetadata = obj.value("removeMetadata").toBool(false);

    // Read fresh: deleteAccount works from the stored record, not the session's copy.
    const User account = ctx.userDatabase.getUser(userId);
    if (account.userId() == 0 || !deleteAccount(ctx, account, options, clientSocket)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ACCOUNT_DELETE_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_ACCOUNT_DELETE_RESPONSE, 0, {{"status", "success"}});

    // That an account went, by and to whom only if they let their traces stay.
    const uint64_t named = options.removeMetadata ? 0 : userId;
    recordAudit(ctx, named, synapsys::model::audit::MemberSelfDelete, synapsys::model::AuditTarget::User, named);

    // Reflexes hear that a member left, but not who, when they asked to leave no trace.
    if (ctx.reflexes)
        ctx.reflexes->memberLeft(userId, account.username(), account.displayName(), !options.removeMetadata, false);

    // This connection is nobody's now: no "has logged out" for an account
    // that asked to leave no trace.
    client.user = User();

    // No name: whoever asked for their metadata to go should not find it here.
    qInfo().noquote() << "An account was deleted by its holder"
                      << (options.removeMessages ? "(messages removed)" : "(messages kept)");
}

void AuthHandler::handleBackupCodeRegenerate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_BACKUP_REGENERATE_RESPONSE)) return;

    // A backup code is a password, so minting new ones takes the current one:
    // a session on its own must not be able to give itself a way back in
    // that outlives the password being changed.
    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const QJsonObject obj = doc.isObject() ? doc.object() : QJsonObject();
    // The codes are made on the device and never sent; these are their verifiers.
    const std::optional<QStringList> verifiers = backupVerifiersIn(obj.value("verifiers"));

    // With each code's wrap of the code key and the keyring wrap: both or neither.
    bool withWraps = false;
    QVector<codes::Wrap> wraps;
    codes::Keyring keyring;
    if (!verifiers || !codes::parseOptionalWraps(obj, &withWraps, &wraps, &keyring).isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(client.user.userId()), clientSocket, secureLayer, MAGIC_BACKUP_REGENERATE_RESPONSE)) return;

    // Once the account has a device list, only a device it holds makes codes: one removed
    // from it knows the password still, and codes of its own would let it back in.
    if (const QString refusal = codesWriterRefusal(ctx, client, codes::Writer::Regenerate); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", refusal}});
        return;
    }

    if (!verifyCurrentPassword(obj, clientSocket, client, secureLayer, MAGIC_BACKUP_REGENERATE_RESPONSE)) return;

    // An account with a device list recovers on any device only with wraps:
    // a new set without them would take that away, so it is refused.
    const QVector<UserDatabase::CodeWrap> stored = storedWraps(wraps);
    const UserDatabase::KeyringWrap ring = storedKeyring(keyring);
    switch (ctx.userDatabase.replaceBackupCodes(client.user.userId(), *verifiers, withWraps ? &stored : nullptr,
                                                withWraps ? &ring : nullptr, true, codesAuthorOf(client))) {
        case UserDatabase::CodesWrite::Stored:
            break;
        case UserDatabase::CodesWrite::NotLinked:
            secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", "DEVICE_NOT_LINKED"}});
            return;
        case UserDatabase::CodesWrite::WrapsRequired:
            secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", "WRAPS_REQUIRED"}});
            return;
        case UserDatabase::CodesWrite::StaleKeyring:
            secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", "STALE_VERSION"}});
            return;
        case UserDatabase::CodesWrite::KeyringTooNew:
            secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", "VERSION_TOO_NEW"}});
            return;
        case UserDatabase::CodesWrite::Failed:
            secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
            return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 0, {{"status", "success"}});
}

void AuthHandler::handleRecoveryProvision(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_RECOVERY_PROVISION_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }
    QJsonObject obj = doc.object();

    static const QRegularExpression recoveryKeyShape(QStringLiteral("\\A[0-9a-fA-F]{64}\\z"));
    static const QRegularExpression recoverySaltShape(QStringLiteral("\\A[0-9a-fA-F]{32}\\z"));
    const QString currentPwd   = obj.value("current").toString();
    const QString recoveryKey  = obj.value("recoveryKey").toString().trimmed().toLower();
    const QString recoverySalt = obj.value("recoverySalt").toString().trimmed().toLower();
    const std::optional<QStringList> verifiers = backupVerifiersIn(obj.value("verifiers"));

    // The codes' wraps and the keyring wrap may come too, both or neither; never required here.
    bool withWraps = false;
    QVector<codes::Wrap> wraps;
    codes::Keyring keyring;
    if (!recoveryKeyShape.match(recoveryKey).hasMatch() || !recoverySaltShape.match(recoverySalt).hasMatch() || !verifiers
        || !codes::parseOptionalWraps(obj, &withWraps, &wraps, &keyring).isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userId), clientSocket, secureLayer, MAGIC_RECOVERY_PROVISION_RESPONSE)) return;

    // As for new codes, but a device not linked may set up an account a recovery left without a
    // recovery key: the recovering device does that at its first sign-in, before it is linked.
    if (const QString refusal = codesWriterRefusal(ctx, client, codes::Writer::Provision); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", refusal}});
        return;
    }

    if (!verifyCurrentPassword(obj, clientSocket, client, secureLayer, MAGIC_RECOVERY_PROVISION_RESPONSE)) return;

    // The phrase and the codes are one set: both are written or neither is.
    const QVector<UserDatabase::CodeWrap> stored = storedWraps(wraps);
    const UserDatabase::KeyringWrap ring = storedKeyring(keyring);
    switch (ctx.userDatabase.provisionRecovery(userId, recoveryKey, recoverySalt, *verifiers, withWraps ? &stored : nullptr,
                                               withWraps ? &ring : nullptr, codesAuthorOf(client))) {
        case UserDatabase::CodesWrite::Stored:
            break;
        case UserDatabase::CodesWrite::NotLinked:
            secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "DEVICE_NOT_LINKED"}});
            return;
        case UserDatabase::CodesWrite::StaleKeyring:
            secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "STALE_VERSION"}});
            return;
        case UserDatabase::CodesWrite::KeyringTooNew:
            secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "VERSION_TOO_NEW"}});
            return;
        case UserDatabase::CodesWrite::WrapsRequired:
        case UserDatabase::CodesWrite::Failed:
            secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
            return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 0, {{"status", "success"}});
}

} // namespace synapsys::controller
