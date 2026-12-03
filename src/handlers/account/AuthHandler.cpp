#include "src/handlers/account/AuthHandler.h"

#include "src/handlers/account/PasswordCheck.h"
#include "src/handlers/chat/AttachmentHandler.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/security/CredentialVerifier.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/utils/NetworkKeys.h"
#include "src/utils/AuthUtils.h"
#include "src/utils/CoreUtils.h"
#include "src/shared/LoginCredential.h"

#include <sodium.h>
#include <sys/socket.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <mutex>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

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
     * @brief Most sessions one account may have at once, from MAX_SESSIONS_PER_ACCOUNT (5 by default).
     *
     * Never fewer than its devices may be: each linked device keeps a session open.
     */
    int maxSessionsPerAccount() {
        static const int cap = std::max(std::clamp(dotenv::config.get<int>("MAX_SESSIONS_PER_ACCOUNT", 5), 1, 50), maxDevices());
        return cap;
    }

    /** @brief A login's body is an object, on a connection with no identity yet: a second would leave the first in ServerState. */
    bool freshConnection(ClientRequest& r) {
        if (!r.wellFormed) {
            r.malformed(ErrorCode::InvalidJson);
            return false;
        }
        if (r.client.user.username().isEmpty()) return true;

        r.fail(ErrorCode::AlreadyLoggedIn);
        return false;
    }

    /** @brief Whether the address and its network still have wrong guesses left; refused with the wait if not. */
    bool withinAddressBudget(ClientRequest& r, const synapsys::net::NetworkKeys& network) {
        for (auto* limiter : { &r.ctx.services.limiters[app::Limit::LoginIp], &r.ctx.services.limiters[app::Limit::LoginNet] }) {
            const QString& key = limiter == &r.ctx.services.limiters[app::Limit::LoginIp] ? network.host : network.net;
            if (!limiter->isAllowed(key)) {
                r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", limiter->secondsUntilUnlocked(key)}});
                return false;
            }
        }
        return true;
    }
}

int AuthHandler::sessionsOf(uint64_t userId) const {
    std::lock_guard<std::mutex> lock(ctx.state.mutex);
    int n = 0;
    for (const auto& c : ctx.state.clients)
        if (static_cast<uint64_t>(c.user.userId()) == userId) ++n;
    return n;
}

void AuthHandler::handleLoginSalt(ClientRequest& r) {
    // Asked before anyone has logged in, so budgeted by address.
    if (!r.budget(ctx.services.limiters[app::Limit::Query], QStringLiteral("salt:") + r.peerIp)) return;

    // Trimmed as a login trims it, so both find the same account.
    const QString username = r.body.value("username").toString().trimmed();
    if (username.isEmpty() || username.size() > kMaxLoginNameLength) return r.fail(ErrorCode::MissingFields);

    QJsonObject answer{ {"salt", ctx.userDatabase.loginSaltFor(username)} };

    // While strangers crowd the logins, the next one on this connection carries
    // a proof of work. A known device of the account named is spared, as its
    // login is (see handleLogin()).
    r.client.powChallenge.clear();
    r.client.powBits = 0;
    const int bits = isKnownDevice(ctx, r.body.value("device").toString(), username) ? 0 : StrangerLogins::powBits();
    if (bits > 0) {
        r.client.powChallenge = QByteArray(synapsys::auth::kPowChallengeBytes, 0);
        randombytes_buf(r.client.powChallenge.data(), r.client.powChallenge.size());
        r.client.powBits = bits;
        answer["pow"] = QJsonObject{ {"challenge", QString::fromLatin1(r.client.powChallenge.toBase64())}, {"bits", bits} };
    }

    r.ok(answer);
}

bool AuthHandler::handleLogin(ClientRequest& r) {
    if (!freshConnection(r)) return false;

    const QJsonObject& obj = r.body;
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
        r.malformed(ErrorCode::MissingFields);
        return false;
    }

    // A name longer than any account's, or a password that is not a hash,
    // belongs to nobody, and neither is worth a lookup or a limiter entry.
    // Refused as credentials, so the answer says nothing more than that.
    if (username.size() > kMaxLoginNameLength || !isTransportHash(passwordHash)) {
        r.fail(ErrorCode::Credentials);
        return false;
    }

    const QString nameKey = limiterKeyFor(username);
    const synapsys::net::NetworkKeys network = synapsys::net::networkKeysFor(r.peerIp);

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
    const QByteArray challenge = r.client.powChallenge;
    const int powBits = r.client.powBits;
    r.client.powChallenge.clear();
    r.client.powBits = 0;
    if (!knownDevice && (powBits > 0 || StrangerLogins::powBits() > 0)) {
        const QByteArray nonce = QByteArray::fromBase64(obj["pow"].toString().toLatin1());
        if (powBits == 0 || nonce.size() != synapsys::auth::kPowNonceBytes
            || synapsys::auth::powZeroBits(challenge, nonce) < powBits) {
            // Not counted as a login: refused before anything was checked, it costs
            // nothing, and counting it would let junk keep the work at its hardest.
            r.fail(ErrorCode::PowRequired);
            return false;
        }
    }

    if (!knownDevice) {
        StrangerLogins::note();

        // Wrong passwords, by host and by its network.
        if (!withinAddressBudget(r, network)) return false;

        // Every password check, passed or failed, by host and by its network.
        if (!ctx.services.limiters[app::Limit::LoginAttempt].isAllowed(network.host)
            || !ctx.services.limiters[app::Limit::LoginAttemptNet].isAllowed(network.net)) {
            const int wait = std::max(ctx.services.limiters[app::Limit::LoginAttempt].secondsUntilUnlocked(network.host),
                                      ctx.services.limiters[app::Limit::LoginAttemptNet].secondsUntilUnlocked(network.net));
            r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", wait}});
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
        r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", ctx.services.limiters[app::Limit::LoginName].secondsUntilUnlocked(nameKey)}});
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
            r.fail(ErrorCode::ServerBusy);
            return false;
        }
        if (!ctx.services.limiters[app::Limit::Login].isAllowed(limiterKey)) {
            int wait = ctx.services.limiters[app::Limit::Login].secondsUntilUnlocked(limiterKey);
            r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", wait}});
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
                r.fail(ErrorCode::ServerBusy);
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
            r.fail(ErrorCode::Credentials);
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
        r.fail(ErrorCode::ServerBusy);
        return false;
    }

    // The code ends the account's other sessions first, before anything else
    // is asked: the other sessions it ends do not count against this one, and
    // a refusal for too many sessions would otherwise tell that the account
    // is not empty. Every one goes as a revoked one would, so nothing is
    // written as the account while it is erased. This one stays.
    if (proof.erased) {
        disconnectUserSessions(ctx, userId, QStringLiteral("SESSION_REVOKED"), r.socket);

        // The revocation that was this login's own.
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        epoch = revocationEpochLocked();
    }

    // A few sessions per account, so one account cannot hold every slot.
    if (sessionsOf(userId) >= maxSessionsPerAccount()) {
        r.fail(ErrorCode::TooManySessions);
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

    return completeLogin(storedUser, epoch, resuming, proof, r);
}

bool AuthHandler::handleResume(ClientRequest& r) {
    if (!freshConnection(r)) return false;

    // The address's budget is the one a wrong password spends. A token cannot
    // be guessed, but one that is refused still costs, so trying is no cheaper
    // here than at the password.
    const synapsys::net::NetworkKeys network = synapsys::net::networkKeysFor(r.peerIp);
    if (!withinAddressBudget(r, network)) return false;

    const auto refuse = [&] {
        ctx.services.limiters[app::Limit::LoginIp].recordFailure(network.host);
        ctx.services.limiters[app::Limit::LoginNet].recordFailure(network.net);
        r.fail(ErrorCode::ResumeRefused);
        return false;
    };

    const QString token = r.body.value("token").toString();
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
        r.fail(ErrorCode::ServerBusy);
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
        r.fail(ErrorCode::TooManySessions);
        return false;
    }

    Resuming resuming;
    resuming.chain = resumption.chain;
    resuming.token = resumption.nextToken;

    // A device that came in with the code goes on as one that did.
    Proof proof;
    proof.viaCode = resumption.viaCode;
    return completeLogin(storedUser, epoch, resuming, proof, r);
}

bool AuthHandler::completeLogin(User storedUser, uint64_t epoch, const Resuming& resuming, const Proof& proof,
                                ClientRequest& r) {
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
    payload["deviceNonce"] = issueDeviceNonce(r.client);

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

    r.ok(payload);

    // The erase of an account whose code was typed: after the answer, and
    // before the connection is the account's, so nothing it sends is taken
    // as the account's until the account is empty. Not done, the login goes
    // and the code stays armed for the next one.
    if (proof.erase && !proof.erase()) {
        if (resuming.started) ctx.userDatabase.endResumeChain(resuming.chain);
        r.client.deviceNonce.clear();
        qWarning() << "A login was withdrawn: the account could not be erased";
        ::shutdown(r.socket, SHUT_RDWR);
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
    r.client.user = storedUser;
    r.client.resumeChain = resuming.chain;
    r.client.viaCode = proof.viaCode;
    bool registered = false;
    for (int attempt = 0; attempt < 3 && !registered; ++attempt) {
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            if (revocationEpochLocked() == epoch) {
                int sessions = 0;
                for (const auto& c : ctx.state.clients)
                    if (static_cast<uint64_t>(c.user.userId()) == userId) ++sessions;
                if (sessions >= maxSessionsPerAccount()) break;
                ctx.state.addClient(r.client);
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
        r.client.user = User();
        r.client.resumeChain.clear();
        r.client.viaCode = false;
        r.client.deviceNonce.clear();
        qInfo() << "A login was withdrawn: the account changed while it was being checked";
        ::shutdown(r.socket, SHUT_RDWR);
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

void AuthHandler::handleApoptosisSet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const QString current = r.body.value("current").toString();
    const QString code = r.body.value("code").toString();
    if (!isTransportHash(current) || !isTransportHash(code) || !r.body.value("own").isBool()) return r.fail(ErrorCode::MissingFields);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!verifyCurrentPassword(r)) return;

    // The password just checked is the account's: a code equal to it would
    // never be told apart at sign-in. Both credentials are derived the same
    // way, so equal codes give equal credentials.
    if (code == current) return r.fail(ErrorCode::CodeIsPassword);

    QString hash;
    try {
        hash = synapsys::auth::keyedVerifier(r.client.user.accountId(), code);
    } catch (const std::exception& e) {
        qWarning() << "An Apoptosis Code could not be kept:" << e.what();
        return r.fail(ErrorCode::ServerError);
    }

    if (!ctx.userDatabase.setApoptosisCode(userId, hash, r.body.value("own").toBool())) return r.fail(ErrorCode::ServerError);

    // Set with the password, so this session knows the account as it is.
    r.client.viaCode = false;
    r.ok({{"status", "success"}, {"apoptosis", apoptosisJson(ctx.userDatabase.apoptosisOf(userId), false)}});
}

void AuthHandler::handleApoptosisRemove(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!isTransportHash(r.body.value("current").toString())) return r.fail(ErrorCode::MissingFields);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;
    if (!verifyCurrentPassword(r)) return;

    if (!ctx.userDatabase.removeApoptosisExtra(userId)) return r.fail(ErrorCode::NothingToRemove);

    r.client.viaCode = false;
    r.ok({{"status", "success"}, {"apoptosis", apoptosisJson(ctx.userDatabase.apoptosisOf(userId), false)}});
}

} // namespace synapsys::controller
