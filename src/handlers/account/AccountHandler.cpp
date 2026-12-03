#include "src/handlers/account/AccountHandler.h"

#include "src/handlers/account/CodesHandler.h"
#include "src/handlers/account/PasswordCheck.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/network/OutboundQueue.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/CredentialVerifier.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/utils/AuthUtils.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/UploadedPicture.h"
#include "src/shared/LoginCredential.h"
#include "src/shared/UsernamePolicy.h"

#include <sodium.h>
#include <memory>
#include <mutex>
#include <optional>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

using synapsys::services::InviteResult;

namespace synapsys::controller {

namespace {
    /** @return The kBackupCodeCount distinct verifiers in a request's "verifiers", or nothing for anything less. */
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

    /** @brief Held from a name's last check to its write, so two names that pass for each other cannot both be claimed. */
    std::mutex& nameClaims() {
        static std::mutex claims;
        return claims;
    }

    /** @brief What a codes write is refused with; nothing once stored. */
    std::optional<ErrorCode> codesRefusal(UserDatabase::CodesWrite written) {
        switch (written) {
            case UserDatabase::CodesWrite::Stored:        return std::nullopt;
            case UserDatabase::CodesWrite::NotLinked:     return ErrorCode::DeviceNotLinked;
            case UserDatabase::CodesWrite::WrapsRequired: return ErrorCode::WrapsRequired;
            case UserDatabase::CodesWrite::StaleKeyring:  return ErrorCode::StaleVersion;
            case UserDatabase::CodesWrite::KeyringTooNew: return ErrorCode::VersionTooNew;
            case UserDatabase::CodesWrite::Failed:        break;
        }
        return ErrorCode::ServerError;
    }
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

    /** @brief Sends what is left of an avatar answer; while the peer is behind, the rest goes later from the connection's worker. */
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

void AccountHandler::handleRegister(ClientRequest& r) {
    if (!r.wellFormed) return r.malformed(ErrorCode::InvalidJson);

    const QJsonObject& obj = r.body;
    QString username     = obj["username"].toString().trimmed();
    QString passwordHash = obj["password"].toString().trimmed();
    QString inviteCode   = obj["inviteCode"].toString().trimmed();
    // Chosen by the client, which derived the credential with it.
    const QString loginSalt = obj["salt"].toString().trimmed().toLower();
    // The backup codes stay on the device; the server is given their verifiers.
    const std::optional<QStringList> verifiers = backupVerifiersIn(obj["verifiers"]);

    if (username.isEmpty() || passwordHash.isEmpty() || inviteCode.isEmpty()) return r.malformed(ErrorCode::MissingFields);

    if (!utils::isValidUsername(username)) return r.fail(ErrorCode::InvalidUsername);
    if (!isTransportHash(passwordHash)) return r.fail(ErrorCode::InvalidPassword);
    if (!synapsys::auth::isLoginSalt(loginSalt) || !verifiers) return r.fail(ErrorCode::MissingFields);

    if (!ctx.services.limiters[app::Limit::InviteIp].isAllowed(r.peerIp)) {
        int wait = ctx.services.limiters[app::Limit::InviteIp].secondsUntilUnlocked(r.peerIp);
        return r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", wait}});
    }

    // Paused by a moderator, often against a raid: refused before the invite
    // is looked at, so it is neither spent nor counted as a wrong guess.
    if (ctx.services.invitePause.paused()) return r.fail(ErrorCode::InvitesPaused);

    // Chosen before the invite is spent, so the invite records the account by
    // id: a name is personal data, and the invite file is not sealed.
    const uint64_t userId = generateSnowflake();

    auto inviteResult = ctx.services.invites.validateAndConsume(inviteCode, QString::number(userId));
    if (inviteResult != InviteResult::Valid) {
        ctx.services.limiters[app::Limit::InviteIp].recordFailure(r.peerIp);
        switch (inviteResult) {
            case InviteResult::Expired:     return r.fail(ErrorCode::InviteExpired);
            case InviteResult::AlreadyUsed: return r.fail(ErrorCode::InviteAlreadyUsed);
            default:                        return r.fail(ErrorCode::InviteInvalid);
        }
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
        ctx.services.limiters[app::Limit::InviteIp].recordFailure(r.peerIp);
        return r.fail(ErrorCode::UserExists);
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
        return r.fail(ErrorCode::ServerError);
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
        r.ok(payload);
        // By id: the name is looked up when the log is read. Not the invite
        // code, which someone reading the log could otherwise try elsewhere.
        recordAudit(ctx, static_cast<uint64_t>(userId), synapsys::model::audit::MemberRegister,
                    synapsys::model::AuditTarget::User, static_cast<uint64_t>(userId));

        // The reflexes waiting for a member to join hear of it now, with the account in place.
        if (ctx.reflexes) ctx.reflexes->memberJoined(static_cast<uint64_t>(userId));
    } else {
        r.fail(ErrorCode::UserExists);
        // No close() here: ClientConnection owns this socket and closes it once
        // its loop ends. Closing it from under itself risks a double close, and
        // with it a close() on a descriptor another thread has since reused.
    }
}

bool AccountHandler::handleUpdate(ClientRequest& r) {
    if (!r.loggedIn()) return false;

    if (!r.wellFormed) {
        r.fail(ErrorCode::UpdateFailInvalidJson);
        return false;
    }

    const QJsonObject& obj = r.body;

    const qint64 userId = r.client.user.userId();
    // Each one ends in a roster rebuilt and sent to everyone, and may carry
    // two images to decode.
    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return false;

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
        const bool renames = !username.isEmpty() && username != r.client.user.username();
        if (renames || !avatar.isEmpty() || setsText("banner") || setsText("bio") || setsText("customStatus")
            || setsText("displayName")) {
            r.fail(ErrorCode::TimedOut);
            return false;
        }
    }

    // An account that still has to choose its password does that first.
    if (r.client.user.mustChangePassword() && newPwd.isEmpty()) {
        r.fail(ErrorCode::PasswordChangeRequired);
        return false;
    }
    if (!username.isEmpty() && !utils::isValidUsername(username)) {
        r.fail(ErrorCode::InvalidUsername);
        return false;
    }
    // Nor a name that passes for somebody else's.
    if (!username.isEmpty() && (ctx.userDatabase.usernameLooksTaken(username, static_cast<uint64_t>(userId))
                                || ctx.userDatabase.usernameLooksLikeADisplayName(username, static_cast<uint64_t>(userId)))) {
        r.fail(ErrorCode::UserExists);
        return false;
    }
    if ((!newPwd.isEmpty() && !isTransportHash(newPwd)) || (!currentPwd.isEmpty() && !isTransportHash(currentPwd))) {
        r.fail(ErrorCode::InvalidPassword);
        return false;
    }

    // Unbounded avatars are a denial of service any account can mount, and
    // none is stored as uploaded: what every other client decodes is what
    // this server produced or put back together, within fixed bounds.
    if (!avatar.isEmpty()) {
        const picture::Result result = picture::normalize(avatar, picture::avatar());
        if (result != picture::Result::Ok) {
            r.fail(result == picture::Result::TooLarge ? ErrorCode::AvatarTooLarge : ErrorCode::AvatarInvalid);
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
            r.fail(ErrorCode::BioTooLong);
            return false;
        }
        extras.bio = bio;
    }

    if (obj.contains("customStatus")) {
        const QString status = User::cleanStatus(obj.value("customStatus").toString());
        if (status.size() > User::kStatusMaxLength) {
            r.fail(ErrorCode::StatusTooLong);
            return false;
        }
        extras.customStatus = status;
    }

    if (obj.contains("displayName")) {
        if (!obj.value("displayName").isString()) {
            r.fail(ErrorCode::InvalidFormat);
            return false;
        }

        // One line with nothing invisible in it, as any name is kept.
        const QString displayName = cleanName(obj.value("displayName").toString());
        if (displayName.size() > User::kDisplayNameMaxLength) {
            r.fail(ErrorCode::DisplayNameTooLong);
            return false;
        }

        // Shown wherever the account is named, so never what a mention of everyone
        // reads as, nor anything that passes for another member's username.
        if (!displayName.isEmpty()) {
            const QString key = utils::lookAlikeKey(displayName);
            if (key.isEmpty() || key == QLatin1String("everyone") || key == QLatin1String("here")
                || utils::mixesLookAlikeScripts(displayName)) {
                r.fail(ErrorCode::DisplayNameInvalid);
                return false;
            }
            if (ctx.userDatabase.displayNameLooksLikeSomeone(displayName, static_cast<uint64_t>(userId))) {
                r.fail(ErrorCode::DisplayNameTaken);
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
            r.fail(result == picture::Result::TooLarge ? ErrorCode::BannerTooLarge : ErrorCode::BannerInvalid);
            return false;
        }
        extras.banner = banner;
    }

    // A password change is a password guess with a session attached. It
    // shares the login limiter's budget, under a key of the session's own:
    // a session somebody else got hold of cannot be turned into the password
    // by trying, and a stranger locking the name out at the door cannot stop
    // its holder changing the password from inside.
    const QString limiterKey = sessionLimiterKeyFor(r.client);

    // One guess at a time per account, as verifyCurrentPassword() has it:
    // otherwise every session the account holds could each have one in
    // flight before the first failure counted.
    std::optional<OneCheckAtATime> oneAtATime;
    if (!newPwd.isEmpty()) {
        oneAtATime.emplace(limiterKey);
        if (!oneAtATime->held()) {
            r.fail(ErrorCode::ServerBusy);
            return false;
        }
    }

    if (!newPwd.isEmpty() && !ctx.services.limiters[app::Limit::Login].isAllowed(limiterKey)) {
        r.fail(ErrorCode::TooManyAttempts, {{"retryAfterSeconds", ctx.services.limiters[app::Limit::Login].secondsUntilUnlocked(limiterKey)}});
        return false;
    }

    if (!newPwd.isEmpty() && !spendPasswordOp(r)) return false;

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
            r.fail(busy ? ErrorCode::ServerBusy : ErrorCode::ServerError);
            return false;
        }
        if (!matches) {
            ctx.services.limiters[app::Limit::Login].recordFailure(limiterKey);
            r.fail(ErrorCode::WrongPassword);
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
                r.fail(ErrorCode::PasswordIsCode);
                return false;
            }
        } catch (const std::exception& e) {
            qWarning() << "Password hashing failed: " << e.what() << "\n";
            const bool busy = dynamic_cast<const synapsys::auth_detail::HashGateBusy*>(&e) != nullptr;
            r.fail(busy ? ErrorCode::ServerBusy : ErrorCode::ServerError);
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
            r.fail(usernameTaken ? ErrorCode::UserExists : ErrorCode::DisplayNameTaken);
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
                disconnectUserSessions(ctx, static_cast<uint64_t>(userId), QStringLiteral("PASSWORD_CHANGED"), r.socket,
                                       QString::fromStdString(argon2NewPwd));
            }

            const model::Presence presence = r.client.user.presence();

            // Read without the picture, which is megabytes and mostly
            // unchanged by an edit of the bio or the status: this session's
            // copy is kept while the hash still names it.
            User fresh = ctx.userDatabase.getUserWithoutAvatar(static_cast<uint64_t>(userId));
            if (fresh.userId() != 0 && !fresh.profilePictureHash().isEmpty()
                && fresh.profilePictureHash() == r.client.user.profilePictureHash() && !r.client.user.profilePicture().isEmpty())
                fresh.setProfilePicture(r.client.user.profilePicture());
            else
                fresh = ctx.userDatabase.getUser(userId);
            const bool cardChanged = fresh.username() != r.client.user.username() || fresh.displayName() != r.client.user.displayName()
                                     || fresh.profilePictureHash() != r.client.user.profilePictureHash() || fresh.bannerHash() != r.client.user.bannerHash()
                                     || fresh.bio() != r.client.user.bio() || fresh.customStatus() != r.client.user.customStatus();

            r.client.user = fresh;
            r.client.user.setPresence(presence);
            decorateWithRoles(ctx, r.client.user);
            // ServerState holds a separate copy per login, and that is what
            // the roster is built from, so it has to be updated too.
            syncUserToLiveClients(ctx, static_cast<uint64_t>(userId), r.client.user);
            r.ok({{"status", "success"}, {"user", r.client.user.toJsonObject(User::AvatarField::Inline)}});

            // People on linked servers who talk with them see the new name or picture; unchanged, nothing goes.
            if (ctx.plexusDm) ctx.plexusDm->profileChanged(static_cast<uint64_t>(userId));
            if (cardChanged && ctx.plexusHubs) ctx.plexusHubs->cardChanged(static_cast<uint64_t>(userId));
            return true;
        }

        case UserDatabase::UpdateResult::NoChange:
            // Nothing to persist and nothing wrong - report the record we
            // already hold rather than an error the user cannot act on, and
            // skip the pointless re-read.
            r.ok({{"status", "success"},{"user", r.client.user.toJsonObject(User::AvatarField::Inline)}});
            break;

        case UserDatabase::UpdateResult::WrongPassword:
            ctx.services.limiters[app::Limit::Login].recordFailure(limiterKey);
            r.fail(ErrorCode::WrongPassword);
            break;

        case UserDatabase::UpdateResult::NotFound:
        case UserDatabase::UpdateResult::Failed:
            r.fail(ErrorCode::UpdateFail);
            break;
    }

    return false;
}

void AccountHandler::handleAvatarRequest(ClientRequest& r) {
    // Its row has no response of its own: everything goes on MAGIC_AVATAR_RESPONSE.
    if (!requireLogin(ctx, r.socket, r.layer, MAGIC_AVATAR_RESPONSE)) return;

    // Each answer can carry kMaxAvatarRequest pictures.
    if (!requestBudget(ctx.services.limiters[app::Limit::Query], QString::number(userIdOn(ctx, r.socket)), r.socket, r.layer, MAGIC_AVATAR_RESPONSE)) return;

    if (!r.wellFormed) {
        r.layer->sendSecure(r.socket, MAGIC_AVATAR_RESPONSE, 1, {{"error", text(ErrorCode::InvalidJson)}});
        return;
    }

    QSet<QString> wanted;
    for (const QJsonValue& v : r.body.value("hashes").toArray()) {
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
    answer->userId = userIdOn(ctx, r.socket);
    sendAvatars(ctx, answer, r.socket, r.layer);
}

void AccountHandler::handleAccountDelete(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);
    const QJsonObject& obj = r.body;

    const uint64_t userId = r.userId;
    if (ctx.roles.isOwner(userId)) return r.fail(ErrorCode::OwnerCannotDelete);
    if (!verifyCurrentPassword(r)) return;

    AccountDeletion options;
    options.removeMessages = obj.value("removeMessages").toBool(false);
    options.removeMetadata = obj.value("removeMetadata").toBool(false);

    // Read fresh: deleteAccount works from the stored record, not the session's copy.
    const User account = ctx.userDatabase.getUser(userId);
    if (account.userId() == 0 || !deleteAccount(ctx, account, options, r.socket)) return r.fail(ErrorCode::ServerError);

    r.ok({{"status", "success"}});

    // That an account went, by and to whom only if they let their traces stay.
    const uint64_t named = options.removeMetadata ? 0 : userId;
    recordAudit(ctx, named, synapsys::model::audit::MemberSelfDelete, synapsys::model::AuditTarget::User, named);

    // Reflexes hear that a member left, but not who, when they asked to leave no trace.
    if (ctx.reflexes)
        ctx.reflexes->memberLeft(userId, account.username(), account.displayName(), !options.removeMetadata, false);

    // This connection is nobody's now: no "has logged out" for an account
    // that asked to leave no trace.
    r.client.user = User();

    // No name: whoever asked for their metadata to go should not find it here.
    qInfo().noquote() << "An account was deleted by its holder"
                      << (options.removeMessages ? "(messages removed)" : "(messages kept)");
}

void AccountHandler::handleBackupCodeRegenerate(ClientRequest& r) {
    if (!r.loggedIn()) return;

    // A backup code is a password, so minting new ones takes the current one:
    // a session on its own must not be able to give itself a way back in
    // that outlives the password being changed.
    const QJsonObject& obj = r.body;
    // The codes are made on the device and never sent; these are their verifiers.
    const std::optional<QStringList> verifiers = backupVerifiersIn(obj.value("verifiers"));

    // With each code's wrap of the code key and the keyring wrap: both or neither.
    bool withWraps = false;
    QVector<codes::Wrap> wraps;
    codes::Keyring keyring;
    if (!verifiers || !codes::parseOptionalWraps(obj, &withWraps, &wraps, &keyring).isEmpty()) return r.fail(ErrorCode::MissingFields);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // Once the account has a device list, only a device it holds makes codes: one removed
    // from it knows the password still, and codes of its own would let it back in.
    if (const QString refusal = codesWriterRefusal(ctx, r.client, codes::Writer::Regenerate); !refusal.isEmpty()) return r.fail(refusal);

    if (!verifyCurrentPassword(r)) return;

    // An account with a device list recovers on any device only with wraps:
    // a new set without them would take that away, so it is refused.
    const QVector<UserDatabase::CodeWrap> stored = storedWraps(wraps);
    const UserDatabase::KeyringWrap ring = storedKeyring(keyring);
    const auto written = ctx.userDatabase.replaceBackupCodes(r.userId, *verifiers, withWraps ? &stored : nullptr,
                                                             withWraps ? &ring : nullptr, true, codesAuthorOf(r.client));
    if (const auto refused = codesRefusal(written)) return r.fail(*refused);

    r.ok({{"status", "success"}});
}

void AccountHandler::handleRecoveryProvision(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);
    const QJsonObject& obj = r.body;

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
        || !codes::parseOptionalWraps(obj, &withWraps, &wraps, &keyring).isEmpty())
        return r.fail(ErrorCode::MissingFields);

    const uint64_t userId = r.userId;
    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    // As for new codes, but a device not linked may set up an account a recovery left without a
    // recovery key: the recovering device does that at its first sign-in, before it is linked.
    if (const QString refusal = codesWriterRefusal(ctx, r.client, codes::Writer::Provision); !refusal.isEmpty()) return r.fail(refusal);

    if (!verifyCurrentPassword(r)) return;

    // The phrase and the codes are one set: both are written or neither is.
    const QVector<UserDatabase::CodeWrap> stored = storedWraps(wraps);
    const UserDatabase::KeyringWrap ring = storedKeyring(keyring);
    const auto written = ctx.userDatabase.provisionRecovery(userId, recoveryKey, recoverySalt, *verifiers, withWraps ? &stored : nullptr,
                                                            withWraps ? &ring : nullptr, codesAuthorOf(r.client));
    // Wraps are never required here: a store that asks for them failed.
    using Written = UserDatabase::CodesWrite;
    if (const auto refused = codesRefusal(written == Written::WrapsRequired ? Written::Failed : written)) return r.fail(*refused);

    r.ok({{"status", "success"}});
}

} // namespace synapsys::controller
