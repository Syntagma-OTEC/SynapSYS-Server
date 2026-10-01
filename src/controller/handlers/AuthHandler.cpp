#include "AuthHandler.h"

#include "AttachmentHandler.h"
#include "HandlerSupport.h"
#include "../../network/SecureProtocol.h"
#include "../../utils/AuthUtils.h"
#include "../../utils/CoreUtils.h"
#include "../../utils/ImageUtils.h"
#include "../../utils/UsernamePolicy.h"

#include <sodium.h>
#include <mutex>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

using synapsys::services::InviteResult;

namespace synapsys::controller {

namespace {
    // The users table compares names case-insensitively, so "Alice" and
    // "alice" are one account. The limiter has to see them as one key too,
    // or every spelling of a name gets a budget of its own.
    QString limiterKeyFor(const QString& username) {
        return username.trimmed().toLower();
    }

    /** @brief The budget key for password checks made from inside a session. */
    QString sessionLimiterKeyFor(const Client& client) {
        return QStringLiteral("session:") + QString::number(client.user.userId());
    }

    /** @brief Longer than any account's name: the policy allows 32, an account id is 32. */
    constexpr int kMaxLoginNameLength = 64;
}

AuthHandler::AuthHandler(ServerContext& context)
    : ctx(context) {}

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

    if (!ctx.services.loginIpLimiter.isAllowed(peerIp)) {
        int wait = ctx.services.loginIpLimiter.secondsUntilUnlocked(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return false;
    }
    const QString limiterKey = limiterKeyFor(username);
    if (!ctx.services.loginLimiter.isAllowed(limiterKey)) {
        int wait = ctx.services.loginLimiter.secondsUntilUnlocked(limiterKey);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return false;
    }

    // By name only. Naming the account by id as well would let the limiter's
    // key, the name, be varied freely while the guesses all land on one account.
    //
    // One answer for an unknown name and a wrong password, and one cost: an
    // unknown name is checked against a hash of nothing, so the time taken
    // does not say which of the two it was either.
    User storedUser = ctx.userDatabase.getUser(0, username.toStdString());
    const bool known = !storedUser.username().isEmpty() && storedUser.isActive();
    static const std::string decoyHash = hashPassword(std::string());
    const bool valid = validateUser(passwordHash.toStdString(),
                                    known ? storedUser.hashedPassword().toStdString() : decoyHash) && known;
    if (!valid) {
        ctx.services.loginLimiter.recordFailure(limiterKey);
        ctx.services.loginIpLimiter.recordFailure(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 1, {{"error", "CREDENTIALS"}});
        return false;
    }

    // The account's own budget is cleared by its holder logging in; the
    // address's is not. An address that guesses at other accounts between
    // its own logins would otherwise never run out of guesses.
    ctx.services.loginLimiter.recordSuccess(limiterKey);

    const uint64_t userId = static_cast<uint64_t>(storedUser.userId());
    decorateWithRoles(ctx, storedUser);
    QJsonObject payload;
    payload["status"] = "success";
    payload["user"] = storedUser.toJsonObject(User::AvatarField::Inline);
    // What this account may do, and every role there is; the tree carries
    // what it may do in each channel it is allowed to see.
    payload["permissions"] = QString::number(ctx.roles.serverPermissions(userId));
    payload["roles"]       = ctx.roles.rolesJson();
    payload["channels"]    = ctx.messageController.structureFor(userId);
    // Whether the GIF picker can search, so it only credits KLIPY where KLIPY is there.
    payload["gifSearch"] = ctx.services.gifs.enabled();
    // The largest file this server takes, so a client can say so before uploading.
    payload["attachmentMaxBytes"] = maxAttachmentFileBytes();

    secureLayer->sendSecure(clientSocket, MAGIC_LOGIN_RESPONSE, 0, payload);

    payload["message"] = QString("[SERVER]: ") + QString::fromStdString(dotenv::config.get<std::string>("MOTD", "Welcome!"));
    secureLayer->sendSecure(clientSocket, MAGIC_SERVER_BROADCAST, 0, payload);

    // The connection becomes the account only now, with everything above
    // done: a failure part way must not leave it half logged in, refusing a
    // second attempt and yet unknown to every handler.
    client.user = storedUser;
    {
        std::lock_guard<std::mutex> lock(ctx.state.mutex);
        ctx.state.clients.push_back(client);
    }

    // The name as the account has it, not as it was typed.
    qInfo() << storedUser.username() << " has logged in.";
    ctx.messageController.handleClientLoginMessage(storedUser.username().toStdString());
    return true;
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

    if (!ctx.services.inviteLimiter.isAllowed(peerIp)) {
        int wait = ctx.services.inviteLimiter.secondsUntilUnlocked(peerIp);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", wait}});
        return;
    }

    // Chosen before the invite is spent, so the invite records the account by
    // id: a name is personal data, and the invite file is not sealed.
    const uint64_t userId = generateSnowflake();

    auto inviteResult = ctx.services.invites.validateAndConsume(inviteCode, QString::number(userId));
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

    // A taken name gives the invite back, but not the address's budget: a
    // valid code is not a way to probe names for free.
    if (ctx.userDatabase.getUser(0, username.toStdString()).userId() != 0) {
        ctx.services.invites.release(inviteCode);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "USER_EXISTS"}});
        return;
    }

    // Hash password with Argon2 for storage
    std::string argon2Hash;
    try {
        argon2Hash = hashPassword(passwordHash.toStdString());
    } catch (const std::exception& e) {
        qWarning() << "Password hashing failed: " << e.what() << "\n";
        ctx.services.invites.release(inviteCode);
        const bool busy = dynamic_cast<const synapsys::auth_detail::HashGateBusy*>(&e) != nullptr;
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", busy ? "SERVER_BUSY" : "SERVER_ERROR"}});
        return;
    }

    // Account id: 16 random bytes as 32 hex characters.
    unsigned char rawId[16];
    randombytes_buf(rawId, sizeof(rawId));
    QString accountId;
    for (int i = 0; i < 16; i++)
        accountId += QString("%1").arg(rawId[i], 2, 16, QLatin1Char('0'));
    accountId = accountId.toUpper();

    QStringList plainCodes;
    QStringList hashedCodes;
    if (!generateBackupCodes(plainCodes, hashedCodes)) {
        ctx.services.invites.release(inviteCode);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    // assets/users.png does not change at runtime, so encode/decode once and reuse cached string instead of hitting disk on every registration.
    static const QString defaultPfpBase64 = [] {
        QByteArray encoded = imageFileToBase64("assets/user.png");
        return encoded.isEmpty() ? QString() : QString::fromLatin1(encoded);
    }();

    User user(
        userId,
        username,
        accountId,
        defaultPfpBase64,
        QString::fromStdString(argon2Hash),
        QString(),
        QDateTime::currentDateTime(),
        true,
        hashedCodes
    );

    if (ctx.userDatabase.insertUser(user)) {
        // Store recovery public key
        // 32 bytes of Ed25519 public key as 64 hex characters, or nothing:
        // anything else could never verify and would only mislead later.
        static const QRegularExpression recoveryKeyShape(QStringLiteral("\\A[0-9a-fA-F]{64}\\z"));
        static const QRegularExpression recoverySaltShape(QStringLiteral("\\A[0-9a-fA-F]{32}\\z"));
        QString recoveryKey  = obj["recoveryKey"].toString().trimmed();
        QString recoverySalt = obj["recoverySalt"].toString().trimmed().toLower();
        if (recoveryKeyShape.match(recoveryKey).hasMatch()) {
            // A client from before salts were explicit derived with the
            // username; that is recorded so its recovery still works.
            if (!recoverySaltShape.match(recoverySalt).hasMatch())
                recoverySalt = QString::fromLatin1(username.toUtf8().leftJustified(16, '\0', true).toHex());
            ctx.userDatabase.storeRecoveryKey(userId, recoveryKey, recoverySalt);
        } else if (!recoveryKey.isEmpty()) {
            qWarning() << "Ignoring a malformed recovery key from" << username;
        }

        QJsonObject payload;
        payload["status"]    = "success";
        payload["user"]      = user.toJsonObject(User::AvatarField::Inline);
        payload["accountId"] = accountId;

        // Plain codes go to the client once and are never stored.
        QJsonArray codesArray;
        for (const QString& c : plainCodes)
            codesArray.append(c);
        payload["backupCodes"] = codesArray;

        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 0, payload);
        // By id: the name is looked up when the log is read. Not the invite
        // code, which someone reading the log could otherwise try elsewhere.
        recordAudit(ctx, static_cast<uint64_t>(userId), synapsys::model::audit::MemberRegister,
                    synapsys::model::AuditTarget::User, static_cast<uint64_t>(userId));
    } else {
        ctx.services.invites.release(inviteCode);
        secureLayer->sendSecure(clientSocket, MAGIC_REGISTER_RESPONSE, 1, {{"error", "USER_EXISTS"}});
        // No close() here: ClientController owns this socket and closes it once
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
    QString username = obj.value("username").toString();
    QString currentPwd = obj.value("current").toString();
    QString newPwd = obj.value("new").toString();
    QString avatar = obj.value("avatar").toString();

    // An account that still has to choose its password does that first.
    if (client.user.mustChangePassword() && newPwd.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "PASSWORD_CHANGE_REQUIRED"}});
        return false;
    }
    if (!username.isEmpty() && !utils::isValidUsername(username)) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "INVALID_USERNAME"}});
        return false;
    }
    if ((!newPwd.isEmpty() && !isTransportHash(newPwd)) || (!currentPwd.isEmpty() && !isTransportHash(currentPwd))) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "INVALID_PASSWORD"}});
        return false;
    }

    // Unbounded avatars are a denial of service any account can mount.
    // 256 KiB leaves ample room for the 256x256 PNG the client sends.
    static constexpr int kMaxAvatarBase64 = 256 * 1024;
    if (avatar.size() > kMaxAvatarBase64) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
            {{"error", "AVATAR_TOO_LARGE"}});
        return false;
    }

    // Never stored as uploaded. What every other client decodes is a PNG this
    // server produced under strict limits, not bytes a user chose.
    if (!avatar.isEmpty()) {
        QString normalized;
        if (!normalizeAvatarBase64(avatar, normalized)) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
                {{"error", "AVATAR_INVALID"}});
            return false;
        }
        avatar = normalized;
    }

    // The member card's fields. A bio and a custom status are text, bounded
    // and stripped of control characters; a banner is an image, normalised
    // like the avatar.
    UserDatabase::ProfileExtras extras;
    if (obj.contains("bio")) {
        QString bio = obj.value("bio").toString();
        // Control characters other than a line break.
        static const QRegularExpression control(QStringLiteral("[\\x00-\\x09\\x0B-\\x1F\\x7F]"));
        bio.remove(control);
        bio = stripFormatChars(bio).trimmed();
        if (bio.size() > User::kBioMaxLength) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "BIO_TOO_LONG"}});
            return false;
        }
        extras.bio = bio;
    }
    if (obj.contains("customStatus")) {
        // One line under a name: no control characters at all, line breaks included.
        QString status = obj.value("customStatus").toString();
        static const QRegularExpression anyControl(QStringLiteral("[\\x00-\\x1F\\x7F]"));
        status.replace(anyControl, QStringLiteral(" "));
        status = stripFormatChars(status).simplified();
        if (status.size() > User::kStatusMaxLength) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "STATUS_TOO_LONG"}});
            return false;
        }
        extras.customStatus = status;
    }
    extras.clearBanner = obj.value("clearBanner").toBool(false);
    const QString banner = obj.value("banner").toString();
    static constexpr int kMaxBannerBase64 = 768 * 1024;
    if (banner.size() > kMaxBannerBase64) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "BANNER_TOO_LARGE"}});
        return false;
    }
    if (!banner.isEmpty() && !extras.clearBanner) {
        if (!normalizeBannerBase64(banner, extras.banner)) {
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", "BANNER_INVALID"}});
            return false;
        }
    }

    // A password change is a password guess with a session attached. It
    // shares the login limiter's budget, under a key of the session's own:
    // a session somebody else got hold of cannot be turned into the password
    // by trying, and a stranger locking the name out at the door cannot stop
    // its holder changing the password from inside.
    const QString limiterKey = sessionLimiterKeyFor(client);
    if (!newPwd.isEmpty() && !ctx.services.loginLimiter.isAllowed(limiterKey)) {
        secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1,
            {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", ctx.services.loginLimiter.secondsUntilUnlocked(limiterKey)}});
        return false;
    }

    std::string argon2NewPwd = "";
    if (!newPwd.isEmpty()) {
        try {
            argon2NewPwd = hashPassword(newPwd.toStdString());
        } catch (const std::exception& e) {
            qWarning() << "Password hashing failed: " << e.what() << "\n";
            const bool busy = dynamic_cast<const synapsys::auth_detail::HashGateBusy*>(&e) != nullptr;
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 1, {{"error", busy ? "SERVER_BUSY" : "SERVER_ERROR"}});
            return false;
        }
    }

    const UserDatabase::UpdateResult result = ctx.userDatabase.updateUser(
       userId,
       currentPwd.toStdString(),
       username.isEmpty()  ? "" : username.toStdString(),
       newPwd.isEmpty()    ? "" : argon2NewPwd,
       avatar.isEmpty()    ? "" : avatar.toStdString(),
       false,
       extras
    );

    switch (result) {
        case UserDatabase::UpdateResult::Updated:
            client.user = ctx.userDatabase.getUser(userId);
            decorateWithRoles(ctx, client.user);
            // ServerState holds a separate copy per login, and that is what
            // the roster is built from, so it has to be updated too.
            syncUserToLiveClients(ctx, static_cast<uint64_t>(userId), client.user);
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 0,
                {{"status", "success"}, {"user", client.user.toJsonObject(User::AvatarField::Inline)}});
            // A new password ends every other session: whoever else holds one
            // holds it on the old one.
            if (!newPwd.isEmpty()) {
                ctx.services.loginLimiter.recordSuccess(limiterKey);
                disconnectUserSessions(ctx, static_cast<uint64_t>(userId), QStringLiteral("PASSWORD_CHANGED"), clientSocket);
            }
            return true;

        case UserDatabase::UpdateResult::NoChange:
            // Nothing to persist and nothing wrong - report the record we
            // already hold rather than an error the user cannot act on, and
            // skip the pointless re-read.
            secureLayer->sendSecure(clientSocket, MAGIC_UPDATE_RESPONSE, 0,
                {{"status", "success"},{"user", client.user.toJsonObject(User::AvatarField::Inline)}});
            break;

        case UserDatabase::UpdateResult::WrongPassword:
            ctx.services.loginLimiter.recordFailure(limiterKey);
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

void AuthHandler::handleAvatarRequest(const std::string& message, SocketType clientSocket, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_AVATAR_RESPONSE)) return;
    // Each answer can carry kMaxAvatarRequest pictures.
    if (!requestBudget(ctx.services.queryLimiter, QString::number(userIdOn(ctx, clientSocket)), clientSocket, secureLayer, MAGIC_AVATAR_RESPONSE)) return;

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

    QJsonObject avatars;
    if (!wanted.isEmpty()) {
        const QHash<QString, QString> found = ctx.userDatabase.getAvatarsByHash(wanted);
        for (auto it = found.constBegin(); it != found.constEnd(); ++it)
            avatars[it.key()] = it.value();
    }

    // Hashes with no row are simply left out. The client records what it asked
    // for and does not ask again, so an avatar that has since been replaced
    // costs one unanswered request rather than a loop.
    secureLayer->sendSecure(clientSocket, MAGIC_AVATAR_RESPONSE, 0, {{"avatars", avatars}});
}

bool AuthHandler::verifyCurrentPassword(const QString& currentPwd, SocketType clientSocket, Client& client,
                                        SecureLayer* secureLayer, quint32 responseMagic) {
    const QString limiterKey = sessionLimiterKeyFor(client);
    if (!ctx.services.loginLimiter.isAllowed(limiterKey)) {
        secureLayer->sendSecure(clientSocket, responseMagic, 1,
            {{"error", "TOO_MANY_ATTEMPTS"}, {"retryAfterSeconds", ctx.services.loginLimiter.secondsUntilUnlocked(limiterKey)}});
        return false;
    }

    // Read fresh: the login snapshot predates a password changed on this session.
    const User current = ctx.userDatabase.getUser(static_cast<uint64_t>(client.user.userId()));
    if (!isTransportHash(currentPwd) || current.hashedPassword().isEmpty()
        || !validateUser(currentPwd.toStdString(), current.hashedPassword().toStdString())) {
        ctx.services.loginLimiter.recordFailure(limiterKey);
        secureLayer->sendSecure(clientSocket, responseMagic, 1, {{"error", "WRONG_PASSWORD"}});
        return false;
    }
    ctx.services.loginLimiter.recordSuccess(limiterKey);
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
    if (!verifyCurrentPassword(obj.value("current").toString(), clientSocket, client, secureLayer, MAGIC_ACCOUNT_DELETE_RESPONSE)) return;

    AccountDeletion options;
    options.removeMessages = obj.value("removeMessages").toBool(false);
    options.removeMetadata = obj.value("removeMetadata").toBool(false);

    // Read fresh, for the name the invite file may still hold from before ids.
    const User account = ctx.userDatabase.getUser(userId);
    if (account.userId() == 0 || !deleteAccount(ctx, account, options, clientSocket)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ACCOUNT_DELETE_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_ACCOUNT_DELETE_RESPONSE, 0, {{"status", "success"}});
    // That an account went, by and to whom only if they let their traces stay.
    const uint64_t named = options.removeMetadata ? 0 : userId;
    recordAudit(ctx, named, synapsys::model::audit::MemberSelfDelete, synapsys::model::AuditTarget::User, named);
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
    const QString currentPwd = doc.isObject() ? doc.object().value("current").toString() : QString();
    if (!verifyCurrentPassword(currentPwd, clientSocket, client, secureLayer, MAGIC_BACKUP_REGENERATE_RESPONSE)) return;

    QStringList plainCodes;
    QStringList hashedCodes;
    if (!generateBackupCodes(plainCodes, hashedCodes)) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1,
                                {{"error", "SERVER_ERROR"}});
        return;
    }

    if (!ctx.userDatabase.replaceBackupCodes(client.user.userId(), hashedCodes)) {
        secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 1,
                                {{"error", "SERVER_ERROR"}});
        return;
    }

    QJsonArray codesArray;
    for (const QString& c : plainCodes)
        codesArray.append(c);

    QJsonObject payload;
    payload["status"]      = "success";
    payload["backupCodes"] = codesArray;
    secureLayer->sendSecure(clientSocket, MAGIC_BACKUP_REGENERATE_RESPONSE, 0, payload);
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
    if (!recoveryKeyShape.match(recoveryKey).hasMatch() || !recoverySaltShape.match(recoverySalt).hasMatch()) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "MISSING_FIELDS"}});
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    if (!verifyCurrentPassword(currentPwd, clientSocket, client, secureLayer, MAGIC_RECOVERY_PROVISION_RESPONSE)) return;

    QStringList plainCodes;
    QStringList hashedCodes;
    if (!generateBackupCodes(plainCodes, hashedCodes)
        || !ctx.userDatabase.storeRecoveryKey(userId, recoveryKey, recoverySalt)
        || !ctx.userDatabase.replaceBackupCodes(client.user.userId(), hashedCodes)) {
        secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 1, {{"error", "SERVER_ERROR"}});
        return;
    }

    QJsonArray codesArray;
    for (const QString& c : plainCodes)
        codesArray.append(c);

    QJsonObject payload;
    payload["status"]      = "success";
    payload["backupCodes"] = codesArray;
    secureLayer->sendSecure(clientSocket, MAGIC_RECOVERY_PROVISION_RESPONSE, 0, payload);
}

bool AuthHandler::generateBackupCodes(QStringList& plainOut, QStringList& hashedOut) {
    // 8 codes of 10 base32 characters - 50 bits each. The alphabet omits the
    // characters that are easy to confuse when read off paper.
    static const char* base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    QStringList plain;
    QStringList hashed;

    for (int i = 0; i < 8; i++) {
        QString code;
        unsigned char buf[10];
        randombytes_buf(buf, sizeof(buf));
        for (int j = 0; j < 10; j++)
            code += base32Chars[buf[j] % 32];
        // Format as XXXXX-XXXXX for readability
        code.insert(5, '-');
        plain << code;

        char hash[crypto_pwhash_STRBYTES];
        std::string codeStd = code.toStdString();
        if (crypto_pwhash_str(
                hash,
                codeStd.c_str(), codeStd.size(),
                crypto_pwhash_OPSLIMIT_INTERACTIVE,
                crypto_pwhash_MEMLIMIT_INTERACTIVE
            ) != 0) {
            return false;
        }
        hashed << QString::fromStdString(std::string(hash));
    }

    plainOut  = plain;
    hashedOut = hashed;
    return true;
}


} // namespace synapsys::controller
