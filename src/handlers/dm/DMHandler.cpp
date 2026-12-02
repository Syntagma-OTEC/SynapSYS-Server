#include "src/handlers/dm/DMHandler.h"
#include "src/plexus/hubs/PlexusHubs.h"

#include "src/handlers/devices/DeviceHandler.h"
#include "src/rules/DeviceRules.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/devices/DeviceLinkHandler.h"
#include "src/handlers/devices/SyncHandler.h"
#include "src/model/AuditEntry.h"
#include "src/network/OutboundQueue.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/integrity/KeyLog.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/rules/plexus/PlexusDmRules.h"

#include <algorithm>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <sodium.h>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPair>
#include <QScopeGuard>
#include <QVector>

#include <unordered_set>

namespace synapsys::controller {

using model::DeviceState;

/**
 * @brief One device's delivery of its mailbox, a page at a time.
 *
 * Nothing is deleted when it is read: the device acknowledges what it has
 * handled, and only that goes. The next page is read once the last one has
 * gone out, so one page at most is held, and the connection's own pace
 * sets how fast. A page is not waited on for its acknowledgement: a request
 * the client keeps unanswered must not hold back the messages after it.
 * What is never acknowledged comes again at the next login.
 */
struct MailboxDrain {
    enum class Table { Controls, Messages };

    uint64_t userId = 0;
    QString deviceId;
    Table table = Table::Controls;

    QVector<UserDatabase::DmControlMessage> control;
    QVector<UserDatabase::MailboxedDmMessage> messages;
    qsizetype nextControl = 0;
    qsizetype nextMessage = 0;

    quint64 controlsRead = 0;   ///< Highest control row read so far.
    quint64 messagesRead = 0;   ///< Highest message row read so far.
    quint64 controlsSent = 0;   ///< Highest control row sent so far.
    quint64 messagesSent = 0;   ///< Highest message row sent so far.

    /**
     * @brief The highest row of a table an acknowledgement may delete now.
     *
     * A frame sent live carries a row too, and may be acknowledged before
     * the rows under it have been sent: what this delivery has not sent
     * yet is not deleted. Nothing is held back once it is past the table.
     */
    quint64 deletableUpTo(Table which) const {
        if (finished) return std::numeric_limits<quint64>::max();
        if (which == Table::Controls) {
            if (table == Table::Messages) return std::numeric_limits<quint64>::max();
            return controlsSent;
        }
        return table == Table::Messages ? messagesSent : 0;
    }

    /** @brief Highest row of the page being delivered; 0 when none is. */
    quint64 pageTop = 0;
    bool finished = false;

    /** @brief Reads and sends the next page; called once a page has gone out in full. */
    std::function<void()> pageSent;

    /** @brief {server, alias} of a link, for a row that came over one or a copy of what went to one. */
    std::function<std::optional<std::pair<QString, QString>>(quint64 linkId)> label;
};

namespace {
    /** @brief Most rows in a page of the mailbox. */
    constexpr int kMailboxPageRows = 64;

    /** @brief Most bytes in a page of the mailbox, past its first row. */
    constexpr qint64 kMailboxPageBytes = 4 * 1024 * 1024;

    /** @brief Tells the client which row a frame came from, so it can acknowledge it. */
    QJsonObject withMailboxRow(QJsonObject payload, quint64 id, const char* table) {
        payload["mailboxId"] = QString::number(id);
        payload["mailbox"] = QString::fromLatin1(table);
        return payload;
    }

    /** @brief A decimal id above zero, as a string of digits and nothing else. */
    std::optional<quint64> ackedIdIn(const QJsonValue& value) {
        if (!value.isString()) return std::nullopt;

        const QString text = value.toString();
        if (text.isEmpty() || text.size() > 19) return std::nullopt;
        for (const QChar c : text)
            if (c < QLatin1Char('0') || c > QLatin1Char('9')) return std::nullopt;

        const quint64 id = text.toULongLong();
        if (id == 0) return std::nullopt;
        return id;
    }

    /** @brief The control kinds a mailbox holds, and the magic each goes out as; 0 for one this server no longer queues. */
    quint32 controlMagic(const QString& kind) {
        if (kind == QLatin1String("REQUEST")) return MAGIC_DM_REQUEST;
        if (kind == QLatin1String("ACCEPT"))  return MAGIC_DM_REQUEST_ACCEPT;
        if (kind == QLatin1String("REJECT"))  return MAGIC_DM_REQUEST_REJECT;
        if (kind == QLatin1String("END"))     return MAGIC_DM_SESSION_END;
        if (kind == QLatin1String("EDIT"))    return MAGIC_DM_MESSAGE_EDIT_RECEIVE;
        if (kind == QLatin1String("COPY"))    return MAGIC_DM_MESSAGE_SENT_COPY;
        if (kind == QLatin1String("STATUS"))  return MAGIC_PLEXUS_DM_STATUS;   // what became of a send to a linked server
        return 0;
    }

    /**
     * @brief A held or live message as its device receives it.
     *
     * The same whether it goes out live or from the mailbox: a received
     * message as MAGIC_DM_MESSAGE_RECEIVE, a copy of the sender's own as
     * MAGIC_DM_MESSAGE_SENT_COPY, each with this device's key.
     *
     * A row that came over a Plexus link, or a copy of what went to one,
     * carries that server and its alias (rules/plexus/PlexusDmRules.h);
     * empty when that link is gone.
     *
     * @param m The message.
     * @param toDeviceId The device it is for.
     * @param magic Set to the magic it goes out as.
     * @param label {server, alias} of a link; needed only for such a row.
     */
    QJsonObject messageFrame(const UserDatabase::MailboxedDmMessage& m, const QString& toDeviceId, quint32* magic,
                             const std::function<std::optional<std::pair<QString, QString>>(quint64)>& label = {}) {
        devices::KeyEntry key;
        key.deviceId = toDeviceId;
        key.own = m.copyTo != 0;
        key.ratchetKey = m.ratchetKey;
        key.prevChain = m.previousChainLength;
        key.msgNum = m.messageNumber;
        key.nonce = m.keyNonce;
        key.ciphertext = m.keyCiphertext;

        // Over a link: the remote form, or nothing for a link gone.
        const quint64 link = m.fromLinkId != 0 ? m.fromLinkId : m.copyToLinkId;
        if (link != 0) {
            const auto shown = label ? label(link) : std::nullopt;
            if (!shown) return {};
            const QJsonObject body{ {"ciphertext", m.ciphertext}, {"nonce", m.nonce} };
            if (m.fromLinkId != 0) {
                *magic = MAGIC_DM_MESSAGE_RECEIVE;
                return services::plexusdm::remoteReceiveFrame(shown->first, shown->second, m.fromRemoteUser, m.fromDeviceId,
                                                              m.timestampMs, body, key.toJson(), m.sendId);
            }
            *magic = MAGIC_DM_MESSAGE_SENT_COPY;
            return services::plexusdm::remoteCopyFrame(shown->first, shown->second, m.copyTo, m.fromDeviceId, m.timestampMs, body,
                                                       key.toJson(), m.sendId);
        }

        QJsonObject frame{
            {"fromDeviceId", m.fromDeviceId},
            {"timestamp", QString::number(m.timestampMs)},
            {"body", QJsonObject{ {"ciphertext", m.ciphertext}, {"nonce", m.nonce} }},
            {"key", key.toJson()},
        };
        if (m.copyTo != 0) {
            frame["toUserId"] = QString::number(m.copyTo);
            *magic = MAGIC_DM_MESSAGE_SENT_COPY;
        } else {
            frame["fromUserId"] = QString::number(m.fromUserId);
            *magic = MAGIC_DM_MESSAGE_RECEIVE;
        }
        return frame;
    }

    /**
     * @brief Sends what is left of the page, or hands the rest over while the peer is behind.
     *
     * Once the connection is ahead of its peer, the rest goes from its own
     * worker after the peer has caught up, before anything else it asks for,
     * and the worker serves others meanwhile. The layer lives as long as the
     * connection, which is as long as the rest can run.
     */
    void sendHeld(const std::shared_ptr<MailboxDrain>& held, SocketType clientSocket, SecureLayer* secureLayer) {
        const auto later = [&] {
            return network::OutboundQueue::finishLaterIfAhead([held, clientSocket, secureLayer] {
                sendHeld(held, clientSocket, secureLayer);
            });
        };

        while (held->nextControl < held->control.size()) {
            if (later()) return;

            const auto& m = held->control[held->nextControl++];
            const quint32 magic = controlMagic(m.kind);
            if (magic == 0) continue;   // a kind this server no longer queues; its row goes with the rest at an acknowledgement
            secureLayer->sendSecure(clientSocket, magic, 0, withMailboxRow(m.payload, m.id, "controls"));
            held->controlsSent = m.id;
        }

        while (held->nextMessage < held->messages.size()) {
            if (later()) return;

            const auto& m = held->messages[held->nextMessage++];
            quint32 magic = 0;
            const QJsonObject frame = messageFrame(m, held->deviceId, &magic, held->label);
            if (!frame.isEmpty()) secureLayer->sendSecure(clientSocket, magic, 0, withMailboxRow(frame, m.id, "messages"));
            held->messagesSent = m.id;
        }

        if (held->pageSent) held->pageSent();
    }

    /**
     * @brief Spends one write from the account's budget, quietly.
     *
     * For the uploads nothing answers: each is a database write, and one
     * past the budget is dropped as a malformed one would be.
     */
    bool quietWriteBudget(ServerContext& ctx, const Client& client, const QString& prefix = QString()) {
        const QString key = prefix + QString::number(client.user.userId());
        if (!ctx.services.chatLimiter.isAllowed(key)) return false;
        ctx.services.chatLimiter.recordFailure(key);
        return true;
    }

    /**
     * @brief Sends a frame to every session one account has open.
     *
     * Looked up under the lock, sent outside it: a send can block on a slow
     * peer, and holding state.mutex across it wedges the accept thread. Each
     * whole channel is kept, so a connection ending mid-send cannot have its
     * descriptor reissued underneath the send.
     *
     * @return Whether at least one session took it.
     */
    bool deliverToSessions(ServerContext& ctx, uint64_t userId, quint32 magic, const QJsonObject& payload) {
        return deliverToAccounts(ctx, QSet<uint64_t>{ userId }, magic, payload) > 0;
    }

    /** @brief Most one-time prekeys one upload may carry. */
    constexpr int kMaxOpksPerUpload = 100;

    /** @brief Most one-time prekeys held for one device; anything past it is dropped. */
    constexpr int kMaxOpksPerDevice = 300;

    /**
     * @brief The largest first message a request to someone here carries on, in bytes of its compact JSON (a
     *        friend request, a few hundred bytes); well inside what the control mailbox holds.
     */
    constexpr int kMaxLocalFirstBytes = 16 * 1024;

    using devices::isBase64Of;

    /** @brief Whether a string is lowercase or uppercase hex of exactly @p bytes bytes. */
    bool isHexOf(const QString& s, int bytes) {
        if (s.size() != 2 * bytes) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'))) return false;
        return true;
    }

    /** @brief A key id as clients send them: decimal, non-zero, and no wider than the column. */
    bool isKeyId(const QString& s) {
        bool ok = false;
        return !s.isEmpty() && s.size() <= 20 && s.toLongLong(&ok) > 0 && ok;
    }

    /** @brief A decimal account id of at most twenty digits, or 0. */
    uint64_t accountIn(const QJsonValue& v) {
        const QString s = v.toString().trimmed();
        bool ok = false;
        const uint64_t id = s.size() <= 20 ? s.toULongLong(&ok) : 0;
        return ok ? id : 0;
    }

    /**
     * @brief Whether this account may send another session control message now.
     *
     * A request, an answer or an ending each reaches, or is held for, one
     * other device, and there is no reason to send many a minute. Counted
     * under the prekey limiter, whose budget is of the same order; the
     * silent requests that set up sessions between devices under a key of
     * their own, as each conversation takes one per device.
     */
    bool dmControlBudget(ServerContext& ctx, const Client& client, const char* prefix = "") {
        const QString key = QLatin1String(prefix) + QString::number(client.user.userId());
        if (!ctx.services.prekeyLimiter.isAllowed(key)) return false;
        ctx.services.prekeyLimiter.recordFailure(key);
        return true;
    }

    /**
     * @brief Whether this account may send another direct message now.
     *
     * The chat limiter's budget, under a key of its own, so direct messages
     * and channel messages each get the operator's rate rather than sharing it.
     *
     * @return 0 when allowed, otherwise seconds to wait.
     */
    int dmMessageWait(ServerContext& ctx, const Client& client) {
        const QString key = QStringLiteral("dm:") + QString::number(client.user.userId());
        if (!ctx.services.chatLimiter.isAllowed(key)) return std::max(1, ctx.services.chatLimiter.secondsUntilUnlocked(key));
        ctx.services.chatLimiter.recordFailure(key);
        return 0;
    }

    /**
     * @brief Why two people may not exchange direct messages, if one blocked the other.
     *
     * Asked on every path that starts, answers or carries a conversation, both
     * ways, whether or not the two share a channel.
     *
     * @return BLOCKED_BY_YOU if @p from blocked @p to, BLOCKED if @p to blocked
     *         @p from, empty when neither did.
     */
    QString blockRefusal(ServerContext& ctx, uint64_t from, uint64_t to) {
        switch (ctx.services.blocks.between(from, to)) {
            case services::BlockList::Between::First:  return QStringLiteral("BLOCKED_BY_YOU");
            case services::BlockList::Between::Second: return QStringLiteral("BLOCKED");
            case services::BlockList::Between::None:   break;
        }
        return {};
    }

    /** @brief Whether @p userId's device list holds @p deviceId: a frame goes to no other device. */
    bool isListedDevice(ServerContext& ctx, uint64_t userId, const QString& deviceId) {
        return ctx.userDatabase.deviceList(userId).devices.contains(deviceId);
    }
}

DMHandler::DMHandler(ServerContext& context)
    : ctx(context) {}

DMHandler::~DMHandler() = default;

void DMHandler::handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;
    if (!quietWriteBudget(ctx, client, QStringLiteral("dmkey:"))) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (!doc.isObject()) return;
    const QJsonObject obj = doc.object();

    const QString dhPubKeyHex   = obj["publicKey"].toString().trimmed().toLower();
    const QString signPubKeyB64 = obj["signPublicKey"].toString().trimmed();
    if (!isHexOf(dhPubKeyHex, crypto_scalarmult_BYTES) || !isBase64Of(signPubKeyB64, crypto_sign_PUBLICKEYBYTES)
        || (obj.contains("reset") && !obj["reset"].isBool())) {
        qWarning() << "Ignoring a malformed DM identity from" << client.user.userId();
        return;
    }

    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const bool reset = obj["reset"].toBool(false);
    const auto current = ctx.userDatabase.getDmIdentityKeys(userId);
    const bool same = current.found && current.dhPublicKey.toLower() == dhPubKeyHex && current.signPublicKey == signPubKeyB64;

    if (!reset) {
        // Keys are given once: only starting over replaces them, and the same
        // keys again are no change. Asked again in the write's transaction,
        // so two first devices uploading at once cannot both set theirs.
        if (same) return;

        // Tried twice: the write can lose a deadlock to other writes of the row or of the key log, and the
        // device's first list follows right behind it. A second failure is said, so the device does not wait on keys never kept.
        UserDatabase::KeyWrite written = ctx.userDatabase.setFirstDmIdentityKeys(userId, dhPubKeyHex, signPubKeyB64);
        if (written == UserDatabase::KeyWrite::Failed)
            written = ctx.userDatabase.setFirstDmIdentityKeys(userId, dhPubKeyHex, signPubKeyB64);
        switch (written) {
            case UserDatabase::KeyWrite::Stored:
            case UserDatabase::KeyWrite::Same:
                break;
            case UserDatabase::KeyWrite::Exists:
                secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "KEYS_EXIST"}});
                break;
            case UserDatabase::KeyWrite::Failed:
                qWarning() << "Could not store the DM identity of" << userId;
                secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "SERVER_ERROR"}});
                break;
        }
        return;
    }

    // Start over: new keys, and nothing left of any device, its sync log included. The caller is the first device of the account now.
    // The files the old log kept are its no more, let go of in the same turn of the account's pins.
    bool cleared = false;
    {
        const auto pinLock = lockSyncPins(userId);
        QStringList syncPins;
        cleared = ctx.userDatabase.resetDevices(userId, dhPubKeyHex, signPubKeyB64, &syncPins);
        if (cleared) releaseSyncPins(ctx, userId, syncPins);
    }
    if (!cleared) {
        secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 1,
                                {{"error", "SERVER_ERROR"}, {"deviceNonce", QString::fromLatin1(client.deviceNonce.toBase64())}});
        return;
    }

    // Every other connection and every other way back in without the password ends with the old devices.
    disconnectUserSessions(ctx, userId, QStringLiteral("DEVICE_REMOVED"), clientSocket);
    endAccountLink(userId, nullptr, QStringLiteral("RESET"));
    endAccountSyncPeers(userId, QStringLiteral("RESET"));

    bindDevice(ctx, client, client.deviceId, DeviceState::First);
    ctx.userDatabase.bindResumeChainDevice(client.resumeChain, userId, client.deviceId);
    drain_.reset();

    // The nonce is the one the last hello answer handed out, not spent yet: told again, as every hello answer does.
    secureLayer->sendSecure(clientSocket, MAGIC_DEVICE_HELLO_RESPONSE, 0,
                            {{"status", "success"}, {"state", "first"}, {"maxDevices", maxDevices()},
                             {"deviceNonce", QString::fromLatin1(client.deviceNonce.toBase64())}});

    announceDeviceList(ctx, userId, 0);
    recordAudit(ctx, userId, model::audit::DeviceReset, model::AuditTarget::User, userId);

    // Its hub cards name the old signing key: new ones go out.
    if (ctx.plexusHubs) ctx.plexusHubs->cardChanged(userId);
}

bool DMHandler::signedPrekeyIsValid(uint64_t userId, const QString& deviceId, qint64 keyId, const QString& publicKey,
                                    const QString& signature) const {
    const auto identity = ctx.userDatabase.getDmIdentityKeys(userId);
    if (!identity.found) return false;

    const QByteArray signPublicKey = QByteArray::fromBase64(identity.signPublicKey.toLatin1());
    const QByteArray sig = QByteArray::fromBase64(signature.toLatin1());
    if (signPublicKey.size() != crypto_sign_PUBLICKEYBYTES || sig.size() != crypto_sign_BYTES) return false;

    const QByteArray signedBytes = synapsys::network::signedPrekeyMessage(
        ctx.services.identity.publicKeyBytes(), QByteArray::number(static_cast<qulonglong>(userId)), deviceId.toLatin1(),
        keyId, QByteArray::fromBase64(publicKey.toLatin1()));
    return crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(sig.constData()),
                                       reinterpret_cast<const unsigned char*>(signedBytes.constData()),
                                       static_cast<unsigned long long>(signedBytes.size()),
                                       reinterpret_cast<const unsigned char*>(signPublicKey.constData())) == 0;
}

void DMHandler::handlePrekeyUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;
    if (!quietWriteBudget(ctx, client)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    // Under the device this connection named: each device has its own.
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());
    const QString deviceId = client.deviceId;

    if (obj.contains("spk") && obj["spk"].isObject()) {
        QJsonObject spkObj = obj["spk"].toObject();
        const QString keyIdStr = spkObj["keyId"].toString();
        QString pubKey     = spkObj["publicKey"].toString();
        QString sig        = spkObj["signature"].toString();
        qint64 createdAtMs = spkObj["createdAtMs"].toString().toLongLong();
        if (!isKeyId(keyIdStr) || !isBase64Of(pubKey, crypto_scalarmult_BYTES) || !isBase64Of(sig, crypto_sign_BYTES)) {
            qWarning() << "Ignoring a malformed signed prekey from" << userId;
        } else if (!signedPrekeyIsValid(userId, deviceId, keyIdStr.toLongLong(), pubKey, sig)) {
            // Every peer would refuse it anyway; not handing it out keeps a
            // stale or broken client from leaving a key nobody can use.
            qWarning() << "Ignoring a signed prekey from" << userId << "that its identity key did not sign for its device";
        } else {
            ctx.userDatabase.upsertSignedPrekey(userId, deviceId, keyIdStr.toLongLong(), pubKey, sig, createdAtMs);
        }
    }

    // The whole set the device holds, sent in place of what was on file:
    // a key it no longer has would be handed out, and the request made with
    // it could never be answered.
    if (obj["replace"].toBool() && obj["opks"].isArray())
        ctx.userDatabase.deleteOneTimePrekeys(userId, deviceId);

    if (obj.contains("opks") && obj["opks"].isArray()) {
        QVector<QPair<qint64, QString>> keys;
        for (const QJsonValue& v : obj["opks"].toArray()) {
            if (!v.isObject() || keys.size() >= kMaxOpksPerUpload) break;
            QJsonObject o = v.toObject();
            const QString keyIdStr = o["keyId"].toString();
            QString pubKey = o["publicKey"].toString();
            if (isKeyId(keyIdStr) && isBase64Of(pubKey, crypto_scalarmult_BYTES))
                keys.push_back({keyIdStr.toLongLong(), pubKey});
        }

        // Bounded per device: the table is not a place to park data.
        const int room = kMaxOpksPerDevice - ctx.userDatabase.countOneTimePrekeys(userId, deviceId);
        if (room < keys.size()) keys.resize(std::max(0, room));
        if (!keys.isEmpty())
            ctx.userDatabase.insertOneTimePrekeys(userId, deviceId, keys);
    }
}

void DMHandler::handleDmIdentityRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DM_IDENTITY_RESPONSE)) return;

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

    const QByteArray dhPublicKey = QByteArray::fromHex(identity.dhPublicKey.toLatin1());
    const QByteArray signPublicKey = QByteArray::fromBase64(identity.signPublicKey.toLatin1());
    const QByteArray payload = synapsys::network::dmIdentityTranscript(userIdStr.toUtf8(), dhPublicKey, signPublicKey, timestampMs);
    QByteArray signature = ctx.services.identity.sign(payload);

    QJsonObject out;
    out["status"]          = "success";
    out["userId"]          = userIdStr;
    out["dhPublicKey"]     = identity.dhPublicKey;               // hex
    out["signPublicKey"]   = identity.signPublicKey;              // base64
    out["timestamp"]       = QString::number(timestampMs);
    out["serverSignature"] = QString::fromLatin1(signature.toBase64());

    // Where these keys are in the key log, under a head that covers them: without it the asker refuses them.
    if (ctx.keyLog) {
        const QJsonObject log = ctx.keyLog->identityProof(targetUserId, dhPublicKey, signPublicKey);
        if (!log.isEmpty()) out["log"] = log;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_DM_IDENTITY_RESPONSE, 0, out);
}

void DMHandler::handlePrekeyBundleRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_PREKEY_BUNDLE_RESPONSE)) return;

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

    const uint64_t targetUserId = accountIn(doc.object()["userId"]);
    if (targetUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }
    const QString userIdStr = QString::number(targetUserId);
    const bool own = targetUserId == static_cast<uint64_t>(client.user.userId());

    // A bundle starts a conversation, and spends one of the target's keys.
    if (!own) {
        if (const QString refusal = blockRefusal(ctx, client.user.userId(), targetUserId); !refusal.isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", refusal}, {"userId", userIdStr}});
            return;
        }
    }

    // The devices the signed list holds; one's own without the asking device,
    // which sets up sessions with its siblings.
    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(targetUserId);
    if (!list.found) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "NO_PREKEY_BUNDLE"}, {"userId", userIdStr}});
        return;
    }
    QStringList wanted = list.devices;
    if (own) wanted.removeAll(client.deviceId);

    // Bounded for the target as well: each answer spends one of each device's
    // one-time keys, and a pool anyone could drain would be no pool. Past
    // that, the bundle comes without them rather than not at all: refused,
    // one member asking over and over would keep everyone else from
    // reaching the target.
    const QString targetKey = QStringLiteral("target:") + userIdStr;
    const bool spendsOpk = ctx.services.prekeyLimiter.isAllowed(targetKey);
    if (spendsOpk) ctx.services.prekeyLimiter.recordFailure(targetKey);

    const UserDatabase::DmBundles bundles = ctx.userDatabase.fetchDmBundles(targetUserId, wanted, spendsOpk);
    if (!bundles.found) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "NO_PREKEY_BUNDLE"}, {"userId", userIdStr}});
        return;
    }

    // In device order, as the transcript frames them; a listed device with no
    // signed prekey yet has no part, and is not reachable until it has one.
    QList<network::DmDeviceBundle> framed;
    QJsonArray parts;
    for (const UserDatabase::DmDevicePrekeys& d : bundles.devices) {
        network::DmDeviceBundle b;
        b.deviceId = d.deviceId.toLatin1();
        b.spkPublicKey = QByteArray::fromBase64(d.spkPublicKey.toLatin1());
        b.spkSignature = QByteArray::fromBase64(d.spkSignature.toLatin1());
        b.spkKeyId = d.spkKeyId;
        if (d.hasOpk) {
            b.opkPublicKey = QByteArray::fromBase64(d.opkPublicKey.toLatin1());
            b.opkKeyId = d.opkKeyId;
        }
        framed.append(b);

        QJsonObject part{
            {"deviceId", d.deviceId},
            {"spk", QJsonObject{ {"keyId", QString::number(d.spkKeyId)}, {"publicKey", d.spkPublicKey}, {"signature", d.spkSignature} }},
        };
        if (d.hasOpk) part["opk"] = QJsonObject{ {"keyId", QString::number(d.opkKeyId)}, {"publicKey", d.opkPublicKey} };
        parts.append(part);
    }

    const qint64 timestampMs = QDateTime::currentMSecsSinceEpoch();
    const QByteArray dhPublicKey = QByteArray::fromHex(bundles.dhPublicKey.toLatin1());
    const QByteArray signPublicKey = QByteArray::fromBase64(bundles.signPublicKey.toLatin1());
    const QByteArray listSignature = QByteArray::fromBase64(list.signature.toLatin1());
    const QByteArray transcript = synapsys::network::dmBundleTranscript(
        userIdStr.toUtf8(), dhPublicKey, signPublicKey, list.version, listSignature, framed, timestampMs);

    // Where the keys and the list are in the key log, both under one head: without them the asker refuses the bundle.
    QJsonObject listJson{ {"version", static_cast<qint64>(list.version)},
                          {"devices", QJsonArray::fromStringList(list.devices)},
                          {"signature", list.signature} };
    QJsonObject identityLog;
    if (ctx.keyLog) {
        const auto [keysLog, listLog] =
            ctx.keyLog->bundleProofs(targetUserId, dhPublicKey, signPublicKey, list.version, list.devices, listSignature);
        identityLog = keysLog;
        if (!listLog.isEmpty()) listJson["log"] = listLog;
    }

    QJsonObject out;
    out["status"]          = "success";
    out["userId"]          = userIdStr;
    out["dhPublicKey"]     = bundles.dhPublicKey;
    out["signPublicKey"]   = bundles.signPublicKey;
    out["list"]            = listJson;
    out["bundles"]         = parts;
    out["timestamp"]       = QString::number(timestampMs);
    out["serverSignature"] = QString::fromLatin1(ctx.services.identity.sign(transcript).toBase64());
    if (!identityLog.isEmpty()) out["log"] = identityLog;

    secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 0, out);
}

void DMHandler::handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    relayMessage(message, clientSocket, client, secureLayer, false);
}

void DMHandler::handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    relayMessage(message, clientSocket, client, secureLayer, true);
}

void DMHandler::relayMessage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer, bool edit) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DM_MESSAGE_SEND_RESPONSE)) return;

    const QJsonObject obj = QJsonDocument::fromJson(QByteArray::fromStdString(message)).object();
    const uint64_t toUserId = accountIn(obj["toUserId"]);
    const QString toUserIdStr = QString::number(toUserId);
    const QString messageId = obj["messageId"].toString().trimmed();

    // Every refusal names the conversation, and an edit's the message it was for.
    bool refused = false;
    const auto refuse = [&](const QString& error, QJsonObject extra = {}) {
        refused = true;
        extra["error"] = error;
        extra["toUserId"] = toUserIdStr;
        if (edit) extra["messageId"] = messageId;
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1, extra);
    };

    // Every send is answered, taken or not, in the order sent: the sender
    // matches the answers to its sends and resends only what was refused.
    // Never a success while an exception unwinds: the caller answers that one.
    const int exceptionsAtEntry = std::uncaught_exceptions();
    const auto answer = qScopeGuard([&] {
        if (refused || std::uncaught_exceptions() > exceptionsAtEntry) return;
        QJsonObject taken{ {"status", "success"}, {"toUserId", toUserIdStr} };
        if (edit) taken["messageId"] = messageId;
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 0, taken);
    });

    if (toUserId == 0 || (edit && (messageId.isEmpty() || messageId.size() > 32))) {
        refuse(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    // Opaque, but of a shape: each device hands these to its own crypto.
    devices::Envelope envelope;
    if (const QString error = devices::parseEnvelope(obj, maxDevices(), &envelope); !error.isEmpty()) {
        refuse(error);
        return;
    }
    // A number, as the sender's clock says; carried, never trusted.
    const QJsonValue sentAt = obj["timestamp"];
    const qint64 timestampMs = sentAt.isDouble() ? sentAt.toInteger() : sentAt.toString().toLongLong();

    if (const int wait = dmMessageWait(ctx, client)) {
        refuse(QStringLiteral("RATE_LIMITED"), {{"retryAfterSeconds", wait}});
        return;
    }

    const uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    const QString fromDeviceId = client.deviceId;

    if (const QString refusal = blockRefusal(ctx, fromUserId, toUserId); !refusal.isEmpty()) {
        refuse(refusal);
        return;
    }

    // To oneself: a control for the account's other devices only (a request
    // answered, a device's name, new account keys), keyed to them alone. Never an edit.
    const bool toSelf = toUserId == fromUserId;
    if (toSelf && edit) {
        refuse(QStringLiteral("INVALID_FORMAT"));
        return;
    }

    // Only between two people who agreed to talk. Without this any account
    // could push ciphertext, and fill the mailbox, of anyone on the server.
    if (!toSelf && !ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) {
        refuse(QStringLiteral("NO_DM_SESSION"));
        return;
    }

    // Exactly the devices that can read it, at the lists it was made for: a
    // device added or removed meanwhile would otherwise get nothing, or a key
    // it should not have. The sender fetches the lists again and resends.
    const UserDatabase::DeviceList ours = ctx.userDatabase.deviceList(fromUserId, true);
    const UserDatabase::DeviceList theirs = toSelf ? UserDatabase::DeviceList{} : ctx.userDatabase.deviceList(toUserId, true);
    QStringList ourOthers = ours.reachable;
    ourOthers.removeAll(fromDeviceId);
    const quint32 theirVersion = toSelf ? (ours.found ? ours.version : 0) : (theirs.found ? theirs.version : 0);

    // The caller's device as the list has it now, not as it had it at hello: a device removed since sends nothing.
    if (!ours.found || !ours.devices.contains(fromDeviceId)) {
        refuse(QStringLiteral("DEVICE_NOT_LINKED"));
        return;
    }

    if (!devices::keysMatch(envelope, theirs.reachable, theirVersion, ourOthers, ours.version)) {
        refuse(QStringLiteral("DEVICES_CHANGED"), {{"listVersion", static_cast<qint64>(theirVersion)},
                                                   {"ownListVersion", static_cast<qint64>(ours.version)}});
        return;
    }
    if (toSelf ? ourOthers.isEmpty() : theirs.reachable.isEmpty()) {
        refuse(QStringLiteral("NO_DEVICES"));
        return;
    }

    const QJsonObject body = envelope.bodyJson();

    // An edit goes as a control to each device, held like the message it changes.
    if (edit) {
        for (const devices::KeyEntry& key : envelope.keys) {
            if (key.own) {
                const QJsonObject copy{ {"toUserId", toUserIdStr}, {"fromDeviceId", fromDeviceId},
                                        {"timestamp", QString::number(timestampMs)}, {"body", body}, {"key", key.toJson()},
                                        {"edit", messageId} };
                relayOrQueueDmControl(fromUserId, key.deviceId, fromUserId, fromDeviceId, QStringLiteral("COPY"),
                                      MAGIC_DM_MESSAGE_SENT_COPY, copy, true);
            } else {
                const QJsonObject changed{ {"fromUserId", QString::number(fromUserId)}, {"fromDeviceId", fromDeviceId},
                                           {"messageId", messageId}, {"timestamp", QString::number(timestampMs)},
                                           {"body", body}, {"key", key.toJson()} };
                relayOrQueueDmControl(toUserId, key.deviceId, fromUserId, fromDeviceId, QStringLiteral("EDIT"),
                                      MAGIC_DM_MESSAGE_EDIT_RECEIVE, changed);
            }
        }
        return;
    }

    UserDatabase::MailboxedDmMessage held;
    held.fromUserId = fromUserId;
    held.fromDeviceId = fromDeviceId;
    held.ciphertext = envelope.bodyCiphertext;
    held.nonce = envelope.bodyNonce;
    held.timestampMs = timestampMs;

    const auto fill = [&held](const devices::KeyEntry& key, uint64_t copyTo) {
        held.ratchetKey = key.ratchetKey;
        held.previousChainLength = key.prevChain;
        held.messageNumber = key.msgNum;
        held.keyNonce = key.nonce;
        held.keyCiphertext = key.ciphertext;
        held.copyTo = copyTo;
    };

    // One's own control: held for each of the other devices, as their copies of what one sends are,
    // and within the same share of each one's mailbox.
    if (toSelf) {
        for (const devices::KeyEntry& key : envelope.keys) {
            fill(key, fromUserId);
            quint32 magic = 0;
            QJsonObject frame = messageFrame(held, key.deviceId, &magic);
            quint64 rowId = 0;
            if (ctx.userDatabase.queueDmMessageMailbox(fromUserId, key.deviceId, held, kMaxDmMailboxPerUser,
                                                       kMaxDmMailboxPerSender, &rowId)
                == UserDatabase::MailboxResult::Queued)
                frame = withMailboxRow(frame, rowId, "messages");
            deliverToDevice(ctx, fromUserId, key.deviceId, magic, frame);
        }
        return;
    }

    // Each of the recipient's devices. For a recipient who keeps a mailbox it
    // is held first, and goes out with its row: a frame written into a
    // connection that is already dying is then not lost. Bounded per device,
    // and per sender within that.
    const bool mailboxOn = ctx.userDatabase.getDmMailboxPreference(toUserId);
    bool reached = false, full = false, failed = false;
    for (const devices::KeyEntry& key : envelope.keys) {
        if (key.own) continue;
        fill(key, 0);

        quint32 magic = 0;
        QJsonObject frame = messageFrame(held, key.deviceId, &magic);
        if (mailboxOn) {
            quint64 rowId = 0;
            switch (ctx.userDatabase.queueDmMessageMailbox(toUserId, key.deviceId, held, kMaxDmMailboxPerUser,
                                                           kMaxDmMailboxPerSender, &rowId)) {
                case UserDatabase::MailboxResult::Queued:
                    frame = withMailboxRow(frame, rowId, "messages");
                    reached = true;
                    break;
                case UserDatabase::MailboxResult::Full:   full = true;   break;
                case UserDatabase::MailboxResult::Failed: failed = true; break;
            }
        }
        if (deliverToDevice(ctx, toUserId, key.deviceId, magic, frame)) reached = true;
    }

    // Told, not assumed: a message that reached no device would otherwise
    // vanish with the sender none the wiser. Its own copies do not go then.
    if (!reached) {
        if (!mailboxOn) refuse(QStringLiteral("RECIPIENT_OFFLINE_NO_MAILBOX"));
        else refuse(full && !failed ? QStringLiteral("MAILBOX_FULL") : QStringLiteral("SERVER_ERROR"));
        return;
    }

    // The sender's other devices keep the conversation too: held whatever the
    // mailbox switch says, as the account's own, within the share any one
    // sender has of a device's mailbox, so one's own copies cannot fill it.
    for (const devices::KeyEntry& key : envelope.keys) {
        if (!key.own) continue;
        fill(key, toUserId);

        quint32 magic = 0;
        QJsonObject frame = messageFrame(held, key.deviceId, &magic);
        quint64 rowId = 0;
        if (ctx.userDatabase.queueDmMessageMailbox(fromUserId, key.deviceId, held, kMaxDmMailboxPerUser,
                                                   kMaxDmMailboxPerSender, &rowId)
            == UserDatabase::MailboxResult::Queued)
            frame = withMailboxRow(frame, rowId, "messages");
        deliverToDevice(ctx, fromUserId, key.deviceId, magic, frame);
    }
}

void DMHandler::handleDmMailboxPrefUpdate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;
    if (!quietWriteBudget(ctx, client)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    bool enabled = doc.object()["enabled"].toBool(true);
    ctx.userDatabase.setDmMailboxPreference(static_cast<uint64_t>(client.user.userId()), enabled);
    client.user.setDmMailboxEnabled(enabled);   // keep the in-memory Client copy in sync too
}

void DMHandler::sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());

    // This device's own count: each device keeps its own pool.
    const int opkCount = ctx.userDatabase.countOneTimePrekeys(userId, client.deviceId);
    secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_COUNT, 0, {{"count", opkCount}});

    drain_ = std::make_shared<MailboxDrain>();
    drain_->userId = userId;
    drain_->deviceId = client.deviceId;
    drain_->pageSent = [this, clientSocket, secureLayer] { sendNextMailboxPage(clientSocket, secureLayer); };
    if (ctx.plexusDm) drain_->label = [dm = ctx.plexusDm](quint64 linkId) { return dm->label(linkId); };
    sendNextMailboxPage(clientSocket, secureLayer);
}

void DMHandler::sendNextMailboxPage(SocketType clientSocket, SecureLayer* secureLayer) {
    if (!drain_ || drain_->finished) return;
    MailboxDrain& d = *drain_;

    // The page before has to have gone out in full first.
    if (d.pageTop != 0 && (d.nextControl < d.control.size() || d.nextMessage < d.messages.size())) return;

    d.pageTop = 0;
    d.control.clear();
    d.messages.clear();
    d.nextControl = 0;
    d.nextMessage = 0;

    // Controls first, as the conversations they belong to come before the
    // messages in them. A page of only kinds this server no longer queues is
    // skipped over, as there is nothing in it to wait for.
    while (d.table == MailboxDrain::Table::Controls && d.pageTop == 0) {
        d.control = ctx.userDatabase.dmControlPage(d.userId, d.deviceId, d.controlsRead, kMailboxPageRows, kMailboxPageBytes);
        if (d.control.isEmpty()) {
            d.table = MailboxDrain::Table::Messages;
            break;
        }

        d.controlsRead = d.control.constLast().id;
        d.control.erase(std::remove_if(d.control.begin(), d.control.end(), [](const UserDatabase::DmControlMessage& m) {
            return controlMagic(m.kind) == 0;
        }), d.control.end());
        if (!d.control.isEmpty()) d.pageTop = d.control.constLast().id;
    }

    if (d.table == MailboxDrain::Table::Messages && d.pageTop == 0) {
        d.messages = ctx.userDatabase.dmMessagePage(d.userId, d.deviceId, d.messagesRead, kMailboxPageRows, kMailboxPageBytes);
        if (d.messages.isEmpty()) {
            d.finished = true;
            return;
        }

        d.messagesRead = d.messages.constLast().id;
        d.pageTop = d.messagesRead;
    }

    sendHeld(drain_, clientSocket, secureLayer);
}

void DMHandler::handleDmMailboxAck(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    // Quietly, like the other fire-and-forget uploads: nothing answers an
    // acknowledgement, and one that is refused comes again with the next.
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    const QString key = QString::number(client.user.userId());
    if (!ctx.services.queryLimiter.isAllowed(key)) return;
    ctx.services.queryLimiter.recordFailure(key);

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (!doc.isObject()) return;
    const QJsonObject obj = doc.object();

    // Either key may be missing; one that is there has to be a good id, or
    // the whole frame is dropped.
    std::optional<quint64> messages, controls;
    if (obj.contains("messages") && !(messages = ackedIdIn(obj.value("messages")))) return;
    if (obj.contains("controls") && !(controls = ackedIdIn(obj.value("controls")))) return;
    if (!messages && !controls) return;

    // An id only goes up: a lower one is a late copy of what was acknowledged.
    // And no higher than what this connection's own delivery has sent, as a
    // live frame's id can be acknowledged before the rows under it were sent.
    const quint64 messagesCap = drain_ ? drain_->deletableUpTo(MailboxDrain::Table::Messages) : 0;
    const quint64 controlsCap = drain_ ? drain_->deletableUpTo(MailboxDrain::Table::Controls) : 0;
    const quint64 messagesUpTo = messages ? std::min(*messages, messagesCap) : 0;
    const quint64 controlsUpTo = controls ? std::min(*controls, controlsCap) : 0;
    if (messagesUpTo <= ackedMessages_ && controlsUpTo <= ackedControls_) return;

    // Only this device's rows: another device of the account still has its own to fetch.
    if (!ctx.userDatabase.acknowledgeDmMailbox(static_cast<uint64_t>(client.user.userId()), client.deviceId,
                                               messagesUpTo > ackedMessages_ ? messagesUpTo : 0,
                                               controlsUpTo > ackedControls_ ? controlsUpTo : 0))
        return;   // not counted, so the next one deletes them

    ackedMessages_ = std::max(ackedMessages_, messagesUpTo);
    ackedControls_ = std::max(ackedControls_, controlsUpTo);
}

void DMHandler::relayOrQueueDmControl(uint64_t toUserId, const QString& toDeviceId, uint64_t fromUserId,
                                      const QString& fromDeviceId, const QString& kind, quint32 liveMagic,
                                      const QJsonObject& relayPayload, bool alwaysHold)
{
    // For a recipient who keeps a mailbox it is held first and goes out with
    // its row, as a message does: a frame written into a dying connection is
    // not lost, the device acknowledges the row when it has handled it.
    const bool mailboxOn = alwaysHold || ctx.userDatabase.getDmMailboxPreference(toUserId);
    quint64 rowId = 0;
    if (mailboxOn) rowId = ctx.userDatabase.queueDmControl(toUserId, toDeviceId, fromUserId, fromDeviceId, kind, relayPayload);

    // Same as the message path: the one connection that device has open.
    const bool delivered = deliverToDevice(ctx, toUserId, toDeviceId, liveMagic,
                                           rowId != 0 ? withMailboxRow(relayPayload, rowId, "controls") : relayPayload);
    if (delivered || mailboxOn) {
        if (mailboxOn && rowId == 0) qWarning() << "Could not hold a DM" << kind << "for" << toUserId << "from" << fromUserId;
        return;
    }

    // An edit is a message: held only for someone who has the mailbox on,
    // like the message it changes. Nothing waits for one who has it off.
    if (kind == QLatin1String("EDIT")) return;

    if (ctx.userDatabase.queueDmControl(toUserId, toDeviceId, fromUserId, fromDeviceId, kind, relayPayload) == 0) {
        qWarning() << "Could not hold a DM" << kind << "for" << toUserId << "from" << fromUserId;
    }
}

void DMHandler::handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    const uint64_t toUserId = accountIn(obj["toUserId"]);
    const QString toDeviceId = obj["toDeviceId"].toString();
    if (toUserId == 0 || !devices::isDeviceId(toDeviceId)) return;
    if (!isBase64Of(obj["ephemeralPublicKey"].toString(), crypto_scalarmult_BYTES)) return;
    if (!isKeyId(obj["spkKeyId"].toString())) return;
    if (obj.contains("opkKeyId") && !isKeyId(obj["opkKeyId"].toString())) return;
    if (obj.contains("device") && !obj["device"].isBool()) return;
    if (obj.contains("replaces") && !obj["replaces"].isBool()) return;

    // A device session is silent: one more device of a conversation already
    // agreed to, or one of the account's own. Otherwise it asks a person.
    const bool deviceSession = obj["device"].toBool(false);
    const uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    const QString fromDeviceId = client.deviceId;
    const bool own = fromUserId == toUserId;
    if (own && (!deviceSession || toDeviceId == fromDeviceId)) return;

    // A person's request may carry its first message (a friend request to someone here, sealed like any
    // message and read by nobody here). Read as a linked server's first message is; only the recipient device's key
    // goes on with it, as their server hands a device its own. One that does not read drops the whole frame.
    QJsonObject first;
    if (obj.contains("first")) {
        if (deviceSession || own) return;
        const std::optional<services::plexusdm::First> f = services::plexusdm::First::parse(obj["first"], true);
        const services::plexusdm::Key* key = f ? f->envelope.peerKeyFor(toDeviceId) : nullptr;
        if (!key) return;
        first = QJsonObject{ {"sendId", QString::fromLatin1(f->sendId.toBase64())},
                             {"timestamp", QString::number(f->timestampMs)},
                             {"body", f->envelope.bodyJson()}, {"key", key->toJson()} };
        if (QJsonDocument(first).toJson(QJsonDocument::Compact).size() > kMaxLocalFirstBytes) return;
    }

    if (!dmControlBudget(ctx, client, deviceSession ? "devsession:" : "")) return;

    // Someone who is there to answer: not a banned account, not an id nobody has.
    if (!own && !ctx.userDatabase.userExists(toUserId)) return;

    if (!own) {
        if (const QString refusal = blockRefusal(ctx, fromUserId, toUserId); !refusal.isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", refusal}, {"toUserId", QString::number(toUserId)}});
            return;
        }
    }

    // To a device the recipient's list holds: one removed or never listed gets nothing.
    if (!isListedDevice(ctx, toUserId, toDeviceId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1,
            {{"error", "DEVICES_CHANGED"}, {"toUserId", QString::number(toUserId)}, {"toDeviceId", toDeviceId}});
        return;
    }

    if (deviceSession) {
        if (!own && !ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) return;
    } else {
        // A timed-out member starts no new conversations; ones already accepted
        // go on, end to end, between the two of them.
        if (!timeoutRefusal(ctx, fromUserId).isEmpty()) {
            secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "TIMED_OUT"}});
            return;
        }

        if (!ctx.userDatabase.upsertDmSessionRequest(fromUserId, toUserId)) {
            qWarning() << "Could not record a DM request from" << fromUserId << "to" << toUserId;
            return;
        }
    }

    QJsonObject relayPayload;
    if (!first.isEmpty()) relayPayload["first"] = first;
    relayPayload["fromUserId"]          = QString::number(fromUserId);
    relayPayload["fromDeviceId"]        = fromDeviceId;
    relayPayload["toDeviceId"]          = toDeviceId;
    relayPayload["device"]              = deviceSession;
    relayPayload["ephemeralPublicKey"]  = obj["ephemeralPublicKey"].toString();
    relayPayload["spkKeyId"]            = obj["spkKeyId"].toString();
    if (obj.contains("opkKeyId")) relayPayload["opkKeyId"] = obj["opkKeyId"].toString();
    relayPayload["ephemeral"]           = obj["ephemeral"].toBool(false);
    // The requester held a session with that device when it built this one: a
    // replacement, never a crossing of two first setups.
    relayPayload["replaces"]            = deviceSession && obj["replaces"].toBool(false);

    relayOrQueueDmControl(toUserId, toDeviceId, fromUserId, fromDeviceId, QStringLiteral("REQUEST"), MAGIC_DM_REQUEST,
                          relayPayload, own);
}

void DMHandler::handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    const uint64_t toUserId = accountIn(obj["toUserId"]);
    const QString toDeviceId = obj["toDeviceId"].toString();
    if (toUserId == 0 || !devices::isDeviceId(toDeviceId)) return;

    const uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (fromUserId == toUserId) return;
    if (!dmControlBudget(ctx, client)) return;

    // A request sent before the block is left waiting; rejecting it still works.
    if (const QString refusal = blockRefusal(ctx, fromUserId, toUserId); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", refusal}, {"toUserId", QString::number(toUserId)}});
        return;
    }

    // Answered to the device that asked, which must still be one of the requester's.
    if (!isListedDevice(ctx, toUserId, toDeviceId)) return;

    // Only the person the request was sent to can accept it, and only once:
    // their other devices learn of it from this one, not from here.
    if (!ctx.userDatabase.acceptDmSession(fromUserId, toUserId)) {
        // Accepted already (another device of the same person was first): silent, as before. No request left at all
        // (canceled, or the requester gone; protocol 62): said, so the device drops it quietly. Nothing else is told.
        if (ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) {
            qWarning() << "Ignoring a DM accept from" << fromUserId << "for" << toUserId << "accepted already";
            return;
        }
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", "NO_REQUEST"}, {"toUserId", QString::number(toUserId)}});
        return;
    }

    QJsonObject relayPayload;
    relayPayload["fromUserId"]   = QString::number(fromUserId);
    relayPayload["fromDeviceId"] = client.deviceId;

    relayOrQueueDmControl(toUserId, toDeviceId, fromUserId, client.deviceId, QStringLiteral("ACCEPT"), MAGIC_DM_REQUEST_ACCEPT,
                          relayPayload);
}

void DMHandler::handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    const uint64_t toUserId = accountIn(obj["toUserId"]);
    const QString toDeviceId = obj["toDeviceId"].toString();
    if (toUserId == 0 || !devices::isDeviceId(toDeviceId)) return;

    const uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    const bool own = fromUserId == toUserId;
    if (own && toDeviceId == client.deviceId) return;
    if (!dmControlBudget(ctx, client)) return;
    if (!isListedDevice(ctx, toUserId, toDeviceId)) return;

    // Not declined but unanswerable: made with a key this device no longer
    // holds. A device session's request is answered so in an accepted
    // conversation, or between one's own devices, and changes nothing here.
    const bool unanswerable = obj["reason"].toString() == QLatin1String("KEYS");
    const bool deviceLevel = unanswerable && (own || ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId));
    if (!deviceLevel && (own || !ctx.userDatabase.rejectDmSession(fromUserId, toUserId))) return;

    QJsonObject relayPayload;
    relayPayload["fromUserId"]   = QString::number(fromUserId);
    relayPayload["fromDeviceId"] = client.deviceId;

    // Only that word is passed on, so the requester can ask again.
    if (unanswerable) relayPayload["reason"] = QStringLiteral("KEYS");

    relayOrQueueDmControl(toUserId, toDeviceId, fromUserId, client.deviceId, QStringLiteral("REJECT"), MAGIC_DM_REQUEST_REJECT,
                          relayPayload, own);
}

void DMHandler::handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    const uint64_t toUserId = accountIn(obj["toUserId"]);
    if (toUserId == 0) return;

    const uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (fromUserId == toUserId) return;
    if (!dmControlBudget(ctx, client)) return;

    // Nothing to end means nothing to tell the other side: otherwise anyone
    // could fill anyone's mailbox with endings of conversations never had.
    if (!ctx.userDatabase.endDmSession(fromUserId, toUserId)) return;

    // The conversation ends on every device of both: each of the recipient's,
    // and each of the sender's but this one, which is told whose conversation it was.
    const QString fromDeviceId = client.deviceId;
    const QJsonObject toThem{ {"fromUserId", QString::number(fromUserId)}, {"fromDeviceId", fromDeviceId} };
    for (const QString& device : ctx.userDatabase.deviceList(toUserId).devices)
        relayOrQueueDmControl(toUserId, device, fromUserId, fromDeviceId, QStringLiteral("END"), MAGIC_DM_SESSION_END, toThem);

    const QJsonObject toUs{ {"fromUserId", QString::number(fromUserId)}, {"fromDeviceId", fromDeviceId},
                            {"toUserId", QString::number(toUserId)} };
    for (const QString& device : ctx.userDatabase.deviceList(fromUserId).devices)
        if (device != fromDeviceId)
            relayOrQueueDmControl(fromUserId, device, fromUserId, fromDeviceId, QStringLiteral("END"), MAGIC_DM_SESSION_END, toUs, true);
}

void DMHandler::handleBlockSet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_BLOCK_SET_RESPONSE)) return;

    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    const QJsonObject obj = doc.object();
    if (!doc.isObject() || !obj["blocked"].isBool()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 1, {{"error", "INVALID_JSON"}});
        return;
    }

    const QString userIdStr = obj["userId"].toString().trimmed();
    bool ok = false;
    const uint64_t who = userIdStr.size() <= 20 ? userIdStr.toULongLong(&ok) : 0;
    if (!ok || who == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }

    const QString whoStr = QString::number(who);
    const uint64_t by = static_cast<uint64_t>(client.user.userId());

    // Each change reaches every device of the account; a loop of them would
    // be a way to make all of them redraw everything over and over.
    const QString key = QStringLiteral("block:") + QString::number(by);
    if (!ctx.services.chatLimiter.isAllowed(key)) {
        secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 1,
            {{"error", "RATE_LIMITED"}, {"retryAfter", std::max(1, ctx.services.chatLimiter.secondsUntilUnlocked(key))},
             {"userId", whoStr}});
        return;
    }
    ctx.services.chatLimiter.recordFailure(key);

    const bool blocked = obj["blocked"].toBool();
    qint64 atMs = 0;
    QString error;
    if (!blocked) {
        error = ctx.services.blocks.unblock(by, who);
    } else if (who != by && !ctx.userDatabase.userExists(who)) {
        // Only someone who is there: not an id nobody has, which would only fill the list.
        error = QStringLiteral("INVALID_USER_ID");
    } else if (ctx.plexusDm && ctx.services.blocks.between(by, who) != services::BlockList::Between::First
               && static_cast<int>(ctx.services.blocks.blockedBy(by).size()) + ctx.plexusDm->memberBlockCount(by) >= services::BlockSet::kMaxPerUser) {
        // One cap for blocks of people here and on linked servers together.
        error = QStringLiteral("BLOCK_LIMIT");
    } else {
        error = ctx.services.blocks.block(by, who, atMs);
    }

    if (!error.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 1, {{"error", error}, {"userId", whoStr}});
        return;
    }

    secureLayer->sendSecure(clientSocket, MAGIC_BLOCK_SET_RESPONSE, 0, {{"status", "success"}, {"userId", whoStr}});

    // Every device of the account hides them, or shows them again, at once.
    deliverToSessions(ctx, by, MAGIC_BLOCKS_CHANGED,
                      {{"userId", whoStr}, {"blocked", blocked}, {"at", QString::number(atMs)}});
}

} // namespace synapsys::controller
