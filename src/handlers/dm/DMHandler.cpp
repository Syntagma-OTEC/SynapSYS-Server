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
#include "src/security/integrity/KeyAnswers.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/rules/plexus/PlexusDmRules.h"
#include "src/rules/BoundedJson.h"

#include <algorithm>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <sodium.h>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPair>
#include <QScopeGuard>
#include <QVector>

#include <unordered_set>

namespace synapsys::controller {

using model::DeviceState;

/**
 * @brief One device's delivery of its mailbox, a page at a time; only what the device acknowledges is deleted.
 * One page at most is held, read once the last has gone out; acknowledgements are not waited on, so an unanswered
 * request cannot hold back later messages. What is never acknowledged comes again at the next login.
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
     * A live frame's row may be acknowledged before the rows under it were sent; those unsent are not deleted.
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

    /** @brief The magic a mailbox control kind goes out as; 0 for a kind no longer queued. */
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
     * @brief A message as its device receives it, live or held, with this device's key; @p magic: set to RECEIVE or SENT_COPY.
     * A row over a link, or a copy of one sent over it, carries that server and alias (@p label); empty once the link is gone.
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
     * The rest then goes from the connection's own worker once the peer catches up, before anything else it asks for.
     * The layer lives as long as the connection, so as long as the rest can run.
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
            if (magic == 0) continue;   // a kind no longer queued; its row goes at the next acknowledgement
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

    /** @brief Spends one write from the account's budget for uploads nothing answers; one past it is dropped like a malformed one. */
    bool quietWriteBudget(ServerContext& ctx, const Client& client, const QString& prefix = QString()) {
        const QString key = prefix + QString::number(client.user.userId());
        if (!ctx.services.limiters[app::Limit::Chat].take(key)) return false;
        return true;
    }

    /**
     * @brief Sends a frame to every session one account has open. @return Whether at least one took it.
     * Looked up under the lock, sent outside it: a send can block, and holding state.mutex wedges the accept thread.
     * Each channel is kept whole, so an ending connection cannot have its descriptor reissued mid-send.
     */
    bool deliverToSessions(ServerContext& ctx, uint64_t userId, quint32 magic, const QJsonObject& payload) {
        return deliverToAccounts(ctx, QSet<uint64_t>{ userId }, magic, payload) > 0;
    }

    /** @brief Most one-time prekeys one upload may carry. */
    constexpr int kMaxOpksPerUpload = 100;

    /** @brief Most one-time prekeys held for one device; anything past it is dropped. */
    constexpr int kMaxOpksPerDevice = 300;

    /** @brief Compact JSON bytes of a request's first message (a friend request is a few hundred); well inside the control mailbox. */
    constexpr int kMaxLocalFirstBytes = 16 * 1024;

    using devices::isBase64Of;

    using synapsys::json::isHexOf;

    /** @brief A key id as clients send them: decimal, non-zero, and no wider than the column. */
    bool isKeyId(const QString& s) {
        bool ok = false;
        return !s.isEmpty() && s.size() <= 20 && s.toLongLong(&ok) > 0 && ok;
    }

    using synapsys::json::idFrom;

    /** @brief The account and device a DM control is for; false for a malformed body, which is dropped unanswered. */
    bool controlTarget(const ClientRequest& r, uint64_t& toUserId, QString& toDeviceId) {
        if (!r.wellFormed) return false;
        toUserId = idFrom(r.body["toUserId"]);
        toDeviceId = r.body["toDeviceId"].toString();
        return toUserId != 0 && devices::isDeviceId(toDeviceId);
    }

    /**
     * @brief Whether this account may send another session control message now.
     * Each reaches or is held for one device, and few a minute are needed: the prekey limiter's budget, with silent
     * device session requests under their own key, as each conversation takes one per device.
     */
    bool dmControlBudget(ServerContext& ctx, const Client& client, const char* prefix = "") {
        const QString key = QLatin1String(prefix) + QString::number(client.user.userId());
        if (!ctx.services.limiters[app::Limit::Prekey].take(key)) return false;
        return true;
    }

    /** @brief Seconds to wait before another direct message, 0 when allowed; the chat budget under its own key, not shared with channels. */
    int dmMessageWait(ServerContext& ctx, const Client& client) {
        const QString key = QStringLiteral("dm:") + QString::number(client.user.userId());
        if (!ctx.services.limiters[app::Limit::Chat].take(key)) return std::max(1, ctx.services.limiters[app::Limit::Chat].secondsUntilUnlocked(key));
        return 0;
    }

    /** @brief Whether @p userId's device list holds @p deviceId: a frame goes to no other device. */
    bool isListedDevice(ServerContext& ctx, uint64_t userId, const QString& deviceId) {
        return ctx.userDatabase.deviceList(userId).devices.contains(deviceId);
    }
}

DMHandler::~DMHandler() = default;

void DMHandler::handleDmIdentityUpload(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!quietWriteBudget(ctx, r.client, QStringLiteral("dmkey:"))) return;
    if (!r.wellFormed) return;

    const QString dhPubKeyHex   = r.body["publicKey"].toString().trimmed().toLower();
    const QString signPubKeyB64 = r.body["signPublicKey"].toString().trimmed();
    if (!isHexOf(dhPubKeyHex, crypto_scalarmult_BYTES) || !isBase64Of(signPubKeyB64, crypto_sign_PUBLICKEYBYTES)
        || (r.body.contains("reset") && !r.body["reset"].isBool())) {
        qWarning() << "Ignoring a malformed DM identity from" << r.userId;
        return;
    }

    const uint64_t userId = r.userId;
    const bool reset = r.body["reset"].toBool(false);
    const auto current = ctx.userDatabase.getDmIdentityKeys(userId);
    const bool same = current.found && current.dhPublicKey.toLower() == dhPubKeyHex && current.signPublicKey == signPubKeyB64;

    if (!reset) {
        // Keys are set once; only starting over replaces them. Checked again in the write's transaction, so two
        // first devices uploading at once cannot both set theirs.
        if (same) return;

        // Tried twice: the write can lose a deadlock, and the first list follows right behind. A second failure
        // is reported, so the device does not wait on keys never kept.
        UserDatabase::KeyWrite written = ctx.userDatabase.setFirstDmIdentityKeys(userId, dhPubKeyHex, signPubKeyB64);
        if (written == UserDatabase::KeyWrite::Failed)
            written = ctx.userDatabase.setFirstDmIdentityKeys(userId, dhPubKeyHex, signPubKeyB64);
        switch (written) {
            case UserDatabase::KeyWrite::Stored:
            case UserDatabase::KeyWrite::Same:
                break;
            case UserDatabase::KeyWrite::Exists:
                r.layer->sendSecure(r.socket, MAGIC_ERROR, 1, {{"error", text(ErrorCode::KeysExist)}});
                break;
            case UserDatabase::KeyWrite::Failed:
                qWarning() << "Could not store the DM identity of" << userId;
                r.layer->sendSecure(r.socket, MAGIC_ERROR, 1, {{"error", text(ErrorCode::ServerError)}});
                break;
        }
        return;
    }

    // Start over: new keys, every device wiped with its sync log, and the caller is the first device. Files the old
    // log kept are let go of in the same turn of the account's pins.
    bool cleared = false;
    {
        const auto pinLock = lockSyncPins(userId);
        QStringList syncPins;
        cleared = ctx.userDatabase.resetDevices(userId, dhPubKeyHex, signPubKeyB64, &syncPins);
        if (cleared) releaseSyncPins(ctx, userId, syncPins);
    }
    if (!cleared) {
        r.layer->sendSecure(r.socket, MAGIC_DEVICE_HELLO_RESPONSE, 1,
                            {{"error", text(ErrorCode::ServerError)}, {"deviceNonce", QString::fromLatin1(r.client.deviceNonce.toBase64())}});
        return;
    }

    // Every other connection and every way back in without the password ends with the old devices.
    disconnectUserSessions(ctx, userId, QStringLiteral("DEVICE_REMOVED"), r.socket);
    endAccountLink(userId, nullptr, QStringLiteral("RESET"));
    endAccountSyncPeers(userId, QStringLiteral("RESET"));

    bindDevice(ctx, r.client, r.client.deviceId, DeviceState::First);
    ctx.userDatabase.bindResumeChainDevice(r.client.resumeChain, userId, r.client.deviceId);
    drain_.reset();

    // The last hello's unspent nonce, sent again as every hello answer does.
    r.layer->sendSecure(r.socket, MAGIC_DEVICE_HELLO_RESPONSE, 0,
                        {{"status", "success"}, {"state", "first"}, {"maxDevices", maxDevices()},
                         {"deviceNonce", QString::fromLatin1(r.client.deviceNonce.toBase64())}});

    announceDeviceList(ctx, userId, 0);
    recordAudit(ctx, userId, model::AuditAction::DeviceReset, model::AuditTarget::User, userId);

    // Hub cards named the old signing key: new ones go out.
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

void DMHandler::handlePrekeyUpload(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!quietWriteBudget(ctx, r.client)) return;
    if (!r.wellFormed) return;

    // Each device has its own prekeys.
    const uint64_t userId = r.userId;
    const QString deviceId = r.client.deviceId;

    if (r.body.contains("spk") && r.body["spk"].isObject()) {
        QJsonObject spkObj = r.body["spk"].toObject();
        const QString keyIdStr = spkObj["keyId"].toString();
        QString pubKey     = spkObj["publicKey"].toString();
        QString sig        = spkObj["signature"].toString();
        qint64 createdAtMs = spkObj["createdAtMs"].toString().toLongLong();
        if (!isKeyId(keyIdStr) || !isBase64Of(pubKey, crypto_scalarmult_BYTES) || !isBase64Of(sig, crypto_sign_BYTES)) {
            qWarning() << "Ignoring a malformed signed prekey from" << userId;
        } else if (!signedPrekeyIsValid(userId, deviceId, keyIdStr.toLongLong(), pubKey, sig)) {
            // Every peer would refuse it; dropping it keeps a broken client from leaving an unusable key.
            qWarning() << "Ignoring a signed prekey from" << userId << "that its identity key did not sign for its device";
        } else {
            ctx.userDatabase.upsertSignedPrekey(userId, deviceId, keyIdStr.toLongLong(), pubKey, sig, createdAtMs);
        }
    }

    // The device's whole set replaces the file: a key it no longer has would be handed out and never answered.
    if (r.body["replace"].toBool() && r.body["opks"].isArray())
        ctx.userDatabase.deleteOneTimePrekeys(userId, deviceId);

    if (r.body.contains("opks") && r.body["opks"].isArray()) {
        QVector<QPair<qint64, QString>> keys;
        for (const QJsonValue& v : r.body["opks"].toArray()) {
            if (!v.isObject() || keys.size() >= kMaxOpksPerUpload) break;
            QJsonObject o = v.toObject();
            const QString keyIdStr = o["keyId"].toString();
            QString pubKey = o["publicKey"].toString();
            if (isKeyId(keyIdStr) && isBase64Of(pubKey, crypto_scalarmult_BYTES))
                keys.push_back({keyIdStr.toLongLong(), pubKey});
        }

        // The table is not a place to park data.
        const int room = kMaxOpksPerDevice - ctx.userDatabase.countOneTimePrekeys(userId, deviceId);
        if (room < keys.size()) keys.resize(std::max(0, room));
        if (!keys.isEmpty())
            ctx.userDatabase.insertOneTimePrekeys(userId, deviceId, keys);
    }
}

void DMHandler::handleDmIdentityRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;

    QString requesterKey = QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Prekey].isAllowed(requesterKey)) {
        int wait = ctx.services.limiters[app::Limit::Prekey].secondsUntilUnlocked(requesterKey);
        return r.fail(ErrorCode::RateLimited, {{"retryAfter", wait}});
    }
    ctx.services.limiters[app::Limit::Prekey].recordFailure(requesterKey);   // every request counts

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const uint64_t targetUserId = idFrom(r.body["userId"]);
    if (targetUserId == 0) return r.fail(ErrorCode::InvalidUserId);
    const QString userIdStr = QString::number(targetUserId);

    auto identity = ctx.userDatabase.getDmIdentityKeys(targetUserId);
    if (!identity.found) return r.fail(ErrorCode::NoDmIdentity);

    r.ok(services::KeyAnswers{ ctx.services.identity, ctx.keyLog }.identityKeys(targetUserId, userIdStr, identity));
}

void DMHandler::handlePrekeyBundleRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;

    QString requesterKey = QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Prekey].take(requesterKey)) {
        int wait = ctx.services.limiters[app::Limit::Prekey].secondsUntilUnlocked(requesterKey);
        return r.fail(ErrorCode::RateLimited, {{"retryAfter", wait}});
    }

    if (!r.wellFormed) return r.fail(ErrorCode::InvalidJson);

    const uint64_t targetUserId = idFrom(r.body["userId"]);
    if (targetUserId == 0) return r.fail(ErrorCode::InvalidUserId);
    const QString userIdStr = QString::number(targetUserId);
    r.echo("userId", userIdStr);
    const bool own = targetUserId == r.userId;

    if (!own) {
        if (const auto refusal = blockRefusal(ctx, r.userId, targetUserId)) return r.fail(*refusal);
    }

    // The signed list's devices; one's own without the asking device, which sets up sessions with its siblings.
    const UserDatabase::DeviceList list = ctx.userDatabase.deviceList(targetUserId);
    if (!list.found) return r.fail(ErrorCode::NoPrekeyBundle);
    QStringList wanted = list.devices;
    if (own) wanted.removeAll(r.client.deviceId);

    // Bounded per target too, since each answer spends one-time keys; past it the bundle comes without them,
    // not refused, so one member asking over and over cannot keep everyone else from reaching the target.
    const QString targetKey = QStringLiteral("target:") + userIdStr;
    const bool spendsOpk = ctx.services.limiters[app::Limit::Prekey].isAllowed(targetKey);
    if (spendsOpk) ctx.services.limiters[app::Limit::Prekey].recordFailure(targetKey);

    const UserDatabase::DmBundles bundles = ctx.userDatabase.fetchDmBundles(targetUserId, wanted, spendsOpk);
    if (!bundles.found) return r.fail(ErrorCode::NoPrekeyBundle);

    r.ok(services::KeyAnswers{ ctx.services.identity, ctx.keyLog }.bundle(targetUserId, list, bundles));
}

void DMHandler::handleDmMessageSend(ClientRequest& r) {
    relayMessage(r, false);
}

void DMHandler::handleDmMessageEdit(ClientRequest& r) {
    relayMessage(r, true);
}

void DMHandler::relayMessage(ClientRequest& r, bool edit) {
    if (!r.loggedIn()) return;

    const QJsonObject& obj = r.body;
    const uint64_t toUserId = idFrom(obj["toUserId"]);
    const QString toUserIdStr = QString::number(toUserId);
    const QString messageId = obj["messageId"].toString().trimmed();

    // Refusals name the conversation, and an edit's the message.
    r.echo("toUserId", toUserIdStr);
    if (edit) r.echo("messageId", messageId);
    bool refused = false;
    const auto refuse = [&](const auto& code, QJsonObject extra = {}) {
        refused = true;
        r.fail(code, std::move(extra));
    };

    // Every send is answered in order, taken or not: the sender matches answers and resends only what was refused.
    // Never a success while an exception unwinds: the caller answers that one.
    const int exceptionsAtEntry = std::uncaught_exceptions();
    const auto answer = qScopeGuard([&] {
        if (refused || std::uncaught_exceptions() > exceptionsAtEntry) return;
        QJsonObject taken{ {"status", "success"}, {"toUserId", toUserIdStr} };
        if (edit) taken["messageId"] = messageId;
        r.ok(taken);
    });

    if (toUserId == 0 || (edit && (messageId.isEmpty() || messageId.size() > 32))) {
        refuse(ErrorCode::InvalidFormat);
        return;
    }

    // Opaque but shaped: each device hands these to its own crypto.
    devices::Envelope envelope;
    if (const QString error = devices::parseEnvelope(obj, maxDevices(), &envelope); !error.isEmpty()) {
        refuse(error);
        return;
    }
    // The sender's clock: carried, never trusted.
    const QJsonValue sentAt = obj["timestamp"];
    const qint64 timestampMs = sentAt.isDouble() ? sentAt.toInteger() : sentAt.toString().toLongLong();

    if (const int wait = dmMessageWait(ctx, r.client)) {
        refuse(ErrorCode::RateLimited, {{"retryAfterSeconds", wait}});
        return;
    }

    const uint64_t fromUserId = r.userId;
    const QString fromDeviceId = r.client.deviceId;

    if (const auto refusal = blockRefusal(ctx, fromUserId, toUserId)) {
        refuse(*refusal);
        return;
    }

    // To oneself: a control for the account's other devices only, keyed to them alone. Never an edit.
    const bool toSelf = toUserId == fromUserId;
    if (toSelf && edit) {
        refuse(ErrorCode::InvalidFormat);
        return;
    }

    // Only between people who agreed to talk, or anyone could push ciphertext into anyone's mailbox.
    if (!toSelf && !ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) {
        refuse(ErrorCode::NoDmSession);
        return;
    }

    // Exactly the devices of the lists it was made for: one added or removed meanwhile would get nothing, or a key
    // it should not have. The sender fetches the lists again and resends.
    const UserDatabase::DeviceList ours = ctx.userDatabase.deviceList(fromUserId, true);
    const UserDatabase::DeviceList theirs = toSelf ? UserDatabase::DeviceList{} : ctx.userDatabase.deviceList(toUserId, true);
    QStringList ourOthers = ours.reachable;
    ourOthers.removeAll(fromDeviceId);
    const quint32 theirVersion = toSelf ? (ours.found ? ours.version : 0) : (theirs.found ? theirs.version : 0);

    // The caller's device as listed now, not at hello: one removed since sends nothing.
    if (!ours.found || !ours.devices.contains(fromDeviceId)) {
        refuse(ErrorCode::DeviceNotLinked);
        return;
    }

    if (!devices::keysMatch(envelope, theirs.reachable, theirVersion, ourOthers, ours.version)) {
        refuse(ErrorCode::DevicesChanged, {{"listVersion", static_cast<qint64>(theirVersion)},
                                           {"ownListVersion", static_cast<qint64>(ours.version)}});
        return;
    }
    if (toSelf ? ourOthers.isEmpty() : theirs.reachable.isEmpty()) {
        refuse(ErrorCode::NoDevices);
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

    // One's own control: held for each other device like sent copies, within the same mailbox share.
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

    // With the mailbox on it is held first and goes out with its row, so a frame written into a dying connection
    // is not lost. Bounded per device, and per sender within that.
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

    // A message that reached no device is reported, not silently lost; its own copies then do not go.
    if (!reached) {
        if (!mailboxOn) refuse(ErrorCode::RecipientOfflineNoMailbox);
        else refuse(full && !failed ? ErrorCode::MailboxFull : ErrorCode::ServerError);
        return;
    }

    // The sender's other devices get copies, held whatever the mailbox switch says, within one sender's share so
    // they cannot fill it.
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

void DMHandler::handleDmMailboxPrefUpdate(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!quietWriteBudget(ctx, r.client)) return;
    if (!r.wellFormed) return;

    bool enabled = r.body["enabled"].toBool(true);
    ctx.userDatabase.setDmMailboxPreference(r.userId, enabled);
    r.client.user.setDmMailboxEnabled(enabled);   // keep the in-memory copy in sync
}

void DMHandler::sendDmPostLoginData(SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    const uint64_t userId = static_cast<uint64_t>(client.user.userId());

    // Each device keeps its own pool.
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

    // The page before must have gone out in full.
    if (d.pageTop != 0 && (d.nextControl < d.control.size() || d.nextMessage < d.messages.size())) return;

    d.pageTop = 0;
    d.control.clear();
    d.messages.clear();
    d.nextControl = 0;
    d.nextMessage = 0;

    // Controls first: conversations come before their messages. A page of only dropped kinds is skipped.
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

void DMHandler::handleDmMailboxAck(ClientRequest& r) {
    // Quiet: nothing answers an acknowledgement, and a refused one comes again with the next.
    if (!r.loggedIn()) return;

    const QString key = QString::number(r.userId);
    if (!ctx.services.limiters[app::Limit::Query].take(key)) return;
    if (!r.wellFormed) return;
    const QJsonObject& obj = r.body;

    // Either key may be missing; a bad id drops the whole frame.
    std::optional<quint64> messages, controls;
    if (obj.contains("messages") && !(messages = json::userIdIn(obj.value("messages")))) return;
    if (obj.contains("controls") && !(controls = json::userIdIn(obj.value("controls")))) return;
    if (!messages && !controls) return;

    // An id only goes up, a lower one being a late copy; and never past what this delivery has sent, as a live
    // frame can be acknowledged before the rows under it were sent.
    const quint64 messagesCap = drain_ ? drain_->deletableUpTo(MailboxDrain::Table::Messages) : 0;
    const quint64 controlsCap = drain_ ? drain_->deletableUpTo(MailboxDrain::Table::Controls) : 0;
    const quint64 messagesUpTo = messages ? std::min(*messages, messagesCap) : 0;
    const quint64 controlsUpTo = controls ? std::min(*controls, controlsCap) : 0;
    if (messagesUpTo <= ackedMessages_ && controlsUpTo <= ackedControls_) return;

    // Only this device's rows: the account's other devices still have their own to fetch.
    if (!ctx.userDatabase.acknowledgeDmMailbox(r.userId, r.client.deviceId,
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
    // With the mailbox on it is held first and goes out with its row, as a message does, so a dying connection
    // loses nothing; the device acknowledges the row once handled.
    const bool mailboxOn = alwaysHold || ctx.userDatabase.getDmMailboxPreference(toUserId);
    quint64 rowId = 0;
    if (mailboxOn) rowId = ctx.userDatabase.queueDmControl(toUserId, toDeviceId, fromUserId, fromDeviceId, kind, relayPayload);

    // The one connection that device has open.
    const bool delivered = deliverToDevice(ctx, toUserId, toDeviceId, liveMagic,
                                           rowId != 0 ? withMailboxRow(relayPayload, rowId, "controls") : relayPayload);
    if (delivered || mailboxOn) {
        if (mailboxOn && rowId == 0) qWarning() << "Could not hold a DM" << kind << "for" << toUserId << "from" << fromUserId;
        return;
    }

    // An edit is held only with the mailbox on, like the message it changes.
    if (kind == QLatin1String("EDIT")) return;

    if (ctx.userDatabase.queueDmControl(toUserId, toDeviceId, fromUserId, fromDeviceId, kind, relayPayload) == 0) {
        qWarning() << "Could not hold a DM" << kind << "for" << toUserId << "from" << fromUserId;
    }
}

void DMHandler::handleDmRequest(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(MAGIC_ERROR);
    uint64_t toUserId = 0;
    QString toDeviceId;
    if (!controlTarget(r, toUserId, toDeviceId)) return;
    const QJsonObject& obj = r.body;
    if (!isBase64Of(obj["ephemeralPublicKey"].toString(), crypto_scalarmult_BYTES)) return;
    if (!isKeyId(obj["spkKeyId"].toString())) return;
    if (obj.contains("opkKeyId") && !isKeyId(obj["opkKeyId"].toString())) return;
    if (obj.contains("device") && !obj["device"].isBool()) return;
    if (obj.contains("replaces") && !obj["replaces"].isBool()) return;

    // A device session is silent: another device of an agreed conversation, or of the account. Otherwise it asks a person.
    const bool deviceSession = obj["device"].toBool(false);
    const uint64_t fromUserId = r.userId;
    const QString fromDeviceId = r.client.deviceId;
    const bool own = fromUserId == toUserId;
    if (own && (!deviceSession || toDeviceId == fromDeviceId)) return;

    // A request may carry its first message, sealed and read by nobody here; only the recipient device's key goes
    // on with it. One that does not parse drops the whole frame.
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

    if (!dmControlBudget(ctx, r.client, deviceSession ? "devsession:" : "")) return;

    // Not a banned account, nor an id nobody has.
    if (!own && !ctx.userDatabase.userExists(toUserId)) return;

    if (!own) {
        if (const auto refusal = blockRefusal(ctx, fromUserId, toUserId))
            return r.fail(*refusal, {{"toUserId", QString::number(toUserId)}});
    }

    // A device removed or never listed gets nothing.
    if (!isListedDevice(ctx, toUserId, toDeviceId))
        return r.fail(ErrorCode::DevicesChanged, {{"toUserId", QString::number(toUserId)}, {"toDeviceId", toDeviceId}});

    if (deviceSession) {
        if (!own && !ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) return;
    } else {
        // A timed-out member starts no new conversations; accepted ones go on.
        if (!timeoutRefusal(ctx, fromUserId).isEmpty()) return r.fail(ErrorCode::TimedOut);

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
    // A replacement of a session the requester held, never a crossing of two first setups.
    relayPayload["replaces"]            = deviceSession && obj["replaces"].toBool(false);

    relayOrQueueDmControl(toUserId, toDeviceId, fromUserId, fromDeviceId, QStringLiteral("REQUEST"), MAGIC_DM_REQUEST,
                          relayPayload, own);
}

void DMHandler::handleDmRequestAccept(ClientRequest& r) {
    if (!r.loggedIn()) return;
    r.answersOn(MAGIC_ERROR);
    uint64_t toUserId = 0;
    QString toDeviceId;
    if (!controlTarget(r, toUserId, toDeviceId)) return;

    const uint64_t fromUserId = r.userId;
    if (fromUserId == toUserId) return;
    if (!dmControlBudget(ctx, r.client)) return;
    r.echo("toUserId", QString::number(toUserId));

    // A request sent before the block is left waiting; rejecting it still works.
    if (const auto refusal = blockRefusal(ctx, fromUserId, toUserId)) return r.fail(*refusal);

    // The asking device must still be one of the requester's.
    if (!isListedDevice(ctx, toUserId, toDeviceId)) return;

    // Only the person asked accepts, once: their other devices learn of it from this one, not from here.
    if (!ctx.userDatabase.acceptDmSession(fromUserId, toUserId)) {
        // Accepted already by another of their devices: silent. No request left (canceled, or the requester
        // gone): said, so the device drops it quietly. Nothing else is told.
        if (ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) {
            qWarning() << "Ignoring a DM accept from" << fromUserId << "for" << toUserId << "accepted already";
            return;
        }
        return r.fail(ErrorCode::NoRequest);
    }

    QJsonObject relayPayload;
    relayPayload["fromUserId"]   = QString::number(fromUserId);
    relayPayload["fromDeviceId"] = r.client.deviceId;

    relayOrQueueDmControl(toUserId, toDeviceId, fromUserId, r.client.deviceId, QStringLiteral("ACCEPT"), MAGIC_DM_REQUEST_ACCEPT,
                          relayPayload);
}

void DMHandler::handleDmRequestReject(ClientRequest& r) {
    if (!r.loggedIn()) return;
    uint64_t toUserId = 0;
    QString toDeviceId;
    if (!controlTarget(r, toUserId, toDeviceId)) return;
    const QJsonObject& obj = r.body;

    const uint64_t fromUserId = r.userId;
    const bool own = fromUserId == toUserId;
    if (own && toDeviceId == r.client.deviceId) return;
    if (!dmControlBudget(ctx, r.client)) return;
    if (!isListedDevice(ctx, toUserId, toDeviceId)) return;

    // KEYS: made with a key this device no longer holds; in an accepted conversation or between own devices it changes nothing here.
    const bool unanswerable = obj["reason"].toString() == QLatin1String("KEYS");
    const bool deviceLevel = unanswerable && (own || ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId));
    if (!deviceLevel && (own || !ctx.userDatabase.rejectDmSession(fromUserId, toUserId))) return;

    QJsonObject relayPayload;
    relayPayload["fromUserId"]   = QString::number(fromUserId);
    relayPayload["fromDeviceId"] = r.client.deviceId;

    // Only that word is passed on, so the requester can ask again.
    if (unanswerable) relayPayload["reason"] = QStringLiteral("KEYS");

    relayOrQueueDmControl(toUserId, toDeviceId, fromUserId, r.client.deviceId, QStringLiteral("REJECT"), MAGIC_DM_REQUEST_REJECT,
                          relayPayload, own);
}

void DMHandler::handleDmSessionEnd(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.wellFormed) return;
    const QJsonObject& obj = r.body;

    const uint64_t toUserId = idFrom(obj["toUserId"]);
    if (toUserId == 0) return;

    const uint64_t fromUserId = r.userId;
    if (fromUserId == toUserId) return;
    if (!dmControlBudget(ctx, r.client)) return;

    // Nothing to end, nothing told, or anyone could fill a mailbox with endings of conversations never had.
    if (!ctx.userDatabase.endDmSession(fromUserId, toUserId)) return;

    // Ends on every device of both but this one; the sender's others are told whose conversation it was.
    const QString fromDeviceId = r.client.deviceId;
    const QJsonObject toThem{ {"fromUserId", QString::number(fromUserId)}, {"fromDeviceId", fromDeviceId} };
    for (const QString& device : ctx.userDatabase.deviceList(toUserId).devices)
        relayOrQueueDmControl(toUserId, device, fromUserId, fromDeviceId, QStringLiteral("END"), MAGIC_DM_SESSION_END, toThem);

    const QJsonObject toUs{ {"fromUserId", QString::number(fromUserId)}, {"fromDeviceId", fromDeviceId},
                            {"toUserId", QString::number(toUserId)} };
    for (const QString& device : ctx.userDatabase.deviceList(fromUserId).devices)
        if (device != fromDeviceId)
            relayOrQueueDmControl(fromUserId, device, fromUserId, fromDeviceId, QStringLiteral("END"), MAGIC_DM_SESSION_END, toUs, true);
}

void DMHandler::handleBlockSet(ClientRequest& r) {
    if (!r.loggedIn()) return;
    if (!r.wellFormed || !r.body["blocked"].isBool()) return r.fail(ErrorCode::InvalidJson);

    const uint64_t who = idFrom(r.body["userId"]);
    if (who == 0) return r.fail(ErrorCode::InvalidUserId);

    const QString whoStr = QString::number(who);
    r.echo("userId", whoStr);
    const uint64_t by = r.userId;

    // Each change redraws every device of the account, so a loop of them is bounded.
    const QString key = QStringLiteral("block:") + QString::number(by);
    auto& limiter = ctx.services.limiters[app::Limit::Chat];
    if (!limiter.take(key)) return r.fail(ErrorCode::RateLimited, {{"retryAfter", std::max(1, limiter.secondsUntilUnlocked(key))}});

    const bool blocked = r.body["blocked"].toBool();
    qint64 atMs = 0;
    QString error;
    if (!blocked) {
        error = ctx.services.blocks.unblock(by, who);
    } else if (who != by && !ctx.userDatabase.userExists(who)) {
        // An id nobody has would only fill the list.
        error = text(ErrorCode::InvalidUserId);
    } else if (ctx.plexusDm && ctx.services.blocks.between(by, who) != services::BlockList::Between::First
               && static_cast<int>(ctx.services.blocks.blockedBy(by).size()) + ctx.plexusDm->memberBlockCount(by) >= services::BlockSet::kMaxPerUser) {
        // One cap for blocks of people here and on linked servers together.
        error = text(ErrorCode::BlockLimit);
    } else {
        error = ctx.services.blocks.block(by, who, atMs);
    }

    if (!error.isEmpty()) return r.fail(error);

    r.ok({{"status", "success"}, {"userId", whoStr}});

    deliverToSessions(ctx, by, MAGIC_BLOCKS_CHANGED,
                      {{"userId", whoStr}, {"blocked", blocked}, {"at", QString::number(atMs)}});
}

} // namespace synapsys::controller
