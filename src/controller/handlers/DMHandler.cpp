#include "DMHandler.h"

#include "HandlerSupport.h"
#include "../../network/OutboundQueue.h"
#include "../../network/SecureProtocol.h"

#include <algorithm>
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
#include <QVector>

#include <unordered_set>

namespace synapsys::controller {

/**
 * @struct MailboxDrain
 * @brief One login's delivery of the mailbox, a page at a time.
 *
 * Nothing is deleted when it is read: the client acknowledges what it has
 * handled, and only that goes. The next page is read once the last one has
 * gone out, so one page at most is held, and the connection's own pace
 * sets how fast. A page is not waited on for its acknowledgement: a request
 * the client keeps unanswered must not hold back the messages after it.
 * What is never acknowledged comes again at the next login.
 */
struct MailboxDrain {
    enum class Table { Controls, Messages };

    uint64_t userId = 0;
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
            quint32 magic = 0;
            if (m.kind == "REQUEST")     magic = MAGIC_DM_REQUEST;
            else if (m.kind == "ACCEPT") magic = MAGIC_DM_REQUEST_ACCEPT;
            else if (m.kind == "REJECT") magic = MAGIC_DM_REQUEST_REJECT;
            else if (m.kind == "END")    magic = MAGIC_DM_SESSION_END;
            else if (m.kind == "EDIT")   magic = MAGIC_DM_MESSAGE_EDIT_RECEIVE;
            if (magic == 0) continue;   // a kind this server no longer queues; its row goes with the rest at an acknowledgement
            secureLayer->sendSecure(clientSocket, magic, 0, withMailboxRow(m.payload, m.id, "controls"));
            held->controlsSent = m.id;
        }

        while (held->nextMessage < held->messages.size()) {
            if (later()) return;

            const auto& m = held->messages[held->nextMessage++];
            QJsonObject relayPayload;
            relayPayload["fromUserId"] = QString::number(m.fromUserId);
            relayPayload["ciphertext"] = m.ciphertext;
            relayPayload["nonce"]      = m.nonce;
            relayPayload["timestamp"]  = QString::number(m.timestampMs);
            relayPayload["ratchetKey"] = m.ratchetKey;
            relayPayload["prevChain"]  = QString::number(m.previousChainLength);
            relayPayload["msgNum"]     = QString::number(m.messageNumber);
            secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_RECEIVE, 0, withMailboxRow(relayPayload, m.id, "messages"));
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
    bool quietWriteBudget(ServerContext& ctx, const Client& client) {
        const QString key = QString::number(client.user.userId());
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
        std::vector<std::shared_ptr<model::ClientChannel>> targets;
        {
            std::lock_guard<std::mutex> lock(ctx.state.mutex);
            std::unordered_set<SocketType> seen;
            for (const auto& c : ctx.state.clients) {
                if (static_cast<uint64_t>(c.user.userId()) != userId || !seen.insert(c.socket).second) continue;
                auto it = ctx.state.channels.find(c.socket);
                if (it != ctx.state.channels.end() && it->second && it->second->usable()) targets.push_back(it->second);
            }
        }

        // Serialised once, sealed for each.
        const QByteArray json = QJsonDocument(payload).toJson(QJsonDocument::Compact);
        bool delivered = false;
        for (const auto& target : targets)
            delivered = target->layer->sendSecureJson(target->socket(), magic, 0, json) || delivered;
        return delivered;
    }

    /** @brief Most one-time prekeys one upload may carry. */
    constexpr int kMaxOpksPerUpload = 100;

    /** @brief Most one-time prekeys held for one user; anything past it is dropped. */
    constexpr int kMaxOpksPerUser = 300;

    /**
     * @brief Whether a string is base64 of exactly @p bytes bytes.
     *
     * Every key and signature has one length. A client on the other end
     * hands what it gets here straight to libsodium, which reads that many
     * bytes whatever arrived, so the shape is checked once, here.
     */
    bool isBase64Of(const QString& s, int bytes) {
        if (s.isEmpty() || s.size() > 4 * ((bytes + 2) / 3) + 4) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && decoded.decoded.size() == bytes;
    }

    /** @brief Whether a string is lowercase or uppercase hex of exactly @p bytes bytes. */
    bool isHexOf(const QString& s, int bytes) {
        if (s.size() != 2 * bytes) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'))) return false;
        return true;
    }

    /** @brief Whether a string is base64 that decodes, of at most @p maxChars. */
    bool isBase64UpTo(const QString& s, int maxChars) {
        if (s.isEmpty() || s.size() > maxChars) return false;
        return static_cast<bool>(QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors));
    }

    /** @brief A key id as clients send them: decimal, non-zero, and no wider than the column. */
    bool isKeyId(const QString& s) {
        bool ok = false;
        return !s.isEmpty() && s.size() <= 20 && s.toLongLong(&ok) > 0 && ok;
    }

    /**
     * @brief Whether this account may send another session control message now.
     *
     * A request, an answer or an ending each reaches, or is held for, one
     * other person, and there is no reason to send many a minute. Counted
     * under the prekey limiter, whose budget is of the same order.
     */
    bool dmControlBudget(ServerContext& ctx, const Client& client) {
        const QString key = QString::number(client.user.userId());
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
}

DMHandler::DMHandler(ServerContext& context)
    : ctx(context) {}

DMHandler::~DMHandler() = default;

void DMHandler::handleDmIdentityUpload(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;
    if (!quietWriteBudget(ctx, client)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;

    QString dhPubKeyHex   = doc.object()["publicKey"].toString().trimmed();
    QString signPubKeyB64 = doc.object()["signPublicKey"].toString().trimmed();
    if (!isHexOf(dhPubKeyHex, crypto_scalarmult_BYTES) || !isBase64Of(signPubKeyB64, crypto_sign_PUBLICKEYBYTES)) {
        qWarning() << "Ignoring a malformed DM identity from" << client.user.userId();
        return;
    }

    ctx.userDatabase.setDmIdentityKeys(static_cast<uint64_t>(client.user.userId()), dhPubKeyHex.toLower(), signPubKeyB64);
}

bool DMHandler::signedPrekeyIsValid(uint64_t userId, qint64 keyId, const QString& publicKey, const QString& signature) const {
    const auto identity = ctx.userDatabase.getDmIdentityKeys(userId);
    if (!identity.found) return false;

    const QByteArray signPublicKey = QByteArray::fromBase64(identity.signPublicKey.toLatin1());
    const QByteArray sig = QByteArray::fromBase64(signature.toLatin1());
    if (signPublicKey.size() != crypto_sign_PUBLICKEYBYTES || sig.size() != crypto_sign_BYTES) return false;

    const QByteArray signedBytes = synapsys::network::signedPrekeyMessage(
        ctx.services.identity.publicKeyBytes(), QByteArray::number(static_cast<qulonglong>(userId)),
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

    uint64_t userId = static_cast<uint64_t>(client.user.userId());

    if (obj.contains("spk") && obj["spk"].isObject()) {
        QJsonObject spkObj = obj["spk"].toObject();
        const QString keyIdStr = spkObj["keyId"].toString();
        QString pubKey     = spkObj["publicKey"].toString();
        QString sig        = spkObj["signature"].toString();
        qint64 createdAtMs = spkObj["createdAtMs"].toString().toLongLong();
        if (!isKeyId(keyIdStr) || !isBase64Of(pubKey, crypto_scalarmult_BYTES) || !isBase64Of(sig, crypto_sign_BYTES)) {
            qWarning() << "Ignoring a malformed signed prekey from" << userId;
        } else if (!signedPrekeyIsValid(userId, keyIdStr.toLongLong(), pubKey, sig)) {
            // Every peer would refuse it anyway; not handing it out keeps a
            // stale or broken client from leaving a key nobody can use.
            qWarning() << "Ignoring a signed prekey from" << userId << "that its identity key did not sign";
        } else {
            ctx.userDatabase.upsertSignedPrekey(userId, keyIdStr.toLongLong(), pubKey, sig, createdAtMs);
        }
    }

    // The whole set the device holds, sent in place of what was on file:
    // a key it no longer has would be handed out, and the request made with
    // it could never be answered.
    if (obj["replace"].toBool() && obj["opks"].isArray())
        ctx.userDatabase.deleteOneTimePrekeys(userId);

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

        // Bounded per user: the table is not a place to park data.
        const int room = kMaxOpksPerUser - ctx.userDatabase.countOneTimePrekeys(userId);
        if (room < keys.size()) keys.resize(std::max(0, room));
        if (!keys.isEmpty())
            ctx.userDatabase.insertOneTimePrekeys(userId, keys);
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

    const QByteArray payload = synapsys::network::dmIdentityTranscript(
        userIdStr.toUtf8(),
        QByteArray::fromHex(identity.dhPublicKey.toLatin1()),
        QByteArray::fromBase64(identity.signPublicKey.toLatin1()),
        timestampMs);
    QByteArray signature = ctx.services.identity.sign(payload);

    QJsonObject out;
    out["status"]          = "success";
    out["userId"]          = userIdStr;
    out["dhPublicKey"]     = identity.dhPublicKey;               // hex
    out["signPublicKey"]   = identity.signPublicKey;              // base64
    out["timestamp"]       = QString::number(timestampMs);
    out["serverSignature"] = QString::fromLatin1(signature.toBase64());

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

    QString userIdStr = doc.object()["userId"].toString().trimmed();
    bool ok = false;
    uint64_t targetUserId = userIdStr.toULongLong(&ok);
    if (!ok || targetUserId == 0) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "INVALID_USER_ID"}});
        return;
    }

    // A bundle starts a conversation, and spends one of the target's keys.
    if (const QString refusal = blockRefusal(ctx, client.user.userId(), targetUserId); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1,
            {{"error", refusal}, {"userId", QString::number(targetUserId)}});
        return;
    }

    // Bounded for the target as well: each answer spends one of their
    // one-time keys, and a pool anyone could drain would be no pool. Past
    // that, the bundle comes without one rather than not at all: refused,
    // one member asking over and over would keep everyone else from
    // reaching the target.
    const QString targetKey = QStringLiteral("target:") + QString::number(targetUserId);

    // Looked at before a one-time key is spent: a signed prekey from before
    // protocol 52, kept until its owner signs in again, would be refused by
    // the asker, so it is not handed out and costs the target nothing.
    auto bundle = ctx.userDatabase.fetchDmBundleAndConsumeOpk(targetUserId, false);
    if (!bundle.found || !signedPrekeyIsValid(targetUserId, bundle.spkKeyId, bundle.spkPublicKey, bundle.spkSignature)) {
        secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "NO_PREKEY_BUNDLE"}});
        return;
    }

    const bool spendsOpk = ctx.services.prekeyLimiter.isAllowed(targetKey);
    if (spendsOpk) {
        ctx.services.prekeyLimiter.recordFailure(targetKey);
        bundle = ctx.userDatabase.fetchDmBundleAndConsumeOpk(targetUserId, true);
        if (!bundle.found) {
            secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 1, {{"error", "NO_PREKEY_BUNDLE"}});
            return;
        }
    }

    qint64 timestampMs = QDateTime::currentMSecsSinceEpoch();

    const QByteArray payload = synapsys::network::dmBundleTranscript(
        userIdStr.toUtf8(),
        QByteArray::fromHex(bundle.dhPublicKey.toLatin1()),
        QByteArray::fromBase64(bundle.signPublicKey.toLatin1()),
        QByteArray::fromBase64(bundle.spkPublicKey.toLatin1()),
        QByteArray::fromBase64(bundle.spkSignature.toLatin1()),
        bundle.spkKeyId,
        bundle.hasOpk ? QByteArray::fromBase64(bundle.opkPublicKey.toLatin1()) : QByteArray(),
        bundle.opkKeyId,
        timestampMs);
    QByteArray signature = ctx.services.identity.sign(payload);

    QJsonObject spkOut;
    spkOut["keyId"]     = QString::number(bundle.spkKeyId);
    spkOut["publicKey"] = bundle.spkPublicKey;
    spkOut["signature"] = bundle.spkSignature;

    QJsonObject out;
    out["status"]        = "success";
    out["userId"]        = userIdStr;
    out["dhPublicKey"]   = bundle.dhPublicKey;
    out["signPublicKey"] = bundle.signPublicKey;
    out["spk"]           = spkOut;
    if (bundle.hasOpk) {
        QJsonObject opkOut;
        opkOut["keyId"]     = QString::number(bundle.opkKeyId);
        opkOut["publicKey"] = bundle.opkPublicKey;
        out["opk"] = opkOut;
    }
    out["timestamp"]       = QString::number(timestampMs);
    out["serverSignature"] = QString::fromLatin1(signature.toBase64());

    secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_BUNDLE_RESPONSE, 0, out);
}

void DMHandler::handleDmMessageSend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer, MAGIC_DM_MESSAGE_SEND_RESPONSE)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    QString ciphertext   = obj["ciphertext"].toString();
    QString nonce        = obj["nonce"].toString();
    qint64 timestampMs   = obj["timestamp"].toString().toLongLong();

    // The sender's ratchet header. Carried verbatim - the server has no key to
    // read the message with and no reason to interpret these beyond copying
    // them, but a recipient that does not get them back cannot decrypt.
    QString ratchetKey   = obj["ratchetKey"].toString();
    quint32 prevChain    = static_cast<quint32>(obj["prevChain"].toString().toUInt());
    quint32 msgNum       = static_cast<quint32>(obj["msgNum"].toString().toUInt());

    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    if (ciphertext.size() > kMaxDmCiphertextLength) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
            {{"error", "MESSAGE_TOO_LONG"}, {"toUserId", toUserIdStr}});
        return;
    }
    if (const int wait = dmMessageWait(ctx, client)) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
            {{"error", "RATE_LIMITED"}, {"retryAfterSeconds", wait}, {"toUserId", toUserIdStr}});
        return;
    }

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());

    if (const QString refusal = blockRefusal(ctx, fromUserId, toUserId); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
            {{"error", refusal}, {"toUserId", QString::number(toUserId)}});
        return;
    }

    // Only between two people who agreed to talk. Without this any account
    // could push ciphertext, and fill the mailbox, of anyone on the server.
    if (!ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
            {{"error", "NO_DM_SESSION"}, {"toUserId", toUserIdStr}});
        return;
    }

    // Opaque, but of a shape: the recipient hands these to its own crypto.
    if (!isBase64UpTo(ciphertext, kMaxDmCiphertextLength)
        || !isBase64Of(nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
        || !isBase64Of(ratchetKey, crypto_scalarmult_BYTES)) {
        secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
            {{"error", "INVALID_FORMAT"}, {"toUserId", toUserIdStr}});
        return;
    }

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);
    relayPayload["ciphertext"] = ciphertext;
    relayPayload["nonce"]      = nonce;
    relayPayload["timestamp"]  = QString::number(timestampMs);
    relayPayload["ratchetKey"] = ratchetKey;
    relayPayload["prevChain"]  = QString::number(prevChain);
    relayPayload["msgNum"]     = QString::number(msgNum);

    // For a recipient who keeps a mailbox the message is held first, and goes
    // out with its row: a frame written into a connection that is already
    // dying is then not lost, the recipient acknowledges the row once it has
    // the message. Bounded per recipient, and per sender within that, so
    // neither one sender nor all of them together fill the table for one user
    // who happens to be away.
    const bool mailboxOn = ctx.userDatabase.getDmMailboxPreference(toUserId);
    UserDatabase::MailboxResult held = UserDatabase::MailboxResult::Failed;
    quint64 rowId = 0;
    if (mailboxOn) {
        held = ctx.userDatabase.queueDmMessageMailbox(toUserId, fromUserId, ciphertext, nonce, timestampMs,
                                                      ratchetKey, prevChain, msgNum,
                                                      kMaxDmMailboxPerUser, kMaxDmMailboxPerSender, &rowId);
        if (held == UserDatabase::MailboxResult::Queued)
            relayPayload = withMailboxRow(relayPayload, rowId, "messages");
    }

    // To every session the recipient has open: each keeps its own copy of
    // the conversation, and one left out would fall behind for good.
    const bool delivered = deliverToSessions(ctx, toUserId, MAGIC_DM_MESSAGE_RECEIVE, relayPayload);

    if (!delivered) {
        if (mailboxOn) {
            // Told, not assumed: a message that did not make it in would
            // otherwise vanish with the sender none the wiser.
            switch (held) {
                case UserDatabase::MailboxResult::Queued:
                    break;
                case UserDatabase::MailboxResult::Full:
                    secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
                        {{"error", "MAILBOX_FULL"}, {"toUserId", toUserIdStr}});
                    break;
                case UserDatabase::MailboxResult::Failed:
                    secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
                        {{"error", "SERVER_ERROR"}, {"toUserId", toUserIdStr}});
                    break;
            }
        } else {
            secureLayer->sendSecure(clientSocket, MAGIC_DM_MESSAGE_SEND_RESPONSE, 1,
                {{"error", "RECIPIENT_OFFLINE_NO_MAILBOX"}, {"toUserId", toUserIdStr}});
        }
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
    uint64_t userId = static_cast<uint64_t>(client.user.userId());

    int opkCount = ctx.userDatabase.countOneTimePrekeys(userId);
    secureLayer->sendSecure(clientSocket, MAGIC_PREKEY_COUNT, 0, {{"count", opkCount}});

    drain_ = std::make_shared<MailboxDrain>();
    drain_->userId = userId;
    drain_->pageSent = [this, clientSocket, secureLayer] { sendNextMailboxPage(clientSocket, secureLayer); };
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
        d.control = ctx.userDatabase.dmControlPage(d.userId, d.controlsRead, kMailboxPageRows, kMailboxPageBytes);
        if (d.control.isEmpty()) {
            d.table = MailboxDrain::Table::Messages;
            break;
        }

        d.controlsRead = d.control.constLast().id;
        d.control.erase(std::remove_if(d.control.begin(), d.control.end(), [](const UserDatabase::DmControlMessage& m) {
            return m.kind != "REQUEST" && m.kind != "ACCEPT" && m.kind != "REJECT" && m.kind != "END" && m.kind != "EDIT";
        }), d.control.end());
        if (!d.control.isEmpty()) d.pageTop = d.control.constLast().id;
    }

    if (d.table == MailboxDrain::Table::Messages && d.pageTop == 0) {
        d.messages = ctx.userDatabase.dmMessagePage(d.userId, d.messagesRead, kMailboxPageRows, kMailboxPageBytes);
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

    if (!ctx.userDatabase.acknowledgeDmMailbox(static_cast<uint64_t>(client.user.userId()),
                                               messagesUpTo > ackedMessages_ ? messagesUpTo : 0,
                                               controlsUpTo > ackedControls_ ? controlsUpTo : 0))
        return;   // not counted, so the next one deletes them

    ackedMessages_ = std::max(ackedMessages_, messagesUpTo);
    ackedControls_ = std::max(ackedControls_, controlsUpTo);
}

void DMHandler::relayOrQueueDmControl(uint64_t toUserId, uint64_t fromUserId,
                                      const QString& kind, quint32 liveMagic,
                                      const QJsonObject& relayPayload)
{
    // For a recipient who keeps a mailbox it is held first and goes out with
    // its row, as a message does: a frame written into a dying connection is
    // not lost, the recipient acknowledges the row when it has handled it.
    const bool mailboxOn = ctx.userDatabase.getDmMailboxPreference(toUserId);
    quint64 rowId = 0;
    if (mailboxOn) rowId = ctx.userDatabase.queueDmControl(toUserId, fromUserId, kind, relayPayload);

    // Same as the message path: every session the recipient has open.
    const bool delivered = deliverToSessions(ctx, toUserId, liveMagic, rowId != 0 ? withMailboxRow(relayPayload, rowId, "controls") : relayPayload);
    if (delivered || mailboxOn) {
        if (mailboxOn && rowId == 0) qWarning() << "Could not hold a DM" << kind << "for" << toUserId << "from" << fromUserId;
        return;
    }

    // An edit is a message: held only for someone who has the mailbox on,
    // like the message it changes. Nothing waits for one who has it off.
    if (kind == QLatin1String("EDIT")) return;

    if (ctx.userDatabase.queueDmControl(toUserId, fromUserId, kind, relayPayload) == 0) {
        qWarning() << "Could not hold a DM" << kind << "for" << toUserId << "from" << fromUserId;
    }
}

void DMHandler::handleDmRequest(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;
    if (!isBase64Of(obj["ephemeralPublicKey"].toString(), crypto_scalarmult_BYTES)) return;
    if (!isKeyId(obj["spkKeyId"].toString())) return;
    if (obj.contains("opkKeyId") && !isKeyId(obj["opkKeyId"].toString())) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (fromUserId == toUserId) return;
    if (!dmControlBudget(ctx, client)) return;

    // Someone who is there to answer: not a banned account, not an id nobody has.
    if (!ctx.userDatabase.userExists(toUserId)) return;

    if (const QString refusal = blockRefusal(ctx, fromUserId, toUserId); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", refusal}, {"toUserId", QString::number(toUserId)}});
        return;
    }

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

    QJsonObject relayPayload;
    relayPayload["fromUserId"]          = QString::number(fromUserId);
    relayPayload["ephemeralPublicKey"]  = obj["ephemeralPublicKey"].toString();
    relayPayload["spkKeyId"]            = obj["spkKeyId"].toString();
    if (obj.contains("opkKeyId")) relayPayload["opkKeyId"] = obj["opkKeyId"].toString();
    relayPayload["ephemeral"]           = obj["ephemeral"].toBool(false);

    relayOrQueueDmControl(toUserId, fromUserId, "REQUEST", MAGIC_DM_REQUEST, relayPayload);
}

void DMHandler::handleDmRequestAccept(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (!dmControlBudget(ctx, client)) return;

    // A request sent before the block is left waiting; rejecting it still works.
    if (const QString refusal = blockRefusal(ctx, fromUserId, toUserId); !refusal.isEmpty()) {
        secureLayer->sendSecure(clientSocket, MAGIC_ERROR, 1, {{"error", refusal}, {"toUserId", QString::number(toUserId)}});
        return;
    }

    // Only the person the request was sent to can accept it, and only once.
    if (!ctx.userDatabase.acceptDmSession(fromUserId, toUserId)) {
        qWarning() << "Ignoring a DM accept from" << fromUserId << "for" << toUserId << "with no matching request";
        return;
    }

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);

    relayOrQueueDmControl(toUserId, fromUserId, "ACCEPT", MAGIC_DM_REQUEST_ACCEPT, relayPayload);
}

void DMHandler::handleDmRequestReject(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (!dmControlBudget(ctx, client)) return;

    if (!ctx.userDatabase.rejectDmSession(fromUserId, toUserId)) return;

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);

    // Not declined but unanswerable: made with a key the recipient no longer
    // holds. Only that word is passed on, so the requester can ask again.
    if (obj["reason"].toString() == QLatin1String("KEYS")) relayPayload["reason"] = QStringLiteral("KEYS");

    relayOrQueueDmControl(toUserId, fromUserId, "REJECT", MAGIC_DM_REQUEST_REJECT, relayPayload);
}

void DMHandler::handleDmSessionEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (!dmControlBudget(ctx, client)) return;

    // Nothing to end means nothing to tell the other side: otherwise anyone
    // could fill anyone's mailbox with endings of conversations never had.
    if (!ctx.userDatabase.endDmSession(fromUserId, toUserId)) return;

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);

    relayOrQueueDmControl(toUserId, fromUserId, "END", MAGIC_DM_SESSION_END, relayPayload);
}

void DMHandler::handleDmMessageEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer) {
    if (!requireLogin(ctx, clientSocket, secureLayer)) return;

    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(message));
    if (doc.isNull() || !doc.isObject()) return;
    QJsonObject obj = doc.object();

    QString toUserIdStr = obj["toUserId"].toString().trimmed();
    QString messageId   = obj["messageId"].toString().trimmed();
    QString ciphertext  = obj["ciphertext"].toString();
    QString nonce       = obj["nonce"].toString();

    bool ok = false;
    uint64_t toUserId = toUserIdStr.toULongLong(&ok);
    if (!ok || toUserId == 0 || messageId.isEmpty() || messageId.size() > 32) return;
    if (!isBase64UpTo(ciphertext, kMaxDmCiphertextLength)
        || !isBase64Of(nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
        || !isBase64Of(obj["ratchetKey"].toString(), crypto_scalarmult_BYTES)) return;

    uint64_t fromUserId = static_cast<uint64_t>(client.user.userId());
    if (dmMessageWait(ctx, client) != 0) return;
    if (!blockRefusal(ctx, fromUserId, toUserId).isEmpty()) return;
    if (!ctx.userDatabase.dmSessionAccepted(fromUserId, toUserId)) return;

    QJsonObject relayPayload;
    relayPayload["fromUserId"] = QString::number(fromUserId);
    relayPayload["messageId"]  = messageId;
    relayPayload["ciphertext"] = ciphertext;
    relayPayload["nonce"]      = nonce;
    // Numbers, as the send path carries them: what is relayed or held is
    // what a header holds, not whatever string was put in its place.
    relayPayload["timestamp"]  = QString::number(obj["timestamp"].toString().toLongLong());
    // No schema change needed for these: the control mailbox stores its whole
    // payload as JSON, so the ratchet header rides along with everything else.
    relayPayload["ratchetKey"] = obj["ratchetKey"].toString();
    relayPayload["prevChain"]  = QString::number(static_cast<quint32>(obj["prevChain"].toString().toUInt()));
    relayPayload["msgNum"]     = QString::number(static_cast<quint32>(obj["msgNum"].toString().toUInt()));

    relayOrQueueDmControl(toUserId, fromUserId, "EDIT", MAGIC_DM_MESSAGE_EDIT_RECEIVE, relayPayload);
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
