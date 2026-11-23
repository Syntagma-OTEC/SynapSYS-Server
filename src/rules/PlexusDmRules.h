/**
 * @file PlexusDmRules.h
 * @brief Cross-server DMs (17g-2a): the item kinds on a link, read strictly, and the decisions that need no database.
 *
 * Header-only and free of server state, so each rule is tested on its own
 * (tests/tst_plexusdm.cpp). PlexusDm reads what it needs from the database
 * and the link, then asks these.
 *
 * A remote person is (their server's identity key, their userId). On a link
 * every item body is a JSON object with an `id` of 16 random bytes and the
 * user ids it is from and for; the other server is never trusted: every
 * field is read as if hostile, and anything that does not read as the kind
 * says is dropped whole. Only the peer's device ciphertexts ever cross:
 * copies for the sender's own devices are made at home.
 *
 * Kinds (feature "dm/v1"):
 * - dm/keys/v1 {id, fromUserId, want: bundle|identity|list, by: name|userId, name | userId, knownSize, witnessSize}
 * - dm/keys-ans/v1 {id (the question's), toUserId, status: found|notFound|rateLimited, answer?, consistency?, witnessConsistency?}
 * - dm/req/v1 {id, fromUserId, fromName, fromDeviceId, toUserId, toDeviceId, device, ephemeralPublicKey, spkKeyId, opkKeyId?,
 *   ephemeral, replaces, first?: {sendId, timestamp, body, keys, listVersion}}
 * - dm/accept/v1 {id, fromUserId, fromName, fromDeviceId, toUserId, toDeviceId}
 * - dm/reject/v1 {id, fromUserId, fromDeviceId, toUserId, toDeviceId, reason: KEYS}
 * - dm/end/v1 {id, fromUserId, fromDeviceId, toUserId}
 * - dm/msg/v1 {id, sendId, fromUserId, fromDeviceId, toUserId, timestamp, body, keys, listVersion, edit?, files? (17g-3:
 *   [{fileId, size, count}], the files pushed before it)}
 * - dm/done/v1 {id, receipts: [{sendId, fromUserId, toUserId}]}
 * - dm/refused/v1 {id, sendId, fromUserId, toUserId, error, listVersion?}
 * - dm/devchg/v1 {id, fromUserId, toUserIds: [...], version}
 * - keylog/head/v1 {id, sth}
 * - keylog/cons-q/v1 {id, from, to}
 * - keylog/cons/v1 {id (the question's), from, to, proof} or {id, from, to, error}
 */

#pragma once

#include "PlexusRules.h"
#include "../services/PlexusWire.h"
#include "../services/KeyLogMath.h"
#include "../shared/SecureProtocol.h"
#include "../shared/UsernamePolicy.h"

#include <sodium.h>

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <limits>
#include <optional>
#include <utility>

namespace synapsys::services::plexusdm {

    // --- Names ------------------------------------------------------------------------------------------

    // The feature a link carries these under is plexus::kFeatureDm ("dm/v1", PlexusRules.h).

    namespace kind {
        inline const QString Keys      = QStringLiteral("dm/keys/v1");
        inline const QString KeysAns   = QStringLiteral("dm/keys-ans/v1");
        inline const QString Request   = QStringLiteral("dm/req/v1");
        inline const QString Accept    = QStringLiteral("dm/accept/v1");
        inline const QString Reject    = QStringLiteral("dm/reject/v1");
        inline const QString End       = QStringLiteral("dm/end/v1");
        inline const QString Message   = QStringLiteral("dm/msg/v1");
        inline const QString Done      = QStringLiteral("dm/done/v1");
        inline const QString Refused   = QStringLiteral("dm/refused/v1");
        inline const QString DevChange = QStringLiteral("dm/devchg/v1");
        inline const QString Head      = QStringLiteral("keylog/head/v1");
        inline const QString ConsQ     = QStringLiteral("keylog/cons-q/v1");
        inline const QString Cons      = QStringLiteral("keylog/cons/v1");

        /** @return Every kind this server takes, for registering handlers. */
        inline QStringList all() {
            return { Keys, KeysAns, Request, Accept, Reject, End, Message, Done, Refused, DevChange, Head, ConsQ, Cons };
        }
    }

    // --- Limits -----------------------------------------------------------------------------------------

    /** @brief Bytes of an item's id and of a send's id. */
    inline constexpr int kIdBytes = 16;
    inline constexpr int kSendIdBytes = 16;

    /** @brief How long a key question lives on the queue, and how long its asker waits for the answer at most. */
    inline constexpr qint64 kKeysTtlMs = 60 * 1000;
    inline constexpr qint64 kPendingTimeoutMs = 75 * 1000;

    /** @brief How long a head or a consistency question lives on the queue: a newer one follows anyway. */
    inline constexpr qint64 kHeadTtlMs = 10 * 60 * 1000;

    /** @brief Heads are sent at most once a minute when the log grows, and at least every ten minutes. */
    inline constexpr qint64 kHeadMinGapMs = 60 * 1000;
    inline constexpr qint64 kHeadMaxGapMs = 10 * 60 * 1000;

    /** @brief How much longer than the queue's time to live an item's id, or a send waiting for its answer, is kept. */
    inline constexpr qint64 kKeepPastQueueMs = 24LL * 3600 * 1000;

    /** @brief A consistency question about a peer's head waits this long for its answer, then is asked again, three times. */
    inline constexpr qint64 kConsWaitMs = 2 * 60 * 1000;
    inline constexpr int kConsAttempts = 3;

    /** @brief Requests between one pair within this long count once against the budgets (one per device of the person). */
    inline constexpr qint64 kRequestBurstMs = 10 * 60 * 1000;

    /** @brief Pairs whose request burst is remembered at once; past it the oldest is forgotten. */
    inline constexpr int kMaxRequestBursts = 8192;

    /** @brief Unanswered requests from other servers kept per member, and how long one is kept (17g-7). */
    inline constexpr int kMaxPendingRemoteRequests = 500;
    inline constexpr qint64 kPendingRemoteRequestMs = 30LL * 24 * 3600 * 1000;

    /** @brief Most questions waiting for an answer from any link, and per asking account. */
    inline constexpr int kMaxPending = 4096;
    inline constexpr int kMaxPendingPerUser = 32;

    /** @brief Most hashes in one proof: twice the height of a tree of 2^53 leaves, with room. */
    inline constexpr int kMaxProofHashes = 128;

    /** @brief Most accounts one device list change names, and most receipts in one done. */
    inline constexpr int kMaxNamedUsers = 500;
    inline constexpr int kMaxReceipts = 16;

    /** @brief Largest tree size a JSON number carries exactly. */
    inline constexpr qint64 kLargestSize = (qint64(1) << 53) - 1;

    /** @brief Most devices a message may name, whatever MAX_DEVICES says (DeviceRules.h kDeviceCeiling). */
    inline constexpr int kDeviceCeiling = 5;

    /**
     * @class RequestBursts
     * @brief Which requests between one pair spend the request budgets: the first of a round, one per device of the person.
     *
     * A person's client asks each device of the other person once, within
     * moments; that round counts once. Within kRequestBurstMs a request to a
     * device the round has not named yet (at most kDeviceCeiling) is free;
     * any other, a device asked again or a round already full, spends as a
     * first one and starts a new round with its device (17g-7: before, every
     * request after the first was free for ten minutes, so one remote person
     * could flood a member with requests from made-up devices).
     */
    class RequestBursts {
    public:
        /** @return Whether the request between the pair @p key to @p deviceId spends the budgets. */
        bool spends(const QString& key, const QString& deviceId, qint64 nowMs) {
            forgetOld(nowMs);

            const auto it = bursts_.find(key);
            if (it != bursts_.end() && nowMs - it->startMs <= kRequestBurstMs && !it->devices.contains(deviceId)
                && it->devices.size() < kDeviceCeiling) {
                it->devices.insert(deviceId);
                return false;
            }

            bursts_.insert(key, Burst{ nowMs, QSet<QString>{ deviceId } });
            order_.emplace_back(key, nowMs);
            return true;
        }

        /** @return How many pairs are remembered. */
        int size() const { return static_cast<int>(bursts_.size()); }

    private:
        struct Burst {
            qint64 startMs = 0;
            QSet<QString> devices;
        };

        void forgetOld(qint64 nowMs) {
            while (!order_.empty() && (static_cast<int>(order_.size()) > kMaxRequestBursts || nowMs - order_.front().second > kRequestBurstMs)) {
                // Only the round that entry started: a later round of the same pair stays.
                const auto it = bursts_.find(order_.front().first);
                if (it != bursts_.end() && it->startMs == order_.front().second) bursts_.erase(it);
                order_.pop_front();
            }
        }

        QHash<QString, Burst> bursts_;
        std::deque<std::pair<QString, qint64>> order_;
    };

    /** @brief Largest body of a direct message, decoded, and largest sealed key for one device (as DeviceRules.h). */
    inline constexpr int kMaxBodyBytes = 96 * 1024;
    inline constexpr int kMaxKeyCiphertextBytes = 256;

    /** @brief The mailboxes' bounds, as the local path keeps them (HandlerSupport.h, UserDatabase.h). */
    inline constexpr int kMaxMessagesPerDevice = 1000;
    inline constexpr int kMaxMessagesPerSender = 200;
    inline constexpr int kMaxControlsPerDevice = 2000;
    inline constexpr qint64 kMaxControlBytesPerDevice = 32 * 1024 * 1024;
    inline constexpr int kMaxControlPayloadBytes = 160 * 1024;
    inline constexpr int kMaxEditsPerSender = 200;

    /**
     * @brief The rate limits, as refilling budgets per hour (RateLimiter::refilling()).
     *
     * At the recipient's server per remote account and per link; at the
     * home server per local sender. Past one, an item is dropped (never a
     * strike on the link) and a lookup answers rateLimited.
     */
    inline constexpr int kLookupsPerRemoteAccount = 20;
    inline constexpr int kRequestsPerRemoteAccount = 10;
    inline constexpr int kLookupsPerLink = 600;
    inline constexpr int kRequestsPerLink = 300;
    inline constexpr int kLookupsPerLocalSender = 30;
    inline constexpr int kRequestsPerLocalSender = 20;

    /** @brief Key fetches by id of a person one already talks with (a new device): per remote account, and per link. */
    inline constexpr int kKeyFetchesPerRemoteAccount = 120;
    inline constexpr int kKeyFetchesPerLink = 3600;

    /** @brief Device sessions (one more device of an accepted conversation): per remote account. */
    inline constexpr int kDeviceRequestsPerRemoteAccount = 120;

    /** @brief Requests to one member from one linked server, whoever sends them. */
    inline constexpr int kRequestsPerMemberPerLink = 20;

    /** @brief "The keys are gone" answers from one remote account. */
    inline constexpr int kRejectsPerRemoteAccount = 60;

    /** @brief Receipts (done, refused) one link may send an hour. */
    inline constexpr int kReceiptsPerLink = 36000;

    /** @brief One-time prekeys handed to remote people per member an hour. */
    inline constexpr int kOneTimeKeysPerMember = 60;

    // --- Fields -----------------------------------------------------------------------------------------

    /** @return @p raw as the wire names a server: 64 lower-case hex digits. */
    inline QString serverHex(const QByteArray& raw) { return QString::fromLatin1(raw.toHex()); }

    /** @brief A server as the wire names it: exactly 64 hex digits, any case, nothing else. */
    inline std::optional<QByteArray> serverIn(const QJsonValue& v) {
        if (!v.isString()) return std::nullopt;
        const QString text = v.toString();
        if (text.size() != 64) return std::nullopt;
        for (const QChar c : text) {
            const ushort u = c.unicode();
            const bool hex = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
            if (!hex) return std::nullopt;
        }
        return QByteArray::fromHex(text.toLatin1());
    }

    /** @brief Whether @p o names a server in any of the three ways a remote frame does. */
    inline bool namesServer(const QJsonObject& o) {
        return o.contains(QLatin1String("toServer")) || o.contains(QLatin1String("fromServer")) || o.contains(QLatin1String("server"));
    }

    /** @brief A user id as the wire carries one: 1 to 20 decimal digits as a string, not zero, nothing else. */
    inline std::optional<uint64_t> userIdIn(const QJsonValue& v) {
        if (!v.isString()) return std::nullopt;
        const QString text = v.toString();
        if (text.isEmpty() || text.size() > 20) return std::nullopt;
        for (const QChar c : text)
            if (c < QLatin1Char('0') || c > QLatin1Char('9')) return std::nullopt;
        bool ok = false;
        const uint64_t id = text.toULongLong(&ok);
        if (!ok || id == 0) return std::nullopt;
        return id;
    }

    /** @brief A tree size: a JSON integer in 0..2^53-1. */
    inline std::optional<uint64_t> sizeIn(const QJsonValue& v) {
        const auto n = plexus::wholeNumber(v, 0, kLargestSize);
        if (!n) return std::nullopt;
        return static_cast<uint64_t>(*n);
    }

    /** @brief An item's or a send's id: base64 of exactly 16 bytes. */
    inline std::optional<QByteArray> idIn(const QJsonValue& v) { return plexus::exactBase64(v, kIdBytes); }

    /** @brief A device id: 32 lower-case hex digits. */
    inline bool isDeviceId(const QString& s) {
        if (s.size() != 32) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

    /** @brief Base64 of exactly @p bytes bytes. */
    inline bool isBase64Of(const QString& s, int bytes) {
        if (s.isEmpty() || s.size() > 4 * ((bytes + 2) / 3) + 4) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && decoded.decoded.size() == bytes;
    }

    /** @brief Base64 of 1..@p maxBytes bytes. */
    inline bool isBase64UpTo(const QString& s, int maxBytes) {
        if (s.isEmpty() || s.size() > 4 * ((maxBytes + 2) / 3)) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && !decoded.decoded.isEmpty() && decoded.decoded.size() <= maxBytes;
    }

    /** @brief A key id as clients send them: decimal, non-zero, and no wider than the column. */
    inline bool isKeyId(const QString& s) {
        if (s.isEmpty() || s.size() > 19) return false;
        for (const QChar c : s)
            if (c < QLatin1Char('0') || c > QLatin1Char('9')) return false;
        bool ok = false;
        return s.toLongLong(&ok) > 0 && ok;
    }

    /** @brief A count or version as a number or a string of digits, up to @p max. */
    inline std::optional<quint32> unsignedIn(const QJsonValue& v, quint32 max = std::numeric_limits<quint32>::max()) {
        if (v.isDouble()) {
            const double d = v.toDouble();
            if (!std::isfinite(d) || d < 0 || d > max || d != std::floor(d)) return std::nullopt;
            return static_cast<quint32>(d);
        }
        if (!v.isString()) return std::nullopt;
        const QString s = v.toString();
        if (s.isEmpty() || s.size() > 10) return std::nullopt;
        for (const QChar c : s)
            if (c < u'0' || c > u'9') return std::nullopt;
        const quint64 n = s.toULongLong();
        if (n > max) return std::nullopt;
        return static_cast<quint32>(n);
    }

    /** @brief A sender's timestamp, as a decimal string or a number; carried, never trusted. */
    inline std::optional<qint64> timestampIn(const QJsonValue& v) {
        if (v.isDouble()) {
            const double d = v.toDouble();
            if (!std::isfinite(d) || d < 0 || d > static_cast<double>(kLargestSize) || d != std::floor(d)) return std::nullopt;
            return static_cast<qint64>(d);
        }
        if (!v.isString()) return std::nullopt;
        const QString s = v.toString();
        if (s.isEmpty() || s.size() > 16) return std::nullopt;
        for (const QChar c : s)
            if (c < u'0' || c > u'9') return std::nullopt;
        return s.toLongLong();
    }

    /** @brief A name looked up on another server: a username as this server would accept one. */
    inline bool isLookupName(const QString& name) { return utils::isValidUsername(name); }

    /** @return @p raw as base64 text. */
    inline QString b64(const QByteArray& raw) { return QString::fromLatin1(raw.toBase64()); }

    /** @return A fresh random id. */
    inline QByteArray newId() { return plexus::randomBytes(kIdBytes); }

    /** @brief Parses @p body as a JSON object; nothing for anything else. */
    inline std::optional<QJsonObject> objectIn(const QByteArray& body) {
        QJsonParseError error{};
        const QJsonDocument doc = QJsonDocument::fromJson(body, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject()) return std::nullopt;
        return doc.object();
    }

    /** @return @p o as an item body. */
    inline QByteArray bodyOf(const QJsonObject& o) { return QJsonDocument(o).toJson(QJsonDocument::Compact); }

    // --- Key log heads and proofs -----------------------------------------------------------------------

    /** @brief A signed tree head as KeyLog::Head::toJson() writes it. */
    struct Sth {
        uint64_t size = 0;
        QByteArray root;        ///< 32 bytes.
        qint64 timestampMs = 0;
        QByteArray signature;   ///< 64 bytes.

        QJsonObject toJson() const {
            return QJsonObject{ {"size", static_cast<qint64>(size)}, {"root", b64(root)},
                                {"timestamp", QString::number(timestampMs)}, {"signature", b64(signature)} };
        }

        /** @brief The same head: size, root, time and signature, compared in constant time where it matters. */
        bool same(const Sth& o) const {
            return size == o.size && timestampMs == o.timestampMs && root.size() == o.root.size() && signature.size() == o.signature.size()
                && sodium_memcmp(root.constData(), o.root.constData(), static_cast<size_t>(root.size())) == 0
                && sodium_memcmp(signature.constData(), o.signature.constData(), static_cast<size_t>(signature.size())) == 0;
        }

        /** @brief Whether the roots are the same, in constant time. */
        bool sameRoot(const Sth& o) const {
            return root.size() == o.root.size() && root.size() == keylog::kHashBytes
                && sodium_memcmp(root.constData(), o.root.constData(), static_cast<size_t>(root.size())) == 0;
        }
    };

    /** @brief Reads a head: {size (from 1), root, timestamp (decimal string), signature}; nothing for anything else. */
    inline std::optional<Sth> sthIn(const QJsonValue& v) {
        if (!v.isObject()) return std::nullopt;
        const QJsonObject o = v.toObject();
        const auto size = sizeIn(o.value(QLatin1String("size")));
        const auto root = plexus::exactBase64(o.value(QLatin1String("root")), keylog::kHashBytes);
        const auto signature = plexus::exactBase64(o.value(QLatin1String("signature")), crypto_sign_BYTES);
        const QJsonValue ts = o.value(QLatin1String("timestamp"));
        const auto timestamp = ts.isString() ? timestampIn(ts) : std::nullopt;
        if (!size || *size == 0 || !root || !signature || !timestamp) return std::nullopt;
        return Sth{ *size, *root, *timestamp, *signature };
    }

    /** @brief Whether the server whose identity key is @p serverKey signed @p sth. */
    inline bool sthSigned(const QByteArray& serverKey, const Sth& sth) {
        if (serverKey.size() != crypto_sign_PUBLICKEYBYTES) return false;
        return plexus::verifySignature(serverKey, sth.signature,
                                       network::keyLogHeadMessage(serverKey, sth.size, sth.root, sth.timestampMs));
    }

    /** @brief A proof: up to kMaxProofHashes hashes of 32 bytes, base64. An empty array reads as an empty proof. */
    inline std::optional<QList<QByteArray>> proofIn(const QJsonValue& v) {
        if (!v.isArray()) return std::nullopt;
        const QJsonArray array = v.toArray();
        if (array.size() > kMaxProofHashes) return std::nullopt;
        QList<QByteArray> out;
        out.reserve(array.size());
        for (const QJsonValue& h : array) {
            const auto hash = plexus::exactBase64(h, keylog::kHashBytes);
            if (!hash) return std::nullopt;
            out << *hash;
        }
        return out;
    }

    /** @return @p proof as base64 hashes. */
    inline QJsonArray proofJson(const QList<QByteArray>& proof) {
        QJsonArray out;
        for (const QByteArray& h : proof) out.append(b64(h));
        return out;
    }

    /** @brief What a newly heard head of a peer means against the one held. */
    enum class HeadStep {
        Same,         ///< The same size and root: nothing to do.
        Adopt,        ///< None held: kept as it is (verified by its signature alone).
        AskProof,     ///< Larger: kept once a consistency proof from the held one checks.
        Older,        ///< Smaller: an older head served again proves nothing either way; the held one stays.
        Contradicts,  ///< Same size, another root, both signed: a fork.
    };

    /** @brief Decides HeadStep; both heads' signatures are checked by the caller first. */
    inline HeadStep headStep(const std::optional<Sth>& held, const Sth& heard) {
        if (!held) return HeadStep::Adopt;
        if (heard.size == held->size) return heard.sameRoot(*held) ? HeadStep::Same : HeadStep::Contradicts;
        if (heard.size < held->size) return HeadStep::Older;
        return HeadStep::AskProof;
    }

    /** @brief Whether @p proof carries @p from to @p to; from == to needs the same root and no proof. */
    inline bool consistent(const Sth& from, const Sth& to, const QList<QByteArray>& proof) {
        if (from.size == to.size) return proof.isEmpty() && from.sameRoot(to);
        if (from.size > to.size) return false;
        return keylog::verifyConsistency(from.size, to.size, from.root, to.root, proof);
    }

    // --- Device keys, half by half ----------------------------------------------------------------------

    /** @brief One device's sealed message key, as DeviceRules.h KeyEntry has it. */
    struct Key {
        QString deviceId;
        bool own = false;
        QString ratchetKey;
        quint32 prevChain = 0;
        quint32 msgNum = 0;
        QString nonce;
        QString ciphertext;

        QJsonObject toJson() const {
            return QJsonObject{ {"deviceId", deviceId}, {"own", own}, {"ratchetKey", ratchetKey},
                                {"prevChain", QString::number(prevChain)}, {"msgNum", QString::number(msgNum)},
                                {"nonce", nonce}, {"ciphertext", ciphertext} };
        }
    };

    /** @brief A message: its body, and a key for each device that reads it. */
    struct Envelope {
        QString bodyCiphertext;
        QString bodyNonce;
        QList<Key> keys;
        quint32 listVersion = 0;     ///< The recipient's list the keys were made for.
        quint32 ownListVersion = 0;  ///< The sender's own; only on the client's frame.

        QJsonObject bodyJson() const { return QJsonObject{ {"ciphertext", bodyCiphertext}, {"nonce", bodyNonce} }; }

        QStringList devicesFor(bool own) const {
            QStringList out;
            for (const Key& k : keys)
                if (k.own == own) out << k.deviceId;
            out.sort();
            return out;
        }

        /** @brief The key for @p deviceId among the peer's; nullptr when there is none. */
        const Key* peerKeyFor(const QString& deviceId) const {
            for (const Key& k : keys)
                if (!k.own && k.deviceId == deviceId) return &k;
            return nullptr;
        }

        /** @brief Only the peer's keys, as they cross the link. */
        QJsonArray peerKeysJson() const {
            QJsonArray out;
            for (const Key& k : keys)
                if (!k.own) out.append(k.toJson());
            return out;
        }
    };

    /**
     * @brief Reads body and keys.
     * @param obj The frame or the item part that carries them.
     * @param withOwn The client's frame: ownListVersion is required and own keys may come; on a link neither.
     * @param out Filled when it reads.
     * @return Empty when it reads; MESSAGE_TOO_LONG or INVALID_FORMAT.
     */
    inline QString parseEnvelope(const QJsonObject& obj, bool withOwn, Envelope* out) {
        const QJsonObject body = obj.value(QLatin1String("body")).toObject();
        out->bodyCiphertext = body.value(QLatin1String("ciphertext")).toString();
        out->bodyNonce = body.value(QLatin1String("nonce")).toString();
        if (out->bodyCiphertext.size() > 4 * ((kMaxBodyBytes + 2) / 3)) return QStringLiteral("MESSAGE_TOO_LONG");
        if (!isBase64UpTo(out->bodyCiphertext, kMaxBodyBytes)
            || !isBase64Of(out->bodyNonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES))
            return QStringLiteral("INVALID_FORMAT");

        const auto listVersion = unsignedIn(obj.value(QLatin1String("listVersion")));
        if (!listVersion) return QStringLiteral("INVALID_FORMAT");
        out->listVersion = *listVersion;
        if (withOwn) {
            const auto ownListVersion = unsignedIn(obj.value(QLatin1String("ownListVersion")));
            if (!ownListVersion) return QStringLiteral("INVALID_FORMAT");
            out->ownListVersion = *ownListVersion;
        } else {
            out->ownListVersion = 0;
        }

        const QJsonValue keys = obj.value(QLatin1String("keys"));
        if (!keys.isArray()) return QStringLiteral("INVALID_FORMAT");
        const QJsonArray array = keys.toArray();
        if (array.isEmpty() || array.size() > 2 * kDeviceCeiling) return QStringLiteral("INVALID_FORMAT");

        out->keys.clear();
        QSet<QString> seenOwn, seenTheirs;
        for (const QJsonValue& v : array) {
            if (!v.isObject()) return QStringLiteral("INVALID_FORMAT");
            const QJsonObject k = v.toObject();

            Key entry;
            entry.deviceId = k.value(QLatin1String("deviceId")).toString();
            const QJsonValue own = k.value(QLatin1String("own"));
            if (!own.isUndefined() && !own.isBool()) return QStringLiteral("INVALID_FORMAT");
            entry.own = own.toBool(false);
            if (entry.own && !withOwn) return QStringLiteral("INVALID_FORMAT");
            entry.ratchetKey = k.value(QLatin1String("ratchetKey")).toString();
            entry.nonce = k.value(QLatin1String("nonce")).toString();
            entry.ciphertext = k.value(QLatin1String("ciphertext")).toString();
            const auto prevChain = unsignedIn(k.value(QLatin1String("prevChain")));
            const auto msgNum = unsignedIn(k.value(QLatin1String("msgNum")));

            if (!isDeviceId(entry.deviceId) || !prevChain || !msgNum
                || !isBase64Of(entry.ratchetKey, crypto_scalarmult_BYTES)
                || !isBase64Of(entry.nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
                || !isBase64UpTo(entry.ciphertext, kMaxKeyCiphertextBytes))
                return QStringLiteral("INVALID_FORMAT");
            entry.prevChain = *prevChain;
            entry.msgNum = *msgNum;

            QSet<QString>& seen = entry.own ? seenOwn : seenTheirs;
            if (seen.contains(entry.deviceId) || seen.size() >= kDeviceCeiling) return QStringLiteral("INVALID_FORMAT");
            seen.insert(entry.deviceId);
            out->keys.append(entry);
        }
        return QString();
    }

    /** @brief The home server's half of the check: the sender's own devices, at the own list version. */
    inline bool ownKeysMatch(const Envelope& e, const QStringList& ourOthers, quint32 ourVersion) {
        return e.ownListVersion == ourVersion && e.devicesFor(true) == ourOthers;
    }

    /** @brief The recipient's server's half: exactly the recipient's reachable devices, at its list version. */
    inline bool peerKeysMatch(const Envelope& e, const QStringList& theirs, quint32 theirVersion) {
        return e.listVersion == theirVersion && e.devicesFor(false) == theirs;
    }

    // --- Items ------------------------------------------------------------------------------------------

    /** @brief What a key question wants: the prekey bundle, the identity keys, or the device list. */
    enum class Want { Bundle, Identity, List };

    inline QString wantName(Want w) {
        switch (w) {
            case Want::Bundle:   return QStringLiteral("bundle");
            case Want::Identity: return QStringLiteral("identity");
            case Want::List:     return QStringLiteral("list");
        }
        return QString();
    }

    inline std::optional<Want> wantIn(const QJsonValue& v) {
        const QString s = v.toString();
        if (s == QLatin1String("bundle")) return Want::Bundle;
        if (s == QLatin1String("identity")) return Want::Identity;
        if (s == QLatin1String("list")) return Want::List;
        return std::nullopt;
    }

    /** @brief dm/keys/v1: keys of a person, by name (a lookup, the bundle only) or by id. */
    struct KeysQuestion {
        QByteArray id;
        uint64_t fromUserId = 0;
        Want want = Want::Bundle;
        bool byName = false;
        QString name;           ///< By name.
        uint64_t userId = 0;    ///< By id.
        uint64_t knownSize = 0; ///< The asker's latest head of this server, 0 for none.
        uint64_t witnessSize = 0; ///< The home server's, 0 for none.

        QByteArray toBody() const {
            QJsonObject o{ {"id", b64(id)}, {"fromUserId", QString::number(fromUserId)}, {"want", wantName(want)},
                           {"by", byName ? QStringLiteral("name") : QStringLiteral("userId")},
                           {"knownSize", static_cast<qint64>(knownSize)}, {"witnessSize", static_cast<qint64>(witnessSize)} };
            if (byName) o.insert(QStringLiteral("name"), name);
            else o.insert(QStringLiteral("userId"), QString::number(userId));
            return bodyOf(o);
        }

        static std::optional<KeysQuestion> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            KeysQuestion q;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto want = wantIn(o->value(QLatin1String("want")));
            const auto known = sizeIn(o->value(QLatin1String("knownSize")));
            const auto witness = sizeIn(o->value(QLatin1String("witnessSize")));
            const QString by = o->value(QLatin1String("by")).toString();
            if (!id || !from || !want || !known || !witness) return std::nullopt;
            q.id = *id;
            q.fromUserId = *from;
            q.want = *want;
            q.knownSize = *known;
            q.witnessSize = *witness;
            if (by == QLatin1String("name")) {
                // A lookup by name is for a first contact: the bundle, nothing else.
                q.byName = true;
                q.name = o->value(QLatin1String("name")).toString();
                if (q.want != Want::Bundle || !o->value(QLatin1String("name")).isString() || !isLookupName(q.name)) return std::nullopt;
            } else if (by == QLatin1String("userId")) {
                const auto user = userIdIn(o->value(QLatin1String("userId")));
                if (!user) return std::nullopt;
                q.userId = *user;
            } else {
                return std::nullopt;
            }
            return q;
        }
    };

    /** @brief dm/keys-ans/v1: the answer to a key question. */
    struct KeysAnswer {
        enum class Status { Found, NotFound, RateLimited };

        QByteArray id;           ///< The question's.
        uint64_t toUserId = 0;   ///< Who asked.
        Status status = Status::NotFound;
        QJsonObject answer;      ///< Found: the local answer's fields, as the recipient's server signed them.
        std::optional<QList<QByteArray>> consistency;         ///< From knownSize to the answer's head, when asked and possible.
        uint64_t consistencyFrom = 0;
        std::optional<QList<QByteArray>> witnessConsistency;  ///< From witnessSize likewise.
        uint64_t witnessFrom = 0;

        static QString statusName(Status s) {
            switch (s) {
                case Status::Found:       return QStringLiteral("found");
                case Status::NotFound:    return QStringLiteral("notFound");
                case Status::RateLimited: return QStringLiteral("rateLimited");
            }
            return QString();
        }

        QByteArray toBody() const {
            QJsonObject o{ {"id", b64(id)}, {"toUserId", QString::number(toUserId)}, {"status", statusName(status)} };
            if (status == Status::Found) {
                o.insert(QStringLiteral("answer"), answer);
                if (consistency)
                    o.insert(QStringLiteral("consistency"), QJsonObject{ {"from", static_cast<qint64>(consistencyFrom)},
                                                                        {"proof", proofJson(*consistency)} });
                if (witnessConsistency)
                    o.insert(QStringLiteral("witnessConsistency"), QJsonObject{ {"from", static_cast<qint64>(witnessFrom)},
                                                                               {"proof", proofJson(*witnessConsistency)} });
            }
            return bodyOf(o);
        }

        static std::optional<KeysAnswer> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            KeysAnswer a;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto to = userIdIn(o->value(QLatin1String("toUserId")));
            const QString status = o->value(QLatin1String("status")).toString();
            if (!id || !to) return std::nullopt;
            a.id = *id;
            a.toUserId = *to;
            if (status == QLatin1String("notFound")) a.status = Status::NotFound;
            else if (status == QLatin1String("rateLimited")) a.status = Status::RateLimited;
            else if (status == QLatin1String("found")) a.status = Status::Found;
            else return std::nullopt;
            if (a.status != Status::Found) return a;

            if (!o->value(QLatin1String("answer")).isObject()) return std::nullopt;
            a.answer = o->value(QLatin1String("answer")).toObject();
            const auto readProof = [&](const char* key, std::optional<QList<QByteArray>>* proof, uint64_t* from) {
                const QJsonValue v = o->value(QLatin1String(key));
                if (v.isUndefined()) return true;
                if (!v.isObject()) return false;
                const auto f = sizeIn(v.toObject().value(QLatin1String("from")));
                const auto p = proofIn(v.toObject().value(QLatin1String("proof")));
                if (!f || !p) return false;
                *from = *f;
                *proof = *p;
                return true;
            };
            if (!readProof("consistency", &a.consistency, &a.consistencyFrom)
                || !readProof("witnessConsistency", &a.witnessConsistency, &a.witnessFrom))
                return std::nullopt;
            return a;
        }
    };

    /** @brief The first message of a remote request: one ciphertext per device of the recipient. */
    struct First {
        QByteArray sendId;
        qint64 timestampMs = 0;
        Envelope envelope;

        /** @brief As it crosses the link: the peer's keys only. */
        QJsonObject toLinkJson() const {
            return QJsonObject{ {"sendId", b64(sendId)}, {"timestamp", QString::number(timestampMs)}, {"body", envelope.bodyJson()},
                                {"keys", envelope.peerKeysJson()}, {"listVersion", static_cast<qint64>(envelope.listVersion)} };
        }

        /** @brief Reads it from a client's frame (@p withOwn) or a link item. */
        static std::optional<First> parse(const QJsonValue& v, bool withOwn, QString* error = nullptr) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            First f;
            const auto sendId = idIn(o.value(QLatin1String("sendId")));
            const auto ts = timestampIn(o.value(QLatin1String("timestamp")));
            if (!sendId || !ts) return std::nullopt;
            f.sendId = *sendId;
            f.timestampMs = *ts;
            const QString why = parseEnvelope(o, withOwn, &f.envelope);
            if (!why.isEmpty()) {
                if (error) *error = why;
                return std::nullopt;
            }
            // The recipient's devices only count as the first message's readers; at least one.
            if (f.envelope.devicesFor(false).isEmpty()) return std::nullopt;
            return f;
        }
    };

    /** @brief dm/req/v1: a request to open a conversation with one device of the recipient, or a device session. */
    struct RequestItem {
        QByteArray id;
        uint64_t fromUserId = 0;
        QString fromName;       ///< The sender's username on its server, as that server vouches; checked as a username here.
        QString fromDeviceId;
        uint64_t toUserId = 0;
        QString toDeviceId;
        bool device = false;
        QString ephemeralPublicKey;
        QString spkKeyId;
        QString opkKeyId;       ///< Empty when none.
        bool ephemeral = false;
        bool replaces = false;
        std::optional<First> first;

        QByteArray toBody() const {
            QJsonObject o{ {"id", b64(id)}, {"fromUserId", QString::number(fromUserId)}, {"fromName", fromName},
                           {"fromDeviceId", fromDeviceId}, {"toUserId", QString::number(toUserId)}, {"toDeviceId", toDeviceId},
                           {"device", device},
                           {"ephemeralPublicKey", ephemeralPublicKey}, {"spkKeyId", spkKeyId}, {"ephemeral", ephemeral},
                           {"replaces", replaces} };
            if (!opkKeyId.isEmpty()) o.insert(QStringLiteral("opkKeyId"), opkKeyId);
            if (first) o.insert(QStringLiteral("first"), first->toLinkJson());
            return bodyOf(o);
        }

        /**
         * @brief Reads the parts every request has, from a link item or (without ids of its own) a client's frame.
         * @return false for anything malformed.
         */
        static bool readCommon(const QJsonObject& o, RequestItem* r) {
            r->toDeviceId = o.value(QLatin1String("toDeviceId")).toString();
            r->ephemeralPublicKey = o.value(QLatin1String("ephemeralPublicKey")).toString();
            r->spkKeyId = o.value(QLatin1String("spkKeyId")).toString();
            const QJsonValue opk = o.value(QLatin1String("opkKeyId"));
            r->opkKeyId = opk.isString() ? opk.toString() : QString();
            if (!isDeviceId(r->toDeviceId) || !isBase64Of(r->ephemeralPublicKey, crypto_scalarmult_BYTES) || !isKeyId(r->spkKeyId))
                return false;
            if (!opk.isUndefined() && !isKeyId(r->opkKeyId)) return false;
            for (const char* flag : { "device", "ephemeral", "replaces" }) {
                const QJsonValue v = o.value(QLatin1String(flag));
                if (!v.isUndefined() && !v.isBool()) return false;
            }
            r->device = o.value(QLatin1String("device")).toBool(false);
            r->ephemeral = o.value(QLatin1String("ephemeral")).toBool(false);
            r->replaces = r->device && o.value(QLatin1String("replaces")).toBool(false);
            return true;
        }

        static std::optional<RequestItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            RequestItem r;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto to = userIdIn(o->value(QLatin1String("toUserId")));
            r.fromDeviceId = o->value(QLatin1String("fromDeviceId")).toString();
            r.fromName = o->value(QLatin1String("fromName")).toString();
            if (!id || !from || !to || !isDeviceId(r.fromDeviceId) || !readCommon(*o, &r)) return std::nullopt;

            // A name as this server would accept one for its own members, or nothing goes.
            if (!o->value(QLatin1String("fromName")).isString() || !isLookupName(r.fromName)) return std::nullopt;
            r.id = *id;
            r.fromUserId = *from;
            r.toUserId = *to;
            if (o->contains(QLatin1String("first"))) {
                // Only a person's request carries the first message.
                if (r.device) return std::nullopt;
                r.first = First::parse(o->value(QLatin1String("first")), false);
                if (!r.first) return std::nullopt;
            }
            return r;
        }
    };

    /** @brief dm/accept/v1 and dm/reject/v1 (reason KEYS) and dm/end/v1: a session control between two people. */
    struct ControlItem {
        QByteArray id;
        uint64_t fromUserId = 0;
        QString fromDeviceId;
        uint64_t toUserId = 0;
        QString toDeviceId;     ///< Accept and reject: the requesting device; empty for an end.
        QString fromName;       ///< Accept only: the accepter's username on its server.

        QByteArray toBody(const QString& itemKind) const {
            QJsonObject o{ {"id", b64(id)}, {"fromUserId", QString::number(fromUserId)}, {"fromDeviceId", fromDeviceId},
                           {"toUserId", QString::number(toUserId)} };
            if (itemKind != kind::End) o.insert(QStringLiteral("toDeviceId"), toDeviceId);
            if (itemKind == kind::Reject) o.insert(QStringLiteral("reason"), QStringLiteral("KEYS"));
            if (itemKind == kind::Accept) o.insert(QStringLiteral("fromName"), fromName);
            return bodyOf(o);
        }

        static std::optional<ControlItem> parse(const QByteArray& body, const QString& itemKind) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            ControlItem c;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto to = userIdIn(o->value(QLatin1String("toUserId")));
            c.fromDeviceId = o->value(QLatin1String("fromDeviceId")).toString();
            if (!id || !from || !to || !isDeviceId(c.fromDeviceId)) return std::nullopt;
            c.id = *id;
            c.fromUserId = *from;
            c.toUserId = *to;
            if (itemKind != kind::End) {
                c.toDeviceId = o->value(QLatin1String("toDeviceId")).toString();
                if (!isDeviceId(c.toDeviceId)) return std::nullopt;
            }
            // Only "the keys are gone" crosses: a person's no is silent.
            if (itemKind == kind::Reject && o->value(QLatin1String("reason")).toString() != QLatin1String("KEYS")) return std::nullopt;

            // An acceptance names who accepted, as a username this server would accept, or nothing goes.
            if (itemKind == kind::Accept) {
                c.fromName = o->value(QLatin1String("fromName")).toString();
                if (!o->value(QLatin1String("fromName")).isString() || !isLookupName(c.fromName)) return std::nullopt;
            }
            return c;
        }
    };

    /** @brief Bytes of one pushed file chunk on a link (17g-3, PlexusPeopleRules.h); the last chunk is shorter. */
    inline constexpr qint64 kFileChunkBytes = 2 * 1024 * 1024;

    /** @brief A file a message names (17g-3): pushed before it, as dm/file/v1 chunks. */
    struct FileRef {
        QByteArray fileId;   ///< 16 raw bytes: the sender's attachment id.
        qint64 size = 0;     ///< The blob's bytes.
        int count = 0;       ///< Its pushed chunks.

        QJsonObject toJson() const {
            return QJsonObject{ {"fileId", b64(fileId)}, {"size", static_cast<double>(size)}, {"count", count} };
        }

        static std::optional<FileRef> parse(const QJsonValue& v) {
            if (!v.isObject()) return std::nullopt;
            const QJsonObject o = v.toObject();
            const auto id = idIn(o.value(QLatin1String("fileId")));
            const auto size = plexus::wholeNumber(o.value(QLatin1String("size")), 1, kLargestSize);
            const auto count = plexus::wholeNumber(o.value(QLatin1String("count")), 1, 1 << 20);
            if (o.size() != 3 || !id || !size || !count) return std::nullopt;
            if (*count != (*size + kFileChunkBytes - 1) / kFileChunkBytes) return std::nullopt;
            return FileRef{ *id, *size, static_cast<int>(*count) };
        }
    };

    /** @brief dm/msg/v1: a message or an edit, with the recipient's device keys only. */
    struct MessageItem {
        QByteArray id;
        QByteArray sendId;
        uint64_t fromUserId = 0;
        QString fromDeviceId;
        uint64_t toUserId = 0;
        qint64 timestampMs = 0;
        Envelope envelope;
        QString edit;   ///< The edited message's id; empty for a send.
        QList<FileRef> files;   ///< 17g-3, "dm/v2" only: the files pushed before it, at most 10.

        QByteArray toBody() const {
            QJsonObject o{ {"id", b64(id)}, {"sendId", b64(sendId)}, {"fromUserId", QString::number(fromUserId)},
                           {"fromDeviceId", fromDeviceId}, {"toUserId", QString::number(toUserId)},
                           {"timestamp", QString::number(timestampMs)}, {"body", envelope.bodyJson()},
                           {"keys", envelope.peerKeysJson()}, {"listVersion", static_cast<qint64>(envelope.listVersion)} };
            if (!edit.isEmpty()) o.insert(QStringLiteral("edit"), edit);
            if (!files.isEmpty()) {
                QJsonArray named;
                for (const FileRef& f : files) named.append(f.toJson());
                o.insert(QStringLiteral("files"), named);
            }
            return bodyOf(o);
        }

        static std::optional<MessageItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            MessageItem m;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto sendId = idIn(o->value(QLatin1String("sendId")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto to = userIdIn(o->value(QLatin1String("toUserId")));
            const auto ts = timestampIn(o->value(QLatin1String("timestamp")));
            m.fromDeviceId = o->value(QLatin1String("fromDeviceId")).toString();
            if (!id || !sendId || !from || !to || !ts || !isDeviceId(m.fromDeviceId)) return std::nullopt;
            if (!parseEnvelope(*o, false, &m.envelope).isEmpty()) return std::nullopt;
            const QJsonValue edit = o->value(QLatin1String("edit"));
            if (!edit.isUndefined()) {
                m.edit = edit.toString();
                if (!edit.isString() || m.edit.isEmpty() || m.edit.size() > 32) return std::nullopt;
            }
            const QJsonValue files = o->value(QLatin1String("files"));
            if (!files.isUndefined()) {
                const QJsonArray named = files.toArray();
                if (!files.isArray() || named.isEmpty() || named.size() > 10) return std::nullopt;
                QSet<QByteArray> seen;
                for (const QJsonValue& v : named) {
                    const auto f = FileRef::parse(v);
                    if (!f || seen.contains(f->fileId)) return std::nullopt;
                    seen.insert(f->fileId);
                    m.files.append(*f);
                }
            }
            m.id = *id;
            m.sendId = *sendId;
            m.fromUserId = *from;
            m.toUserId = *to;
            m.timestampMs = *ts;
            return m;
        }
    };

    /** @brief One send the recipient's server took: dm/done/v1 carries a few. */
    struct Receipt {
        QByteArray sendId;
        uint64_t fromUserId = 0;  ///< The sender, at the server the receipt goes to.
        uint64_t toUserId = 0;    ///< The recipient, at the server that sends it.
    };

    inline QByteArray doneBody(const QByteArray& id, const QList<Receipt>& receipts) {
        QJsonArray list;
        for (const Receipt& r : receipts)
            list.append(QJsonObject{ {"sendId", b64(r.sendId)}, {"fromUserId", QString::number(r.fromUserId)},
                                     {"toUserId", QString::number(r.toUserId)} });
        return bodyOf(QJsonObject{ {"id", b64(id)}, {"receipts", list} });
    }

    inline std::optional<QList<Receipt>> parseDone(const QByteArray& body, QByteArray* id) {
        const auto o = objectIn(body);
        if (!o) return std::nullopt;
        const auto itemId = idIn(o->value(QLatin1String("id")));
        const QJsonValue list = o->value(QLatin1String("receipts"));
        if (!itemId || !list.isArray() || list.toArray().isEmpty() || list.toArray().size() > kMaxReceipts) return std::nullopt;
        QList<Receipt> out;
        for (const QJsonValue& v : list.toArray()) {
            const QJsonObject r = v.toObject();
            const auto sendId = idIn(r.value(QLatin1String("sendId")));
            const auto from = userIdIn(r.value(QLatin1String("fromUserId")));
            const auto to = userIdIn(r.value(QLatin1String("toUserId")));
            if (!v.isObject() || !sendId || !from || !to) return std::nullopt;
            out << Receipt{ *sendId, *from, *to };
        }
        *id = *itemId;
        return out;
    }

    /** @brief The errors a refusal may name: anything else is read as SERVER_ERROR. */
    inline QString refusalError(const QString& error) {
        static const QStringList known{ QStringLiteral("DEVICES_CHANGED"), QStringLiteral("NO_DM_SESSION"), QStringLiteral("NO_DEVICES"),
                                        QStringLiteral("RECIPIENT_OFFLINE_NO_MAILBOX"), QStringLiteral("MAILBOX_FULL"),
                                        QStringLiteral("RATE_LIMITED"), QStringLiteral("SERVER_ERROR"),
                                        QStringLiteral("FILE_TOO_LARGE"), QStringLiteral("FILE_MISSING") };
        return known.contains(error) ? error : QStringLiteral("SERVER_ERROR");
    }

    /** @brief dm/refused/v1: a send the recipient's server did not take. */
    struct RefusedItem {
        QByteArray id;
        QByteArray sendId;
        uint64_t fromUserId = 0;
        uint64_t toUserId = 0;
        QString error;
        std::optional<quint32> listVersion;

        QByteArray toBody() const {
            QJsonObject o{ {"id", b64(id)}, {"sendId", b64(sendId)}, {"fromUserId", QString::number(fromUserId)},
                           {"toUserId", QString::number(toUserId)}, {"error", error} };
            if (listVersion) o.insert(QStringLiteral("listVersion"), static_cast<qint64>(*listVersion));
            return bodyOf(o);
        }

        static std::optional<RefusedItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            RefusedItem r;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto sendId = idIn(o->value(QLatin1String("sendId")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto to = userIdIn(o->value(QLatin1String("toUserId")));
            if (!id || !sendId || !from || !to || !o->value(QLatin1String("error")).isString()) return std::nullopt;
            r.id = *id;
            r.sendId = *sendId;
            r.fromUserId = *from;
            r.toUserId = *to;
            r.error = refusalError(o->value(QLatin1String("error")).toString());
            if (o->contains(QLatin1String("listVersion"))) {
                const auto v = unsignedIn(o->value(QLatin1String("listVersion")));
                if (!v) return std::nullopt;
                r.listVersion = *v;
            }
            return r;
        }
    };

    /** @brief dm/devchg/v1: a person's device list changed; for those they talk with on the other side. */
    struct DevChangeItem {
        QByteArray id;
        uint64_t fromUserId = 0;
        QList<uint64_t> toUserIds;
        quint32 version = 0;

        QByteArray toBody() const {
            QJsonArray to;
            for (const uint64_t u : toUserIds) to.append(QString::number(u));
            return bodyOf(QJsonObject{ {"id", b64(id)}, {"fromUserId", QString::number(fromUserId)}, {"toUserIds", to},
                                       {"version", static_cast<qint64>(version)} });
        }

        static std::optional<DevChangeItem> parse(const QByteArray& body) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            DevChangeItem d;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto from = userIdIn(o->value(QLatin1String("fromUserId")));
            const auto version = unsignedIn(o->value(QLatin1String("version")), static_cast<quint32>(std::numeric_limits<qint32>::max()));
            const QJsonValue to = o->value(QLatin1String("toUserIds"));
            if (!id || !from || !version || !to.isArray() || to.toArray().isEmpty() || to.toArray().size() > kMaxNamedUsers)
                return std::nullopt;
            for (const QJsonValue& v : to.toArray()) {
                const auto u = userIdIn(v);
                if (!u) return std::nullopt;
                if (!d.toUserIds.contains(*u)) d.toUserIds << *u;
            }
            d.id = *id;
            d.fromUserId = *from;
            d.version = *version;
            return d;
        }
    };

    /** @brief keylog/head/v1: the sender's latest signed head. */
    inline QByteArray headBody(const QByteArray& id, const Sth& sth) {
        return bodyOf(QJsonObject{ {"id", b64(id)}, {"sth", sth.toJson()} });
    }

    inline std::optional<Sth> parseHead(const QByteArray& body) {
        const auto o = objectIn(body);
        if (!o || !idIn(o->value(QLatin1String("id")))) return std::nullopt;
        return sthIn(o->value(QLatin1String("sth")));
    }

    /** @brief keylog/cons-q/v1 and keylog/cons/v1: a consistency proof asked for, and given. */
    struct ConsItem {
        QByteArray id;
        uint64_t from = 0;
        uint64_t to = 0;
        std::optional<QList<QByteArray>> proof;  ///< The answer's; nothing in a question or a refusal.

        QByteArray questionBody() const {
            return bodyOf(QJsonObject{ {"id", b64(id)}, {"from", static_cast<qint64>(from)}, {"to", static_cast<qint64>(to)} });
        }

        QByteArray answerBody() const {
            QJsonObject o{ {"id", b64(id)}, {"from", static_cast<qint64>(from)}, {"to", static_cast<qint64>(to)} };
            if (proof) o.insert(QStringLiteral("proof"), proofJson(*proof));
            else o.insert(QStringLiteral("error"), QStringLiteral("OUT_OF_RANGE"));
            return bodyOf(o);
        }

        static std::optional<ConsItem> parse(const QByteArray& body, bool answer) {
            const auto o = objectIn(body);
            if (!o) return std::nullopt;
            ConsItem c;
            const auto id = idIn(o->value(QLatin1String("id")));
            const auto from = sizeIn(o->value(QLatin1String("from")));
            const auto to = sizeIn(o->value(QLatin1String("to")));
            if (!id || !from || !to || *from == 0 || *from >= *to) return std::nullopt;
            c.id = *id;
            c.from = *from;
            c.to = *to;
            if (answer && o->contains(QLatin1String("proof"))) {
                c.proof = proofIn(o->value(QLatin1String("proof")));
                if (!c.proof) return std::nullopt;
            }
            return c;
        }
    };

    // --- Frames to a member's device --------------------------------------------------------------------

    /**
     * @brief A message from a person on a linked server, as their device gets it (live or from the mailbox).
     *
     * MAGIC_DM_MESSAGE_RECEIVE with the remote form: fromServer (64 hex) and
     * the alias this server's operator gave that server, beside the fields a
     * local one has, and the send it was.
     */
    inline QJsonObject remoteReceiveFrame(const QString& server, const QString& alias, uint64_t fromUserId, const QString& fromDeviceId,
                                          qint64 timestampMs, const QJsonObject& body, const QJsonObject& key, const QString& sendId) {
        return QJsonObject{ {"fromServer", server}, {"alias", alias}, {"fromUserId", QString::number(fromUserId)},
                            {"fromDeviceId", fromDeviceId}, {"timestamp", QString::number(timestampMs)}, {"body", body},
                            {"key", key}, {"sendId", sendId} };
    }

    /** @brief A copy of one's own message to a person on a linked server, for one's other devices (MAGIC_DM_MESSAGE_SENT_COPY). */
    inline QJsonObject remoteCopyFrame(const QString& server, const QString& alias, uint64_t toUserId, const QString& fromDeviceId,
                                       qint64 timestampMs, const QJsonObject& body, const QJsonObject& key, const QString& sendId) {
        return QJsonObject{ {"toServer", server}, {"alias", alias}, {"toUserId", QString::number(toUserId)},
                            {"fromDeviceId", fromDeviceId}, {"timestamp", QString::number(timestampMs)}, {"body", body},
                            {"key", key}, {"sendId", sendId} };
    }

    // --- The gate ---------------------------------------------------------------------------------------

    /** @brief What this server holds of a pair (one of its members, a person on a linked server). */
    struct PairRow {
        bool exists = false;
        bool accepted = false;          ///< Otherwise requested.
        bool requestedByLocal = false;  ///< This server's member asked (wrote first).
    };

    /** @brief Whether a member's "requests from other servers" lets a remote person through: on, or a pair the member began or accepted. */
    inline bool requestsAllow(bool requestsOn, const PairRow& row) {
        return requestsOn || (row.exists && (row.accepted || row.requestedByLocal));
    }

    /**
     * @brief Whether a key question about one of this server's members is answered, or answered as not found.
     *
     * Not found is one answer, byte for byte, for a name nobody has, a
     * banned account, a member who takes no requests from other servers,
     * and (by id) a person with whom the asker has no pair at all: a
     * stranger can neither tell who exists nor walk the ids.
     */
    inline bool keysAnswered(bool byName, bool memberExists, bool requestsOn, const PairRow& row) {
        if (!memberExists) return false;
        if (!byName && !row.exists) return false;
        return requestsAllow(requestsOn, row);
    }

    /** @brief Whether an answer may spend one-time prekeys: only for a pair already accepted, never for a stranger. */
    inline bool mayGiveOneTimeKeys(const PairRow& row) { return row.exists && row.accepted; }

    /** @brief Whether a request from a remote person reaches the member: else it is dropped without a word. */
    inline bool requestDelivered(bool device, bool memberExists, bool requestsOn, const PairRow& row) {
        if (!memberExists) return false;
        if (device) return row.exists && row.accepted;
        return requestsAllow(requestsOn, row);
    }

    /** @brief Whether a receipt or a refusal may become a status for this pair: one the member began or accepted. */
    inline bool receiptsAllowed(const PairRow& row) { return row.exists && (row.accepted || row.requestedByLocal); }

    /** @brief Whether "the keys are gone" may reach the member: a pair the member began or accepted, as locally. */
    inline bool rejectAllowed(const PairRow& row) { return receiptsAllowed(row); }

    /** @brief Whether an incoming person's request meets the member's own open request: the two become one, accepted. */
    inline bool requestsCross(const PairRow& row) { return row.exists && !row.accepted && row.requestedByLocal; }

    /** @brief Whether a member's request meets the remote person's open one: accepted on this side. */
    inline bool requestMeetsTheirs(const PairRow& row) { return row.exists && !row.accepted && !row.requestedByLocal; }

    /** @brief Whether a remote accept is for a request this server's member made. */
    inline bool acceptTaken(const PairRow& row) { return row.exists && !row.accepted && row.requestedByLocal; }

    /** @brief Whether a member may accept a remote request: one the remote person made, not answered yet. */
    inline bool mayAccept(const PairRow& row) { return row.exists && !row.accepted && !row.requestedByLocal; }

    /** @brief Whether messages may cross for a pair: accepted on this side. */
    inline bool messagesAllowed(const PairRow& row) { return row.exists && row.accepted; }

}
