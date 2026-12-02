/**
 * @file PlexusWire.h
 * @brief The payloads of the link frames (0x1C, protocol 59), read strictly and written alike on both ends.
 *
 * LINK_HELLO and LINK_HELLO_RESPONSE carry {serverKey, nonce, signature,
 * linkVersions: [min, max], features, maxAttachmentMb, epoch, limits:
 * {itemsPerSecond, mbPerMinute}}: the dialer's
 * signature over its own nonce, the answerer's over the dialer's; epoch names the sender's queue towards the other server, so a side
 * that removed and added the link again is told apart from one that did not
 * (PlexusLinks.h). Anything that does not read as one is refused whole: the
 * connection then closes as for a malformed frame.
 */

#pragma once

#include "src/rules/plexus/PlexusRules.h"

#include <sodium.h>

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>
#include <QStringList>

#include <cmath>
#include <optional>

namespace synapsys::services::plexus {

    /** @brief The most a hello may say the other server takes as one file, in MB. */
    inline constexpr int kMaxAnnouncedAttachmentMb = 4096;

    /** @brief Base64 that decodes to exactly @p bytes bytes, or nothing. */
    inline std::optional<QByteArray> exactBase64(const QJsonValue& v, int bytes) {
        if (!v.isString()) return std::nullopt;
        const QString text = v.toString();
        if (text.size() > (bytes / 3 + 2) * 4) return std::nullopt;

        const auto decoded = QByteArray::fromBase64Encoding(text.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || decoded.decoded.size() != bytes) return std::nullopt;
        return decoded.decoded;
    }

    /** @brief A whole number in [low, high], as JSON has numbers; nothing for anything else. */
    inline std::optional<qint64> wholeNumber(const QJsonValue& v, qint64 low, qint64 high) {
        if (!v.isDouble()) return std::nullopt;
        const double d = v.toDouble();
        if (!std::isfinite(d) || d != std::floor(d) || d < static_cast<double>(low) || d > static_cast<double>(high)) return std::nullopt;
        return static_cast<qint64>(d);
    }

    /** @brief What one side says in its hello. */
    struct Hello {
        QByteArray serverKey;      ///< Its identity key, 32 bytes.
        QByteArray nonce;          ///< 32 random bytes the other side signs over.
        QByteArray signature;      ///< Over plexusLinkMessage() by serverKey, 64 bytes.
        int versionMin = 0;
        int versionMax = 0;
        QStringList features;
        int maxAttachmentMb = 0;
        QByteArray epoch;          ///< Its queue epoch, 16 bytes.
        int itemsPerSecond = 0;    ///< limits.itemsPerSecond: the items a second it takes in.
        int mbPerMinute = 0;       ///< limits.mbPerMinute: the item MB a minute it takes in.
    };

    /**
     * @brief Reads a hello or its response; both carry a signature, which @p withSignature requires.
     * @return It, or nothing when any field is missing, of the wrong size or out of range.
     */
    inline std::optional<Hello> parseHello(const QJsonObject& o, bool withSignature) {
        Hello h;

        const auto key = exactBase64(o.value(QStringLiteral("serverKey")), crypto_sign_PUBLICKEYBYTES);
        const auto nonce = exactBase64(o.value(QStringLiteral("nonce")), kNonceBytes);
        const auto epoch = exactBase64(o.value(QStringLiteral("epoch")), kEpochBytes);
        if (!key || !nonce || !epoch) return std::nullopt;
        h.serverKey = *key;
        h.nonce = *nonce;
        h.epoch = *epoch;

        if (withSignature) {
            const auto sig = exactBase64(o.value(QStringLiteral("signature")), crypto_sign_BYTES);
            if (!sig) return std::nullopt;
            h.signature = *sig;
        }

        const QJsonArray versions = o.value(QStringLiteral("linkVersions")).toArray();
        if (versions.size() != 2) return std::nullopt;
        const auto low = wholeNumber(versions.at(0), 1, 65535);
        const auto high = wholeNumber(versions.at(1), 1, 65535);
        if (!low || !high || *low > *high) return std::nullopt;
        h.versionMin = static_cast<int>(*low);
        h.versionMax = static_cast<int>(*high);

        const QJsonValue features = o.value(QStringLiteral("features"));
        if (!features.isArray() || features.toArray().size() > kMaxFeatures) return std::nullopt;
        for (const QJsonValue& f : features.toArray()) {
            if (!f.isString() || f.toString().size() > kMaxFeatureLength || !validKind(f.toString())) return std::nullopt;
            if (!h.features.contains(f.toString())) h.features << f.toString();
        }

        const auto mb = wholeNumber(o.value(QStringLiteral("maxAttachmentMb")), 0, kMaxAnnouncedAttachmentMb);
        if (!mb) return std::nullopt;
        h.maxAttachmentMb = static_cast<int>(*mb);

        // What it takes in, which the other side paces its items to.
        const QJsonObject limits = o.value(QStringLiteral("limits")).toObject();
        const auto items = wholeNumber(limits.value(QStringLiteral("itemsPerSecond")), 1, kLinkRateCeiling);
        const auto perMinute = wholeNumber(limits.value(QStringLiteral("mbPerMinute")), 1, kLinkMbPerMinCeiling);
        if (!items || !perMinute) return std::nullopt;
        h.itemsPerSecond = static_cast<int>(*items);
        h.mbPerMinute = static_cast<int>(*perMinute);

        return h;
    }

    /** @brief Writes a hello as parseHello() reads it; the signature only when there is one. */
    inline QJsonObject helloJson(const Hello& h) {
        QJsonObject o{
            {"serverKey", QString::fromLatin1(h.serverKey.toBase64())},
            {"nonce", QString::fromLatin1(h.nonce.toBase64())},
            {"linkVersions", QJsonArray{ h.versionMin, h.versionMax }},
            {"features", QJsonArray::fromStringList(h.features)},
            {"maxAttachmentMb", h.maxAttachmentMb},
            {"epoch", QString::fromLatin1(h.epoch.toBase64())},
            {"limits", QJsonObject{ {"itemsPerSecond", h.itemsPerSecond}, {"mbPerMinute", h.mbPerMinute} }},
        };
        if (!h.signature.isEmpty()) o.insert(QStringLiteral("signature"), QString::fromLatin1(h.signature.toBase64()));
        return o;
    }

    /** @brief Whether @p signature by @p key is good over @p message. */
    inline bool verifySignature(const QByteArray& key, const QByteArray& signature, const QByteArray& message) {
        return key.size() == crypto_sign_PUBLICKEYBYTES && signature.size() == crypto_sign_BYTES
            && crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(signature.constData()),
                                           reinterpret_cast<const unsigned char*>(message.constData()),
                                           static_cast<unsigned long long>(message.size()),
                                           reinterpret_cast<const unsigned char*>(key.constData())) == 0;
    }

    /** @return @p n random bytes. */
    inline QByteArray randomBytes(int n) {
        QByteArray out(n, '\0');
        randombytes_buf(out.data(), static_cast<size_t>(n));
        return out;
    }

}
