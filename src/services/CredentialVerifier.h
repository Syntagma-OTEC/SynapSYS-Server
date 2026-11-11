/**
 * @file CredentialVerifier.h
 * @brief What the server keeps of a login credential, and the known-device cookie.
 *
 * The client sends an Argon2id credential (MODERATE since protocol 53), salted with
 * the server's identity key, never the password. The server keeps a keyed BLAKE2b of
 * it, "k1:" + hex, under a key derived from the data key: a check costs microseconds,
 * so many addresses cannot fill the hash slots, and a copy of the database without
 * the key is no help in guessing. Accounts from before keep their "$argon2" hash of
 * the old credential until their next login converts them (see AuthHandler).
 *
 * A known-device cookie is handed to a device after a password login. It is not a
 * credential: it only lets that device's next password check skip the per-network
 * budget that strangers share, so a flood of them never locks a member out.
 */

#pragma once

#include "FieldCipher.h"
#include "../network/SecureProtocol.h"

#include <sodium.h>

#include <QByteArray>
#include <QDateTime>
#include <QString>
#include <QtEndian>

#include <cstring>
#include <optional>
#include <shared_mutex>
#include <stdexcept>

namespace synapsys::auth {

    namespace verifier_detail {
        /** @brief crypto_kdf context of everything here: exactly eight characters, never changed. */
        constexpr char kContext[crypto_kdf_CONTEXTBYTES + 1] = "SynCreds";
        constexpr uint64_t kVerifierSubkey = 1;
        constexpr uint64_t kCookieSubkey   = 2;

        /**
         * @brief The two keys, derived once at start (prepareKeys()) and kept in locked memory.
         *
         * The data key itself is forgotten once the server is up; these stay
         * until Second Apoptosis wipes them (wipeKeys()).
         */
        struct Keys {
            std::shared_mutex mutex;
            unsigned char* bytes = nullptr;  ///< Verifier key, then cookie key; null before prepareKeys().
            bool wiped = false;
        };
        inline Keys& keys() { static Keys k; return k; }

        /** @brief A keyed BLAKE2b-256 of @p message under the subkey, empty without a key. */
        inline QByteArray keyed(uint64_t subkey, const QByteArray& message) {
            constexpr size_t n = services::FieldCipher::kKeyBytes;
            unsigned char derived[n];
            const unsigned char* key = nullptr;

            std::shared_lock<std::shared_mutex> lock(keys().mutex);
            if (keys().wiped) return {};
            if (keys().bytes) {
                key = keys().bytes + (subkey == kVerifierSubkey ? 0 : n);
            } else {
                // Before prepareKeys(), straight from the data key: tests, and the start itself.
                if (!services::FieldCipher::deriveFromDataKey(kContext, subkey, derived)) return {};
                key = derived;
            }
            QByteArray out(crypto_generichash_BYTES, 0);
            crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                               reinterpret_cast<const unsigned char*>(message.constData()), message.size(), key, n);
            sodium_memzero(derived, sizeof(derived));
            return out;
        }

        inline QByteArray verifierInput(const QString& accountId, const QString& credentialHex) {
            QByteArray in = QByteArrayLiteral("SynapSYS-credential-v1");
            network::appendFramed(in, accountId.toUpper().toLatin1());
            network::appendFramed(in, QByteArray::fromHex(credentialHex.toLatin1()));
            return in;
        }
    }

    /**
     * @brief Derives and keeps the keys while the data key is still there; call once at start.
     * @return false without a data key.
     */
    inline bool prepareKeys() {
        constexpr size_t n = services::FieldCipher::kKeyBytes;
        auto& k = verifier_detail::keys();
        std::unique_lock<std::shared_mutex> lock(k.mutex);
        if (k.bytes) return true;
        auto* bytes = static_cast<unsigned char*>(sodium_malloc(2 * n));
        if (!bytes) return false;
        if (!services::FieldCipher::deriveFromDataKey(verifier_detail::kContext, verifier_detail::kVerifierSubkey, bytes)
            || !services::FieldCipher::deriveFromDataKey(verifier_detail::kContext, verifier_detail::kCookieSubkey, bytes + n)) {
            sodium_free(bytes);
            return false;
        }
        sodium_mprotect_readonly(bytes);
        k.bytes = bytes;
        return true;
    }

    /** @brief Second Apoptosis: the keys are gone, and nothing is checked or issued any more. */
    inline void wipeKeys() {
        auto& k = verifier_detail::keys();
        std::unique_lock<std::shared_mutex> lock(k.mutex);
        k.wiped = true;
        if (k.bytes) {
            sodium_free(k.bytes);  // Zeroed as it is freed.
            k.bytes = nullptr;
        }
    }

    /** @brief Whether Second Apoptosis wiped the keys: from then on no credential opens anything. */
    inline bool keysWiped() {
        auto& k = verifier_detail::keys();
        std::shared_lock<std::shared_mutex> lock(k.mutex);
        return k.wiped;
    }

    /** @brief The prefix of a keyed verifier. */
    inline const QString kVerifierPrefix = QStringLiteral("k1:");

    /** @brief Whether @p stored is a keyed verifier. */
    inline bool isKeyedVerifier(const QString& stored) { return stored.startsWith(kVerifierPrefix); }

    /** @brief Whether @p stored is an Argon2 hash from before protocol 53. */
    inline bool isLegacyHash(const QString& stored) { return stored.startsWith(QLatin1String("$argon2")); }

    /**
     * @brief What is kept of @p credentialHex for the account @p accountId.
     * @throws std::runtime_error without a data key.
     */
    inline QString keyedVerifier(const QString& accountId, const QString& credentialHex) {
        const QByteArray mac = verifier_detail::keyed(verifier_detail::kVerifierSubkey,
                                                      verifier_detail::verifierInput(accountId, credentialHex));
        if (mac.isEmpty()) throw std::runtime_error("No data key to keep a credential under");
        return kVerifierPrefix + QString::fromLatin1(mac.toHex());
    }

    /**
     * @brief Whether @p credentialHex is what @p stored, a keyed verifier, was made from.
     *
     * The same work for every input, a match or not, and false for anything else stored.
     */
    inline bool keyedMatches(const QString& stored, const QString& accountId, const QString& credentialHex) {
        const QByteArray mac = verifier_detail::keyed(verifier_detail::kVerifierSubkey,
                                                      verifier_detail::verifierInput(accountId, credentialHex));
        const QByteArray want = isKeyedVerifier(stored) ? QByteArray::fromHex(stored.mid(kVerifierPrefix.size()).toLatin1())
                                                        : QByteArray(crypto_generichash_BYTES, 0);
        if (mac.size() != crypto_generichash_BYTES || want.size() != crypto_generichash_BYTES) return false;
        return sodium_memcmp(mac.constData(), want.constData(), crypto_generichash_BYTES) == 0 && isKeyedVerifier(stored);
    }

    // --- The known-device cookie ---------------------------------------------------------

    /** @brief How long a known-device cookie is honoured. */
    constexpr qint64 kKnownDeviceMs = 90LL * 24 * 60 * 60 * 1000;

    namespace verifier_detail {
        constexpr int kDeviceBytes = 16;
        constexpr int kEpochBytes = 8;
        constexpr int kPayloadBytes = 8 + 8 + kDeviceBytes + kEpochBytes;

        inline QByteArray cookieMac(const QByteArray& payload) {
            QByteArray in = QByteArrayLiteral("SynapSYS-known-device-v1");
            network::appendFramed(in, payload);
            return keyed(kCookieSubkey, in);
        }

        /** @brief What a cookie remembers of the password it was handed out under. */
        inline QByteArray epochOf(const QString& storedPassword) {
            QByteArray in = QByteArrayLiteral("SynapSYS-known-device-epoch-v1");
            network::appendFramed(in, storedPassword.toUtf8());
            return keyed(kCookieSubkey, in).left(kEpochBytes);
        }
    }

    /**
     * @brief A cookie for a device that has just logged in to @p userId with its password.
     * @param storedPassword What the account keeps of its password now: a change, a
     *        revocation or a recovery makes every cookie handed out before useless.
     * @return Empty without a key.
     */
    inline QString issueKnownDevice(uint64_t userId, const QString& storedPassword) {
        const QByteArray epoch = verifier_detail::epochOf(storedPassword);
        if (epoch.size() != verifier_detail::kEpochBytes) return {};

        QByteArray payload(verifier_detail::kPayloadBytes, 0);
        qToBigEndian<quint64>(userId, payload.data());
        qToBigEndian<qint64>(QDateTime::currentMSecsSinceEpoch(), payload.data() + 8);
        randombytes_buf(payload.data() + 16, verifier_detail::kDeviceBytes);
        memcpy(payload.data() + 16 + verifier_detail::kDeviceBytes, epoch.constData(), verifier_detail::kEpochBytes);
        const QByteArray mac = verifier_detail::cookieMac(payload);
        if (mac.isEmpty()) return {};
        const auto b64 = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;
        return QStringLiteral("kd1.") + QString::fromLatin1(payload.toBase64(b64)) + QLatin1Char('.')
             + QString::fromLatin1(mac.toBase64(b64));
    }

    /**
     * @struct KnownDevice
     * @brief A cookie as read: this server's, still honoured. Which account and password it is for is checked by isFor().
     */
    struct KnownDevice {
        uint64_t userId = 0;
        QString device;   ///< The device's random id, as hex.
        QByteArray epoch;

        /** @brief Whether it was handed out to @p userId under the password it keeps now. */
        bool isFor(uint64_t account, const QString& storedPassword) const {
            const QByteArray want = verifier_detail::epochOf(storedPassword);
            return userId != 0 && account == userId && want.size() == epoch.size()
                && sodium_memcmp(want.constData(), epoch.constData(), epoch.size()) == 0;
        }
    };

    /**
     * @brief Reads @p cookie, if it is this server's and still honoured.
     *
     * Only a cookie with this server's MAC gets this far, so what it names is
     * worth a look in the database; isFor() then says whether it is the account
     * being logged in to, under its present password.
     */
    inline std::optional<KnownDevice> readKnownDevice(const QString& cookie) {
        if (cookie.size() > 160 || !cookie.startsWith(QLatin1String("kd1."))) return std::nullopt;
        const QStringList parts = cookie.split(QLatin1Char('.'));
        if (parts.size() != 3) return std::nullopt;

        const auto b64 = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;
        const auto payloadRead = QByteArray::fromBase64Encoding(parts[1].toLatin1(), b64 | QByteArray::AbortOnBase64DecodingErrors);
        const auto macRead = QByteArray::fromBase64Encoding(parts[2].toLatin1(), b64 | QByteArray::AbortOnBase64DecodingErrors);
        if (!payloadRead || !macRead) return std::nullopt;
        const QByteArray& payload = payloadRead.decoded;
        const QByteArray& mac = macRead.decoded;
        if (payload.size() != verifier_detail::kPayloadBytes || mac.size() != crypto_generichash_BYTES) return std::nullopt;

        const QByteArray want = verifier_detail::cookieMac(payload);
        if (want.size() != mac.size() || sodium_memcmp(want.constData(), mac.constData(), want.size()) != 0) return std::nullopt;

        KnownDevice known;
        known.userId = qFromBigEndian<quint64>(payload.constData());
        const qint64 issued = qFromBigEndian<qint64>(payload.constData() + 8);
        const qint64 age = QDateTime::currentMSecsSinceEpoch() - issued;
        if (known.userId == 0 || age < 0 || age > kKnownDeviceMs) return std::nullopt;

        known.device = QString::fromLatin1(payload.mid(16, verifier_detail::kDeviceBytes).toHex());
        known.epoch = payload.mid(16 + verifier_detail::kDeviceBytes, verifier_detail::kEpochBytes);
        return known;
    }

} // namespace synapsys::auth
