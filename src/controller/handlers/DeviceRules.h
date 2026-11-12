/**
 * @file DeviceRules.h
 * @brief The rules of linked devices that need no database: shapes, the list's rules, and which frames a connection may send.
 * @author SashexSRB
 *
 * Header-only and free of server state, so each rule is tested on its own
 * (tests/tst_devicerules.cpp). The handlers read what they need from the
 * database and the connection, then ask these.
 *
 * One account runs on up to MAX_DEVICES devices that share its identity key.
 * Which devices those are is a list the identity key signs: the server keeps
 * it, checks the signature, and cannot add a device to it. Each device also
 * has a key of its own, and its id is that key's hash: a connection names its
 * device by proving it holds the key (MAGIC_DEVICE_HELLO).
 */

#pragma once

#include "../../model/DeviceState.h"
#include "../../network/SecureProtocol.h"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <limits>
#include <optional>
#include <sodium.h>

namespace synapsys::controller::devices {

    using model::DeviceState;

    /** @brief Most devices one account may have, whatever MAX_DEVICES says. */
    inline constexpr int kDeviceCeiling = 5;

    /** @brief Largest body of a direct message, decoded: 96 KiB. */
    inline constexpr int kMaxBodyBytes = 96 * 1024;

    /** @brief Largest sealed message key for one device, decoded. */
    inline constexpr int kMaxKeyCiphertextBytes = 256;

    /**
     * @brief MAX_DEVICES as configured, held to 1..kDeviceCeiling.
     * @param configured The .env value.
     * @return How many devices one account may have.
     */
    inline int maxDevicesFrom(int configured) { return std::clamp(configured, 1, kDeviceCeiling); }

    /** @brief Bytes of a device id: a 16-byte hash of the device's own key. */
    inline constexpr int kDeviceIdBytes = 16;

    /**
     * @brief Whether @p s is a device id: 32 lower-case hex digits, the 16-byte hash deviceIdOf() makes.
     * @param s What the client sent.
     * @return true for a well-formed id.
     */
    inline bool isDeviceId(const QString& s) {
        if (s.size() != 32) return false;
        for (const QChar c : s)
            if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return false;
        return true;
    }

    /**
     * @brief Whether @p s is base64 that decodes to exactly @p bytes bytes.
     * @param s What the client sent.
     * @param bytes The length a key or signature has.
     */
    inline bool isBase64Of(const QString& s, int bytes) {
        if (s.isEmpty() || s.size() > 4 * ((bytes + 2) / 3) + 4) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && decoded.decoded.size() == bytes;
    }

    /**
     * @brief Whether @p s is base64 of 1..@p maxBytes bytes.
     * @param s What the client sent.
     * @param maxBytes The most it may decode to.
     */
    inline bool isBase64UpTo(const QString& s, int maxBytes) {
        if (s.isEmpty() || s.size() > 4 * ((maxBytes + 2) / 3)) return false;
        const auto decoded = QByteArray::fromBase64Encoding(s.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        return decoded && !decoded.decoded.isEmpty() && decoded.decoded.size() <= maxBytes;
    }

    /**
     * @brief A count or version the client sent, as a number or a string of digits.
     * @param v The value.
     * @param max The largest accepted.
     * @return The number, or nothing if it is neither, negative, fractional or too large.
     */
    inline std::optional<quint32> unsignedIn(const QJsonValue& v, quint32 max = std::numeric_limits<quint32>::max()) {
        if (v.isDouble()) {
            const double d = v.toDouble();
            if (d < 0 || d > max || d != static_cast<double>(static_cast<quint64>(d))) return std::nullopt;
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

    /**
     * @brief Device ids from a JSON array: every one well-formed, none twice.
     * @param v The array.
     * @param out Filled with the ids, sorted.
     * @return false for anything else, an empty array included.
     */
    inline bool deviceIdsIn(const QJsonValue& v, QStringList* out) {
        out->clear();
        if (!v.isArray()) return false;
        const QJsonArray array = v.toArray();
        if (array.isEmpty() || array.size() > 64) return false;
        QSet<QString> seen;
        for (const QJsonValue& e : array) {
            const QString id = e.toString();
            if (!e.isString() || !isDeviceId(id) || seen.contains(id)) return false;
            seen.insert(id);
            out->append(id);
        }
        out->sort();
        return true;
    }

    // --- Naming a device ----------------------------------------------------------

    /**
     * @brief The id of the device whose own Ed25519 key is @p devicePublicKey.
     *
     * Lower-case hex of BLAKE2b (crypto_generichash, no key) with a 16-byte
     * output, over "SynapSYS/dm/device-id/v1" followed by the 32-byte key.
     * The client makes its id the same way, so an id names one key only.
     *
     * @param devicePublicKey The device's Ed25519 public key, 32 bytes.
     * @return The id, or empty for a key of another length.
     */
    inline QString deviceIdOf(const QByteArray& devicePublicKey) {
        if (devicePublicKey.size() != crypto_sign_PUBLICKEYBYTES) return QString();

        const QByteArray input = QByteArrayLiteral("SynapSYS/dm/device-id/v1") + devicePublicKey;
        QByteArray hash(kDeviceIdBytes, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(hash.data()), static_cast<size_t>(hash.size()),
                           reinterpret_cast<const unsigned char*>(input.constData()), static_cast<unsigned long long>(input.size()),
                           nullptr, 0);
        return QString::fromLatin1(hash.toHex());
    }

    /** @brief A device naming itself, as MAGIC_DEVICE_HELLO carries it. */
    struct Hello {
        QString deviceId;     ///< The device, the hash of devicePublicKey.
        QByteArray devicePublicKey; ///< The device's own Ed25519 key, 32 bytes.
        QByteArray signature; ///< The device key's signature over deviceHelloMessage(), 64 bytes.
    };

    /**
     * @brief Reads a hello: {deviceId, devicePub, signature}.
     *
     * An id that is not the hash of the key sent is refused like any other
     * malformed hello; the signature is checked by helloSignatureValid().
     *
     * @param obj The request.
     * @param out Filled when it reads.
     * @return Empty when it reads; INVALID_FORMAT otherwise.
     */
    inline QString parseHello(const QJsonObject& obj, Hello* out) {
        out->deviceId = obj.value("deviceId").toString();
        const QString devicePub = obj.value("devicePub").toString();
        const QString signature = obj.value("signature").toString();
        if (!isDeviceId(out->deviceId) || !isBase64Of(devicePub, crypto_sign_PUBLICKEYBYTES)
            || !isBase64Of(signature, crypto_sign_BYTES))
            return QStringLiteral("INVALID_FORMAT");

        out->devicePublicKey = QByteArray::fromBase64(devicePub.toLatin1());
        out->signature = QByteArray::fromBase64(signature.toLatin1());
        if (deviceIdOf(out->devicePublicKey) != out->deviceId) return QStringLiteral("INVALID_FORMAT");
        return QString();
    }

    /**
     * @brief Whether the device's own key signed this connection's nonce for this account and server.
     * @param hello The hello, read.
     * @param serverIdentityKey This server's Ed25519 identity key.
     * @param userId The account's decimal id.
     * @param nonce The nonce this connection was handed and has not spent; empty for none, which nothing matches.
     */
    inline bool helloSignatureValid(const Hello& hello, const QByteArray& serverIdentityKey, const QByteArray& userId,
                                    const QByteArray& nonce) {
        if (nonce.isEmpty() || hello.devicePublicKey.size() != crypto_sign_PUBLICKEYBYTES
            || hello.signature.size() != crypto_sign_BYTES)
            return false;

        const QByteArray message = network::deviceHelloMessage(serverIdentityKey, userId, hello.deviceId.toLatin1(), nonce);
        return crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(hello.signature.constData()),
                                           reinterpret_cast<const unsigned char*>(message.constData()),
                                           static_cast<unsigned long long>(message.size()),
                                           reinterpret_cast<const unsigned char*>(hello.devicePublicKey.constData())) == 0;
    }

    // --- The list --------------------------------------------------------------

    /** @brief A device list as MAGIC_DEVICE_LIST_PUBLISH carries it. */
    struct ListPublish {
        quint32 version = 0;     ///< The new version.
        QStringList devices;     ///< The new list, sorted.
        QByteArray signature;    ///< The identity key's signature over deviceListMessage().
        bool hasRemoved = false; ///< Whether "removed" was sent.
        QStringList removed;     ///< The devices it says leave, sorted.
    };

    /**
     * @brief Reads a publish request.
     * @param obj The request.
     * @param maxDevices MAX_DEVICES.
     * @param out Filled when it reads.
     * @return Empty when it reads; INVALID_FORMAT, or TOO_MANY_DEVICES for a list longer than allowed.
     */
    inline QString parseListPublish(const QJsonObject& obj, int maxDevices, ListPublish* out) {
        const auto version = unsignedIn(obj.value("version"), static_cast<quint32>(std::numeric_limits<qint32>::max()));
        if (!version || *version == 0) return QStringLiteral("INVALID_FORMAT");
        out->version = *version;

        if (!deviceIdsIn(obj.value("devices"), &out->devices)) return QStringLiteral("INVALID_FORMAT");
        if (out->devices.size() > maxDevices) return QStringLiteral("TOO_MANY_DEVICES");

        const QString signature = obj.value("signature").toString();
        if (!isBase64Of(signature, crypto_sign_BYTES)) return QStringLiteral("INVALID_FORMAT");
        out->signature = QByteArray::fromBase64(signature.toLatin1());

        out->hasRemoved = obj.contains("removed");
        out->removed.clear();
        if (out->hasRemoved) {
            const QJsonValue removed = obj.value("removed");
            // An empty array says nothing leaves, which is allowed.
            if (removed.isArray() && removed.toArray().isEmpty()) return QString();
            if (!deviceIdsIn(removed, &out->removed)) return QStringLiteral("INVALID_FORMAT");
        }
        return QString();
    }

    /** @brief The list the server has on file for an account. */
    struct StoredList {
        bool found = false;   ///< false while the account has none.
        quint32 version = 0;  ///< Its version.
        QStringList devices;  ///< Its devices, sorted.
    };

    /**
     * @brief Whether a publish may replace what is on file, leaving the signature aside.
     *
     * The next version only; a device in "first" may publish version 1 of
     * exactly itself, and a linked one must be in the list on file now (it
     * may have been removed since it said hello) and stay in the new one, as
     * no device removes itself. What leaves has to be said, and said exactly.
     *
     * @param publish The request, read.
     * @param stored What is on file.
     * @param caller The publishing connection's state.
     * @param self The publishing connection's device.
     * @param removed Filled with the devices that leave, sorted.
     * @return Empty when it may; STALE_VERSION, NOT_ALLOWED or INVALID_FORMAT.
     */
    inline QString checkListPublish(const ListPublish& publish, const StoredList& stored, DeviceState caller,
                                    const QString& self, QStringList* removed) {
        removed->clear();

        const quint32 next = stored.found ? stored.version + 1 : 1;
        if (publish.version != next) return QStringLiteral("STALE_VERSION");

        if (caller == DeviceState::First) {
            if (stored.found) return QStringLiteral("STALE_VERSION");
            if (publish.devices != QStringList{ self }) return QStringLiteral("NOT_ALLOWED");
        } else if (caller == DeviceState::Linked) {
            if (!stored.found || !stored.devices.contains(self) || !publish.devices.contains(self))
                return QStringLiteral("NOT_ALLOWED");
        } else {
            return QStringLiteral("NOT_ALLOWED");
        }

        for (const QString& id : stored.devices)
            if (!publish.devices.contains(id)) removed->append(id);
        removed->sort();

        if (publish.hasRemoved ? publish.removed != *removed : !removed->isEmpty()) return QStringLiteral("INVALID_FORMAT");
        return QString();
    }

    /**
     * @brief Whether a hello answer in @p state tells when each of the account's devices was last active.
     *
     * Only ever the caller's own account. A linked device shows it beside
     * each device; one recovering with a backup code into a full list picks
     * by it which device makes room (17d-3). A first device has no list.
     */
    inline bool helloCarriesLastActive(DeviceState state) {
        return state == DeviceState::Linked || state == DeviceState::Unlinked;
    }

    /**
     * @brief The ids as deviceListMessage() frames them.
     * @param devices Sorted ids.
     */
    inline QList<QByteArray> idBytes(const QStringList& devices) {
        QList<QByteArray> out;
        out.reserve(devices.size());
        for (const QString& id : devices) out.append(id.toLatin1());
        return out;
    }

    /**
     * @brief Whether the account's identity key signed this list for this server.
     * @param signPublicKeyB64 users.dm_sign_public_key, base64.
     * @param serverIdentityKey This server's Ed25519 identity key.
     * @param userId The account's decimal id.
     * @param version The list's version.
     * @param devices The list, sorted.
     * @param signature The signature sent.
     */
    inline bool listSignatureValid(const QString& signPublicKeyB64, const QByteArray& serverIdentityKey, const QByteArray& userId,
                                   quint32 version, const QStringList& devices, const QByteArray& signature) {
        const QByteArray signPublicKey = QByteArray::fromBase64(signPublicKeyB64.toLatin1());
        if (signPublicKey.size() != crypto_sign_PUBLICKEYBYTES || signature.size() != crypto_sign_BYTES) return false;

        const QByteArray message = network::deviceListMessage(serverIdentityKey, userId, version, idBytes(devices));
        return crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(signature.constData()),
                                           reinterpret_cast<const unsigned char*>(message.constData()),
                                           static_cast<unsigned long long>(message.size()),
                                           reinterpret_cast<const unsigned char*>(signPublicKey.constData())) == 0;
    }

    // --- Which frames a connection may send ------------------------------------

    /** @brief Whether @p magic is a request of the direct-message category (0xEE). */
    inline bool isDmRequest(quint32 magic) {
        return (magic & 0xFF000000u) == 0 && ((magic >> 16) & 0xFFu) == 0xEEu;
    }

    /**
     * @brief Why a connection in @p state may not send @p magic, if it may not.
     *
     * Only for direct-message requests; anything else is not this rule's.
     * Naming the device, the mailbox switch and the key log's heads and
     * proofs (public, and needed to check the device's own list) are always
     * allowed. A device
     * the account has no list for may set itself up; one the list does not
     * hold may only link, look at its own account's list, start over, or
     * publish a list with a backup code's admit token (the handler refuses
     * it without one); linking is from such a device to a linked one, and
     * joining the other way.
     *
     * @return nullptr when allowed; DEVICE_REQUIRED or DEVICE_NOT_LINKED.
     */
    inline const char* gateRefusal(quint32 magic, DeviceState state) {
        if (!isDmRequest(magic)) return nullptr;
        if (magic == MAGIC_DEVICE_HELLO || magic == MAGIC_DM_MAILBOX_PREF_UPDATE) return nullptr;
        if (magic == MAGIC_KEYLOG_HEAD || magic == MAGIC_KEYLOG_CONSISTENCY) return nullptr;

        switch (state) {
            case DeviceState::None:
                return "DEVICE_REQUIRED";
            case DeviceState::Linked:
                return magic == MAGIC_LINK_WAIT ? "DEVICE_NOT_LINKED" : nullptr;
            case DeviceState::First:
                return magic == MAGIC_DM_KEY_UPLOAD || magic == MAGIC_DEVICE_LIST_PUBLISH || magic == MAGIC_PREKEY_UPLOAD
                    ? nullptr : "DEVICE_NOT_LINKED";
            case DeviceState::Unlinked:
                return magic == MAGIC_LINK_WAIT || magic == MAGIC_LINK_MSG || magic == MAGIC_LINK_END
                        || magic == MAGIC_DEVICE_LIST_FETCH || magic == MAGIC_DM_KEY_UPLOAD
                        || magic == MAGIC_DEVICE_LIST_PUBLISH
                    ? nullptr : "DEVICE_NOT_LINKED";
        }
        return "DEVICE_REQUIRED";
    }

    // --- A direct message, per device -------------------------------------------

    /** @brief One device's sealed message key, as a message carries it. */
    struct KeyEntry {
        QString deviceId;     ///< The device it is for.
        bool own = false;     ///< One of the sender's own devices, rather than the recipient's.
        QString ratchetKey;   ///< The ratchet header: the sender's ratchet key, base64.
        quint32 prevChain = 0;
        quint32 msgNum = 0;
        QString nonce;        ///< The key envelope's nonce, base64.
        QString ciphertext;   ///< The sealed message key, base64.

        /** @brief As it goes out to that device. */
        QJsonObject toJson() const {
            return QJsonObject{ {"deviceId", deviceId}, {"own", own}, {"ratchetKey", ratchetKey},
                                {"prevChain", QString::number(prevChain)}, {"msgNum", QString::number(msgNum)},
                                {"nonce", nonce}, {"ciphertext", ciphertext} };
        }
    };

    /** @brief A direct message as the v54 send and edit carry it. */
    struct Envelope {
        QString bodyCiphertext;  ///< The body, sealed under a random key, base64.
        QString bodyNonce;       ///< Its nonce, base64.
        QList<KeyEntry> keys;    ///< One per device that is to read it.
        quint32 listVersion = 0;     ///< The recipient's list the keys were made for.
        quint32 ownListVersion = 0;  ///< The sender's own list the keys were made for.

        /** @brief The body as it goes out. */
        QJsonObject bodyJson() const { return QJsonObject{ {"ciphertext", bodyCiphertext}, {"nonce", bodyNonce} }; }

        /** @brief The devices of one side the keys name, sorted. */
        QStringList devicesFor(bool own) const {
            QStringList out;
            for (const KeyEntry& k : keys)
                if (k.own == own) out.append(k.deviceId);
            out.sort();
            return out;
        }
    };

    /**
     * @brief Reads the body, keys and list versions of a send or an edit.
     * @param obj The request.
     * @param maxDevices MAX_DEVICES: at most 1 + 2 x that many keys.
     * @param out Filled when it reads.
     * @return Empty when it reads; MESSAGE_TOO_LONG for a body past kMaxBodyBytes; INVALID_FORMAT otherwise.
     */
    inline QString parseEnvelope(const QJsonObject& obj, int maxDevices, Envelope* out) {
        const QJsonObject body = obj.value("body").toObject();
        out->bodyCiphertext = body.value("ciphertext").toString();
        out->bodyNonce = body.value("nonce").toString();
        if (out->bodyCiphertext.size() > 4 * ((kMaxBodyBytes + 2) / 3)) return QStringLiteral("MESSAGE_TOO_LONG");
        if (!isBase64UpTo(out->bodyCiphertext, kMaxBodyBytes)
            || !isBase64Of(out->bodyNonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES))
            return QStringLiteral("INVALID_FORMAT");

        const auto listVersion = unsignedIn(obj.value("listVersion"));
        const auto ownListVersion = unsignedIn(obj.value("ownListVersion"));
        if (!listVersion || !ownListVersion) return QStringLiteral("INVALID_FORMAT");
        out->listVersion = *listVersion;
        out->ownListVersion = *ownListVersion;

        const QJsonValue keys = obj.value("keys");
        if (!keys.isArray()) return QStringLiteral("INVALID_FORMAT");
        const QJsonArray array = keys.toArray();
        if (array.isEmpty() || array.size() > 1 + 2 * maxDevices) return QStringLiteral("INVALID_FORMAT");

        out->keys.clear();
        QSet<QString> seenOwn, seenTheirs;
        for (const QJsonValue& v : array) {
            if (!v.isObject()) return QStringLiteral("INVALID_FORMAT");
            const QJsonObject k = v.toObject();

            KeyEntry entry;
            entry.deviceId = k.value("deviceId").toString();
            if (!k.value("own").isBool() && k.contains("own")) return QStringLiteral("INVALID_FORMAT");
            entry.own = k.value("own").toBool(false);
            entry.ratchetKey = k.value("ratchetKey").toString();
            entry.nonce = k.value("nonce").toString();
            entry.ciphertext = k.value("ciphertext").toString();
            const auto prevChain = unsignedIn(k.value("prevChain"));
            const auto msgNum = unsignedIn(k.value("msgNum"));

            if (!isDeviceId(entry.deviceId) || !prevChain || !msgNum
                || !isBase64Of(entry.ratchetKey, crypto_scalarmult_BYTES)
                || !isBase64Of(entry.nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
                || !isBase64UpTo(entry.ciphertext, kMaxKeyCiphertextBytes))
                return QStringLiteral("INVALID_FORMAT");
            entry.prevChain = *prevChain;
            entry.msgNum = *msgNum;

            QSet<QString>& seen = entry.own ? seenOwn : seenTheirs;
            if (seen.contains(entry.deviceId)) return QStringLiteral("INVALID_FORMAT");
            seen.insert(entry.deviceId);
            out->keys.append(entry);
        }
        return QString();
    }

    /**
     * @brief Whether a message's keys reach exactly the devices that can read it, at the lists it was made for.
     *
     * The recipient's: every listed device with a signed prekey on file. The
     * sender's own: the same, but the sending device. A device listed with no
     * prekey yet gets nothing, here as in the bundle the sender was given.
     *
     * @param envelope The message.
     * @param theirs The recipient's reachable devices, sorted.
     * @param theirVersion The recipient's list version; 0 for none.
     * @param ours The sender's other reachable devices, sorted.
     * @param ourVersion The sender's list version.
     */
    inline bool keysMatch(const Envelope& envelope, const QStringList& theirs, quint32 theirVersion,
                          const QStringList& ours, quint32 ourVersion) {
        return envelope.listVersion == theirVersion && envelope.ownListVersion == ourVersion
            && envelope.devicesFor(false) == theirs && envelope.devicesFor(true) == ours;
    }

}
