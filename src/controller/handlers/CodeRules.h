/**
 * @file CodeRules.h
 * @brief The rules of recovery on any device that need no database: wrap shapes, verifier sets, admit tokens.
 * @author SashexSRB
 *
 * Header-only and free of server state, so each rule is tested on its own
 * (tests/tst_coderules.cpp). The handlers read what they need from the
 * database and the connection, then ask these.
 *
 * A backup code opens the account's code key (CK) on any device: for each
 * code the client seals CK under a key only that code gives, and the server
 * keeps those wraps beside the code's verifier. CK in turn opens the keyring
 * wrap, every sync key the account has had. The server cannot open either
 * without a code: the verifier it holds is made under another salt and
 * domain than the wrap's key. A code that opens its wrap also hands out an
 * admit token, which lets the device it was typed on add itself to the
 * account's device list once.
 */

#pragma once

#include "DeviceRules.h"
#include "../../utils/CodeSet.h"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>
#include <QStringList>
#include <QVector>

#include <sodium.h>

namespace synapsys::controller::codes {

    using model::DeviceState;
    using namespace synapsys::auth::codeset;

    // --- Wraps -----------------------------------------------------------------

    /** @brief One code's wrap of CK, decoded. */
    struct Wrap {
        QByteArray salt;  ///< kSaltBytes.
        QByteArray blob;  ///< kWrapBlobBytes.
    };

    /** @brief The keyring wrap, decoded. */
    struct Keyring {
        quint32 version = 0;  ///< The keys' version, from 1.
        QByteArray blob;      ///< kMinKeyringBlobBytes..kMaxKeyringBlobBytes.
    };

    /**
     * @brief Reads one wrap: {salt, blob}, both base64 of their exact sizes.
     * @return false for anything else.
     */
    inline bool wrapIn(const QJsonValue& v, Wrap* out) {
        if (!v.isObject()) return false;
        const QJsonObject o = v.toObject();
        const QString salt = o.value("salt").toString();
        const QString blob = o.value("blob").toString();
        if (!devices::isBase64Of(salt, kSaltBytes) || !devices::isBase64Of(blob, kWrapBlobBytes)) return false;

        out->salt = QByteArray::fromBase64(salt.toLatin1());
        out->blob = QByteArray::fromBase64(blob.toLatin1());
        return true;
    }

    /**
     * @brief Reads a whole set of wraps: exactly kSlots of them, no salt twice.
     *
     * The same salt in two slots is no wrap the client makes (each is random),
     * and would let one code's key open another's slot.
     *
     * @param v The array.
     * @param out Filled with one wrap per slot, in order.
     * @return Empty when it reads; INVALID_FORMAT otherwise.
     */
    inline QString parseWraps(const QJsonValue& v, QVector<Wrap>* out) {
        out->clear();
        if (!v.isArray()) return QStringLiteral("INVALID_FORMAT");
        const QJsonArray array = v.toArray();
        if (array.size() != kSlots) return QStringLiteral("INVALID_FORMAT");

        for (const QJsonValue& e : array) {
            Wrap wrap;
            if (!wrapIn(e, &wrap)) return QStringLiteral("INVALID_FORMAT");
            for (const Wrap& seen : *out)
                if (seen.salt == wrap.salt) return QStringLiteral("INVALID_FORMAT");
            out->append(wrap);
        }
        return QString();
    }

    /**
     * @brief Reads a keyring wrap: {version ≥ 1, blob}.
     * @return Empty when it reads; INVALID_FORMAT otherwise.
     */
    inline QString parseKeyring(const QJsonValue& v, Keyring* out) {
        if (!v.isObject()) return QStringLiteral("INVALID_FORMAT");
        const QJsonObject o = v.toObject();

        const auto version = devices::unsignedIn(o.value("version"));
        if (!version || *version == 0) return QStringLiteral("INVALID_FORMAT");

        const QString blob = o.value("blob").toString();
        if (!devices::isBase64UpTo(blob, kMaxKeyringBlobBytes)) return QStringLiteral("INVALID_FORMAT");
        const QByteArray decoded = QByteArray::fromBase64(blob.toLatin1());
        if (decoded.size() < kMinKeyringBlobBytes) return QStringLiteral("INVALID_FORMAT");

        out->version = *version;
        out->blob = decoded;
        return QString();
    }

    /**
     * @brief The optional wraps and keyring of a BACKUP_REGENERATE or RECOVERY_PROVISION.
     *
     * Both or neither: wraps the keyring does not come with open nothing,
     * and a keyring without wraps is no set's.
     *
     * @param obj The request.
     * @param present Set to whether they were sent.
     * @return Empty when they read or are both absent; INVALID_FORMAT otherwise.
     */
    inline QString parseOptionalWraps(const QJsonObject& obj, bool* present, QVector<Wrap>* wraps, Keyring* keyring) {
        const bool hasWraps = obj.contains("wraps") && !obj.value("wraps").isNull();
        const bool hasKeyring = obj.contains("keyring") && !obj.value("keyring").isNull();
        *present = hasWraps || hasKeyring;
        wraps->clear();
        if (!*present) return QString();
        if (!hasWraps || !hasKeyring) return QStringLiteral("INVALID_FORMAT");

        if (const QString error = parseWraps(obj.value("wraps"), wraps); !error.isEmpty()) return error;
        return parseKeyring(obj.value("keyring"), keyring);
    }

    /**
     * @brief Reads the set id a CODE_WRAPS_SET names: base64 of the 32 bytes setIdOf() makes over the device's own codes.
     * @return Empty when it reads; INVALID_FORMAT otherwise, absent included.
     */
    inline QString parseSetId(const QJsonObject& obj, QByteArray* out) {
        out->clear();
        const QString s = obj.value("setId").toString();
        if (!devices::isBase64Of(s, crypto_generichash_BYTES)) return QStringLiteral("INVALID_FORMAT");
        *out = QByteArray::fromBase64(s.toLatin1());
        return QString();
    }

    // --- Who opens a code ---------------------------------------------------------

    /**
     * @brief Why a connection in @p state may not open a code with BACKUP_CODE_OPEN, if it may not.
     *
     * A linked device holds the code key already: a code it opens is only
     * spent, and an admit token is no use to it. Asked before anything is
     * counted or spent.
     *
     * @return nullptr when it may; NOT_ALLOWED.
     */
    inline const char* openRefusal(DeviceState state) {
        return state == DeviceState::Linked ? "NOT_ALLOWED" : nullptr;
    }

    // --- Admit tokens --------------------------------------------------------------

    /** @brief Whether a publish carries an admit token at all, well-formed or not. */
    inline bool admitPresent(const QJsonObject& obj) {
        return obj.contains("admit") && !obj.value("admit").isNull();
    }

    /**
     * @brief Reads the admit token a publish carries, if it carries one.
     * @param obj The request.
     * @param present Set to whether "admit" was sent.
     * @param token Filled with its bytes.
     * @return Empty when absent or well-formed; INVALID_FORMAT otherwise.
     */
    inline QString parseAdmit(const QJsonObject& obj, bool* present, QByteArray* token) {
        *present = admitPresent(obj);
        token->clear();
        if (!*present) return QString();

        const QString s = obj.value("admit").toString();
        if (!devices::isBase64Of(s, kAdmitBytes)) return QStringLiteral("INVALID_FORMAT");
        *token = QByteArray::fromBase64(s.toLatin1());
        return QString();
    }

    /**
     * @brief Whether a publish with an admit token may add its own device to the list on file.
     *
     * Only a device the list does not hold (Unlinked), only to a list that
     * exists, only the next version, and only the stored list with the caller
     * added, nothing else. When the list on file is full, it may make room:
     * exactly one device of it leaves, said in "removed" (the client picks the
     * one longest inactive). The token and the identity key's signature are
     * checked apart from this.
     *
     * @param publish The request, read.
     * @param stored What is on file.
     * @param caller The publishing connection's state.
     * @param self The publishing connection's device.
     * @param maxDevices MAX_DEVICES.
     * @param removed Filled with the device that leaves to make room, if one does.
     * @return Empty when it may; STALE_VERSION or NOT_ALLOWED.
     */
    inline QString checkAdmittedPublish(const devices::ListPublish& publish, const devices::StoredList& stored,
                                        DeviceState caller, const QString& self, int maxDevices, QStringList* removed) {
        removed->clear();
        if (caller != DeviceState::Unlinked || !devices::isDeviceId(self)) return QStringLiteral("NOT_ALLOWED");
        if (!stored.found || stored.devices.contains(self)) return QStringLiteral("NOT_ALLOWED");
        if (publish.version != stored.version + 1) return QStringLiteral("STALE_VERSION");

        // Room made: only in a full list (or one past a MAX_DEVICES lowered since), one device, one it holds.
        QStringList want = stored.devices;
        const bool makesRoom = publish.hasRemoved && !publish.removed.isEmpty();
        if (makesRoom) {
            if (stored.devices.size() < maxDevices || publish.removed.size() != 1
                || !stored.devices.contains(publish.removed.first()))
                return QStringLiteral("NOT_ALLOWED");
            want.removeOne(publish.removed.first());
        }

        // Exactly that and the caller: nobody else added, nobody else left out.
        want.append(self);
        want.sort();
        if (publish.devices != want) return QStringLiteral("NOT_ALLOWED");

        if (makesRoom) *removed = publish.removed;
        return QString();
    }

    // --- Answers -------------------------------------------------------------------

    /**
     * @brief What a code that opened its wrap answers: {codeWrap {salt, blob, slot}, keyring {version, blob}, admit}.
     * @param out Gets the three fields added.
     */
    inline void addOpening(QJsonObject& out, int slot, const Wrap& wrap, const Keyring& keyring, const QByteArray& admit) {
        out["codeWrap"] = QJsonObject{ {"salt", QString::fromLatin1(wrap.salt.toBase64())},
                                       {"blob", QString::fromLatin1(wrap.blob.toBase64())},
                                       {"slot", slot} };
        out["keyring"] = QJsonObject{ {"version", static_cast<qint64>(keyring.version)},
                                      {"blob", QString::fromLatin1(keyring.blob.toBase64())} };
        out["admit"] = QString::fromLatin1(admit.toBase64());
    }

}
