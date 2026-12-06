/**
 * @file CodeSet.h
 * @brief A set of backup codes as the server keeps it, and the admit tokens a code hands out.
 * @author SashexSRB
 *
 * users.backup_codes holds one "b2:" + verifier hash (UserDatabase::backupCodeDigest()) per code, in the order sent.
 * A code spent by opening its wrap keeps its slot with a mark, so slots and set id stay; a password reset clears all.
 */

#pragma once

#include "src/shared/LoginCredential.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <sodium.h>

namespace synapsys::auth::codeset {

    /** @brief One wrap per code: a set's slots, numbered 0..7 in the order its verifiers were sent. */
    inline constexpr int kSlots = kBackupCodeCount;
    static_assert(kSlots == 8, "a set of backup codes is eight");

    /** @brief The Argon2id salt of one code's wrap key. */
    inline constexpr int kSaltBytes = 16;

    /** @brief The code key itself. */
    inline constexpr int kCodeKeyBytes = 32;

    /** @brief XChaCha20-Poly1305: the nonce in front, the tag behind. */
    inline constexpr int kNonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    inline constexpr int kTagBytes = crypto_aead_xchacha20poly1305_ietf_ABYTES;

    /** @brief A code's wrap of CK: nonce, CK sealed, tag. Always exactly this long. */
    inline constexpr int kWrapBlobBytes = kNonceBytes + kCodeKeyBytes + kTagBytes;

    /** @brief The smallest keyring wrap: nonce, "{}" sealed, tag. */
    inline constexpr int kMinKeyringBlobBytes = kNonceBytes + 2 + kTagBytes;

    /** @brief The largest keyring wrap: the client's ring holds at most 256 old sync keys of some 75 JSON bytes, beside the current pair. */
    inline constexpr int kMaxKeyringBlobBytes = 48 * 1024;

    /** @brief An admit token: random bytes the server keeps only the hash of. */
    inline constexpr int kAdmitBytes = 32;

    /** @brief How long an admit token is good for: 15 minutes. */
    inline constexpr qint64 kAdmitLifetimeMs = 15 * 60 * 1000;

    /** @brief Most admit tokens one account holds at once; a new one past that pushes the oldest out. */
    inline constexpr int kMaxAdmitTokens = 4;

    // --- The keyring wrap ------------------------------------------------------

    /**
     * @brief Whether a keyring wrap at @p version may replace the one on file.
     * KEYRING_SET only moves forward (@p allowEqual false). A new set of wraps may bring the same version re-wrapped under
     * a new code key (true), never an older one: that would pair the wraps with a ring missing the newest sync key.
     */
    inline bool keyringMayReplace(bool storedFound, quint32 storedVersion, quint32 version, bool allowEqual) {
        if (version == 0) return false;
        if (!storedFound) return true;
        return allowEqual ? version >= storedVersion : version > storedVersion;
    }

    /**
     * @brief Whether a keyring wrap at @p version is no newer than the account's keys can be.
     * The keys' version is the list version that brought them in; a removal wraps its keys one step ahead of the list it
     * publishes. Anything past that is no ring a device made and would shut every honest wrap out of KEYRING_SET for good.
     */
    inline bool keyringWithinCap(quint32 version, bool listFound, quint32 listVersion) {
        const quint64 cap = static_cast<quint64>(listFound ? listVersion : 0) + 1;
        return version != 0 && version <= cap;
    }

    // --- The verifier set --------------------------------------------------------

    /** @brief What a spent code's entry in users.backup_codes starts with, ahead of the entry it was. */
    inline const QString kSpentPrefix = QStringLiteral("x:");

    /** @brief Whether @p entry is a code spent by BACKUP_CODE_OPEN. */
    inline bool isSpent(const QString& entry) { return entry.startsWith(kSpentPrefix); }

    /** @brief @p entry spent: it stays in its slot, so the slots and the set's id do not move, and matches nothing. */
    inline QString spent(const QString& entry) { return isSpent(entry) ? entry : kSpentPrefix + entry; }

    /**
     * @brief The id of a verifier set: which set the wraps on file belong to.
     * BLAKE2b-256 (no key) over "SynapSYS/codes/set/v1", a zero byte, then each entry as issued (spent ones unmarked) and a
     * newline. A new set has a new id, so old wraps never pass for its own; spending a code keeps it. @return Empty for no set.
     */
    inline QByteArray setIdOf(const QStringList& entries) {
        if (entries.isEmpty()) return QByteArray();

        crypto_generichash_state state;
        crypto_generichash_init(&state, nullptr, 0, crypto_generichash_BYTES);
        static const QByteArray domain = QByteArrayLiteral("SynapSYS/codes/set/v1") + '\0';
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(domain.constData()),
                                  static_cast<unsigned long long>(domain.size()));

        for (const QString& entry : entries) {
            const QByteArray issued = (isSpent(entry) ? entry.mid(kSpentPrefix.size()) : entry).toUtf8() + '\n';
            crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(issued.constData()),
                                      static_cast<unsigned long long>(issued.size()));
        }

        QByteArray out(crypto_generichash_BYTES, '\0');
        crypto_generichash_final(&state, reinterpret_cast<unsigned char*>(out.data()), static_cast<size_t>(out.size()));
        return out;
    }

    /** @brief Equal, in time that depends on neither's content; different lengths are never equal. */
    inline bool sameBytes(const QByteArray& a, const QByteArray& b) {
        return a.size() == b.size() && !a.isEmpty()
            && sodium_memcmp(a.constData(), b.constData(), static_cast<size_t>(a.size())) == 0;
    }

    /**
     * @brief Whether @p setId, as a device sent it, names the set @p entries.
     * Wraps belong to the set their device made; if another set took its place meanwhile they would not fit. No set matches nothing.
     */
    inline bool isSetOf(const QStringList& entries, const QByteArray& setId) {
        return sameBytes(setIdOf(entries), setId);
    }

    /**
     * @brief The slot whose unspent entry is @p digest.
     * Every entry is compared in constant time, match or not, so the time says nothing of whether or where it matched.
     * @return The slot, or -1.
     */
    inline int slotOf(const QStringList& entries, const QString& digest) {
        const QByteArray want = digest.toLatin1();
        int found = -1;
        for (int i = 0; i < entries.size(); ++i) {
            const bool match = sameBytes(entries[i].toLatin1(), want);
            if (match && !isSpent(entries[i]) && found < 0) found = i;
        }
        return digest.isEmpty() ? -1 : found;
    }

    /** @brief How many codes of the set are still unspent. */
    inline int unspentCount(const QStringList& entries) {
        int n = 0;
        for (const QString& e : entries)
            if (!isSpent(e) && !e.isEmpty()) ++n;
        return n;
    }

    // --- Who writes the codes --------------------------------------------------

    /** @brief The frames that write a set of codes, their wraps or the keyring wrap. */
    enum class Writer {
        Regenerate,  ///< BACKUP_REGENERATE: a new set, with wraps once the account has a list.
        Provision,   ///< RECOVERY_PROVISION: a recovery key and a new set.
        WrapsSet,    ///< CODE_WRAPS_SET: the current set's wraps, once.
        KeyringSet,  ///< KEYRING_SET: a newer keyring wrap.
    };

    /**
     * @brief Why a connection may not write the account's codes, if it may not.
     * With a device list, only a listed device writes them: a removed one still knows the password, and its own codes would
     * open their wraps and admit it again. Except the provision after a credential reset (recovery flow A): no recovery key
     * yet, set up before the device is linked. CODE_WRAPS_SET and KEYRING_SET always need a linked device. Asked again in
     * the write's transaction, on the locked row. @p linked: Linked and in the current list. @p hasRecoveryKey: true when
     * not read. @return Empty, or DEVICE_NOT_LINKED.
     */
    inline QString writerRefusal(Writer writer, bool hasList, bool linked, bool hasRecoveryKey) {
        if (linked) return QString();

        switch (writer) {
            case Writer::WrapsSet:
            case Writer::KeyringSet:
                break;
            case Writer::Regenerate:
                if (!hasList) return QString();
                break;
            case Writer::Provision:
                if (!hasList || !hasRecoveryKey) return QString();
                break;
        }
        return QStringLiteral("DEVICE_NOT_LINKED");
    }

    /**
     * @brief Whether a list that removes @p removed takes the current set of codes with it.
     * The set's writer (users.codes_writer) may hold its codes, which would open their wraps and admit it again. The keyring
     * wrap stays; the remaining devices make new codes. @p writer: empty when unknown (registration, or no device named).
     */
    inline bool removalClearsCodes(const QString& writer, const QStringList& removed) {
        return !writer.isEmpty() && removed.contains(writer);
    }

    // --- Admit tokens -----------------------------------------------------------

    /**
     * @brief What the server keeps of an admit token: BLAKE2b-256 (no key) over
     *        "SynapSYS/codes/admit/v1", a zero byte, and the token's bytes.
     * @return 32 bytes; empty for a token of another length.
     */
    inline QByteArray admitHashOf(const QByteArray& token) {
        if (token.size() != kAdmitBytes) return QByteArray();

        const QByteArray input = QByteArrayLiteral("SynapSYS/codes/admit/v1") + '\0' + token;
        QByteArray out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), static_cast<size_t>(out.size()),
                           reinterpret_cast<const unsigned char*>(input.constData()),
                           static_cast<unsigned long long>(input.size()), nullptr, 0);
        return out;
    }

}
