/**
 * @file CodeSet.h
 * @brief A set of backup codes as the server keeps it, and the admit tokens a code hands out (17d-3).
 * @author SashexSRB
 *
 * Header-only and free of server state: the database (UserDatabase) and the
 * rules of the frames (controller/handlers/CodeRules.h) both use it, and
 * tests/tst_coderules.cpp tests it.
 *
 * users.backup_codes holds one entry per code, in the order its verifiers
 * were sent: "b2:" and the hash of the verifier (UserDatabase::
 * backupCodeDigest()). A code spent on its own, by opening its wrap, keeps
 * its slot with a mark in front, so the slots and the set's id stay as they
 * were; a password reset clears the whole set.
 */

#pragma once

#include "../shared/LoginCredential.h"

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

    /**
     * @brief The largest keyring wrap: the client's ring holds at most 256 old
     *        sync keys, some 75 bytes each in its JSON, beside the current pair.
     */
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
     *
     * KEYRING_SET only moves forward (@p allowEqual false); a new set of
     * wraps (BACKUP_REGENERATE, CODE_WRAPS_SET) comes with its own keyring,
     * which may be the same version re-wrapped under a new code key (true),
     * but never an older one: that would pair the wraps with a ring
     * missing the newest sync key.
     *
     * @param storedFound Whether one is on file.
     * @param storedVersion Its version.
     * @param version The one sent.
     * @param allowEqual Whether the same version may replace it.
     */
    inline bool keyringMayReplace(bool storedFound, quint32 storedVersion, quint32 version, bool allowEqual) {
        if (version == 0) return false;
        if (!storedFound) return true;
        return allowEqual ? version >= storedVersion : version > storedVersion;
    }

    /**
     * @brief Whether a keyring wrap at @p version is no newer than the account's keys can be.
     *
     * The keys' version is the device list version that brought them in, and
     * a removal wraps its new keys one step ahead of the list it then
     * publishes; anything past that is no ring a device made, and would
     * shut every honest wrap out of KEYRING_SET for good.
     *
     * @param version The one sent.
     * @param listFound Whether the account has a device list on file.
     * @param listVersion Its version.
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
     *
     * BLAKE2b-256 (no key) over "SynapSYS/codes/set/v1", a zero byte, and
     * each entry as it was issued (a spent one without its mark), each
     * followed by a newline. A new set has a new id, so wraps of the one
     * before never pass for its own; spending a code does not change it.
     *
     * @param entries users.backup_codes, in order.
     * @return 32 bytes; empty for an empty set, which has no wraps.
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
     *
     * A device gives wraps to the set it made the codes of; if another set
     * took its place meanwhile, those wraps would sit beside codes they do
     * not belong to. No set matches nothing.
     */
    inline bool isSetOf(const QStringList& entries, const QByteArray& setId) {
        return sameBytes(setIdOf(entries), setId);
    }

    /**
     * @brief The slot whose unspent entry is @p digest.
     *
     * Every entry is compared, in constant time, the match or not, so the
     * time taken says nothing of where in the set, or whether, it was.
     *
     * @param entries users.backup_codes, in order.
     * @param digest UserDatabase::backupCodeDigest() of the verifier sent.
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
     *
     * Once an account has a device list, only a device it holds now writes
     * them: a device removed from it still knows the password, and codes it
     * made itself would open a wrap of its own and let it back in with the
     * admit token. The one exception is the provision right after a
     * credential reset (a recovery, flow A), which leaves the account with no
     * recovery key: the recovering device sets that up at its first sign-in,
     * before it is linked. The wrap writers ask a linked device always.
     * Asked again in the write's transaction, on the locked account row.
     *
     * @param writer The frame.
     * @param hasList Whether the account has a device list on file.
     * @param linked Whether the connection is Linked and in the current list.
     * @param hasRecoveryKey Whether the account has a recovery key (true when unread).
     * @return Empty when it may; DEVICE_NOT_LINKED otherwise.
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
     *
     * The device that wrote the set (@p writer, users.codes_writer) made
     * its codes, so it may hold them. A removal that takes it off the list
     * takes its codes too: they would open their wraps and admit it again.
     * The keyring wrap stays; the remaining devices make new codes.
     *
     * @param writer The device that wrote the set; empty when unknown (registration, or no device named).
     * @param removed The devices the list leaves out.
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
