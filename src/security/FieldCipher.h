/**
 * @file FieldCipher.h
 * @brief Seals the personal columns of the users table at rest.
 * @author SashexSRB
 *
 * Username, bio and custom status are sealed with XChaCha20-Poly1305 under the
 * data key (ServerKey.h), with the column and user id bound in, so a value cannot
 * move to another row or column. Random nonces mean the same name never seals the
 * same twice, so login and uniqueness use the username index: a keyed BLAKE2b hash
 * of the lower-cased name, meaningless without the key. This protects a database
 * that leaves the host without the key file and passphrase (a dump, a backup, a
 * separate database server), not against the server, which holds the key.
 */

#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

namespace synapsys::services {

    /** @brief Seals and opens user columns, and computes the username index. */
    class FieldCipher {
    public:
        /** @brief Length of the data key, in bytes. */
        static constexpr int kKeyBytes = 32;

        /** @brief Derives the sealing and index keys from the data key. @throws std::runtime_error on a wrong length. */
        explicit FieldCipher(const QByteArray& dataKey);

        /** @brief Keeps the opened data key in its own locked, read-only page; called once at start after the passphrase. */
        static void installDataKey(const unsigned char* key);

        /** @brief Zeroes and frees the kept key, once everything that needs it has its cipher. */
        static void forgetDataKey();

        /**
         * @brief Derives a key of its own from the kept data key, for something sealed outside the databases.
         * @p context: eight characters naming the purpose (crypto_kdf's context). @p out: kKeyBytes.
         * @return false when no data key is kept (before installDataKey(), after forgetDataKey()).
         */
        static bool deriveFromDataKey(const char* context, uint64_t subkey, unsigned char* out);

        /**
         * @brief Zeroes the keys of every cipher for good, even while others use them (Second Apoptosis).
         * From then on seal(), usernameIndex() and tag() throw and open() opens nothing, so no cipher
         * in memory can read what only the destroyed key file could.
         */
        static void wipeAll();

        /** @brief A cipher under the kept data key. @throws std::runtime_error if none is installed or it was forgotten. */
        static FieldCipher fromServerKey();

        ~FieldCipher();

        FieldCipher(const FieldCipher& other);
        FieldCipher& operator=(const FieldCipher& other);

        /**
         * @brief Seals one column value, binding @p column and @p userId in.
         * @p plain: empty seals to empty, stored as NULL. @return base64 of nonce and ciphertext.
         */
        QString seal(const QString& plain, const char* column, quint64 userId) const;

        /**
         * @brief Opens a value sealed by seal(); empty opens to empty.
         * @return nullopt if it does not open: a wrong key, or a value that was altered or moved.
         */
        std::optional<QString> open(const QString& sealed, const char* column, quint64 userId) const;

        /** @brief The username index: names are ASCII and case-insensitive, so lower-cased first. @return 64 lowercase hex characters. */
        QString usernameIndex(const QString& username) const;

        /**
         * @brief A keyed tag of @p bytes (at most 64), stable for the key's life and meaningless without it.
         * For values that must look real and stay the same, such as the salt answered for a missing
         * account, without lending the identity key out as a signing oracle.
         */
        QByteArray tag(const QByteArray& input, int bytes) const;

    private:
        /** @brief Empty, for fromServerKey() to fill. */
        FieldCipher();

        /** @brief Throws once wipeAll() ran: the keys are zeroes by then. */
        static void requireKeys();

        /** @brief Derives the three keys from a kKeyBytes master key. */
        void derive(const unsigned char* master);

        /** @brief Key for XChaCha20-Poly1305. */
        unsigned char sealKey_[kKeyBytes];

        /** @brief Key for the keyed BLAKE2b username index. */
        unsigned char indexKey_[kKeyBytes];

        /** @brief Key for tag(). */
        unsigned char tagKey_[kKeyBytes];
    };

}
