/**
 * @file FieldCipher.h
 * @brief Seals the personal columns of the users table at rest.
 * @author SashexSRB
 *
 * A username, a bio and a custom status are what an account says about the
 * person behind it, so none is stored as plain text: each is sealed with
 * XChaCha20-Poly1305 under a key from the .env (DATA_KEY_B64), with the
 * column and the row's user id bound in, so a sealed value cannot be moved
 * to another row or column without failing to open.
 *
 * Sealing uses a fresh random nonce, so the same name never seals to the same
 * text twice, and that means the database can no longer find an account by
 * its name. The username index restores exactly that: a keyed BLAKE2b hash of
 * the lower-cased name, the same for the same name and meaningless without
 * the key. It is what login looks up and what keeps names unique.
 *
 * This protects a database that leaves the host without the .env: a dump, a
 * backup, a database server run apart from the application. It does not
 * protect against the server itself, which holds the key and has to read
 * names to show them.
 */

#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

namespace synapsys::services {

    /**
     * @class FieldCipher
     * @brief Seals and opens user columns, and computes the username index.
     */
    class FieldCipher {
    public:
        /** @brief Length of the data key, in bytes. */
        static constexpr int kKeyBytes = 32;

        /**
         * @brief Derives the sealing and index keys from the data key.
         * @param dataKey kKeyBytes of secret key material.
         * @throws std::runtime_error if @p dataKey has the wrong length.
         */
        explicit FieldCipher(const QByteArray& dataKey);

        /**
         * @brief Reads DATA_KEY_B64 from the loaded .env.
         * @return The cipher.
         * @throws std::runtime_error if the setting is missing or malformed,
         *         with a message saying how to create one.
         */
        static FieldCipher fromEnvironment();

        ~FieldCipher();

        FieldCipher(const FieldCipher& other);
        FieldCipher& operator=(const FieldCipher& other);

        /**
         * @brief Seals one column value.
         * @param plain The value; empty seals to empty, which is stored as NULL.
         * @param column The column's name, bound into the seal.
         * @param userId The row's user id, bound into the seal.
         * @return base64 of nonce and ciphertext.
         */
        QString seal(const QString& plain, const char* column, quint64 userId) const;

        /**
         * @brief Opens a value sealed by seal().
         * @param sealed The stored text; empty opens to empty.
         * @param column The column it was read from.
         * @param userId The row it was read from.
         * @return The value, or nullopt if it does not open: a wrong key, or a
         *         value that was altered or moved.
         */
        std::optional<QString> open(const QString& sealed, const char* column, quint64 userId) const;

        /**
         * @brief The username index for a name.
         *
         * Names are ASCII by policy and compared without regard to case, as
         * the old unique key did, so they are lower-cased first.
         *
         * @param username The name, as typed.
         * @return 64 lowercase hex characters.
         */
        QString usernameIndex(const QString& username) const;

        /**
         * @brief A keyed tag of some bytes, stable for the life of the key and meaningless without it.
         *
         * For values that must look real and stay the same from one asking to
         * the next, such as the salt answered for an account that does not
         * exist, without lending the identity key out as a signing oracle.
         *
         * @param input What to tag.
         * @param bytes How many bytes of tag, at most 64.
         * @return The tag.
         */
        QByteArray tag(const QByteArray& input, int bytes) const;

    private:
        /** @brief Key for XChaCha20-Poly1305. */
        unsigned char sealKey_[kKeyBytes];

        /** @brief Key for the keyed BLAKE2b username index. */
        unsigned char indexKey_[kKeyBytes];

        /** @brief Key for tag(). */
        unsigned char tagKey_[kKeyBytes];
    };

}
