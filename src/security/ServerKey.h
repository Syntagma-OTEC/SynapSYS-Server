/**
 * @file ServerKey.h
 * @brief The server's data key, kept on disk only wrapped under the operator's passphrase.
 * @author SashexSRB
 *
 * Everything stored encrypted is under one random data key. On disk it exists only
 * in the key file, sealed with XChaCha20-Poly1305 under an Argon2id key from the
 * passphrase. The passphrase is never stored: it is typed at every start, so a copy
 * of the disk, a backup or a stolen machine holds nothing that opens the data.
 *
 * The file is 112 bytes:
 *
 *   magic "SYNKEY" 0x00 0x01   8 bytes, the last one the format's version
 *   opslimit                   8 bytes, little-endian
 *   memlimit                   8 bytes, little-endian
 *   salt                       16 bytes
 *   nonce                      24 bytes
 *   sealed key                 32 bytes + 16 bytes of tag
 *
 * The first 40 bytes are the seal's associated data, so the Argon2 settings and salt
 * cannot change without the file failing to open. A wrong passphrase and an altered
 * file look the same, by design. Every write goes to a new synced file renamed over
 * the old one, so a crash leaves the old key file or the new one, never half.
 */

#pragma once

#include "src/security/PrivateFile.h"
#include "src/utils/SecretBuffer.h"

#include <string>

namespace synapsys::services::serverkey {

    namespace privatefile = security::privatefile;

    /** @brief Bytes in the data key. */
    inline constexpr std::size_t kKeyBytes = 32;

    /** @brief The shortest passphrase accepted for a new or changed key file, in bytes. */
    inline constexpr std::size_t kMinPassphraseBytes = 12;

    /** @brief The longest passphrase read, in bytes. */
    inline constexpr std::size_t kMaxPassphraseBytes = 1024;

    /** @brief How a key file operation ended. */
    enum class Result {
        Ok,              ///< Done.
        Missing,         ///< There is no key file.
        Exists,          ///< A key file is already there, and creating would replace it.
        WrongPassphrase, ///< It did not open: a wrong passphrase, or a file that was altered.
        Damaged,         ///< Not a key file this server can read: wrong size, version or settings.
        Unreadable,      ///< It could not be read.
        WriteFailed,     ///< The new file could not be written, synced or put in place.
        NoMemory         ///< Not enough memory for the passphrase hash.
    };

    /** @brief Says in a few words what went wrong, for the console and the log. */
    const char* describe(Result result);

    /** @brief Where the key file is: SERVER_KEY_FILE in the .env, or server.key beside it. */
    std::string path();

    /** @brief Where the server identity's sealed file is: SERVER_IDENTITY_FILE in the .env, or server.identity beside the key file. */
    std::string identityFilePath();

    /** @brief Opens the key file. @p key: at least kKeyBytes of capacity; cleared unless Ok. */
    Result unlock(const std::string& file, const utils::SecretBuffer& passphrase, utils::SecretBuffer& key);

    /** @brief Writes a new key file wrapping @p key (kKeyBytes), refusing to replace one that exists. */
    Result create(const std::string& file, const utils::SecretBuffer& passphrase, const utils::SecretBuffer& key);

    /** @brief Wraps the same data key under the @p next passphrase, in place; only the key file's 112 bytes change. */
    Result rewrap(const std::string& file, const utils::SecretBuffer& current, const utils::SecretBuffer& next);

    /**
     * @brief Second Apoptosis: overwrites the key file with random bytes, syncs, then removes the name.
     * After it no passphrase opens the data. The name goes even when the overwrite fails, so the server never
     * starts on this key again. @return Ok, Missing, or WriteFailed when the overwrite or the removal failed.
     */
    Result erase(const std::string& file);

    /** @brief A private file's status as a key file Result, so its messages read as the key file's. */
    Result resultOf(privatefile::Status status);

    /** @brief The file @p name in the key file's directory, where every file of the server's own sits. */
    std::string besideKey(const std::string& name);

    /** @brief The folder beside the key that data exports are written to; Second Apoptosis empties it. */
    inline constexpr const char* kExportsFolder = "exports";

}
