/**
 * @file ServerKey.h
 * @brief The server's data key, kept on disk only wrapped under the operator's passphrase.
 * @author SashexSRB
 *
 * Everything the server stores encrypted is encrypted under one random data
 * key. On disk that key exists only in the key file, sealed with
 * XChaCha20-Poly1305 under a key derived from the server passphrase with
 * Argon2id. The passphrase itself is never stored anywhere: it is typed at
 * the console every time the server starts, so a copy of the disk, a backup
 * or a stolen machine holds nothing that opens the data.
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
 * The first 40 bytes are bound into the seal as associated data, so the
 * Argon2 settings and the salt cannot be changed without the file failing to
 * open. A wrong passphrase and an altered file look the same, by design.
 *
 * Every write goes to a new file that is synced and then renamed over the
 * old one, so a crash leaves either the old key file or the new one, never
 * half of either.
 */

#pragma once

#include "src/utils/SecretBuffer.h"

#include <string>

namespace synapsys::services::serverkey {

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

    /**
     * @brief Opens the key file.
     * @param file The key file's path.
     * @param passphrase What was typed.
     * @param key Receives the data key; at least kKeyBytes of capacity. Cleared unless Ok.
     */
    Result unlock(const std::string& file, const utils::SecretBuffer& passphrase, utils::SecretBuffer& key);

    /**
     * @brief Writes a new key file, refusing to replace one that exists.
     * @param file Where.
     * @param passphrase The new passphrase.
     * @param key The data key to wrap, kKeyBytes long.
     */
    Result create(const std::string& file, const utils::SecretBuffer& passphrase, const utils::SecretBuffer& key);

    /**
     * @brief Wraps the same data key under a new passphrase, in place.
     *
     * The data is not touched: only the 112 bytes of the key file change.
     *
     * @param file The key file.
     * @param current The passphrase it opens with now.
     * @param next The one it will open with.
     */
    Result rewrap(const std::string& file, const utils::SecretBuffer& current, const utils::SecretBuffer& next);

    /**
     * @brief Destroys the key file: its bytes overwritten with random ones and synced, then the name removed.
     *
     * Second Apoptosis. Once it returns, no passphrase opens the data again.
     * The name goes even when the overwrite fails, so the server never starts
     * on this key again.
     *
     * @param file The key file.
     * @return Ok, Missing when there was no file, or WriteFailed when the
     *         bytes could not be overwritten or the name not removed.
     */
    Result erase(const std::string& file);

    /**
     * @brief Reads a small secret file of exactly @p length bytes, as the key file is read.
     *
     * Not through a symbolic link, and only a regular file of that size.
     * @return Ok, Missing, Unreadable, or Damaged for another size.
     */
    Result readPrivateFile(const std::string& file, unsigned char* out, std::size_t length);

    /**
     * @brief Writes a small secret file all or nothing, mode 600, as the key file is written.
     * @param replace Rename over an existing file; otherwise Exists when there is one.
     */
    Result writePrivateFile(const std::string& file, const unsigned char* data, std::size_t length, bool replace);

}
