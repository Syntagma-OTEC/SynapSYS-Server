/**
 * @file ContentCipher.h
 * @brief Seals what people write before it is stored in MongoDB.
 * @author SashexSRB
 *
 * Messages, forum posts, docs, list items, events, rules, cards, answers and
 * reflexes are stored sealed with XChaCha20-Poly1305 under a key derived from
 * the server's data key (ServerKey.h), the field's name bound in. Ids, times,
 * kinds and everything else a query filters or sorts on stay as they are, so
 * the database still finds and orders what it finds; only the words are
 * unreadable without the key.
 *
 * A sealed value is stored as BSON binary of the user-defined subtype:
 *
 *   0x01            the format's version
 *   nonce           24 bytes
 *   ciphertext      the text's bytes, plus 16 bytes of tag
 *
 * Empty text is stored as an empty string, as before: it says nothing, and
 * some queries look for it. A value written before the key file existed is a
 * plain string; it is read as it is until the first start after the update
 * has sealed it.
 *
 * What this protects is the database without the key: its files, a dump, a
 * backup, a copy of the disk. The server itself reads the words, as it must to
 * search and to send them.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace synapsys::services::content {

    /** @brief The first byte of every sealed value: the format's version. */
    inline constexpr std::uint8_t kVersion = 0x01;

    /**
     * @brief Derives the content key from the data key, once at start.
     * @param dataKey The 32-byte data key the key file opened.
     */
    void install(const unsigned char* dataKey);

    /** @brief Whether install() has run, so values can be sealed and opened. */
    bool ready();

    /**
     * @brief Zeroes and frees the content key.
     *
     * Only once nothing seals or opens any more: at the end of a shutdown,
     * after every worker has finished.
     */
    void forget();

    /**
     * @brief Seals text for one field.
     * @param field The field's name, without its path: "content", "title", "args".
     * @param plain The text. Callers store empty text as a plain empty string instead.
     * @return The bytes to store as binary.
     * @throws std::runtime_error if the key is not installed.
     */
    std::vector<std::uint8_t> seal(const char* field, const char* plain, std::size_t length);

    /**
     * @brief Opens a value seal() made for the same field.
     * @return The text, or nullopt for a value that does not open: another
     *         field's, an altered one, or one under another key.
     */
    std::optional<std::string> open(const char* field, const std::uint8_t* bytes, std::size_t length);

    /** @brief Whether some binary bytes are a sealed value of this format, by their first byte and length. */
    bool looksSealed(const std::uint8_t* bytes, std::size_t length);

}
