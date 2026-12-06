/**
 * @file ContentCipher.h
 * @brief Seals what people write before it is stored in MongoDB.
 * @author SashexSRB
 *
 * Messages, posts, docs, list items, events, rules, cards, answers and reflexes
 * are sealed with XChaCha20-Poly1305 under a key derived from the data key
 * (ServerKey.h). Ids, times, kinds and anything a query filters or sorts on stay
 * plain; only the words are unreadable without the key.
 *
 * A sealed value is BSON binary of the user-defined subtype:
 *
 *   0x02            the format's version
 *   nonce           24 bytes
 *   ciphertext      the text's bytes, plus 16 bytes of tag
 *
 * The seal binds the collection, the field and the document's identity (Binding),
 * so a moved value does not open. Format 0x01 bound only the field; it opens only
 * until the start that has resealed every value as 0x02, then is refused.
 * Empty text is stored as an empty string: it says nothing and some queries look
 * for it. A value written before the key file existed is a plain string, read as
 * is until that start seals it.
 *
 * This protects the database without the key: its files, a dump, a backup, a copy
 * of the disk. The server itself reads the words, to search and send them.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace synapsys::services::content {

    /** @brief The first byte of every sealed value: the format's version. */
    inline constexpr std::uint8_t kVersion = 0x02;

    /** @brief The format before values were bound to their documents. */
    inline constexpr std::uint8_t kLegacyVersion = 0x01;

    /**
     * @brief Which document a value belongs to, bound into its seal.
     * The identity is the document's id ("i:<int64>", "s:<string>"), or the fields that key it ("k:card=…;user=…").
     */
    struct Binding {
        std::string collection;
        std::string identity;
    };

    /** @brief Derives the content key from the 32-byte data key, once at start. */
    void install(const unsigned char* dataKey);

    /** @brief Whether install() has run, so values can be sealed and opened. */
    bool ready();

    /**
     * @brief Zeroes and frees the content key, at shutdown's end or at once on Second Apoptosis.
     * A seal or open under way finishes first; later ones find no key.
     */
    void forget();

    /**
     * @brief Seals text for one field ("content", "invocation.args", "activity.from") of one document.
     * Callers store empty text as a plain empty string instead. @throws std::runtime_error without the key.
     */
    std::vector<std::uint8_t> seal(const Binding& binding, const char* field, const char* plain, std::size_t length);

    /**
     * @brief Opens a value seal() made for the same document and field; a 0x01 value under its field alone until refuseLegacy().
     * @return nullopt for another document's or field's value, an altered one, another key's, or 0x01 once refused.
     */
    std::optional<std::string> open(const Binding& binding, const char* field, const std::uint8_t* bytes, std::size_t length);

    /** @brief From here on a 0x01 value never opens. Set once every stored value is 0x02. */
    void refuseLegacy();

    /** @brief Whether 0x01 values are refused. */
    bool legacyRefused();

    /** @brief The format byte of sealed bytes, or 0 for bytes that are not a sealed value. */
    std::uint8_t versionOf(const std::uint8_t* bytes, std::size_t length);

    namespace legacy {
        /** @brief Seals as format 0x01, under the field alone; the server never writes it, only the migration and refusal tests. */
        std::vector<std::uint8_t> seal(const char* field, const char* plain, std::size_t length);
    }

    /** @brief Whether some binary bytes are a sealed value of either format, by their first byte and length. */
    bool looksSealed(const std::uint8_t* bytes, std::size_t length);

}
