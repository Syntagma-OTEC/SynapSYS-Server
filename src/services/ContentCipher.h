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
 *   0x02            the format's version
 *   nonce           24 bytes
 *   ciphertext      the text's bytes, plus 16 bytes of tag
 *
 * Bound into the seal are the collection, the field and the identity of the
 * document the value belongs to (Binding), so a value moved to another
 * document, field or collection does not open. Format 0x01, from Phase 13a,
 * bound only the field; it is opened only until the first start after the
 * update has sealed every value again as 0x02, and refused from then on.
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
    inline constexpr std::uint8_t kVersion = 0x02;

    /** @brief The format before values were bound to their documents. */
    inline constexpr std::uint8_t kLegacyVersion = 0x01;

    /**
     * @brief Which document a value belongs to, bound into its seal.
     *
     * The identity is the document's own id ("i:<int64>", "s:<string>"), or
     * for a document keyed by other fields those fields ("k:card=…;user=…").
     */
    struct Binding {
        std::string collection;
        std::string identity;
    };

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
     * At the end of a shutdown, or at once when Second Apoptosis fires: a
     * seal or open under way finishes first, and later ones find no key.
     */
    void forget();

    /**
     * @brief Seals text for one field of one document.
     * @param binding The document.
     * @param field The field's path in it: "content", "invocation.args", "activity.from".
     * @param plain The text. Callers store empty text as a plain empty string instead.
     * @return The bytes to store as binary.
     * @throws std::runtime_error if the key is not installed.
     */
    std::vector<std::uint8_t> seal(const Binding& binding, const char* field, const char* plain, std::size_t length);

    /**
     * @brief Opens a value seal() made for the same document and field.
     *
     * A 0x01 value opens under its field alone until refuseLegacy().
     *
     * @return The text, or nullopt for a value that does not open: another
     *         document's or field's, an altered one, one under another key,
     *         or a 0x01 value once those are refused.
     */
    std::optional<std::string> open(const Binding& binding, const char* field, const std::uint8_t* bytes, std::size_t length);

    /** @brief From now on a 0x01 value never opens. Set once every stored value is 0x02. */
    void refuseLegacy();

    /** @brief Whether 0x01 values are refused. */
    bool legacyRefused();

    /** @brief The format byte of sealed bytes, or 0 for bytes that are not a sealed value. */
    std::uint8_t versionOf(const std::uint8_t* bytes, std::size_t length);

    namespace legacy {
        /**
         * @brief Seals as format 0x01 did, under the field alone.
         *
         * The server never writes this format any more; it is kept for the
         * tests of the migration and of the refusal.
         */
        std::vector<std::uint8_t> seal(const char* field, const char* plain, std::size_t length);
    }

    /** @brief Whether some binary bytes are a sealed value of either format, by their first byte and length. */
    bool looksSealed(const std::uint8_t* bytes, std::size_t length);

}
