/**
 * @file ReflexControl.h
 * @brief Binds what decides what a stored reflex may do into a sealed value, so a database without the key cannot change it.
 *
 * A reflex's definition is sealed, but the fields beside it that say whether it runs, as whom, and whether it is
 * gone (`enabled`, `saver`, `deleted`) are plain, as are the owner and definition of a run that waits or a post
 * with buttons. Someone who can write to MongoDB but has no key could switch a reflex on, or hand a stored
 * definition another account's rank. Each such document therefore carries a small sealed value, `ctl`, made of
 * those fields and bound to the document: on every read the plain fields must say what the sealed value does,
 * and a document where they differ is refused.
 *
 * The control text is plain ASCII and fixed in shape, so two writes of the same state compare equal.
 */

#pragma once

#include "src/security/ContentCipher.h"

#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <vector>

namespace synapsys::services::reflexcontrol {

    /** @brief The field a control value is stored in. */
    inline constexpr const char* kField = "ctl";

    /** @return The control text of a reflex: whether it is on, whose permissions it runs with, whether it is deleted. */
    inline std::string ofReflex(bool enabled, std::uint64_t saver, bool deleted) {
        return std::string("reflex;e=") + (enabled ? "1" : "0") + ";s=" + std::to_string(saver) + ";d=" + (deleted ? "1" : "0");
    }

    /** @return The control text of a waiting run or a post: its reflex, the definition it was posted with, its shape. */
    inline std::string ofRow(std::uint64_t owner, std::uint64_t def, int v) {
        return "row;o=" + std::to_string(owner) + ";d=" + std::to_string(def) + ";v=" + std::to_string(v);
    }

    /** @brief The document of @p collection with this id, as the other sealed fields bind it. */
    inline content::Binding bindingOf(const std::string& collection, std::uint64_t id) {
        return { collection, "i:" + std::to_string(static_cast<std::int64_t>(id)) };
    }

    /** @return The control text sealed for one document; to be stored as binary. */
    inline std::vector<std::uint8_t> seal(const std::string& collection, std::uint64_t id, const std::string& text) {
        return content::seal(bindingOf(collection, id), kField, text.data(), text.size());
    }

    /** @return The control text a stored value holds; nullopt when it is not one of this document's. */
    inline std::optional<std::string> open(const std::string& collection, std::uint64_t id, const std::uint8_t* bytes, std::size_t length) {
        return content::open(bindingOf(collection, id), kField, bytes, length);
    }

    /** @brief What a reflex's control text says. */
    struct ReflexState {
        bool enabled = false;
        std::uint64_t saver = 0;
        bool deleted = false;
    };

    /** @return What a reflex control text says; nullopt when it is not one. */
    inline std::optional<ReflexState> readReflex(const std::string& text) {
        ReflexState out;
        std::size_t at = 0;
        const auto field = [&](const char* name, std::string& value) {
            const std::string key = std::string(name) + "=";
            if (text.compare(at, key.size(), key) != 0) return false;
            at += key.size();
            const std::size_t end = text.find(';', at);
            value = text.substr(at, end == std::string::npos ? std::string::npos : end - at);
            at = end == std::string::npos ? text.size() : end + 1;
            return true;
        };
        if (text.compare(0, 7, "reflex;") != 0) return std::nullopt;
        at = 7;

        std::string e, s, d;
        if (!field("e", e) || !field("s", s) || !field("d", d) || at != text.size()) return std::nullopt;
        if ((e != "0" && e != "1") || (d != "0" && d != "1") || s.empty() || s.size() > 20 || s.find_first_not_of("0123456789") != std::string::npos)
            return std::nullopt;

        out.enabled = e == "1";
        out.deleted = d == "1";
        try {
            out.saver = std::stoull(s);
        } catch (const std::exception&) {
            return std::nullopt;
        }
        return out;
    }
}
