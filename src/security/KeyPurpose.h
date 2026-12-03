/** @file KeyPurpose.h @brief Every key the server derives from its data key: one crypto_kdf context and subkey per purpose. */
#pragma once

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string_view>

namespace synapsys::security {

    /** @brief What a key derived from the data key is for; its row (an eight-character context, a subkey) never changes. */
    enum class KeyPurpose { UserSeal, UserIndex, UserTag, Content, Identity, CredentialVerifier, CredentialCookie, Rows, Documents, Anchor };

    struct KeyRow {
        const char* context;
        uint64_t subkey;
    };

    inline constexpr KeyRow kKeyRows[] = {
        { "SynUsers", 1 }, { "SynUsers", 2 }, { "SynUsers", 3 }, { "SynMongo", 1 }, { "SynIdent", 1 },
        { "SynCreds", 1 }, { "SynCreds", 2 }, { "SynInteg", 1 }, { "SynInteg", 2 }, { "SynInteg", 3 },
    };
    static_assert(std::size(kKeyRows) == static_cast<size_t>(KeyPurpose::Anchor) + 1, "one row per purpose");

    constexpr const KeyRow& keyRow(KeyPurpose purpose) { return kKeyRows[static_cast<size_t>(purpose)]; }

    constexpr bool rowsDistinct() {
        for (size_t i = 0; i < std::size(kKeyRows); ++i) {
            if (std::string_view(kKeyRows[i].context).size() != crypto_kdf_CONTEXTBYTES) return false;
            for (size_t j = i + 1; j < std::size(kKeyRows); ++j)
                if (std::string_view(kKeyRows[i].context) == kKeyRows[j].context && kKeyRows[i].subkey == kKeyRows[j].subkey) return false;
        }
        return true;
    }
    static_assert(rowsDistinct(), "each purpose has an eight-character context and a context and subkey pair of its own");

}
