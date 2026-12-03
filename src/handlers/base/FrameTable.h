/** @file FrameTable.h @brief The frames a connection takes: each one's response, largest body and who may send it. */
#pragma once

#include "src/shared/SecureProtocol.h"

#include <QtGlobal>

#include <cstddef>
#include <vector>

namespace synapsys::controller {

    inline constexpr quint32 KiB = 1024;

    /** @brief The body cap of a frame of ids, keys and short text; the DM ciphertexts and control messages fit it. */
    inline constexpr quint32 kAnyBody = 256 * KiB;

    /** @brief The largest body any request may have: a picture, a profile, a channel layout, a sync log append. */
    inline constexpr quint32 kLargestRequestBody = 4 * 1024 * KiB;

    /** @brief Who may send a frame: anyone, a signed-in account, or one that must change its password first too. */
    enum class Access { PreLogin, LoggedIn, DuringPasswordChange };

    struct FrameSpec {
        quint32 magic;
        quint32 response;  ///< What a refusal answers with; 0 for a frame nothing answers.
        quint32 maxBody;   ///< Its body with the sequence number and tag, in bytes.
        Access access;
    };

    /** @brief A connection's frames, by magic. */
    class FrameTable {
    public:
        template <std::size_t N>
        void add(const FrameSpec (&rows)[N]) { add(rows, N); }
        void add(const FrameSpec* rows, std::size_t count);

        /** @return The frame's row; null for one nothing here takes. */
        const FrameSpec* find(quint32 magic) const;

        std::size_t size() const { return rows_.size(); }

    private:
        std::vector<const FrameSpec*> rows_;  ///< By magic.
    };

}
