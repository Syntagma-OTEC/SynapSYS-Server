/** @file FrameTable.h @brief The frames a connection takes: each one's response, largest body, who may send it and its handler. */
#pragma once

#include "src/app/ServerContext.h"
#include "src/shared/SecureProtocol.h"

#include <QString>
#include <QtGlobal>

#include <cstddef>
#include <string>
#include <vector>

namespace synapsys::controller {

    inline constexpr quint32 KiB = 1024;

    /** @brief The body cap of a frame of ids, keys and short text; the DM ciphertexts and control messages fit it. */
    inline constexpr quint32 kAnyBody = 256 * KiB;

    /** @brief The largest body any request may have: a picture, a profile, a channel layout, a sync log append. */
    inline constexpr quint32 kLargestRequestBody = 4 * 1024 * KiB;

    /** @brief Who may send a frame: anyone, a signed-in account, or one that must change its password first too. */
    enum class Access { PreLogin, LoggedIn, DuringPasswordChange };

    /** @brief One request, as the connection hands it to the frame's handler. */
    struct Request {
        model::ServerContext& ctx;
        quint32 magic;
        quint32 response;  ///< The row's.
        const std::string& body;
        SocketType socket;
        model::Client& client;
        SecureLayer* layer;
        const QString& peerIp;
    };

    /** @brief Runs a frame on its owner. @return false when the connection is to end. */
    using Run = bool (*)(void* owner, const Request& request);

    /** @brief Whether a DM frame may name another server: taken by the Plexus DM handler, or refused. */
    enum class Remote { None, Taken, Refused };

    struct FrameSpec {
        quint32 magic;
        quint32 response;  ///< What a refusal answers with; 0 for a frame nothing answers.
        quint32 maxBody;   ///< Its body with the sequence number and tag, in bytes.
        Access access;
        Run run = nullptr;  ///< Null only for the link frames, which handlePlexusFrame() takes.
        Remote remote = Remote::None;
    };

    /** @brief A connection's frames, by magic, each with the object that runs it. */
    class FrameTable {
    public:
        struct Route {
            const FrameSpec* spec;
            void* owner;
        };

        template <std::size_t N>
        void add(const FrameSpec (&rows)[N], void* owner) { add(rows, N, owner); }
        void add(const FrameSpec* rows, std::size_t count, void* owner);

        /** @return The frame's route; null for one nothing here takes. */
        const Route* find(quint32 magic) const;

        std::size_t size() const { return rows_.size(); }

    private:
        std::vector<Route> rows_;  ///< By magic.
    };

}
