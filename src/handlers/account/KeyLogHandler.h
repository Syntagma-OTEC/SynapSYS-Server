/**
 * @file KeyLogHandler.h
 * @brief The key log's heads and consistency proofs, for clients checking that it only grows.
 *
 * Every answer that hands out an identity key or a device list carries its
 * own inclusion proof (security/integrity/KeyLog.h). These two frames are for the rest:
 * the latest signed head (MAGIC_KEYLOG_HEAD), and the proof that the log at
 * one head's size is the start of the log at a later one
 * (MAGIC_KEYLOG_CONSISTENCY), which a client asks for whenever it sees a
 * larger head than the one it kept, its own or one a contact sent it.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_KEYLOG_HEAD and MAGIC_KEYLOG_CONSISTENCY. */
    class KeyLogHandler : public FramesOf<KeyLogHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief {} → {status, sth:{size, root, timestamp, signature}}; NO_HEAD while the log is empty. */
        void handleHead(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief {from, to} → {status, from, to, proof:[hash]}.
         *
         * 0 < from < to <= the latest head's size, both JSON integers;
         * INVALID_FORMAT otherwise, OUT_OF_RANGE past the latest head.
         */
        void handleConsistency(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // Nothing; two sizes (and the server they are of).
            { MAGIC_KEYLOG_HEAD,        MAGIC_KEYLOG_HEAD_RESPONSE,        4 * KiB, Access::LoggedIn, on<&KeyLogHandler::handleHead>, Remote::Taken },
            { MAGIC_KEYLOG_CONSISTENCY, MAGIC_KEYLOG_CONSISTENCY_RESPONSE, 4 * KiB, Access::LoggedIn, on<&KeyLogHandler::handleConsistency>, Remote::Taken },
        };
    };

} // namespace synapsys::controller
