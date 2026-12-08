/**
 * @file KeyLogHandler.h
 * @brief The key log's heads and consistency proofs, for clients checking that it only grows.
 *
 * Key and device list answers carry their own inclusion proofs. A client asks for a consistency
 * proof whenever it sees a larger head than the one it kept, its own or one a contact sent it.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Magic::KeylogHead and Magic::KeylogConsistency. */
    class KeyLogHandler : public FramesOf<KeyLogHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief {} → {status, sth:{size, root, timestamp, signature}}; NO_HEAD while the log is empty. */
        void handleHead(ClientRequest& r);

        /** @brief {from, to} → {status, from, to, proof:[hash]}; 0 < from < to JSON integers else INVALID_FORMAT, OUT_OF_RANGE past the latest head. */
        void handleConsistency(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // Nothing; two sizes (and the server they are of).
            { Magic::KeylogHead,        Magic::KeylogHeadResponse,        4 * KiB, Access::LoggedIn, on<&KeyLogHandler::handleHead>, Remote::Taken },
            { Magic::KeylogConsistency, Magic::KeylogConsistencyResponse, 4 * KiB, Access::LoggedIn, on<&KeyLogHandler::handleConsistency>, Remote::Taken },
        };
    };

} // namespace synapsys::controller
