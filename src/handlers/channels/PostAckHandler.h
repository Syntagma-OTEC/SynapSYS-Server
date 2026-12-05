/**
 * @file PostAckHandler.h
 * @brief Announcement posts that ask their readers to confirm: Got it, how many did, and reminding the rest.
 * @author SashexSRB
 *
 * Readers learn only how many confirmed; its author and managers learn who has not. A reminder reaches those
 * online at once and stays in the inbox until they press Got it.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_POST_ACK, MAGIC_POST_ACKS and MAGIC_POST_REMIND. */
    class PostAckHandler : public FramesOf<PostAckHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Got it, from a reader of the post. */
        void handleAck(ClientRequest& r);

        /** @brief How many got it, of how many; and who has not, for its author and managers. */
        void handleAcks(ClientRequest& r);

        /** @brief Reminds those who have not, once every 12 hours. */
        void handleRemind(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // Ids, a version, an index, a flag.
            { MAGIC_POST_ACK,    MAGIC_POST_ACK_RESPONSE,    4 * KiB, Access::LoggedIn, on<&PostAckHandler::handleAck> },
            { MAGIC_POST_ACKS,   MAGIC_POST_ACKS_RESPONSE,   4 * KiB, Access::LoggedIn, on<&PostAckHandler::handleAcks> },
            { MAGIC_POST_REMIND, MAGIC_POST_REMIND_RESPONSE, 4 * KiB, Access::LoggedIn, on<&PostAckHandler::handleRemind> },
        };
    };
}
