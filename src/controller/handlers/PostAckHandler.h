/**
 * @file PostAckHandler.h
 * @brief Announcement posts that ask their readers to confirm: Got it, how many did, and reminding the rest.
 * @author SashexSRB
 *
 * A post asks when its author ticked "Ask readers to confirm": the server
 * keeps who pressed Got it. Everyone who sees the channel learns how many
 * did, of how many could; its author and whoever manages posts there learn
 * who has not, and may remind them once every 12 hours. A reminder is told
 * at once to those online and kept for the inbox, until they press Got it.
 */

#pragma once

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @class PostAckHandler
     * @brief MAGIC_POST_ACK, MAGIC_POST_ACKS and MAGIC_POST_REMIND.
     */
    class PostAckHandler {
    public:
        explicit PostAckHandler(ServerContext& context);

        /** @brief Got it, from a reader of the post. */
        void handleAck(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief How many got it, of how many; and who has not, for its author and managers. */
        void handleAcks(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Reminds those who have not, once every 12 hours. */
        void handleRemind(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        ServerContext& ctx;
    };
}
