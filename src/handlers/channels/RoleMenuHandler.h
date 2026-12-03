#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/services/RateLimiter.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @brief A Roles channel's requests: its page, saving it, and members picking roles there. MAGIC_ROLEMENU_*.
     *
     * Every pick is a change to the member's own roles, so each is checked
     * as one: the role is on this page, members may pick it now, the member
     * may see the channel and has agreed to the rules, and the group's limit
     * holds. A modified client can take no other role this way.
     */
    class RoleMenuHandler : public FramesOf<RoleMenuHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The page, how many hold each role, and what the asker may do there. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Replaces the page: Manage Channels there and Manage Roles. */
        void handleSave(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Picks or drops a role for oneself. */
        void handlePick(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A channel id, or that and a role; one word for a hand.
            { MAGIC_ROLEMENU_GET,  MAGIC_ROLEMENU_GET_RESPONSE,  4 * KiB,   Access::LoggedIn, on<&RoleMenuHandler::handleGet> },
            { MAGIC_ROLEMENU_PICK, MAGIC_ROLEMENU_PICK_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&RoleMenuHandler::handlePick> },
            // A Roles channel's page: twenty groups, a hundred roles with a line each, escaped at their longest.
            { MAGIC_ROLEMENU_SAVE, MAGIC_ROLEMENU_SAVE_RESPONSE, 128 * KiB, Access::LoggedIn, on<&RoleMenuHandler::handleSave> },
        };
    };

    /**
     * @brief How often one member may pick or drop: thirty times a minute, across every handler.
     *
     * Each change goes to every session of theirs and into everyone's member
     * list, so the bound is per account and shared by its connections.
     */
    services::RateLimiter& rolePickLimiter();
}
