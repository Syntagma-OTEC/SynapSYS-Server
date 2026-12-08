#pragma once

#include "src/handlers/base/FrameHandler.h"
#include "src/services/RateLimiter.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /**
     * @brief A Roles channel's requests: its page, saving it, and members picking roles there.
     * Each pick is checked: role on this page and pickable, channel visible, rules agreed, group limit held,
     * so a modified client can take no other role this way.
     */
    class RoleMenuHandler : public FramesOf<RoleMenuHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The page, how many hold each role, and what the asker may do there. */
        void handleGet(ClientRequest& r);

        /** @brief Replaces the page: Manage Channels there and Manage Roles. */
        void handleSave(ClientRequest& r);

        /** @brief Picks or drops a role for oneself. */
        void handlePick(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A channel id, or that and a role; one word for a hand.
            { Magic::RolemenuGet,  Magic::RolemenuGetResponse,  4 * KiB,   Access::LoggedIn, on<&RoleMenuHandler::handleGet> },
            { Magic::RolemenuPick, Magic::RolemenuPickResponse, 4 * KiB,   Access::LoggedIn, on<&RoleMenuHandler::handlePick> },
            // A Roles channel's page: twenty groups, a hundred roles with a line each, escaped at their longest.
            { Magic::RolemenuSave, Magic::RolemenuSaveResponse, 128 * KiB, Access::LoggedIn, on<&RoleMenuHandler::handleSave> },
        };
    };

    /** @brief Thirty picks or drops a minute per account, shared by its connections, as each change reaches everyone's member list. */
    services::RateLimiter& rolePickLimiter();
}
