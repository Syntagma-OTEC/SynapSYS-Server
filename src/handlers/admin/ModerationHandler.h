/**
 * @file ModerationHandler.h
 * @brief Administrator and moderator actions against other accounts.
 * @author SashexSRB
 *
 * The only place role permissions are enforced against a target user, so every branch is a privilege-escalation
 * path if it regresses. The rules live in model/Role.h; this only applies them.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Applies promote / demote / kick / ban / unban / delete. */
    class ModerationHandler : public FramesOf<ModerationHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief MAGIC_USER_MGMT_ACTION: applies an action once it is known and permitted, no self-lockout, the target exists and is outranked. */
        void handleUserManagement(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_USER_MGMT_ACTION, MAGIC_USER_MGMT_ACTION_RESPONSE, kAnyBody, Access::LoggedIn, on<&ModerationHandler::handleUserManagement> },
        };
    };

}
