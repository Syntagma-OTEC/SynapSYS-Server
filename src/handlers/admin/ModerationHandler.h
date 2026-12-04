/**
* @file ModerationHandler.h
 * @brief Administrator and moderator actions against other accounts.
 * @author SashexSRB
 *
 * Extracted from CommandController. One handler, but it stands alone: it is
 * the only place role permissions are enforced against a target user, and
 * every branch in it is a privilege-escalation path if it regresses. Keeping
 * it in its own file makes that easy to review in isolation.
 *
 * The permission rules themselves live in model/Role.h and are covered by
 * tests/tst_role.cpp - this handler only applies them.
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

        /** @brief Applies an action once the actor is logged in, it is known and permitted, no self-lockout, the target exists and is outranked. */
        bool handleUserManagementAction(ClientRequest& r);

        /** @brief MAGIC_USER_MGMT_ACTION: the action, then everyone's roster again once it changed something. */
        void handleUserManagement(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            { MAGIC_USER_MGMT_ACTION, MAGIC_USER_MGMT_ACTION_RESPONSE, kAnyBody, Access::LoggedIn, on<&ModerationHandler::handleUserManagement> },
        };
    };

}
