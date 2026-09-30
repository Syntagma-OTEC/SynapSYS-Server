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

#include "../../model/ServerContext.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /**
     * @class ModerationHandler
     * @brief Applies promote / demote / kick / ban / unban / delete.
     */
    class ModerationHandler {
    public:
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit ModerationHandler(ServerContext& context);

        /**
         * @brief Validates and applies a user-management action.
         *
         * Enforces, in order: the actor is logged in, the action is known, the
         * actor's role permits it, the target is not the actor for actions
         * that would lock them out, the target exists, and the actor outranks
         * the target.
         */
        bool handleUserManagementAction(const std::string& message, SocketType clientSocket,
                                         Client& client, SecureLayer* secureLayer);

    private:
        /** @brief Shared server context: state, user DB, message handler, services. */
        ServerContext& ctx;
    };

}
