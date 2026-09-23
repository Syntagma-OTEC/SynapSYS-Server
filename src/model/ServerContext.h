/**
 * @file ServerContext.h
 * @brief Every long-lived server-wide dependency, as one reference.
 * @author SashexSRB
 *
 * Passed down through the reactor, ClientController, the command handlers and
 * PresenceController so none of them needs a parameter list that grows every
 * time something new is added.
 */
#pragma once

#include "ServerState.h"
#include "ServerServices.h"
#include "../services/UserDatabase.h"
#include "../controller/MessageController.h"

using synapsys::services::UserDatabase;
using synapsys::controller::MessageController;

namespace synapsys::model {
    /**
     * @struct ServerContext
     * @brief References to everything a request handler may need.
     */
    struct ServerContext {
        /** @brief Connected clients, their sockets and secure layers. */
        ServerState& state;

        /** @brief Accounts, keys and mailboxes. */
        UserDatabase& userDatabase;

        /** @brief Channel messages, and the broadcast paths. */
        MessageController& messageController;

        /** @brief Identity, invite codes, rate limiters and the icon. */
        ServerServices& services;
    };
}