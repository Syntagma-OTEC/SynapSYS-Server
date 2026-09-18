/**
* @file ServerContext.h
 * @brief Bundles every long-lived, server-wide dependency into one object
 *        so it can be threaded through ClientTask -> ClientController ->
 *        the command handlers / PresenceController as a single reference
 *        instead of an ever-growing parameter list.
 * @author SashexSRB
 */
#pragma once

#include "ServerState.h"
#include "ServerServices.h"
#include "../services/UserDatabase.h"
#include "../controller/MessageController.h"

using synapsys::services::UserDatabase;
using synapsys::controller::MessageController;

namespace synapsys::model {
    struct ServerContext {
        ServerState& state;
        UserDatabase& userDatabase;
        MessageController& messageController;
        ServerServices& services;
    };
}