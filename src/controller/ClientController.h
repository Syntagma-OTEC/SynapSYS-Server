/**
* @file ClientController.h
 * @author SashexSRB
 */

#pragma once

#include "MessageController.h"
#include "../model/ServerState.h"
#include "PresenceController.h"
#include "../services/UserDatabase.h"
#include "../services/InviteCodeService.h"
#include "../network/ServerIdentity.h"
#include "../model/ServerServices.h"

using ServerState = synapsys::model::ServerState;
using synapsys::controller::MessageController;
using synapsys::controller::PresenceController;
using synapsys::services::UserDatabase;
using synapsys::services::InviteCodeService;
using synapsys::network::ServerIdentity;
using synapsys::model::ServerServices;


namespace synapsys::controller {
    void handleClient(
        SocketType clientSocket,
        ServerState& context,
        MessageController& messageHandler,
        UserDatabase& userDb,
        PresenceController* manager,
        const ServerServices& services
    );
}