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

using ServerState = nerv::model::ServerState;
using nerv::controller::MessageController;
using nerv::controller::PresenceController;
using nerv::services::UserDatabase;
using nerv::services::InviteCodeService;
using nerv::network::ServerIdentity;
using nerv::model::ServerServices;


namespace nerv::controller {
    void handleClient(
        SocketType clientSocket,
        ServerState& context,
        MessageController& messageHandler,
        UserDatabase& userDb,
        PresenceController* manager,
        const ServerServices& services
    );
}