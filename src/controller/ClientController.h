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

using ServerState = nerv::model::ServerState;
using nerv::controller::MessageController;
using nerv::controller::PresenceController;
using nerv::services::UserDatabase;
using nerv::services::InviteCodeService;
using nerv::network::ServerIdentity;


namespace nerv::controller {
    /**
     * @brief Handles communication with a connected client.
     * @param serverIdentity The server's long-term signing identity, used to
     *                        authenticate the handshake to the client.
     */
    void handleClient(SocketType clientSocket, ServerState& context, MessageController& messageHandler,
                   UserDatabase& userDb, PresenceController* manager,
                   const ServerIdentity& serverIdentity, InviteCodeService& inviteCodeService);
}