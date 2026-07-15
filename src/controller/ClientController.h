/**
 * @file ClientController.h
 * @author SashexSRB
 */

#pragma once

#include "MessageController.h"
#include "../model/ServerState.h"
#include "PresenceController.h"
#include "../services/UserDatabase.h"

using ServerState = nerv::model::ServerState;
using nerv::controller::MessageController;
using nerv::controller::PresenceController;
using nerv::services::UserDatabase;


namespace nerv::controller {
    /**
     * @brief Handles communication with a connected client.
     *
     * This function processes all messages from a single client, interacting with
     * the server context, message handler, user database, and optionally the
     * presence manager to update user status.
     *
     * @param clientSocket The socket descriptor of the connected client.
     * @param context Reference to the global ServerState.
     * @param messageHandler Reference to the MessageHandler for processing client messages.
     * @param userDb Reference to the UserDatabase for managing user information.
     * @param manager Optional pointer to a PresenceManager for tracking online status.
     */
    void handleClient(SocketType clientSocket, ServerState& context, MessageController& messageHandler, UserDatabase& userDb, PresenceController* manager);
}

