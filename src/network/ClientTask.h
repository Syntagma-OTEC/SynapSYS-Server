/**
 * @file ClientTask.h
 * @author SashexSRB
 */

#pragma once

#include <QThreadPool>
#include "../controller/MessageController.h"
#include "../controller/ClientController.h"
#include "../services/UserDatabase.h"
#include "../controller/PresenceController.h"

using nerv::controller::MessageController;
using nerv::controller::PresenceController;
using nerv::services::UserDatabase;

namespace nerv::network {
    /**
     * @class ClientTask
     * @brief Represents a task that handles communication with a single client.
     *
     * This class wraps a client connection into a QRunnable task so it can be executed by a QThreadPool.
     * It delegates actual client handling to the global `handleClient` function,
     * providing access to the server context, message handler, user database, and presence manager.
     */
    class ClientTask : public QRunnable {
    public:
        /**
         * @brief Constructs a ClientTask for a specific client connection.
         * @param clientSocket The socket descriptor for the connected client.
         * @param handler Pointer to the MessageHandler used to process client messages.
         * @param db Pointer to the UserDatabase for managing user data.
         * @param ctx Pointer to the ServerState representing global server context.
         * @param manager Pointer to the PresenceManager for tracking user presence
         */
        ClientTask(int clientSocket, MessageController* handler, UserDatabase* db, ServerState* ctx, PresenceController* manager)
            : socket(clientSocket), messageHandler(handler), userDb(db), context(ctx), presenceManager(manager) {}

        /**
         * @brief Executes the client task.
         *
         * Calls `handleClient` with all relevant pointers and the client socket.
         * This function is automatically invoked by QThreadPool when the task is run.
         */
        void run() override {
            handleClient(socket, *context, *messageHandler, *userDb, presenceManager);
        }

    private:
        /** @brief The socket descriptor for the client connection. */
        int socket;

        /** @brief Pointer to the message handler for this client. */
        MessageController* messageHandler;

        /** @brief Pointer to the user database for managing users. */
        UserDatabase* userDb;

        /** @brief Pointer to the global server state/context. */
        ServerState* context;

        /** @brief Optional pointer to the presence manager for tracking online status. */
        PresenceController* presenceManager = nullptr;
    };
}



