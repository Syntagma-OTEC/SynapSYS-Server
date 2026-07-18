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
#include "ServerIdentity.h"

using nerv::controller::MessageController;
using nerv::controller::PresenceController;
using nerv::services::UserDatabase;

namespace nerv::network {
    class ClientTask : public QRunnable {
    public:
        /**
         * @param identity Pointer to the server's long-term identity, used to
         *                 sign the handshake so clients can authenticate the server.
         */
        ClientTask(int clientSocket, MessageController* handler, UserDatabase* db, ServerState* ctx,
                   PresenceController* manager, const ServerIdentity* identity)
            : socket(clientSocket), messageHandler(handler), userDb(db), context(ctx),
              presenceManager(manager), serverIdentity(identity) {}

        void run() override {
            handleClient(socket, *context, *messageHandler, *userDb, presenceManager, *serverIdentity);
        }

    private:
        int socket;
        MessageController* messageHandler;
        UserDatabase* userDb;
        ServerState* context;
        PresenceController* presenceManager = nullptr;
        const ServerIdentity* serverIdentity;
    };
}