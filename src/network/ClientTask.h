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
#include "../model/ServerServices.h"

using synapsys::controller::MessageController;
using synapsys::controller::PresenceController;
using synapsys::services::UserDatabase;
using synapsys::model::ServerServices;

namespace synapsys::network {
    class ClientTask : public QRunnable {
    public:
        /**
         * @param identity Pointer to the server's long-term identity, used to
         *                 sign the handshake so clients can authenticate the server.
         */
        ClientTask(
            int clientSocket,
            MessageController* handler,
            UserDatabase* db,
            ServerState* ctx,
            PresenceController* manager,
            const ServerServices& services
        ) :
            socket(clientSocket),
            messageHandler(handler),
            userDb(db),
            context(ctx),
            presenceManager(manager),
            services(services) {
        }

        void run() override {
            handleClient(socket, *context, *messageHandler, *userDb, presenceManager, services);
        }

    private:
        int socket;
        MessageController* messageHandler;
        UserDatabase* userDb;
        ServerState* context;
        PresenceController* presenceManager = nullptr;
        ServerServices services;
    };
}