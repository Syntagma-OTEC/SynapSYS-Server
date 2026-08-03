/**
* @file ClientTask.h
 * @author SashexSRB
 */

#pragma once

#include <QThreadPool>
#include "../controller/ClientController.h"
#include "../controller/PresenceController.h"
#include "../model/ServerContext.h"

using synapsys::controller::PresenceController;
using synapsys::controller::ClientController;
using synapsys::model::ServerContext;

namespace synapsys::network {
    class ClientTask : public QRunnable {
    public:
        ClientTask(
            int clientSocket,
            ServerContext& context,
            PresenceController* manager
        ) :
            socket(clientSocket),
            context(context),
            presenceManager(manager) {
        }

        void run() override {
            ClientController controller(socket, context, presenceManager);
            controller.run();
        }

    private:
        int socket;
        ServerContext& context;
        PresenceController* presenceManager = nullptr;
    };
}