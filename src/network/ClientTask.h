/**
* @file ClientTask.h
 * @author SashexSRB
 */

#pragma once

#include <QThreadPool>
#include <atomic>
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
            PresenceController* manager,
            std::atomic<int>& activeConnections
        ) :
            socket(clientSocket),
            context(context),
            presenceManager(manager),
            activeConnections(activeConnections) {
        }

        void run() override {
            // Releases the connection slot however this scope exits. A
            // controller that throws would otherwise leak a slot and shrink
            // the server's capacity permanently, one failure at a time.
            struct SlotGuard {
                std::atomic<int>& n;
                ~SlotGuard() { n.fetch_sub(1, std::memory_order_relaxed); }
            } guard{activeConnections};

            ClientController controller(socket, context, presenceManager);
            controller.run();
        }

    private:
        int socket;
        ServerContext& context;
        PresenceController* presenceManager = nullptr;
        std::atomic<int>& activeConnections;
    };
}