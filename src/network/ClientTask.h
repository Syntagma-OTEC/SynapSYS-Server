/**
* @file ClientTask.h
 * @author SashexSRB
 */

#pragma once

#include <QDebug>
#include <QThreadPool>
#include <atomic>
#include "../controller/ClientController.h"
#include "../controller/PresenceController.h"
#include "../model/ServerContext.h"
#include "../utils/SocketUtils.h"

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

            // Second line of defence. dispatch() catches per message, but the
            // handshake, the socket loop and cleanup are outside that, and
            // anything escaping here would terminate the whole process rather
            // than drop one connection.
            try {
                ClientController controller(socket, context, presenceManager);
                controller.run();
            } catch (const std::exception& e) {
                qWarning() << "Client task on socket" << socket << "failed:" << e.what();
                SocketUtils::closeSocket(socket);
            } catch (...) {
                qWarning() << "Client task on socket" << socket << "failed with a non-standard exception";
                SocketUtils::closeSocket(socket);
            }
        }

    private:
        int socket;
        ServerContext& context;
        PresenceController* presenceManager = nullptr;
        std::atomic<int>& activeConnections;
    };
}