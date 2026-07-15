/**
 * @file Server.h
 * @brief Encapsulates the main server logic, including socket handling and client management.
 * @author SashexSRB
 */

#pragma once
#include "../model/ServerState.h"
#include "../services/UserDatabase.h"
#include "../controller/MessageController.h"
#include "../controller/ConsoleController.h"
#include "../controller/PresenceController.h"
#include "../utils/SocketUtils.h"
#include "ClientTask.h"

#include <QCoreApplication>
#include <QThreadPool>
#include <QSocketNotifier>
#include <thread>
#include <atomic>
#include <iostream>

using nerv::controller::MessageController;
using nerv::controller::ConsoleController;
using nerv::controller::PresenceController;
using nerv::network::ClientTask;

/**
 * @class Server
 * @brief Represents the main TCP server.
 *
 * Handles socket setup, client acceptance, and manages core components like
 * user database, message controller, and presence manager.
 */
class Server {
public:
    /**
     * @brief Constructs the server with a specific port.
     * @param port TCP port to listen on.
     */
    Server(int port);

    /** @brief Destructor closes server socket and cleans up resources. */
    ~Server();

    /**
     * @brief Starts the server event loop.
     * @param app Reference to the QCoreApplication.
     * @return int Exit code from the application.
     */
    int run(QCoreApplication& app);

    void setHardDelete(bool hard) { context_.hardDelete = hard; }

private:
    /** @brief Accepts incoming client connections in a loop. */
    void acceptClients();

    int port_;                          /**< TCP port to listen on. */
    SocketType serverSocket_;           /**< Listening socket descriptor. */
    std::atomic<bool> running_{false};  /**< Flag to control server loop. */

    ServerState context_;               /**< Global server state. */
    UserDatabase userDb_;               /**< User database. */
    MessageController* messageHandler_; /**< Pointer to the message controller. */
    PresenceController* presenceManager_; /**< Pointer to the presence manager. */
};