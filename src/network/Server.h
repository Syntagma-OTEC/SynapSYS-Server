/**
* @file Server.h
 * @brief Encapsulates the main server logic, including socket handling and client management.
 * @author SashexSRB
 */

#pragma once
#include "../model/ServerState.h"
#include "../model/ServerServices.h"
#include "../services/UserDatabase.h"
#include "../services/InviteCodeService.h"
#include "../services/RateLimiter.h"
#include "../controller/MessageController.h"
#include "../controller/ConsoleController.h"
#include "../controller/PresenceController.h"
#include "../utils/SocketUtils.h"
#include "../network/ServerIdentity.h"
#include "ClientTask.h"

#include <QCoreApplication>
#include <QThreadPool>
#include <QSocketNotifier>
#include <thread>
#include <atomic>
#include <memory>
#include <iostream>

using nerv::controller::MessageController;
using nerv::controller::ConsoleController;
using nerv::controller::PresenceController;
using nerv::network::ClientTask;
using nerv::network::ServerIdentity;
using nerv::services::InviteCodeService;
using nerv::services::RateLimiter;
using nerv::model::ServerServices;
using nerv::network::ServerIcon;

class Server {
public:
    Server(int port);
    ~Server();

    int run(QCoreApplication& app);

    void setHardDelete(bool hard) { context_.hardDelete = hard; }

private:
    void acceptClients();

    int port_;
    SocketType serverSocket_;
    std::atomic<bool> running_{false};

    ServerState context_;
    UserDatabase userDb_;
    MessageController* messageHandler_;
    PresenceController* presenceManager_;

    std::unique_ptr<ServerIdentity> serverIdentity_; ///< Server's long-term signing identity, loaded at startup.

    std::unique_ptr<InviteCodeService> inviteCodeService_;

    std::unique_ptr<RateLimiter> loginLimiter_;
    std::unique_ptr<RateLimiter> inviteLimiter_;

    std::unique_ptr<ServerIcon> serverIcon_;
};