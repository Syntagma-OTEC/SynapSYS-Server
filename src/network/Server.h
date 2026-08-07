/**
* @file Server.h
 * @brief Encapsulates the main server logic, including socket handling and client management.
 * @author SashexSRB
 */

#pragma once
#include "../model/ServerState.h"
#include "../model/ServerServices.h"
#include "../model/ServerContext.h"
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
#include <optional>
#include <iostream>

using synapsys::controller::MessageController;
using synapsys::controller::ConsoleController;
using synapsys::controller::PresenceController;
using synapsys::network::ClientTask;
using synapsys::network::ServerIdentity;
using synapsys::services::InviteCodeService;
using synapsys::services::RateLimiter;
using synapsys::model::ServerServices;
using synapsys::model::ServerContext;
using synapsys::network::ServerIcon;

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
    UserDatabase userDatabase_;
    MessageController* messageController_;
    PresenceController* presenceController_;

    std::unique_ptr<ServerIdentity> serverIdentity_; ///< Server's long-term signing identity, loaded at startup.

    std::unique_ptr<InviteCodeService> inviteCodeService_;

    std::unique_ptr<RateLimiter> loginLimiter_;
    std::unique_ptr<RateLimiter> inviteLimiter_;
    std::unique_ptr<RateLimiter> prekeyLimiter_;

    std::unique_ptr<ServerIcon> serverIcon_;

    // Built once, after the members above exist: bundles everything
    // long-lived so downstream constructors (ClientTask, ClientController,
    // CommandController, PresenceController...) take one reference instead
    // of threading four+ separate ones through by hand. std::optional
    // because neither ServerServices nor ServerContext is default-
    // constructible (both hold references), and their real values aren't
    // ready until partway through run().
    std::optional<ServerServices> services_;
    std::optional<ServerContext> serverContext_;
};