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
#include "../services/KeyLog.h"
#include "../services/PlexusLinks.h"
#include "../services/PlexusDm.h"
#include "../services/PlexusCalls.h"
#include "../services/PlexusHubCalls.h"
#include "../services/PlexusHubs.h"
#include "../services/RateLimiter.h"
#include "../services/RoleService.h"
#include "../services/MediaAlbums.h"
#include "../services/WatchSessions.h"
#include "../services/RoleMenus.h"
#include "../controller/MessageController.h"
#include "../controller/ConsoleController.h"
#include "../controller/PresenceController.h"
#include "../utils/SocketUtils.h"
#include "../network/ServerIdentity.h"
#include "Reactor.h"

#include <QCoreApplication>
#include <QThreadPool>
#include <QSocketNotifier>
#include <QDateTime>
#include <thread>
#include <atomic>
#include <memory>
#include <optional>
#include <iostream>

using synapsys::controller::MessageController;
using synapsys::controller::ConsoleController;
using synapsys::controller::PresenceController;
using synapsys::network::Reactor;
using synapsys::network::ServerIdentity;
using synapsys::services::InviteCodeService;
using synapsys::services::RateLimiter;
using synapsys::model::ServerServices;
using synapsys::model::ServerContext;

/**
 * @class Server
 * @brief Owns the listening socket, the worker pool and the reactor.
 */
class Server {
public:
    /**
     * @brief Constructs the server.
     * @param port TCP port to listen on.
     */
    Server(int port);

    /** @brief Closes the listening socket and stops the presence controller. */
    ~Server();

    /**
     * @brief Sets everything up and runs until shutdown.
     * @param app The application whose event loop to run.
     * @return The application's exit code, or -1 if startup failed.
     */
    int run(QCoreApplication& app);

    /**
     * @brief Chooses whether deleted messages are removed or only marked.
     * @param hard true to delete rows outright.
     */
    void setHardDelete(bool hard) { context_.hardDelete = hard; }

private:
    /** @brief Accept loop, run on its own thread, handing sockets to the reactor. */
    void acceptClients();

    /** @brief Rejects clientSocket with SERVER_FULL and closes it. */
    void rejectAtCapacity(SocketType clientSocket);

    /**
     * @brief Makes sure the process may open as many descriptors as it is configured to need.
     *
     * Raises the soft limit toward the hard one if that is short, and warns
     * if even that is not enough: past the limit accept() fails, and every
     * client trying to connect is turned away with nothing in the log to say
     * why.
     */
    void checkDescriptorLimit();

    int port_;
    SocketType serverSocket_;
    std::atomic<bool> running_{false};

    // --- Connection capacity ------------------------------------------------
    //
    // No longer a thread per client. Reactor reads every socket from one
    // thread and hands whole reads to this pool, so a worker is held only for
    // as long as a handler runs rather than for the life of a connection, and
    // the pool size is a throughput knob rather than a ceiling on clients.
    //
    // It is still sized well above the core count on purpose: handlers block,
    // and they are meant to. Argon2 is deliberately slow and every database
    // call waits, so sizing this to the number of cores would leave the
    // machine idle while logins queue.
    QThreadPool      workers_;

    /** @brief Runs connections until they have logged in; see Reactor::loginWorkers_. */
    QThreadPool      loginWorkers_;
    int              maxClients_ = 0;
    int              maxPerAddress_ = 0;

    /**
     * @brief New connections per address, a budget that refills: ACCEPT_RATE_LIMIT per ten seconds.
     *
     * The caps above bound how many one address holds at once; this bounds
     * how fast it can open and close them, which is what churning through
     * the pre-login slots to push other people out takes.
     */
    std::unique_ptr<RateLimiter> acceptLimiter_;
    int              sendBufferBytes_ = 0;
    std::atomic<int> activeConnections_{0};

    /** @brief Watches every client socket and schedules work onto workers_. */
    std::unique_ptr<Reactor> reactor_;

    /**
     * @brief Creates the owner account if the users table is empty.
     *
     * Nothing else in the server can mint an administrator. The account gets
     * a one-time password and must set its own before it can do anything.
     *
     * @return The lines to show the operator, empty if nothing was created.
     * @throws std::runtime_error if the account could not be created.
     */
    std::vector<std::string> bootstrapOwnerIfEmpty();

    // Refusals are summarised rather than logged one line each - see
    // rejectAtCapacity().
    std::atomic<int> rejectedSinceLog_{0};
    qint64           lastRejectLogMs_ = 0;

    ServerState context_;
    UserDatabase userDatabase_;
    std::unique_ptr<synapsys::services::RoleService> roles_;
    std::unique_ptr<synapsys::services::RoleMenus> roleMenus_;
    std::unique_ptr<synapsys::services::MediaAlbums> mediaAlbums_;
    std::unique_ptr<synapsys::services::WatchSessions> watchSessions_;
    MessageController* messageController_;
    PresenceController* presenceController_;

    std::unique_ptr<ServerIdentity> serverIdentity_; ///< Server's long-term signing identity, loaded at startup.
    std::unique_ptr<synapsys::services::KeyLog> keyLog_; ///< The key log (17b-2); after the identity, which it signs with.
    std::unique_ptr<synapsys::services::PlexusLinks> plexus_; ///< Plexus links (17g-1); after the identity, before the reactor hands it connections.
    std::unique_ptr<synapsys::services::PlexusDm> plexusDm_;  ///< Cross-server DMs (17g-2a), over plexus_; registered before it starts.

    std::unique_ptr<InviteCodeService> inviteCodeService_;

    std::unique_ptr<RateLimiter> loginLimiter_;
    std::unique_ptr<RateLimiter> loginNameLimiter_;
    std::unique_ptr<RateLimiter> inviteLimiter_;
    std::unique_ptr<RateLimiter> prekeyLimiter_;
    std::unique_ptr<RateLimiter> loginIpLimiter_;
    std::unique_ptr<RateLimiter> loginAttemptLimiter_;
    std::unique_ptr<RateLimiter> loginNetLimiter_;
    std::unique_ptr<RateLimiter> loginAttemptNetLimiter_;
    std::unique_ptr<RateLimiter> recoveryLimiter_;
    std::unique_ptr<RateLimiter> passwordOpLimiter_;
    std::unique_ptr<RateLimiter> linkJoinLimiter_;   ///< Joins of a pending device link, per account.
    std::unique_ptr<RateLimiter> uploadLimiter_;
    std::unique_ptr<RateLimiter> gifLimiter_;
    std::unique_ptr<RateLimiter> chatLimiter_;
    std::unique_ptr<RateLimiter> typingLimiter_;
        std::unique_ptr<RateLimiter> queryLimiter_;
        std::unique_ptr<RateLimiter> transferLimiter_;
        std::unique_ptr<RateLimiter> searchLimiter_;
    std::unique_ptr<synapsys::services::GifSearch> gifSearch_;
    std::unique_ptr<synapsys::services::ServerSettings> serverSettings_;
    std::unique_ptr<synapsys::services::Scheduler> scheduler_;
    std::unique_ptr<synapsys::services::InvitePause> invitePause_;
    std::unique_ptr<synapsys::services::SlowModeTracker> slowMode_;
    std::unique_ptr<synapsys::services::BlockList> blocks_;
    std::unique_ptr<synapsys::controller::ReflexEngine> reflexes_;
    std::unique_ptr<synapsys::controller::CallService> calls_;
    std::unique_ptr<synapsys::services::PlexusHubs> plexusHubs_;    ///< Plexus Hubs (17g-5), over plexus_; registered before it starts.
    std::unique_ptr<synapsys::services::PlexusCalls> plexusCalls_;  ///< DM calls across links (17g-4a), over plexus_ and calls_' LiveKit.
    std::unique_ptr<synapsys::services::PlexusHubCalls> plexusHubCalls_;  ///< Hub voice and streaming calls (17g-6c), over plexusHubs_ and plexusCalls_.

    std::unique_ptr<synapsys::services::ServerProfile> serverProfile_;
    std::unique_ptr<RateLimiter> profileLimiter_;

    // Built once, after the members above exist: bundles everything
    // long-lived so downstream constructors (ClientTask, ClientController,
    // the command handlers, PresenceController...) take one reference instead
    // of threading four+ separate ones through by hand. std::optional
    // because neither ServerServices nor ServerContext is default-
    // constructible (both hold references), and their real values aren't
    // ready until partway through run().
    std::optional<ServerServices> services_;
    std::optional<ServerContext> serverContext_;
};