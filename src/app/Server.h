/**
 * @file Server.h
 * @brief Encapsulates the main server logic, including socket handling and client management.
 * @author SashexSRB
 */

#pragma once
#include "src/app/ServerState.h"
#include "src/app/ServerServices.h"
#include "src/app/ServerContext.h"
#include "src/store/sql/UserDatabase.h"
#include "src/services/InviteCodeService.h"
#include "src/security/integrity/KeyLog.h"
#include "src/plexus/link/PlexusLinks.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/plexus/calls/PlexusHubCalls.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/app/RateLimiters.h"
#include "src/services/RoleService.h"
#include "src/services/MediaAlbums.h"
#include "src/voice/WatchSessions.h"
#include "src/services/RoleMenus.h"
#include "src/services/export/ExportDownloads.h"
#include "src/channels/MessageController.h"
#include "src/console/ConsoleController.h"
#include "src/services/PresenceController.h"
#include "src/utils/SocketUtils.h"
#include "src/security/ServerIdentity.h"
#include "src/network/Reactor.h"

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

/** @brief Owns the listening socket, the worker pool and the reactor. */
class Server {
public:
    /** @brief Constructs the server. */
    Server(int port);

    /** @brief Closes the listening socket and stops the presence controller. */
    ~Server();

    /** @brief Sets everything up and runs app's event loop until shutdown. @return The exit code, negative if startup failed. */
    int run(QCoreApplication& app);

    /** @brief Chooses whether deleted messages are removed or only marked. */
    void setHardDelete(bool hard) { context_.hardDelete = hard; }

private:
    /** @brief Accept loop, run on its own thread, handing sockets to the reactor. */
    void acceptClients();

    /** @brief Sends clientSocket SERVER_FULL and closes it; refusals are logged as a summary every 10 s, not one line each. */
    void rejectAtCapacity(SocketType clientSocket);

    /** @brief Raises the soft descriptor limit toward what the config needs, up to the hard limit, and warns if short: past it accept() fails and new clients wait. */
    void checkDescriptorLimit();

    int port_;
    SocketType serverSocket_;
    std::atomic<bool> running_{false};

    // Signed-in members' and Plexus links' handlers: the reactor reads every socket on one thread and hands whole reads
    // here, so the size is a throughput knob, not a client cap. Above the core count on purpose: handlers block on the
    // database. Their password checks take one Argon2 slot of their own (HashGate::members()) and answer busy, not queue.
    QThreadPool      workers_;

    /** @brief Runs connections until they have logged in; see Reactor::loginWorkers_. */
    QThreadPool      loginWorkers_;
    int              maxClients_ = 0;
    int              maxPerAddress_ = 0;

    int              sendBufferBytes_ = 0;
    std::atomic<int> activeConnections_{0};

    /** @brief Watches every client socket and schedules work: loginWorkers_ until a connection is signed in, workers_ after. */
    std::unique_ptr<Reactor> reactor_;

    /**
     * @brief Creates the owner account if the users table is empty.
     * Nothing else can mint an administrator; it gets a one-time password it must replace before anything else.
     * @return The lines to show the operator, empty if none. @throws std::runtime_error if it could not be created.
     */
    std::vector<std::string> bootstrapOwnerIfEmpty();

    // Refusals since the last summary line; see rejectAtCapacity().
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
    std::unique_ptr<synapsys::services::KeyLog> keyLog_; ///< The key log; after the identity, which it signs with.
    std::unique_ptr<synapsys::services::PlexusLinks> plexus_; ///< Plexus links; after the identity, before the reactor hands it connections.
    std::unique_ptr<synapsys::services::PlexusDm> plexusDm_;  ///< Cross-server DMs, over plexus_; registered before it starts.

    std::unique_ptr<InviteCodeService> inviteCodeService_;

    std::unique_ptr<synapsys::app::RateLimiters> limiters_;
    std::unique_ptr<synapsys::services::GifSearch> gifSearch_;
    std::unique_ptr<synapsys::services::ServerSettings> serverSettings_;
    std::unique_ptr<synapsys::services::Scheduler> scheduler_;
    std::unique_ptr<synapsys::services::InvitePause> invitePause_;
    std::unique_ptr<synapsys::services::SlowModeTracker> slowMode_;
    std::unique_ptr<synapsys::services::BlockList> blocks_;
    std::unique_ptr<synapsys::controller::ReflexEngine> reflexes_;
    std::unique_ptr<synapsys::controller::CallService> calls_;
    std::unique_ptr<synapsys::services::PlexusHubs> plexusHubs_;    ///< Plexus Hubs, over plexus_; registered before it starts.
    std::unique_ptr<synapsys::services::PlexusCalls> plexusCalls_;  ///< DM calls across links, over plexus_ and calls_.
    std::unique_ptr<synapsys::services::PlexusHubCalls> plexusHubCalls_;  ///< Hub voice and streaming calls, over plexusHubs_ and plexusCalls_.

    std::unique_ptr<synapsys::services::ServerProfile> serverProfile_;
    std::unique_ptr<synapsys::services::ExportDownloads> exports_;  ///< Members' own exports; reset before the databases close.

    // Built once in run(): services_ once its members exist, serverContext_ after the message controller, with later
    // services set into it as they start. Optional because both hold references; declared last so they go first.
    std::optional<ServerServices> services_;
    std::optional<ServerContext> serverContext_;
};