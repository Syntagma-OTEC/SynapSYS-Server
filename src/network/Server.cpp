#include "src/network/Server.h"
#include "src/controller/handlers/WatchHandler.h"

#include <unistd.h>

#include "src/utils/LogStreamBuf.h"
#include "src/utils/AuthUtils.h"
#include "src/utils/ThreadCounts.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/ImageUtils.h"
#include "src/shared/LoginCredential.h"
#include "src/services/CredentialVerifier.h"
#include "src/services/DocSeal.h"
#include "src/services/IntegrityAnchor.h"
#include "src/services/RowSeal.h"
#include "src/shared/IdentityFingerprint.h"
#include "src/controller/handlers/HandlerSupport.h"
#include "src/controller/handlers/PostScheduleHandler.h"
#include "src/controller/handlers/AttachmentHandler.h"
#include "src/controller/handlers/PlexusHandler.h"
#include "src/controller/handlers/PlexusDmHandler.h"
#include "src/controller/handlers/HubHandler.h"
#include "src/controller/reflexes/ReflexEngine.h"
#include "src/controller/CallService.h"
#include "src/services/ApoptosisSwitch.h"
#include "src/services/ContentCipher.h"
#include "src/services/FieldCipher.h"
#include "src/services/ServerKeyStartup.h"
#include "src/services/StorageEraser.h"

#include <sodium.h>
#include <sys/resource.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#include <vector>

synapsys::controller::ConsoleController* synapsys::controller::g_console = nullptr;

Server::Server(int port)
    : port_(port),
      serverSocket_(-1),
      messageController_(nullptr),
      presenceController_(nullptr)
{}

Server::~Server() {
    running_ = false;
    if (!context_.shuttingDown) {
        SocketUtils::closeSocket(serverSocket_);
    }

    if (presenceController_) presenceController_->deleteLater();
}

int Server::run(QCoreApplication& app) {
    // Read once: arming or disarming the codes takes a restart, never a client.
    const std::string apoptosisSetting = dotenv::config.get<std::string>("SYNAPSYS_APOPTOSIS", "");
    const std::optional<bool> apoptosisArmed = synapsys::services::apoptosis::parse(apoptosisSetting);
    if (!apoptosisArmed) {
        std::cerr << "FATAL: SYNAPSYS_APOPTOSIS must be on or off (got " << apoptosisSetting << ")\n";
        return -1;
    }
    synapsys::services::apoptosis::setArmed(*apoptosisArmed);

    // Connections, not members: room for about 500 members on two devices each.
    maxClients_ = dotenv::config.get<int>("MAX_CLIENTS", 1000);
    if (maxClients_ <= 0) {
        std::cerr << "FATAL: MAX_CLIENTS must be greater than zero (got " << maxClients_ << ")\n";
        return -1;
    }

    if (dotenv::config.get<int>("WORKER_THREADS", 16) <= 0) {
        std::cerr << "FATAL: WORKER_THREADS must be greater than zero (got "
                  << dotenv::config.get<int>("WORKER_THREADS", 16) << ")\n";
        return -1;
    }
    const int workerThreads = synapsys::threads::workers();
    workers_.setMaxThreadCount(workerThreads);

    // One address gets a share of the connection budget, not all of it: a
    // single host opening sockets and sitting on them must not be able to
    // turn everyone else away with SERVER_FULL.
    maxPerAddress_ = dotenv::config.get<int>("MAX_CONNECTIONS_PER_ADDRESS", 32);
    if (maxPerAddress_ <= 0) {
        std::cerr << "FATAL: MAX_CONNECTIONS_PER_ADDRESS must be greater than zero (got " << maxPerAddress_ << ")\n";
        return -1;
    }

    sendBufferBytes_ = dotenv::config.get<int>("SOCKET_SEND_BUFFER_KB", 512) * 1024;

    // How long a frame waits for a peer to take a single byte of it. Shorter
    // than the layer's default in tests, where every second counts.
    synapsys::network::SecureLayer::setSendStallSeconds(
        dotenv::config.get<int>("SEND_STALL_SECS", synapsys::network::SecureLayer::kDefaultSendStallSeconds));

    // Never expire idle workers: they are cheap to keep and letting them die
    // only churns thread creation during a reconnect storm, which is exactly
    // when the server is busiest.
    workers_.setExpiryTimeout(-1);

    // Logins on their own threads: one per password check that may run at
    // once, and two for the quick steps around them, the handshake, the salt
    // and resuming. A crowd logging in then waits behind itself, never in
    // front of members who are already in.
    const int loginThreads = synapsys::threads::logins();
    loginWorkers_.setMaxThreadCount(loginThreads);
    loginWorkers_.setExpiryTimeout(-1);

    std::cout << "[INFO] Client capacity: " << maxClients_ << " concurrent connections, "
              << workerThreads << " worker threads, " << loginThreads << " for logins\n";

    checkDescriptorLimit();

    serverSocket_ = SocketUtils::createSocket();
    if (serverSocket_ == -1) return -1;

    if (!SocketUtils::setReuseAddr(serverSocket_)) return -1;
    // Before anything is written, so a taken port leaves no unseen owner password; all interfaces unless BIND_ADDRESS.
    if (!SocketUtils::bindSocket(serverSocket_, port_, dotenv::config.get<std::string>("BIND_ADDRESS", ""))) return -2;

    // Before either database is written to: every sealed write tells the anchor first.
    {
        QString why;
        if (!synapsys::services::anchor::open(&why)) {
            std::cerr << "FATAL: the integrity anchor could not be opened: " << why.toStdString() << "\n";
            return -1;
        }
    }

    try {
        if (!userDatabase_.initializeDatabase()) {
            if (userDatabase_.sealedUnderAnotherKey())
                synapsys::services::serverkey::discardIfCreatedThisStart();
            else
                std::cerr << "Failed to initialize DB\n";
            return -1;
        }
    } catch (const std::exception& e) {
        // acquire() throws when no pooled connection comes free. Uncaught here
        // it would be std::terminate rather than a message and a clean exit.
        std::cerr << "Failed to initialize DB: " << e.what() << "\n";
        return -1;
    }

    try {
        roles_ = std::make_unique<synapsys::services::RoleService>(userDatabase_);
        roleMenus_ = std::make_unique<synapsys::services::RoleMenus>(userDatabase_);
        mediaAlbums_ = std::make_unique<synapsys::services::MediaAlbums>(userDatabase_);
    } catch (const std::exception& e) {
        std::cerr << "Failed to load roles: " << e.what() << "\n";
        return -1;
    }

    // Before the owner is bootstrapped: its credential is bound to this key.
    try {
        synapsys::utils::SecretBuffer seed(crypto_sign_SEEDBYTES);
        if (!synapsys::services::serverkey::identitySeedAtStart(seed)) return -1;
        serverIdentity_ = std::make_unique<ServerIdentity>(seed);
    } catch (const std::exception& e) {
        std::cerr << "Failed to load server identity: " << e.what() << "\n";
        return -1;
    }

    // Both secrets are in use now, as derived keys: the identity above, and
    // the data key inside the user database. Nothing reads them again, and
    // the less often they sit in memory as text the less a crash or a stray
    // read can carry off. Forgotten rather than only erased, because the
    // databases constructed later reload the .env.
    dotenv::config.forget("SERVER_IDENTITY_SEED_B64");
    if (!synapsys::auth::prepareKeys() || !synapsys::services::rowseal::prepareKeys()
        || !synapsys::services::docseal::prepareKeys() || !synapsys::services::anchor::prepareKeys()) {
        std::cerr << "FATAL: the keys for login credentials and database seals could not be made\n";
        return -1;
    }
    synapsys::services::FieldCipher::forgetDataKey();

    std::cout << "[INFO] Server identity fingerprint: "
              << synapsys::network::identityFingerprint(serverIdentity_->publicKeyBytes()).toStdString()
              << "\n";

    // The key log, checked against the anchor and filled the first time, before any key is written.
    keyLog_ = std::make_unique<synapsys::services::KeyLog>(userDatabase_, *serverIdentity_);
    userDatabase_.setKeyLog(keyLog_.get());
    {
        QString why;
        if (!keyLog_->start(userDatabase_.freshSchema(), &why)) {
            std::cerr << "FATAL: the key log could not be started: " << why.toStdString() << "\n";
            return -1;
        }
    }

    std::vector<std::string> bootstrapNotice;
    try {
        bootstrapNotice = bootstrapOwnerIfEmpty();
    } catch (const std::exception& e) {
        std::cerr << "Failed to bootstrap the owner account: " << e.what() << "\n";
        return -1;
    }

    // Once: the picture every account used to be given goes; the owner's becomes the crown.
    userDatabase_.replaceFormerDefaultAvatars(roles_->ownerId(), ownerAvatarBase64());

    if (roles_->ownerId() == 0) {
        // Only if the owner role was taken from everyone from the console.
        // The server runs, but nobody can manage anything until it is given.
        std::cerr << "[WARN] No account holds the owner role. Give it to one from the console: /owner <username>\n";
    }

    inviteCodeService_ = std::make_unique<InviteCodeService>("invite_codes.json");

    // Guessing is counted in failures and locked out: a password, an invite
    // code, a recovery. Everything else is a budget that refills, which slows
    // a busy member down to its rate instead of shutting them out for a while.
    // Keyed by address and name (AuthHandler): a stranger guessing at a name
    // locks out only themselves, never the name's holder.
    loginLimiter_ = std::make_unique<RateLimiter>(5, 300, 60); // 5 fails / 5 min → 60s lockout
    // Doubling each time up to an hour: an address kept guessing at a name
    // yields a few guesses an hour instead of a guess a minute for ever.
    loginLimiter_->escalateUpTo(60 * 60);
    // The same name from every address: past 10 wrong passwords in 5 minutes,
    // devices the account does not know are turned away for 5 minutes. Its
    // known devices and remembered logins still get in.
    loginNameLimiter_ = std::make_unique<RateLimiter>(10, 300, 300);
    inviteLimiter_ = std::make_unique<RateLimiter>(10, 600, 300); // 10 fails / 10 min → 5 min lockout

    // Per address, alongside the per-username one: on its own, a limiter keyed
    // by username lets anyone lock any account by guessing at it.
    loginIpLimiter_ = std::make_unique<RateLimiter>(20, 300, 300);   // 20 fails / 5 min -> 5 min lockout

    // Recovery runs before any login and costs an Argon2 per guess, so it is
    // budgeted per address and counts every request, not only failures.
    // Configurable like the chat limit, because a test makes more recovery
    // requests in a few minutes than anyone recovering an account would.
    const int recoveriesPerTenMinutes = std::clamp(dotenv::config.get<int>("RECOVERY_RATE_LIMIT", 10), 1, 1000);
    recoveryLimiter_ = std::make_unique<RateLimiter>(recoveriesPerTenMinutes, 600, 600);  // requests / 10 min -> 10 min lockout

    // Each budget: so many at once, then the same again over its window, a
    // little at a time. Every one can be set in the .env, per its window.
    const auto budget = [](const char* key, int fallback, int windowSeconds) {
        return std::make_unique<RateLimiter>(
            RateLimiter::refilling(std::clamp(dotenv::config.get<int>(key, fallback), 1, 1000000), windowSeconds));
    };

    // Prekey bundles, which hand out one-time keys: thirty a minute.
    prekeyLimiter_ = budget("PREKEY_RATE_LIMIT", 30, 60);

    // Sixty uploads in ten minutes is a busy afternoon of screenshots.
    uploadLimiter_ = budget("UPLOAD_RATE_LIMIT", 60, 600);

    // A picker page is one search and one batch of previews; typing a query
    // is a search per pause. Generous for a person, short work for a script.
    gifLimiter_ = budget("GIF_RATE_LIMIT", 120, 60);

    // Messages count whether or not they were stored: what is being bounded
    // is how often one account makes the server broadcast.
    chatLimiter_ = budget("CHAT_RATE_LIMIT", 30, 10);
    typingLimiter_ = budget("TYPING_RATE_LIMIT", 20, 10);

    // Reads that cost the database and the line: a history page, an unread
    // query, a lookup, a batch of avatars, and what each kind of channel asks
    // for as it opens. Opening one is several of them, so a person going
    // through channels quickly makes a few a second; a script, a great many.
    queryLimiter_ = budget("QUERY_RATE_LIMIT", 360, 60);

    // Searches apart from those, as they are typed: one per pause in the
    // typing. The index answers in microseconds; this bounds a script.
    searchLimiter_ = budget("SEARCH_RATE_LIMIT", 180, 60);

    // Attachment chunks of 256 KiB: 1,200 a minute is some 300 MB, far past
    // anyone viewing or sending files, and a bound on anyone scripting it.
    transferLimiter_ = budget("TRANSFER_RATE_LIMIT", 1200, 60);

    // Sixty connections in ten seconds from one address is many households
    // behind one router reconnecting at once; a churning script needs more.
    acceptLimiter_ = budget("ACCEPT_RATE_LIMIT", 60, 10);

    // Thirty password logins in five minutes from one address, passed or
    // failed: a household's devices, not a loop holding the hash slots.
    loginAttemptLimiter_ = budget("LOGIN_RATE_LIMIT", 30, 300);

    // The same one tier up, an IPv4 /24 or an IPv6 /48: room for a few hosts
    // side by side, not for hundreds of addresses taking turns.
    loginNetLimiter_ = std::make_unique<RateLimiter>(80, 300, 300);   // 80 fails / 5 min -> 5 min lockout
    loginAttemptNetLimiter_ = budget("LOGIN_NET_RATE_LIMIT", 120, 300);

    // Password changes and the checks before destructive actions, per account:
    // six in ten minutes is a person changing their mind, not a loop keeping
    // the hash slots busy with passwords that happen to be right.
    passwordOpLimiter_ = budget("PASSWORD_OP_RATE_LIMIT", 6, 600);

    // Joining a device link is a guess at the words the new device shows:
    // five an hour per account, right or wrong, then a quarter of an hour.
    linkJoinLimiter_ = std::make_unique<RateLimiter>(5, 3600, 900);

    gifSearch_ = std::make_unique<synapsys::services::GifSearch>();
    std::cout << (gifSearch_->enabled() ? "[INFO] GIF search is on (KLIPY).\n"
                                        : "[INFO] GIF search is off: no KLIPY_API_KEY in the .env.\n");

    serverSettings_ = std::make_unique<synapsys::services::ServerSettings>(userDatabase_);
    try {
        invitePause_ = std::make_unique<synapsys::services::InvitePause>(userDatabase_);
        blocks_ = std::make_unique<synapsys::services::BlockList>(userDatabase_);
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << "\n";
        return -1;
    }
    slowMode_ = std::make_unique<synapsys::services::SlowModeTracker>();
    scheduler_ = std::make_unique<synapsys::services::Scheduler>();

    serverProfile_ = std::make_unique<synapsys::services::ServerProfile>(userDatabase_);
    if (!serverProfile_->current()->icon.isEmpty()) std::cout << "[INFO] Server icon loaded.\n";

    // Each save goes to everyone online, the picture with it: ten an hour.
    profileLimiter_ = budget("SERVER_PROFILE_RATE_LIMIT", 10, 3600);

    // All five long-lived services now exist - bundle them once instead of
    // reconstructing a ServerServices temporary on every accept() like before.
    services_.emplace(ServerServices{
        *serverIdentity_,
        *inviteCodeService_,
        *loginLimiter_,
        *inviteLimiter_,
        *prekeyLimiter_,
        *serverProfile_,
        *loginIpLimiter_,
        *recoveryLimiter_,
        *uploadLimiter_,
        *gifSearch_,
        *gifLimiter_,
        *chatLimiter_,
        *typingLimiter_,
        *queryLimiter_,
        *transferLimiter_,
        *searchLimiter_,
        *serverSettings_,
        *loginAttemptLimiter_,
        *scheduler_,
        *invitePause_,
        *slowMode_,
        *blocks_,
        *passwordOpLimiter_,
        *acceptLimiter_,
        *loginNameLimiter_,
        *profileLimiter_,
        *loginNetLimiter_,
        *loginAttemptNetLimiter_,
        *linkJoinLimiter_
    });

    if (!SocketUtils::listenSocket(serverSocket_)) return -3;

    try {
        messageController_ = new MessageController(context_);
    } catch (const synapsys::services::SealedUnderAnotherKey&) {
        synapsys::services::serverkey::discardIfCreatedThisStart();
        std::cerr << "FATAL: the databases hold data sealed under a server key this server does not have.\n"
                     "       Put back the key file they were sealed with, or clear both databases (the MySQL\n"
                     "       schema and the MongoDB database) to start a new server.\n";
        return -1;
    } catch (const std::exception& e) {
        std::cerr << "Failed to initialize message database: " << e.what() << "\n";
        return -1;
    }

    // Both databases open: what the last run journaled is settled, and the
    // checkpoints and scrubs start. The first scrub adds up while the server serves.
    {
        QString why;
        if (!synapsys::services::anchor::start(&why)) {
            std::cerr << "FATAL: the integrity anchor could not be started: " << why.toStdString() << "\n";
            return -1;
        }
    }

    // Every database opened under this key: a seed moved from the .env is
    // kept for good now, and its line goes.
    if (!synapsys::services::serverkey::finishIdentityMove()) return -1;

    // Checked once, here: a slow or unreachable database would otherwise
    // hang whatever asked for this later. SYNAPSYS_APOPTOSIS and
    // SECOND_APOPTOSIS_DROP were already validated in main.cpp before this
    // ran, so an invalid value never reaches here.
    if (synapsys::services::storageeraser::dropEnabled()) {
        const auto cap = synapsys::services::storageeraser::checkCapability();
        synapsys::services::storageeraser::cacheCapability(cap);
        if (cap.mysqlChecked && !cap.mysqlCanDrop)
            std::cerr << "[WARN] SECOND_APOPTOSIS_DROP is on, but could not confirm the MySQL user may "
                         "drop tables; firing may leave them sealed.\n";
        if (cap.mongoChecked && !cap.mongoCanDrop)
            std::cerr << "[WARN] SECOND_APOPTOSIS_DROP is on, but could not confirm the MongoDB user may "
                         "drop the database; firing may leave it sealed.\n";
    }

    // messageController_ and services_ are both ready now - build the shared
    // context bundle before anything downstream (PresenceController,
    // ClientTask, ClientController, the command handlers) needs it.
    serverContext_.emplace(ServerContext{
        context_,
        userDatabase_,
        *messageController_,
        *services_,
        *roles_
    });
    messageController_->setRoles(*roles_);
    messageController_->setRoleMenus(*roleMenus_);
    serverContext_->roleMenus = roleMenus_.get();
    messageController_->setMediaAlbums(*mediaAlbums_);
    serverContext_->mediaAlbums = mediaAlbums_.get();
    watchSessions_ = std::make_unique<synapsys::services::WatchSessions>();
    serverContext_->watchSessions = watchSessions_.get();
    serverContext_->keyLog = keyLog_.get();
    messageController_->setMediaItemsGone([ctx = &*serverContext_](const std::vector<uint64_t>& ids) {
        synapsys::controller::watch::itemsGone(*ctx, ids);
    });

    presenceController_ = new PresenceController(*serverContext_);
    serverContext_->presence = presenceController_;

    // Plexus links: read now, dialed once the reactor runs, which takes the connections they make.
    {
        auto config = synapsys::services::PlexusLinks::Config::fromEnv();
        config.maxAttachmentMb = static_cast<int>(synapsys::controller::maxAttachmentFileBytes() / (1024 * 1024));
        plexus_ = std::make_unique<synapsys::services::PlexusLinks>(userDatabase_, *serverIdentity_, config);

        QString why;
        if (!plexus_->load(&why)) {
            std::cerr << "FATAL: " << why.toStdString() << "\n";
            return -1;
        }

        const auto ctx = &*serverContext_;
        plexus_->setAuditSink([ctx](uint64_t actor, const QString& action, const QJsonObject& details) {
            synapsys::controller::recordAudit(*ctx, actor, action, synapsys::model::AuditTarget::None, 0, details);
        });
        plexus_->setChangeListener([ctx] { synapsys::controller::plexusLinksChanged(*ctx); });
        serverContext_->plexus = plexus_.get();

        // Cross-server DMs ride on the links: their item kinds and hooks are in place before any link comes up.
        plexusDm_ = std::make_unique<synapsys::services::PlexusDm>(userDatabase_, *plexus_, keyLog_.get(), *serverIdentity_,
                                                                   services_->chatLimiter, synapsys::controller::plexusDmHost(*ctx));
        plexusDm_->setFiles(&messageController_->attachments());
        plexusDm_->setServerProfile(&services_->profile);
        plexusDm_->start();
        serverContext_->plexusDm = plexusDm_.get();

        // Plexus Hubs: their item kinds, the hub lane and hooks, before any link comes up.
        QStringList hubWarnings;
        const auto hubConfig = synapsys::services::PlexusHubs::Config::fromEnv(&hubWarnings);
        for (const QString& warning : hubWarnings) std::cerr << "[WARN] " << warning.toStdString() << "\n";
        plexusHubs_ = std::make_unique<synapsys::services::PlexusHubs>(userDatabase_, *plexus_, *serverIdentity_, hubConfig,
                                                                       synapsys::controller::plexusHubsHost(*ctx));
        plexusHubs_->setServerProfile(&services_->profile);
        plexusHubs_->setFiles(&messageController_->attachments());
        plexusHubs_->start();
        if (!plexusHubs_->ready()) std::cerr << "[WARN] Plexus Hubs: the hub collections could not be opened; hubs are off.\n";
        serverContext_->plexusHubs = plexusHubs_.get();
        if (config.testHooks)
            std::cerr << "[WARN] PLEXUS_TEST_HOOKS is on: test-only Plexus requests and short timers. Never on a real server.\n";
    }

    // Parts the scrub finds changed outside the server: the clients are told,
    // and the audit log keeps it. The first scrub may have found some already.
    {
        namespace anchor = synapsys::services::anchor;
        const auto tell = [this](const std::vector<anchor::Part>& parts) {
            QStringList channels;
            for (const anchor::Part& p : parts) {
                if (!p.bucket.empty() && !channels.contains(QString::fromStdString(p.bucket))) channels << QString::fromStdString(p.bucket);
                synapsys::controller::recordAudit(*serverContext_, synapsys::model::kAuditConsole,
                                                  synapsys::model::audit::SettingsIntegrityMismatch, synapsys::model::AuditTarget::None, 0,
                                                  { {"part", p.describe()} });
            }
            messageController_->broadcastIntegrityReadOnly(channels);
        };
        anchor::onReadOnly(tell);
        if (const auto already = anchor::readOnlyParts(); !already.empty()) {
            try {
                tell(already);
            } catch (const std::exception& e) {
                std::cerr << "Telling of read-only parts failed: " << e.what() << "\n";
            }
        }
    }

    // What ends by itself: time-outs, locks and the invite pause that were in
    // force when the server stopped, and those that ended meanwhile, at once.
    synapsys::controller::scheduleModerationTimers(*serverContext_);
    synapsys::controller::scheduleWaitingPosts(*serverContext_);

    // The reflexes, and the roles they gave for a while that are still to be taken back.
    reflexes_ = std::make_unique<synapsys::controller::ReflexEngine>(*serverContext_);
    reflexes_->load();
    serverContext_->reflexes = reflexes_.get();

    // Calls: LiveKit beside this server, if the .env names one.
    try {
        calls_ = std::make_unique<synapsys::controller::CallService>(*serverContext_, userDatabase_);
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << "\n";
        return -1;
    }
    serverContext_->calls = calls_.get();
    if (calls_->liveKit().enabled())
        std::cout << "[INFO] Calls are on (LiveKit at " << calls_->liveKit().clientUrl().toStdString() << ").\n";
    else
        std::cout << "[INFO] Calls are off: " << calls_->liveKit().whyOff().toStdString() << ".\n";
    calls_->start();

    // Calls across links: on the links and LiveKit, registered before the links start.
    {
        QStringList warnings;
        auto config = synapsys::services::PlexusCalls::Config::fromEnv(&warnings);
        for (const QString& warning : warnings) std::cerr << "[WARN] " << warning.toStdString() << "\n";
        const auto dmHost = synapsys::controller::plexusDmHost(*serverContext_);
        plexusCalls_ = std::make_unique<synapsys::services::PlexusCalls>(*plexus_, *plexusDm_, calls_->liveKit(), std::move(config),
                                                                         synapsys::services::PlexusCalls::Host{ dmHost.toDevice, dmHost.audit });
        plexusCalls_->start();
        serverContext_->plexusCalls = plexusCalls_.get();

        // Calls in hub voice and streaming channels: on the hubs, the links' tunnels and LiveKit.
        QStringList hubCallWarnings;
        const auto hubCallConfig = synapsys::services::PlexusHubCalls::Config::fromEnv(&hubCallWarnings);
        for (const QString& warning : hubCallWarnings) std::cerr << "[WARN] " << warning.toStdString() << "\n";
        const auto hubHost = synapsys::controller::plexusHubsHost(*serverContext_);
        plexusHubCalls_ = std::make_unique<synapsys::services::PlexusHubCalls>(
            *plexusHubs_, *plexus_, *plexusCalls_, calls_->liveKit(), hubCallConfig,
            synapsys::services::PlexusHubCalls::Host{ dmHost.toDevice, hubHost.toAccounts, hubHost.audit });
        plexusHubCalls_->start();
        serverContext_->plexusHubCalls = plexusHubCalls_.get();
    }

    QThread* statusThread = new QThread();
    presenceController_->moveToWorkerThread(statusThread);

    QObject::connect(presenceController_, &PresenceController::userConnectedSignal, [](){});
    QObject::connect(presenceController_, &PresenceController::userDisconnectedSignal, [](){});

    reactor_ = std::make_unique<Reactor>(*serverContext_, presenceController_,
                                      workers_, loginWorkers_, activeConnections_);
    reactor_->setPreLoginTimeout(std::max(1, dotenv::config.get<int>("PRELOGIN_TIMEOUT_SECS", 30)));
    reactor_->setHandshakeTimeout(std::max(1, dotenv::config.get<int>("HANDSHAKE_TIMEOUT_SECS", 5)));

    // A quarter of the slots for connections that have not logged in yet, and
    // a handful of those per address, so idle sockets cannot keep real
    // clients out; past either, the oldest of them makes way.
    reactor_->setPreLoginLimits(
        std::max(1, dotenv::config.get<int>("MAX_PRELOGIN_CONNECTIONS", std::max(1, maxClients_ / 4))),
        std::max(1, dotenv::config.get<int>("MAX_PRELOGIN_PER_ADDRESS", 4)));
    if (!reactor_->start()) {
        std::cerr << "FATAL: could not start the connection reactor\n";
        return -1;
    }

    plexus_->start([this](int fd, std::shared_ptr<synapsys::network::SecureLayer> layer,
                          std::shared_ptr<synapsys::services::plexus::Session> session, QByteArray leftover) {
        return reactor_->adoptOutbound(fd, std::move(layer), std::move(session), std::move(leftover));
    });

    // Checked rather than attempted: ncurses exits the process when there is
    // no terminal, which would stop the server starting under a service
    // manager, in a container or in CI.
    const bool headless = !::isatty(STDIN_FILENO) || dotenv::config.get<int>("HEADLESS", 0) != 0;
    if (headless)
        std::cerr << "[INFO] No terminal: running headless, console commands are unavailable\n";

    ConsoleController console(*serverContext_, serverSocket_, workers_, headless);
    synapsys::controller::g_console = &console;

    static synapsys::controller::LogStreamBuf coutBuf(console);
    static synapsys::controller::LogStreamBuf cerrBuf(console);

    std::streambuf* oldCoutBuf = std::cout.rdbuf(&coutBuf);
    std::streambuf* oldCerrBuf = std::cerr.rdbuf(&cerrBuf);

    qInstallMessageHandler([](QtMsgType type, const QMessageLogContext&, const QString& msg) {
        if (!synapsys::controller::g_console) return;
        std::string prefix;
        switch (type) {
            case QtDebugMsg:    prefix = "[DEBUG] "; break;
            case QtWarningMsg:  prefix = "[WARN]  "; break;
            case QtCriticalMsg: prefix = "[ERROR] "; break;
            case QtFatalMsg:    prefix = "[FATAL] "; break;
            default:            prefix = "[INFO]  "; break;
        }
        synapsys::controller::g_console->log(prefix + msg.toStdString());
    });

    // In the log pane, where the operator looks: printed before it existed,
    // they would have scrolled away with the passphrase prompt.
    console.log("[INFO] Server key unlocked");
    console.log(std::string("[INFO] Apoptosis Codes: ") + (synapsys::services::apoptosis::armed() ? "armed" : "off"));
    console.log("[INFO] Server listening on port " + std::to_string(port_));

    // Rows changed behind the server's back, found while it loaded: told
    // where the operator looks, as nothing earlier reaches the log pane.
    if (const int broken = synapsys::services::rowseal::failures(); broken > 0) {
        console.log("[WARN] [INTEGRITY] " + std::to_string(broken)
                    + " database row(s) do not carry this server's seal and are ignored: "
                    + synapsys::services::rowseal::failedRows().join(QStringLiteral(", ")).toStdString());
    }
    // The anchor's lines: the first scrub's, kept until now, then each as it comes.
    synapsys::services::anchor::setConsole([&console](const std::string& line) { console.log(line); });
    if (const int broken = synapsys::services::docseal::failures(); broken > 0) {
        console.log("[WARN] [INTEGRITY] " + std::to_string(broken)
                    + " database document(s) do not carry this server's seal and are ignored: "
                    + synapsys::services::docseal::failedDocs().join(QStringLiteral(", ")).toStdString());
    }

    // To the screen only. A one-time password has no business in a log file.
    for (const std::string& line : bootstrapNotice)
        console.logSensitive(line);

    running_ = true;
    std::thread acceptThread(&Server::acceptClients, this);

    int result = app.exec();

    running_ = false;
    if (!context_.shuttingDown) {
        SocketUtils::closeSocket(serverSocket_);
    }

    if (acceptThread.joinable()) acceptThread.join();

    // No more dials, and every link cut, before the reactor that carries them stops; nothing more queued for them first.
    if (plexusHubCalls_) plexusHubCalls_->stop();
    if (plexusCalls_) plexusCalls_->stop();
    if (plexusHubs_) plexusHubs_->stop();
    if (plexusDm_) plexusDm_->stop();
    if (plexus_) plexus_->stop();

    // Before the console's streambufs go away: tearing a connection down logs,
    // and the reactor is the last thing still able to.
    if (reactor_) reactor_->stop();
    loginWorkers_.waitForDone();
    workers_.waitForDone();
    // Nothing appends any more: the last head, which the anchor's last checkpoint keeps.
    if (keyLog_) keyLog_->stop();
    // Nothing writes any more: a last checkpoint, so the next start has nothing to settle.
    // The console it speaks to goes when this returns.
    synapsys::services::anchor::stop();
    synapsys::services::anchor::setConsole({});
    // Nothing reports events any more; runs under way finish before what they use goes.
    if (reflexes_) reflexes_->stop();
    if (calls_) calls_->stop();
    // Its jobs reach the message controller and the roster; nothing schedules any more.
    if (scheduler_) scheduler_->stop();
    // The retention sweep it handed off reaches the databases: done before they go.
    synapsys::controller::stopRetentionSweeps();
    // Nothing can ask for a tree any more; the one being sent is let finish.
    if (messageController_) messageController_->stopTreePushes();

    // Nothing seals or opens any more.
    synapsys::services::content::forget();

    std::cout.rdbuf(oldCoutBuf);
    std::cerr.rdbuf(oldCerrBuf);

    // Second Apoptosis asked for the databases too, and everything that
    // could still be writing to them has now stopped.
    if (context_.pendingStorageErase.load()) {
        if (synapsys::services::storageeraser::claimErase()) {
            // This shutdown got there first: it runs and announces the drop.
            const auto erased = synapsys::services::storageeraser::eraseAll();
            if (context_.pendingStorageEraseAnnounce.load()) {
                if (erased.mysqlDropped)
                    std::cerr << "[INFO] MySQL tables dropped.\n";
                else
                    std::cerr << "[WARN] MySQL tables were not dropped"
                              << (erased.mysqlError.empty() ? "." : (": " + erased.mysqlError))
                              << " They are sealed under a key that no longer exists.\n";
                if (erased.mongoDropped)
                    std::cerr << "[INFO] MongoDB database dropped.\n";
                else
                    std::cerr << "[WARN] MongoDB database was not dropped"
                              << (erased.mongoError.empty() ? "." : (": " + erased.mongoError))
                              << " It is sealed under a key that no longer exists.\n";
            }
        } else {
            // The deadline thread in ConsoleController::fireSecondApoptosis claimed
            // the drop first and is still running it; it ends the process itself
            // with _exit(0) once the drop is done. Returning from here instead
            // would let main() reach exit() mid-drop - one database dropped, the
            // other not - so this thread waits rather than finishes run().
            for (;;) std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }

    return result;
}

std::vector<std::string> Server::bootstrapOwnerIfEmpty() {
    if (userDatabase_.countUsers() != 0) return {};

    // Same alphabet as the backup codes: read off a screen and typed by hand.
    static const char* alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ234567";
    QString password;
    for (int i = 0; i < 20; ++i) {
        if (i > 0 && i % 5 == 0) password += '-';
        password += alphabet[randombytes_uniform(30)];
    }

    unsigned char rawId[16];
    randombytes_buf(rawId, sizeof(rawId));
    QString accountId;
    for (unsigned char b : rawId) accountId += QString("%1").arg(b, 2, 16, QLatin1Char('0'));
    accountId = accountId.toUpper();

    // What the client sends is the credential of LoginCredential.h for the
    // typed password; the server keeps a keyed hash of that. Same two steps
    // here, on the same string, under this server's identity key.
    const QString loginSalt = synapsys::auth::newLoginSalt();
    const QString credential = synapsys::auth::loginCredential(password, loginSalt, serverIdentity_->publicKeyBytes());
    const std::string argon2 = synapsys::auth::keyedVerifier(accountId, credential).toStdString();

    // The owner's own picture: the accent red, a white crown on it.
    const QString ownerPicture = ownerAvatarBase64();

    User owner(
        static_cast<qint64>(generateSnowflake()),
        QStringLiteral("admin"),
        accountId,
        ownerPicture,
        QString::fromStdString(argon2),
        QString(),
        QDateTime::currentDateTime(),
        true,
        {},
        true
    );
    owner.setLoginSalt(loginSalt);

    if (!userDatabase_.insertUser(owner))
        throw std::runtime_error("insert of the owner account failed");
    if (!userDatabase_.setMustChangePassword(static_cast<uint64_t>(owner.userId()), true))
        throw std::runtime_error("could not flag the owner account for a password change");
    if (!roles_->setOwner(static_cast<uint64_t>(owner.userId())).isEmpty())
        throw std::runtime_error("could not make the bootstrapped account the owner");

    return {
        "[BOOTSTRAP] First run: no accounts existed, so the owner account was created.",
        "[BOOTSTRAP]   username:          admin",
        "[BOOTSTRAP]   one-time password: " + password.toStdString(),
        "[BOOTSTRAP]   Log in with it now. You will have to set your own password before anything else works,",
        "[BOOTSTRAP]   and you should generate backup codes right after. This password is shown once and not saved.",
    };
}

void Server::acceptClients() {
    bool acceptStarved = false;
    while (running_) {
        sockaddr_in clientAddr{};
        socklen_t clientSize = sizeof(clientAddr);

        SocketType clientSocket = accept(serverSocket_, reinterpret_cast<sockaddr*>(&clientAddr), &clientSize);

        if (clientSocket == -1) {
            if (!running_) break;
            const int error = errno;

            // Out of descriptors or kernel memory. The pending connection
            // stays in the backlog, so accept() fails again at once, and
            // retrying straight away is a busy loop on one core that logs a
            // line per turn. Said once, then retried at a pace that lets
            // whatever is holding the descriptors let go.
            if (error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM) {
                if (!acceptStarved) {
                    std::cerr << "Cannot accept connections: " << std::strerror(error)
                              << ". Retrying; raise the open-file limit or lower MAX_CLIENTS.\n";
                    acceptStarved = true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }

            // A peer that reset before it was accepted, or a signal: nothing to do.
            if (error == ECONNABORTED || error == EINTR || error == EPROTO) continue;
            std::cerr << "Problem with client connecting: " << std::strerror(error) << "\n";
            continue;
        }

        if (acceptStarved) {
            std::cerr << "Accepting connections again.\n";
            acceptStarved = false;
        }

        // Refused here, with a message the client can render, rather than
        // accepted and left to queue.
        if (activeConnections_.load(std::memory_order_relaxed) >= maxClients_) {
            rejectAtCapacity(clientSocket);
            continue;
        }

        const std::string peerAddress = SocketUtils::peerAddressText(clientAddr);

        // Opening connections as fast as it can is not something a client does.
        const QString acceptKey = QString::fromStdString(peerAddress);
        if (!acceptLimiter_->isAllowed(acceptKey)) {
            rejectAtCapacity(clientSocket);
            continue;
        }
        acceptLimiter_->recordFailure(acceptKey);

        bool overAddressCap = false;
        {
            std::lock_guard<std::mutex> lock(context_.mutex);
            // Counted in here and out in ClientController::finish(), under
            // the same key, so the count cannot drift.
            int& fromThisAddress = context_.connectionsPerAddress[peerAddress];
            if (fromThisAddress >= maxPerAddress_) {
                overAddressCap = true;
            } else {
                ++fromThisAddress;
                context_.sockets.push_back(clientSocket);
            }
        }

        if (overAddressCap) {
            rejectAtCapacity(clientSocket);
            continue;
        }

        SocketUtils::tuneAcceptedSocket(clientSocket, sendBufferBytes_);

        // Counted here rather than by whatever ends up serving it: the gate
        // above reads this, and a socket handed over but not yet registered is
        // still a client the server has admitted.
        activeConnections_.fetch_add(1, std::memory_order_relaxed);
        reactor_->adopt(clientSocket, peerAddress);
    }
}

void Server::checkDescriptorLimit() {
    // Every client is a descriptor, and so is every pooled database
    // connection. MariaDB's pool and the two MongoDB pools all read
    // DB_POOL_SIZE; the margin is the listening socket, epoll, the log, the
    // invite file, Qt's own and whatever a GIF fetch opens.
    const long poolSize = std::max(1, dotenv::config.get<int>("DB_POOL_SIZE", 16));
    const rlim_t needed = static_cast<rlim_t>(maxClients_) + static_cast<rlim_t>(3 * poolSize) + 64;

    rlimit limit{};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) return;
    if (limit.rlim_cur != RLIM_INFINITY && limit.rlim_cur < needed) {
        // The soft limit is ours to raise up to the hard one, and the usual
        // default of 1024 is a historical number rather than a policy.
        rlimit raised = limit;
        raised.rlim_cur = (limit.rlim_max == RLIM_INFINITY) ? needed : std::min(needed, limit.rlim_max);
        if (::setrlimit(RLIMIT_NOFILE, &raised) == 0) limit = raised;
    }

    if (limit.rlim_cur != RLIM_INFINITY && limit.rlim_cur < needed) {
        std::cerr << "[WARN] The open-file limit is " << limit.rlim_cur << ", but MAX_CLIENTS="
                  << maxClients_ << " and the database pools need about " << needed
                  << ". Connections past the limit will be refused. Raise it (ulimit -n, or "
                     "LimitNOFILE= under systemd) or lower MAX_CLIENTS.\n";
    }
}

void Server::rejectAtCapacity(SocketType clientSocket) {
    // Plain JSON, not a frame: there is no session key yet, and the client's
    // pre-handshake reader already parses plain JSON.
    static constexpr char kFull[] = R"({"type":"SERVER_FULL"})";
    ::send(clientSocket, kFull, sizeof(kFull) - 1, MSG_NOSIGNAL);
    SocketUtils::closeSocket(clientSocket);

    // A refused client will retry, so this path can fire as fast as sockets
    // can be opened. Summarise on a timer instead of one line per refusal,
    // otherwise the first capacity event scrolls the log pane into uselessness.
    const int n = rejectedSinceLog_.fetch_add(1, std::memory_order_relaxed) + 1;
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now - lastRejectLogMs_ >= 10000) {
        lastRejectLogMs_ = now;
        rejectedSinceLog_.store(0, std::memory_order_relaxed);
        std::cerr << "At capacity (" << maxClients_ << " clients): refused "
                  << n << " connection(s) in the last 10s\n";
    }
}