#include "Server.h"

#include <unistd.h>

#include "src/utils/LogStreamBuf.h"
#include "src/utils/AuthUtils.h"
#include "src/utils/CoreUtils.h"
#include "src/utils/ImageUtils.h"
#include "src/network/IdentityFingerprint.h"

#include <sodium.h>
#include <QCryptographicHash>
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
    maxClients_ = dotenv::config.get<int>("MAX_CLIENTS", 200);
    if (maxClients_ <= 0) {
        std::cerr << "FATAL: MAX_CLIENTS must be greater than zero (got " << maxClients_ << ")\n";
        return -1;
    }

    const int workerThreads = dotenv::config.get<int>("WORKER_THREADS", 16);
    if (workerThreads <= 0) {
        std::cerr << "FATAL: WORKER_THREADS must be greater than zero (got " << workerThreads << ")\n";
        return -1;
    }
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

    std::cout << "[INFO] Client capacity: " << maxClients_ << " concurrent connections, "
              << workerThreads << " worker threads\n";

    try {
        if (!userDatabase_.initializeDatabase()) {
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
    } catch (const std::exception& e) {
        std::cerr << "Failed to load roles: " << e.what() << "\n";
        return -1;
    }

    std::vector<std::string> bootstrapNotice;
    try {
        bootstrapNotice = bootstrapOwnerIfEmpty();
    } catch (const std::exception& e) {
        std::cerr << "Failed to bootstrap the owner account: " << e.what() << "\n";
        return -1;
    }
    if (roles_->ownerId() == 0) {
        // A database from before roles that never had an administrator. The
        // server runs, but nobody can manage anything until this is done.
        std::cerr << "[WARN] No account holds the owner role. Give it to one from the console: /owner <username>\n";
    }

    try {
        serverIdentity_ = std::make_unique<ServerIdentity>();
    } catch (const std::exception& e) {
        std::cerr << "Failed to load server identity: " << e.what() << "\n";
        return -1;
    }
    std::cout << "[INFO] Server identity fingerprint: "
              << synapsys::network::identityFingerprint(serverIdentity_->publicKeyBytes()).toStdString()
              << "\n";

    inviteCodeService_ = std::make_unique<InviteCodeService>("invite_codes.json");

    loginLimiter_ = std::make_unique<RateLimiter>(5, 300, 60); // 5 fails / 5 min → 60s lockout
    inviteLimiter_ = std::make_unique<RateLimiter>(10, 600, 300); // 10 fails / 10 min → 5 min lockout
    prekeyLimiter_ = std::make_unique<RateLimiter>(30, 60, 30); // 30 requests / 60s -> 30s lockout
    // Per address, alongside the per-username one: on its own, a limiter keyed
    // by username lets anyone lock any account by guessing at it.
    loginIpLimiter_ = std::make_unique<RateLimiter>(20, 300, 300);   // 20 fails / 5 min -> 5 min lockout
    // Recovery runs before any login and costs an Argon2 per guess, so it is
    // budgeted per address and counts every request, not only failures.
    recoveryLimiter_ = std::make_unique<RateLimiter>(10, 600, 600);  // 10 requests / 10 min -> 10 min lockout
    // Counts every upload, like the prekey limiter: sixty images in ten minutes
    // is a busy afternoon of screenshots, and a flood is refused past it.
    uploadLimiter_ = std::make_unique<RateLimiter>(60, 600, 300);    // 60 uploads / 10 min -> 5 min lockout
    // A picker page is one search and one batch of previews; typing a query
    // is a search per pause. Generous for a person, short work for a script.
    gifLimiter_ = std::make_unique<RateLimiter>(120, 60, 60);        // 120 requests / min -> 1 min lockout
    // Messages count whether or not they were stored: what is being bounded
    // is how often one account makes the server broadcast. Configurable,
    // because a test needs to send a great deal in a short time.
    const int chatPerTenSeconds = std::max(1, dotenv::config.get<int>("CHAT_RATE_LIMIT", 30));
    chatLimiter_ = std::make_unique<RateLimiter>(chatPerTenSeconds, 10, 10);   // messages / 10 s -> 10 s lockout
    typingLimiter_ = std::make_unique<RateLimiter>(20, 10, 10);                 // notices / 10 s -> 10 s lockout
    // Reads that cost the database and the line: a history page, an unread
    // query, a lookup, a batch of avatars. Two a second is a person scrolling.
    queryLimiter_ = std::make_unique<RateLimiter>(120, 60, 30);                 // requests / min -> 30 s lockout
    gifSearch_ = std::make_unique<synapsys::services::GifSearch>();
    std::cout << (gifSearch_->enabled() ? "[INFO] GIF search is on (KLIPY).\n"
                                        : "[INFO] GIF search is off: no KLIPY_API_KEY in the .env.\n");

    serverIcon_ = std::make_unique<ServerIcon>();
    if (serverIcon_->hasIcon()) std::cout << "[INFO] Server icon loaded.\n";

    // All five long-lived services now exist - bundle them once instead of
    // reconstructing a ServerServices temporary on every accept() like before.
    services_.emplace(ServerServices{
        *serverIdentity_,
        *inviteCodeService_,
        *loginLimiter_,
        *inviteLimiter_,
        *prekeyLimiter_,
        *serverIcon_,
        *loginIpLimiter_,
        *recoveryLimiter_,
        *uploadLimiter_,
        *gifSearch_,
        *gifLimiter_,
        *chatLimiter_,
        *typingLimiter_,
        *queryLimiter_
    });

    serverSocket_ = SocketUtils::createSocket();
    if (serverSocket_ == -1) return -1;

    if (!SocketUtils::setReuseAddr(serverSocket_)) return -1;
    if (!SocketUtils::bindSocket(serverSocket_, port_)) return -2;
    if (!SocketUtils::listenSocket(serverSocket_)) return -3;

    try {
        messageController_ = new MessageController(context_);
    } catch (const std::exception& e) {
        std::cerr << "Failed to initialize message database: " << e.what() << "\n";
        return -1;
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

    presenceController_ = new PresenceController(*serverContext_);
    serverContext_->presence = presenceController_;
    QThread* statusThread = new QThread();
    presenceController_->moveToWorkerThread(statusThread);

    QObject::connect(presenceController_, &PresenceController::userConnectedSignal, [](){});
    QObject::connect(presenceController_, &PresenceController::userDisconnectedSignal, [](){});

    reactor_ = std::make_unique<Reactor>(*serverContext_, presenceController_,
                                      workers_, activeConnections_);
    reactor_->setPreLoginTimeout(std::max(1, dotenv::config.get<int>("PRELOGIN_TIMEOUT_SECS", 30)));
    if (!reactor_->start()) {
        std::cerr << "FATAL: could not start the connection reactor\n";
        return -1;
    }

    // Checked rather than attempted: ncurses exits the process when there is
    // no terminal, which would stop the server starting under a service
    // manager, in a container or in CI.
    const bool headless = !::isatty(STDIN_FILENO) || dotenv::config.get<int>("HEADLESS", 0) != 0;
    if (headless)
        std::cerr << "[INFO] No terminal: running headless, console commands are unavailable\n";

    ConsoleController console(*serverContext_, serverSocket_, workers_, headless);    synapsys::controller::g_console = &console;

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

    console.log("[INFO] Server listening on port " + std::to_string(port_));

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


    // Before the console's streambufs go away: tearing a connection down logs,
    // and the reactor is the last thing still able to.
    if (reactor_) reactor_->stop();
    workers_.waitForDone();

    std::cout.rdbuf(oldCoutBuf);
    std::cerr.rdbuf(oldCerrBuf);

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

    // What the client sends is the SHA-256 of the typed password; the server
    // stores Argon2 over that. Same two steps here, on the same string.
    const std::string transportHash = QCryptographicHash::hash(password.toUtf8(), QCryptographicHash::Sha256).toHex().toStdString();
    const std::string argon2 = hashPassword(transportHash);

    unsigned char rawId[16];
    randombytes_buf(rawId, sizeof(rawId));
    QString accountId;
    for (unsigned char b : rawId) accountId += QString("%1").arg(b, 2, 16, QLatin1Char('0'));
    accountId = accountId.toUpper();

    const QByteArray defaultPfp = imageFileToBase64("assets/user.png");

    User owner(
        static_cast<qint64>(generateSnowflake()),
        QStringLiteral("admin"),
        accountId,
        defaultPfp.isEmpty() ? QString() : QString::fromLatin1(defaultPfp),
        QString::fromStdString(argon2),
        QString(),
        QDateTime::currentDateTime(),
        true,
        {},
        true
    );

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
    while (running_) {
        sockaddr_in clientAddr{};
        socklen_t clientSize = sizeof(clientAddr);

        SocketType clientSocket = accept(serverSocket_, reinterpret_cast<sockaddr*>(&clientAddr), &clientSize);

        if (clientSocket == -1) {
            if (!running_) break;
            std::cerr << "Problem with client connecting!\n";
            continue;
        }

        // Refused here, with a message the client can render, rather than
        // accepted and left to queue.
        if (activeConnections_.load(std::memory_order_relaxed) >= maxClients_) {
            rejectAtCapacity(clientSocket);
            continue;
        }

        const std::string peerAddress = SocketUtils::peerAddressText(clientAddr);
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