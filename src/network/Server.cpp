#include "Server.h"

#include "src/utils/LogStreamBuf.h"
#include "src/network/IdentityFingerprint.h"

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
    if (!userDatabase_.initializeDatabase()) {
        std::cerr << "Failed to initialize DB\n";
        return -1;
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
        *serverIcon_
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
    // ClientTask, ClientController, CommandController) needs it.
    serverContext_.emplace(ServerContext{
        context_,
        userDatabase_,
        *messageController_,
        *services_
    });

    presenceController_ = new PresenceController(*serverContext_);
    QThread* statusThread = new QThread();
    presenceController_->moveToWorkerThread(statusThread);

    QObject::connect(presenceController_, &PresenceController::userConnectedSignal, [](){});
    QObject::connect(presenceController_, &PresenceController::userDisconnectedSignal, [](){});

    ConsoleController console(context_, serverSocket_, *inviteCodeService_);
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

    console.log("[INFO] Server listening on port " + std::to_string(port_));

    running_ = true;
    std::thread acceptThread(&Server::acceptClients, this);

    int result = app.exec();

    running_ = false;
    if (!context_.shuttingDown) {
        SocketUtils::closeSocket(serverSocket_);
    }
    if (acceptThread.joinable()) acceptThread.join();

    std::cout.rdbuf(oldCoutBuf);
    std::cerr.rdbuf(oldCerrBuf);

    return result;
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

        {
            std::lock_guard<std::mutex> lock(context_.mutex);
            context_.sockets.push_back(clientSocket);
        }

        ClientTask* task = new ClientTask(
            clientSocket,
            *serverContext_,
            presenceController_
        );

        task->setAutoDelete(true);
        QThreadPool::globalInstance()->start(task);
    }
}