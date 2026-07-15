#include "Server.h"

#include "src/utils/LogStreamBuf.h"

nerv::controller::ConsoleController* nerv::controller::g_console = nullptr;

Server::Server(int port)
    : port_(port),
      serverSocket_(-1),
      messageHandler_(nullptr),
      presenceManager_(nullptr)
{}

Server::~Server() {
    running_ = false;
    // poweroff() (triggered from the console's /shutdown command) already
    // closes serverSocket_ and flips context_.shuttingDown before it gets
    // here in the normal shutdown path. Only close it again if that never
    // happened (e.g. the process is being torn down some other way), so it
    // doesn't close an fd that may already have been reused by another thread.
    if (!context_.shuttingDown) {
        SocketUtils::closeSocket(serverSocket_);
    }
    if (presenceManager_) presenceManager_->deleteLater();
}

int Server::run(QCoreApplication& app) {
    if (!userDb_.initializeDatabase()) {
        std::cerr << "Failed to initialize DB\n";
        return -1;
    }

    serverSocket_ = SocketUtils::createSocket();
    if (serverSocket_ == -1) return -1;

    if (!SocketUtils::setReuseAddr(serverSocket_)) return -1;
    if (!SocketUtils::bindSocket(serverSocket_, port_)) return -2;
    if (!SocketUtils::listenSocket(serverSocket_)) return -3;

    messageHandler_ = new MessageController(context_);
    presenceManager_ = new PresenceController(context_, messageHandler_, &userDb_);
    QThread* statusThread = new QThread();
    presenceManager_->moveToWorkerThread(statusThread);

    QObject::connect(presenceManager_, &PresenceController::userConnectedSignal, [](){});
    QObject::connect(presenceManager_, &PresenceController::userDisconnectedSignal, [](){});

    // ConsoleController owns and runs its own input-reading thread
    // internally (started in its constructor, stopped and joined in its
    // destructor / when /shutdown runs). Server no longer spawns or detaches
    // a thread for this, which is what used to let a stray thread survive
    // past the console object's lifetime and read from a destroyed window.
    ConsoleController console(context_, serverSocket_);
    nerv::controller::g_console = &console;

    static nerv::controller::LogStreamBuf coutBuf(console);
    static nerv::controller::LogStreamBuf cerrBuf(console);

    std::streambuf* oldCoutBuf = std::cout.rdbuf(&coutBuf);
    std::streambuf* oldCerrBuf = std::cerr.rdbuf(&cerrBuf);

    qInstallMessageHandler([](QtMsgType type, const QMessageLogContext&, const QString& msg) {
        if (!nerv::controller::g_console) return;
        std::string prefix;
        switch (type) {
            case QtDebugMsg:    prefix = "[DEBUG] "; break;
            case QtWarningMsg:  prefix = "[WARN]  "; break;
            case QtCriticalMsg: prefix = "[ERROR] "; break;
            case QtFatalMsg:    prefix = "[FATAL] "; break;
            default:            prefix = "[INFO]  "; break;
        }
        nerv::controller::g_console->log(prefix + msg.toStdString());
    });

    console.log("[INFO] Server listening on port " + std::to_string(port_));

    running_ = true;

    // Accept thread
    std::thread acceptThread(&Server::acceptClients, this);

    int result = app.exec();

    running_ = false;
    if (!context_.shuttingDown) {
        // Only path that reaches here without /shutdown having already
        // closed things, e.g. app.exec() returned for some other reason.
        SocketUtils::closeSocket(serverSocket_);
    }
    if (acceptThread.joinable()) acceptThread.join();

    // console's destructor runs here (end of scope), joining its input
    // thread and tearing down ncurses if /shutdown hasn't already done so.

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
            messageHandler_,
            &userDb_,
            &context_,
            presenceManager_
        );
        task->setAutoDelete(true);
        QThreadPool::globalInstance()->start(task);
    }
}