#include "ConsoleController.h"
#include "../utils/FileLogger.h"
#include <unistd.h>
#include <iostream>
#include <chrono>
#include <thread>
#include <unistd.h>
#include <sys/socket.h>
#include <QThreadPool>
#include <QJsonObject>
#include <QJsonDocument>
#include <QDateTime>

namespace synapsys::controller {

const std::vector<std::pair<std::string, std::string>> ConsoleController::COMMAND_LIST = {
    { "/shutdown",        "Gracefully shut down the server"   },
    { "/clients",         "List connected clients"            },
    { "/kick <user>",     "Disconnect a user by username"     },
    { "/broadcast <msg>", "Send a message to all clients"     },
    {"/invite", "Generate a one-time registration invite code"},
    { "/help",            "Show this command list"            },

};

// ---------------------------------------------------------------------------
// UTF-8 helpers
// ---------------------------------------------------------------------------

namespace {
    bool isUtf8Continuation(char c) {
        return (static_cast<unsigned char>(c) & 0xC0) == 0x80;
    }
}

void ConsoleController::utf8PopBack(std::string& s) {
    if (s.empty()) return;
    size_t i = s.size() - 1;
    while (i > 0 && isUtf8Continuation(s[i])) --i;
    s.erase(i);
}

// Truncate keeping the FRONT of the string, never splitting a codepoint.
std::string ConsoleController::utf8TruncateFront(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t i = maxBytes;
    while (i > 0 && isUtf8Continuation(s[i])) --i;
    return s.substr(0, i);
}

// Truncate keeping the BACK of the string (used for scrolling input display),
// never splitting a codepoint.
std::string ConsoleController::utf8TruncateBack(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t start = s.size() - maxBytes;
    while (start < s.size() && isUtf8Continuation(s[start])) ++start;
    return s.substr(start);
}

// ---------------------------------------------------------------------------
// Construction / destruction
// ---------------------------------------------------------------------------

ConsoleController::ConsoleController(ServerState& ctx, SocketType serverSock, InviteCodeService& invites, QThreadPool& clientPool, bool headless)
        : context(ctx), serverSocket(serverSock), inviteCodeService(invites), clientPool(clientPool), headless_(headless)
{
    commands["shutdown"] = [&](const QStringList &) { poweroff(); };
    commands["clients"] = [&](const QStringList &) { listClients(); };
    commands["kick"] = [&](const QStringList &args) { kickUser(args); };
    commands["broadcast"] = [&](const QStringList &args) { broadcastMsg(args); };
    commands["invite"] = [&](const QStringList&) {generateInvite(); };
    commands["help"] = [&](const QStringList &) { showHelp(); };

    if (headless_) {
        // No windows and no input thread. torndown_ keeps log() and the
        // destructor away from ncurses calls that never happened.
        torndown_ = true;
        return;
    }

    initCurses();

    running_ = true;
    inputThread_ = std::thread(&ConsoleController::inputLoop, this);
}

ConsoleController::~ConsoleController() {
    // Signal the input loop to stop and wait for it to actually exit before
    // it touches/destroys any ncurses window it might still be reading from.
    running_ = false;
    if (inputThread_.joinable()) inputThread_.join();

    if (!torndown_) teardownCurses();
}

// ---------------------------------------------------------------------------
// ncurses init / teardown
// ---------------------------------------------------------------------------

void ConsoleController::initCurses() {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(1);

    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(1, COLOR_CYAN,   -1); // log pane border
        init_pair(2, COLOR_YELLOW, -1); // command list
        init_pair(3, COLOR_GREEN,  -1); // input prompt
        init_pair(4, COLOR_RED,    -1); // errors / shutdown
    }

    createWindows();
    redraw();
}

void ConsoleController::teardownCurses() {
    std::lock_guard<std::mutex> lock(cursesMutex_);
    destroyWindows();
    endwin();
    torndown_ = true;
}

void ConsoleController::createWindows() {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);

    int logWidth     = static_cast<int>(cols * 0.65);
    int cmdListWidth = cols - logWidth;
    int contentRows  = rows - 3; // leave 3 rows for input pane

    // Log pane, top left
    logWin_ = newwin(contentRows, logWidth, 0, 0);
    scrollok(logWin_, TRUE);
    box(logWin_, 0, 0);

    // Command list pane, top right
    cmdListWin_ = newwin(contentRows, cmdListWidth, 0, logWidth);
    box(cmdListWin_, 0, 0);

    // Input pane, bottom full width
    inputWin_ = newwin(3, cols, contentRows, 0);
    box(inputWin_, 0, 0);

    // Keys are read from this window, so it needs its own keypad flag.
    // Non-blocking, so the input thread can check running_ instead of sitting
    // in wgetch() forever and outliving the console.
    keypad(inputWin_, TRUE);
    nodelay(inputWin_, TRUE);
}

void ConsoleController::destroyWindows() {
    if (logWin_)     { delwin(logWin_);     logWin_     = nullptr; }
    if (cmdListWin_) { delwin(cmdListWin_); cmdListWin_ = nullptr; }
    if (inputWin_)   { delwin(inputWin_);   inputWin_   = nullptr; }
}

// ---------------------------------------------------------------------------
// Redraw
// ---------------------------------------------------------------------------

void ConsoleController::redraw() {
    std::lock_guard<std::mutex> lock(cursesMutex_);
    destroyWindows();
    createWindows();
    redrawLogPane();
    redrawCmdListPane();
    redrawInputPane();
    doupdate();
}

// The three redrawXPane() helpers below require cursesMutex_ to be held.

void ConsoleController::redrawLogPane() {
    if (!logWin_) return;
    int rows, cols;
    getmaxyx(logWin_, rows, cols);

    werase(logWin_);
    if (has_colors()) wattron(logWin_, COLOR_PAIR(1));
    box(logWin_, 0, 0);
    if (has_colors()) wattroff(logWin_, COLOR_PAIR(1));

    mvwprintw(logWin_, 0, 2, " LOGS ");

    std::lock_guard<std::mutex> lock(logMutex_);
    int maxLines = rows - 2;
    int start    = static_cast<int>(logLines_.size()) > maxLines
                   ? static_cast<int>(logLines_.size()) - maxLines : 0;

    for (int i = start, row = 1;
         i < static_cast<int>(logLines_.size()) && row < rows - 1;
         ++i, ++row) {
        // Truncate to fit width, on a UTF-8 codepoint boundary so Cyrillic
        // or German text never prints a broken trailing byte sequence.
        std::string line = logLines_[i];
        int maxW = cols - 4;
        if (maxW > 0 && static_cast<int>(line.size()) > maxW)
            line = utf8TruncateFront(line, static_cast<size_t>(maxW));
        mvwprintw(logWin_, row, 2, "%s", line.c_str());
    }

    wnoutrefresh(logWin_);
}

void ConsoleController::redrawCmdListPane() {
    if (!cmdListWin_) return;
    int rows, cols;
    getmaxyx(cmdListWin_, rows, cols);

    werase(cmdListWin_);
    if (has_colors()) wattron(cmdListWin_, COLOR_PAIR(2));
    box(cmdListWin_, 0, 0);
    mvwprintw(cmdListWin_, 0, 2, " COMMANDS ");
    if (has_colors()) wattroff(cmdListWin_, COLOR_PAIR(2));

    int row = 2;
    for (const auto& [cmd, desc] : COMMAND_LIST) {
        if (row >= rows - 1) break;
        if (has_colors()) wattron(cmdListWin_, COLOR_PAIR(2) | A_BOLD);
        mvwprintw(cmdListWin_, row, 2, "%s", cmd.c_str());
        if (has_colors()) wattroff(cmdListWin_, COLOR_PAIR(2) | A_BOLD);
        ++row;
        if (row >= rows - 1) break;

        // Wrap description (codepoint-safe truncation)
        std::string d = desc;
        int maxW = cols - 4;
        if (maxW > 0 && static_cast<int>(d.size()) > maxW)
            d = utf8TruncateFront(d, static_cast<size_t>(maxW));
        mvwprintw(cmdListWin_, row, 3, "%s", d.c_str());
        ++row;
    }

    wnoutrefresh(cmdListWin_);
}

void ConsoleController::redrawInputPane() {
    if (!inputWin_) return;
    int rows, cols;
    getmaxyx(inputWin_, rows, cols);
    (void)rows;

    werase(inputWin_);
    if (has_colors()) wattron(inputWin_, COLOR_PAIR(3));
    box(inputWin_, 0, 0);
    if (has_colors()) wattroff(inputWin_, COLOR_PAIR(3));

    mvwprintw(inputWin_, 0, 2, " INPUT ");

    if (has_colors()) wattron(inputWin_, COLOR_PAIR(3) | A_BOLD);
    mvwprintw(inputWin_, 1, 2, "> ");
    if (has_colors()) wattroff(inputWin_, COLOR_PAIR(3) | A_BOLD);

    // Show input buffer, truncated on a codepoint boundary so a long
    // Cyrillic/German line scrolls cleanly instead of splitting a character.
    std::string display = inputBuf_;
    int maxW = cols - 6;
    if (maxW > 0 && static_cast<int>(display.size()) > maxW)
        display = utf8TruncateBack(display, static_cast<size_t>(maxW));
    mvwprintw(inputWin_, 1, 4, "%s", display.c_str());

    // Position cursor. This is a column count, fine for display purposes
    // even though multi-byte codepoints render as a single terminal cell.
    wmove(inputWin_, 1, 4 + static_cast<int>(display.size()));
    wnoutrefresh(inputWin_);
}

// ---------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------

void ConsoleController::inputLoop() {
    while (running_.load()) {
        int ch = wgetch(inputWin_);
        if (ch == ERR) {
            // Nothing typed this tick (nodelay mode), sleep briefly and
            // re-check running_ so shutdown doesn't have to wait on a key.
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        processKey(ch);
    }
}

void ConsoleController::processKey(int ch) {
    if (ch == KEY_RESIZE) {
        redraw();
        return;
    }

    if (ch == '\n' || ch == KEY_ENTER) {
        if (inputBuf_.empty()) {
            std::lock_guard<std::mutex> lock(cursesMutex_);
            redrawInputPane();
            doupdate();
            return;
        }

        std::string raw = inputBuf_;
        inputBuf_.clear();

        log("[CMD] " + raw);

        QString line = QString::fromStdString(raw).trimmed();
        if (!line.startsWith('/')) {
            log("[ERR] Commands must start with '/'");
            std::lock_guard<std::mutex> lock(cursesMutex_);
            redrawLogPane();
            redrawInputPane();
            doupdate();
            return;
        }

        line.remove(0, 1);
        QStringList parts = line.split(' ', Qt::SkipEmptyParts);
        if (parts.isEmpty()) {
            std::lock_guard<std::mutex> lock(cursesMutex_);
            redrawInputPane();
            doupdate();
            return;
        }

        QString cmd = parts.takeFirst().toLower();
        if (const auto it = commands.find(cmd); it != commands.end()) {
            it->second(parts); // may call poweroff(), which sets running_ = false
        } else {
            log("[ERR] Unknown command: /" + cmd.toStdString());
        }

        // poweroff() tears curses down itself when it runs; guard against
        // drawing into windows that no longer exist.
        if (!torndown_) {
            std::lock_guard<std::mutex> lock(cursesMutex_);
            redrawLogPane();
            redrawInputPane();
            doupdate();
        }
        return;
    }

    if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') {
        utf8PopBack(inputBuf_);
        std::lock_guard<std::mutex> lock(cursesMutex_);
        redrawInputPane();
        doupdate();
        return;
    }

    if (ch >= 32 && ch < 127) {
        inputBuf_ += static_cast<char>(ch);
        std::lock_guard<std::mutex> lock(cursesMutex_);
        redrawInputPane();
        doupdate();
        return;
    }

    // Part of a multi-byte UTF-8 sequence. ncurses hands these over one byte
    // at a time, so the buffer is kept as opaque bytes and only ever cut on a
    // codepoint boundary.
    if (ch >= 128 && ch < 256) {
        inputBuf_ += static_cast<char>(ch);
        std::lock_guard<std::mutex> lock(cursesMutex_);
        redrawInputPane();
        doupdate();
    }
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

void ConsoleController::logSensitive(const std::string& message) {
    if (headless_) {
        const std::string line = message + "\n";
        ssize_t written = ::write(STDERR_FILENO, line.data(), line.size());
        (void) written;
        return;
    }

    std::string ts = QDateTime::currentDateTime().toString("[HH:mm:ss] ").toStdString();
    {
        std::lock_guard<std::mutex> lock(logMutex_);
        logLines_.push_back(ts + message);
        if (logLines_.size() > 1000)
            logLines_.erase(logLines_.begin());
    }

    if (torndown_) return;
    std::lock_guard<std::mutex> lock(cursesMutex_);
    if (!logWin_) return;
    redrawLogPane();
    redrawInputPane();
    doupdate();
}

void ConsoleController::log(const std::string& message) {
    if (headless_) {
        synapsys::utils::FileLogger::instance().write(message);

        // Straight to the descriptor: std::cerr is redirected back into this
        // function, so using it here would recurse.
        const std::string line = message + "\n";
        ssize_t written = ::write(STDERR_FILENO, line.data(), line.size());
        (void) written;
        return;
    }

    // Before the console's timestamp, since the file keeps a full date. Every
    // log line in the server passes through here.
    utils::FileLogger::instance().write(message);

    std::string ts = QDateTime::currentDateTime().toString("[HH:mm:ss] ").toStdString();
    {
        std::lock_guard<std::mutex> lock(logMutex_);
        logLines_.push_back(ts + message);
        // Keep log buffer bounded
        if (logLines_.size() > 1000)
            logLines_.erase(logLines_.begin());
    }

    // log() runs on many threads at once, so every ncurses call below has to
    // be serialised, not just the append above.
    if (torndown_) return; // console already shut down, nothing to draw into
    std::lock_guard<std::mutex> lock(cursesMutex_);
    if (!logWin_) return; // being torn down concurrently
    redrawLogPane();
    redrawInputPane(); // keep cursor position correct
    doupdate();
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

void ConsoleController::poweroff() {
    log("[INFO] Initiating graceful shutdown...");

    context.shuttingDown = true;

    // Notify all clients
    // Snapshot under the lock, send outside it. sendSecure blocks, and the
    // accept thread needs this same mutex.
    std::vector<std::shared_ptr<model::ClientChannel>> clientsSnapshot;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& [sock, channel] : context.channels) {
            if (channel && channel->usable()) clientsSnapshot.push_back(channel);
        }
    }

    QJsonObject msg;
    msg["message"] = "Server is shutting down.";
    for (auto& channel : clientsSnapshot) {
        channel->layer->sendSecure(channel->socket(), MAGIC_SYSTEM_MESSAGE, 0, msg);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    {
        std::lock_guard<std::mutex> lock(context.mutex);

        // Shut down only. The descriptors belong to their channels and close
        // when the last holder lets go, so closing here would be a double close.
        for (const SocketType sock : context.sockets)
            ::shutdown(sock, SHUT_RDWR);

        context.sockets.clear();
        context.clients.clear();
        context.channels.clear();
    }

    clientPool.waitForDone(3000);

    ::shutdown(serverSocket, SHUT_RDWR);
    ::close(serverSocket);

    log("[INFO] Server stopped.");

    // This runs on the input thread, so joining it here would deadlock.
    // Clearing running_ lets inputLoop() exit on its own; the destructor
    // joins it later from the main thread.
    running_ = false;
    teardownCurses();

    g_console = nullptr;
    qInstallMessageHandler(nullptr); // restore default

    QCoreApplication::quit();
}

void ConsoleController::listClients() {
    std::lock_guard<std::mutex> lock(context.mutex);
    log("[INFO] Connected clients: " + std::to_string(context.clients.size()));
    for (const auto& c : context.clients) {
        log("  - " + c.user.username().toStdString()
            + " (socket " + std::to_string(c.socket) + ")");
    }
}

void ConsoleController::kickUser(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /kick <username>"); return; }
    const QString target = args.first();

    SocketType targetSock = -1;
    std::shared_ptr<model::ClientChannel> targetChannel;

    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& c : context.clients) {
            if (c.user.username() == target) {
                targetSock = c.socket;
                auto it = context.channels.find(targetSock);
                if (it != context.channels.end()) targetChannel = it->second;
                break;
            }
        }
    }

    if (targetSock == -1) {
        log("[ERR] User not found: " + target.toStdString());
        return;
    }

    if (targetChannel && targetChannel->usable()) {
        QJsonObject msg;
        msg["message"] = "You have been kicked from the server.";
        targetChannel->layer->sendSecure(targetChannel->socket(), MAGIC_SYSTEM_MESSAGE, 0, msg);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    // Shut down only; the channel owns the descriptor and closes it.
    ::shutdown(targetSock, SHUT_RDWR);

    log("[INFO] Kicked user: " + target.toStdString());
}

void ConsoleController::broadcastMsg(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /broadcast <message>"); return; }
    QString msg = args.join(' ');

    std::vector<std::shared_ptr<model::ClientChannel>> snapshot;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (auto& [sock, channel] : context.channels) {
            if (channel && channel->usable()) snapshot.push_back(channel);
        }
    }

    QJsonObject payload;
    payload["message"] = "[SERVER]: " + msg;
    for (auto& channel : snapshot)
        channel->layer->sendSecure(channel->socket(), MAGIC_SERVER_BROADCAST, 0, payload);

    log("[INFO] Broadcast sent: " + msg.toStdString());
}

void ConsoleController::showHelp() {
    log("[HELP] Available commands:");
    for (const auto& [cmd, desc] : COMMAND_LIST)
        log("  " + cmd + " - " + desc);
}

void ConsoleController::generateInvite() {
    QString code = inviteCodeService.generate();
    log("[INVITE] Generated one-time code: " + code.toStdString());
}

}