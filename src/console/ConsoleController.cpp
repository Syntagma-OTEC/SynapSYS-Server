#include "src/console/ConsoleController.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/handlers/base/ClientRequest.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/base/Timers.h"
#include "src/services/MemberActions.h"
#include "src/services/export/DataExport.h"
#include "src/model/Role.h"
#include "src/shared/IdentityFingerprint.h"
#include "src/utils/FileLogger.h"
#include "src/utils/dotenv.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/security/SecondApoptosis.h"
#include "src/security/StorageEraser.h"
#include <sodium.h>
#include <unistd.h>
#include <chrono>
#include <thread>
#include <sys/socket.h>
#include <fcntl.h>
#include <QThreadPool>
#include <csignal>
#include <QJsonObject>
#include <QDateTime>
#include <QDir>
#include <QJsonArray>
#include <QSet>
#include <algorithm>

synapsys::controller::ConsoleController* synapsys::controller::g_console = nullptr;

namespace synapsys::controller {

// ---- UTF-8 helpers ----

namespace {
    bool isUtf8Continuation(char c) {
        return (static_cast<unsigned char>(c) & 0xC0) == 0x80;
    }

    /** @brief Raised by SIGTERM or SIGINT, taken by the input loop (or, headless, the main thread) as /shutdown 0. */
    std::atomic<bool> g_stopSignaled{false};

    extern "C" void onStopSignal(int) {
        g_stopSignaled.store(true, std::memory_order_relaxed);
    }
}

void ConsoleController::stopOnSignals() {
    struct sigaction action{};
    action.sa_handler = onStopSignal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_RESTART;
    ::sigaction(SIGTERM, &action, nullptr);
    ::sigaction(SIGINT, &action, nullptr);
}

void ConsoleController::utf8PopBack(std::string& s) {
    if (s.empty()) return;
    size_t i = s.size() - 1;
    while (i > 0 && isUtf8Continuation(s[i])) --i;
    s.erase(i);
}

// Keeps the front, never splitting a codepoint.
std::string ConsoleController::utf8TruncateFront(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t i = maxBytes;
    while (i > 0 && isUtf8Continuation(s[i])) --i;
    return s.substr(0, i);
}

// Keeps the back, for the scrolling input line, never splitting a codepoint.
std::string ConsoleController::utf8TruncateBack(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t start = s.size() - maxBytes;
    while (start < s.size() && isUtf8Continuation(s[start])) ++start;
    return s.substr(start);
}

// ---- Construction / destruction ----

ConsoleController::ConsoleController(ServerContext& ctx, SocketType serverSock, QThreadPool& clientPool, bool headless)
        : ctx_(ctx), context(ctx.state), serverSocket(serverSock), inviteCodeService(ctx.services.invites), clientPool(clientPool), headless_(headless)
{
    commands_ = {
        { "lock",             "/lock",                             0, "Lock the console until the passphrase is typed",  [&](const QStringList&)      { secrets_.lock(); } },
        { "codes",            "/codes",                            0, "Whether Apoptosis Codes are armed",               [&](const QStringList&)      { showCodes(); } },
        { "integrity",        "/integrity [check|accept <what>]",  0, "What of the stored data is read-only; scrub; accept", [&](const QStringList& args) { integrity(args); } },
        { "passphrase",       "/passphrase",                       0, "Change the server passphrase",                    [&](const QStringList& args) { secrets_.start(SecretFlow::Mode::ChangingPassphrase, args); } },
        { "second-apoptosis", "/second-apoptosis",                 0, "Set the code that destroys the server key",       [&](const QStringList& args) { secrets_.start(SecretFlow::Mode::SettingCode, args); } },
        { "erase-server",     "/erase-server",                     0, "Destroy the server key and shut down for good",   [&](const QStringList& args) { secrets_.start(SecretFlow::Mode::ErasingServer, args); } },
        { "status",           "/status",                           0, "Uptime, connections and workers",                 [&](const QStringList&)      { showStatus(); } },
        { "clients",          "/clients",                          0, "List connected clients",                          [&](const QStringList&)      { listClients(); } },
        { "users",            "/users [filter]",                   0, "List registered accounts",                        [&](const QStringList& args) { listUsers(args); } },
        { "whois",            "/whois <user>",                     1, "Show one account in detail",                      [&](const QStringList& args) { whois(args); } },
        { "msg",              "/msg <user> <msg>",                 2, "Send a system message to one user",               [&](const QStringList& args) { messageUser(args); } },
        { "broadcast",        "/broadcast <msg>",                  1, "Send a message to all clients",                   [&](const QStringList& args) { broadcastMsg(args); } },
        { "kick",             "/kick <user>",                      1, "Disconnect every session of a user",              [&](const QStringList& args) { kickUser(args); } },
        { "ban",              "/ban <user>",                       1, "Deactivate an account and disconnect it",         [&](const QStringList& args) { banUser(args); } },
        { "unban",            "/unban <user>",                     1, "Reactivate a banned account",                     [&](const QStringList& args) { unbanUser(args); } },
        { "restrict",         "/restrict <user>",                  1, "Keep an account as it is and stop it signing in", [&](const QStringList& args) { restrictUser(args, true); } },
        { "unrestrict",       "/unrestrict <user>",                1, "Let a restricted account sign in again",          [&](const QStringList& args) { restrictUser(args, false); } },
        { "export",           "/export <user>",                    1, "Write an account's data to a zip beside the key", [&](const QStringList& args) { exportUser(args); } },
        { "roles",            "/roles",                            0, "List the roles and their permissions",            [&](const QStringList&)      { listRoles(); } },
        { "promote",          "/promote <user> <role>",            2, "Give a user a role, by name",                     [&](const QStringList& args) { changeRole(args, true); } },
        { "demote",           "/demote <user> <role>",             2, "Take a role away from a user",                    [&](const QStringList& args) { changeRole(args, false); } },
        { "owner",            "/owner <user>",                     1, "Make a user the owner, taking it from the current one", [&](const QStringList& args) { setOwner(args); } },
        { "forcepw",          "/forcepw <user>",                   1, "Revoke the password; recover with a code",        [&](const QStringList& args) { forcePasswordChange(args); } },
        { "invite",           "/invite [hours]",                   0, "Generate a one-time invite code",                 [&](const QStringList& args) { generateInvite(args); } },
        { "invites",          "/invites",                          0, "List unused and recently used codes",             [&](const QStringList&)      { listInvites(); } },
        { "revoke",           "/revoke <code>",                    1, "Withdraw an unused invite code",                  [&](const QStringList& args) { revokeInvite(args); } },
        { "lockouts",         "/lockouts",                         0, "List rate-limited keys",                          [&](const QStringList&)      { listLockouts(); } },
        { "unlock",           "/unlock <key>",                     1, "Clear a username or address lockout",             [&](const QStringList& args) { unlockKey(args); } },
        { "channels",         "/channels",                         0, "Show the channel tree",                           [&](const QStringList&)      { listChannels(); } },
        { "fingerprint",      "/fingerprint",                      0, "Show the server identity fingerprint",            [&](const QStringList&)      { showFingerprint(); } },
        { "plexus",           "/plexus <command> [...]",           0, "Links with other servers; /plexus alone lists its commands", [&](const QStringList& args) { plexus_.run(args); } },
        { "clear",            "/clear",                            0, "Clear the log pane",                              [&](const QStringList&)      { clearLog(); } },
        { "help",             "/help",                             0, "Show this command list",                          [&](const QStringList&)      { showHelp(); } },
        { "shutdown",         "/shutdown [secs|cancel] [reason]",  0, "Warn clients, then shut down",                    [&](const QStringList& args) { scheduleShutdown(args); } },
    };

    if (headless_) {
        // No windows, no input thread: torndown_ keeps log() and the destructor off ncurses; a signal is polled here.
        torndown_ = true;
        auto* stopWatch = new QTimer(QCoreApplication::instance());
        QObject::connect(stopWatch, &QTimer::timeout, stopWatch, [this, stopWatch] {
            if (!g_stopSignaled.exchange(false)) return;
            stopWatch->stop();
            poweroff();
        });
        stopWatch->start(200);
        return;
    }

    lockAfterMinutes_  = std::clamp(dotenv::config.get<int>("CONSOLE_LOCK_MINUTES", 15), 1, 24 * 60);

    initCurses();

    running_ = true;
    inputThread_ = std::thread(&ConsoleController::inputLoop, this);
}

ConsoleController::~ConsoleController() {
    // Both threads stop and are joined before the windows they may still read go.
    running_ = false;
    {
        std::lock_guard<std::mutex> lock(shutdownMutex_);
        shutdownCancelled_ = true;
    }
    shutdownCv_.notify_all();
    if (shutdownTimer_.joinable()) shutdownTimer_.join();

    if (inputThread_.joinable()) inputThread_.join();
    if (exportThread_.joinable()) exportThread_.join();

    if (!torndown_) teardownCurses();
}

// ---- ncurses init / teardown ----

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

    logWin_ = newwin(contentRows, logWidth, 0, 0);
    scrollok(logWin_, TRUE);
    box(logWin_, 0, 0);

    cmdListWin_ = newwin(contentRows, cmdListWidth, 0, logWidth);
    box(cmdListWin_, 0, 0);

    inputWin_ = newwin(3, cols, contentRows, 0);
    box(inputWin_, 0, 0);

    // Keys are read from this window, so it needs its own keypad flag. Non-blocking, so the
    // input thread sees running_ go false instead of outliving the console in wgetch().
    keypad(inputWin_, TRUE);
    nodelay(inputWin_, TRUE);
}

void ConsoleController::destroyWindows() {
    if (logWin_)     { delwin(logWin_);     logWin_     = nullptr; }
    if (cmdListWin_) { delwin(cmdListWin_); cmdListWin_ = nullptr; }
    if (inputWin_)   { delwin(inputWin_);   inputWin_   = nullptr; }
}

// ---- Redraw ----

void ConsoleController::redraw() {
    std::lock_guard<std::mutex> lock(cursesMutex_);
    // Only the lock screen, at the new size: nothing behind it is drawn.
    if (secrets_.mode() == SecretFlow::Mode::Locked) return secrets_.resizeLock();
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

    // Descriptions only when every command fits with one; else the usages alone. /help lists them all.
    const bool withDescriptions = rows - 3 >= 2 * static_cast<int>(commands_.size());
    const int maxW = cols - 4;

    int row = 2;
    for (const auto& c : commands_) {
        if (row >= rows - 1) break;
        std::string usage = c.usage;
        if (maxW > 0 && static_cast<int>(usage.size()) > maxW)
            usage = utf8TruncateFront(usage, static_cast<size_t>(maxW));
        if (has_colors()) wattron(cmdListWin_, COLOR_PAIR(2) | A_BOLD);
        mvwprintw(cmdListWin_, row, 2, "%s", usage.c_str());
        if (has_colors()) wattroff(cmdListWin_, COLOR_PAIR(2) | A_BOLD);
        ++row;
        if (!withDescriptions) continue;
        if (row >= rows - 1) break;

        std::string d = c.description;
        if (maxW > 1 && static_cast<int>(d.size()) > maxW - 1)
            d = utf8TruncateFront(d, static_cast<size_t>(maxW - 1));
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

    // A step of /passphrase, /second-apoptosis or /erase-server: its question and a dot per character, never the characters.
    if (secrets_.drawStep(inputWin_, cols)) return;

    if (has_colors()) wattron(inputWin_, COLOR_PAIR(3) | A_BOLD);
    mvwprintw(inputWin_, 1, 2, "> ");
    if (has_colors()) wattroff(inputWin_, COLOR_PAIR(3) | A_BOLD);

    // A long line shows its end, cut on a codepoint boundary.
    std::string display = inputBuf_;
    int maxW = cols - 6;
    if (maxW > 0 && static_cast<int>(display.size()) > maxW)
        display = utf8TruncateBack(display, static_cast<size_t>(maxW));
    mvwprintw(inputWin_, 1, 4, "%s", display.c_str());

    // Bytes, not terminal cells: after non-ASCII text the cursor sits too far right.
    wmove(inputWin_, 1, 4 + static_cast<int>(display.size()));
    wnoutrefresh(inputWin_);
}

// ---- Input handling ----

void ConsoleController::inputLoop() {
    inputThreadId_.store(std::this_thread::get_id());

    while (running_.load()) {
        drawLogIfDirty();

        // A /shutdown countdown ran out, or a stop signal came: carried out here, where the windows are, as /shutdown 0 is.
        const bool signaled = g_stopSignaled.exchange(false);
        if (shutdownDue_.exchange(false) || signaled) {
            QString reason;
            if (!signaled) {
                std::lock_guard<std::mutex> lock(shutdownMutex_);
                reason = shutdownReason_;
            }
            poweroff(reason);
            continue;
        }

        int ch = wgetch(secrets_.mode() == SecretFlow::Mode::Locked ? secrets_.lockWindow() : inputWin_);
        if (ch == ERR) {
            // Nothing typed: a short sleep, then running_ again, so shutdown never waits on a key.
            std::this_thread::sleep_for(std::chrono::milliseconds(20));

            // Left alone too long, it locks, a /passphrase half done included.
            if (std::chrono::steady_clock::now() - lastInput_ >= std::chrono::minutes(lockAfterMinutes_)) secrets_.lock();
            continue;
        }
        processKey(ch);
    }
}

namespace {
    /** @brief Whether a line gives a secret-taking command an argument: refused there, and what was typed must not be kept. */
    bool givesASecretArgument(const QString& line) {
        if (!line.startsWith('/')) return false;

        const QStringList words = line.split(' ', Qt::SkipEmptyParts);
        if (words.size() < 2) return false;

        return SecretFlow::takesSecrets(words.first().toLower());
    }
}

bool ConsoleController::runLine(QString line) {
    if (!line.startsWith('/')) {
        log("[ERR] Commands must start with '/'");
        return true;
    }

    line.remove(0, 1);
    QStringList parts = line.split(' ', Qt::SkipEmptyParts);
    if (parts.isEmpty()) return false;

    QString cmd = parts.takeFirst().toLower();
    const auto it = std::find_if(commands_.begin(), commands_.end(),
                                 [&](const Command& c) { return c.name == cmd; });
    if (it != commands_.end() && parts.size() < it->minArgs) {
        log("[ERR] Usage: " + it->usage);
    } else if (it != commands_.end()) {
        // A command that cannot reach a database fails alone, not the console with it.
        try {
            it->run(parts); // may call poweroff(), which sets running_ = false
        } catch (const std::exception& e) {
            log("[ERR] /" + cmd.toStdString() + " failed: " + e.what());
        }
    } else {
        log("[ERR] Unknown command: /" + cmd.toStdString());
    }
    return true;
}

void ConsoleController::handleTestLine(ClientRequest& r) {
    r.answersOn(kTestConsoleLineResponse);
    if (!r.loggedIn()) return;

    // Headless only: a console with a screen keeps its own thread for what it draws.
    if (!r.wellFormed || !g_console || !g_console->headless_) return r.fail(ErrorCode::InvalidJson);
    if (!g_console->ctx_.roles.isOwner(r.client.user.userId())) return r.fail(ErrorCode::Forbidden);
    g_console->runLine(r.body.value(QStringLiteral("line")).toString());
    r.ok({{"status", "success"}});
}

void ConsoleController::processKey(int ch) {
    lastInput_ = std::chrono::steady_clock::now();

    // A passphrase being typed never reaches the command line, its history or the log.
    if (secrets_.mode() != SecretFlow::Mode::Normal) return secrets_.key(ch);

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
        const QString typed = QString::fromStdString(raw).trimmed();
        const bool secretGiven = givesASecretArgument(typed);
        if (secretGiven) sodium_memzero(inputBuf_.data(), inputBuf_.size());
        inputBuf_.clear();

        // A secret typed as an argument is refused below, but by then the line would be on the
        // screen and in the history for good: only the command's name is kept.
        if (secretGiven) {
            const std::string name = typed.section(' ', 0, 0).toStdString();
            sodium_memzero(raw.data(), raw.size());
            raw = name;
        }

        if (history_.empty() || history_.back() != raw) history_.push_back(raw);
        if (history_.size() > 100) history_.erase(history_.begin());
        historyPos_ = history_.size();
        historyDraft_.clear();

        // The whole line on the screen, only the command's name in the file: an argument can be an address, a code or a name.
        logSensitive("[CMD] " + raw);
        synapsys::utils::FileLogger::instance().write("[CMD] " + raw.substr(0, raw.find(' ')));

        if (!runLine(typed)) {
            std::lock_guard<std::mutex> lock(cursesMutex_);
            redrawInputPane();
            doupdate();
            return;
        }

        // poweroff() may have torn the windows down already.
        if (!torndown_) {
            std::lock_guard<std::mutex> lock(cursesMutex_);
            redrawLogPane();
            redrawInputPane();
            doupdate();
        }
        return;
    }

    if (ch == KEY_UP || ch == KEY_DOWN) {
        if (history_.empty()) return;
        if (ch == KEY_UP) {
            if (historyPos_ == history_.size()) historyDraft_ = inputBuf_;
            if (historyPos_ > 0) --historyPos_;
            inputBuf_ = history_[historyPos_];
        } else {
            if (historyPos_ >= history_.size()) return;
            ++historyPos_;
            inputBuf_ = historyPos_ == history_.size() ? historyDraft_ : history_[historyPos_];
        }

        std::lock_guard<std::mutex> lock(cursesMutex_);
        redrawInputPane();
        doupdate();
        return;
    }

    if (ch == '\t') {
        completeCommand();
        std::lock_guard<std::mutex> lock(cursesMutex_);
        redrawLogPane();
        redrawInputPane();
        doupdate();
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

    // A byte of a multi-byte UTF-8 character: ncurses hands them over one at a time,
    // so the buffer holds raw bytes and is only ever cut on a codepoint boundary.
    if (ch >= 128 && ch < 256) {
        inputBuf_ += static_cast<char>(ch);
        std::lock_guard<std::mutex> lock(cursesMutex_);
        redrawInputPane();
        doupdate();
    }
}

// ---- Integrity and codes ----

void ConsoleController::integrity(const QStringList& args) {
    namespace anchor = synapsys::services::anchor;
    const QString sub = args.value(0).toLower();

    if (sub.isEmpty() || sub == QLatin1String("show")) {
        for (const QString& line : anchor::report()) log("[INFO] " + line.toStdString());
        const int rows = synapsys::services::rowseal::failures(), docs = synapsys::services::docseal::failures();
        if (rows > 0)
            log("[INFO] " + std::to_string(rows) + " row(s) fail their seal and are ignored: "
                + synapsys::services::rowseal::failedRows().join(QStringLiteral(", ")).toStdString());
        if (docs > 0)
            log("[INFO] " + std::to_string(docs) + " document(s) fail their seal and are ignored: "
                + synapsys::services::docseal::failedDocs().join(QStringLiteral(", ")).toStdString());
        if (!anchor::readOnlyParts().empty())
            log("[INFO] If you put a database back on purpose, /integrity accept all takes what it holds now as what it should hold.");
        return;
    }

    // Both add everything up, which takes a while on a large server: on a thread of their own, said when done.
    if (sub == QLatin1String("check")) {
        log("[INFO] Scrubbing: every table and collection is added up again and compared with the anchor...");
        std::thread([this] {
            try {
                const auto differs = anchor::scrubNow();
                log(differs.empty() ? std::string("[INFO] Scrub done: everything agrees with the anchor.")
                                    : "[WARN] [INTEGRITY] Scrub done: " + std::to_string(differs.size())
                                          + " part(s) differ and are read-only. /integrity shows them.");
            } catch (const std::exception& e) {
                log(std::string("[WARN] [INTEGRITY] The scrub failed: ") + e.what());
            }
        }).detach();
        return;
    }

    if (sub == QLatin1String("accept")) {
        // all, or one read-only part as /integrity shows it: "table roles", "channel 42", "collection reflexes".
        const QString what = args.mid(1).join(QLatin1Char(' ')).trimmed().toLower();
        std::vector<anchor::Part> parts;
        if (what != QLatin1String("all")) {
            for (const anchor::Part& p : anchor::readOnlyParts()) {
                const QString described = p.describe().toLower();
                const bool channel = what.startsWith(QLatin1String("channel ")) && !p.bucket.empty()
                                  && QString::fromStdString(p.bucket) == what.mid(8).trimmed();
                if (channel || described == what) parts.push_back(p);
            }
            if (parts.empty()) {
                log("[WARN] /integrity accept all, or one read-only part as /integrity names it (table <name>, "
                    "channel <id>, collection <name>).");
                return;
            }
        }
        log("[INFO] Accepting " + (what == QLatin1String("all") ? std::string("everything") : what.toStdString())
            + " as it is in the databases now...");
        std::thread([this, parts, what] {
            try {
                QString why;
                const bool ok = anchor::accept(parts, &why);
                log(ok ? std::string("[INFO] Accepted: the anchor holds what the databases hold now.")
                       : "[WARN] [INTEGRITY] Not accepted: " + why.toStdString());
                if (ok)
                    recordAudit(ctx_, model::kAuditConsole, model::AuditAction::SettingsIntegrityAccept, model::AuditTarget::None, 0,
                                { {"part", what == QLatin1String("all") ? QStringLiteral("everything") : what} });
            } catch (const std::exception& e) {
                log(std::string("[WARN] [INTEGRITY] Accepting failed: ") + e.what());
            }
        }).detach();
        return;
    }

    log("[WARN] Usage: /integrity, /integrity check, /integrity accept <all|table name|channel id|collection name>");
}

void ConsoleController::showCodes() {
    if (synapsys::services::apoptosis::armed())
        log("[INFO] Apoptosis Codes: armed. SYNAPSYS_APOPTOSIS=off in the .env and a restart disarm them.");
    else
        log("[INFO] Apoptosis Codes: off. Every account has its code, but none does anything until "
            "SYNAPSYS_APOPTOSIS=on is set in the .env and the server restarted.");

    if (!synapsys::services::secondapoptosis::isSet())
        log("[INFO] Second Apoptosis: not set. /second-apoptosis sets it.");
    else if (synapsys::services::apoptosis::armed())
        log("[INFO] Second Apoptosis: set and armed.");
    else
        log("[INFO] Second Apoptosis: set, but off with the codes.");

    if (!synapsys::services::storageeraser::dropEnabled()) {
        log("[INFO] Second Apoptosis drop: off. SECOND_APOPTOSIS_DROP=on in the .env and a restart "
            "make it also drop the databases.");
    } else {
        log("[INFO] Second Apoptosis drop: on. Firing also drops the databases.");
        const auto cap = synapsys::services::storageeraser::cachedCapability();
        if (cap.mysqlChecked)
            log(cap.mysqlCanDrop
                    ? "[INFO] MySQL: the database user may drop tables."
                    : "[WARN] MySQL: could not confirm the database user may drop tables; "
                      "firing may still succeed, or may leave them sealed.");
        else
            log("[WARN] MySQL: could not check the database user's privileges at start.");
        if (cap.mongoChecked)
            log(cap.mongoCanDrop
                    ? "[INFO] MongoDB: the database user may drop the database."
                    : "[WARN] MongoDB: could not confirm the database user may drop the database; "
                      "firing may still succeed, or may leave it sealed.");
        else
            log("[WARN] MongoDB: could not check the database user's privileges at start.");
    }
}

// ---- Logging ----

void ConsoleController::logSensitive(const std::string& message) {
    if (headless_) {
        // No screen, and stderr is kept by whatever runs the server (a service manager, a container):
        // the line goes into a file only this user can read, and only where to find it goes out.
        static const std::string path = QDir::current().absoluteFilePath(QStringLiteral("console-secrets.txt")).toStdString();
        // Created owner-only from the first byte, not narrowed afterwards.
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            const std::string line = message + "\n";
            ssize_t stored = ::write(fd, line.data(), line.size());
            (void) stored;
            ::close(fd);
            static bool told = false;
            if (!told) {
                told = true;
                const std::string note = "[INFO] A secret for the operator was written to " + path
                                         + " (readable by this user only); delete it once read\n";
                ssize_t written = ::write(STDERR_FILENO, note.data(), note.size());
                (void) written;
            }
        }
        return;
    }

    std::string ts = QDateTime::currentDateTime().toString("[HH:mm:ss] ").toStdString();
    {
        std::lock_guard<std::mutex> lock(logMutex_);
        logLines_.push_back(ts + message);
        if (logLines_.size() > 1000)
            logLines_.erase(logLines_.begin());
    }

    showLogChange();
}

void ConsoleController::log(const std::string& message) {
    if (headless_) {
        synapsys::utils::FileLogger::instance().write(message);

        // Straight to the descriptor: std::cerr is redirected into log(), so it would recurse.
        const std::string line = message + "\n";
        ssize_t written = ::write(STDERR_FILENO, line.data(), line.size());
        (void) written;
        return;
    }

    // Every server log line passes here; to the file without the pane's timestamp, as it keeps a full date.
    utils::FileLogger::instance().write(message);

    std::string ts = QDateTime::currentDateTime().toString("[HH:mm:ss] ").toStdString();
    {
        std::lock_guard<std::mutex> lock(logMutex_);
        logLines_.push_back(ts + message);
        if (logLines_.size() > 1000)
            logLines_.erase(logLines_.begin());
    }

    showLogChange();
}

void ConsoleController::showLogChange() {
    // Off the input thread while it runs: only marked, and it draws. A redraw here would cost
    // a screen per line, and a terminal that stops taking output (flow control) would hold
    // every thread that logs, the reactor's among them.
    if (running_.load() && std::this_thread::get_id() != inputThreadId_.load()) {
        logDirty_.store(true);
        return;
    }

    // log() runs on many threads at once: every ncurses call below is serialised, not just the append.
    if (torndown_) return; // console already shut down, nothing to draw into
    std::lock_guard<std::mutex> lock(cursesMutex_);
    if (!logWin_) return; // being torn down concurrently
    redrawLogPane();
    redrawInputPane(); // keep cursor position correct
    doupdate();
}

void ConsoleController::drawLogIfDirty() {
    if (!logDirty_.load()) return;

    const auto now = std::chrono::steady_clock::now();
    if (now - lastLogDraw_ < std::chrono::milliseconds(100)) return;
    lastLogDraw_ = now;
    logDirty_.store(false);

    if (torndown_) return;
    std::lock_guard<std::mutex> lock(cursesMutex_);
    if (!logWin_) return;
    redrawLogPane();
    redrawInputPane();
    doupdate();
}

// ---- Commands ----

void ConsoleController::poweroff(const QString& reason) {
    log("[INFO] Initiating graceful shutdown...");

    context.shuttingDown = true;

    // Every connection, signed in or not, snapshotted under the lock and told outside it: sendSecure blocks.
    const auto clientsSnapshot = context.allConnections();

    QJsonObject msg;
    msg["message"] = reason.isEmpty() ? QStringLiteral("Server is shutting down.")
                                      : QStringLiteral("Server is shutting down: ") + reason;
    for (auto& channel : clientsSnapshot) {
        channel->layer->sendSecure(channel->socket(), Magic::SystemMessage, 0, msg);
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
        context.userOnSocket.clear();
        context.channels.clear();
    }

    clientPool.waitForDone(3000);

    ::shutdown(serverSocket, SHUT_RDWR);
    ::close(serverSocket);

    log("[INFO] Server stopped.");

    // On the input thread (joining it would deadlock): clearing running_ ends inputLoop(), the destructor joins it later.
    running_ = false;
    if (!headless_) teardownCurses();

    g_console = nullptr;
    qInstallMessageHandler(nullptr); // restore default

    QCoreApplication::quit();
}

void ConsoleController::listClients() {
    // Copied, then logged after the lock goes, not while workers, the accept thread and the reactor wait on it.
    std::vector<std::string> lines;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        lines.reserve(context.clients.size());
        for (const auto& c : context.clients) {
            lines.push_back("  - " + c.user.username().toStdString()
                            + " (socket " + std::to_string(c.socket) + ")");
        }
    }

    log("[INFO] Connected clients: " + std::to_string(lines.size()));
    for (const auto& line : lines) log(line);
}

void ConsoleController::kickUser(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;

    services::MemberActions members(ctx_);
    const int n = members.kick(*members.authorize(services::Actor::console(), u.userId()), static_cast<uint64_t>(u.userId()));
    log("[INFO] Kicked a user (" + std::to_string(n) + " session(s))");
    logSensitive("[INFO] Kicked: " + u.username().toStdString());
}

void ConsoleController::broadcastMsg(const QStringList& args) {
    QString msg = args.join(' ');

    QJsonObject payload;
    payload["message"] = msg;
    sendToAll(Magic::ServerBroadcast, payload);

    log("[INFO] Broadcast sent");
    logSensitive("[INFO] Broadcast: " + msg.toStdString());
}

void ConsoleController::showHelp() {
    log("[HELP] Available commands:");
    for (const auto& c : commands_)
        log("  " + c.usage + " - " + c.description);
}

void ConsoleController::clearLog() {
    std::lock_guard<std::mutex> lock(logMutex_);
    logLines_.clear();
}

void ConsoleController::scheduleShutdown(const QStringList& args) {
    QStringList rest = args;

    if (!rest.isEmpty() && rest.first().compare(QLatin1String("cancel"), Qt::CaseInsensitive) == 0) {
        bool counting = false;
        {
            std::lock_guard<std::mutex> lock(shutdownMutex_);
            counting = shutdownCounting_;
            if (counting) shutdownCancelled_ = true;
        }
        shutdownCv_.notify_all();
        if (!counting) log("[INFO] No shutdown is counting down");
        return;
    }

    int delay = 0;
    if (!rest.isEmpty()) {
        bool isNumber = false;
        const int v = rest.first().toInt(&isNumber);
        if (isNumber) {
            if (v < 0 || v > 600) { log("[ERR] Delay must be 0-600 seconds"); return; }
            delay = v;
            rest.removeFirst();
        }
    }
    const QString reason = rest.join(' ');

    if (delay == 0) {
        poweroff(reason);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(shutdownMutex_);
        if (shutdownCounting_) {
            log("[ERR] A shutdown is already counting down; /shutdown cancel stops it");
            return;
        }
        shutdownCounting_ = true;
        shutdownCancelled_ = false;
        shutdownReason_ = reason;
    }

    // Its own thread, so the console can still be locked, typed into and stopped while it counts.
    // An earlier countdown has ended, or been cancelled and is about to.
    if (shutdownTimer_.joinable()) shutdownTimer_.join();
    shutdownTimer_ = std::thread([this, delay, reason] {
        const auto announce = [&](int left) {
            QString text = "Shutting down in " + QString::number(left) + " seconds.";
            if (!reason.isEmpty()) text += " " + reason;
            QJsonObject payload;
            payload["message"] = text;
            sendToAll(Magic::ServerBroadcast, payload);
            log("[INFO] Shutdown in " + std::to_string(left) + "s");
        };

        for (int left = delay; left > 0; --left) {
            if (left == delay || left == 60 || left == 30 || left == 10 || left <= 5) announce(left);

            std::unique_lock<std::mutex> lock(shutdownMutex_);
            if (shutdownCv_.wait_for(lock, std::chrono::seconds(1), [this] { return shutdownCancelled_; })) {
                shutdownCounting_ = false;
                const bool stopping = !running_.load();
                lock.unlock();

                if (!stopping) {
                    QJsonObject payload;
                    payload["message"] = QStringLiteral("The planned shutdown was cancelled.");
                    sendToAll(Magic::ServerBroadcast, payload);
                    log("[INFO] Shutdown cancelled");
                }
                return;
            }
        }

        {
            std::lock_guard<std::mutex> lock(shutdownMutex_);
            shutdownCounting_ = false;
        }
        shutdownDue_.store(true);
    });
}

void ConsoleController::sendToAll(Magic magic, const QJsonObject& payload) {
    // For the people signed in, not connections that only completed the handshake.
    for (const auto& t : context.signedInSessions(model::everyone()))
        t.channel->layer->sendSecure(t.channel->socket(), magic, 0, payload);
}

model::User ConsoleController::resolveUser(const QString& name) {
    // getUsers(): getUser() finds only active accounts, and /unban and /whois are mostly about the others.
    model::User found;
    for (const auto& u : ctx_.userDatabase.getUsers()) {
        if (u.username() == name || u.accountId().compare(name, Qt::CaseInsensitive) == 0) {
            found = ctx_.userDatabase.getUserAnyStatus(static_cast<uint64_t>(u.userId()));
            break;
        }
    }

    if (found.userId() == 0) logSensitive("[ERR] User not found: " + name.toStdString());
    return found;
}

void ConsoleController::listUsers(const QStringList& args) {
    const QString filter = args.join(' ');

    QSet<qint64> online;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& c : context.clients) online.insert(c.user.userId());
    }

    int shown = 0;
    for (const auto& u : ctx_.userDatabase.getUsers()) {
        if (!filter.isEmpty() && !u.username().contains(filter, Qt::CaseInsensitive)) continue;
        ++shown;
        log("  - " + u.username().toStdString()
            + "  [" + ctx_.roles.topRole(static_cast<uint64_t>(u.userId())).name.toStdString() + "]"
            + (u.isActive() ? "" : "  BANNED") + (u.isRestricted() ? "  RESTRICTED" : "")
            + (online.contains(u.userId()) ? "  online" : "")
            + "  since " + u.createdAt().toString("yyyy-MM-dd").toStdString());
    }
    log("[INFO] " + std::to_string(shown) + " account(s)"
        + (filter.isEmpty() ? "" : " matching \"" + filter.toStdString() + "\""));
}

void ConsoleController::whois(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;

    std::string sockets;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& c : context.clients) {
            if (c.user.userId() != u.userId()) continue;
            if (!sockets.empty()) sockets += ", ";
            sockets += std::to_string(c.socket);
        }
    }

    QStringList roleNames;
    for (quint64 id : ctx_.roles.rolesOf(static_cast<uint64_t>(u.userId())))
        if (const auto r = ctx_.roles.role(id)) roleNames << r->name;

    log("[WHOIS] " + u.username().toStdString());
    log("  User id:     " + std::to_string(u.userId()));
    logSensitive("  Account id:  " + u.accountId().toStdString());
    log("  Roles:       " + (roleNames.isEmpty() ? std::string("(none)") : roleNames.join(", ").toStdString()));
    log("  Status:      " + std::string(!u.isActive() ? "banned" : u.isRestricted() ? "restricted" : "active"));
    log("  Created:     " + u.createdAt().toString("yyyy-MM-dd HH:mm").toStdString());
    log("  Must change password: " + std::string(u.mustChangePassword() ? "yes" : "no"));
    log("  Online:      " + (sockets.empty() ? std::string("no") : "socket " + sockets));
}

void ConsoleController::banUser(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;
    if (!u.isActive())   { log("[ERR] Already banned: " + u.username().toStdString()); return; }
    if (ctx_.roles.isOwner(static_cast<uint64_t>(u.userId()))) {
        log("[ERR] The owner cannot be banned; transfer ownership first");
        return;
    }

    services::MemberActions members(ctx_);
    const auto n = members.ban(*members.authorize(services::Actor::console(), u.userId()), u);
    if (!n) {
        log("[ERR] Could not ban " + u.username().toStdString());
        return;
    }
    log("[INFO] Banned " + u.username().toStdString() + " (" + std::to_string(*n) + " session(s) ended)");
}

void ConsoleController::unbanUser(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;
    if (u.isActive())    { log("[ERR] Not banned: " + u.username().toStdString()); return; }

    services::MemberActions members(ctx_);
    if (!members.unban(*members.authorize(services::Actor::console(), u.userId()), u)) {
        log("[ERR] Could not unban " + u.username().toStdString());
        return;
    }
    log("[INFO] Unbanned " + u.username().toStdString());
}

void ConsoleController::restrictUser(const QStringList& args, bool restricted) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;
    if (u.isRestricted() == restricted) {
        log((restricted ? "[ERR] Already restricted: " : "[ERR] Not restricted: ") + u.username().toStdString());
        return;
    }
    if (restricted && ctx_.roles.isOwner(static_cast<uint64_t>(u.userId()))) {
        log("[ERR] The owner cannot be restricted; transfer ownership first");
        return;
    }

    services::MemberActions members(ctx_);
    const auto n = members.setRestricted(*members.authorize(services::Actor::console(), u.userId()), u, restricted);
    if (!n) {
        log("[ERR] Could not change the restriction of " + u.username().toStdString());
        return;
    }
    log(restricted ? "[INFO] Restricted " + u.username().toStdString() + " (" + std::to_string(*n) + " session(s) ended)"
               : "[INFO] " + u.username().toStdString() + " may sign in again");
}

void ConsoleController::exportUser(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;
    if (exporting_.exchange(true)) {
        log("[ERR] An export is still being written; wait for it");
        return;
    }
    if (exportThread_.joinable()) exportThread_.join();

    const std::string name = u.username().toStdString();
    log("[INFO] Writing the data of " + name + "...");
    exportThread_ = std::thread([this, id = static_cast<uint64_t>(u.userId()), name] {
        try {
            QString why;
            const std::string path = services::DataExport(ctx_).toFile(id, model::kAuditConsole, &why);
            log(path.empty() ? "[ERR] The export of " + name + " failed: " + why.toStdString()
                               : "[INFO] Exported " + name + " to " + path);
        } catch (const std::exception& e) {
            log(std::string("[ERR] The export failed: ") + e.what());
        }
        exporting_ = false;
    });
}

void ConsoleController::listRoles() {
    log("[INFO] Roles, highest first:");
    for (const model::RoleDef& r : ctx_.roles.roles()) {
        // A divider holds nothing, so there is nothing to list after it.
        if (r.divider) {
            log("  " + std::to_string(r.position) + "  " + r.name.toStdString() + "  (divider)");
            continue;
        }

        QStringList names;
        for (model::Permission p : model::allPermissions())
            if (r.permissions & p) names << model::permissionKey(p);
        log("  " + std::to_string(r.position) + "  " + r.name.toStdString()
            + (r.isBuiltin() ? "  (builtin)" : "") + "  [" + names.join(", ").toStdString() + "]");
    }
}

void ConsoleController::changeRole(const QStringList& args, bool give) {
    const QString roleName = args.mid(1).join(' ');
    const auto role = ctx_.roles.roleByName(roleName);
    if (!role) { logSensitive("[ERR] Unknown role: " + roleName.toStdString() + " (see /roles)"); return; }
    if (role->isOwner()) { log("[ERR] The owner role moves with /owner, not /promote"); return; }
    if (role->isEveryone()) { log("[ERR] Everyone already has @everyone"); return; }

    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;

    // Not bound by the hierarchy: the console is the way back in when no account could do this.
    services::MemberActions members(ctx_);
    const QString result = members.changeRole(*members.authorize(services::Actor::console(), u.userId()), static_cast<uint64_t>(u.userId()), role->id, give);
    if (!result.isEmpty()) {
        log("[ERR] Could not change the roles of " + u.username().toStdString() + ": " + result.toStdString());
        return;
    }
    log("[INFO] " + u.username().toStdString() + (give ? " now has " : " no longer has ") + role->name.toStdString());
}

void ConsoleController::setOwner(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;
    if (!u.isActive()) { log("[ERR] A banned account cannot own the server"); return; }

    services::MemberActions members(ctx_);
    const QString result = members.setOwner(*members.authorize(services::Actor::console(), u.userId()), u);
    if (!result.isEmpty()) {
        log("[ERR] Could not make " + u.username().toStdString() + " the owner: " + result.toStdString());
        return;
    }
    log("[INFO] " + u.username().toStdString() + " is now the owner");
}

void ConsoleController::forcePasswordChange(const QStringList& args) {
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) return;
    const uint64_t userId = static_cast<uint64_t>(u.userId());

    // A password someone else may know is taken away: the member comes back with a backup code
    // or their recovery phrase, which whoever learned the password lacks. An account with neither
    // keeps its password and must change it at the next login; the operator is told why.
    // Read strictly: a phrase that cannot be read counts as none.
    const bool recoverable = !ctx_.userDatabase.getRecoveryKey(u.accountId()).isEmpty();
    const bool done = recoverable ? ctx_.userDatabase.revokePassword(userId)
                                  : ctx_.userDatabase.setMustChangePassword(userId, true);
    if (!done) {
        log("[ERR] Could not reset the password of " + u.username().toStdString());
        return;
    }

    // Ends every session and remembered login, so nothing signed in with the old password stays.
    const int n = disconnectUserSessions(ctx_, userId, "KICKED_BY_ADMIN");
    recordAudit(ctx_, model::kAuditConsole, model::AuditAction::MemberForcePassword, model::AuditTarget::User, userId);
    if (recoverable) {
        log("[INFO] The password of " + u.username().toStdString() + " is revoked (" + std::to_string(n)
            + " session(s) ended). Tell them to sign in with their recovery phrase or a backup code.");
    } else {
        log("[WARN] " + u.username().toStdString() + " has no recovery phrase, so the password "
            "was kept: it must be changed at the next login (" + std::to_string(n) + " session(s) ended).");
    }
}

void ConsoleController::messageUser(const QStringList& args) {
    const QString target = args.first();
    const QString text = args.mid(1).join(' ');

    const auto targets = context.signedInSessions([&target](const model::Client& c) { return c.user.username() == target; });

    if (targets.empty()) { logSensitive("[ERR] User not online: " + target.toStdString()); return; }

    // The prefix keeps the text clear of "DISCONNECTED" and "ERROR ", control strings to the client here.
    QJsonObject payload;
    payload["message"] = "[SERVER]: " + text;
    for (const auto& t : targets)
        t.channel->layer->sendSecure(t.channel->socket(), Magic::SystemMessage, 0, payload);

    log("[INFO] Sent a notice to a user");
    logSensitive("[INFO] Sent to " + target.toStdString() + ": " + text.toStdString());
}

void ConsoleController::showStatus() {
    const auto up = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - startedAt_).count();
    const std::string uptime = std::to_string(up / 86400) + "d "
                             + std::to_string(up / 3600 % 24) + "h "
                             + std::to_string(up / 60 % 60) + "m "
                             + std::to_string(up % 60) + "s";

    size_t clients = 0, sockets = 0;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        clients = context.clients.size();
        sockets = context.sockets.size();
    }

    log("[STATUS] " + ctx_.services.profile.current()->name.toStdString());
    log("  Uptime:      " + uptime);
    log("  Clients:     " + std::to_string(clients) + " logged in, " + std::to_string(sockets) + " sockets");
    log("  Accounts:    " + std::to_string(ctx_.userDatabase.countUsers()));
    log("  Workers:     " + std::to_string(clientPool.activeThreadCount()) + " busy of "
        + std::to_string(clientPool.maxThreadCount()));
    log("  Hard delete: " + std::string(context.hardDelete ? "on" : "off"));
}

void ConsoleController::showFingerprint() {
    log("[INFO] Server identity fingerprint: "
        + network::identityFingerprint(ctx_.services.identity.publicKeyBytes()).toStdString());
}

void ConsoleController::listLockouts() {
    int total = 0;
    for (const auto& [name, limiter] : ctx_.services.limiters.all()) {
        for (const auto& [key, secs] : limiter->lockouts()) {
            ++total;
            // Screen only: a key is an address or a name, and SECURITY.md promises no address is recorded.
            logSensitive(std::string("  - ") + name + ": " + key.toStdString()
                         + " (" + std::to_string(secs) + "s left)");
        }
    }
    log("[INFO] " + std::to_string(total) + " active lockout(s)");
}

void ConsoleController::unlockKey(const QStringList& args) {
    const QString key = args.first();

    // Every form of the key: as typed, lowercased (the login limiter's names), the login salt's key
    // for an address, and for an account its id and the keys made from it, which most limiters count by.
    QStringList keys{ key, key.toLower(), QStringLiteral("salt:") + key };
    const model::User user = ctx_.userDatabase.getUser(qint64(0), key.toStdString());
    if (user.userId() != 0) {
        const QString id = QString::number(user.userId());
        keys << id;
        for (const char* prefix : { "dm:", "docs:", "lists:", "events:", "presence:", "session:", "target:" })
            keys << QLatin1String(prefix) + id;
    }

    // Every limiter: the operator knows who is locked out, not by which; clearing an unheld key is a no-op.
    for (const auto& [name, limiter] : ctx_.services.limiters.all())
        for (const QString& k : std::as_const(keys)) limiter->recordSuccess(k);

    // The login lockout is keyed "<address>|<name>": cleared by either part.
    const QString prefix = key + QLatin1Char('|');
    const QString suffix = QLatin1Char('|') + key.toLower();
    ctx_.services.limiters[app::Limit::Login].recordSuccessWhere([&](const QString& k) { return k.startsWith(prefix) || k.endsWith(suffix); });

    logSensitive("[INFO] Cleared " + key.toStdString() + " from every rate limiter");
}

void ConsoleController::listChannels() {
    const QJsonArray categories = ctx_.channels.wholeTree();

    log("[INFO] Channels:");
    for (const auto& catVal : categories) {
        const QJsonObject cat = catVal.toObject();
        log("  " + cat["name"].toString().toStdString());
        for (const auto& chVal : cat["channels"].toArray()) {
            const QJsonObject ch = chVal.toObject();
            const QString id = ch["id"].toString();
            const QString type = ch["type"].toString();
            log("    #" + ch["name"].toString().toStdString() + "  (" + id.toStdString() + ")"
                + (type == QLatin1String("text") ? std::string() : "  " + type.toStdString()));
        }
    }
}

void ConsoleController::generateInvite(const QStringList& args) {
    int hours = 72;
    if (!args.isEmpty()) {
        bool isNumber = false;
        hours = args.first().toInt(&isNumber);
        if (!isNumber || hours < 1 || hours > 720) { log("[ERR] Usage: /invite [hours 1-720]"); return; }
    }

    QString code = inviteCodeService.generate(hours);
    if (code.isEmpty()) {
        log("[ERR] " + std::to_string(InviteCodeService::kMaxLive) + " codes are already waiting; revoke some first");
        return;
    }
    recordAudit(ctx_, model::kAuditConsole, model::AuditAction::InviteCreate, model::AuditTarget::Invite, 0, { {"hours", hours} });

    // Screen only, never the log file: a code lets in whoever reads it first.
    logSensitive("[INVITE] Generated one-time code: " + code.toStdString()
        + " (valid " + std::to_string(hours) + "h)");
    broadcastInvites(ctx_);
}

void ConsoleController::listInvites() {
    const QDateTime now = QDateTime::currentDateTimeUtc();

    // usedBy is an account id; older files hold a name, shown as is, and a deleted account leaves it empty.
    QHash<QString, QString> names;
    for (const auto& u : ctx_.userDatabase.getUsers()) names.insert(QString::number(u.userId()), u.username());
    auto who = [&](const QString& usedBy) -> std::string {
        if (usedBy.isEmpty()) return "a deleted account";
        return names.value(usedBy, usedBy).toStdString();
    };

    int unused = 0;
    for (const auto& ic : inviteCodeService.list()) {
        std::string state;
        if (ic.used)                 state = "used by " + who(ic.usedBy);
        else if (ic.expiresAt < now) state = "expired";
        else { state = "unused, expires " + ic.expiresAt.toLocalTime().toString("yyyy-MM-dd HH:mm").toStdString(); ++unused; }
        logSensitive("  - " + ic.code.toStdString() + "  " + state);
    }
    log("[INFO] " + std::to_string(unused) + " unused code(s)");
}

void ConsoleController::revokeInvite(const QStringList& args) {
    const QString code = args.first().toUpper();
    if (!inviteCodeService.revoke(code)) {
        logSensitive("[ERR] No unused code " + code.toStdString());
        return;
    }

    recordAudit(ctx_, model::kAuditConsole, model::AuditAction::InviteRevoke, model::AuditTarget::Invite, 0);
    log("[INFO] Revoked an invite code");
    logSensitive("[INFO] Revoked invite code " + code.toStdString());
    broadcastInvites(ctx_);
}

void ConsoleController::completeCommand() {
    if (inputBuf_.empty() || inputBuf_[0] != '/' || inputBuf_.find(' ') != std::string::npos) return;
    const QString prefix = QString::fromStdString(inputBuf_.substr(1)).toLower();

    QStringList matches;
    for (const auto& c : commands_)
        if (c.name.startsWith(prefix)) matches << c.name;

    if (matches.isEmpty()) return;
    if (matches.size() == 1) {
        inputBuf_ = "/" + matches.first().toStdString() + " ";
        return;
    }

    // Longest prefix every match shares.
    QString common = matches.first();
    for (const auto& m : matches) {
        int i = 0;
        while (i < common.size() && i < m.size() && common[i] == m[i]) ++i;
        common.truncate(i);
    }

    if (common.size() > prefix.size()) inputBuf_ = "/" + common.toStdString();
    else log("[HELP] " + ("/" + matches.join("  /")).toStdString());
}

}