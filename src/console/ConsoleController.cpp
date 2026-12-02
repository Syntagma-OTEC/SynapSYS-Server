#include "src/console/ConsoleController.h"
#include "src/console/ConsoleWords.h"
#include "src/plexus/calls/PlexusCalls.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/plexus/link/PlexusLinks.h"
#include "src/security/CredentialVerifier.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/handlers/base/HandlerSupport.h"
#include "src/handlers/plexus/PlexusHandler.h"
#include "src/handlers/admin/RoleHandler.h"
#include "src/reflexes/ReflexEngine.h"
#include "src/model/Role.h"
#include "src/shared/IdentityFingerprint.h"
#include "src/utils/FileLogger.h"
#include "src/utils/dotenv.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/security/SecondApoptosis.h"
#include "src/security/ContentCipher.h"
#include "src/security/FieldCipher.h"
#include "src/security/ServerKey.h"
#include "src/security/StorageEraser.h"
#include <unordered_set>
#include <sodium.h>
#include <unistd.h>
#include <iostream>
#include <chrono>
#include <thread>
#include <unistd.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <QThreadPool>
#include <QJsonObject>
#include <QJsonDocument>
#include <QDateTime>
#include <QDir>
#include <QJsonArray>
#include <QSet>
#include <algorithm>
#include <cstring>
#include <csignal>

synapsys::controller::ConsoleController* synapsys::controller::g_console = nullptr;

namespace synapsys::controller {

// ---------------------------------------------------------------------------
// UTF-8 helpers
// ---------------------------------------------------------------------------

namespace {
    /** @brief How long a shutdown after Second Apoptosis may take before the process just ends. */
    constexpr int kSecondApoptosisExitSeconds = 10;

    /**
     * @brief Set by onSigtermDuringErase(); polled by the deadline thread in fireSecondApoptosis().
     *
     * A lock-free atomic is the only thing a signal handler may touch here:
     * nothing else runs inside the handler itself.
     */
    std::atomic<bool> g_sigtermDuringErase{false};

    /**
     * @brief Installed only while a drop is pending (fireSecondApoptosis(), the willDrop path).
     *
     * Default disposition would end the process on SIGTERM before the
     * ordinary shutdown this file is also racing gets to the drop. Caught
     * here, it only raises a flag; the deadline thread below does the rest,
     * off the signal handler, where calling into Qt, SQL or Mongo is safe.
     */
    extern "C" void onSigtermDuringErase(int) {
        g_sigtermDuringErase.store(true, std::memory_order_relaxed);
    }

    /** @brief Writes one line straight to the real stderr, bypassing std::cerr's console redirection. */
    void writeStderrLine(const std::string& line) {
        const std::string withNewline = line + "\n";
        const ssize_t written = ::write(STDERR_FILENO, withNewline.data(), withNewline.size());
        (void) written;
    }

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

ConsoleController::ConsoleController(ServerContext& ctx, SocketType serverSock, QThreadPool& clientPool, bool headless)
        : ctx_(ctx), context(ctx.state), serverSocket(serverSock), inviteCodeService(ctx.services.invites), clientPool(clientPool), headless_(headless)
{
    commands_ = {
        { "lock",        "/lock",                     "Lock the console until the passphrase is typed", [&](const QStringList&)  { lock(); } },
        { "codes",       "/codes",                    "Whether Apoptosis Codes are armed",          [&](const QStringList&)      { showCodes(); } },
        { "integrity",   "/integrity [check|accept <what>]", "What of the stored data is read-only; scrub; accept", [&](const QStringList& args) { integrity(args); } },
        { "passphrase",  "/passphrase",               "Change the server passphrase",               [&](const QStringList& args) { changePassphrase(args); } },
        { "second-apoptosis", "/second-apoptosis",    "Set the code that destroys the server key",  [&](const QStringList& args) { setSecondApoptosis(args); } },
        { "erase-server", "/erase-server",            "Destroy the server key and shut down for good", [&](const QStringList& args) { eraseServer(args); } },
        { "status",      "/status",                   "Uptime, connections and workers",            [&](const QStringList&)      { showStatus(); } },
        { "clients",     "/clients",                  "List connected clients",                     [&](const QStringList&)      { listClients(); } },
        { "users",       "/users [filter]",           "List registered accounts",                   [&](const QStringList& args) { listUsers(args); } },
        { "whois",       "/whois <user>",             "Show one account in detail",                 [&](const QStringList& args) { whois(args); } },
        { "msg",         "/msg <user> <msg>",         "Send a system message to one user",          [&](const QStringList& args) { messageUser(args); } },
        { "broadcast",   "/broadcast <msg>",          "Send a message to all clients",              [&](const QStringList& args) { broadcastMsg(args); } },
        { "kick",        "/kick <user>",              "Disconnect every session of a user",         [&](const QStringList& args) { kickUser(args); } },
        { "ban",         "/ban <user>",               "Deactivate an account and disconnect it",    [&](const QStringList& args) { banUser(args); } },
        { "unban",       "/unban <user>",             "Reactivate a banned account",                [&](const QStringList& args) { unbanUser(args); } },
        { "roles",       "/roles",                    "List the roles and their permissions",       [&](const QStringList&)      { listRoles(); } },
        { "promote",     "/promote <user> <role>",    "Give a user a role, by name",                [&](const QStringList& args) { promoteUser(args); } },
        { "demote",      "/demote <user> <role>",     "Take a role away from a user",               [&](const QStringList& args) { demoteUser(args); } },
        { "owner",       "/owner <user>",             "Make a user the owner, taking it from the current one", [&](const QStringList& args) { setOwner(args); } },
        { "forcepw",     "/forcepw <user>",           "Revoke the password; recover with a code",   [&](const QStringList& args) { forcePasswordChange(args); } },
        { "invite",      "/invite [hours]",           "Generate a one-time invite code",            [&](const QStringList& args) { generateInvite(args); } },
        { "invites",     "/invites",                  "List unused and recently used codes",        [&](const QStringList&)      { listInvites(); } },
        { "revoke",      "/revoke <code>",            "Withdraw an unused invite code",             [&](const QStringList& args) { revokeInvite(args); } },
        { "lockouts",    "/lockouts",                 "List rate-limited keys",                     [&](const QStringList&)      { listLockouts(); } },
        { "unlock",      "/unlock <key>",             "Clear a username or address lockout",        [&](const QStringList& args) { unlockKey(args); } },
        { "channels",    "/channels",                 "Show the channel tree",                      [&](const QStringList&)      { listChannels(); } },
        { "fingerprint", "/fingerprint",              "Show the server identity fingerprint",       [&](const QStringList&)      { showFingerprint(); } },
        { "plexus",      "/plexus <command> [...]",   "Links with other servers; /plexus alone lists its commands", [&](const QStringList& args) { plexus(args); } },
        { "clear",       "/clear",                    "Clear the log pane",                         [&](const QStringList&)      { clearLog(); } },
        { "help",        "/help",                     "Show this command list",                     [&](const QStringList&)      { showHelp(); } },
        { "shutdown",    "/shutdown [secs|cancel] [reason]", "Warn clients, then shut down", [&](const QStringList& args) { scheduleShutdown(args); } },
    };

    if (headless_) {
        // No windows and no input thread. torndown_ keeps log() and the
        // destructor away from ncurses calls that never happened.
        torndown_ = true;
        return;
    }

    using synapsys::services::serverkey::kMaxPassphraseBytes;
    typed_             = std::make_unique<utils::SecretBuffer>(kMaxPassphraseBytes);
    currentPassphrase_ = std::make_unique<utils::SecretBuffer>(kMaxPassphraseBytes);
    nextPassphrase_    = std::make_unique<utils::SecretBuffer>(kMaxPassphraseBytes);
    lockAfterMinutes_  = std::clamp(dotenv::config.get<int>("CONSOLE_LOCK_MINUTES", 15), 1, 24 * 60);

    initCurses();

    running_ = true;
    inputThread_ = std::thread(&ConsoleController::inputLoop, this);
}

ConsoleController::~ConsoleController() {
    // Signal the input loop to stop and wait for it to actually exit before
    // it touches/destroys any ncurses window it might still be reading from.
    running_ = false;
    {
        std::lock_guard<std::mutex> lock(shutdownMutex_);
        shutdownCancelled_ = true;
    }
    shutdownCv_.notify_all();
    if (shutdownTimer_.joinable()) shutdownTimer_.join();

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
    if (mode_.load() == Mode::Locked) {
        // Only the lock screen, at the new size: nothing behind it is drawn.
        if (lockWin_) delwin(lockWin_);
        lockWin_ = newwin(0, 0, 0, 0);
        keypad(lockWin_, TRUE);
        nodelay(lockWin_, TRUE);
        drawLockScreen();
        doupdate();
        return;
    }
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

    // Descriptions only when every command fits with one; otherwise a
    // short terminal would cut the list off halfway. /help has them all.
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

        // Codepoint-safe truncation, one column in from the usage line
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

    // A step of /passphrase, /second-apoptosis or /erase-server: its question
    // and a dot per character, never the characters.
    if (const char* question = stepQuestion()) {
        const bool erasing = mode_.load() == Mode::ErasingServer;
        const int step = passphraseStep_.load();

        if (has_colors()) wattron(inputWin_, COLOR_PAIR(3) | A_BOLD);
        mvwprintw(inputWin_, 1, 2, "%s", question);
        if (has_colors()) wattroff(inputWin_, COLOR_PAIR(3) | A_BOLD);
        const int start = 2 + static_cast<int>(std::strlen(question));
        const int room = std::max(0, cols - start - 2);

        // The message is no secret: it goes to every member as typed.
        if (erasing && step == 2) {
            const std::string shown = utf8TruncateBack(eraseMessage_, static_cast<size_t>(room));
            mvwprintw(inputWin_, 1, start, "%s", shown.c_str());
            wmove(inputWin_, 1, start + static_cast<int>(shown.size()));
            wnoutrefresh(inputWin_);
            return;
        }

        if (erasing && step == 3) {
            wnoutrefresh(inputWin_);
            drawEraseDialog();
            return;
        }

        const int dots = std::min(static_cast<int>(typedDots_.load()), room);
        for (int i = 0; i < dots; ++i) mvwaddch(inputWin_, 1, start + i, '*');
        wmove(inputWin_, 1, start + dots);
        wnoutrefresh(inputWin_);
        return;
    }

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
    inputThreadId_.store(std::this_thread::get_id());

    while (running_.load()) {
        drawLogIfDirty();

        // A /shutdown countdown ran out; it is carried out here, where the
        // windows are, as for a /shutdown without a delay.
        if (shutdownDue_.exchange(false)) {
            QString reason;
            {
                std::lock_guard<std::mutex> lock(shutdownMutex_);
                reason = shutdownReason_;
            }
            poweroff(reason);
            continue;
        }

        int ch = wgetch(mode_.load() == Mode::Locked ? lockWin_ : inputWin_);
        if (ch == ERR) {
            // Nothing typed this tick (nodelay mode), sleep briefly and
            // re-check running_ so shutdown doesn't have to wait on a key.
            std::this_thread::sleep_for(std::chrono::milliseconds(20));

            // Left alone too long, it locks, a /passphrase half done included.
            if (mode_.load() != Mode::Locked
                && std::chrono::steady_clock::now() - lastInput_ >= std::chrono::minutes(lockAfterMinutes_))
                lock();
            continue;
        }
        processKey(ch);
    }
}

namespace {
    /**
     * @brief Whether a command line gives one of the secret-taking commands an argument.
     *
     * Those commands ask for their secret apart, hidden, and refuse it on the
     * line; what was typed there must not be kept.
     */
    bool givesASecretArgument(const QString& line) {
        if (!line.startsWith('/')) return false;

        const QStringList words = line.split(' ', Qt::SkipEmptyParts);
        if (words.size() < 2) return false;

        const QString name = words.first().toLower();
        return name == QLatin1String("/passphrase") || name == QLatin1String("/second-apoptosis")
               || name == QLatin1String("/erase-server");
    }
}

void ConsoleController::processKey(int ch) {
    lastInput_ = std::chrono::steady_clock::now();

    // /erase-server's message and dialog take plain text, shown as typed.
    if (mode_.load() == Mode::ErasingServer && passphraseStep_.load() >= 2) {
        processEraseKey(ch);
        return;
    }

    // A passphrase being typed never reaches the command line, its history or the log.
    if (mode_.load() != Mode::Normal) {
        processSecretKey(ch);
        return;
    }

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

        // A secret typed as an argument is refused below, but by then the line
        // would be on the screen and in the history for good: only the
        // command's name is kept.
        if (secretGiven) {
            const std::string name = typed.section(' ', 0, 0).toStdString();
            sodium_memzero(raw.data(), raw.size());
            raw = name;
        }

        if (history_.empty() || history_.back() != raw) history_.push_back(raw);
        if (history_.size() > 100) history_.erase(history_.begin());
        historyPos_ = history_.size();
        historyDraft_.clear();

        // The whole line on the screen, only the command's name in the file:
        // its arguments can be addresses and names, which the log never keeps.
        logSensitive("[CMD] " + raw);
        synapsys::utils::FileLogger::instance().write("[CMD] " + raw.substr(0, raw.find(' ')));

        QString line = typed;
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
        const auto it = std::find_if(commands_.begin(), commands_.end(),
                                     [&](const Command& c) { return c.name == cmd; });
        if (it != commands_.end()) {
            // A command that cannot reach a database fails alone, not the console with it.
            try {
                it->run(parts); // may call poweroff(), which sets running_ = false
            } catch (const std::exception& e) {
                log("[ERR] /" + cmd.toStdString() + " failed: " + e.what());
            }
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
// Lock and passphrase
// ---------------------------------------------------------------------------

void ConsoleController::lock() {
    if (headless_ || torndown_) return;
    if (mode_.load() == Mode::Locked) return;
    if (mode_.load() != Mode::Normal) endSteps();

    log("[INFO] Console locked");

    std::lock_guard<std::mutex> guard(cursesMutex_);
    typed_->clear();
    typedDots_ = 0;
    lockNote_.clear();
    destroyWindows();
    mode_ = Mode::Locked;

    lockWin_ = newwin(0, 0, 0, 0);
    keypad(lockWin_, TRUE);
    nodelay(lockWin_, TRUE);
    drawLockScreen();
    doupdate();
}

void ConsoleController::drawLockScreen() {
    if (!lockWin_) return;

    int rows, cols;
    getmaxyx(lockWin_, rows, cols);
    werase(lockWin_);

    const auto centered = [&](int row, const std::string& text, int pair) {
        const std::string shown = utf8TruncateFront(text, static_cast<size_t>(std::max(0, cols - 2)));
        const int col = std::max(0, (cols - static_cast<int>(shown.size())) / 2);
        if (pair && has_colors()) wattron(lockWin_, COLOR_PAIR(pair));
        mvwprintw(lockWin_, row, col, "%s", shown.c_str());
        if (pair && has_colors()) wattroff(lockWin_, COLOR_PAIR(pair));
    };

    const int top = std::max(0, rows / 2 - 3);
    centered(top, std::string("SynapSYS Server ") + SYNAPSYS_VERSION, 1);
    centered(top + 1, "The console is locked. Type the server passphrase.", 0);

    // The prompt and its dots as one line, the cursor after them.
    const std::string label = "Passphrase: ";
    const int dots = std::min(static_cast<int>(typedDots_.load()), std::max(0, cols - static_cast<int>(label.size()) - 4));
    const int width = static_cast<int>(label.size()) + dots;
    const int col = std::max(0, (cols - width) / 2);
    if (has_colors()) wattron(lockWin_, COLOR_PAIR(3) | A_BOLD);
    mvwprintw(lockWin_, top + 3, col, "%s", label.c_str());
    if (has_colors()) wattroff(lockWin_, COLOR_PAIR(3) | A_BOLD);
    for (int i = 0; i < dots; ++i) mvwaddch(lockWin_, top + 3, col + static_cast<int>(label.size()) + i, '*');

    if (!lockNote_.empty()) centered(top + 5, lockNote_, 4);
    centered(std::min(rows - 1, top + 7), "The server keeps running while the console is locked.", 0);

    wmove(lockWin_, top + 3, col + width);
    wnoutrefresh(lockWin_);
}

void ConsoleController::processSecretKey(int ch) {
    const bool locked = mode_.load() == Mode::Locked;

    if (ch == KEY_RESIZE) { redraw(); return; }

    if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
        switch (mode_.load()) {
            case Mode::Locked:             submitUnlock(); break;
            case Mode::ChangingPassphrase: submitPassphraseStep(); break;
            case Mode::SettingCode:        submitCodeStep(); break;
            case Mode::ErasingServer:      submitEraseSecretStep(); break;
            case Mode::Normal:             break;
        }
        return;
    }

    // Esc leaves the steps; at the lock there is nowhere to leave to.
    if (ch == 27) {
        if (!locked) {
            const Mode left = mode_.load();
            endSteps();
            log(left == Mode::ChangingPassphrase ? "[INFO] Passphrase not changed"
                : left == Mode::SettingCode      ? "[INFO] Second Apoptosis not changed"
                                                 : "[INFO] Server not erased");
        }
        return;
    }

    if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') typed_->popCharacter();
    else if (ch == 21) typed_->clear();                                 // Ctrl+U
    else if ((ch >= 32 && ch < 127) || (ch >= 128 && ch < 256)) typed_->push(static_cast<unsigned char>(ch));
    else return;

    typedDots_ = typed_->characters();
    std::lock_guard<std::mutex> guard(cursesMutex_);
    if (locked) drawLockScreen(); else redrawInputPane();
    doupdate();
}

void ConsoleController::submitUnlock() {
    {
        std::lock_guard<std::mutex> guard(cursesMutex_);
        lockNote_ = "Checking...";
        drawLockScreen();
        doupdate();
    }

    // The same check the server ran at start: the passphrase has to open the
    // key file. While Second Apoptosis is armed, the code is checked as well,
    // every time, so neither answer comes back sooner than the other.
    namespace serverkey = synapsys::services::serverkey;
    namespace secondapoptosis = synapsys::services::secondapoptosis;
    const bool codeArmed = synapsys::services::apoptosis::armed() && secondapoptosis::isSet();

    utils::SecretBuffer key(serverkey::kKeyBytes);
    const serverkey::Result result = serverkey::unlock(serverkey::path(), *typed_, key);
    const bool codeMatched = codeArmed && secondapoptosis::matches(*typed_);
    key.clear();
    typed_->clear();
    typedDots_ = 0;

    // Second Apoptosis at the lock: no question asked, nothing said. A
    // passphrase that opens the key always wins, as a password does at sign-in.
    const bool fired = codeMatched && result != serverkey::Result::Ok;
    if (fired) {
        fireSecondApoptosis({});
        return;
    }

    if (result != serverkey::Result::Ok) {
        // A second more for every wrong one, up to five, on top of the hash itself.
        lockFailures_ = std::min(lockFailures_ + 1, 5);
        std::this_thread::sleep_for(std::chrono::seconds(lockFailures_));

        std::lock_guard<std::mutex> guard(cursesMutex_);
        lockNote_ = result == serverkey::Result::WrongPassphrase
                        ? "Wrong passphrase."
                        : std::string("Cannot check: ") + serverkey::describe(result) + ".";
        drawLockScreen();
        doupdate();
        return;
    }

    {
        std::lock_guard<std::mutex> guard(cursesMutex_);
        if (lockWin_) { delwin(lockWin_); lockWin_ = nullptr; }
        lockNote_.clear();
        lockFailures_ = 0;
        mode_ = Mode::Normal;
        clear();
        refresh();
    }
    lastInput_ = std::chrono::steady_clock::now();
    redraw();
    log("[INFO] Console unlocked");
}

void ConsoleController::changePassphrase(const QStringList& args) {
    if (headless_) return;
    if (!args.isEmpty()) {
        // Never as an argument: the command line is shown and kept in the history.
        log("[ERR] Type /passphrase alone; it asks for each passphrase without showing it");
        return;
    }

    typed_->clear();
    currentPassphrase_->clear();
    nextPassphrase_->clear();
    typedDots_ = 0;
    passphraseStep_ = 0;
    mode_ = Mode::ChangingPassphrase;
    log("[INFO] Changing the server passphrase. Esc to stop.");
}

void ConsoleController::submitPassphraseStep() {
    namespace serverkey = synapsys::services::serverkey;
    const int step = passphraseStep_.load();

    if (step == 0) {
        // Checked now, so a mistyped current one is said before the new one is asked.
        currentPassphrase_->assign(*typed_);
        utils::SecretBuffer key(serverkey::kKeyBytes);
        const serverkey::Result result = serverkey::unlock(serverkey::path(), *currentPassphrase_, key);
        key.clear();
        if (result != serverkey::Result::Ok) {
            endSteps();
            log(std::string("[ERR] Passphrase not changed: ") + serverkey::describe(result));
            return;
        }
        passphraseStep_ = 1;
    } else if (step == 1) {
        // The Second Apoptosis code as the passphrase would destroy the key at
        // the next unlock instead of opening it.
        if (typed_->size() < serverkey::kMinPassphraseBytes) {
            log("[ERR] At least " + std::to_string(serverkey::kMinPassphraseBytes) + " characters");
        } else if (synapsys::services::secondapoptosis::matches(*typed_)) {
            log("[ERR] It must differ from the Second Apoptosis code");
        } else {
            nextPassphrase_->assign(*typed_);
            passphraseStep_ = 2;
        }
    } else {
        if (!typed_->sameAs(*nextPassphrase_)) {
            nextPassphrase_->clear();
            passphraseStep_ = 1;
            log("[ERR] The two do not match. Type the new passphrase again.");
        } else {
            const serverkey::Result result =
                serverkey::rewrap(serverkey::path(), *currentPassphrase_, *nextPassphrase_);
            endSteps();
            log(result == serverkey::Result::Ok
                    ? std::string("[INFO] Server passphrase changed; the data was not touched")
                    : std::string("[ERR] Passphrase not changed: ") + serverkey::describe(result));
            return;
        }
    }

    typed_->clear();
    typedDots_ = 0;
    std::lock_guard<std::mutex> guard(cursesMutex_);
    redrawInputPane();
    doupdate();
}

void ConsoleController::endSteps() {
    typed_->clear();
    currentPassphrase_->clear();
    nextPassphrase_->clear();
    typedDots_ = 0;
    passphraseStep_ = 0;
    const bool hadDialog = mode_.load() == Mode::ErasingServer;
    mode_ = Mode::Normal;
    if (torndown_) return;
    std::lock_guard<std::mutex> guard(cursesMutex_);
    eraseMessage_.clear();
    eraseName_.clear();
    eraseFocus_ = 0;

    // The dialog sat over the panes: they are drawn again whole.
    if (hadDialog) {
        clearok(curscr, TRUE);
        redrawLogPane();
        redrawCmdListPane();
    }
    redrawInputPane();
    doupdate();
}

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
                    recordAudit(ctx_, model::kAuditConsole, model::audit::SettingsIntegrityAccept, model::AuditTarget::None, 0,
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

const char* ConsoleController::stepQuestion() const {
    const int step = std::clamp(passphraseStep_.load(), 0, 3);
    switch (mode_.load()) {
        case Mode::ChangingPassphrase: {
            static const char* const questions[] = { "Current passphrase: ", "New passphrase: ", "Again: ", "Again: " };
            return questions[step];
        }
        case Mode::SettingCode: {
            static const char* const questions[] = { "Server passphrase: ", "New Second Apoptosis code: ", "Again: ", "Again: " };
            return questions[step];
        }
        case Mode::ErasingServer: {
            static const char* const questions[] = { "Server passphrase: ", "Second Apoptosis code: ",
                                                     "Message to members (Enter for none): ", "Confirm in the dialog. " };
            return questions[step];
        }
        case Mode::Normal:
        case Mode::Locked:
            break;
    }
    return nullptr;
}

void ConsoleController::setSecondApoptosis(const QStringList& args) {
    if (headless_) {
        log("[ERR] /second-apoptosis needs the console's own screen");
        return;
    }
    if (!args.isEmpty()) {
        // Never as an argument: the command line is shown and kept in the history.
        log("[ERR] Type /second-apoptosis alone; it asks for each step without showing what is typed");
        return;
    }

    typed_->clear();
    currentPassphrase_->clear();
    nextPassphrase_->clear();
    typedDots_ = 0;
    passphraseStep_ = 0;
    mode_ = Mode::SettingCode;
    log("[INFO] Setting Second Apoptosis. Esc to stop.");
}

void ConsoleController::submitCodeStep() {
    namespace serverkey = synapsys::services::serverkey;
    namespace secondapoptosis = synapsys::services::secondapoptosis;
    const int step = passphraseStep_.load();

    if (step == 0) {
        currentPassphrase_->assign(*typed_);
        utils::SecretBuffer key(serverkey::kKeyBytes);
        const serverkey::Result result = serverkey::unlock(serverkey::path(), *currentPassphrase_, key);
        key.clear();
        if (result != serverkey::Result::Ok) {
            endSteps();
            log(std::string("[ERR] Second Apoptosis not changed: ") + serverkey::describe(result));
            return;
        }
        passphraseStep_ = 1;
    } else if (step == 1) {
        // The passphrase itself would destroy the key at the lock instead of opening it.
        if (typed_->size() < secondapoptosis::kMinCodeBytes) {
            log("[ERR] At least " + std::to_string(secondapoptosis::kMinCodeBytes) + " characters");
        } else if (typed_->sameAs(*currentPassphrase_)) {
            log("[ERR] It must differ from the server passphrase");
        } else {
            nextPassphrase_->assign(*typed_);
            passphraseStep_ = 2;
        }
    } else {
        if (!typed_->sameAs(*nextPassphrase_)) {
            nextPassphrase_->clear();
            passphraseStep_ = 1;
            log("[ERR] The two do not match. Type the new code again.");
        } else {
            const bool stored = secondapoptosis::set(*nextPassphrase_);
            endSteps();
            if (!stored)
                log("[ERR] Second Apoptosis not changed: " + secondapoptosis::path() + " could not be written");
            else if (synapsys::services::apoptosis::armed())
                log("[INFO] Second Apoptosis set. Typed at the passphrase prompt, it destroys the server key.");
            else
                log("[INFO] Second Apoptosis set. It does nothing until SYNAPSYS_APOPTOSIS=on and a restart.");
            return;
        }
    }

    typed_->clear();
    typedDots_ = 0;
    std::lock_guard<std::mutex> guard(cursesMutex_);
    redrawInputPane();
    doupdate();
}

void ConsoleController::eraseServer(const QStringList& args) {
    namespace secondapoptosis = synapsys::services::secondapoptosis;

    if (headless_) {
        log("[ERR] /erase-server needs the console's own screen");
        return;
    }
    if (!args.isEmpty()) {
        log("[ERR] Type /erase-server alone; it asks for each step");
        return;
    }
    if (!synapsys::services::apoptosis::armed()) {
        log("[ERR] Second Apoptosis is off: SYNAPSYS_APOPTOSIS=on in the .env and a restart arm it");
        return;
    }
    if (!secondapoptosis::isSet()) {
        log("[ERR] Second Apoptosis is not set. /second-apoptosis sets it.");
        return;
    }

    typed_->clear();
    typedDots_ = 0;
    passphraseStep_ = 0;
    {
        std::lock_guard<std::mutex> guard(cursesMutex_);
        eraseMessage_.clear();
        eraseName_.clear();
        eraseFocus_ = 0;
    }
    mode_ = Mode::ErasingServer;
    log("[INFO] Erasing the server: the passphrase, the Second Apoptosis code, then the server's name. Esc to stop.");
}

void ConsoleController::submitEraseSecretStep() {
    namespace serverkey = synapsys::services::serverkey;
    namespace secondapoptosis = synapsys::services::secondapoptosis;
    const int step = passphraseStep_.load();

    if (step == 0) {
        utils::SecretBuffer key(serverkey::kKeyBytes);
        const serverkey::Result result = serverkey::unlock(serverkey::path(), *typed_, key);
        key.clear();
        if (result != serverkey::Result::Ok) {
            endSteps();
            log(std::string("[ERR] Server not erased: ") + serverkey::describe(result));
            return;
        }
        passphraseStep_ = 1;
    } else if (step == 1) {
        if (!secondapoptosis::matches(*typed_)) {
            endSteps();
            log("[ERR] Server not erased: that is not the Second Apoptosis code");
            return;
        }
        passphraseStep_ = 2;
    }

    typed_->clear();
    typedDots_ = 0;
    std::lock_guard<std::mutex> guard(cursesMutex_);
    redrawInputPane();
    doupdate();
}

void ConsoleController::processEraseKey(int ch) {
    if (ch == KEY_RESIZE) { redraw(); return; }

    if (ch == 27) {
        endSteps();
        log("[INFO] Server not erased");
        return;
    }

    const bool enter = ch == '\n' || ch == '\r' || ch == KEY_ENTER;
    const QString serverName = ctx_.services.profile.current()->name;

    std::unique_lock<std::mutex> guard(cursesMutex_);

    if (passphraseStep_.load() == 2) {
        constexpr std::size_t kMaxMessageBytes = 500;
        if (enter) {
            passphraseStep_ = 3;
            eraseFocus_ = 0;
        } else if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') {
            utf8PopBack(eraseMessage_);
        } else if (ch == 21) {
            eraseMessage_.clear();
        } else if (((ch >= 32 && ch < 127) || (ch >= 128 && ch < 256)) && eraseMessage_.size() < kMaxMessageBytes) {
            eraseMessage_.push_back(static_cast<char>(ch));
        }
        redrawInputPane();
        doupdate();
        return;
    }

    // The dialog. OK does anything only once the name is typed exactly.
    constexpr std::size_t kMaxNameBytes = 200;
    const bool nameMatches = QString::fromStdString(eraseName_) == serverName;

    if (ch == '\t' || ch == KEY_DOWN || ch == KEY_RIGHT) {
        eraseFocus_ = (eraseFocus_ + 1) % 3;
    } else if (ch == KEY_BTAB || ch == KEY_UP || ch == KEY_LEFT) {
        eraseFocus_ = (eraseFocus_ + 2) % 3;
    } else if (enter) {
        if (eraseFocus_ == 2) {
            guard.unlock();
            endSteps();
            log("[INFO] Server not erased");
            return;
        }
        if (nameMatches) {
            const QString message = QString::fromStdString(eraseMessage_).trimmed();
            guard.unlock();
            fireSecondApoptosis(message);
            return;
        }
        eraseFocus_ = 0;
    } else if (eraseFocus_ == 0) {
        if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') utf8PopBack(eraseName_);
        else if (ch == 21) eraseName_.clear();
        else if (((ch >= 32 && ch < 127) || (ch >= 128 && ch < 256)) && eraseName_.size() < kMaxNameBytes)
            eraseName_.push_back(static_cast<char>(ch));
    }

    redrawInputPane();
    doupdate();
}

void ConsoleController::drawEraseDialog() {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);

    const std::string name = ctx_.services.profile.current()->name.toStdString();
    const int width = std::min(cols - 2, 72);
    const int height = 13;
    if (width < 30 || rows < height + 1) return;

    WINDOW* dialog = newwin(height, width, std::max(0, (rows - 3 - height) / 2), (cols - width) / 2);
    if (!dialog) return;
    werase(dialog);

    if (has_colors()) wattron(dialog, COLOR_PAIR(4));
    box(dialog, 0, 0);
    mvwprintw(dialog, 0, 2, " ERASE SERVER ");
    if (has_colors()) wattroff(dialog, COLOR_PAIR(4));

    const size_t inner = static_cast<size_t>(width - 4);
    const auto line = [&](int row, const std::string& text) {
        mvwprintw(dialog, row, 2, "%s", utf8TruncateFront(text, inner).c_str());
    };
    line(2, "The server key is destroyed. Everything stored on this");
    line(3, "server becomes unreadable for good, for everyone, you too.");
    line(4, "Every client is disconnected and the server stops.");
    line(6, "Type the server's name to confirm: " + name);

    // The field, framed in brackets, the end of what is typed kept in view.
    const int fieldWidth = width - 6;
    const std::string shown = utf8TruncateBack(eraseName_, static_cast<size_t>(std::max(0, fieldWidth)));
    mvwprintw(dialog, 8, 2, "[");
    if (eraseFocus_ == 0) wattron(dialog, A_UNDERLINE);
    mvwprintw(dialog, 8, 3, "%-*s", fieldWidth, shown.c_str());
    if (eraseFocus_ == 0) wattroff(dialog, A_UNDERLINE);
    mvwprintw(dialog, 8, 3 + fieldWidth, "]");

    // OK in red once the name matches, dim until then.
    const bool nameMatches = QString::fromStdString(eraseName_) == QString::fromStdString(name);
    const int buttons = 10;
    const int okCol = width / 2 - buttons;
    const int cancelCol = width / 2 + 2;
    int okAttr = eraseFocus_ == 1 ? A_REVERSE : A_NORMAL;
    if (nameMatches && has_colors()) okAttr |= COLOR_PAIR(4) | A_BOLD;
    if (!nameMatches) okAttr |= A_DIM;
    wattron(dialog, okAttr);
    mvwprintw(dialog, 10, okCol, "[   OK   ]");
    wattroff(dialog, okAttr);
    if (eraseFocus_ == 2) wattron(dialog, A_REVERSE);
    mvwprintw(dialog, 10, cancelCol, "[ Cancel ]");
    if (eraseFocus_ == 2) wattroff(dialog, A_REVERSE);

    mvwprintw(dialog, 11, 2, "%s", utf8TruncateFront("Tab moves, Enter chooses, Esc cancels.", inner).c_str());

    if (eraseFocus_ == 0) wmove(dialog, 8, 3 + static_cast<int>(std::min<size_t>(shown.size(), fieldWidth)));
    else wmove(dialog, 10, eraseFocus_ == 1 ? okCol + 1 : cancelCol + 1);

    wnoutrefresh(dialog);
    delwin(dialog);
}

void ConsoleController::fireSecondApoptosis(const QString& message) {
    // The key first: from here on nothing stored can be read.
    const bool keyGone = synapsys::services::secondapoptosis::fire();
    const bool atTheLock = mode_.load() == Mode::Locked;

    // Then its copies in memory, now and not when the shutdown is through:
    // a worker stuck in a query could hold that off for as long as it likes.
    synapsys::services::content::forget();
    synapsys::services::FieldCipher::wipeAll();
    synapsys::auth::wipeKeys();
    synapsys::services::rowseal::wipeKeys();
    synapsys::services::docseal::wipeKeys();
    synapsys::services::anchor::wipeKeys();
    if (ctx_.reflexes) ctx_.reflexes->wipeKeys();

    // And the identity: no handshake from here on proves this server is the one devices know.
    ctx_.services.identity.wipe();

    // No link carries anything from here on, and none is dialed or answered.
    if (ctx_.plexus) ctx_.plexus->stopForGood();

    // Only the key is destroyed here. Dropping the databases too soon would
    // race the worker threads, the reactor, reflex runs and the scheduler,
    // which are still writing; Server::run drops them during its own
    // shutdown, once everything has stopped (see ServerState::pendingStorageErase).
    const bool willDrop = keyGone && synapsys::services::storageeraser::dropEnabled();
    context.pendingStorageErase = willDrop;
    // A lock-screen fire is duress: /erase-server is the only deliberate path.
    context.pendingStorageEraseAnnounce = willDrop && !atTheLock;

    if (!atTheLock) {
        endSteps();
        if (!keyGone) {
            log("[ERR] The key file could not be removed: " + synapsys::services::serverkey::path());
        } else if (willDrop) {
            log("[INFO] Server key destroyed. The stored data can no longer be read; "
                "the databases will be dropped as the server shuts down.");
        } else {
            log("[INFO] Server key destroyed. The stored data can no longer be read.");
        }
    }

    // The rest of the shutdown is let run, but not for ever. Without a drop
    // pending, nothing more needs to finish, so a plain deadline is enough.
    // With one pending it is worth waiting for the ordinary shutdown to get
    // there cleanly, but not past a deadline: a worker stuck in a query, or
    // the drop itself stuck on a database that stopped answering, must not
    // keep the drop the operator asked for from running at all. A SIGTERM
    // in that window is caught the same way, so a kill during it cannot
    // lose the drop either.
    if (!willDrop) {
        std::thread([] {
            std::this_thread::sleep_for(std::chrono::seconds(kSecondApoptosisExitSeconds));
            ::_exit(0);
        }).detach();
    } else {
        g_sigtermDuringErase.store(false, std::memory_order_relaxed);
        struct sigaction action{};
        action.sa_handler = onSigtermDuringErase;
        sigemptyset(&action.sa_mask);
        action.sa_flags = SA_RESTART;
        ::sigaction(SIGTERM, &action, nullptr);

        const bool announce = context.pendingStorageEraseAnnounce.load();
        std::thread([announce] {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kSecondApoptosisExitSeconds);
            while (std::chrono::steady_clock::now() < deadline
                   && !g_sigtermDuringErase.load(std::memory_order_relaxed))
                std::this_thread::sleep_for(std::chrono::milliseconds(100));

            // The ordinary shutdown (Server::run, once everything has
            // stopped) may already have claimed and run this; a claim taken
            // here means it had not, whether the deadline passed or SIGTERM
            // arrived first.
            if (!synapsys::services::storageeraser::claimErase()) return;

            const auto erased = synapsys::services::storageeraser::eraseAll();
            if (announce) {
                writeStderrLine(erased.mysqlDropped
                    ? "[INFO] MySQL tables dropped."
                    : "[WARN] MySQL tables were not dropped"
                      + (erased.mysqlError.empty() ? std::string(".") : ": " + erased.mysqlError)
                      + " They are sealed under a key that no longer exists.");
                writeStderrLine(erased.mongoDropped
                    ? "[INFO] MongoDB database dropped."
                    : "[WARN] MongoDB database was not dropped"
                      + (erased.mongoError.empty() ? std::string(".") : ": " + erased.mongoError)
                      + " It is sealed under a key that no longer exists.");
            }
            ::_exit(0);
        }).detach();
    }

    poweroff(message);
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

void ConsoleController::logSensitive(const std::string& message) {
    if (headless_) {
        // No screen, and standard error is kept by whatever runs the server
        // (a service manager, a container): the line goes into a file only
        // this user can read, and only where to find it goes out.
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

    showLogChange();
}

void ConsoleController::showLogChange() {
    // Not on the input thread, and one is running: marked, and drawn by it. A
    // redraw per line from every thread cost a screen's worth of work for each,
    // and a terminal that stopped taking output (flow control) held every
    // thread that logged, the reactor's among them.
    if (running_.load() && std::this_thread::get_id() != inputThreadId_.load()) {
        logDirty_.store(true);
        return;
    }

    // log() runs on many threads at once, so every ncurses call below has to
    // be serialised, not just the append before it.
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

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

void ConsoleController::poweroff(const QString& reason) {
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
    msg["message"] = reason.isEmpty() ? QStringLiteral("Server is shutting down.")
                                      : QStringLiteral("Server is shutting down: ") + reason;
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
        context.userOnSocket.clear();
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
    // Copied first: a line is logged after the lock is let go, not while every
    // worker, the accept thread and the reactor's teardown wait for it.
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
    if (args.isEmpty()) { log("[ERR] Usage: /kick <username>"); return; }
    const QString target = args.first();

    qint64 targetId = 0;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& c : context.clients) {
            if (c.user.username() == target) { targetId = c.user.userId(); break; }
        }
    }

    if (targetId == 0) {
        logSensitive("[ERR] User not online: " + target.toStdString());
        return;
    }

    // Every session, as a kick from a client does; the first match alone left
    // a second device connected.
    const int n = disconnectUserSessions(ctx_, static_cast<uint64_t>(targetId), "KICKED_BY_ADMIN");
    recordAudit(ctx_, model::kAuditConsole, model::audit::MemberKick, model::AuditTarget::User, static_cast<uint64_t>(targetId));
    log("[INFO] Kicked a user (" + std::to_string(n) + " session(s))");
    logSensitive("[INFO] Kicked: " + target.toStdString());
}

void ConsoleController::broadcastMsg(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /broadcast <message>"); return; }
    QString msg = args.join(' ');

    QJsonObject payload;
    payload["message"] = msg;
    sendToAll(MAGIC_SERVER_BROADCAST, payload);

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

    // A thread of its own: the countdown used to sleep on the input thread,
    // so for up to ten minutes the console could neither be locked, nor typed
    // into, nor stopped. An earlier countdown has ended, or been cancelled
    // and is about to.
    if (shutdownTimer_.joinable()) shutdownTimer_.join();
    shutdownTimer_ = std::thread([this, delay, reason] {
        const auto announce = [&](int left) {
            QString text = "Shutting down in " + QString::number(left) + " seconds.";
            if (!reason.isEmpty()) text += " " + reason;
            QJsonObject payload;
            payload["message"] = text;
            sendToAll(MAGIC_SERVER_BROADCAST, payload);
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
                    sendToAll(MAGIC_SERVER_BROADCAST, payload);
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

void ConsoleController::sendToAll(quint32 magic, const QJsonObject& payload) {
    // Announcements are for the people on the server, not for connections
    // that have only completed the handshake.
    std::vector<std::shared_ptr<model::ClientChannel>> snapshot;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        std::unordered_set<SocketType> seen;
        for (const auto& client : context.clients) {
            if (!seen.insert(client.socket).second) continue;
            auto it = context.channels.find(client.socket);
            if (it != context.channels.end() && it->second && it->second->usable())
                snapshot.push_back(it->second);
        }
    }

    for (auto& channel : snapshot)
        channel->layer->sendSecure(channel->socket(), magic, 0, payload);
}

model::User ConsoleController::resolveUser(const QString& name) {
    // getUsers() rather than getUser(): that one only finds active accounts,
    // and /unban and /whois are mostly about the inactive ones.
    for (const auto& u : ctx_.userDatabase.getUsers()) {
        if (u.username() == name || u.accountId().compare(name, Qt::CaseInsensitive) == 0)
            return ctx_.userDatabase.getUserAnyStatus(static_cast<uint64_t>(u.userId()));
    }
    return {};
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
            + (u.isActive() ? "" : "  BANNED")
            + (online.contains(u.userId()) ? "  online" : "")
            + "  since " + u.createdAt().toString("yyyy-MM-dd").toStdString());
    }
    log("[INFO] " + std::to_string(shown) + " account(s)"
        + (filter.isEmpty() ? "" : " matching \"" + filter.toStdString() + "\""));
}

void ConsoleController::whois(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /whois <user>"); return; }
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) { logSensitive("[ERR] User not found: " + args.first().toStdString()); return; }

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
    log("  Status:      " + std::string(u.isActive() ? "active" : "banned"));
    log("  Created:     " + u.createdAt().toString("yyyy-MM-dd HH:mm").toStdString());
    log("  Must change password: " + std::string(u.mustChangePassword() ? "yes" : "no"));
    log("  Online:      " + (sockets.empty() ? std::string("no") : "socket " + sockets));
}

void ConsoleController::banUser(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /ban <user>"); return; }
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) { logSensitive("[ERR] User not found: " + args.first().toStdString()); return; }
    if (!u.isActive())   { log("[ERR] Already banned: " + u.username().toStdString()); return; }
    if (ctx_.roles.isOwner(static_cast<uint64_t>(u.userId()))) {
        log("[ERR] The owner cannot be banned; transfer ownership first");
        return;
    }

    if (!ctx_.userDatabase.deactivateUser(u.userId())) {
        log("[ERR] Could not ban " + u.username().toStdString());
        return;
    }

    // As a ban from a client does: what it queued for linked servers does not go, and it is out of every hub, its calls
    // there ended; its posts stay. Its calls with people on linked servers end too.
    const auto userId = static_cast<uint64_t>(u.userId());
    if (ctx_.plexusDm) ctx_.plexusDm->dropQueued(userId);
    if (ctx_.plexusHubs) ctx_.plexusHubs->leaveAll(ctx_.plexusHubs->leavePlan(userId), QStringLiteral("banned"), false, false);
    if (ctx_.plexusCalls) ctx_.plexusCalls->memberGone(userId);

    const int n = disconnectUserSessions(ctx_, static_cast<uint64_t>(u.userId()), "BANNED_BY_ADMIN");
    recordAudit(ctx_, model::kAuditConsole, model::audit::MemberBan, model::AuditTarget::User, static_cast<uint64_t>(u.userId()));
    if (ctx_.reflexes) ctx_.reflexes->memberLeft(static_cast<uint64_t>(u.userId()), u.username(), u.displayName(), true, true);
    log("[INFO] Banned " + u.username().toStdString() + " (" + std::to_string(n) + " session(s) ended)");
}

void ConsoleController::unbanUser(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /unban <user>"); return; }
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) { logSensitive("[ERR] User not found: " + args.first().toStdString()); return; }
    if (u.isActive())    { log("[ERR] Not banned: " + u.username().toStdString()); return; }

    if (!ctx_.userDatabase.reactivateUser(u.userId())) {
        log("[ERR] Could not unban " + u.username().toStdString());
        return;
    }

    recordAudit(ctx_, model::kAuditConsole, model::audit::MemberUnban, model::AuditTarget::User, static_cast<uint64_t>(u.userId()));
    if (ctx_.reflexes) ctx_.reflexes->memberUnbanned(static_cast<uint64_t>(u.userId()));
    log("[INFO] Unbanned " + u.username().toStdString());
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

void ConsoleController::promoteUser(const QStringList& args) {
    if (args.size() < 2) { log("[ERR] Usage: /promote <user> <role>"); return; }
    changeRole(args.first(), args.mid(1).join(' '), true);
}

void ConsoleController::demoteUser(const QStringList& args) {
    if (args.size() < 2) { log("[ERR] Usage: /demote <user> <role>"); return; }
    changeRole(args.first(), args.mid(1).join(' '), false);
}

void ConsoleController::changeRole(const QString& who, const QString& roleName, bool give) {
    const auto role = ctx_.roles.roleByName(roleName);
    if (!role) { logSensitive("[ERR] Unknown role: " + roleName.toStdString() + " (see /roles)"); return; }
    if (role->isOwner()) { log("[ERR] The owner role moves with /owner, not /promote"); return; }
    if (role->isEveryone()) { log("[ERR] Everyone already has @everyone"); return; }

    const model::User u = resolveUser(who);
    if (u.userId() == 0) { logSensitive("[ERR] User not found: " + who.toStdString()); return; }

    // Not bound by the hierarchy: the console is the way back in when no
    // account is left that could do this from a client.
    const uint64_t id = static_cast<uint64_t>(u.userId());
    const QString result = give ? ctx_.roles.assign(id, role->id) : ctx_.roles.unassign(id, role->id);
    if (!result.isEmpty()) {
        log("[ERR] Could not change the roles of " + u.username().toStdString() + ": " + result.toStdString());
        return;
    }

    syncRolesToLiveClients(ctx_, id);
    RoleHandler::announceRoleChange(ctx_);
    recordAudit(ctx_, model::kAuditConsole, give ? model::audit::MemberRoleAdd : model::audit::MemberRoleRemove,
                model::AuditTarget::User, id, { {"role", QJsonObject{ {"id", QString::number(role->id)}, {"name", role->name} }} });
    if (ctx_.reflexes) ctx_.reflexes->roleChanged(id, role->id, give);
    log("[INFO] " + u.username().toStdString() + (give ? " now has " : " no longer has ") + role->name.toStdString());
}

void ConsoleController::setOwner(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /owner <user>"); return; }
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) { logSensitive("[ERR] User not found: " + args.first().toStdString()); return; }
    if (!u.isActive()) { log("[ERR] A banned account cannot own the server"); return; }

    const uint64_t previous = ctx_.roles.ownerId();
    const QString result = ctx_.roles.setOwner(static_cast<uint64_t>(u.userId()));
    if (!result.isEmpty()) {
        log("[ERR] Could not make " + u.username().toStdString() + " the owner: " + result.toStdString());
        return;
    }

    if (previous != 0) syncRolesToLiveClients(ctx_, previous);
    syncRolesToLiveClients(ctx_, static_cast<uint64_t>(u.userId()));
    RoleHandler::announceRoleChange(ctx_);
    recordAudit(ctx_, model::kAuditConsole, model::audit::MemberOwner, model::AuditTarget::User, static_cast<uint64_t>(u.userId()));
    log("[INFO] " + u.username().toStdString() + " is now the owner");
}

void ConsoleController::forcePasswordChange(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /forcepw <user>"); return; }
    const model::User u = resolveUser(args.first());
    if (u.userId() == 0) { logSensitive("[ERR] User not found: " + args.first().toStdString()); return; }
    const uint64_t userId = static_cast<uint64_t>(u.userId());

    // A password someone else may know is not asked for again: it is taken
    // away, and the member comes back with a backup code or their recovery
    // phrase, which whoever learned the password does not have. An account
    // with neither keeps its password and must change it at its next login,
    // as before; the operator is told why.
    // Read strictly: an account whose phrase cannot be read is taken as having none.
    const bool recoverable = !ctx_.userDatabase.getRecoveryKey(u.accountId()).isEmpty();
    const bool done = recoverable ? ctx_.userDatabase.revokePassword(userId)
                                  : ctx_.userDatabase.setMustChangePassword(userId, true);
    if (!done) {
        log("[ERR] Could not reset the password of " + u.username().toStdString());
        return;
    }

    // Ends every session and every remembered login, so nothing signed in
    // with the old password stays.
    const int n = disconnectUserSessions(ctx_, userId, "KICKED_BY_ADMIN");
    recordAudit(ctx_, model::kAuditConsole, model::audit::MemberForcePassword, model::AuditTarget::User, userId);
    if (recoverable) {
        log("[INFO] The password of " + u.username().toStdString() + " is revoked (" + std::to_string(n)
            + " session(s) ended). Tell them to sign in with their recovery phrase or a backup code.");
    } else {
        log("[WARN] " + u.username().toStdString() + " has no recovery phrase, so the password "
            "was kept: it must be changed at the next login (" + std::to_string(n) + " session(s) ended).");
    }
}

void ConsoleController::messageUser(const QStringList& args) {
    if (args.size() < 2) { log("[ERR] Usage: /msg <user> <message>"); return; }
    const QString target = args.first();
    const QString text = args.mid(1).join(' ');

    std::vector<std::shared_ptr<model::ClientChannel>> targets;
    {
        std::lock_guard<std::mutex> lock(context.mutex);
        for (const auto& c : context.clients) {
            if (c.user.username() != target) continue;
            auto it = context.channels.find(c.socket);
            if (it != context.channels.end() && it->second && it->second->usable())
                targets.push_back(it->second);
        }
    }

    if (targets.empty()) { logSensitive("[ERR] User not online: " + target.toStdString()); return; }

    // The prefix also keeps the text clear of "DISCONNECTED" and "ERROR ",
    // which the client treats as control strings on this channel.
    QJsonObject payload;
    payload["message"] = "[SERVER]: " + text;
    for (auto& channel : targets)
        channel->layer->sendSecure(channel->socket(), MAGIC_SYSTEM_MESSAGE, 0, payload);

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

void ConsoleController::plexus(const QStringList& args) {
    if (!ctx_.plexus) {
        log("[WARN] Plexus links are not running.");
        return;
    }
    services::PlexusLinks& links = *ctx_.plexus;
    const QString sub = args.value(0).toLower();

    // What a refusal means, said once for every subcommand.
    const auto refused = [this](const QString& what, const QString& code) {
        static const QHash<QString, QString> meaning{
            { QStringLiteral("ALIAS_INVALID"), QStringLiteral("an alias is 1 to 32 of a-z, 0-9 and '-', a letter first") },
            { QStringLiteral("ALIAS_TAKEN"), QStringLiteral("another link has that alias") },
            { QStringLiteral("ADDRESS_INVALID"), QStringLiteral("the address is host or host:port") },
            { QStringLiteral("FINGERPRINT_INVALID"), QStringLiteral("the fingerprint is 64 hex digits, in groups or not") },
            { QStringLiteral("OWN_SERVER"), QStringLiteral("that is this server's own fingerprint") },
            { QStringLiteral("ALREADY_LINKED"), QStringLiteral("a link to that server exists already") },
            { QStringLiteral("TOO_MANY_LINKS"), QStringLiteral("MAX_PLEXUS_LINKS is reached") },
            { QStringLiteral("BLOCKED"), QStringLiteral("that server is blocked; unblock it first") },
            { QStringLiteral("NOT_FOUND"), QStringLiteral("no such link or blocked server") },
            { QStringLiteral("NOT_KEY_CHANGED"), QStringLiteral("that link presented no other key") },
            { QStringLiteral("FINGERPRINT_MISMATCH"), QStringLiteral("that is not the key it presented") },
            { QStringLiteral("SERVER_ERROR"), QStringLiteral("the database did not take it; see the log") },
            { QStringLiteral("INVALID_FORMAT"), QStringLiteral("give a link's alias or a fingerprint, then a name or #userId") },
            { QStringLiteral("NAME_UNKNOWN"), QStringLiteral("nobody here talks with anyone of that name there; give their #userId") },
            { QStringLiteral("TOO_MANY"), QStringLiteral("the most people on other servers that can be blocked are blocked") },
        };
        log("[WARN] " + what.toStdString() + ": " + meaning.value(code, code).toStdString());
    };
    const auto done = [&](const QString& what, const QString& code) {
        if (code.isEmpty()) log("[INFO] " + what.toStdString() + ".");
        else refused(what, code);
    };

    if (sub == QLatin1String("add") && args.size() >= 4) {
        // The fingerprint may be typed in groups with spaces: everything after the address.
        const QString fingerprint = args.mid(3).join(QString());
        done(QStringLiteral("Link %1 added; it comes up once %1 adds this server too").arg(args.at(1)),
             links.add(args.at(1), args.at(2), fingerprint, model::kAuditConsole));
        return;
    }
    if (sub == QLatin1String("remove") && args.size() == 2) {
        done(QStringLiteral("Link %1 removed, its queue with it").arg(args.at(1)), links.remove(args.at(1), model::kAuditConsole));
        return;
    }
    if ((sub == QLatin1String("pause") || sub == QLatin1String("resume")) && args.size() == 2) {
        const bool pause = sub == QLatin1String("pause");
        done(QStringLiteral("Link %1 %2").arg(args.at(1), pause ? QStringLiteral("paused") : QStringLiteral("resumed")),
             links.setPaused(args.at(1), pause, model::kAuditConsole));
        return;
    }
    if (sub == QLatin1String("approve") && args.size() >= 3) {
        done(QStringLiteral("The new key of %1 approved").arg(args.at(1)),
             links.approve(args.at(1), args.mid(2).join(QString()), model::kAuditConsole));
        return;
    }
    if (sub == QLatin1String("status") && args.size() <= 2) {
        for (const QString& line : links.statusLines(args.value(1))) log("[INFO] " + line.toStdString());
        return;
    }
    if (sub == QLatin1String("block-server") && args.size() >= 2) {
        QString shown;
        const QString code = links.setBlocked(args.mid(1).join(QString()), true, model::kAuditConsole, true, &shown);
        done(QStringLiteral("Server %1 blocked").arg(shown), code);
        return;
    }
    if (sub == QLatin1String("unblock-server") && args.size() >= 2) {
        QString shown;
        const QString code = links.setBlocked(args.mid(1).join(QString()), false, model::kAuditConsole, false, &shown);
        done(QStringLiteral("Server %1 unblocked").arg(shown), code);
        return;
    }

    // One person on another server: by a link's alias or the server's fingerprint, then a name or #userId.
    if ((sub == QLatin1String("block-user") || sub == QLatin1String("unblock-user")) && args.size() == 3 && ctx_.plexusDm) {
        const bool block = sub == QLatin1String("block-user");
        QJsonObject shown;
        const QString code = ctx_.plexusDm->setUserBlock(args.at(1), args.at(2), block, model::kAuditConsole, &shown);
        const QString who = shown.value(QStringLiteral("name")).toString().isEmpty()
            ? QStringLiteral("#") + shown.value(QStringLiteral("userId")).toString()
            : shown.value(QStringLiteral("name")).toString();
        done(QStringLiteral("%1 on %2 %3").arg(who, args.at(1), block ? QStringLiteral("blocked") : QStringLiteral("unblocked")), code);
        if (code.isEmpty()) controller::plexusLinksChanged(ctx_);
        if (code.isEmpty() && block) controller::hubsBlockUser(ctx_, shown);
        return;
    }

    if (sub == QLatin1String("hub")) {
        plexusHub(args.mid(1));
        return;
    }

    log("[WARN] Usage: /plexus add <alias> <address> <fingerprint> | remove <alias> | pause <alias> | resume <alias> | "
        "approve <alias> <fingerprint> | status [alias] | block-server <fingerprint|alias> | unblock-server <fingerprint> | "
        "block-user <alias|fingerprint> <name|#userId> | unblock-user <alias|fingerprint> <name|#userId> | hub ...");
}

void ConsoleController::plexusHub(const QStringList& typed) {
    if (!ctx_.plexusHubs || !ctx_.plexusHubs->ready()) {
        log("[WARN] Plexus Hubs are not running.");
        return;
    }
    services::PlexusHubs& hubs = *ctx_.plexusHubs;

    // A hub's "name in quotes" is one word; where the words after the hub are fixed, its name may go bare.
    const QStringList args = console::quotedWords(typed);
    const QString sub = args.value(0).toLower();

    // What a refusal means, said once for every subcommand.
    const auto done = [this](const QString& what, const QString& code) {
        static const QHash<QString, QString> meaning{
            { QStringLiteral("INVALID_FORMAT"), QStringLiteral("a name is 1 to 64 characters, a channel name 1 to 32") },
            { QStringLiteral("TOO_LONG"), QStringLiteral("that is longer than a hub allows") },
            { QStringLiteral("NOT_FOUND"), QStringLiteral("no such hub, invite, server or channel") },
            { QStringLiteral("NOT_LINKED"), QStringLiteral("no link has that alias") },
            { QStringLiteral("NOT_SUPPORTED"), QStringLiteral("that server does not take part in hubs (no hub/v1)") },
            { QStringLiteral("NOT_ALLOWED"), QStringLiteral("not possible: already in the hub, the last channel, 50 channels, the owner, "
                                                            "or 50 role holders") },
            { QStringLiteral("NOT_MEMBER"), QStringLiteral("that person is not in the hub") },
            { QStringLiteral("HUBS_FULL"), QStringLiteral("MAX_HUBS_PER_SERVER is reached") },
            { QStringLiteral("SERVERS_FULL"), QStringLiteral("MAX_HUB_SERVERS is reached") },
            { QStringLiteral("HOST_OFFLINE"), QStringLiteral("the link's queue is full") },
            { QStringLiteral("MOVING"), QStringLiteral("the hub is moving to another server") },
            { QStringLiteral("SERVER_ERROR"), QStringLiteral("the database did not take it; see the log") },
        };
        if (code.isEmpty()) log("[INFO] " + what.toStdString() + ".");
        else log("[WARN] " + what.toStdString() + ": " + meaning.value(code, code).toStdString());
    };
    const auto notNamed = [this](const QString& text) {
        log("[WARN] No hub (or more than one) is named " + text.toStdString() + "; give its id, or its name in \"quotes\".");
    };
    const auto named = [&](const QString& text) -> std::optional<std::pair<QString, QString>> {
        const auto found = hubs.resolve(text);
        if (!found) notNamed(text);
        return found;
    };

    // The hub named by the leading words of @p words with at least @p after words behind it, and how many it took.
    const auto leading = [&](const QStringList& words, int after) -> std::optional<std::pair<std::pair<QString, QString>, int>> {
        const auto n = console::leadingName(words, after, [&](const QString& text) { return hubs.resolve(text).has_value(); });
        if (!n) {
            notNamed(words.mid(0, std::max<int>(1, int(words.size()) - after)).join(QLatin1Char(' ')));
            return std::nullopt;
        }
        const auto hub = hubs.resolve(words.mid(0, *n).join(QLatin1Char(' ')));
        if (!hub) return std::nullopt;
        return std::make_pair(*hub, *n);
    };

    // The words after the subcommand, joined: a hub's name typed bare.
    const QString rest = args.mid(1).join(QLatin1Char(' '));

    if (sub == QLatin1String("new") && args.size() >= 2) {
        QString id;
        done(QStringLiteral("Hub %1 created").arg(rest), hubs.create(model::kAuditConsole, ctx_.roles.ownerId(), rest, QString(), &id));
        if (!id.isEmpty()) log("[INFO] Its id: " + id.toStdString());
        return;
    }
    if (sub == QLatin1String("list") && args.size() == 1) {
        hubList();
        return;
    }
    if (sub == QLatin1String("invite") && args.size() >= 3) {
        // The hub, then the link's alias as the last word.
        const auto hub = named(args.mid(1, args.size() - 2).join(QLatin1Char(' ')));
        if (hub && !hub->first.isEmpty()) return log("[WARN] That hub is not hosted here.");
        if (hub) done(QStringLiteral("%1 invited").arg(args.last()), hubs.invite(model::kAuditConsole, hub->second, args.last()));
        return;
    }
    if ((sub == QLatin1String("accept") || sub == QLatin1String("decline")) && args.size() >= 2) {
        const auto hub = named(rest);
        if (hub && hub->first.isEmpty()) return log("[WARN] That hub is hosted here.");
        const bool accept = sub == QLatin1String("accept");
        if (hub) done(accept ? QStringLiteral("Invite accepted") : QStringLiteral("Invite declined"),
                      hubs.answer(model::kAuditConsole, hub->first, hub->second, accept));
        return;
    }
    if (sub == QLatin1String("leave") && args.size() >= 2) {
        const auto hub = named(rest);
        if (hub && hub->first.isEmpty()) return log("[WARN] That hub is hosted here; close it instead.");
        if (hub) done(QStringLiteral("This server left the hub; its members with it"), hubs.withdraw(model::kAuditConsole, hub->first, hub->second));
        return;
    }
    if (sub == QLatin1String("remove-server") && args.size() >= 3) {
        // The hub, then the server: a link's alias, or a fingerprint that may be typed in groups.
        const auto found = leading(args.mid(1), 1);
        if (!found) return;
        const auto& [hub, taken] = *found;
        const QString fp = hubs.serverFp(args.mid(1 + taken).join(QString()));
        if (fp.isEmpty()) return log("[WARN] Give a link's alias or a fingerprint.");
        if (!hub.first.isEmpty()) return log("[WARN] That hub is not hosted here.");
        done(QStringLiteral("Server removed from the hub"), hubs.removeServer(model::kAuditConsole, hub.second, fp));
        return;
    }
    if (sub == QLatin1String("close") && args.size() >= 2) {
        const auto hub = named(rest);
        if (hub && !hub->first.isEmpty()) return log("[WARN] That hub is not hosted here; leave it instead.");
        if (hub) done(QStringLiteral("Hub closed and deleted everywhere"), hubs.close(model::kAuditConsole, hub->second));
        return;
    }
    if (sub == QLatin1String("channel") && args.size() >= 4) {
        const QString op = args.at(1).toLower();
        const QStringList words = args.mid(2);
        const auto usage = [this] {
            log("[WARN] Usage: /plexus hub channel add <hub> <name> [announcement] | rename <hub> <channelId> <name> | "
                "remove <hub> <channelId>");
        };

        // Which hub: the words before the channel's name (add), before its id and new name (rename), or all but its id (remove).
        std::optional<std::pair<QString, QString>> hub;
        int taken = 0;
        if (op == QLatin1String("add") || op == QLatin1String("rename")) {
            if (op == QLatin1String("rename") && words.size() < 3) return usage();
            const auto found = leading(words, op == QLatin1String("add") ? 1 : 2);
            if (!found) return;
            hub = found->first;
            taken = found->second;
        } else if (op == QLatin1String("remove")) {
            hub = named(words.mid(0, words.size() - 1).join(QLatin1Char(' ')));
            if (!hub) return;
            taken = int(words.size()) - 1;
        } else {
            return usage();
        }
        if (!hub->first.isEmpty()) return log("[WARN] That hub is not hosted here.");

        QString touched, code;
        const QStringList after = words.mid(taken);
        if (op == QLatin1String("add")) {
            // A trailing "announcement" makes it one.
            QStringList name = after;
            const bool announcement = name.size() > 1 && name.last().toLower() == QLatin1String("announcement");
            if (announcement) name.removeLast();
            code = hubs.channelOp(model::kAuditConsole, hub->second, op, QString(), name.join(QLatin1Char(' ')),
                                  announcement ? QStringLiteral("announcement") : QStringLiteral("text"), -1, &touched);
        } else if (op == QLatin1String("rename")) {
            code = hubs.channelOp(model::kAuditConsole, hub->second, op, after.at(0), after.mid(1).join(QLatin1Char(' ')), QString(), -1, &touched);
        } else {
            code = hubs.channelOp(model::kAuditConsole, hub->second, op, after.at(0), QString(), QString(), -1, &touched);
        }
        done(QStringLiteral("Channel %1 %2").arg(touched, op == QLatin1String("add") ? QStringLiteral("added")
                                                    : op == QLatin1String("rename") ? QStringLiteral("renamed") : QStringLiteral("removed")),
             code);
        return;
    }
    // Roles and moderation: the operator's final say over any member of a hub hosted here.
    if (sub == QLatin1String("roles") && args.size() >= 2) {
        const auto hub = named(rest);
        if (hub && !hub->first.isEmpty()) return log("[WARN] That hub is not hosted here.");
        if (hub)
            for (const QString& line : hubs.roleLines(hub->second)) log("[INFO] " + line.toStdString());
        return;
    }
    const bool memberAct = sub == QLatin1String("role") || sub == QLatin1String("kick") || sub == QLatin1String("ban")
                           || sub == QLatin1String("unban");
    if (memberAct && args.size() >= 4) {
        // The hub, then the server and the person as the last words (and the role after them).
        QStringList words = args.mid(1);
        const bool removePosts = sub == QLatin1String("ban") && words.removeAll(QStringLiteral("--remove-posts")) > 0;
        const int fixed = sub == QLatin1String("role") ? 3 : 2;
        if (words.size() < fixed + 1)
            return log("[WARN] Usage: /plexus hub role <hub> <alias|fingerprint|here> <userId|name> admin|moderator|member | "
                       "kick|unban <hub> <alias|fingerprint|here> <userId|name> | ban <hub> <alias|fingerprint|here> <userId|name> [--remove-posts]");
        const QString role = sub == QLatin1String("role") ? words.takeLast().toLower() : QString();
        const QString person = words.takeLast();
        const QString server = words.takeLast();
        const auto hub = named(words.join(QLatin1Char(' ')));
        if (!hub) return;
        if (!hub->first.isEmpty()) return log("[WARN] That hub is not hosted here.");
        const auto member = hubs.memberFor(hub->second, server, person);
        if (!member) return log("[WARN] No member is named " + person.toStdString() + " on " + server.toStdString() + "; give their id.");
        const QString what = sub == QLatin1String("role") ? QStringLiteral("Role %1 given").arg(role)
                           : sub == QLatin1String("kick") ? QStringLiteral("Removed from the hub")
                           : sub == QLatin1String("ban") ? (removePosts ? QStringLiteral("Banned, their posts removed") : QStringLiteral("Banned"))
                                                         : QStringLiteral("Unbanned");
        done(what, hubs.adminRole(model::kAuditConsole, hub->second, member->first, member->second, sub, role, removePosts));
        return;
    }

    if (sub == QLatin1String("status")) {
        QString id;
        if (args.size() >= 2) {
            const auto hub = named(rest);
            if (!hub) return;
            id = hub->second;
        }
        for (const QString& line : hubs.statusLines(id)) log("[INFO] " + line.toStdString());
        return;
    }

    log("[WARN] Usage: /plexus hub list | new <name> | invite <hub> <alias> | accept <hub> | decline <hub> | leave <hub> | "
        "remove-server <hub> <alias|fingerprint> | close <hub> | channel add|rename|remove <hub> ... | roles <hub> | "
        "role <hub> <alias|fingerprint|here> <userId|name> admin|moderator|member | kick|ban|unban <hub> <alias|fingerprint|here> <userId|name> "
        "[--remove-posts] | status [hub]. A <hub> is its id or its name; a name with spaces in \"quotes\" where more words follow.");
}

void ConsoleController::hubList() {
    // Hubs hosted here, taken part in and invited to: name, id, host, state, as Settings › Plexus › Hubs lists them.
    const QJsonObject page = ctx_.plexusHubs->adminPage();
    const QJsonArray hosted = page.value(QStringLiteral("hosted")).toArray();
    const QJsonArray taking = page.value(QStringLiteral("taking")).toArray();
    const QJsonArray invites = page.value(QStringLiteral("invites")).toArray();
    const auto quoted = [](const QJsonObject& o) { return "\"" + o.value(QStringLiteral("name")).toString().toStdString() + "\""; };
    const auto text = [](const QJsonObject& o, const char* key) { return o.value(QLatin1String(key)).toString().toStdString(); };

    // A move under way is part of a hub's state.
    QSet<QString> moving;
    const QJsonObject moves = page.value(QStringLiteral("moves")).toObject();
    for (const QJsonValue& m : moves.value(QStringLiteral("outgoing")).toArray()) moving.insert(m.toObject().value(QStringLiteral("hub")).toString());

    log("[INFO] Hosted here: " + std::to_string(hosted.size()) + " of " + std::to_string(page.value(QStringLiteral("maxHosted")).toInt()));
    for (const QJsonValue& v : hosted) {
        const QJsonObject o = v.toObject();
        const std::string state = moving.contains(o.value(QStringLiteral("hub")).toString()) ? "moving" : "hosted";
        log("[INFO]   " + quoted(o) + "  " + text(o, "hub") + "  host: this server  " + state + ", "
            + std::to_string(o.value(QStringLiteral("servers")).toArray().size()) + " server(s), "
            + std::to_string(o.value(QStringLiteral("members")).toInt()) + " member(s)");
    }
    log("[INFO] Taking part: " + std::to_string(taking.size()));
    for (const QJsonValue& v : taking) {
        const QJsonObject o = v.toObject();
        log("[INFO]   " + quoted(o) + "  " + text(o, "hub") + "  host: " + text(o, "hostAlias") + "  member, "
            + (o.value(QStringLiteral("up")).toBool() ? "up" : "host not reachable") + ", "
            + std::to_string(o.value(QStringLiteral("localMembers")).toInt()) + " of this server's members, "
            + (o.value(QStringLiteral("mayJoin")).toBool() ? "members may join" : "members may not join"));
    }
    log("[INFO] Invites: " + std::to_string(invites.size()));
    for (const QJsonValue& v : invites) {
        const QJsonObject o = v.toObject();
        log("[INFO]   " + quoted(o) + "  " + text(o, "hub") + "  host: " + text(o, "hostAlias") + "  invited, "
            + std::to_string(o.value(QStringLiteral("servers")).toInt()) + " server(s); /plexus hub accept|decline <hub>");
    }
}

void ConsoleController::showFingerprint() {
    log("[INFO] Server identity fingerprint: "
        + network::identityFingerprint(ctx_.services.identity.publicKeyBytes()).toStdString());
}

namespace {
    /** @brief Every rate limiter, by the name the console shows it under. */
    std::vector<std::pair<const char*, services::RateLimiter*>> everyLimiter(model::ServerServices& s) {
        return {
            { "login",     &s.loginLimiter },
            { "login-ip",  &s.loginIpLimiter },
            { "invite-ip", &s.inviteLimiter },
            { "prekey",    &s.prekeyLimiter },
            { "recovery",  &s.recoveryLimiter },
            { "upload",    &s.uploadLimiter },
            { "gif",       &s.gifLimiter },
            { "chat",      &s.chatLimiter },
            { "typing",    &s.typingLimiter },
            { "query",     &s.queryLimiter },
            { "search",    &s.searchLimiter },
            { "transfer",  &s.transferLimiter },
            { "password",  &s.passwordOpLimiter },
            { "login-attempt", &s.loginAttemptLimiter },
            { "login-net", &s.loginNetLimiter },
            { "login-attempt-net", &s.loginAttemptNetLimiter },
            { "accept",    &s.acceptLimiter },
            { "login-name", &s.loginNameLimiter },
            { "profile",   &s.profileLimiter },
            { "link-join", &s.linkJoinLimiter },
        };
    }
}

void ConsoleController::listLockouts() {
    int total = 0;
    for (const auto& [name, limiter] : everyLimiter(ctx_.services)) {
        for (const auto& [key, secs] : limiter->lockouts()) {
            ++total;
            // Screen only: a key is an address or a name, and SECURITY.md
            // promises no address is ever recorded.
            logSensitive(std::string("  - ") + name + ": " + key.toStdString()
                         + " (" + std::to_string(secs) + "s left)");
        }
    }
    log("[INFO] " + std::to_string(total) + " active lockout(s)");
}

void ConsoleController::unlockKey(const QStringList& args) {
    if (args.isEmpty()) { log("[ERR] Usage: /unlock <username|address>"); return; }
    const QString key = args.first();

    // Every form the key takes: the name as typed, and in lowercase as the
    // login limiter keys names; an address, and the login salt's key for it;
    // and for an account, its id and the keys made from it, which is what
    // most limiters count by.
    QStringList keys{ key, key.toLower(), QStringLiteral("salt:") + key };
    const model::User user = ctx_.userDatabase.getUser(qint64(0), key.toStdString());
    if (user.userId() != 0) {
        const QString id = QString::number(user.userId());
        keys << id;
        for (const char* prefix : { "dm:", "docs:", "lists:", "events:", "presence:", "session:", "target:" })
            keys << QLatin1String(prefix) + id;
    }

    // Every limiter: the operator knows who is locked out, not which limiter
    // did it, and clearing a key a limiter never held is a no-op.
    for (const auto& [name, limiter] : everyLimiter(ctx_.services))
        for (const QString& k : std::as_const(keys)) limiter->recordSuccess(k);

    // The login lockout is keyed "<address>|<name>": cleared by either part.
    const QString prefix = key + QLatin1Char('|');
    const QString suffix = QLatin1Char('|') + key.toLower();
    ctx_.services.loginLimiter.recordSuccessWhere([&](const QString& k) { return k.startsWith(prefix) || k.endsWith(suffix); });

    logSensitive("[INFO] Cleared " + key.toStdString() + " from every rate limiter");
}

void ConsoleController::listChannels() {
    const QJsonArray categories = ctx_.messageController.returnChannelStructure();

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
    recordAudit(ctx_, model::kAuditConsole, model::audit::InviteCreate, model::AuditTarget::Invite, 0, { {"hours", hours} });

    // On the screen for the operator to hand out, never in the log file:
    // a code is a way in for whoever reads it first.
    logSensitive("[INVITE] Generated one-time code: " + code.toStdString()
        + " (valid " + std::to_string(hours) + "h)");
    broadcastInvites(ctx_);
}

void ConsoleController::listInvites() {
    const QDateTime now = QDateTime::currentDateTimeUtc();

    // Invites record the account by id; a name only appears in files from
    // before that, and nothing at all once the account is deleted.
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
    if (args.isEmpty()) { log("[ERR] Usage: /revoke <code>"); return; }
    const QString code = args.first().toUpper();
    if (!inviteCodeService.revoke(code)) {
        logSensitive("[ERR] No unused code " + code.toStdString());
        return;
    }

    recordAudit(ctx_, model::kAuditConsole, model::audit::InviteRevoke, model::AuditTarget::Invite, 0);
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