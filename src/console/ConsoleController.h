/** @file ConsoleController.h @brief The server's terminal console (log pane, command list, input) and the sink every log line passes through; headless without a terminal. */
#pragma once

// Ahead of <ncurses.h>: its timeout() macro breaks the mongocxx headers ServerContext pulls in.
#include "src/app/ServerContext.h"

#include <QCoreApplication>
#include <QStringList>
#include <QTimer>
#include <functional>
#include <string>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <atomic>
#include <chrono>
#include <ncurses.h>
#include <QThreadPool>

#include "src/console/PlexusCommands.h"
#include "src/console/SecretFlow.h"
#include "src/shared/SecureProtocol.h"

using synapsys::model::ServerContext;
using synapsys::model::ServerState;
using synapsys::services::InviteCodeService;

namespace synapsys::controller {

    class ConsoleController;
    struct ClientRequest;

    inline constexpr Magic kTestConsoleLine = static_cast<Magic>(0x001C00F5);          ///< Test hook: runs one console line.
    inline constexpr Magic kTestConsoleLineResponse = static_cast<Magic>(0x101C00F5);  ///< Its answer.

    /** @brief The live console, for the Qt message handler; null before it is built and after it is gone, so check it. */
    extern ConsoleController* g_console;

    /** @brief Draws the console, reads commands, and receives every log line. */
    class ConsoleController {
    public:
        /** @brief A console command, taking its already-split arguments. */
        using CommandFunc = std::function<void(const QStringList&)>;

        /** @brief @p headless runs without a terminal: no ncurses, no input thread, log lines to stderr. */
        explicit ConsoleController(ServerContext& ctx, SocketType serverSock, QThreadPool& clientPool, bool headless = false);

        /** @brief Stops the input thread and tears down the windows. */
        ~ConsoleController();

        // Owns ncurses windows and a thread, so never copied or moved.
        ConsoleController(const ConsoleController&) = delete;
        ConsoleController& operator=(const ConsoleController&) = delete;

        /** @brief Records one log line (no trailing newline) to the pane and the log file; any thread. */
        void log(const std::string& message);

        /** @brief A line for the operator's screen only, never the log file (codes, ids, addresses); headless, console-secrets.txt (mode 600). */
        void logSensitive(const std::string& message);

        /** @brief Rebuilds and redraws every pane, after a terminal resize. */
        void redraw();

        /** @brief Runs one typed line as a command; false when it names none. */
        bool runLine(QString line);

        /** @brief kTestConsoleLine; the caller checked the test hooks are on. */
        static void handleTestLine(ClientRequest& r);

        /** @brief SIGTERM and SIGINT stop the server as /shutdown 0 does; set before ncurses, which takes them only if unset. */
        static void stopOnSignals();

    private:
        friend class SecretFlow;

        /** @brief One command: one table feeds dispatch, the pane, /help and Tab, so none exists in one and not the others. */
        struct Command {
            QString     name;        ///< What is typed, without the slash.
            std::string usage;       ///< As shown, arguments included; said when fewer than minArgs are typed.
            int         minArgs;     ///< Arguments it needs.
            std::string description; ///< One line, for the pane and /help.
            CommandFunc run;         ///< The handler.
        };

        ServerContext& ctx_;
        ServerState& context;              ///< Connected clients and sockets.
        SocketType   serverSocket;         ///< Listening socket, closed on shutdown.
        std::vector<Command> commands_;    ///< In the order the pane and /help list them.
        InviteCodeService& inviteCodeService;
        QThreadPool& clientPool;           ///< Drained during shutdown.

        /** @brief No terminal (service manager, container, CI, tests): no pane, no input thread, no commands; log() writes to stderr. */
        const bool headless_;
        SecretFlow secrets_{*this};
        PlexusCommands plexus_{*this, ctx_};

        WINDOW* logWin_     = nullptr;     ///< Scrolling log pane, top left.
        WINDOW* cmdListWin_ = nullptr;     ///< Command reference pane, top right.
        WINDOW* inputWin_   = nullptr;     ///< Command entry pane, along the bottom.

        std::vector<std::string> logLines_;   ///< The last thousand log lines, oldest first. Under logMutex_.
        std::mutex               logMutex_;

        /** @brief Guards every ncurses call, drawing and window lifetime alike: log() runs on any worker while the input thread reads keys. */
        std::mutex cursesMutex_;

        std::string inputBuf_;                ///< What has been typed so far, as raw UTF-8 bytes.
        std::vector<std::string> history_;    ///< Lines entered this session, oldest first, for Up and Down.
        size_t historyPos_ = 0;               ///< Where Up and Down are; history_.size() is the line being typed.
        std::string historyDraft_;            ///< The unfinished line, kept while Up and Down show older ones.

        /** @brief When the console came up, which is when the server started listening. */
        const std::chrono::steady_clock::time_point startedAt_ = std::chrono::steady_clock::now();

        /** @brief Reads keys until running_ goes false; owned here, so the windows outlive the thread reading them. */
        std::thread       inputThread_;
        std::atomic<bool> running_{true};     ///< Cleared to stop the input thread.

        /** @brief Counts down a /shutdown without holding the input thread; see scheduleShutdown(). */
        std::thread              shutdownTimer_;
        std::mutex               shutdownMutex_;
        std::condition_variable  shutdownCv_;
        bool                     shutdownCounting_ = false;   ///< A countdown is running. Under shutdownMutex_.
        bool                     shutdownCancelled_ = false;  ///< It was told to stop. Under shutdownMutex_.
        QString                  shutdownReason_;             ///< What members are told once it is over. Under shutdownMutex_.

        /** @brief The countdown ran out: the input thread shuts the server down, as it does for /shutdown 0. */
        std::atomic<bool>        shutdownDue_{false};

        /** @brief Writes one /export at a time; joined before the windows go. */
        std::thread       exportThread_;
        std::atomic<bool> exporting_{false};

        /** @brief The input thread, once it runs: the one thread that may draw at once. */
        std::atomic<std::thread::id> inputThreadId_{};

        /** @brief Lines logged that the pane does not show yet: log() never waits on the terminal; the input thread draws, ten times a second at most. */
        std::atomic<bool> logDirty_{false};
        std::chrono::steady_clock::time_point lastLogDraw_{};   ///< The input thread's own.

        /** @brief True once the windows are gone, or if there never were any. */
        bool              torndown_{false};

        std::chrono::steady_clock::time_point lastInput_ = std::chrono::steady_clock::now();   ///< For locking when idle. Input thread only.
        int lockAfterMinutes_ = 15;   ///< CONSOLE_LOCK_MINUTES, 15 by default.

        void initCurses();
        void teardownCurses();
        void createWindows();
        void destroyWindows();

        /** @brief Tells the log pane its lines changed: drawn now by the input thread (or when none runs), else soon by it. */
        void showLogChange();
        /** @brief Draws the log pane if lines are waiting and a tenth of a second has passed. Input thread only. */
        void drawLogIfDirty();

        // The three panes; each requires cursesMutex_.
        void redrawLogPane();
        void redrawCmdListPane();
        void redrawInputPane();

        /** @brief Polls for a key (non-blocking) and dispatches it, until running_ goes false. */
        void inputLoop();
        void processKey(int ch);
        /** @brief Tab: one match filled in; several extended to their common prefix, or listed when that adds nothing. */
        void completeCommand();

        /** @brief Any account, active or banned, by username or account id; userId 0, said on the screen, if there is none. */
        model::User resolveUser(const QString& name);
        /** @brief Sends one frame to every signed-in session. */
        void sendToAll(Magic magic, const QJsonObject& payload);

        /** @brief Warns every client, closes the sockets and stops; @p reason is appended to the notice. */
        void poweroff(const QString& reason = {});
        /** @brief /shutdown [secs|cancel] [reason]: counts down on its own thread, then poweroff(). */
        void scheduleShutdown(const QStringList& args);

        void generateInvite(const QStringList& args);
        void listInvites();
        void revokeInvite(const QStringList& args);
        void listClients();
        void kickUser(const QStringList& args);
        void broadcastMsg(const QStringList& args);
        void showHelp();
        /** @brief Empties the log pane; the log file is untouched. */
        void clearLog();
        void listUsers(const QStringList& args);
        void whois(const QStringList& args);
        void banUser(const QStringList& args);
        void unbanUser(const QStringList& args);
        /** @brief /restrict and /unrestrict: the account is kept as it is and cannot sign in, or may again. */
        void restrictUser(const QStringList& args, bool restricted);
        void exportUser(const QStringList& args);
        void listRoles();
        /** @brief /promote and /demote: gives or takes one role by name, not bound by the hierarchy. */
        void changeRole(const QStringList& args, bool give);
        void setOwner(const QStringList& args);
        /** @brief /forcepw: revokes the password (or, without a recovery phrase, requires a new one) and ends every session. */
        void forcePasswordChange(const QStringList& args);
        void messageUser(const QStringList& args);
        void showStatus();
        void showFingerprint();
        void listLockouts();
        /** @brief Clears a key (username or address) from every rate limiter. */
        void unlockKey(const QStringList& args);
        void listChannels();
        /** @brief Says whether Apoptosis Codes are armed and Second Apoptosis is set. */
        void showCodes();
        /** @brief /integrity: what is read-only and why, a scrub now, or what the operator accepts as it stands. */
        void integrity(const QStringList& args);

        // UTF-8 helpers, so a backspace or a truncated pane never cuts a character in half.
        static void utf8PopBack(std::string& s);
        static std::string utf8TruncateFront(const std::string& s, size_t maxBytes);
        static std::string utf8TruncateBack(const std::string& s, size_t maxBytes);
    };

}
