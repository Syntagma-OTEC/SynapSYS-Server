/**
 * @file ConsoleController.h
 * @brief TUI console with log pane, command list, and command input.
 * @author SashexSRB
 */

#pragma once

#include <QCoreApplication>
#include <QStringList>
#include <unordered_map>
#include <functional>
#include <string>
#include <vector>
#include <mutex>
#include <thread>
#include <atomic>
#include <ncurses.h>
#include <QThreadPool>

#include "../model/ServerState.h"
#include "../services/InviteCodeService.h"
#include "../network/SecureProtocol.h"

using synapsys::model::ServerState;
using synapsys::model::SocketType;
using synapsys::services::InviteCodeService;

namespace synapsys::controller {

    class ConsoleController; // if not already visible before this point

    extern ConsoleController* g_console;

    class ConsoleController {
    public:
        using CommandFunc = std::function<void(const QStringList&)>;

        /**
         * @param ctx         Shared server state.
         * @param serverSock  Listening socket, closed on shutdown.
         * @param invites     Used by the /invite command.
         * @param clientPool  Waited on during shutdown.
         * @param headless    True to run without a terminal: no ncurses, no
         *                    input thread, log lines to stderr. See headless_.
         */
        explicit ConsoleController(ServerState& ctx, SocketType serverSock, InviteCodeService& invites, QThreadPool& clientPool, bool headless = false);
        ~ConsoleController();

        // Non-copyable, non-movable: owns ncurses windows and a background thread.
        ConsoleController(const ConsoleController&) = delete;
        ConsoleController& operator=(const ConsoleController&) = delete;

        /**
         * @brief Appends a log message to the log pane.
         *        Thread-safe, can be called from any thread.
         */
        void log(const std::string& message);

        /** @brief Redraws all panes. Call after terminal resize. */
        void redraw();

    private:
        ServerState& context;
        SocketType   serverSocket;
        std::unordered_map<QString, CommandFunc> commands;
        InviteCodeService& inviteCodeService;
        QThreadPool& clientPool;

        /**
         * @brief Running without a terminal to draw on.
         *
         * ncurses exits the process when initscr() cannot find a terminal, so
         * before this existed the server could not start under a service
         * manager with redirected output, in a container, in CI, or under a
         * test that spawns it - which is most of the places the LOG_FILE
         * setting was added for.
         *
         * In this mode there is no pane, no input thread and therefore no
         * console commands; log() writes to stderr and everything else about
         * the server is unchanged.
         */
        const bool headless_;

        // ncurses windows
        WINDOW* logWin_     = nullptr;
        WINDOW* cmdListWin_ = nullptr;
        WINDOW* inputWin_   = nullptr;

        // Log buffer
        std::vector<std::string> logLines_;
        std::mutex               logMutex_;

        // Guards every ncurses call (drawing AND window creation/teardown).
        // ncurses is not thread-safe, this mutex is what makes it safe to call
        // log() from arbitrary worker threads while the input thread reads keys.
        std::mutex cursesMutex_;

        // Input buffer (raw UTF-8 bytes)
        std::string inputBuf_;

        // Background input thread owned by this controller. Starting and
        // stopping it here (rather than in Server.cpp) means the object that
        // owns the ncurses windows is also the object responsible for the
        // thread's lifetime, so we can never end up with a detached thread
        // reading from a destroyed WINDOW*.
        std::thread       inputThread_;
        std::atomic<bool> running_{true};
        bool              torndown_{false};

        void initCurses();
        void teardownCurses();
        void createWindows();
        void destroyWindows();
        void redrawLogPane();
        void redrawCmdListPane();
        void redrawInputPane();
        void generateInvite();

        /** @brief Background loop: polls for a key (non-blocking) and dispatches it. */
        void inputLoop();

        /** @brief Handles a single already-read key code. */
        void processKey(int ch);

        // Commands
        void poweroff();
        void listClients();
        void kickUser(const QStringList& args);
        void broadcastMsg(const QStringList& args);
        void showHelp();

        // UTF-8 helpers so Cyrillic/German multi-byte input never gets split
        // mid-codepoint by backspace or pane truncation.
        static void utf8PopBack(std::string& s);
        static std::string utf8TruncateFront(const std::string& s, size_t maxBytes);
        static std::string utf8TruncateBack(const std::string& s, size_t maxBytes);

        static const std::vector<std::pair<std::string, std::string>> COMMAND_LIST;
    };

}