/**
 * @file ConsoleController.h
 * @brief The server's terminal console: log pane, command list and input.
 * @author SashexSRB
 *
 * Also the single sink every log line passes through, whether it came from
 * qWarning, std::cout or a direct call. Runs headless when there is no
 * terminal, in which case there is no console and only the sink remains.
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

    class ConsoleController;

    /**
     * @brief The live console, for the Qt message handler to reach.
     *
     * Null before the console is constructed and after it is destroyed, so
     * every use has to check it.
     */
    extern ConsoleController* g_console;

    /**
     * @class ConsoleController
     * @brief Draws the console, reads commands, and receives every log line.
     */
    class ConsoleController {
    public:
        /** @brief A console command, taking its already-split arguments. */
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

        /** @brief Stops the input thread and tears down the windows. */
        ~ConsoleController();

        // Non-copyable, non-movable: owns ncurses windows and a background thread.
        ConsoleController(const ConsoleController&) = delete;
        ConsoleController& operator=(const ConsoleController&) = delete;

        /**
         * @brief Records one log line, to the pane and the log file.
         *
         * Safe to call from any thread.
         *
         * @param message The line, without a trailing newline.
         */
        void log(const std::string& message);

        /**
         * @brief Shows a line to the operator without writing it to the log file.
         *
         * For the one-time owner password: it belongs on the screen in front
         * of whoever started the server, and nowhere that persists.
         *
         * @param message The line, without a trailing newline.
         */
        void logSensitive(const std::string& message);

        /** @brief Rebuilds and redraws every pane, after a terminal resize. */
        void redraw();

    private:
        /** @brief Connected clients and sockets, used by the commands. */
        ServerState& context;

        /** @brief Listening socket, closed on shutdown. */
        SocketType   serverSocket;

        /** @brief Command name to handler, without the leading slash. */
        std::unordered_map<QString, CommandFunc> commands;

        /** @brief Backs the /invite command. */
        InviteCodeService& inviteCodeService;

        /** @brief Worker pool, drained during shutdown. */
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

        /** @brief Scrolling log pane, top left. */
        WINDOW* logWin_     = nullptr;

        /** @brief Command reference pane, top right. */
        WINDOW* cmdListWin_ = nullptr;

        /** @brief Command entry pane, along the bottom. */
        WINDOW* inputWin_   = nullptr;

        /** @brief The last thousand log lines, oldest first. */
        std::vector<std::string> logLines_;

        /** @brief Guards logLines_. */
        std::mutex               logMutex_;

        /**
         * @brief Guards every ncurses call, drawing and window lifetime alike.
         *
         * ncurses is not thread safe, and log() is called from arbitrary
         * workers while the input thread reads keys.
         */
        std::mutex cursesMutex_;

        /** @brief What has been typed so far, as raw UTF-8 bytes. */
        std::string inputBuf_;

        /**
         * @brief Reads keys until running_ goes false.
         *
         * Owned here rather than by Server so the object holding the windows
         * is the one that outlives the thread reading from them.
         */
        std::thread       inputThread_;

        /** @brief Cleared to stop the input thread. */
        std::atomic<bool> running_{true};

        /** @brief True once the windows are gone, or if there never were any. */
        bool              torndown_{false};

        /** @brief Starts ncurses, creates the panes and draws them. */
        void initCurses();

        /** @brief Destroys the panes and ends ncurses. */
        void teardownCurses();

        /** @brief Creates the three panes at the current terminal size. */
        void createWindows();

        /** @brief Frees the three panes. */
        void destroyWindows();

        /** @brief Redraws the log pane. Call with cursesMutex_ held. */
        void redrawLogPane();

        /** @brief Redraws the command list. Call with cursesMutex_ held. */
        void redrawCmdListPane();

        /** @brief Redraws the input line. Call with cursesMutex_ held. */
        void redrawInputPane();

        /** @brief Mints an invite code and prints it. Backs /invite. */
        void generateInvite();

        /** @brief Background loop: polls for a key (non-blocking) and dispatches it. */
        void inputLoop();

        /**
         * @brief Handles one key that has already been read.
         * @param ch The ncurses key code.
         */
        void processKey(int ch);

        /** @brief Warns every client, closes the sockets and stops. Backs /shutdown. */
        void poweroff();

        /** @brief Prints who is connected. Backs /clients. */
        void listClients();

        /**
         * @brief Disconnects a user by name. Backs /kick.
         * @param args Command arguments; the first is the username.
         */
        void kickUser(const QStringList& args);

        /**
         * @brief Sends a message to everyone. Backs /broadcast.
         * @param args Command arguments, joined into the message.
         */
        void broadcastMsg(const QStringList& args);

        /** @brief Prints the command list. Backs /help. */
        void showHelp();

        // The UTF-8 helpers below exist so that Cyrillic and German input is
        // never cut mid-codepoint by a backspace or by pane truncation.

        /**
         * @brief Removes the last whole character from a UTF-8 string.
         * @param s The string to shorten, in place.
         */
        static void utf8PopBack(std::string& s);

        /**
         * @brief Truncates to a byte budget, keeping the front.
         * @param s The string to truncate.
         * @param maxBytes Largest result size in bytes.
         * @return The kept prefix, cut on a character boundary.
         */
        static std::string utf8TruncateFront(const std::string& s, size_t maxBytes);

        /**
         * @brief Truncates to a byte budget, keeping the end.
         * @param s The string to truncate.
         * @param maxBytes Largest result size in bytes.
         * @return The kept suffix, cut on a character boundary.
         */
        static std::string utf8TruncateBack(const std::string& s, size_t maxBytes);

        /** @brief Command names and descriptions, as shown in the pane. */
        static const std::vector<std::pair<std::string, std::string>> COMMAND_LIST;
    };

}