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

// Ahead of <ncurses.h>: it defines wtimeout as a macro, which breaks the
// mongocxx headers ServerContext pulls in through MessageController.
#include "src/app/ServerContext.h"

#include <QCoreApplication>
#include <QStringList>
#include <unordered_map>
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

#include "src/shared/SecureProtocol.h"
#include "src/utils/SecretBuffer.h"

#include <memory>

using synapsys::model::ServerContext;
using synapsys::model::ServerState;
using synapsys::services::InviteCodeService;

namespace synapsys::controller {

    class ConsoleController;
    struct ClientRequest;

    inline constexpr quint32 kTestConsoleLine = 0x001C00F5;          ///< Test hook: runs one console line.
    inline constexpr quint32 kTestConsoleLineResponse = 0x101C00F5;  ///< Its answer.

    /**
     * @brief The live console, for the Qt message handler to reach.
     *
     * Null before the console is constructed and after it is destroyed, so
     * every use has to check it.
     */
    extern ConsoleController* g_console;

    /** @brief Draws the console, reads commands, and receives every log line. */
    class ConsoleController {
    public:
        /** @brief A console command, taking its already-split arguments. */
        using CommandFunc = std::function<void(const QStringList&)>;

        /**
         * @param ctx         Shared server state and services.
         * @param serverSock  Listening socket, closed on shutdown.
         * @param clientPool  Waited on during shutdown.
         * @param headless    True to run without a terminal: no ncurses, no
         *                    input thread, log lines to stderr. See headless_.
         */
        explicit ConsoleController(ServerContext& ctx, SocketType serverSock, QThreadPool& clientPool, bool headless = false);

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
         * For the one-time owner password, invite codes, account ids and the
         * addresses in lockouts: they belong on the screen in front of
         * whoever runs the server, and nowhere that persists. Without a
         * screen, they go to console-secrets.txt, readable by this user only.
         *
         * @param message The line, without a trailing newline.
         */
        void logSensitive(const std::string& message);

        /** @brief Rebuilds and redraws every pane, after a terminal resize. */
        void redraw();

        /** @brief Runs one typed line as a command; false when it names none. */
        bool runLine(QString line);

        /** @brief kTestConsoleLine; the caller checked the test hooks are on. */
        static void handleTestLine(ClientRequest& r);

    private:
        /**
         * @brief One console command: how it is typed, shown and run.
         *
         * One table feeds dispatch, the command pane, /help and tab
         * completion, so a command cannot exist in one and not the others.
         */
        struct Command {
            QString     name;        ///< What is typed, without the slash.
            std::string usage;       ///< As shown, arguments included.
            std::string description; ///< One line, for the pane and /help.
            CommandFunc run;         ///< The handler.
        };

        /** @brief The databases, services and limiters the commands act on. */
        ServerContext& ctx_;

        /** @brief Connected clients and sockets, used by the commands. */
        ServerState& context;

        /** @brief Listening socket, closed on shutdown. */
        SocketType   serverSocket;

        /** @brief Every command, in the order the pane and /help list them. */
        std::vector<Command> commands_;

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

        /** @brief Lines entered this session, oldest first, for Up and Down. */
        std::vector<std::string> history_;

        /** @brief Where Up and Down are in history_; history_.size() is the line being typed. */
        size_t historyPos_ = 0;

        /** @brief The unfinished line, kept while Up and Down show older ones. */
        std::string historyDraft_;

        /** @brief When the console came up, which is when the server started listening. */
        const std::chrono::steady_clock::time_point startedAt_ = std::chrono::steady_clock::now();

        /**
         * @brief Reads keys until running_ goes false.
         *
         * Owned here rather than by Server so the object holding the windows
         * is the one that outlives the thread reading from them.
         */
        std::thread       inputThread_;

        /** @brief Cleared to stop the input thread. */
        std::atomic<bool> running_{true};

        /** @brief Counts down a /shutdown without holding the input thread; see scheduleShutdown(). */
        std::thread              shutdownTimer_;
        std::mutex               shutdownMutex_;
        std::condition_variable  shutdownCv_;
        bool                     shutdownCounting_ = false;   ///< A countdown is running. Under shutdownMutex_.
        bool                     shutdownCancelled_ = false;  ///< It was told to stop. Under shutdownMutex_.
        QString                  shutdownReason_;             ///< What members are told once it is over. Under shutdownMutex_.

        /** @brief The countdown ran out: the input thread shuts the server down, as it does for /shutdown 0. */
        std::atomic<bool>        shutdownDue_{false};

        /** @brief The input thread, once it runs: the one thread that may draw at once. */
        std::atomic<std::thread::id> inputThreadId_{};

        /**
         * @brief Whether lines were logged that the log pane does not show yet.
         *
         * log() only appends: whichever thread logs, the reactor included,
         * never waits on the terminal. The input thread draws what is new, at
         * most ten times a second, however many lines came.
         */
        std::atomic<bool> logDirty_{false};

        /** @brief When the input thread last drew the log pane. Its own. */
        std::chrono::steady_clock::time_point lastLogDraw_{};

        /** @brief True once the windows are gone, or if there never were any. */
        bool              torndown_{false};

        /**
         * @brief Where keys go: the command line, the lock screen, or the
         *        steps of /passphrase, /second-apoptosis or /erase-server.
         *
         * Changed by the input thread only; read by every thread that draws.
         */
        enum class Mode { Normal, Locked, ChangingPassphrase, SettingCode, ErasingServer };
        std::atomic<Mode> mode_{Mode::Normal};

        /** @brief The whole screen while locked; the three panes are gone meanwhile. */
        WINDOW* lockWin_ = nullptr;

        /** @brief A passphrase as it is typed, at the lock or a /passphrase step. Input thread only. */
        std::unique_ptr<utils::SecretBuffer> typed_;

        /**
         * @brief The steps of /passphrase: the current one, then the new one until it is typed again.
         *
         * /second-apoptosis keeps the passphrase and the new code in them the same way.
         */
        std::unique_ptr<utils::SecretBuffer> currentPassphrase_;
        std::unique_ptr<utils::SecretBuffer> nextPassphrase_;

        /** @brief Characters typed so far, for the dots another thread may draw. */
        std::atomic<std::size_t> typedDots_{0};

        /**
         * @brief Which step is asked.
         *
         * /passphrase and /second-apoptosis: 0 the passphrase, 1 the new one, 2 the new one again.
         * /erase-server: 0 the passphrase, 1 the code, 2 the message, 3 the dialog.
         */
        std::atomic<int> passphraseStep_{0};

        /** @brief /erase-server's message to members and the server name typed in its dialog. Under cursesMutex_. */
        std::string eraseMessage_;
        std::string eraseName_;

        /** @brief What has the focus in /erase-server's dialog: 0 the name, 1 OK, 2 Cancel. Under cursesMutex_. */
        int eraseFocus_ = 0;

        /** @brief A line under the lock screen's prompt, such as a wrong passphrase. Under cursesMutex_. */
        std::string lockNote_;

        /** @brief The last key, for locking after a while without one. Input thread only. */
        std::chrono::steady_clock::time_point lastInput_ = std::chrono::steady_clock::now();

        /** @brief Wrong passphrases at the lock since it last opened; each waits a little longer. */
        int lockFailures_ = 0;

        /** @brief Minutes without a key before the console locks: CONSOLE_LOCK_MINUTES, 15 by default. */
        int lockAfterMinutes_ = 15;

        /** @brief Starts ncurses, creates the panes and draws them. */
        void initCurses();

        /** @brief Destroys the panes and ends ncurses. */
        void teardownCurses();

        /** @brief Creates the three panes at the current terminal size. */
        void createWindows();

        /** @brief Frees the three panes. */
        void destroyWindows();

        /** @brief Tells the log pane its lines changed: drawn now by the input thread (or when none runs), else soon by it. */
        void showLogChange();

        /** @brief Draws the log pane if lines are waiting and a tenth of a second has passed. Input thread only. */
        void drawLogIfDirty();

        /** @brief Redraws the log pane. Call with cursesMutex_ held. */
        void redrawLogPane();

        /** @brief Redraws the command list. Call with cursesMutex_ held. */
        void redrawCmdListPane();

        /** @brief Redraws the input line. Call with cursesMutex_ held. */
        void redrawInputPane();

        /**
         * @brief Mints an invite code and prints it. Backs /invite.
         * @param args Optionally, how many hours the code stays valid.
         */
        void generateInvite(const QStringList& args);

        /** @brief Prints unused and recently used invite codes. Backs /invites. */
        void listInvites();

        /**
         * @brief Withdraws an unused invite code. Backs /revoke.
         * @param args Command arguments; the first is the code.
         */
        void revokeInvite(const QStringList& args);

        /**
         * @brief Completes a partly typed command name. Backs the Tab key.
         *
         * A single match is filled in; several are extended to their common
         * prefix, or listed in the log when that adds nothing.
         */
        void completeCommand();

        /**
         * @brief Loads any account, active or banned, by username or account id.
         * @param name The username or account id.
         * @return The user, or a default-constructed one (userId 0) if there is none.
         */
        model::User resolveUser(const QString& name);

        /** @brief Sends one frame to every logged-in connection. */
        void sendToAll(quint32 magic, const QJsonObject& payload);

        /** @brief Background loop: polls for a key (non-blocking) and dispatches it. */
        void inputLoop();

        /** @brief Handles one key that has already been read. */
        void processKey(int ch);

        /**
         * @brief Warns every client, closes the sockets and stops.
         * @param reason Appended to the notice clients see, if not empty.
         */
        void poweroff(const QString& reason = {});

        /**
         * @brief Counts down, then calls poweroff(). Backs /shutdown.
         *
         * Blocks the input thread for the countdown, so the console takes no
         * commands while it runs.
         *
         * @param args Optionally a delay in seconds, then a reason.
         */
        void scheduleShutdown(const QStringList& args);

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

        /** @brief Empties the log pane. The log file is untouched. Backs /clear. */
        void clearLog();

        /**
         * @brief Lists every registered account. Backs /users.
         * @param args Optionally, a substring the username must contain.
         */
        void listUsers(const QStringList& args);

        /**
         * @brief Prints one account in detail. Backs /whois.
         * @param args Command arguments; the first is the username or account id.
         */
        void whois(const QStringList& args);

        /**
         * @brief Deactivates an account and ends all its sessions. Backs /ban.
         * @param args Command arguments; the first is the username or account id.
         */
        void banUser(const QStringList& args);

        /**
         * @brief Reactivates a banned account. Backs /unban.
         * @param args Command arguments; the first is the username or account id.
         */
        void unbanUser(const QStringList& args);

        /** @brief Lists every role with its permissions. Backs /roles. */
        void listRoles();

        /**
         * @brief Gives a user a role. Backs /promote.
         *
         * Not bound by the hierarchy: the console is the way back in when
         * no account is left that could do this from a client.
         *
         * @param args The username or account id, then the role name.
         */
        void promoteUser(const QStringList& args);

        /**
         * @brief Takes a role away from a user. Backs /demote.
         * @param args The username or account id, then the role name.
         */
        void demoteUser(const QStringList& args);

        /**
         * @brief Gives or takes one role, by name, and tells everyone.
         * @param who The username or account id.
         * @param roleName The role, as /roles lists it.
         * @param give true to give, false to take.
         */
        void changeRole(const QString& who, const QString& roleName, bool give);

        /**
         * @brief Makes a user the owner, taking it from the current one. Backs /owner.
         * @param args Command arguments; the first is the username or account id.
         */
        void setOwner(const QStringList& args);

        /**
         * @brief Requires a new password at next login, and ends current sessions. Backs /forcepw.
         * @param args Command arguments; the first is the username or account id.
         */
        void forcePasswordChange(const QStringList& args);

        /**
         * @brief Sends a system message to one user's sessions. Backs /msg.
         * @param args The username, then the message.
         */
        void messageUser(const QStringList& args);

        /** @brief Prints uptime, connections, workers and settings. Backs /status. */
        void showStatus();

        /** @brief Prints the server identity fingerprint. Backs /fingerprint. */
        void showFingerprint();

        /** @brief /plexus: add, remove, pause, resume, approve, status, block-server, unblock-server. */
        void plexus(const QStringList& args);

        /** @brief /plexus hub ...: Plexus Hubs hosted here and taken part in. */
        void plexusHub(const QStringList& args);

        /** @brief /plexus hub list: hubs hosted here, taken part in and invited to, with name, id, host and state. */
        void hubList();

        /** @brief Prints every key currently locked out, per limiter. Backs /lockouts. */
        void listLockouts();

        /**
         * @brief Clears a key from every rate limiter. Backs /unlock.
         * @param args Command arguments; the first is the key (username or address).
         */
        void unlockKey(const QStringList& args);

        /** @brief Prints the category and channel tree. Backs /channels. */
        void listChannels();

        /** @brief Hides everything behind the lock screen until the passphrase is typed. Backs /lock. */
        void lock();

        /** @brief Draws the lock screen into lockWin_. Requires cursesMutex_. */
        void drawLockScreen();

        /** @brief A key while locked or at a secret step: it goes into typed_, never the command line. */
        void processSecretKey(int ch);

        /** @brief Checks what was typed at the lock against the key file, and against Second Apoptosis while it is armed. */
        void submitUnlock();

        /** @brief Takes what was typed at the current /passphrase step. */
        void submitPassphraseStep();

        /** @brief Leaves the steps of /passphrase, /second-apoptosis or /erase-server, zeroing everything typed. */
        void endSteps();

        /** @brief The question of the step being asked, or null in Normal and Locked. */
        const char* stepQuestion() const;

        /** @brief Starts the steps of /second-apoptosis. */
        void setSecondApoptosis(const QStringList& args);

        /** @brief Takes what was typed at the current /second-apoptosis step. */
        void submitCodeStep();

        /** @brief Starts the steps of /erase-server. */
        void eraseServer(const QStringList& args);

        /** @brief Takes what was typed at /erase-server's passphrase or code step. */
        void submitEraseSecretStep();

        /** @brief A key at /erase-server's message step or in its dialog: plain text, shown as typed. */
        void processEraseKey(int ch);

        /** @brief Draws /erase-server's dialog over the panes. Requires cursesMutex_. */
        void drawEraseDialog();

        /**
         * @brief Second Apoptosis: destroys the key file, then shuts the server down.
         * @param message Sent to every client with the shutdown; empty for none.
         */
        void fireSecondApoptosis(const QString& message);

        /** @brief Starts the steps of /passphrase. */
        void changePassphrase(const QStringList& args);

        /** @brief Says whether Apoptosis Codes are armed and Second Apoptosis is set. Backs /codes. */
        void showCodes();
        /** @brief /integrity: what is read-only and why, a scrub now, or what the operator accepts as it stands. */
        void integrity(const QStringList& args);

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
    };

}