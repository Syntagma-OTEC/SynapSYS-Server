/**
 * @file Reactor.h
 * @brief Reads and writes every client socket from one thread and runs handlers on a pool.
 * @author SashexSRB
 *
 * The server used to give each connection a thread that blocked in recv() for
 * the connection's whole life, so the pool size was a hard ceiling on how many
 * clients could exist at once.
 *
 * Here one thread waits on epoll for all of them and does nothing but read,
 * and write what is already queued, never waiting on either. The bytes read
 * go to a worker, and the worker is where handlers run - which
 * matters, because handlers block on purpose: Argon2 is slow by design and
 * every database call waits. An event loop that called them inline would stall
 * every client behind one login, which is worse than the threads it replaced.
 *
 * Sends do not block. Every frame goes to the connection's
 * OutboundQueue, which writes what the socket takes at once and keeps the
 * rest; when it keeps anything it asks this loop to watch the socket for
 * room, and the loop writes more on EPOLLOUT. One registration per socket
 * carries both interests, EPOLLONESHOT as before, and the loop re-arms
 * whichever is still wanted after each event. A peer that stops reading
 * therefore costs memory, up to its queue's cap, rather than the thread
 * that was sending to it, and the broadcast that reached it goes on to
 * everyone else. One whose own answers run far ahead of it is not read
 * again until they have left, so it cannot pile up requests whose answers
 * have nowhere to go, and no worker waits for it meanwhile.
 *
 * Connections that have not logged in are budgeted separately, because they
 * cost the server something while being owed nothing: a handshake deadline
 * much shorter than the login deadline, and a cap on how many there may be,
 * overall and per address. A new one past either cap evicts the oldest
 * rather than being refused, so a flood of idle sockets pushes itself out
 * instead of keeping real clients from getting in.
 *
 * Two rules keep the rest honest:
 *
 *  - One worker per connection at a time. Frames from one client are numbered
 *    and stateful, and two of them running at once would race over the same
 *    SecureLayer and the same buffer.
 *  - Only this thread touches epoll or the connection map. Workers ask, by
 *    posting a request and waking the loop; they never unregister or close
 *    anything themselves. That is what makes a socket closing underneath a
 *    running handler impossible rather than unlikely.
 */

#pragma once

#include "../controller/ClientController.h"
#include "../controller/PresenceController.h"
#include "../model/ServerContext.h"
#include "OutboundQueue.h"

#include <QByteArray>
#include <QThreadPool>

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace synapsys::network {

    class Reactor {
    public:
        /**
         * @param context            Shared server state, services and databases.
         * @param presence           Told when a client arrives or leaves.
         * @param workers            Pool the handlers of logged-in connections run on.
         * @param loginWorkers       Pool everything before a login runs on, the login with it.
         * @param activeConnections  Admission counter, decremented as connections end.
         */
        Reactor(model::ServerContext& context,
                controller::PresenceController* presence,
                QThreadPool& workers,
                QThreadPool& loginWorkers,
                std::atomic<int>& activeConnections);

        ~Reactor();

        Reactor(const Reactor&) = delete;
        Reactor& operator=(const Reactor&) = delete;

        /**
         * @brief Creates the epoll set and starts the loop thread.
         * @return false if epoll or the wakeup descriptor could not be created.
         */
        bool start();

        /** @brief Stops the loop, waits for it, and closes every live connection. */
        void stop();

        /**
         * @brief Hands an accepted socket over to be watched.
         *
         * Safe to call from the accept thread. The socket is not registered
         * immediately; the loop picks it up when it next wakes.
         *
         * @param socket The accepted socket.
         * @param peerAddress Its peer's address, as accept() saw it.
         */
        void adopt(model::SocketType socket, const std::string& peerAddress);

        /**
         * @brief Takes over a connection this server dialed to a linked server (17g-1), its hello done.
         *
         * Safe to call from any thread; the loop picks it up when it next
         * wakes. It counts as a connection like an accepted one, and is a link
         * from the start (ClientController::beginOutbound()).
         *
         * @param socket The connected socket.
         * @param layer Its session crypto, client role.
         * @param session The link connection it is.
         * @param leftover Bytes read past the hello, handled first.
         * @return false once the reactor has stopped; the socket is then the caller's.
         */
        bool adoptOutbound(model::SocketType socket, std::shared_ptr<SecureLayer> layer,
                           std::shared_ptr<services::plexus::Session> session, QByteArray leftover);

        /**
         * @brief How long a connection may go without logging in.
         *
         * A socket that has connected and then sends nothing, or handshakes
         * and never logs in, holds a slot that a real client cannot have.
         * Past this it is dropped. Logged-in connections are never timed
         * out here; the kernel's keepalive finds the dead ones.
         *
         * @param seconds The budget, from the moment the socket was adopted.
         */
        void setPreLoginTimeout(int seconds) { preLoginTimeoutSecs_ = seconds; }

        /**
         * @brief How long a connection may take to complete the handshake.
         *
         * The handshake is one small exchange that a real client finishes in
         * a round trip, so this is much shorter than the login deadline.
         *
         * @param seconds The budget, from the moment the socket was adopted.
         */
        void setHandshakeTimeout(int seconds) { handshakeTimeoutSecs_ = seconds; }

        /**
         * @brief How many connections may be waiting to log in at once.
         *
         * A new connection past either limit evicts the oldest one that has
         * not logged in, from its own address for the second, from anywhere
         * for the first.
         *
         * @param total Across every address.
         * @param perAddress From any one address.
         */
        void setPreLoginLimits(int total, int perAddress) {
            maxPreLogin_ = total;
            maxPreLoginPerAddress_ = perAddress;
        }

    private:
        /**
         * @brief One client, plus the bookkeeping that keeps a single worker on it.
         */
        struct Connection {
            model::SocketType socket = -1;
            std::unique_ptr<controller::ClientController> controller;

            /** @brief The controller's outbound queue, held here so the loop can flush it. */
            std::shared_ptr<OutboundQueue> outbound;

            /** @brief Peer address, for the per-address pre-login cap. */
            std::string address;

            /** @brief Watched for input. Loop thread only. */
            bool readArmed = true;

            /** @brief Watched for room to write. Loop thread only. */
            bool writeArmed = false;

            /** @brief Pushed out by a newer connection and on its way down. Loop thread only. */
            bool evicted = false;

            /**
             * @brief Not read while its peer works through what it was sent. Loop thread only.
             *
             * Set when a worker finishes with it while its replies are more than
             * OutboundQueue::kOwnerAheadBytes ahead; cleared from flush() once
             * they are down to OutboundQueue::kOwnerCaughtUpBytes.
             */
            bool outputPaused = false;

            /** @brief Guards everything below it. */
            std::mutex mutex;

            /** @brief Read by the loop, not yet handed to the worker. */
            QByteArray pending;

            /** @brief A worker is running for this connection right now. */
            bool inFlight = false;

            /** @brief The peer went away, or a handler asked to drop it. */
            bool closing = false;

            /**
             * @brief The controller stopped early, ahead of its peer (ClientController::heldBack()),
             *        and has requests or the rest of an answer to go on with once it catches up.
             */
            bool heldBack = false;

            /**
             * @brief Evicted: whatever it sent and has not been handled yet is
             *        dropped, not worked through on the way down.
             */
            bool dropInput = false;

            /** @brief When the socket was adopted, for the pre-login timeout. */
            std::chrono::steady_clock::time_point adoptedAt;
        };

        /** @brief The epoll loop. Runs on its own thread until stop(). */
        void loop();

        /** @brief Reads what is ready and gives a worker something to do. */
        void handleReadable(const std::shared_ptr<Connection>& conn);

        /**
         * @brief Runs on a worker: feeds the controller until there is nothing left.
         * @param loginPool Whether this is the login pool, which may wait longer for a password check.
         */
        void runConnection(const std::shared_ptr<Connection>& conn, bool loginPool);

        /** @brief Applies whatever other threads asked for since the last wake. */
        void drainRequests();

        /** @brief Registers a newly accepted socket. Loop thread only. */
        void adoptNow(model::SocketType socket, const std::string& peerAddress);

        /** @brief A dialed link connection waiting to be registered. */
        struct Outbound {
            model::SocketType socket = -1;
            std::shared_ptr<SecureLayer> layer;
            std::shared_ptr<services::plexus::Session> session;
            QByteArray leftover;
        };

        /** @brief Registers a dialed link connection. Loop thread only. */
        void adoptOutboundNow(Outbound outbound);

        /** @brief Drops every connection past the pre-login budget. Loop thread only. */
        void sweepIdle();

        /** @brief Asks epoll for one more read event on this socket. Loop thread only. */
        void rearm(model::SocketType socket);

        /**
         * @brief Takes up a connection that was held back, once its peer has caught up.
         *
         * Loop thread only. Hands it to a worker when the controller has more
         * to go on with, otherwise watches it for input again. The caller
         * tells epoll afterwards (updateInterest()).
         *
         * @param conn The connection.
         */
        void resumeIfCaughtUp(const std::shared_ptr<Connection>& conn);

        /**
         * @brief Gives a connection to a worker. Loop thread only; the caller has set inFlight.
         * @param conn The connection.
         */
        void schedule(const std::shared_ptr<Connection>& conn);

        /**
         * @brief Tells epoll what is still wanted from a connection. Loop thread only.
         *
         * EPOLLONESHOT disarms both interests whenever either fires, so this
         * runs after every event and every change of interest.
         *
         * @param conn The connection.
         */
        void updateInterest(const std::shared_ptr<Connection>& conn);

        /**
         * @brief Asks the loop to watch a socket for room to write.
         *
         * Called by an OutboundQueue, from whichever thread queued the output.
         *
         * @param socket The socket.
         * @param queue The queue asking, so a request from a connection that
         *        has since gone is not applied to whoever has its descriptor.
         */
        void requestWrite(model::SocketType socket, const OutboundQueue* queue);

        /**
         * @brief Makes room for a new connection within the pre-login limits. Loop thread only.
         * @param address The new connection's peer address.
         */
        void admitPreLogin(const std::string& address);

        /**
         * @brief Ends a connection that has not logged in, to make room. Loop thread only.
         * @param conn The connection.
         * @param why For the log.
         */
        void evict(const std::shared_ptr<Connection>& conn, const char* why);

        /**
         * @brief Ends a connection from the loop, now if nothing is running on it.
         *
         * Loop thread only. With a worker on it, the worker asks for the
         * teardown itself once it is done.
         *
         * @param conn The connection.
         * @return true if it was torn down by this call.
         */
        bool closeNowOrSoon(const std::shared_ptr<Connection>& conn);

        /** @brief Unregisters, closes and forgets a connection. Loop thread only. */
        void teardown(model::SocketType socket);

        /** @brief Nudges the loop out of epoll_wait. */
        void wake();

        model::ServerContext& context_;
        controller::PresenceController* presence_;
        QThreadPool& workers_;

        /**
         * @brief Where connections that have not logged in yet are handled.
         *
         * Password checks are slow on purpose, and a crowd logging in at once
         * waits for them here, not in front of members who are already in.
         */
        QThreadPool& loginWorkers_;
        std::atomic<int>& activeConnections_;

        int epollFd_ = -1;

        /** @brief eventfd the loop also waits on, so other threads can interrupt it. */
        int wakeFd_ = -1;

        std::thread thread_;
        std::atomic<bool> running_{false};

        /** @brief Every live connection. Loop thread only; no lock needed. */
        std::unordered_map<model::SocketType, std::shared_ptr<Connection>> connections_;

        /** @brief See setPreLoginTimeout. */
        int preLoginTimeoutSecs_ = 30;

        /** @brief See setHandshakeTimeout. */
        int handshakeTimeoutSecs_ = 5;

        /** @brief See setPreLoginLimits. */
        int maxPreLogin_ = 50;

        /** @brief See setPreLoginLimits. */
        int maxPreLoginPerAddress_ = 4;

        /** @brief Evictions since they were last logged, which is at most every ten seconds. */
        int evictedSinceLog_ = 0;

        /** @brief When evictions were last logged. */
        std::chrono::steady_clock::time_point lastEvictLog_{};

        /** @brief When the idle sweep last ran. */
        std::chrono::steady_clock::time_point lastSweep_{};

        std::mutex requestMutex_;
        std::vector<std::pair<model::SocketType, std::string>> toAdopt_;
        std::vector<Outbound> toAdoptOutbound_;
        std::vector<model::SocketType> toRearm_;
        std::vector<std::pair<model::SocketType, const OutboundQueue*>> toWrite_;
        std::vector<model::SocketType> toClose_;

        /** @brief Connections a worker left ahead of their peers, with which connection it was. */
        std::vector<std::pair<model::SocketType, const Connection*>> toHold_;

        /**
         * @brief Set by stop(), under requestMutex_, before the wakeup descriptor closes.
         *
         * A broadcast still running on some thread after the loop has gone
         * may queue output and ask for a write; this is what stops it writing
         * to a descriptor that has been closed and perhaps reissued.
         */
        bool stopped_ = false;
    };

}
