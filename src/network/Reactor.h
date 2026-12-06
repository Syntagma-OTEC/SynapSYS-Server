/**
 * @file Reactor.h
 * @brief Reads and writes every client socket from one thread and runs handlers on a pool.
 * @author SashexSRB
 *
 * The loop thread only reads, and writes what is already queued, never waiting. Handlers run
 * on workers because they block on purpose (Argon2, database calls); run inline, every client
 * would stall behind one login. Sends go to the connection's OutboundQueue and the rest is
 * written on EPOLLOUT. One EPOLLONESHOT registration per socket carries both interests and is
 * re-armed after each event for whatever is still wanted; reads only once the worker is done, so a peer
 * that stops reading costs queue memory up to its cap, not a thread, and a broadcast goes on to everyone else.
 * One worker per connection at a time: its frames are numbered and stateful and share one
 * SecureLayer and buffer. Only the loop thread touches epoll or the connection map; workers
 * post a request and wake it, so a socket cannot close under a running handler.
 */

#pragma once

#include "src/network/ClientConnection.h"
#include "src/services/PresenceController.h"
#include "src/app/ServerContext.h"
#include "src/network/OutboundQueue.h"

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
        /** @brief @p workers runs logged-in handlers, @p loginWorkers everything up to and including the login. @p activeConnections: decremented as connections end. */
        Reactor(model::ServerContext& context,
                controller::PresenceController* presence,
                QThreadPool& workers,
                QThreadPool& loginWorkers,
                std::atomic<int>& activeConnections);

        ~Reactor();

        Reactor(const Reactor&) = delete;
        Reactor& operator=(const Reactor&) = delete;

        /** @brief Creates the epoll set and starts the loop thread. @return false if epoll or the wakeup descriptor could not be created. */
        bool start();

        /** @brief Stops the loop, waits for it, and closes every live connection. */
        void stop();

        /** @brief Hands an accepted socket over to be watched. Safe from the accept thread; registered when the loop next wakes. */
        void adopt(SocketType socket, const std::string& peerAddress);

        /**
         * @brief Takes over a connection this server dialed to a linked server, its hello done.
         * Any thread; registered when the loop next wakes. Counted like an accepted one and a link
         * from the start. @p layer: client role. @p leftover: bytes read past the hello, handled first.
         * @return false once the reactor has stopped; the socket is then the caller's.
         */
        bool adoptOutbound(SocketType socket, std::shared_ptr<SecureLayer> layer,
                           std::shared_ptr<services::plexus::Session> session, QByteArray leftover);

        /**
         * @brief How long a connection may go without logging in.
         * Counted from adoption; an idle socket holds a slot a real client cannot have. Logged-in
         * connections are never timed out here; the kernel's keepalive finds the dead ones.
         */
        void setPreLoginTimeout(int seconds) { preLoginTimeoutSecs_ = seconds; }

        /** @brief How long a connection may take to complete the handshake, from adoption. One round trip for a real client, so much shorter than the login deadline. */
        void setHandshakeTimeout(int seconds) { handshakeTimeoutSecs_ = seconds; }

        /**
         * @brief How many connections may be waiting to log in at once.
         * A new one at @p perAddress evicts at its own address; at @p total, at the address holding the most
         * (order: see admitPreLogin). So a flood of idle sockets pushes itself out instead of keeping real clients out.
         */
        void setPreLoginLimits(int total, int perAddress) {
            maxPreLogin_ = total;
            maxPreLoginPerAddress_ = perAddress;
        }

    private:
        /** @brief One client, plus the bookkeeping that keeps a single worker on it. */
        struct Connection {
            SocketType socket = -1;
            std::unique_ptr<controller::ClientConnection> controller;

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
             * Set past OutboundQueue::kOwnerAheadBytes, cleared from flush() at kOwnerCaughtUpBytes,
             * so it cannot pile up requests whose answers have nowhere to go.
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

            /** @brief The controller stopped ahead of its peer (ClientConnection::heldBack()) with requests or an answer left. */
            bool heldBack = false;

            /** @brief Evicted: its unhandled input is dropped, not worked through on the way down. */
            bool dropInput = false;

            /** @brief When the socket was adopted, for the pre-login timeout. */
            std::chrono::steady_clock::time_point adoptedAt;
        };

        /** @brief The epoll loop. Runs on its own thread until stop(). */
        void loop();

        /** @brief Reads what is ready and gives a worker something to do. */
        void handleReadable(const std::shared_ptr<Connection>& conn);

        /** @brief Runs on a worker: feeds the controller until there is nothing left. @p loginPool: may wait longer for a password check. */
        void runConnection(const std::shared_ptr<Connection>& conn, bool loginPool);

        /** @brief Applies whatever other threads asked for since the last wake. */
        void drainRequests();

        /** @brief Registers a newly accepted socket. Loop thread only. */
        void adoptNow(SocketType socket, const std::string& peerAddress);

        /** @brief A dialed link connection waiting to be registered. */
        struct Outbound {
            SocketType socket = -1;
            std::shared_ptr<SecureLayer> layer;
            std::shared_ptr<services::plexus::Session> session;
            QByteArray leftover;
        };

        /** @brief Registers a dialed link connection. Loop thread only. */
        void adoptOutboundNow(Outbound outbound);

        /** @brief Drops every connection past the pre-login budget. Loop thread only. */
        void sweepIdle();

        /** @brief Asks epoll for one more read event on this socket. Loop thread only. */
        void rearm(SocketType socket);

        /** @brief Takes up a held-back connection once its peer caught up: a worker if there is more, else reads. Loop thread only; caller then calls updateInterest(). */
        void resumeIfCaughtUp(const std::shared_ptr<Connection>& conn);

        /** @brief Gives a connection to a worker. Loop thread only; the caller has set inFlight. */
        void schedule(const std::shared_ptr<Connection>& conn);

        /** @brief Tells epoll what is still wanted. Loop thread only; EPOLLONESHOT disarms both interests when either fires, so this runs after every event and change. */
        void updateInterest(const std::shared_ptr<Connection>& conn);

        /**
         * @brief Asks the loop to watch a socket for room to write.
         *
         * Called by an OutboundQueue from whichever thread queued the output. @p queue: the asker, so a
         * request from a connection since gone is not applied to whoever has its descriptor.
         */
        void requestWrite(SocketType socket, const OutboundQueue* queue);

        /** @brief Makes room for a new connection within the pre-login limits. Loop thread only. */
        void admitPreLogin(const std::string& address);

        /** @brief Ends a connection that has not logged in, to make room. Loop thread only. */
        void evict(const std::shared_ptr<Connection>& conn, const char* why);

        /** @brief Ends a connection now if nothing runs on it, else its worker asks for the teardown when done. Loop thread only. @return true if torn down by this call. */
        bool closeNowOrSoon(const std::shared_ptr<Connection>& conn);

        /** @brief Unregisters and forgets a connection; its descriptor closes once nothing holds it. Loop thread only. */
        void teardown(SocketType socket);

        /** @brief Nudges the loop out of epoll_wait. */
        void wake();

        model::ServerContext& context_;
        controller::PresenceController* presence_;
        QThreadPool& workers_;

        /** @brief Pool for connections not logged in yet: a crowd's slow password checks wait here, not in front of members. */
        QThreadPool& loginWorkers_;
        std::atomic<int>& activeConnections_;

        int epollFd_ = -1;

        /** @brief eventfd the loop also waits on, so other threads can interrupt it. */
        int wakeFd_ = -1;

        std::thread thread_;
        std::atomic<bool> running_{false};

        /** @brief Every live connection. Loop thread only; no lock needed. */
        std::unordered_map<SocketType, std::shared_ptr<Connection>> connections_;

        /** @brief See setPreLoginTimeout. */
        int preLoginTimeoutSecs_ = 30;

        /** @brief See setHandshakeTimeout. */
        int handshakeTimeoutSecs_ = 5;

        /** @brief See setPreLoginLimits. */
        int maxPreLogin_ = 50;

        /** @brief See setPreLoginLimits. */
        int maxPreLoginPerAddress_ = 4;

        /** @brief Evictions since last logged (at most every ten seconds). */
        int evictedSinceLog_ = 0;

        /** @brief When evictions were last logged. */
        std::chrono::steady_clock::time_point lastEvictLog_{};

        /** @brief When the idle sweep last ran. */
        std::chrono::steady_clock::time_point lastSweep_{};

        std::mutex requestMutex_;
        std::vector<std::pair<SocketType, std::string>> toAdopt_;
        std::vector<Outbound> toAdoptOutbound_;
        std::vector<SocketType> toRearm_;
        std::vector<std::pair<SocketType, const OutboundQueue*>> toWrite_;
        std::vector<SocketType> toClose_;

        /** @brief Connections a worker left ahead of their peers, with which connection it was. */
        std::vector<std::pair<SocketType, const Connection*>> toHold_;

        /**
         * @brief Set by stop(), under requestMutex_, before the wakeup descriptor closes.
         *
         * Stops a broadcast still running after the loop has gone from signalling a closed, maybe reissued, descriptor.
         */
        bool stopped_ = false;
    };

}
