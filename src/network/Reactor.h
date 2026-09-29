/**
 * @file Reactor.h
 * @brief Reads every client socket from one thread and runs handlers on a pool.
 * @author SashexSRB
 *
 * The server used to give each connection a thread that blocked in recv() for
 * the connection's whole life, so the pool size was a hard ceiling on how many
 * clients could exist at once.
 *
 * Here one thread waits on epoll for all of them and does nothing but read.
 * The bytes go to a worker, and the worker is where handlers run - which
 * matters, because handlers block on purpose: Argon2 is slow by design and
 * every database call waits. An event loop that called them inline would stall
 * every client behind one login, which is worse than the threads it replaced.
 *
 * Sockets stay blocking. epoll is used only to decide when a read will not
 * block, so sends keep their simple blocking loop and there is no output
 * buffering or half-written frame to track. A slow reader can still hold up a
 * broadcast, exactly as it could before.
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
         * @param workers            Pool the handlers run on.
         * @param activeConnections  Admission counter, decremented as connections end.
         */
        Reactor(model::ServerContext& context,
                controller::PresenceController* presence,
                QThreadPool& workers,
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

    private:
        /**
         * @brief One client, plus the bookkeeping that keeps a single worker on it.
         */
        struct Connection {
            model::SocketType socket = -1;
            std::unique_ptr<controller::ClientController> controller;

            /** @brief Guards everything below it. */
            std::mutex mutex;

            /** @brief Read by the loop, not yet handed to the worker. */
            QByteArray pending;

            /** @brief A worker is running for this connection right now. */
            bool inFlight = false;

            /** @brief The peer went away, or a handler asked to drop it. */
            bool closing = false;

            /** @brief When the socket was adopted, for the pre-login timeout. */
            std::chrono::steady_clock::time_point adoptedAt;
        };

        /** @brief The epoll loop. Runs on its own thread until stop(). */
        void loop();

        /** @brief Reads what is ready and gives a worker something to do. */
        void handleReadable(const std::shared_ptr<Connection>& conn);

        /** @brief Runs on a worker: feeds the controller until there is nothing left. */
        void runConnection(const std::shared_ptr<Connection>& conn);

        /** @brief Applies whatever other threads asked for since the last wake. */
        void drainRequests();

        /** @brief Registers a newly accepted socket. Loop thread only. */
        void adoptNow(model::SocketType socket, const std::string& peerAddress);

        /** @brief Drops every connection past the pre-login budget. Loop thread only. */
        void sweepIdle();

        /** @brief Asks epoll for one more read event on this socket. Loop thread only. */
        void rearm(model::SocketType socket);

        /** @brief Unregisters, closes and forgets a connection. Loop thread only. */
        void teardown(model::SocketType socket);

        /** @brief Nudges the loop out of epoll_wait. */
        void wake();

        model::ServerContext& context_;
        controller::PresenceController* presence_;
        QThreadPool& workers_;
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

        /** @brief When the idle sweep last ran. */
        std::chrono::steady_clock::time_point lastSweep_{};

        std::mutex requestMutex_;
        std::vector<std::pair<model::SocketType, std::string>> toAdopt_;
        std::vector<model::SocketType> toRearm_;
        std::vector<model::SocketType> toClose_;
    };

}
