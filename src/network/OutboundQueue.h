/**
 * @file OutboundQueue.h
 * @brief What is waiting to be written to one connection, and the writing of it.
 * @author SashexSRB
 *
 * sendSecure used to write each frame itself and block until the peer had
 * taken it. Every broadcast reaches every member in turn, so one member that
 * stopped reading held up everybody else's messages for as long as the stall
 * budget allowed, and a peer that pipelined requests without reading could
 * park one worker per connection.
 *
 * Now a sealed frame is handed to this queue and the sender moves on. The
 * queue writes what the socket takes at once, without waiting, and keeps the
 * rest. The reactor watches the socket for room (EPOLLOUT) and writes more
 * whenever there is some, from its own thread, which is safe because every
 * write here is non-blocking. Three things end a connection from here:
 *
 *  - Its queue being over the cap when another frame arrives: 8 MiB once
 *    logged in, 256 KiB before. Nothing legitimate is that far behind, and
 *    the cap is what bounds the memory a silent peer can cost.
 *  - Nothing leaving it for the stall budget while something waits, or the
 *    frame at its head taking longer than the frame budget. The reactor's
 *    sweep asks, once a second.
 *  - A write failing outright: the peer has gone.
 *
 * Ending a connection here means shutting its socket down both ways. The
 * reactor's read side then sees the end and tears the connection down the
 * usual way, so this never touches the reactor's bookkeeping itself.
 *
 * Two kinds of sender wait, outside the layer's send lock and never for long:
 * a connection's own handler, when its replies have run far ahead of its peer
 * (a large history page or avatar batch the peer asked for), and anyone else
 * sending MAGIC_ERROR, which the client takes as the end of the connection and
 * which its senders follow with a shutdown of the socket.
 *
 * The queue holds the connection's SocketHandle, so the descriptor it writes
 * to stays open, and cannot be reissued to another connection, for as long as
 * anything can still reach the queue.
 */

#pragma once

#include "SecureLayer.h"
#include "../model/ServerState.h"

#include <QByteArray>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>

namespace synapsys::network {

    /**
     * @class OutboundQueue
     * @brief One connection's frames that the peer has not taken yet.
     */
    class OutboundQueue final : public FrameSink {
    public:
        /**
         * @brief Told when the queue has output the socket did not take at once.
         *
         * Called from whichever thread queued it, never with the queue's lock
         * held, so it may take locks of its own.
         */
        using WantWrite = std::function<void(OutboundQueue*)>;

        /** @brief Most a logged-in connection may have waiting before it is dropped. */
        static constexpr std::size_t kLoggedInCapBytes = 8u * 1024u * 1024u;

        /** @brief Most a connection may have waiting before it has logged in. */
        static constexpr std::size_t kPreLoginCapBytes = 256u * 1024u;

        /**
         * @brief How far a connection's own handler may run ahead of its peer.
         *
         * Past this its next send waits for the peer to catch up, the way a
         * blocking write would have, so a handler streaming a large answer
         * costs this much memory rather than the whole answer.
         */
        static constexpr std::size_t kOwnerAheadBytes = 2u * 1024u * 1024u;

        /** @brief Longest a sender waits for a MAGIC_ERROR to leave before the socket is shut. */
        static constexpr int kFinalFlushMs = 2000;

        /**
         * @brief Longest a connection that has not logged in may take nothing.
         *
         * Short, because before login a connection is owed nothing: it has
         * asked for one small answer at a time, and one that takes none of
         * them is holding a slot for nobody.
         */
        static constexpr int kPreLoginStallSeconds = 5;

        /**
         * @param handle The connection's descriptor, kept open by this queue.
         * @param wantWrite Told when output is waiting; see WantWrite.
         */
        OutboundQueue(std::shared_ptr<model::SocketHandle> handle, WantWrite wantWrite);

        OutboundQueue(const OutboundQueue&) = delete;
        OutboundQueue& operator=(const OutboundQueue&) = delete;

        /**
         * @brief Queues one sealed frame, writing what the socket takes at once.
         *
         * Never waits. Refused, and the connection ended, if the queue is
         * already over its cap.
         *
         * @param magic The frame's magic; unused here, see settle().
         * @param frame The serialized frame.
         * @return false if the connection is over.
         */
        bool enqueue(quint32 magic, QByteArray&& frame) override;

        /**
         * @brief Waits, if this sender should, for the queue to drain.
         *
         * A connection's own handler waits while it is more than
         * @ref kOwnerAheadBytes ahead, under the usual stall and frame
         * budgets, and the connection ends if they run out. Any other thread
         * sending MAGIC_ERROR waits up to @ref kFinalFlushMs for everything
         * to leave. Everyone else returns at once.
         *
         * @param magic The magic of the frame just queued.
         * @return false if the connection is over.
         */
        bool settle(quint32 magic) override;

        /**
         * @brief Waits, up to @p budget, for everything queued to leave.
         *
         * For a connection about to be ended on purpose, so that its last
         * answer is not discarded with it.
         *
         * @param budget The longest to wait.
         * @return false if it did not all leave in time, or the connection ended.
         */
        bool drain(std::chrono::milliseconds budget) {
            return waitUntilAtMost(0, budget, static_cast<int>(budget.count() / 1000) + 1, false);
        }

        /**
         * @brief Queues bytes that are not a sealed frame.
         *
         * For the handshake answer, which goes out before there is a session
         * to seal anything with, and like everything else must not make the
         * worker sending it wait on a peer that does not read.
         *
         * @param bytes What to send.
         * @return false if the connection is over.
         */
        bool enqueueRaw(QByteArray&& bytes);

        /**
         * @brief Writes what the socket will take. Called on EPOLLOUT.
         * @return true while output is still waiting, so the caller keeps watching.
         */
        bool flush();

        /**
         * @brief Ends the connection if its peer has stopped taking what is sent.
         *
         * @param now The time to measure against.
         * @param stallSeconds How long the queue may make no progress at all.
         * @return true if it was ended by this call.
         */
        bool expireIfStalled(std::chrono::steady_clock::time_point now, int stallSeconds);

        /**
         * @brief Drops everything waiting and shuts the socket down both ways.
         * @param why For the log.
         */
        void fail(const char* why);

        /**
         * @brief Discards what is waiting and refuses anything later.
         *
         * For a connection being torn down: unlike fail(), it leaves the
         * socket alone, which is not this queue's to close.
         */
        void close();

        /**
         * @brief Switches to the logged-in cap.
         * @param loggedIn Whether the connection has logged in.
         */
        void setLoggedIn(bool loggedIn) { loggedIn_.store(loggedIn, std::memory_order_relaxed); }

        /**
         * @brief Bytes waiting to be written.
         * @return The count.
         */
        std::size_t pendingBytes() const;

        /**
         * @class OwnerScope
         * @brief Marks the current thread as running this connection's own handler.
         *
         * Set by the reactor around each hand-off to the controller. It is how
         * settle() tells the connection's own replies, which may wait for the
         * peer, from relays and broadcasts, which must not.
         */
        class OwnerScope {
        public:
            /** @param queue The connection being handled on this thread. */
            explicit OwnerScope(const OutboundQueue* queue) : previous_(owner_) { owner_ = queue; }

            /** @brief Restores whatever was marked before. */
            ~OwnerScope() { owner_ = previous_; }

            OwnerScope(const OwnerScope&) = delete;
            OwnerScope& operator=(const OwnerScope&) = delete;

        private:
            /** @brief What was marked when this scope began. */
            const OutboundQueue* previous_;
        };

    private:
        /** @brief What one attempt to write the queue came to. */
        enum class WriteResult { Drained, Blocked, Failed };

        /**
         * @brief Writes from the head of the queue until it is empty or the socket is full.
         * @return Whether it drained, filled the socket, or failed.
         */
        WriteResult writeLocked();

        /**
         * @brief Adds bytes to the queue and writes what goes at once. Caller holds the lock.
         * @param bytes The bytes.
         * @param notify Set when the reactor needs to be asked to watch for room.
         * @return false if the connection is over.
         */
        bool pushLocked(QByteArray&& bytes, bool& notify);

        /**
         * @brief fail() with the lock already held.
         * @param why For the log.
         */
        void failLocked(const char* why);

        /**
         * @brief Waits for the queue to be down to @p atMost bytes, writing as room appears.
         *
         * @param atMost How much may still be waiting when this returns true.
         * @param budget Longest to wait in all.
         * @param stallSeconds Longest to wait without any progress.
         * @param failOnTimeout End the connection if the wait runs out, rather
         *        than just returning.
         * @return false if the connection is over.
         */
        bool waitUntilAtMost(std::size_t atMost, std::chrono::milliseconds budget, int stallSeconds,
                             bool failOnTimeout);

        /**
         * @brief Whether the connection is over, taking the lock.
         * @return true once failed or closed.
         */
        bool closedNow() const;

        /**
         * @brief The cap in force.
         * @return Bytes.
         */
        std::size_t capBytes() const {
            return loggedIn_.load(std::memory_order_relaxed) ? kLoggedInCapBytes : kPreLoginCapBytes;
        }

        /** @brief Keeps the descriptor open while anything can still write to it. */
        std::shared_ptr<model::SocketHandle> handle_;

        /** @brief See WantWrite. */
        WantWrite wantWrite_;

        /** @brief Guards everything below. */
        mutable std::mutex mutex_;

        /** @brief Waiting output, oldest first. The head may be partly written. */
        std::deque<QByteArray> frames_;

        /** @brief How much of the head has been written already. */
        std::size_t headOffset_ = 0;

        /** @brief Bytes waiting, across every frame. */
        std::size_t pending_ = 0;

        /** @brief When bytes last left, or output began waiting after none was. */
        std::chrono::steady_clock::time_point lastProgress_{};

        /** @brief When the frame now at the head became the head. */
        std::chrono::steady_clock::time_point headSince_{};

        /** @brief The reactor has been asked to watch for room and has not yet found the queue empty. */
        bool armed_ = false;

        /** @brief The connection is over: nothing more is queued or written. */
        bool closed_ = false;

        /** @brief Whether the connection has logged in, which decides the cap. */
        std::atomic<bool> loggedIn_{false};

        /** @brief The queue whose own handler is running on this thread, if any. */
        static inline thread_local const OutboundQueue* owner_ = nullptr;
    };

}
