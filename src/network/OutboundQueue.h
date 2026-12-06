/**
 * @file OutboundQueue.h
 * @brief What is waiting to be written to one connection, and the writing of it.
 * @author SashexSRB
 *
 * A sender queues a sealed frame and moves on. The queue writes what the socket takes at once;
 * the reactor writes the rest on EPOLLOUT from its own thread, safe as every write is non-blocking.
 * A connection ends here when another frame arrives with the queue over its cap (8 MiB logged in,
 * 256 KiB before; nothing legitimate is that far behind, and the cap bounds what a silent peer
 * costs), when nothing leaves for the stall budget or the head frame outlasts the frame budget
 * (the reactor's sweep asks each second), or when a write fails. Ending shuts the socket down
 * both ways; the reactor's read sees the end and tears down as usual, so this never touches the
 * reactor's bookkeeping. No sender waits for a peer except drain(), for a connection ending its
 * own session (kFinalFlushMs). One ended from elsewhere gets its last notice via endAfterFlush().
 * A handler more than kOwnerAheadBytes ahead is held back instead of waiting (finishLaterIfAhead()).
 * The queue holds the SocketHandle, so its descriptor cannot be reissued while the queue is reachable.
 */

#pragma once

#include "src/shared/SecureLayer.h"
#include "src/app/ServerState.h"

#include <QByteArray>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>

namespace synapsys::network {

    /** @brief One connection's frames that the peer has not taken yet. */
    class OutboundQueue final : public FrameSink {
    public:
        /** @brief Told when output is left that the socket did not take; called from the queuing thread without the queue's lock, so it may take its own. */
        using WantWrite = std::function<void(OutboundQueue*)>;

        /** @brief Why a queue ends: a peer gone is expected, the others are warned about. */
        enum class FailReason { PeerGone, FarBehind, NotReading, NoticeLate, FrameTooSlow };

        /** @brief Most a logged-in connection may have waiting before it is dropped. */
        static constexpr std::size_t kLoggedInCapBytes = 8u * 1024u * 1024u;

        /** @brief Most a connection may have waiting before it has logged in. */
        static constexpr std::size_t kPreLoginCapBytes = 256u * 1024u;

        /**
         * @brief How far a connection's own replies may run ahead of its peer.
         *
         * Past this it is not read or handled until down to @ref kOwnerCaughtUpBytes, and a long
         * answer finishes later, so it costs this much memory rather than the whole answer.
         */
        static constexpr std::size_t kOwnerAheadBytes = 2u * 1024u * 1024u;

        /** @brief Where a connection that ran ahead is taken up again; below the stop mark, so a steady reader is not stopped and started per frame. */
        static constexpr std::size_t kOwnerCaughtUpBytes = kOwnerAheadBytes / 2;

        /**
         * @brief The rest of an answer, to run on the connection's own worker once its peer has caught up.
         *
         * Runs before any later request and never after the connection has ended, so it may
         * point into the controller and handlers, which live as long.
         */
        using Later = std::function<void()>;

        /** @brief Longest a connection's last notice is given to leave before its socket is shut anyway. */
        static constexpr int kFinalFlushMs = 2000;

        /** @brief Longest a connection that has not logged in may take nothing; short, as it is owed nothing and asks one small answer at a time. */
        static constexpr int kPreLoginStallSeconds = 5;

        /** @brief Keeps @p handle open; tells @p wantWrite when output waits. */
        OutboundQueue(std::shared_ptr<model::SocketHandle> handle, WantWrite wantWrite);

        OutboundQueue(const OutboundQueue&) = delete;
        OutboundQueue& operator=(const OutboundQueue&) = delete;

        /** @brief Queues one sealed frame, writing what the socket takes at once. Never waits; over the cap it is refused and the connection ended. @return false if over. */
        bool enqueue(quint32 magic, QByteArray&& frame) override;

        /** @brief Whether the connection is still there for the frame just queued. Never waits, not even for its own handler (held back instead). */
        bool settle(quint32 magic) override;

        /**
         * @brief Ends the connection once what is queued has left. Never waits.
         *
         * Nothing later is taken. The socket is shut both ways once the queue is empty, which the
         * reactor sees as the end, or by the reactor's sweep once @p budget has passed.
         */
        void endAfterFlush(std::chrono::milliseconds budget);

        /** @brief Whether endAfterFlush() has been called: the connection only waits for its last frames. */
        bool ending() const;

        /** @brief Waits up to @p budget for everything queued to leave, so a connection ended on purpose keeps its last answer. @return false only if the connection is over; a timeout returns true. */
        bool drain(std::chrono::milliseconds budget) {
            return waitUntilAtMost(0, budget, static_cast<int>(budget.count() / 1000) + 1, false);
        }

        /** @brief Queues unsealed bytes: the handshake answer, sent before there is a session, without its worker waiting on the peer. @return false if over. */
        bool enqueueRaw(QByteArray&& bytes);

        /** @brief Writes what the socket will take. Called on EPOLLOUT. @return true while output still waits, so the caller keeps watching. */
        bool flush();

        /** @brief Ends the connection if its peer has stopped taking what is sent. @p stallSeconds: longest with no progress. @return true if ended by this call. */
        bool expireIfStalled(std::chrono::steady_clock::time_point now, int stallSeconds);

        /** @brief Drops everything waiting and shuts the socket down both ways. */
        void fail(FailReason why);

        /** @brief Discards what waits and refuses anything later, for teardown. Unlike fail(), leaves the socket alone: not this queue's to close. */
        void close();

        /** @brief Switches to the logged-in cap. */
        void setLoggedIn(bool loggedIn) { loggedIn_.store(loggedIn, std::memory_order_relaxed); }

        /** @brief Bytes waiting to be written. */
        std::size_t pendingBytes() const;

        /** @brief Whether the connection has run more than @ref kOwnerAheadBytes ahead of its peer, and is to be held back. */
        bool ahead() const { return pendingBytes() > kOwnerAheadBytes; }

        /** @brief Whether the connection whose handler runs on this thread is ahead of its peer; false on any other thread. */
        static bool ownerAhead() { return owner_ && owner_->ahead(); }

        /**
         * @brief Hands the rest of an answer over, if the connection running here is ahead of its peer.
         *
         * A handler sending many frames asks before each. The driver runs @p rest on the connection's
         * own worker once the peer caught up, before any later request; meanwhile that worker serves others.
         * @return true if taken (or dropped, the connection being over); false to go on sending now.
         */
        static bool finishLaterIfAhead(Later rest);

        /** @brief Takes what finishLaterIfAhead() was handed, for the connection's driver to run; empty if none. */
        Later takeLater();

        /**
         * @brief Marks the current thread as running this connection's own handler.
         *
         * Set by the reactor around each hand-off to the controller, so finishLaterIfAhead() finds
         * the connection, and settle() tells its replies from relays and broadcasts.
         */
        class OwnerScope {
        public:
            explicit OwnerScope(OutboundQueue* queue) : previous_(owner_) { owner_ = queue; }

            /** @brief Restores whatever was marked before. */
            ~OwnerScope() { owner_ = previous_; }

            OwnerScope(const OwnerScope&) = delete;
            OwnerScope& operator=(const OwnerScope&) = delete;

        private:
            /** @brief What was marked when this scope began. */
            OutboundQueue* previous_;
        };

    private:
        /** @brief What one attempt to write the queue came to. */
        enum class WriteResult { Drained, Blocked, Failed };

        /** @brief Writes from the head of the queue until it is empty or the socket is full. */
        WriteResult writeLocked();

        /** @brief Adds bytes and writes what goes at once. Caller holds the lock. @p notify: set when the reactor must watch for room. @return false if over. */
        bool pushLocked(QByteArray&& bytes, bool& notify);

        /** @brief fail() with the lock already held. */
        void failLocked(FailReason why);

        /**
         * @brief Waits for the queue to be down to @p atMost bytes, writing as room appears.
         *
         * Gives up after @p budget, or @p stallSeconds without progress; @p failOnTimeout then ends
         * the connection rather than just returning. @return false if the connection is over.
         */
        bool waitUntilAtMost(std::size_t atMost, std::chrono::milliseconds budget, int stallSeconds,
                             bool failOnTimeout);

        /** @brief Whether the connection is over (failed or closed), taking the lock. */
        bool closedNow() const;

        /** @brief The cap in force, in bytes. */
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

        /** @brief See endAfterFlush(): nothing more is queued, and once empty the connection is over. */
        bool ending_ = false;

        /** @brief When an ending connection is ended whatever is still waiting. */
        std::chrono::steady_clock::time_point endBy_{};

        /** @brief Shuts an ending connection down once nothing waits any more. Caller holds the lock. */
        void endIfDoneLocked();

        /** @brief Whether the connection has logged in, which decides the cap. */
        std::atomic<bool> loggedIn_{false};

        /** @brief The rest of an answer that ran ahead; see finishLaterIfAhead(). Dropped when the connection ends. */
        Later later_;

        /** @brief The queue whose own handler is running on this thread, if any. */
        static inline thread_local OutboundQueue* owner_ = nullptr;
    };

}
