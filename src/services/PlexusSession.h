/**
 * @file PlexusSession.h
 * @brief One connection of a Plexus link, either way round.
 *
 * Made by the dialer once its hello went through, or by PlexusLinks when a
 * connection that arrived like a client's sends a valid LINK_HELLO. The
 * connection itself stays the reactor's (a ClientController in link mode):
 * this is what PlexusLinks holds of it to send on it, to tell it apart from
 * the link's other connection, and to cut it.
 *
 * Everything about the peer is set before the session is published to other
 * threads and never changes after; the clocks are atomics. ackDue and ackUpTo
 * belong to the connection's worker, one at a time as the reactor runs it.
 */

#pragma once

#include "../network/OutboundQueue.h"
#include "../network/SecureLayer.h"

#include <QByteArray>
#include <QDateTime>
#include <QHostAddress>
#include <QJsonObject>
#include <QStringList>

#include <sys/socket.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>

namespace synapsys::services::plexus {

    /** @return Milliseconds on the steady clock, for the link's own timers. */
    inline qint64 steadyMs() {
        using namespace std::chrono;
        return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
    }

    /** @return The address the other end of socket @p fd is at, as text; empty when it cannot be told. */
    inline QString peerAddressOf(int fd) {
        if (fd < 0) return {};
        sockaddr_storage addr{};
        socklen_t len = sizeof(addr);
        if (::getpeername(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return {};
        const QHostAddress a(reinterpret_cast<const sockaddr*>(&addr));
        return a.isNull() ? QString() : a.toString();
    }

    /**
     * @class Session
     * @brief A link connection: who is on the other end, and how to reach it.
     */
    class Session {
    public:
        /** @brief Which end dialed. */
        enum class Role { Dialer, Answerer };

        /** @brief Where the connection is: in the hello exchange, up, or cut. */
        enum class Phase { Hello, Up, Closed };

        explicit Session(Role role) : role_(role), startedMs_(steadyMs()) {
            lastHeardMs.store(startedMs_);
            lastSentMs.store(startedMs_);
        }

        Session(const Session&) = delete;
        Session& operator=(const Session&) = delete;

        /**
         * @brief Gives the session its connection: from then on it can send and be cut.
         * @param fd The socket, for SecureLayer::sendSecure (unused with the queue as its sink).
         * @param layer The session crypto, with @p outbound as its sink.
         * @param outbound What is waiting to be written to the connection.
         */
        void attach(int fd, std::shared_ptr<network::SecureLayer> layer, std::shared_ptr<network::OutboundQueue> outbound) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                fd_ = fd;
                layer_ = std::move(layer);
                outbound_ = std::move(outbound);
            }
            attached_.store(true);

            // Cut before it had its connection: cut now.
            if (phase() == Phase::Closed) close();
        }

        /** @return Whether attach() ran, so sending can begin. */
        bool attached() const { return attached_.load(); }

        /**
         * @brief Sends one frame on the connection. Never waits for the peer.
         * @return false when the connection is not there to take it.
         */
        bool send(quint32 magic, const QJsonObject& body) {
            if (!attached() || phase() == Phase::Closed) return false;

            std::shared_ptr<network::SecureLayer> layer;
            int fd = -1;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                layer = layer_;
                fd = fd_;
            }
            if (!layer) return false;

            lastSentMs.store(steadyMs());
            return layer->sendSecure(fd, magic, 0, body);
        }

        /** @brief As send(), with the payload serialised already (17g-4: the live lane measures it first). */
        bool sendJson(quint32 magic, const QByteArray& json) {
            if (!attached() || phase() == Phase::Closed) return false;

            std::shared_ptr<network::SecureLayer> layer;
            int fd = -1;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                layer = layer_;
                fd = fd_;
            }
            if (!layer) return false;

            lastSentMs.store(steadyMs());
            return layer->sendSecureJson(fd, magic, 0, json);
        }

        /**
         * @brief Cuts the connection, quietly: what is queued may still leave, then the socket is shut.
         *
         * The reactor then sees the end and tears it down the usual way, which
         * tells PlexusLinks (sessionClosed()).
         */
        void close() {
            phase_.store(Phase::Closed);

            std::shared_ptr<network::OutboundQueue> outbound;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                outbound = outbound_;
            }
            if (outbound) outbound->endAfterFlush(std::chrono::milliseconds(network::OutboundQueue::kFinalFlushMs));
        }

        Role role() const { return role_; }
        Phase phase() const { return phase_.load(); }
        void setPhase(Phase p) { phase_.store(p); }

        /** @return When the session was made, on the steady clock. */
        qint64 startedMs() const { return startedMs_; }

        /** @return Bytes sealed and waiting to be written to the connection (17g-4: queued items hold back behind live frames). */
        std::size_t pendingBytes() const {
            std::shared_ptr<network::OutboundQueue> outbound;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                outbound = outbound_;
            }
            return outbound ? outbound->pendingBytes() : 0;
        }

        /** @return This connection's SecureLayer::sessionBinding(); empty before attach(). */
        QByteArray binding() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return layer_ ? layer_->sessionBinding() : QByteArray();
        }

        // --- Set before the session is published; never changed after. -----------------------------

        quint64 linkId = 0;              ///< The link it belongs to.
        QByteArray peerKey;              ///< The other server's identity key, 32 bytes.
        QByteArray peerFingerprint;      ///< Its raw fingerprint.
        int version = 0;                 ///< The agreed link version.
        QStringList features;            ///< The agreed features.
        QByteArray peerEpoch;            ///< The other side's queue epoch, 16 bytes.
        int peerMaxAttachmentMb = 0;     ///< The largest file the other server takes.
        int peerItemsPerSecond = 0;      ///< What the other server takes in, as its hello said.
        int peerMbPerMinute = 0;
        QByteArray ownNonce;             ///< Answerer: the nonce it sent, which the confirm signs.
        QString peerAddress;             ///< Where the other end is, as its socket says (17g-7: the relay's allowlist is tied to it).

        // --- Clocks, on the steady clock. ---------------------------------------------------------

        std::atomic<qint64> lastHeardMs{0};  ///< When the last frame arrived.
        std::atomic<qint64> lastSentMs{0};   ///< When the last frame was sent.

        // --- The connection's worker only. ----------------------------------------------------------

        bool ackDue = false;     ///< An item was taken or seen again: an ACK goes out after this batch.
        quint64 ackUpTo = 0;     ///< What it acknowledges.

    private:
        Role role_;
        qint64 startedMs_;
        std::atomic<Phase> phase_{Phase::Hello};
        std::atomic<bool> attached_{false};
        mutable std::mutex mutex_;  ///< Guards the three below.
        int fd_ = -1;
        std::shared_ptr<network::SecureLayer> layer_;
        std::shared_ptr<network::OutboundQueue> outbound_;
    };

}
