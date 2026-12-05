/**
 * @file PlexusDialer.h
 * @brief Dials a linked server and runs the hello exchange as the dialing end.
 *
 * Runs on a detached thread of its own, never a worker or the reactor: each step waits within a deadline and checks
 * the stop flag. The server info answer's signature proves the key on the other end; another key than the pinned one
 * is not dialed past and the link is cut until its operator approves it. LINK_HELLO is signed over the other's key,
 * this side's nonce and the session binding, so the other answers only a dialer that proved a key it pinned. Nothing
 * about the link goes to a key that does not match the pin. On success the socket is handed to the reactor.
 */

#pragma once

#include "src/plexus/link/PlexusAddress.h"
#include "src/shared/SecureLayer.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <QList>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>

namespace synapsys::network { class ServerIdentity; }

namespace synapsys::services::plexus {

    /** @brief What one dial needs to know. */
    struct DialTarget {
        quint64 linkId = 0;
        QString address;              ///< As typed.
        QByteArray pinnedFingerprint; ///< 32 raw bytes.
        QByteArray txEpoch;           ///< This side's queue epoch towards it.
        int maxAttachmentMb = 0;      ///< The largest file this server takes, for the hello.
        int itemsPerSecond = 0;       ///< What this server takes in, for the hello's limits.
        int mbPerMinute = 0;
        QStringList features;         ///< What the hello announces (ownFeatures()).
        bool allowPrivateRecords = false; ///< PLEXUS_ALLOW_PRIVATE=1: service records may point at private addresses.
    };

    /** @brief How a dial ended. */
    struct DialOutcome {
        enum class Kind {
            Up,           ///< The link is up on this connection: hand it to the reactor.
            Unreachable,  ///< Not reached, or not a server that proved its identity; error says why.
            Waiting,      ///< Reached the pinned server, which closed on the hello: it has not added this one (or paused it).
            KeyChanged,   ///< Reached a server with another identity key: presentedFingerprint.
            Stopped,      ///< This server is stopping.
        };

        Kind kind = Kind::Unreachable;
        QString error;                     ///< For Unreachable: a short reason, shown to the operator.
        QByteArray presentedFingerprint;   ///< For KeyChanged.

        // For Up.

        int fd = -1;                                  ///< The socket, now the caller's.
        std::shared_ptr<network::SecureLayer> layer;  ///< The session, client role.
        QByteArray peerKey;                           ///< The other server's identity key.
        int version = 0;
        QStringList features;
        QByteArray peerEpoch;
        int peerMaxAttachmentMb = 0;
        int peerItemsPerSecond = 0;                   ///< What the other side takes in, from its hello.
        int peerMbPerMinute = 0;
        QByteArray leftover;                          ///< Bytes read past the last frame of the exchange.
    };

    /**
     * @brief What dial threads share with PlexusLinks, held by both so it outlives either.
     * Signing and handing an outcome over run under the mutex and only while alive; stop() clears alive under it,
     * so no dial thread (even one stuck in getaddrinfo()) reaches PlexusLinks or the identity after.
     */
    struct DialShared {
        std::mutex mutex;
        std::condition_variable done;     ///< Told each time a dial ends.
        bool alive = true;                ///< PlexusLinks still takes outcomes. Guarded by mutex.
        int running = 0;                  ///< Dials under way. Guarded by mutex.
        std::atomic<bool> stopping{false};
        const network::ServerIdentity* identity = nullptr;
        QByteArray ownKey;
        std::function<void(quint64 linkId, DialOutcome outcome)> finish; ///< Called under mutex, while alive.

        /** @brief Signs with the server identity; empty once the links stopped or the identity was wiped. */
        QByteArray sign(const QByteArray& message);

        /** @brief Hands an outcome over, or closes its socket when the links stopped; counts the dial out. */
        void complete(quint64 linkId, DialOutcome outcome);
    };

    /** @brief Dials @p target and runs the exchange; @p shared signs and its stop flag is checked between steps. On Up the caller owns the socket. */
    DialOutcome dial(const DialTarget& target, DialShared& shared);

    /** @brief Reads the SRV records of a res_nquery() answer, at most kMaxServiceRecords; @p ok false when it does not parse. */
    QList<ServiceRecord> parseServiceAnswer(const QByteArray& response, bool* ok);

}
