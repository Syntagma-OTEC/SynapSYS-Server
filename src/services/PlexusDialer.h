/**
 * @file PlexusDialer.h
 * @brief Dials a linked server and runs the hello exchange as the dialing end (17g-1).
 *
 * Runs on a detached thread of its own, never on a worker or the reactor:
 * everything here waits, on DNS, on connect() and on the peer, each within a
 * deadline, and checks the stop flag between steps. What it touches of the
 * server goes through DialShared, which outlives PlexusLinks: once the links
 * stop, a dial still stuck in getaddrinfo() finds them gone and only closes
 * its socket. The steps:
 *
 *  1. The address as typed: a port given is used as it is; an IP address goes
 *     to the default port; a name is looked up for its _synapsys._tcp service
 *     records first (res_nquery on this thread), then on the default port
 *     (PlexusAddress.h). A record whose target resolves to a loopback or
 *     private address is refused unless the operator allows it
 *     (PLEXUS_ALLOW_PRIVATE=1, 17g-7): the typed name resolving to one is no
 *     proof, since whoever runs the domain sets both.
 *  2. TCP, then the SecureLayer handshake as a client does it, then
 *     MAGIC_SERVER_INFO_REQUEST: the answer's signature over this handshake
 *     proves which identity key is on the other end, and that key's
 *     fingerprint must be the one pinned for the link. Another key is not
 *     dialed past: the link is cut until its operator approves it.
 *  3. LINK_HELLO, signed by this server over the other's key, its own nonce
 *     and this session's binding, so the other answers only a dialer that
 *     proved a key it pinned; the answer's signature is checked the same way;
 *     LINK_CONFIRM with this server's signature over the other's nonce.
 *
 * Up to there nothing about the link goes to anyone whose key does not match
 * the pin. On success the connection is handed over, still blocking but with
 * every later read and write non-blocking, to the reactor.
 */

#pragma once

#include "PlexusAddress.h"
#include "../network/SecureLayer.h"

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

        // --- For Up. -----------------------------------------------------------------------------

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
     * @struct DialShared
     * @brief What dial threads share with PlexusLinks, held by both so it outlives either.
     *
     * Everything a dial does to the server, signing and handing its outcome
     * over, goes through here under the mutex and only while alive; stop()
     * clears alive under the same mutex, after which no dial thread reaches
     * PlexusLinks or the identity again.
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

    /**
     * @brief Dials @p target and runs the exchange.
     * @param shared Signs the hello and the confirm; its stop flag is checked between steps and while waiting.
     * @return How it went; on Up the caller owns the socket.
     */
    DialOutcome dial(const DialTarget& target, DialShared& shared);

    /**
     * @brief Reads the SRV records of a DNS answer, at most kMaxServiceRecords; for tests too.
     * @param response The answer as res_nquery() returned it.
     * @param ok Set to false when it does not parse as one.
     */
    QList<ServiceRecord> parseServiceAnswer(const QByteArray& response, bool* ok);

}
