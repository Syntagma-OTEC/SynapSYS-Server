/**
 * @file SyncHandler.h
 * @brief The sync log of an account's devices, and catch-up between them.
 * @author SashexSRB
 *
 * Each linked device appends sealed entries to its account's log
 * (MAGIC_SYNC_APPEND) and reads back what the others appended
 * (MAGIC_SYNC_READ): settings and state always, kept conversations while the
 * account's history switch is on (MAGIC_SYNC_SET_ENABLED). The server
 * numbers the entries, refuses a second copy of a message entry, keeps the
 * DM files a message entry names past their usual deletion, and holds the
 * whole to MAX_SYNC_LOG_MB. One device at a time folds the log into
 * snapshot pages (MAGIC_SYNC_COMPACT_BEGIN, _COMMIT). What any entry says,
 * the server cannot read.
 *
 * A device back after a while may also ask a sibling that is online for
 * what it missed (MAGIC_SYNC_PEER_OFFER): the server relays opaque payloads
 * between the two (MAGIC_SYNC_PEER_MSG) until either ends it
 * (MAGIC_SYNC_PEER_END), as it does for linking, but several pairs per
 * account at once, each named by a pair id. Nothing of a catch-up is stored.
 *
 * Linked devices only; the dispatcher's device gate refuses the rest.
 */

#pragma once

#include "src/store/sql/SyncStore.h"
#include "src/handlers/base/FrameHandler.h"

#include <QStringList>

#include <mutex>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief MAGIC_SYNC_APPEND, _READ, _COMPACT_BEGIN, _COMPACT_COMMIT, _SET_ENABLED, _PEER_OFFER, _PEER_MSG and _PEER_END. */
    class SyncHandler : public FramesOf<SyncHandler> {
    public:
        explicit SyncHandler(ServerContext& context);

        /**
         * @brief Appends entries to the account's log; the account's other devices are told within a second.
         *
         * Each entry is answered on its own: its sequence number (and the
         * pins it could not take), or EXISTS, LOG_FULL, DISABLED,
         * NO_COMPACTION or INVALID_FORMAT. Past the cap the oldest pins go
         * first.
         *
         * @param message {entries: [{skv, tag, once, kind, blob, pins?, compactionId?}]}.
         */
        void handleAppend(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Hands back the entries after a sequence number, a page at a time.
         *
         * The answer's upto is the last sequence number the page looked at,
         * entries left out for a broken seal included (after when there was
         * none): the reader reads on from there, and what was left out is a gap.
         *
         * @param message {after, max?}.
         */
        void handleRead(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Starts a compaction: one per account, its lease for ten minutes from the start or the last page.
         * @param message {}.
         */
        void handleCompactBegin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Replaces the entries up to a sequence number by the compaction's pages, at once.
         *
         * The pages are committed under fresh sequence numbers past the log's
         * end, which the answer's pageSeqs lists in their order; the other
         * devices are told then, as of an append.
         *
         * @param message {compactionId, uptoSeq, pageSeqs, unpin?}.
         */
        void handleCompactCommit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Sets the account's history switch; off deletes every message entry and every pin.
         * @param message {enabled}.
         */
        void handleSetEnabled(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Pairs this device with a sibling online for catch-up; both are sent MAGIC_SYNC_PEER_PAIRED.
         *
         * Thirty a minute per device.
         *
         * @param message {toDeviceId}.
         */
        void handlePeerOffer(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Relays one catch-up payload to the paired device, or passes on an acknowledgement.
         *
         * At most eight payloads unacknowledged each way; 256 KiB each, 4 GiB in all.
         *
         * @param message {pairId, payload} or {pairId, ack}, or both.
         */
        void handlePeerMessage(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Ends one catch-up of this connection's; the other side is told.
         * @param message {pairId, reason?}.
         */
        void handlePeerEnd(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

    private:
        /** @brief Whether the connection's device is in the account's list now, not only when it said hello. */
        bool stillListed(uint64_t userId, const QString& deviceId);

        sync::SyncStore store_;

    public:
        static constexpr FrameSpec kFrames[] = {
            // Sync log entries: up to 2.75 MiB sealed, in base64 beside their tags and pins.
            { MAGIC_SYNC_APPEND,         MAGIC_SYNC_APPEND_RESPONSE,         kLargestRequestBody, Access::LoggedIn, on<&SyncHandler::handleAppend> },
            // A sequence number and a count; nothing; a flag; a device id; a pair id and a reason.
            { MAGIC_SYNC_READ,           MAGIC_SYNC_READ_RESPONSE,           4 * KiB,             Access::LoggedIn, on<&SyncHandler::handleRead> },
            { MAGIC_SYNC_COMPACT_BEGIN,  MAGIC_SYNC_COMPACT_BEGIN_RESPONSE,  4 * KiB,             Access::LoggedIn, on<&SyncHandler::handleCompactBegin> },
            { MAGIC_SYNC_SET_ENABLED,    MAGIC_SYNC_SET_ENABLED_RESPONSE,    4 * KiB,             Access::LoggedIn, on<&SyncHandler::handleSetEnabled> },
            { MAGIC_SYNC_PEER_OFFER,     MAGIC_SYNC_PEER_OFFER_RESPONSE,     4 * KiB,             Access::LoggedIn, on<&SyncHandler::handlePeerOffer> },
            { MAGIC_SYNC_PEER_END,       0,                                  4 * KiB,             Access::LoggedIn, on<&SyncHandler::handlePeerEnd> },
            // A compaction's commit: up to 16,384 page numbers and as many attachment ids to let go of.
            { MAGIC_SYNC_COMPACT_COMMIT, MAGIC_SYNC_COMPACT_COMMIT_RESPONSE, 1024 * KiB,          Access::LoggedIn, on<&SyncHandler::handleCompactCommit> },
            // One catch-up payload: 256 KiB, in base64, and its pair id.
            { MAGIC_SYNC_PEER_MSG,       0,                                  352 * KiB,           Access::LoggedIn, on<&SyncHandler::handlePeerMessage> },
        };
    };

    /** @brief Ends every catch-up a connection that is ending was part of; the other sides are told. */
    void syncConnectionClosed(SocketType socket);

    /** @brief Ends every catch-up of an account, telling both sides: for Start over. */
    void endAccountSyncPeers(uint64_t userId, const QString& reason);

    /**
     * @brief Takes the account's pin stripe: every change to its sync log's pins runs under it, from MongoDB to SQL and back.
     *
     * A pin is kept in two stores without a shared transaction (MongoDB's
     * syncPins, SQL's sync_log_pins); an append, a commit, the history
     * switch, Start over and the sweep each hold this across both, so they
     * never interleave for one account. Lock order: taken first, before the
     * account's database transaction and any MongoDB call, never while
     * holding ctx.state.mutex, the relay's lock or another stripe; nothing
     * is sent to a connection while it is held.
     *
     * @param userId The account.
     * @return The held lock.
     */
    std::unique_lock<std::mutex> lockSyncPins(uint64_t userId);

    /**
     * @brief Lets go in MongoDB of the files among @p ids that the account's sync log holds no pin for.
     *
     * The caller holds lockSyncPins(userId) and has written SQL first. A
     * file sync_log_pins still holds stays kept; when SQL cannot be asked,
     * nothing is let go of and the sweep comes back to it.
     */
    void releaseSyncPins(ServerContext& ctx, uint64_t userId, const QStringList& ids);

    /**
     * @brief The periodic sweep: lapsed compactions' pages go, and MongoDB keeps no file for a log that holds no pin for it.
     *
     * Runs on the retention sweep's thread; takes each account's pin stripe in turn.
     */
    void sweepSyncLog(ServerContext& ctx);

}
