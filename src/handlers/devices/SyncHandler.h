/**
 * @file SyncHandler.h
 * @brief The sync log of an account's devices, and catch-up between them.
 * @author SashexSRB
 *
 * Entries are sealed and the server cannot read them; it numbers them, refuses duplicate message entries, keeps the
 * DM files they name and caps the log at MAX_SYNC_LOG_MB. Catch-up relays opaque payloads and stores nothing.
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

    /** @brief Magic::SyncAppend, _READ, _COMPACT_BEGIN, _COMPACT_COMMIT, _SET_ENABLED, _PEER_OFFER, _PEER_MSG and _PEER_END. */
    class SyncHandler : public FramesOf<SyncHandler> {
    public:
        explicit SyncHandler(ServerContext& context);

        /** @brief Appends {entries}, each answered on its own (its seq, or EXISTS, LOG_FULL, DISABLED, NO_COMPACTION, INVALID_FORMAT); past the cap the oldest pins go first. */
        void handleAppend(ClientRequest& r);

        /** @brief A page of entries after {after, max?}; upto is the last seq looked at, entries left out for a broken seal included. */
        void handleRead(ClientRequest& r);

        /** @brief Starts a compaction: one per account, its lease ten minutes from the start or the last page. */
        void handleCompactBegin(ClientRequest& r);

        /** @brief Replaces the entries up to {uptoSeq} by the compaction's pages at once, under fresh seqs past the log's end. */
        void handleCompactCommit(ClientRequest& r);

        /** @brief Sets the account's history switch {enabled}; off deletes every message entry and every pin. */
        void handleSetEnabled(ClientRequest& r);

        /** @brief Pairs this device with a sibling online {toDeviceId} for catch-up; thirty a minute per device. */
        void handlePeerOffer(ClientRequest& r);

        /** @brief Relays {pairId, payload?, ack?} to the paired device: eight unacknowledged each way, 256 KiB each, 4 GiB in all. */
        void handlePeerMessage(ClientRequest& r);

        /** @brief Ends one catch-up {pairId, reason?} of this connection's; the other side is told. */
        void handlePeerEnd(ClientRequest& r);

    private:
        /** @brief Whether the connection's device is in the account's list now, not only when it said hello. */
        bool stillListed(uint64_t userId, const QString& deviceId);

        sync::SyncStore store_;

    public:
        static constexpr FrameSpec kFrames[] = {
            // Sync log entries: up to 2.75 MiB sealed, in base64 beside their tags and pins.
            { Magic::SyncAppend,         Magic::SyncAppendResponse,         kLargestRequestBody, Access::LoggedIn, on<&SyncHandler::handleAppend> },
            // A sequence number and a count; nothing; a flag; a device id; a pair id and a reason.
            { Magic::SyncRead,           Magic::SyncReadResponse,           4 * KiB,             Access::LoggedIn, on<&SyncHandler::handleRead> },
            { Magic::SyncCompactBegin,  Magic::SyncCompactBeginResponse,  4 * KiB,             Access::LoggedIn, on<&SyncHandler::handleCompactBegin> },
            { Magic::SyncSetEnabled,    Magic::SyncSetEnabledResponse,    4 * KiB,             Access::LoggedIn, on<&SyncHandler::handleSetEnabled> },
            { Magic::SyncPeerOffer,     Magic::SyncPeerOfferResponse,     4 * KiB,             Access::LoggedIn, on<&SyncHandler::handlePeerOffer> },
            { Magic::SyncPeerEnd,       Magic::None,                       4 * KiB,             Access::LoggedIn, on<&SyncHandler::handlePeerEnd> },
            // A compaction's commit: up to 16,384 page numbers and as many attachment ids to let go of.
            { Magic::SyncCompactCommit, Magic::SyncCompactCommitResponse, 1024 * KiB,          Access::LoggedIn, on<&SyncHandler::handleCompactCommit> },
            // One catch-up payload: 256 KiB, in base64, and its pair id.
            { Magic::SyncPeerMsg,       Magic::None,                       352 * KiB,           Access::LoggedIn, on<&SyncHandler::handlePeerMessage> },
        };
    };

    /** @brief Ends every catch-up a connection that is ending was part of; the other sides are told. */
    void syncConnectionClosed(SocketType socket);

    /** @brief Ends every catch-up of an account, telling both sides: for Start over. */
    void endAccountSyncPeers(uint64_t userId, const QString& reason);

    /**
     * @brief Takes the account's pin stripe, held across both pin stores (no shared transaction) so pin changes never interleave.
     * Taken first: before the account's transaction and any MongoDB call, never under ctx.state.mutex, the relay's
     * lock or another stripe. Nothing is sent to a connection while it is held.
     */
    std::unique_lock<std::mutex> lockSyncPins(uint64_t userId);

    /**
     * @brief Lets go in MongoDB of the files among @p ids that the account's sync log holds no pin for.
     * The caller holds lockSyncPins(userId) and wrote SQL first; when SQL cannot be asked, nothing goes and the sweep returns.
     */
    void releaseSyncPins(ServerContext& ctx, uint64_t userId, const QStringList& ids);

    /** @brief The periodic sweep, on the retention thread: lapsed compaction pages and unpinned files go, one pin stripe at a time. */
    void sweepSyncLog(ServerContext& ctx);

}
