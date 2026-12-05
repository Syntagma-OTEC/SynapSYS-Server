/**
 * @file AttachmentHandler.h
 * @brief Chunked upload and download of attachment blobs.
 * @author SashexSRB
 *
 * The record is written after the last chunk, so nothing fetches a file before; abandoned chunks are deleted or expire.
 * Blobs are opaque, keyed only in the naming message. A channel file goes only to those who see its channel, album
 * or page (until sent, its uploader only); a DM file only to its recipient, deleted once they have it.
 */

#pragma once

#include <sodium.h>

#include <memory>

#include "src/handlers/base/FrameHandler.h"
#include "src/shared/SecureLayer.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>
#include <mutex>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief Bytes per chunk, both ways. The last chunk of a blob may be shorter. */
    inline constexpr int kAttachmentChunkBytes = 256 * 1024;

    /** @brief The largest file, in MB, when the .env does not say. */
    inline constexpr int kDefaultMaxAttachmentMb = 25;

    /** @brief The most MAX_ATTACHMENT_MB is taken to mean, whatever it says. */
    inline constexpr int kMaxAttachmentMbCeiling = 4096;

    /** @brief The largest file in bytes, from MAX_ATTACHMENT_MB, read once and told to clients at login; encryption overhead not included. */
    qint64 maxAttachmentFileBytes();

    /** @brief The largest blob in bytes: the largest file plus a generous allowance, so the server need not know how clients seal. */
    qint64 maxAttachmentBlobBytes();

    /** @brief The most stored attachment bytes one account may hold, in MB, when the .env does not say. */
    inline constexpr int kDefaultMaxAttachmentStorageMb = 2048;

    /** @brief Bytes one account may have stored, sent and parked, from MAX_ATTACHMENT_STORAGE_MB; else one fills the disk. */
    qint64 maxAttachmentStorageBytes();

    /** @brief Most attachments one message may name. */
    inline constexpr int kMaxAttachmentsPerMessage = 10;

    /** @brief Begins, receives, serves and releases attachments for one connection. */
    class AttachmentHandler : public FramesOf<AttachmentHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief Deletes what arrived of any upload left unfinished. */
        ~AttachmentHandler();

        AttachmentHandler(const AttachmentHandler&) = delete;
        AttachmentHandler& operator=(const AttachmentHandler&) = delete;

        /** @brief Announces an upload, handing out its id; refused when too large, too many wait, or a DM file nobody could collect. */
        void handleBegin(ClientRequest& r);

        /** @brief Takes the next chunk, recording the file after the last; one out of order or off the announced size abandons the upload. */
        void handleChunk(ClientRequest& r);

        /** @brief Serves one chunk of an attachment to someone allowed it; a hub's file (hostFp, hub) is its host's to check and serve. */
        void handleFetch(ClientRequest& r);

        /** @brief Deletes an attachment nobody needs: a DM file by its sender or its recipient once held; an unsent upload by its uploader. */
        void handleRelease(ClientRequest& r);

        /** @brief Whether a string has the shape of an attachment id. @return true for 32 lowercase hex characters. */
        static bool isAttachmentId(const QString& id);

    private:
        /** @brief An upload whose chunks are still arriving. */
        struct Upload {
            bool     dm = false;       ///< A DM file rather than a channel one.
            uint64_t recipient = 0;    ///< For a DM file, who it is for.
            QString  ownerDevice;      ///< For a DM file, the device sending it.
            QStringList devices;       ///< For a DM file, the devices that may fetch it, "<userId>:<deviceId>".
            uint64_t owner = 0;        ///< Who is sending it.
            qint64   size = 0;         ///< Announced size.
            int      received = 0;     ///< Chunks stored so far, which is the index of the next.
            int      chunkCount = 0;   ///< How many chunks that makes.
            qint64   lastChunkMs = 0;  ///< When the last chunk came, for the idle limit.
            uint64_t toLinkId = 0;     ///< For a person on a linked server, the link it is pushed over; 0 otherwise.
            uint64_t toRemoteUser = 0; ///< And the person there.
            QString  hub;              ///< A hub's file: the hub (toLinkId: the link to its host, 0 for one hosted here).
            std::shared_ptr<crypto_generichash_state> hash;   ///< A hub's file: BLAKE2b-256 of the chunks so far (they come in order).
            bool     hubReserved = false; ///< A hub hosted here kept room for it (PlexusHubs::uploadAllowed()); given back when it ends.
        };

        /** @brief ATTACH_BEGIN {scope: "dm", toServer, toUserId}: limited to the lower of both servers' and a quarter of the link's queue. @return false once refused. */
        bool beginRemote(ClientRequest& r, Upload& upload);

        /** @brief ATTACH_FETCH {attachmentId, index, hostFp, hub}: a hub's file, from the store here or from its host. */
        void fetchHubFile(ClientRequest& r);

        /** @brief Drops an unfinished upload and deletes what arrived of it. */
        void abandon(const QString& id);

        /** @brief Drops every upload of this connection's that has gone quiet. */
        void expireIdle();

        /** @brief Adds to what one user has announced across every connection; @p delta: negative to give back. @return The new total. */
        static qint64 adjustAnnounced(uint64_t owner, qint64 delta);

        /** @brief Whether a user has a live connection that shows as connected: one that is Invisible does not count. */
        bool isOnline(uint64_t userId);

        /** @brief This connection's unfinished uploads, by attachment id. */
        QHash<QString, Upload> uploads_;

        /** @brief Reflex files this connection may fetch, and until when: rights are checked once, not per chunk. */
        QHash<QString, qint64> reflexAllowed_;

        /** @brief Page files this connection may fetch, and until when: rights are checked once, not per chunk. */
        QHash<QString, qint64> pageAllowed_;

        /** @brief Bytes announced per user across every connection, and its lock. */
        static QHash<uint64_t, qint64> announcedByUser_;
        static std::mutex announcedMutex_;

    public:
        static constexpr FrameSpec kFrames[] = {
            { MAGIC_ATTACH_BEGIN,   MAGIC_ATTACH_BEGIN_RESPONSE, kAnyBody,  Access::LoggedIn, on<&AttachmentHandler::handleBegin> },
            { MAGIC_ATTACH_FETCH,   MAGIC_ATTACH_FETCH_RESPONSE, kAnyBody,  Access::LoggedIn, on<&AttachmentHandler::handleFetch> },
            { MAGIC_ATTACH_RELEASE, 0,                           kAnyBody,  Access::LoggedIn, on<&AttachmentHandler::handleRelease> },
            // One kAttachmentChunkBytes chunk, in base64, and its id and index.
            { MAGIC_ATTACH_CHUNK,   MAGIC_ATTACH_CHUNK_RESPONSE, 512 * KiB, Access::LoggedIn, on<&AttachmentHandler::handleChunk> },
        };
    };

}
