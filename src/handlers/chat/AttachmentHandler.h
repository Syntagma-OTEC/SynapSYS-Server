/**
 * @file AttachmentHandler.h
 * @brief Chunked upload and download of attachment blobs.
 * @author SashexSRB
 *
 * An upload is announced, then sent in order in fixed-size chunks, each one
 * acknowledged. Every chunk is written to the database as it arrives, so
 * a file of any size costs one chunk of memory, and the record naming the
 * file is written only once the last has arrived: until then nothing can
 * fetch it. An upload abandoned halfway, or left by a client that goes, has
 * its chunks deleted; if the server itself stops first, they expire.
 *
 * How large a file may be is the operator's to say, MAX_ATTACHMENT_MB in
 * the .env, 25 MB if unset; clients are told at login.
 *
 * What is stored is opaque: every blob is encrypted by its uploader under a
 * key only the message naming it carries. So what this enforces is who may
 * store, who may fetch, and how much, never what the bytes are.
 *
 * A channel file may be fetched by anyone logged in who knows its id, which is
 * random and only ever written inside a message's encrypted text; until that
 * message is sent, only its uploader. A DM file only by its recipient, and it
 * is deleted as soon as they say they have it.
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

    /**
     * @brief The largest file this server takes, from MAX_ATTACHMENT_MB.
     *
     * Read once. It is what clients are told at login, and it is the size of
     * the file itself: what encryption adds on top is allowed for by
     * maxAttachmentBlobBytes().
     *
     * @return Bytes.
     */
    qint64 maxAttachmentFileBytes();

    /**
     * @brief The largest blob: the largest file and what encrypting it adds.
     *
     * Generous rather than exact, a thousandth of the file and a few KB,
     * so the server need not know how a client seals its files.
     *
     * @return Bytes.
     */
    qint64 maxAttachmentBlobBytes();

    /** @brief The most stored attachment bytes one account may hold, in MB, when the .env does not say. */
    inline constexpr int kDefaultMaxAttachmentStorageMb = 2048;

    /**
     * @brief The most one account may have stored at once, from MAX_ATTACHMENT_STORAGE_MB.
     *
     * Sent files and parked ones together: without a bound, one account with
     * a file permission fills the operator's disk at the upload limit's pace.
     *
     * @return Bytes.
     */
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

        /**
         * @brief Announces an upload and hands out its id.
         *
         * Refused if it is too large, if this user has too many waiting
         * already, or for a DM file, if the pair has no accepted session or
         * the recipient could not collect it: offline with the mailbox off,
         * or with too much parked for them. Scope "hub": a file for a
         * post in a Plexus Hub, as plexus/hubs/PlexusHubs.h uploadAllowed() says.
         */
        void handleBegin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Takes the next chunk of an upload, and records the file once the last is in.
         *
         * Chunks must come in order and at the announced size; anything else
         * abandons the upload.
         */
        void handleChunk(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Serves one chunk of a stored attachment to someone allowed to have it.
         *
         * With hostFp and hub, a hub's file: checked and served by the hub's host, through this server for a
         * hub hosted elsewhere (answered when the host's pieces are in).
         */
        void handleFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Deletes an attachment nobody needs any more.
         *
         * A DM file, by its recipient once they hold it or by its sender;
         * an unsent channel upload, or one still arriving, by its uploader.
         */
        void handleRelease(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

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
            uint64_t toLinkId = 0;     ///< for a person on a linked server, the link it is pushed over; 0 otherwise.
            uint64_t toRemoteUser = 0; ///< And the person there.
            QString  hub;              ///< a hub's file: the hub (toLinkId: the link to its host, 0 for one hosted here).
            std::shared_ptr<crypto_generichash_state> hash;   ///< A hub's file: BLAKE2b-256 of the chunks so far (they come in order).
            bool     hubReserved = false; ///< A hub hosted here kept room for it (PlexusHubs::uploadAllowed()); given back when it ends.
        };

        /**
         * @brief ATTACH_BEGIN {scope: "dm", toServer, toUserId}: a file for a person on a linked server.
         *
         * Kept here for the sender's other devices and pushed with the
         * message that names it; the limit is the lower of both servers'
         * and a quarter of the link's queue.
         *
         * @return false with @p code set when it is refused.
         */
        bool beginRemote(const QJsonObject& obj, Client& client, Upload& upload, const char** code);

        /** @brief ATTACH_FETCH {attachmentId, index, hostFp, hub}: a hub's file, from the store here or from its host. */
        void fetchHubFile(const QJsonObject& obj, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Drops an unfinished upload and deletes what arrived of it. */
        void abandon(const QString& id);

        /** @brief Drops every upload of this connection's that has gone quiet. */
        void expireIdle();

        /**
         * @brief Adds to, or takes from, what one user has announced across every connection.
         * @param owner The user.
         * @param delta Bytes, negative to give back.
         * @return The user's total after the change.
         */
        static qint64 adjustAnnounced(uint64_t owner, qint64 delta);

        /** @brief Whether a user has a live connection that shows as connected: one that is Invisible does not count. */
        bool isOnline(uint64_t userId);

        /** @brief Shared server context. */

        /** @brief This connection's unfinished uploads, by attachment id. */
        QHash<QString, Upload> uploads_;

        /**
         * @brief Reflex files this connection was let fetch lately, and until when: a video is fetched a chunk at a
         *        time, and where it was shown is asked once for it rather than once per chunk.
         */
        QHash<QString, qint64> reflexAllowed_;

        /** @brief Page files this connection was let fetch lately, and until when: a chunk at a time, but rights asked once. */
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
