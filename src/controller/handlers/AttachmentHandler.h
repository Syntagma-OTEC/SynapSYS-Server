/**
 * @file AttachmentHandler.h
 * @brief Chunked upload and download of attachment blobs.
 * @author SashexSRB
 *
 * An upload is announced, sent in order in fixed-size chunks, each one
 * acknowledged, and stored in one go once the last arrives, so the database
 * never holds half a file. Until then it lives in this connection's memory,
 * bounded per connection and across the server, and it goes with the
 * connection if the client leaves halfway.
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

#include "../../model/ServerContext.h"
#include "../../network/SecureLayer.h"

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QVector>
#include <atomic>
#include <mutex>
#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    using SocketType = int;

    /** @brief Bytes per chunk, both ways. The last chunk of a blob may be shorter. */
    inline constexpr int kAttachmentChunkBytes = 256 * 1024;

    /** @brief Largest blob: a 10 MB image plus its nonce and tag. */
    inline constexpr qint64 kMaxAttachmentBytes = 10ll * 1024 * 1024 + 64;

    /** @brief Most attachments one message may name. */
    inline constexpr int kMaxAttachmentsPerMessage = 10;

    /**
     * @class AttachmentHandler
     * @brief Begins, receives, serves and releases attachments for one connection.
     */
    class AttachmentHandler {
    public:
        /**
         * @brief Constructs the handler.
         * @param context Shared server state, databases and services.
         */
        explicit AttachmentHandler(ServerContext& context);

        /** @brief Gives back the memory of any upload left unfinished. */
        ~AttachmentHandler();

        AttachmentHandler(const AttachmentHandler&) = delete;
        AttachmentHandler& operator=(const AttachmentHandler&) = delete;

        /**
         * @brief Announces an upload and hands out its id.
         *
         * Refused if it is too large, if this user has too many waiting
         * already, or for a DM file, if the pair has no accepted session or
         * the recipient could not collect it: offline with the mailbox off,
         * or with too much parked for them.
         */
        void handleBegin(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Takes the next chunk of an upload, storing the whole once complete.
         *
         * Chunks must come in order and at the announced size; anything else
         * abandons the upload.
         */
        void handleChunk(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Serves one chunk of a stored attachment to someone allowed to have it. */
        void handleFetch(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Deletes an attachment nobody needs any more.
         *
         * A DM file, by its recipient once they hold it or by its sender;
         * an unsent channel upload, or one still arriving, by its uploader.
         */
        void handleRelease(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /**
         * @brief Whether a string has the shape of an attachment id.
         * @param id The candidate.
         * @return true for 32 lowercase hex characters.
         */
        static bool isAttachmentId(const QString& id);

    private:
        /**
         * @struct Upload
         * @brief An upload whose chunks are still arriving.
         */
        struct Upload {
            bool     dm = false;       ///< A DM file rather than a channel one.
            uint64_t recipient = 0;    ///< For a DM file, who it is for.
            uint64_t owner = 0;        ///< Who is sending it.
            qint64   size = 0;         ///< Announced size.
            qint64   received = 0;     ///< Bytes that have actually arrived.
            int      chunkCount = 0;   ///< How many chunks that makes.
            qint64   lastChunkMs = 0;  ///< When the last chunk came, for the idle limit.
            QVector<QByteArray> chunks; ///< What has arrived, in order.
        };

        /** @brief Drops an unfinished upload and gives its memory back. */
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

        /** @brief Whether a user has a live connection. */
        bool isOnline(uint64_t userId);

        /** @brief Shared server context. */
        ServerContext& ctx;

        /** @brief This connection's unfinished uploads, by attachment id. */
        QHash<QString, Upload> uploads_;

        /** @brief Bytes actually held by every connection's unfinished uploads together. */
        static std::atomic<qint64> stagedBytes_;

        /** @brief Bytes announced per user across every connection, and its lock. */
        static QHash<uint64_t, qint64> announcedByUser_;
        static std::mutex announcedMutex_;
    };

}
