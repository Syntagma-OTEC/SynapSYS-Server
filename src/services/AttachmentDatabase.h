/**
 * @file AttachmentDatabase.h
 * @brief Stores attachment blobs in MongoDB, in chunks.
 * @author SashexSRB
 *
 * Every blob arrives encrypted under a key the server never sees, so nothing
 * here can tell an image from noise, and nothing tries to. What is stored is
 * who uploaded it, who may fetch it, how long it lives, and the bytes.
 *
 * Two collections, the same split GridFS makes: one document per attachment
 * and one per chunk, so fetching chunk n reads one document and no chunk is
 * near the 16 MB document limit. Both carry an expiry that a TTL index acts on:
 * a channel upload that never gets sent, or a DM file its recipient never
 * collects, disappears on its own. Sending a channel message clears the expiry
 * of the files it names; they live until that message is deleted.
 */

#pragma once

#include <mongocxx/pool.hpp>

#include <QByteArray>
#include <QDateTime>
#include <QString>
#include <QVector>
#include <memory>
#include <optional>
#include <string>

namespace synapsys::services {

    /**
     * @struct AttachmentRecord
     * @brief One stored attachment, without its bytes.
     */
    struct AttachmentRecord {
        QString  id;              ///< 32 hex characters, chosen at random.
        uint64_t owner = 0;       ///< Who uploaded it.
        bool     dm = false;      ///< A DM file, only for its recipient; otherwise a channel file.
        uint64_t recipient = 0;   ///< For a DM file, the only account that may fetch it.
        qint64   size = 0;        ///< Blob size in bytes.
        int      chunkCount = 0;  ///< How many chunks it is stored in.
        uint64_t messageId = 0;   ///< The channel message it belongs to, 0 until sent.
        QDateTime expiresAt;      ///< When it goes if nothing keeps it; invalid once kept.
    };

    /**
     * @class AttachmentDatabase
     * @brief The attachment and chunk collections.
     */
    class AttachmentDatabase {
    public:
        /**
         * @brief Connects with the message database's settings and ensures the indexes.
         * @throws std::runtime_error if the .env cannot be read.
         */
        AttachmentDatabase();

        /**
         * @brief Stores a whole attachment.
         *
         * The chunks go in first and the record last, so a half-written
         * attachment is never visible to a fetch.
         *
         * @param record What to store; its id must be unused.
         * @param chunks The bytes, in order.
         * @return false if the write failed; nothing is left behind if so.
         */
        bool store(const AttachmentRecord& record, const QVector<QByteArray>& chunks);

        /**
         * @brief Looks an attachment up.
         * @param id Its id.
         * @return The record, or nothing if there is none or it has expired.
         */
        std::optional<AttachmentRecord> find(const QString& id);

        /**
         * @brief One chunk of an attachment.
         * @param id The attachment.
         * @param index Which chunk, from 0.
         * @return Its bytes, empty if there is no such chunk.
         */
        QByteArray chunk(const QString& id, int index);

        /**
         * @brief Whether every id names one of this user's unsent channel uploads.
         * @param ids The attachments a message is about to name.
         * @param owner The message's author.
         * @return true if all of them do.
         */
        bool areUnsentChannelUploads(const QVector<QString>& ids, uint64_t owner);

        /**
         * @brief Ties channel uploads to the message that names them, so they no longer expire.
         * @param ids The attachments.
         * @param owner Their uploader, who is the message's author.
         * @param messageId The message.
         */
        void bindToMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId);

        /**
         * @brief Deletes the files that belong to these messages.
         * @param messageIds The messages being deleted.
         * @return How many attachments went.
         */
        int removeForMessages(const QVector<uint64_t>& messageIds);

        /**
         * @brief Deletes one attachment and its chunks.
         * @param id The attachment.
         */
        void remove(const QString& id);

        /**
         * @brief Deals with the files of a deleted account.
         *
         * Direct-message files it sent or was to receive go, since the other
         * end of each is a mailbox that went with the account, and so do
         * uploads it never sent. Files on channel messages stay with their
         * messages; with @p anonymize they no longer name who uploaded them.
         *
         * @param userId The deleted account.
         * @param anonymize Whether kept channel files are reassigned.
         * @param anonymousId The uploader they are given.
         * @return How many files went.
         */
        int purgeOwner(uint64_t userId, bool anonymize, uint64_t anonymousId);

        /**
         * @brief How many uploads of this user's are waiting, unsent or uncollected.
         * @param owner The uploader.
         * @return The count.
         */
        int pendingCountForOwner(uint64_t owner);

        /**
         * @brief How many DM files are parked for one recipient.
         * @param recipient The account they are for.
         * @return The count.
         */
        int parkedCountForRecipient(uint64_t recipient);

    private:
        /** @brief Creates the TTL and lookup indexes; harmless when they exist. */
        void ensureIndexes();

        std::unique_ptr<mongocxx::pool> pool_;
        std::string dbName_;
    };
}
