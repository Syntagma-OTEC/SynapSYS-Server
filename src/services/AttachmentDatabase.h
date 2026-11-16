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
 * near the 16 MB document limit. Chunks are written as they arrive and the
 * attachment's own document last, so a file is fetchable only once whole. Both carry an expiry that a TTL index acts on:
 * a channel upload that never gets sent, or a DM file its recipient never
 * collects, disappears on its own. Sending a channel message clears the expiry
 * of the files it names; they live until that message is deleted.
 *
 * A reflex's pictures and videos are shown by many messages, so they belong to
 * the reflex instead: held while it, or one of its kept versions, names them,
 * and kept after that while a message still shows them. A third collection,
 * of uses, says which messages show them and in which channels, which is also
 * who may fetch them.
 */

#pragma once

#include <mongocxx/pool.hpp>

#include <QByteArray>
#include <QDateTime>
#include <QSet>
#include <QString>
#include <QStringList>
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
        bool     dm = false;      ///< A DM file, only for its recipient's devices; otherwise a channel file.
        uint64_t recipient = 0;   ///< For a DM file, the account it is for.
        QString  ownerDevice;     ///< For a DM file, the device that uploaded it, which may withdraw it.
        QStringList devices;      ///< For a DM file, the devices that may fetch it, each "<userId>:<deviceId>": the recipient's and the sender's others.
        QStringList fetched;      ///< Of those, the ones that have released it; it goes when every one has.
        qint64   size = 0;        ///< Blob size in bytes.
        int      chunkCount = 0;  ///< How many chunks it is stored in.
        uint64_t messageId = 0;   ///< The channel message it belongs to, 0 until sent.
        uint64_t reflexId = 0;    ///< The reflex whose posts show it; 0 for any other file.
        uint64_t albumId = 0;     ///< The media album whose cover it is; 0 for any other file.
        QDateTime expiresAt;      ///< When it goes if nothing keeps it; invalid once kept.
        QList<uint64_t> syncPins; ///< For a DM file, the accounts whose sync log keeps it: not deleted, and not expiring, while any does.

        // 17g-3: files that cross a Plexus link. A file for a person on a linked server is uploaded here (toLinkId,
        // toRemoteUser; recipient 0; devices the sender's others) and pushed with its message; one pushed here from a
        // linked server is parked for its recipient under a derived id (fromLinkId, fromRemoteUser; owner 0).
        uint64_t toLinkId = 0;        ///< The link it goes over; 0 for a file that stays here.
        uint64_t toRemoteUser = 0;    ///< The person there it is for.
        QStringList pushedFor;        ///< The sends (base64 sendIds) it was pushed with and no delivery was heard of yet.
        bool pushDelivered = false;   ///< A send it was pushed with was delivered: it goes once the sender's devices have it.
        uint64_t fromLinkId = 0;      ///< The link it came over; 0 for a file uploaded here.
        uint64_t fromRemoteUser = 0;  ///< The person there who sent it.

        // 17g-6b: files of Plexus Hubs (scope "hub"). On a hub's host: uploaded there by a member of its own (owner,
        // hubFp this server) or parked from a linked server under its derived id (fromLinkId, owner 0), and bound to the
        // post that names it (hubPost). On a member's home server for a hub hosted elsewhere: an upload waiting for the
        // act that names it (toLinkId = the link to the host), queued with that act and deleted here then.
        QString hub;                  ///< The hub it is for; empty for any other file.
        QString hubFp;                ///< On the host: the author's server (64 lower-case hex digits).
        uint64_t hubUser = 0;         ///< On the host: the author's account there.
        QString hash;                 ///< BLAKE2b-256 of the blob, lower-case hex (hub files).
        QString hubPost;              ///< On the host: the post it is on; empty until an act names it.
        QString hubChannel;           ///< On the host: that post's channel.
    };

    /** @brief How long a DM file waits for its devices, from its upload, unless a sync log keeps it. */
    inline constexpr qint64 kDmFileLifetimeSecs = 30ll * 24 * 60 * 60;

    /** @brief What pinForAccount() did. */
    enum class PinResult {
        Added,   ///< The account keeps it now.
        Already, ///< The account kept it already.
        Gone,    ///< No such DM file, or it could not be written.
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
         * @brief Stores one chunk of an upload still arriving.
         *
         * Invisible to a fetch until finish() writes the record. The expiry
         * is for a chunk nobody comes back for, one of an upload the server
         * stopped in the middle of.
         *
         * @param id The attachment.
         * @param index Which chunk, from 0.
         * @param data Its bytes.
         * @param orphanedAt When it goes if the upload is never finished.
         * @return false if the write failed.
         */
        bool putChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt);

        /**
         * @brief Writes the record of an upload whose chunks are all stored, which makes it fetchable.
         *
         * The chunks take the record's expiry, so they live exactly as long as it does.
         *
         * @param record What was uploaded; its id must be unused.
         * @return false if the write failed; the chunks are deleted if so.
         */
        bool finish(const AttachmentRecord& record);

        /**
         * @brief Deletes the chunks of an upload that will not be finished.
         * @param id The attachment.
         */
        void discard(const QString& id);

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
         *
         * Each is claimed only if no message has it yet, and all of them or
         * none count: two messages sent at once naming one blob cannot both
         * take it.
         *
         * @param ids The attachments.
         * @param owner Their uploader, who is the message's author.
         * @param messageId The message.
         * @return false if any id was not this owner's unsent channel upload.
         */
        bool bindToMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId);

        /**
         * @brief Moves what is bound to @p from over to @p to: a scheduled post's files to the message it becomes.
         * @return false if the write failed.
         */
        bool rebindMessage(uint64_t from, uint64_t to);

        /**
         * @brief Whether every id is one a reflex may show: already its own, or one of the saver's unsent channel uploads.
         * @param ids The blobs its definition names.
         * @param saver Who is saving it.
         * @param reflexId The reflex.
         * @return true if all of them are.
         */
        bool areShowableByReflex(const QVector<QString>& ids, uint64_t saver, uint64_t reflexId);

        /**
         * @brief Gives the saver's unsent uploads among @p ids to the reflex, held, so they no longer expire.
         *
         * Those it already has stay as they are. The filter is the check, as
         * in bindToMessage(): an upload a message took meanwhile is not taken.
         *
         * @param ids The blobs its definition names.
         * @param saver Who saved it.
         * @param reflexId The reflex.
         * @return false if any id is now neither the reflex's nor taken by it.
         */
        bool takeForReflex(const QVector<QString>& ids, uint64_t saver, uint64_t reflexId);

        /**
         * @brief Says which of a reflex's blobs it still holds, and deletes those it does not that no message shows.
         * @param reflexId The reflex.
         * @param held What its definition and its kept versions name; empty once it is deleted.
         */
        void setHeldByReflex(uint64_t reflexId, const QSet<QString>& held);

        /**
         * @brief Writes down that a message shows a reflex's blobs, which keeps them and lets its readers fetch them.
         * @param ids The blobs.
         * @param channelId Where it is.
         * @param messageId The message.
         * @return false if the write failed.
         */
        bool noteShown(const QVector<QString>& ids, uint64_t channelId, uint64_t messageId);

        /**
         * @brief Lets one person fetch a reflex's blobs it answered them with, in words only they see; keeps nothing.
         * @param ids The blobs.
         * @param userId Who was answered.
         */
        void grantTo(const QVector<QString>& ids, uint64_t userId);

        /**
         * @brief Whether a reflex once answered this person with this blob.
         * @param id The blob.
         * @param userId Who asks for it.
         * @return true if it did.
         */
        bool isGrantedTo(const QString& id, uint64_t userId);

        /**
         * @brief The channels a reflex's blob has been shown in.
         * @param id The blob.
         * @return Them, each once.
         */
        QVector<uint64_t> channelsShowing(const QString& id);

        /**
         * @brief How many bytes of blobs one account has stored, sent or waiting.
         *
         * Not those a sync log keeps: they count against the cap of each log that keeps them.
         *
         * @param owner The uploader.
         * @return The sum of their sizes.
         */
        qint64 bytesStoredForOwner(uint64_t owner);

        /**
         * @brief Deletes the files that belong to these messages, and lets go of the reflex blobs they showed.
         * @param messageIds The messages being deleted.
         * @return How many attachments went.
         */
        int removeForMessages(const QVector<uint64_t>& messageIds);

        /**
         * @brief Gives one of the owner's unsent channel uploads to a media album, as its cover, so it no longer expires.
         * @return false if it was not this owner's unsent channel upload.
         */
        bool bindToAlbum(const QString& id, uint64_t owner, uint64_t albumId);

        /** @brief Deletes the covers of these albums. */
        void removeForAlbums(const QVector<uint64_t>& albumIds);

        /**
         * @brief How many files message @p messageId holds; with @p ids, only those among them that @p owner uploaded for it.
         */
        int countOfMessage(uint64_t messageId, const QVector<QString>& ids = {}, uint64_t owner = 0);

        /** @brief The files message (or docs page) @p messageId holds, by id; records that fail their seal left out. */
        QVector<QString> filesOfMessage(uint64_t messageId);

        /**
         * @brief Deletes the owner's files among @p ids that belong to message @p messageId: what an edit of theirs let go of.
         * @return How many went.
         */
        int removeOwnedOfMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId);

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
         * uploads it never sent; but a DM file another account's sync log
         * keeps stays, and only this account's hold on it goes. Files on channel messages stay with their
         * messages; with @p anonymize they no longer name who uploaded them.
         *
         * @param userId The deleted account.
         * @param anonymize Whether kept channel files are reassigned.
         * @param anonymousId The uploader they are given.
         * @return How many files went.
         */
        int purgeOwner(uint64_t userId, bool anonymize, uint64_t anonymousId);

        /**
         * @brief Deletes the records past their expiresAt, telling the anchor; every few minutes.
         *
         * Records are sealed, so no TTL index deletes them; their chunks keep
         * one, with the same time. Lookups skip expired records meanwhile.
         *
         * @return How many went.
         */
        int sweepExpired();

        /**
         * @brief How many uploads of this user's are waiting, unsent or uncollected.
         * @param owner The uploader.
         * @return The count.
         */
        int pendingCountForOwner(uint64_t owner);

        /**
         * @brief How many DM files are parked for one recipient.
         * @param recipient The account they are for.
         * @param sender Only those from this account; 0 for everyone's.
         * @return The count.
         */
        int parkedCountForRecipient(uint64_t recipient, uint64_t sender = 0);

        /**
         * @brief Keeps a DM file for an account's sync log: past the deletion after every device has it, and past its expiry.
         *
         * Whether the account may keep it (a file it sent or received) is the
         * caller's to check first.
         *
         * @param id The file.
         * @param userId The account.
         */
        PinResult pinForAccount(const QString& id, uint64_t userId);

        /**
         * @brief Lets go of DM files an account's sync log kept.
         *
         * A file nobody keeps any more goes at once if every device it was for
         * has it, or if its lifetime from its upload is over; otherwise it
         * expires at the end of that lifetime again.
         *
         * @param ids The files.
         * @param userId The account.
         * @param lifetimeSecs How long a DM file waits for its devices, from its upload.
         */
        void unpinForAccount(const QStringList& ids, uint64_t userId, qint64 lifetimeSecs);

        /**
         * @brief A page of the DM files some sync log keeps, by id, those whose record carries its seal.
         *
         * For the sync log's sweep, which checks each against the accounts' pins in SQL.
         *
         * @param afterId Only ids past this one; empty for the first page.
         * @param limit Most records looked at.
         * @param last Set to the last id looked at when there may be more; empty once the end is reached.
         * @return The records, with their syncPins.
         */
        QVector<AttachmentRecord> syncPinnedFiles(const QString& afterId, int limit, QString* last);

        /**
         * @brief Deletes one attachment and its chunks, unless a sync log keeps it.
         * @param id The attachment.
         * @return true if it went.
         */
        bool removeUnlessPinned(const QString& id);

        /**
         * @brief Notes that one of a DM file's devices has it, and deletes the file once every one has, unless a sync log keeps it.
         * @param id The file.
         * @param device The device, "<userId>:<deviceId>"; must be one of the file's.
         * @return true if the file is gone now.
         */
        bool releaseByDevice(const QString& id, const QString& device);

        // --- Files across Plexus links (17g-3) ---------------------------------------------------------

        /**
         * @brief Stores one chunk of a file pushed from a linked server, under its parked id; storing it again is no error.
         * @param linkId The link it came over, and @p remoteUser the sender there: what purgeRemote() finds it by.
         */
        bool putRemoteChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt, uint64_t linkId,
                            uint64_t remoteUser, uint64_t recipient);

        /** @brief What files pushed from linked servers hold now, finished or not, as their stored chunks say. */
        struct RemoteUsage {
            qint64 linkBytes = 0;       ///< Bytes stored from the link.
            int remoteFiles = 0;        ///< Files stored from that person over the link.
            int recipientFiles = 0;     ///< Files stored from any link for the recipient.
            bool ok = false;            ///< false: the store did not answer (callers refuse).
        };

        /** @return The usage of @p linkId, of @p remoteUser over it, and of every link's files for @p recipient. */
        RemoteUsage remoteUsage(uint64_t linkId, uint64_t remoteUser, uint64_t recipient);

        /** @return How many local DM files (not pushed from a link) are parked for @p recipient and not expired. */
        int parkedLocalCountForRecipient(uint64_t recipient);

        /** @brief Sets the life of parked files @p ids (records and chunks) to @p until: 30 days once their message is held. */
        bool extendParked(const QStringList& ids, const QDateTime& until);

        /** @return Whether chunk @p index of @p id is stored. */
        bool hasChunk(const QString& id, int index);

        /** @return How many chunks of @p id are stored. */
        int storedChunkCount(const QString& id);

        /** @return How many files from @p remoteUser over @p linkId are parked for @p recipient and not expired. */
        int parkedCountFromRemote(uint64_t recipient, uint64_t linkId, uint64_t remoteUser);


        /**
         * @brief Deletes what was pushed over @p linkId: parked files and chunks of unfinished ones; with @p remoteUser
         *        only that person's, with @p recipient only those for that member. A file a sync log keeps stays.
         * @return How many files went.
         */
        int purgeRemote(uint64_t linkId, uint64_t remoteUser = 0, uint64_t recipient = 0);

        /**
         * @brief Notes that the sender's uploads @p ids were pushed with send @p sendId: they now live for their devices,
         *        as a DM file does (kDmFileLifetimeSecs), and until a delivery of a send that carried them is heard of.
         * @return false if any of them could not be written.
         */
        bool markPushed(const QStringList& ids, uint64_t owner, const QString& sendId);

        /**
         * @brief A send of @p owner's over @p linkId was answered (delivered, refused or expired): it is no longer one the
         *        files wait for. A file goes once a send carrying it was delivered, no other send carrying it is still
         *        waiting, and every device of the sender has it; otherwise it is kept for a Retry until it expires.
         */
        void pushAnswered(uint64_t linkId, uint64_t owner, const QString& sendId, bool delivered);

        // --- Files of Plexus Hubs (17g-6b) --------------------------------------------------------------

        /**
         * @brief Bytes the records of hosted @p hub's files hold (bound or waiting). An unchecked sum, as bytesStoredForOwner():
         *        it only decides a bound. @return -1 when the store did not answer.
         */
        qint64 hubRecordBytes(const QString& hub);

        /** @brief Bytes of chunks parked for hosted @p hub whose file is not whole yet (a scan: for a periodic recount). -1 on failure. */
        qint64 hubLooseBytes(const QString& hub);

        /** @return The file size the parked chunks of @p id were stored for (the first chunk pins it); 0 for none; -1 on failure. */
        qint64 hubChunkSize(const QString& id);

        /** @return The bytes of @p id's stored chunks, summed; -1 on failure. */
        qint64 storedBytes(const QString& id);

        /**
         * @brief Stores one chunk of a file parked on a hub's host from a linked server; storing it again is no error. Not tied
         *        to the link (a hub's files stay with its posts whatever becomes of the link): it counts against the hub's
         *        files until the file is whole. @p size is the whole file's, as the first chunk said (kept on each chunk).
         */
        bool putHubChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt, const QString& hub, qint64 size);

        /**
         * @brief Binds the hub's files @p ids to post @p postId in @p channel: they no longer expire, and go with the post.
         *        A file bound to another post already is not taken.
         * @return false when any of them could not be bound (those bound by this call are left bound: unbindHubFiles()).
         */
        bool bindHubFiles(const QStringList& ids, const QString& hub, const QString& postId, const QString& channel);

        /** @brief Undoes bindHubFiles() for a post that could not be stored: they wait again (kUnsent life). */
        void unbindHubFiles(const QStringList& ids, const QString& hub, const QString& postId);

        /** @brief Deletes the hosted hub's files @p ids (an edit dropped them, or an act refused left them). @return How many went. */
        int removeHubFiles(const QString& hub, const QStringList& ids);

        /** @brief Deletes the hosted hub's files on these posts (deleted, removed). @return How many went. */
        int removeHubFilesOfPosts(const QString& hub, const QStringList& postIds);

        /** @brief Deletes the hosted hub's files on posts of @p channel (the channel goes). @return How many went. */
        int removeHubFilesOfChannel(const QString& hub, const QString& channel);

        /** @brief Deletes every file of hosted @p hub by member (@p fp, @p userId), bound or not. @return How many went. */
        int removeHubFilesBy(const QString& hub, const QString& fp, uint64_t userId);

        /** @brief Deletes every file of hosted @p hub, and the chunks of files parked for it that were never whole (close). */
        int removeHubFilesIn(const QString& hub);

        /** @return @p owner's uploads waiting here for an act in @p hub hosted over @p linkId (not expired, checked). */
        QVector<AttachmentRecord> hubUploadsOf(uint64_t owner, const QString& hub, uint64_t linkId);

        /**
         * @brief The hosted hub's files on posts, in id order after @p after (empty: from the first), at most @p limit: a move's
         *        copy (17g-6d). @param ok Set to whether the store answered.
         */
        QVector<AttachmentRecord> hubBoundFiles(const QString& hub, const QString& after, int limit, bool* ok);

        /** @return BLAKE2b-256 of @p id's blob read chunk by chunk (one in memory at a time), lower hex; empty if a chunk is missing. */
        QString hashOf(const QString& id, int chunkCount);

        /** @brief A linked server took a new key: hub files of its members go under its new fingerprint. */
        bool renameHubFp(const QString& oldFp, const QString& newFp);

    private:
        /** @brief Creates the chunks' TTL index and the lookup indexes, and drops the records' old TTL index; harmless when done. */
        void ensureIndexes();

        /**
         * @brief Deletes those of the blobs that no reflex holds and no message shows any more.
         * @param ids Reflex blobs that may have been let go.
         */
        void collectUnheld(const QVector<QString>& ids);

        std::unique_ptr<mongocxx::pool> pool_;
        std::string dbName_;
    };
}
