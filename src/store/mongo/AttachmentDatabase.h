/**
 * @file AttachmentDatabase.h
 * @brief Stores attachment blobs in MongoDB, in chunks: blobs are client-encrypted, the server sees only bytes.
 * @author SashexSRB
 *
 * Chunks are written first and the record last, so a file is fetchable only once whole. Unsent uploads and
 * uncollected DM files expire; a sent channel file lives until its message goes. A reflex's blobs live while
 * the reflex or a kept version names them, then while a message (a row in the uses collection) shows them.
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

    /** @brief One stored attachment, without its bytes. */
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

        // Plexus link files: one for a linked server is uploaded here (to*, recipient 0) and pushed with its message;
        // one pushed here is parked for its recipient under a derived id (from*, owner 0).
        uint64_t toLinkId = 0;        ///< The link it goes over; 0 for a file that stays here.
        uint64_t toRemoteUser = 0;    ///< The person there it is for.
        QStringList pushedFor;        ///< The sends (base64 sendIds) it was pushed with and no delivery was heard of yet.
        bool pushDelivered = false;   ///< A send it was pushed with was delivered: it goes once the sender's devices have it.
        uint64_t fromLinkId = 0;      ///< The link it came over; 0 for a file uploaded here.
        uint64_t fromRemoteUser = 0;  ///< The person there who sent it.

        // Hub files. On the host: a local member's upload or one parked from a link (owner 0), bound to its post.
        // On a member's home server: an upload waiting for its act (toLinkId = link to the host), deleted once queued.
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

    /** @brief The attachment and chunk collections. */
    class AttachmentDatabase {
    public:
        /** @brief Connects with the message database's settings and ensures the indexes. @throws std::runtime_error without a .env. */
        AttachmentDatabase();

        /** @brief Stores one chunk of an upload, unfetchable until finish(); @p orphanedAt: when it goes if never finished. */
        bool putChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt);

        /**
         * @brief Writes the record of a whole upload, making it fetchable; the chunks take its expiry.
         * @p record: its id must be unused. @return false if the write failed; the chunks are deleted then.
         */
        bool finish(const AttachmentRecord& record);

        /** @brief Deletes the chunks of an upload that will not be finished. */
        void discard(const QString& id);

        /** @brief Looks an attachment up. @return The record, or nothing if there is none or it has expired. */
        std::optional<AttachmentRecord> find(const QString& id);

        /** @brief One chunk of an attachment, from 0. @return Its bytes, empty if there is no such chunk. */
        QByteArray chunk(const QString& id, int index);

        /** @return Chunks [@p from, @p to) of an attachment joined; empty when one is missing. */
        QByteArray chunks(const QString& id, int from, int to);

        /** @brief Whether every id names one of @p owner's unsent channel uploads. */
        bool areUnsentChannelUploads(const QVector<QString>& ids, uint64_t owner);

        /**
         * @brief Ties channel uploads to the message that names them, so they no longer expire.
         * Each is claimed only if no message has it yet: two messages sent at once cannot both take one blob.
         * @return false if any id was not this owner's unsent channel upload.
         */
        bool bindToMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId);

        /** @brief Moves what is bound to @p from over to @p to: a scheduled post's files to the message it becomes. */
        bool rebindMessage(uint64_t from, uint64_t to);

        /** @brief Whether every id is one a reflex may show: already its own, or one of the saver's unsent channel uploads. */
        bool areShowableByReflex(const QVector<QString>& ids, uint64_t saver, uint64_t reflexId);

        /**
         * @brief Gives the saver's unsent uploads among @p ids to the reflex, held, so they no longer expire.
         * The filter is the check, as in bindToMessage(): an upload a message took meanwhile is not taken.
         * @return false if any id is now neither the reflex's nor taken by it.
         */
        bool takeForReflex(const QVector<QString>& ids, uint64_t saver, uint64_t reflexId);

        /** @brief Sets which blobs a reflex holds and deletes the rest no message shows; @p held: empty once it is deleted. */
        void setHeldByReflex(uint64_t reflexId, const QSet<QString>& held);

        /** @brief Notes that a message shows a reflex's blobs, which keeps them and lets its readers fetch them. */
        bool noteShown(const QVector<QString>& ids, uint64_t channelId, uint64_t messageId);

        /** @brief Lets one person fetch a reflex's blobs it answered them with, in words only they see; keeps nothing. */
        void grantTo(const QVector<QString>& ids, uint64_t userId);

        /** @brief Whether a reflex once answered this person with this blob. @return true if it did. */
        bool isGrantedTo(const QString& id, uint64_t userId);

        /** @brief The channels a reflex's blob has been shown in. @return Them, each once. */
        QVector<uint64_t> channelsShowing(const QString& id);

        /** @brief Bytes one account has stored, sent or waiting; not those a sync log keeps (they count against its cap). */
        qint64 bytesStoredForOwner(uint64_t owner);

        /** @brief Deletes the files of these messages and lets go of the reflex blobs they showed. @return How many went. */
        int removeForMessages(const QVector<uint64_t>& messageIds);

        /** @brief Gives one of the owner's unsent channel uploads to a media album as its cover, so it no longer expires. */
        bool bindToAlbum(const QString& id, uint64_t owner, uint64_t albumId);

        /** @brief Deletes the covers of these albums. */
        void removeForAlbums(const QVector<uint64_t>& albumIds);

        /** @brief How many files message @p messageId holds; with @p ids, only those among them that @p owner uploaded for it. */
        int countOfMessage(uint64_t messageId, const QVector<QString>& ids = {}, uint64_t owner = 0);

        /** @brief The files message (or docs page) @p messageId holds, by id; records that fail their seal left out. */
        QVector<QString> filesOfMessage(uint64_t messageId);

        /** @brief Deletes the owner's files among @p ids on message @p messageId: what an edit let go of. @return How many went. */
        int removeOwnedOfMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId);

        /** @brief Deletes one attachment and its chunks. */
        void remove(const QString& id);

        /**
         * @brief Deals with a deleted account's files: its DM files (sent or to receive) and unsent uploads go, except a
         * DM file another account's sync log keeps, which loses only this hold. Channel files stay with their messages;
         * with @p anonymize they are reassigned to @p anonymousId. @return How many went.
         */
        int purgeOwner(uint64_t userId, bool anonymize, uint64_t anonymousId);

        /**
         * @brief Deletes records past their expiresAt, telling the anchor; every few minutes. @return How many went.
         * Records are sealed, so no TTL index may delete them; their chunks keep one with the same time.
         */
        int sweepExpired();

        /** @brief How many uploads of this user's are waiting, unsent or uncollected. @return The count. */
        int pendingCountForOwner(uint64_t owner);

        /** @brief How many DM files are parked for one recipient; @p sender: 0 for everyone's. */
        int parkedCountForRecipient(uint64_t recipient, uint64_t sender = 0);

        /** @brief Keeps a DM file for an account's sync log, past its fetch and expiry; the caller checks the account may keep it. */
        PinResult pinForAccount(const QString& id, uint64_t userId);

        /**
         * @brief Lets go of DM files an account's sync log kept. One nobody keeps goes at once if every device has it
         * or its @p lifetimeSecs from upload is over; otherwise it expires at the end of that lifetime.
         */
        void unpinForAccount(const QStringList& ids, uint64_t userId, qint64 lifetimeSecs);

        /**
         * @brief A page of sealed DM files some sync log keeps, by id, for the sync sweep's check against SQL pins.
         * @p afterId: empty for the first page. @p last: the last id looked at, empty once the end is reached.
         */
        QVector<AttachmentRecord> syncPinnedFiles(const QString& afterId, int limit, QString* last);

        /** @brief Deletes one attachment and its chunks, unless a sync log keeps it. @return true if it went. */
        bool removeUnlessPinned(const QString& id);

        /** @brief Notes a device ("<userId>:<deviceId>") has a DM file; it goes once all have, unless a sync log keeps it. */
        bool releaseByDevice(const QString& id, const QString& device);

        // --- Files across Plexus links ---------------------------------------------------------

        /** @brief Stores one chunk of a file pushed from a linked server under its parked id; storing it again is no error. purgeRemote() finds it by @p linkId and @p remoteUser. */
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


        /** @brief Deletes files parked from @p linkId and its unfinished chunks; narrowed to @p remoteUser (the sender there) or @p recipient when set; with a recipient, unfinished chunks wait for their expiry; a file a sync log keeps stays. @return How many went. */
        int purgeRemote(uint64_t linkId, uint64_t remoteUser = 0, uint64_t recipient = 0);

        /** @brief Notes uploads @p ids were pushed with @p sendId: they live as a DM file does, and until a delivery is heard of. */
        bool markPushed(const QStringList& ids, uint64_t owner, const QString& sendId);

        /**
         * @brief A send over @p linkId was answered. A file goes once a send carrying it was delivered, none is still
         * waiting, and every sender device has it; otherwise it is kept for a Retry until it expires.
         */
        void pushAnswered(uint64_t linkId, uint64_t owner, const QString& sendId, bool delivered);

        // --- Files of Plexus Hubs --------------------------------------------------------------

        /** @brief Bytes of hosted @p hub's file records; unchecked, it only decides a bound. @return -1 when the store did not answer. */
        qint64 hubRecordBytes(const QString& hub);

        /** @brief Bytes of chunks parked for hosted @p hub whose file is not whole yet (a scan: for a periodic recount). -1 on failure. */
        qint64 hubLooseBytes(const QString& hub);

        /** @return The file size the parked chunks of @p id were stored for (the first chunk pins it); 0 for none; -1 on failure. */
        qint64 hubChunkSize(const QString& id);

        /** @return The bytes of @p id's stored chunks, summed; -1 on failure. */
        qint64 storedBytes(const QString& id);

        /**
         * @brief Stores one chunk of a file parked on a hub's host; storing it again is no error. Not tied to the link:
         * hub files stay with their posts. @p size: the whole file's, as the first chunk said.
         */
        bool putHubChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt, const QString& hub, qint64 size);

        /**
         * @brief Binds hub files to a post: they no longer expire and go with it; one on another post is not taken.
         * @return false when any could not be bound (those bound stay bound: unbindHubFiles()).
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

        /** @brief A page of the hosted hub's files on posts, in id order after @p after (empty: from the first), for a move; @p ok: whether the store answered. */
        QVector<AttachmentRecord> hubBoundFiles(const QString& hub, const QString& after, int limit, bool* ok);

        /** @return BLAKE2b-256 of @p id's blob read chunk by chunk (one in memory at a time), lower hex; empty if a chunk is missing. */
        QString hashOf(const QString& id, int chunkCount);

        /** @brief A linked server took a new key: hub files of its members go under its new fingerprint. */
        bool renameHubFp(const QString& oldFp, const QString& newFp);

    private:
        /** @brief Creates the chunks' TTL index and the lookup indexes, and drops any TTL index on records; idempotent. */
        void ensureIndexes();

        /** @brief Deletes those of @p ids that no reflex holds and no message shows any more. */
        void collectUnheld(const QVector<QString>& ids);

        std::unique_ptr<mongocxx::pool> pool_;
        std::string dbName_;
    };
}
