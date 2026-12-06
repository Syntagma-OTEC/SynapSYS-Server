/**
 * @file IntegrityAnchor.h
 * @brief What the databases should hold, pinned outside them, so a deletion or a rollback is caught.
 *
 * Seals catch a row or document changed, moved or made up, but not one deleted or put back at an older version the
 * server once sealed itself. The anchor can: a file beside the key file holding, per part (a MariaDB table, or a
 * MongoDB collection's documents of one channel or of no channel), how many seals live there and their keyed sum.
 * Each element is a keyed hash of one seal, so nobody without the key can make up seals that add up the same.
 *
 * Every sealed write first journals its intent (this key goes from that seal to that one), synced to disk. A MongoDB
 * write then says whether it was written while it still holds its collection; a MariaDB write cannot, as its
 * transaction commits later. About once a minute a checkpoint settles the journal: MongoDB writes by what they said,
 * MariaDB writes by reading each key's seal now and taking the writes that lead there from the anchor's seal as done.
 * A MariaDB write that may still commit waits for the next checkpoint. After a crash the next start settles the same
 * journal against the databases, so the anchor is the old state or the new one, never a guess.
 *
 * The scrub (at start, every six hours, on /integrity check) adds every part up again and compares it with the
 * anchor. A part that differs goes read-only: its writes are refused until the operator accepts what is there
 * (/integrity accept). A MongoDB document read back older than the server last wrote is read again at the next
 * checkpoint, and its part goes read-only if it still is.
 *
 * Known window: a MariaDB row put back to its previous seal within about two minutes of being written reads as a
 * write that did not commit. Anything older, and anything in MongoDB, is caught.
 */

#pragma once

#include <QString>
#include <QStringList>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace synapsys::services::anchor {

    /** @brief Which database a part is in. */
    enum class Store : char { Sql = 's', Mongo = 'm' };

    /** @brief One part of a database the anchor keeps a sum for. */
    struct Part {
        Store store = Store::Sql;
        std::string collection;  ///< Table or collection name.
        std::string bucket;
        bool operator<(const Part& o) const;
        bool operator==(const Part& o) const;
        QString describe() const;  ///< "table roles", "channel 42 in messages", "collection reflexes"
    };

    /**
     * @brief One key of a table or collection going from one seal to another; an empty seal means none (insert, delete).
     * @c id lets a checkpoint read it again: the MariaDB key columns' values, or the MongoDB `_id` (see encodeId()).
     */
    struct Change {
        Store store = Store::Sql;
        std::string collection;
        std::string id;
        std::string oldBucket, oldSeal;
        std::string newBucket, newSeal;
    };

    /** @brief How the anchor reads a database back: given by UserDatabase (MariaDB) and MessageDatabase (MongoDB). */
    struct StoreAccess {
        /**
         * @brief The seal stored now for @p id: nullopt if the row or document is gone, empty if it has none.
         * Throws if the database could not be asked: an answer of "gone" folds a delete.
         */
        std::function<std::optional<std::string>(const std::string& collection, const std::string& id)> current;

        /**
         * @brief Every seal of @p collection, by part, consistent with writes in flight; false if it could not be read.
         *
         * @p addSeal gets each stored seal with its bucket. Then, in the same view, @p pending gives the keys the
         * journal holds open and @p status gets each one's seal (nullopt: gone). MariaDB reads it all in one
         * transaction with shared locks; MongoDB while the anchor holds the collection against writers.
         */
        std::function<bool(const std::string& collection, const std::function<std::vector<std::string>()>& pending,
                           const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
                           std::vector<std::optional<std::string>>* status)> scan;

        /** @brief MongoDB only: the version (`_v`) a document holds now; nullopt if it is gone. Throws on errors. */
        std::function<std::optional<int64_t>(const std::string& collection, const std::string& id)> version;

        /** @brief Every table or collection the anchor covers in this store. */
        std::function<std::vector<std::string>()> collections;
    };

    /** @brief Derives and keeps the key while the data key is still there; call once at start. @return false without a data key. */
    bool prepareKeys();

    /** @brief Second Apoptosis: the key is gone; nothing is journaled or settled from then on. */
    void wipeKeys();

    /**
     * @brief Opens the journal and reads the anchor; before either database writes anything.
     * @return false if the anchor file is there but not one this server wrote; @p why says what to do.
     */
    bool open(QString* why);

    /** @brief Hands the anchor a way to read a store back. Both are given before start(). */
    void registerStore(Store store, StoreAccess access);

    /**
     * @brief Settles the last run's journal, makes the anchor if there is none, starts the checkpoints and the scrub.
     * The first scrub runs at once on a worker of its own: the server serves while it adds up.
     */
    bool start(QString* why);

    /** @brief A last checkpoint, for a clean shutdown. */
    void stop();

    /**
     * @brief Journals @p changes, synced to disk, before the caller (a seal helper) writes them.
     * @return false if the journal could not be written (the caller then writes nothing) or the key is gone.
     *         A MongoDB write passes @p seqs and tells outcome() of them once it knows.
     */
    bool journal(const std::vector<Change>& changes, std::vector<uint64_t>* seqs = nullptr);

    /** @brief Whether the MongoDB write that journaled @p seqs was written; said before its WriteGuard goes. */
    void outcome(const std::vector<uint64_t>& seqs, bool written);

    /**
     * @brief Held by a MongoDB write from its journal entry until the write returns.
     * A scrub waits for every guard of its collection and new ones wait for it: it adds up a collection nobody writes to.
     */
    class WriteGuard {
    public:
        explicit WriteGuard(const std::string& collection);
        ~WriteGuard();
        WriteGuard(const WriteGuard&) = delete;
        WriteGuard& operator=(const WriteGuard&) = delete;
    private:
        void* lock_;
    };

    /** @brief Whether writes to @p part are refused, after a scrub found it differs from the anchor. */
    bool readOnly(const Part& part);

    /** @brief Whether a MongoDB write in channel @p bucket of @p collection, or in @p collection itself, is refused. */
    bool mongoReadOnly(const std::string& collection, const std::string& bucket);

    /** @brief Whether writes to MariaDB table @p table are refused. */
    bool sqlReadOnly(const std::string& table);

    /** @brief Every part that is read-only now. */
    std::vector<Part> readOnlyParts();

    /** @brief Where the anchor's lines go from now on; lines from before (the first scrub's) follow at once. */
    void setConsole(std::function<void(const std::string& line)> line);

    /** @brief Called once each time parts go read-only, with the channels among them; set by MessageController. */
    void onReadOnly(std::function<void(const std::vector<Part>& parts)> notify);

    /** @brief A MongoDB document written at version @p version: one read back older later is a rollback. */
    void noteVersion(const std::string& collection, const std::string& id, int64_t version);

    /** @brief A MongoDB document inserted or deleted: what was noted of its versions no longer holds. */
    void forgetVersion(const std::string& collection, const std::string& id);

    /**
     * @brief Whether @p version of a MongoDB document is older than the server last wrote; false (read on) either way.
     * A read may race a write, so this only notes it: the next checkpoint reads the version again and makes its part
     * read-only if it is still older.
     */
    bool rolledBack(const std::string& collection, const std::string& bucket, const std::string& id, int64_t version);

    /** @brief Scrubs now (/integrity-check), on the calling thread. @return The parts that differ, after it ran; empty if all agree. */
    std::vector<Part> scrubNow();

    /**
     * @brief Takes what the databases hold now as what they should hold (/integrity-accept).
     * @p parts (every part if empty) are added up again, pinned and no longer read-only; others of the same
     * collection are still compared.
     */
    bool accept(const std::vector<Part>& parts, QString* why);

    /**
     * @brief Marks @p collection of @p store to be added up afresh at the next scrub instead of compared.
     * For the seal helpers' passes that reseal everything as it stands (the first start, a migration's new column):
     * checked as they go, so what they leave is the server's.
     */
    void repin(Store store, const std::string& collection);

    /**
     * @brief The key log's latest signed head, kept in the anchor file from the next checkpoint.
     * Only moves forward: a smaller head is ignored unless @p replace says the log checked itself against the one
     * held (or its schema was made at this start) and this is its first head since.
     */
    void pinKeyLogHead(uint64_t size, const std::string& root, bool replace = false);

    /**
     * @brief As pinKeyLogHead(), and the anchor file written and synced before it returns.
     *
     * A head is served only once this said true for it (or a larger one): a head served and then lost to a crash
     * would let the log roll back unnoticed. Writes nothing if the file already holds this head or a larger one.
     * Before the anchor first holds the databases there is no file: true, and the head goes in with the anchor's
     * first write (anchor::start() for an anchor already there, before any connection; the first pin for a new one).
     * False while the key log is held (holdKeyLog()) or if the file could not be written.
     */
    bool writeKeyLogHead(uint64_t size, const std::string& root, bool replace = false);

    /** @brief Whether the key log is held: it lost the anchored head and the operator has not accepted it yet. */
    bool keyLogHeld();

    /** @brief Called after /integrity-accept took the key log as it stands (set by KeyLog; empty to clear). */
    void onKeyLogAccepted(std::function<void()> accepted);

    /**
     * @brief The key log's head the anchor file held when open() read it; nullopt for none.
     * The log checks itself against it at start: shorter, or another root at that size, is a log rolled back or rewritten.
     */
    std::optional<std::pair<uint64_t, std::string>> pinnedKeyLogHead();

    /**
     * @brief The key log no longer holds the anchored head: its tables (@p parts) go read-only.
     *
     * The server keeps running and the operator decides (/integrity-accept). Until then the anchored head stays
     * pinned, the log signs no head, and writes that would add a leaf (DM setups, device-list changes) are refused.
     * Accepting the key log's tables drops the anchored head and tells the log (onKeyLogAccepted()), which pins its
     * latest head again at once.
     */
    void holdKeyLog(const std::vector<Part>& parts, const std::string& why);

    /** @brief A line or two per read-only part, the last scrub and the journal, for /integrity show. */
    QStringList report();

    /** @brief The anchor's and the journal's file names, beside the key file; Second Apoptosis removes them. */
    inline const char* anchorFileName() { return "integrity.anchor"; }
    inline const char* journalFileName() { return "integrity.journal"; }

    /** @brief A MariaDB key, as a Change names it: each value typed, so it binds back as it was. */
    std::string encodeSqlKey(const std::vector<std::pair<char, std::string>>& typedValues);
    std::vector<std::pair<char, std::string>> decodeSqlKey(const std::string& id);

    namespace detail {
        /** @brief The four 64-bit lanes one seal adds to its part's sum; zeros without a key. */
        void element(Store store, const std::string& seal, uint64_t lanes[4]);

        /**
         * @brief Which of @p chain (in journal order) took the key from @p from to @p to.
         * @return Their indexes, in order; empty with *found false if no run of them does.
         */
        std::vector<size_t> path(const std::string& from, const std::string& to,
                                 const std::vector<std::pair<std::string, std::string>>& chain, bool* found);
    }

} // namespace synapsys::services::anchor
