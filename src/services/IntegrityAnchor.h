/**
 * @file IntegrityAnchor.h
 * @brief What the databases should hold, pinned outside them, so a deletion or a rollback is caught (17a-3).
 *
 * The seals of 17a-1 and 17a-2 catch a row or document someone changed, moved
 * or made up. They cannot catch one deleted, nor one put back as an older
 * version the server once sealed itself. The anchor can: a file beside the
 * key file that holds, for every part of the databases, how many seals live
 * there and their keyed sum. A part is a MariaDB table, a MongoDB collection's
 * documents of one channel, or a MongoDB collection's documents that belong to
 * no channel. Each element of a sum is a keyed hash of one seal, so nobody
 * without the key can work out a set of seals that adds up to the same.
 *
 * Every sealed write tells the anchor what it changes before it writes (an
 * intent: this key goes from that seal to that one), in a journal synced to
 * disk first. A MongoDB write then says whether it was written, while it still
 * holds its collection; a MariaDB write cannot, as its transaction commits
 * later. About once a minute a checkpoint settles the journal: MongoDB's
 * writes by what they said, MariaDB's by reading which seal each key holds now
 * and taking the writes that lead from the anchor's seal to it as done. A
 * MariaDB write that may still commit is kept for the next checkpoint. A crash
 * leaves the next start the same journal to settle against the databases, so
 * the anchor is always the old state or the new one, never a guess.
 *
 * The scrub (at start, every six hours, on /integrity check) adds every part
 * up again from the databases and compares it with the anchor. A part that
 * differs becomes read-only: its writes are refused until the operator looks
 * and accepts what is there (/integrity accept). A MongoDB document read back
 * at an older version than the server last wrote is checked again at the next
 * checkpoint, and its part is read-only if it still is.
 *
 * Known window: a MariaDB row put back to its previous seal within about two
 * minutes of being written reads as a write that did not commit. Everything
 * older, and anything in MongoDB, is caught.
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

    /**
     * @struct Part
     * @brief One part of a database the anchor keeps a sum for.
     *
     * @c bucket is empty for a MariaDB table and for MongoDB documents of no
     * channel; otherwise it is the channel (or thread) id, in decimal.
     */
    struct Part {
        Store store = Store::Sql;
        std::string collection;  ///< Table or collection name.
        std::string bucket;
        bool operator<(const Part& o) const;
        bool operator==(const Part& o) const;
        QString describe() const;  ///< "table roles", "channel 42 in messages", "collection reflexes"
    };

    /**
     * @struct Change
     * @brief One key of one table or collection going from one seal to another.
     *
     * An empty seal means none: an insert has no old one, a delete no new one.
     * @c id names the row or document so a checkpoint can read it again: for
     * MariaDB, its key columns' values; for MongoDB, its `_id` (see encodeId()).
     */
    struct Change {
        Store store = Store::Sql;
        std::string collection;
        std::string id;
        std::string oldBucket, oldSeal;
        std::string newBucket, newSeal;
    };

    /**
     * @struct StoreAccess
     * @brief How the anchor reads a database back: given by UserDatabase (MariaDB) and MessageDatabase (MongoDB).
     */
    struct StoreAccess {
        /**
         * @brief The seal stored now for @p id: nullopt if the row or document is gone, empty if it has none.
         *
         * Throws if the database could not be asked: an answer of "gone" folds a delete.
         */
        std::function<std::optional<std::string>(const std::string& collection, const std::string& id)> current;

        /**
         * @brief Every seal of @p collection, by part, consistent with writes in flight.
         *
         * @p addSeal is called for each stored seal with its bucket. After the
         * whole collection was read, and in the same view of it, @p pending is
         * asked which keys the journal holds open for it, and @p status gets,
         * for each, the seal it holds (nullopt: gone). MariaDB reads all of it
         * in one transaction with shared locks; MongoDB runs it while the
         * anchor holds the collection against writers.
         *
         * @return false if the database could not be read.
         */
        std::function<bool(const std::string& collection, const std::function<std::vector<std::string>()>& pending,
                           const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
                           std::vector<std::optional<std::string>>* status)> scan;

        /** @brief MongoDB only: the version (`_v`) a document holds now; nullopt if it is gone. Throws on errors. */
        std::function<std::optional<int64_t>(const std::string& collection, const std::string& id)> version;

        /** @brief Every table or collection the anchor covers in this store. */
        std::function<std::vector<std::string>()> collections;
    };

    /**
     * @brief Derives and keeps the key while the data key is still there; call once at start.
     * @return false without a data key.
     */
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
     * @brief Settles what the last run left in the journal, makes the anchor if there is none, and starts
     *        the minute's checkpoints and the six-hourly scrub.
     *
     * The first scrub runs at once, on a worker of its own: the server serves
     * while it adds up.
     */
    bool start(QString* why);

    /** @brief A last checkpoint, for a clean shutdown. */
    void stop();

    /**
     * @brief Journals @p changes, synced to disk, before the caller writes them.
     *
     * Called by the seal helpers only. Returns false if the journal could not
     * be written (the caller then writes nothing) or the key is gone. A
     * MongoDB write passes @p seqs and tells outcome() of them once it knows.
     */
    bool journal(const std::vector<Change>& changes, std::vector<uint64_t>* seqs = nullptr);

    /** @brief Whether the MongoDB write that journaled @p seqs was written; said before its WriteGuard goes. */
    void outcome(const std::vector<uint64_t>& seqs, bool written);

    /**
     * @class WriteGuard
     * @brief Held by a MongoDB write from its journal entry until the write returns.
     *
     * A scrub of that collection waits for every guard to go, and new ones
     * wait for the scrub: so it adds up a collection nobody is writing to.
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
     * @brief Whether @p version of a MongoDB document is older than the server last wrote.
     *
     * A read may race a write, so this only notes the document: the next
     * checkpoint reads its version again and makes its part read-only if it
     * is still older. Returns false (the read goes on) either way.
     */
    bool rolledBack(const std::string& collection, const std::string& bucket, const std::string& id, int64_t version);

    /**
     * @brief Scrubs now (/integrity-check), on the calling thread.
     * @return The parts that differ, after it ran; empty if all agree.
     */
    std::vector<Part> scrubNow();

    /**
     * @brief Takes what the databases hold now as what they should hold (/integrity-accept).
     *
     * For @p parts, or every part if empty: their sums are added up again from
     * the databases and pinned, and they stop being read-only. Only those
     * parts: others of the same collection are still compared.
     */
    bool accept(const std::vector<Part>& parts, QString* why);

    /**
     * @brief Marks @p collection of @p store to be added up afresh at the next scrub instead of compared.
     *
     * For the seal helpers' own passes that seal everything again as it
     * stands (the first start, a migration's new column): checked as they go,
     * so what they leave is the server's.
     */
    void repin(Store store, const std::string& collection);

    /**
     * @brief The key log's latest signed head (17b-2), kept in the anchor file from the next checkpoint.
     *
     * Only ever moves forward: a head smaller than the one held is ignored,
     * unless @p replace says the log checked itself against the one held
     * (or its schema was made at this start) and this is its first head since.
     */
    void pinKeyLogHead(uint64_t size, const std::string& root, bool replace = false);

    /**
     * @brief As pinKeyLogHead(), and the anchor file written and synced before it returns.
     *
     * A head is served only once this said true for it (or for a larger
     * one): a head served and then lost to a crash would let the log roll
     * back unnoticed. Writes nothing if the file already holds this head or
     * a larger one. Before the anchor first holds the databases there is no
     * file to write: true, and the head goes in with the anchor's first
     * write (anchor::start() for an anchor already there, before any
     * connection; the first pin for a new one). False while the key log is
     * held (holdKeyLog()) or if the file could not be written.
     */
    bool writeKeyLogHead(uint64_t size, const std::string& root, bool replace = false);

    /** @brief Whether the key log is held: it lost the anchored head and the operator has not accepted it yet. */
    bool keyLogHeld();

    /** @brief Called after /integrity-accept took the key log as it stands (set by KeyLog; empty to clear). */
    void onKeyLogAccepted(std::function<void()> accepted);

    /**
     * @brief The key log's head the anchor file held when open() read it; nullopt for none.
     *
     * The log checks itself against it at start: shorter, or another root at
     * that size, is a log rolled back or rewritten behind the server's back.
     */
    std::optional<std::pair<uint64_t, std::string>> pinnedKeyLogHead();

    /**
     * @brief The key log no longer holds the anchored head: its tables (@p parts) go read-only.
     *
     * As for a scrub's finding, the server keeps running and the operator
     * decides (/integrity-accept). Until then the anchored head stays pinned,
     * the log signs no head, and writes that would add a leaf (DM setups,
     * device-list changes) are refused; accepting the key log's tables drops
     * the anchored head and tells the log (onKeyLogAccepted()), which pins
     * its latest head again at once.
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
