/**
 * @file DocSeal.h
 * @brief A keyed seal on every trusted MongoDB document, so a change the server did not make is caught.
 *
 * Each document carries `_v` (raised by every trusted write, pinned by the anchor), `_h` (a BLAKE2b hash of each
 * large field, so a read may leave those out) and `_m` (keyed BLAKE2b over the collection, `_id`, `_v`, `_h` and
 * every field but the loose ones). Loose fields are counters and caches the server rebuilds itself, written with
 * plain updates on hot paths; every other field, later ones included, is sealed without being listed. updateOne()
 * writes only on the `_v` it read and checked, so an unsealed document is never sealed again with someone's change
 * in it. A document that fails verify() reads as absent and is logged once; deletions are the anchor's job. Not
 * sealed: attachment_chunks (bytes the clients seal; their record is sealed) and post_reminders (one person's,
 * expiring by themselves).
 */

#pragma once

#include <bsoncxx/document/value.hpp>
#include <bsoncxx/document/view.hpp>
#include <bsoncxx/types/bson_value/value.hpp>
#include <bsoncxx/types/bson_value/view.hpp>
#include <mongocxx/collection.hpp>
#include <mongocxx/database.hpp>

#include <QString>
#include <QStringList>

#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace synapsys::services::docseal {

    /** @brief The fields the seal itself keeps. */
    inline constexpr const char* kSeal = "_m";
    inline constexpr const char* kVersion = "_v";
    inline constexpr const char* kHashes = "_h";

    /** @brief Derives and keeps the key while the data key is still there; call once at start. @return false without a data key. */
    bool prepareKeys();

    /** @brief Second Apoptosis: the key is gone, and every check fails from then on. */
    void wipeKeys();

    /** @brief The name the messages collection has on this server (MSG_DB_COLL); set before anything else. */
    void setMessagesCollection(const std::string& name);

    /** @brief Whether @p collection carries seals. */
    bool isSealed(std::string_view collection);

    /** @brief Every sealed collection, the messages one by its name on this server. */
    std::vector<std::string> sealedCollections();

    // --- A document the server can change before it seals and writes it ---

    class Doc;

    /** @brief One BSON value: a scalar, a document or an array, which a Mutator may change in place. */
    class Value {
    public:
        enum class Kind { Scalar, Document, Array };

        Value();  ///< null
        Value(const bsoncxx::types::bson_value::view& scalar);  // NOLINT: implicit, as bsoncxx's own values are
        Value(int64_t v);                                      // NOLINT
        Value(int v);                                          // NOLINT: written as int64, as the server writes ids and counts
        Value(bool v);                                         // NOLINT
        Value(double v);                                       // NOLINT
        Value(const char* v);                                  // NOLINT
        Value(const std::string& v);                           // NOLINT
        Value(const QString& v);                               // NOLINT
        static Value date(int64_t msSinceEpoch);
        static Value document();
        static Value array();
        static Value fromView(const bsoncxx::types::bson_value::view& v);

        Kind kind() const { return kind_; }
        bool isNull() const;
        bool isDocument() const { return kind_ == Kind::Document; }
        bool isArray() const { return kind_ == Kind::Array; }

        /** @brief The scalar, for reading; a document or array reads as null. */
        bsoncxx::types::bson_value::view scalar() const;
        /** @brief An integer of any width, a double cut to an integer, else @p fallback. */
        int64_t toInt(int64_t fallback = 0) const;
        std::string toString() const;  ///< A UTF-8 string, else empty.
        bool toBool(bool fallback = false) const;

        /** @brief The fields of a document, in order; empty for anything else. */
        std::vector<std::pair<std::string, Value>>& fields() { return fields_; }
        const std::vector<std::pair<std::string, Value>>& fields() const { return fields_; }
        /** @brief The items of an array; empty for anything else. */
        std::vector<Value>& items() { return items_; }
        const std::vector<Value>& items() const { return items_; }

        /** @brief A document's field, or null if there is none. */
        Value* field(std::string_view key);
        const Value* field(std::string_view key) const;
        /** @brief Sets a document's field, adding it at the end if it is new. */
        void setField(std::string_view key, Value v);
        bool removeField(std::string_view key);

        /** @brief Same BSON type class and contents, as the seal sees them (ints of any width alike). */
        bool operator==(const Value& other) const;
        bool operator!=(const Value& other) const { return !(*this == other); }

    private:
        friend class Doc;
        Kind kind_ = Kind::Scalar;
        std::optional<bsoncxx::types::bson_value::value> scalar_;
        std::vector<std::pair<std::string, Value>> fields_;
        std::vector<Value> items_;
    };

    /**
     * @brief A whole document, changed with the update operators' meanings on dotted paths ("counts.2" names an item).
     * No positional operators: a write that needs "$", "$[]" or array filters finds the item itself in a Mutator.
     */
    class Doc {
    public:
        Doc() : root_(Value::document()) {}
        static Doc from(const bsoncxx::document::view& view);
        bsoncxx::document::value toBson() const;

        Value& root() { return root_; }
        const Value& root() const { return root_; }

        const Value* get(std::string_view path) const;
        Value* get(std::string_view path);
        bool has(std::string_view path) const { return get(path) != nullptr; }

        /** @brief $set: creates the documents on the way as needed; false if the path runs through a value that is not one. */
        bool set(std::string_view path, Value v);
        /** @brief $unset: true if something was there. */
        bool unset(std::string_view path);
        /**
         * @brief $inc on an integer (a missing one counts as 0). An int32 stays one while the sum fits; a missing
         * one becomes an int32 only if @p narrowDelta says the delta was one.
         */
        void inc(std::string_view path, int64_t delta, bool narrowDelta = false);
        /** @brief $push of one value, made an array if missing. */
        void push(std::string_view path, Value v);
        /** @brief $addToSet: true if it was added. */
        bool addToSet(std::string_view path, Value v);
        /** @brief $pull: removes the items @p match accepts; how many went. */
        int pull(std::string_view path, const std::function<bool(const Value&)>& match);
        /** @brief $pull of items equal to @p v. */
        int pullEqual(std::string_view path, const Value& v);

    private:
        Value root_;
    };

    /** @brief A change made in C++. Returns false to leave the document as it was and write nothing. */
    using Mutator = std::function<bool(Doc&)>;

    /**
     * @brief A plain update document as a Mutator: $set, $unset, $inc, $push ($each, $position, $slice), $addToSet
     * ($each), $pull (a value, {$in}, or item-field equalities, $in, $size); $setOnInsert only on an upsert insert.
     * Anything else fails the Mutator, logged, and nothing is written.
     */
    Mutator applyUpdate(bsoncxx::document::view update);

    // --- Writes ---

    /** @brief How a checked write ended. */
    enum class Outcome {
        Done,       ///< Written (or inserted, by an upsert).
        Unchanged,  ///< The Mutator declined, or changed nothing: nothing written.
        NotFound,   ///< Nothing matched the filter, and it was no upsert.
        Broken,     ///< The document did not carry its seal: refused, and logged.
        Failed,     ///< MongoDB failed, or another write kept getting in first.
    };

    struct WriteOptions {
        bool upsert = false;
        /** @brief Applied, before the Mutator, only to a document an upsert inserts ($setOnInsert). */
        Mutator onInsert;
        /** @brief Filled with the document as written (or as found, if Unchanged). */
        Doc* after = nullptr;
        /** @brief Filled with the document as it was found, checked. */
        Doc* before = nullptr;
    };

    /**
     * @brief Changes the one document @p filter matches, checked, through @p change.
     *
     * The filter matches on unchecked fields; the found document is then checked whole, so a match on a changed
     * field ends Broken, never written. An upsert inserts the filter's equalities, onInsert and @p change, sealed.
     * A Mutator may run more than once (another write got in between), so it must only change the Doc.
     */
    Outcome updateOne(mongocxx::collection& coll, bsoncxx::document::view filter, const Mutator& change,
                      const WriteOptions& options = {});

    /** @brief How many documents a checked write over many changed, and how many it refused. */
    struct ManyResult {
        int64_t changed = 0;
        int64_t broken = 0;
        bool ok = true;  ///< false if MongoDB failed partway.
    };

    /** @brief updateOne() for every document @p filter matches, in batches, each on its own `_v`; one changed meanwhile is read again. */
    ManyResult updateMany(mongocxx::collection& coll, bsoncxx::document::view filter, const Mutator& change);

    /** @brief Seals a whole new document for insert_one: `_v` 1, `_h`, `_m`, and an ObjectId `_id` if it had none. */
    bsoncxx::document::value sealNew(const std::string& collection, bsoncxx::document::view doc);
    bsoncxx::document::value sealNew(const std::string& collection, const Doc& doc);

    /**
     * @brief Seals @p doc and inserts it, telling the anchor first; every insert into a sealed collection goes here.
     * False, nothing inserted, where the scrub found a change behind the server's back or the anchor journal failed.
     * MongoDB errors (a duplicate key) throw as insert_one does.
     */
    bool insertOne(mongocxx::collection coll, const Doc& doc, Doc* inserted = nullptr);
    bool insertOne(mongocxx::collection coll, bsoncxx::document::view doc, Doc* inserted = nullptr);

    /**
     * @brief Deletes every document @p filter matches, telling the anchor of each first; every delete_many goes here.
     * Refused (ok false, nothing deleted) if any of them is in a read-only part. @c changed is how many went.
     */
    ManyResult deleteMany(mongocxx::collection& coll, bsoncxx::document::view filter);

    /** @brief For the anchor: the seal stored now for the document @p id names (see IntegrityAnchor); nullopt if gone. */
    std::optional<std::string> currentSeal(mongocxx::database& db, const std::string& collection, const std::string& id);

    /** @brief For the anchor: the version a document holds now; nullopt if gone. Throws if MongoDB cannot say. */
    std::optional<int64_t> currentVersion(mongocxx::database& db, const std::string& collection, const std::string& id);

    /** @brief For the anchor's scrub: every seal of @p collection by channel, then those of the keys @p pending names. */
    bool scanCollection(mongocxx::database& db, const std::string& collection, const std::function<std::vector<std::string>()>& pending,
                        const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
                        std::vector<std::optional<std::string>>* status);

    /**
     * @brief Deletes the one document @p filter matches if it carries its seal, and @p allow (if given) accepts it.
     * For filters that decide who may (an author's own message), which alone would match a changed field. Deleted
     * only as checked (`_id` and `_v`).
     */
    Outcome deleteOne(mongocxx::collection& coll, bsoncxx::document::view filter,
                      const std::function<bool(const Doc&)>& allow = {}, Doc* deleted = nullptr);

    // --- Reads ---

    /**
     * @brief Whether @p doc, as read from @p collection, carries the seal the server gives it.
     *
     * A read may exclude loose and hashed fields; @p projectedAway names the hashed ones left out on purpose, so one
     * missing otherwise still fails, as does an inclusion projection. A failure is logged once (by collection and
     * `_id`) and the document is treated as not there. An unsealed collection always passes.
     */
    bool verify(std::string_view collection, bsoncxx::document::view doc,
                const std::set<std::string>& projectedAway = {});

    /** @brief The hashed (large) fields of @p collection, which a read may project away. */
    std::set<std::string> hashedFields(std::string_view collection);
    /** @brief The loose fields of @p collection, outside the seal. */
    std::set<std::string> looseFields(std::string_view collection);

    // --- Start ---

    /**
     * @brief Brings the seals in line with the database at start, before anything else writes to it.
     *
     * The flag file beside the key file records the database the seals belong to (its id also kept, sealed, in the
     * meta collection) and each collection's loose and hashed lists. Without it every document is sealed as it
     * stands (first start, or the operator removed it). Changed lists: checked under the old, sealed under the new.
     * A database other than the recorded one is sealed afresh only if @p freshDatabase (created at this start);
     * otherwise false, the server does not start, and @p why says what to do.
     */
    bool startSeals(mongocxx::database& db, bool freshDatabase, QString* why);

    /** @brief The flag file's name, beside the key file; Second Apoptosis removes it with the database. */
    inline const char* flagFileName() { return "integrity-docs-v1"; }

    /** @brief The meta document that names the database the seals belong to. */
    inline constexpr const char* kInstanceDoc = "integrity-docs";

    /** @brief How many documents have failed their seal since start, for the console. */
    int failures();

    /** @brief The first documents that failed, by collection and id ("threads[42]"), for the operator; at most 20. */
    QStringList failedDocs();

    namespace detail {
        /** @brief The bytes a value is sealed over: its type class, then its contents; keys sorted. */
        void canonical(const Value& v, std::string& out);
        /** @brief The bytes a document is sealed over, under the given loose and hashed field lists. */
        std::string sealInput(const std::string& collection, const Doc& doc, const std::set<std::string>& loose,
                              const std::set<std::string>& hashed);
        /** @brief The keyed seal of @p input; empty without a key. */
        std::string mac(const std::string& input);
    }

} // namespace synapsys::services::docseal
