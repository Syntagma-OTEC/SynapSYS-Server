/**
 * @file MongoStore.h
 * @brief What the Mongo stores share: the pool, leases, checked reads, BSON readers and index tables.
 * @author SashexSRB
 */

#pragma once

#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/document/value.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/collection.hpp>
#include <mongocxx/database.hpp>
#include <mongocxx/options/find.hpp>
#include <mongocxx/pool.hpp>

#include <QStringList>

#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// GCC reads the optional<> members of a mongocxx options object as possibly uninitialized while one is filled in.
// Clang has neither the false positive nor the warning group, and warns about the pragma instead.
#if defined(__GNUC__) && !defined(__clang__)
#define SYNAPSYS_MONGO_OPTIONS_BEGIN _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wmaybe-uninitialized\"")
#define SYNAPSYS_MONGO_OPTIONS_END   _Pragma("GCC diagnostic pop")
#else
#define SYNAPSYS_MONGO_OPTIONS_BEGIN
#define SYNAPSYS_MONGO_OPTIONS_END
#endif

namespace synapsys::services::mongostore {

    /** @brief A pool on MSG_DB_HOST; size 0 is a connection per handler thread and a few more (MONGO_POOL_SIZE, 2 to 500). */
    std::unique_ptr<mongocxx::pool> makePool(int size = 0, int waitMs = 30000);

    /** @brief Runs `func(collection)` while the pool lease is alive. */
    template <typename F>
    auto withCollection(mongocxx::pool& pool, const std::string& dbName, const std::string& collName, F&& func) {
        auto entry = pool.acquire();
        auto coll  = (*entry)[dbName][collName];
        return func(coll);
    }

    /** @brief Runs `func(db)` while the pool lease is alive (for multi-collection work). */
    template <typename F>
    auto withDb(mongocxx::pool& pool, const std::string& dbName, F&& func) {
        auto entry = pool.acquire();
        auto db    = (*entry)[dbName];
        return func(db);
    }

    bsoncxx::types::b_int64 asB64(uint64_t v);
    bsoncxx::document::value idFilter(uint64_t id);

    /** @brief Ids as int64 values, for $in. */
    template <typename Ids>
    bsoncxx::builder::basic::array idArray(const Ids& ids) {
        bsoncxx::builder::basic::array a;
        for (const auto id : ids) a.append(asB64(static_cast<uint64_t>(id)));
        return a;
    }

    /** @brief Strings, for $in. */
    bsoncxx::builder::basic::array stringArray(const QStringList& list);
    /** @brief An int64 field as unsigned; 0 when it is not there. */
    uint64_t getU64(const bsoncxx::document::view& doc, const char* field);

    /** @brief @p found when docseal::verify accepts it under @p collection (verify reports a refusal). */
    std::optional<bsoncxx::document::value> verifiedOne(std::string_view collection, std::optional<bsoncxx::document::value> found,
                                                        const std::set<std::string>& projectedAway = {});

    /** @brief find_one, kept only when it carries its seal under the collection's own name. */
    std::optional<bsoncxx::document::value> findVerified(mongocxx::collection& coll, bsoncxx::document::view filter,
                                                         const mongocxx::options::find& opts = {},
                                                         const std::set<std::string>& projectedAway = {});
    inline std::optional<bsoncxx::document::value> findVerified(mongocxx::collection&& coll, bsoncxx::document::view filter,
                                                                const mongocxx::options::find& opts = {},
                                                                const std::set<std::string>& projectedAway = {}) {
        return findVerified(coll, filter, opts, projectedAway);
    }

    /** @brief One index: its keys in order and the options it is made with. */
    struct IndexSpec {
        std::string collection;
        std::vector<std::pair<const char*, int>> keys;
        std::string name = {};
        bool sparse = false;
        bool unique = false;
        std::optional<bsoncxx::document::value> partial = {};
        int64_t ttlSeconds = -1;   ///< -1: no TTL.
    };

    /** @brief A sparse index named by_<field> on one field. */
    IndexSpec byField(const std::string& collection, const char* field);

    /** @brief Creates each index; @p tolerant logs a failure and goes on, otherwise it throws. */
    void createIndexes(mongocxx::database& db, const std::vector<IndexSpec>& specs, bool tolerant = false);

}
