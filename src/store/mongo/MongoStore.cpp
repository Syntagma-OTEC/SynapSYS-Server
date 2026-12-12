#include "src/store/mongo/MongoStore.h"
#include "src/store/DbTimeouts.h"

#include "src/security/integrity/DocSeal.h"
#include "src/utils/ThreadCounts.h"
#include "src/utils/dotenv.h"

#include <bsoncxx/builder/basic/document.hpp>
#include <mongocxx/options/index.hpp>
#include <mongocxx/uri.hpp>

#include <QDebug>
#include <algorithm>
#include <chrono>

namespace synapsys::services::mongostore {

using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;

std::unique_ptr<mongocxx::pool> makePool(int size, int waitMs) {
    if (size <= 0) size = threads::mongoConnections();
    auto uri = dbtimeouts::mongoUri(dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017"),
                                    { "socketTimeoutMS=" + std::to_string(dbtimeouts::kRuntimeSeconds * 1000) });
    uri += (uri.find('?') == std::string::npos) ? '?' : '&';
    uri += "maxPoolSize=" + std::to_string(size) + "&waitQueueTimeoutMS=" + std::to_string(waitMs);
    return std::make_unique<mongocxx::pool>(mongocxx::uri{ uri });
}

bsoncxx::types::b_int64 asB64(uint64_t v) {
    return bsoncxx::types::b_int64{ static_cast<int64_t>(v) };
}

bsoncxx::document::value idFilter(uint64_t id) {
    return make_document(kvp("_id", asB64(id)));
}

bsoncxx::builder::basic::array stringArray(const QStringList& list) {
    bsoncxx::builder::basic::array a;
    for (const QString& s : list) a.append(s.toStdString());
    return a;
}

uint64_t getU64(const bsoncxx::document::view& doc, const char* field) {
    if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_int64) return static_cast<uint64_t>(e.get_int64().value);
    return 0;
}

std::optional<bsoncxx::document::value> verifiedOne(std::string_view collection, std::optional<bsoncxx::document::value> found,
                                                    const std::set<std::string>& projectedAway) {
    if (!found || !docseal::verify(collection, found->view(), projectedAway)) return std::nullopt;
    return found;
}

std::optional<bsoncxx::document::value> findVerified(mongocxx::collection& coll, bsoncxx::document::view filter,
                                                     const mongocxx::options::find& opts, const std::set<std::string>& projectedAway) {
    const auto name = coll.name();
    return verifiedOne(std::string_view(name.data(), name.size()), coll.find_one(filter, opts), projectedAway);
}

IndexSpec byField(const std::string& collection, const char* field) {
    return IndexSpec{ collection, { { field, 1 } }, std::string("by_") + field, true };
}

void createIndexes(mongocxx::database& db, const std::vector<IndexSpec>& specs, bool tolerant) {
    for (const IndexSpec& spec : specs) {
        try {
            bsoncxx::builder::basic::document keys;
            for (const auto& [field, order] : spec.keys) keys.append(kvp(std::string(field), order));
            mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            if (!spec.name.empty()) opts.name(spec.name);
            if (spec.sparse) opts.sparse(true);
            if (spec.unique) opts.unique(true);
            if (spec.partial) opts.partial_filter_expression(spec.partial->view());
            if (spec.ttlSeconds >= 0) opts.expire_after(std::chrono::seconds(spec.ttlSeconds));
SYNAPSYS_MONGO_OPTIONS_END
            db[spec.collection].create_index(keys.view(), opts);
        } catch (const std::exception& e) {
            if (!tolerant) throw;
            qWarning() << "Could not create the index" << (spec.name.empty() ? spec.keys.front().first : spec.name.c_str())
                       << "of" << spec.collection.c_str() << ":" << e.what();
        }
    }
}

}
