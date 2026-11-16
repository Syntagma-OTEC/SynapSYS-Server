#include "AttachmentDatabase.h"
#include "DocSeal.h"
#include "../utils/ThreadCounts.h"
#include "../utils/dotenv.h"

#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/options/find.hpp>
#include <mongocxx/options/index.hpp>
#include <mongocxx/pipeline.hpp>
#include <mongocxx/uri.hpp>

#include <QDebug>
#include <QTimeZone>
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <limits>

using synapsys::services::AttachmentDatabase;
using synapsys::services::AttachmentRecord;
using synapsys::services::PinResult;
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_array;
using bsoncxx::builder::basic::make_document;
namespace docseal = synapsys::services::docseal;

namespace {
    constexpr const char* kFiles  = "attachments";
    constexpr const char* kChunks = "attachment_chunks";
    constexpr const char* kUses   = "attachment_uses";   // {a: blob, c: channel, m: message} or a grant {a, u: user, m: 0}

    bsoncxx::types::b_int64 asB64(uint64_t v) {
        return bsoncxx::types::b_int64{static_cast<int64_t>(v)};
    }

    bsoncxx::types::b_date asDate(const QDateTime& t) {
        return bsoncxx::types::b_date{std::chrono::milliseconds{t.toMSecsSinceEpoch()}};
    }

    std::string chunkId(const QString& id, int index) {
        return id.toStdString() + ':' + std::to_string(index);
    }

    bsoncxx::builder::basic::array idArray(const QVector<QString>& ids) {
        bsoncxx::builder::basic::array arr;
        for (const QString& id : ids) arr.append(id.toStdString());
        return arr;
    }

    uint64_t getU64(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_int64)
            return static_cast<uint64_t>(e.get_int64().value);
        return 0;
    }

    // Expired records linger until the next sweepExpired(), a few minutes at
    // most; a lookup must not hand one out in the meantime.
    bsoncxx::document::value notExpired() {
        return make_document(kvp("$or", make_array(
            make_document(kvp("expiresAt", make_document(kvp("$exists", false)))),
            make_document(kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))))
        )));
    }

    // A DM file no sync log keeps: no syncPins, or none left in it.
    bsoncxx::document::value unpinned() {
        return make_document(kvp("$or", make_array(
            make_document(kvp("syncPins", make_document(kvp("$exists", false)))),
            make_document(kvp("syncPins", make_document(kvp("$size", 0))))
        )));
    }

    /** @brief Whether a checked record is kept by no sync log. */
    bool keptByNone(const docseal::Doc& doc) {
        const docseal::Value* pins = doc.get("syncPins");
        return !pins || !pins->isArray() || pins->items().empty();
    }

    // Records and uses are sealed; chunks are not (the clients seal their bytes).
    // A record or use that fails its seal is treated as not there.

    /** @brief The ids of the records @p filter matches that carry their seal. */
    QVector<QString> checkedIds(mongocxx::collection& files, bsoncxx::document::view filter) {
        QVector<QString> ids;
        for (const auto& doc : files.find(filter)) {
            if (!docseal::verify(kFiles, doc)) continue;
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
                ids.append(QString::fromStdString(std::string(e.get_string().value)));
        }
        return ids;
    }

    /** @brief Whether @p filter matches a use that carries its seal. */
    bool anyCheckedUse(mongocxx::collection& uses, bsoncxx::document::view filter) {
        for (const auto& doc : uses.find(filter))
            if (docseal::verify(kUses, doc)) return true;
        return false;
    }
}

AttachmentDatabase::AttachmentDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file\n");

    // The driver instance is MessageDatabase's, which is always constructed
    // first: there may only be one per process.
    dbName_ = dotenv::config.get<std::string>("MSG_DB_NAME", "");
    if (dbName_.empty())
        throw std::runtime_error("AttachmentDatabase: MSG_DB_NAME must be set in .env to the MongoDB database the server uses");
    auto uri = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");
    // Sized as MessageDatabase's: a connection per handler thread and a few
    // more, and a wait for one that gives up rather than hang.
    const int poolSize = std::clamp(dotenv::config.get<int>("MONGO_POOL_SIZE", threads::databaseConnections()), 2, 500);
    uri += (uri.find('?') == std::string::npos) ? '?' : '&';
    uri += "maxPoolSize=" + std::to_string(poolSize) + "&waitQueueTimeoutMS=30000";

    pool_ = std::make_unique<mongocxx::pool>(mongocxx::uri{uri});
    ensureIndexes();
}

void AttachmentDatabase::ensureIndexes() {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    // Records are sealed, so they expire through sweepExpired(), which tells
    // the anchor: a TTL index would delete them behind its back. An older
    // server's TTL index on them goes first, or the plain one would clash
    // with it. Chunks are not sealed and keep theirs.
    auto files = db[kFiles];
    std::string oldTtl;
    for (const auto& index : files.list_indexes()) {
        const auto key = index["key"];
        if (!index["expireAfterSeconds"] || !key || key.type() != bsoncxx::type::k_document) continue;
        const auto spec = key.get_document().value;
        if (std::distance(spec.begin(), spec.end()) != 1 || !spec["expiresAt"]) continue;
        if (auto name = index["name"]; name && name.type() == bsoncxx::type::k_string)
            oldTtl = std::string(name.get_string().value);
    }
    if (!oldTtl.empty()) files.indexes().drop_one(oldTtl);
    files.create_index(make_document(kvp("expiresAt", 1)));

    mongocxx::options::index ttl;
    ttl.expire_after(std::chrono::seconds(0));
    db[kChunks].create_index(make_document(kvp("expiresAt", 1)), ttl);

    db[kFiles].create_index(make_document(kvp("messageId", 1)));
    db[kFiles].create_index(make_document(kvp("owner", 1)));
    db[kFiles].create_index(make_document(kvp("recipient", 1)));
    db[kChunks].create_index(make_document(kvp("attachmentId", 1)));
    db[kFiles].create_index(make_document(kvp("reflex", 1)));
    db[kFiles].create_index(make_document(kvp("fromLink", 1), kvp("fromRemoteUser", 1)));
    db[kFiles].create_index(make_document(kvp("toLink", 1), kvp("owner", 1)));
    db[kChunks].create_index(make_document(kvp("fromLink", 1), kvp("fromRemoteUser", 1)));
    db[kChunks].create_index(make_document(kvp("toUser", 1)));
    db[kFiles].create_index(make_document(kvp("hub", 1), kvp("hubPost", 1)));
    db[kChunks].create_index(make_document(kvp("hub", 1)));
    db[kUses].create_index(make_document(kvp("a", 1), kvp("m", 1)));
    db[kUses].create_index(make_document(kvp("a", 1), kvp("c", 1)));
    db[kUses].create_index(make_document(kvp("m", 1)));
    db[kUses].create_index(make_document(kvp("a", 1), kvp("u", 1)));
}

bool AttachmentDatabase::putChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", chunkId(id, index)));
        doc.append(kvp("attachmentId", id.toStdString()));
        doc.append(kvp("n", static_cast<int32_t>(index)));
        doc.append(kvp("data", bsoncxx::types::b_binary{
            bsoncxx::binary_sub_type::k_binary,
            static_cast<uint32_t>(data.size()),
            reinterpret_cast<const uint8_t*>(data.constData())}));
        doc.append(kvp("expiresAt", asDate(orphanedAt)));
        db[kChunks].insert_one(doc.view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Storing chunk" << index << "of attachment" << id << "failed:" << e.what();
        return false;
    }
}

void AttachmentDatabase::discard(const QString& id) {
    // The pool is inside the try: acquire() throws when MongoDB is out of
    // reach, and this runs from a destructor and from runnables that would
    // take the server down with it.
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];

        db[kChunks].delete_many(make_document(kvp("attachmentId", id.toStdString())).view());
    } catch (const std::exception& e) {
        // They expire on their own; nothing fetches them meanwhile, having no record.
        qWarning() << "Deleting the chunks of unfinished attachment" << id << "failed:" << e.what();
    }
}

bool AttachmentDatabase::finish(const AttachmentRecord& record) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];
    const std::string id = record.id.toStdString();

    try {
        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", id));
        doc.append(kvp("owner", asB64(record.owner)));
        doc.append(kvp("scope", std::string(record.dm ? "dm" : (record.hub.isEmpty() ? "channel" : "hub"))));
        if (record.dm) {
            doc.append(kvp("recipient", asB64(record.recipient)));
            doc.append(kvp("ownerDevice", record.ownerDevice.toStdString()));
            bsoncxx::builder::basic::array devices;
            for (const QString& d : record.devices) devices.append(d.toStdString());
            doc.append(kvp("devices", devices.extract()));
            doc.append(kvp("fetched", make_array()));
        }
        if (record.toLinkId != 0) {
            doc.append(kvp("toLink", asB64(record.toLinkId)));
            doc.append(kvp("toRemoteUser", asB64(record.toRemoteUser)));
            doc.append(kvp("pushedFor", make_array()));
        }
        if (record.fromLinkId != 0) {
            doc.append(kvp("fromLink", asB64(record.fromLinkId)));
            doc.append(kvp("fromRemoteUser", asB64(record.fromRemoteUser)));
        }
        if (!record.hub.isEmpty()) {
            doc.append(kvp("hub", record.hub.toStdString()));
            doc.append(kvp("hash", record.hash.toStdString()));
            if (!record.hubFp.isEmpty()) {
                doc.append(kvp("hubFp", record.hubFp.toStdString()));
                doc.append(kvp("hubUser", asB64(record.hubUser)));
            }
        }
        doc.append(kvp("size", bsoncxx::types::b_int64{record.size}));
        doc.append(kvp("chunkCount", static_cast<int32_t>(record.chunkCount)));
        doc.append(kvp("createdAt", asDate(QDateTime::currentDateTimeUtc())));
        if (record.expiresAt.isValid()) doc.append(kvp("expiresAt", asDate(record.expiresAt)));
        const auto chunks = make_document(kvp("attachmentId", id));
        if (!docseal::insertOne(db[kFiles], doc.view())) {
            // Refused: the anchor's journal failed, or the records are read-only.
            qWarning() << "Storing attachment" << record.id << "was refused";
            db[kChunks].delete_many(chunks.view());
            return false;
        }

        // From an orphan's day to the file's own lifetime; a hub file's parked chunks no longer count apart (hubBytes()).
        if (record.expiresAt.isValid() && !record.hub.isEmpty())
            db[kChunks].update_many(chunks.view(),
                make_document(kvp("$set", make_document(kvp("expiresAt", asDate(record.expiresAt)))),
                              kvp("$unset", make_document(kvp("hub", "")))).view());
        else if (record.expiresAt.isValid())
            db[kChunks].update_many(chunks.view(),
                make_document(kvp("$set", make_document(kvp("expiresAt", asDate(record.expiresAt))))).view());
        else
            db[kChunks].update_many(chunks.view(),
                make_document(kvp("$unset", make_document(kvp("expiresAt", "")))).view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Storing attachment" << record.id << "failed:" << e.what();
        // Record first, as in remove(): a record whose chunks are going must not be served.
        try {
            auto files = db[kFiles];
            if (docseal::deleteMany(files, make_document(kvp("_id", id)).view()).ok)
                db[kChunks].delete_many(make_document(kvp("attachmentId", id)).view());
        } catch (const std::exception&) {
            // What is left expires: the chunks within a day, the record with its lifetime.
        }
        return false;
    }
}

std::optional<AttachmentRecord> AttachmentDatabase::find(const QString& id) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    auto filter = make_document(kvp("$and", make_array(
        make_document(kvp("_id", id.toStdString())), notExpired())));
    auto doc = coll.find_one(filter.view());
    // Checked: the record decides who may fetch the file. A broken one is no such file.
    if (!doc || !docseal::verify(kFiles, doc->view())) return std::nullopt;

    const auto v = doc->view();
    AttachmentRecord r;
    r.id        = id;
    r.owner     = getU64(v, "owner");
    r.recipient = getU64(v, "recipient");
    r.messageId = getU64(v, "messageId");
    r.reflexId  = getU64(v, "reflex");
    r.albumId   = getU64(v, "album");
    r.toLinkId       = getU64(v, "toLink");
    r.toRemoteUser   = getU64(v, "toRemoteUser");
    r.fromLinkId     = getU64(v, "fromLink");
    r.fromRemoteUser = getU64(v, "fromRemoteUser");
    if (auto e = v["pushDelivered"]; e && e.type() == bsoncxx::type::k_bool) r.pushDelivered = e.get_bool().value;

    if (auto e = v["scope"]; e && e.type() == bsoncxx::type::k_string)
        r.dm = std::string(e.get_string().value) == "dm";
    const auto text = [&v](const char* field) {
        if (auto e = v[field]; e && e.type() == bsoncxx::type::k_string) return QString::fromStdString(std::string(e.get_string().value));
        return QString();
    };
    r.hub = text("hub");
    r.hubFp = text("hubFp");
    r.hubUser = getU64(v, "hubUser");
    r.hash = text("hash");
    r.hubPost = text("hubPost");
    r.hubChannel = text("hubCh");
    if (auto e = v["ownerDevice"]; e && e.type() == bsoncxx::type::k_string)
        r.ownerDevice = QString::fromStdString(std::string(e.get_string().value));
    const auto strings = [&v](const char* field) {
        QStringList out;
        if (auto e = v[field]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& item : e.get_array().value)
                if (item.type() == bsoncxx::type::k_string) out << QString::fromStdString(std::string(item.get_string().value));
        return out;
    };
    r.devices = strings("devices");
    r.fetched = strings("fetched");
    r.pushedFor = strings("pushedFor");
    if (auto e = v["syncPins"]; e && e.type() == bsoncxx::type::k_array)
        for (const auto& item : e.get_array().value)
            if (item.type() == bsoncxx::type::k_int64) r.syncPins << static_cast<uint64_t>(item.get_int64().value);
    if (auto e = v["size"]; e && e.type() == bsoncxx::type::k_int64)
        r.size = e.get_int64().value;
    if (auto e = v["chunkCount"]; e && e.type() == bsoncxx::type::k_int32)
        r.chunkCount = e.get_int32().value;
    if (auto e = v["expiresAt"]; e && e.type() == bsoncxx::type::k_date)
        r.expiresAt = QDateTime::fromMSecsSinceEpoch(e.get_date().value.count(), QTimeZone::UTC);

    return r;
}

QByteArray AttachmentDatabase::chunk(const QString& id, int index) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kChunks];

    auto doc = coll.find_one(make_document(kvp("_id", chunkId(id, index))).view());
    if (!doc) return {};
    auto data = doc->view()["data"];
    if (!data || data.type() != bsoncxx::type::k_binary) return {};
    const auto bin = data.get_binary();
    return QByteArray(reinterpret_cast<const char*>(bin.bytes), static_cast<qsizetype>(bin.size));
}

bool AttachmentDatabase::areUnsentChannelUploads(const QVector<QString>& ids, uint64_t owner) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    auto filter = make_document(kvp("$and", make_array(
        make_document(
            kvp("_id", make_document(kvp("$in", idArray(ids)))),
            kvp("owner", asB64(owner)),
            kvp("scope", "channel"),
            kvp("messageId", make_document(kvp("$exists", false)))),
        notExpired())));
    // Counted on checked records: the answer lets a message name these files.
    return checkedIds(coll, filter.view()).size() == ids.size();
}

bool AttachmentDatabase::bindToMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        // Only what no message has claimed: the filter is the check, so two
        // sends racing for one blob cannot both match it. Each record is
        // checked and written on the version it was read with, so the check
        // still holds when it is written.
        auto files = db[kFiles];
        const auto result = docseal::updateMany(files,
            make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))), kvp("owner", asB64(owner)),
                          kvp("scope", "channel"), kvp("messageId", make_document(kvp("$exists", false)))).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("messageId", asB64(messageId)))),
                                               kvp("$unset", make_document(kvp("expiresAt", "")))).view()));
        if (!result.ok || result.changed != static_cast<std::int64_t>(ids.size())) return false;

        db[kChunks].update_many(
            make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view(),
            make_document(kvp("$unset", make_document(kvp("expiresAt", "")))).view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Binding attachments to message" << messageId << "failed:" << e.what();
        return false;
    }
}

bool AttachmentDatabase::rebindMessage(uint64_t from, uint64_t to) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        auto files = db[kFiles];
        return docseal::updateMany(files, make_document(kvp("messageId", asB64(from))).view(),
                                   docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("messageId", asB64(to))))).view())).ok;
    } catch (const std::exception& e) {
        qWarning() << "Moving the files of" << from << "to message" << to << "failed:" << e.what();
        return false;
    }
}

qint64 AttachmentDatabase::bytesStoredForOwner(uint64_t owner) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    try {
        // Summed by MongoDB, unchecked: an account's files have no limit in
        // number (sent ones live as long as their messages), so reading and
        // checking each of them on every upload would grow without bound. The
        // sum only decides a storage quota, and whoever could change a record's
        // size outside the server could as well delete records.
        mongocxx::pipeline stages;
        stages.match(make_document(kvp("$and", make_array(make_document(kvp("owner", asB64(owner))), unpinned()))));
        stages.group(make_document(kvp("_id", bsoncxx::types::b_null{}),
                                   kvp("total", make_document(kvp("$sum", "$size")))));
        for (const auto& doc : coll.aggregate(stages)) {
            if (auto e = doc["total"]; e) {
                if (e.type() == bsoncxx::type::k_int64) return e.get_int64().value;
                if (e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
                if (e.type() == bsoncxx::type::k_double) return static_cast<qint64>(e.get_double().value);
            }
        }
    } catch (const std::exception& e) {
        qWarning() << "Summing attachments of" << owner << "failed:" << e.what();
    }
    return 0;
}

int AttachmentDatabase::removeForMessages(const QVector<uint64_t>& messageIds) {
    if (messageIds.isEmpty()) return 0;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    bsoncxx::builder::basic::array msgs;
    for (uint64_t id : messageIds) msgs.append(asB64(id));
    auto filter = make_document(kvp("messageId", make_document(kvp("$in", msgs))));

    // Only checked records go with the messages: a message id written into
    // a record outside the server deletes nothing.
    auto files = db[kFiles];
    // Records first, as in remove(): refused, their chunks stay with them.
    const QVector<QString> ids = checkedIds(files, filter.view());
    int removed = 0;
    if (!ids.isEmpty()) {
        const auto gone = docseal::deleteMany(files, make_document(kvp("_id", make_document(kvp("$in", idArray(ids))))).view());
        if (gone.ok) {
            db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());
            removed = static_cast<int>(ids.size());
        }
    }

    // A reflex's blobs these messages showed: no longer kept by them, and gone if nothing else keeps them.
    QVector<QString> shown;
    const auto uses = make_document(kvp("m", make_document(kvp("$in", msgs.view()))));
    for (const auto& doc : db[kUses].find(uses.view())) {
        if (!docseal::verify(kUses, doc)) continue;
        if (auto e = doc["a"]; e && e.type() == bsoncxx::type::k_string) {
            const QString id = QString::fromStdString(std::string(e.get_string().value));
            if (!shown.contains(id)) shown.append(id);
        }
    }
    if (!shown.isEmpty()) {
        auto usesColl = db[kUses];
        if (docseal::deleteMany(usesColl, uses.view()).ok) collectUnheld(shown);
    }
    return removed;
}

bool AttachmentDatabase::areShowableByReflex(const QVector<QString>& ids, uint64_t saver, uint64_t reflexId) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    auto unsent = make_document(kvp("$and", make_array(
        make_document(kvp("owner", asB64(saver)), kvp("scope", "channel"), kvp("messageId", make_document(kvp("$exists", false)))),
        notExpired())));
    auto filter = make_document(
        kvp("_id", make_document(kvp("$in", idArray(ids)))),
        kvp("$or", make_array(make_document(kvp("scope", "reflex"), kvp("reflex", asB64(reflexId))), unsent.view())));
    // Counted on checked records: the answer lets a reflex show these files.
    return checkedIds(coll, filter.view()).size() == ids.size();
}

bool AttachmentDatabase::takeForReflex(const QVector<QString>& ids, uint64_t saver, uint64_t reflexId) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        auto unsent = make_document(kvp("$and", make_array(
            make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))), kvp("owner", asB64(saver)),
                          kvp("scope", "channel"), kvp("messageId", make_document(kvp("$exists", false)))),
            notExpired())));
        auto files = db[kFiles];
        docseal::updateMany(files, unsent.view(),
            docseal::applyUpdate(make_document(
                kvp("$set", make_document(kvp("scope", "reflex"), kvp("reflex", asB64(reflexId)), kvp("held", true))),
                kvp("$unset", make_document(kvp("expiresAt", "")))).view()));

        // Its chunks live as long as it now: only those of blobs that are the reflex's.
        const QVector<QString> owned = checkedIds(files, make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))),
                                                                       kvp("scope", "reflex"), kvp("reflex", asB64(reflexId))).view());
        if (!owned.isEmpty())
            db[kChunks].update_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(owned))))).view(),
                                    make_document(kvp("$unset", make_document(kvp("expiresAt", "")))).view());
        return owned.size() == ids.size();
    } catch (const std::exception& e) {
        qWarning() << "Giving attachments to reflex" << reflexId << "failed:" << e.what();
        return false;
    }
}

void AttachmentDatabase::setHeldByReflex(uint64_t reflexId, const QSet<QString>& held) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        const QVector<QString> keep(held.begin(), held.end());
        const auto mine = [&](bool kept) {
            return make_document(kvp("scope", "reflex"), kvp("reflex", asB64(reflexId)),
                                 kvp("_id", make_document(kvp(std::string(kept ? "$in" : "$nin"), idArray(keep)))));
        };
        // Only those whose flag changes: a sweep reads and checks each record it touches.
        const auto flip = [&](bool kept) {
            return make_document(kvp("$and", make_array(mine(kept), make_document(kvp("held", make_document(kvp("$ne", kept)))))));
        };
        auto files = db[kFiles];
        docseal::updateMany(files, flip(true).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("held", true)))).view()));
        docseal::updateMany(files, flip(false).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("held", false)))).view()));

        collectUnheld(checkedIds(files, mine(false).view()));
    } catch (const std::exception& e) {
        // What is not collected now is collected with the next save, or when its messages go.
        qWarning() << "Updating what reflex" << reflexId << "holds failed:" << e.what();
    }
}

void AttachmentDatabase::collectUnheld(const QVector<QString>& ids) {
    if (ids.isEmpty()) return;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    auto files = db[kFiles];
    auto uses = db[kUses];
    const QVector<QString> unheld = checkedIds(files, make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))),
                                                                    kvp("scope", "reflex"), kvp("held", false)).view());

    for (const QString& id : unheld) {
        if (anyCheckedUse(uses, make_document(kvp("a", id.toStdString()), kvp("m", make_document(kvp("$gt", asB64(0))))).view()))
            continue;

        remove(id);
        docseal::deleteMany(uses, make_document(kvp("a", id.toStdString())).view());
    }
}

bool AttachmentDatabase::noteShown(const QVector<QString>& ids, uint64_t channelId, uint64_t messageId) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        for (const QString& id : ids)
            if (!docseal::insertOne(db[kUses], make_document(kvp("a", id.toStdString()), kvp("c", asB64(channelId)),
                                                                           kvp("m", asB64(messageId))).view()))
                return false;
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Noting where reflex attachments are shown failed:" << e.what();
        return false;
    }
}

void AttachmentDatabase::grantTo(const QVector<QString>& ids, uint64_t userId) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        // Once per person, however often they are answered with it: an
        // existing grant is left as it is, a missing one inserted sealed.
        auto uses = db[kUses];
        for (const QString& id : ids) {
            const auto grant = make_document(kvp("a", id.toStdString()), kvp("u", asB64(userId)), kvp("m", asB64(0)));
            docseal::WriteOptions upsert;
            upsert.upsert = true;
            upsert.onInsert = docseal::applyUpdate(make_document(kvp("$set", grant.view())).view());
            docseal::updateOne(uses, grant.view(), [](docseal::Doc&) { return true; }, upsert);
        }
    } catch (const std::exception& e) {
        qWarning() << "Granting reflex attachments to" << userId << "failed:" << e.what();
    }
}

bool AttachmentDatabase::isGrantedTo(const QString& id, uint64_t userId) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kUses];
    // Checked: a grant lets this person fetch the file.
    return anyCheckedUse(coll, make_document(kvp("a", id.toStdString()), kvp("u", asB64(userId))).view());
}

QVector<uint64_t> AttachmentDatabase::channelsShowing(const QString& id) {
    QVector<uint64_t> out;
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kUses];

    try {
        // Read whole and checked, not by distinct: a channel here lets its readers fetch the file.
        for (const auto& doc : coll.find(make_document(kvp("a", id.toStdString()), kvp("m", make_document(kvp("$gt", asB64(0))))).view())) {
            if (!docseal::verify(kUses, doc)) continue;
            if (auto c = doc["c"]; c && c.type() == bsoncxx::type::k_int64) {
                const auto channel = static_cast<uint64_t>(c.get_int64().value);
                if (!out.contains(channel)) out.append(channel);
            }
        }
    } catch (const std::exception& e) {
        qWarning() << "Reading where attachment" << id << "is shown failed:" << e.what();
    }
    return out;
}

bool AttachmentDatabase::bindToAlbum(const QString& id, uint64_t owner, uint64_t albumId) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        // Only an upload nothing has claimed: the filter is the check, as in bindToMessage().
        auto files = db[kFiles];
        const auto outcome = docseal::updateOne(files,
            make_document(kvp("_id", id.toStdString()), kvp("owner", asB64(owner)), kvp("scope", "channel"),
                          kvp("messageId", make_document(kvp("$exists", false))), kvp("reflex", make_document(kvp("$exists", false))),
                          kvp("album", make_document(kvp("$exists", false)))).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("album", asB64(albumId)))),
                                               kvp("$unset", make_document(kvp("expiresAt", "")))).view()));
        if (outcome != docseal::Outcome::Done) return false;

        db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                                make_document(kvp("$unset", make_document(kvp("expiresAt", "")))).view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Binding a cover to album" << albumId << "failed:" << e.what();
        return false;
    }
}

void AttachmentDatabase::removeForAlbums(const QVector<uint64_t>& albumIds) {
    if (albumIds.isEmpty()) return;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    bsoncxx::builder::basic::array albums;
    for (uint64_t id : albumIds) albums.append(asB64(id));
    auto files = db[kFiles];
    const QVector<QString> ids = checkedIds(files, make_document(kvp("album", make_document(kvp("$in", albums)))).view());
    if (ids.isEmpty()) return;
    if (!docseal::deleteMany(files, make_document(kvp("_id", make_document(kvp("$in", idArray(ids))))).view()).ok) return;
    db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());
}

QVector<QString> AttachmentDatabase::filesOfMessage(uint64_t messageId) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];
    try {
        return checkedIds(coll, make_document(kvp("messageId", asB64(messageId))).view());
    } catch (const std::exception& e) {
        qWarning() << "filesOfMessage failed:" << e.what();
        return {};
    }
}

int AttachmentDatabase::countOfMessage(uint64_t messageId, const QVector<QString>& ids, uint64_t owner) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    try {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("messageId", asB64(messageId)));
        if (!ids.isEmpty()) {
            filter.append(kvp("_id", make_document(kvp("$in", idArray(ids)))));
            filter.append(kvp("owner", asB64(owner)));

            // Counted on checked records: what the owner lets go makes room for files an edit adds.
            return static_cast<int>(checkedIds(coll, filter.view()).size());
        }
        // A limit: a record added outside the server only makes it hit sooner.
        return static_cast<int>(coll.count_documents(filter.view()));
    } catch (const std::exception& e) {
        qWarning() << "Counting the files of message" << messageId << "failed:" << e.what();
        return -1;
    }
}

int AttachmentDatabase::removeOwnedOfMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId) {
    if (ids.isEmpty()) return 0;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    // Only what the message holds and its owner uploaded: nothing of anyone else's, nothing elsewhere.
    // Checked: the owner decides who may delete, so each record goes only as it was checked.
    QVector<QString> found;
    auto files = db[kFiles];
    for (const QString& id : ids) {
        const auto filter = make_document(kvp("_id", id.toStdString()), kvp("owner", asB64(owner)),
                                          kvp("messageId", asB64(messageId)));
        if (docseal::deleteOne(files, filter.view()) == docseal::Outcome::Done) found.append(id);
    }
    if (found.isEmpty()) return 0;
    db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(found))))).view());
    return static_cast<int>(found.size());
}

void AttachmentDatabase::remove(const QString& id) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    // Record first: from then on no fetch can start on chunks that are going.
    // Refused, the file stays whole.
    auto files = db[kFiles];
    if (!docseal::deleteMany(files, make_document(kvp("_id", id.toStdString())).view()).ok) return;
    db[kChunks].delete_many(make_document(kvp("attachmentId", id.toStdString())).view());
}

int AttachmentDatabase::sweepExpired() {
    try {
        auto entry = pool_->acquire();
        auto files = (*entry)[dbName_][kFiles];

        // Their chunks carry the same expiresAt under their own TTL index, so
        // MongoDB deletes them by itself; only the sealed records go here.
        const auto expired = make_document(kvp("expiresAt", make_document(kvp("$lte", asDate(QDateTime::currentDateTimeUtc())))));
        const auto gone = docseal::deleteMany(files, expired.view());
        if (!gone.ok) qWarning() << "Deleting expired attachments failed or was refused; tried again at the next sweep";
        return static_cast<int>(gone.changed);
    } catch (const std::exception& e) {
        qWarning() << "Deleting expired attachments failed:" << e.what();
        return 0;
    }
}

int AttachmentDatabase::purgeOwner(uint64_t userId, bool anonymize, uint64_t anonymousId) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    auto filter = make_document(kvp("$or", make_array(
        make_document(kvp("scope", "dm"), kvp("owner", asB64(userId))),
        make_document(kvp("scope", "dm"), kvp("recipient", asB64(userId))),
        make_document(kvp("owner", asB64(userId)), kvp("scope", "channel"), kvp("messageId", make_document(kvp("$exists", false)))),
        // Hub uploads no post names (17g-6b); those on posts go with the posts, as the hub's host decides.
        make_document(kvp("owner", asB64(userId)), kvp("scope", "hub"), kvp("hubPost", make_document(kvp("$exists", false))))
    )));

    // Its own sync log keeps nothing any more.
    auto files = db[kFiles];
    docseal::updateMany(files, make_document(kvp("syncPins", asB64(userId))).view(), [userId](docseal::Doc& doc) {
        return doc.pullEqual("syncPins", docseal::Value(static_cast<int64_t>(userId))) > 0;
    });

    // Checked: the owner and recipient fields decide what goes, so each record goes only as it was checked.
    // One another account's sync log keeps stays: it is that account's history too.
    QVector<QString> ids;
    for (const QString& id : checkedIds(files, filter.view())) {
        const auto one = make_document(kvp("$and", make_array(make_document(kvp("_id", id.toStdString())), filter.view())));
        if (docseal::deleteOne(files, one.view(), keptByNone) == docseal::Outcome::Done) ids.append(id);
    }
    if (!ids.isEmpty())
        db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());

    if (anonymize)
        docseal::updateMany(files, make_document(kvp("owner", asB64(userId))).view(),
                            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("owner", asB64(anonymousId))))).view()));

    return static_cast<int>(ids.size());
}

int AttachmentDatabase::pendingCountForOwner(uint64_t owner) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    auto filter = make_document(
        kvp("owner", asB64(owner)),
        kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))));
    return static_cast<int>(coll.count_documents(filter.view()));
}

bool AttachmentDatabase::releaseByDevice(const QString& id, const QString& device) {
    auto entry = pool_->acquire();
    auto files = (*entry)[dbName_][kFiles];

    // Checked as it is changed: only a device the record names is added, and the record decides when it goes.
    docseal::Doc after;
    docseal::WriteOptions options;
    options.after = &after;
    const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString()), kvp("scope", "dm")).view(),
        [&device](docseal::Doc& doc) {
            const docseal::Value* devices = doc.get("devices");
            if (!devices || !devices->isArray()) return false;
            const bool listed = std::any_of(devices->items().cbegin(), devices->items().cend(),
                                            [&device](const docseal::Value& v) { return v.toString() == device.toStdString(); });
            return listed && doc.addToSet("fetched", docseal::Value(device));
        }, options);
    if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) return false;

    // Every intended device has it: nothing is left waiting for the file.
    const docseal::Value* devices = after.get("devices");
    const docseal::Value* fetched = after.get("fetched");
    if (!devices || !fetched || !devices->isArray() || !fetched->isArray()) return false;
    for (const docseal::Value& d : devices->items()) {
        const bool has = std::any_of(fetched->items().cbegin(), fetched->items().cend(),
                                     [&d](const docseal::Value& f) { return f.toString() == d.toString(); });
        if (!has) return false;
    }

    // A file for a person on a linked server stays until a send that carried it was delivered: a Retry pushes it again.
    if (const docseal::Value* link = after.get("toLink"); link && link->toInt() != 0) {
        const docseal::Value* delivered = after.get("pushDelivered");
        const docseal::Value* waiting = after.get("pushedFor");
        if (!delivered || !delivered->toBool() || (waiting && waiting->isArray() && !waiting->items().empty())) return false;
    }

    // Unless a sync log keeps it: then it stays, fetchable by that account's devices.
    return removeUnlessPinned(id);
}

int AttachmentDatabase::parkedCountForRecipient(uint64_t recipient, uint64_t sender) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    bsoncxx::builder::basic::document filter;
    filter.append(kvp("recipient", asB64(recipient)));
    if (sender != 0) filter.append(kvp("owner", asB64(sender)));
    filter.append(kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))));
    return static_cast<int>(coll.count_documents(filter.view()));
}

PinResult AttachmentDatabase::pinForAccount(const QString& id, uint64_t userId) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];

        // Checked as it is changed: a DM file only, not expired, and it no longer expires while kept.
        const int64_t account = static_cast<int64_t>(userId);
        docseal::Doc before;
        docseal::WriteOptions options;
        options.before = &before;
        const auto filter = make_document(kvp("$and", make_array(
            make_document(kvp("_id", id.toStdString()), kvp("scope", "dm")), notExpired())));
        const auto outcome = docseal::updateOne(files, filter.view(), [account](docseal::Doc& doc) {
            bool changed = doc.addToSet("syncPins", docseal::Value(account));
            if (doc.has("expiresAt")) changed = doc.unset("expiresAt") || changed;
            return changed;
        }, options);
        if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) return PinResult::Gone;

        // Its chunks follow, or MongoDB's own index would take them at the old time.
        db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                                make_document(kvp("$unset", make_document(kvp("expiresAt", "")))).view());

        const docseal::Value* pins = before.get("syncPins");
        const bool had = pins && pins->isArray()
                      && std::any_of(pins->items().cbegin(), pins->items().cend(),
                                     [account](const docseal::Value& v) { return v.toInt() == account; });
        return had ? PinResult::Already : PinResult::Added;
    } catch (const std::exception& e) {
        qWarning() << "Pinning attachment" << id << "failed:" << e.what();
        return PinResult::Gone;
    }
}

void AttachmentDatabase::unpinForAccount(const QStringList& ids, uint64_t userId, qint64 lifetimeSecs) {
    if (ids.isEmpty()) return;

    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];
        const int64_t account = static_cast<int64_t>(userId);
        const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();

        for (const QString& id : ids) {
            docseal::Doc after;
            docseal::WriteOptions options;
            options.after = &after;
            const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString()), kvp("scope", "dm")).view(),
                [account](docseal::Doc& doc) { return doc.pullEqual("syncPins", docseal::Value(account)) > 0; }, options);
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) continue;
            if (!keptByNone(after)) continue;

            // Nobody keeps it now: as if it had never been kept. Every device it was for has it,
            // or its time is over: it goes. Otherwise it waits for them until then.
            const docseal::Value* devices = after.get("devices");
            const docseal::Value* fetched = after.get("fetched");
            bool everyone = devices && fetched && devices->isArray() && fetched->isArray() && !devices->items().empty();
            if (everyone)
                for (const docseal::Value& d : devices->items())
                    everyone = everyone && std::any_of(fetched->items().cbegin(), fetched->items().cend(),
                                                       [&d](const docseal::Value& f) { return f.toString() == d.toString(); });

            const docseal::Value* created = after.get("createdAt");
            const qint64 untilMs = created && created->kind() == docseal::Value::Kind::Scalar && created->scalar().type() == bsoncxx::type::k_date
                                 ? created->scalar().get_date().value.count() + lifetimeSecs * 1000 : nowMs;
            if (everyone || untilMs <= nowMs) {
                removeUnlessPinned(id);
                continue;
            }

            const auto until = asDate(QDateTime::fromMSecsSinceEpoch(untilMs, QTimeZone::UTC));
            const auto set = docseal::updateOne(files, make_document(kvp("_id", id.toStdString())).view(),
                [untilMs](docseal::Doc& doc) {
                    if (!keptByNone(doc)) return false;
                    doc.set("expiresAt", docseal::Value::date(untilMs));
                    return true;
                });
            if (set == docseal::Outcome::Done)
                db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                                        make_document(kvp("$set", make_document(kvp("expiresAt", until)))).view());
        }
    } catch (const std::exception& e) {
        qWarning() << "Letting go of kept attachments failed:" << e.what();
    }
}

QVector<AttachmentRecord> AttachmentDatabase::syncPinnedFiles(const QString& afterId, int limit, QString* last) {
    QVector<AttachmentRecord> out;
    last->clear();
    try {
        auto entry = pool_->acquire();
        auto files = (*entry)[dbName_][kFiles];

        mongocxx::options::find page;
        page.sort(make_document(kvp("_id", 1)));
        page.limit(std::max(1, limit));

        bsoncxx::builder::basic::document filter;
        filter.append(kvp("scope", "dm"), kvp("syncPins.0", make_document(kvp("$exists", true))));
        if (!afterId.isEmpty()) filter.append(kvp("_id", make_document(kvp("$gt", afterId.toStdString()))));

        int seen = 0;
        QString lastId;
        for (const auto& doc : files.find(filter.view(), page)) {
            ++seen;
            const auto id = doc["_id"];
            if (!id || id.type() != bsoncxx::type::k_string) continue;
            lastId = QString::fromStdString(std::string(id.get_string().value));

            // Checked: a broken record keeps nothing, and is the scrub's to report.
            if (!docseal::verify(kFiles, doc)) continue;
            AttachmentRecord r;
            r.id = lastId;
            if (auto e = doc["syncPins"]; e && e.type() == bsoncxx::type::k_array)
                for (const auto& item : e.get_array().value)
                    if (item.type() == bsoncxx::type::k_int64) r.syncPins << static_cast<uint64_t>(item.get_int64().value);
            if (!r.syncPins.isEmpty()) out << r;
        }
        if (seen >= std::max(1, limit)) *last = lastId;
    } catch (const std::exception& e) {
        qWarning() << "Listing kept attachments failed:" << e.what();
        out.clear();
        last->clear();
    }
    return out;
}

bool AttachmentDatabase::removeUnlessPinned(const QString& id) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];

        // Record first, as in remove(), and only as it was checked: a pin taken meanwhile keeps it.
        auto files = db[kFiles];
        if (docseal::deleteOne(files, make_document(kvp("_id", id.toStdString())).view(), keptByNone) != docseal::Outcome::Done)
            return false;
        db[kChunks].delete_many(make_document(kvp("attachmentId", id.toStdString())).view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Deleting attachment" << id << "failed:" << e.what();
        return false;
    }
}

// --- Files across Plexus links (17g-3) -------------------------------------------------------------

bool AttachmentDatabase::putRemoteChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt,
                                        uint64_t linkId, uint64_t remoteUser, uint64_t recipient) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];

        // The same chunk pushed again (a link that resent it) writes the same bytes over the same id.
        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", chunkId(id, index)));
        doc.append(kvp("attachmentId", id.toStdString()));
        doc.append(kvp("n", static_cast<int32_t>(index)));
        doc.append(kvp("data", bsoncxx::types::b_binary{
            bsoncxx::binary_sub_type::k_binary,
            static_cast<uint32_t>(data.size()),
            reinterpret_cast<const uint8_t*>(data.constData())}));
        doc.append(kvp("expiresAt", asDate(orphanedAt)));
        doc.append(kvp("fromLink", asB64(linkId)));
        doc.append(kvp("fromRemoteUser", asB64(remoteUser)));
        doc.append(kvp("toUser", asB64(recipient)));

        // Stored already (pushed again after a lost acknowledgement): kept as it is, with the expiry its record gave it.
        if (db[kChunks].count_documents(make_document(kvp("_id", chunkId(id, index))).view()) > 0) return true;

        db[kChunks].insert_one(doc.view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Storing pushed chunk" << index << "of" << id << "failed:" << e.what();
        return false;
    }
}

bool AttachmentDatabase::hasChunk(const QString& id, int index) {
    try {
        auto entry = pool_->acquire();
        return (*entry)[dbName_][kChunks].count_documents(make_document(kvp("_id", chunkId(id, index))).view()) > 0;
    } catch (const std::exception& e) {
        qWarning() << "Looking for chunk" << index << "of" << id << "failed:" << e.what();
        return false;
    }
}

int AttachmentDatabase::storedChunkCount(const QString& id) {
    try {
        auto entry = pool_->acquire();
        return static_cast<int>((*entry)[dbName_][kChunks].count_documents(make_document(kvp("attachmentId", id.toStdString())).view()));
    } catch (const std::exception& e) {
        qWarning() << "Counting the chunks of" << id << "failed:" << e.what();
        return -1;
    }
}

int AttachmentDatabase::parkedCountFromRemote(uint64_t recipient, uint64_t linkId, uint64_t remoteUser) {
    try {
        auto entry = pool_->acquire();
        auto filter = make_document(kvp("recipient", asB64(recipient)), kvp("fromLink", asB64(linkId)),
                                    kvp("fromRemoteUser", asB64(remoteUser)),
                                    kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))));
        return static_cast<int>((*entry)[dbName_][kFiles].count_documents(filter.view()));
    } catch (const std::exception& e) {
        qWarning() << "Counting parked files failed:" << e.what();
        return std::numeric_limits<int>::max();
    }
}

AttachmentDatabase::RemoteUsage AttachmentDatabase::remoteUsage(uint64_t linkId, uint64_t remoteUser, uint64_t recipient) {
    RemoteUsage usage;
    try {
        auto entry = pool_->acquire();
        auto chunks = (*entry)[dbName_][kChunks];

        // Counted from the chunks, finished files and unfinished alike: a peer that never sends the message still counts.
        // Unchecked, as bytesStoredForOwner(): they only decide bounds.
        const auto sumOf = [&](bsoncxx::document::view_or_value match) -> qint64 {
            mongocxx::pipeline stages;
            stages.match(std::move(match));
            stages.group(make_document(kvp("_id", bsoncxx::types::b_null{}),
                                       kvp("total", make_document(kvp("$sum", make_document(kvp("$binarySize", "$data")))))));
            for (const auto& doc : chunks.aggregate(stages)) {
                if (auto e = doc["total"]; e) {
                    if (e.type() == bsoncxx::type::k_int64) return e.get_int64().value;
                    if (e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
                    if (e.type() == bsoncxx::type::k_double) return static_cast<qint64>(e.get_double().value);
                }
            }
            return 0;
        };
        const auto filesOf = [&](bsoncxx::document::view_or_value match) -> int {
            mongocxx::pipeline stages;
            stages.match(std::move(match));
            stages.group(make_document(kvp("_id", "$attachmentId")));
            stages.count("n");
            for (const auto& doc : chunks.aggregate(stages))
                if (auto e = doc["n"]; e && e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
            return 0;
        };

        usage.linkBytes = sumOf(make_document(kvp("fromLink", asB64(linkId))));
        usage.remoteFiles = filesOf(make_document(kvp("fromLink", asB64(linkId)), kvp("fromRemoteUser", asB64(remoteUser))));
        usage.recipientFiles = filesOf(make_document(kvp("toUser", asB64(recipient))));
        usage.ok = true;
    } catch (const std::exception& e) {
        qWarning() << "Counting what links pushed failed:" << e.what();
    }
    return usage;
}

int AttachmentDatabase::parkedLocalCountForRecipient(uint64_t recipient) {
    try {
        auto entry = pool_->acquire();
        auto filter = make_document(kvp("recipient", asB64(recipient)), kvp("fromLink", make_document(kvp("$exists", false))),
                                    kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))));
        return static_cast<int>((*entry)[dbName_][kFiles].count_documents(filter.view()));
    } catch (const std::exception& e) {
        qWarning() << "Counting parked files failed:" << e.what();
        return std::numeric_limits<int>::max();
    }
}

bool AttachmentDatabase::extendParked(const QStringList& ids, const QDateTime& until) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];
        bool all = true;
        for (const QString& id : ids) {
            const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString()), kvp("scope", "dm")).view(),
                [&](docseal::Doc& doc) { return doc.set("expiresAt", docseal::Value::date(until.toMSecsSinceEpoch())); });
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) {
                all = false;
                continue;
            }
            db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                make_document(kvp("$set", make_document(kvp("expiresAt", asDate(until))))).view());
        }
        return all;
    } catch (const std::exception& e) {
        qWarning() << "Extending parked files failed:" << e.what();
        return false;
    }
}

int AttachmentDatabase::purgeRemote(uint64_t linkId, uint64_t remoteUser, uint64_t recipient) {
    if (linkId == 0) return 0;
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];

        bsoncxx::builder::basic::document filter;
        filter.append(kvp("fromLink", asB64(linkId)));
        if (remoteUser != 0) filter.append(kvp("fromRemoteUser", asB64(remoteUser)));
        if (recipient != 0) filter.append(kvp("recipient", asB64(recipient)));

        // Checked, as purgeOwner(): each record goes only as it was checked; one a sync log keeps stays.
        QVector<QString> ids;
        for (const QString& id : checkedIds(files, filter.view())) {
            const auto one = make_document(kvp("$and", make_array(make_document(kvp("_id", id.toStdString())), filter.view())));
            if (docseal::deleteOne(files, one.view(), keptByNone) == docseal::Outcome::Done) ids.append(id);
        }
        if (!ids.isEmpty())
            db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());

        // Chunks of files never finished, which have no record; for one recipient they cannot be told apart, so they
        // are left to their day's expiry then.
        if (recipient == 0) {
            bsoncxx::builder::basic::document loose;
            loose.append(kvp("fromLink", asB64(linkId)));
            if (remoteUser != 0) loose.append(kvp("fromRemoteUser", asB64(remoteUser)));
            loose.append(kvp("expiresAt", make_document(kvp("$exists", true))));
            db[kChunks].delete_many(loose.view());
        }
        return static_cast<int>(ids.size());
    } catch (const std::exception& e) {
        qWarning() << "Deleting what a link pushed failed:" << e.what();
        return 0;
    }
}

bool AttachmentDatabase::markPushed(const QStringList& ids, uint64_t owner, const QString& sendId) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];
        const QDateTime until = QDateTime::currentDateTimeUtc().addSecs(kDmFileLifetimeSecs);

        bool all = true;
        for (const QString& id : ids) {
            // Checked as it is changed: only the owner's file for a linked server.
            const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString()), kvp("scope", "dm")).view(),
                [&](docseal::Doc& doc) {
                    const docseal::Value* by = doc.get("owner");
                    const docseal::Value* link = doc.get("toLink");
                    if (!by || static_cast<uint64_t>(by->toInt()) != owner || !link || link->toInt() == 0) return false;
                    const docseal::Value* pushed = doc.get("pushedFor");
                    if (pushed && pushed->isArray() && pushed->items().size() >= 64) return false;
                    doc.addToSet("pushedFor", docseal::Value(sendId));
                    doc.set("expiresAt", docseal::Value::date(until.toMSecsSinceEpoch()));
                    return true;
                });
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) {
                all = false;
                continue;
            }

            // Its chunks live as long as it does.
            db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                make_document(kvp("$set", make_document(kvp("expiresAt", asDate(until))))).view());
        }
        return all;
    } catch (const std::exception& e) {
        qWarning() << "Noting pushed files failed:" << e.what();
        return false;
    }
}

void AttachmentDatabase::pushAnswered(uint64_t linkId, uint64_t owner, const QString& sendId, bool delivered) {
    try {
        auto entry = pool_->acquire();
        auto files = (*entry)[dbName_][kFiles];
        const auto filter = make_document(kvp("toLink", asB64(linkId)), kvp("owner", asB64(owner)), kvp("pushedFor", sendId.toStdString()));

        for (const QString& id : checkedIds(files, filter.view())) {
            docseal::Doc after;
            docseal::WriteOptions options;
            options.after = &after;
            const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString())).view(), [&](docseal::Doc& doc) {
                doc.pullEqual("pushedFor", docseal::Value(sendId));
                if (delivered) doc.set("pushDelivered", docseal::Value(true));
                return true;
            }, options);
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) continue;

            // Delivered once, no other send carrying it still waiting, every device of the sender has it: nothing needs it.
            const docseal::Value* done = after.get("pushDelivered");
            const docseal::Value* waiting = after.get("pushedFor");
            if (!done || !done->toBool() || (waiting && waiting->isArray() && !waiting->items().empty())) continue;
            const docseal::Value* devices = after.get("devices");
            const docseal::Value* fetched = after.get("fetched");
            bool everyone = true;
            if (devices && devices->isArray()) {
                for (const docseal::Value& d : devices->items()) {
                    const bool has = fetched && fetched->isArray()
                        && std::any_of(fetched->items().cbegin(), fetched->items().cend(),
                                       [&d](const docseal::Value& f) { return f.toString() == d.toString(); });
                    if (!has) everyone = false;
                }
            }
            if (everyone) removeUnlessPinned(id);
        }
    } catch (const std::exception& e) {
        qWarning() << "Letting go of pushed files failed:" << e.what();
    }
}

// --- Files of Plexus Hubs (17g-6b) -------------------------------------------------------------------------

namespace {
    /** @brief A hub's files on its host: its records, not the uploads a home server keeps for a hub hosted elsewhere. */
    bsoncxx::document::value hostedHubFiles(const QString& hub) {
        return make_document(kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", make_document(kvp("$exists", false))));
    }

    /** @brief The sum of the records' sizes (@p binary false) or of the chunks' bytes (@p binary true) @p match finds. */
    qint64 sumOf(mongocxx::collection& coll, bsoncxx::document::view_or_value match, bool binary) {
        mongocxx::pipeline stages;
        stages.match(std::move(match));
        if (binary)
            stages.group(make_document(kvp("_id", bsoncxx::types::b_null{}),
                                       kvp("total", make_document(kvp("$sum", make_document(kvp("$binarySize", "$data")))))));
        else
            stages.group(make_document(kvp("_id", bsoncxx::types::b_null{}), kvp("total", make_document(kvp("$sum", "$size")))));
        for (const auto& doc : coll.aggregate(stages)) {
            if (auto e = doc["total"]; e) {
                if (e.type() == bsoncxx::type::k_int64) return e.get_int64().value;
                if (e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
                if (e.type() == bsoncxx::type::k_double) return static_cast<qint64>(e.get_double().value);
            }
        }
        return 0;
    }
}

qint64 AttachmentDatabase::hubRecordBytes(const QString& hub) {
    try {
        auto entry = pool_->acquire();
        auto files = (*entry)[dbName_][kFiles];
        return sumOf(files, hostedHubFiles(hub), false);
    } catch (const std::exception& e) {
        qWarning() << "Counting a hub's files failed:" << e.what();
        return -1;
    }
}

qint64 AttachmentDatabase::hubLooseBytes(const QString& hub) {
    try {
        auto entry = pool_->acquire();
        auto chunks = (*entry)[dbName_][kChunks];
        return sumOf(chunks, make_document(kvp("hub", hub.toStdString())), true);
    } catch (const std::exception& e) {
        qWarning() << "Counting a hub's parked chunks failed:" << e.what();
        return -1;
    }
}

qint64 AttachmentDatabase::hubChunkSize(const QString& id) {
    try {
        auto entry = pool_->acquire();
        mongocxx::options::find opts;
        opts.projection(make_document(kvp("size", 1)));
        const auto doc = (*entry)[dbName_][kChunks].find_one(make_document(kvp("attachmentId", id.toStdString())).view(), opts);
        if (!doc) return 0;
        const auto e = doc->view()["size"];
        if (!e || e.type() != bsoncxx::type::k_int64) return 0;
        return e.get_int64().value;
    } catch (const std::exception& e) {
        qWarning() << "Reading a parked chunk's size failed:" << e.what();
        return -1;
    }
}

qint64 AttachmentDatabase::storedBytes(const QString& id) {
    try {
        auto entry = pool_->acquire();
        auto chunks = (*entry)[dbName_][kChunks];
        return sumOf(chunks, make_document(kvp("attachmentId", id.toStdString())), true);
    } catch (const std::exception& e) {
        qWarning() << "Summing a file's chunks failed:" << e.what();
        return -1;
    }
}

bool AttachmentDatabase::putHubChunk(const QString& id, int index, const QByteArray& data, const QDateTime& orphanedAt, const QString& hub,
                                     qint64 size) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];

        // Stored already (pushed again after a lost acknowledgement): kept as it is.
        if (db[kChunks].count_documents(make_document(kvp("_id", chunkId(id, index))).view()) > 0) return true;

        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", chunkId(id, index)));
        doc.append(kvp("attachmentId", id.toStdString()));
        doc.append(kvp("n", static_cast<int32_t>(index)));
        doc.append(kvp("data", bsoncxx::types::b_binary{
            bsoncxx::binary_sub_type::k_binary,
            static_cast<uint32_t>(data.size()),
            reinterpret_cast<const uint8_t*>(data.constData())}));
        doc.append(kvp("expiresAt", asDate(orphanedAt)));
        doc.append(kvp("hub", hub.toStdString()));
        doc.append(kvp("size", bsoncxx::types::b_int64{ size }));
        db[kChunks].insert_one(doc.view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Storing parked hub chunk" << index << "of" << id << "failed:" << e.what();
        return false;
    }
}

bool AttachmentDatabase::bindHubFiles(const QStringList& ids, const QString& hub, const QString& postId, const QString& channel) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];
        for (const QString& id : ids) {
            // Checked as it is changed: a file of this hub that no other post holds.
            const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString()), kvp("scope", "hub"),
                                                                         kvp("hub", hub.toStdString())).view(),
                [&](docseal::Doc& doc) {
                    const docseal::Value* bound = doc.get("hubPost");
                    if (bound && bound->toString() != postId.toStdString()) return false;
                    if (doc.get("toLink")) return false;
                    doc.set("hubPost", docseal::Value(postId));
                    doc.set("hubCh", docseal::Value(channel));
                    doc.unset("expiresAt");
                    return true;
                });
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) return false;
            db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                make_document(kvp("$unset", make_document(kvp("expiresAt", ""), kvp("hub", "")))).view());
        }
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Binding a hub post's files failed:" << e.what();
        return false;
    }
}

void AttachmentDatabase::unbindHubFiles(const QStringList& ids, const QString& hub, const QString& postId) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        auto files = db[kFiles];
        const QDateTime until = QDateTime::currentDateTimeUtc().addSecs(60 * 60);
        for (const QString& id : ids) {
            const auto outcome = docseal::updateOne(files, make_document(kvp("_id", id.toStdString()), kvp("scope", "hub"),
                                                                         kvp("hub", hub.toStdString()), kvp("hubPost", postId.toStdString())).view(),
                [&](docseal::Doc& doc) {
                    doc.unset("hubPost");
                    doc.unset("hubCh");
                    doc.set("expiresAt", docseal::Value::date(until.toMSecsSinceEpoch()));
                    return true;
                });
            if (outcome != docseal::Outcome::Done) continue;
            db[kChunks].update_many(make_document(kvp("attachmentId", id.toStdString())).view(),
                make_document(kvp("$set", make_document(kvp("expiresAt", asDate(until))))).view());
        }
    } catch (const std::exception& e) {
        qWarning() << "Letting go of a hub post's files failed:" << e.what();
    }
}

namespace {
    /** @brief Deletes the checked records @p filter matches, then their chunks (records first, as remove()). */
    int removeChecked(mongocxx::database& db, bsoncxx::document::view filter) {
        auto files = db[kFiles];
        const QVector<QString> ids = checkedIds(files, filter);
        if (ids.isEmpty()) return 0;
        const auto gone = docseal::deleteMany(files, make_document(kvp("_id", make_document(kvp("$in", idArray(ids))))).view());
        if (!gone.ok) return 0;
        db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());
        return static_cast<int>(ids.size());
    }

    bsoncxx::builder::basic::array stringArray(const QStringList& ids) {
        bsoncxx::builder::basic::array arr;
        for (const QString& id : ids) arr.append(id.toStdString());
        return arr;
    }
}

int AttachmentDatabase::removeHubFiles(const QString& hub, const QStringList& ids) {
    if (ids.isEmpty()) return 0;
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", make_document(kvp("$exists", false))),
                      kvp("_id", make_document(kvp("$in", stringArray(ids)))));
        const int n = removeChecked(db, filter.view());
        // Chunks of parked files that never became whole go too.
        db[kChunks].delete_many(make_document(kvp("hub", hub.toStdString()), kvp("attachmentId", make_document(kvp("$in", stringArray(ids))))).view());
        return n;
    } catch (const std::exception& e) {
        qWarning() << "Deleting hub files failed:" << e.what();
        return 0;
    }
}

int AttachmentDatabase::removeHubFilesOfPosts(const QString& hub, const QStringList& postIds) {
    if (postIds.isEmpty()) return 0;
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", make_document(kvp("$exists", false))),
                      kvp("hubPost", make_document(kvp("$in", stringArray(postIds)))));
        return removeChecked(db, filter.view());
    } catch (const std::exception& e) {
        qWarning() << "Deleting a hub post's files failed:" << e.what();
        return 0;
    }
}

int AttachmentDatabase::removeHubFilesOfChannel(const QString& hub, const QString& channel) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", make_document(kvp("$exists", false))),
                      kvp("hubCh", channel.toStdString()));
        return removeChecked(db, filter.view());
    } catch (const std::exception& e) {
        qWarning() << "Deleting a hub channel's files failed:" << e.what();
        return 0;
    }
}

int AttachmentDatabase::removeHubFilesBy(const QString& hub, const QString& fp, uint64_t userId) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", make_document(kvp("$exists", false))),
                      kvp("hubFp", fp.toStdString()), kvp("hubUser", asB64(userId)));
        return removeChecked(db, filter.view());
    } catch (const std::exception& e) {
        qWarning() << "Deleting a hub member's files failed:" << e.what();
        return 0;
    }
}

int AttachmentDatabase::removeHubFilesIn(const QString& hub) {
    try {
        auto entry = pool_->acquire();
        auto db = (*entry)[dbName_];
        const int n = removeChecked(db, hostedHubFiles(hub).view());
        db[kChunks].delete_many(make_document(kvp("hub", hub.toStdString())).view());
        return n;
    } catch (const std::exception& e) {
        qWarning() << "Deleting a hub's files failed:" << e.what();
        return 0;
    }
}

QVector<AttachmentRecord> AttachmentDatabase::hubUploadsOf(uint64_t owner, const QString& hub, uint64_t linkId) {
    QVector<AttachmentRecord> out;
    try {
        QVector<QString> ids;
        {
            auto entry = pool_->acquire();
            auto files = (*entry)[dbName_][kFiles];
            const auto filter = make_document(kvp("$and", make_array(
                make_document(kvp("owner", asB64(owner)), kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", asB64(linkId))),
                notExpired())));
            ids = checkedIds(files, filter.view());
        }
        for (const QString& id : ids)
            if (const auto r = find(id)) out.append(*r);
    } catch (const std::exception& e) {
        qWarning() << "Reading a member's hub uploads failed:" << e.what();
    }
    return out;
}

QVector<AttachmentRecord> AttachmentDatabase::hubBoundFiles(const QString& hub, const QString& after, int limit, bool* ok) {
    QVector<AttachmentRecord> out;
    *ok = false;
    try {
        QVector<QString> ids;
        {
            auto entry = pool_->acquire();
            auto files = (*entry)[dbName_][kFiles];
            bsoncxx::builder::basic::document filter;
            filter.append(kvp("scope", "hub"), kvp("hub", hub.toStdString()), kvp("toLink", make_document(kvp("$exists", false))),
                          kvp("hubPost", make_document(kvp("$exists", true))));
            if (!after.isEmpty()) filter.append(kvp("_id", make_document(kvp("$gt", after.toStdString()))));
            mongocxx::options::find opts;
            opts.sort(make_document(kvp("_id", 1)));
            opts.limit(std::clamp(limit, 1, 500));
            for (const auto& doc : files.find(filter.view(), opts)) {
                if (!docseal::verify(kFiles, doc)) continue;
                if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
                    ids.append(QString::fromStdString(std::string(e.get_string().value)));
            }
        }
        for (const QString& id : ids)
            if (const auto r = find(id)) out.append(*r);
        *ok = true;
    } catch (const std::exception& e) {
        qWarning() << "Reading a hub's files failed:" << e.what();
    }
    return out;
}

QString AttachmentDatabase::hashOf(const QString& id, int chunkCount) {
    if (chunkCount <= 0) return {};
    crypto_generichash_state state;
    crypto_generichash_init(&state, nullptr, 0, 32);
    for (int i = 0; i < chunkCount; ++i) {
        QByteArray piece;
        try {
            piece = chunk(id, i);
        } catch (const std::exception& e) {
            qWarning() << "Reading a chunk to hash failed:" << e.what();
            return {};
        }
        if (piece.isEmpty()) return {};
        crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(piece.constData()), static_cast<unsigned long long>(piece.size()));
    }
    unsigned char out[32];
    crypto_generichash_final(&state, out, sizeof(out));
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(out), sizeof(out)).toHex());
}

bool AttachmentDatabase::renameHubFp(const QString& oldFp, const QString& newFp) {
    try {
        auto entry = pool_->acquire();
        auto files = (*entry)[dbName_][kFiles];
        return docseal::updateMany(files, make_document(kvp("scope", "hub"), kvp("hubFp", oldFp.toStdString())).view(),
                                   docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("hubFp", newFp.toStdString())))).view())).ok;
    } catch (const std::exception& e) {
        qWarning() << "Renaming a server's hub files failed:" << e.what();
        return false;
    }
}
