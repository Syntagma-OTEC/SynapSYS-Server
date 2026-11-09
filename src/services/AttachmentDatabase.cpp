#include "AttachmentDatabase.h"
#include "../utils/ThreadCounts.h"
#include "../utils/dotenv.h"

#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/options/index.hpp>
#include <mongocxx/options/update.hpp>
#include <mongocxx/pipeline.hpp>
#include <mongocxx/uri.hpp>

#include <QDebug>
#include <QTimeZone>
#include <chrono>

using synapsys::services::AttachmentDatabase;
using synapsys::services::AttachmentRecord;
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_array;
using bsoncxx::builder::basic::make_document;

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

    // Expired documents linger until the TTL monitor's next pass, up to a
    // minute; a lookup must not hand one out in the meantime.
    bsoncxx::document::value notExpired() {
        return make_document(kvp("$or", make_array(
            make_document(kvp("expiresAt", make_document(kvp("$exists", false)))),
            make_document(kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))))
        )));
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

    mongocxx::options::index ttl;
    ttl.expire_after(std::chrono::seconds(0));
    db[kFiles].create_index(make_document(kvp("expiresAt", 1)), ttl);
    db[kChunks].create_index(make_document(kvp("expiresAt", 1)), ttl);

    db[kFiles].create_index(make_document(kvp("messageId", 1)));
    db[kFiles].create_index(make_document(kvp("owner", 1)));
    db[kFiles].create_index(make_document(kvp("recipient", 1)));
    db[kChunks].create_index(make_document(kvp("attachmentId", 1)));
    db[kFiles].create_index(make_document(kvp("reflex", 1)));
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
        doc.append(kvp("scope", std::string(record.dm ? "dm" : "channel")));
        if (record.dm) doc.append(kvp("recipient", asB64(record.recipient)));
        doc.append(kvp("size", bsoncxx::types::b_int64{record.size}));
        doc.append(kvp("chunkCount", static_cast<int32_t>(record.chunkCount)));
        doc.append(kvp("createdAt", asDate(QDateTime::currentDateTimeUtc())));
        if (record.expiresAt.isValid()) doc.append(kvp("expiresAt", asDate(record.expiresAt)));
        db[kFiles].insert_one(doc.view());

        // From an orphan's day to the file's own lifetime.
        const auto chunks = make_document(kvp("attachmentId", id));
        if (record.expiresAt.isValid())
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
            db[kFiles].delete_one(make_document(kvp("_id", id)).view());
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
    if (!doc) return std::nullopt;

    const auto v = doc->view();
    AttachmentRecord r;
    r.id        = id;
    r.owner     = getU64(v, "owner");
    r.recipient = getU64(v, "recipient");
    r.messageId = getU64(v, "messageId");
    r.reflexId  = getU64(v, "reflex");
    r.albumId   = getU64(v, "album");

    if (auto e = v["scope"]; e && e.type() == bsoncxx::type::k_string)
        r.dm = std::string(e.get_string().value) == "dm";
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
    return coll.count_documents(filter.view()) == ids.size();
}

bool AttachmentDatabase::bindToMessage(const QVector<QString>& ids, uint64_t owner, uint64_t messageId) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        // Only what no message has claimed: the filter is the check, so two
        // sends racing for one blob cannot both match it.
        auto result = db[kFiles].update_many(
            make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))), kvp("owner", asB64(owner)),
                          kvp("scope", "channel"), kvp("messageId", make_document(kvp("$exists", false)))).view(),
            make_document(kvp("$set", make_document(kvp("messageId", asB64(messageId)))),
                          kvp("$unset", make_document(kvp("expiresAt", "")))).view());
        if (!result || result->matched_count() != static_cast<std::int64_t>(ids.size())) return false;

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
        db[kFiles].update_many(make_document(kvp("messageId", asB64(from))).view(),
                               make_document(kvp("$set", make_document(kvp("messageId", asB64(to))))).view());
        return true;
    } catch (const std::exception& e) {
        qWarning() << "Moving the files of" << from << "to message" << to << "failed:" << e.what();
        return false;
    }
}

qint64 AttachmentDatabase::bytesStoredForOwner(uint64_t owner) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    try {
        mongocxx::pipeline stages;
        stages.match(make_document(kvp("owner", asB64(owner))));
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

    QVector<QString> ids;
    for (const auto& doc : db[kFiles].find(filter.view()))
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
            ids.append(QString::fromStdString(std::string(e.get_string().value)));
    if (!ids.isEmpty()) {
        db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());
        db[kFiles].delete_many(make_document(kvp("_id", make_document(kvp("$in", idArray(ids))))).view());
    }

    // A reflex's blobs these messages showed: no longer kept by them, and gone if nothing else keeps them.
    QVector<QString> shown;
    const auto uses = make_document(kvp("m", make_document(kvp("$in", msgs.view()))));
    for (const auto& doc : db[kUses].find(uses.view()))
        if (auto e = doc["a"]; e && e.type() == bsoncxx::type::k_string) {
            const QString id = QString::fromStdString(std::string(e.get_string().value));
            if (!shown.contains(id)) shown.append(id);
        }
    if (!shown.isEmpty()) {
        db[kUses].delete_many(uses.view());
        collectUnheld(shown);
    }
    return static_cast<int>(ids.size());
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
    return coll.count_documents(filter.view()) == ids.size();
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
        db[kFiles].update_many(unsent.view(),
            make_document(kvp("$set", make_document(kvp("scope", "reflex"), kvp("reflex", asB64(reflexId)), kvp("held", true))),
                          kvp("$unset", make_document(kvp("expiresAt", "")))).view());

        // Its chunks live as long as it now: only those of blobs that are the reflex's.
        QVector<QString> owned;
        for (const auto& doc : db[kFiles].find(make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))),
                                                             kvp("scope", "reflex"), kvp("reflex", asB64(reflexId))).view()))
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
                owned.append(QString::fromStdString(std::string(e.get_string().value)));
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
        db[kFiles].update_many(mine(true).view(), make_document(kvp("$set", make_document(kvp("held", true)))).view());
        db[kFiles].update_many(mine(false).view(), make_document(kvp("$set", make_document(kvp("held", false)))).view());

        QVector<QString> letGo;
        for (const auto& doc : db[kFiles].find(mine(false).view()))
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
                letGo.append(QString::fromStdString(std::string(e.get_string().value)));
        collectUnheld(letGo);
    } catch (const std::exception& e) {
        // What is not collected now is collected with the next save, or when its messages go.
        qWarning() << "Updating what reflex" << reflexId << "holds failed:" << e.what();
    }
}

void AttachmentDatabase::collectUnheld(const QVector<QString>& ids) {
    if (ids.isEmpty()) return;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    QVector<QString> unheld;
    for (const auto& doc : db[kFiles].find(make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))),
                                                         kvp("scope", "reflex"), kvp("held", false)).view()))
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
            unheld.append(QString::fromStdString(std::string(e.get_string().value)));

    for (const QString& id : unheld) {
        const auto shownByMessage = db[kUses].find_one(
            make_document(kvp("a", id.toStdString()), kvp("m", make_document(kvp("$gt", asB64(0))))).view());
        if (shownByMessage) continue;

        remove(id);
        db[kUses].delete_many(make_document(kvp("a", id.toStdString())).view());
    }
}

bool AttachmentDatabase::noteShown(const QVector<QString>& ids, uint64_t channelId, uint64_t messageId) {
    if (ids.isEmpty()) return true;

    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    try {
        for (const QString& id : ids)
            db[kUses].insert_one(make_document(kvp("a", id.toStdString()), kvp("c", asB64(channelId)), kvp("m", asB64(messageId))).view());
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
        // Once per person, however often they are answered with it.
        mongocxx::options::update upsert;
        upsert.upsert(true);
        for (const QString& id : ids) {
            const auto grant = make_document(kvp("a", id.toStdString()), kvp("u", asB64(userId)), kvp("m", asB64(0)));
            db[kUses].update_one(grant.view(), make_document(kvp("$setOnInsert", grant.view())).view(), upsert);
        }
    } catch (const std::exception& e) {
        qWarning() << "Granting reflex attachments to" << userId << "failed:" << e.what();
    }
}

bool AttachmentDatabase::isGrantedTo(const QString& id, uint64_t userId) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kUses];
    return static_cast<bool>(coll.find_one(make_document(kvp("a", id.toStdString()), kvp("u", asB64(userId))).view()));
}

QVector<uint64_t> AttachmentDatabase::channelsShowing(const QString& id) {
    QVector<uint64_t> out;
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kUses];

    try {
        for (const auto& doc : coll.distinct("c", make_document(kvp("a", id.toStdString()), kvp("m", make_document(kvp("$gt", asB64(0))))).view())) {
            const auto values = doc["values"];
            if (!values || values.type() != bsoncxx::type::k_array) continue;
            for (const auto& v : values.get_array().value)
                if (v.type() == bsoncxx::type::k_int64) out.append(static_cast<uint64_t>(v.get_int64().value));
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
        auto result = db[kFiles].update_one(
            make_document(kvp("_id", id.toStdString()), kvp("owner", asB64(owner)), kvp("scope", "channel"),
                          kvp("messageId", make_document(kvp("$exists", false))), kvp("reflex", make_document(kvp("$exists", false))),
                          kvp("album", make_document(kvp("$exists", false)))).view(),
            make_document(kvp("$set", make_document(kvp("album", asB64(albumId)))),
                          kvp("$unset", make_document(kvp("expiresAt", "")))).view());
        if (!result || result->matched_count() != 1) return false;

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
    QVector<QString> ids;
    for (const auto& doc : db[kFiles].find(make_document(kvp("album", make_document(kvp("$in", albums)))).view()))
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
            ids.append(QString::fromStdString(std::string(e.get_string().value)));
    if (ids.isEmpty()) return;
    db[kFiles].delete_many(make_document(kvp("_id", make_document(kvp("$in", idArray(ids))))).view());
    db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());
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
        }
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
    QVector<QString> found;
    const auto filter = make_document(kvp("_id", make_document(kvp("$in", idArray(ids)))), kvp("owner", asB64(owner)),
                                      kvp("messageId", asB64(messageId)));
    for (const auto& doc : db[kFiles].find(filter.view()))
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
            found.append(QString::fromStdString(std::string(e.get_string().value)));
    if (found.isEmpty()) return 0;
    db[kFiles].delete_many(make_document(kvp("_id", make_document(kvp("$in", idArray(found))))).view());
    db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(found))))).view());
    return static_cast<int>(found.size());
}

void AttachmentDatabase::remove(const QString& id) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    // Record first: from then on no fetch can start on chunks that are going.
    db[kFiles].delete_one(make_document(kvp("_id", id.toStdString())).view());
    db[kChunks].delete_many(make_document(kvp("attachmentId", id.toStdString())).view());
}

int AttachmentDatabase::purgeOwner(uint64_t userId, bool anonymize, uint64_t anonymousId) {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    auto filter = make_document(kvp("$or", make_array(
        make_document(kvp("scope", "dm"), kvp("owner", asB64(userId))),
        make_document(kvp("scope", "dm"), kvp("recipient", asB64(userId))),
        make_document(kvp("owner", asB64(userId)), kvp("scope", "channel"), kvp("messageId", make_document(kvp("$exists", false))))
    )));

    QVector<QString> ids;
    for (const auto& doc : db[kFiles].find(filter.view()))
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_string)
            ids.append(QString::fromStdString(std::string(e.get_string().value)));
    if (!ids.isEmpty()) {
        db[kFiles].delete_many(make_document(kvp("_id", make_document(kvp("$in", idArray(ids))))).view());
        db[kChunks].delete_many(make_document(kvp("attachmentId", make_document(kvp("$in", idArray(ids))))).view());
    }

    if (anonymize)
        db[kFiles].update_many(make_document(kvp("owner", asB64(userId))).view(),
                               make_document(kvp("$set", make_document(kvp("owner", asB64(anonymousId))))).view());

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

int AttachmentDatabase::parkedCountForRecipient(uint64_t recipient, uint64_t sender) {
    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName_][kFiles];

    bsoncxx::builder::basic::document filter;
    filter.append(kvp("recipient", asB64(recipient)));
    if (sender != 0) filter.append(kvp("owner", asB64(sender)));
    filter.append(kvp("expiresAt", make_document(kvp("$gt", asDate(QDateTime::currentDateTimeUtc())))));
    return static_cast<int>(coll.count_documents(filter.view()));
}
