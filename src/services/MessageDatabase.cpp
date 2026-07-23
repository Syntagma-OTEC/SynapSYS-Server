#include "MessageDatabase.h"
#include "../utils/dotenv.h"
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/builder/stream/document.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/options/find.hpp>
#include <chrono>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonDocument>
#include <sodium/randombytes.h>
#include "../utils/CoreUtils.h"

using nerv::services::MessageDatabase;
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;

static mongocxx::instance& mongoInstance() {
    static mongocxx::instance inst{};
    return inst;
}

MessageDatabase::MessageDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file\n");

    mongoInstance();

    dbName_   = dotenv::config.get<std::string>("MSG_DB_NAME", "nervchat");
    collName_ = dotenv::config.get<std::string>("MSG_DB_COLL", "messages");

    auto uri = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");

    const int poolSize = dotenv::config.get<int>("DB_POOL_SIZE", 4);

    uri += "?minPoolSize=" + std::to_string(poolSize);
    uri += "?maxPoolSize=" + std::to_string(poolSize * 2);

    mongocxx::uri mongoUri{uri};

    pool_ = std::make_unique<mongocxx::pool>(mongoUri);

    initializeDefaultStructure();
}

std::string MessageDatabase::dbName()   const { return dbName_; }
std::string MessageDatabase::collName() const { return collName_; }

void MessageDatabase::initializeDefaultStructure() {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName()];

    auto channelsColl = db["channels"];
    if (channelsColl.count_documents({}) > 0) return;

    uint64_t catId = generateSnowflake();
    auto catDoc = make_document(
        kvp("_id",        bsoncxx::types::b_int64{static_cast<int64_t>(catId)}),
        kvp("name",       std::string("Text Channels")),
        kvp("created_at", bsoncxx::types::b_date{std::chrono::system_clock::now()})
    );
    if (!db["categories"].insert_one(catDoc.view())) {
        qWarning() << "Failed to create default category"; return;
    }

    uint32_t defaultKey = 0;
    randombytes_buf(&defaultKey, sizeof(defaultKey));
    uint64_t channelId = generateSnowflake();

    auto chDoc = make_document(
        kvp("_id",        bsoncxx::types::b_int64{static_cast<int64_t>(channelId)}),
        kvp("categoryId", bsoncxx::types::b_int64{static_cast<int64_t>(catId)}),
        kvp("name",       std::string("General")),
        kvp("isDefault",  true),
        kvp("key",        bsoncxx::types::b_int64{static_cast<int64_t>(defaultKey)}),
        kvp("created_at", bsoncxx::types::b_date{std::chrono::system_clock::now()})
    );
    if (!channelsColl.insert_one(chDoc.view())) {
        qWarning() << "Failed to create default channel"; return;
    }

    qDebug() << "Initialized default structure — category:" << catId
             << "channel:" << channelId;
}

// Save a message to the MongoDB database
void MessageDatabase::insertMessage(const Message& message) {
    insertMessageWithId(message, generateSnowflake());
}
void MessageDatabase::insertMessageWithId(const Message& message, uint64_t msgId) {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()][collName()];

    bsoncxx::builder::basic::document doc{};
    doc.append(kvp("_id", bsoncxx::types::b_int64{static_cast<int64_t>(msgId)}));
    if (!message.channelId().isEmpty())
        doc.append(kvp("channelId", message.channelId().toStdString()));
    doc.append(kvp("user_id", bsoncxx::types::b_int64{static_cast<int64_t>(message.userId())}));
    doc.append(kvp("content",   message.content().toStdString()));
    doc.append(kvp("edited",    false));
    doc.append(kvp("deleted",   false));
    doc.append(kvp("timestamp", bsoncxx::types::b_date{
        std::chrono::milliseconds{message.timestamp().toMSecsSinceEpoch()}
    }));
    coll.insert_one(doc.view());
}

uint64_t MessageDatabase::getMessageAuthorUserId(const QString& messageId) {
    bool ok = false;
    int64_t msgId = messageId.toLongLong(&ok);
    if (!ok) return 0;

    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName()][collName()];

    auto filter = make_document(kvp("id", bsoncxx::types::b_int64{msgId}));
    auto result = coll.find_one(filter.view());
    if (!result) return 0;

    auto view = result->view();
    if (auto e = view["user_id"]; e && e.type() == bsoncxx::type::k_int64)
        return static_cast<uint64_t>(e.get_int64().value);

    return 0;
}

bool MessageDatabase::editMessage(const QString& messageId, const QString& newContent, uint64_t authorUserId) {
    bool ok = false;
    int64_t msgId = messageId.toLongLong(&ok);
    if (!ok) return false;

    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName()][collName()];

    // Verify ownership
    auto filter = make_document(
        kvp("_id",      bsoncxx::types::b_int64{msgId}),
        kvp("user_id", bsoncxx::types::b_int64{static_cast<int64_t>(authorUserId)})
    );
    if (!coll.find_one(filter.view())) return false;

    auto update = make_document(
        kvp("$set", make_document(
            kvp("content", newContent.toStdString()),
            kvp("edited", true),
            kvp("editedAt", bsoncxx::types::b_date{std::chrono::system_clock::now()})
        ))
    );

    auto result = coll.update_one(filter.view(), update.view());
    return result && result->modified_count() > 0;
}

bool MessageDatabase::deleteMessage(const QString& messageId, uint64_t authorUserId, bool hardDelete) {
    bool ok = false;
    int64_t msgId = messageId.toLongLong(&ok);
    if (!ok) return false;

    auto entry = pool_->acquire();
    auto coll = (*entry)[dbName()][collName()];

    // Build ownership filter - admins can delete any message
    bsoncxx::builder::basic::document filterDoc{};
    filterDoc.append(kvp("_id", bsoncxx::types::b_int64{msgId}));
    filterDoc.append(kvp("user_id", bsoncxx::types::b_int64{static_cast<int64_t>(authorUserId)}));

    if (hardDelete) {
        auto result = coll.delete_one(filterDoc.view());
        return result && result->deleted_count() > 0;
    } else {
        // soft delete - wipe content, mark deleted
        auto update = make_document(
            kvp("$set", make_document(
                kvp("deleted", true),
                kvp("content", std::string{})
            ))
        );

        auto result = coll.update_one(filterDoc.view(), update.view());
        return result && result->modified_count() > 0;
    }
}

std::vector<Message> MessageDatabase::fetchMessages() {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()][collName()];

    std::vector<Message> messages;
    auto cursor = coll.find({});
    for (const auto& doc : cursor) {
        QString username, content;
        QDateTime timestamp;

        if (auto e = doc["username"]; e && e.type() == bsoncxx::type::k_string)
            username = QString::fromStdString(std::string(e.get_string().value));
        if (auto e = doc["content"]; e && e.type() == bsoncxx::type::k_string)
            content = QString::fromStdString(std::string(e.get_string().value));
        if (auto e = doc["timestamp"]; e && e.type() == bsoncxx::type::k_date)
            timestamp = QDateTime::fromMSecsSinceEpoch(e.get_date().value.count());

        QJsonObject obj;
        obj["username"]  = username;
        obj["content"]   = content;
        obj["timestamp"] = timestamp.toString(Qt::ISODate);
        messages.push_back(Message::fromJson(QJsonDocument(obj).toJson(QJsonDocument::Compact)));
    }
    return messages;
}

std::vector<Message> MessageDatabase::fetchMessagesByChannel(const QString& channelIdStr, const QString& before, int limit) {
    std::vector<Message> messages;
    if (channelIdStr.isEmpty()) return messages;

    limit = std::min(limit, 100);

    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()][collName()];

    bsoncxx::builder::basic::document filterDoc{};
    filterDoc.append(kvp("channelId", channelIdStr.toStdString()));

    if (!before.isEmpty()) {
        bool ok = false;
        int64_t beforeId = before.toLongLong(&ok);
        if (ok) {
            filterDoc.append(kvp("_id", make_document(
                kvp("$lt", bsoncxx::types::b_int64{beforeId})
            )));
        }
    }

    mongocxx::options::find opts{};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    opts.sort(make_document(kvp("timestamp", 1)));
    opts.limit(static_cast<int64_t>(limit));
#pragma GCC diagnostic pop

    auto cursor = coll.find(filterDoc.view(), opts);

    for (const auto& doc : cursor) {
        QString username, content, chId, msgId;
        uint64_t userId = 0;
        QDateTime timestamp;
        bool edited = false, deleted = false;
        QDateTime editedAt;

        if (auto e = doc["_id"];        e && e.type() == bsoncxx::type::k_int64)
            msgId = QString::number(static_cast<int64_t>(e.get_int64().value));
        if (auto e = doc["channelId"];  e && e.type() == bsoncxx::type::k_string)
            chId = QString::fromStdString(std::string(e.get_string().value));
        if (auto e = doc["user_id"]; e && e.type() == bsoncxx::type::k_int64)
            userId = static_cast<uint64_t>(e.get_int64().value);
        if (auto e = doc["username"];   e && e.type() == bsoncxx::type::k_string)
            username = QString::fromStdString(std::string(e.get_string().value));
        if (auto e = doc["content"];    e && e.type() == bsoncxx::type::k_string)
            content = QString::fromStdString(std::string(e.get_string().value));
        if (auto e = doc["timestamp"];  e && e.type() == bsoncxx::type::k_date)
            timestamp = QDateTime::fromMSecsSinceEpoch(
                static_cast<qint64>(e.get_date().value.count()));
        if (auto e = doc["edited"];     e && e.type() == bsoncxx::type::k_bool)
            edited = e.get_bool().value;
        if (auto e = doc["deleted"];    e && e.type() == bsoncxx::type::k_bool)
            deleted = e.get_bool().value;
        if (auto e = doc["editedAt"];   e && e.type() == bsoncxx::type::k_date)
            editedAt = QDateTime::fromMSecsSinceEpoch(
                static_cast<qint64>(e.get_date().value.count()));

        Message msg(username, content, timestamp, chId);
        msg.setId(msgId);
        msg.setUserId(userId);
        msg.setEdited(edited);
        msg.setDeleted(deleted);
        if (editedAt.isValid()) msg.setEditedAt(editedAt);
        messages.push_back(msg);
    }

    return messages;
}

uint64_t MessageDatabase::createCategory(const std::string& name) {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()]["categories"];

    auto filter = make_document(kvp("name", name));
    if (coll.find_one(filter.view()))
        throw std::runtime_error("Category name already exists");

    uint64_t newId = generateSnowflake();
    auto doc = make_document(
        kvp("_id",        bsoncxx::types::b_int64{static_cast<int64_t>(newId)}),
        kvp("name",       name),
        kvp("created_at", bsoncxx::types::b_date{std::chrono::system_clock::now()})
    );
    if (!coll.insert_one(doc.view()))
        throw std::runtime_error("Failed to insert category");
    return newId;
}

uint64_t MessageDatabase::createChannel(uint64_t categoryId, const std::string& name) {
    auto entry = pool_->acquire();
    auto db    = (*entry)[dbName()];

    auto catFilter = make_document(
        kvp("_id", bsoncxx::types::b_int64{static_cast<int64_t>(categoryId)})
    );
    if (!db["categories"].find_one(catFilter.view()))
        throw std::runtime_error("Parent category not found.");

    uint64_t newId = generateSnowflake();
    uint32_t channelKey = 0;
    randombytes_buf(&channelKey, sizeof(channelKey));

    auto doc = make_document(
        kvp("_id",        bsoncxx::types::b_int64{static_cast<int64_t>(newId)}),
        kvp("categoryId", bsoncxx::types::b_int64{static_cast<int64_t>(categoryId)}),
        kvp("name",       name),
        kvp("key",        bsoncxx::types::b_int64{static_cast<int64_t>(channelKey)}),
        kvp("created_at", bsoncxx::types::b_date{std::chrono::system_clock::now()})
    );
    if (!db["channels"].insert_one(doc.view()))
        throw std::runtime_error("Failed to insert channel.");
    return newId;
}

uint32_t MessageDatabase::getChannelKey(uint64_t channelId) {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()]["channels"];

    auto filter = make_document(
        kvp("_id", bsoncxx::types::b_int64{static_cast<int64_t>(channelId)})
    );
    auto maybeDoc = coll.find_one(filter.view());
    if (!maybeDoc) throw std::runtime_error("Channel not found");

    auto keyElem = maybeDoc->view()["key"];
    if (!keyElem || keyElem.type() != bsoncxx::type::k_int64)
        throw std::runtime_error("Channel has no key");

    return static_cast<uint32_t>(keyElem.get_int64().value);
}

bool MessageDatabase::updateItemName(uint64_t id, const std::string& newName, bool isCategory) {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()][isCategory ? "categories" : "channels"];

    auto filter = make_document(
        kvp("_id", bsoncxx::types::b_int64{static_cast<int64_t>(id)})
    );
    auto update = make_document(
        kvp("$set", make_document(
            kvp("name",       newName),
            kvp("updated_at", bsoncxx::types::b_date{std::chrono::system_clock::now()})
        ))
    );
    auto result = coll.update_one(filter.view(), update.view());
    return result && result->modified_count() > 0;
}

bool MessageDatabase::deleteItem(uint64_t id, bool isCategory) {
    auto entry = pool_->acquire();
    auto db    = (*entry)[dbName()];
    auto coll  = db[isCategory ? "categories" : "channels"];

    if (!isCategory) {
        auto defaultFilter = make_document(
            kvp("_id",       bsoncxx::types::b_int64{static_cast<int64_t>(id)}),
            kvp("isDefault", true)
        );
        if (coll.find_one(defaultFilter.view())) {
            qWarning() << "Cannot delete the default channel";
            return false;
        }
    }

    auto filter = make_document(
        kvp("_id", bsoncxx::types::b_int64{static_cast<int64_t>(id)})
    );
    auto result = coll.delete_one(filter.view());

    if (isCategory && result && result->deleted_count() > 0) {
        auto cFilter = make_document(
            kvp("category_id", bsoncxx::types::b_int64{static_cast<int64_t>(id)})
        );
        db["channels"].delete_many(cFilter.view());
    }
    return result && result->deleted_count() > 0;
}

bool MessageDatabase::setDefaultChannel(uint64_t id) {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()]["channels"];

    coll.update_many(
        make_document(kvp("isDefault", true)),
        make_document(kvp("$set", make_document(kvp("isDefault", false))))
    );

    auto filter = make_document(
        kvp("_id", bsoncxx::types::b_int64{static_cast<int64_t>(id)})
    );
    auto update = make_document(
        kvp("$set", make_document(kvp("isDefault", true)))
    );
    auto result = coll.update_one(filter.view(), update.view());
    if (!result || result->modified_count() == 0) {
        qWarning() << "setDefaultChannel: channel not found or not updated";
        return false;
    }
    return true;
}

uint64_t MessageDatabase::getDefaultChannelId() {
    auto entry = pool_->acquire();
    auto coll  = (*entry)[dbName()]["channels"];

    auto filter = make_document(kvp("isDefault", true));
    auto maybeDoc = coll.find_one(filter.view());
    if (maybeDoc) {
        auto view = maybeDoc->view();
        if (auto e = view["_id"]; e && e.type() == bsoncxx::type::k_int64)
            return static_cast<uint64_t>(e.get_int64().value);
    }

    auto cursor = coll.find({}, mongocxx::options::find{}.limit(1));
    if (cursor.begin() != cursor.end()) {
        auto first = *cursor.begin();
        return static_cast<uint64_t>(first["_id"].get_int64().value);
    }
    return 0;
}

QJsonArray MessageDatabase::getChannelStructure() {
    auto entry  = pool_->acquire();
    auto db     = (*entry)[dbName()];
    QJsonArray catArray;

    auto catCursor = db["categories"].find({});
    for (const auto& catDoc : catCursor) {
        QJsonObject catObj;
        if (auto id = catDoc["_id"])
            catObj["id"] = QString::number(static_cast<qint64>(id.get_int64().value));
        if (auto name = catDoc["name"])
            catObj["name"] = QString::fromStdString(std::string(name.get_string().value));

        QJsonArray chArray;
        auto chFilter = make_document(
            kvp("categoryId", catDoc["_id"].get_int64())
        );
        auto chCursor = db["channels"].find(chFilter.view());
        for (const auto& chDoc : chCursor) {
            QJsonObject chObj;
            if (auto id = chDoc["_id"])
                chObj["id"] = QString::number(static_cast<qint64>(id.get_int64().value));
            if (auto name = chDoc["name"])
                chObj["name"] = QString::fromStdString(std::string(name.get_string().value));
            if (auto key = chDoc["key"]; key && key.type() == bsoncxx::type::k_int64)
                chObj["key"] = QString::number(static_cast<qint64>(key.get_int64().value));
            chArray.append(chObj);
        }
        catObj["channels"] = chArray;
        catArray.append(catObj);
    }
    return catArray;
}
