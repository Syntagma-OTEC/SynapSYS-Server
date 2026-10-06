#include "MessageDatabase.h"
#include "../utils/dotenv.h"
#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/builder/stream/document.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/options/find.hpp>
#include <mongocxx/options/index.hpp>
#include <algorithm>
#include <optional>
#include <chrono>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonDocument>
#include <sodium/randombytes.h>
#include "../utils/CoreUtils.h"
#include "src/model/Role.h"
#include <QElapsedTimer>
#include <iostream>

using synapsys::services::MessageDatabase;
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;

// GCC reads the optional<> members of a mongocxx options object as possibly
// uninitialized while one is filled in. Clang has neither the false positive
// nor the warning group, and warns about the pragma instead.
#if defined(__GNUC__) && !defined(__clang__)
#define SYNAPSYS_MONGO_OPTIONS_BEGIN _Pragma("GCC diagnostic push") \
                                     _Pragma("GCC diagnostic ignored \"-Wmaybe-uninitialized\"")
#define SYNAPSYS_MONGO_OPTIONS_END   _Pragma("GCC diagnostic pop")
#else
#define SYNAPSYS_MONGO_OPTIONS_BEGIN
#define SYNAPSYS_MONGO_OPTIONS_END
#endif

static mongocxx::instance& mongoInstance() {
    static mongocxx::instance inst{};
    return inst;
}

namespace {
    // Runs `func(collection)` while the pool connection lease is alive.
    template <typename F>
    auto withCollection(mongocxx::pool& pool, const std::string& dbName,
                         const std::string& collName, F&& func) {
        auto entry = pool.acquire();
        auto coll  = (*entry)[dbName][collName];
        return func(coll);
    }

    // Runs `func(db)` while the pool connection lease is alive (for multi-collection ops).
    template <typename F>
    auto withDb(mongocxx::pool& pool, const std::string& dbName, F&& func) {
        auto entry = pool.acquire();
        auto db    = (*entry)[dbName];
        return func(db);
    }

    bsoncxx::types::b_int64 asB64(uint64_t v) {
        return bsoncxx::types::b_int64{static_cast<int64_t>(v)};
    }

    bsoncxx::document::value idFilter(uint64_t id) {
        return make_document(kvp("_id", asB64(id)));
    }

    bool parseId(const QString& s, int64_t& out) {
        bool ok = false;
        out = s.toLongLong(&ok);
        return ok;
    }

    QString getStr(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_string)
            return QString::fromStdString(std::string(e.get_string().value));
        return {};
    }

    uint64_t getU64(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_int64)
            return static_cast<uint64_t>(e.get_int64().value);
        return 0;
    }

    QDateTime getDate(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_date)
            return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(e.get_date().value.count()));
        return {};
    }

    QVector<quint64> getU64Array(const bsoncxx::document::view& doc, const char* field) {
        QVector<quint64> out;
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value)
                if (v.type() == bsoncxx::type::k_int64) out.append(static_cast<quint64>(v.get_int64().value));
        return out;
    }

    bool getBool(const bsoncxx::document::view& doc, const char* field, bool defaultVal = false) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_bool)
            return e.get_bool().value;
        return defaultVal;
    }

    QString getIdStr(const bsoncxx::document::view& doc) {
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64)
            return QString::number(static_cast<qint64>(e.get_int64().value));
        return {};
    }

    Message messageFromDoc(const bsoncxx::document::view& doc) {
        // No name: messages name their author by id, looked up when read.
        Message msg(
            QString(), getStr(doc, "content"),
            getDate(doc, "timestamp"), getStr(doc, "channelId")
        );

        msg.setId(getIdStr(doc));
        msg.setUserId(getU64(doc, "user_id"));
        msg.setEdited(getBool(doc, "edited"));
        msg.setDeleted(getBool(doc, "deleted"));
        msg.setMentionEveryone(getBool(doc, "mentionEveryone"));
        msg.setMentionRoles(getU64Array(doc, "mentionRoles"));
        if (auto editedAt = getDate(doc, "editedAt"); editedAt.isValid())
            msg.setEditedAt(editedAt);
        if (auto pinnedAt = getDate(doc, "pinnedAt"); pinnedAt.isValid())
            msg.setPinned(pinnedAt, getU64(doc, "pinnedBy"));
        if (const QString kind = getStr(doc, "kind"); !kind.isEmpty())
            msg.setKind(kind, getStr(doc, "target"));
        if (auto e = doc["reactions"]; e && e.type() == bsoncxx::type::k_array) {
            QVector<synapsys::model::Reaction> reactions;
            for (const auto& v : e.get_array().value) {
                if (v.type() != bsoncxx::type::k_document) continue;
                const auto r = v.get_document().view();
                synapsys::model::Reaction reaction{ getStr(r, "k"), getU64Array(r, "u") };
                if (!reaction.key.isEmpty() && !reaction.users.isEmpty()) reactions.append(reaction);
            }
            msg.setReactions(reactions);
        }
        return msg;
    }

    /** @brief Only messages people wrote, not the notices the server writes about them. */
    bsoncxx::document::value notANotice() {
        return make_document(kvp("$exists", false));
    }

    /** @brief Categories and channels in the order they are shown. */
    mongocxx::options::find shownOrder() {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("position", 1), kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        return opts;
    }

    /**
     * @brief The position after the last of a collection's documents that match.
     *
     * Documents from before positions existed have none and sort first, so a
     * new one goes after them as well.
     */
    template <typename Collection>
    int64_t nextPosition(Collection& coll, const bsoncxx::document::view& filter) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("position", -1)));
SYNAPSYS_MONGO_OPTIONS_END
        if (auto last = coll.find_one(filter, opts))
            if (auto e = last->view()["position"]; e && e.type() == bsoncxx::type::k_int64)
                return e.get_int64().value + 1;
        return 0;
    }

    uint32_t generateChannelKey() {
        uint32_t key;
        randombytes_buf(&key, sizeof(key));
        return key;
    }

    bsoncxx::types::b_date now() {
        return bsoncxx::types::b_date{
            std::chrono::system_clock::now()
        };
    }
}

MessageDatabase::MessageDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file\n");

    mongoInstance();

    dbName_   = dotenv::config.get<std::string>("MSG_DB_NAME", "nervchat");
    collName_ = dotenv::config.get<std::string>("MSG_DB_COLL", "messages");

    auto uri = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");

    const int poolSize = dotenv::config.get<int>("DB_POOL_SIZE", 4);

    uri += (uri.find('?') == std::string::npos) ? '?' : '&';
    uri += "minPoolSize=" + std::to_string(poolSize);
    uri += "&maxPoolSize=" + std::to_string(poolSize * 2);

    mongocxx::uri mongoUri{uri};

    pool_ = std::make_unique<mongocxx::pool>(mongoUri);

    initializeDefaultStructure();
    ensureIndexes();
    search_ = std::make_unique<SearchIndex>([this](uint64_t channelId) { return getChannelKey(channelId); });
}

MessageDatabase::~MessageDatabase() {
    stopping_ = true;
    if (indexer_.joinable()) indexer_.join();
}

void MessageDatabase::startIndexing() {
    if (indexer_.joinable()) return;
    // Before the thread starts: anything changed from here on is noted for it.
    search_->beginBuild(0);
    indexer_ = std::thread([this] {
        try {
            buildIndex();
        } catch (const std::exception& e) {
            // Without an index there is no search, and everything else goes on.
            std::cerr << "[ERROR] Search index could not be built: " << e.what() << "\n";
        }
    });
}

void MessageDatabase::buildIndex() {
    QElapsedTimer clock;
    clock.start();
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // What people wrote in channels and still stands: no notices, no
        // conversations, no tombstones.
        const auto stored = make_document(
            kvp("channelId", make_document(kvp("$exists", true))),
            kvp("kind", notANotice()),
            kvp("deleted", make_document(kvp("$ne", true))));
        search_->beginBuild(coll.count_documents(stored.view()));

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.projection(make_document(kvp("_id", 1), kvp("channelId", 1), kvp("user_id", 1),
                                      kvp("timestamp", 1), kvp("content", 1), kvp("pinnedAt", 1)));
        opts.batch_size(2000);
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(stored.view(), opts)) {
            if (stopping_) return;
            const auto idElem = doc["_id"];
            if (!idElem || idElem.type() != bsoncxx::type::k_int64) continue;
            SearchIndex::Entry e;
            e.id = static_cast<uint64_t>(idElem.get_int64().value);
            e.channelId = getStr(doc, "channelId").toULongLong();
            e.authorId = getU64(doc, "user_id");
            e.timestampMs = getDate(doc, "timestamp").toMSecsSinceEpoch();
            e.pinned = getDate(doc, "pinnedAt").isValid();
            e.content = getStr(doc, "content");
            if (e.channelId != 0) search_->buildAdd(e);
        }
    });
    if (stopping_) return;
    search_->finishBuild();
    std::cout << "[INFO] Search index ready: " << search_->size() << " message(s) in "
              << clock.elapsed() << " ms\n";
}

void MessageDatabase::ensureIndexes() {
    // A channel's pins are a handful among all its messages: an index over
    // just those, newest first, is what lists them and counts them.
    try {
        withCollection(*pool_, dbName(), collName(), [&](auto coll) {
            // The options keep a view of these, not a copy: they have to outlive the call.
            const auto onlyPinned = make_document(kvp("pinnedAt", make_document(kvp("$exists", true))));
            const auto keys = make_document(kvp("channelId", 1), kvp("pinnedAt", -1));
            mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.name("pinned_by_channel");
            opts.partial_filter_expression(onlyPinned.view());
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(keys.view(), opts);
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the index of pinned messages:" << e.what();
    }
}

void MessageDatabase::initializeDefaultStructure() {
    withDb(*pool_, dbName(), [&](auto db) {
        if (db["channels"].count_documents({}) > 0) return;

        uint64_t catId = generateSnowflake();
        auto catDoc = make_document(
            kvp("_id",        asB64(catId)),
            kvp("name",       std::string("Text Channels")),
            kvp("created_at", now())
        );
        if (!db["categories"].insert_one(catDoc.view())) {
            qWarning() << "Failed to create default category"; return;
        }

        uint32_t defaultKey = generateChannelKey();
        uint64_t channelId = generateSnowflake();

        auto chDoc = make_document(
            kvp("_id",        asB64(channelId)),
            kvp("categoryId", asB64(catId)),
            kvp("name",       std::string("General")),
            kvp("isDefault",  true),
            kvp("key",        asB64(defaultKey)),
            kvp("created_at", now())
        );
        if (!db["channels"].insert_one(chDoc.view())) {
            qWarning() << "Failed to create default channel"; return;
        }

        qDebug() << "Initialized default structure, category:" << catId
             << "channel:" << channelId;
    });
}

// Save a message to the MongoDB database
void MessageDatabase::insertMessage(const Message& message) {
    insertMessageWithId(message, generateSnowflake());
}

void MessageDatabase::insertMessageWithId(const Message& message, uint64_t msgId) {
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::document doc{};

        doc.append(kvp("_id",           asB64(msgId)));
        if (!message.channelId().isEmpty())
            doc.append(kvp("channelId", message.channelId().toStdString()));
        doc.append(kvp("user_id",       asB64(message.userId())));
        doc.append(kvp("content",       message.content().toStdString()));
        doc.append(kvp("edited",        false));
        doc.append(kvp("deleted",       false));
        doc.append(kvp("mentionEveryone", message.mentionEveryone()));
        if (!message.mentionRoles().isEmpty()) {
            bsoncxx::builder::basic::array roles{};
            for (quint64 id : message.mentionRoles()) roles.append(asB64(id));
            doc.append(kvp("mentionRoles", roles));
        }
        doc.append(kvp("timestamp", bsoncxx::types::b_date{
            std::chrono::milliseconds{message.timestamp().toMSecsSinceEpoch()}
        }));
        if (!message.kind().isEmpty()) {
            doc.append(kvp("kind", message.kind().toStdString()));
            doc.append(kvp("target", message.target().toStdString()));
        }

        coll.insert_one(doc.view());
    });
    // A channel message people wrote is searched; a notice or a conversation's is not.
    if (message.kind().isEmpty() && !message.channelId().isEmpty())
        search_->add(SearchIndex::Entry{ msgId, message.channelId().toULongLong(), message.userId(),
                                         message.timestamp().toMSecsSinceEpoch(), false, message.content() });
}

uint64_t MessageDatabase::getMessageAuthorUserId(const QString& messageId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return 0;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> uint64_t {
        auto filter = make_document(kvp("_id", asB64(msgId)));
        auto result = coll.find_one(filter.view());
        return result ? getU64(result->view(), "user_id") : 0;
    });
}

bool MessageDatabase::editMessage(const QString& messageId, const QString& newContent, uint64_t authorUserId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return false;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // Not a deleted one: an edit is not a way to bring back what a
        // moderator took down.
        auto filter = make_document(
            kvp("_id", asB64(msgId)),
            kvp("user_id", asB64(authorUserId)),
            kvp("deleted", make_document(kvp("$ne", true))),
            kvp("kind", notANotice())
        );
        if (!coll.find_one(filter.view())) return false;

        auto update = make_document(
            kvp("$set", make_document(
                kvp("content", newContent.toStdString()),
                kvp("edited", true),
                kvp("editedAt", now())
            ))
        );

        auto result = coll.update_one(filter.view(), update.view());
        const bool edited = result && result->modified_count() > 0;
        if (edited) search_->edit(static_cast<uint64_t>(msgId), newContent);
        return edited;
    });
}

bool MessageDatabase::deleteMessage(const QString& messageId, uint64_t authorUserId, bool hardDelete) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return false;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        auto filter = make_document(
            kvp("_id",     asB64(msgId)),
            kvp("user_id", asB64(authorUserId))
        );

        if (hardDelete) {
            auto result = coll.delete_one(filter.view());
            const bool deleted = result && result->deleted_count() > 0;
            if (deleted) search_->remove(static_cast<uint64_t>(msgId));
            return deleted;
        }

        // soft delete - wipe content, mark deleted, and no longer pinned or reacted to
        auto update = make_document(
            kvp("$set", make_document(
                kvp("deleted", true),
                kvp("content", std::string{})
            )),
            kvp("$unset", make_document(kvp("pinnedAt", ""), kvp("pinnedBy", ""), kvp("reactions", "")))
        );
        auto result = coll.update_one(filter.view(), update.view());
        const bool deleted = result && result->modified_count() > 0;
        if (deleted) search_->remove(static_cast<uint64_t>(msgId));
        return deleted;
    });
}

MessageDatabase::AuthorPurge MessageDatabase::purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata,
                                                          bool hardDelete, uint64_t anonymousId) {
    AuthorPurge purge;
    if (userId == 0 || (!removeMessages && !removeMetadata)) return purge;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        const auto byAuthor = make_document(kvp("user_id", asB64(userId)));

        // Read first, to know which messages and channels are affected.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1), kvp("channelId", 1), kvp("deleted", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(byAuthor.view(), opts)) {
            if (!removeMessages || getBool(doc, "deleted")) continue;
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64)
                purge.removedIds.push_back(static_cast<uint64_t>(e.get_int64().value));
            purge.channels.insert(getStr(doc, "channelId"));
        }

        if (removeMessages && (hardDelete || removeMetadata)) {
            coll.delete_many(byAuthor.view());
        } else if (removeMessages) {
            // A tombstone keeps who, where and when: that is the metadata.
            coll.update_many(
                make_document(kvp("user_id", asB64(userId)), kvp("deleted", false)).view(),
                make_document(kvp("$set", make_document(kvp("deleted", true), kvp("content", std::string{}))),
                              kvp("$unset", make_document(kvp("pinnedAt", ""), kvp("pinnedBy", ""), kvp("reactions", ""))))
                    .view());
        } else {
            // Kept, but no longer anybody's. Earlier tombstones say nothing
            // but who deleted what when, so they go.
            coll.delete_many(make_document(kvp("user_id", asB64(userId)), kvp("deleted", true)).view());
            coll.update_many(byAuthor.view(),
                make_document(kvp("$set", make_document(kvp("user_id", asB64(anonymousId))))).view());
        }
    });
    if (removeMessages) search_->remove(purge.removedIds);
    else search_->reassignAuthor(userId, anonymousId);
    // Who reacted to what is metadata too.
    if (removeMetadata) removeReactionsBy(userId);
    return purge;
}

std::vector<QString> MessageDatabase::bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId) {
    std::vector<QString> movedIds;
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        for (const auto& item : items) {
            const QString& idStr      = item.first;
            const QString& newContent = item.second;

            int64_t msgId = 0;
            if (!parseId(idStr, msgId)) continue;

            // A notice stays with the channel it is about; a pin goes with its message.
            auto filter = make_document(kvp("_id", asB64(msgId)), kvp("deleted", make_document(kvp("$ne", true))),
                                        kvp("kind", notANotice()));
            auto update = make_document(kvp("$set", make_document(
                kvp("channelId", targetChannelId.toStdString()),
                kvp("content", newContent.toStdString())
            )));
            auto result = coll.update_one(filter.view(), update.view());
            if (result && result->modified_count() > 0) {
                movedIds.push_back(idStr);
                search_->move(static_cast<uint64_t>(msgId), targetChannelId.toULongLong());
            }
        }
    });
    return movedIds;
}

std::vector<Message> MessageDatabase::fetchMessagesByChannel(const QString& channelIdStr, const QString& before, int limit) {
    if (channelIdStr.isEmpty()) return {};

    // Zero means unbounded to the driver, so the floor matters as much as the ceiling.
    limit = std::clamp(limit, 1, 100);

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::document filterDoc{};
        filterDoc.append(kvp("channelId", channelIdStr.toStdString()));
        // A deleted message is gone from the conversation; its tombstone is
        // for the server, not for anybody reading.
        filterDoc.append(kvp("deleted", make_document(kvp("$ne", true))));

        int64_t beforeId = 0;
        if (!before.isEmpty() && parseId(before, beforeId)) {
            filterDoc.append(kvp("_id", make_document(
                kvp("$lt", asB64(beforeId))
            )));
        }

        // Newest first, so the limit keeps the page nearest the cursor rather
        // than the oldest messages in the channel, then turned back around.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", -1)));
        opts.limit(static_cast<int64_t>(limit));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filterDoc.view(), opts))
            messages.push_back(messageFromDoc(doc));
        std::reverse(messages.begin(), messages.end());
        return messages;
    });
}

std::vector<Message> MessageDatabase::fetchMessagesAfter(const QString& channelIdStr, const QString& after, int limit, bool& more) {
    more = false;
    int64_t afterId = 0;
    if (channelIdStr.isEmpty() || !parseId(after, afterId) || limit <= 0) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        auto filter = make_document(
            kvp("channelId", channelIdStr.toStdString()),
            kvp("_id", make_document(kvp("$gt", asB64(afterId)))),
            kvp("deleted", make_document(kvp("$ne", true)))
        );

        // One past the limit, to know whether there were more without counting.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.limit(static_cast<int64_t>(limit) + 1);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filter.view(), opts))
            messages.push_back(messageFromDoc(doc));
        if (static_cast<int>(messages.size()) > limit) {
            messages.resize(static_cast<size_t>(limit));
            more = true;
        }
        return messages;
    });
}

QString MessageDatabase::newestMessageId(const QString& channelIdStr) {
    if (channelIdStr.isEmpty()) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> QString {
        auto filter = make_document(kvp("channelId", channelIdStr.toStdString()));

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", -1)));
        opts.projection(make_document(kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END

        auto result = coll.find_one(filter.view(), opts);
        return result ? getIdStr(result->view()) : QString();
    });
}

std::vector<Message> MessageDatabase::fetchMessagesByIds(const QVector<int64_t>& ids) {
    if (ids.isEmpty()) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::array idArray;
        for (int64_t id : ids) idArray.append(bsoncxx::types::b_int64{id});

        auto filter = make_document(kvp("_id", make_document(kvp("$in", idArray))));

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filter.view()))
            messages.push_back(messageFromDoc(doc));
        return messages;
    });
}

MessageDatabase::PinResult MessageDatabase::setPinned(const QString& messageId, bool pin, uint64_t by,
                                                      int maxPerChannel, QString* channelId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return PinResult::NotFound;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> PinResult {
        // A message somebody wrote and nobody withdrew; never a notice.
        auto filter = make_document(kvp("_id", asB64(msgId)), kvp("deleted", make_document(kvp("$ne", true))),
                                    kvp("kind", notANotice()));
        const auto found = coll.find_one(filter.view());
        if (!found) return PinResult::NotFound;
        const QString channel = getStr(found->view(), "channelId");
        if (channelId) *channelId = channel;
        const bool isPinned = getDate(found->view(), "pinnedAt").isValid();
        if (pin == isPinned) return PinResult::Unchanged;

        if (!pin) {
            auto update = make_document(kvp("$unset", make_document(kvp("pinnedAt", ""), kvp("pinnedBy", ""))));
            auto result = coll.update_one(filter.view(), update.view());
            if (!result || result->modified_count() == 0) return PinResult::Unchanged;
            search_->setPinned(static_cast<uint64_t>(msgId), false);
            return PinResult::Done;
        }

        // Counted first: two pins at the same moment can overshoot by one,
        // which is a pin too many, not a way past the limit.
        const auto pinned = make_document(kvp("channelId", channel.toStdString()),
                                          kvp("pinnedAt", make_document(kvp("$exists", true))));
        if (coll.count_documents(pinned.view()) >= maxPerChannel) return PinResult::Full;

        // Only while it is still unpinned, so a race leaves the first pin standing.
        auto unpinned = make_document(kvp("_id", asB64(msgId)), kvp("deleted", make_document(kvp("$ne", true))),
                                      kvp("kind", notANotice()), kvp("pinnedAt", make_document(kvp("$exists", false))));
        auto update = make_document(kvp("$set", make_document(kvp("pinnedAt", now()), kvp("pinnedBy", asB64(by)))));
        auto result = coll.update_one(unpinned.view(), update.view());
        if (!result || result->modified_count() == 0) return PinResult::Unchanged;
        search_->setPinned(static_cast<uint64_t>(msgId), true);
        return PinResult::Done;
    });
}

MessageDatabase::ReactionResult MessageDatabase::setReaction(const QString& messageId, const QString& key, uint64_t userId,
                                                             bool on, int maxKinds, QString* channelId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId) || key.isEmpty() || userId == 0) return ReactionResult::NotFound;
    const std::string k = key.toStdString();

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> ReactionResult {
        // A channel message somebody wrote and nobody withdrew; never a notice.
        auto base = [&] {
            bsoncxx::builder::basic::document d;
            d.append(kvp("_id", asB64(static_cast<uint64_t>(msgId))));
            d.append(kvp("channelId", make_document(kvp("$exists", true))));
            d.append(kvp("deleted", make_document(kvp("$ne", true))));
            d.append(kvp("kind", notANotice()));
            return d;
        };
        const auto found = coll.find_one(base().view());
        if (!found) return ReactionResult::NotFound;
        if (channelId) *channelId = getStr(found->view(), "channelId");

        if (!on) {
            auto withMine = base();
            withMine.append(kvp("reactions", make_document(kvp("$elemMatch",
                make_document(kvp("k", k), kvp("u", asB64(userId)))))));
            auto result = coll.update_one(withMine.view(),
                make_document(kvp("$pull", make_document(kvp("reactions.$.u", asB64(userId))))).view());
            if (!result || result->modified_count() == 0) return ReactionResult::Unchanged;
            // A reaction nobody holds any more goes.
            coll.update_one(make_document(kvp("_id", asB64(static_cast<uint64_t>(msgId)))).view(),
                make_document(kvp("$pull", make_document(kvp("reactions",
                    make_document(kvp("u", make_document(kvp("$size", 0)))))))).view());
            return ReactionResult::Done;
        }

        // Joining a reaction that is there; each update is atomic, and a race
        // to start the same one is settled by trying to join it again.
        auto join = [&]() -> std::optional<ReactionResult> {
            auto withKey = base();
            withKey.append(kvp("reactions", make_document(kvp("$elemMatch", make_document(kvp("k", k))))));
            auto result = coll.update_one(withKey.view(),
                make_document(kvp("$addToSet", make_document(kvp("reactions.$.u", asB64(userId))))).view());
            if (!result || result->matched_count() == 0) return std::nullopt;
            return result->modified_count() > 0 ? ReactionResult::Done : ReactionResult::Unchanged;
        };
        if (auto joined = join()) return *joined;

        // A new one, only while there are fewer than maxKinds.
        auto fresh = base();
        fresh.append(kvp("reactions.k", make_document(kvp("$ne", k))));
        fresh.append(kvp("reactions." + std::to_string(std::max(0, maxKinds - 1)), make_document(kvp("$exists", false))));
        bsoncxx::builder::basic::array users;
        users.append(asB64(userId));
        auto result = coll.update_one(fresh.view(), make_document(kvp("$push", make_document(kvp("reactions",
            make_document(kvp("k", k), kvp("u", users)))))).view());
        if (result && result->modified_count() > 0) return ReactionResult::Done;
        if (auto joined = join()) return *joined;
        return ReactionResult::Full;
    });
}

void MessageDatabase::removeReactionKey(const QString& key) {
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        const std::string k = key.toStdString();
        coll.update_many(make_document(kvp("reactions.k", k)).view(),
            make_document(kvp("$pull", make_document(kvp("reactions", make_document(kvp("k", k)))))).view());
    });
}

void MessageDatabase::removeReactionsBy(uint64_t userId) {
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        coll.update_many(make_document(kvp("reactions.u", asB64(userId))).view(),
            make_document(kvp("$pull", make_document(kvp("reactions.$[].u", asB64(userId))))).view());
        const auto emptied = make_document(kvp("reactions", make_document(kvp("$elemMatch",
            make_document(kvp("u", make_document(kvp("$size", 0))))))));
        coll.update_many(emptied.view(), make_document(kvp("$pull", make_document(kvp("reactions",
            make_document(kvp("u", make_document(kvp("$size", 0)))))))).view());
    });
}

std::vector<Message> MessageDatabase::pinnedMessages(const QString& channelIdStr, int limit) {
    if (channelIdStr.isEmpty()) return {};
    limit = std::clamp(limit, 1, 1000);
    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        auto filter = make_document(kvp("channelId", channelIdStr.toStdString()),
                                    kvp("pinnedAt", make_document(kvp("$exists", true))),
                                    kvp("deleted", make_document(kvp("$ne", true))));
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("pinnedAt", -1)));
        opts.limit(static_cast<int64_t>(limit));
SYNAPSYS_MONGO_OPTIONS_END
        std::vector<Message> messages;
        for (const auto& doc : coll.find(filter.view(), opts))
            messages.push_back(messageFromDoc(doc));
        return messages;
    });
}

std::vector<QString> MessageDatabase::removeNoticesAbout(const QString& messageId) {
    std::vector<QString> removed;
    if (messageId.isEmpty()) return removed;
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        auto filter = make_document(kvp("target", messageId.toStdString()),
                                    kvp("kind", make_document(kvp("$exists", true))));
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(filter.view(), opts)) removed.push_back(getIdStr(doc));
        if (!removed.empty()) coll.delete_many(filter.view());
    });
    return removed;
}

uint64_t MessageDatabase::createCategory(const std::string& name) {
    return withCollection(*pool_, dbName(), "categories", [&](auto coll) -> uint64_t {
        auto filter = make_document(kvp("name", name));
        if (coll.find_one(filter.view()))
            throw std::runtime_error("Category name already exists");

        uint64_t newId = generateSnowflake();
        auto doc = make_document(
            kvp("_id",        asB64(newId)),
            kvp("name",       name),
            kvp("position",   bsoncxx::types::b_int64{nextPosition(coll, make_document().view())}),
            kvp("created_at", now())
        );
        if (!coll.insert_one(doc.view()))
            throw std::runtime_error("Failed to insert category");
        return newId;
    });
}

uint64_t MessageDatabase::createChannel(uint64_t categoryId, const std::string& name) {
    return withDb(*pool_, dbName(), [&](auto db) -> uint64_t {
        if (!db["categories"].find_one(idFilter(categoryId).view()))
            throw std::runtime_error("Parent category not found.");

        uint64_t newId = generateSnowflake();
        uint32_t channelKey = 0;
        randombytes_buf(&channelKey, sizeof(channelKey));

        auto channels = db["channels"];
        const int64_t position = nextPosition(channels, make_document(kvp("categoryId", asB64(categoryId))).view());
        auto doc = make_document(
            kvp("_id",        asB64(newId)),
            kvp("categoryId", asB64(categoryId)),
            kvp("name",       name),
            kvp("key",        asB64(channelKey)),
            kvp("position",   bsoncxx::types::b_int64{position}),
            kvp("created_at", now())
        );
        if (!channels.insert_one(doc.view()))
            throw std::runtime_error("Failed to insert channel.");
        return newId;
    });
}

uint32_t MessageDatabase::getChannelKey(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) -> uint32_t {
        auto maybeDoc = coll.find_one(idFilter(channelId).view());
        if (!maybeDoc) throw std::runtime_error("Channel not found");

        auto keyElem = maybeDoc->view()["key"];
        if (!keyElem || keyElem.type() != bsoncxx::type::k_int64)
            throw std::runtime_error("Channel has no key");

        return static_cast<uint32_t>(keyElem.get_int64().value);
    });
}

bool MessageDatabase::updateItemName(uint64_t id, const std::string& newName, bool isCategory) {
    return withCollection(*pool_, dbName(), isCategory ? "categories" : "channels", [&](auto coll) {
        auto update = make_document(
            kvp("$set", make_document(
                kvp("name",       newName),
                kvp("updated_at", now())
            ))
        );
        auto result = coll.update_one(idFilter(id).view(), update.view());
        return result && result->modified_count() > 0;
    });
}

bool MessageDatabase::deleteItem(uint64_t id, bool isCategory, std::vector<uint64_t>* removedChannels) {
    return withDb(*pool_, dbName(), [&](auto db) {
        auto coll = db[isCategory ? "categories" : "channels"];

        if (holdsDefaultChannel(id, isCategory)) {
            qWarning() << (isCategory ? "Cannot delete the category holding the default channel"
                                      : "Cannot delete the default channel");
            return false;
        }

        // Which channels go, read before they do.
        std::vector<uint64_t> channels;
        if (isCategory) {
            for (const auto& doc : db["channels"].find(make_document(kvp("categoryId", asB64(id))).view()))
                if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64)
                    channels.push_back(static_cast<uint64_t>(e.get_int64().value));
        } else {
            channels.push_back(id);
        }

        auto result = coll.delete_one(idFilter(id).view());
        const bool deleted = result && result->deleted_count() > 0;

        if (isCategory && deleted)
            db["channels"].delete_many(make_document(kvp("categoryId", asB64(id))).view());
        if (deleted && removedChannels) *removedChannels = std::move(channels);
        return deleted;
    });
}

bool MessageDatabase::holdsDefaultChannel(uint64_t id, bool isCategory) {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) {
        // categoryId, matching what createChannel writes; category_id
        // matched nothing and left every channel of a deleted category behind.
        auto filter = isCategory
            ? make_document(kvp("categoryId", asB64(id)), kvp("isDefault", true))
            : make_document(kvp("_id", asB64(id)), kvp("isDefault", true));
        return static_cast<bool>(coll.find_one(filter.view()));
    });
}

std::vector<uint64_t> MessageDatabase::orphanedChannels(const QSet<uint64_t>& existing) {
    std::vector<uint64_t> orphans;
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        for (const auto& doc : coll.distinct("channelId", make_document().view())) {
            auto values = doc["values"];
            if (!values || values.type() != bsoncxx::type::k_array) continue;
            for (const auto& v : values.get_array().value) {
                if (v.type() != bsoncxx::type::k_string) continue;
                bool ok = false;
                const uint64_t id = QString::fromStdString(std::string(v.get_string().value)).toULongLong(&ok);
                if (ok && id != 0 && !existing.contains(id)) orphans.push_back(id);
            }
        }
    });
    return orphans;
}

std::vector<uint64_t> MessageDatabase::deleteMessagesInChannels(const std::vector<uint64_t>& channelIds) {
    std::vector<uint64_t> removed;
    if (channelIds.empty()) return removed;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // channelId is stored as text on messages.
        bsoncxx::builder::basic::array ids;
        for (uint64_t id : channelIds) ids.append(std::to_string(id));
        const auto filter = make_document(kvp("channelId", make_document(kvp("$in", ids))));

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(filter.view(), opts))
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64)
                removed.push_back(static_cast<uint64_t>(e.get_int64().value));

        coll.delete_many(filter.view());
    });
    search_->remove(removed);
    return removed;
}

bool MessageDatabase::setDefaultChannel(uint64_t id) {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) {
        // The channel first: clearing the old default for one that does not
        // exist would leave none, and the real one deletable.
        if (!coll.find_one(idFilter(id).view())) {
            qWarning() << "setDefaultChannel: no such channel";
            return false;
        }
        coll.update_many(
            make_document(kvp("isDefault", true)),
            make_document(kvp("$set", make_document(kvp("isDefault", false))))
        );

        auto update = make_document(kvp("$set", make_document(kvp("isDefault", true))));
        auto result = coll.update_one(idFilter(id).view(), update.view());
        if (!result || result->modified_count() == 0) {
            qWarning() << "setDefaultChannel: channel not found or not updated";
            return false;
        }
        return true;
    });
}

uint64_t MessageDatabase::getDefaultChannelId() {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) -> uint64_t {
        auto filter = make_document(kvp("isDefault", true));
        if (auto maybeDoc = coll.find_one(filter.view()))
            return getU64(maybeDoc->view(), "_id");

        auto cursor = coll.find({}, mongocxx::options::find{}.limit(1));
        if (cursor.begin() != cursor.end())
            return getU64((*cursor.begin()), "_id");
        return 0;
    });
}

QJsonArray MessageDatabase::getChannelStructure() {
    return withDb(*pool_, dbName(), [&](auto db) {
        QJsonArray catArray;
        for (const auto& catDoc : db["categories"].find({}, shownOrder())) {
            QJsonObject catObj;
            catObj["id"]   = getIdStr(catDoc);
            catObj["name"] = getStr(catDoc, "name");

            QJsonArray chArray;
            auto chFilter = make_document(kvp("categoryId", catDoc["_id"].get_int64()));
            for (const auto& chDoc : db["channels"].find(chFilter.view(), shownOrder())) {
                QJsonObject chObj;
                chObj["id"]   = getIdStr(chDoc);
                chObj["name"] = getStr(chDoc, "name");
                if (auto key = chDoc["key"]; key && key.type() == bsoncxx::type::k_int64)
                    chObj["key"] = QString::number(static_cast<qint64>(key.get_int64().value));
                chArray.append(chObj);
            }
            catObj["channels"] = chArray;
            catArray.append(catObj);
        }
        return catArray;
    });
}

QString MessageDatabase::itemName(uint64_t id, bool isCategory) {
    return withCollection(*pool_, dbName(), isCategory ? "categories" : "channels", [&](auto coll) -> QString {
        auto doc = coll.find_one(idFilter(id).view());
        return doc ? getStr(doc->view(), "name") : QString();
    });
}

bool MessageDatabase::applyLayout(const std::vector<LayoutCategory>& layout, QString& error,
                                  std::vector<LayoutMove>* moves, bool* reordered) {
    if (moves) moves->clear();
    if (reordered) *reordered = false;
    return withDb(*pool_, dbName(), [&](auto db) -> bool {
        // As things stand, in the order they are shown, with where each is now.
        const auto positionOf = [](const bsoncxx::document::view& doc) -> int64_t {
            if (auto e = doc["position"]; e && e.type() == bsoncxx::type::k_int64) return e.get_int64().value;
            return -1;
        };
        std::vector<uint64_t> categories;
        QHash<uint64_t, int64_t> categoryPosition;
        for (const auto& doc : db["categories"].find({}, shownOrder())) {
            categories.push_back(getU64(doc, "_id"));
            categoryPosition.insert(categories.back(), positionOf(doc));
        }
        std::vector<std::pair<uint64_t, uint64_t>> channels; // id, category
        QHash<uint64_t, int64_t> channelPosition;
        for (const auto& doc : db["channels"].find({}, shownOrder())) {
            channels.emplace_back(getU64(doc, "_id"), getU64(doc, "categoryId"));
            channelPosition.insert(channels.back().first, positionOf(doc));
        }

        const QSet<uint64_t> knownCategories(categories.begin(), categories.end());
        QHash<uint64_t, uint64_t> categoryOfChannel;
        for (const auto& [id, category] : channels) categoryOfChannel.insert(id, category);

        // All of it checked before anything is written: an id that does not
        // exist, or one named twice, would leave a half-moved tree.
        QSet<uint64_t> namedCategories, namedChannels;
        for (const LayoutCategory& entry : layout) {
            if (!knownCategories.contains(entry.id) || namedCategories.contains(entry.id)) {
                error = QString("Layout names category %1 that does not exist or twice").arg(entry.id);
                return false;
            }
            namedCategories.insert(entry.id);
            for (uint64_t channel : entry.channels) {
                if (!categoryOfChannel.contains(channel) || namedChannels.contains(channel)) {
                    error = QString("Layout names channel %1 that does not exist or twice").arg(channel);
                    return false;
                }
                namedChannels.insert(channel);
            }
        }

        std::vector<uint64_t> categoryOrder;
        QHash<uint64_t, std::vector<uint64_t>> channelOrder;
        for (const LayoutCategory& entry : layout) {
            categoryOrder.push_back(entry.id);
            channelOrder[entry.id] = entry.channels;
        }
        for (uint64_t category : categories)
            if (!namedCategories.contains(category)) categoryOrder.push_back(category);
        for (const auto& [id, category] : channels)
            if (!namedChannels.contains(id)) channelOrder[category].push_back(id);

        // Only what is somewhere else now is written, so moving one channel
        // costs a few writes rather than one for every channel there is.
        auto categoryColl = db["categories"];
        auto channelColl  = db["channels"];
        for (size_t i = 0; i < categoryOrder.size(); ++i) {
            const uint64_t category = categoryOrder[i];
            const int64_t position = static_cast<int64_t>(i);
            if (categoryPosition.value(category) != position) {
                categoryColl.update_one(idFilter(category).view(), make_document(kvp("$set", make_document(
                    kvp("position", bsoncxx::types::b_int64{position})))).view());
                if (reordered) *reordered = true;
            }
            const std::vector<uint64_t> inCategory = channelOrder.value(category);
            for (size_t j = 0; j < inCategory.size(); ++j) {
                const uint64_t channel = inCategory[j];
                const int64_t channelAt = static_cast<int64_t>(j);
                const uint64_t was = categoryOfChannel.value(channel);
                if (was == category && channelPosition.value(channel) == channelAt) continue;
                if (was != category) { if (moves) moves->push_back({ channel, was, category }); }
                else if (reordered) *reordered = true;
                channelColl.update_one(idFilter(channel).view(), make_document(kvp("$set", make_document(
                    kvp("categoryId", asB64(category)),
                    kvp("position", bsoncxx::types::b_int64{channelAt})))).view());
            }
        }
        return true;
    });
}

std::string MessageDatabase::dbName()   const {
    return dbName_;
}

std::string MessageDatabase::collName() const {
    return collName_;
}


QHash<uint64_t, uint64_t> MessageDatabase::channelCategories() {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) {
        QHash<uint64_t, uint64_t> out;
        for (const auto& doc : coll.find({}))
            out.insert(getU64(doc, "_id"), getU64(doc, "categoryId"));
        return out;
    });
}

bool MessageDatabase::channelExists(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) -> bool {
        return static_cast<bool>(coll.find_one(idFilter(channelId).view()));
    });
}

QString MessageDatabase::getChannelIdForMessage(const QString& messageId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> QString {
        auto filter = make_document(kvp("_id", asB64(msgId)));
        auto result = coll.find_one(filter.view());
        return result ? getStr(result->view(), "channelId") : QString();
    });
}