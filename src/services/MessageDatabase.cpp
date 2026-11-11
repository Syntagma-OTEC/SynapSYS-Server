#include "MessageDatabase.h"
#include "MongoInstance.h"
#include "../utils/ThreadCounts.h"
#include "../utils/dotenv.h"
#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/builder/stream/document.hpp>
#include <bsoncxx/types.hpp>
#include <bsoncxx/types/bson_value/value.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/options/count.hpp>
#include <mongocxx/options/find.hpp>
#include <mongocxx/options/index.hpp>
#include <mongocxx/options/find_one_and_update.hpp>
#include <mongocxx/options/update.hpp>
#include <mongocxx/model/update_one.hpp>
#include <mongocxx/pipeline.hpp>
#include <algorithm>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <optional>
#include <chrono>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonDocument>
#include <sodium.h>
#include "ContentCipher.h"
#include "DocSeal.h"
#include "IntegrityAnchor.h"
#include "ReflexControl.h"
#include "ServerKey.h"
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <atomic>
#include <cstdint>
#include <vector>
#include "../utils/CoreUtils.h"
#include "src/model/Role.h"
#include "../model/Card.h"
#include "../model/Docs.h"
#include "../model/Events.h"
#include "../model/Lists.h"
#include "../model/Media.h"
#include "../model/Post.h"
#include "../model/Forum.h"
#include "../model/Rules.h"
#include <QMap>
#include <QElapsedTimer>
#include <QTimeZone>
#include <iostream>

using synapsys::services::MessageDatabase;
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;
namespace content = synapsys::services::content;
namespace docseal = synapsys::services::docseal;
namespace anchor = synapsys::services::anchor;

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

    /**
     * @brief What a soft delete takes off a message besides its content.
     *
     * A tombstone keeps who wrote it, where and when, and nothing else: not
     * who pinned or reacted, whom it mentioned, that or when it was edited,
     * what kind of item it was, where it was forwarded from, nor a reflex's
     * run (who invoked it and with what options).
     */
    bsoncxx::document::value tombstoneUnset() {
        return make_document(kvp("pinnedAt", ""), kvp("pinnedBy", ""), kvp("reactions", ""), kvp("invocation", ""),
                             kvp("mentionRoles", ""), kvp("mentionEveryone", ""), kvp("edited", ""), kvp("editedAt", ""),
                             kvp("kind", ""), kvp("target", ""), kvp("reflex", ""), kvp("forward", ""), kvp("moved", ""));
    }

    bool parseId(const QString& s, int64_t& out) {
        bool ok = false;
        out = s.toLongLong(&ok);
        return ok;
    }

    /** @brief The messages collection's name (MSG_DB_COLL), set once as the database is opened. */
    std::string& messagesCollectionName() {
        static std::string name = "messages";
        return name;
    }

    const std::string& messagesCollection() {
        return messagesCollectionName();
    }

    /** @brief An int64 id as it is written into a seal's identity: the stored, signed value in decimal. */
    std::string idText(uint64_t id) {
        return std::to_string(static_cast<int64_t>(id));
    }

    /** @brief The document a value of @p collection belongs to, by its id. */
    content::Binding bindId(const std::string& collection, uint64_t id) {
        return { collection, "i:" + idText(id) };
    }

    /** @brief The document of @p collection whose id is the string @p id. */
    content::Binding bindStringId(const std::string& collection, const std::string& id) {
        return { collection, "s:" + id };
    }

    /** @brief A card's answers by one person, keyed by the card and the person. */
    content::Binding bindCardAnswers(uint64_t card, uint64_t user) {
        return { "card_answers", "k:card=" + idText(card) + ";user=" + idText(user) };
    }

    /** @brief One saved version of a doc page, keyed by the page and the version: MongoDB gives it its _id. */
    content::Binding bindDocVersion(uint64_t pageId, int version) {
        return { "doc_versions", "k:pageId=" + idText(pageId) + ";version=" + std::to_string(version) };
    }

    /** @brief One person's answer to one occurrence of an event. */
    content::Binding bindRsvp(uint64_t eventId, qint64 occurrence, uint64_t userId) {
        return { "event_rsvps", "k:eventId=" + idText(eventId) + ";occurrence=" + std::to_string(occurrence)
                                + ";userId=" + idText(userId) };
    }

    /** @brief One person's answer to a scheduling poll. */
    content::Binding bindPollAnswer(uint64_t pollId, uint64_t userId) {
        return { "sched_answers", "k:pollId=" + idText(pollId) + ";userId=" + idText(userId) };
    }

    /** @return An int64 field as the identity writes it; nullopt when it is not one. */
    std::optional<std::string> int64Text(const bsoncxx::document::view& doc, const char* field) {
        const auto e = doc[field];
        if (!e || e.type() != bsoncxx::type::k_int64) return std::nullopt;
        return std::to_string(e.get_int64().value);
    }

    /**
     * @brief The identity of a stored document, read from the document itself, as bindX() made it.
     *
     * Empty when the fields it is made of are missing, and an empty identity
     * opens nothing: a read whose projection leaves them out reads empty.
     */
    std::string identityOf(const std::string& collection, const bsoncxx::document::view& doc) {
        if (collection == "card_answers") {
            const auto card = int64Text(doc, "card");
            const auto user = int64Text(doc, "user");
            return card && user ? "k:card=" + *card + ";user=" + *user : std::string();
        }
        if (collection == "doc_versions") {
            const auto page = int64Text(doc, "pageId");
            const auto version = doc["version"];
            if (!page || !version || version.type() != bsoncxx::type::k_int32) return {};
            return "k:pageId=" + *page + ";version=" + std::to_string(version.get_int32().value);
        }
        if (collection == "event_rsvps") {
            const auto event = int64Text(doc, "eventId");
            const auto occurrence = int64Text(doc, "occurrence");
            const auto user = int64Text(doc, "userId");
            return event && occurrence && user
                ? "k:eventId=" + *event + ";occurrence=" + *occurrence + ";userId=" + *user : std::string();
        }
        if (collection == "sched_answers") {
            const auto poll = int64Text(doc, "pollId");
            const auto user = int64Text(doc, "userId");
            return poll && user ? "k:pollId=" + *poll + ";userId=" + *user : std::string();
        }

        const auto id = doc["_id"];
        if (!id) return {};
        if (id.type() == bsoncxx::type::k_int64) return "i:" + std::to_string(id.get_int64().value);
        if (id.type() == bsoncxx::type::k_string) return "s:" + std::string(id.get_string().value);
        return {};
    }

    /**
     * @brief Text for the field at @p path of the document @p binding names, as
     *        it is stored: sealed (ContentCipher.h), or an empty string for no text.
     */
    bsoncxx::types::bson_value::value sealed(const content::Binding& binding, const char* path, const char* text,
                                             std::size_t length) {
        if (length == 0) return bsoncxx::types::bson_value::value(std::string());
        const std::vector<std::uint8_t> bytes = content::seal(binding, path, text, length);
        return bsoncxx::types::bson_value::value(bsoncxx::types::b_binary{
            bsoncxx::binary_sub_type::k_user, static_cast<std::uint32_t>(bytes.size()), bytes.data() });
    }

    bsoncxx::types::bson_value::value sealed(const content::Binding& binding, const char* path, const QByteArray& text) {
        return sealed(binding, path, text.constData(), static_cast<std::size_t>(text.size()));
    }

    bsoncxx::types::bson_value::value sealed(const content::Binding& binding, const char* path, const QString& text) {
        return sealed(binding, path, text.toUtf8());
    }

    bsoncxx::types::bson_value::value sealed(const content::Binding& binding, const char* path, const std::string& text) {
        return sealed(binding, path, text.data(), text.size());
    }

    /** @brief Says in the log, a few times, that a stored value was not served. */
    void sayNotServed(const char* what, const std::string& collection, const char* path) {
        static std::atomic<int> said{0};
        if (said.fetch_add(1) < 20)
            qWarning() << "A" << what << collection.c_str() << path
                       << "was not served: the server key is not the one it was sealed with, it belongs to another "
                          "document, or it was altered";
    }

    /**
     * @brief The text of a sealed field: @p key of @p value, a part of @p doc
     *        (or @p doc itself), its path in the document @p path.
     *
     * A sealed value that does not open reads as empty, never as its bytes.
     * Plain text is read as it is only while stored text is still being sealed
     * at the first start after an update; once every value is sealed, plain
     * text where sealed text belongs was put there by someone without the key,
     * and is not served either.
     */
    QString getSealedIn(const std::string& collection, const bsoncxx::document::view& doc,
                        const bsoncxx::document::view& value, const char* key, const char* path) {
        const auto e = value[key];
        if (!e) return {};
        if (e.type() == bsoncxx::type::k_string) {
            const std::string_view text = e.get_string().value;
            if (text.empty()) return {};
            if (content::legacyRefused()) {
                sayNotServed("plain value in", collection, path);
                return {};
            }
            return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
        }
        if (e.type() != bsoncxx::type::k_binary) return {};

        const auto bin = e.get_binary();
        if (bin.sub_type != bsoncxx::binary_sub_type::k_user) return {};
        const content::Binding binding{ collection, identityOf(collection, doc) };
        std::optional<std::string> plain = content::open(binding, path, bin.bytes, bin.size);
        if (!plain) {
            sayNotServed("sealed value of", collection, path);
            return {};
        }
        const QString out = QString::fromStdString(*plain);
        sodium_memzero(plain->data(), plain->size());
        return out;
    }

    /** @brief The text of the sealed top-level field @p field of @p doc. */
    QString getSealed(const std::string& collection, const bsoncxx::document::view& doc, const char* field) {
        return getSealedIn(collection, doc, doc, field, field);
    }

    /** @return A JSON object kept sealed in @p field; empty when it is not there or not one. */
    QJsonObject getSealedJsonObject(const std::string& collection, const bsoncxx::document::view& doc, const char* field) {
        const QJsonDocument parsed = QJsonDocument::fromJson(getSealed(collection, doc, field).toUtf8());
        return parsed.isObject() ? parsed.object() : QJsonObject();
    }

    /** @return A JSON array kept sealed in @p field; empty when it is not there or not one. */
    QJsonArray getSealedJsonArray(const std::string& collection, const bsoncxx::document::view& doc, const char* field) {
        const QJsonDocument parsed = QJsonDocument::fromJson(getSealed(collection, doc, field).toUtf8());
        return parsed.isArray() ? parsed.array() : QJsonArray();
    }

    /** @brief A plain text field. Sealed values are never opened here: they go through getSealed(). */
    QString getStr(const bsoncxx::document::view& doc, const char* field) {
        const auto e = doc[field];
        if (!e || e.type() != bsoncxx::type::k_string) return {};
        return QString::fromStdString(std::string(e.get_string().value));
    }

    uint64_t getU64(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_int64)
            return static_cast<uint64_t>(e.get_int64().value);
        return 0;
    }

    QDateTime getDate(const bsoncxx::document::view& doc, const char* field) {
        // In UTC, as it is stored and as it is sent. One in local time costs a
        // conversion under a lock the whole process shares on every send.
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_date)
            return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(e.get_date().value.count()), QTimeZone::UTC);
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

    /** @return An int32 or int64 field; 0 when it is not there. */
    int getInt(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]) {
            if (e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
            if (e.type() == bsoncxx::type::k_int64) return static_cast<int>(e.get_int64().value);
        }
        return 0;
    }

    QString getIdStr(const bsoncxx::document::view& doc) {
        if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64)
            return QString::number(static_cast<qint64>(e.get_int64().value));
        return {};
    }

    Message messageFromDoc(const bsoncxx::document::view& doc) {
        // No name: messages name their author by id, looked up when read.
        Message msg(
            QString(), getSealed(messagesCollection(), doc, "content"),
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
        if (const uint64_t thread = getU64(doc, "threadId"); thread != 0)
            msg.setThreadId(QString::number(thread));

        // A forward's stamp, as the server checked it when it was sent.
        if (auto e = doc["forward"]; e && e.type() == bsoncxx::type::k_document) {
            const auto f = e.get_document().view();
            synapsys::model::forward::Header from;
            from.dm = getBool(f, "dm");
            from.channelId = getU64(f, "channel");
            from.messageId = getU64(f, "message");
            from.authorId = getU64(f, "author");
            const QDateTime sent = getDate(f, "sent");
            from.sentMs = sent.isValid() ? sent.toMSecsSinceEpoch() : 0;
            if (from.dm || (from.channelId != 0 && from.messageId != 0 && from.authorId != 0 && from.sentMs > 0))
                msg.setForward(synapsys::model::forward::stamp(from));
        }

        // A copy a thread's turning into a forum post made: what it left behind, and where the post came from.
        if (auto e = doc["moved"]; e && e.type() == bsoncxx::type::k_document) {
            const auto m = e.get_document().view();
            QJsonObject moved;
            if (const int files = getInt(m, "files"); files > 0) moved["files"] = files;
            for (const char* key : { "channelId", "threadId", "by" })
                if (const uint64_t id = getU64(m, key); id != 0) moved[QLatin1String(key)] = QString::number(id);
            if (!moved.isEmpty()) msg.setMoved(moved);
        }

        // A reflex's post keeps only which reflex: its name and picture are filled in as it is sent.
        if (const uint64_t reflex = getU64(doc, "reflex"); reflex != 0 && msg.userId() == Message::kReflexAuthorId) {
            msg.setReflex(QString::number(reflex), QString(), QString());
            if (auto e = doc["invocation"]; e && e.type() == bsoncxx::type::k_document) {
                const auto inv = e.get_document().view();
                if (const uint64_t invoker = getU64(inv, "user"); invoker != 0)
                    msg.setInvocation(invoker, getStr(inv, "kind"), getSealedIn(messagesCollection(), doc, inv, "name", "invocation.name"),
                                     getSealedIn(messagesCollection(), doc, inv, "args", "invocation.args"));
            }
        }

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

    /** @brief Only messages people wrote, cards among them, not the notices the server writes about them. */
    bsoncxx::document::value notANotice() {
        return make_document(kvp("$ne", std::string("pin")));
    }

    /** @brief Only text people wrote: no notices, and no cards, whose words are not edited or moved. */
    bsoncxx::document::value plainText() {
        return make_document(kvp("$exists", false));
    }

    /** @brief What its author may edit: text, and posts; not notices, and not cards, whose words were answered on. */
    bsoncxx::document::value editableKind() {
        bsoncxx::builder::basic::array fixed;
        for (const char* k : { "pin", "poll", "form" }) fixed.append(std::string(k));
        return make_document(kvp("$nin", fixed));
    }

    /** @return A JSON array kept as text in @p field; empty when it is not there or not one. */
    QJsonArray getJsonArray(const bsoncxx::document::view& doc, const char* field) {
        const QJsonDocument parsed = QJsonDocument::fromJson(getStr(doc, field).toUtf8());
        return parsed.isArray() ? parsed.array() : QJsonArray();
    }

    /** @return The int32 or int64 values of an array field; empty when it is not one. */
    QVector<int> getIntArray(const bsoncxx::document::view& doc, const char* field) {
        QVector<int> out;
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value) {
                if (v.type() == bsoncxx::type::k_int32) out.append(v.get_int32().value);
                else if (v.type() == bsoncxx::type::k_int64) out.append(static_cast<int>(v.get_int64().value));
            }
        return out;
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
    int64_t nextPosition(Collection& coll, const char* collection, const bsoncxx::document::view& filter) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("position", -1)));
        opts.batch_size(4);
SYNAPSYS_MONGO_OPTIONS_END
        // The last one that carries its seal: one that does not is not there.
        for (const auto& last : coll.find(filter, opts)) {
            if (!docseal::verify(collection, last)) continue;
            if (auto e = last["position"]; e && e.type() == bsoncxx::type::k_int64)
                return e.get_int64().value + 1;
            return 0;
        }
        return 0;
    }

    /** @brief A message read without its text: the text is in the seal by its hash, so the rest is still checked. */
    bsoncxx::document::value messageReadWithoutText() {
        return make_document(kvp("content", 0));
    }

    /** @brief What messageReadWithoutText() leaves out, for docseal::verify(). */
    const std::set<std::string>& messageTextProjectedAway() {
        static const std::set<std::string> away{ "content" };
        return away;
    }

    /** @brief Whether a reaction (a stored {k, u}) is held by nobody, as `$pull: {u: {$size: 0}}` matched it. */
    bool reactionHeldByNobody(const docseal::Value& reaction) {
        const docseal::Value* users = reaction.field("u");
        return users && users->isArray() && users->items().empty();
    }

    /** @brief Takes @p user out of every reaction in @p reactions, and the reactions nobody holds then; true if any changed. */
    bool reactionsWithoutUser(docseal::Value& reactions, uint64_t user, const std::string* onlyKey = nullptr) {
        if (!reactions.isArray()) return false;
        const docseal::Value who(static_cast<int64_t>(user));
        bool left = false;
        for (docseal::Value& reaction : reactions.items()) {
            if (onlyKey) {
                const docseal::Value* k = reaction.field("k");
                if (!k || k->toString() != *onlyKey) continue;
            }
            docseal::Value* users = reaction.field("u");
            if (!users || !users->isArray()) continue;
            auto& list = users->items();
            const size_t had = list.size();
            list.erase(std::remove(list.begin(), list.end(), who), list.end());
            left = left || list.size() != had;
        }
        if (!left) return false;

        auto& all = reactions.items();
        all.erase(std::remove_if(all.begin(), all.end(), reactionHeldByNobody), all.end());
        return true;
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

    bsoncxx::types::b_date dateOf(const QDateTime& at) {
        return bsoncxx::types::b_date{ std::chrono::milliseconds(at.toMSecsSinceEpoch()) };
    }

    /** @brief A thread as stored; its message count is the database's to tell, not the document's. */
    synapsys::model::Thread threadFromDoc(const bsoncxx::document::view& doc) {
        synapsys::model::Thread t;
        t.id = getU64(doc, "_id");
        t.channelId = getU64(doc, "channelId");
        t.name = getSealed("threads", doc, "name");
        t.starterMessageId = getU64(doc, "starterMessageId");
        t.createdBy = getU64(doc, "createdBy");
        t.createdAt = getDate(doc, "created_at");
        t.lastActivity = getDate(doc, "lastActivity");
        t.followers = getU64Array(doc, "followers");
        t.messageCount = std::max(0, getInt(doc, "messageCount"));
        const QString locked = getStr(doc, "locked");
        t.locked = !locked.isEmpty();
        t.lockedByManager = locked == QLatin1String("manager");
        const QString archived = getStr(doc, "archived");
        t.archived = !archived.isEmpty();
        t.archivedByManager = archived == QLatin1String("manager");
        if (auto moved = doc["movedTo"]; moved && moved.type() == bsoncxx::type::k_document) {
            t.movedToChannel = getU64(moved.get_document().view(), "channelId");
            t.movedToPost = getU64(moved.get_document().view(), "postId");
        }
        t.isPrivate = getBool(doc, "private");
        if (t.isPrivate) {
            t.roles = getU64Array(doc, "roles");
            t.members = getU64Array(doc, "members");
        }
        return t;
    }
}

MessageDatabase::MessageDatabase() {
    if (!dotenv::config.load())
        throw std::runtime_error("Failed to load .env file\n");

    synapsys::services::mongoInstance();

    // Named, never guessed: a server that came up on a database of a default name would look as if everything
    // it held were gone.
    dbName_   = dotenv::config.get<std::string>("MSG_DB_NAME", "");
    if (dbName_.empty())
        throw std::runtime_error("MessageDatabase: MSG_DB_NAME must be set in .env to the MongoDB database the server uses");
    collName_ = dotenv::config.get<std::string>("MSG_DB_COLL", "messages");
    messagesCollectionName() = collName_;
    docseal::setMessagesCollection(collName_);

    auto uri = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");

    // A connection for every handler thread, and a few for the threads around
    // them; past that a request waits, and gives up rather than wait for ever.
    const int poolSize = std::clamp(dotenv::config.get<int>("MONGO_POOL_SIZE", threads::databaseConnections()), 2, 500);

    uri += (uri.find('?') == std::string::npos) ? '?' : '&';
    uri += "maxPoolSize=" + std::to_string(poolSize);
    uri += "&waitQueueTimeoutMS=30000";

    mongocxx::uri mongoUri{uri};

    pool_ = std::make_unique<mongocxx::pool>(mongoUri);

    // Before anything is written: under another key it would seal new text
    // beside old text nothing opens.
    checkSealedUnderThisKey();
    startDocumentSeals();
    registerWithAnchor();
    initializeDefaultStructure();
    ensureIndexes();
    sealStoredText();
    bindReflexControl();
    recountThreadMessages();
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

        // Whole documents: one read with only some of its fields cannot be checked.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.batch_size(2000);
SYNAPSYS_MONGO_OPTIONS_END

        for (const auto& doc : coll.find(stored.view(), opts)) {
            if (stopping_) return;
            if (!docseal::verify(collName(), doc)) continue;
            const auto idElem = doc["_id"];
            if (!idElem || idElem.type() != bsoncxx::type::k_int64) continue;

            SearchIndex::Entry e;
            e.id = static_cast<uint64_t>(idElem.get_int64().value);
            e.channelId = getStr(doc, "channelId").toULongLong();
            e.authorId = getU64(doc, "user_id");
            e.timestampMs = getDate(doc, "timestamp").toMSecsSinceEpoch();
            e.pinned = getDate(doc, "pinnedAt").isValid();
            e.content = getSealed(messagesCollection(), doc, "content");
            e.card = model::cards::isCardKind(getStr(doc, "kind")) || getStr(doc, "kind") == model::posts::kPost
                  || getStr(doc, "kind") == model::forum::kForum || getStr(doc, "kind") == model::media::kMedia;
            e.mayPingAny = getBool(doc, "mentionEveryone");
            for (quint64 role : getU64Array(doc, "mentionRoles")) e.mentionRoles.push_back(role);
            if (e.channelId != 0) search_->buildAdd(e);
        }
    });

    if (stopping_) return;
    search_->finishBuild();
    //std::cout << "[INFO] Search index ready: " << search_->size() << " message(s) in "
    //          << clock.elapsed() << " ms\n";
}

void MessageDatabase::ensureIndexes() {
    // What reflexes keep beside themselves, by whose and newest first: a history, versions, a value's entries.
    for (const char* name : { "reflex_runs", "reflex_versions", "reflex_value_entries", "reflex_posts", "reflex_undo", "reflex_post_defs", "reflex_channels" }) {
        try {
            withCollection(*pool_, dbName(), name, [&](auto coll) {
                mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
                opts.name("by_owner");
SYNAPSYS_MONGO_OPTIONS_END
                coll.create_index(make_document(kvp("owner", 1), kvp("at", -1)).view(), opts);
            });
        } catch (const std::exception& e) {
            qWarning() << "Could not create the index of" << name << "by owner:" << e.what();
        }
    }

    // The runs, waits and posts that name an account, by its keyed tag: an account that leaves no trace is found at once.
    for (const char* name : { "reflex_runs", "reflex_runs_waiting", "reflex_posts" }) {
        try {
            withCollection(*pool_, dbName(), name, [&](auto coll) {
                mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
                opts.name("by_people");
                opts.sparse(true);
SYNAPSYS_MONGO_OPTIONS_END
                coll.create_index(make_document(kvp("people", 1)).view(), opts);
            });
        } catch (const std::exception& e) {
            qWarning() << "Could not create the index of" << name << "by people:" << e.what();
        }
    }

    // A role given for a while, by member and role: giving it again replaces the one kept.
    try {
        withCollection(*pool_, dbName(), "reflex_waits", [&](auto coll) {
            mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.name("by_user_role");
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("user", 1), kvp("role", 1)).view(), opts);
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the index of reflex_waits by member:" << e.what();
    }

    // Who pinned a message and who used the command a reflex answered: found, not scanned for, when an account goes.
    for (const char* field : { "pinnedBy", "invocation.user" }) {
        try {
            withCollection(*pool_, dbName(), collName(), [&](auto coll) {
                mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
                opts.name(std::string("by_") + field);
                opts.sparse(true);
SYNAPSYS_MONGO_OPTIONS_END
                coll.create_index(make_document(kvp(std::string(field), 1)).view(), opts);
            });
        } catch (const std::exception& e) {
            qWarning() << "Could not create the index of messages by" << field << ":" << e.what();
        }
    }

    // Who wrote a message, and who reacted to one: found, not scanned for, when an account is erased or made anonymous.
    for (const char* field : { "user_id", "reactions.u" }) {
        try {
            withCollection(*pool_, dbName(), collName(), [&](auto coll) {
                mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
                opts.name(std::string("by_") + field);
                opts.sparse(true);
SYNAPSYS_MONGO_OPTIONS_END
                coll.create_index(make_document(kvp(std::string(field), 1)).view(), opts);
            });
        } catch (const std::exception& e) {
            qWarning() << "Could not create the index of messages by" << field << ":" << e.what();
        }
    }

    // Who made, edited, was given or voted for what, beyond messages: found, not scanned for, when an account is erased.
    // Sparse, as most documents of some of them leave the field out.
    struct Who { const char* collection; const char* field; };
    for (const Who& who : { Who{ "doc_pages", "createdBy" }, Who{ "doc_pages", "editedBy" }, Who{ "doc_versions", "editedBy" },
                            Who{ "doc_comments", "authorId" }, Who{ "doc_comments", "resolvedBy" },
                            Who{ "list_items", "assignee" }, Who{ "list_items", "createdBy" }, Who{ "list_items", "activity.by" },
                            Who{ "list_items", "voters" }, Who{ "forum_posts", "authorId" }, Who{ "forum_posts", "solvedBy" },
                            Who{ "forum_answers", "voters" },
                            Who{ "threads", "createdBy" } }) {
        try {
            withCollection(*pool_, dbName(), who.collection, [&](auto coll) {
                mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
                opts.name(std::string("by_") + who.field);
                opts.sparse(true);
SYNAPSYS_MONGO_OPTIONS_END
                coll.create_index(make_document(kvp(std::string(who.field), 1)).view(), opts);
            });
        } catch (const std::exception& e) {
            qWarning() << "Could not create the index of" << who.collection << "by" << who.field << ":" << e.what();
        }
    }

    // A channel's posts, a few among its messages: only they are in this index, so the archive of an
    // announcements channel counts them without reading the rest.
    try {
        withCollection(*pool_, dbName(), collName(), [&](auto coll) {
            const auto onlyPosts = make_document(kvp("kind", model::posts::kPost.toStdString()));
            mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.name("posts_by_channel");
            opts.partial_filter_expression(onlyPosts.view());
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("channelId", 1), kvp("_id", 1)).view(), opts);
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the index of posts by channel:" << e.what();
    }

    // A channel's messages, newest first: every page of history, in either
    // direction, its newest message, and a thread's messages.
    try {
        withCollection(*pool_, dbName(), collName(), [&](auto coll) {
            mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.name("by_channel");
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("channelId", 1), kvp("_id", -1)).view(), opts);
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the index of messages by channel:" << e.what();
    }

    // The notices about a message, by the message: only notices and media
    // items have a target, so the index holds only them.
    try {
        withCollection(*pool_, dbName(), collName(), [&](auto coll) {
            mongocxx::options::index opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.name("by_target");
            opts.sparse(true);
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("target", 1)).view(), opts);
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the index of notices by message:" << e.what();
    }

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

    // A media channel's gallery, all of it or one kind, newest first: an index over just its items.
    try {
        withCollection(*pool_, dbName(), collName(), [&](auto coll) {
            // The options keep a view of these, not a copy: they have to outlive the calls.
            const auto onlyItems = make_document(kvp("kind", model::media::kMedia.toStdString()));
            const auto allKeys = make_document(kvp("channelId", 1), kvp("_id", -1));
            const auto kindKeys = make_document(kvp("channelId", 1), kvp("target", 1), kvp("_id", -1));
            mongocxx::options::index all{};
            mongocxx::options::index byKind{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            all.name("media_by_channel");
            all.partial_filter_expression(onlyItems.view());
            byKind.name("media_by_channel_kind");
            byKind.partial_filter_expression(onlyItems.view());
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(allKeys.view(), all);
            coll.create_index(kindKeys.view(), byKind);
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the index of media items:" << e.what();
    }

    // A channel's threads, the most recently active first; and the threads someone follows.
    try {
        withCollection(*pool_, dbName(), "threads", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("lastActivity", -1)).view());
            coll.create_index(make_document(kvp("lastActivity", -1)).view());
            coll.create_index(make_document(kvp("followers", 1)).view());
            coll.create_index(make_document(kvp("starterMessageId", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of threads:" << e.what();
    }

    // A calendar's events by when they start, and the ones that repeat by when they stop; answers per occurrence.
    try {
        withCollection(*pool_, dbName(), "events", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("start", 1)).view());
            coll.create_index(make_document(kvp("organizerId", 1)).view());
            coll.create_index(make_document(kvp("threadId", 1)).view());
        });
        withCollection(*pool_, dbName(), "event_rsvps", [&](auto coll) {
            mongocxx::options::index unique{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            unique.unique(true);
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("eventId", 1), kvp("occurrence", 1), kvp("userId", 1)).view(), unique);
            coll.create_index(make_document(kvp("eventId", 1), kvp("occurrence", 1), kvp("at", 1)).view());
            coll.create_index(make_document(kvp("userId", 1)).view());
            coll.create_index(make_document(kvp("channelId", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of events:" << e.what();
    }

    // A channel's current poll and its earlier ones; one answer per account and poll.
    try {
        withCollection(*pool_, dbName(), "sched_polls", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("current", 1), kvp("createdAt", -1)).view());
            coll.create_index(make_document(kvp("createdBy", 1)).view());
        });
        withCollection(*pool_, dbName(), "sched_answers", [&](auto coll) {
            mongocxx::options::index unique{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            unique.unique(true);
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("pollId", 1), kvp("userId", 1)).view(), unique);
            coll.create_index(make_document(kvp("pollId", 1), kvp("at", 1)).view());
            coll.create_index(make_document(kvp("userId", 1)).view());
            coll.create_index(make_document(kvp("channelId", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of scheduling polls:" << e.what();
    }

    // A forum's list, in each order, pinned first; a post by its thread.
    try {
        withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("pinned", -1), kvp("lastActivity", -1), kvp("_id", -1)).view());
            coll.create_index(make_document(kvp("channelId", 1), kvp("pinned", -1), kvp("_id", -1)).view());
            coll.create_index(make_document(kvp("threadId", 1)).view());
            coll.create_index(make_document(kvp("duplicateOf", 1)).view());
        });
        // A question's answers' votes, by its post and by its forum, for when they go.
        withCollection(*pool_, dbName(), "forum_answers", [&](auto coll) {
            coll.create_index(make_document(kvp("postId", 1)).view());
            coll.create_index(make_document(kvp("forumId", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of forum posts:" << e.what();
    }

    // A docs channel's pages; a page's versions, newest first, one of each number.
    try {
        withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("parentId", 1), kvp("position", 1)).view());
        });
        withCollection(*pool_, dbName(), "doc_templates", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1)).view());
        });
        withCollection(*pool_, dbName(), "post_acks", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1)).view());
        });
        withCollection(*pool_, dbName(), "post_reminders", [&](auto coll) {
            coll.create_index(make_document(kvp("userId", 1), kvp("at", -1)).view());
            coll.create_index(make_document(kvp("messageId", 1)).view());
            coll.create_index(make_document(kvp("channelId", 1)).view());
            // Kept for as long as the inbox looks back, then gone by themselves.
            mongocxx::options::index ttl{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            ttl.expire_after(std::chrono::seconds(synapsys::model::posts::kReminderKeptMs / 1000));
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("expires", 1)).view(), ttl);
        });
        withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("publishAt", 1)).view());
            coll.create_index(make_document(kvp("groupId", 1)).view());
            coll.create_index(make_document(kvp("authorId", 1)).view());
        });
        withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
            coll.create_index(make_document(kvp("pageId", 1), kvp("thread", 1), kvp("resolved", 1)).view());
            coll.create_index(make_document(kvp("threadId", 1)).view());
            coll.create_index(make_document(kvp("channelId", 1)).view());
        });
        withCollection(*pool_, dbName(), "doc_versions", [&](auto coll) {
            mongocxx::options::index unique{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            unique.unique(true);
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("pageId", 1), kvp("version", -1)).view(), unique);
            coll.create_index(make_document(kvp("channelId", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of docs:" << e.what();
    }

    // A list's columns, in order; an item by its comments' thread; the items an account voted for.
    try {
        withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
            coll.create_index(make_document(kvp("channelId", 1), kvp("column", 1), kvp("position", 1)).view());
            coll.create_index(make_document(kvp("threadId", 1)).view());
            coll.create_index(make_document(kvp("voters", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of lists:" << e.what();
    }

    // One vote or response per person and card; a card's, and a person's, found quickly.
    try {
        withCollection(*pool_, dbName(), "card_answers", [&](auto coll) {
            mongocxx::options::index unique{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            unique.unique(true);
SYNAPSYS_MONGO_OPTIONS_END
            coll.create_index(make_document(kvp("card", 1), kvp("user", 1)).view(), unique);
            coll.create_index(make_document(kvp("card", 1), kvp("at", 1)).view());
            coll.create_index(make_document(kvp("user", 1)).view());
        });
    } catch (const std::exception& e) {
        qWarning() << "Could not create the indexes of card answers:" << e.what();
    }
}

void MessageDatabase::startDocumentSeals() {
    // Before anything else writes: every write after this one is a sealed one.
    withDb(*pool_, dbName(), [&](auto db) {
        // Nothing here yet, in any sealed collection. A database cleared while
        // the flag file stayed is one of these; one with only some collections
        // emptied is not, or emptying those would get the rest sealed as they stand.
        bool fresh = true;
        mongocxx::options::count one;
        one.limit(1);
        for (const std::string& name : docseal::sealedCollections())
            if (db[name].count_documents({}, one) > 0) fresh = false;
        QString why;
        if (!docseal::startSeals(db, fresh, &why))
            throw std::runtime_error("FATAL: the MongoDB documents could not be sealed: " + why.toStdString());
    });
}

void MessageDatabase::registerWithAnchor() {
    // How the anchor reads the collections back.
    anchor::StoreAccess access;
    access.current = [this](const std::string& collection, const std::string& id) {
        return withDb(*pool_, dbName(), [&](auto db) { return docseal::currentSeal(db, collection, id); });
    };
    access.scan = [this](const std::string& collection, const std::function<std::vector<std::string>()>& pending,
                         const std::function<void(const std::string&, const std::string&)>& addSeal,
                         std::vector<std::optional<std::string>>* status) {
        return withDb(*pool_, dbName(), [&](auto db) { return docseal::scanCollection(db, collection, pending, addSeal, status); });
    };
    access.version = [this](const std::string& collection, const std::string& id) {
        return withDb(*pool_, dbName(), [&](auto db) { return docseal::currentVersion(db, collection, id); });
    };
    access.collections = [] { return docseal::sealedCollections(); };
    anchor::registerStore(anchor::Store::Mongo, std::move(access));
}

void MessageDatabase::initializeDefaultStructure() {
    withDb(*pool_, dbName(), [&](auto db) {
        // Once, on the server's first run: a server whose channels were all
        // deleted since stays without any until someone makes one.
        auto meta = db["meta"];
        const auto marker = make_document(kvp("_id", std::string("structure")));
        if (const auto found = meta.find_one(marker.view())) {
            // Its being there is all that counts, and nothing of it is read: one
            // that fails its seal is logged, and the first channel is not made twice.
            docseal::verify("meta", found->view());
            return;
        }

        const auto markDone = [&] {
            docseal::insertOne(meta, make_document(kvp("_id", std::string("structure")),
                                                                   kvp("created_at", now())).view());
        };

        if (db["channels"].count_documents({}) > 0 || db["categories"].count_documents({}) > 0) {
            // From before the marker: what a channel once carried to be the
            // one that could not be deleted means nothing now.
            auto channels = db["channels"];
            docseal::updateMany(channels, make_document(kvp("isDefault", make_document(kvp("$exists", true)))).view(),
                                docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("isDefault", "")))).view()));
            markDone();
            return;
        }

        uint64_t catId = generateSnowflake();
        auto catDoc = make_document(
            kvp("_id",        asB64(catId)),
            kvp("name",       std::string("Text Channels")),
            kvp("created_at", now())
        );

        if (!docseal::insertOne(db["categories"], catDoc.view())) {
            qWarning() << "Failed to create the first category";
            return;
        }

        uint32_t channelKey = generateChannelKey();
        uint64_t channelId = generateSnowflake();

        auto chDoc = make_document(
            kvp("_id",        asB64(channelId)),
            kvp("categoryId", asB64(catId)),
            kvp("name",       std::string("General")),
            kvp("type",       model::channelTypeKey(model::ChannelType::Text).toStdString()),
            kvp("key",        asB64(channelKey)),
            kvp("created_at", now())
        );
        if (!docseal::insertOne(db["channels"], chDoc.view())) {
            qWarning() << "Failed to create the first channel";
            return;
        }
        markDone();

        qDebug() << "Initialized the first category:" << catId
             << "and channel:" << channelId;
    });
}

// Save a message to the MongoDB database
void MessageDatabase::insertMessage(const Message& message) {
    insertMessageWithId(message, generateSnowflake());
}

bool MessageDatabase::insertMessageWithId(const Message& message, uint64_t msgId, bool inThread) {
    const bool stored = withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::document doc{};

        doc.append(kvp("_id",           asB64(msgId)));
        if (!message.channelId().isEmpty())
            doc.append(kvp("channelId", message.channelId().toStdString()));
        doc.append(kvp("user_id",       asB64(message.userId())));
        doc.append(kvp("content", sealed(bindId(collName(), msgId), "content",       message.content())));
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
        if (const auto from = synapsys::model::forward::fromStamp(message.forward())) {
            if (from->dm)
                doc.append(kvp("forward", make_document(kvp("dm", true))));
            else
                doc.append(kvp("forward", make_document(kvp("channel", asB64(from->channelId)),
                                                        kvp("message", asB64(from->messageId)),
                                                        kvp("author", asB64(from->authorId)),
                                                        kvp("sent", bsoncxx::types::b_date{
                                                            std::chrono::milliseconds{from->sentMs}}))));
        }
        if (const uint64_t reflex = message.reflexId().toULongLong(); reflex != 0)
            doc.append(kvp("reflex", asB64(reflex)));
        if (const QJsonObject& moved = message.moved(); !moved.isEmpty()) {
            bsoncxx::builder::basic::document m{};
            if (const int files = moved["files"].toInt(); files > 0) m.append(kvp("files", bsoncxx::types::b_int32{ files }));
            for (const char* key : { "channelId", "threadId", "by" })
                if (const uint64_t id = moved[QLatin1String(key)].toString().toULongLong(); id != 0)
                    m.append(kvp(std::string_view(key), asB64(id)));
            doc.append(kvp("moved", m.extract()));
        }
        if (message.invokerId() != 0)
            doc.append(kvp("invocation", make_document(kvp("user", asB64(message.invokerId())),
                                                       kvp("kind", message.invocationKind().toStdString()),
                                                       kvp("name", sealed(bindId(collName(), msgId), "invocation.name", message.invocationName())),
                                                       kvp("args", sealed(bindId(collName(), msgId), "invocation.args", message.invocationArgs())))));

        return docseal::insertOne(coll, doc.view());
    });
    // Refused in a channel that is read-only: nothing of it is noted anywhere.
    if (!stored) return false;

    if (!message.channelId().isEmpty()) noteNewest(message.channelId(), static_cast<int64_t>(msgId));

    // One more in its thread, if the channel is one.
    if (inThread && !message.isNotice() && !message.channelId().isEmpty())
        adjustThreadCounts({ { message.channelId().toStdString(), 1 } });

    // A channel message people wrote is searched, a card by its words; a notice or a conversation's is not.
    if (!message.isNotice() && !message.channelId().isEmpty()) {
        SearchIndex::Entry entry{ msgId, message.channelId().toULongLong(), message.userId(),
                                  message.timestamp().toMSecsSinceEpoch(), false, message.content(),
                                  model::cards::isCardKind(message.kind()) || message.kind() == model::posts::kPost
                                      || message.kind() == model::forum::kForum
                                      || message.kind() == model::media::kMedia,
                                  message.mentionEveryone(), {} };
        for (quint64 role : message.mentionRoles()) entry.mentionRoles.push_back(role);
        search_->add(entry);
    }
    return true;
}

uint64_t MessageDatabase::getMessageAuthorUserId(const QString& messageId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return 0;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> uint64_t {
        // Checked: the author decides who may edit and moderate it.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        auto filter = make_document(kvp("_id", asB64(msgId)));
        auto result = coll.find_one(filter.view(), opts);
        if (!result || !docseal::verify(collName(), result->view(), messageTextProjectedAway())) return 0;
        return getU64(result->view(), "user_id");
    });
}

std::optional<Message> MessageDatabase::messageById(uint64_t id) {
    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> std::optional<Message> {
        const auto doc = coll.find_one(make_document(kvp("_id", asB64(id)), kvp("deleted", false)).view());
        if (!doc || !docseal::verify(collName(), doc->view())) return std::nullopt;
        return messageFromDoc(doc->view());
    });
}

QString MessageDatabase::getMessageKind(const QString& messageId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> QString {
        // Checked: the kind decides which permission moderates it.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        const auto doc = coll.find_one(make_document(kvp("_id", asB64(msgId))).view(), opts);
        if (!doc || !docseal::verify(collName(), doc->view(), messageTextProjectedAway())) return QString();
        return getStr(doc->view(), "kind");
    });
}

bool MessageDatabase::editMessage(const QString& messageId, const QString& newContent, uint64_t authorUserId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return false;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // Not a deleted one: an edit is not a way to bring back what a
        // moderator took down. Nor a forward, which stays the copy it was
        // checked to be.
        auto filter = make_document(
            kvp("_id", asB64(msgId)),
            kvp("user_id", asB64(authorUserId)),
            kvp("deleted", make_document(kvp("$ne", true))),
            kvp("kind", editableKind()),
            kvp("forward", make_document(kvp("$exists", false)))
        );

        auto update = make_document(
            kvp("$set", make_document(
                kvp("content", sealed(bindId(collName(), static_cast<uint64_t>(msgId)), "content", newContent)),
                kvp("edited", true),
                kvp("editedAt", now())
            ))
        );

        // Checked: the author in the filter is the one on a message that carries its seal.
        const bool edited = docseal::updateOne(coll, filter.view(), docseal::applyUpdate(update.view()))
                            == docseal::Outcome::Done;
        if (edited) search_->edit(static_cast<uint64_t>(msgId), newContent);
        return edited;
    });
}

bool MessageDatabase::deleteMessage(const QString& messageId, uint64_t authorUserId, bool hardDelete, bool inThread) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return false;

    // Where it was and whether it counted, read in the same step that removes it.
    std::string channel;
    bool counted = false;
    bool reflexPost = false;

    const bool deleted = withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // Not one already withdrawn: deleting twice changes nothing.
        auto filter = make_document(
            kvp("_id",     asB64(msgId)),
            kvp("user_id", asB64(authorUserId)),
            kvp("deleted", make_document(kvp("$ne", true)))
        );
        // Checked: the author in the filter is the one on a message that carries its seal.
        docseal::Doc was;
        if (hardDelete) {
            if (docseal::deleteOne(coll, filter.view(), {}, &was) != docseal::Outcome::Done) return false;
        } else {
            // soft delete - wipe content, mark deleted, and no longer pinned or reacted to
            auto update = make_document(
                kvp("$set", make_document(
                    kvp("deleted", true),
                    kvp("content", std::string{})
                )),
                kvp("$unset", tombstoneUnset())
            );
            docseal::WriteOptions o;
            o.before = &was;
            const auto outcome = docseal::updateOne(coll, filter.view(), docseal::applyUpdate(update.view()), o);
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) return false;
        }

        const auto seen = was.toBson();
        channel = getStr(seen.view(), "channelId").toStdString();
        counted = getStr(seen.view(), "kind") != QLatin1String("pin");
        reflexPost = getStr(seen.view(), "kind") == QLatin1String("rcard");
        return true;
    });

    if (deleted) {
        // A reflex's post takes what its buttons would run with it.
        if (reflexPost) removeReflexRow(ReflexRows::Posts, static_cast<uint64_t>(msgId));
        search_->remove(static_cast<uint64_t>(msgId));
        if (inThread && counted && !channel.empty()) adjustThreadCounts({ { channel, -1 } });
        // A withdrawn message stays, and so does the channel's newest.
        if (hardDelete && !channel.empty()) forgetNewest(QString::fromStdString(channel));
    }
    return deleted;
}

MessageDatabase::AuthorPurge MessageDatabase::purgeAuthor(uint64_t userId, bool removeMessages, bool removeMetadata,
                                                          bool hardDelete, uint64_t anonymousId,
                                                          const std::vector<uint64_t>& keep) {
    AuthorPurge purge;
    if (userId == 0 || (!removeMessages && !removeMetadata)) return purge;

    // What each channel loses, for the counts of the threads among them.
    std::map<std::string, int> leaving;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        const auto byAuthor = make_document(kvp("user_id", asB64(userId)));

        // What others' replies hang from stays, as a message of a removed
        // author does: no longer theirs, and out of everything below.
        // (The search index learns the new author for all of them: the ones
        // that go are taken out of it below.)
        // Every sweep below is checked: the author in each filter is the one
        // on a message that carries its seal, never one someone wrote in.
        if (!keep.empty()) {
            bsoncxx::builder::basic::array kept;
            for (uint64_t id : keep) kept.append(asB64(id));
            docseal::updateMany(coll, make_document(kvp("_id", make_document(kvp("$in", kept))), kvp("user_id", asB64(userId))).view(),
                                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("user_id", asB64(anonymousId))))).view()));
            search_->reassignAuthor(userId, anonymousId);
        }

        // Read first, to know which messages and channels are affected, and
        // which of theirs (tombstones too) carry their seal, to be deleted.
        std::vector<std::pair<uint64_t, bool>> theirs;  // id, already a tombstone
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(byAuthor.view(), opts)) {
            if (!docseal::verify(collName(), doc, messageTextProjectedAway())) continue;
            const uint64_t id = getU64(doc, "_id");
            if (id != 0) theirs.emplace_back(id, getBool(doc, "deleted"));
            if (!removeMessages || getBool(doc, "deleted")) continue;
            if (id != 0) purge.removedIds.push_back(id);
            purge.channels.insert(getStr(doc, "channelId"));
            if (getStr(doc, "kind") != QLatin1String("pin")) leaving[getStr(doc, "channelId").toStdString()] -= 1;
        }

        // One at a time, each as it was checked: a delete whose filter names the author.
        const auto deleteTheirs = [&](bool onlyTombstones) {
            for (const auto& [id, tombstone] : theirs)
                if (!onlyTombstones || tombstone)
                    docseal::deleteOne(coll, make_document(kvp("_id", asB64(id)), kvp("user_id", asB64(userId))).view());
        };

        // A reflex's reply to a command of theirs says whom it answered and with what: with their messages gone, no more.
        if (removeMessages)
            docseal::updateMany(coll, make_document(kvp("invocation.user", asB64(userId))).view(),
                                docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("invocation", "")))).view()));

        if (removeMessages && (hardDelete || removeMetadata)) {
            deleteTheirs(false);
        } else if (removeMessages) {
            // A tombstone keeps who, where and when: that is the metadata.
            docseal::updateMany(coll,
                make_document(kvp("user_id", asB64(userId)), kvp("deleted", false)).view(),
                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("deleted", true), kvp("content", std::string{}))),
                                                   kvp("$unset", tombstoneUnset()))
                                         .view()));
        } else {
            // Kept, but no longer anybody's. Earlier tombstones say nothing
            // but who deleted what when, so they go.
            deleteTheirs(true);
            docseal::updateMany(coll, byAuthor.view(),
                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("user_id", asB64(anonymousId))))).view()));
        }
    });

    if (removeMessages) {
        search_->remove(purge.removedIds);
        adjustThreadCounts(leaving);
    } else {
        search_->reassignAuthor(userId, anonymousId);
    }

    // A forum post that stays names its author on its record too: no longer
    // them, as on its message. Kept on purpose, or all of theirs when their
    // messages stay. (A media item is its message alone.)
    if (!keep.empty() || !removeMessages) {
        withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
            bsoncxx::builder::basic::document filter;
            filter.append(kvp("authorId", asB64(userId)));
            if (removeMessages) {
                bsoncxx::builder::basic::array kept;
                for (uint64_t id : keep) kept.append(asB64(id));
                filter.append(kvp("_id", make_document(kvp("$in", kept))));
            }
            docseal::updateMany(coll, filter.view(),
                                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("authorId", asB64(anonymousId))))).view()));
        });
    }

    // Whatever went, from wherever: rare enough to read every channel again.
    forgetAllNewest();

    // Who reacted to what is metadata too.
    if (removeMetadata) removeReactionsBy(userId);
    return purge;
}

std::vector<QString> MessageDatabase::bulkMoveMessages(const QVector<QPair<QString, QString>>& items, const QString& targetChannelId) {
    std::vector<QString> movedIds;
    std::map<std::string, int> moved;
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        for (const auto& item : items) {
            const QString& idStr      = item.first;
            const QString& newContent = item.second;

            int64_t msgId = 0;
            if (!parseId(idStr, msgId)) continue;

            // A notice stays with the channel it is about; a pin goes with its message.
            // A card stays where it was answered: its answers are sealed under that channel's key.
            auto filter = make_document(kvp("_id", asB64(msgId)), kvp("deleted", make_document(kvp("$ne", true))),
                                        kvp("kind", plainText()));
            auto update = make_document(kvp("$set", make_document(
                kvp("channelId", targetChannelId.toStdString()),
                kvp("content", sealed(bindId(collName(), static_cast<uint64_t>(msgId)), "content", newContent))
            )));

            // Where it was, read in the same step that moves it.
            docseal::Doc was;
            docseal::WriteOptions o;
            o.before = &was;
            const auto outcome = docseal::updateOne(coll, filter.view(), docseal::applyUpdate(update.view()), o);
            if (outcome != docseal::Outcome::Done && outcome != docseal::Outcome::Unchanged) continue;

            movedIds.push_back(idStr);
            search_->move(static_cast<uint64_t>(msgId), targetChannelId.toULongLong());
            moved[getStr(was.toBson().view(), "channelId").toStdString()] -= 1;
            moved[targetChannelId.toStdString()] += 1;
        }
    });

    adjustThreadCounts(moved);
    for (const auto& [channel, change] : moved) forgetNewest(QString::fromStdString(channel));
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
        // Read on past any that fail their seal: a batch, not a limit.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", -1)));
        opts.batch_size(static_cast<int32_t>(limit));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filterDoc.view(), opts)) {
            if (!docseal::verify(collName(), doc)) continue;
            messages.push_back(messageFromDoc(doc));
            if (static_cast<int>(messages.size()) == limit) break;
        }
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
        // Read on past any that fail their seal, so a page is never short
        // of them: it is a batch, not a limit.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.batch_size(static_cast<int32_t>(limit) + 1);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify(collName(), doc)) continue;
            if (static_cast<int>(messages.size()) == limit) {
                more = true;
                break;
            }
            messages.push_back(messageFromDoc(doc));
        }
        return messages;
    });
}

QString MessageDatabase::newestMessageId(const QString& channelIdStr) {
    if (channelIdStr.isEmpty()) return {};

    uint64_t touched = 0, epoch = 0;
    {
        std::lock_guard<std::mutex> lock(newestMutex_);
        const auto it = newest_.constFind(channelIdStr);
        if (it != newest_.constEnd() && it->known) return it->id != 0 ? QString::number(it->id) : QString();
        if (it != newest_.constEnd()) touched = it->touched;
        epoch = newestEpoch_;
    }

    const QString read = withCollection(*pool_, dbName(), collName(), [&](auto coll) -> QString {
        auto filter = make_document(kvp("channelId", channelIdStr.toStdString()));

        // The newest that carries its seal; without its text, which is checked by its hash.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", -1)));
        opts.projection(messageReadWithoutText());
        opts.batch_size(4);
SYNAPSYS_MONGO_OPTIONS_END

        for (const auto& doc : coll.find(filter.view(), opts))
            if (docseal::verify(collName(), doc, messageTextProjectedAway())) return getIdStr(doc);
        return QString();
    });

    // Only a channel id as the server writes it is kept: any other spelling
    // of the same number would be a new key each time, and the map grows.
    if (QString::number(channelIdStr.toULongLong()) != channelIdStr) return read;

    // Kept only if nothing was written to the channel meanwhile: otherwise
    // what was read may already be behind.
    {
        std::lock_guard<std::mutex> lock(newestMutex_);
        Newest& entry = newest_[channelIdStr];
        if (entry.touched == touched && newestEpoch_ == epoch) {
            entry.id = read.toLongLong();
            entry.known = true;
        }
    }
    return read;
}

void MessageDatabase::noteNewest(const QString& channel, int64_t id) {
    std::lock_guard<std::mutex> lock(newestMutex_);
    Newest& entry = newest_[channel];
    ++entry.touched;
    // Messages written at once can land out of order.
    if (entry.known) entry.id = std::max(entry.id, id);
}

void MessageDatabase::forgetNewest(const QString& channel) {
    std::lock_guard<std::mutex> lock(newestMutex_);
    Newest& entry = newest_[channel];
    ++entry.touched;
    entry.known = false;
}

void MessageDatabase::forgetAllNewest() {
    std::lock_guard<std::mutex> lock(newestMutex_);
    ++newestEpoch_;
    newest_.clear();
}

std::vector<Message> MessageDatabase::fetchMessagesByIds(const QVector<int64_t>& ids) {
    if (ids.isEmpty()) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::array idArray;
        for (int64_t id : ids) idArray.append(bsoncxx::types::b_int64{id});

        auto filter = make_document(kvp("_id", make_document(kvp("$in", idArray))));

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filter.view()))
            if (docseal::verify(collName(), doc)) messages.push_back(messageFromDoc(doc));
        return messages;
    });
}

MessageDatabase::PinResult MessageDatabase::setPinned(const QString& messageId, bool pin, uint64_t by, QString* channelId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return PinResult::NotFound;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> PinResult {
        // A message somebody wrote and nobody withdrew; never a notice.
        auto filter = make_document(kvp("_id", asB64(msgId)), kvp("deleted", make_document(kvp("$ne", true))),
                                    kvp("kind", notANotice()));
        const auto found = coll.find_one(filter.view());
        if (!found || !docseal::verify(collName(), found->view())) return PinResult::NotFound;

        const QString channel = getStr(found->view(), "channelId");
        if (channelId) *channelId = channel;
        const bool isPinned = getDate(found->view(), "pinnedAt").isValid();
        if (pin == isPinned) return PinResult::Unchanged;

        if (!pin) {
            auto update = make_document(kvp("$unset", make_document(kvp("pinnedAt", ""), kvp("pinnedBy", ""))));
            if (docseal::updateOne(coll, filter.view(), docseal::applyUpdate(update.view())) != docseal::Outcome::Done)
                return PinResult::Unchanged;
            search_->setPinned(static_cast<uint64_t>(msgId), false);
            return PinResult::Done;
        }

        // Only while it is still unpinned, so a race leaves the first pin standing.
        auto unpinned = make_document(kvp("_id", asB64(msgId)), kvp("deleted", make_document(kvp("$ne", true))),
                                      kvp("kind", notANotice()), kvp("pinnedAt", make_document(kvp("$exists", false))));
        auto update = make_document(kvp("$set", make_document(kvp("pinnedAt", now()), kvp("pinnedBy", asB64(by)))));
        if (docseal::updateOne(coll, unpinned.view(), docseal::applyUpdate(update.view())) != docseal::Outcome::Done)
            return PinResult::Unchanged;
        search_->setPinned(static_cast<uint64_t>(msgId), true);
        return PinResult::Done;
    });
}

MessageDatabase::ReactionResult MessageDatabase::setReaction(const QString& messageId, const QString& key, uint64_t userId,
                                                             bool on, int maxKinds, int maxOwn, QString* channelId) {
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
        if (!found || !docseal::verify(collName(), found->view())) return ReactionResult::NotFound;
        if (channelId) *channelId = getStr(found->view(), "channelId");

        // Each change below is made on the message as it was checked, and
        // written only if nothing else changed it meanwhile (else made again),
        // so a race to start the same reaction ends with both in it.
        if (!on) {
            // Out of that reaction; a reaction nobody holds any more goes.
            const auto outcome = docseal::updateOne(coll, base().view(), [&](docseal::Doc& d) {
                docseal::Value* list = d.get("reactions");
                return list && reactionsWithoutUser(*list, userId, &k);
            });
            if (outcome == docseal::Outcome::NotFound || outcome == docseal::Outcome::Broken) return ReactionResult::NotFound;
            return outcome == docseal::Outcome::Done ? ReactionResult::Done : ReactionResult::Unchanged;
        }

        // Why the Mutator wrote nothing, from its last run.
        ReactionResult declined = ReactionResult::Unchanged;
        const docseal::Value who(static_cast<int64_t>(userId));
        const auto outcome = docseal::updateOne(coll, base().view(), [&](docseal::Doc& d) {
            declined = ReactionResult::Unchanged;
            if (!d.get("reactions") || !d.get("reactions")->isArray()) d.set("reactions", docseal::Value::array());
            auto& reactions = d.get("reactions")->items();

            // So many of one person's at most, leaving room for everyone else's.
            int own = 0;
            docseal::Value* mine = nullptr;
            for (docseal::Value& reaction : reactions) {
                const docseal::Value* key = reaction.field("k");
                if (key && key->toString() == k) {
                    if (!mine) mine = &reaction;
                    continue;
                }
                if (const docseal::Value* users = reaction.field("u"); users && users->isArray())
                    own += static_cast<int>(std::count(users->items().begin(), users->items().end(), who));
            }
            if (own >= maxOwn) {
                declined = ReactionResult::OwnFull;
                return false;
            }

            // Joining a reaction that is there.
            if (mine) {
                docseal::Value* users = mine->field("u");
                if (!users || !users->isArray()) {
                    mine->setField("u", docseal::Value::array());
                    users = mine->field("u");
                }
                if (std::find(users->items().begin(), users->items().end(), who) != users->items().end()) return false;
                users->items().push_back(who);
                return true;
            }

            // A new one, only while there are fewer than maxKinds.
            if (reactions.size() > static_cast<size_t>(std::max(0, maxKinds - 1))) {
                declined = ReactionResult::Full;
                return false;
            }
            docseal::Value reaction = docseal::Value::document();
            reaction.setField("k", k);
            docseal::Value users = docseal::Value::array();
            users.items().push_back(who);
            reaction.setField("u", std::move(users));
            reactions.push_back(std::move(reaction));
            return true;
        });
        if (outcome == docseal::Outcome::Done) return ReactionResult::Done;
        if (outcome == docseal::Outcome::NotFound || outcome == docseal::Outcome::Broken) return ReactionResult::NotFound;
        if (outcome == docseal::Outcome::Unchanged) return declined;
        return ReactionResult::Unchanged;
    });
}

MessageDatabase::ReactionResult MessageDatabase::clearReaction(const QString& messageId, const QString& key, QString* channelId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId) || key.isEmpty()) return ReactionResult::NotFound;
    const std::string k = key.toStdString();

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> ReactionResult {
        const auto filter = make_document(kvp("_id", asB64(static_cast<uint64_t>(msgId))),
                                          kvp("channelId", make_document(kvp("$exists", true))),
                                          kvp("deleted", make_document(kvp("$ne", true))));
        const auto found = coll.find_one(filter.view());
        if (!found || !docseal::verify(collName(), found->view())) return ReactionResult::NotFound;
        if (channelId) *channelId = getStr(found->view(), "channelId");

        const auto outcome = docseal::updateOne(coll, filter.view(), docseal::applyUpdate(
            make_document(kvp("$pull", make_document(kvp("reactions", make_document(kvp("k", k)))))).view()));
        return outcome == docseal::Outcome::Done ? ReactionResult::Done : ReactionResult::Unchanged;
    });
}

void MessageDatabase::removeReactionKey(const QString& key) {
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        const std::string k = key.toStdString();
        docseal::updateMany(coll, make_document(kvp("reactions.k", k)).view(), docseal::applyUpdate(
            make_document(kvp("$pull", make_document(kvp("reactions", make_document(kvp("k", k)))))).view()));
    });
}

void MessageDatabase::removeReactionsBy(uint64_t userId) {
    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // Only the messages they reacted to, found by the index of who reacted, each read, checked and written on
        // its own: out of every reaction there, and the reactions nobody holds then go. The rest of the
        // collection is never read.
        docseal::updateMany(coll, make_document(kvp("reactions.u", asB64(userId))).view(), [userId](docseal::Doc& d) {
            docseal::Value* list = d.get("reactions");
            return list && reactionsWithoutUser(*list, userId);
        });
    });
}

std::vector<Message> MessageDatabase::pinnedMessages(const QString& channelIdStr, int limit, const QDateTime& beforeAt,
                                                     const QString& beforeId, bool* more) {
    if (channelIdStr.isEmpty()) return {};
    limit = std::clamp(limit, 1, 200);

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("channelId", channelIdStr.toStdString()));
        filter.append(kvp("deleted", make_document(kvp("$ne", true))));

        int64_t afterId = 0;
        if (beforeAt.isValid() && parseId(beforeId, afterId)) {
            // After the last one shown: pinned earlier, or at the same moment and older.
            bsoncxx::builder::basic::array either;
            either.append(make_document(kvp("pinnedAt", make_document(kvp("$lt", dateOf(beforeAt))))));
            either.append(make_document(kvp("pinnedAt", dateOf(beforeAt)), kvp("_id", make_document(kvp("$lt", asB64(afterId))))));
            filter.append(kvp("$or", either));
        } else {
            filter.append(kvp("pinnedAt", make_document(kvp("$exists", true))));
        }

        // Read on past any that fail their seal: a batch, not a limit.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("pinnedAt", -1), kvp("_id", -1)));
        opts.batch_size(static_cast<int32_t>(limit + 1));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<Message> messages;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify(collName(), doc)) continue;
            messages.push_back(messageFromDoc(doc));
            if (static_cast<int>(messages.size()) > limit) break;
        }
        if (more) *more = static_cast<int>(messages.size()) > limit;
        if (static_cast<int>(messages.size()) > limit) messages.pop_back();
        return messages;
    });
}

std::vector<QString> MessageDatabase::removeNoticesAbout(const QString& messageId) {
    std::vector<QString> removed;
    QSet<QString> channels;
    if (messageId.isEmpty()) return removed;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        auto filter = make_document(kvp("target", messageId.toStdString()),
                                    kvp("kind", make_document(kvp("$exists", true))));

        // Only the ones that carry their seal are named, so only those go.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        bsoncxx::builder::basic::array ids;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify(collName(), doc, messageTextProjectedAway())) continue;
            removed.push_back(getIdStr(doc));
            channels.insert(getStr(doc, "channelId"));
            ids.append(asB64(getU64(doc, "_id")));
        }
        // Refused (a read-only channel), none went.
        if (!removed.empty()
            && !docseal::deleteMany(coll, make_document(kvp("_id", make_document(kvp("$in", ids))), kvp("target", messageId.toStdString()),
                                                        kvp("kind", make_document(kvp("$exists", true)))).view()).ok)
            removed.clear();
    });

    for (const QString& channel : channels) forgetNewest(channel);
    return removed;
}

uint64_t MessageDatabase::createCategory(const std::string& name) {
    return withCollection(*pool_, dbName(), "categories", [&](auto coll) -> uint64_t {
        auto filter = make_document(kvp("name", name));
        for (const auto& doc : coll.find(filter.view()))
            if (docseal::verify("categories", doc)) throw std::runtime_error("Category name already exists");

        uint64_t newId = generateSnowflake();
        auto doc = make_document(
            kvp("_id",        asB64(newId)),
            kvp("name",       name),
            kvp("position",   bsoncxx::types::b_int64{nextPosition(coll, "categories", make_document().view())}),
            kvp("created_at", now())
        );
        if (!docseal::insertOne(coll, doc.view()))
            throw std::runtime_error("Failed to insert category");
        return newId;
    });
}

uint64_t MessageDatabase::createChannel(uint64_t categoryId, const std::string& name, model::ChannelType type) {
    return withDb(*pool_, dbName(), [&](auto db) -> uint64_t {
        const auto parent = db["categories"].find_one(idFilter(categoryId).view());
        if (!parent || !docseal::verify("categories", parent->view()))
            throw std::runtime_error("Parent category not found.");

        uint64_t newId = generateSnowflake();
        uint32_t channelKey = 0;
        randombytes_buf(&channelKey, sizeof(channelKey));

        auto channels = db["channels"];
        const int64_t position = nextPosition(channels, "channels", make_document(kvp("categoryId", asB64(categoryId))).view());
        auto doc = make_document(
            kvp("_id",        asB64(newId)),
            kvp("categoryId", asB64(categoryId)),
            kvp("name",       name),
            kvp("type",       model::channelTypeKey(type).toStdString()),
            kvp("key",        asB64(channelKey)),
            kvp("position",   bsoncxx::types::b_int64{position}),
            kvp("created_at", now())
        );
        if (!docseal::insertOne(channels, doc.view()))
            throw std::runtime_error("Failed to insert channel.");
        return newId;
    });
}

uint32_t MessageDatabase::getChannelKey(uint64_t channelId) {
    // A channel keeps its key for life, and a thread uses its channel's: read from the database once, then kept
    // until the channel or thread goes (forgetChannelKeys). Every chat message a reflex hears asks for it.
    {
        std::shared_lock lock(channelKeysMutex_);
        if (const auto it = channelKeys_.find(channelId); it != channelKeys_.end()) return it->second;
    }

    const uint32_t key = withDb(*pool_, dbName(), [&](auto db) -> uint32_t {
        // Checked: the key, and for a thread the channel it belongs to.
        const auto checkedChannel = [&](uint64_t id) -> std::optional<bsoncxx::document::value> {
            auto doc = db["channels"].find_one(idFilter(id).view());
            if (doc && !docseal::verify("channels", doc->view())) return std::nullopt;
            return doc;
        };
        auto maybeDoc = checkedChannel(channelId);
        // A thread's messages are sealed under its channel's key.
        if (!maybeDoc)
            if (auto thread = db["threads"].find_one(idFilter(channelId).view()); thread && docseal::verify("threads", thread->view()))
                maybeDoc = checkedChannel(getU64(thread->view(), "channelId"));
        if (!maybeDoc) throw std::runtime_error("Channel not found");

        auto keyElem = maybeDoc->view()["key"];
        if (!keyElem || keyElem.type() != bsoncxx::type::k_int64)
            throw std::runtime_error("Channel has no key");

        return static_cast<uint32_t>(keyElem.get_int64().value);
    });

    std::unique_lock lock(channelKeysMutex_);

    // Bounded however many threads there are: past it the cache starts again.
    if (channelKeys_.size() >= kMaxChannelKeys) channelKeys_.clear();
    channelKeys_[channelId] = key;
    return key;
}

void MessageDatabase::forgetChannelKeys(const std::vector<uint64_t>& ids) {
    std::unique_lock lock(channelKeysMutex_);
    for (uint64_t id : ids) channelKeys_.erase(id);
}

bool MessageDatabase::updateItemName(uint64_t id, const std::string& newName, bool isCategory) {
    return withCollection(*pool_, dbName(), isCategory ? "categories" : "channels", [&](auto coll) {
        auto update = make_document(
            kvp("$set", make_document(
                kvp("name",       newName),
                kvp("updated_at", now())
            ))
        );
        return docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(update.view())) == docseal::Outcome::Done;
    });
}

bool MessageDatabase::deleteItem(uint64_t id, bool isCategory, std::vector<uint64_t>* removedChannels) {
    return withDb(*pool_, dbName(), [&](auto db) {
        auto coll = db[isCategory ? "categories" : "channels"];

        // Which channels go, read before they do.
        std::vector<uint64_t> channels;
        if (isCategory) {
            for (const auto& doc : db["channels"].find(make_document(kvp("categoryId", asB64(id))).view()))
                if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64 && docseal::verify("channels", doc))
                    channels.push_back(static_cast<uint64_t>(e.get_int64().value));
        } else {
            channels.push_back(id);
        }

        const auto result = docseal::deleteMany(coll, idFilter(id).view());
        const bool deleted = result.ok && result.changed > 0;

        auto channelDocs = db["channels"];
        if (isCategory && deleted)
            docseal::deleteMany(channelDocs, make_document(kvp("categoryId", asB64(id))).view());

        // Their threads go with them, and the threads' messages with the rest.
        if (deleted && !channels.empty()) {
            bsoncxx::builder::basic::array parents;
            for (uint64_t c : channels) parents.append(asB64(c));
            const auto ofThem = make_document(kvp("channelId", make_document(kvp("$in", parents))));
            std::vector<uint64_t> threads;
            auto threadDocs = db["threads"];
            for (const auto& doc : threadDocs.find(ofThem.view()))
                if (docseal::verify("threads", doc)) threads.push_back(getU64(doc, "_id"));
            docseal::deleteMany(threadDocs, ofThem.view());
            channels.insert(channels.end(), threads.begin(), threads.end());
        }

        if (deleted) forgetChannelKeys(channels);
        if (deleted && removedChannels) *removedChannels = std::move(channels);
        return deleted;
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
    // A channel or thread whose seal fails is missing from the cache, not gone:
    // its content waits for the operator rather than being deleted with it.
    orphans.erase(std::remove_if(orphans.begin(), orphans.end(), [this](uint64_t id) { return holdsChannelDocument(id); }),
                  orphans.end());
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

        // Only ids that carry their seal: what goes with them (files, cards) is
        // removed by id, and an id someone wrote in could name another's.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(filter.view(), opts))
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64 && docseal::verify(collName(), doc, messageTextProjectedAway()))
                removed.push_back(static_cast<uint64_t>(e.get_int64().value));

        // Refused (a read-only channel), none went, and nothing goes with them.
        if (!docseal::deleteMany(coll, filter.view()).ok) removed.clear();
    });

    search_->remove(removed);
    for (uint64_t id : channelIds) forgetNewest(QString::number(id));
    return removed;
}

bool MessageDatabase::othersWroteIn(const std::vector<uint64_t>& channelIds, uint64_t author) {
    if (channelIds.empty()) return false;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // channelId is stored as text on messages.
        bsoncxx::builder::basic::array ids;
        for (uint64_t id : channelIds) ids.append(std::to_string(id));

        bsoncxx::builder::basic::array notOthers;
        notOthers.append(asB64(author));
        notOthers.append(asB64(Message::kReflexAuthorId));

        // Read and checked rather than counted: the answer lets their maker delete what is theirs.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
        opts.batch_size(4);
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(make_document(
                 kvp("channelId", make_document(kvp("$in", ids))),
                 kvp("user_id", make_document(kvp("$nin", notOthers))),
                 kvp("deleted", make_document(kvp("$ne", true))),
                 kvp("kind", make_document(kvp("$ne", "pin")))).view(), opts))
            if (docseal::verify(collName(), doc, messageTextProjectedAway())) return true;
        return false;
    });
}

std::vector<std::pair<uint64_t, uint64_t>> MessageDatabase::containersBy(uint64_t userId) {
    std::vector<std::pair<uint64_t, uint64_t>> found;
    if (userId == 0) return found;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::array kinds;
        kinds.append(model::forum::kForum.toStdString());
        kinds.append(model::media::kMedia.toStdString());

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        const auto filter = make_document(kvp("user_id", asB64(userId)), kvp("kind", make_document(kvp("$in", kinds))),
                                          kvp("deleted", make_document(kvp("$ne", true))));
        for (const auto& doc : coll.find(filter.view(), opts))
            if (auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64 && docseal::verify(collName(), doc, messageTextProjectedAway()))
                found.emplace_back(static_cast<uint64_t>(e.get_int64().value), getStr(doc, "channelId").toULongLong());
    });
    return found;
}

std::vector<uint64_t> MessageDatabase::authorsIn(uint64_t channelId) {
    std::vector<uint64_t> authors;
    if (channelId == 0) return authors;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // Read and checked rather than asked for distinct values: the authors decide who may delete them all.
        const auto filter = make_document(kvp("channelId", std::to_string(channelId)),
                                          kvp("deleted", make_document(kvp("$ne", true))));
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        std::set<uint64_t> seen;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify(collName(), doc, messageTextProjectedAway())) continue;
            if (auto e = doc["user_id"]; e && e.type() == bsoncxx::type::k_int64)
                if (seen.insert(static_cast<uint64_t>(e.get_int64().value)).second)
                    authors.push_back(static_cast<uint64_t>(e.get_int64().value));
        }
    });
    return authors;
}

QJsonArray MessageDatabase::getChannelStructure() {
    return withDb(*pool_, dbName(), [&](auto db) {
        QJsonArray catArray;
        for (const auto& catDoc : db["categories"].find({}, shownOrder())) {
            if (!docseal::verify("categories", catDoc)) continue;
            QJsonObject catObj;
            catObj["id"]   = getIdStr(catDoc);
            catObj["name"] = getStr(catDoc, "name");

            QJsonArray chArray;
            auto chFilter = make_document(kvp("categoryId", catDoc["_id"].get_int64()));
            for (const auto& chDoc : db["channels"].find(chFilter.view(), shownOrder())) {
                if (!docseal::verify("channels", chDoc)) continue;
                QJsonObject chObj;
                chObj["id"]   = getIdStr(chDoc);
                chObj["name"] = getStr(chDoc, "name");
                // One stored before there were types is a text channel.
                chObj["type"] = model::channelTypeKey(model::storedChannelType(getStr(chDoc, "type")));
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

bool MessageDatabase::holdsChannelContent() {
    return withDb(*pool_, dbName(), [&](auto db) -> bool {
        // Conversations carry no channelId; everything said in a channel does.
        // Not checked on purpose: whatever is there, sealed or not, keeps the
        // tree from being replaced; only an empty one may be.
        const auto inChannel = make_document(kvp("channelId", make_document(kvp("$exists", true))));
        if (db[collName()].find_one(inChannel.view())) return true;

        for (const char* kept : { "threads", "doc_pages", "list_items", "events", "sched_polls", "rules", "cards" })
            if (db[kept].find_one({})) return true;
        return false;
    });
}

QString MessageDatabase::itemName(uint64_t id, bool isCategory) {
    return withCollection(*pool_, dbName(), isCategory ? "categories" : "channels", [&](auto coll) -> QString {
        auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify(isCategory ? "categories" : "channels", doc->view())) return QString();
        return getStr(doc->view(), "name");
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
        // Only what carries its seal: a layout naming anything else is refused below.
        for (const auto& doc : db["categories"].find({}, shownOrder())) {
            if (!docseal::verify("categories", doc)) continue;
            categories.push_back(getU64(doc, "_id"));
            categoryPosition.insert(categories.back(), positionOf(doc));
        }

        std::vector<std::pair<uint64_t, uint64_t>> channels; // id, category
        QHash<uint64_t, int64_t> channelPosition;
        for (const auto& doc : db["channels"].find({}, shownOrder())) {
            if (!docseal::verify("channels", doc)) continue;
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
                docseal::updateOne(categoryColl, idFilter(category).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(
                    kvp("position", bsoncxx::types::b_int64{position})))).view()));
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
                docseal::updateOne(channelColl, idFilter(channel).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(
                    kvp("categoryId", asB64(category)),
                    kvp("position", bsoncxx::types::b_int64{channelAt})))).view()));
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


QHash<uint64_t, MessageDatabase::ChannelPlace> MessageDatabase::channelPlaces() {
    return withDb(*pool_, dbName(), [&](auto db) {
        // Only what carries its seal: where a channel is and who is in a private thread decide who sees it.
        QHash<uint64_t, ChannelPlace> out;
        for (const auto& doc : db["channels"].find({}))
            if (docseal::verify("channels", doc))
                out.insert(getU64(doc, "_id"), { getU64(doc, "categoryId"), model::storedChannelType(getStr(doc, "type")), 0, {} });

        // A thread is where its channel is, and is what its channel is; a private one also knows who is in it.
        for (const auto& doc : db["threads"].find({})) {
            if (!docseal::verify("threads", doc)) continue;
            const uint64_t parent = getU64(doc, "channelId");
            const auto it = out.constFind(parent);
            if (it == out.constEnd() || it->parent != 0) continue;

            std::shared_ptr<const ThreadAudience> audience;
            if (getBool(doc, "private"))
                audience = std::make_shared<const ThreadAudience>(ThreadAudience{ getU64(doc, "createdBy"), getU64Array(doc, "roles"),
                                                                                  getU64Array(doc, "members") });
            out.insert(getU64(doc, "_id"), { it->category, it->type, parent, std::move(audience) });
        }
        return out;
    });
}

bool MessageDatabase::channelExists(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) -> bool {
        const auto doc = coll.find_one(idFilter(channelId).view());
        return doc && docseal::verify("channels", doc->view());
    });
}

bool MessageDatabase::holdsChannelDocument(uint64_t channelId) {
    return withDb(*pool_, dbName(), [&](auto db) -> bool {
        return db["channels"].count_documents(idFilter(channelId).view()) > 0
            || db["threads"].count_documents(idFilter(channelId).view()) > 0;
    });
}

QString MessageDatabase::getChannelIdForMessage(const QString& messageId) {
    int64_t msgId = 0;
    if (!parseId(messageId, msgId)) return {};

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) -> QString {
        // Checked: the channel decides whose permissions apply to it.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(messageReadWithoutText());
SYNAPSYS_MONGO_OPTIONS_END
        auto filter = make_document(kvp("_id", asB64(msgId)));
        auto result = coll.find_one(filter.view(), opts);
        if (!result || !docseal::verify(collName(), result->view(), messageTextProjectedAway())) return QString();
        return getStr(result->view(), "channelId");
    });
}

// --- Threads ---

void MessageDatabase::adjustThreadCounts(const std::map<std::string, int>& deltas) {
    withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        for (const auto& [channel, delta] : deltas) {
            int64_t id = 0;
            if (delta == 0 || !parseId(QString::fromStdString(channel), id)) continue;
            coll.update_one(idFilter(static_cast<uint64_t>(id)).view(),
                            make_document(kvp("$inc", make_document(kvp("messageCount", delta)))).view());
        }
    });
}

void MessageDatabase::recountThreadMessages() {
    withDb(*pool_, dbName(), [&](auto db) {
        // Every thread, by the id its messages give as their channel.
        bsoncxx::builder::basic::array ids;
        std::vector<uint64_t> threads;
        // Without the name, checked by its hash. (The counts themselves are loose: written plain.)
        mongocxx::options::find noName{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        noName.projection(make_document(kvp("name", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : db["threads"].find({}, noName)) {
            if (!docseal::verify("threads", doc, { "name" })) continue;
            threads.push_back(getU64(doc, "_id"));
            ids.append(std::to_string(threads.back()));
        }
        if (threads.empty()) return;

        // Counted in one pass over their messages, by channel.
        mongocxx::pipeline pipeline;
        pipeline.match(make_document(kvp("channelId", make_document(kvp("$in", ids))),
                                     kvp("deleted", make_document(kvp("$ne", true))), kvp("kind", notANotice())));
        pipeline.group(make_document(kvp("_id", "$channelId"), kvp("n", make_document(kvp("$sum", 1)))));

        std::map<uint64_t, int> counts;
        for (const auto& doc : db[collName()].aggregate(pipeline)) {
            int64_t id = 0;
            if (parseId(getStr(doc, "_id"), id)) counts[static_cast<uint64_t>(id)] = getInt(doc, "n");
        }

        for (uint64_t thread : threads) {
            const auto it = counts.find(thread);
            const int n = it == counts.end() ? 0 : it->second;
            db["threads"].update_one(idFilter(thread).view(),
                                     make_document(kvp("$set", make_document(kvp("messageCount", n)))).view());
        }
    });
}

MessageDatabase::ThreadStart MessageDatabase::createThread(uint64_t channelId, const QString& name, uint64_t starterMessageId,
                                                           uint64_t by, model::Thread* made, const ThreadAudience* audience) {
    return withDb(*pool_, dbName(), [&](auto db) -> ThreadStart {
        // Counted first: two at the same moment can overshoot by one, which
        // is a thread too many, not a way past the ceiling.
        if (db["threads"].count_documents(make_document(kvp("channelId", asB64(channelId))).view()) >= model::kMaxThreadsPerChannel)
            return ThreadStart::Full;

        const uint64_t id = generateSnowflake();
        auto messages = db[collName()];

        if (starterMessageId != 0) {
            // A message of this channel somebody wrote, not withdrawn, that
            // no thread started from yet: claimed in one step, so two
            // threads never start from the same message.
            auto claimable = make_document(kvp("_id", asB64(starterMessageId)), kvp("channelId", std::to_string(channelId)),
                                           kvp("deleted", make_document(kvp("$ne", true))), kvp("kind", notANotice()),
                                           kvp("threadId", make_document(kvp("$exists", false))));
            const auto claimed = docseal::updateOne(messages, claimable.view(), docseal::applyUpdate(
                make_document(kvp("$set", make_document(kvp("threadId", asB64(id))))).view()));
            if (claimed != docseal::Outcome::Done) {
                const auto taken = make_document(kvp("_id", asB64(starterMessageId)), kvp("channelId", std::to_string(channelId)),
                                                 kvp("threadId", make_document(kvp("$exists", true))));
                const auto holder = messages.find_one(taken.view());
                return holder && docseal::verify(collName(), holder->view()) ? ThreadStart::Taken : ThreadStart::NoStarter;
            }
        }

        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", asB64(id)));
        doc.append(kvp("channelId", asB64(channelId)));
        doc.append(kvp("name", sealed(bindId("threads", id), "name", name)));
        if (starterMessageId != 0) doc.append(kvp("starterMessageId", asB64(starterMessageId)));
        doc.append(kvp("createdBy", asB64(by)));
        doc.append(kvp("created_at", now()));
        doc.append(kvp("lastActivity", now()));
        doc.append(kvp("messageCount", 0));
        bsoncxx::builder::basic::array followers;
        followers.append(asB64(by));
        doc.append(kvp("followers", followers));

        if (audience) {
            bsoncxx::builder::basic::array roles, members;
            for (quint64 role : audience->roles) roles.append(asB64(role));
            for (quint64 member : audience->members) members.append(asB64(member));
            doc.append(kvp("private", true));
            doc.append(kvp("roles", roles));
            doc.append(kvp("members", members));
        }

        if (!docseal::insertOne(db["threads"], doc.view())) {
            if (starterMessageId != 0)
                docseal::updateOne(messages, make_document(kvp("_id", asB64(starterMessageId))).view(), docseal::applyUpdate(
                    make_document(kvp("$unset", make_document(kvp("threadId", "")))).view()));
            return ThreadStart::NoStarter;
        }

        if (auto stored = db["threads"].find_one(idFilter(id).view()); stored && docseal::verify("threads", stored->view())) {
            *made = threadFromDoc(stored->view());
            made->messageCount = 0;
        }
        return ThreadStart::Done;
    });
}

std::optional<synapsys::model::Thread> MessageDatabase::thread(uint64_t id) {
    return withDb(*pool_, dbName(), [&](auto db) -> std::optional<model::Thread> {
        auto doc = db["threads"].find_one(idFilter(id).view());
        if (!doc || !docseal::verify("threads", doc->view())) return std::nullopt;
        model::Thread t = threadFromDoc(doc->view());
        return t;
    });
}

std::vector<synapsys::model::Thread> MessageDatabase::threadsStartedFrom(const std::vector<uint64_t>& messageIds) {
    std::vector<model::Thread> out;
    if (messageIds.empty()) return out;

    withDb(*pool_, dbName(), [&](auto db) {
        bsoncxx::builder::basic::array starters;
        for (uint64_t id : messageIds) starters.append(asB64(id));
        const auto filter = make_document(kvp("starterMessageId", make_document(kvp("$in", starters.view()))));
        for (const auto& doc : db["threads"].find(filter.view()))
            if (docseal::verify("threads", doc)) out.push_back(threadFromDoc(doc));
    });
    return out;
}

namespace {
    /**
     * @return A condition that keeps a thread that is not private, or one @p viewers are let into. Not for a read
     *         without viewers: that leaves nothing out, and says so with an always true condition.
     */
    bsoncxx::document::value audienceCondition(const MessageDatabase::ThreadViewers& viewers) {
        if (viewers.users.empty()) return make_document(kvp("_id", make_document(kvp("$exists", true))));

        bsoncxx::builder::basic::array users, roles, managed;
        for (uint64_t user : viewers.users) users.append(asB64(user));
        for (uint64_t role : viewers.roles) roles.append(asB64(role));
        for (uint64_t channel : viewers.managedIn) managed.append(asB64(channel));

        bsoncxx::builder::basic::array either;
        either.append(make_document(kvp("private", make_document(kvp("$ne", true)))));
        either.append(make_document(kvp("createdBy", make_document(kvp("$in", users)))));
        either.append(make_document(kvp("members", make_document(kvp("$in", users)))));
        either.append(make_document(kvp("roles", make_document(kvp("$in", roles)))));
        either.append(make_document(kvp("channelId", make_document(kvp("$in", managed)))));
        return make_document(kvp("$or", either));
    }
}

int64_t MessageDatabase::activePrivateThreadsOf(uint64_t channelId, uint64_t userId) {
    return withDb(*pool_, dbName(), [&](auto db) -> int64_t {
        return db["threads"].count_documents(make_document(kvp("channelId", asB64(channelId)), kvp("createdBy", asB64(userId)),
                                                           kvp("private", true), kvp("archived", make_document(kvp("$exists", false)))).view());
    });
}

std::vector<synapsys::model::Thread> MessageDatabase::threadsOf(uint64_t channelId, int offset, int limit, bool* more,
                                                                const ThreadViewers& viewers) {
    limit = std::clamp(limit, 1, model::kThreadPageSize);

    return withDb(*pool_, dbName(), [&](auto db) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("lastActivity", -1), kvp("_id", -1)));
        opts.skip(static_cast<int64_t>(std::max(0, offset)));
        opts.limit(static_cast<int64_t>(limit + 1));
SYNAPSYS_MONGO_OPTIONS_END

        // Private ones they are not let into are left out here, so a page is a page of what they see.
        std::vector<model::Thread> out;
        const auto filter = make_document(kvp("channelId", asB64(channelId)), kvp("$and", [&](bsoncxx::builder::basic::sub_array a) {
            a.append(audienceCondition(viewers));
        }));
        // One that fails its seal is left out, and still holds its place, so the offsets of the pages stay put.
        int read = 0;
        for (const auto& doc : db["threads"].find(filter.view(), opts)) {
            if (++read > limit) break;
            if (docseal::verify("threads", doc)) out.push_back(threadFromDoc(doc));
        }

        if (more) *more = read > limit;
        return out;
    });
}

std::vector<synapsys::model::Thread> MessageDatabase::threadsByIds(uint64_t channelId, const std::vector<uint64_t>& ids) {
    if (ids.empty()) return {};

    return withDb(*pool_, dbName(), [&](auto db) {
        bsoncxx::builder::basic::array in;
        const size_t n = std::min(ids.size(), static_cast<size_t>(model::kThreadPageSize));
        for (size_t i = 0; i < n; ++i) in.append(asB64(ids[i]));

        std::vector<model::Thread> out;
        // Of this channel only: an id from elsewhere is not one the asker was cleared to see.
        const auto filter = make_document(kvp("channelId", asB64(channelId)), kvp("_id", make_document(kvp("$in", in))));
        for (const auto& doc : db["threads"].find(filter.view())) {
            if (docseal::verify("threads", doc)) out.push_back(threadFromDoc(doc));
        }
        return out;
    });
}

std::vector<synapsys::model::Thread> MessageDatabase::threadsShownTo(uint64_t userId, const std::vector<uint64_t>& apartFrom,
                                                                     const std::vector<uint64_t>& onlyIn, const ThreadViewers& viewers) {
    if (onlyIn.empty()) return {};

    return withDb(*pool_, dbName(), [&](auto db) {
        const QDateTime since = QDateTime::currentDateTimeUtc().addSecs(-model::kThreadActiveSeconds);
        bsoncxx::builder::basic::array either;
        either.append(make_document(kvp("lastActivity", make_document(kvp("$gte", dateOf(since))))));
        either.append(make_document(kvp("followers", asB64(userId))));

        bsoncxx::builder::basic::array apart;
        for (uint64_t channel : apartFrom) apart.append(asB64(channel));

        // Sent with every tree, to everyone, each counted: bounded however many there are.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("lastActivity", -1), kvp("_id", -1)));
        opts.limit(static_cast<int64_t>(model::kMaxShownThreads));
SYNAPSYS_MONGO_OPTIONS_END

        // Only where they look: threads in channels hidden from them would
        // otherwise fill the cap and push their own out.
        bsoncxx::builder::basic::array within;
        for (uint64_t channel : onlyIn) within.append(asB64(channel));

        // Private ones they are not let into are left out here, before the cap counts: nobody's own threads
        // can fill another's list with what is hidden from them.
        std::vector<model::Thread> out;
        const auto filter = make_document(kvp("$or", either), kvp("channelId", make_document(kvp("$nin", apart), kvp("$in", within))),
                                          kvp("$and", [&](bsoncxx::builder::basic::sub_array a) { a.append(audienceCondition(viewers)); }));
        for (const auto& doc : db["threads"].find(filter.view(), opts)) {
            if (docseal::verify("threads", doc)) out.push_back(threadFromDoc(doc));
        }
        return out;
    });
}

std::vector<synapsys::model::Thread> MessageDatabase::threadsShownToAny(const std::vector<uint64_t>& userIds,
                                                                        const std::vector<uint64_t>& apartFrom,
                                                                        const std::vector<uint64_t>& onlyIn,
                                                                        const ThreadViewers& viewers) {
    if (onlyIn.empty()) return {};

    return withDb(*pool_, dbName(), [&](auto db) {
        const QDateTime since = QDateTime::currentDateTimeUtc().addSecs(-model::kThreadActiveSeconds);

        bsoncxx::builder::basic::array followers;
        for (uint64_t user : userIds) followers.append(asB64(user));

        bsoncxx::builder::basic::array either;
        either.append(make_document(kvp("lastActivity", make_document(kvp("$gte", dateOf(since))))));
        either.append(make_document(kvp("followers", make_document(kvp("$in", followers)))));

        bsoncxx::builder::basic::array apart;
        for (uint64_t channel : apartFrom) apart.append(asB64(channel));

        // In the order each account's own read would have them, so that taking
        // an account's first kMaxShownThreads gives it the same threads.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("lastActivity", -1), kvp("_id", -1)));
        opts.limit(static_cast<int64_t>(kMaxThreadsRead));
SYNAPSYS_MONGO_OPTIONS_END

        // Only where one of them looks, as threadsShownTo() reads for one.
        bsoncxx::builder::basic::array within;
        for (uint64_t channel : onlyIn) within.append(asB64(channel));

        std::vector<model::Thread> out;
        const auto filter = make_document(kvp("$or", either), kvp("channelId", make_document(kvp("$nin", apart), kvp("$in", within))),
                                          kvp("$and", [&](bsoncxx::builder::basic::sub_array a) { a.append(audienceCondition(viewers)); }));
        for (const auto& doc : db["threads"].find(filter.view(), opts))
            if (docseal::verify("threads", doc)) out.push_back(threadFromDoc(doc));

        if (out.size() >= static_cast<size_t>(kMaxThreadsRead))
            qWarning() << "The channel tree read" << kMaxThreadsRead << "threads; the oldest followed ones are left out of it";
        return out;
    });
}

bool MessageDatabase::renameThread(uint64_t id, const QString& name) {
    return withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        const auto outcome = docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(
            make_document(kvp("$set", make_document(kvp("name", sealed(bindId("threads", id), "name", name))))).view()));
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

namespace {
    /** @return An update that sets @p field to whose it is, or takes it away. */
    bsoncxx::document::value markUpdate(const char* field, bool on, bool byManager) {
        const std::string_view key(field);
        if (!on) return make_document(kvp("$unset", make_document(kvp(key, ""))));
        return make_document(kvp("$set", make_document(kvp(key, byManager ? "manager" : "starter"))));
    }

    /** @brief Whether a checked write found its thread, changed or not, as matched_count() > 0 said. */
    bool threadWriteMatched(docseal::Outcome outcome) {
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    }
}

bool MessageDatabase::setThreadLock(uint64_t id, bool on, bool byManager) {
    return withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        return threadWriteMatched(docseal::updateOne(coll, idFilter(id).view(),
                                                     docseal::applyUpdate(markUpdate("locked", on, byManager).view())));
    });
}

bool MessageDatabase::setThreadArchive(uint64_t id, bool on, bool byManager) {
    return withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        return threadWriteMatched(docseal::updateOne(coll, idFilter(id).view(),
                                                     docseal::applyUpdate(markUpdate("archived", on, byManager).view())));
    });
}

bool MessageDatabase::setThreadMoved(uint64_t id, uint64_t forumId, uint64_t postId) {
    return withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        const auto moved = make_document(kvp("channelId", asB64(forumId)), kvp("postId", asB64(postId)));
        const auto update = make_document(kvp("$set", make_document(kvp("locked", "manager"), kvp("movedTo", moved.view()))));
        return threadWriteMatched(docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(update.view())));
    });
}

std::optional<synapsys::model::Thread> MessageDatabase::deleteThread(uint64_t id) {
    return withDb(*pool_, dbName(), [&](auto db) -> std::optional<model::Thread> {
        // Deleted as it was checked, and what it was read from that.
        auto threads = db["threads"];
        docseal::Doc gone;
        if (docseal::deleteOne(threads, idFilter(id).view(), {}, &gone) != docseal::Outcome::Done) return std::nullopt;
        const model::Thread t = threadFromDoc(gone.toBson().view());
        forgetChannelKeys({ id });

        // Its first message stays in the channel, starting nothing now.
        if (t.starterMessageId != 0) {
            auto messages = db[collName()];
            docseal::updateOne(messages, make_document(kvp("_id", asB64(t.starterMessageId)), kvp("threadId", asB64(id))).view(),
                               docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("threadId", "")))).view()));
        }
        return t;
    });
}

std::optional<synapsys::model::Thread> MessageDatabase::setThreadAudience(uint64_t id, const QVector<quint64>& roles,
                                                                         const QVector<quint64>& members,
                                                                         const QVector<quint64>& unfollow) {
    const bool found = withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        bsoncxx::builder::basic::array inRoles, inMembers, gone;
        for (quint64 role : roles) inRoles.append(asB64(role));
        for (quint64 member : members) inMembers.append(asB64(member));
        for (quint64 user : unfollow) gone.append(asB64(user));

        // Only a private one: a thread anyone there sees never gets a list of who.
        // The audience is sealed and the followers loose: both in one checked write.
        const auto filter = make_document(kvp("_id", asB64(id)), kvp("private", true));
        return threadWriteMatched(docseal::updateOne(coll, filter.view(), docseal::applyUpdate(make_document(
            kvp("$set", make_document(kvp("roles", inRoles), kvp("members", inMembers))),
            kvp("$pull", make_document(kvp("followers", make_document(kvp("$in", gone)))))).view())));
    });
    if (!found) return std::nullopt;
    return thread(id);
}

std::optional<synapsys::model::Thread> MessageDatabase::setFollowing(uint64_t id, uint64_t userId, bool on) {
    withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        auto change = on ? make_document(kvp("$addToSet", make_document(kvp("followers", asB64(userId)))))
                         : make_document(kvp("$pull", make_document(kvp("followers", asB64(userId)))));
        coll.update_one(idFilter(id).view(), change.view());
    });
    return thread(id);
}

std::optional<synapsys::model::Thread> MessageDatabase::noteThreadMessage(uint64_t id, uint64_t authorId) {
    withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        // Whoever writes in it follows it from then on.
        coll.update_one(idFilter(id).view(), make_document(
            kvp("$set", make_document(kvp("lastActivity", now()))),
            kvp("$addToSet", make_document(kvp("followers", asB64(authorId))))).view());
    });
    return thread(id);
}

int MessageDatabase::pinnedCount(const QString& channelIdStr) {
    if (channelIdStr.isEmpty()) return 0;

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        auto filter = make_document(kvp("channelId", channelIdStr.toStdString()),
                                    kvp("pinnedAt", make_document(kvp("$exists", true))),
                                    kvp("deleted", make_document(kvp("$ne", true))));
        return static_cast<int>(coll.count_documents(filter.view()));
    });
}

// --- Cards: polls and forms ---

namespace {
    /**
     * @brief Says so when a card's counts could not follow an answer.
     *
     * The answer is kept either way; a count that kept losing to other votes
     * on the same card, or a card whose seal fails, is left as it was.
     */
    void noteCardCount(docseal::Outcome outcome, uint64_t card) {
        if (outcome == docseal::Outcome::Failed || outcome == docseal::Outcome::Broken)
            qWarning() << "The counts of card" << card << "were not changed with its answers";
    }
}

namespace {
    /** @brief An id as a sealed document holds it: the stored, signed int64. */
    docseal::Value featId(uint64_t id) {
        return docseal::Value(static_cast<int64_t>(id));
    }

    /** @brief Sets an int32, as these collections keep their positions, votes and versions (their readers take no other). */
    void featSetInt32(docseal::Doc& d, std::string_view path, int32_t v) {
        d.set(path, docseal::Value(bsoncxx::types::bson_value::view{ bsoncxx::types::b_int32{ v } }));
    }

    /** @brief $inc on an int32 that stays one: Doc::inc writes an int64. */
    void featIncInt32(docseal::Doc& d, std::string_view path, int32_t delta) {
        const docseal::Value* at = d.get(path);
        featSetInt32(d, path, static_cast<int32_t>((at ? at->toInt(0) : 0) + delta));
    }

    /** @brief replace_one's meaning: every field but `_id` and the seal's own comes from @p with. */
    docseal::Mutator featReplaceAll(bsoncxx::document::view with) {
        auto owned = std::make_shared<bsoncxx::document::value>(with);
        return [owned](docseal::Doc& d) {
            docseal::Doc next = docseal::Doc::from(owned->view());
            for (const char* kept : { "_id", docseal::kVersion, docseal::kHashes, docseal::kSeal })
                if (const docseal::Value* v = d.root().field(kept)) next.root().setField(kept, *v);
            d = std::move(next);
            return true;
        };
    }

    /** @brief The ids @p filter matches, as stored, to be written or deleted one by one; nothing in them is trusted. */
    std::vector<bsoncxx::types::bson_value::value> featIdsOf(mongocxx::collection& coll, bsoncxx::document::view filter) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        std::vector<bsoncxx::types::bson_value::value> ids;
        for (const auto& doc : coll.find(filter, opts))
            if (const auto e = doc["_id"]) ids.emplace_back(e.get_value());
        return ids;
    }

    /** @brief The document was there and checked, changed or not: what matched_count() > 0 said before. */
    bool featMatched(docseal::Outcome o) {
        return o == docseal::Outcome::Done || o == docseal::Outcome::Unchanged;
    }
}

void MessageDatabase::createCard(const Message& message, uint64_t id, const QJsonObject& spec, const QDateTime& closesAt) {
    withCollection(*pool_, dbName(), "cards", [&](auto coll) {
        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", asB64(id)));
        doc.append(kvp("kind", message.kind().toStdString()));
        doc.append(kvp("channelId", asB64(message.channelId().toULongLong())));
        // Kept as the text it was checked as: read back exactly, numbers and all.
        doc.append(kvp("spec", sealed(bindId("cards", id), "spec", QJsonDocument(spec).toJson(QJsonDocument::Compact))));
        if (closesAt.isValid()) doc.append(kvp("closesAt", dateOf(closesAt)));
        if (message.kind() == model::cards::kPoll) {
            bsoncxx::builder::basic::array counts;
            const int options = spec["options"].toInt();
            for (int i = 0; i < options; ++i) counts.append(0);
            doc.append(kvp("counts", counts));
            doc.append(kvp("voters", 0));
        } else {
            doc.append(kvp("responses", 0));
        }
        doc.append(kvp("created", now()));
        docseal::insertOne(coll, doc.view());
    });

    // The card first: a message is never seen without the card it shows.
    try {
        insertMessageWithId(message, id);
    } catch (...) {
        withCollection(*pool_, dbName(), "cards", [&](auto coll) { docseal::deleteMany(coll, idFilter(id).view()); });
        throw;
    }
}

namespace {
    MessageDatabase::CardRecord cardFromDoc(const bsoncxx::document::view& doc) {
        MessageDatabase::CardRecord c;
        c.id = getU64(doc, "_id");
        c.kind = getStr(doc, "kind");
        c.channelId = getU64(doc, "channelId");
        c.spec = getSealedJsonObject("cards", doc, "spec");
        c.closesAt = getDate(doc, "closesAt");
        c.closedAt = getDate(doc, "closedAt");
        c.counts = getIntArray(doc, "counts");
        c.voters = std::max(0, getInt(doc, "voters"));
        c.responses = std::max(0, getInt(doc, "responses"));
        return c;
    }
}

std::optional<MessageDatabase::CardRecord> MessageDatabase::card(uint64_t id) {
    return withCollection(*pool_, dbName(), "cards", [&](auto coll) -> std::optional<CardRecord> {
        auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify("cards", doc->view())) return std::nullopt;
        return cardFromDoc(doc->view());
    });
}

QHash<uint64_t, QJsonObject> MessageDatabase::cardStates(const std::vector<uint64_t>& ids, uint64_t viewer) {
    QHash<uint64_t, QJsonObject> out;
    if (ids.empty()) return out;

    withDb(*pool_, dbName(), [&](auto db) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : ids) in.append(asB64(id));

        const QDateTime at = QDateTime::currentDateTimeUtc();
        QHash<uint64_t, CardRecord> cards;
        for (const auto& doc : db["cards"].find(make_document(kvp("_id", make_document(kvp("$in", in.view())))).view())) {
            if (!docseal::verify("cards", doc)) continue;
            const CardRecord c = cardFromDoc(doc);
            cards.insert(c.id, c);
        }
        if (cards.isEmpty()) return;

        // The viewer's own, on every card at once.
        QHash<uint64_t, bsoncxx::document::value> mine;
        if (viewer != 0) {
            bsoncxx::builder::basic::array found;
            for (uint64_t id : cards.keys()) found.append(asB64(id));
            const auto own = make_document(kvp("card", make_document(kvp("$in", found.view()))), kvp("user", asB64(viewer)));
            for (const auto& doc : db["card_answers"].find(own.view()))
                if (docseal::verify("card_answers", doc)) mine.insert(getU64(doc, "card"), bsoncxx::document::value(doc));
        }

        for (const CardRecord& c : std::as_const(cards)) {
            QJsonObject state;
            if (c.closesAt.isValid()) state["closesAt"] = c.closesAt.toUTC().toString(Qt::ISODateWithMs);
            state["closed"] = c.closed(at);

            if (c.kind == model::cards::kPoll) {
                const int options = std::clamp(c.spec["options"].toInt(), 0, model::cards::kMaxPollOptions);
                state["options"] = options;
                state["multiple"] = c.spec["multiple"].toBool();
                state["showVoters"] = c.spec["showVoters"].toBool();

                QJsonArray counts;
                for (int i = 0; i < options; ++i) counts.append(i < c.counts.size() ? std::max(0, c.counts[i]) : 0);
                state["counts"] = counts;
                state["voters"] = c.voters;

                if (c.spec["showVoters"].toBool()) {
                    // Who chose each, as many as a card names, the latest first.
                    QVector<QJsonArray> picks(options);
                    mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
                    opts.sort(make_document(kvp("at", -1)));
                    opts.limit(static_cast<int64_t>(model::cards::kMaxVotersShown) * options);
SYNAPSYS_MONGO_OPTIONS_END

                    for (const auto& doc : db["card_answers"].find(make_document(kvp("card", asB64(c.id))).view(), opts)) {
                        if (!docseal::verify("card_answers", doc)) continue;
                        for (int i : getIntArray(doc, "picks"))
                            if (i >= 0 && i < options && picks[i].size() < model::cards::kMaxVotersShown)
                                picks[i].append(QString::number(getU64(doc, "user")));
                    }

                    QJsonArray all;
                    for (const QJsonArray& p : picks) all.append(p);
                    state["picks"] = all;
                }

                if (viewer != 0) {
                    QJsonArray own;
                    if (const auto it = mine.constFind(c.id); it != mine.constEnd())
                        for (int i : getIntArray(it->view(), "picks")) own.append(i);
                    state["mine"] = own;
                }
            } else {
                state["questions"] = c.spec["questions"].toArray();
                state["responses"] = c.responses;
                if (viewer != 0) state["answered"] = mine.contains(c.id);
            }
            out.insert(c.id, state);
        }
    });
    return out;
}

MessageDatabase::CardAnswer MessageDatabase::vote(uint64_t id, uint64_t userId, const QVector<int>& picks) {
    const auto c = card(id);
    if (!c || c->kind != model::cards::kPoll) return CardAnswer::NotFound;
    if (c->closed(QDateTime::currentDateTimeUtc())) return CardAnswer::Closed;

    return withDb(*pool_, dbName(), [&](auto db) {
        auto answers = db["card_answers"];
        const auto who = make_document(kvp("card", asB64(id)), kvp("user", asB64(userId)));
        // What it was before, in the same step as what it is now: the counts move by the difference.
        std::optional<bsoncxx::document::value> before;
        if (picks.isEmpty()) {
            // A vote that does not carry its seal is not there: nothing to take back.
            docseal::Doc gone;
            if (docseal::deleteOne(answers, who.view(), {}, &gone) == docseal::Outcome::Done) before = gone.toBson();
        } else {
            bsoncxx::builder::basic::array chosen;
            for (int i : picks) chosen.append(i);
            docseal::Doc found;
            docseal::WriteOptions opts;
            opts.upsert = true;
            opts.onInsert = docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("first", now())))).view());
            opts.before = &found;
            const docseal::Outcome written = docseal::updateOne(answers, who.view(), docseal::applyUpdate(make_document(
                kvp("$set", make_document(kvp("picks", chosen.view()), kvp("at", now())))).view()), opts);
            // Nothing written, nothing counted: one that is broken stays as it is.
            if (!featMatched(written)) return CardAnswer::NotFound;
            if (!found.root().fields().empty()) before = found.toBson();
        }

        const QVector<int> was = before ? getIntArray(before->view(), "picks") : QVector<int>{};
        const int options = c->counts.size();
        QHash<int, int> delta;
        for (int i : was) if (i >= 0 && i < options) delta[i] -= 1;
        for (int i : picks) if (i >= 0 && i < options) delta[i] += 1;
        const int voters = (picks.isEmpty() ? 0 : 1) - (was.isEmpty() ? 0 : 1);

        bsoncxx::builder::basic::document inc;
        bool any = false;
        for (auto it = delta.constBegin(); it != delta.constEnd(); ++it) {
            if (it.value() == 0) continue;
            inc.append(kvp("counts." + std::to_string(it.key()), it.value()));
            any = true;
        }

        if (voters != 0) { inc.append(kvp("voters", voters)); any = true; }
        auto cards = db["cards"];
        if (any) noteCardCount(docseal::updateOne(cards, idFilter(id).view(), docseal::applyUpdate(make_document(kvp("$inc", inc.view())).view())), id);
        return CardAnswer::Done;
    });
}

MessageDatabase::CardAnswer MessageDatabase::submit(uint64_t id, uint64_t userId, const QJsonArray& answers) {
    const auto c = card(id);
    if (!c || c->kind != model::cards::kForm) return CardAnswer::NotFound;
    if (c->closed(QDateTime::currentDateTimeUtc())) return CardAnswer::Closed;

    return withDb(*pool_, dbName(), [&](auto db) {
        docseal::Doc before;
        docseal::WriteOptions opts;
        opts.upsert = true;
        opts.onInsert = docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("first", now())))).view());
        opts.before = &before;

        auto responses = db["card_answers"];
        const docseal::Outcome written = docseal::updateOne(responses,
            make_document(kvp("card", asB64(id)), kvp("user", asB64(userId))).view(),
            docseal::applyUpdate(make_document(
                kvp("$set", make_document(kvp("answers", sealed(bindCardAnswers(id, userId), "answers", QJsonDocument(answers).toJson(QJsonDocument::Compact))),
                                          kvp("at", now())))).view()), opts);
        if (!featMatched(written)) return CardAnswer::NotFound;

        // A first response counts; a changed one was counted already.
        auto cards = db["cards"];
        if (before.root().fields().empty())
            noteCardCount(docseal::updateOne(cards, idFilter(id).view(), docseal::applyUpdate(make_document(kvp("$inc", make_document(kvp("responses", 1)))).view())), id);
        return CardAnswer::Done;
    });
}

bool MessageDatabase::closeCard(uint64_t id) {
    return withCollection(*pool_, dbName(), "cards", [&](auto coll) {
        return docseal::updateOne(coll, make_document(kvp("_id", asB64(id)), kvp("closedAt", make_document(kvp("$exists", false)))).view(),
                                  docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("closedAt", now())))).view()))
               == docseal::Outcome::Done;
    });
}

std::optional<QJsonArray> MessageDatabase::answersBy(uint64_t id, uint64_t userId) {
    return withCollection(*pool_, dbName(), "card_answers", [&](auto coll) -> std::optional<QJsonArray> {
        auto doc = coll.find_one(make_document(kvp("card", asB64(id)), kvp("user", asB64(userId))).view());
        if (!doc || !docseal::verify("card_answers", doc->view())) return std::nullopt;
        return getSealedJsonArray("card_answers", doc->view(), "answers");
    });
}

QJsonArray MessageDatabase::responsesTo(uint64_t id, int offset, int limit, bool* more) {
    limit = std::clamp(limit, 1, 200);

    return withCollection(*pool_, dbName(), "card_answers", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("first", 1), kvp("_id", 1)));
        opts.skip(static_cast<int64_t>(std::max(0, offset)));
        opts.limit(static_cast<int64_t>(limit + 1));
SYNAPSYS_MONGO_OPTIONS_END

        QJsonArray out;
        for (const auto& doc : coll.find(make_document(kvp("card", asB64(id))).view(), opts)) {
            if (out.size() == limit) { if (more) *more = true; return out; }
            if (!docseal::verify("card_answers", doc)) continue;
            out.append(QJsonObject{
                {"userId", QString::number(getU64(doc, "user"))},
                {"at", getDate(doc, "at").toUTC().toString(Qt::ISODateWithMs)},
                {"answers", getSealedJsonArray("card_answers", doc, "answers")},
            });
        }
        if (more) *more = false;
        return out;
    });
}

void MessageDatabase::removeCards(const std::vector<uint64_t>& messageIds) {
    if (messageIds.empty()) return;

    withDb(*pool_, dbName(), [&](auto db) {
        // In batches: a channel that goes takes every card in it at once.
        constexpr size_t kBatch = 1000;
        for (size_t start = 0; start < messageIds.size(); start += kBatch) {
            bsoncxx::builder::basic::array ids;
            for (size_t i = start; i < std::min(messageIds.size(), start + kBatch); ++i) ids.append(asB64(messageIds[i]));
            auto cards = db["cards"];
            auto answers = db["card_answers"];
            docseal::deleteMany(cards, make_document(kvp("_id", make_document(kvp("$in", ids.view())))).view());
            docseal::deleteMany(answers, make_document(kvp("card", make_document(kvp("$in", ids.view())))).view());

        }
    });
}

void MessageDatabase::removeCardAnswersBy(uint64_t userId) {
    withDb(*pool_, dbName(), [&](auto db) {
        auto answers = db["card_answers"];
        auto cards = db["cards"];

        // Each taken off its card's counts as it goes. One that does not carry its seal is left where it is,
        // counted nowhere: what it says is not taken off anything.
        for (const auto& answerId : featIdsOf(answers, make_document(kvp("user", asB64(userId))).view())) {
            docseal::Doc gone;
            if (docseal::deleteOne(answers, make_document(kvp("_id", answerId.view()), kvp("user", asB64(userId))).view(), {}, &gone)
                != docseal::Outcome::Done)
                continue;

            const auto doc = gone.toBson();
            const uint64_t id = getU64(doc.view(), "card");
            const QVector<int> picks = getIntArray(doc.view(), "picks");
            bsoncxx::builder::basic::document inc;
            if (!picks.isEmpty()) {
                for (int i : picks) if (i >= 0 && i < model::cards::kMaxPollOptions) inc.append(kvp("counts." + std::to_string(i), -1));
                inc.append(kvp("voters", -1));
            } else {
                inc.append(kvp("responses", -1));
            }

            noteCardCount(docseal::updateOne(cards, idFilter(id).view(), docseal::applyUpdate(make_document(kvp("$inc", inc.view())).view())), id);
        }
    });
}

// --- Rules ---

std::optional<MessageDatabase::RulesRecord> MessageDatabase::rules() {
    return withCollection(*pool_, dbName(), "rules", [&](auto coll) -> std::optional<RulesRecord> {
        auto doc = coll.find_one(make_document(kvp("_id", std::string("rules"))).view());
        if (!doc || !docseal::verify("rules", doc->view())) return std::nullopt;
        const auto v = doc->view();
        RulesRecord r;
        r.channelId = getU64(v, "channelId");
        r.version = std::max(0, getInt(v, "version"));
        r.requiredVersion = std::clamp(getInt(v, "requiredVersion"), 0, r.version);
        r.content = getSealed("rules", v, "content");
        r.updatedBy = getU64(v, "updatedBy");
        r.updatedAt = getDate(v, "updatedAt");
        r.history = getSealedJsonArray("rules", v, "history");
        return r;
    });
}

MessageDatabase::RulesRecord MessageDatabase::saveRules(uint64_t channelId, const QString& content, uint64_t by, bool reagree) {
    // One writer at a time is the handler's to see to; the version follows from the one before.
    RulesRecord r = rules().value_or(RulesRecord{});
    if (r.channelId != channelId) r = RulesRecord{};   // a rules channel made anew starts over
    r.channelId = channelId;
    r.version += 1;
    if (reagree) r.requiredVersion = r.version;
    r.content = content;
    r.updatedBy = by;
    r.updatedAt = QDateTime::currentDateTimeUtc();
    r.history.append(QJsonObject{ {"version", r.version}, {"by", QString::number(by)},
                                  {"at", r.updatedAt.toString(Qt::ISODateWithMs)}, {"reagree", reagree} });
    while (r.history.size() > model::rules::kMaxHistory) r.history.removeFirst();

    withCollection(*pool_, dbName(), "rules", [&](auto coll) {
        docseal::WriteOptions opts;
        opts.upsert = true;
        // Rules that do not carry their seal are not written over: the operator sees them in the log.
        const docseal::Outcome written = docseal::updateOne(coll, make_document(kvp("_id", std::string("rules"))).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(
                kvp("channelId", asB64(r.channelId)), kvp("version", r.version), kvp("requiredVersion", r.requiredVersion),
                kvp("content", sealed(bindStringId("rules", "rules"), "content", r.content)), kvp("updatedBy", asB64(by)), kvp("updatedAt", dateOf(r.updatedAt)),
                kvp("history", sealed(bindStringId("rules", "rules"), "history", QJsonDocument(r.history).toJson(QJsonDocument::Compact)))))).view()),
            opts);
        if (!featMatched(written)) qWarning() << "rules: not saved; the stored rules do not carry their seal, or the database failed";
    });
    return r;
}

void MessageDatabase::removeRules() {
    withDb(*pool_, dbName(), [&](auto db) {
        auto rules = db["rules"];
        auto agreements = db["rule_agreements"];
        docseal::deleteMany(rules, make_document().view());
        docseal::deleteMany(agreements, make_document().view());
    });
}

void MessageDatabase::agreeToRules(uint64_t userId, int version) {
    withCollection(*pool_, dbName(), "rule_agreements", [&](auto coll) {
        docseal::WriteOptions opts;
        opts.upsert = true;
        docseal::updateOne(coll, idFilter(userId).view(),
                           docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("version", version), kvp("at", now())))).view()), opts);
    });
}

QHash<uint64_t, int> MessageDatabase::ruleAgreements() {
    return withCollection(*pool_, dbName(), "rule_agreements", [&](auto coll) {
        QHash<uint64_t, int> out;
        for (const auto& doc : coll.find({}))
            if (docseal::verify("rule_agreements", doc)) out.insert(getU64(doc, "_id"), getInt(doc, "version"));
        return out;
    });
}

void MessageDatabase::removeRuleAgreement(uint64_t userId) {
    withCollection(*pool_, dbName(), "rule_agreements", [&](auto coll) { docseal::deleteMany(coll, idFilter(userId).view()); });

}

uint64_t MessageDatabase::rulesChannel() {
    return withCollection(*pool_, dbName(), "channels", [&](auto coll) -> uint64_t {
        // The first that carries its seal: one made a rules channel behind the server's back is not it.
        for (const auto& doc : coll.find(make_document(kvp("type", model::channelTypeKey(model::ChannelType::Rules).toStdString())).view()))
            if (docseal::verify("channels", doc)) return getU64(doc, "_id");
        return uint64_t{ 0 };
    });
}

// --- Announcements ---

QJsonArray MessageDatabase::postArchive(uint64_t channelId) {
    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // Counted where the posts are kept, per month in UTC: nothing but the months comes back, however many
        // posts the channel holds. The partial index of posts (see ensureIndexes) finds them without the rest.
        const auto filter = make_document(kvp("channelId", QString::number(channelId).toStdString()),
                                          kvp("kind", model::posts::kPost.toStdString()),
                                          kvp("deleted", make_document(kvp("$ne", true))),
                                          kvp("timestamp", make_document(kvp("$type", "date"))));
        mongocxx::pipeline pipeline;
        pipeline.match(filter.view());
        pipeline.group(make_document(
            kvp("_id", make_document(kvp("$dateToString", make_document(kvp("format", "%Y-%m"), kvp("date", "$timestamp"), kvp("timezone", "UTC"))))),
            kvp("n", make_document(kvp("$sum", 1))), kvp("first", make_document(kvp("$min", "$_id")))));
        pipeline.sort(make_document(kvp("_id", -1)));
        pipeline.limit(1200);   // a hundred years of months

        QJsonArray out;
        for (const auto& doc : coll.aggregate(pipeline))
            out.append(QJsonObject{ {"month", getStr(doc, "_id")}, {"count", getInt(doc, "n")},
                                    {"firstId", QString::number(getU64(doc, "first"))} });
        return out;
    });
}

// --- Media ---

std::vector<Message> MessageDatabase::mediaItems(uint64_t channelId, const QString& kind, uint64_t before, int limit, bool& more) {
    more = false;
    limit = std::clamp(limit, 1, 100);

    return withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        bsoncxx::builder::basic::document filter{};
        filter.append(kvp("channelId", QString::number(channelId).toStdString()));
        filter.append(kvp("kind", model::media::kMedia.toStdString()));
        if (!kind.isEmpty()) filter.append(kvp("target", kind.toStdString()));
        filter.append(kvp("deleted", make_document(kvp("$ne", true))));
        if (before != 0) filter.append(kvp("_id", make_document(kvp("$lt", asB64(before)))));

        // One more than a page, to know whether there is another.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", -1)));
        opts.limit(static_cast<int64_t>(limit) + 1);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<Message> items;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (static_cast<int>(items.size()) == limit) {
                more = true;
                break;
            }
            if (!docseal::verify(collName(), doc)) continue;
            items.push_back(messageFromDoc(doc));
        }
        return items;
    });
}

// --- Forums ---

namespace {
    synapsys::services::MessageDatabase::ForumPostRecord forumPostFromDoc(const bsoncxx::document::view& doc) {
        synapsys::services::MessageDatabase::ForumPostRecord r;
        r.id = getU64(doc, "_id");
        r.channelId = getU64(doc, "channelId");
        r.authorId = getU64(doc, "authorId");
        r.state.threadId = getU64(doc, "threadId");
        r.state.solutionId = getU64(doc, "solutionId");
        r.state.solvedBy = r.state.solutionId != 0 ? getU64(doc, "solvedBy") : 0;
        if (auto e = doc["replies"]; e && e.type() == bsoncxx::type::k_int32) r.state.replies = std::max(0, e.get_int32().value);
        r.state.lastActivityMs = getDate(doc, "lastActivity").toMSecsSinceEpoch();
        r.state.pinned = getBool(doc, "pinned");
        r.state.locked = getBool(doc, "locked");
        r.state.duplicateOf = getU64(doc, "duplicateOf");
        if (auto e = doc["tags"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value)
                if (v.type() == bsoncxx::type::k_string && r.state.tags.size() < synapsys::model::forum::kMaxTagsPerPost)
                    r.state.tags << QString::fromStdString(std::string(v.get_string().value));
        return r;
    }

    bsoncxx::builder::basic::array stringArray(const QStringList& list) {
        bsoncxx::builder::basic::array a;
        for (const QString& s : list) a.append(s.toStdString());
        return a;
    }
}

void MessageDatabase::createForumPost(uint64_t id, uint64_t channelId, uint64_t threadId, uint64_t authorId, const QStringList& tags) {
    withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        docseal::insertOne(coll, make_document(
            kvp("_id", asB64(id)), kvp("channelId", asB64(channelId)), kvp("threadId", asB64(threadId)),
            kvp("authorId", asB64(authorId)), kvp("tags", stringArray(tags)),
            kvp("replies", bsoncxx::types::b_int32{0}), kvp("pinned", false),
            kvp("createdAt", now()), kvp("lastActivity", now())).view());
    });
}

std::optional<MessageDatabase::ForumPostRecord> MessageDatabase::forumPost(uint64_t id) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) -> std::optional<ForumPostRecord> {
        const auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify("forum_posts", doc->view())) return std::nullopt;
        return forumPostFromDoc(doc->view());
    });
}

std::optional<MessageDatabase::ForumPostRecord> MessageDatabase::forumPostByThread(uint64_t threadId) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) -> std::optional<ForumPostRecord> {
        const auto doc = coll.find_one(make_document(kvp("threadId", asB64(threadId))).view());
        if (!doc || !docseal::verify("forum_posts", doc->view())) return std::nullopt;
        return forumPostFromDoc(doc->view());
    });
}

QHash<uint64_t, QJsonObject> MessageDatabase::forumStates(const std::vector<uint64_t>& ids) {
    QHash<uint64_t, QJsonObject> out;
    if (ids.empty()) return out;

    withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : ids) in.append(asB64(id));
        for (const auto& doc : coll.find(make_document(kvp("_id", make_document(kvp("$in", in)))).view())) {
            if (!docseal::verify("forum_posts", doc)) continue;
            const ForumPostRecord r = forumPostFromDoc(doc);
            out.insert(r.id, r.state.toJson());
        }
    });
    return out;
}

std::vector<uint64_t> MessageDatabase::forumList(uint64_t channelId, model::forum::Sort sort, const QString& tag,
                                                 const std::optional<std::vector<uint64_t>>& among, int offset, int limit,
                                                 bool* more) {
    using model::forum::Sort;
    limit = std::clamp(limit, 1, model::forum::kPageSize);

    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("channelId", asB64(channelId)));
        if (!tag.isEmpty()) filter.append(kvp("tags", tag.toStdString()));
        if (sort == Sort::Unanswered) filter.append(kvp("replies", bsoncxx::types::b_int32{0}));
        if (among) {
            bsoncxx::builder::basic::array in;
            for (uint64_t id : *among) in.append(asB64(id));
            filter.append(kvp("_id", make_document(kvp("$in", in))));
        }

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        // Pinned first; then the most recently active, or the newest. Ids break ties: they grow with time.
        if (sort == Sort::Activity) opts.sort(make_document(kvp("pinned", -1), kvp("lastActivity", -1), kvp("_id", -1)));
        else                        opts.sort(make_document(kvp("pinned", -1), kvp("_id", -1)));
        opts.skip(static_cast<int64_t>(std::max(0, offset)));
        opts.limit(static_cast<int64_t>(limit + 1));
        // The rest is small: all of it but the words, so each can be checked.
        opts.projection(make_document(kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<uint64_t> ids;
        for (const auto& doc : coll.find(filter.view(), opts))
            if (docseal::verify("forum_posts", doc, { "content" })) ids.push_back(getU64(doc, "_id"));
        if (more) *more = static_cast<int>(ids.size()) > limit;
        if (static_cast<int>(ids.size()) > limit) ids.pop_back();
        return ids;
    });
}

std::pair<int64_t, int64_t> MessageDatabase::forumCounts(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        const int64_t posts = coll.count_documents(make_document(kvp("channelId", asB64(channelId))).view());
        const int64_t solved = coll.count_documents(make_document(kvp("channelId", asB64(channelId)),
                                                                  kvp("solutionId", make_document(kvp("$exists", true)))).view());
        return std::make_pair(posts, solved);
    });
}

bool MessageDatabase::setForumSolution(uint64_t postId, uint64_t solutionId, uint64_t solvedBy) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        const auto change = solutionId != 0
            ? make_document(kvp("$set", make_document(kvp("solutionId", asB64(solutionId)), kvp("solvedBy", asB64(solvedBy)))))
            : make_document(kvp("$unset", make_document(kvp("solutionId", ""), kvp("solvedBy", ""))));
        return featMatched(docseal::updateOne(coll, idFilter(postId).view(), docseal::applyUpdate(change.view())));
    });
}

bool MessageDatabase::setForumTags(uint64_t postId, const QStringList& tags) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        return featMatched(docseal::updateOne(coll, idFilter(postId).view(),
                                              docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("tags", stringArray(tags))))).view())));
    });
}

void MessageDatabase::setForumPinned(uint64_t postId, bool pinned) {
    withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        docseal::updateOne(coll, idFilter(postId).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("pinned", pinned)))).view()));
    });
}

bool MessageDatabase::setForumLock(uint64_t postId, bool locked, std::optional<uint64_t> duplicateOf) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) {
        // A post locked by hand, then closed as a duplicate, is locked again when reopened: what was set before
        // is kept with it. Closing again, as a duplicate of another post, keeps what was kept the first time.
        // Read and written in one checked step.
        const docseal::Mutator change = [&](docseal::Doc& d) {
            const auto flag = [&d](std::string_view field) {
                const docseal::Value* v = d.get(field);
                return v && v->toBool();
            };

            bool lockedNow = locked;
            std::optional<bool> keepBefore;
            if (duplicateOf) {
                const bool wasDuplicate = d.has("duplicateOf");
                if (*duplicateOf != 0 && !wasDuplicate) keepBefore = flag("locked");
                if (*duplicateOf == 0) lockedNow = wasDuplicate && flag("lockedBefore");
            }

            d.set("locked", lockedNow);
            if (duplicateOf && *duplicateOf != 0) d.set("duplicateOf", featId(*duplicateOf));
            if (keepBefore) d.set("lockedBefore", *keepBefore);
            if (duplicateOf && *duplicateOf == 0) {
                d.unset("duplicateOf");
                d.unset("lockedBefore");
            }
            return true;
        };
        return featMatched(docseal::updateOne(coll, idFilter(postId).view(), change));
    });
}

std::optional<int> MessageDatabase::setForumVote(uint64_t replyId, uint64_t postId, uint64_t forumId, uint64_t voter, bool on) {
    return withCollection(*pool_, dbName(), "forum_answers", [&](auto coll) -> std::optional<int> {
        // Its record made by the first vote it gets.
        docseal::Doc after;
        docseal::WriteOptions opts;
        opts.upsert = on;
        opts.after = &after;
        opts.onInsert = [&](docseal::Doc& d) {
            d.set("postId", featId(postId));
            d.set("forumId", featId(forumId));
            featSetInt32(d, "votes", 0);
            d.set("voters", docseal::Value::array());
            return true;
        };

        // Counted only when it changes anything, as a list item's are.
        const docseal::Value who = featId(voter);
        const docseal::Outcome written = docseal::updateOne(coll, idFilter(replyId).view(), [&](docseal::Doc& d) {
            if (on ? !d.addToSet("voters", who) : d.pullEqual("voters", who) == 0) return false;
            featIncInt32(d, "votes", on ? 1 : -1);
            return true;
        }, opts);

        if (!featMatched(written)) return on ? std::nullopt : std::optional<int>(0);
        const docseal::Value* votes = after.get("votes");
        return std::max(0, static_cast<int>(votes ? votes->toInt(0) : 0));
    });
}

QHash<uint64_t, MessageDatabase::AnswerVotes> MessageDatabase::forumVotes(const std::vector<uint64_t>& replyIds, uint64_t viewer) {
    QHash<uint64_t, AnswerVotes> out;
    if (replyIds.empty()) return out;

    withCollection(*pool_, dbName(), "forum_answers", [&](auto coll) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : replyIds) in.append(asB64(id));

        // Whether the viewer is among the voters, without reading them all.
        mongocxx::pipeline p;
        p.match(make_document(kvp("_id", make_document(kvp("$in", in)))));
        p.project(make_document(kvp("votes", 1),
                                kvp("mine", make_document(kvp("$in", bsoncxx::builder::basic::make_array(asB64(viewer), "$voters"))))));
        for (const auto& doc : coll.aggregate(p)) {
            AnswerVotes v;
            v.votes = std::max(0, getInt(doc, "votes"));
            v.mine = getBool(doc, "mine");
            if (v.votes > 0) out.insert(getU64(doc, "_id"), v);
        }
    });
    return out;
}

void MessageDatabase::removeForumVotes(const std::vector<uint64_t>& replyIds) {
    if (replyIds.empty()) return;

    withCollection(*pool_, dbName(), "forum_answers", [&](auto coll) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : replyIds) in.append(asB64(id));
        docseal::deleteMany(coll, make_document(kvp("_id", make_document(kvp("$in", in)))).view());
    });
}

void MessageDatabase::moveForumVotes(uint64_t fromPost, uint64_t toPost) {
    withCollection(*pool_, dbName(), "forum_answers", [&](auto coll) {
        docseal::updateMany(coll, make_document(kvp("postId", asB64(fromPost))).view(),
                            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("postId", asB64(toPost))))).view()));
    });
}

void MessageDatabase::addThreadFollowers(uint64_t threadId, const QVector<quint64>& followers) {
    if (followers.isEmpty()) return;

    withCollection(*pool_, dbName(), "threads", [&](auto coll) {
        bsoncxx::builder::basic::array each;
        for (quint64 f : followers) each.append(asB64(f));
        // Followers are loose, outside the seal: a plain write.
        coll.update_one(idFilter(threadId).view(),
                        make_document(kvp("$addToSet", make_document(kvp("followers", make_document(kvp("$each", each)))))).view());
    });
}

std::optional<MessageDatabase::ForumPostRecord> MessageDatabase::noteForumReplies(uint64_t threadId, int replies, bool replied,
                                                                                  uint64_t gone) {
    return withCollection(*pool_, dbName(), "forum_posts", [&](auto coll) -> std::optional<ForumPostRecord> {
        const auto byThread = make_document(kvp("threadId", asB64(threadId)));
        bsoncxx::builder::basic::document set;
        set.append(kvp("replies", bsoncxx::types::b_int32{ std::max(0, replies) }));
        if (replied) set.append(kvp("lastActivity", now()));
        // Loose fields only, outside the seal: a plain write on this hot path.
        coll.update_one(byThread.view(), make_document(kvp("$set", set.extract())).view());

        // The reply that solved it, deleted: it is open again.
        if (gone != 0)
            docseal::updateOne(coll, make_document(kvp("threadId", asB64(threadId)), kvp("solutionId", asB64(gone))).view(),
                               docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("solutionId", ""), kvp("solvedBy", "")))).view()));

        const auto doc = coll.find_one(byThread.view());
        if (!doc || !docseal::verify("forum_posts", doc->view())) return std::nullopt;
        return forumPostFromDoc(doc->view());
    });
}

void MessageDatabase::removeForumPosts(const std::vector<uint64_t>& ids) {
    if (ids.empty()) return;

    withDb(*pool_, dbName(), [&](auto db) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : ids) in.append(asB64(id));
        const bsoncxx::array::value list = in.extract();
        auto posts = db["forum_posts"];
        auto answers = db["forum_answers"];
        docseal::deleteMany(posts, make_document(kvp("_id", make_document(kvp("$in", list.view())))).view());
        docseal::deleteMany(answers, make_document(kvp("postId", make_document(kvp("$in", list.view())))).view());

        // Duplicates of a post that went stay closed; what they pointed at is no more.

        docseal::updateMany(posts, make_document(kvp("duplicateOf", make_document(kvp("$in", list.view())))).view(),
                            docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("duplicateOf", "")))).view()));
    });
}

void MessageDatabase::removeForums(const std::vector<uint64_t>& channelIds) {
    if (channelIds.empty()) return;

    withDb(*pool_, dbName(), [&](auto db) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : channelIds) in.append(asB64(id));
        auto posts = db["forum_posts"];
        auto answers = db["forum_answers"];
        auto settings = db["forum_settings"];
        docseal::deleteMany(posts, make_document(kvp("channelId", make_document(kvp("$in", in.view())))).view());
        docseal::deleteMany(answers, make_document(kvp("forumId", make_document(kvp("$in", in.view())))).view());
        docseal::deleteMany(settings, make_document(kvp("_id", make_document(kvp("$in", in.view())))).view());
    });
}

std::optional<MessageDatabase::ForumSettingsRecord> MessageDatabase::forumSettings(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "forum_settings", [&](auto coll) -> std::optional<ForumSettingsRecord> {
        const auto doc = coll.find_one(idFilter(channelId).view());
        if (!doc || !docseal::verify("forum_settings", doc->view())) return std::nullopt;
        ForumSettingsRecord r;
        r.content = getSealed("forum_settings", doc->view(), "content");
        if (auto e = doc->view()["tagIds"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value)
                if (v.type() == bsoncxx::type::k_string) r.tagIds << QString::fromStdString(std::string(v.get_string().value));
        r.qa = getBool(doc->view(), "qa");
        return r;
    });
}

void MessageDatabase::saveForumSettings(uint64_t channelId, const QString& content, const QStringList& tagIds, bool qa, uint64_t by) {
    withDb(*pool_, dbName(), [&](auto db) {
        docseal::WriteOptions upsert;
        upsert.upsert = true;
        auto settings = db["forum_settings"];
        docseal::updateOne(settings, idFilter(channelId).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("content", sealed(bindId("forum_settings", channelId), "content", content)), kvp("tagIds", stringArray(tagIds)),
                                                                         kvp("qa", qa), kvp("updatedBy", asB64(by)), kvp("updatedAt", now())))).view()),
            upsert);

        // A tag the forum no longer has comes off every post that had it ($pull of {$nin}, spelled out).
        auto posts = db["forum_posts"];
        docseal::updateMany(posts, make_document(kvp("channelId", asB64(channelId))).view(), [&tagIds](docseal::Doc& d) {
            return d.pull("tags", [&tagIds](const docseal::Value& tag) {
                return tag.scalar().type() != bsoncxx::type::k_string || !tagIds.contains(QString::fromStdString(tag.toString()));
            }) > 0;
        });
    });
}

std::vector<uint64_t> MessageDatabase::forumParticipants(uint64_t threadId, uint64_t authorId, int max) {
    std::vector<uint64_t> out;
    if (authorId != 0) out.push_back(authorId);
    if (max <= 1) return out;

    withCollection(*pool_, dbName(), collName(), [&](auto coll) {
        // In the order they first replied: grouped by author, the earliest of each, a few.
        mongocxx::pipeline pipeline;
        pipeline.match(make_document(kvp("channelId", std::to_string(threadId)), kvp("deleted", make_document(kvp("$ne", true))),
                                     kvp("kind", notANotice())));
        pipeline.group(make_document(kvp("_id", "$user_id"), kvp("first", make_document(kvp("$min", "$_id")))));
        pipeline.sort(make_document(kvp("first", 1)));
        pipeline.limit(max + 1);

        for (const auto& doc : coll.aggregate(pipeline)) {
            const uint64_t user = getU64(doc, "_id");
            if (user == 0 || std::find(out.begin(), out.end(), user) != out.end()) continue;
            if (static_cast<int>(out.size()) >= max) break;
            out.push_back(user);
        }
    });
    return out;
}

// --- Docs ---

namespace {
    int getInt32(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]; e && e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
        return 0;
    }

    /** @param withTitle False when the title was left out of the read: the tree work that needs none skips unsealing it. */
    synapsys::model::docs::PageInfo docPageFromDoc(const bsoncxx::document::view& doc, bool withTitle = true) {
        synapsys::model::docs::PageInfo p;
        p.id = getU64(doc, "_id");
        p.parentId = getU64(doc, "parentId");
        p.position = std::max(0, getInt32(doc, "position"));
        if (withTitle) p.title = getSealed("doc_pages", doc, "title");
        p.version = std::max(0, getInt32(doc, "version"));
        p.createdBy = getU64(doc, "createdBy");
        p.editedBy = getU64(doc, "editedBy");
        p.editedAtMs = getDate(doc, "editedAt").toMSecsSinceEpoch();
        p.links = getU64Array(doc, "links");

        // Its own rows: a role, and what it may do, each Inherit, Yes or No.
        if (auto e = doc["access"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value) {
                if (v.type() != bsoncxx::type::k_document || p.access.size() >= synapsys::model::docs::kMaxAccessRows) continue;
                const auto row = v.get_document().value;
                synapsys::model::docs::AccessRow r;
                r.roleId = getU64(row, "role");
                r.read = synapsys::model::docs::grantFrom(QJsonValue(getInt32(row, "read")));
                r.edit = synapsys::model::docs::grantFrom(QJsonValue(getInt32(row, "edit")));
                if (r.roleId != 0) p.access.append(r);
            }
        return p;
    }

    synapsys::model::docs::VersionInfo docVersionFromDoc(const bsoncxx::document::view& doc) {
        synapsys::model::docs::VersionInfo v;
        v.version = std::max(0, getInt32(doc, "version"));
        v.editedBy = getU64(doc, "editedBy");
        v.editedAtMs = getDate(doc, "editedAt").toMSecsSinceEpoch();
        v.restoredFrom = std::max(0, getInt32(doc, "restoredFrom"));
        return v;
    }

    bsoncxx::builder::basic::array pageIdArray(const std::vector<uint64_t>& ids) {
        bsoncxx::builder::basic::array a;
        for (uint64_t id : ids) a.append(asB64(id));
        return a;
    }
}

std::vector<synapsys::model::docs::PageInfo> MessageDatabase::docPages(uint64_t channelId, bool withTitles) {
    return withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        // Rights and tree work need no titles: left out, there is nothing to open for each page.
        opts.projection(withTitles ? make_document(kvp("content", 0)) : make_document(kvp("content", 0), kvp("title", 0)));
        opts.limit(static_cast<int64_t>(model::docs::kMaxPages) * 2);
SYNAPSYS_MONGO_OPTIONS_END

        const std::set<std::string> leftOut = withTitles ? std::set<std::string>{ "content" } : std::set<std::string>{ "content", "title" };
        std::vector<model::docs::PageInfo> pages;
        for (const auto& doc : coll.find(make_document(kvp("channelId", asB64(channelId))).view(), opts))
            if (docseal::verify("doc_pages", doc, leftOut)) pages.push_back(docPageFromDoc(doc, withTitles));
        return pages;
    });
}

std::optional<MessageDatabase::DocPageRecord> MessageDatabase::docPage(uint64_t id, bool withContent) {
    return withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) -> std::optional<DocPageRecord> {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        if (!withContent) opts.projection(make_document(kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        const auto doc = coll.find_one(idFilter(id).view(), opts);
        if (!doc || !docseal::verify("doc_pages", doc->view(), withContent ? std::set<std::string>{} : std::set<std::string>{ "content" }))
            return std::nullopt;

        DocPageRecord r;
        r.info = docPageFromDoc(doc->view());
        r.channelId = getU64(doc->view(), "channelId");
        if (withContent) r.content = getSealed("doc_pages", doc->view(), "content");
        return r;
    });
}

std::vector<std::pair<uint64_t, uint64_t>> MessageDatabase::docPagesWithChannels() {
    std::vector<std::pair<uint64_t, uint64_t>> out;
    withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) {
        // Ids and channels only: the words stay where they are.
        mongocxx::options::find opts;
        opts.projection(make_document(kvp("title", 0), kvp("content", 0)));
        for (const auto& doc : coll.find({}, opts))
            if (docseal::verify("doc_pages", doc, { "title", "content" })) out.emplace_back(getU64(doc, "_id"), getU64(doc, "channelId"));
    });
    return out;
}

uint64_t MessageDatabase::docPageChannel(uint64_t id) {
    return withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) -> uint64_t {
        // All but the words, so it can be checked: the channel decides who may open the page.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        const auto doc = coll.find_one(idFilter(id).view(), opts);
        return doc && docseal::verify("doc_pages", doc->view(), { "title", "content" }) ? getU64(doc->view(), "channelId") : 0;
    });
}

void MessageDatabase::setDocPageAccess(uint64_t id, const QVector<synapsys::model::docs::AccessRow>& rows) {
    withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) {
        bsoncxx::builder::basic::array kept;
        for (const synapsys::model::docs::AccessRow& r : rows)
            kept.append(make_document(kvp("role", asB64(r.roleId)), kvp("read", bsoncxx::types::b_int32{ static_cast<int>(r.read) }),
                                      kvp("edit", bsoncxx::types::b_int32{ static_cast<int>(r.edit) })));
        docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("access", kept)))).view()));
    });
}

void MessageDatabase::setDocPageLinks(uint64_t id, const QVector<quint64>& links) {
    withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) {
        bsoncxx::builder::basic::array kept;
        for (quint64 link : links) kept.append(asB64(link));
        docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("links", kept)))).view()));
    });
}

std::vector<synapsys::model::docs::Template> MessageDatabase::docTemplates(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "doc_templates", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.limit(static_cast<int64_t>(model::docs::kMaxTemplates) * 2);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<synapsys::model::docs::Template> out;
        for (const auto& doc : coll.find(make_document(kvp("channelId", asB64(channelId))).view(), opts)) {
            if (!docseal::verify("doc_templates", doc)) continue;
            synapsys::model::docs::Template t;
            t.id = getU64(doc, "_id");
            t.title = getSealed("doc_templates", doc, "title");
            t.content = getSealed("doc_templates", doc, "content");
            t.createdBy = getU64(doc, "createdBy");
            out.push_back(t);
        }
        return out;
    });
}

uint64_t MessageDatabase::docTemplateChannel(uint64_t id) {
    return withCollection(*pool_, dbName(), "doc_templates", [&](auto coll) -> uint64_t {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        const auto doc = coll.find_one(idFilter(id).view(), opts);
        return doc && docseal::verify("doc_templates", doc->view(), { "title", "content" }) ? getU64(doc->view(), "channelId") : 0;
    });
}

bool MessageDatabase::addDocTemplate(uint64_t id, uint64_t channelId, const QString& title, const QString& content, uint64_t by) {
    return withCollection(*pool_, dbName(), "doc_templates", [&](auto coll) -> bool {
        if (coll.count_documents(make_document(kvp("channelId", asB64(channelId))).view()) >= model::docs::kMaxTemplates) return false;
        return docseal::insertOne(coll, make_document(
            kvp("_id", asB64(id)), kvp("channelId", asB64(channelId)), kvp("title", sealed(bindId("doc_templates", id), "title", title)),
            kvp("content", sealed(bindId("doc_templates", id), "content", content)), kvp("createdBy", asB64(by)), kvp("createdAt", now())).view());
    });
}

bool MessageDatabase::removeDocTemplate(uint64_t id) {
    return withCollection(*pool_, dbName(), "doc_templates", [&](auto coll) -> bool {
        const auto removed = docseal::deleteMany(coll, idFilter(id).view());
        return removed.ok && removed.changed > 0;
    });

}

namespace {
    synapsys::model::docs::Comment docCommentFrom(const bsoncxx::document::view& doc, bool withContent) {
        synapsys::model::docs::Comment c;
        c.id = getU64(doc, "_id");
        c.pageId = getU64(doc, "pageId");
        c.threadId = getU64(doc, "threadId");
        c.authorId = getU64(doc, "authorId");
        c.kind = getInt32(doc, "kind") == synapsys::model::docs::Comment::Suggestion
                   ? synapsys::model::docs::Comment::Suggestion : synapsys::model::docs::Comment::Note;
        c.state = std::clamp(getInt32(doc, "state"), 0, 2);
        if (withContent) c.content = getSealed("doc_comments", doc, "content");
        c.createdAtMs = getDate(doc, "createdAt").toMSecsSinceEpoch();
        c.resolved = getBool(doc, "resolved");
        c.resolvedBy = getU64(doc, "resolvedBy");
        return c;
    }
}

std::vector<synapsys::model::docs::Comment> MessageDatabase::docComments(uint64_t pageId, uint64_t afterThread, qsizetype maxBytes,
                                                                          bool* more, uint64_t* last) {
    if (more) *more = false;
    if (last) *last = afterThread;

    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
        // First the order alone, without any words: threads by when they were started, each followed by its replies.
        // No more than a page keeps: every thread open and resolved, each full.
        mongocxx::options::find idOpts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        idOpts.projection(make_document(kvp("content", 0)));
        idOpts.sort(make_document(kvp("threadId", 1), kvp("_id", 1)));
        idOpts.limit(static_cast<int64_t>(model::docs::kMaxOpenThreads + model::docs::kMaxResolvedThreads + 1)
                     * (model::docs::kMaxReplies + 1));
SYNAPSYS_MONGO_OPTIONS_END

        // The ids of every thread after the cursor, whole, in order. A thread's id is its first comment's.
        std::vector<std::pair<uint64_t, std::vector<uint64_t>>> threads;
        for (const auto& doc : coll.find(make_document(kvp("pageId", asB64(pageId)),
                                                       kvp("threadId", make_document(kvp("$gt", asB64(afterThread))))).view(), idOpts)) {
            if (!docseal::verify("doc_comments", doc, { "content" })) continue;
            const uint64_t thread = getU64(doc, "threadId");
            if (threads.empty() || threads.back().first != thread) threads.emplace_back(thread, std::vector<uint64_t>());
            threads.back().second.push_back(getU64(doc, "_id"));
        }

        // Then the words, a few threads at a time, until the answer is as big as one may be; at least one thread goes.
        constexpr size_t kBatch = 20;
        std::vector<synapsys::model::docs::Comment> out;
        qsizetype bytes = 0;
        for (size_t from = 0; from < threads.size(); from += kBatch) {
            const size_t to = std::min(threads.size(), from + kBatch);

            bsoncxx::builder::basic::array ids;
            for (size_t i = from; i < to; ++i)
                for (uint64_t id : threads[i].second) ids.append(asB64(id));

            std::map<uint64_t, std::vector<synapsys::model::docs::Comment>> byThread;
            for (const auto& doc : coll.find(make_document(kvp("_id", make_document(kvp("$in", ids)))).view(), mongocxx::options::find{})) {
                if (!docseal::verify("doc_comments", doc)) continue;
                synapsys::model::docs::Comment c = docCommentFrom(doc, true);
                byThread[c.threadId].push_back(std::move(c));
            }

            for (size_t i = from; i < to; ++i) {
                std::vector<synapsys::model::docs::Comment>& thread = byThread[threads[i].first];
                std::sort(thread.begin(), thread.end(), [](const auto& a, const auto& b) { return a.id < b.id; });

                qsizetype size = 0;
                for (const synapsys::model::docs::Comment& c : thread) size += c.content.size() + 256;
                if (!out.empty() && bytes + size > maxBytes) {
                    if (more) *more = true;
                    return out;
                }

                bytes += size;
                if (last) *last = threads[i].first;
                out.insert(out.end(), std::make_move_iterator(thread.begin()), std::make_move_iterator(thread.end()));
            }
        }
        return out;
    });
}

int64_t MessageDatabase::docCommentBytes(uint64_t pageId) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) -> int64_t {
        mongocxx::pipeline pipeline;
        pipeline.match(make_document(kvp("pageId", asB64(pageId))).view());
        pipeline.group(make_document(kvp("_id", bsoncxx::types::b_null{}), kvp("bytes", make_document(kvp("$sum", "$size")))).view());

        for (const auto& doc : coll.aggregate(pipeline)) {
            const auto e = doc["bytes"];
            if (e && e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
            if (e && e.type() == bsoncxx::type::k_int64) return e.get_int64().value;
        }
        return 0;
    });
}

std::vector<uint64_t> MessageDatabase::docReplyAuthors(uint64_t threadId) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("content", 0)));
        opts.limit(static_cast<int64_t>(model::docs::kMaxReplies) * 2);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<uint64_t> authors;
        for (const auto& doc : coll.find(make_document(kvp("threadId", asB64(threadId)), kvp("thread", false)).view(), opts)) {
            if (!docseal::verify("doc_comments", doc, { "content" })) continue;
            const uint64_t by = getU64(doc, "authorId");
            if (std::find(authors.begin(), authors.end(), by) == authors.end()) authors.push_back(by);
        }
        return authors;
    });
}

std::optional<synapsys::model::docs::Comment> MessageDatabase::docComment(uint64_t id) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) -> std::optional<synapsys::model::docs::Comment> {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        const auto doc = coll.find_one(idFilter(id).view(), opts);
        if (!doc || !docseal::verify("doc_comments", doc->view(), { "content" })) return std::nullopt;
        return docCommentFrom(doc->view(), false);
    });
}

int64_t MessageDatabase::docOpenThreads(uint64_t pageId) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
        return coll.count_documents(make_document(kvp("pageId", asB64(pageId)), kvp("thread", true), kvp("resolved", false)).view());
    });
}

int64_t MessageDatabase::docReplies(uint64_t threadId) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
        return coll.count_documents(make_document(kvp("threadId", asB64(threadId)), kvp("thread", false)).view());
    });
}

void MessageDatabase::addDocComment(const synapsys::model::docs::Comment& c, uint64_t channelId) {
    withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
        docseal::insertOne(coll, make_document(
            kvp("_id", asB64(c.id)), kvp("channelId", asB64(channelId)), kvp("pageId", asB64(c.pageId)),
            kvp("threadId", asB64(c.threadId)), kvp("thread", c.isThread()), kvp("authorId", asB64(c.authorId)),
            kvp("kind", bsoncxx::types::b_int32{ c.kind }), kvp("state", bsoncxx::types::b_int32{ c.state }),
            kvp("content", sealed(bindId("doc_comments", c.id), "content", c.content)),
            kvp("size", bsoncxx::types::b_int32{ static_cast<int32_t>(c.content.size()) }), kvp("createdAt", now()),
            kvp("resolved", false)).view());
    });
}

bool MessageDatabase::setDocThreadResolved(uint64_t threadId, bool resolved, uint64_t by) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) -> bool {
        auto change = resolved
            ? make_document(kvp("$set", make_document(kvp("resolved", true), kvp("resolvedBy", asB64(by)), kvp("resolvedAt", now()))))
            : make_document(kvp("$set", make_document(kvp("resolved", false))), kvp("$unset", make_document(kvp("resolvedBy", ""), kvp("resolvedAt", ""))));
        return featMatched(docseal::updateOne(coll, make_document(kvp("_id", asB64(threadId)), kvp("thread", true)).view(),
                                              docseal::applyUpdate(change.view())));
    });
}

bool MessageDatabase::settleDocSuggestion(uint64_t id, int state, uint64_t by) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) -> bool {
        // Only one still open: two settling it at once, the second finds it settled.
        return docseal::updateOne(coll,
            make_document(kvp("_id", asB64(id)), kvp("thread", true), kvp("kind", bsoncxx::types::b_int32{ synapsys::model::docs::Comment::Suggestion }),
                          kvp("state", bsoncxx::types::b_int32{ synapsys::model::docs::Comment::Open })).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("state", bsoncxx::types::b_int32{ state }), kvp("resolved", true),
                                                                         kvp("resolvedBy", asB64(by)), kvp("resolvedAt", now())))).view()))
               == docseal::Outcome::Done;
    });
}

int64_t MessageDatabase::removeDocComment(uint64_t id, bool wholeThread) {
    return withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) -> int64_t {
        const auto r = wholeThread ? docseal::deleteMany(coll, make_document(kvp("threadId", asB64(id))).view())
                                   : docseal::deleteMany(coll, make_document(kvp("_id", asB64(id)), kvp("thread", false)).view());
        return r.ok ? r.changed : 0;
    });
}

void MessageDatabase::pruneResolvedDocThreads(uint64_t pageId, int keep, std::optional<uint64_t> onlyBy) {
    withCollection(*pool_, dbName(), "doc_comments", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", -1)));
        opts.skip(keep);
        opts.projection(make_document(kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        // Only threads that carry their seal: one marked resolved behind the server's back is not pruned.
        std::vector<uint64_t> old;
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("pageId", asB64(pageId)), kvp("thread", true), kvp("resolved", true));
        if (onlyBy) filter.append(kvp("authorId", asB64(*onlyBy)));
        for (const auto& doc : coll.find(filter.view(), opts))
            if (docseal::verify("doc_comments", doc, { "content" })) old.push_back(getU64(doc, "_id"));
        if (!old.empty()) docseal::deleteMany(coll, make_document(kvp("threadId", make_document(kvp("$in", pageIdArray(old))))).view());

    });
}

void MessageDatabase::createDocPage(uint64_t id, uint64_t channelId, const DocPlace& place, const QString& title,
                                    const QString& content, uint64_t by) {
    withDb(*pool_, dbName(), [&](auto db) {
        docseal::insertOne(db["doc_pages"], make_document(
            kvp("_id", asB64(id)), kvp("channelId", asB64(channelId)), kvp("parentId", asB64(place.parentId)),
            kvp("position", bsoncxx::types::b_int32{ place.position }), kvp("title", sealed(bindId("doc_pages", id), "title", title)),
            kvp("content", sealed(bindId("doc_pages", id), "content", content)), kvp("version", bsoncxx::types::b_int32{ 1 }),
            kvp("createdBy", asB64(by)), kvp("createdAt", now()), kvp("editedBy", asB64(by)), kvp("editedAt", now())).view());

        docseal::insertOne(db["doc_versions"], make_document(
            kvp("pageId", asB64(id)), kvp("channelId", asB64(channelId)), kvp("version", bsoncxx::types::b_int32{ 1 }),
            kvp("title", sealed(bindDocVersion(id, 1), "title", title)), kvp("content", sealed(bindDocVersion(id, 1), "content", content)),
            kvp("editedBy", asB64(by)), kvp("editedAt", now())).view());
    });
}

int MessageDatabase::saveDocPage(uint64_t id, int baseVersion, const QString& title, const QString& content, uint64_t by,
                                 int restoredFrom) {
    return withDb(*pool_, dbName(), [&](auto db) -> int {
        // Only over the version its writer started from: two saves from one base cannot both land. The
        // version is checked again on the page as read, and written only over that read.
        docseal::Doc after;
        docseal::WriteOptions opts;
        opts.after = &after;

        const docseal::Mutator setWords = docseal::applyUpdate(make_document(kvp("$set", make_document(
            kvp("title", sealed(bindId("doc_pages", id), "title", title)), kvp("content", sealed(bindId("doc_pages", id), "content", content)),
            kvp("editedBy", asB64(by)), kvp("editedAt", now())))).view());
        auto pages = db["doc_pages"];
        const docseal::Outcome written = docseal::updateOne(pages,
            make_document(kvp("_id", asB64(id)), kvp("version", bsoncxx::types::b_int32{ baseVersion })).view(),
            [&](docseal::Doc& d) {
                if (!setWords(d)) return false;
                featIncInt32(d, "version", 1);   // an int32, as it was made
                return true;
            }, opts);
        if (written != docseal::Outcome::Done) return 0;

        const auto stored = after.toBson();
        const int version = getInt32(stored.view(), "version");
        const uint64_t channelId = getU64(stored.view(), "channelId");

        bsoncxx::builder::basic::document kept;
        kept.append(kvp("pageId", asB64(id)), kvp("channelId", asB64(channelId)),
                    kvp("version", bsoncxx::types::b_int32{ version }), kvp("title", sealed(bindDocVersion(id, version), "title", title)),
                    kvp("content", sealed(bindDocVersion(id, version), "content", content)), kvp("editedBy", asB64(by)), kvp("editedAt", now()));
        if (restoredFrom > 0) kept.append(kvp("restoredFrom", bsoncxx::types::b_int32{ restoredFrom }));
        docseal::insertOne(db["doc_versions"], kept.view());

        // The oldest go once there are more than a page keeps.
        auto versions = db["doc_versions"];
        if (version > model::docs::kMaxVersions)
            docseal::deleteMany(versions, make_document(
                kvp("pageId", asB64(id)),
                kvp("version", make_document(kvp("$lte", bsoncxx::types::b_int32{ version - model::docs::kMaxVersions })))).view());

        return version;
    });
}

void MessageDatabase::setDocPlaces(const std::vector<DocPlace>& places) {
    if (places.empty()) return;

    withCollection(*pool_, dbName(), "doc_pages", [&](auto coll) {
        // One checked write per page: each is read, checked and sealed again on its own.
        for (const DocPlace& p : places)
            docseal::updateOne(coll, idFilter(p.id).view(), [&p](docseal::Doc& d) {
                d.set("parentId", featId(p.parentId));
                featSetInt32(d, "position", p.position);
                return true;
            });
    });
}

void MessageDatabase::removeDocPages(const std::vector<uint64_t>& ids) {
    if (ids.empty()) return;

    withDb(*pool_, dbName(), [&](auto db) {
        auto pages = db["doc_pages"];
        auto versions = db["doc_versions"];
        auto comments = db["doc_comments"];
        // Refused (a read-only channel), the pages stay, and so does what belongs to them.
        if (!docseal::deleteMany(pages, make_document(kvp("_id", make_document(kvp("$in", pageIdArray(ids))))).view()).ok) return;
        docseal::deleteMany(versions, make_document(kvp("pageId", make_document(kvp("$in", pageIdArray(ids))))).view());
        docseal::deleteMany(comments, make_document(kvp("pageId", make_document(kvp("$in", pageIdArray(ids))))).view());
    });
}

bool MessageDatabase::docsEditedByOthers(const std::vector<uint64_t>& ids, uint64_t by) {
    if (ids.empty()) return false;

    return withCollection(*pool_, dbName(), "doc_versions", [&](auto coll) {
        // Read and checked, not counted: the answer decides whether the pages may go.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(make_document(kvp("pageId", make_document(kvp("$in", pageIdArray(ids)))),
                                                       kvp("editedBy", make_document(kvp("$ne", asB64(by))))).view(), opts))
            if (docseal::verify("doc_versions", doc, { "title", "content" })) return true;
        return false;
    });
}

std::vector<uint64_t> MessageDatabase::removeDocs(const std::vector<uint64_t>& channelIds) {
    std::vector<uint64_t> pages;
    if (channelIds.empty()) return pages;

    withDb(*pool_, dbName(), [&](auto db) {
        const auto inChannels = make_document(kvp("channelId", make_document(kvp("$in", pageIdArray(channelIds)))));

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        auto pageDocs = db["doc_pages"];
        for (const auto& doc : pageDocs.find(inChannels.view(), opts))
            if (docseal::verify("doc_pages", doc, { "title", "content" })) pages.push_back(getU64(doc, "_id"));

        // Refused (a read-only channel), the pages stay, and so does what belongs to them.
        if (!docseal::deleteMany(pageDocs, inChannels.view()).ok) {
            pages.clear();
            return;
        }
        for (const char* name : { "doc_versions", "doc_templates", "doc_comments" }) {
            auto coll = db[name];
            docseal::deleteMany(coll, inChannels.view());
        }
    });

    return pages;
}

std::vector<synapsys::model::docs::VersionInfo> MessageDatabase::docVersions(uint64_t pageId, int offset, int limit,
                                                                           bool* more, int64_t* total) {
    limit = std::clamp(limit, 1, model::docs::kHistoryPageSize);

    return withCollection(*pool_, dbName(), "doc_versions", [&](auto coll) {
        const auto byPage = make_document(kvp("pageId", asB64(pageId)));

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("version", -1)));
        opts.skip(static_cast<int64_t>(std::max(0, offset)));
        opts.limit(static_cast<int64_t>(limit + 1));
        opts.projection(make_document(kvp("title", 0), kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<model::docs::VersionInfo> versions;
        for (const auto& doc : coll.find(byPage.view(), opts))
            if (docseal::verify("doc_versions", doc, { "title", "content" })) versions.push_back(docVersionFromDoc(doc));

        if (more) *more = static_cast<int>(versions.size()) > limit;
        if (static_cast<int>(versions.size()) > limit) versions.pop_back();
        if (total) *total = coll.count_documents(byPage.view());
        return versions;
    });
}

std::optional<MessageDatabase::DocVersionRecord> MessageDatabase::docVersion(uint64_t pageId, int version) {
    return withCollection(*pool_, dbName(), "doc_versions", [&](auto coll) -> std::optional<DocVersionRecord> {
        const auto doc = coll.find_one(make_document(kvp("pageId", asB64(pageId)),
                                                     kvp("version", bsoncxx::types::b_int32{ version })).view());
        if (!doc || !docseal::verify("doc_versions", doc->view())) return std::nullopt;

        DocVersionRecord r;
        r.info = docVersionFromDoc(doc->view());
        r.title = getSealed("doc_versions", doc->view(), "title");
        r.content = getSealed("doc_versions", doc->view(), "content");
        return r;
    });
}

void MessageDatabase::anonymizeDocs(uint64_t userId, uint64_t anonymousId) {
    if (userId == 0) return;

    withDb(*pool_, dbName(), [&](auto db) {
        // Each document read, checked and sealed again with the new name.
        const auto rename = [&](const char* collection, const std::string& field) {
            auto coll = db[collection];
            docseal::updateMany(coll, make_document(kvp(field, asB64(userId))).view(),
                                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp(field, asB64(anonymousId))))).view()));
        };

        for (const std::string field : { "createdBy", "editedBy" }) rename("doc_pages", field);
        rename("doc_versions", "editedBy");
        rename("doc_templates", "createdBy");
        for (const std::string field : { "authorId", "resolvedBy" }) rename("doc_comments", field);
    });
}

void MessageDatabase::anonymizeMetadata(uint64_t userId, uint64_t anonymousId) {
    if (userId == 0) return;

    const auto renamed = [&](const std::string& field) {
        return std::make_pair(make_document(kvp(field, asB64(userId))),
                              make_document(kvp("$set", make_document(kvp(field, asB64(anonymousId))))));
    };

    withDb(*pool_, dbName(), [&](auto db) {
        // Each document read, checked and sealed again with the new name.
        const auto sweep = [&](const std::string& collection, const std::pair<bsoncxx::document::value, bsoncxx::document::value>& change) {
            auto coll = db[collection];
            docseal::updateMany(coll, change.first.view(), docseal::applyUpdate(change.second.view()));
        };

        sweep(collName(), renamed("pinnedBy"));

        // Who used the command a reflex answered.
        // The words they typed into it go too: option values can name anyone.
        sweep(collName(), std::make_pair(make_document(kvp("invocation.user", asB64(userId))),
                                         make_document(kvp("$set", make_document(kvp("invocation.user", asB64(anonymousId)),
                                                                                 kvp("invocation.args", std::string()))))));

        sweep("threads", renamed("createdBy"));
        // Followers are loose, outside the seal: a plain write.
        db["threads"].update_many(make_document(kvp("followers", asB64(userId))).view(),
                                  make_document(kvp("$pull", make_document(kvp("followers", asB64(userId))))).view());

        sweep("forum_posts", renamed("solvedBy"));

        // Their votes on answers: taken back, as a list item's are.
        const docseal::Value voter = featId(userId);
        auto answers = db["forum_answers"];
        docseal::updateMany(answers, make_document(kvp("voters", asB64(userId))).view(), [&voter](docseal::Doc& d) {
            if (d.pullEqual("voters", voter) == 0) return false;
            featIncInt32(d, "votes", -1);
            return true;
        });

        sweep("rules", renamed("updatedBy"));
    });

    // The rules' history is kept as one piece of text: read, changed and put back.
    if (auto r = rules()) {
        bool changed = false;
        const QString who = QString::number(userId);
        for (qsizetype i = 0; i < r->history.size(); ++i) {
            QJsonObject entry = r->history.at(i).toObject();
            if (entry.value("by").toString() != who) continue;
            entry["by"] = QString::number(anonymousId);
            r->history[i] = entry;
            changed = true;
        }

        if (changed) {
            withCollection(*pool_, dbName(), "rules", [&](auto coll) {
                docseal::updateOne(coll, make_document(kvp("_id", std::string("rules"))).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(
                    kvp("history", sealed(bindStringId("rules", "rules"), "history", QJsonDocument(r->history).toJson(QJsonDocument::Compact)))))).view()));
            });
        }
    }
}

// --- Lists ---

namespace {
    namespace lists = synapsys::model::lists;

    bsoncxx::document::value activityDoc(const content::Binding& item, const lists::Activity& a) {
        bsoncxx::builder::basic::document d;
        d.append(kvp("at", bsoncxx::types::b_date{ std::chrono::milliseconds(a.atMs) }), kvp("by", asB64(a.by)),
                 kvp("kind", a.kind.toStdString()));
        if (!a.from.isEmpty()) d.append(kvp("from", sealed(item, "activity.from", a.from)));
        if (!a.to.isEmpty()) d.append(kvp("to", sealed(item, "activity.to", a.to)));
        return d.extract();
    }

    bsoncxx::builder::basic::array boolArray(const QVector<bool>& values) {
        bsoncxx::builder::basic::array a;
        for (bool v : values) a.append(v);
        return a;
    }

    /** @return @p activity as a push onto an item's, newest first, no more than it keeps. */
    bsoncxx::document::value pushActivity(const content::Binding& item, const QVector<lists::Activity>& activity) {
        bsoncxx::builder::basic::array each;
        for (int i = int(activity.size()) - 1; i >= 0; --i) each.append(activityDoc(item, activity[i]));
        return make_document(kvp("activity", make_document(kvp("$each", each), kvp("$position", 0),
                                                           kvp("$slice", lists::kMaxActivity))));
    }

    /** @param withTitle False when the title was left out of the read, as order work leaves it: nothing to open. */
    synapsys::services::MessageDatabase::ListItemRecord listItemFromDoc(const bsoncxx::document::view& doc, bool full,
                                                                        bool withTitle = true) {
        synapsys::services::MessageDatabase::ListItemRecord r;
        lists::ItemInfo& i = r.info;
        i.id = getU64(doc, "_id");
        r.channelId = getU64(doc, "channelId");
        i.column = getStr(doc, "column");
        i.position = std::max(0, getInt32(doc, "position"));
        if (withTitle) i.title = getSealed("list_items", doc, "title");
        i.label = getStr(doc, "label");
        i.assignee = getU64(doc, "assignee");
        i.due = getStr(doc, "due");
        i.repeat = std::clamp(getInt32(doc, "repeat"), int(lists::NoRepeat), lists::kRepeats - 1);
        i.votes = std::max(0, getInt32(doc, "votes"));
        i.threadId = getU64(doc, "threadId");
        i.createdBy = getU64(doc, "createdBy");
        i.createdAtMs = getDate(doc, "createdAt").toMSecsSinceEpoch();
        i.updatedAtMs = getDate(doc, "updatedAt").toMSecsSinceEpoch();
        if (auto e = doc["checks"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value)
                if (v.type() == bsoncxx::type::k_bool && i.checks.size() < lists::kMaxChecklist) i.checks.append(v.get_bool().value);
        r.voters = getU64Array(doc, "voters");

        if (!full) return r;
        r.content = getSealed("list_items", doc, "content");
        if (auto e = doc["activity"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value) {
                if (v.type() != bsoncxx::type::k_document) continue;
                const auto a = v.get_document().view();
                lists::Activity entry;
                entry.atMs = getDate(a, "at").toMSecsSinceEpoch();
                entry.by = getU64(a, "by");
                entry.kind = getStr(a, "kind");
                entry.from = getSealedIn("list_items", doc, a, "from", "activity.from");
                entry.to = getSealedIn("list_items", doc, a, "to", "activity.to");
                r.activity.append(entry);
            }
        return r;
    }
}

std::vector<MessageDatabase::ListItemRecord> MessageDatabase::listItems(uint64_t channelId, bool withTitles) {
    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(withTitles ? make_document(kvp("content", 0), kvp("activity", 0))
                                   : make_document(kvp("content", 0), kvp("activity", 0), kvp("title", 0)));
        opts.limit(static_cast<int64_t>(lists::kMaxItems) * 2);
SYNAPSYS_MONGO_OPTIONS_END

        const std::set<std::string> leftOut = withTitles ? std::set<std::string>{ "content", "activity" }
                                                         : std::set<std::string>{ "content", "activity", "title" };
        std::vector<ListItemRecord> items;
        for (const auto& doc : coll.find(make_document(kvp("channelId", asB64(channelId))).view(), opts))
            if (docseal::verify("list_items", doc, leftOut)) items.push_back(listItemFromDoc(doc, false, withTitles));
        return items;
    });
}

std::optional<MessageDatabase::ListItemRecord> MessageDatabase::listItem(uint64_t id, bool full) {
    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) -> std::optional<ListItemRecord> {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        if (!full) opts.projection(make_document(kvp("content", 0), kvp("activity", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        const auto doc = coll.find_one(idFilter(id).view(), opts);
        if (!doc || !docseal::verify("list_items", doc->view(), full ? std::set<std::string>{} : std::set<std::string>{ "content", "activity" }))
            return std::nullopt;
        return listItemFromDoc(doc->view(), full);
    });
}

std::optional<MessageDatabase::ListItemRecord> MessageDatabase::listItemByThread(uint64_t threadId) {
    if (threadId == 0) return std::nullopt;

    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) -> std::optional<ListItemRecord> {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("content", 0), kvp("activity", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        const auto doc = coll.find_one(make_document(kvp("threadId", asB64(threadId))).view(), opts);
        if (!doc || !docseal::verify("list_items", doc->view(), { "content", "activity" })) return std::nullopt;
        return listItemFromDoc(doc->view(), false);
    });
}

void MessageDatabase::createListItem(const ListItemRecord& item) {
    const lists::ItemInfo& i = item.info;

    bsoncxx::builder::basic::document d;
    d.append(kvp("_id", asB64(i.id)), kvp("channelId", asB64(item.channelId)), kvp("column", i.column.toStdString()),
             kvp("position", bsoncxx::types::b_int32{ i.position }), kvp("title", sealed(bindId("list_items", i.id), "title", i.title)),
             kvp("content", sealed(bindId("list_items", i.id), "content", item.content)), kvp("checks", boolArray(i.checks)),
             kvp("votes", bsoncxx::types::b_int32{ 0 }), kvp("voters", bsoncxx::builder::basic::array{}),
             kvp("createdBy", asB64(i.createdBy)), kvp("createdAt", now()), kvp("updatedAt", now()));
    if (!i.label.isEmpty()) d.append(kvp("label", i.label.toStdString()));
    if (i.assignee != 0) d.append(kvp("assignee", asB64(i.assignee)));
    if (!i.due.isEmpty()) d.append(kvp("due", i.due.toStdString()));
    if (i.repeat != lists::NoRepeat) d.append(kvp("repeat", bsoncxx::types::b_int32{ i.repeat }));

    bsoncxx::builder::basic::array activity;
    for (const lists::Activity& a : item.activity) activity.append(activityDoc(bindId("list_items", i.id), a));
    d.append(kvp("activity", activity));

    withCollection(*pool_, dbName(), "list_items", [&](auto coll) { docseal::insertOne(coll, d.view()); });
}

bool MessageDatabase::editListItem(uint64_t id, const ListEdit& edit, const QVector<lists::Activity>& activity) {
    bsoncxx::builder::basic::document set, unset;
    set.append(kvp("updatedAt", now()));
    bool anyUnset = false;

    if (edit.title) set.append(kvp("title", sealed(bindId("list_items", id), "title", edit.title->toStdString())));
    if (edit.content) set.append(kvp("content", sealed(bindId("list_items", id), "content", edit.content->toStdString())));
    if (edit.checks) set.append(kvp("checks", boolArray(*edit.checks)));
    if (edit.label) {
        if (edit.label->isEmpty()) { unset.append(kvp("label", "")); anyUnset = true; }
        else set.append(kvp("label", edit.label->toStdString()));
    }
    if (edit.assignee) {
        if (*edit.assignee == 0) { unset.append(kvp("assignee", "")); anyUnset = true; }
        else set.append(kvp("assignee", asB64(*edit.assignee)));
    }
    if (edit.due) {
        if (edit.due->isEmpty()) { unset.append(kvp("due", "")); anyUnset = true; }
        else set.append(kvp("due", edit.due->toStdString()));
    }
    if (edit.repeat) {
        if (*edit.repeat == lists::NoRepeat) { unset.append(kvp("repeat", "")); anyUnset = true; }
        else set.append(kvp("repeat", bsoncxx::types::b_int32{ *edit.repeat }));
    }

    bsoncxx::builder::basic::document change;
    change.append(kvp("$set", set.extract()));
    if (anyUnset) change.append(kvp("$unset", unset.extract()));
    if (!activity.isEmpty()) change.append(kvp("$push", pushActivity(bindId("list_items", id), activity)));

    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        return featMatched(docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(change.view())));
    });
}

void MessageDatabase::setListPlaces(const std::vector<ListPlace>& places, uint64_t logged, const QVector<lists::Activity>& activity) {
    if (places.empty() && activity.isEmpty()) return;

    withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        // One checked write per item: each is read, checked and sealed again on its own.
        for (const ListPlace& p : places)
            docseal::updateOne(coll, idFilter(p.id).view(), [&p](docseal::Doc& d) {
                d.set("column", p.column.toStdString());
                featSetInt32(d, "position", p.position);
                return true;
            });
        if (logged != 0 && !activity.isEmpty())
            docseal::updateOne(coll, idFilter(logged).view(),
                               docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("updatedAt", now()))),
                                                                  kvp("$push", pushActivity(bindId("list_items", logged), activity))).view()));
    });
}

bool MessageDatabase::setListCheck(uint64_t id, int index, bool done, const lists::Activity& activity) {
    if (index < 0 || index >= lists::kMaxChecklist) return false;
    const std::string field = "checks." + std::to_string(index);

    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        // Only an entry it has: setting one past its end would make one.
        return featMatched(docseal::updateOne(coll,
            make_document(kvp("_id", asB64(id)), kvp(field, make_document(kvp("$exists", true)))).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp(field, done), kvp("updatedAt", now()))),
                                               kvp("$push", pushActivity(bindId("list_items", id), { activity }))).view())));
    });
}

std::optional<int> MessageDatabase::setListVote(uint64_t id, uint64_t userId, bool on) {
    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) -> std::optional<int> {
        // Counted only when it changes anything: a vote given twice is one.
        docseal::Doc after;
        docseal::WriteOptions opts;
        opts.after = &after;
        const docseal::Value who = featId(userId);
        const docseal::Outcome written = docseal::updateOne(coll, idFilter(id).view(), [&](docseal::Doc& d) {
            if (on ? !d.addToSet("voters", who) : d.pullEqual("voters", who) == 0) return false;
            featIncInt32(d, "votes", on ? 1 : -1);   // an int32, as the item was made with
            return true;
        }, opts);

        if (!featMatched(written)) return std::nullopt;
        return std::max(0, getInt32(after.toBson().view(), "votes"));
    });
}

uint64_t MessageDatabase::setEventThread(uint64_t id, uint64_t threadId) {
    return withCollection(*pool_, dbName(), "events", [&](auto coll) -> uint64_t {
        docseal::updateOne(coll, make_document(kvp("_id", asB64(id)), kvp("threadId", make_document(kvp("$exists", false)))).view(),
                           docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("threadId", asB64(threadId))))).view()));

        // The one it has now, ours or one set first: all but the large fields, so it can be checked.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0), kvp("spec", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        const auto doc = coll.find_one(idFilter(id).view(), opts);
        return doc && docseal::verify("events", doc->view(), { "title", "content", "spec" }) ? getU64(doc->view(), "threadId") : 0;
    });
}

uint64_t MessageDatabase::clearEventThread(uint64_t threadId) {
    if (threadId == 0) return 0;

    return withCollection(*pool_, dbName(), "events", [&](auto coll) -> uint64_t {
        docseal::Doc before;
        docseal::WriteOptions opts;
        opts.before = &before;
        const docseal::Outcome written = docseal::updateOne(coll, make_document(kvp("threadId", asB64(threadId))).view(),
            docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("threadId", "")))).view()), opts);
        const docseal::Value* id = before.get("_id");
        return written == docseal::Outcome::Done && id ? static_cast<uint64_t>(id->toInt(0)) : 0;
    });
}

uint64_t MessageDatabase::setListThread(uint64_t id, uint64_t threadId) {
    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) -> uint64_t {
        docseal::updateOne(coll, make_document(kvp("_id", asB64(id)), kvp("threadId", make_document(kvp("$exists", false)))).view(),
                           docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("threadId", asB64(threadId))))).view()));

        // The one it has now, ours or one set first: all but the large fields, so it can be checked.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0), kvp("activity", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        const auto doc = coll.find_one(idFilter(id).view(), opts);
        return doc && docseal::verify("list_items", doc->view(), { "title", "content", "activity" }) ? getU64(doc->view(), "threadId") : 0;
    });
}

uint64_t MessageDatabase::clearListThread(uint64_t threadId) {
    if (threadId == 0) return 0;

    return withCollection(*pool_, dbName(), "list_items", [&](auto coll) -> uint64_t {
        docseal::Doc before;
        docseal::WriteOptions opts;
        opts.before = &before;
        const docseal::Outcome written = docseal::updateOne(coll, make_document(kvp("threadId", asB64(threadId))).view(),
            docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("threadId", "")))).view()), opts);
        const docseal::Value* id = before.get("_id");
        return written == docseal::Outcome::Done && id ? static_cast<uint64_t>(id->toInt(0)) : 0;
    });
}

void MessageDatabase::removeListItems(const std::vector<uint64_t>& ids) {
    if (ids.empty()) return;

    withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        docseal::deleteMany(coll, make_document(kvp("_id", make_document(kvp("$in", pageIdArray(ids))))).view());
    });
}

std::vector<uint64_t> MessageDatabase::removeLists(const std::vector<uint64_t>& channelIds) {
    std::vector<uint64_t> threads;
    if (channelIds.empty()) return threads;

    withDb(*pool_, dbName(), [&](auto db) {
        const auto inChannels = make_document(kvp("channelId", make_document(kvp("$in", pageIdArray(channelIds)))));

        // The threads to remove with them, from items that carry their seal only: a thread named behind the
        // server's back is not removed.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0), kvp("activity", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        auto items = db["list_items"];
        auto settings = db["list_settings"];
        for (const auto& doc : items.find(inChannels.view(), opts)) {
            if (!docseal::verify("list_items", doc, { "title", "content", "activity" })) continue;
            if (const uint64_t t = getU64(doc, "threadId"); t != 0) threads.push_back(t);
        }

        // Refused (a read-only channel), the items stay, and so do their threads.
        if (!docseal::deleteMany(items, inChannels.view()).ok) {
            threads.clear();
            return;
        }
        docseal::deleteMany(settings, make_document(kvp("_id", make_document(kvp("$in", pageIdArray(channelIds))))).view());
    });
    return threads;
}

std::optional<MessageDatabase::ListSettingsRecord> MessageDatabase::listSettings(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "list_settings", [&](auto coll) -> std::optional<ListSettingsRecord> {
        const auto doc = coll.find_one(idFilter(channelId).view());
        if (!doc || !docseal::verify("list_settings", doc->view())) return std::nullopt;

        auto strings = [&doc](const char* field) {
            QStringList out;
            if (auto e = doc->view()[field]; e && e.type() == bsoncxx::type::k_array)
                for (const auto& v : e.get_array().value)
                    if (v.type() == bsoncxx::type::k_string) out << QString::fromStdString(std::string(v.get_string().value));
            return out;
        };

        ListSettingsRecord r;
        r.content = getSealed("list_settings", doc->view(), "content");
        r.columnIds = strings("columnIds");
        r.labelIds = strings("labelIds");
        return r;
    });
}

void MessageDatabase::saveListSettings(uint64_t channelId, const ListSettingsRecord& settings, uint64_t by) {
    withDb(*pool_, dbName(), [&](auto db) {
        docseal::WriteOptions upsert;
        upsert.upsert = true;
        auto stored = db["list_settings"];
        docseal::updateOne(stored, idFilter(channelId).view(),
            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("content", sealed(bindId("list_settings", channelId), "content", settings.content)),
                                                                         kvp("columnIds", stringArray(settings.columnIds)),
                                                                         kvp("labelIds", stringArray(settings.labelIds)),
                                                                         kvp("updatedBy", asB64(by)), kvp("updatedAt", now())))).view()),
            upsert);

        // A label the list no longer has comes off every item that had it.
        auto items = db["list_items"];
        docseal::updateMany(items,
            make_document(kvp("channelId", asB64(channelId)),
                          kvp("label", make_document(kvp("$exists", true), kvp("$nin", stringArray(settings.labelIds))))).view(),
            docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("label", "")))).view()));
    });
}

namespace {
    synapsys::model::posts::ScheduledPost scheduledFrom(const bsoncxx::document::view& doc) {
        synapsys::model::posts::ScheduledPost p;
        p.id = getU64(doc, "_id");
        p.groupId = getU64(doc, "groupId");
        p.channelId = getU64(doc, "channelId");
        p.authorId = getU64(doc, "authorId");
        if (auto e = doc["publishAt"]; e && e.type() == bsoncxx::type::k_int64) p.publishAtMs = e.get_int64().value;
        p.content = getSealed("scheduled_posts", doc, "content");
        if (auto e = doc["attachments"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& v : e.get_array().value)
                if (v.type() == bsoncxx::type::k_string) p.attachments << QString::fromStdString(std::string(v.get_string().value));
        p.mentionRoles = getU64Array(doc, "mentionRoles");
        p.confirm = getBool(doc, "confirm");
        return p;
    }

    /**
     * @param byOwner The filter names whose they are (an author): only those that carry their seal go, each as it
     *                was checked. Otherwise it names what goes (a group, a channel), and all of it does.
     * @return The ids removed that carried their seal.
     */
    std::vector<uint64_t> removedScheduled(mongocxx::collection& coll, const bsoncxx::document::view& filter, bool byOwner = false) {
        std::vector<uint64_t> ids;
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("content", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& doc : coll.find(filter, opts))
            if (docseal::verify("scheduled_posts", doc, { "content" })) ids.push_back(getU64(doc, "_id"));

        if (!byOwner) {
            // Refused (a read-only channel), none went.
            if (!docseal::deleteMany(coll, filter).ok) ids.clear();
            return ids;
        }

        std::vector<uint64_t> removed;
        for (uint64_t id : ids) {
            bsoncxx::builder::basic::array both;
            both.append(idFilter(id), bsoncxx::types::b_document{ filter });
            if (docseal::deleteOne(coll, make_document(kvp("$and", both)).view()) == docseal::Outcome::Done) removed.push_back(id);
        }
        return removed;
    }
}

void MessageDatabase::createPostAck(uint64_t messageId, uint64_t channelId, uint64_t authorId) {
    withCollection(*pool_, dbName(), "post_acks", [&](auto coll) {
        docseal::insertOne(coll, make_document(
            kvp("_id", asB64(messageId)), kvp("channelId", asB64(channelId)), kvp("authorId", asB64(authorId)),
            kvp("ackers", bsoncxx::builder::basic::array{}), kvp("remindedAt", bsoncxx::types::b_int64{ 0 })).view());
    });
}

std::optional<MessageDatabase::PostAck> MessageDatabase::postAck(uint64_t messageId) {
    return withCollection(*pool_, dbName(), "post_acks", [&](auto coll) -> std::optional<PostAck> {
        const auto doc = coll.find_one(idFilter(messageId).view());
        if (!doc || !docseal::verify("post_acks", doc->view())) return std::nullopt;
        PostAck a;
        a.messageId = messageId;
        a.channelId = getU64(doc->view(), "channelId");
        a.authorId = getU64(doc->view(), "authorId");
        for (quint64 id : getU64Array(doc->view(), "ackers")) a.ackers.insert(id);
        if (auto e = doc->view()["remindedAt"]; e && e.type() == bsoncxx::type::k_int64) a.remindedAtMs = e.get_int64().value;
        return a;
    });
}

bool MessageDatabase::addPostAcker(uint64_t messageId, uint64_t userId) {
    const bool added = withCollection(*pool_, dbName(), "post_acks", [&](auto coll) {
        return docseal::updateOne(coll, make_document(kvp("_id", asB64(messageId)), kvp("ackers", make_document(kvp("$ne", asB64(userId))))).view(),
                                  docseal::applyUpdate(make_document(kvp("$addToSet", make_document(kvp("ackers", asB64(userId))))).view()))
               == docseal::Outcome::Done;
    });
    withCollection(*pool_, dbName(), "post_reminders", [&](auto coll) {
        coll.delete_many(make_document(kvp("messageId", asB64(messageId)), kvp("userId", asB64(userId))).view());
    });
    return added;
}

bool MessageDatabase::takeRemindTurn(uint64_t messageId, qint64 nowMs, qint64 everyMs) {
    return withCollection(*pool_, dbName(), "post_acks", [&](auto coll) {
        // The filter is the check: two at once, only one finds the turn free (the second, on the version the
        // first wrote, no longer matches).
        return docseal::updateOne(coll, make_document(kvp("_id", asB64(messageId)),
                                                      kvp("remindedAt", make_document(kvp("$lte", bsoncxx::types::b_int64{ nowMs - everyMs })))).view(),
                                  docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("remindedAt", bsoncxx::types::b_int64{ nowMs })))).view()))
               == docseal::Outcome::Done;
    });
}

void MessageDatabase::addPostReminders(uint64_t messageId, uint64_t channelId, const QVector<uint64_t>& userIds, qint64 atMs) {
    if (userIds.isEmpty()) return;
    withCollection(*pool_, dbName(), "post_reminders", [&](auto coll) {
        coll.delete_many(make_document(kvp("messageId", asB64(messageId))).view());
        std::vector<bsoncxx::document::value> docs;
        docs.reserve(static_cast<size_t>(userIds.size()));
        for (uint64_t user : userIds)
            docs.push_back(make_document(kvp("userId", asB64(user)), kvp("messageId", asB64(messageId)), kvp("channelId", asB64(channelId)),
                                         kvp("at", bsoncxx::types::b_int64{ atMs }),
                                         kvp("expires", bsoncxx::types::b_date{ std::chrono::milliseconds(atMs) })));
        coll.insert_many(docs);
    });
}

std::vector<MessageDatabase::PostReminder> MessageDatabase::postReminders(uint64_t userId, qint64 afterMs, int limit) {
    return withCollection(*pool_, dbName(), "post_reminders", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("at", -1)));
        opts.limit(limit);
SYNAPSYS_MONGO_OPTIONS_END
        std::vector<PostReminder> out;
        for (const auto& doc : coll.find(make_document(kvp("userId", asB64(userId)),
                                                       kvp("at", make_document(kvp("$gt", bsoncxx::types::b_int64{ afterMs })))).view(), opts)) {
            PostReminder r;
            r.messageId = getU64(doc, "messageId");
            r.channelId = getU64(doc, "channelId");
            if (auto e = doc["at"]; e && e.type() == bsoncxx::type::k_int64) r.atMs = e.get_int64().value;
            out.push_back(r);
        }
        return out;
    });
}

void MessageDatabase::removePostAcksIn(const std::vector<uint64_t>& channelIds) {
    if (channelIds.empty()) return;
    withDb(*pool_, dbName(), [&](auto db) {
        const auto inChannels = make_document(kvp("channelId", make_document(kvp("$in", pageIdArray(channelIds)))));
        auto acks = db["post_acks"];
        docseal::deleteMany(acks, inChannels.view());
        db["post_reminders"].delete_many(inChannels.view());

    });
}

void MessageDatabase::forgetPostAcker(uint64_t userId) {
    withDb(*pool_, dbName(), [&](auto db) {
        auto acks = db["post_acks"];
        docseal::updateMany(acks, make_document(kvp("ackers", asB64(userId))).view(),
                            docseal::applyUpdate(make_document(kvp("$pull", make_document(kvp("ackers", asB64(userId))))).view()));
        db["post_reminders"].delete_many(make_document(kvp("userId", asB64(userId))).view());
    });
}

std::vector<synapsys::model::posts::ScheduledPost> MessageDatabase::scheduledPosts(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("publishAt", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        std::vector<synapsys::model::posts::ScheduledPost> out;
        const auto filter = channelId != 0 ? make_document(kvp("channelId", asB64(channelId))) : make_document();
        for (const auto& doc : coll.find(filter.view(), opts))
            if (docseal::verify("scheduled_posts", doc)) out.push_back(scheduledFrom(doc));
        return out;
    });
}

std::vector<synapsys::model::posts::ScheduledPost> MessageDatabase::scheduledGroup(uint64_t groupId) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        std::vector<synapsys::model::posts::ScheduledPost> out;
        for (const auto& doc : coll.find(make_document(kvp("groupId", asB64(groupId))).view()))
            if (docseal::verify("scheduled_posts", doc)) out.push_back(scheduledFrom(doc));
        return out;
    });
}

std::optional<synapsys::model::posts::ScheduledPost> MessageDatabase::scheduledPost(uint64_t id) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) -> std::optional<synapsys::model::posts::ScheduledPost> {
        const auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify("scheduled_posts", doc->view())) return std::nullopt;
        return scheduledFrom(doc->view());
    });
}

int64_t MessageDatabase::scheduledCount(uint64_t channelId, uint64_t notGroup, uint64_t author) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("channelId", asB64(channelId)), kvp("groupId", make_document(kvp("$ne", asB64(notGroup)))));
        if (author != 0) filter.append(kvp("authorId", asB64(author)));
        return coll.count_documents(filter.view());
    });
}

bool MessageDatabase::saveScheduledPost(const synapsys::model::posts::ScheduledPost& p, bool mustExist) {
    bsoncxx::builder::basic::array attachments;
    for (const QString& a : p.attachments) attachments.append(a.toStdString());
    bsoncxx::builder::basic::array roles;
    for (quint64 r : p.mentionRoles) roles.append(asB64(r));

    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) -> bool {
        docseal::WriteOptions upsert;
        upsert.upsert = !mustExist;
        const docseal::Outcome written = docseal::updateOne(coll, idFilter(p.id).view(), featReplaceAll(
            make_document(kvp("_id", asB64(p.id)), kvp("groupId", asB64(p.groupId)), kvp("channelId", asB64(p.channelId)),
                          kvp("authorId", asB64(p.authorId)), kvp("publishAt", bsoncxx::types::b_int64{ p.publishAtMs }),
                          kvp("content", sealed(bindId("scheduled_posts", p.id), "content", p.content)),
                          kvp("attachments", attachments.extract()), kvp("mentionRoles", roles.extract()), kvp("confirm", p.confirm)).view()),
            upsert);

        // An edit of one that went out, or was cancelled, meanwhile has nothing to land on: it is not made again.
        // One that does not carry its seal is not written over either.
        return featMatched(written);
    });
}

bool MessageDatabase::removeScheduledPost(uint64_t id) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        const auto r = docseal::deleteMany(coll, idFilter(id).view());
        return r.ok && r.changed > 0;
    });
}

std::vector<uint64_t> MessageDatabase::removeScheduledGroup(uint64_t groupId) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        return removedScheduled(coll, make_document(kvp("groupId", asB64(groupId))).view());
    });
}

std::vector<uint64_t> MessageDatabase::removeScheduledIn(const std::vector<uint64_t>& channelIds) {
    if (channelIds.empty()) return {};
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        return removedScheduled(coll, make_document(kvp("channelId", make_document(kvp("$in", pageIdArray(channelIds))))).view());
    });
}

std::vector<uint64_t> MessageDatabase::removeScheduledBy(uint64_t authorId) {
    return withCollection(*pool_, dbName(), "scheduled_posts", [&](auto coll) {
        return removedScheduled(coll, make_document(kvp("authorId", asB64(authorId))).view(), true);
    });
}

std::vector<MessageDatabase::ListTemplateRecord> MessageDatabase::listTemplates() {
    return withCollection(*pool_, dbName(), "list_templates", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.limit(static_cast<int64_t>(lists::kMaxTemplates) * 2);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<ListTemplateRecord> out;
        for (const auto& doc : coll.find({}, opts))
            if (docseal::verify("list_templates", doc))
                out.push_back({ getU64(doc, "_id"), getSealed("list_templates", doc, "content"), getU64(doc, "createdBy") });
        return out;
    });
}

std::optional<MessageDatabase::ListTemplateRecord> MessageDatabase::listTemplate(uint64_t id) {
    return withCollection(*pool_, dbName(), "list_templates", [&](auto coll) -> std::optional<ListTemplateRecord> {
        const auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify("list_templates", doc->view())) return std::nullopt;
        return ListTemplateRecord{ id, getSealed("list_templates", doc->view(), "content"), getU64(doc->view(), "createdBy") };
    });
}

bool MessageDatabase::addListTemplate(const ListTemplateRecord& record) {
    // The whole server's, a few slots each: one manager cannot take them all. Counted and kept under one lock,
    // so two saves at once cannot both pass.
    constexpr int kMaxTemplatesPerMaker = 5;
    static std::mutex saving;
    std::lock_guard<std::mutex> lock(saving);

    return withCollection(*pool_, dbName(), "list_templates", [&](auto coll) -> bool {
        if (coll.count_documents({}) >= lists::kMaxTemplates) return false;
        if (coll.count_documents(make_document(kvp("createdBy", asB64(record.createdBy))).view()) >= kMaxTemplatesPerMaker) return false;
        return docseal::insertOne(coll, make_document(
            kvp("_id", asB64(record.id)), kvp("content", sealed(bindId("list_templates", record.id), "content", record.content)),
            kvp("createdBy", asB64(record.createdBy)), kvp("createdAt", now())).view());

    });
}

bool MessageDatabase::removeListTemplate(uint64_t id) {
    return withCollection(*pool_, dbName(), "list_templates", [&](auto coll) -> bool {
        const auto removed = docseal::deleteMany(coll, idFilter(id).view());
        return removed.ok && removed.changed > 0;
    });
}

void MessageDatabase::anonymizeLists(uint64_t userId, uint64_t anonymousId, bool removeMetadata) {
    if (userId == 0) return;

    const docseal::Value was = featId(userId);
    const docseal::Value anonymous = featId(anonymousId);

    withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        // Nothing is assigned to an account that is gone.
        docseal::updateMany(coll, make_document(kvp("assignee", asB64(userId))).view(),
                            docseal::applyUpdate(make_document(kvp("$unset", make_document(kvp("assignee", "")))).view()));
        if (!removeMetadata) return;

        docseal::updateMany(coll, make_document(kvp("createdBy", asB64(userId))).view(),
                            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("createdBy", asB64(anonymousId))))).view()));

        // Their entries in each item's activity (activity.$[who].by, spelled out).
        docseal::updateMany(coll, make_document(kvp("activity.by", asB64(userId))).view(), [&](docseal::Doc& d) {
            docseal::Value* activity = d.get("activity");
            if (!activity || !activity->isArray()) return false;
            bool any = false;
            for (docseal::Value& entry : activity->items()) {
                docseal::Value* by = entry.isDocument() ? entry.field("by") : nullptr;
                if (!by || *by != was) continue;
                *by = anonymous;
                any = true;
            }
            return any;
        });

        docseal::updateMany(coll, make_document(kvp("voters", asB64(userId))).view(), [&](docseal::Doc& d) {
            if (d.pullEqual("voters", was) == 0) return false;
            featIncInt32(d, "votes", -1);
            return true;
        });
    });

    // The templates they kept for the server.
    if (removeMetadata)
        withCollection(*pool_, dbName(), "list_templates", [&](auto coll) {
            docseal::updateMany(coll, make_document(kvp("createdBy", asB64(userId))).view(),
                                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("createdBy", asB64(anonymousId))))).view()));
        });
}

// --- Calendars ---

namespace {
    bsoncxx::types::b_int64 asI64(qint64 v) { return bsoncxx::types::b_int64{ static_cast<int64_t>(v) }; }

    qint64 getI64(const bsoncxx::document::view& doc, const char* field) {
        if (auto e = doc[field]) {
            if (e.type() == bsoncxx::type::k_int64) return static_cast<qint64>(e.get_int64().value);
            if (e.type() == bsoncxx::type::k_int32) return e.get_int32().value;
        }
        return 0;
    }

    synapsys::model::events::EventInfo eventFromDoc(const bsoncxx::document::view& doc) {
        namespace ev = synapsys::model::events;
        ev::EventInfo e;
        e.id = getU64(doc, "_id");
        e.channelId = getU64(doc, "channelId");
        e.title = getSealed("events", doc, "title");
        e.startMs = getI64(doc, "start");
        e.endMs = getI64(doc, "end");
        e.allDay = getBool(doc, "allDay");
        e.repeat = ev::repeatFromKey(getStr(doc, "repeat")).value_or(ev::Repeat::None);
        e.untilMs = getI64(doc, "until");
        e.zone = getStr(doc, "zone");
        e.colour = std::clamp(getInt(doc, "colour"), 0, synapsys::model::lists::kColours - 1);
        e.placeChannelId = getU64(doc, "placeChannelId");
        e.placeRoomId = getU64(doc, "placeRoomId");
        e.threadId = getU64(doc, "threadId");
        e.organizerId = getU64(doc, "organizerId");
        e.spec = getSealedJsonObject("events", doc, "spec");
        e.createdAtMs = getI64(doc, "createdAt");
        e.updatedAtMs = getI64(doc, "updatedAt");
        e.byReflex = getBool(doc, "byReflex");
        return e;
    }

    /** @brief What finds the events that may happen between two instants: see MessageDatabase::eventsBetween(). */
    bsoncxx::document::value eventsBetweenFilter(uint64_t channelId, qint64 fromMs, qint64 toMs) {
        // Begun before the end; and either still going at the start, or repeating with no end, or not ended by it.
        bsoncxx::builder::basic::array either;
        either.append(make_document(kvp("repeat", "none"), kvp("end", make_document(kvp("$gt", asI64(fromMs))))));
        either.append(make_document(kvp("repeat", make_document(kvp("$ne", "none"))), kvp("until", asI64(0))));
        either.append(make_document(kvp("repeat", make_document(kvp("$ne", "none"))),
                                    kvp("until", make_document(kvp("$gte", asI64(fromMs - synapsys::model::events::kMaxDurationMs))))));
        return make_document(kvp("channelId", asB64(channelId)), kvp("start", make_document(kvp("$lt", asI64(toMs)))),
                             kvp("$or", either.view()));
    }

    /** @brief An event's fields as kept, all but its id, its maker and when it was made. */
    void appendEventFields(bsoncxx::builder::basic::document& d, const MessageDatabase::EventRecord& r) {
        namespace ev = synapsys::model::events;
        const ev::EventInfo& e = r.info;
        d.append(kvp("title", sealed(bindId("events", e.id), "title", e.title)), kvp("content", sealed(bindId("events", e.id), "content", r.content)),
                 kvp("start", asI64(e.startMs)), kvp("end", asI64(e.endMs)), kvp("allDay", e.allDay),
                 kvp("repeat", ev::repeatKey(e.repeat).toStdString()), kvp("until", asI64(e.untilMs)),
                 kvp("zone", e.zone.toStdString()), kvp("colour", bsoncxx::types::b_int32{ e.colour }),
                 kvp("placeChannelId", asB64(e.placeChannelId)), kvp("placeRoomId", asB64(e.placeRoomId)),
                 kvp("spec", sealed(bindId("events", e.id), "spec", QString::fromUtf8(QJsonDocument(e.spec).toJson(QJsonDocument::Compact)))),
                 kvp("updatedAt", asI64(e.updatedAtMs)));
    }

    MessageDatabase::RsvpRecord rsvpFromDoc(const bsoncxx::document::view& doc, bool withAnswers) {
        MessageDatabase::RsvpRecord r;
        r.eventId = getU64(doc, "eventId");
        r.occurrence = getI64(doc, "occurrence");
        r.userId = getU64(doc, "userId");
        r.status = getStr(doc, "status");
        if (withAnswers) r.answers = getSealedJsonArray("event_rsvps", doc, "answers");
        r.atMs = getI64(doc, "at");
        return r;
    }
}

std::vector<synapsys::model::events::EventInfo> MessageDatabase::eventsBetween(uint64_t channelId, qint64 fromMs, qint64 toMs,
                                                                               int limit) {
    limit = std::clamp(limit, 1, model::events::kMaxEvents);

    return withCollection(*pool_, dbName(), "events", [&](auto coll) {
        const auto filter = eventsBetweenFilter(channelId, fromMs, toMs);

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("content", 0)));
        opts.sort(make_document(kvp("start", 1)));
        opts.limit(limit);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<model::events::EventInfo> out;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify("events", doc, { "content" })) continue;
            out.push_back(eventFromDoc(doc));
        }
        return out;
    });
}

std::vector<synapsys::model::events::EventInfo> MessageDatabase::eventTimesBetween(uint64_t channelId, qint64 fromMs, qint64 toMs,
                                                                                   int limit) {
    limit = std::clamp(limit, 1, model::events::kMaxEvents);

    return withCollection(*pool_, dbName(), "events", [&](auto coll) {
        // What a reflex made sets no reflex off, so it is not even read.
        const auto timed = eventsBetweenFilter(channelId, fromMs, toMs);
        bsoncxx::builder::basic::array both;
        both.append(timed.view());
        both.append(make_document(kvp("byReflex", make_document(kvp("$ne", true)))));
        const auto filter = make_document(kvp("$and", both.view()));

        // Only when it happens: the title and the form stay sealed and unopened.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("title", 0), kvp("content", 0), kvp("spec", 0)));
        opts.sort(make_document(kvp("start", 1)));
        opts.limit(limit);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<model::events::EventInfo> out;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify("events", doc, { "title", "content", "spec" })) continue;
            out.push_back(eventFromDoc(doc));
        }
        return out;
    });
}

std::optional<MessageDatabase::EventRecord> MessageDatabase::event(uint64_t id) {
    return withCollection(*pool_, dbName(), "events", [&](auto coll) -> std::optional<EventRecord> {
        const auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify("events", doc->view())) return std::nullopt;
        return EventRecord{ eventFromDoc(doc->view()), getSealed("events", doc->view(), "content") };
    });
}

int MessageDatabase::eventCount(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "events", [&](auto coll) {
        return static_cast<int>(coll.count_documents(make_document(kvp("channelId", asB64(channelId))).view()));
    });
}

void MessageDatabase::createEvent(const EventRecord& event) {
    bsoncxx::builder::basic::document d;
    d.append(kvp("_id", asB64(event.info.id)), kvp("channelId", asB64(event.info.channelId)),
             kvp("organizerId", asB64(event.info.organizerId)), kvp("createdAt", asI64(event.info.createdAtMs)));
    if (event.info.byReflex) d.append(kvp("byReflex", true));
    appendEventFields(d, event);

    withCollection(*pool_, dbName(), "events", [&](auto coll) { docseal::insertOne(coll, d.view()); });
}

bool MessageDatabase::editEvent(const EventRecord& event) {
    bsoncxx::builder::basic::document fields;
    appendEventFields(fields, event);

    return withCollection(*pool_, dbName(), "events", [&](auto coll) {
        const auto outcome = docseal::updateOne(coll, idFilter(event.info.id).view(),
                                                docseal::applyUpdate(make_document(kvp("$set", fields.view())).view()));
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool MessageDatabase::removeEvent(uint64_t id) {
    return withDb(*pool_, dbName(), [&](auto db) {
        auto events = db["events"];
        auto rsvps = db["event_rsvps"];
        // Refused (a read-only channel), the event stays, and so do its answers.
        const auto gone = docseal::deleteMany(events, idFilter(id).view());
        if (!gone.ok) return false;
        docseal::deleteMany(rsvps, make_document(kvp("eventId", asB64(id))).view());
        return gone.changed > 0;
    });
}

void MessageDatabase::removeEvents(const std::vector<uint64_t>& channelIds) {
    if (channelIds.empty()) return;

    withDb(*pool_, dbName(), [&](auto db) {
        const auto inChannels = make_document(kvp("channelId", make_document(kvp("$in", pageIdArray(channelIds)))));
        auto events = db["events"];
        auto rsvps = db["event_rsvps"];
        docseal::deleteMany(events, inChannels.view());
        docseal::deleteMany(rsvps, inChannels.view());

    });
}

std::vector<MessageDatabase::RsvpCount> MessageDatabase::rsvpCounts(const std::vector<uint64_t>& eventIds, qint64 fromMs, qint64 toMs) {
    std::vector<RsvpCount> out;
    if (eventIds.empty()) return out;

    return withCollection(*pool_, dbName(), "event_rsvps", [&](auto coll) {
        // Counted where they are kept: one row per occurrence and answer, however many answered.
        mongocxx::pipeline pipeline;
        pipeline.match(make_document(kvp("eventId", make_document(kvp("$in", pageIdArray(eventIds)))),
                                     kvp("occurrence", make_document(kvp("$gte", asI64(fromMs - model::events::kMaxDurationMs)),
                                                                     kvp("$lt", asI64(toMs))))));
        pipeline.group(make_document(kvp("_id", make_document(kvp("e", "$eventId"), kvp("o", "$occurrence"), kvp("s", "$status"))),
                                     kvp("n", make_document(kvp("$sum", 1)))));

        QHash<QPair<uint64_t, qint64>, RsvpCount> counts;
        for (const auto& doc : coll.aggregate(pipeline)) {
            const auto key = doc["_id"];
            if (!key || key.type() != bsoncxx::type::k_document) continue;
            const auto k = key.get_document().value;
            const uint64_t eventId = getU64(k, "e");
            const qint64 occurrence = getI64(k, "o");
            const QString status = getStr(k, "s");
            RsvpCount& c = counts[{ eventId, occurrence }];
            c.eventId = eventId;
            c.occurrence = occurrence;
            const int n = getInt(doc, "n");
            if (status == QLatin1String("going")) c.going = n;
            else if (status == QLatin1String("maybe")) c.maybe = n;
            else if (status == QLatin1String("cant")) c.cant = n;
        }

        for (const RsvpCount& c : std::as_const(counts)) out.push_back(c);
        return out;
    });
}

std::vector<MessageDatabase::RsvpRecord> MessageDatabase::rsvpsBy(uint64_t userId, const std::vector<uint64_t>& eventIds,
                                                                    qint64 fromMs, qint64 toMs) {
    std::vector<RsvpRecord> out;
    if (eventIds.empty() || userId == 0) return out;

    return withCollection(*pool_, dbName(), "event_rsvps", [&](auto coll) {
        const auto filter = make_document(kvp("userId", asB64(userId)), kvp("eventId", make_document(kvp("$in", pageIdArray(eventIds)))),
                                          kvp("occurrence", make_document(kvp("$gte", asI64(fromMs - model::events::kMaxDurationMs)),
                                                                          kvp("$lt", asI64(toMs)))));
        for (const auto& doc : coll.find(filter.view())) {
            if (!docseal::verify("event_rsvps", doc)) continue;
            out.push_back(rsvpFromDoc(doc, true));
        }
        return out;
    });
}

std::vector<MessageDatabase::RsvpRecord> MessageDatabase::rsvpsOf(uint64_t eventId, qint64 occurrence, int offset, int limit,
                                                                    bool withAnswers, int* total) {
    return withCollection(*pool_, dbName(), "event_rsvps", [&](auto coll) {
        const auto filter = make_document(kvp("eventId", asB64(eventId)), kvp("occurrence", asI64(occurrence)));
        if (total) *total = static_cast<int>(coll.count_documents(filter.view()));

        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("at", 1)));
        opts.skip(std::max(0, offset));
        opts.limit(std::clamp(limit, 1, 1000));
        if (!withAnswers) opts.projection(make_document(kvp("answers", 0)));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<RsvpRecord> out;
        for (const auto& doc : coll.find(filter.view(), opts)) {
            if (!docseal::verify("event_rsvps", doc, withAnswers ? std::set<std::string>{} : std::set<std::string>{ "answers" }))
                continue;
            out.push_back(rsvpFromDoc(doc, withAnswers));
        }
        return out;
    });
}

void MessageDatabase::setRsvp(uint64_t eventId, uint64_t channelId, qint64 occurrence, uint64_t userId, const QString& status,
                              const QJsonArray& answers) {
    withCollection(*pool_, dbName(), "event_rsvps", [&](auto coll) {
        const auto who = make_document(kvp("eventId", asB64(eventId)), kvp("occurrence", asI64(occurrence)), kvp("userId", asB64(userId)));
        if (status.isEmpty()) {
            // Checked: the member it names is whose answer goes.
            docseal::deleteOne(coll, who.view());
            return;
        }

        // When first said is when it counts from; what is said can change.
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        docseal::WriteOptions opts;
        opts.upsert = true;
        opts.onInsert = docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("at", asI64(now))))).view());
        const auto change = make_document(
            kvp("$set", make_document(kvp("status", status.toStdString()), kvp("channelId", asB64(channelId)),
                                      kvp("answers", sealed(bindRsvp(eventId, occurrence, userId), "answers", QString::fromUtf8(QJsonDocument(answers).toJson(QJsonDocument::Compact)))))));
        docseal::updateOne(coll, who.view(), docseal::applyUpdate(change.view()), opts);
    });
}

void MessageDatabase::anonymizeEvents(uint64_t userId, uint64_t anonymousId, bool removeMetadata) {
    if (userId == 0) return;

    withDb(*pool_, dbName(), [&](auto db) {
        // Nobody is going anywhere as an account that is gone.
        auto rsvps = db["event_rsvps"];
        docseal::deleteMany(rsvps, make_document(kvp("userId", asB64(userId))).view());
        if (!removeMetadata) return;

        auto events = db["events"];
        docseal::updateMany(events, make_document(kvp("organizerId", asB64(userId))).view(),
                            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("organizerId", asB64(anonymousId))))).view()));
    });
}

// --- Scheduling ---

namespace {
    synapsys::model::scheduling::PollInfo pollFromDoc(const bsoncxx::document::view& doc) {
        namespace sc = synapsys::model::scheduling;
        sc::PollInfo p;
        p.id = getU64(doc, "_id");
        p.channelId = getU64(doc, "channelId");
        p.title = getSealed("sched_polls", doc, "title");
        p.zone = getStr(doc, "zone");
        p.runs = sc::runsFromJson(getJsonArray(doc, "runs"));
        p.closesAtMs = getI64(doc, "closesAt");
        p.closed = getBool(doc, "closed");
        p.createdBy = getU64(doc, "createdBy");
        p.createdAtMs = getI64(doc, "createdAt");
        p.remindedAtMs = getI64(doc, "remindedAt");
        return p;
    }
}

std::optional<synapsys::model::scheduling::PollInfo> MessageDatabase::currentPoll(uint64_t channelId) {
    return withCollection(*pool_, dbName(), "sched_polls", [&](auto coll) -> std::optional<model::scheduling::PollInfo> {
        const auto doc = coll.find_one(make_document(kvp("channelId", asB64(channelId)), kvp("current", true)).view());
        if (!doc || !docseal::verify("sched_polls", doc->view())) return std::nullopt;
        return pollFromDoc(doc->view());
    });
}

std::optional<synapsys::model::scheduling::PollInfo> MessageDatabase::poll(uint64_t id) {
    return withCollection(*pool_, dbName(), "sched_polls", [&](auto coll) -> std::optional<model::scheduling::PollInfo> {
        const auto doc = coll.find_one(idFilter(id).view());
        if (!doc || !docseal::verify("sched_polls", doc->view())) return std::nullopt;
        return pollFromDoc(doc->view());
    });
}

void MessageDatabase::startPoll(const model::scheduling::PollInfo& poll, uint64_t replacedId,
                                const QVector<model::scheduling::Best>& replacedBest, int replacedAnswered) {
    namespace sc = model::scheduling;

    withDb(*pool_, dbName(), [&](auto db) {
        auto polls = db["sched_polls"];
        auto answers = db["sched_answers"];

        // The one before, if any: what it found stays, who said what goes.
        if (replacedId != 0) {
            QJsonArray best;
            for (const sc::Best& b : replacedBest) best.append(b.toJson());
            docseal::updateOne(polls, idFilter(replacedId).view(), docseal::applyUpdate(make_document(kvp("$set", make_document(
                kvp("current", false), kvp("closed", true), kvp("answered", bsoncxx::types::b_int32{ replacedAnswered }),
                kvp("best", QString::fromUtf8(QJsonDocument(best).toJson(QJsonDocument::Compact)).toStdString())))).view()));
            docseal::deleteMany(answers, make_document(kvp("pollId", asB64(replacedId))).view());
        }

        docseal::insertOne(polls, make_document(
            kvp("_id", asB64(poll.id)), kvp("channelId", asB64(poll.channelId)), kvp("current", true),
            kvp("title", sealed(bindId("sched_polls", poll.id), "title", poll.title)), kvp("zone", poll.zone.toStdString()),
            kvp("runs", QString::fromUtf8(QJsonDocument(sc::runsToJson(poll.runs)).toJson(QJsonDocument::Compact)).toStdString()),
            kvp("closesAt", asI64(poll.closesAtMs)), kvp("closed", false), kvp("createdBy", asB64(poll.createdBy)),
            kvp("createdAt", asI64(poll.createdAtMs)), kvp("remindedAt", asI64(0))).view());

        // Only the few latest earlier ones are remembered. Only their ids are read: what is past them goes.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1)));
        opts.sort(make_document(kvp("createdAt", -1)));
        opts.skip(sc::kMaxHistory);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<uint64_t> old;
        for (const auto& doc : polls.find(make_document(kvp("channelId", asB64(poll.channelId)), kvp("current", false)).view(), opts))
            old.push_back(getU64(doc, "_id"));
        if (old.empty()) return;

        docseal::deleteMany(polls, make_document(kvp("_id", make_document(kvp("$in", pageIdArray(old))))).view());
        docseal::deleteMany(answers, make_document(kvp("pollId", make_document(kvp("$in", pageIdArray(old))))).view());
    });
}

bool MessageDatabase::closePoll(uint64_t id) {
    return withCollection(*pool_, dbName(), "sched_polls", [&](auto coll) {
        const auto outcome = docseal::updateOne(coll, idFilter(id).view(),
                                                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("closed", true)))).view()));
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool MessageDatabase::markPollReminded(uint64_t id, qint64 nowMs, qint64 everyMs) {
    return withCollection(*pool_, dbName(), "sched_polls", [&](auto coll) {
        // One update that only matches when it is time: two at once cannot both pass, as it is written only on
        // the version it was found with.
        const auto filter = make_document(kvp("_id", asB64(id)), kvp("remindedAt", make_document(kvp("$lte", asI64(nowMs - everyMs)))));
        return docseal::updateOne(coll, filter.view(),
                                  docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("remindedAt", asI64(nowMs))))).view()))
            == docseal::Outcome::Done;
    });
}

std::vector<synapsys::model::scheduling::PastPoll> MessageDatabase::pastPolls(uint64_t channelId) {
    namespace sc = model::scheduling;

    return withCollection(*pool_, dbName(), "sched_polls", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("createdAt", -1)));
        opts.limit(sc::kMaxHistory);
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<sc::PastPoll> out;
        for (const auto& doc : coll.find(make_document(kvp("channelId", asB64(channelId)), kvp("current", false)).view(), opts)) {
            if (!docseal::verify("sched_polls", doc)) continue;
            sc::PastPoll p;
            p.id = getU64(doc, "_id");
            p.title = getSealed("sched_polls", doc, "title");
            p.createdAtMs = getI64(doc, "createdAt");
            p.answered = std::max(0, getInt(doc, "answered"));
            for (const QJsonValue& v : getJsonArray(doc, "best")) {
                if (p.best.size() == sc::kBestShown) break;
                p.best.append(sc::Best::fromJson(v.toObject()));
            }
            out.push_back(p);
        }
        return out;
    });
}

std::vector<MessageDatabase::PollAnswer> MessageDatabase::pollAnswers(uint64_t pollId) {
    return withCollection(*pool_, dbName(), "sched_answers", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("at", 1)));
SYNAPSYS_MONGO_OPTIONS_END

        std::vector<PollAnswer> out;
        for (const auto& doc : coll.find(make_document(kvp("pollId", asB64(pollId))).view(), opts)) {
            if (!docseal::verify("sched_answers", doc)) continue;
            PollAnswer a;
            a.userId = getU64(doc, "userId");
            a.free = QByteArray::fromBase64(getSealed("sched_answers", doc, "free").toLatin1());
            a.atMs = getI64(doc, "at");
            out.push_back(a);
        }
        return out;
    });
}

void MessageDatabase::setPollAnswer(uint64_t pollId, uint64_t channelId, uint64_t userId, const QByteArray& free) {
    withCollection(*pool_, dbName(), "sched_answers", [&](auto coll) {
        const auto who = make_document(kvp("pollId", asB64(pollId)), kvp("userId", asB64(userId)));
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        docseal::WriteOptions opts;
        opts.upsert = true;
        opts.onInsert = docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("at", asI64(now))))).view());
        const auto change = make_document(
            kvp("$set", make_document(kvp("free", sealed(bindPollAnswer(pollId, userId), "free", free.toBase64())), kvp("channelId", asB64(channelId)))));
        docseal::updateOne(coll, who.view(), docseal::applyUpdate(change.view()), opts);
    });
}

void MessageDatabase::removeScheduling(const std::vector<uint64_t>& channelIds) {
    if (channelIds.empty()) return;

    withDb(*pool_, dbName(), [&](auto db) {
        const auto inChannels = make_document(kvp("channelId", make_document(kvp("$in", pageIdArray(channelIds)))));
        auto polls = db["sched_polls"];
        auto answers = db["sched_answers"];
        docseal::deleteMany(polls, inChannels.view());
        docseal::deleteMany(answers, inChannels.view());
    });
}

void MessageDatabase::anonymizeScheduling(uint64_t userId, uint64_t anonymousId, bool removeMetadata) {
    if (userId == 0) return;

    withDb(*pool_, dbName(), [&](auto db) {
        // An account that is gone is free at no time.
        auto answers = db["sched_answers"];
        docseal::deleteMany(answers, make_document(kvp("userId", asB64(userId))).view());
        if (!removeMetadata) return;


        auto polls = db["sched_polls"];
        docseal::updateMany(polls, make_document(kvp("createdBy", asB64(userId))).view(),
                            docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("createdBy", asB64(anonymousId))))).view()));
    });
}

// --- Reflexes ---

namespace {
    namespace rc = synapsys::services::reflexcontrol;

    /**
     * @brief Whether a reflex, a waiting run or a post without a control value that holds is refused.
     *
     * Set once every stored one has been given its value (bindReflexControl), at the start and before anything
     * is read; from then on a document whose plain fields were changed from outside is not served.
     */
    std::atomic<bool> reflexControlRequired{ false };

    /** @brief Says, a few times per run, that a document was refused, by its id. */
    void sayControlRefused(const char* what, uint64_t id) {
        static std::atomic<int> said{ 0 };
        if (said.fetch_add(1) < 20)
            qWarning() << "The" << what << id << "was refused: what decides what it may do was changed outside the "
                          "server, or its sealed note is missing. It stays off until someone saves it again";
    }

    /** @return The control text of a document, opened; nullopt when it is not there or does not open. */
    std::optional<std::string> controlTextOf(const std::string& collection, const bsoncxx::document::view& doc, uint64_t id) {
        const auto e = doc[rc::kField];
        if (!e || e.type() != bsoncxx::type::k_binary) return std::nullopt;
        const auto bin = e.get_binary();
        if (bin.sub_type != bsoncxx::binary_sub_type::k_user) return std::nullopt;
        return rc::open(collection, id, bin.bytes, bin.size);
    }

    /** @return Whether a waiting run's or a post's owner, definition and shape are what its sealed note says. */
    bool rowControlHolds(const std::string& collection, const bsoncxx::document::view& doc, uint64_t id, uint64_t owner, uint64_t def, int v) {
        const auto text = controlTextOf(collection, doc, id);
        return text && *text == rc::ofRow(owner, def, v);
    }
}

std::vector<MessageDatabase::ReflexRecord> MessageDatabase::reflexes() {
    return withCollection(*pool_, dbName(), "reflexes", [&](auto coll) {
        std::vector<ReflexRecord> out;
        for (const auto& v : coll.find({})) {
            // A reflex that does not carry its seal is not loaded at all; the control note below is checked besides.
            if (!docseal::verify("reflexes", v)) continue;
            ReflexRecord r;
            r.id = getU64(v, "_id");
            if (r.id == 0) continue;
            r.sealed = getSealed("reflexes", v, "sealed");
            r.enabled = getBool(v, "enabled");
            r.deleted = getBool(v, "deleted");
            r.persona = getSealed("reflexes", v, "persona");
            r.picture = getSealed("reflexes", v, "picture");
            r.saver = getU64(v, "saver");
            r.createdMs = getI64(v, "createdMs");
            r.updatedMs = getI64(v, "updatedMs");

            // What the plain fields say must be what was sealed with them: a reflex switched on, handed to another
            // saver or brought back from outside is served as off and as nobody's, never as it reads.
            if (reflexControlRequired.load()) {
                const auto text = controlTextOf("reflexes", v, r.id);
                const auto state = text ? rc::readReflex(*text) : std::nullopt;
                if (!state || *text != rc::ofReflex(r.enabled, r.saver, r.deleted)) {
                    sayControlRefused("reflex", r.id);
                    r.enabled = false;
                    r.saver = 0;
                    if (state) r.deleted = state->deleted;
                }
            }

            r.pausedUntil = v["pausedUntil"] ? getI64(v, "pausedUntil") : -1;
            r.pauseReason = getSealed("reflexes", v, "pauseReason");
            r.pauseArgs = getSealedJsonObject("reflexes", v, "pauseArgs");
            r.lastRunMs = getI64(v, "lastRunMs");
            r.runs = getSealedJsonArray("reflexes", v, "runs");
            out.push_back(std::move(r));
        }
        return out;
    });
}

void MessageDatabase::saveReflex(const ReflexRecord& r) {
    withCollection(*pool_, dbName(), "reflexes", [&](auto coll) {
        docseal::WriteOptions opts;
        opts.upsert = true;
        const auto change = make_document(kvp("$set", make_document(
            kvp("sealed", sealed(bindId("reflexes", r.id), "sealed", r.sealed)), kvp("enabled", r.enabled), kvp("deleted", r.deleted),
            kvp(std::string(rc::kField), sealed(bindId("reflexes", r.id), rc::kField, rc::ofReflex(r.enabled, r.saver, r.deleted))),
            kvp("persona", sealed(bindId("reflexes", r.id), "persona", r.persona)), kvp("picture", sealed(bindId("reflexes", r.id), "picture", r.picture)),
            kvp("saver", asB64(r.saver)), kvp("createdMs", asI64(r.createdMs)), kvp("updatedMs", asI64(r.updatedMs)),
            kvp("pausedUntil", asI64(r.pausedUntil)), kvp("pauseReason", sealed(bindId("reflexes", r.id), "pauseReason", r.pauseReason)),
            kvp("pauseArgs", sealed(bindId("reflexes", r.id), "pauseArgs", QJsonDocument(r.pauseArgs).toJson(QJsonDocument::Compact))),
            kvp("lastRunMs", asI64(r.lastRunMs)),
            kvp("runs", sealed(bindId("reflexes", r.id), "runs", QJsonDocument(r.runs).toJson(QJsonDocument::Compact))))));
        docseal::updateOne(coll, idFilter(r.id).view(), docseal::applyUpdate(change.view()), opts);
    });
}

std::vector<MessageDatabase::ReflexWait> MessageDatabase::reflexWaits() {
    return withCollection(*pool_, dbName(), "reflex_waits", [&](auto coll) {
        std::vector<ReflexWait> out;
        for (const auto& v : coll.find({})) {
            if (!docseal::verify("reflex_waits", v)) continue;
            ReflexWait w{ getU64(v, "_id"), getU64(v, "reflex"), getU64(v, "user"), getU64(v, "role"), getI64(v, "due") };
            if (w.id != 0 && w.userId != 0 && w.roleId != 0) out.push_back(w);
        }
        return out;
    });
}

void MessageDatabase::addReflexWait(const ReflexWait& w) {
    withCollection(*pool_, dbName(), "reflex_waits", [&](auto coll) {
        // One per member and role: giving it again for a while starts the time over.
        docseal::deleteMany(coll, make_document(kvp("user", asB64(w.userId)), kvp("role", asB64(w.roleId))).view());
        docseal::insertOne(coll, make_document(kvp("_id", asB64(w.id)), kvp("reflex", asB64(w.reflex)),
                                                                       kvp("user", asB64(w.userId)), kvp("role", asB64(w.roleId)),
                                                                       kvp("due", asI64(w.dueMs))).view());
    });
}

void MessageDatabase::removeReflexWait(uint64_t id) {
    withCollection(*pool_, dbName(), "reflex_waits", [&](auto coll) {
        docseal::deleteMany(coll, idFilter(id).view());
    });
}

std::vector<MessageDatabase::ReflexWait> MessageDatabase::removeReflexWaitsOf(uint64_t userId) {
    return withCollection(*pool_, dbName(), "reflex_waits", [&](auto coll) {
        std::vector<ReflexWait> gone;
        const auto theirs = make_document(kvp("user", asB64(userId)));
        // Only those that carry their seal are handed back to be undone; all of theirs go.
        for (const auto& v : coll.find(theirs.view()))
            if (docseal::verify("reflex_waits", v))
                gone.push_back({ getU64(v, "_id"), getU64(v, "reflex"), getU64(v, "user"), getU64(v, "role"), getI64(v, "due") });
        // Refused, none went: nothing to undo.
        if (!docseal::deleteMany(coll, theirs.view()).ok) gone.clear();
        return gone;
    });
}

void MessageDatabase::saveReflexState(const ReflexRecord& r) {
    // What a run or a pause changes; the definition, persona and picture are written only by a save.
    withCollection(*pool_, dbName(), "reflexes", [&](auto coll) {
        const auto change = make_document(kvp("$set", make_document(
            kvp("enabled", r.enabled), kvp("deleted", r.deleted), kvp("saver", asB64(r.saver)),
            kvp(std::string(rc::kField), sealed(bindId("reflexes", r.id), rc::kField, rc::ofReflex(r.enabled, r.saver, r.deleted))),
            kvp("updatedMs", asI64(r.updatedMs)), kvp("pausedUntil", asI64(r.pausedUntil)),
            kvp("pauseReason", sealed(bindId("reflexes", r.id), "pauseReason", r.pauseReason)),
            kvp("pauseArgs", sealed(bindId("reflexes", r.id), "pauseArgs", QJsonDocument(r.pauseArgs).toJson(QJsonDocument::Compact))),
            kvp("lastRunMs", asI64(r.lastRunMs)),
            kvp("runs", sealed(bindId("reflexes", r.id), "runs", QJsonDocument(r.runs).toJson(QJsonDocument::Compact))))));
        docseal::updateOne(coll, idFilter(r.id).view(), docseal::applyUpdate(change.view()));
    });
}

namespace {
    const char* reflexRowsCollection(MessageDatabase::ReflexRows where) {
        switch (where) {
            case MessageDatabase::ReflexRows::Runs:         return "reflex_runs";
            case MessageDatabase::ReflexRows::Versions:     return "reflex_versions";
            case MessageDatabase::ReflexRows::Waiting:      return "reflex_runs_waiting";
            case MessageDatabase::ReflexRows::Values:       return "reflex_values";
            case MessageDatabase::ReflexRows::ValueEntries: return "reflex_value_entries";
            case MessageDatabase::ReflexRows::Posts:        return "reflex_posts";
            case MessageDatabase::ReflexRows::Undo:         return "reflex_undo";
            case MessageDatabase::ReflexRows::PostDefs:     return "reflex_post_defs";
            case MessageDatabase::ReflexRows::Made:         return "reflex_channels";
        }
        return "reflex_runs";
    }

    /** @return Whether rows of a collection name accounts by their tags. */
    bool namesPeople(MessageDatabase::ReflexRows where) {
        return where == MessageDatabase::ReflexRows::Runs || where == MessageDatabase::ReflexRows::Waiting
            || where == MessageDatabase::ReflexRows::Posts;
    }

    /** @return Whether rows of a collection carry a note that binds their owner (and definition) into the seal. */
    bool bindsOwner(const std::string& collection) {
        return collection == "reflex_runs_waiting" || collection == "reflex_posts";
    }

    /**
     * @return A row as kept, with what a run, a wait or a post keeps beside its data; nothing for a row that does not
     *         carry its seal, or a waiting run or a post whose owner, definition or shape was changed outside the
     *         server: it is not served.
     * @param projectedAway The hashed fields the read left out.
     */
    std::optional<MessageDatabase::ReflexRow> reflexRowFrom(const std::string& collection, const bsoncxx::document::view& v,
                                                            const std::set<std::string>& projectedAway = {}) {
        if (!docseal::verify(collection, v, projectedAway)) return std::nullopt;
        if (bindsOwner(collection) && reflexControlRequired.load()) {
            const uint64_t id = getU64(v, "_id");
            if (!rowControlHolds(collection, v, id, getU64(v, "owner"), getU64(v, "def"), getInt(v, "v"))) {
                if (id != 0) sayControlRefused(collection == "reflex_posts" ? "post" : "waiting run", id);
                return std::nullopt;
            }
        }

        MessageDatabase::ReflexRow r{ getU64(v, "_id"), getU64(v, "owner"), getI64(v, "at"), getSealed(collection, v, "data") };
        if (auto e = v["people"]; e && e.type() == bsoncxx::type::k_array)
            for (const auto& p : e.get_array().value)
                if (p.type() == bsoncxx::type::k_string) r.people << QString::fromStdString(std::string(p.get_string().value));
        r.v = getInt(v, "v");
        r.def = getU64(v, "def");
        r.decided = getSealed(collection, v, "decided");
        return r;
    }

    std::vector<MessageDatabase::ReflexRow> reflexRowsFrom(const std::string& collection, mongocxx::cursor cursor,
                                                           const std::set<std::string>& projectedAway = {}) {
        std::vector<MessageDatabase::ReflexRow> out;
        for (const auto& v : cursor) {
            std::optional<MessageDatabase::ReflexRow> r = reflexRowFrom(collection, v, projectedAway);
            if (r && r->id != 0) out.push_back(std::move(*r));
        }
        return out;
    }
}

std::vector<MessageDatabase::ReflexRow> MessageDatabase::reflexRows(ReflexRows where, uint64_t owner, int limit) {
    return withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("at", -1)));
        if (limit > 0) opts.limit(limit);
SYNAPSYS_MONGO_OPTIONS_END
        const auto filter = owner != 0 ? make_document(kvp("owner", asB64(owner))) : make_document();
        return reflexRowsFrom(reflexRowsCollection(where), coll.find(filter.view(), opts));
    });
}

std::optional<MessageDatabase::ReflexRow> MessageDatabase::reflexRow(ReflexRows where, uint64_t id) {
    return withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) -> std::optional<ReflexRow> {
        const auto v = coll.find_one(idFilter(id).view());
        if (!v) return std::nullopt;
        return reflexRowFrom(reflexRowsCollection(where), v->view());
    });
}

std::vector<MessageDatabase::ReflexRow> MessageDatabase::reflexRowsById(ReflexRows where, const std::vector<uint64_t>& ids) {
    if (ids.empty()) return {};
    return withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : ids) in.append(asB64(id));
        return reflexRowsFrom(reflexRowsCollection(where), coll.find(make_document(kvp("_id", make_document(kvp("$in", in.view())))).view()));
    });
}

std::vector<MessageDatabase::ReflexRow> MessageDatabase::reflexRowsNaming(ReflexRows where, const QString& tag) {
    if (tag.isEmpty() || !namesPeople(where)) return {};
    return withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        return reflexRowsFrom(reflexRowsCollection(where), coll.find(make_document(kvp("people", tag.toStdString())).view()));
    });
}

std::vector<MessageDatabase::ReflexRow> MessageDatabase::reflexRowsOfOldShape(ReflexRows where, int limit) {
    return withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        if (limit > 0) opts.limit(limit);
SYNAPSYS_MONGO_OPTIONS_END
        return reflexRowsFrom(reflexRowsCollection(where), coll.find(make_document(kvp("v", make_document(kvp("$exists", false)))).view(), opts));
    });
}

std::vector<MessageDatabase::ReflexRow> MessageDatabase::reflexPostDecisions(const std::vector<uint64_t>& ids) {
    if (ids.empty()) return {};

    // Only who decided each: the steps and what set it off (the data) stay in the database.
    std::vector<ReflexRow> out;
    std::vector<uint64_t> whole;
    withCollection(*pool_, dbName(), reflexRowsCollection(ReflexRows::Posts), [&](auto coll) {
        bsoncxx::builder::basic::array in;
        for (uint64_t id : ids) in.append(asB64(id));
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("data", 0)));
SYNAPSYS_MONGO_OPTIONS_END
        for (ReflexRow& r : reflexRowsFrom(reflexRowsCollection(ReflexRows::Posts), coll.find(make_document(kvp("_id", make_document(kvp("$in", in.view())))).view(), opts),
                                           { "data" })) {
            if (r.v == 0) whole.push_back(r.id);
            else out.push_back(std::move(r));
        }
    });

    // A post kept before its decision had a field of its own carries it inside its data.
    for (ReflexRow& r : reflexRowsById(ReflexRows::Posts, whole)) out.push_back(std::move(r));
    return out;
}

void MessageDatabase::setReflexPostDecided(uint64_t id, const QString& decided) {
    withCollection(*pool_, dbName(), reflexRowsCollection(ReflexRows::Posts), [&](auto coll) {
        const auto change = decided.isEmpty()
            ? make_document(kvp("$unset", make_document(kvp("decided", ""))))
            : make_document(kvp("$set", make_document(kvp("decided", sealed(bindId(reflexRowsCollection(ReflexRows::Posts), id), "decided", decided)))));
        docseal::updateOne(coll, idFilter(id).view(), docseal::applyUpdate(change.view()));
    });
}

void MessageDatabase::saveReflexRow(ReflexRows where, const ReflexRow& r) {
    withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        docseal::WriteOptions opts;
        opts.upsert = true;
        bsoncxx::builder::basic::document set;
        set.append(kvp("owner", asB64(r.owner)), kvp("at", asI64(r.at)), kvp("data", sealed(bindId(reflexRowsCollection(where), r.id), "data", r.data)));
        if (r.v > 0) set.append(kvp("v", r.v));
        if (r.def != 0) set.append(kvp("def", asB64(r.def)));

        // A waiting run's or a post's owner, definition and shape are sealed beside its data, so the plain fields
        // cannot be changed from outside; what is zero is taken off, so the fields are exactly what the note says.
        const bool binds = bindsOwner(reflexRowsCollection(where));
        bsoncxx::builder::basic::document unset;
        if (binds) {
            set.append(kvp(std::string(rc::kField), sealed(bindId(reflexRowsCollection(where), r.id), rc::kField,
                                              rc::ofRow(r.owner, r.def, r.v > 0 ? r.v : 0))));
            if (r.v <= 0) unset.append(kvp("v", ""));
            if (r.def == 0) unset.append(kvp("def", ""));
        }

        // Whom it names, by their tags; a row that names nobody keeps no list. A post's decision is
        // never written here, so a row written again never undoes one made meanwhile.
        bsoncxx::builder::basic::document update;
        if (!r.people.isEmpty()) {
            bsoncxx::builder::basic::array people;
            for (const QString& tag : r.people) people.append(tag.toStdString());
            set.append(kvp("people", people));
        } else if (namesPeople(where)) {
            unset.append(kvp("people", ""));
        }
        update.append(kvp("$set", set.extract()));
        if (auto taken = unset.extract(); !taken.view().empty()) update.append(kvp("$unset", std::move(taken)));
        docseal::updateOne(coll, idFilter(r.id).view(), docseal::applyUpdate(update.view()), opts);
    });
}

void MessageDatabase::removeReflexRow(ReflexRows where, uint64_t id) {
    withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        docseal::deleteMany(coll, idFilter(id).view());
    });
}

int MessageDatabase::removeReflexPostsWithoutMessage() {
    // The post rows a page at a time, each page against the messages still there and not withdrawn. These reads
    // only pick what to delete, by id, and are not checked: a message whose seal is broken is not taken as gone,
    // so a post is never removed for it.
    std::vector<uint64_t> ids;
    QSet<uint64_t> defsUsed;
    withCollection(*pool_, dbName(), reflexRowsCollection(ReflexRows::Posts), [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1), kvp("def", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& v : coll.find(make_document().view(), opts))
            if (const uint64_t id = getU64(v, "_id"); id != 0) {
                ids.push_back(id);
                if (const uint64_t def = getU64(v, "def"); def != 0) defsUsed.insert(def);
            }
    });

    int removed = 0;
    constexpr size_t kPage = 500;
    for (size_t from = 0; from < ids.size(); from += kPage) {
        const size_t to = std::min(ids.size(), from + kPage);
        QSet<uint64_t> alive;
        withCollection(*pool_, dbName(), collName(), [&](auto coll) {
            bsoncxx::builder::basic::array in;
            for (size_t i = from; i < to; ++i) in.append(asB64(ids[i]));
            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.projection(make_document(kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END
            const auto filter = make_document(kvp("_id", make_document(kvp("$in", in.view()))),
                                              kvp("deleted", make_document(kvp("$ne", true))));
            for (const auto& v : coll.find(filter.view(), opts)) alive.insert(getU64(v, "_id"));
        });
        for (size_t i = from; i < to; ++i) {
            if (alive.contains(ids[i])) continue;
            removeReflexRow(ReflexRows::Posts, ids[i]);
            ++removed;
        }
    }

    // Definitions no post uses any more. Only those kept a while ago: a post is written after its
    // definition, and one written now refreshes the time of the definition it uses.
    std::vector<uint64_t> unused;
    withCollection(*pool_, dbName(), reflexRowsCollection(ReflexRows::PostDefs), [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        for (const auto& v : coll.find(make_document().view(), opts))
            if (const uint64_t id = getU64(v, "_id"); id != 0 && !defsUsed.contains(id)) unused.push_back(id);

        const qint64 settled = QDateTime::currentMSecsSinceEpoch() - 3600LL * 1000;
        for (size_t from = 0; from < unused.size(); from += kPage) {
            bsoncxx::builder::basic::array in;
            for (size_t i = from; i < std::min(unused.size(), from + kPage); ++i) in.append(asB64(unused[i]));
            docseal::deleteMany(coll, make_document(kvp("_id", make_document(kvp("$in", in.view()))),
                                                    kvp("at", make_document(kvp("$lt", asI64(settled))))).view());
        }
    });
    return removed;
}

void MessageDatabase::trimReflexRows(ReflexRows where, uint64_t owner, int keep) {
    if (owner == 0) return;
    withCollection(*pool_, dbName(), reflexRowsCollection(where), [&](auto coll) {
        if (keep <= 0) {
            docseal::deleteMany(coll, make_document(kvp("owner", asB64(owner))).view());
            return;
        }

        // The newest kept, by their time: the first one past them says where the older ones start.
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("at", -1)));
        opts.skip(keep);
        opts.limit(1);
        opts.projection(make_document(kvp("_id", 1), kvp("at", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        uint64_t edge = 0;
        qint64 edgeAt = 0;
        for (const auto& v : coll.find(make_document(kvp("owner", asB64(owner))).view(), opts)) {
            edge = getU64(v, "_id");
            edgeAt = getI64(v, "at");
        }
        if (edge == 0) return;
        docseal::deleteMany(coll, make_document(kvp("owner", asB64(owner)), kvp("at", make_document(kvp("$lt", asI64(edgeAt))))).view());
        docseal::deleteMany(coll, idFilter(edge).view());

    });

    // A reflex's posts gone, the definitions they were made with go too.
    if (where == ReflexRows::Posts && keep <= 0) trimReflexRows(ReflexRows::PostDefs, owner, 0);
}

namespace {
    /** @brief One sealed text field, by where it is stored. */
    struct StoredText {
        std::string collection;
        const char* path;      ///< As a query names it, and as format 0x02 binds it: "content", "invocation.args".
        const char* oldField;  ///< What format 0x01 bound: the field's own name.
    };

    /** @brief Every sealed field but a list item's history, whose entries are sealed one by one. */
    std::vector<StoredText> storedTextFields(const std::string& messages) {
        return {
            { messages, "content", "content" }, { messages, "invocation.name", "name" },
            { messages, "invocation.args", "args" },
            { "threads", "name", "name" },
            { "cards", "spec", "spec" }, { "card_answers", "answers", "answers" },
            { "rules", "content", "content" }, { "rules", "history", "history" },
            { "forum_posts", "content", "content" }, { "forum_settings", "content", "content" },
            { "doc_pages", "title", "title" }, { "doc_pages", "content", "content" },
            { "doc_versions", "title", "title" }, { "doc_versions", "content", "content" },
            { "doc_templates", "title", "title" }, { "doc_templates", "content", "content" },
            { "doc_comments", "content", "content" },
            { "list_items", "title", "title" }, { "list_items", "content", "content" },
            { "list_settings", "content", "content" },
            { "list_templates", "content", "content" },
            { "scheduled_posts", "content", "content" },
            { "events", "title", "title" }, { "events", "content", "content" }, { "events", "spec", "spec" },
            { "event_rsvps", "answers", "answers" },
            { "sched_polls", "title", "title" }, { "sched_answers", "free", "free" },
            { "reflexes", "sealed", "sealed" }, { "reflexes", "persona", "persona" },
            { "reflexes", "picture", "picture" }, { "reflexes", "pauseReason", "pauseReason" },
            { "reflexes", "pauseArgs", "pauseArgs" }, { "reflexes", "runs", "runs" },
            { "reflex_runs", "data", "data" }, { "reflex_versions", "data", "data" },
            { "reflex_runs_waiting", "data", "data" }, { "reflex_values", "data", "data" },
            { "reflex_value_entries", "data", "data" }, { "reflex_posts", "data", "data" },
            { "reflex_posts", "decided", "decided" }, { "reflex_undo", "data", "data" },
            { "reflex_post_defs", "data", "data" }, { "reflex_channels", "data", "data" },
        };
    }

    /**
     * @brief Where the server notes that every stored value is bound to its document.
     *
     * Beside the key file, not in the database: someone who can change the
     * database but not the server's files could delete a note kept there, and
     * make the next start seal plain text they wrote as if it were genuine.
     */
    std::string flagPathOf(const char* name) {
        const std::string key = synapsys::services::serverkey::path();
        const auto slash = key.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : key.substr(0, slash));
        return dir + "/" + name;
    }

    bool flagSetOf(const char* name) {
        struct stat st{};
        return ::lstat(flagPathOf(name).c_str(), &st) == 0;
    }

    /** @brief Writes a note, synced with its directory, so a crash keeps it. */
    bool setFlagOf(const char* name, const char* text) {
        const std::string path = flagPathOf(name);
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        const std::size_t length = std::char_traits<char>::length(text);
        const bool written = ::write(fd, text, length) == static_cast<ssize_t>(length) && ::fsync(fd) == 0;
        ::close(fd);

        const auto slash = path.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
        if (const int d = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); d >= 0) {
            ::fsync(d);
            ::close(d);
        }
        return written;
    }

    std::string sealedFlagPath() { return flagPathOf("sealed-text-v2"); }
    bool sealedFlagSet() { return flagSetOf("sealed-text-v2"); }
    bool setSealedFlag() { return setFlagOf("sealed-text-v2", "Every stored text value is sealed to its document (format 0x02).\n"); }

    /** @brief The fields identityOf() reads, besides _id, so a projection keeps them. */
    std::vector<const char*> identityFields(const std::string& collection) {
        if (collection == "card_answers") return { "card", "user" };
        if (collection == "event_rsvps") return { "eventId", "occurrence", "userId" };
        if (collection == "sched_answers") return { "pollId", "userId" };
        if (collection == "doc_versions") return { "pageId", "version" };
        return {};
    }

    /** @brief The element at @p path, through one level of subdocument at most. */
    bsoncxx::document::element elementAt(const bsoncxx::document::view& doc, const char* path) {
        const std::string p(path);
        const auto dot = p.find('.');
        if (dot == std::string::npos) return doc[p];
        const auto outer = doc[p.substr(0, dot)];
        if (!outer || outer.type() != bsoncxx::type::k_document) return {};
        return outer.get_document().view()[p.substr(dot + 1)];
    }

    /** @brief A plain, non-empty string, or a sealed binary: what a sealed field may hold. */
    bsoncxx::document::value textFilter(const char* path) {
        bsoncxx::builder::basic::array either;
        either.append(make_document(kvp(std::string(path), make_document(kvp("$type", "string"), kvp("$ne", "")))));
        either.append(make_document(kvp(std::string(path), make_document(kvp("$type", "binData")))));
        return make_document(kvp("$or", either));
    }

    /** @brief How a stored value stands against format 0x02. */
    enum class Standing { Empty, Current, Plain, Legacy, Unreadable };

    /**
     * @brief What @p e holds, and its text when it has to be sealed again.
     * @param oldField What a 0x01 value bound.
     */
    Standing standingOf(const bsoncxx::document::element& e, const char* oldField, std::string& text) {
        text.clear();
        if (!e) return Standing::Empty;
        if (e.type() == bsoncxx::type::k_string) {
            text = std::string(e.get_string().value);
            return text.empty() ? Standing::Empty : Standing::Plain;
        }
        if (e.type() != bsoncxx::type::k_binary) return Standing::Unreadable;

        const auto bin = e.get_binary();
        if (bin.sub_type != bsoncxx::binary_sub_type::k_user) return Standing::Unreadable;
        const std::uint8_t version = content::versionOf(bin.bytes, bin.size);
        if (version == content::kVersion) return Standing::Current;
        if (version != content::kLegacyVersion) return Standing::Unreadable;

        // A 0x01 value binds only its field, so no document is needed to open it.
        std::optional<std::string> plain = content::open(content::Binding{}, oldField, bin.bytes, bin.size);
        if (!plain) return Standing::Unreadable;
        text = std::move(*plain);
        return Standing::Legacy;
    }

    /**
     * @return Whether the document @p doc (read by its id and the field being sealed only) carries its document
     *         seal: one that does not is never served, so what it holds is not counted as left to seal.
     */
    bool storedTextDocSealHolds(mongocxx::collection& coll, const bsoncxx::document::view& doc) {
        const auto id = doc["_id"];
        if (!id) return false;
        const auto whole = coll.find_one(make_document(kvp("_id", id.get_value())).view());
        return whole && docseal::verify(std::string(coll.name()), whole->view());
    }

    /** @brief Says, a few times per start, which stored value could not be sealed again, by its document. */
    void sayUnreadable(const std::string& collection, const char* path, const bsoncxx::document::view& doc) {
        static int said = 0;
        if (said++ >= 20) return;
        std::string id = "?";
        if (const auto e = doc["_id"]; e && e.type() == bsoncxx::type::k_int64) id = std::to_string(e.get_int64().value);
        else if (e && e.type() == bsoncxx::type::k_string) id = std::string(e.get_string().value);
        else if (e && e.type() == bsoncxx::type::k_oid) id = e.get_oid().value.to_string();
        std::cout << "[WARN] " << collection << "." << path << " of " << id
                  << " does not open; it is left as it is and never served" << std::endl;
    }
}

bool MessageDatabase::sealedMarkerGenuine() {
    if (sealedMarkerGenuine_ >= 0) return sealedMarkerGenuine_ == 1;

    // The note beside the key says it all: nothing to check.
    if (sealedFlagSet()) return (sealedMarkerGenuine_ = 1) == 1;

    // Only the database says so (a restore without the note, or someone who wrote the marker): believed when no
    // value it covers is still sealed the first way. A few of each field decide it: every value was sealed again
    // before the marker was set, so one that is not shows the marker was not set by the server. Plain text is not
    // looked for: it can only be put there by someone without the key, and sealing it would make it genuine.
    constexpr std::int64_t kSample = 20;
    bool genuine = true;
    for (const StoredText& f : storedTextFields(collName())) {
        withCollection(*pool_, dbName(), f.collection, [&](auto coll) {
            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.limit(kSample);
SYNAPSYS_MONGO_OPTIONS_END
            const auto sealedOnes = make_document(kvp(std::string(f.path), make_document(kvp("$type", "binData"))));
            for (const auto& doc : coll.find(sealedOnes.view(), opts)) {
                const auto e = elementAt(doc, f.path);
                if (!e || e.type() != bsoncxx::type::k_binary) continue;
                const auto bin = e.get_binary();
                if (content::versionOf(bin.bytes, bin.size) == content::kLegacyVersion) { genuine = false; return; }
            }
        });
        if (!genuine) break;
    }
    sealedMarkerGenuine_ = genuine ? 1 : 0;
    return genuine;
}

void MessageDatabase::checkSealedUnderThisKey() {
    // Once every value is bound to its document, the last format is refused
    // from the first read on, this check included. A marker in the database
    // alone counts only when what it says is so (sealedMarkerGenuine).
    const bool bound = sealedFlagSet() || (withDb(*pool_, dbName(), [&](auto db) {
        return static_cast<bool>(db["meta"].find_one(make_document(kvp("_id", "sealed-text-v2")).view()));
    }) && sealedMarkerGenuine());
    if (bound) content::refuseLegacy();

    // A few values of the first field that holds any decide it: one that opens
    // is enough. Values left unreadable on purpose, or moved by someone without
    // the key, do not open under any key and are passed over.
    constexpr std::int64_t kSample = 20;
    for (const StoredText& f : storedTextFields(collName())) {
        int tried = 0;
        bool opened = false;
        withCollection(*pool_, dbName(), f.collection, [&](auto coll) {
            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.limit(kSample);
SYNAPSYS_MONGO_OPTIONS_END
            const auto filter = make_document(kvp(std::string(f.path), make_document(kvp("$type", "binData"))));
            for (const auto& doc : coll.find(filter.view(), opts)) {
                const auto e = elementAt(doc, f.path);
                if (!e || e.type() != bsoncxx::type::k_binary) continue;
                const auto bin = e.get_binary();
                const std::uint8_t version = content::versionOf(bin.bytes, bin.size);
                if (version == 0 || (version == content::kLegacyVersion && content::legacyRefused())) continue;

                ++tried;
                const content::Binding binding{ f.collection, identityOf(f.collection, doc) };
                std::optional<std::string> plain =
                    content::open(binding, version == content::kVersion ? f.path : f.oldField, bin.bytes, bin.size);
                if (plain) {
                    sodium_memzero(plain->data(), plain->size());
                    opened = true;
                    break;
                }
            }
        });
        if (opened) return;
        if (tried > 0) throw SealedUnderAnotherKey();
    }
}

void MessageDatabase::sealStoredText() {
    // Every stored value bound to its document: from then on 0x01 values, and
    // plain text where sealed text belongs, are never served.
    constexpr const char* kDone = "sealed-text-v2";
    const auto markerSet = [&](const std::string& name) {
        return withDb(*pool_, dbName(), [&](auto db) {
            const auto marker = db["meta"].find_one(make_document(kvp("_id", name)).view());
            return marker && docseal::verify("meta", marker->view());
        });
    };
    const auto setMarker = [&](const std::string& name) {
        withDb(*pool_, dbName(), [&](auto db) {
            docseal::WriteOptions upsert;
            upsert.upsert = true;
            auto meta = db["meta"];
            docseal::updateOne(meta, make_document(kvp("_id", name)).view(),
                               docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("at", bsoncxx::types::b_date{
                                   std::chrono::system_clock::now() })))).view()), upsert);
        });
    };
    // The note beside the key file decides it; the database's own marker only
    // says so to whoever looks at the database.
    const bool flagged = sealedFlagSet();
    bool marked = markerSet(kDone);

    // A marker alone, with older values still under it, was not set by the server: it is dropped, with the
    // per-field ones beside it, and everything is sealed as on a first start.
    if (marked && !flagged && !sealedMarkerGenuine()) {
        std::cout << "[WARN] The database says its stored text was sealed to its documents, but values in it are sealed the "
                     "first way: the note was written from outside the server. They are sealed now." << std::endl;
        withDb(*pool_, dbName(), [&](auto db) {
            auto meta = db["meta"];
            docseal::deleteMany(meta, make_document(kvp("_id", make_document(kvp("$regex", "^sealed-text-v2")))).view());
        });
        marked = false;
    }
    if (flagged || marked) {
        content::refuseLegacy();
        if (flagged && !marked) {
            std::cout << "[WARN] The stored text was sealed to its documents before, but the database no longer says "
                         "so: it was changed from outside the server. Plain or older values in it are not served."
                      << std::endl;
            setMarker(kDone);
        }
        if (!flagged && !setSealedFlag())
            std::cout << "[WARN] Could not write " << sealedFlagPath() << "; it is tried again at the next start" << std::endl;
        return;
    }

    constexpr std::size_t kBatch = 500;
    std::int64_t sealedTotal = 0;
    std::int64_t unreadable = 0;
    const std::vector<StoredText> fields = storedTextFields(collName());

    for (const StoredText& f : fields) {
        const std::string marker = std::string(kDone) + ":" + f.collection + "." + f.path;
        if (markerSet(marker)) continue;

        withCollection(*pool_, dbName(), f.collection, [&](auto coll) {
            const auto filter = textFilter(f.path);
            const std::int64_t total = coll.count_documents(filter.view());
            if (total == 0) return;
            std::cout << "[INFO] Sealing stored text to its documents: " << f.collection << "." << f.path << ", "
                      << total << " values" << std::endl;

            // Only what picks the values out is read here; each write reads its document whole and checks its seal.
            bsoncxx::builder::basic::document projection;
            projection.append(kvp("_id", 1), kvp(std::string(f.path), 1));
            for (const char* k : identityFields(f.collection)) projection.append(kvp(std::string(k), 1));
            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.projection(projection.view());
            opts.batch_size(static_cast<std::int32_t>(kBatch));
SYNAPSYS_MONGO_OPTIONS_END

            std::int64_t done = 0;

            std::string text;
            for (const auto& doc : coll.find(filter.view(), opts)) {
                const auto e = elementAt(doc, f.path);
                const Standing standing = standingOf(e, f.oldField, text);
                if (standing == Standing::Unreadable) {
                    ++unreadable;
                    sayUnreadable(f.collection, f.path, doc);
                    continue;
                }
                if (standing != Standing::Plain && standing != Standing::Legacy) continue;

                const content::Binding binding{ f.collection, identityOf(f.collection, doc) };
                if (binding.identity.empty()) {
                    ++unreadable;
                    sayUnreadable(f.collection, f.path, doc);
                    sodium_memzero(text.data(), text.size());
                    continue;
                }

                // Only where it is still this value, compared as stored, one document at a time. A document that
                // does not carry its seal is refused (and logged) and left as it is: it is never served.
                bsoncxx::builder::basic::document match;
                match.append(kvp("_id", doc["_id"].get_value()), kvp(std::string(f.path), e.get_value()));
                const auto change = make_document(kvp("$set", make_document(kvp(std::string(f.path), sealed(binding, f.path, text)))));
                sodium_memzero(text.data(), text.size());
                if (docseal::updateOne(coll, match.view(), docseal::applyUpdate(change.view())) != docseal::Outcome::Done) continue;

                if (++done % 5000 == 0)
                    std::cout << "[INFO]   " << f.collection << "." << f.path << ": " << done << " / " << total << std::endl;
            }
            sealedTotal += done;
        });
        setMarker(marker);
    }

    // A list item's history names the columns and titles it moved between, each entry sealed on its own.
    const std::string activityMarker = std::string(kDone) + ":list_items.activity";
    if (!markerSet(activityMarker)) {
        withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
            bsoncxx::builder::basic::array anyText;
            for (const char* part : { "from", "to" }) {
                anyText.append(make_document(kvp(std::string(part), make_document(kvp("$type", "string"), kvp("$ne", "")))));
                anyText.append(make_document(kvp(std::string(part), make_document(kvp("$type", "binData")))));
            }
            const auto filter = make_document(kvp("activity", make_document(kvp("$elemMatch",
                                                  make_document(kvp("$or", anyText)).view()))));
            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.projection(make_document(kvp("_id", 1), kvp("activity", 1)));
SYNAPSYS_MONGO_OPTIONS_END

            std::string text;
            for (const auto& doc : coll.find(filter.view(), opts)) {
                const auto activity = doc["activity"];
                if (!activity || activity.type() != bsoncxx::type::k_array) continue;
                const content::Binding binding{ "list_items", identityOf("list_items", doc) };
                if (binding.identity.empty()) continue;

                bool changed = false;
                bsoncxx::builder::basic::array rebuilt;
                for (const auto& entry : activity.get_array().value) {
                    if (entry.type() != bsoncxx::type::k_document) { rebuilt.append(entry.get_value()); continue; }
                    bsoncxx::builder::basic::document copy;
                    for (const auto& part : entry.get_document().view()) {
                        const std::string key(part.key());
                        if (key != "from" && key != "to") { copy.append(kvp(key, part.get_value())); continue; }

                        const Standing standing = standingOf(part, key == "from" ? "from" : "to", text);
                        if (standing == Standing::Plain || standing == Standing::Legacy) {
                            copy.append(kvp(key, sealed(binding, key == "from" ? "activity.from" : "activity.to", text)));
                            changed = true;
                        } else {
                            if (standing == Standing::Unreadable) {
                                ++unreadable;
                                sayUnreadable("list_items", key == "from" ? "activity.from" : "activity.to", doc);
                            }
                            copy.append(kvp(key, part.get_value()));
                        }
                        sodium_memzero(text.data(), text.size());
                    }
                    rebuilt.append(copy.extract());
                }
                if (!changed) continue;

                const auto change = make_document(kvp("$set", make_document(kvp("activity", rebuilt.extract()))));
                if (docseal::updateOne(coll, make_document(kvp("_id", doc["_id"].get_value()), kvp("activity", activity.get_value())).view(),
                                       docseal::applyUpdate(change.view())) == docseal::Outcome::Done)
                    ++sealedTotal;
            }
        });
        setMarker(activityMarker);
    }

    // Done only when nothing that opens is left unbound: a value that does not
    // open under either format is unreadable anyway and is never served.
    std::int64_t left = 0;
    std::vector<std::string> redo;
    for (const StoredText& f : fields) {
        const std::int64_t before = left;
        withCollection(*pool_, dbName(), f.collection, [&](auto coll) {
            bsoncxx::builder::basic::document projection;
            projection.append(kvp("_id", 1), kvp(std::string(f.path), 1));
            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.projection(projection.view());
SYNAPSYS_MONGO_OPTIONS_END
            std::string text;
            for (const auto& doc : coll.find(textFilter(f.path).view(), opts)) {
                const Standing standing = standingOf(elementAt(doc, f.path), f.oldField, text);
                if ((standing == Standing::Plain || standing == Standing::Legacy) && storedTextDocSealHolds(coll, doc)) ++left;
                sodium_memzero(text.data(), text.size());
            }
        });
        if (left > before) redo.push_back(std::string(kDone) + ":" + f.collection + "." + f.path);
    }
    const std::int64_t beforeActivity = left;
    withCollection(*pool_, dbName(), "list_items", [&](auto coll) {
        mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("_id", 1), kvp("activity", 1)));
SYNAPSYS_MONGO_OPTIONS_END
        std::string text;
        for (const auto& doc : coll.find(make_document(kvp("activity.0", make_document(kvp("$exists", true)))).view(), opts)) {
            const auto activity = doc["activity"];
            if (!activity || activity.type() != bsoncxx::type::k_array) continue;
            std::int64_t inItem = 0;
            for (const auto& entry : activity.get_array().value) {
                if (entry.type() != bsoncxx::type::k_document) continue;
                for (const char* key : { "from", "to" }) {
                    const Standing standing = standingOf(entry.get_document().view()[key], key, text);
                    if (standing == Standing::Plain || standing == Standing::Legacy) ++inItem;
                    sodium_memzero(text.data(), text.size());
                }
            }
            if (inItem > 0 && storedTextDocSealHolds(coll, doc)) left += inItem;
        }
    });

    if (sealedTotal > 0) std::cout << "[INFO] Stored text sealed to its documents: " << sealedTotal << " values" << std::endl;
    if (unreadable > 0)
        std::cout << "[WARN] " << unreadable << " stored values do not open and were left as they are" << std::endl;
    if (left > beforeActivity) redo.push_back(activityMarker);
    if (left > 0) {
        // A field marked done with values still left is done again at the next start.
        withDb(*pool_, dbName(), [&](auto db) {
            auto meta = db["meta"];
            for (const std::string& name : redo) docseal::deleteMany(meta, make_document(kvp("_id", name)).view());
        });

        std::cout << "[WARN] " << left << " stored values are not sealed to their documents yet; the next start "
                     "tries again" << std::endl;
        return;
    }
    setMarker(kDone);
    content::refuseLegacy();
    if (!setSealedFlag())
        std::cout << "[WARN] Could not write " << sealedFlagPath() << "; it is tried again at the next start" << std::endl;
}

void MessageDatabase::bindReflexControl() {
    // What decides what a stored reflex may do (reflexes: enabled, saver, deleted; waiting runs and posts: owner,
    // definition, shape) is sealed beside it, once, for every document that has no such note yet. Resumable: a
    // collection is marked done when it is through, and a document is given its note only where it has none.
    // The note beside the key file decides whether this ever runs again, as it does for the sealed text: a marker
    // in the database alone only skips a collection, and what has no note is refused (never served as it reads).
    constexpr const char* kDone = "reflex-control-v1";
    if (flagSetOf(kDone)) {
        reflexControlRequired.store(true);
        return;
    }

    const auto markerSet = [&](const std::string& name) {
        return withDb(*pool_, dbName(), [&](auto db) {
            const auto marker = db["meta"].find_one(make_document(kvp("_id", name)).view());
            return marker && docseal::verify("meta", marker->view());
        });
    };
    const auto setMarker = [&](const std::string& name) {
        withDb(*pool_, dbName(), [&](auto db) {
            docseal::WriteOptions upsert;
            upsert.upsert = true;
            auto meta = db["meta"];
            docseal::updateOne(meta, make_document(kvp("_id", name)).view(),
                               docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("at", bsoncxx::types::b_date{
                                   std::chrono::system_clock::now() })))).view()), upsert);
        });
    };

    struct Target {
        const char* collection;
        const char* main;   ///< The sealed field that says the document is a genuine one.
    };
    constexpr std::size_t kBatch = 500;
    std::int64_t bound = 0;
    std::int64_t unreadable = 0;

    for (const Target& t : { Target{ "reflexes", "sealed" }, Target{ "reflex_runs_waiting", "data" }, Target{ "reflex_posts", "data" } }) {
        const std::string marker = std::string(kDone) + ":" + t.collection;
        if (markerSet(marker)) continue;

        withCollection(*pool_, dbName(), t.collection, [&](auto coll) {
            const bool ofReflex = std::string(t.collection) == "reflexes";
            const auto without = make_document(kvp(std::string(rc::kField), make_document(kvp("$exists", false))));

            mongocxx::options::find opts{};
SYNAPSYS_MONGO_OPTIONS_BEGIN
            opts.batch_size(static_cast<std::int32_t>(kBatch));
SYNAPSYS_MONGO_OPTIONS_END
            for (const auto& doc : coll.find(without.view(), opts)) {
                const uint64_t id = getU64(doc, "_id");
                if (id == 0) continue;

                // A document whose sealed text does not open (moved, altered, under another key) is left alone,
                // as the sealed text's own migration leaves it: it is never served.
                std::string text;
                const Standing standing = standingOf(doc[t.main], t.main, text);
                sodium_memzero(text.data(), text.size());
                bool opens = standing != Standing::Unreadable;
                if (standing == Standing::Current) {
                    const auto bin = doc[t.main].get_binary();
                    std::optional<std::string> plain = content::open(bindId(t.collection, id), t.main, bin.bytes, bin.size);
                    opens = plain.has_value();
                    if (plain) sodium_memzero(plain->data(), plain->size());
                }
                if (!opens) {
                    ++unreadable;
                    sayUnreadable(t.collection, t.main, doc);
                    continue;
                }

                // One document at a time, its note made from the fields of the document the write checked; one that
                // does not carry its seal is refused (and logged) and stays without a note, so it is never served.
                bsoncxx::builder::basic::document match;
                match.append(kvp("_id", doc["_id"].get_value()), kvp(std::string(rc::kField), make_document(kvp("$exists", false))));
                const std::string collection = t.collection;
                const auto outcome = docseal::updateOne(coll, match.view(), [&](docseal::Doc& d) {
                    const auto found = d.toBson();
                    const auto f = found.view();
                    const std::string note = ofReflex
                        ? rc::ofReflex(getBool(f, "enabled"), getU64(f, "saver"), getBool(f, "deleted"))
                        : rc::ofRow(getU64(f, "owner"), getU64(f, "def"), getInt(f, "v"));
                    d.set(rc::kField, docseal::Value(sealed(bindId(collection, id), rc::kField, note).view()));
                    return true;
                });
                if (outcome == docseal::Outcome::Done) ++bound;
            }
        });
        setMarker(marker);
    }

    if (bound > 0) std::cout << "[INFO] Reflex control fields sealed to their documents: " << bound << " documents" << std::endl;
    if (unreadable > 0)
        std::cout << "[WARN] " << unreadable << " stored reflex documents do not open and were left as they are" << std::endl;

    setMarker(kDone);
    reflexControlRequired.store(true);
    if (!setFlagOf(kDone, "Every stored reflex, waiting run and post has its control fields sealed to it.\n"))
        std::cout << "[WARN] Could not write " << flagPathOf(kDone) << "; it is tried again at the next start" << std::endl;
}
