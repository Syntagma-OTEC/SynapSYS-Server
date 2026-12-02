#include "src/plexus/hubs/PlexusHubStore.h"

#include "src/security/ContentCipher.h"
#include "src/security/integrity/DocSeal.h"
#include "src/security/integrity/RowSeal.h"
#include "src/store/sql/UserDatabase.h"
#include "src/utils/dotenv.h"

#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/client.hpp>
#include <mongocxx/options/find.hpp>
#include <mongocxx/options/index.hpp>
#include <mongocxx/uri.hpp>

#include <QDateTime>
#include <QDebug>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QVariant>

#include <algorithm>
#include <atomic>
#include <exception>
#include <set>

using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_array;
using bsoncxx::builder::basic::make_document;

// GCC reads the optional<> members of a mongocxx options object as possibly uninitialized while one is filled in
// (as MessageDatabase.cpp says); Clang has neither the false positive nor the warning group.
#if defined(__GNUC__) && !defined(__clang__)
#define HUB_MONGO_OPTIONS_BEGIN _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wmaybe-uninitialized\"")
#define HUB_MONGO_OPTIONS_END   _Pragma("GCC diagnostic pop")
#else
#define HUB_MONGO_OPTIONS_BEGIN
#define HUB_MONGO_OPTIONS_END
#endif

namespace synapsys::services::plexushub {

namespace {
    const char* const kHubs = "hubs";
    const char* const kServers = "hub_servers";
    const char* const kMembers = "hub_members";
    const char* const kChannels = "hub_channels";
    const char* const kPosts = "hub_posts";
    const char* const kReactions = "hub_reactions";
    const char* const kAvatars = "hub_avatars";
    const char* const kCards = "hub_cards";
    const char* const kRoles = "hub_roles";
    const char* const kBans = "hub_bans";
    const char* const kModActs = "hub_modacts";
    const char* const kMoves = "hub_moves";        // Protocol 68: moves of hubs, both ends.
    const char* const kPointers = "hub_pointers";  // Protocol 68: where a hub that left a host went, for 30 days.


    std::string s(const QString& q) { return q.toStdString(); }

    QString str(const bsoncxx::document::view& v, const char* key) {
        const auto e = v[key];
        if (!e || e.type() != bsoncxx::type::k_string) return {};
        const auto text = e.get_string().value;
        return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
    }

    qint64 i64(const bsoncxx::document::view& v, const char* key) {
        const auto e = v[key];
        if (!e) return 0;
        switch (e.type()) {
            case bsoncxx::type::k_int64:  return e.get_int64().value;
            case bsoncxx::type::k_int32:  return e.get_int32().value;
            case bsoncxx::type::k_double: return static_cast<qint64>(e.get_double().value);
            default:                      return 0;
        }
    }

    bool flag(const bsoncxx::document::view& v, const char* key) {
        const auto e = v[key];
        return e && e.type() == bsoncxx::type::k_bool && e.get_bool().value;
    }

    QByteArray bin(const bsoncxx::document::view& v, const char* key) {
        const auto e = v[key];
        if (!e || e.type() != bsoncxx::type::k_binary) return {};
        const auto b = e.get_binary();
        return QByteArray(reinterpret_cast<const char*>(b.bytes), static_cast<qsizetype>(b.size));
    }

    std::optional<bsoncxx::document::view> sub(const bsoncxx::document::view& v, const char* key) {
        const auto e = v[key];
        if (!e || e.type() != bsoncxx::type::k_document) return std::nullopt;
        return e.get_document().value;
    }

    bsoncxx::types::b_binary binary(const QByteArray& bytes) {
        return bsoncxx::types::b_binary{ bsoncxx::binary_sub_type::k_binary, static_cast<uint32_t>(bytes.size()),
                                         reinterpret_cast<const uint8_t*>(bytes.constData()) };
    }

    std::string memberId(const QString& hub, const QString& fp, uint64_t userId) {
        return s(hub) + ":" + s(fp) + ":" + std::to_string(userId);
    }

    bsoncxx::document::value pictureIds(const QString& hub, const QString& fp, uint64_t userId) {
        const std::string id = memberId(hub, fp, userId);
        return make_document(kvp("_id", make_document(kvp("$in", make_array(id, id + ":banner")))));
    }

    bool putPicture(mongocxx::collection& coll, const std::string& id, const QString& hub, const QString& fp, const QString& hash,
                    const QByteArray& data) {
        if (!docseal::deleteMany(coll, make_document(kvp("_id", id)).view()).ok) return false;
        return data.isEmpty() || hash.isEmpty()
            || docseal::insertOne(coll, make_document(kvp("_id", id), kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("hash", s(hash)),
                                                      kvp("data", binary(data))).view());
    }

    std::string postDocId(const QString& hub, const QString& postId) { return s(hub) + s(postId); }

    std::string cardDocId(const QString& hub, const QString& fp, uint64_t userId, const QByteArray& signPub) {
        return s(hub) + ":" + s(fp) + ":" + std::to_string(userId) + ":" + signPub.toHex().toStdString();
    }

    /** @brief A post's text as it is stored: sealed for its own post (ContentCipher.h), or an empty string. */
    bsoncxx::types::bson_value::value sealedText(const std::string& docId, const char* path, const QString& text) {
        const QByteArray utf8 = text.toUtf8();
        if (utf8.isEmpty()) return bsoncxx::types::bson_value::value(std::string());
        const content::Binding binding{ kPosts, "s:" + docId };
        const std::vector<std::uint8_t> bytes = content::seal(binding, path, utf8.constData(), static_cast<std::size_t>(utf8.size()));
        return bsoncxx::types::bson_value::value(bsoncxx::types::b_binary{
            bsoncxx::binary_sub_type::k_user, static_cast<std::uint32_t>(bytes.size()), bytes.data() });
    }

    /** @brief A sealed text opened; empty for none, and for one that does not open (another post's, altered, another key). */
    QString openText(const std::string& docId, const bsoncxx::document::view& container, const char* key, const char* path) {
        const auto e = container[key];
        if (!e || e.type() != bsoncxx::type::k_binary) return {};
        const auto b = e.get_binary();
        if (b.sub_type != bsoncxx::binary_sub_type::k_user) return {};
        const content::Binding binding{ kPosts, "s:" + docId };
        std::optional<std::string> plain = content::open(binding, path, b.bytes, b.size);
        if (!plain) {
            static std::atomic<int> said{0};
            if (said.fetch_add(1) < 20) qWarning() << "A hub post's text was not served: it does not open under this server's key";
            return {};
        }
        const QString out = QString::fromStdString(*plain);
        sodium_memzero(plain->data(), plain->size());
        return out;
    }

    Card cardFrom(const bsoncxx::document::view& c) {
        Card card;
        card.fp = str(c, "fp");
        card.userId = static_cast<uint64_t>(i64(c, "userId"));
        card.username = str(c, "username");
        card.displayName = str(c, "displayName");
        card.avatarHash = str(c, "avatarHash");
        card.signPub = bin(c, "signPub");
        card.issuedAt = i64(c, "issuedAt");
        card.cardSig = bin(c, "cardSig");
        card.host = str(c, "host");
        card.serverKey = bin(c, "serverKey");
        card.bannerHash = str(c, "bannerHash");
        card.bio = str(c, "bio");
        card.customStatus = str(c, "customStatus");
        return card;
    }

    bsoncxx::document::value cardDoc(const Card& c) {
        bsoncxx::builder::basic::document d;
        d.append(kvp("fp", s(c.fp)), kvp("userId", static_cast<int64_t>(c.userId)), kvp("username", s(c.username)),
                 kvp("displayName", s(c.displayName)), kvp("avatarHash", s(c.avatarHash)), kvp("signPub", binary(c.signPub)),
                 kvp("issuedAt", static_cast<int64_t>(c.issuedAt)), kvp("cardSig", binary(c.cardSig)));
        // Signed for a former host (protocol 68): its fingerprint; none for the current host.
        if (!c.host.isEmpty()) d.append(kvp("host", s(c.host)));
        // The home server's key, so the card still verifies once that server left the hub.
        if (!c.serverKey.isEmpty()) d.append(kvp("serverKey", binary(c.serverKey)));
        for (const auto& [key, value] : { std::pair{ "bannerHash", &c.bannerHash }, std::pair{ "bio", &c.bio }, std::pair{ "customStatus", &c.customStatus } })
            if (!value->isEmpty()) d.append(kvp(std::string(key), s(*value)));
        return d.extract();
    }

    Member memberFrom(const bsoncxx::document::view& v) {
        Member m;
        m.hub = str(v, "hub");
        if (const auto c = sub(v, "card")) m.card = cardFrom(*c);
        m.joinedAt = i64(v, "joinedAt");
        m.left = flag(v, "left");
        return m;
    }

    /** @brief A post's files as stored: [{id, hash, size}]; an entry that does not read is left out. */
    std::vector<FileRef> filesFrom(const bsoncxx::document::view& v, const char* key) {
        std::vector<FileRef> out;
        const auto e = v[key];
        if (!e || e.type() != bsoncxx::type::k_array) return out;
        for (const auto& item : e.get_array().value) {
            if (item.type() != bsoncxx::type::k_document) continue;
            const auto d = item.get_document().value;
            FileRef f{ str(d, "id"), str(d, "hash"), i64(d, "size") };
            if (isId(f.id) && isFp(f.hash) && static_cast<int>(out.size()) < kMaxFilesPerPost) out.push_back(f);
        }
        return out;
    }

    /** @brief A post's files as they are stored. */
    bsoncxx::document::value filesArray(const std::vector<FileRef>& files) {
        bsoncxx::builder::basic::array list;
        for (const FileRef& f : files)
            list.append(make_document(kvp("id", s(f.id)), kvp("hash", s(f.hash)), kvp("size", static_cast<int64_t>(f.size))));
        return make_document(kvp("files", list.extract()));
    }

    Post postFrom(const bsoncxx::document::view& v) {
        Post p;
        const std::string id = std::string(v["_id"].get_string().value);
        p.hub = str(v, "hub");
        p.channel = str(v, "ch");
        p.seq = i64(v, "seq");
        p.postId = str(v, "postId");
        p.fp = str(v, "fp");
        p.userId = static_cast<uint64_t>(i64(v, "userId"));
        p.time = i64(v, "time");
        p.stored = i64(v, "stored");
        p.text = openText(id, v, "text", "text");
        p.sig = bin(v, "sig");
        p.signPub = bin(v, "signPub");
        if (const auto e = sub(v, "edit")) {
            p.edited = true;
            p.editTime = i64(*e, "time");
            p.editText = openText(id, *e, "text", "edit.text");
            p.editSig = bin(*e, "sig");
            p.editSignPub = bin(*e, "signPub");
            p.editHostFp = str(*e, "host");
        }
        if (const auto d = sub(v, "del")) {
            p.deleted = true;
            p.delTime = i64(*d, "time");
            p.delSig = bin(*d, "sig");
            p.delSignPub = bin(*d, "signPub");
            p.delHostFp = str(*d, "host");
        }
        p.hostFp = str(v, "host");
        p.thread = str(v, "thread");
        if (const auto r = sub(v, "replies")) {
            p.replyCount = static_cast<int>(i64(*r, "count"));
            p.replyLast = i64(*r, "last");
            p.replySeq = i64(*r, "seq");
        }
        p.pinned = flag(v, "pinned");
        p.pinnedAt = i64(v, "pinnedAt");
        p.pinTime = i64(v, "pinTime");
        p.pinSig = bin(v, "pinSig");
        if (const auto r = sub(v, "removed")) {
            p.removed = true;
            p.removedTime = i64(*r, "time");
            p.removedByFp = str(*r, "byFp");
            p.removedByUserId = static_cast<uint64_t>(i64(*r, "byUserId"));
            p.removedSig = bin(*r, "sig");
            p.removedSignPub = bin(*r, "signPub");
            p.removedHostFp = str(*r, "host");
        }
        p.files = filesFrom(v, "files");
        if (const auto e = sub(v, "edit")) p.editFiles = filesFrom(*e, "files");
        return p;
    }

    RoleRow roleFrom(const bsoncxx::document::view& v) {
        return RoleRow{ str(v, "hub"), str(v, "fp"), static_cast<uint64_t>(i64(v, "userId")), str(v, "role"), str(v, "byFp"),
                        static_cast<uint64_t>(i64(v, "byUserId")), i64(v, "at") };
    }

    BanRow banFrom(const bsoncxx::document::view& v) {
        return BanRow{ str(v, "hub"), str(v, "fp"), static_cast<uint64_t>(i64(v, "userId")), str(v, "byFp"),
                       static_cast<uint64_t>(i64(v, "byUserId")), i64(v, "at") };
    }

    /** @brief Posts still there: neither deleted by their author nor removed. */
    void appendStillThere(bsoncxx::builder::basic::document& filter) {
        filter.append(kvp("del", make_document(kvp("$exists", false))), kvp("removed", make_document(kvp("$exists", false))));
    }

    Reaction reactionFrom(const bsoncxx::document::view& v) {
        Reaction r;
        r.emoji = str(v, "emoji");
        r.fp = str(v, "fp");
        r.userId = static_cast<uint64_t>(i64(v, "userId"));
        r.sig = bin(v, "sig");
        r.time = i64(v, "time");
        const auto on = v["on"];
        r.on = !on || on.type() != bsoncxx::type::k_bool || on.get_bool().value;
        return r;
    }

    std::string reactionId(const Post& p, const QString& fp, uint64_t userId, const QString& emoji) {
        const QByteArray emojiHash = payloadHash(emoji.toUtf8()).left(16).toHex();
        return postDocId(p.hub, p.postId) + ":" + s(fp) + ":" + std::to_string(userId) + ":" + emojiHash.toStdString();
    }

    /** @brief Runs @p body with the database; any exception is logged and read as a failure. */
    template <typename Body>
    bool withDb(mongocxx::pool* pool, const std::string& dbName, const char* what, Body body) {
        if (!pool) return false;
        try {
            auto entry = pool->acquire();
            auto db = (*entry)[dbName];
            return body(db);
        } catch (const std::exception& e) {
            qWarning() << "plexus hub:" << what << "failed:" << e.what();
            return false;
        }
    }
}

// --- What clients see ---------------------------------------------------------------------------------

QJsonObject postJson(const Post& p, const std::vector<Reaction>& reactions, const QString& viewerFp, uint64_t viewerUserId) {
    QJsonObject o{ {"seq", static_cast<double>(p.seq)}, {"postId", p.postId},
                   {"author", QJsonObject{ {"fp", p.fp}, {"userId", QString::number(p.userId)} }} };
    if (!p.thread.isEmpty()) o.insert(QStringLiteral("thread"), p.thread);

    // A deleted post keeps seq, postId, author and del, nothing else (a reply its thread too).
    if (p.deleted) {
        QJsonObject del{ {"time", static_cast<double>(p.delTime)}, {"sig", b64(p.delSig)} };
        if (!p.delHostFp.isEmpty()) del.insert(QStringLiteral("host"), p.delHostFp);
        o.insert(QStringLiteral("del"), del);
        return o;
    }

    // A removed one keeps who removed it and when; the signature only when one moderator removed this one post.
    if (p.removed) {
        QJsonObject removed{ {"time", static_cast<double>(p.removedTime)},
                             {"by", QJsonObject{ {"fp", p.removedByFp}, {"userId", QString::number(p.removedByUserId)} }} };
        if (!p.removedSig.isEmpty()) removed.insert(QStringLiteral("sig"), b64(p.removedSig));
        if (!p.removedSig.isEmpty() && !p.removedHostFp.isEmpty()) removed.insert(QStringLiteral("host"), p.removedHostFp);
        o.insert(QStringLiteral("removed"), removed);
        return o;
    }
    if (p.replySeq > 0) o.insert(QStringLiteral("replies"), QJsonObject{ {"count", p.replyCount}, {"last", static_cast<double>(p.replyLast)} });
    if (p.pinned) o.insert(QStringLiteral("pinned"), true);

    o.insert(QStringLiteral("time"), static_cast<double>(p.time));
    o.insert(QStringLiteral("stored"), static_cast<double>(p.stored));
    o.insert(QStringLiteral("text"), p.text);
    o.insert(QStringLiteral("sig"), b64(p.sig));
    // Signed for a former host (protocol 68): which one, so a client checks it under that key through hosts[].
    if (!p.hostFp.isEmpty()) o.insert(QStringLiteral("host"), p.hostFp);
    const auto filesJson = [](const std::vector<FileRef>& files) {
        QJsonArray out;
        for (const FileRef& f : files) out.append(f.json());
        return out;
    };
    if (!p.files.empty()) o.insert(QStringLiteral("files"), filesJson(p.files));
    if (p.edited) {
        QJsonObject edit{ {"time", static_cast<double>(p.editTime)}, {"text", p.editText}, {"sig", b64(p.editSig)} };
        if (!p.editFiles.empty()) edit.insert(QStringLiteral("files"), filesJson(p.editFiles));
        if (!p.editHostFp.isEmpty()) edit.insert(QStringLiteral("host"), p.editHostFp);
        o.insert(QStringLiteral("edit"), edit);
    }

    // Counted per emoji, in the order each was first used; mine for the viewer's own.
    QStringList order;
    QHash<QString, int> counts;
    QSet<QString> mine;
    for (const Reaction& r : reactions) {
        if (!counts.contains(r.emoji)) order << r.emoji;
        counts[r.emoji] += 1;
        if (!viewerFp.isEmpty() && r.fp == viewerFp && r.userId == viewerUserId) mine.insert(r.emoji);
    }
    QJsonArray shown;
    for (const QString& e : order) shown.append(QJsonObject{ {"emoji", e}, {"count", counts.value(e)}, {"mine", mine.contains(e)} });
    o.insert(QStringLiteral("reactions"), shown);
    return o;
}

// --- HostStore ------------------------------------------------------------------------------------------

HostStore::HostStore() {
    try {
        dbName_ = dotenv::config.get<std::string>("MSG_DB_NAME", "");
        if (dbName_.empty()) return;
        auto uri = dotenv::config.get<std::string>("MSG_DB_HOST", "mongodb://localhost:27017");
        uri += (uri.find('?') == std::string::npos) ? '?' : '&';
        uri += "maxPoolSize=8&waitQueueTimeoutMS=15000";
        pool_ = std::make_unique<mongocxx::pool>(mongocxx::uri{ uri });
        ensureIndexes();
        ready_ = true;
    } catch (const std::exception& e) {
        qWarning() << "plexus hub: the hub collections could not be opened:" << e.what();
    }
}

HostStore::~HostStore() = default;

void HostStore::ensureIndexes() {
    auto entry = pool_->acquire();
    auto db = (*entry)[dbName_];

    mongocxx::options::index unique;
    unique.unique(true);
    db[kServers].create_index(make_document(kvp("hub", 1)));
    db[kServers].create_index(make_document(kvp("fp", 1)));
    db[kMembers].create_index(make_document(kvp("hub", 1), kvp("left", 1), kvp("fp", 1), kvp("userId", 1)));
    db[kMembers].create_index(make_document(kvp("fp", 1), kvp("userId", 1)));
    db[kChannels].create_index(make_document(kvp("hub", 1)));
    // History by (hub, channel, thread, seq desc): one seq per channel, and one per thread for its replies (protocol 65; the
    // first index without the thread would refuse a reply's seq, so it goes).
    // Looked for first: a store made since protocol 65 has none. A drop that fails throws on, and the hub store is not opened
    // (logged by the constructor), so the old unique index never silently stays.
    if (db.has_collection(kPosts)) {
        bool old = false;
        for (const auto& index : db[kPosts].indexes().list()) {
            const auto name = index["name"];
            if (name && name.type() == bsoncxx::type::k_string && name.get_string().value == "hub_1_ch_1_seq_-1") old = true;
        }
        if (old) db[kPosts].indexes().drop_one("hub_1_ch_1_seq_-1");
    }
    db[kPosts].create_index(make_document(kvp("hub", 1), kvp("ch", 1), kvp("thread", 1), kvp("seq", -1)), unique);
    db[kPosts].create_index(make_document(kvp("hub", 1), kvp("thread", 1), kvp("seq", -1)));
    db[kPosts].create_index(make_document(kvp("hub", 1), kvp("ch", 1), kvp("replies.last", -1)));
    db[kPosts].create_index(make_document(kvp("hub", 1), kvp("ch", 1), kvp("pinnedAt", -1)));
    db[kPosts].create_index(make_document(kvp("hub", 1), kvp("fp", 1), kvp("userId", 1)));
    db[kPosts].create_index(make_document(kvp("hub", 1), kvp("stored", -1)));   // The search index's build (protocol 66).
    db[kReactions].create_index(make_document(kvp("hub", 1), kvp("ch", 1), kvp("seq", 1)));
    db[kReactions].create_index(make_document(kvp("hub", 1), kvp("postId", 1)));
    db[kReactions].create_index(make_document(kvp("hub", 1), kvp("fp", 1), kvp("userId", 1)));
    db[kReactions].create_index(make_document(kvp("on", 1), kvp("time", 1)));   // The hourly sweep of reactions taken back.
    db[kAvatars].create_index(make_document(kvp("hub", 1)));
    db[kAvatars].create_index(make_document(kvp("fp", 1)));
    db[kCards].create_index(make_document(kvp("hub", 1), kvp("fp", 1), kvp("userId", 1)));
    db[kCards].create_index(make_document(kvp("fp", 1)));
    db[kRoles].create_index(make_document(kvp("hub", 1)));
    db[kRoles].create_index(make_document(kvp("fp", 1)));
    db[kBans].create_index(make_document(kvp("hub", 1), kvp("at", -1)));
    db[kBans].create_index(make_document(kvp("fp", 1)));
    db[kModActs].create_index(make_document(kvp("at", 1)));
    db[kModActs].create_index(make_document(kvp("hub", 1)));
    db[kPointers].create_index(make_document(kvp("at", 1)));
}

std::vector<Hub> HostStore::hubs(bool* ok, bool withStaged) {
    std::vector<Hub> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading the hubs", [&](mongocxx::database& db) {
        for (const auto& v : db[kHubs].find({})) {
            if (!docseal::verify(kHubs, v)) continue;
            Hub h;
            h.id = QString::fromStdString(std::string(v["_id"].get_string().value));
            h.name = str(v, "name");
            h.description = str(v, "description");
            h.creator = static_cast<uint64_t>(i64(v, "creator"));
            h.createdAt = i64(v, "createdAt");
            h.creatorFp = str(v, "creatorFp");
            h.hosts = QJsonDocument::fromJson(str(v, "hosts").toUtf8()).array();
            h.staged = flag(v, "staged");
            if (h.staged && !withStaged) continue;
            out.push_back(h);
        }
        return true;
    });
    std::sort(out.begin(), out.end(), [](const Hub& a, const Hub& b) { return a.createdAt < b.createdAt; });
    if (ok) *ok = answered;
    return out;
}

std::optional<Hub> HostStore::hub(const QString& id, bool* ok, bool withStaged) {
    if (ok) *ok = true;
    if (!isId(id)) return std::nullopt;
    for (const Hub& h : hubs(ok, withStaged))
        if (h.id == id) return h;
    return std::nullopt;
}

bool HostStore::createHub(const Hub& hub, const ServerRow& host, const Channel& lobby) {
    return withDb(pool_.get(), dbName_, "creating a hub", [&](mongocxx::database& db) {
        if (!docseal::insertOne(db[kHubs], make_document(kvp("_id", s(hub.id)), kvp("name", s(hub.name)),
                                                         kvp("description", s(hub.description)),
                                                         kvp("creator", static_cast<int64_t>(hub.creator)),
                                                         kvp("createdAt", static_cast<int64_t>(hub.createdAt))).view()))
            return false;
        return putServer(host) && putChannel(hub.id, lobby);
    });
}

bool HostStore::deleteHub(const QString& id, bool keepActs) {
    return withDb(pool_.get(), dbName_, "deleting a hub", [&](mongocxx::database& db) {
        bool ok = true;
        for (const char* coll : { kReactions, kPosts, kAvatars, kCards, kMembers, kChannels, kServers, kRoles, kBans, kModActs }) {
            if (keepActs && coll == kModActs) continue;
            auto c = db[coll];
            ok = docseal::deleteMany(c, make_document(kvp("hub", s(id))).view()).ok && ok;
        }
        auto hubs = db[kHubs];
        return docseal::deleteMany(hubs, make_document(kvp("_id", s(id))).view()).ok && ok;
    });
}

std::vector<ServerRow> HostStore::servers(const QString& hub, bool* ok) {
    std::vector<ServerRow> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading a hub's servers", [&](mongocxx::database& db) {
        for (const auto& v : db[kServers].find(make_document(kvp("hub", s(hub))).view())) {
            if (!docseal::verify(kServers, v)) continue;
            out.push_back(ServerRow{ str(v, "hub"), str(v, "fp"), str(v, "state"), i64(v, "since"), !flag(v, "joinsStopped") });
        }
        return true;
    });
    std::sort(out.begin(), out.end(), [](const ServerRow& a, const ServerRow& b) { return a.since < b.since; });
    if (ok) *ok = answered;
    return out;
}

std::optional<ServerRow> HostStore::server(const QString& hub, const QString& fp, bool* ok) {
    for (const ServerRow& r : servers(hub, ok))
        if (r.fp == fp) return r;
    return std::nullopt;
}

std::vector<ServerRow> HostStore::serverIn(const QString& fp) {
    std::vector<ServerRow> out;
    withDb(pool_.get(), dbName_, "reading a server's hubs", [&](mongocxx::database& db) {
        for (const auto& v : db[kServers].find(make_document(kvp("fp", s(fp))).view())) {
            if (!docseal::verify(kServers, v)) continue;
            out.push_back(ServerRow{ str(v, "hub"), str(v, "fp"), str(v, "state"), i64(v, "since"), !flag(v, "joinsStopped") });
        }
        return true;
    });
    return out;
}

bool HostStore::putServer(const ServerRow& row) {
    return withDb(pool_.get(), dbName_, "writing a hub's server", [&](mongocxx::database& db) {
        auto coll = db[kServers];
        const auto filter = make_document(kvp("_id", s(row.hub) + ":" + s(row.fp)));
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, filter.view(), [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(row.hub));
            d.set("fp", docseal::Value(row.fp));
            d.set("state", docseal::Value(row.state));
            d.set("since", docseal::Value(static_cast<int64_t>(row.since)));
            d.set("joinsStopped", docseal::Value(!row.mayJoin));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::removeServer(const QString& hub, const QString& fp) {
    const bool gone = withDb(pool_.get(), dbName_, "removing a hub's server", [&](mongocxx::database& db) {
        auto coll = db[kServers];
        return docseal::deleteMany(coll, make_document(kvp("_id", s(hub) + ":" + s(fp))).view()).ok;
    });
    if (!gone) return false;

    // Its members leave; their cards stay for the posts they wrote.
    return withDb(pool_.get(), dbName_, "marking a server's members left", [&](mongocxx::database& db) {
        auto coll = db[kMembers];
        return docseal::updateMany(coll, make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("left", false)).view(),
                                   docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("left", true)))).view())).ok;
    });
}

bool HostStore::renameServer(const QString& oldFp, const QString& newFp) {
    if (!isFp(oldFp) || !isFp(newFp) || oldFp == newFp) return false;
    bool ok = true;
    for (ServerRow row : serverIn(oldFp)) {
        const QString hub = row.hub;
        row.fp = newFp;
        ok = putServer(row) && ok;
        ok = withDb(pool_.get(), dbName_, "renaming a hub's server", [&](mongocxx::database& db) {
            auto coll = db[kServers];
            return docseal::deleteMany(coll, make_document(kvp("_id", s(hub) + ":" + s(oldFp))).view()).ok;
        }) && ok;
    }

    // Members, reactions and pictures carry the fingerprint in their ids: each is written anew under the new one, sealed
    // afresh, and the old one goes. Posts carry it in a field only.
    ok = withDb(pool_.get(), dbName_, "renaming a server's hub documents", [&](mongocxx::database& db) {
        bool all = true;
        for (const char* name : { kMembers, kReactions, kAvatars, kCards, kRoles, kBans }) {
            auto coll = db[name];
            std::vector<docseal::Doc> moving;
            for (const auto& v : coll.find(make_document(kvp("fp", s(oldFp))).view()))
                if (docseal::verify(name, v)) moving.push_back(docseal::Doc::from(v));
            for (docseal::Doc& d : moving) {
                const docseal::Value* id = d.get("_id");
                if (!id) continue;
                const std::string oldId = id->toString();
                std::string newId = oldId;
                const auto at = newId.find(s(oldFp));
                if (at == std::string::npos) continue;
                newId.replace(at, static_cast<std::size_t>(oldFp.size()), s(newFp));

                for (const char* seal : { docseal::kSeal, docseal::kVersion, docseal::kHashes }) d.root().removeField(seal);
                d.set("_id", docseal::Value(newId));
                d.set("fp", docseal::Value(newFp));
                if (d.has("card.fp")) d.set("card.fp", docseal::Value(newFp));
                // The old key no longer hashes to the card's server: dropped, so the card is not refused at a move's
                // import; an export fills in the new one from the link.
                d.unset("card.serverKey");
                docseal::deleteMany(coll, make_document(kvp("_id", newId)).view());
                all = docseal::insertOne(coll, d) && docseal::deleteMany(coll, make_document(kvp("_id", oldId)).view()).ok && all;
            }
        }
        auto posts = db[kPosts];
        all = docseal::updateMany(posts, make_document(kvp("fp", s(oldFp))).view(),
                                  docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("fp", s(newFp))))).view())).ok && all;
        return all;
    }) && ok;
    return ok;
}

std::vector<Channel> HostStore::channels(const QString& hub, bool* ok) {
    std::vector<Channel> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading a hub's channels", [&](mongocxx::database& db) {
        for (const auto& v : db[kChannels].find(make_document(kvp("hub", s(hub))).view())) {
            if (!docseal::verify(kChannels, v)) continue;
            Channel c;
            c.id = QString::fromStdString(std::string(v["_id"].get_string().value));
            c.name = str(v, "name");
            c.type = str(v, "type");
            c.position = static_cast<int>(i64(v, "position"));
            c.last = i64(v, "last");
            const qint64 streams = i64(v, "maxStreams");
            if (streams >= 1 && streams <= kMaxStreamsCeiling) c.maxStreams = static_cast<int>(streams);
            out.push_back(c);
        }
        return true;
    });
    std::sort(out.begin(), out.end(), [](const Channel& a, const Channel& b) {
        return a.position != b.position ? a.position < b.position : a.id < b.id;
    });
    if (ok) *ok = answered;
    return out;
}

std::optional<Channel> HostStore::channel(const QString& hub, const QString& id, bool* ok) {
    for (const Channel& c : channels(hub, ok))
        if (c.id == id) return c;
    return std::nullopt;
}

bool HostStore::putChannel(const QString& hub, const Channel& channel) {
    return withDb(pool_.get(), dbName_, "writing a hub's channel", [&](mongocxx::database& db) {
        auto coll = db[kChannels];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(channel.id))).view(), [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(hub));
            d.set("name", docseal::Value(channel.name));
            d.set("type", docseal::Value(channel.type));
            d.set("position", docseal::Value(static_cast<int64_t>(channel.position)));
            d.set("maxStreams", docseal::Value(static_cast<int64_t>(channel.maxStreams)));
            if (!d.has("last")) d.set("last", docseal::Value(static_cast<int64_t>(0)));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::removeChannel(const QString& hub, const QString& id) {
    return withDb(pool_.get(), dbName_, "removing a hub's channel", [&](mongocxx::database& db) {
        auto reactions = db[kReactions];
        auto posts = db[kPosts];
        auto channels = db[kChannels];
        const auto inChannel = make_document(kvp("hub", s(hub)), kvp("ch", s(id)));
        bool ok = docseal::deleteMany(reactions, inChannel.view()).ok;
        ok = docseal::deleteMany(posts, inChannel.view()).ok && ok;
        return docseal::deleteMany(channels, make_document(kvp("_id", s(id)), kvp("hub", s(hub))).view()).ok && ok;
    });
}

std::optional<bool> HostStore::channelHoldsPosts(const QString& hub, const QString& id) {
    std::optional<bool> out;
    withDb(pool_.get(), dbName_, "looking for a channel's posts", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)), kvp("ch", s(id)));
        appendStillThere(filter);
        out = db[kPosts].find_one(filter.view()).has_value();
        return true;
    });
    return out;
}

std::optional<qint64> HostStore::takeSeq(const QString& hub, const QString& channel) {
    std::optional<qint64> seq;
    withDb(pool_.get(), dbName_, "numbering a hub post", [&](mongocxx::database& db) {
        auto coll = db[kChannels];
        docseal::Doc after;
        docseal::WriteOptions options;
        options.after = &after;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(channel)), kvp("hub", s(hub))).view(), [](docseal::Doc& d) {
            const docseal::Value* last = d.get("last");
            d.set("last", docseal::Value(static_cast<int64_t>((last ? last->toInt() : 0) + 1)));
            return true;
        }, options);
        if (outcome != docseal::Outcome::Done) return false;
        const docseal::Value* last = after.get("last");
        if (last && last->toInt() > 0) seq = last->toInt();
        return true;
    });
    return seq;
}

int HostStore::memberCount(const QString& hub) {
    int64_t n = -1;
    withDb(pool_.get(), dbName_, "counting a hub's members", [&](mongocxx::database& db) {
        n = db[kMembers].count_documents(make_document(kvp("hub", s(hub)), kvp("left", false)).view());
        return true;
    });
    return static_cast<int>(n);
}

QHash<QString, int> HostStore::membersPerServer(const QString& hub) {
    QHash<QString, int> out;
    for (const ServerRow& r : servers(hub)) {
        withDb(pool_.get(), dbName_, "counting a server's members", [&](mongocxx::database& db) {
            out.insert(r.fp, static_cast<int>(db[kMembers].count_documents(
                make_document(kvp("hub", s(hub)), kvp("fp", s(r.fp)), kvp("left", false)).view())));
            return true;
        });
    }
    return out;
}

std::optional<Member> HostStore::member(const QString& hub, const QString& fp, uint64_t userId, bool* ok) {
    std::optional<Member> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading a hub member", [&](mongocxx::database& db) {
        const auto v = db[kMembers].find_one(make_document(kvp("_id", memberId(hub, fp, userId))).view());
        if (!v || !docseal::verify(kMembers, v->view())) return true;
        out = memberFrom(v->view());
        return true;
    });
    if (ok) *ok = answered;
    return out;
}

std::vector<Member> HostStore::members(const QString& hub, int offset, int limit) {
    std::vector<Member> out;
    withDb(pool_.get(), dbName_, "reading a hub's members", [&](mongocxx::database& db) {
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("fp", 1), kvp("userId", 1)));
        opts.skip(std::max(0, offset));
        opts.limit(std::clamp(limit, 1, 1000));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kMembers].find(make_document(kvp("hub", s(hub)), kvp("left", false)).view(), opts))
            if (docseal::verify(kMembers, v)) out.push_back(memberFrom(v));
        return true;
    });
    return out;
}

std::vector<Member> HostStore::cardsOf(const QString& hub, const QSet<std::pair<QString, uint64_t>>& who) {
    std::vector<Member> out;
    if (who.isEmpty()) return out;
    withDb(pool_.get(), dbName_, "reading hub members' cards", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::array ids;
        for (const auto& [fp, userId] : who) ids.append(memberId(hub, fp, userId));
        for (const auto& v : db[kMembers].find(make_document(kvp("_id", make_document(kvp("$in", ids)))).view()))
            if (docseal::verify(kMembers, v)) out.push_back(memberFrom(v));
        return true;
    });
    return out;
}

std::vector<Card> HostStore::cardsByKey(const QString& hub, const std::vector<CardKey>& keys) {
    std::vector<Card> out;
    if (keys.empty()) return out;
    withDb(pool_.get(), dbName_, "reading hub cards by key", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::array ids;
        for (const auto& [fp, userId, signPub] : keys) ids.append(cardDocId(hub, fp, userId, signPub));
        for (const auto& v : db[kCards].find(make_document(kvp("_id", make_document(kvp("$in", ids)))).view()))
            if (docseal::verify(kCards, v))
                if (const auto c = sub(v, "card")) out.push_back(cardFrom(*c));
        return true;
    });
    return out;
}

bool HostStore::putMember(const Member& member, const Pictures& pictures) {
    const std::string id = memberId(member.hub, member.card.fp, member.card.userId);
    const bool written = withDb(pool_.get(), dbName_, "writing a hub member", [&](mongocxx::database& db) {
        auto coll = db[kMembers];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto card = cardDoc(member.card);
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", id)).view(), [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(member.hub));
            d.set("fp", docseal::Value(member.card.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(member.card.userId)));
            d.set("card", docseal::Doc::from(card.view()).root());
            d.set("joinedAt", docseal::Value(static_cast<int64_t>(member.joinedAt)));
            d.set("left", docseal::Value(member.left));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
    if (!written) return false;

    // Every card the member had stays, by its signing key: posts signed under an older key still verify.
    const bool kept = withDb(pool_.get(), dbName_, "keeping a hub member's card", [&](mongocxx::database& db) {
        auto coll = db[kCards];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto card = cardDoc(member.card);
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", cardDocId(member.hub, member.card.fp, member.card.userId,
                                                                                          member.card.signPub))).view(),
                                                [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(member.hub));
            d.set("fp", docseal::Value(member.card.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(member.card.userId)));
            d.set("card", docseal::Doc::from(card.view()).root());
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
    if (!kept) return false;

    // The picture and banner as the host rebuilt them, by their hashes; none drops the one before.
    return withDb(pool_.get(), dbName_, "writing a hub member's picture", [&](mongocxx::database& db) {
        auto coll = db[kAvatars];
        return putPicture(coll, id, member.hub, member.card.fp, member.card.avatarHash, pictures.avatar.toLatin1())
            && putPicture(coll, id + ":banner", member.hub, member.card.fp, member.card.bannerHash, pictures.banner.toLatin1());
    });
}

bool HostStore::setLeft(const QString& hub, const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "marking a hub member left", [&](mongocxx::database& db) {
        auto coll = db[kMembers];
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", memberId(hub, fp, userId))).view(),
                                                docseal::applyUpdate(make_document(kvp("$set", make_document(kvp("left", true)))).view()));
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged || outcome == docseal::Outcome::NotFound;
    });
}

std::optional<Member> HostStore::memberNamed(const QString& hub, const QString& fp, const QString& username) {
    std::optional<Member> out;
    withDb(pool_.get(), dbName_, "finding a hub member by name", [&](mongocxx::database& db) {
        for (const auto& v : db[kMembers].find(make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("left", false),
                                                             kvp("card.username", s(username))).view())) {
            if (!docseal::verify(kMembers, v)) continue;
            out = memberFrom(v);
            break;
        }
        return true;
    });
    return out;
}

bool HostStore::deleteMember(const QString& hub, const QString& fp, uint64_t userId) {
    if (!deleteAvatar(hub, fp, userId)) return false;
    return withDb(pool_.get(), dbName_, "deleting a hub member", [&](mongocxx::database& db) {
        auto coll = db[kMembers];
        auto cards = db[kCards];
        const bool cardsGone = docseal::deleteMany(cards, make_document(kvp("hub", s(hub)), kvp("fp", s(fp)),
                                                                        kvp("userId", static_cast<int64_t>(userId))).view()).ok;
        return docseal::deleteMany(coll, make_document(kvp("_id", memberId(hub, fp, userId))).view()).ok && cardsGone;
    });
}

bool HostStore::deleteAvatar(const QString& hub, const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "deleting a hub member's picture", [&](mongocxx::database& db) {
        auto coll = db[kAvatars];
        return docseal::deleteMany(coll, pictureIds(hub, fp, userId).view()).ok;
    });
}

int HostStore::memberDocsOf(const QString& hub, const QString& fp) {
    int64_t n = -1;
    withDb(pool_.get(), dbName_, "counting a server's hub member documents", [&](mongocxx::database& db) {
        n = db[kMembers].count_documents(make_document(kvp("hub", s(hub)), kvp("fp", s(fp))).view());
        return true;
    });
    return static_cast<int>(n);
}

int HostStore::pruneLeft(const QString& hub, const QString& fp, int max) {
    // Left members of the server, a few at a time; one who wrote a post, keeps a reaction or is banned stays (their card signs it).
    std::vector<uint64_t> candidates;
    const bool read = withDb(pool_.get(), dbName_, "reading a server's left hub members", [&](mongocxx::database& db) {
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.limit(std::clamp(max, 1, 1000) * 4);
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kMembers].find(make_document(kvp("hub", s(hub)), kvp("left", true), kvp("fp", s(fp))).view(), opts))
            candidates.push_back(static_cast<uint64_t>(i64(v, "userId")));
        return true;
    });
    if (!read) return -1;

    int gone = 0;
    for (const uint64_t userId : candidates) {
        if (gone >= max) break;
        bool referred = true;
        const bool checked = withDb(pool_.get(), dbName_, "checking a left hub member's traces", [&](mongocxx::database& db) {
            const auto who = make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId)));
            const auto removedBy = make_document(kvp("hub", s(hub)), kvp("removed.byFp", s(fp)), kvp("removed.byUserId", static_cast<int64_t>(userId)));
            referred = db[kPosts].find_one(who.view()) || db[kReactions].find_one(who.view()) || db[kPosts].find_one(removedBy.view())
                    || db[kBans].find_one(make_document(kvp("_id", memberId(hub, fp, userId))).view());
            return true;
        });
        if (!checked) return -1;
        if (referred) continue;
        if (!deleteMember(hub, fp, userId)) return -1;
        ++gone;
    }
    return gone;
}

bool HostStore::trimCards(const QString& hub, const QString& fp, uint64_t userId, const QByteArray& keep, int max) {
    // The member's cards, oldest first; beyond @p max, the oldest that signed nothing still kept go (the current one never).
    std::vector<Card> cards;
    const bool read = withDb(pool_.get(), dbName_, "reading a hub member's cards", [&](mongocxx::database& db) {
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("card.issuedAt", 1)));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kCards].find(make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId))).view(), opts))
            if (const auto c = sub(v, "card"); c && docseal::verify(kCards, v)) cards.push_back(cardFrom(*c));
        return true;
    });
    if (!read) return false;

    int over = static_cast<int>(cards.size()) - std::max(1, max);
    for (const Card& c : cards) {
        if (over <= 0) break;
        if (c.signPub == keep) continue;
        bool signs = true;
        const bool checked = withDb(pool_.get(), dbName_, "checking what a hub card signed", [&](mongocxx::database& db) {
            const auto key = binary(c.signPub);
            bsoncxx::builder::basic::array either;
            either.append(make_document(kvp("signPub", key)), make_document(kvp("edit.signPub", key)), make_document(kvp("del.signPub", key)));
            const auto own = make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId)), kvp("$or", either));
            const auto removal = make_document(kvp("hub", s(hub)), kvp("removed.byFp", s(fp)), kvp("removed.byUserId", static_cast<int64_t>(userId)),
                                               kvp("removed.signPub", key));
            signs = db[kPosts].find_one(own.view()) || db[kPosts].find_one(removal.view());
            return true;
        });
        if (!checked) return false;
        if (signs) continue;
        const bool dropped = withDb(pool_.get(), dbName_, "dropping a superseded hub card", [&](mongocxx::database& db) {
            auto coll = db[kCards];
            return docseal::deleteMany(coll, make_document(kvp("_id", cardDocId(hub, fp, userId, c.signPub))).view()).ok;
        });
        if (!dropped) return false;
        --over;
    }
    return true;
}

std::optional<QByteArray> HostStore::avatar(const QString& hub, const QString& fp, uint64_t userId, const QString& hash) {
    std::optional<QByteArray> out;
    withDb(pool_.get(), dbName_, "reading a hub member's picture", [&](mongocxx::database& db) {
        for (const auto& v : db[kAvatars].find(pictureIds(hub, fp, userId).view()))
            if (docseal::verify(kAvatars, v) && str(v, "hash") == hash) out = bin(v, "data");
        return true;
    });
    return out;
}

std::vector<uint64_t> HostStore::memberIdsOf(const QString& hub, const QString& fp) {
    std::vector<uint64_t> out;
    withDb(pool_.get(), dbName_, "reading a server's hub members", [&](mongocxx::database& db) {
        for (const auto& v : db[kMembers].find(make_document(kvp("hub", s(hub)), kvp("left", false), kvp("fp", s(fp))).view()))
            if (docseal::verify(kMembers, v)) out.push_back(static_cast<uint64_t>(i64(v, "userId")));
        return true;
    });
    return out;
}

std::vector<QString> HostStore::hubsOfMember(const QString& fp, uint64_t userId) {
    std::vector<QString> out;
    withDb(pool_.get(), dbName_, "reading a member's hubs", [&](mongocxx::database& db) {
        for (const auto& v : db[kMembers].find(make_document(kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId))).view()))
            if (docseal::verify(kMembers, v)) out.push_back(str(v, "hub"));
        return true;
    });
    return out;
}

std::optional<Post> HostStore::post(const QString& hub, const QString& postId) {
    std::optional<Post> out;
    withDb(pool_.get(), dbName_, "reading a hub post", [&](mongocxx::database& db) {
        const auto v = db[kPosts].find_one(make_document(kvp("_id", postDocId(hub, postId))).view());
        if (!v || !docseal::verify(kPosts, v->view())) return true;
        out = postFrom(v->view());
        return true;
    });
    return out;
}

bool HostStore::insertPost(const Post& p, bool* duplicate) {
    *duplicate = false;
    const std::string id = postDocId(p.hub, p.postId);
    return withDb(pool_.get(), dbName_, "storing a hub post", [&](mongocxx::database& db) {
        if (db[kPosts].find_one(make_document(kvp("_id", id)).view())) {
            *duplicate = true;
            return false;
        }
        const auto text = sealedText(id, "text", p.text);
        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", id), kvp("hub", s(p.hub)), kvp("ch", s(p.channel)), kvp("seq", static_cast<int64_t>(p.seq)),
                   kvp("postId", s(p.postId)), kvp("fp", s(p.fp)), kvp("userId", static_cast<int64_t>(p.userId)),
                   kvp("time", static_cast<int64_t>(p.time)), kvp("stored", static_cast<int64_t>(p.stored)), kvp("text", text.view()),
                   kvp("sig", binary(p.sig)), kvp("signPub", binary(p.signPub)));
        // A reply names its root; a post of the channel has no thread field at all (history reads thread: null).
        if (!p.thread.isEmpty()) doc.append(kvp("thread", s(p.thread)));
        // Its files as posted (protocol 66); none, no field.
        if (!p.files.empty()) doc.append(kvp("files", filesArray(p.files).view()["files"].get_value()));
        return docseal::insertOne(db[kPosts], doc.view());
    });
}

bool HostStore::savePost(const Post& p) {
    const std::string id = postDocId(p.hub, p.postId);
    return withDb(pool_.get(), dbName_, "writing a hub post", [&](mongocxx::database& db) {
        auto coll = db[kPosts];
        const auto editText = p.edited && !p.deleted ? sealedText(id, "edit.text", p.editText)
                                                     : bsoncxx::types::bson_value::value(std::string());
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", id)).view(), [&](docseal::Doc& d) {
            // A pin change is kept with its time and signature, so an older one is refused as a replay.
            if (p.pinTime > 0) {
                d.set("pinTime", docseal::Value(static_cast<int64_t>(p.pinTime)));
                d.set("pinSig", docseal::Value(bsoncxx::types::bson_value::view(binary(p.pinSig))));
            }
            if (p.pinned && !p.gone()) {
                d.set("pinned", docseal::Value(true));
                d.set("pinnedAt", docseal::Value(static_cast<int64_t>(p.pinnedAt)));
            } else {
                d.unset("pinned");
                d.unset("pinnedAt");
            }
            if (p.gone()) {
                // Nothing of the words is kept: seq, postId, author, thread and the deletion or removal.
                d.unset("text");
                d.unset("sig");
                d.unset("signPub");
                d.unset("edit");
                d.unset("time");
                d.unset("stored");
                d.unset("files");
                d.unset("host");
                if (p.deleted) {
                    d.set("del.time", docseal::Value(static_cast<int64_t>(p.delTime)));
                    d.set("del.sig", docseal::Value(bsoncxx::types::bson_value::view(binary(p.delSig))));
                    d.set("del.signPub", docseal::Value(bsoncxx::types::bson_value::view(binary(p.delSignPub))));
                    if (p.delHostFp.isEmpty()) d.unset("del.host");
                    else d.set("del.host", docseal::Value(p.delHostFp));
                } else {
                    d.set("removed.time", docseal::Value(static_cast<int64_t>(p.removedTime)));
                    d.set("removed.byFp", docseal::Value(p.removedByFp));
                    d.set("removed.byUserId", docseal::Value(static_cast<int64_t>(p.removedByUserId)));
                    d.set("removed.sig", docseal::Value(bsoncxx::types::bson_value::view(binary(p.removedSig))));
                    d.set("removed.signPub", docseal::Value(bsoncxx::types::bson_value::view(binary(p.removedSignPub))));
                    if (p.removedHostFp.isEmpty()) d.unset("removed.host");
                    else d.set("removed.host", docseal::Value(p.removedHostFp));
                }
                return true;
            }
            if (p.edited) {
                d.set("edit.time", docseal::Value(static_cast<int64_t>(p.editTime)));
                d.set("edit.text", docseal::Value(editText.view()));
                d.set("edit.sig", docseal::Value(bsoncxx::types::bson_value::view(binary(p.editSig))));
                d.set("edit.signPub", docseal::Value(bsoncxx::types::bson_value::view(binary(p.editSignPub))));
                // The files the edit kept (protocol 66); none, no field.
                if (p.editFiles.empty()) d.unset("edit.files");
                else d.set("edit.files", docseal::Value::fromView(filesArray(p.editFiles).view()["files"].get_value()));
                // An edit made here is signed for this host; one copied in keeps the former host it was signed for.
                if (p.editHostFp.isEmpty()) d.unset("edit.host");
                else d.set("edit.host", docseal::Value(p.editHostFp));
            }
            return true;
        });
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

std::vector<Post> HostStore::history(const QString& hub, const QString& channel, qint64 before, int limit, const QString& thread) {
    std::vector<Post> out;
    withDb(pool_.get(), dbName_, "reading a hub channel's history", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)), kvp("ch", s(channel)));
        if (thread.isEmpty()) filter.append(kvp("thread", bsoncxx::types::b_null{}));
        else filter.append(kvp("thread", s(thread)));
        if (before > 0) filter.append(kvp("seq", make_document(kvp("$lt", static_cast<int64_t>(before)))));
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("seq", -1)));
        opts.limit(std::clamp(limit, 1, kMaxHistoryPage + 1));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kPosts].find(filter.view(), opts))
            if (docseal::verify(kPosts, v)) out.push_back(postFrom(v));
        return true;
    });
    return out;
}

std::vector<Post> HostStore::posts(const QString& hub, const std::vector<QString>& postIds) {
    std::vector<Post> out;
    if (postIds.empty()) return out;
    withDb(pool_.get(), dbName_, "reading hub posts by id", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::array ids;
        int n = 0;
        for (const QString& id : postIds) {
            if (!isId(id) || ++n > 100) continue;
            ids.append(postDocId(hub, id));
        }
        for (const auto& v : db[kPosts].find(make_document(kvp("_id", make_document(kvp("$in", ids)))).view()))
            if (docseal::verify(kPosts, v)) out.push_back(postFrom(v));
        return true;
    });
    return out;
}

bool HostStore::eachPostForIndex(const QString& hub, int limit, const std::function<void(const Post&)>& visit) {
    return withDb(pool_.get(), dbName_, "reading a hub's posts for its search index", [&](mongocxx::database& db) {
        const auto stillThere = [&] {
            bsoncxx::builder::basic::document filter;
            filter.append(kvp("hub", s(hub)));
            appendStillThere(filter);
            return filter;
        };

        // Where the newest `limit` begin: the stored time of the limit-th newest (its time only, unchecked: it only bounds
        // what is read; every post read below is checked).
        qint64 from = 0;
        {
            mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
            opts.sort(make_document(kvp("stored", -1)));
            opts.skip(std::max(0, limit - 1));
            opts.limit(1);
            opts.projection(make_document(kvp("stored", 1)));
HUB_MONGO_OPTIONS_END
            auto filter = stillThere();
            for (const auto& v : db[kPosts].find(filter.view(), opts)) from = i64(v, "stored");
        }

        // Streamed oldest first, one document at a time: nothing of the hub is held but the post being indexed. Whole
        // documents, as the seal covers them (a projection would leave unhashed fields out of the check).
        auto filter = stillThere();
        if (from > 0) filter.append(kvp("stored", make_document(kvp("$gte", static_cast<int64_t>(from)))));
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("stored", 1)));
        opts.limit(std::max(1, limit) + 1000);   // Ties at the bound may add a few; never without end.
        opts.batch_size(500);
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kPosts].find(filter.view(), opts))
            if (docseal::verify(kPosts, v)) visit(postFrom(v));
        return true;
    });
}

QSet<QString> HostStore::deletePostsOf(const QString& hub, const QString& fp, uint64_t userId, const QString& hostFp) {
    QSet<QString> channels;
    std::vector<Post> authored;
    withDb(pool_.get(), dbName_, "reading a hub member's posts", [&](mongocxx::database& db) {
        // Read without the words (the hashed fields, projected away and checked as such): only ids, threads and counts matter.
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("text", 0), kvp("edit", 0)));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kPosts].find(make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId))).view(),
                                             opts))
            if (docseal::verify(kPosts, v, { "text", "edit" })) authored.push_back(postFrom(v));
        return true;
    });
    if (authored.empty()) return channels;

    // A root others replied under stays as a stub without words (removed by the host, unsigned, as a ban's removals are),
    // so its thread stays readable; every other post of theirs goes. The threads they replied in are counted again.
    QSet<QString> stubs, roots;
    for (const Post& p : authored) {
        channels.insert(p.channel);
        if (!p.thread.isEmpty()) roots.insert(p.thread);
        if (!p.thread.isEmpty() || p.replySeq == 0) continue;
        withDb(pool_.get(), dbName_, "counting others' replies", [&](mongocxx::database& db) {
            bsoncxx::builder::basic::document filter;
            filter.append(kvp("hub", s(hub)), kvp("thread", s(p.postId)),
                          kvp("$or", make_array(make_document(kvp("fp", make_document(kvp("$ne", s(fp))))),
                                                make_document(kvp("userId", make_document(kvp("$ne", static_cast<int64_t>(userId))))))));
            if (db[kPosts].count_documents(filter.view()) > 0) stubs.insert(p.postId);
            return true;
        });
    }

    withDb(pool_.get(), dbName_, "deleting a hub member's posts", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::array all, kept;
        for (const Post& p : authored) all.append(s(p.postId));
        for (const QString& id : stubs) kept.append(s(id));
        auto reactions = db[kReactions];
        auto posts = db[kPosts];
        docseal::deleteMany(reactions, make_document(kvp("hub", s(hub)), kvp("postId", make_document(kvp("$in", all.view())))).view());
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (!stubs.isEmpty())
            docseal::updateMany(posts, make_document(kvp("hub", s(hub)), kvp("postId", make_document(kvp("$in", kept.view())))).view(),
                                [&](docseal::Doc& d) {
                for (const char* field : { "text", "sig", "signPub", "edit", "time", "stored", "pinned", "pinnedAt", "del", "files", "host", "removed" }) d.unset(field);
                d.set("removed.time", docseal::Value(static_cast<int64_t>(now)));
                d.set("removed.byFp", docseal::Value(hostFp));
                d.set("removed.byUserId", docseal::Value(static_cast<int64_t>(0)));
                return true;
            });
        return docseal::deleteMany(posts, make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId)),
                                                        kvp("postId", make_document(kvp("$nin", kept.view())))).view()).ok;
    });
    for (const QString& root : roots + stubs) recountReplies(hub, root, nullptr);
    return channels;
}

// --- Threads and pins (protocol 65) ---------------------------------------------------------------------

std::optional<qint64> HostStore::takeReplySeq(const QString& hub, const QString& rootPostId, qint64 storedMs, Post* root) {
    std::optional<qint64> seq;
    withDb(pool_.get(), dbName_, "numbering a hub reply", [&](mongocxx::database& db) {
        auto coll = db[kPosts];
        docseal::Doc after;
        docseal::WriteOptions options;
        options.after = &after;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", postDocId(hub, rootPostId))).view(), [&](docseal::Doc& d) {
            const docseal::Value* last = d.get("replies.seq");
            const docseal::Value* count = d.get("replies.count");
            d.set("replies.seq", docseal::Value(static_cast<int64_t>((last ? last->toInt() : 0) + 1)));
            d.set("replies.count", docseal::Value(static_cast<int64_t>((count ? count->toInt() : 0) + 1)));
            d.set("replies.last", docseal::Value(static_cast<int64_t>(storedMs)));
            return true;
        }, options);
        if (outcome != docseal::Outcome::Done) return false;
        const docseal::Value* taken = after.get("replies.seq");
        if (taken && taken->toInt() > 0) seq = taken->toInt();
        return true;
    });
    if (seq && root) {
        const auto now = post(hub, rootPostId);
        if (now) *root = *now;
    }
    return seq;
}

bool HostStore::recountReplies(const QString& hub, const QString& rootPostId, Post* root) {
    const bool ok = withDb(pool_.get(), dbName_, "counting a hub thread's replies", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)), kvp("thread", s(rootPostId)));
        appendStillThere(filter);
        const int64_t n = db[kPosts].count_documents(filter.view());
        auto coll = db[kPosts];
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", postDocId(hub, rootPostId))).view(), [&](docseal::Doc& d) {
            if (!d.has("replies.seq")) return false;
            d.set("replies.count", docseal::Value(n));
            return true;
        });
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged || outcome == docseal::Outcome::NotFound;
    });
    if (ok && root) {
        const auto now = post(hub, rootPostId);
        if (now) *root = *now;
    }
    return ok;
}

std::vector<Post> HostStore::threads(const QString& hub, const QString& channel, qint64 before, int limit) {
    std::vector<Post> out;
    withDb(pool_.get(), dbName_, "reading a hub channel's threads", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)), kvp("ch", s(channel)), kvp("thread", bsoncxx::types::b_null{}));
        if (before > 0) filter.append(kvp("replies.last", make_document(kvp("$lt", static_cast<int64_t>(before)))));
        filter.append(kvp("replies.count", make_document(kvp("$gt", static_cast<int64_t>(0)))));
        appendStillThere(filter);
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("replies.last", -1)));
        opts.limit(std::clamp(limit, 1, kMaxThreadsPage + 1));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kPosts].find(filter.view(), opts))
            if (docseal::verify(kPosts, v)) out.push_back(postFrom(v));
        return true;
    });
    return out;
}

std::vector<Post> HostStore::pins(const QString& hub, const QString& channel, int offset, int limit) {
    std::vector<Post> out;
    withDb(pool_.get(), dbName_, "reading a hub channel's pins", [&](mongocxx::database& db) {
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("pinnedAt", -1)));
        opts.skip(std::max(0, offset));
        opts.limit(std::clamp(limit, 1, kMaxPins + 1));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kPosts].find(make_document(kvp("hub", s(hub)), kvp("ch", s(channel)), kvp("pinned", true)).view(), opts))
            if (docseal::verify(kPosts, v)) out.push_back(postFrom(v));
        return true;
    });
    return out;
}

int HostStore::pinCount(const QString& hub, const QString& channel) {
    int64_t n = -1;
    withDb(pool_.get(), dbName_, "counting a hub channel's pins", [&](mongocxx::database& db) {
        n = db[kPosts].count_documents(make_document(kvp("hub", s(hub)), kvp("ch", s(channel)), kvp("pinned", true)).view());
        return true;
    });
    return static_cast<int>(n);
}

HostStore::Removal HostStore::removePostsOf(const QString& hub, const QString& fp, uint64_t userId, const QString& byFp, uint64_t byUserId,
                                           qint64 time) {
    Removal out;
    std::vector<Post> found;
    const auto byAuthor = [&] {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId)));
        appendStillThere(filter);
        return filter.extract();
    };
    withDb(pool_.get(), dbName_, "reading a hub member's posts", [&](mongocxx::database& db) {
        // Without the words (projected away, checked as such): nothing is opened.
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.projection(make_document(kvp("text", 0), kvp("edit", 0)));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kPosts].find(byAuthor().view(), opts))
            if (docseal::verify(kPosts, v, { "text", "edit" })) found.push_back(postFrom(v));
        return true;
    });
    if (found.empty()) return out;

    // Taken down together, as a moderator's removal is, without a signature of their own; the reactions on them and theirs
    // on others' posts go (clients count again on their next fetch).
    withDb(pool_.get(), dbName_, "removing a hub member's posts", [&](mongocxx::database& db) {
        auto posts = db[kPosts];
        const auto result = docseal::updateMany(posts, byAuthor().view(), [&](docseal::Doc& d) {
            for (const char* field : { "text", "sig", "signPub", "edit", "time", "stored", "pinned", "pinnedAt", "files", "host" }) d.unset(field);
            d.set("removed.time", docseal::Value(static_cast<int64_t>(time)));
            d.set("removed.byFp", docseal::Value(byFp));
            d.set("removed.byUserId", docseal::Value(static_cast<int64_t>(byUserId)));
            return true;
        });
        out.count = static_cast<int>(result.changed);
        bsoncxx::builder::basic::array ids;
        for (const Post& p : found) ids.append(s(p.postId));
        auto reactions = db[kReactions];
        docseal::deleteMany(reactions, make_document(kvp("hub", s(hub)), kvp("postId", make_document(kvp("$in", ids.view())))).view());
        docseal::deleteMany(reactions, make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId))).view());
        return result.ok;
    });

    // The threads they replied in, counted again; the first posts as clients now see them, for the events.
    QSet<QString> roots;
    for (Post p : found) {
        if (!p.thread.isEmpty()) roots.insert(p.thread);
        if (static_cast<int>(out.shown.size()) >= kMaxRemoveEvents) continue;
        p.removed = true;
        p.removedTime = time;
        p.removedByFp = byFp;
        p.removedByUserId = byUserId;
        p.pinned = false;
        out.shown.push_back(p);
    }
    for (const QString& root : roots) {
        Post counted;
        if (recountReplies(hub, root, &counted) && !counted.postId.isEmpty()) out.roots.push_back(counted);
    }
    return out;
}

// --- Roles, bans, acts on hubs (protocol 65) ---------------------------------------------------------------

std::vector<RoleRow> HostStore::roles(const QString& hub) {
    std::vector<RoleRow> out;
    withDb(pool_.get(), dbName_, "reading a hub's roles", [&](mongocxx::database& db) {
        for (const auto& v : db[kRoles].find(make_document(kvp("hub", s(hub))).view()))
            if (docseal::verify(kRoles, v)) out.push_back(roleFrom(v));
        return true;
    });
    std::sort(out.begin(), out.end(), [](const RoleRow& a, const RoleRow& b) { return a.at < b.at; });
    return out;
}

std::optional<RoleRow> HostStore::role(const QString& hub, const QString& fp, uint64_t userId) {
    std::optional<RoleRow> out;
    withDb(pool_.get(), dbName_, "reading a hub role", [&](mongocxx::database& db) {
        const auto v = db[kRoles].find_one(make_document(kvp("_id", memberId(hub, fp, userId))).view());
        if (v && docseal::verify(kRoles, v->view())) out = roleFrom(v->view());
        return true;
    });
    return out;
}

bool HostStore::putRole(const RoleRow& row) {
    return withDb(pool_.get(), dbName_, "writing a hub role", [&](mongocxx::database& db) {
        auto coll = db[kRoles];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", memberId(row.hub, row.fp, row.userId))).view(),
                                                [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(row.hub));
            d.set("fp", docseal::Value(row.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(row.userId)));
            d.set("role", docseal::Value(row.role));
            d.set("byFp", docseal::Value(row.byFp));
            d.set("byUserId", docseal::Value(static_cast<int64_t>(row.byUserId)));
            d.set("at", docseal::Value(static_cast<int64_t>(row.at)));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::deleteRole(const QString& hub, const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "deleting a hub role", [&](mongocxx::database& db) {
        auto coll = db[kRoles];
        return docseal::deleteMany(coll, make_document(kvp("_id", memberId(hub, fp, userId))).view()).ok;
    });
}

bool HostStore::deleteRolesOf(const QString& hub, const QString& fp) {
    return withDb(pool_.get(), dbName_, "deleting a server's hub roles", [&](mongocxx::database& db) {
        auto coll = db[kRoles];
        return docseal::deleteMany(coll, make_document(kvp("hub", s(hub)), kvp("fp", s(fp))).view()).ok;
    });
}

std::vector<BanRow> HostStore::bans(const QString& hub, int limit, int offset) {
    std::vector<BanRow> out;
    withDb(pool_.get(), dbName_, "reading a hub's bans", [&](mongocxx::database& db) {
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        // Newest first, ties by id, so pages that follow each other neither repeat nor skip one.
        opts.sort(make_document(kvp("at", -1), kvp("_id", 1)));
        opts.skip(std::clamp(offset, 0, kMaxBans));
        opts.limit(std::clamp(limit, 1, kMaxBans));
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kBans].find(make_document(kvp("hub", s(hub))).view(), opts))
            if (docseal::verify(kBans, v)) out.push_back(banFrom(v));
        return true;
    });
    return out;
}

int HostStore::banCount(const QString& hub) {
    int64_t n = -1;
    withDb(pool_.get(), dbName_, "counting a hub's bans", [&](mongocxx::database& db) {
        n = db[kBans].count_documents(make_document(kvp("hub", s(hub))).view());
        return true;
    });
    return static_cast<int>(n);
}

std::optional<BanRow> HostStore::ban(const QString& hub, const QString& fp, uint64_t userId, bool* ok) {
    std::optional<BanRow> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading a hub ban", [&](mongocxx::database& db) {
        const auto v = db[kBans].find_one(make_document(kvp("_id", memberId(hub, fp, userId))).view());
        if (v && docseal::verify(kBans, v->view())) out = banFrom(v->view());
        return true;
    });
    if (ok) *ok = answered;
    return out;
}

std::optional<bool> HostStore::banned(const QString& hub, const QString& fp, uint64_t userId) {
    std::optional<bool> out;
    withDb(pool_.get(), dbName_, "reading a hub ban", [&](mongocxx::database& db) {
        const auto v = db[kBans].find_one(make_document(kvp("_id", memberId(hub, fp, userId))).view());
        out = v && docseal::verify(kBans, v->view());
        return true;
    });
    return out;
}

bool HostStore::putBan(const BanRow& row) {
    return withDb(pool_.get(), dbName_, "writing a hub ban", [&](mongocxx::database& db) {
        auto coll = db[kBans];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", memberId(row.hub, row.fp, row.userId))).view(),
                                                [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(row.hub));
            d.set("fp", docseal::Value(row.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(row.userId)));
            d.set("byFp", docseal::Value(row.byFp));
            d.set("byUserId", docseal::Value(static_cast<int64_t>(row.byUserId)));
            d.set("at", docseal::Value(static_cast<int64_t>(row.at)));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::deleteBansOf(const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "deleting an account's hub bans", [&](mongocxx::database& db) {
        auto coll = db[kBans];
        return docseal::deleteMany(coll, make_document(kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId))).view()).ok;
    });
}

bool HostStore::deleteBan(const QString& hub, const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "deleting a hub ban", [&](mongocxx::database& db) {
        auto coll = db[kBans];
        return docseal::deleteMany(coll, make_document(kvp("_id", memberId(hub, fp, userId))).view()).ok;
    });
}

int HostStore::modAct(const QString& hub, const QString& opId, const QByteArray& sig, qint64 at, bool keep) {
    int result = -2;
    const std::string id = s(hub) + s(opId);
    const std::string sigHash = payloadHash(sig).left(16).toHex().toStdString();
    withDb(pool_.get(), dbName_, "keeping a hub act's id", [&](mongocxx::database& db) {
        if (const auto v = db[kModActs].find_one(make_document(kvp("_id", id)).view())) {
            result = docseal::verify(kModActs, v->view()) && str(v->view(), "sig") == QString::fromStdString(sigHash) ? 0 : -1;
            return true;
        }
        if (!keep) {
            result = 1;
            return true;
        }
        if (!docseal::insertOne(db[kModActs], make_document(kvp("_id", id), kvp("hub", s(hub)), kvp("sig", sigHash),
                                                            kvp("at", static_cast<int64_t>(at))).view()))
            return false;
        result = 1;
        return true;
    });
    return result;
}

void HostStore::sweepModActs(qint64 before) {
    withDb(pool_.get(), dbName_, "dropping old hub act ids", [&](mongocxx::database& db) {
        auto coll = db[kModActs];
        return docseal::deleteMany(coll, make_document(kvp("at", make_document(kvp("$lt", static_cast<int64_t>(before))))).view()).ok;
    });
}

std::map<QString, std::vector<Reaction>> HostStore::reactions(const QString& hub, const std::vector<QString>& postIds) {
    std::map<QString, std::vector<Reaction>> out;
    if (postIds.empty()) return out;
    withDb(pool_.get(), dbName_, "reading hub reactions", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::array in;
        for (const QString& id : postIds) in.append(s(id));
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("time", 1)));
HUB_MONGO_OPTIONS_END
        // Only those on (a document from before "on" was kept counts as on): a reaction taken back is kept for its time alone.
        for (const auto& v : db[kReactions].find(make_document(kvp("hub", s(hub)), kvp("postId", make_document(kvp("$in", in))), kvp("on", make_document(kvp("$ne", false)))).view(), opts)) {
            if (!docseal::verify(kReactions, v)) continue;
            const Reaction r = reactionFrom(v);
            if (r.on) out[str(v, "postId")].push_back(r);
        }
        return true;
    });
    return out;
}

std::optional<Reaction> HostStore::reaction(const Post& post, const QString& fp, uint64_t userId, const QString& emoji, bool* failed) {
    std::optional<Reaction> out;
    *failed = !withDb(pool_.get(), dbName_, "reading a hub reaction", [&](mongocxx::database& db) {
        const auto v = db[kReactions].find_one(make_document(kvp("_id", reactionId(post, fp, userId, emoji))).view());
        if (v && docseal::verify(kReactions, v->view())) out = reactionFrom(v->view());
        return true;
    });
    return out;
}

bool HostStore::putReaction(const Post& post, const Reaction& r) {
    return withDb(pool_.get(), dbName_, "storing a hub reaction", [&](mongocxx::database& db) {
        auto coll = db[kReactions];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", reactionId(post, r.fp, r.userId, r.emoji))).view(),
                                                [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(post.hub));
            d.set("ch", docseal::Value(post.channel));
            d.set("seq", docseal::Value(static_cast<int64_t>(post.seq)));
            d.set("postId", docseal::Value(post.postId));
            d.set("emoji", docseal::Value(r.emoji));
            d.set("fp", docseal::Value(r.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(r.userId)));
            d.set("sig", docseal::Value(bsoncxx::types::bson_value::view(binary(r.sig))));
            d.set("time", docseal::Value(static_cast<int64_t>(r.time)));
            d.set("on", docseal::Value(r.on));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::deleteReactionsOn(const Post& post) {
    return withDb(pool_.get(), dbName_, "deleting a post's reactions", [&](mongocxx::database& db) {
        auto coll = db[kReactions];
        return docseal::deleteMany(coll, make_document(kvp("hub", s(post.hub)), kvp("postId", s(post.postId))).view()).ok;
    });
}

int HostStore::distinctEmoji(const Post& post) {
    int n = -1;
    withDb(pool_.get(), dbName_, "counting a post's emoji", [&](mongocxx::database& db) {
        std::set<std::string> seen;
        for (const auto& v : db[kReactions].find(make_document(kvp("hub", s(post.hub)), kvp("postId", s(post.postId)), kvp("on", make_document(kvp("$ne", false)))).view())) {
            if (!docseal::verify(kReactions, v) || !reactionFrom(v).on) continue;
            seen.insert(s(str(v, "emoji")));
            if (seen.size() > static_cast<std::size_t>(kMaxEmojiPerPost)) break;
        }
        n = static_cast<int>(seen.size());
        return true;
    });
    return n;
}

int HostStore::reactionDocsOf(const Post& post, const QString& fp, uint64_t userId) {
    int64_t n = -1;
    withDb(pool_.get(), dbName_, "counting a member's reactions on a post", [&](mongocxx::database& db) {
        n = db[kReactions].count_documents(make_document(kvp("hub", s(post.hub)), kvp("postId", s(post.postId)), kvp("fp", s(fp)),
                                                         kvp("userId", static_cast<int64_t>(userId))).view());
        return true;
    });
    return static_cast<int>(n);
}

void HostStore::sweepTakenBack(qint64 before) {
    withDb(pool_.get(), dbName_, "dropping old taken back hub reactions", [&](mongocxx::database& db) {
        auto coll = db[kReactions];
        return docseal::deleteMany(coll, make_document(kvp("on", false), kvp("time", make_document(kvp("$lt", static_cast<int64_t>(before))))).view()).ok;
    });
}

bool HostStore::deleteReactionsOf(const QString& hub, const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "deleting a hub member's reactions", [&](mongocxx::database& db) {
        auto coll = db[kReactions];
        return docseal::deleteMany(coll, make_document(kvp("hub", s(hub)), kvp("fp", s(fp)), kvp("userId", static_cast<int64_t>(userId))).view()).ok;
    });
}

// --- Moving a hub (protocol 68) ---------------------------------------------------------------------------

namespace {
    /** @brief One page of @p coll's documents of @p hub in id order after @p after; @p visit gets each that passes its seal. */
    template <typename Visit>
    bool pageOf(mongocxx::database& db, const char* coll, const QString& hub, const QString& after, int limit, QString* last, Visit visit) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)));
        if (!after.isEmpty()) filter.append(kvp("_id", make_document(kvp("$gt", s(after)))));
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.limit(std::clamp(limit, 1, 1000));
HUB_MONGO_OPTIONS_END
        last->clear();
        for (const auto& v : db[coll].find(filter.view(), opts)) {
            // The cursor moves past a document that fails its seal too: it is no part of the hub, here or anywhere.
            *last = QString::fromStdString(std::string(v["_id"].get_string().value));
            if (docseal::verify(coll, v)) visit(v);
        }
        return true;
    }

    MoveRow moveFrom(const bsoncxx::document::view& v) {
        MoveRow m;
        m.hub = QString::fromStdString(std::string(v["_id"].get_string().value));
        m.role = str(v, "role");
        m.peer = str(v, "peer");
        m.state = str(v, "state");
        m.by = str(v, "by");
        m.byFp = str(v, "byFp");
        m.byUserId = static_cast<uint64_t>(i64(v, "byUserId"));
        m.name = str(v, "name");
        m.description = str(v, "description");
        m.members = static_cast<int>(i64(v, "members"));
        m.posts = static_cast<int>(i64(v, "posts"));
        m.bytes = i64(v, "bytes");
        m.servers = str(v, "servers").split(QLatin1Char(','), Qt::SkipEmptyParts);
        m.unlinked = str(v, "unlinked").split(QLatin1Char(','), Qt::SkipEmptyParts);
        m.counts = QJsonDocument::fromJson(str(v, "counts").toUtf8()).object();
        m.done = i64(v, "done");
        m.total = i64(v, "total");
        m.startedAt = i64(v, "startedAt");
        m.moved = bin(v, "moved");
        return m;
    }
}

std::vector<MoveRow> HostStore::moves(bool* ok) {
    std::vector<MoveRow> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading the hub moves", [&](mongocxx::database& db) {
        for (const auto& v : db[kMoves].find({}))
            if (docseal::verify(kMoves, v)) out.push_back(moveFrom(v));
        return true;
    });
    if (ok) *ok = answered;
    return out;
}

bool HostStore::putMove(const MoveRow& m) {
    return withDb(pool_.get(), dbName_, "writing a hub move", [&](mongocxx::database& db) {
        auto coll = db[kMoves];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(m.hub))).view(), [&](docseal::Doc& d) {
            d.set("role", docseal::Value(m.role));
            d.set("peer", docseal::Value(m.peer));
            d.set("state", docseal::Value(m.state));
            d.set("by", docseal::Value(m.by));
            d.set("byFp", docseal::Value(m.byFp));
            d.set("byUserId", docseal::Value(static_cast<int64_t>(m.byUserId)));
            d.set("name", docseal::Value(m.name));
            d.set("description", docseal::Value(m.description));
            d.set("members", docseal::Value(static_cast<int64_t>(m.members)));
            d.set("posts", docseal::Value(static_cast<int64_t>(m.posts)));
            d.set("bytes", docseal::Value(static_cast<int64_t>(m.bytes)));
            d.set("servers", docseal::Value(m.servers.join(QLatin1Char(','))));
            d.set("unlinked", docseal::Value(m.unlinked.join(QLatin1Char(','))));
            d.set("counts", docseal::Value(QString::fromUtf8(QJsonDocument(m.counts).toJson(QJsonDocument::Compact))));
            d.set("done", docseal::Value(static_cast<int64_t>(m.done)));
            d.set("total", docseal::Value(static_cast<int64_t>(m.total)));
            d.set("startedAt", docseal::Value(static_cast<int64_t>(m.startedAt)));
            d.set("moved", docseal::Value(bsoncxx::types::bson_value::view(binary(m.moved))));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::deleteMove(const QString& hub) {
    return withDb(pool_.get(), dbName_, "deleting a hub move", [&](mongocxx::database& db) {
        auto coll = db[kMoves];
        return docseal::deleteMany(coll, make_document(kvp("_id", s(hub))).view()).ok;
    });
}

std::vector<Pointer> HostStore::pointers(bool* ok) {
    std::vector<Pointer> out;
    const bool answered = withDb(pool_.get(), dbName_, "reading the moved hubs' pointers", [&](mongocxx::database& db) {
        for (const auto& v : db[kPointers].find({}))
            if (docseal::verify(kPointers, v)) out.push_back(Pointer{ str(v, "oldFp"), str(v, "hub"), str(v, "newFp"), i64(v, "at") });
        return true;
    });
    if (ok) *ok = answered;
    return out;
}

bool HostStore::putPointer(const Pointer& p) {
    return withDb(pool_.get(), dbName_, "writing a moved hub's pointer", [&](mongocxx::database& db) {
        auto coll = db[kPointers];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(p.oldFp) + ":" + s(p.hub))).view(), [&](docseal::Doc& d) {
            d.set("oldFp", docseal::Value(p.oldFp));
            d.set("hub", docseal::Value(p.hub));
            d.set("newFp", docseal::Value(p.newFp));
            d.set("at", docseal::Value(static_cast<int64_t>(p.at)));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::deletePointer(const QString& oldFp, const QString& hub) {
    return withDb(pool_.get(), dbName_, "deleting a moved hub's pointer", [&](mongocxx::database& db) {
        auto coll = db[kPointers];
        return docseal::deleteMany(coll, make_document(kvp("_id", s(oldFp) + ":" + s(hub))).view()).ok;
    });
}

int HostStore::sweepPointers(qint64 before) {
    int gone = 0;
    withDb(pool_.get(), dbName_, "sweeping the moved hubs' pointers", [&](mongocxx::database& db) {
        auto coll = db[kPointers];
        gone = static_cast<int>(docseal::deleteMany(coll, make_document(kvp("at", make_document(kvp("$lt", static_cast<int64_t>(before))))).view()).changed);
        return true;
    });
    return gone;
}

std::optional<HubCounts> HostStore::counts(const QString& hub) {
    HubCounts c;
    const bool answered = withDb(pool_.get(), dbName_, "counting a hub", [&](mongocxx::database& db) {
        const auto inHub = make_document(kvp("hub", s(hub)));
        c.channels = db[kChannels].count_documents(inHub.view());
        c.servers = db[kServers].count_documents(inHub.view());
        c.cards = db[kCards].count_documents(inHub.view());
        c.members = db[kMembers].count_documents(inHub.view());
        c.roles = db[kRoles].count_documents(inHub.view());
        c.bans = db[kBans].count_documents(inHub.view());
        c.posts = db[kPosts].count_documents(make_document(kvp("hub", s(hub)), kvp("thread", bsoncxx::types::b_null{})).view());
        c.replies = db[kPosts].count_documents(make_document(kvp("hub", s(hub)), kvp("thread", make_document(kvp("$type", "string")))).view());
        c.pins = db[kPosts].count_documents(make_document(kvp("hub", s(hub)), kvp("pinned", true)).view());
        c.reactions = db[kReactions].count_documents(inHub.view());
        c.avatars = db[kAvatars].count_documents(inHub.view());
        return true;
    });
    if (!answered) return std::nullopt;
    return c;
}

qint64 HostStore::postCount(const QString& hub) {
    qint64 n = -1;
    withDb(pool_.get(), dbName_, "counting a hub's posts", [&](mongocxx::database& db) {
        n = db[kPosts].count_documents(make_document(kvp("hub", s(hub))).view());
        return true;
    });
    return n;
}

bool HostStore::cardsPage(const QString& hub, const QString& after, int limit, std::vector<Card>* out, QString* last) {
    return withDb(pool_.get(), dbName_, "reading a hub's cards for a move", [&](mongocxx::database& db) {
        return pageOf(db, kCards, hub, after, limit, last, [&](const bsoncxx::document::view& v) {
            if (const auto c = sub(v, "card")) out->push_back(cardFrom(*c));
        });
    });
}

bool HostStore::membersPage(const QString& hub, const QString& after, int limit, std::vector<Member>* out, QString* last) {
    return withDb(pool_.get(), dbName_, "reading a hub's members for a move", [&](mongocxx::database& db) {
        return pageOf(db, kMembers, hub, after, limit, last, [&](const bsoncxx::document::view& v) { out->push_back(memberFrom(v)); });
    });
}

bool HostStore::bansPage(const QString& hub, const QString& after, int limit, std::vector<BanRow>* out, QString* last) {
    return withDb(pool_.get(), dbName_, "reading a hub's bans for a move", [&](mongocxx::database& db) {
        return pageOf(db, kBans, hub, after, limit, last, [&](const bsoncxx::document::view& v) { out->push_back(banFrom(v)); });
    });
}

bool HostStore::postsPage(const QString& hub, const QString& after, int limit, std::vector<Post>* out, QString* last) {
    return withDb(pool_.get(), dbName_, "reading a hub's posts for a move", [&](mongocxx::database& db) {
        return pageOf(db, kPosts, hub, after, limit, last, [&](const bsoncxx::document::view& v) { out->push_back(postFrom(v)); });
    });
}

bool HostStore::reactionsPage(const QString& hub, const QString& after, int limit, std::vector<std::pair<QString, Reaction>>* out, QString* last) {
    return withDb(pool_.get(), dbName_, "reading a hub's reactions for a move", [&](mongocxx::database& db) {
        return pageOf(db, kReactions, hub, after, limit, last, [&](const bsoncxx::document::view& v) {
            out->emplace_back(str(v, "postId"), reactionFrom(v));
        });
    });
}

std::optional<AvatarDoc> HostStore::avatarFrom(const QString& hub, const QString& from, bool inclusive, bool* ok) {
    std::optional<AvatarDoc> out;
    *ok = withDb(pool_.get(), dbName_, "reading a hub's pictures for a move", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::document filter;
        filter.append(kvp("hub", s(hub)));
        if (!from.isEmpty()) filter.append(kvp("_id", make_document(kvp(std::string(inclusive ? "$gte" : "$gt"), s(from)))));
        mongocxx::options::find opts;
HUB_MONGO_OPTIONS_BEGIN
        opts.sort(make_document(kvp("_id", 1)));
        opts.limit(8);
HUB_MONGO_OPTIONS_END
        for (const auto& v : db[kAvatars].find(filter.view(), opts)) {
            if (!docseal::verify(kAvatars, v)) continue;
            AvatarDoc a;
            a.id = QString::fromStdString(std::string(v["_id"].get_string().value));
            a.fp = str(v, "fp");
            const QStringList parts = a.id.split(QLatin1Char(':'));
            a.userId = parts.size() >= 3 ? parts.at(2).toULongLong() : 0;
            a.hash = str(v, "hash");
            a.data = bin(v, "data");
            if (a.userId == 0 || a.data.isEmpty()) continue;
            out = a;
            break;
        }
        return true;
    });
    return out;
}

bool HostStore::createStaged(const Hub& hub) {
    return withDb(pool_.get(), dbName_, "staging a moved hub", [&](mongocxx::database& db) {
        auto coll = db[kHubs];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(hub.id))).view(), [&](docseal::Doc& d) {
            d.set("name", docseal::Value(hub.name));
            d.set("description", docseal::Value(hub.description));
            d.set("creator", docseal::Value(static_cast<int64_t>(hub.creator)));
            d.set("createdAt", docseal::Value(static_cast<int64_t>(hub.createdAt)));
            d.set("creatorFp", docseal::Value(hub.creatorFp));
            d.set("hosts", docseal::Value(QString::fromUtf8(QJsonDocument(hub.hosts).toJson(QJsonDocument::Compact))));
            d.set("staged", docseal::Value(true));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::openStaged(const QString& id, const QJsonArray& hosts) {
    return withDb(pool_.get(), dbName_, "opening a moved hub", [&](mongocxx::database& db) {
        auto coll = db[kHubs];
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(id))).view(), [&](docseal::Doc& d) {
            d.set("hosts", docseal::Value(QString::fromUtf8(QJsonDocument(hosts).toJson(QJsonDocument::Compact))));
            d.unset("staged");
            return true;
        });
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::setCreator(const QString& id, const QString& fp, uint64_t userId) {
    return withDb(pool_.get(), dbName_, "writing a hub's owner", [&](mongocxx::database& db) {
        auto coll = db[kHubs];
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(id))).view(), [&](docseal::Doc& d) {
            d.set("creator", docseal::Value(static_cast<int64_t>(userId)));
            d.set("creatorFp", docseal::Value(fp));
            return true;
        });
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

std::optional<bool> HostStore::channelHeldElsewhere(const QString& id, const QString& hub) {
    std::optional<bool> out;
    withDb(pool_.get(), dbName_, "checking a copied channel's id", [&](mongocxx::database& db) {
        const auto v = db[kChannels].find_one(make_document(kvp("_id", s(id))).view());
        out = v && str(v->view(), "hub") != hub;
        return true;
    });
    return out;
}

bool HostStore::importChannel(const QString& hub, const Channel& channel) {
    return withDb(pool_.get(), dbName_, "copying a hub's channel", [&](mongocxx::database& db) {
        auto coll = db[kChannels];
        docseal::WriteOptions options;
        options.upsert = true;
        // Found by id and hub: a channel of another hub with this id is never written over (the insert collides instead).
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", s(channel.id)), kvp("hub", s(hub))).view(), [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(hub));
            d.set("name", docseal::Value(channel.name));
            d.set("type", docseal::Value(channel.type));
            d.set("position", docseal::Value(static_cast<int64_t>(channel.position)));
            d.set("maxStreams", docseal::Value(static_cast<int64_t>(channel.maxStreams)));
            d.set("last", docseal::Value(static_cast<int64_t>(channel.last)));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::importCard(const QString& hub, const Card& card) {
    return withDb(pool_.get(), dbName_, "copying a hub card", [&](mongocxx::database& db) {
        auto coll = db[kCards];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto doc = cardDoc(card);
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", cardDocId(hub, card.fp, card.userId, card.signPub))).view(),
                                                [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(hub));
            d.set("fp", docseal::Value(card.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(card.userId)));
            d.set("card", docseal::Doc::from(doc.view()).root());
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::importMember(const Member& member) {
    return withDb(pool_.get(), dbName_, "copying a hub member", [&](mongocxx::database& db) {
        auto coll = db[kMembers];
        docseal::WriteOptions options;
        options.upsert = true;
        const auto card = cardDoc(member.card);
        const auto outcome = docseal::updateOne(coll, make_document(kvp("_id", memberId(member.hub, member.card.fp, member.card.userId))).view(),
                                                [&](docseal::Doc& d) {
            d.set("hub", docseal::Value(member.hub));
            d.set("fp", docseal::Value(member.card.fp));
            d.set("userId", docseal::Value(static_cast<int64_t>(member.card.userId)));
            d.set("card", docseal::Doc::from(card.view()).root());
            d.set("joinedAt", docseal::Value(static_cast<int64_t>(member.joinedAt)));
            d.set("left", docseal::Value(member.left));
            return true;
        }, options);
        return outcome == docseal::Outcome::Done || outcome == docseal::Outcome::Unchanged;
    });
}

bool HostStore::importPost(const Post& p) {
    const std::string id = postDocId(p.hub, p.postId);
    return withDb(pool_.get(), dbName_, "copying a hub post", [&](mongocxx::database& db) {
        bsoncxx::builder::basic::document doc;
        doc.append(kvp("_id", id), kvp("hub", s(p.hub)), kvp("ch", s(p.channel)), kvp("seq", static_cast<int64_t>(p.seq)),
                   kvp("postId", s(p.postId)), kvp("fp", s(p.fp)), kvp("userId", static_cast<int64_t>(p.userId)));
        if (!p.thread.isEmpty()) doc.append(kvp("thread", s(p.thread)));
        if (p.replySeq > 0)
            doc.append(kvp("replies", make_document(kvp("seq", static_cast<int64_t>(p.replySeq)), kvp("count", static_cast<int64_t>(p.replyCount)),
                                                    kvp("last", static_cast<int64_t>(p.replyLast)))));
        if (p.pinTime > 0) doc.append(kvp("pinTime", static_cast<int64_t>(p.pinTime)), kvp("pinSig", binary(p.pinSig)));

        if (p.deleted) {
            bsoncxx::builder::basic::document del;
            del.append(kvp("time", static_cast<int64_t>(p.delTime)), kvp("sig", binary(p.delSig)), kvp("signPub", binary(p.delSignPub)));
            if (!p.delHostFp.isEmpty()) del.append(kvp("host", s(p.delHostFp)));
            doc.append(kvp("del", del.extract()));
        } else if (p.removed) {
            bsoncxx::builder::basic::document removed;
            removed.append(kvp("time", static_cast<int64_t>(p.removedTime)), kvp("byFp", s(p.removedByFp)),
                           kvp("byUserId", static_cast<int64_t>(p.removedByUserId)), kvp("sig", binary(p.removedSig)),
                           kvp("signPub", binary(p.removedSignPub)));
            if (!p.removedHostFp.isEmpty()) removed.append(kvp("host", s(p.removedHostFp)));
            doc.append(kvp("removed", removed.extract()));
        } else {
            // Words sealed afresh under this server's keys, bound to the post as any post here.
            const auto text = sealedText(id, "text", p.text);
            doc.append(kvp("time", static_cast<int64_t>(p.time)), kvp("stored", static_cast<int64_t>(p.stored)), kvp("text", text.view()),
                       kvp("sig", binary(p.sig)), kvp("signPub", binary(p.signPub)));
            if (!p.hostFp.isEmpty()) doc.append(kvp("host", s(p.hostFp)));
            if (!p.files.empty()) doc.append(kvp("files", filesArray(p.files).view()["files"].get_value()));
            if (p.pinned) doc.append(kvp("pinned", true), kvp("pinnedAt", static_cast<int64_t>(p.pinnedAt)));
            if (p.edited) {
                const auto editText = sealedText(id, "edit.text", p.editText);
                bsoncxx::builder::basic::document edit;
                edit.append(kvp("time", static_cast<int64_t>(p.editTime)), kvp("text", editText.view()), kvp("sig", binary(p.editSig)),
                            kvp("signPub", binary(p.editSignPub)));
                if (!p.editFiles.empty()) edit.append(kvp("files", filesArray(p.editFiles).view()["files"].get_value()));
                if (!p.editHostFp.isEmpty()) edit.append(kvp("host", s(p.editHostFp)));
                doc.append(kvp("edit", edit.extract()));
            }
        }

        // A page asked again writes the same post again: the one there goes first.
        auto coll = db[kPosts];
        docseal::deleteMany(coll, make_document(kvp("_id", id)).view());
        return docseal::insertOne(coll, doc.view());
    });
}

bool HostStore::importAvatar(const QString& hub, const QString& fp, uint64_t userId, const QString& hash, const QByteArray& data, bool banner) {
    return withDb(pool_.get(), dbName_, "copying a hub member's picture", [&](mongocxx::database& db) {
        auto coll = db[kAvatars];
        return putPicture(coll, memberId(hub, fp, userId) + (banner ? ":banner" : ""), hub, fp, hash, data);
    });
}

// --- LocalStore -----------------------------------------------------------------------------------------

namespace {
    const QString kTaken = QStringLiteral("plexus_hubs");
    const QString kLocalMembers = QStringLiteral("plexus_hub_members");

    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    template <typename Body>
    bool inTransaction(UserDatabase& pool, const char* what, Body body) {
        try {
            auto guard = pool.acquire();
            QSqlDatabase& db = guard.db();
            if (!db.transaction()) {
                qWarning() << "plexus hub:" << what << "- no transaction:" << db.lastError().text();
                return false;
            }
            if (!body(db) || !db.commit()) {
                db.rollback();
                return false;
            }
            return true;
        } catch (const std::exception& e) {
            qWarning() << "plexus hub:" << what << "failed:" << e.what();
            return false;
        }
    }

    template <typename Body>
    bool reading(UserDatabase& pool, const char* what, Body body) {
        try {
            auto guard = pool.acquire();
            return body(guard.db());
        } catch (const std::exception& e) {
            qWarning() << "plexus hub:" << what << "failed:" << e.what();
            return false;
        }
    }

    bool exec(QSqlQuery& q, const char* what) {
        if (q.exec()) return true;
        qWarning() << "plexus hub:" << what << "failed:" << q.lastError().text();
        return false;
    }

    Taken takenFrom(const QSqlQuery& q) {
        Taken t;
        t.linkId = q.value(QStringLiteral("link_id")).toULongLong();
        t.hub = q.value(QStringLiteral("hub_id")).toString();
        t.state = q.value(QStringLiteral("state")).toString();
        t.name = q.value(QStringLiteral("name")).toString();
        t.description = q.value(QStringLiteral("description")).toString();
        t.servers = q.value(QStringLiteral("servers")).toInt();
        t.members = q.value(QStringLiteral("members")).toInt();
        t.channels = QJsonDocument::fromJson(q.value(QStringLiteral("channels")).toByteArray()).array();
        t.mayJoin = q.value(QStringLiteral("may_join")).toInt() != 0;
        t.invitedAt = q.value(QStringLiteral("invited_at")).toLongLong();
        t.updatedAt = q.value(QStringLiteral("updated_at")).toLongLong();
        t.cardKeys = q.value(QStringLiteral("card_keys")).toString();
        return t;
    }

    LocalMember localMemberFrom(const QSqlQuery& q) {
        LocalMember m;
        m.linkId = q.value(QStringLiteral("link_id")).toULongLong();
        m.hub = q.value(QStringLiteral("hub_id")).toString();
        m.userId = q.value(QStringLiteral("user_id")).toULongLong();
        m.state = q.value(QStringLiteral("state")).toString();
        m.at = q.value(QStringLiteral("at")).toLongLong();
        m.signPub = q.value(QStringLiteral("sign_pub")).toByteArray();
        return m;
    }

    QVariantMap takenKey(quint64 linkId, const QString& hub) {
        return { { QStringLiteral(":seal_k"), u64(linkId) }, { QStringLiteral(":seal_h"), hub } };
    }
}

std::vector<Taken> LocalStore::taken() {
    std::vector<Taken> out;
    reading(db_, "reading the hubs taken part in", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_hubs ORDER BY invited_at LIMIT 1000").arg(rowseal::selectList(kTaken)));
        if (!exec(q, "reading the hubs taken part in")) return false;
        while (q.next())
            if (rowseal::verify(kTaken, q.record())) out.push_back(takenFrom(q));
        return true;
    });
    return out;
}

std::optional<Taken> LocalStore::taken(quint64 linkId, const QString& hub) {
    std::optional<Taken> out;
    reading(db_, "reading a hub taken part in", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_hubs WHERE link_id = :k AND hub_id = :h LIMIT 1").arg(rowseal::selectList(kTaken)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":h"), hub);
        if (!exec(q, "reading a hub taken part in")) return false;
        if (q.next() && rowseal::verify(kTaken, q.record())) out = takenFrom(q);
        return true;
    });
    return out;
}

bool LocalStore::putTaken(const Taken& t) {
    return inTransaction(db_, "writing a hub taken part in", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "INSERT INTO plexus_hubs (link_id, hub_id, state, name, description, servers, members, channels, may_join, invited_at, updated_at, "
            "card_keys) VALUES (:k, :h, :state, :name, :description, :servers, :members, :channels, :may, :invited, :updated, :keys) "
            "ON DUPLICATE KEY UPDATE state = VALUES(state), name = VALUES(name), description = VALUES(description), "
            "servers = VALUES(servers), members = VALUES(members), channels = VALUES(channels), may_join = VALUES(may_join), "
            "invited_at = VALUES(invited_at), updated_at = VALUES(updated_at), card_keys = VALUES(card_keys)"));
        q.bindValue(QStringLiteral(":keys"), t.cardKeys.isEmpty() ? QStringLiteral("") : t.cardKeys);
        q.bindValue(QStringLiteral(":k"), u64(t.linkId));
        q.bindValue(QStringLiteral(":h"), t.hub);
        q.bindValue(QStringLiteral(":state"), t.state);
        q.bindValue(QStringLiteral(":name"), t.name);
        q.bindValue(QStringLiteral(":description"), t.description.isNull() ? QStringLiteral("") : t.description);
        q.bindValue(QStringLiteral(":servers"), t.servers);
        q.bindValue(QStringLiteral(":members"), t.members);
        q.bindValue(QStringLiteral(":channels"), QString::fromUtf8(QJsonDocument(t.channels).toJson(QJsonDocument::Compact)));
        q.bindValue(QStringLiteral(":may"), t.mayJoin ? 1 : 0);
        q.bindValue(QStringLiteral(":invited"), u64(static_cast<quint64>(std::max<qint64>(0, t.invitedAt))));
        q.bindValue(QStringLiteral(":updated"), u64(static_cast<quint64>(QDateTime::currentMSecsSinceEpoch())));
        if (!exec(q, "writing a hub taken part in")) return false;
        return rowseal::reseal(db, kTaken, QStringLiteral("link_id = :seal_k AND hub_id = :seal_h"), takenKey(t.linkId, t.hub));
    });
}

bool LocalStore::dropTaken(quint64 linkId, const QString& hub) {
    return inTransaction(db_, "dropping a hub taken part in", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kTaken, QStringLiteral("link_id = :k AND hub_id = :h"),
                                   { { QStringLiteral(":k"), u64(linkId) }, { QStringLiteral(":h"), hub } });
    });
}

int LocalStore::countTaken() {
    int n = -1;
    reading(db_, "counting the hubs taken part in", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT COUNT(*) FROM plexus_hubs WHERE state = 'member'")) || !q.next()) return false;
        n = q.value(0).toInt();
        return true;
    });
    return n;
}

int LocalStore::countInvites(quint64 linkId) {
    int n = -1;
    reading(db_, "counting a link's hub invites", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COUNT(*) FROM plexus_hubs WHERE link_id = :k AND state = 'invited'"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        if (!q.exec() || !q.next()) return false;
        n = q.value(0).toInt();
        return true;
    });
    return n;
}

std::vector<LocalMember> LocalStore::members(quint64 linkId, const QString& hub) {
    std::vector<LocalMember> out;
    reading(db_, "reading a hub's local members", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_hub_members WHERE link_id = :k AND hub_id = :h LIMIT 100000")
                      .arg(rowseal::selectList(kLocalMembers)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":h"), hub);
        if (!exec(q, "reading a hub's local members")) return false;
        while (q.next())
            if (rowseal::verify(kLocalMembers, q.record())) out.push_back(localMemberFrom(q));
        return true;
    });
    return out;
}

std::optional<LocalMember> LocalStore::member(quint64 linkId, const QString& hub, uint64_t userId) {
    std::optional<LocalMember> out;
    reading(db_, "reading a hub's local member", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_hub_members WHERE link_id = :k AND hub_id = :h AND user_id = :u LIMIT 1")
                      .arg(rowseal::selectList(kLocalMembers)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":h"), hub);
        q.bindValue(QStringLiteral(":u"), u64(userId));
        if (!exec(q, "reading a hub's local member")) return false;
        if (q.next() && rowseal::verify(kLocalMembers, q.record())) out = localMemberFrom(q);
        return true;
    });
    return out;
}

bool LocalStore::putMember(const LocalMember& m) {
    return inTransaction(db_, "writing a hub's local member", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_hub_members (link_id, hub_id, user_id, state, at, sign_pub) "
                                 "VALUES (:k, :h, :u, :state, :at, :pub) "
                                 "ON DUPLICATE KEY UPDATE state = VALUES(state), at = VALUES(at), sign_pub = VALUES(sign_pub)"));
        q.bindValue(QStringLiteral(":pub"), m.signPub.isEmpty() ? QVariant(QMetaType::fromType<QByteArray>()) : QVariant(m.signPub));
        q.bindValue(QStringLiteral(":k"), u64(m.linkId));
        q.bindValue(QStringLiteral(":h"), m.hub);
        q.bindValue(QStringLiteral(":u"), u64(m.userId));
        q.bindValue(QStringLiteral(":state"), m.state);
        q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(std::max<qint64>(0, m.at))));
        if (!exec(q, "writing a hub's local member")) return false;
        return rowseal::reseal(db, kLocalMembers, QStringLiteral("link_id = :seal_k AND hub_id = :seal_h AND user_id = :seal_u"),
                               { { QStringLiteral(":seal_k"), u64(m.linkId) }, { QStringLiteral(":seal_h"), m.hub },
                                 { QStringLiteral(":seal_u"), u64(m.userId) } });
    });
}

bool LocalStore::dropMember(quint64 linkId, const QString& hub, uint64_t userId) {
    return inTransaction(db_, "dropping a hub's local member", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kLocalMembers, QStringLiteral("link_id = :k AND hub_id = :h AND user_id = :u"),
                                   { { QStringLiteral(":k"), u64(linkId) }, { QStringLiteral(":h"), hub }, { QStringLiteral(":u"), u64(userId) } });
    });
}

std::vector<LocalMember> LocalStore::membershipsOf(uint64_t userId) {
    std::vector<LocalMember> out;
    reading(db_, "reading a member's hubs", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_hub_members WHERE user_id = :u LIMIT 1000").arg(rowseal::selectList(kLocalMembers)));
        q.bindValue(QStringLiteral(":u"), u64(userId));
        if (!exec(q, "reading a member's hubs")) return false;
        while (q.next())
            if (rowseal::verify(kLocalMembers, q.record())) out.push_back(localMemberFrom(q));
        return true;
    });
    return out;
}

}
