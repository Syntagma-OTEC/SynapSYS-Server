#include "DocSeal.h"

#include "FieldCipher.h"
#include "IntegrityAnchor.h"
#include "ServerKey.h"

#include <sodium.h>

#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/builder/basic/kvp.hpp>
#include <bsoncxx/builder/core.hpp>
#include <bsoncxx/oid.hpp>
#include <bsoncxx/types.hpp>
#include <mongocxx/exception/operation_exception.hpp>
#include <mongocxx/model/update_one.hpp>
#include <mongocxx/model/write.hpp>
#include <mongocxx/options/bulk_write.hpp>
#include <mongocxx/options/find.hpp>

#include <QDebug>
#include <QSet>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services::docseal {

using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;

namespace {
    /** @brief crypto_kdf context of the seal's key, as RowSeal's; a subkey of its own. */
    constexpr char kContext[crypto_kdf_CONTEXTBYTES + 1] = "SynInteg";
    constexpr uint64_t kDocSubkey = 2;
    constexpr int kMaxAttempts = 32;

    /**
     * @struct Policy
     * @brief What of a collection's documents is outside the seal (loose) or in it by a hash (hashed).
     */
    struct Policy {
        std::set<std::string> loose;   ///< Counters and caches the server rebuilds, written on hot paths.
        std::set<std::string> hashed;  ///< Large fields: in the seal by their hash in `_h`, so a read may leave them out.
    };

    /** @brief Every sealed collection; "messages" stands for the name MSG_DB_COLL gives it. */
    const std::map<std::string, Policy>& policies() {
        static const std::map<std::string, Policy> all{
            { "messages",             { {}, { "content" } } },
            { "meta",                 { {}, {} } },
            { "categories",           { {}, {} } },
            { "channels",             { {}, {} } },
            // The audience (private, roles, members, createdBy) is sealed; who follows only narrows it.
            { "threads",              { { "messageCount", "lastActivity", "followers" }, { "name" } } },
            { "cards",                { {}, { "spec" } } },
            { "card_answers",         { {}, { "answers" } } },
            { "rules",                { {}, { "content", "history" } } },
            { "rule_agreements",      { {}, {} } },
            { "forum_posts",          { { "replies", "lastActivity" }, { "content" } } },
            { "forum_answers",        { {}, {} } },
            { "forum_settings",       { {}, { "content" } } },
            { "doc_pages",            { {}, { "title", "content" } } },
            { "doc_versions",         { {}, { "title", "content" } } },
            { "doc_templates",        { {}, { "title", "content" } } },
            { "doc_comments",         { {}, { "content" } } },
            { "list_items",           { {}, { "title", "content", "activity" } } },
            { "list_settings",        { {}, { "content" } } },
            { "list_templates",       { {}, { "content" } } },
            { "post_acks",            { {}, {} } },
            { "scheduled_posts",      { {}, { "content" } } },
            { "events",               { {}, { "title", "content", "spec" } } },
            { "event_rsvps",          { {}, { "answers" } } },
            { "sched_polls",          { {}, { "title" } } },
            { "sched_answers",        { {}, { "free" } } },
            { "reflexes",             { {}, { "sealed", "persona", "picture", "pauseReason", "pauseArgs", "runs" } } },
            { "reflex_waits",         { {}, {} } },
            { "reflex_runs",          { {}, { "data" } } },
            { "reflex_versions",      { {}, { "data" } } },
            { "reflex_runs_waiting",  { {}, { "data" } } },
            { "reflex_values",        { {}, { "data" } } },
            { "reflex_value_entries", { {}, { "data" } } },
            { "reflex_posts",         { {}, { "data", "decided" } } },
            { "reflex_undo",          { {}, { "data" } } },
            { "reflex_post_defs",     { {}, { "data" } } },
            { "reflex_channels",      { {}, { "data" } } },
            { "attachments",          { {}, {} } },
            { "attachment_uses",      { {}, {} } },
            // Plexus Hubs this server hosts (17g-5); post texts are sealed (ContentCipher.h) and in the seal by their hash.
            { "hubs",                 { {}, {} } },
            { "hub_servers",          { {}, {} } },
            { "hub_members",          { {}, {} } },
            { "hub_channels",         { {}, {} } },
            { "hub_posts",            { {}, { "text", "edit" } } },
            { "hub_reactions",        { {}, {} } },
            { "hub_avatars",          { {}, { "data" } } },
            { "hub_cards",            { {}, {} } },
            // Protocol 65: roles, bans and the opIds of acts on hubs (kept nine days against replays).
            { "hub_roles",            { {}, {} } },
            { "hub_bans",             { {}, {} } },
            { "hub_modacts",          { {}, {} } },
            // Protocol 68: moves of hubs (both ends) and where a moved hub went (30 days).
            { "hub_moves",            { {}, {} } },
            { "hub_pointers",         { {}, {} } },
        };
        return all;
    }

    std::shared_mutex g_nameMutex;
    std::string g_messages = "messages";

    /** @brief The policy of @p collection by its name on this server, or null if it is not sealed. */
    const Policy* policyOf(std::string_view collection) {
        std::string logical(collection);
        {
            std::shared_lock<std::shared_mutex> lock(g_nameMutex);
            if (logical == g_messages) logical = "messages";
            else if (logical == "messages") return nullptr;  // another collection of that name, if MSG_DB_COLL moved it
        }
        const auto it = policies().find(logical);
        return it == policies().end() ? nullptr : &it->second;
    }

    /** @brief The key, derived once at start; null before prepareKeys(). */
    struct Key {
        std::shared_mutex mutex;
        unsigned char* bytes = nullptr;
        bool wiped = false;
    };
    Key& key() { static Key k; return k; }

    std::atomic<int> g_failures{0};
    std::mutex g_reportMutex;
    QSet<QString> g_reported;
    QStringList g_firstReported;

    bool firstReport(const QString& id) {
        std::lock_guard<std::mutex> lock(g_reportMutex);
        if (g_reported.size() > 10000 || g_reported.contains(id)) return false;
        g_reported.insert(id);
        if (g_firstReported.size() < 20) g_firstReported << id;
        return true;
    }

    void putU32(std::string& out, uint32_t n) {
        for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<char>((n >> shift) & 0xff));
    }
    void putI64(std::string& out, int64_t n) {
        const auto u = static_cast<uint64_t>(n);
        for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<char>((u >> shift) & 0xff));
    }
    void putBytes(std::string& out, const void* data, size_t size) {
        putU32(out, static_cast<uint32_t>(size));
        out.append(static_cast<const char*>(data), size);
    }

    /** @brief A document's id as a log line names it: never its other fields. */
    QString idText(const Value* id) {
        if (!id) return QStringLiteral("?");
        const auto v = id->scalar();
        switch (v.type()) {
            case bsoncxx::type::k_int64:  return QString::number(v.get_int64().value);
            case bsoncxx::type::k_int32:  return QString::number(v.get_int32().value);
            case bsoncxx::type::k_string: return QString::fromUtf8(v.get_string().value.data(), qsizetype(v.get_string().value.size()));
            case bsoncxx::type::k_oid:    return QString::fromStdString(v.get_oid().value.to_string());
            default:                      return QStringLiteral("?");
        }
    }

    QString nameOf(std::string_view collection, const Doc& doc) {
        return QString::fromUtf8(collection.data(), qsizetype(collection.size())) + QLatin1Char('[')
             + idText(doc.root().field("_id")) + QLatin1Char(']');
    }

    std::string blake(const std::string& bytes) {
        std::string out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), nullptr, 0);
        return out;
    }

    Value binaryValue(const std::string& bytes) {
        bsoncxx::types::b_binary b{ bsoncxx::binary_sub_type::k_binary, static_cast<uint32_t>(bytes.size()),
                                    reinterpret_cast<const uint8_t*>(bytes.data()) };
        return Value(bsoncxx::types::bson_value::view{ b });
    }

    std::string binaryOf(const Value* v) {
        if (!v || v->kind() != Value::Kind::Scalar) return {};
        const auto s = v->scalar();
        if (s.type() != bsoncxx::type::k_binary) return {};
        return std::string(reinterpret_cast<const char*>(s.get_binary().bytes), s.get_binary().size);
    }

    /** @brief A document's `_id` as the anchor names it: the BSON of {_id: ...}, which finds it again. */
    std::string idKey(const Value& id) {
        Doc d;
        d.root().setField("_id", id);
        const auto b = d.toBson();
        return std::string(reinterpret_cast<const char*>(b.view().data()), b.view().length());
    }

    /** @brief The channel a document is in, by its channelId (text in messages, a number elsewhere); empty if none. */
    std::string bucketOf(const Doc& d) {
        const Value* c = d.root().field("channelId");
        if (!c || c->kind() != Value::Kind::Scalar) return {};
        switch (c->scalar().type()) {
            case bsoncxx::type::k_string: return c->toString();
            case bsoncxx::type::k_int32:
            case bsoncxx::type::k_int64:  return std::to_string(c->toInt());
            default:                      return {};
        }
    }

    std::string sealOf(const Doc& d) { return binaryOf(d.root().field(kSeal)); }

    /**
     * @brief Tells the anchor whether a journaled write was written, when it goes out of scope.
     *
     * Declared after the WriteGuard, so it speaks before the guard goes; a
     * write that threw counts as not written.
     */
    struct Said {
        std::vector<uint64_t> seqs;
        bool written = false;
        ~Said() { if (!seqs.empty()) anchor::outcome(seqs, written); }
    };

    /** @brief A write into a part the scrub found changed behind the server's back is refused. */
    bool refusedReadOnly(const std::string& collection, const std::string& bucket) {
        if (!anchor::mongoReadOnly(collection, bucket)) return false;
        qWarning().noquote() << "docseal:" << (bucket.empty() ? QStringLiteral("collection %1").arg(QString::fromStdString(collection))
                                                             : QStringLiteral("channel %1").arg(QString::fromStdString(bucket)))
                             << "is read-only until the operator accepts it; the write is refused";
        return true;
    }

    /** @brief The `_h` a document should carry under @p hashed: each hashed field present, by its hash. */
    Value hashesOf(const Doc& doc, const std::set<std::string>& hashed) {
        Value h = Value::document();
        for (const std::string& name : hashed) {
            const Value* v = doc.root().field(name);
            if (!v) continue;
            std::string bytes;
            detail::canonical(*v, bytes);
            h.setField(name, binaryValue(blake(bytes)));
        }
        return h;
    }

    /** @brief Gives @p doc its `_h` and `_m` for the `_v` it already carries. */
    bool seal(const std::string& collection, Doc& doc, const Policy& policy) {
        doc.root().setField(kHashes, hashesOf(doc, policy.hashed));
        doc.root().removeField(kSeal);
        const std::string m = detail::mac(detail::sealInput(collection, doc, policy.loose, policy.hashed));
        if (m.empty()) return false;
        doc.root().setField(kSeal, binaryValue(m));
        return true;
    }

    /** @brief Whether a document holds a key twice anywhere: readers would disagree about which one counts. */
    bool hasDuplicateKeys(const Value& v) {
        if (v.isArray()) {
            for (const Value& item : v.items())
                if (hasDuplicateKeys(item)) return true;
            return false;
        }
        if (!v.isDocument()) return false;
        std::set<std::string_view> seen;
        for (const auto& [name, value] : v.fields())
            if (!seen.insert(name).second || hasDuplicateKeys(value)) return true;
        return false;
    }

    bool haveKey() {
        std::shared_lock<std::shared_mutex> lock(key().mutex);
        return !key().wiped;
    }

    /** @brief verify() under given lists; @p log reports a failure. */
    bool holds(std::string_view collection, const Doc& doc, const std::set<std::string>& loose,
               const std::set<std::string>& hashed, const std::set<std::string>& projectedAway, bool log) {
        bool ok = true;
        const std::string stored = binaryOf(doc.root().field(kSeal));
        const Value* version = doc.root().field(kVersion);
        const Value* h = doc.root().field(kHashes);
        if (stored.size() != crypto_generichash_BYTES || !version || !h || !h->isDocument() || hasDuplicateKeys(doc.root())) ok = false;

        // Each hashed field there matches its hash; one left out was left out on purpose.
        if (ok) {
            for (const auto& [name, value] : h->fields())
                if (!hashed.count(name)) ok = false;
            for (const std::string& name : hashed) {
                const Value* v = doc.root().field(name);
                const Value* want = h->field(name);
                if (v) {
                    std::string bytes;
                    detail::canonical(*v, bytes);
                    const std::string got = blake(bytes);
                    const std::string w = binaryOf(want);
                    if (w.size() != got.size() || sodium_memcmp(w.data(), got.data(), got.size()) != 0) ok = false;
                } else if (want && !projectedAway.count(name)) {
                    ok = false;
                }
            }
        }
        if (ok) {
            const std::string m = detail::mac(detail::sealInput(std::string(collection), doc, loose, hashed));
            ok = m.size() == stored.size() && sodium_memcmp(m.data(), stored.data(), m.size()) == 0;
        }
        // Once per document, and not at all once Second Apoptosis took the key: then nothing holds.
        if (!ok && log && haveKey()) {
            const QString name = nameOf(collection, doc);
            if (firstReport(name)) {
                g_failures.fetch_add(1, std::memory_order_relaxed);
                qWarning().noquote() << "[INTEGRITY]" << name << "does not carry the seal this server gives it; it is ignored";
            }
        }
        return ok;
    }

    /** @brief Splits a dotted path; an empty part makes it invalid. */
    std::vector<std::string> split(std::string_view path) {
        std::vector<std::string> parts;
        size_t start = 0;
        while (true) {
            const size_t dot = path.find('.', start);
            parts.emplace_back(path.substr(start, dot == std::string_view::npos ? std::string_view::npos : dot - start));
            if (dot == std::string_view::npos) break;
            start = dot + 1;
        }
        return parts;
    }

    bool isIndex(const std::string& part, size_t* index) {
        if (part.empty() || part.size() > 9) return false;
        for (char c : part)
            if (c < '0' || c > '9') return false;
        *index = static_cast<size_t>(std::stoul(part));
        return true;
    }

    /** @brief The value at @p parts, creating documents on the way if @p create. */
    Value* walk(Value& root, const std::vector<std::string>& parts, bool create) {
        Value* at = &root;
        for (const std::string& part : parts) {
            if (part.empty() || part[0] == '$') return nullptr;
            size_t index = 0;
            if (at->isArray()) {
                if (!isIndex(part, &index)) return nullptr;
                if (index >= at->items().size()) {
                    if (!create) return nullptr;
                    while (at->items().size() <= index) at->items().emplace_back();
                }
                at = &at->items()[index];
                continue;
            }
            if (!at->isDocument()) {
                if (!create || !at->isNull()) return nullptr;
                *at = Value::document();
            }
            Value* next = at->field(part);
            if (!next) {
                if (!create) return nullptr;
                at->setField(part, Value());
                next = at->field(part);
            }
            at = next;
        }
        return at;
    }

    /** @brief The document an exception from mongocxx would have left: a duplicate key is worth trying again. */
    bool duplicateKey(const mongocxx::operation_exception& e) {
        return e.code().value() == 11000 || e.code().value() == 11001;
    }

    std::string collectionName(mongocxx::collection& coll) { return std::string(coll.name()); }

    /**
     * @brief Waits a little, longer each time, before a write tries again.
     *
     * Several writers on one document (votes on a poll, reactions on a
     * message) each try again after the one that got in: spread out at
     * random, they stop meeting each other.
     */
    void backOff(int attempt) {
        const uint32_t ceilingUs = 200u << std::min(attempt, 6);  // 0.4 ms up to 12.8 ms
        ::usleep(randombytes_uniform(ceilingUs) + 50);
    }

    /**
     * @brief The fields of @p after that differ from @p before, as an update; nothing if they are alike.
     *
     * Top-level fields only, whole: a write that changed one reaction sets the
     * reactions again, on the `_v` it read, so no other write is lost.
     */
    bool buildUpdate(const Doc& before, const Doc& after, bsoncxx::builder::core& set, bsoncxx::builder::core& unset,
                     bool* anySet, bool* anyUnset, bool* sealedChanged, const std::set<std::string>& loose) {
        *anySet = *anyUnset = *sealedChanged = false;
        for (const auto& [name, value] : after.root().fields()) {
            if (name == kSeal || name == kHashes || name == kVersion || name == "_id") continue;
            const Value* old = before.root().field(name);
            if (old && *old == value) continue;
            set.key_owned(name);
            Doc one;
            one.root().setField("v", value);
            const auto tmp = one.toBson();
            set.append(tmp.view()["v"].get_value());
            *anySet = true;
            if (!loose.count(name)) *sealedChanged = true;
        }
        for (const auto& [name, value] : before.root().fields()) {
            if (name == kSeal || name == kHashes || name == kVersion || name == "_id") continue;
            if (after.root().field(name)) continue;
            unset.key_owned(name);
            unset.append("");
            *anyUnset = true;
            if (!loose.count(name)) *sealedChanged = true;
        }
        return *anySet || *anyUnset;
    }
}

// ----------------------------------------------------------------------
// Value
// ----------------------------------------------------------------------

Value::Value() : scalar_(bsoncxx::types::bson_value::value(nullptr)) {}
Value::Value(const bsoncxx::types::bson_value::view& scalar) {
    *this = fromView(scalar);
}
Value::Value(int64_t v) : scalar_(bsoncxx::types::bson_value::value(bsoncxx::types::b_int64{ v })) {}
Value::Value(int v) : Value(static_cast<int64_t>(v)) {}
Value::Value(bool v) : scalar_(bsoncxx::types::bson_value::value(bsoncxx::types::b_bool{ v })) {}
Value::Value(double v) : scalar_(bsoncxx::types::bson_value::value(bsoncxx::types::b_double{ v })) {}
Value::Value(const char* v) : scalar_(bsoncxx::types::bson_value::value(std::string(v))) {}
Value::Value(const std::string& v) : scalar_(bsoncxx::types::bson_value::value(v)) {}
Value::Value(const QString& v) : Value(v.toStdString()) {}

Value Value::date(int64_t msSinceEpoch) {
    Value out;
    out.scalar_ = bsoncxx::types::bson_value::value(bsoncxx::types::b_date{ std::chrono::milliseconds(msSinceEpoch) });
    return out;
}

Value Value::document() {
    Value out;
    out.kind_ = Kind::Document;
    out.scalar_.reset();
    return out;
}

Value Value::array() {
    Value out;
    out.kind_ = Kind::Array;
    out.scalar_.reset();
    return out;
}

Value Value::fromView(const bsoncxx::types::bson_value::view& v) {
    if (v.type() == bsoncxx::type::k_document) {
        Value out = document();
        for (const auto& e : v.get_document().value) out.fields_.emplace_back(std::string(e.key()), fromView(e.get_value()));
        return out;
    }
    if (v.type() == bsoncxx::type::k_array) {
        Value out = array();
        for (const auto& e : v.get_array().value) out.items_.push_back(fromView(e.get_value()));
        return out;
    }
    Value out;
    out.scalar_ = bsoncxx::types::bson_value::value(v);
    return out;
}

bool Value::isNull() const {
    return kind_ == Kind::Scalar && scalar_ && (scalar_->view().type() == bsoncxx::type::k_null
                                                || scalar_->view().type() == bsoncxx::type::k_undefined);
}

bsoncxx::types::bson_value::view Value::scalar() const {
    static const bsoncxx::types::bson_value::value null(nullptr);
    return kind_ == Kind::Scalar && scalar_ ? scalar_->view() : null.view();
}

int64_t Value::toInt(int64_t fallback) const {
    const auto v = scalar();
    switch (v.type()) {
        case bsoncxx::type::k_int32:  return v.get_int32().value;
        case bsoncxx::type::k_int64:  return v.get_int64().value;
        case bsoncxx::type::k_double: return static_cast<int64_t>(v.get_double().value);
        default:                      return fallback;
    }
}

std::string Value::toString() const {
    const auto v = scalar();
    return v.type() == bsoncxx::type::k_string ? std::string(v.get_string().value) : std::string();
}

bool Value::toBool(bool fallback) const {
    const auto v = scalar();
    return v.type() == bsoncxx::type::k_bool ? v.get_bool().value : fallback;
}

Value* Value::field(std::string_view key) {
    for (auto& [name, value] : fields_)
        if (name == key) return &value;
    return nullptr;
}

const Value* Value::field(std::string_view key) const {
    for (const auto& [name, value] : fields_)
        if (name == key) return &value;
    return nullptr;
}

void Value::setField(std::string_view key, Value v) {
    if (Value* at = field(key)) {
        *at = std::move(v);
        return;
    }
    fields_.emplace_back(std::string(key), std::move(v));
}

bool Value::removeField(std::string_view key) {
    for (auto it = fields_.begin(); it != fields_.end(); ++it) {
        if (it->first != key) continue;
        fields_.erase(it);
        return true;
    }
    return false;
}

bool Value::operator==(const Value& other) const {
    std::string a, b;
    detail::canonical(*this, a);
    detail::canonical(other, b);
    return a == b;
}

// ----------------------------------------------------------------------
// Doc
// ----------------------------------------------------------------------

Doc Doc::from(const bsoncxx::document::view& view) {
    Doc d;
    for (const auto& e : view) d.root_.fields().emplace_back(std::string(e.key()), Value::fromView(e.get_value()));
    return d;
}

namespace {
    void appendValue(bsoncxx::builder::core& b, const Value& v) {
        switch (v.kind()) {
            case Value::Kind::Document:
                b.open_document();
                for (const auto& [name, value] : v.fields()) {
                    b.key_owned(name);
                    appendValue(b, value);
                }
                b.close_document();
                break;
            case Value::Kind::Array:
                b.open_array();
                for (const Value& item : v.items()) appendValue(b, item);
                b.close_array();
                break;
            case Value::Kind::Scalar: {
                // An empty string or binary copied into a bson value has no
                // data pointer, and the C driver writes a string without one
                // as null: given one, it stays what was sealed.
                const auto s = v.scalar();
                static const uint8_t none = 0;
                if (s.type() == bsoncxx::type::k_string && s.get_string().value.empty())
                    b.append(bsoncxx::types::b_string{ std::string_view("", 0) });
                else if (s.type() == bsoncxx::type::k_binary && s.get_binary().size == 0)
                    b.append(bsoncxx::types::b_binary{ s.get_binary().sub_type, 0, &none });
                else
                    b.append(s);
                break;
            }
        }
    }
}

bsoncxx::document::value Doc::toBson() const {
    bsoncxx::builder::core b(false);
    for (const auto& [name, value] : root_.fields()) {
        b.key_owned(name);
        appendValue(b, value);
    }
    return b.extract_document();
}

const Value* Doc::get(std::string_view path) const {
    return walk(const_cast<Value&>(root_), split(path), false);
}

Value* Doc::get(std::string_view path) {
    return walk(root_, split(path), false);
}

bool Doc::set(std::string_view path, Value v) {
    Value* at = walk(root_, split(path), true);
    if (!at) return false;
    *at = std::move(v);
    return true;
}

bool Doc::unset(std::string_view path) {
    std::vector<std::string> parts = split(path);
    const std::string last = parts.back();
    parts.pop_back();
    Value* parent = parts.empty() ? &root_ : walk(root_, parts, false);
    if (!parent) return false;
    if (parent->isDocument()) return parent->removeField(last);
    size_t index = 0;
    if (parent->isArray() && isIndex(last, &index) && index < parent->items().size()) {
        parent->items()[index] = Value();  // As MongoDB does: an array item unset becomes null.
        return true;
    }
    return false;
}

void Doc::inc(std::string_view path, int64_t delta, bool narrowDelta) {
    Value* at = walk(root_, split(path), true);
    if (!at) return;
    // An int32 stays one while the sum fits, and a missing field takes the
    // width of what is added: readers that ask for an int32 still get one.
    const bool narrow = at->scalar().type() == bsoncxx::type::k_int32 || (at->isNull() && narrowDelta);
    const int64_t sum = at->toInt(0) + delta;
    if (narrow && sum >= INT32_MIN && sum <= INT32_MAX)
        *at = Value(bsoncxx::types::bson_value::view{ bsoncxx::types::b_int32{ static_cast<int32_t>(sum) } });
    else
        *at = Value(sum);
}

void Doc::push(std::string_view path, Value v) {
    Value* at = walk(root_, split(path), true);
    if (!at) return;
    if (!at->isArray()) *at = Value::array();
    at->items().push_back(std::move(v));
}

bool Doc::addToSet(std::string_view path, Value v) {
    Value* at = walk(root_, split(path), true);
    if (!at) return false;
    if (!at->isArray()) *at = Value::array();
    for (const Value& item : at->items())
        if (item == v) return false;
    at->items().push_back(std::move(v));
    return true;
}

int Doc::pull(std::string_view path, const std::function<bool(const Value&)>& match) {
    Value* at = walk(root_, split(path), false);
    if (!at || !at->isArray()) return 0;
    const size_t before = at->items().size();
    auto& items = at->items();
    items.erase(std::remove_if(items.begin(), items.end(), match), items.end());
    return static_cast<int>(before - items.size());
}

int Doc::pullEqual(std::string_view path, const Value& v) {
    return pull(path, [&v](const Value& item) { return item == v; });
}

// ----------------------------------------------------------------------
// applyUpdate
// ----------------------------------------------------------------------

namespace {
    /**
     * @brief Whether @p item meets a $pull condition @p cond (a value, {$in}, or field conditions).
     * @param unknown set if the condition uses an operator this does not apply.
     */
    bool pullMatches(const Value& item, const Value& cond, bool* unknown) {
        if (cond.isDocument() && !cond.fields().empty() && cond.fields().front().first.rfind('$', 0) == 0) {
            // Operators on the item itself.
            for (const auto& [op, arg] : cond.fields()) {
                if (op == "$in") {
                    bool any = false;
                    for (const Value& candidate : arg.items()) any = any || candidate == item;
                    if (!any) return false;
                } else if (op == "$size") {
                    if (!item.isArray() || static_cast<int64_t>(item.items().size()) != arg.toInt(-1)) return false;
                } else {
                    *unknown = true;
                    return false;
                }
            }
            return true;
        }
        if (cond.isDocument() && item.isDocument()) {
            // Conditions on the item's fields.
            for (const auto& [name, want] : cond.fields()) {
                const Value* have = item.field(name);
                if (want.isDocument() && !want.fields().empty() && want.fields().front().first.rfind('$', 0) == 0) {
                    if (!pullMatches(have ? *have : Value(), want, unknown)) return false;
                } else if (!have || *have != want) {
                    return false;
                }
            }
            return true;
        }
        return item == cond;
    }

    bool positional(std::string_view path) { return path.find('$') != std::string_view::npos; }
}

Mutator applyUpdate(bsoncxx::document::view update) {
    // Kept as a value: the Mutator may outlive the view it was made from.
    auto owned = std::make_shared<bsoncxx::document::value>(update);
    return [owned](Doc& doc) -> bool {
        for (const auto& op : owned->view()) {
            const std::string name(op.key());
            if (op.type() != bsoncxx::type::k_document) return false;
            const auto args = op.get_document().value;
            if (name == "$setOnInsert") continue;
            for (const auto& e : args) {
                const std::string_view path = e.key();
                if (positional(path)) {
                    qWarning().noquote() << "docseal: a positional update needs a Mutator of its own:" << QString::fromUtf8(path.data(), qsizetype(path.size()));
                    return false;
                }
                const Value arg = Value::fromView(e.get_value());
                if (name == "$set") {
                    if (!doc.set(path, arg)) {
                        qWarning().noquote() << "docseal: $set through a value that is not a document:" << QString::fromUtf8(path.data(), qsizetype(path.size()));
                        return false;
                    }
                } else if (name == "$unset") {
                    doc.unset(path);
                } else if (name == "$inc") {
                    doc.inc(path, arg.toInt(0), arg.scalar().type() == bsoncxx::type::k_int32);
                } else if (name == "$push") {
                    const Value* each = arg.isDocument() ? arg.field("$each") : nullptr;
                    if (!each) {
                        doc.push(path, arg);
                        continue;
                    }
                    if (!doc.get(path) || !doc.get(path)->isArray()) doc.set(path, Value::array());
                    auto& items = doc.get(path)->items();
                    const Value* position = arg.field("$position");
                    size_t at = items.size();
                    if (position) {
                        const int64_t p = position->toInt(0);
                        at = p < 0 ? (static_cast<size_t>(-p) > items.size() ? 0 : items.size() - static_cast<size_t>(-p))
                                   : std::min(items.size(), static_cast<size_t>(p));
                    }
                    items.insert(items.begin() + static_cast<std::ptrdiff_t>(at), each->items().begin(), each->items().end());
                    if (const Value* slice = arg.field("$slice")) {
                        const int64_t s = slice->toInt(0);
                        if (s >= 0 && static_cast<size_t>(s) < items.size()) items.resize(static_cast<size_t>(s));
                        else if (s < 0 && static_cast<size_t>(-s) < items.size()) items.erase(items.begin(), items.end() - static_cast<std::ptrdiff_t>(-s));
                    }
                } else if (name == "$addToSet") {
                    const Value* each = arg.isDocument() ? arg.field("$each") : nullptr;
                    if (each) {
                        for (const Value& v : each->items()) doc.addToSet(path, v);
                    } else {
                        doc.addToSet(path, arg);
                    }
                } else if (name == "$pull") {
                    bool unknown = false;
                    doc.pull(path, [&arg, &unknown](const Value& item) { return pullMatches(item, arg, &unknown); });
                    if (unknown) {
                        qWarning().noquote() << "docseal: a $pull condition it does not apply, on" << QString::fromUtf8(path.data(), qsizetype(path.size()));
                        return false;
                    }
                } else {
                    qWarning().noquote() << "docseal: an update operator it does not apply:" << QString::fromStdString(name);
                    return false;
                }
            }
        }
        return true;
    };
}

// ----------------------------------------------------------------------
// Keys and the seal
// ----------------------------------------------------------------------

namespace detail {

void canonical(const Value& v, std::string& out) {
    switch (v.kind()) {
        case Value::Kind::Document: {
            std::vector<const std::pair<std::string, Value>*> sorted;
            for (const auto& f : v.fields()) sorted.push_back(&f);
            std::sort(sorted.begin(), sorted.end(), [](const auto* a, const auto* b) { return a->first < b->first; });
            out.push_back('{');
            putU32(out, static_cast<uint32_t>(sorted.size()));
            for (const auto* f : sorted) {
                putBytes(out, f->first.data(), f->first.size());
                canonical(f->second, out);
            }
            return;
        }
        case Value::Kind::Array:
            out.push_back('[');
            putU32(out, static_cast<uint32_t>(v.items().size()));
            for (const Value& item : v.items()) canonical(item, out);
            return;
        case Value::Kind::Scalar:
            break;
    }
    const auto s = v.scalar();
    switch (s.type()) {
        case bsoncxx::type::k_null:
            out.push_back('N');
            return;
        case bsoncxx::type::k_undefined:
            out.push_back('U');
            return;
        case bsoncxx::type::k_bool:
            out.push_back('B');
            out.push_back(s.get_bool().value ? '\1' : '\0');
            return;
        // The width counts: a reader asking for an int32 reads 0 from an int64.
        case bsoncxx::type::k_int32:
            out.push_back('i');
            putI64(out, s.get_int32().value);
            return;
        case bsoncxx::type::k_int64:
            out.push_back('I');
            putI64(out, s.get_int64().value);
            return;
        case bsoncxx::type::k_double: {
            out.push_back('F');
            int64_t bits = 0;
            const double d = s.get_double().value;
            std::memcpy(&bits, &d, sizeof(bits));
            putI64(out, bits);
            return;
        }
        case bsoncxx::type::k_string:
            out.push_back('S');
            putBytes(out, s.get_string().value.data(), s.get_string().value.size());
            return;
        case bsoncxx::type::k_date:
            out.push_back('T');
            putI64(out, s.get_date().to_int64());
            return;
        case bsoncxx::type::k_oid:
            out.push_back('O');
            out.append(s.get_oid().value.bytes(), bsoncxx::oid::size());
            return;
        case bsoncxx::type::k_binary:
            out.push_back('X');
            out.push_back(static_cast<char>(s.get_binary().sub_type));
            putBytes(out, s.get_binary().bytes, s.get_binary().size);
            return;
        case bsoncxx::type::k_decimal128: {
            out.push_back('D');
            putI64(out, static_cast<int64_t>(s.get_decimal128().value.high()));
            putI64(out, static_cast<int64_t>(s.get_decimal128().value.low()));
            return;
        }
        case bsoncxx::type::k_timestamp:
            out.push_back('P');
            putI64(out, (static_cast<int64_t>(s.get_timestamp().timestamp) << 32) | s.get_timestamp().increment);
            return;
        default: {
            // Kinds the server never writes (regex, code, ...): by their raw bytes, tagged with their type.
            out.push_back('Z');
            out.push_back(static_cast<char>(s.type()));
            bsoncxx::builder::basic::document tmp;
            tmp.append(kvp("v", s));
            const auto view = tmp.view();
            putBytes(out, view.data(), view.length());
            return;
        }
    }
}

std::string sealInput(const std::string& collection, const Doc& doc, const std::set<std::string>& loose,
                      const std::set<std::string>& hashed) {
    std::string out = "SynapSYS-doc-v1";
    putBytes(out, collection.data(), collection.size());
    Value sealed = Value::document();
    for (const auto& [name, value] : doc.root().fields()) {
        if (name == kSeal || loose.count(name) || hashed.count(name)) continue;
        sealed.fields().emplace_back(name, value);
    }
    canonical(sealed, out);
    return out;
}

std::string mac(const std::string& input) {
    constexpr size_t n = FieldCipher::kKeyBytes;
    unsigned char derived[n];
    const unsigned char* k = nullptr;

    std::shared_lock<std::shared_mutex> lock(key().mutex);
    if (key().wiped) return {};
    if (key().bytes) {
        k = key().bytes;
    } else {
        // Before prepareKeys(), straight from the data key: tests.
        if (!FieldCipher::deriveFromDataKey(kContext, kDocSubkey, derived)) return {};
        k = derived;
    }
    std::string out(crypto_generichash_BYTES, '\0');
    crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                       reinterpret_cast<const unsigned char*>(input.data()), input.size(), k, n);
    sodium_memzero(derived, sizeof(derived));
    return out;
}

} // namespace detail

bool prepareKeys() {
    constexpr size_t n = FieldCipher::kKeyBytes;
    std::unique_lock<std::shared_mutex> lock(key().mutex);
    if (key().bytes) return true;
    auto* bytes = static_cast<unsigned char*>(sodium_malloc(n));
    if (!bytes) return false;
    if (!FieldCipher::deriveFromDataKey(kContext, kDocSubkey, bytes)) {
        sodium_free(bytes);
        return false;
    }
    sodium_mprotect_readonly(bytes);
    key().bytes = bytes;
    return true;
}

void wipeKeys() {
    std::unique_lock<std::shared_mutex> lock(key().mutex);
    key().wiped = true;
    if (key().bytes) {
        sodium_free(key().bytes);
        key().bytes = nullptr;
    }
}

void setMessagesCollection(const std::string& name) {
    std::unique_lock<std::shared_mutex> lock(g_nameMutex);
    g_messages = name;
}

bool isSealed(std::string_view collection) { return policyOf(collection) != nullptr; }

std::vector<std::string> sealedCollections() {
    std::vector<std::string> out;
    std::shared_lock<std::shared_mutex> lock(g_nameMutex);
    for (const auto& [name, policy] : policies()) out.push_back(name == "messages" ? g_messages : name);
    return out;
}

std::set<std::string> hashedFields(std::string_view collection) {
    const Policy* p = policyOf(collection);
    return p ? p->hashed : std::set<std::string>{};
}

std::set<std::string> looseFields(std::string_view collection) {
    const Policy* p = policyOf(collection);
    return p ? p->loose : std::set<std::string>{};
}

bool verify(std::string_view collection, bsoncxx::document::view doc, const std::set<std::string>& projectedAway) {
    const Policy* policy = policyOf(collection);
    if (!policy) {
        // Only the two left out on purpose are read through here unsealed; any
        // other name is a typo that would switch the check off, so it is said.
        static std::atomic<bool> said{false};
        if (collection != "attachment_chunks" && collection != "post_reminders" && !said.exchange(true))
            qWarning().noquote() << "docseal: verify on a collection that is not sealed:" << QString::fromUtf8(collection.data(), qsizetype(collection.size()));
        return true;
    }
    const Doc d = Doc::from(doc);
    if (!holds(collection, d, policy->loose, policy->hashed, projectedAway, true)) return false;
    // A document the server wrote at a later version, read back at an earlier one: put back from a copy.
    const Value* version = d.root().field(kVersion);
    const Value* id = d.root().field("_id");
    if (version && id && anchor::rolledBack(std::string(collection), bucketOf(d), idKey(*id), version->toInt())) return false;
    return true;
}

bsoncxx::document::value sealNew(const std::string& collection, const Doc& doc) {
    Doc d = doc;
    if (!d.root().field("_id")) {
        // First, as MongoDB would have put it.
        d.root().fields().insert(d.root().fields().begin(),
                                 { "_id", Value(bsoncxx::types::bson_value::view{ bsoncxx::types::b_oid{ bsoncxx::oid() } }) });
    }
    const Policy* policy = policyOf(collection);
    if (!policy) return d.toBson();
    d.root().setField(kVersion, Value(int64_t{ 1 }));
    if (!seal(collection, d, *policy)) throw std::runtime_error("docseal: no key to seal a new document with");
    return d.toBson();
}

bsoncxx::document::value sealNew(const std::string& collection, bsoncxx::document::view doc) {
    return sealNew(collection, Doc::from(doc));
}

// ----------------------------------------------------------------------
// Writes
// ----------------------------------------------------------------------

namespace {
    /** @brief A document an upsert would insert: the filter's plain equalities, as MongoDB takes them. */
    Doc fromFilter(bsoncxx::document::view filter) {
        Doc d;
        for (const auto& e : filter) {
            const std::string_view k = e.key();
            if (!k.empty() && k[0] == '$') continue;
            const Value v = Value::fromView(e.get_value());
            if (v.isDocument() && !v.fields().empty() && v.fields().front().first.rfind('$', 0) == 0) continue;
            d.set(k, v);
        }
        return d;
    }

    /** @brief Writes @p after over @p before on the `_v` it was read with; false if another write got in first. */
    std::optional<bool> writeOver(mongocxx::collection& coll, const std::string& name, const Policy& policy,
                                  const Doc& before, Doc& after) {
        bsoncxx::builder::core set(false), unset(false);
        bool anySet = false, anyUnset = false, sealedChanged = false;
        if (!buildUpdate(before, after, set, unset, &anySet, &anyUnset, &sealedChanged, policy.loose)) return true;

        const Value* id = before.root().field("_id");
        const int64_t version = before.root().field(kVersion) ? before.root().field(kVersion)->toInt(0) : 0;

        // Only loose fields: no new seal, and no new version.
        if (sealedChanged) {
            after.root().setField(kVersion, Value(version + 1));
            if (!seal(name, after, policy)) return std::nullopt;
            set.key_owned(kVersion);
            set.append(bsoncxx::types::b_int64{ version + 1 });
            set.key_owned(kHashes);
            appendValue(set, *after.root().field(kHashes));
            set.key_owned(kSeal);
            appendValue(set, *after.root().field(kSeal));
            anySet = true;
        }

        bsoncxx::builder::core filter(false);
        filter.key_owned("_id");
        appendValue(filter, *id);
        filter.key_owned(kVersion);
        filter.append(bsoncxx::types::b_int64{ version });
        // Loose fields change without a new version (a follower added, a count
        // raised): one this write changes too must still be what it read, or
        // that other write would be lost.
        for (const std::string& name : policy.loose) {
            const Value* old = before.root().field(name);
            const Value* now = after.root().field(name);
            if ((!old && !now) || (old && now && *old == *now)) continue;
            filter.key_owned(name);
            if (old) {
                appendValue(filter, *old);
            } else {
                filter.open_document();
                filter.key_owned("$exists");
                filter.append(false);
                filter.close_document();
            }
        }

        bsoncxx::builder::core update(false);
        if (anySet) {
            update.key_owned("$set");
            update.open_document();
            update.concatenate(set.extract_document().view());
            update.close_document();
        }
        if (anyUnset) {
            update.key_owned("$unset");
            update.open_document();
            update.concatenate(unset.extract_document().view());
            update.close_document();
        }
        // The anchor hears of a new seal before the write, and no scrub of the
        // collection runs between the two.
        std::optional<anchor::WriteGuard> guard;
        Said said;
        if (sealedChanged) {
            const std::string oldBucket = bucketOf(before), newBucket = bucketOf(after);
            if (refusedReadOnly(name, oldBucket) || refusedReadOnly(name, newBucket)) return std::nullopt;
            guard.emplace(name);
            if (!anchor::journal({ { anchor::Store::Mongo, name, idKey(*id), oldBucket, sealOf(before), newBucket, sealOf(after) } },
                                 &said.seqs))
                return std::nullopt;
        }
        const auto result = coll.update_one(filter.extract_document().view(), update.extract_document().view());
        const bool written = result && result->matched_count() > 0;
        said.written = written;
        if (written && sealedChanged) anchor::noteVersion(name, idKey(*id), version + 1);
        return written;
    }
}

Outcome updateOne(mongocxx::collection& coll, bsoncxx::document::view filter, const Mutator& change,
                  const WriteOptions& options) {
    const std::string name = collectionName(coll);
    const Policy* policy = policyOf(name);
    if (!policy) {
        qWarning().noquote() << "docseal: updateOne on a collection that is not sealed:" << QString::fromStdString(name);
        return Outcome::Failed;
    }
    try {
        for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
            if (options.before) *options.before = Doc();
            if (options.after) *options.after = Doc();
            if (attempt > 0) backOff(attempt);
            const auto found = coll.find_one(filter);
            if (!found) {
                if (!options.upsert) return Outcome::NotFound;
                Doc d = fromFilter(filter);
                if (options.onInsert && !options.onInsert(d)) return Outcome::Unchanged;
                if (!change(d)) return Outcome::Unchanged;
                try {
                    Doc inserted;
                    if (!insertOne(coll, d, &inserted)) return Outcome::Failed;
                    if (options.after) *options.after = inserted;
                    return Outcome::Done;
                } catch (const mongocxx::operation_exception& e) {
                    if (duplicateKey(e)) continue;  // Someone inserted it meanwhile: change theirs.
                    throw;
                }
            }

            const Doc before = Doc::from(found->view());
            if (!holds(name, before, policy->loose, policy->hashed, {}, true)) return Outcome::Broken;
            if (options.before) *options.before = before;

            Doc after = before;
            if (!change(after)) {
                if (options.after) *options.after = before;
                return Outcome::Unchanged;
            }
            const auto written = writeOver(coll, name, *policy, before, after);
            if (!written) return Outcome::Failed;
            if (*written) {
                if (options.after) *options.after = after;
                // Nothing in the update means nothing was written; the caller asked for nothing.
                bsoncxx::builder::core a(false), b(false);
                bool s = false, u = false, c = false;
                return buildUpdate(before, after, a, b, &s, &u, &c, policy->loose) ? Outcome::Done : Outcome::Unchanged;
            }
        }
        qWarning().noquote() << "docseal: gave up writing to" << QString::fromStdString(name) << "after" << kMaxAttempts
                             << "attempts; other writes kept getting in first";
    } catch (const std::exception& e) {
        qWarning().noquote() << "docseal: a write to" << QString::fromStdString(name) << "failed:" << e.what();
    }
    return Outcome::Failed;
}

ManyResult updateMany(mongocxx::collection& coll, bsoncxx::document::view filter, const Mutator& change) {
    ManyResult result;
    const std::string name = collectionName(coll);
    const Policy* policy = policyOf(name);
    if (!policy) {
        result.ok = false;
        return result;
    }
    try {
        // The ids first, then each document on its own: a cursor over documents
        // this sweep changes could meet one twice, or miss one.
        std::vector<Value> ids;
        mongocxx::options::find onlyIds;
        onlyIds.projection(make_document(kvp("_id", 1)));
        for (const auto& doc : coll.find(filter, onlyIds))
            if (const auto id = doc["_id"]) ids.push_back(Value::fromView(id.get_value()));

        for (const Value& id : ids) {
            bsoncxx::builder::core one(false);
            one.key_owned("$and");
            one.open_array();
            one.open_document();
            one.key_owned("_id");
            appendValue(one, id);
            one.close_document();
            one.append(bsoncxx::types::b_document{ filter });
            one.close_array();
            const auto f = one.extract_document();
            switch (updateOne(coll, f.view(), change)) {
                case Outcome::Done:      ++result.changed; break;
                case Outcome::Broken:    ++result.broken; break;
                case Outcome::Failed:    result.ok = false; break;
                case Outcome::NotFound:
                case Outcome::Unchanged: break;
            }
        }
    } catch (const std::exception& e) {
        qWarning().noquote() << "docseal: a sweep over" << QString::fromStdString(name) << "failed:" << e.what();
        result.ok = false;
    }
    return result;
}

bool insertOne(mongocxx::collection coll, const Doc& doc, Doc* inserted) {
    const std::string name = collectionName(coll);
    const Policy* policy = policyOf(name);
    if (!policy) return static_cast<bool>(coll.insert_one(doc.toBson().view()));
    const auto sealed = sealNew(name, doc);
    const Doc d = Doc::from(sealed.view());
    const std::string bucket = bucketOf(d);
    if (refusedReadOnly(name, bucket)) return false;
    anchor::WriteGuard guard(name);
    Said said;
    const std::string id = idKey(*d.root().field("_id"));
    if (!anchor::journal({ { anchor::Store::Mongo, name, id, std::string(), std::string(), bucket, sealOf(d) } }, &said.seqs))
        return false;
    if (!coll.insert_one(sealed.view())) return false;
    said.written = true;
    anchor::forgetVersion(name, id);  // A new document: whatever was noted of one with its id before is gone.
    if (inserted) *inserted = d;
    return true;
}

bool insertOne(mongocxx::collection coll, bsoncxx::document::view doc, Doc* inserted) {
    return insertOne(coll, Doc::from(doc), inserted);
}

ManyResult deleteMany(mongocxx::collection& coll, bsoncxx::document::view filter) {
    ManyResult result;
    const std::string name = collectionName(coll);
    const Policy* policy = policyOf(name);
    try {
        if (!policy) {
            const auto r = coll.delete_many(filter);
            result.changed = r ? r->deleted_count() : 0;
            return result;
        }
        // What goes is read first, its seals told to the anchor, then deleted by
        // id: no scrub of the collection runs in between.
        anchor::WriteGuard guard(name);
        mongocxx::options::find seals;
        seals.projection(make_document(kvp("_id", 1), kvp(std::string(kSeal), 1), kvp("channelId", 1)));
        std::vector<Value> ids;
        std::vector<anchor::Change> changes;
        for (const auto& found : coll.find(filter, seals)) {
            const Doc d = Doc::from(found);
            const Value* id = d.root().field("_id");
            if (!id) continue;
            if (refusedReadOnly(name, bucketOf(d))) {
                result.ok = false;
                return result;
            }
            ids.push_back(*id);
            const std::string seal = sealOf(d);
            if (!seal.empty()) changes.push_back({ anchor::Store::Mongo, name, idKey(*id), bucketOf(d), seal, std::string(), std::string() });
        }
        // Each document's own intent, so each says what became of it.
        std::vector<Said> said(changes.size());
        for (size_t i = 0; i < changes.size(); ++i)
            if (!anchor::journal({ changes[i] }, &said[i].seqs)) {
                result.ok = false;
                return result;
            }
        // By id, and by the filter still: one changed since it was read is left, and what went is read back.
        for (size_t start = 0; start < ids.size(); start += 500) {
            bsoncxx::builder::core in(false);
            in.key_owned("$and");
            in.open_array();
            in.open_document();
            in.key_owned("_id");
            in.open_document();
            in.key_owned("$in");
            in.open_array();
            for (size_t i = start; i < std::min(ids.size(), start + 500); ++i) appendValue(in, ids[i]);
            in.close_array();
            in.close_document();
            in.close_document();
            in.append(bsoncxx::types::b_document{ filter });
            in.close_array();
            const auto r = coll.delete_many(in.extract_document().view());
            if (r) result.changed += r->deleted_count();
        }
        // Which went: those no longer there, asked in batches as they were deleted.
        std::set<std::string> left;
        mongocxx::options::find onlyIds;
        onlyIds.projection(make_document(kvp("_id", 1)));
        for (size_t start = 0; start < ids.size(); start += 500) {
            bsoncxx::builder::core in(false);
            in.key_owned("_id");
            in.open_document();
            in.key_owned("$in");
            in.open_array();
            for (size_t i = start; i < std::min(ids.size(), start + 500); ++i) appendValue(in, ids[i]);
            in.close_array();
            in.close_document();
            for (const auto& still : coll.find(in.extract_document().view(), onlyIds))
                if (const auto id = still["_id"]) left.insert(idKey(Value::fromView(id.get_value())));
        }
        std::map<std::string, size_t> pending;
        for (size_t i = 0; i < changes.size(); ++i) pending[changes[i].id] = i;
        for (const Value& id : ids) {
            const std::string key = idKey(id);
            const bool gone = !left.count(key);
            if (gone) anchor::forgetVersion(name, key);
            if (const auto it = pending.find(key); it != pending.end()) said[it->second].written = gone;
        }
    } catch (const std::exception& e) {
        qWarning().noquote() << "docseal: a delete from" << QString::fromStdString(name) << "failed:" << e.what();
        result.ok = false;
    }
    return result;
}

std::optional<std::string> currentSeal(mongocxx::database& db, const std::string& collection, const std::string& id) {
    const bsoncxx::document::view filter(reinterpret_cast<const uint8_t*>(id.data()), id.size());
    mongocxx::options::find seal;
    seal.projection(make_document(kvp(std::string(kSeal), 1)));
    const auto found = db[collection].find_one(filter, seal);
    if (!found) return std::nullopt;
    return sealOf(Doc::from(found->view()));
}

std::optional<int64_t> currentVersion(mongocxx::database& db, const std::string& collection, const std::string& id) {
    const bsoncxx::document::view filter(reinterpret_cast<const uint8_t*>(id.data()), id.size());
    mongocxx::options::find version;
    version.projection(make_document(kvp(std::string(kVersion), 1)));
    const auto found = db[collection].find_one(filter, version);
    if (!found) return std::nullopt;
    const Doc d = Doc::from(found->view());
    const Value* v = d.root().field(kVersion);
    return v ? std::optional<int64_t>(v->toInt()) : std::nullopt;
}

bool scanCollection(mongocxx::database& db, const std::string& collection, const std::function<std::vector<std::string>()>& pending,
                    const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
                    std::vector<std::optional<std::string>>* status) {
    try {
        mongocxx::options::find seals;
        seals.projection(make_document(kvp("_id", 1), kvp(std::string(kSeal), 1), kvp("channelId", 1)));
        seals.batch_size(1000);
        // The anchor holds the collection against writers while this runs: what it has open can be asked first.
        const std::vector<std::string> ids = pending();
        const std::set<std::string> wanted(ids.begin(), ids.end());
        std::map<std::string, std::string> seen;
        for (const auto& found : db[collection].find({}, seals)) {
            const Doc d = Doc::from(found);
            const std::string seal = sealOf(d);
            if (!seal.empty()) addSeal(bucketOf(d), seal);
            if (!wanted.empty())
                if (const Value* id = d.root().field("_id"))
                    if (const std::string key = idKey(*id); wanted.count(key)) seen[key] = seal;
        }
        status->clear();
        for (const std::string& id : ids) {
            const auto it = seen.find(id);
            status->push_back(it == seen.end() ? std::nullopt : std::optional<std::string>(it->second));
        }
        return true;
    } catch (const std::exception& e) {
        qWarning().noquote() << "docseal:" << QString::fromStdString(collection) << "could not be read for the scrub:" << e.what();
        return false;
    }
}

Outcome deleteOne(mongocxx::collection& coll, bsoncxx::document::view filter,
                  const std::function<bool(const Doc&)>& allow, Doc* deleted) {
    const std::string name = collectionName(coll);
    const Policy* policy = policyOf(name);
    try {
        for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
            const auto found = coll.find_one(filter);
            if (!found) return Outcome::NotFound;
            const Doc doc = Doc::from(found->view());
            if (policy && !holds(name, doc, policy->loose, policy->hashed, {}, true)) return Outcome::Broken;
            if (allow && !allow(doc)) return Outcome::Unchanged;

            if (attempt > 0) backOff(attempt);
            bsoncxx::builder::core exact(false);
            exact.key_owned("_id");
            appendValue(exact, *doc.root().field("_id"));
            if (policy) {
                exact.key_owned(kVersion);
                exact.append(bsoncxx::types::b_int64{ doc.root().field(kVersion)->toInt(0) });
            }
            std::optional<anchor::WriteGuard> guard;
            Said said;
            const std::string id = idKey(*doc.root().field("_id"));
            if (policy) {
                if (refusedReadOnly(name, bucketOf(doc))) return Outcome::Failed;
                guard.emplace(name);
                if (!anchor::journal({ { anchor::Store::Mongo, name, id, bucketOf(doc), sealOf(doc), std::string(), std::string() } },
                                     &said.seqs))
                    return Outcome::Failed;
            }
            const auto result = coll.delete_one(exact.extract_document().view());
            if (result && result->deleted_count() > 0) {
                said.written = true;
                anchor::forgetVersion(name, id);
                if (deleted) *deleted = doc;
                return Outcome::Done;
            }
        }
    } catch (const std::exception& e) {
        qWarning().noquote() << "docseal: a delete from" << QString::fromStdString(name) << "failed:" << e.what();
    }
    return Outcome::Failed;
}

// ----------------------------------------------------------------------
// Start
// ----------------------------------------------------------------------

namespace {
    /**
     * @struct Flag
     * @brief What the flag file records: the database the seals belong to, and each collection's field lists.
     */
    struct Flag {
        std::string instance;
        std::map<std::string, Policy> policies;  ///< By collection name on this server.
    };

    constexpr char kFlagHeader[] = "SynapSYS document seals v1";

    std::string flagPath() {
        const std::string keyFile = serverkey::path();
        const auto slash = keyFile.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : keyFile.substr(0, slash));
        return dir + "/" + flagFileName();
    }

    std::string dirOf(const std::string& path) {
        const auto slash = path.find_last_of('/');
        return slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    }

    std::set<std::string> listOf(const std::string& text) {
        std::set<std::string> out;
        size_t start = 0;
        while (start <= text.size()) {
            const size_t comma = text.find(',', start);
            const std::string part = text.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
            if (!part.empty()) out.insert(part);
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        return out;
    }

    std::string joined(const std::set<std::string>& names) {
        std::string out;
        for (const std::string& n : names) out += (out.empty() ? "" : ",") + n;
        return out;
    }

    /** @return false if the file is there but is not one this server wrote; *found says whether it is there. */
    bool readFlag(Flag* flag, bool* found) {
        *found = false;
        const std::string path = flagPath();
        const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return errno == ENOENT;
        *found = true;

        std::string text;
        char buffer[4096];
        ssize_t n = 0;
        while ((n = ::read(fd, buffer, sizeof(buffer))) > 0 && text.size() < (1u << 20)) text.append(buffer, static_cast<size_t>(n));
        ::close(fd);
        if (n < 0) return false;

        std::vector<std::string> lines;
        size_t start = 0;
        while (start < text.size()) {
            const size_t nl = text.find('\n', start);
            lines.push_back(text.substr(start, nl == std::string::npos ? std::string::npos : nl - start));
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
        if (lines.size() < 2 || lines[0] != kFlagHeader || lines[1].rfind("instance ", 0) != 0) return false;
        flag->instance = lines[1].substr(9);
        if (flag->instance.size() != 32) return false;
        for (size_t i = 2; i < lines.size(); ++i) {
            const std::string& line = lines[i];
            if (line.empty()) continue;
            // "<collection> loose=a,b hashed=c,d"
            const size_t s1 = line.find(' ');
            const size_t s2 = s1 == std::string::npos ? std::string::npos : line.find(' ', s1 + 1);
            if (s1 == std::string::npos || s2 == std::string::npos) return false;
            const std::string loose = line.substr(s1 + 1, s2 - s1 - 1);
            const std::string hashed = line.substr(s2 + 1);
            if (loose.rfind("loose=", 0) != 0 || hashed.rfind("hashed=", 0) != 0) return false;
            flag->policies[line.substr(0, s1)] = { listOf(loose.substr(6)), listOf(hashed.substr(7)) };
        }
        return true;
    }

    bool writeFlag(const Flag& flag) {
        std::string text = std::string(kFlagHeader) + "\ninstance " + flag.instance + "\n";
        for (const auto& [name, policy] : flag.policies)
            text += name + " loose=" + joined(policy.loose) + " hashed=" + joined(policy.hashed) + "\n";

        const std::string path = flagPath();
        const std::string temp = path + ".new";
        const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        const bool written = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) && ::fsync(fd) == 0;
        ::close(fd);
        if (!written || ::rename(temp.c_str(), path.c_str()) != 0) {
            ::unlink(temp.c_str());
            return false;
        }
        if (const int d = ::open(dirOf(path).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); d >= 0) {
            ::fsync(d);
            ::close(d);
        }
        return true;
    }

    /** @brief Every sealed collection's lists now, by its name on this server. */
    std::map<std::string, Policy> currentPolicies() {
        std::map<std::string, Policy> out;
        for (const std::string& name : sealedCollections()) out[name] = *policyOf(name);
        return out;
    }

    /**
     * @brief Seals every document of @p collection again under the current lists.
     * @param under the lists each document must hold under first; null to seal them as they stand.
     */
    bool resealCollection(mongocxx::database& db, const std::string& collection, const Policy* under) {
        const Policy& now = *policyOf(collection);
        auto coll = db[collection];
        int64_t refused = 0;
        mongocxx::options::find batches;
        batches.batch_size(500);
        // Written 500 at a time, unordered: nothing else writes while the server starts.
        std::vector<mongocxx::model::write> pending;
        const auto flush = [&] {
            if (pending.empty()) return;
            mongocxx::options::bulk_write unordered;
            unordered.ordered(false);
            auto bulk = coll.create_bulk_write(unordered);
            for (auto& w : pending) bulk.append(std::move(w));
            bulk.execute();
            pending.clear();
        };
        for (const auto& found : coll.find({}, batches)) {
            Doc doc = Doc::from(found);
            if (under && !holds(collection, doc, under->loose, under->hashed, {}, true)) {
                ++refused;
                continue;
            }
            if (!doc.root().field(kVersion)) doc.root().setField(kVersion, Value(int64_t{ 1 }));
            if (!seal(collection, doc, now)) return false;

            bsoncxx::builder::core set(false);
            set.key_owned(kVersion);
            appendValue(set, *doc.root().field(kVersion));
            set.key_owned(kHashes);
            appendValue(set, *doc.root().field(kHashes));
            set.key_owned(kSeal);
            appendValue(set, *doc.root().field(kSeal));
            bsoncxx::builder::core filter(false);
            filter.key_owned("_id");
            appendValue(filter, *doc.root().field("_id"));
            bsoncxx::builder::core update(false);
            update.key_owned("$set");
            update.open_document();
            update.concatenate(set.extract_document().view());
            update.close_document();
            pending.emplace_back(mongocxx::model::update_one(filter.extract_document(), update.extract_document()));
            if (pending.size() >= 500) flush();
        }
        flush();
        // Sealed here without the journal: the anchor adds this collection up afresh at its next scrub.
        anchor::repin(anchor::Store::Mongo, collection);
        if (refused > 0)
            qWarning().noquote() << "docseal:" << refused << "documents of" << QString::fromStdString(collection)
                                 << "did not carry their seal and were left as they were";
        return true;
    }

    /** @brief The id in the sealed meta document, checked under @p policy; empty if missing or broken. */
    std::string storedInstance(mongocxx::database& db, const Policy& policy) {
        const auto found = db["meta"].find_one(make_document(kvp("_id", kInstanceDoc)));
        if (!found) return {};
        const Doc doc = Doc::from(found->view());
        if (!holds("meta", doc, policy.loose, policy.hashed, {}, true)) return {};
        const Value* v = doc.root().field("instance");
        return v ? v->toString() : std::string();
    }

    bool sealAll(mongocxx::database& db, QString* why) {
        for (const std::string& name : sealedCollections())
            if (!resealCollection(db, name, nullptr)) {
                *why = QStringLiteral("the documents of %1 could not be sealed").arg(QString::fromStdString(name));
                return false;
            }

        unsigned char id[16];
        randombytes_buf(id, sizeof(id));
        static const char hex[] = "0123456789abcdef";
        Flag flag;
        for (unsigned char c : id) {
            flag.instance.push_back(hex[c >> 4]);
            flag.instance.push_back(hex[c & 15]);
        }
        flag.policies = currentPolicies();

        auto meta = db["meta"];
        const std::string instance = flag.instance;
        WriteOptions upsert;
        upsert.upsert = true;
        const Outcome o = updateOne(meta, make_document(kvp("_id", kInstanceDoc)).view(),
                                    [instance](Doc& d) { d.set("instance", Value(instance)); return true; }, upsert);
        if (o != Outcome::Done && o != Outcome::Unchanged) {
            *why = QStringLiteral("the meta document %1 could not be written").arg(QLatin1String(kInstanceDoc));
            return false;
        }
        if (!writeFlag(flag)) {
            *why = QStringLiteral("the flag file %1 could not be written").arg(QString::fromStdString(flagPath()));
            return false;
        }
        return true;
    }
}

bool startSeals(mongocxx::database& db, bool freshDatabase, QString* why) {
    const QString flagName = QString::fromStdString(flagPath());
    Flag flag;
    bool found = false;
    try {
        if (!readFlag(&flag, &found)) {
            *why = QStringLiteral("the flag file %1 is not one this server wrote. Remove it to seal every document as it stands.").arg(flagName);
            return false;
        }
        if (!found) return sealAll(db, why);

        // The database the seals were made for, or one made at this start.
        const Policy metaPolicy = flag.policies.count("meta") ? flag.policies.at("meta") : Policy{};
        const std::string stored = storedInstance(db, metaPolicy);
        if (stored.size() != flag.instance.size()
            || sodium_memcmp(stored.data(), flag.instance.data(), stored.size()) != 0) {
            if (freshDatabase) return sealAll(db, why);
            *why = QStringLiteral("the MongoDB database is not the one this server sealed: it was replaced, restored from a backup "
                                  "made before document seals, or its seals were changed. If you put it back on purpose, remove %1 "
                                  "and start again; every document is then sealed as it stands.").arg(flagName);
            return false;
        }

        // Collections whose lists changed since, or that are sealed for the first time.
        const std::map<std::string, Policy> now = currentPolicies();
        bool changed = false;
        for (const auto& [name, policy] : now) {
            const auto old = flag.policies.find(name);
            if (old != flag.policies.end() && old->second.loose == policy.loose && old->second.hashed == policy.hashed) continue;
            changed = true;
            if (!resealCollection(db, name, old == flag.policies.end() ? nullptr : &old->second)) {
                *why = QStringLiteral("the documents of %1 could not be sealed again").arg(QString::fromStdString(name));
                return false;
            }
        }
        if (!changed) return true;
        flag.policies = now;
        if (!writeFlag(flag)) {
            *why = QStringLiteral("the flag file %1 could not be written").arg(flagName);
            return false;
        }
        return true;
    } catch (const std::exception& e) {
        *why = QStringLiteral("MongoDB failed while the seals were checked: %1").arg(QString::fromUtf8(e.what()));
        return false;
    }
}

int failures() { return g_failures.load(std::memory_order_relaxed); }

QStringList failedDocs() {
    std::lock_guard<std::mutex> lock(g_reportMutex);
    return g_firstReported;
}

} // namespace synapsys::services::docseal
