#include "RowSeal.h"

#include "FieldCipher.h"
#include "IntegrityAnchor.h"
#include "ServerKey.h"
#include "../network/SecureProtocol.h"

#include <sodium.h>

#include <QDateTime>
#include <QDebug>
#include <QHash>
#include <QSet>
#include <QSqlError>
#include <QSqlField>
#include <QSqlQuery>

#include <atomic>
#include <map>
#include <set>
#include <cerrno>
#include <fcntl.h>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace synapsys::services::rowseal {

namespace {
    /** @brief crypto_kdf context of the seal's key: exactly eight characters, never changed. */
    constexpr char kContext[crypto_kdf_CONTEXTBYTES + 1] = "SynInteg";
    constexpr uint64_t kRowSubkey = 1;

    /**
     * @struct Spec
     * @brief One sealed table: the columns that name a row, and the ones left out of its seal.
     */
    struct Spec {
        QStringList key;
        QStringList skip;  ///< Pictures fetched by a sealed hash, and what the database changes by itself.
    };

    /** @brief Every sealed table. The DM queues and one-time prekeys are not among them. */
    const QHash<QString, Spec>& specs() {
        static const QHash<QString, Spec> all{
            { QStringLiteral("users"),                  { {"user_id"}, {"profile_picture", "banner"} } },
            { QStringLiteral("dm_signed_prekeys"),      { {"user_id", "device_id"}, {} } },
            { QStringLiteral("dm_device_lists"),        { {"user_id"}, {"updated_at"} } },
            // last_seen is written at every login of the device: bookkeeping, not trust.
            { QStringLiteral("dm_devices"),             { {"user_id", "device_id"}, {"last_seen"} } },
            { QStringLiteral("dm_sessions"),            { {"user_lo", "user_hi"}, {"updated_at"} } },
            // The sync log: the entry's bytes are sealed by their hash in sealed_hash, which a read checks them against.
            { QStringLiteral("sync_log"),               { {"user_id", "seq"}, {"sealed"} } },
            { QStringLiteral("sync_log_pins"),          { {"user_id", "attachment_id"}, {} } },
            { QStringLiteral("sync_log_state"),         { {"user_id"}, {} } },
            // Recovery on any device: the codes' wraps of the code key, the keyring wrap, the admit tokens' hashes.
            { QStringLiteral("dm_code_wraps"),          { {"user_id", "slot"}, {} } },
            { QStringLiteral("dm_keyring_wrap"),        { {"user_id"}, {} } },
            { QStringLiteral("dm_admit_tokens"),        { {"user_id", "token_hash"}, {} } },
            { QStringLiteral("roles"),                  { {"role_id"}, {} } },
            { QStringLiteral("user_roles"),             { {"user_id", "role_id"}, {} } },
            { QStringLiteral("permission_overwrites"),  { {"target_id", "target_kind", "role_id"}, {} } },
            { QStringLiteral("member_overwrites"),      { {"target_id", "target_kind", "user_id"}, {} } },
            { QStringLiteral("channel_own_permissions"),{ {"channel_id"}, {} } },
            { QStringLiteral("member_timeouts"),        { {"user_id"}, {} } },
            { QStringLiteral("channel_moderation"),     { {"channel_id"}, {} } },
            { QStringLiteral("channel_lock_exempt"),    { {"channel_id", "role_id"}, {} } },
            { QStringLiteral("invite_pause"),           { {"id"}, {} } },
            { QStringLiteral("released_usernames"),     { {"username_skeleton", "released_by"}, {} } },
            { QStringLiteral("resume_chains"),          { {"chain_id"}, {} } },
            { QStringLiteral("audit_log"),              { {"entry_id"}, {} } },
            { QStringLiteral("server_settings"),        { {"name"}, {"updated_at"} } },
            { QStringLiteral("server_profile"),         { {"id"}, {"updated_at"} } },
            // created_by is set to NULL by the database when its account goes.
            { QStringLiteral("expressions"),            { {"expression_id"}, {"image", "created_by"} } },
            { QStringLiteral("user_blocks"),            { {"blocker_id", "blocked_id"}, {} } },
            { QStringLiteral("call_moderation"),        { {"user_id"}, {} } },
            { QStringLiteral("voice_settings"),         { {"channel_id"}, {} } },
            { QStringLiteral("voice_rooms"),            { {"room_id"}, {} } },
            { QStringLiteral("voice_room_roles"),       { {"room_id", "role_id"}, {} } },
            { QStringLiteral("voice_room_speakers"),    { {"room_id", "role_id"}, {} } },
            { QStringLiteral("role_menus"),             { {"channel_id"}, {} } },
            { QStringLiteral("role_menu_groups"),       { {"channel_id", "position"}, {} } },
            { QStringLiteral("role_menu_roles"),        { {"channel_id", "role_id"}, {} } },
            { QStringLiteral("media_albums"),           { {"album_id"}, {} } },
            { QStringLiteral("media_album_items"),      { {"album_id", "item_id"}, {} } },
            // The key log (17b-2): its leaves, the hashes of its perfect subtrees, its signed heads.
            { QStringLiteral("keylog_leaves"),          { {"idx"}, {} } },
            { QStringLiteral("keylog_nodes"),           { {"level", "idx"}, {} } },
            { QStringLiteral("keylog_heads"),           { {"size"}, {} } },
            // Plexus links (17g-1): the links, their queues (a body sealed by its hash in body_hash), blocked servers.
            // 17g-3a: a linked server's icon is sealed by peer_icon_hash, a remote profile's avatar by avatar_hash.
            { QStringLiteral("plexus_links"),           { {"link_id"}, {"peer_icon"} } },
            { QStringLiteral("plexus_queue"),           { {"link_id", "seq"}, {"body"} } },
            { QStringLiteral("plexus_blocked_servers"), { {"fingerprint"}, {} } },
            // Cross-server DMs (17g-2a): conversations with people on linked servers, item ids taken, peers' heads.
            { QStringLiteral("dm_remote_sessions"),     { {"local_user_id", "link_id", "remote_user_id"}, {} } },
            { QStringLiteral("plexus_dm_seen"),         { {"link_id", "item_id"}, {} } },
            { QStringLiteral("plexus_peer_heads"),      { {"link_id", "role"}, {} } },
            { QStringLiteral("plexus_dm_sent"),         { {"link_id", "send_id"}, {} } },
            // Files, profiles, blocks and forgetting across links (17g-3a).
            { QStringLiteral("plexus_member_blocks"),   { {"local_user_id", "link_id", "remote_user_id"}, {} } },
            { QStringLiteral("plexus_blocked_users"),   { {"fingerprint", "remote_user_id"}, {} } },
            { QStringLiteral("plexus_remote_profiles"), { {"link_id", "remote_user_id"}, {"avatar"} } },
            { QStringLiteral("plexus_profile_sent"),    { {"link_id", "user_id"}, {} } },
            // Plexus Hubs taken part in (17g-5): the hubs, and which of this server's members joined them.
            { QStringLiteral("plexus_hubs"),            { {"link_id", "hub_id"}, {} } },
            { QStringLiteral("plexus_hub_members"),     { {"link_id", "hub_id", "user_id"}, {} } },
        };
        return all;
    }

    /** @brief The sealed columns of each table, as loadColumns() found them, and every column it has. */
    /**
     * @struct Cascade
     * @brief A foreign key that makes MariaDB delete rows of @c child when their parent row goes.
     */
    struct Cascade {
        QString child;
        QStringList childColumns, parentColumns;
    };

    struct Columns {
        std::shared_mutex mutex;
        QHash<QString, QStringList> byTable;
        QHash<QString, QSet<QString>> present;
        QHash<QString, QList<Cascade>> cascades;  ///< By parent table.
    };
    Columns& columns() { static Columns c; return c; }

    QStringList columnsOf(const QString& table) {
        std::shared_lock<std::shared_mutex> lock(columns().mutex);
        return columns().byTable.value(table);
    }

    /** @brief The key, derived once at start; null before prepareKeys(). */
    struct Key {
        std::shared_mutex mutex;
        unsigned char* bytes = nullptr;
        bool wiped = false;
    };
    Key& key() { static Key k; return k; }

    std::atomic<int> g_failures{0};

    /** @brief Rows reported already, so a row read again and again is logged once; the first few kept for the console. */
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

    QString quoted(const QString& name) {
        QString escaped = name;
        escaped.replace(QLatin1Char('`'), QLatin1String("``"));
        return QLatin1Char('`') + escaped + QLatin1Char('`');
    }

    /** @brief How a row is named in a log line: its table and key, never its other columns. */
    QString nameOf(const QString& table, const QSqlRecord& record) {
        QStringList parts;
        for (const QString& k : specs().value(table).key) parts << record.value(k).toString();
        return table + QLatin1Char('[') + parts.join(QLatin1Char(',')) + QLatin1Char(']');
    }

    std::string flagPath() {
        const std::string keyFile = serverkey::path();
        const auto slash = keyFile.find_last_of('/');
        const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : keyFile.substr(0, slash));
        return dir + "/" + flagFileName();
    }
}

namespace detail {

// A DATETIME column holds a wall-clock time and no zone: its fields are what
// it says, however the driver labels the zone, so neither the read path nor
// the machine's time zone changes the seal.
QByteArray valueBytes(const QVariant& v) {
    if (v.isNull()) return QByteArray(1, '\0');
    QByteArray out(1, '\1');
    switch (v.metaType().id()) {
        case QMetaType::QByteArray: out += v.toByteArray(); break;
        case QMetaType::QDateTime: {
            const QDateTime t = v.toDateTime();
            out += t.date().toString(Qt::ISODate).toLatin1() + 'T' + t.time().toString(Qt::ISODateWithMs).toLatin1();
            break;
        }
        case QMetaType::QDate:      out += v.toDate().toString(Qt::ISODate).toLatin1(); break;
        case QMetaType::QTime:      out += v.toTime().toString(Qt::ISODateWithMs).toLatin1(); break;
        case QMetaType::Bool:       out += v.toBool() ? "1" : "0"; break;
        default:                    out += v.toString().toUtf8(); break;
    }
    return out;
}

QByteArray canonical(const QString& table, const QStringList& cols, const QSqlRecord& record) {
    QByteArray out = QByteArrayLiteral("SynapSYS-row-v1");
    network::appendFramed(out, table.toUtf8());
    for (const QString& c : cols) {
        network::appendFramed(out, c.toUtf8());
        network::appendFramed(out, valueBytes(record.value(c)));
    }
    return out;
}

QByteArray mac(const QByteArray& canonicalBytes) {
    constexpr size_t n = FieldCipher::kKeyBytes;
    unsigned char derived[n];
    const unsigned char* k = nullptr;

    std::shared_lock<std::shared_mutex> lock(key().mutex);
    if (key().wiped) return {};
    if (key().bytes) {
        k = key().bytes;
    } else {
        // Before prepareKeys(), straight from the data key: the start itself, and tests.
        if (!FieldCipher::deriveFromDataKey(kContext, kRowSubkey, derived)) return {};
        k = derived;
    }
    QByteArray out(crypto_generichash_BYTES, 0);
    crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                       reinterpret_cast<const unsigned char*>(canonicalBytes.constData()),
                       static_cast<unsigned long long>(canonicalBytes.size()), k, n);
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
    if (!FieldCipher::deriveFromDataKey(kContext, kRowSubkey, bytes)) {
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

bool isSealed(const QString& table) { return specs().contains(table); }

QStringList sealedTables() { return specs().keys(); }

bool loadColumns(QSqlDatabase& db) {
    // One read for every table: information_schema is slow to ask, and this runs under the schema lock.
    QSqlQuery q(db);
    if (!q.exec(QStringLiteral("SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS "
                               "WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME, ORDINAL_POSITION"))) {
        qWarning() << "rowseal: the columns could not be read:" << q.lastError().text();
        return false;
    }
    QHash<QString, QStringList> found;
    QHash<QString, QSet<QString>> present;
    while (q.next()) {
        const QString table = q.value(0).toString();
        const auto spec = specs().constFind(table);
        if (spec == specs().constEnd()) continue;
        const QString c = q.value(1).toString();
        present[table].insert(c);
        if (c != kColumn && !spec->skip.contains(c)) found[table] << c;
    }
    for (auto it = specs().constBegin(); it != specs().constEnd(); ++it) {
        if (!present.value(it.key()).contains(kColumn) || found.value(it.key()).isEmpty()) {
            qWarning() << "rowseal: table" << it.key() << "has no" << kColumn << "column";
            return false;
        }
    }

    // The deletes MariaDB does by itself: each one is a row whose seal leaves
    // the anchor, so deleteRows() reads them before it deletes their parent.
    QSqlQuery fk(db);
    if (!fk.exec(QStringLiteral(
            "SELECT k.TABLE_NAME, k.CONSTRAINT_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME "
            "FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r "
            "ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME "
            "WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL AND r.DELETE_RULE = 'CASCADE' "
            "ORDER BY k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION"))) {
        qWarning() << "rowseal: the foreign keys could not be read:" << fk.lastError().text();
        return false;
    }
    QHash<QString, QList<Cascade>> cascades;
    QString lastKey;
    Cascade current;
    QString currentParent;
    const auto keep = [&] {
        if (!current.child.isEmpty()) cascades[currentParent] << current;
    };
    while (fk.next()) {
        const QString key = fk.value(0).toString() + QLatin1Char('/') + fk.value(1).toString();
        if (key != lastKey) {
            keep();
            current = Cascade{ fk.value(0).toString(), {}, {} };
            currentParent = fk.value(3).toString();
            lastKey = key;
        }
        current.childColumns << fk.value(2).toString();
        current.parentColumns << fk.value(4).toString();
    }
    keep();

    std::unique_lock<std::shared_mutex> lock(columns().mutex);
    columns().byTable = found;
    columns().present = present;
    columns().cascades = cascades;
    return true;
}

QString selectList(const QString& table) {
    QStringList cols = columnsOf(table);
    for (QString& c : cols) c = quoted(c);
    cols << quoted(kColumn);
    return cols.join(QStringLiteral(", "));
}

namespace {
    /** @brief A row's key as the anchor names it: each value typed, so it binds back exactly. */
    std::string idOf(const QString& table, const QSqlRecord& record) {
        std::vector<std::pair<char, std::string>> typed;
        for (const QString& k : specs().value(table).key) {
            const QVariant v = record.value(k);
            switch (v.metaType().id()) {
                case QMetaType::Int: case QMetaType::LongLong: case QMetaType::Short: case QMetaType::Char:
                    typed.emplace_back('i', std::to_string(v.toLongLong()));
                    break;
                case QMetaType::UInt: case QMetaType::ULongLong: case QMetaType::UShort: case QMetaType::UChar:
                    typed.emplace_back('u', std::to_string(v.toULongLong()));
                    break;
                case QMetaType::QByteArray:
                    typed.emplace_back('b', v.toByteArray().toStdString());
                    break;
                default:
                    typed.emplace_back('s', v.toString().toStdString());
                    break;
            }
        }
        return anchor::encodeSqlKey(typed);
    }

    /** @brief The WHERE that finds the row @p id names, its values bound as they were typed. */
    QString matchOf(const QString& table, const std::string& id, QVariantMap* binds) {
        const QStringList keyCols = specs().value(table).key;
        const auto typed = anchor::decodeSqlKey(id);
        if (typed.size() != static_cast<size_t>(keyCols.size())) return {};
        QStringList match;
        for (qsizetype i = 0; i < keyCols.size(); ++i) {
            const QString name = QStringLiteral(":a_") + keyCols[i];
            match << quoted(keyCols[i]) + QStringLiteral(" = ") + name;
            const auto& [type, value] = typed[static_cast<size_t>(i)];
            switch (type) {
                case 'i': binds->insert(name, QVariant::fromValue<qlonglong>(std::stoll(value))); break;
                case 'u': binds->insert(name, QVariant::fromValue<qulonglong>(std::stoull(value))); break;
                case 'b': binds->insert(name, QByteArray::fromStdString(value)); break;
                default:  binds->insert(name, QString::fromStdString(value)); break;
            }
        }
        return match.join(QStringLiteral(" AND "));
    }

    std::string sealText(const QVariant& v) {
        return v.isNull() ? std::string() : v.toByteArray().toStdString();
    }

    /**
     * @brief Seals again every row of @p table that @p where matches.
     * @param journaled tell the anchor first, as every write does; the start's
     *        own passes do not, and have the table pinned afresh instead.
     */
    bool sealRows(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds, bool journaled) {
        if (!isSealed(table)) return true;
        const QStringList cols = columnsOf(table);
        if (cols.isEmpty()) return false;

        QSqlQuery read(db);
        QString sql = QStringLiteral("SELECT %1 FROM %2").arg(selectList(table), quoted(table));
        if (!where.isEmpty()) sql += QStringLiteral(" WHERE ") + where;
        sql += QStringLiteral(" FOR UPDATE");
        read.prepare(sql);
        for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) read.bindValue(it.key(), it.value());
        if (!read.exec()) {
            qWarning() << "rowseal: rows of" << table << "could not be read to seal:" << read.lastError().text();
            return false;
        }

        // Each row's new seal, worked out before any is written: the anchor
        // hears of them all, the old seal (still in the row) and the new, first.
        struct Row {
            QSqlRecord record;
            QByteArray seal;
        };
        std::vector<Row> rows;
        std::vector<anchor::Change> changes;
        const std::string name = table.toStdString();
        while (read.next()) {
            Row row{ read.record(), {} };
            row.seal = detail::mac(detail::canonical(table, cols, row.record));
            if (row.seal.isEmpty()) return false;
            if (journaled)
                changes.push_back({ anchor::Store::Sql, name, idOf(table, row.record), std::string(),
                                    sealText(row.record.value(kColumn)), std::string(), row.seal.toStdString() });
            rows.push_back(std::move(row));
        }
        if (journaled && !anchor::journal(changes)) {
            qWarning() << "rowseal: the integrity journal could not be written; nothing of" << table << "is written";
            return false;
        }

        const QStringList keyCols = specs().value(table).key;
        QStringList match;
        for (const QString& k : keyCols) match << quoted(k) + QStringLiteral(" = :k_") + k;
        QSqlQuery write(db);
        write.prepare(QStringLiteral("UPDATE %1 SET %2 = :seal WHERE %3")
                          .arg(quoted(table), quoted(kColumn), match.join(QStringLiteral(" AND "))));
        for (const Row& row : rows) {
            write.bindValue(QStringLiteral(":seal"), row.seal);
            for (const QString& k : keyCols) write.bindValue(QStringLiteral(":k_") + k, row.record.value(k));
            if (!write.exec()) {
                qWarning() << "rowseal: a row of" << table << "could not be sealed:" << write.lastError().text();
                return false;
            }
        }
        return true;
    }

    /** @brief A write to a table the scrub found changed behind the server's back is refused. */
    bool refusedReadOnly(const QString& table) {
        if (!anchor::sqlReadOnly(table.toStdString())) return false;
        qWarning().noquote() << "rowseal: table" << table << "is read-only until the operator accepts it; the write is refused";
        return true;
    }
}

bool reseal(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds) {
    if (refusedReadOnly(table)) return false;
    return sealRows(db, table, where, binds, true);
}

namespace {
    /** @brief verify() under the columns @p cols, which the row may have been sealed over before a migration. */
    bool holds(const QString& table, const QStringList& cols, const QSqlRecord& record) {
        const QByteArray stored = record.value(kColumn).toByteArray();
        const QByteArray want = cols.isEmpty() ? QByteArray() : detail::mac(detail::canonical(table, cols, record));

        const bool ok = want.size() == crypto_generichash_BYTES && stored.size() == want.size()
                     && sodium_memcmp(stored.constData(), want.constData(), want.size()) == 0;
        if (!ok) {
            g_failures.fetch_add(1, std::memory_order_relaxed);
            const QString name = nameOf(table, record);
            if (firstReport(name))
                qWarning().noquote() << "[INTEGRITY]" << name << "does not carry the seal this server gives it; it is ignored";
        }
        return ok;
    }
}

bool verify(const QString& table, const QSqlRecord& record) {
    if (!isSealed(table)) return true;
    return holds(table, columnsOf(table), record);
}

bool Hold::read(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds) {
    table_ = table;
    keys_.clear();
    broken_ = false;
    if (!isSealed(table)) return true;
    if (refusedReadOnly(table)) return false;

    QSqlQuery q(db);
    QString sql = QStringLiteral("SELECT %1 FROM %2").arg(selectList(table), quoted(table));
    if (!where.isEmpty()) sql += QStringLiteral(" WHERE ") + where;
    q.prepare(sql + QStringLiteral(" FOR UPDATE"));
    for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
    if (!q.exec()) {
        qWarning() << "rowseal: rows of" << table << "could not be read before a write:" << q.lastError().text();
        return false;
    }
    const QStringList keyCols = specs().value(table).key;
    while (q.next()) {
        const QSqlRecord record = q.record();
        if (!verify(table, record)) {
            broken_ = true;
            continue;
        }
        QVariantMap key;
        for (const QString& k : keyCols) key.insert(k, record.value(k));
        keys_ << key;
    }
    return true;
}

bool Hold::reseal(QSqlDatabase& db) const {
    for (const QVariantMap& key : keys_) {
        QStringList match;
        QVariantMap binds;
        for (auto it = key.constBegin(); it != key.constEnd(); ++it) {
            match << quoted(it.key()) + QStringLiteral(" = :h_") + it.key();
            binds.insert(QStringLiteral(":h_") + it.key(), it.value());
        }
        if (!rowseal::reseal(db, table_, match.join(QStringLiteral(" AND ")), binds)) return false;
    }
    return true;
}

namespace {
    /**
     * @brief The seals of every row a delete of @p where from @p table takes, its cascades' included.
     *
     * A child's rows are found by the same condition, nested: "(its columns)
     * IN (SELECT the parent's columns FROM the parent WHERE ...)", so nothing
     * is read twice and nothing is missed however deep the cascade runs.
     */
    bool collectDeleted(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds, int depth,
                        std::vector<anchor::Change>* out) {
        if (depth > 6) return false;
        if (isSealed(table)) {
            if (refusedReadOnly(table)) return false;
            QStringList cols;
            for (const QString& k : specs().value(table).key) cols << quoted(k);
            cols << quoted(kColumn);
            QSqlQuery q(db);
            QString sql = QStringLiteral("SELECT %1 FROM %2").arg(cols.join(QStringLiteral(", ")), quoted(table));
            if (!where.isEmpty()) sql += QStringLiteral(" WHERE ") + where;
            q.prepare(sql + QStringLiteral(" FOR UPDATE"));
            for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
            if (!q.exec()) {
                qWarning() << "rowseal: rows of" << table << "could not be read before a delete:" << q.lastError().text();
                return false;
            }
            const std::string name = table.toStdString();
            while (q.next()) {
                const std::string seal = sealText(q.value(kColumn));
                if (!seal.empty())
                    out->push_back({ anchor::Store::Sql, name, idOf(table, q.record()), std::string(), seal, std::string(), std::string() });
            }
        }

        QList<Cascade> children;
        {
            std::shared_lock<std::shared_mutex> lock(columns().mutex);
            children = columns().cascades.value(table);
        }
        // An unsealed parent's rows are locked too, so no child is added under them between this read and the delete.
        if (!children.isEmpty() && !isSealed(table)) {
            QSqlQuery lockRows(db);
            QString sql = QStringLiteral("SELECT 1 FROM %1").arg(quoted(table));
            if (!where.isEmpty()) sql += QStringLiteral(" WHERE ") + where;
            lockRows.prepare(sql + QStringLiteral(" FOR UPDATE"));
            for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) lockRows.bindValue(it.key(), it.value());
            if (!lockRows.exec()) return false;
        }
        for (const Cascade& c : children) {
            QStringList childCols, parentCols;
            for (const QString& col : c.childColumns) childCols << quoted(col);
            for (const QString& col : c.parentColumns) parentCols << quoted(col);
            QString parentSet = QStringLiteral("SELECT %1 FROM %2").arg(parentCols.join(QStringLiteral(", ")), quoted(table));
            if (!where.isEmpty()) parentSet += QStringLiteral(" WHERE ") + where;
            const QString childWhere = QStringLiteral("(%1) IN (%2)").arg(childCols.join(QStringLiteral(", ")), parentSet);
            if (!collectDeleted(db, c.child, childWhere, binds, depth + 1, out)) return false;
        }
        return true;
    }
}

bool deleteRows(QSqlDatabase& db, const QString& table, const QString& where, const QVariantMap& binds, int* deleted) {
    if (deleted) *deleted = 0;
    std::vector<anchor::Change> changes;
    if (!collectDeleted(db, table, where, binds, 0, &changes)) return false;
    if (!anchor::journal(changes)) {
        qWarning() << "rowseal: the integrity journal could not be written; nothing of" << table << "is deleted";
        return false;
    }
    QSqlQuery q(db);
    QString sql = QStringLiteral("DELETE FROM %1").arg(quoted(table));
    if (!where.isEmpty()) sql += QStringLiteral(" WHERE ") + where;
    q.prepare(sql);
    for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
    if (!q.exec()) {
        qWarning() << "rowseal: rows of" << table << "could not be deleted:" << q.lastError().text();
        return false;
    }
    if (deleted) *deleted = q.numRowsAffected();
    return true;
}

std::optional<std::string> currentSeal(QSqlDatabase& db, const std::string& table, const std::string& id) {
    const QString t = QString::fromStdString(table);
    QVariantMap binds;
    const QString match = matchOf(t, id, &binds);
    if (match.isEmpty()) return std::nullopt;
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT %1 FROM %2 WHERE %3").arg(quoted(kColumn), quoted(t), match));
    for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
    // A failed read is no answer: "gone" would fold a delete that never happened.
    if (!q.exec()) throw std::runtime_error("rowseal: " + table + " could not be read: " + q.lastError().text().toStdString());
    if (!q.next()) return std::nullopt;
    return sealText(q.value(0));
}

bool scanTable(QSqlDatabase& db, const std::string& table, const std::function<std::vector<std::string>()>& pending,
               const std::function<void(const std::string& bucket, const std::string& seal)>& addSeal,
               std::vector<std::optional<std::string>>* status) {
    const QString t = QString::fromStdString(table);

    // Shared locks on every row and the gaps between, in one transaction:
    // writes still open finish first, new ones wait until it commits.
    if (!db.transaction()) return false;
    QSqlQuery q(db);
    q.setForwardOnly(true);
    if (!q.exec(QStringLiteral("SELECT %1 FROM %2 LOCK IN SHARE MODE").arg(quoted(kColumn), quoted(t)))) {
        qWarning() << "rowseal: table" << t << "could not be read for the scrub:" << q.lastError().text();
        db.rollback();
        return false;
    }
    while (q.next()) {
        const std::string seal = sealText(q.value(0));
        if (!seal.empty()) addSeal(std::string(), seal);
    }

    // Asked only now, still in the transaction: whatever the journal had
    // open for the table when the last row was read, in the same view.
    status->clear();
    for (const std::string& id : pending()) {
        QVariantMap binds;
        const QString match = matchOf(t, id, &binds);
        if (match.isEmpty()) {
            status->push_back(std::nullopt);
            continue;
        }
        QSqlQuery one(db);
        one.prepare(QStringLiteral("SELECT %1 FROM %2 WHERE %3 LOCK IN SHARE MODE").arg(quoted(kColumn), quoted(t), match));
        for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) one.bindValue(it.key(), it.value());
        if (!one.exec()) {
            db.rollback();
            return false;
        }
        status->push_back(one.next() ? std::optional<std::string>(sealText(one.value(0))) : std::nullopt);
    }
    db.commit();
    return true;
}

namespace {
    /**
     * @struct Flag
     * @brief What the flag file records: the database the seals belong to, and each table's sealed columns.
     */
    struct Flag {
        QString instance;
        QHash<QString, QStringList> columns;
    };

    constexpr char kFlagHeader[] = "SynapSYS row seals v1";

    std::string dirOf(const std::string& path) {
        const auto slash = path.find_last_of('/');
        return slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    }

    /** @return false if the file is there but cannot be read or is not one this server wrote; *found says whether it is there. */
    bool readFlag(Flag* flag, bool* found) {
        *found = false;
        const std::string path = flagPath();
        const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return errno == ENOENT;
        *found = true;

        QByteArray text;
        char buffer[4096];
        ssize_t n = 0;
        while ((n = ::read(fd, buffer, sizeof(buffer))) > 0 && text.size() < (1 << 20)) text.append(buffer, n);
        ::close(fd);
        if (n < 0) return false;

        const QList<QByteArray> lines = text.split('\n');
        if (lines.size() < 2 || lines[0] != kFlagHeader || !lines[1].startsWith("instance ")) return false;
        flag->instance = QString::fromLatin1(lines[1].mid(9));
        if (flag->instance.size() != 32) return false;
        for (qsizetype i = 2; i < lines.size(); ++i) {
            if (lines[i].isEmpty()) continue;
            const qsizetype space = lines[i].indexOf(' ');
            if (space <= 0) return false;
            flag->columns.insert(QString::fromLatin1(lines[i].left(space)),
                                 QString::fromLatin1(lines[i].mid(space + 1)).split(QLatin1Char(','), Qt::SkipEmptyParts));
        }
        return true;
    }

    /** @brief Writes the flag whole, beside the old one, then moves it in place; synced with its directory. */
    bool writeFlag(const Flag& flag) {
        QByteArray text = QByteArray(kFlagHeader) + "\ninstance " + flag.instance.toLatin1() + '\n';
        QStringList tables = flag.columns.keys();
        tables.sort();
        for (const QString& t : tables) text += t.toLatin1() + ' ' + flag.columns.value(t).join(QLatin1Char(',')).toLatin1() + '\n';

        const std::string path = flagPath();
        const std::string temp = path + ".new";
        const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        const bool written = ::write(fd, text.constData(), size_t(text.size())) == ssize_t(text.size()) && ::fsync(fd) == 0;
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

    QHash<QString, QStringList> liveColumns() {
        std::shared_lock<std::shared_mutex> lock(columns().mutex);
        return columns().byTable;
    }

    /** @brief The id in the sealed server_settings row, checked under @p cols; empty if missing or broken. */
    QString storedInstance(QSqlDatabase& db, const QStringList& cols) {
        if (cols.isEmpty()) return {};
        QStringList list;
        for (const QString& c : cols) list << quoted(c);
        list << quoted(kColumn);
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM server_settings WHERE name = :n").arg(list.join(QStringLiteral(", "))));
        q.bindValue(QStringLiteral(":n"), kInstanceSetting);
        if (!q.exec() || !q.next()) return {};
        return holds(QStringLiteral("server_settings"), cols, q.record()) ? q.value(QStringLiteral("value")).toString() : QString();
    }

    /** @brief Every row of every sealed table sealed as it stands, a new id stored with them, and the flag written. */
    bool sealAll(QSqlDatabase& db, QString* why) {
        for (const QString& table : sealedTables()) {
            if (!db.transaction()) return false;
            if (!sealRows(db, table, QString(), QVariantMap(), false)) {
                db.rollback();
                return false;
            }
            if (!db.commit()) return false;
            anchor::repin(anchor::Store::Sql, table.toStdString());
        }

        unsigned char id[16];
        randombytes_buf(id, sizeof(id));
        Flag flag;
        flag.instance = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(id), sizeof(id)).toHex());
        flag.columns = liveColumns();

        if (!db.transaction()) return false;
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO server_settings (name, value) VALUES (:n, :v) ON DUPLICATE KEY UPDATE value = VALUES(value)"));
        q.bindValue(QStringLiteral(":n"), kInstanceSetting);
        q.bindValue(QStringLiteral(":v"), flag.instance);
        if (!q.exec() || !sealRows(db, QStringLiteral("server_settings"), QStringLiteral("name = :n"), { { QStringLiteral(":n"), kInstanceSetting } }, false)) {
            db.rollback();
            return false;
        }
        if (!db.commit()) return false;

        if (!writeFlag(flag)) {
            *why = QStringLiteral("the flag file %1 could not be written").arg(QString::fromStdString(flagPath()));
            return false;
        }
        return true;
    }

    /**
     * @brief Seals @p table again under its columns now, each row that held under @p sealedOver.
     *
     * After a migration changed the table: a row someone changed meanwhile
     * still fails, under the new columns as under the old.
     */
    bool resealUnderNewColumns(QSqlDatabase& db, const QString& table, const QStringList& sealedOver) {
        QStringList list;
        for (const QString& c : sealedOver) list << quoted(c);
        list << quoted(kColumn);

        if (!db.transaction()) return false;
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM %2 FOR UPDATE").arg(list.join(QStringLiteral(", ")), quoted(table)))) {
            db.rollback();
            return false;
        }
        const QStringList keyCols = specs().value(table).key;
        QList<QVariantMap> held;
        while (q.next()) {
            const QSqlRecord record = q.record();
            if (!holds(table, sealedOver, record)) continue;
            QVariantMap key;
            for (const QString& k : keyCols) key.insert(k, record.value(k));
            held << key;
        }
        for (const QVariantMap& key : held) {
            QStringList match;
            QVariantMap binds;
            for (auto it = key.constBegin(); it != key.constEnd(); ++it) {
                match << quoted(it.key()) + QStringLiteral(" = :h_") + it.key();
                binds.insert(QStringLiteral(":h_") + it.key(), it.value());
            }
            if (!sealRows(db, table, match.join(QStringLiteral(" AND ")), binds, false)) {
                db.rollback();
                return false;
            }
        }
        if (!db.commit()) return false;
        anchor::repin(anchor::Store::Sql, table.toStdString());
        return true;
    }
}

bool startSeals(QSqlDatabase& db, bool freshSchema, QString* why) {
    const QString flagName = QString::fromStdString(flagPath());
    Flag flag;
    bool found = false;
    if (!readFlag(&flag, &found)) {
        *why = QStringLiteral("the flag file %1 is not one this server wrote. Remove it to seal every row as it stands.").arg(flagName);
        return false;
    }
    if (!found) return sealAll(db, why);

    // The database the seals were made for, or one made at this start.
    const QString stored = storedInstance(db, flag.columns.value(QStringLiteral("server_settings")));
    if (stored.size() != flag.instance.size()
        || sodium_memcmp(stored.toLatin1().constData(), flag.instance.toLatin1().constData(), size_t(stored.size())) != 0) {
        if (freshSchema) return sealAll(db, why);
        *why = QStringLiteral("the MySQL database is not the one this server sealed: it was replaced, restored from a backup "
                              "made before row seals, or its seals were changed. If you put it back on purpose, remove %1 "
                              "and start again; every row is then sealed as it stands.").arg(flagName);
        return false;
    }

    // Tables a migration changed since: sealed again under their new columns.
    const QHash<QString, QStringList> live = liveColumns();
    bool changed = false;
    for (auto it = live.constBegin(); it != live.constEnd(); ++it) {
        const QStringList sealedOver = flag.columns.value(it.key());
        if (sealedOver == it.value()) continue;
        changed = true;

        // A table sealed for the first time: its rows were the server's own, unsealed until now.
        if (sealedOver.isEmpty()) {
            if (!db.transaction()) return false;
            if (!sealRows(db, it.key(), QString(), QVariantMap(), false)) {
                db.rollback();
                return false;
            }
            if (!db.commit()) return false;
            anchor::repin(anchor::Store::Sql, it.key().toStdString());
            continue;
        }

        QSet<QString> present;
        {
            std::shared_lock<std::shared_mutex> lock(columns().mutex);
            present = columns().present.value(it.key());
        }
        for (const QString& c : sealedOver) {
            if (present.contains(c)) continue;
            *why = QStringLiteral("table %1 lost the column %2 its rows are sealed over, so none of them can be checked. "
                                  "A migration must seal them again before it drops a sealed column.").arg(it.key(), c);
            return false;
        }
        if (!resealUnderNewColumns(db, it.key(), sealedOver)) return false;
    }
    if (!changed) return true;

    flag.columns = live;
    if (!writeFlag(flag)) {
        *why = QStringLiteral("the flag file %1 could not be written").arg(flagName);
        return false;
    }
    return true;
}

int failures() { return g_failures.load(std::memory_order_relaxed); }

QStringList failedRows() {
    std::lock_guard<std::mutex> lock(g_reportMutex);
    return g_firstReported;
}

} // namespace synapsys::services::rowseal
