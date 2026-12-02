#include "src/services/BlockList.h"

#include "src/security/integrity/RowSeal.h"

#include <QDateTime>
#include <QDebug>
#include <QJsonObject>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <stdexcept>

using synapsys::services::BlockList;
using synapsys::services::BlockSet;
namespace rowseal = synapsys::services::rowseal;

namespace {
    QVariant u64(uint64_t v) { return QVariant::fromValue<quint64>(v); }
}

BlockList::BlockList(UserDatabase& db) : db_(db) {
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    if (!q.exec(QStringLiteral("SELECT %1 FROM user_blocks").arg(rowseal::selectList(QStringLiteral("user_blocks")))))
        throw std::runtime_error("BlockList: cannot read the blocks: " + q.lastError().text().toStdString());

    // Rows past the cap, which only a hand-edited table holds, are left out
    // here and stay unused until some of the others are removed. A row without
    // the server's seal was not written by it and is left out too.
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("user_blocks"), q.record())) continue;
        set_.add(q.value("blocker_id").toULongLong(), q.value("blocked_id").toULongLong(), q.value("created_ms").toLongLong());
    }
}

QString BlockList::block(uint64_t by, uint64_t who, qint64& atMs) {
    if (by == who) return QStringLiteral("CANNOT_BLOCK_SELF");
    if (by == 0 || who == 0) return QStringLiteral("INVALID_USER_ID");

    std::lock_guard<std::mutex> order(writeMutex_);

    // Only writes change the set, and they take turns here: what is read
    // without the shared lock stays as read until this one is done.
    {
        std::shared_lock<std::shared_mutex> read(mutex_);
        if (set_.blocks(by, who)) {
            atMs = set_.since(by, who);
            return {};
        }
        if (set_.countOf(by) >= BlockSet::kMaxPerUser) return QStringLiteral("BLOCK_LIMIT");
    }

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) {
            qWarning() << "Could not save a block:" << db.lastError().text();
            return QStringLiteral("SERVER_ERROR");
        }

        // A row already there is one the set does not hold, so one that failed
        // its seal: written over whole, every sealed column, so the seal covers only what the server said.
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO user_blocks (blocker_id, blocked_id, created_ms) VALUES (:by, :who, :at) "
                                 "ON DUPLICATE KEY UPDATE created_ms = VALUES(created_ms)"));
        q.bindValue(":by", u64(by));
        q.bindValue(":who", u64(who));
        q.bindValue(":at", now);
        const bool saved = q.exec();
        if (!saved) qWarning() << "Could not save a block:" << q.lastError().text();

        // Sealed by its key in the same transaction, so the row is never seen without its seal.
        if (!saved
            || !rowseal::reseal(db, QStringLiteral("user_blocks"), QStringLiteral("blocker_id = :by AND blocked_id = :who"),
                                { { QStringLiteral(":by"), u64(by) }, { QStringLiteral(":who"), u64(who) } })
            || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }

    std::unique_lock<std::shared_mutex> write(mutex_);
    set_.add(by, who, now);
    atMs = now;
    return {};
}

QString BlockList::unblock(uint64_t by, uint64_t who) {
    std::lock_guard<std::mutex> order(writeMutex_);

    {
        std::shared_lock<std::shared_mutex> read(mutex_);
        if (!set_.blocks(by, who)) return {};
    }

    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        const bool removed = db.transaction()
                             && rowseal::deleteRows(db, QStringLiteral("user_blocks"), QStringLiteral("blocker_id = :by AND blocked_id = :who"),
                                                    { { QStringLiteral(":by"), u64(by) }, { QStringLiteral(":who"), u64(who) } })
                             && db.commit();
        if (!removed) {
            // Kept in memory too: a block that stays is safer than one that
            // lifts here and comes back at the next start.
            db.rollback();
            qWarning() << "Could not remove a block";
            return QStringLiteral("SERVER_ERROR");
        }
    }

    std::unique_lock<std::shared_mutex> write(mutex_);
    set_.remove(by, who);
    return {};
}

BlockList::Between BlockList::between(uint64_t first, uint64_t second) const {
    std::shared_lock<std::shared_mutex> read(mutex_);
    if (set_.blocks(first, second)) return Between::First;
    if (set_.blocks(second, first)) return Between::Second;
    return Between::None;
}

std::vector<uint64_t> BlockList::blockedBy(uint64_t by) const {
    std::vector<BlockSet::Entry> entries;
    {
        std::shared_lock<std::shared_mutex> read(mutex_);
        entries = set_.of(by);
    }

    std::vector<uint64_t> out;
    out.reserve(entries.size());
    for (const auto& e : entries) out.push_back(e.userId);
    return out;
}

QJsonArray BlockList::json(uint64_t by) const {
    std::vector<BlockSet::Entry> entries;
    {
        std::shared_lock<std::shared_mutex> read(mutex_);
        entries = set_.of(by);
    }

    QJsonArray out;
    for (const auto& e : entries)
        out.append(QJsonObject{ {"userId", QString::number(e.userId)}, {"at", QString::number(e.atMs)} });
    return out;
}

void BlockList::forgetUser(uint64_t userId) {
    std::lock_guard<std::mutex> order(writeMutex_);
    std::unique_lock<std::shared_mutex> write(mutex_);
    set_.forget(userId);
}

void BlockList::forgetBlocksBy(uint64_t userId) {
    std::lock_guard<std::mutex> order(writeMutex_);
    std::unique_lock<std::shared_mutex> write(mutex_);
    set_.forgetBlocker(userId);
}
