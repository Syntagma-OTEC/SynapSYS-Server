#include "src/services/BlockList.h"

#include "src/security/integrity/RowSeal.h"

#include <QDateTime>
#include <QJsonObject>
#include <QSqlQuery>
#include <QVariant>

using synapsys::services::BlockList;
using synapsys::services::BlockSet;
namespace rowseal = synapsys::services::rowseal;

using synapsys::services::sql::u64;

BlockList::BlockList(UserDatabase& db) : SqlStore(db.pool(), "blocks:") {
    auto guard = acquire();
    QSqlQuery q(guard.db());
    selectAll(q, QStringLiteral("user_blocks"));

    // Left out: rows past the cap (only a hand-edited table has them) and rows without the server's seal.
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("user_blocks"), q.record())) continue;
        set_.add(q.value("blocker_id").toULongLong(), q.value("blocked_id").toULongLong(), q.value("created_ms").toLongLong());
    }
}

QString BlockList::block(uint64_t by, uint64_t who, qint64& atMs) {
    if (by == who) return QStringLiteral("CANNOT_BLOCK_SELF");
    if (by == 0 || who == 0) return QStringLiteral("INVALID_USER_ID");

    std::lock_guard<std::mutex> order(writeMutex_);

    // Writes take turns here, so what is read without the shared lock stays as read until this one is done.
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
        auto t = transaction("saving a block");
        if (!t) return QStringLiteral("SERVER_ERROR");

        // A row already there failed its seal: written over whole, so the seal covers only what the server said.
        QSqlQuery q(t.db());
        q.prepare(QStringLiteral("INSERT INTO user_blocks (blocker_id, blocked_id, created_ms) VALUES (:by, :who, :at) "
                                 "ON DUPLICATE KEY UPDATE created_ms = VALUES(created_ms)"));
        q.bindValue(":by", u64(by));
        q.bindValue(":who", u64(who));
        q.bindValue(":at", now);

        // Sealed by its key in the same transaction, so the row is never seen without its seal.
        if (!t.exec(q)
            || !rowseal::reseal(t.db(), QStringLiteral("user_blocks"), QStringLiteral("blocker_id = :by AND blocked_id = :who"),
                                { { QStringLiteral(":by"), u64(by) }, { QStringLiteral(":who"), u64(who) } })
            || !t.commit())
            return QStringLiteral("SERVER_ERROR");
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
        // Kept in memory too on a failure: a block that stays is safer than one that comes back at the next start.
        auto t = transaction("removing a block");
        if (!t
            || !rowseal::deleteRows(t.db(), QStringLiteral("user_blocks"), QStringLiteral("blocker_id = :by AND blocked_id = :who"),
                                    { { QStringLiteral(":by"), u64(by) }, { QStringLiteral(":who"), u64(who) } })
            || !t.commit())
            return QStringLiteral("SERVER_ERROR");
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
