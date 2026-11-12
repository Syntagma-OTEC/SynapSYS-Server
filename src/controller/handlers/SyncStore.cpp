#include "SyncStore.h"

#include "../../services/RowSeal.h"

#include <QDebug>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QVariant>

#include <deque>
#include <sodium.h>

namespace synapsys::controller::sync {

namespace rowseal = services::rowseal;

namespace {
    const QString kLog = QStringLiteral("sync_log");
    const QString kPins = QStringLiteral("sync_log_pins");
    const QString kState = QStringLiteral("sync_log_state");

    /** @brief Most of the oldest pins read at once to make room; past them an entry does not fit. */
    constexpr int kOldestPinsRead = 10000;

    /** @brief Most rows named in one IN list. */
    constexpr int kBatch = 500;

    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    /** @brief Text, or NULL for none. */
    QVariant textOrNull(const QString& s) { return s.isEmpty() ? QVariant(QMetaType(QMetaType::QString)) : QVariant(s); }

    /** @brief The server's own hash of an entry's sealed bytes, which the row's seal covers in their place. */
    QByteArray hashOf(const QByteArray& sealed) {
        QByteArray out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), static_cast<size_t>(out.size()),
                           reinterpret_cast<const unsigned char*>(sealed.constData()), static_cast<unsigned long long>(sealed.size()),
                           nullptr, 0);
        return out;
    }

    /** @brief A fresh compaction id: 16 random bytes, in hex. */
    QString freshId() {
        QByteArray bytes(16, '\0');
        randombytes_buf(bytes.data(), static_cast<size_t>(bytes.size()));
        return QString::fromLatin1(bytes.toHex());
    }

    /** @brief "(:p0, :p1, ...)" for @p values, bound into @p binds. */
    template <typename T>
    QString inList(const QString& prefix, const QList<T>& values, QVariantMap* binds) {
        QStringList names;
        for (qsizetype i = 0; i < values.size(); ++i) {
            const QString name = QStringLiteral(":%1%2").arg(prefix).arg(i);
            names << name;
            binds->insert(name, QVariant::fromValue(values[i]));
        }
        return QStringLiteral("(") + names.join(QStringLiteral(", ")) + QStringLiteral(")");
    }

    /** @brief Runs @p sql with @p binds; false, logged, on an error. */
    bool run(QSqlQuery& q, const QString& sql, const QVariantMap& binds, const char* what) {
        q.prepare(sql);
        for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
        if (q.exec()) return true;
        qWarning() << "sync log:" << what << "failed:" << q.lastError().text();
        return false;
    }

    /** @brief The account's state row, as read and locked. */
    struct State {
        qint64 nextSeq = 1;
        bool enabled = true;
        qint64 used = 0;
        Lease lease;
        qint64 compactionBytes = 0;
    };

    /** @brief Reads a state row; false if it does not carry its seal. */
    bool stateFrom(const QSqlRecord& r, State* st) {
        if (!rowseal::verify(kState, r)) return false;
        st->nextSeq = r.value("next_seq").toLongLong();
        st->enabled = r.value("enabled").toInt() != 0;
        st->used = r.value("used_bytes").toLongLong();
        st->lease.id = r.value("compaction_id").toString();
        st->lease.device = r.value("compaction_device").toString();
        st->lease.untilMs = r.value("compaction_until").toLongLong();
        st->compactionBytes = r.value("compaction_bytes").toLongLong();
        return st->nextSeq >= 1;
    }

    /**
     * @class Tx
     * @brief One request's transaction on a borrowed connection, rolled back unless committed.
     */
    class Tx {
    public:
        Tx(UserDatabase& users, const char* what) : guard_(users.acquire()), what_(what) {
            open_ = guard_.db().transaction();
            if (!open_) qWarning() << "sync log:" << what_ << "could not start a transaction:" << guard_.db().lastError().text();
        }
        ~Tx() { if (open_) guard_.db().rollback(); }
        Tx(const Tx&) = delete;
        Tx& operator=(const Tx&) = delete;

        bool open() const { return open_; }
        QSqlDatabase& db() { return guard_.db(); }

        bool commit() {
            if (!open_) return false;
            open_ = false;
            if (guard_.db().commit()) return true;
            qWarning() << "sync log:" << what_ << "commit failed:" << guard_.db().lastError().text();
            guard_.db().rollback();
            return false;
        }

    private:
        UserDatabase::ConnectionGuard guard_;
        const char* what_;
        bool open_ = false;
    };

    /**
     * @brief Locks the account's state row, making it on the account's first write; every write starts here.
     *
     * Every write of one account waits here for the one before, so its
     * sequence numbers are handed out and committed in order.
     */
    bool lockState(QSqlDatabase& db, uint64_t userId, State* st) {
        const QVariantMap byUser{ { QStringLiteral(":user_id"), u64(userId) } };

        QSqlQuery make(db);
        if (!run(make, QStringLiteral("INSERT IGNORE INTO sync_log_state (user_id) VALUES (:user_id)"), byUser, "making the state"))
            return false;
        if (make.numRowsAffected() == 1
            && !rowseal::reseal(db, kState, QStringLiteral("user_id = :seal_user"), { { QStringLiteral(":seal_user"), u64(userId) } }))
            return false;

        QSqlQuery q(db);
        if (!run(q, QStringLiteral("SELECT %1 FROM sync_log_state WHERE user_id = :user_id FOR UPDATE").arg(rowseal::selectList(kState)),
                 byUser, "reading the state"))
            return false;

        // A state row without its seal decides nothing: the request fails, and the log waits for the operator.
        return q.next() && stateFrom(q.record(), st);
    }

    /** @brief Writes the state row back, every sealed column, and seals it again. */
    bool writeState(QSqlDatabase& db, uint64_t userId, const State& st) {
        QSqlQuery q(db);
        const bool written = run(q, QStringLiteral(R"SQL(
            UPDATE sync_log_state
            SET next_seq = :next_seq, enabled = :enabled, used_bytes = :used,
                compaction_id = :cid, compaction_device = :cdev, compaction_until = :cuntil, compaction_bytes = :cbytes
            WHERE user_id = :user_id
        )SQL"), { { QStringLiteral(":next_seq"), u64(static_cast<quint64>(st.nextSeq)) },
                  { QStringLiteral(":enabled"), st.enabled ? 1 : 0 },
                  { QStringLiteral(":used"), u64(static_cast<quint64>(std::max<qint64>(0, st.used))) },
                  { QStringLiteral(":cid"), textOrNull(st.lease.id) },
                  { QStringLiteral(":cdev"), textOrNull(st.lease.device) },
                  { QStringLiteral(":cuntil"), u64(static_cast<quint64>(std::max<qint64>(0, st.lease.untilMs))) },
                  { QStringLiteral(":cbytes"), u64(static_cast<quint64>(std::max<qint64>(0, st.compactionBytes))) },
                  { QStringLiteral(":user_id"), u64(userId) } }, "writing the state");
        return written && rowseal::reseal(db, kState, QStringLiteral("user_id = :seal_user"), { { QStringLiteral(":seal_user"), u64(userId) } });
    }

    /** @brief A lapsed compaction's pages go, and its lease with them. */
    bool settleLease(QSqlDatabase& db, uint64_t userId, qint64 nowMs, State* st) {
        if (!st->lease.lapsed(nowMs)) return true;
        if (!rowseal::deleteRows(db, kLog, QStringLiteral("user_id = :user_id AND pending = 1"), { { QStringLiteral(":user_id"), u64(userId) } }))
            return false;
        st->lease = Lease{};
        st->compactionBytes = 0;
        return true;
    }

    /** @brief Counts the bytes on file again, exactly: entries and pins against the cap, a running compaction's pages apart. */
    bool recount(QSqlDatabase& db, uint64_t userId, State* st) {
        const QVariantMap byUser{ { QStringLiteral(":user_id"), u64(userId) } };
        QSqlQuery q(db);
        if (!run(q, QStringLiteral(R"SQL(
                SELECT COALESCE(SUM(CASE WHEN pending = 0 THEN size ELSE 0 END), 0),
                       COALESCE(SUM(CASE WHEN pending = 1 THEN size ELSE 0 END), 0)
                FROM sync_log WHERE user_id = :user_id
            )SQL"), byUser, "counting the entries") || !q.next())
            return false;
        const qint64 entries = q.value(0).toLongLong();
        st->compactionBytes = q.value(1).toLongLong();

        QSqlQuery p(db);
        if (!run(p, QStringLiteral("SELECT COALESCE(SUM(size), 0) FROM sync_log_pins WHERE user_id = :user_id"), byUser, "counting the pins")
            || !p.next())
            return false;
        st->used = entries + p.value(0).toLongLong();
        return true;
    }

    /** @brief The account's pins among @p ids that carry their seal. */
    bool pinsAmong(QSqlDatabase& db, uint64_t userId, const QStringList& ids, QSet<QString>* out) {
        for (qsizetype from = 0; from < ids.size(); from += kBatch) {
            QVariantMap binds{ { QStringLiteral(":user_id"), u64(userId) } };
            const QString set = inList(QStringLiteral("a"), ids.mid(from, kBatch), &binds);
            QSqlQuery q(db);
            if (!run(q, QStringLiteral("SELECT %1 FROM sync_log_pins WHERE user_id = :user_id AND attachment_id IN %2")
                            .arg(rowseal::selectList(kPins), set), binds, "reading pins"))
                return false;
            while (q.next())
                if (rowseal::verify(kPins, q.record())) out->insert(q.value("attachment_id").toString());
        }
        return true;
    }

    /** @brief Deletes the account's pins among @p ids. */
    bool dropPins(QSqlDatabase& db, uint64_t userId, const QStringList& ids) {
        for (qsizetype from = 0; from < ids.size(); from += kBatch) {
            QVariantMap binds{ { QStringLiteral(":user_id"), u64(userId) } };
            const QString set = inList(QStringLiteral("a"), ids.mid(from, kBatch), &binds);
            if (!rowseal::deleteRows(db, kPins, QStringLiteral("user_id = :user_id AND attachment_id IN ") + set, binds)) return false;
        }
        return true;
    }

    /** @brief Every pin of the account, by attachment. */
    bool allPins(QSqlDatabase& db, uint64_t userId, QStringList* out) {
        QSqlQuery q(db);
        if (!run(q, QStringLiteral("SELECT attachment_id FROM sync_log_pins WHERE user_id = :user_id"),
                 { { QStringLiteral(":user_id"), u64(userId) } }, "listing pins"))
            return false;
        while (q.next()) out->append(q.value(0).toString());
        return true;
    }

    /**
     * @brief Writes one entry and seals its row.
     * @param duplicate Set when a once entry with its tag is on file after all (the unique key said so).
     */
    bool insertEntry(QSqlDatabase& db, uint64_t userId, qint64 seq, const EntryIn& e, const QString& deviceId,
                     const QString& compactionId, bool* duplicate) {
        *duplicate = false;
        QSqlQuery q(db);
        q.prepare(QStringLiteral(R"SQL(
            INSERT INTO sync_log (user_id, seq, skv, tag, once, once_tag, kind, size, sealed, sealed_hash, device_id, pending, compaction_id)
            VALUES (:user_id, :seq, :skv, :tag, :once, :once_tag, :kind, :size, :sealed, :sealed_hash, :device_id, :pending, :cid)
        )SQL"));
        q.bindValue(":user_id", u64(userId));
        q.bindValue(":seq", u64(static_cast<quint64>(seq)));
        q.bindValue(":skv", e.skv);
        q.bindValue(":tag", e.tag);
        q.bindValue(":once", e.once ? 1 : 0);
        q.bindValue(":once_tag", e.once ? QVariant(e.tag) : QVariant(QMetaType(QMetaType::QByteArray)));
        q.bindValue(":kind", static_cast<int>(e.kind));
        q.bindValue(":size", static_cast<quint32>(e.blob.size()));
        q.bindValue(":sealed", e.blob);
        q.bindValue(":sealed_hash", hashOf(e.blob));
        q.bindValue(":device_id", deviceId);
        q.bindValue(":pending", compactionId.isEmpty() ? 0 : 1);
        q.bindValue(":cid", textOrNull(compactionId));
        if (!q.exec()) {
            // A once tag on file under a row whose seal failed, so the check above did not count it.
            if (q.lastError().nativeErrorCode() == QLatin1String("1062")) {
                *duplicate = true;
                return true;
            }
            qWarning() << "sync log: an entry could not be written:" << q.lastError().text();
            return false;
        }
        return rowseal::reseal(db, kLog, QStringLiteral("user_id = :seal_user AND seq = :seal_seq"),
                               { { QStringLiteral(":seal_user"), u64(userId) }, { QStringLiteral(":seal_seq"), u64(static_cast<quint64>(seq)) } });
    }

    /** @brief Writes one pin and seals its row. */
    bool insertPin(QSqlDatabase& db, uint64_t userId, const PinRef& pin, qint64 seq) {
        QSqlQuery q(db);
        if (!run(q, QStringLiteral("INSERT INTO sync_log_pins (user_id, attachment_id, seq, size) VALUES (:user_id, :a, :seq, :size)"),
                 { { QStringLiteral(":user_id"), u64(userId) }, { QStringLiteral(":a"), pin.attachmentId },
                   { QStringLiteral(":seq"), u64(static_cast<quint64>(seq)) }, { QStringLiteral(":size"), u64(static_cast<quint64>(pin.size)) } },
                 "writing a pin"))
            return false;
        return rowseal::reseal(db, kPins, QStringLiteral("user_id = :seal_user AND attachment_id = :seal_a"),
                               { { QStringLiteral(":seal_user"), u64(userId) }, { QStringLiteral(":seal_a"), pin.attachmentId } });
    }

    /** @brief The account's oldest pins, those that carry their seal, but those in @p except. */
    bool oldestPins(QSqlDatabase& db, uint64_t userId, const QSet<QString>& except, std::deque<PinRef>* out) {
        out->clear();
        QSqlQuery q(db);
        if (!run(q, QStringLiteral("SELECT %1 FROM sync_log_pins WHERE user_id = :user_id ORDER BY seq, attachment_id LIMIT %2")
                        .arg(rowseal::selectList(kPins)).arg(kOldestPinsRead),
                 { { QStringLiteral(":user_id"), u64(userId) } }, "reading the oldest pins"))
            return false;
        while (q.next()) {
            if (!rowseal::verify(kPins, q.record())) continue;
            const QString id = q.value("attachment_id").toString();
            if (!except.contains(id)) out->push_back({ id, q.value("size").toLongLong() });
        }
        return true;
    }
}

AppendResult SyncStore::append(uint64_t userId, const QString& deviceId, const QVector<StoreEntry>& entries, qint64 cap, qint64 nowMs) {
    AppendResult out;
    Tx tx(db_, "append");
    if (!tx.open()) return out;
    QSqlDatabase& db = tx.db();

    State st;
    if (!lockState(db, userId, &st) || !settleLease(db, userId, nowMs, &st)) return out;

    // Which once entries are on file already: their tags, read under the lock every writer takes.
    QVector<EntryIn> keys(entries.size());
    QList<QByteArray> onceTags;
    QStringList asked;
    for (qsizetype i = 0; i < entries.size(); ++i) {
        keys[i].once = entries[i].in->once;
        keys[i].tag = entries[i].in->tag;
        if (keys[i].once) onceTags << keys[i].tag;
        for (const PinRef& p : entries[i].pins) asked << p.attachmentId;
    }

    QSet<QByteArray> onFile;
    for (qsizetype from = 0; from < onceTags.size(); from += kBatch) {
        QVariantMap binds{ { QStringLiteral(":user_id"), u64(userId) } };
        const QString set = inList(QStringLiteral("t"), onceTags.mid(from, kBatch), &binds);
        QSqlQuery q(db);
        if (!run(q, QStringLiteral("SELECT %1 FROM sync_log WHERE user_id = :user_id AND once_tag IN %2").arg(rowseal::selectList(kLog), set),
                 binds, "reading once tags"))
            return out;
        while (q.next())
            if (rowseal::verify(kLog, q.record())) onFile.insert(q.value("tag").toByteArray());
    }
    const QVector<bool> exists = onceConflicts(keys, onFile);

    // The pins the account has already, among those asked for: kept, and counted once.
    QSet<QString> already;
    asked.removeDuplicates();
    if (!pinsAmong(db, userId, asked, &already)) return out;

    std::deque<PinRef> oldest;
    bool oldestRead = false;
    QSet<QString> pinnedNow;
    QSet<QString> keptNow;   // Pins this frame reported kept: room is never made by letting them go.

    out.results.resize(entries.size());
    for (qsizetype i = 0; i < entries.size(); ++i) {
        const EntryIn& e = *entries[i].in;
        EntryResult& r = out.results[i];
        const qint64 size = e.blob.size();

        if (e.kind == Kind::Message && !st.enabled) {
            r.code = EntryResult::Code::Disabled;
            continue;
        }
        if (exists[i]) {
            r.code = EntryResult::Code::Exists;
            continue;
        }

        // A compaction's page: the lease holder's, apart from the cap, and the lease runs on.
        if (e.kind == Kind::Snapshot) {
            if (!mayAppendPage(st.lease, deviceId, nowMs, e.compactionId).isEmpty()) {
                r.code = EntryResult::Code::NoCompaction;
                continue;
            }
            if (!pageFits(st.compactionBytes, cap, size)) {
                r.code = EntryResult::Code::LogFull;
                continue;
            }

            bool duplicate = false;
            if (!insertEntry(db, userId, st.nextSeq, e, deviceId, st.lease.id, &duplicate)) return AppendResult{};
            r.code = EntryResult::Code::Stored;
            r.seq = st.nextSeq++;
            st.compactionBytes += size;
            st.lease.untilMs = nowMs + kLeaseMs;
            continue;
        }

        // Its pins: only a message's, and those the account has not taken yet count against the cap.
        QVector<PinRef> fresh;
        qint64 incoming = size;
        if (e.kind == Kind::Message) {
            for (const PinRef& p : entries[i].pins) {
                if (already.contains(p.attachmentId) || pinnedNow.contains(p.attachmentId)) {
                    r.kept << p.attachmentId;
                    keptNow.insert(p.attachmentId);
                    continue;
                }
                fresh << p;
                incoming += std::max<qint64>(0, p.size);
            }
        }

        // Past the cap the oldest pins go, but only when that makes it fit, and never one this frame keeps or took.
        Room room;
        room.fits = st.used + incoming <= cap;
        QVector<PinRef> candidates;
        if (!room.fits) {
            if (!oldestRead) {
                if (!oldestPins(db, userId, pinnedNow, &oldest)) return AppendResult{};
                oldestRead = true;
            }
            candidates = trimCandidates(oldest, keptNow + pinnedNow);
            room = makeRoom(st.used, cap, incoming, candidates);
        }
        if (!room.fits) {
            r.code = EntryResult::Code::LogFull;
            continue;
        }

        if (room.unpin > 0) {
            QStringList gone;
            for (int n = 0; n < room.unpin; ++n) gone << candidates[n].attachmentId;
            if (!dropPins(db, userId, gone)) return AppendResult{};

            const QSet<QString> goneSet(gone.cbegin(), gone.cend());
            oldest.erase(std::remove_if(oldest.begin(), oldest.end(), [&goneSet](const PinRef& p) { return goneSet.contains(p.attachmentId); }),
                         oldest.end());
            for (const QString& id : gone) already.remove(id);
            out.unpinned << gone;
            st.used -= room.freed;
        }

        bool duplicate = false;
        if (!insertEntry(db, userId, st.nextSeq, e, deviceId, QString(), &duplicate)) return AppendResult{};
        if (duplicate) {
            r.code = EntryResult::Code::Exists;
            continue;
        }

        for (const PinRef& p : fresh) {
            if (!insertPin(db, userId, p, st.nextSeq)) return AppendResult{};
            pinnedNow.insert(p.attachmentId);
            r.pinned << p.attachmentId;
        }

        r.code = EntryResult::Code::Stored;
        r.seq = st.nextSeq++;
        st.used += incoming;
    }

    if (!writeState(db, userId, st) || !tx.commit()) return AppendResult{};

    // A pin let go of for room and taken again by a later entry of the frame is held: not the handler's to release.
    out.unpinned = pinsNotHeld(out.unpinned, pinnedNow);

    out.ok = true;
    out.used = st.used;
    out.enabled = st.enabled;
    return out;
}

ReadResult SyncStore::read(uint64_t userId, qint64 afterSeq, int maxEntries) {
    ReadResult out;
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();
    const QVariantMap byUser{ { QStringLiteral(":user_id"), u64(userId) } };

    // What the switch line shows: none yet is an empty log with the switch on.
    {
        QSqlQuery q(db);
        if (!run(q, QStringLiteral("SELECT %1 FROM sync_log_state WHERE user_id = :user_id").arg(rowseal::selectList(kState)), byUser,
                 "reading the state"))
            return out;
        if (q.next()) {
            State st;
            if (!stateFrom(q.record(), &st)) return out;
            out.used = st.used;
            out.enabled = st.enabled;
        }
    }

    // Sizes first, without the bytes: how many make a page.
    const int asked = std::clamp(maxEntries, 1, kMaxReadEntries);
    QVariantMap after = byUser;
    after.insert(QStringLiteral(":after"), u64(static_cast<quint64>(afterSeq)));
    QVector<qint64> seqs, sizes;
    {
        QSqlQuery q(db);
        if (!run(q, QStringLiteral(R"SQL(
                SELECT seq, size FROM sync_log
                WHERE user_id = :user_id AND seq > :after AND pending = 0
                ORDER BY seq LIMIT %1
            )SQL").arg(asked + 1), after, "reading sizes"))
            return out;
        while (q.next()) {
            seqs << q.value(0).toLongLong();
            sizes << q.value(1).toLongLong();
        }
    }

    const PagePlan plan = planPage(seqs, sizes, asked, afterSeq);
    out.more = plan.more;
    out.upto = plan.upto;
    out.ok = true;
    if (plan.seqs.isEmpty()) return out;

    // Exactly the entries sized: a page committed meanwhile does not join this one, however large.
    QVariantMap binds = byUser;
    const QString set = inList(QStringLiteral("s"), QList<quint64>(plan.seqs.cbegin(), plan.seqs.cend()), &binds);
    QSqlQuery q(db);
    if (!run(q, QStringLiteral(R"SQL(
            SELECT %1, sealed FROM sync_log
            WHERE user_id = :user_id AND pending = 0 AND seq IN %2
            ORDER BY seq
        )SQL").arg(rowseal::selectList(kLog), set), binds, "reading entries")) {
        out.ok = false;
        return out;
    }

    while (q.next()) {
        // Its row, and its bytes by their hash: either changed behind the server's back, and it is not there.
        const QSqlRecord r = q.record();
        const QByteArray sealed = r.value("sealed").toByteArray();
        const QByteArray want = r.value("sealed_hash").toByteArray();
        if (!rowseal::verify(kLog, r) || want.size() != crypto_generichash_BYTES || sealed.size() != r.value("size").toLongLong()
            || sodium_memcmp(hashOf(sealed).constData(), want.constData(), crypto_generichash_BYTES) != 0) {
            qWarning() << "[INTEGRITY] sync log entry" << r.value("seq").toLongLong() << "of account" << userId
                       << "does not match its seal; it is left out";
            continue;
        }

        ReadEntry e;
        e.seq = r.value("seq").toLongLong();
        e.skv = r.value("skv").toUInt();
        e.tag = r.value("tag").toByteArray();
        e.kind = r.value("kind").toInt();
        e.sealed = sealed;
        e.device = r.value("device_id").toString();
        out.entries << e;
    }
    return out;
}

BeginResult SyncStore::begin(uint64_t userId, const QString& deviceId, qint64 nowMs) {
    BeginResult out;
    Tx tx(db_, "compaction start");
    if (!tx.open()) return out;
    QSqlDatabase& db = tx.db();

    State st;
    if (!lockState(db, userId, &st) || !settleLease(db, userId, nowMs, &st)) return out;

    if (const QString error = mayBegin(st.lease, deviceId, nowMs); !error.isEmpty()) {
        out.ok = true;
        out.error = error;
        out.retryAfterSeconds = static_cast<int>(std::clamp<qint64>((st.lease.untilMs - nowMs + 999) / 1000, 1, kLeaseMs / 1000));
        return out;
    }

    // The same device starting again gives up what it had begun.
    if (st.lease.held(nowMs)
        && !rowseal::deleteRows(db, kLog, QStringLiteral("user_id = :user_id AND pending = 1"), { { QStringLiteral(":user_id"), u64(userId) } }))
        return out;

    st.lease = Lease{ freshId(), deviceId, nowMs + kLeaseMs };
    st.compactionBytes = 0;
    if (!writeState(db, userId, st) || !tx.commit()) return out;

    out.ok = true;
    out.compactionId = st.lease.id;
    out.untilMs = st.lease.untilMs;
    return out;
}

CommitResult SyncStore::commit(uint64_t userId, const QString& deviceId, const Commit& commit, qint64 nowMs) {
    CommitResult out;
    Tx tx(db_, "compaction commit");
    if (!tx.open()) return out;
    QSqlDatabase& db = tx.db();
    const QVariantMap byUser{ { QStringLiteral(":user_id"), u64(userId) } };

    State st;
    if (!lockState(db, userId, &st) || !settleLease(db, userId, nowMs, &st)) return out;

    // The pages this compaction uploaded and has not committed.
    QVector<qint64> pending;
    {
        QVariantMap binds = byUser;
        binds.insert(QStringLiteral(":cid"), commit.compactionId);
        QSqlQuery q(db);
        if (!run(q, QStringLiteral("SELECT %1 FROM sync_log WHERE user_id = :user_id AND pending = 1 AND compaction_id = :cid ORDER BY seq")
                        .arg(rowseal::selectList(kLog)), binds, "reading pages"))
            return out;
        while (q.next())
            if (rowseal::verify(kLog, q.record())) pending << q.value("seq").toLongLong();
    }

    if (const QString error = checkCommit(st.lease, deviceId, nowMs, commit, pending, st.nextSeq); !error.isEmpty()) {
        out.ok = true;
        out.error = error;
        return out;
    }

    // What the fold dropped: those of the account's pins.
    QSet<QString> pinned;
    if (!pinsAmong(db, userId, commit.unpin, &pinned)) return out;
    const QStringList gone(pinned.cbegin(), pinned.cend());
    if (!dropPins(db, userId, gone)) return out;

    // What the pages replace, earlier pages among them.
    QVariantMap upto = byUser;
    upto.insert(QStringLiteral(":upto"), u64(static_cast<quint64>(commit.uptoSeq)));
    if (!rowseal::deleteRows(db, kLog, QStringLiteral("user_id = :user_id AND seq <= :upto"), upto, &out.deleted)) return out;

    // The pages count from now on, readable by every device, under fresh numbers past the log's end:
    // a reader whose cursor went past the numbers they were uploaded under still reaches them.
    const qint64 shift = pageShift(commit.pageSeqs, st.nextSeq);
    for (qsizetype from = 0; from < commit.pageSeqs.size(); from += kBatch) {
        const QVector<qint64> batch = commit.pageSeqs.mid(from, kBatch);
        QVector<qint64> moved;
        for (const qint64 seq : batch) moved << seq + shift;

        QVariantMap binds = byUser;
        binds.insert(QStringLiteral(":shift"), u64(static_cast<quint64>(shift)));
        const QString set = inList(QStringLiteral("s"), QList<quint64>(batch.cbegin(), batch.cend()), &binds);
        const QString where = QStringLiteral("user_id = :user_id AND pending = 1 AND seq IN ") + set;

        QSqlQuery copy(db);
        if (!run(copy, QStringLiteral(R"SQL(
                INSERT INTO sync_log (user_id, seq, skv, tag, once, once_tag, kind, size, sealed, sealed_hash, device_id, pending,
                                      compaction_id, created_at)
                SELECT user_id, seq + :shift, skv, tag, once, once_tag, kind, size, sealed, sealed_hash, device_id, 0, NULL, created_at
                FROM sync_log WHERE %1
            )SQL").arg(where), binds, "committing pages")
            || copy.numRowsAffected() != batch.size()
            || !rowseal::deleteRows(db, kLog, where, binds))
            return out;

        QVariantMap sealBinds{ { QStringLiteral(":seal_user"), u64(userId) } };
        const QString movedSet = inList(QStringLiteral("m"), QList<quint64>(moved.cbegin(), moved.cend()), &sealBinds);
        if (!rowseal::reseal(db, kLog, QStringLiteral("user_id = :seal_user AND seq IN ") + movedSet, sealBinds)) return out;
        out.pageSeqs << moved;
    }
    st.nextSeq = out.pageSeqs.back() + 1;

    // Those it uploaded but did not name go.
    QVariantMap left = byUser;
    left.insert(QStringLiteral(":cid"), commit.compactionId);
    if (!rowseal::deleteRows(db, kLog, QStringLiteral("user_id = :user_id AND pending = 1 AND compaction_id = :cid"), left)) return out;

    st.lease = Lease{};
    if (!recount(db, userId, &st) || !writeState(db, userId, st) || !tx.commit()) return out;

    out.ok = true;
    out.used = st.used;
    out.unpinned = gone;
    return out;
}

SwitchResult SyncStore::setEnabled(uint64_t userId, bool enabled, qint64 nowMs) {
    SwitchResult out;
    Tx tx(db_, "history switch");
    if (!tx.open()) return out;
    QSqlDatabase& db = tx.db();
    const QVariantMap byUser{ { QStringLiteral(":user_id"), u64(userId) } };

    State st;
    if (!lockState(db, userId, &st) || !settleLease(db, userId, nowMs, &st)) return out;

    out.changed = st.enabled != enabled;
    if (out.changed && !enabled) {
        // Off: every kept message and every pin go; the settings and state stay.
        if (!rowseal::deleteRows(db, kLog, QStringLiteral("user_id = :user_id AND kind = 2"), byUser)
            || !allPins(db, userId, &out.unpinned)
            || !rowseal::deleteRows(db, kPins, QStringLiteral("user_id = :user_id"), byUser))
            return SwitchResult{};
    }
    st.enabled = enabled;

    if (!recount(db, userId, &st) || !writeState(db, userId, st) || !tx.commit()) return SwitchResult{};

    out.ok = true;
    out.enabled = st.enabled;
    out.used = st.used;
    return out;
}

std::optional<QSet<QString>> SyncStore::heldPins(uint64_t userId, const QStringList& ids) {
    QSet<QString> held;
    if (ids.isEmpty()) return held;

    auto guard = db_.acquire();
    if (!pinsAmong(guard.db(), userId, ids, &held)) return std::nullopt;
    return held;
}

int SyncStore::settleLapsedLeases(qint64 nowMs, int limit) {
    // The accounts whose compaction lapsed, read without a lock; each is settled under its own.
    QList<quint64> users;
    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        if (!run(q, QStringLiteral(R"SQL(
                SELECT user_id FROM sync_log_state
                WHERE compaction_id IS NOT NULL AND compaction_until <= :now
                ORDER BY user_id LIMIT %1
            )SQL").arg(std::max(1, limit)), { { QStringLiteral(":now"), u64(static_cast<quint64>(std::max<qint64>(0, nowMs))) } },
                 "listing lapsed compactions"))
            return 0;
        while (q.next()) users << q.value(0).toULongLong();
    }

    int settled = 0;
    for (const quint64 userId : users) {
        Tx tx(db_, "settling a lapsed compaction");
        if (!tx.open()) continue;

        // Asked again under the lock: the device may have committed or begun again meanwhile.
        State st;
        if (!lockState(tx.db(), userId, &st) || !st.lease.lapsed(nowMs)) continue;
        if (!settleLease(tx.db(), userId, nowMs, &st) || !recount(tx.db(), userId, &st) || !writeState(tx.db(), userId, st)
            || !tx.commit())
            continue;
        ++settled;
    }
    return settled;
}

}
