#include "src/security/integrity/KeyLog.h"

#include "src/security/integrity/IntegrityAnchor.h"
#include "src/security/integrity/RowSeal.h"
#include "src/store/sql/UserDatabase.h"
#include "src/shared/SecureProtocol.h"
#include "src/security/ServerIdentity.h"

#include <sodium.h>

#include <QDateTime>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>

namespace synapsys::services {

namespace {
    const QString kLeaves = QStringLiteral("keylog_leaves");
    const QString kNodes = QStringLiteral("keylog_nodes");
    const QString kHeads = QStringLiteral("keylog_heads");

    /** @brief Most leaves of one account and kind looked at to find the one an answer hands out. */
    constexpr int kLeafCandidates = 8;

    /** @brief Whether @p id is a device id: 32 lower-case hex digits. */
    bool isDeviceId(const QString& id) {
        if (id.size() != 32) return false;
        for (const QChar c : id)
            if (!((c >= QLatin1Char('0') && c <= QLatin1Char('9')) || (c >= QLatin1Char('a') && c <= QLatin1Char('f')))) return false;
        return true;
    }

    /** @brief Whether @p ids are device ids, sorted, each once. */
    bool isSortedIdList(const QStringList& ids) {
        for (qsizetype i = 0; i < ids.size(); ++i) {
            if (!isDeviceId(ids[i])) return false;
            if (i > 0 && ids[i - 1] >= ids[i]) return false;
        }
        return true;
    }

    bool sameBytes(const QByteArray& a, const QByteArray& b) {
        return a.size() == b.size() && sodium_memcmp(a.constData(), b.constData(), size_t(a.size())) == 0;
    }

    QVariant u64(uint64_t v) { return QVariant::fromValue<qulonglong>(v); }

    /** @brief The hashes of a proof, base64 each. */
    QJsonArray proofJson(const QList<QByteArray>& proof) {
        QJsonArray out;
        for (const QByteArray& h : proof) out.append(QString::fromLatin1(h.toBase64()));
        return out;
    }
}

QJsonObject KeyLog::Head::toJson() const {
    return QJsonObject{
        {"size", static_cast<qint64>(size)},
        {"root", QString::fromLatin1(root.toBase64())},
        {"timestamp", QString::number(timestampMs)},
        {"signature", QString::fromLatin1(signature.toBase64())},
    };
}

KeyLog::KeyLog(UserDatabase& database, const network::ServerIdentity& identity)
    : db_(database), identity_(identity) {}

KeyLog::~KeyLog() {
    stop();
}

// --- Reading the tree --------------------------------------------------------

bool KeyLog::readNodes(QSqlDatabase& db, const QList<keylog::NodeRef>& refs, QHash<QPair<int, quint64>, QByteArray>* out,
                       bool locking) {
    if (refs.isEmpty()) return true;

    QStringList match;
    for (qsizetype i = 0; i < refs.size(); ++i)
        match << QStringLiteral("(`level` = :l%1 AND `idx` = :i%1)").arg(i);

    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT %1 FROM keylog_nodes WHERE %2%3")
                  .arg(rowseal::selectList(kNodes), match.join(QStringLiteral(" OR ")),
                       locking ? QStringLiteral(" LOCK IN SHARE MODE") : QString()));
    for (qsizetype i = 0; i < refs.size(); ++i) {
        q.bindValue(QStringLiteral(":l%1").arg(i), refs[i].level);
        q.bindValue(QStringLiteral(":i%1").arg(i), u64(refs[i].index));
    }
    if (!q.exec()) {
        qWarning() << "keylog: nodes could not be read:" << q.lastError().text();
        return false;
    }

    // A node without its seal is not one the server made: as if it were not there.
    while (q.next()) {
        if (!rowseal::verify(kNodes, q.record())) continue;
        const QByteArray hash = q.value(QStringLiteral("hash")).toByteArray();
        if (hash.size() != keylog::kHashBytes) continue;
        out->insert({ q.value(QStringLiteral("level")).toInt(), q.value(QStringLiteral("idx")).toULongLong() }, hash);
    }
    return true;
}

std::optional<QList<QByteArray>> KeyLog::proofWith(
    QSqlDatabase& db, const std::function<std::optional<QList<QByteArray>>(const keylog::NodeSource&)>& make) {
    // Which subtrees it needs depends on the sizes alone: noted first, then read in one query.
    const QList<keylog::NodeRef> refs = keylog::nodesNeeded([&](const keylog::NodeSource& noting) { make(noting); });

    QHash<QPair<int, quint64>, QByteArray> nodes;
    if (!readNodes(db, refs, &nodes)) return std::nullopt;

    return make([&nodes](int level, uint64_t index) -> std::optional<QByteArray> {
        const auto it = nodes.constFind({ level, index });
        if (it == nodes.constEnd()) return std::nullopt;
        return *it;
    });
}

std::optional<QByteArray> KeyLog::rootAt(QSqlDatabase& db, uint64_t size) {
    const auto proof = proofWith(db, [size](const keylog::NodeSource& source) -> std::optional<QList<QByteArray>> {
        const auto root = keylog::rootOf(size, source);
        if (!root) return std::nullopt;
        return QList<QByteArray>{ *root };
    });
    if (!proof || proof->size() != 1) return std::nullopt;
    return proof->first();
}

bool KeyLog::loadFrontier(QSqlDatabase& db, keylog::Frontier* out, bool locking) {
    // In a writer's transaction a plain read sees its snapshot, which may predate leaves committed since:
    // locking reads see what is committed, and keep it so to the end of the transaction.
    const QString lock = locking ? QStringLiteral(" LOCK IN SHARE MODE") : QString();

    QSqlQuery count(db);
    if (!count.exec(QStringLiteral("SELECT COUNT(*), MAX(`idx`) FROM keylog_leaves%1").arg(lock)) || !count.next()) {
        qWarning() << "keylog: the leaves could not be counted:" << count.lastError().text();
        return false;
    }

    // Leaves are numbered from 0 without a gap; one missing is a log someone cut.
    const uint64_t leaves = count.value(0).toULongLong();
    const uint64_t size = count.value(1).isNull() ? 0 : count.value(1).toULongLong() + 1;
    if (leaves != size) {
        qWarning() << "keylog:" << leaves << "leaves are on file for a log of" << size;
        return false;
    }

    // The right edge: one perfect subtree per set bit of the size.
    const QList<keylog::NodeRef> refs = keylog::Frontier::peakRefs(size);
    QHash<QPair<int, quint64>, QByteArray> nodes;
    if (!readNodes(db, refs, &nodes, locking)) return false;

    keylog::Frontier frontier;
    frontier.size = size;
    for (const keylog::NodeRef& ref : refs) {
        const auto it = nodes.constFind({ ref.level, ref.index });
        if (it == nodes.constEnd()) {
            qWarning() << "keylog: the subtree at level" << ref.level << "index" << ref.index << "is missing or not sealed";
            return false;
        }
        frontier.peaks.append(*it);
    }
    *out = frontier;
    return true;
}

// --- Appending ----------------------------------------------------------------

KeyLog::Append::Append(KeyLog& log) : log_(log), lock_(log.writerMutex_) {}

KeyLog::Append::~Append() {
    // Rolled back, or not known to have committed: the edge is read again from what is on file.
    if (ready_ && !done_ && pending_.size != firstNew_) log_.reload_ = true;
}

bool KeyLog::Append::add(QSqlDatabase& db, keylog::Kind kind, uint64_t userId, const QByteArray& leafBytes, qint64 timestampMs) {
    if (!ready_) {
        if (log_.reload_) {
            if (!log_.loadFrontier(db, &log_.frontier_, true)) return false;
            log_.reload_ = false;
        }
        pending_ = log_.frontier_;
        firstNew_ = pending_.size;
        ready_ = true;
    }

    const uint64_t index = pending_.size;
    QList<QPair<keylog::NodeRef, QByteArray>> made;
    pending_.append(keylog::leafHash(leafBytes), &made);

    QSqlQuery leaf(db);
    leaf.prepare(QStringLiteral("INSERT INTO keylog_leaves (`idx`, `leaf_hash`, `kind`, `user_id`, `payload`, `created_at`) "
                                "VALUES (:idx, :hash, :kind, :user, :payload, :at)"));
    leaf.bindValue(":idx", u64(index));
    leaf.bindValue(":hash", made.first().second);
    leaf.bindValue(":kind", static_cast<int>(kind));
    leaf.bindValue(":user", u64(userId));
    leaf.bindValue(":payload", leafBytes);
    leaf.bindValue(":at", u64(static_cast<uint64_t>(timestampMs)));
    if (!leaf.exec()) {
        qWarning() << "keylog: a leaf could not be written:" << leaf.lastError().text();
        return false;
    }

    // Each perfect subtree the leaf completes, itself first.
    QSqlQuery node(db);
    node.prepare(QStringLiteral("INSERT INTO keylog_nodes (`level`, `idx`, `hash`) VALUES (:level, :idx, :hash)"));
    for (const auto& [ref, hash] : made) {
        node.bindValue(":level", ref.level);
        node.bindValue(":idx", u64(ref.index));
        node.bindValue(":hash", hash);
        if (!node.exec()) {
            qWarning() << "keylog: a subtree could not be written:" << node.lastError().text();
            return false;
        }
    }
    return true;
}

bool KeyLog::Append::addIdentity(QSqlDatabase& db, uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey) {
    if (userId == 0 || dhPublicKey.size() != crypto_scalarmult_BYTES || signPublicKey.size() != crypto_sign_PUBLICKEYBYTES) {
        qWarning() << "keylog: refusing a malformed identity of" << userId;
        return false;
    }
    // The day, not the moment: the log is public to every member.
    const qint64 day = keylog::dayOf(QDateTime::currentMSecsSinceEpoch());
    return add(db, keylog::Kind::Identity, userId, keylog::identityLeaf(userId, dhPublicKey, signPublicKey, day), day);
}

bool KeyLog::Append::addDeviceList(QSqlDatabase& db, uint64_t userId, quint32 version, const QStringList& deviceIds,
                                   const QByteArray& listSignature) {
    if (userId == 0 || version == 0 || deviceIds.isEmpty() || !isSortedIdList(deviceIds) || listSignature.size() != crypto_sign_BYTES) {
        qWarning() << "keylog: refusing a malformed device list of" << userId;
        return false;
    }
    const qint64 day = keylog::dayOf(QDateTime::currentMSecsSinceEpoch());
    return add(db, keylog::Kind::DeviceList, userId, keylog::deviceListLeaf(userId, version, deviceIds, listSignature, day), day);
}

bool KeyLog::Append::sealed(QSqlDatabase& db) {
    if (!ready_ || pending_.size == firstNew_) return true;

    if (!rowseal::reseal(db, kLeaves, QStringLiteral("`idx` >= :seal_first"), { { QStringLiteral(":seal_first"), u64(firstNew_) } }))
        return false;

    // Every subtree a new leaf completed: on each level, those from the first the new leaves made.
    QStringList match;
    QVariantMap binds;
    for (int level = 0; level < 64 && (uint64_t(1) << level) <= pending_.size; ++level) {
        const auto first = keylog::firstMadeAt(level, firstNew_, pending_.size);
        if (!first) continue;
        match << QStringLiteral("(`level` = :seal_l%1 AND `idx` >= :seal_i%1)").arg(level);
        binds.insert(QStringLiteral(":seal_l%1").arg(level), level);
        binds.insert(QStringLiteral(":seal_i%1").arg(level), u64(*first));
    }
    return match.isEmpty() || rowseal::reseal(db, kNodes, match.join(QStringLiteral(" OR ")), binds);
}

void KeyLog::Append::committed() {
    if (!ready_ || pending_.size == firstNew_) return;
    log_.frontier_ = pending_;
    done_ = true;

    // A head follows within a second.
    {
        std::lock_guard<std::mutex> lock(log_.wakeMutex_);
        if (!log_.dirty_) log_.dirtySince_ = Clock::now();
        log_.dirty_ = true;
    }
    log_.wake_.notify_all();
}

// --- Heads ----------------------------------------------------------------------

bool KeyLog::currentFrontier(keylog::Frontier* out) {
    {
        // Taken after any append in flight has said whether it committed.
        std::lock_guard<std::mutex> lock(writerMutex_);
        if (!reload_) {
            *out = frontier_;
            return true;
        }
    }

    // Read again: the connection first, then the lock, in the writers' order.
    auto guard = db_.acquire();
    std::lock_guard<std::mutex> lock(writerMutex_);
    if (reload_) {
        if (!loadFrontier(guard.db(), &frontier_, false)) return false;
        reload_ = false;
    }
    *out = frontier_;
    return true;
}

bool KeyLog::signHead() {
    // A held log signs nothing until the operator accepts it: the head it had stored is all it serves.
    if (anchor::keyLogHeld()) return true;

    keylog::Frontier frontier;
    if (!currentFrontier(&frontier)) return false;
    if (frontier.size == 0 || frontier.size <= latestHead().size) return true;

    Head head;
    head.size = frontier.size;
    head.root = frontier.root();
    head.timestampMs = QDateTime::currentMSecsSinceEpoch();
    head.signature = identity_.sign(network::keyLogHeadMessage(identity_.publicKeyBytes(), head.size, head.root, head.timestampMs));
    if (head.signature.size() != crypto_sign_BYTES) return false;  // The identity is gone (Second Apoptosis).

    // Kept for the next start. A head that could not be kept is still a head.
    storeHead(head);

    // In the anchor's file, synced, before anyone sees it: a head served and then lost to a crash
    // would let the log roll back behind it unnoticed.
    if (!pinDurably(head)) {
        qWarning() << "keylog: the head at size" << head.size << "could not be written to the integrity anchor; it is not served";
        return false;
    }

    publish(head);
    return true;
}

void KeyLog::storeHead(const Head& head) {
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();

    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT INTO keylog_heads (`size`, `root`, `timestamp`, `signature`) VALUES (:size, :root, :at, :sig) "
                             "ON DUPLICATE KEY UPDATE `root` = VALUES(`root`), `timestamp` = VALUES(`timestamp`), "
                             "`signature` = VALUES(`signature`)"));
    q.bindValue(":size", u64(head.size));
    q.bindValue(":root", head.root);
    q.bindValue(":at", u64(static_cast<uint64_t>(head.timestampMs)));
    q.bindValue(":sig", head.signature);
    bool kept = db.transaction() && q.exec()
             && rowseal::reseal(db, kHeads, QStringLiteral("`size` = :seal_size"), { { QStringLiteral(":seal_size"), u64(head.size) } });

    // Only the newest are kept: a client asks for the latest, and proves any older head it holds by its size.
    if (kept) {
        QSqlQuery oldest(db);
        kept = oldest.exec(QStringLiteral("SELECT `size` FROM keylog_heads ORDER BY `size` DESC LIMIT 1 OFFSET %1").arg(kHeadsKept - 1));
        if (kept && oldest.next()) {
            const uint64_t keep = oldest.value(0).toULongLong();
            oldest.finish();
            kept = rowseal::deleteRows(db, kHeads, QStringLiteral("`size` < :keep"), { { QStringLiteral(":keep"), u64(keep) } });
        }
    }

    if (!kept || !db.commit()) {
        qWarning() << "keylog: the head at size" << head.size << "could not be kept:" << q.lastError().text();
        db.rollback();
    }
}

bool KeyLog::pinDurably(const Head& head) {
    // The first head of a schema made at this start replaces what the anchor held of an earlier log;
    // any other only moves it forward (start() checked the log holds the anchored head).
    const bool replace = freshSchema_ && !pinned_;
    if (!anchor::writeKeyLogHead(head.size, head.root.toStdString(), replace)) return false;
    pinned_ = true;
    return true;
}

void KeyLog::publish(const Head& head) {
    {
        std::lock_guard<std::mutex> lock(headMutex_);
        latest_ = head;
    }
    headReady_.notify_all();
}

bool KeyLog::loadLatestHead(QSqlDatabase& db) {
    QSqlQuery q(db);
    if (!q.exec(QStringLiteral("SELECT %1 FROM keylog_heads ORDER BY `size` DESC LIMIT 1").arg(rowseal::selectList(kHeads)))) {
        qWarning() << "keylog: the latest head could not be read:" << q.lastError().text();
        return false;
    }
    if (!q.next()) return true;
    if (!rowseal::verify(kHeads, q.record())) return true;

    Head head;
    head.size = q.value(QStringLiteral("size")).toULongLong();
    head.root = q.value(QStringLiteral("root")).toByteArray();
    head.timestampMs = static_cast<qint64>(q.value(QStringLiteral("timestamp")).toULongLong());
    head.signature = q.value(QStringLiteral("signature")).toByteArray();
    q.finish();

    // Taken only if it is a head of this log under this key: otherwise a new one is signed.
    const QByteArray message = network::keyLogHeadMessage(identity_.publicKeyBytes(), head.size, head.root, head.timestampMs);
    const auto root = head.size <= frontier_.size ? rootAt(db, head.size) : std::nullopt;
    const bool good = head.size > 0 && root && sameBytes(*root, head.root) && head.signature.size() == crypto_sign_BYTES
        && crypto_sign_verify_detached(reinterpret_cast<const unsigned char*>(head.signature.constData()),
                                       reinterpret_cast<const unsigned char*>(message.constData()),
                                       static_cast<unsigned long long>(message.size()),
                                       reinterpret_cast<const unsigned char*>(identity_.publicKeyBytes().constData())) == 0;
    if (!good) {
        qWarning() << "keylog: the stored head at size" << head.size << "does not fit the log; a new one is signed";
        return true;
    }

    // Served once pinned; a held log serves it as it stands (the anchor keeps the head it lost).
    if (!anchor::keyLogHeld() && !pinDurably(head)) {
        qWarning() << "keylog: the stored head at size" << head.size << "could not be pinned; a new one is signed";
        return true;
    }
    publish(head);
    return true;
}

KeyLog::Head KeyLog::latestHead() {
    std::lock_guard<std::mutex> lock(headMutex_);
    return latest_;
}

std::optional<KeyLog::Head> KeyLog::headCovering(uint64_t index) {
    std::unique_lock<std::mutex> lock(headMutex_);
    if (latest_.size > index) return latest_;

    // A held log signs nothing: only the head it had stored is served.
    if (closed_ || anchor::keyLogHeld()) return std::nullopt;

    // The signer's next head, at most a second after the last; waited for, but not for long.
    {
        std::lock_guard<std::mutex> wake(wakeMutex_);
        ++wanted_;
    }
    wake_.notify_all();
    headReady_.wait_for(lock, std::chrono::milliseconds(kHeadWaitMs), [&] { return closed_ || latest_.size > index; });
    {
        std::lock_guard<std::mutex> wake(wakeMutex_);
        --wanted_;
    }

    if (latest_.size > index) return latest_;
    return std::nullopt;
}

void KeyLog::signerLoop() {
    const auto every = std::chrono::milliseconds(kHeadEveryMs);

    std::unique_lock<std::mutex> lock(wakeMutex_);
    while (!stopping_) {
        wake_.wait(lock, [this] { return stopping_ || dirty_ || wanted_ > 0 || repin_; });
        if (stopping_) break;

        // The operator accepted the log: its latest head goes back into the anchor now.
        if (repin_) {
            repin_ = false;
            lock.unlock();
            try {
                const Head head = latestHead();
                if (head.size > 0 && !pinDurably(head))
                    qWarning() << "keylog: the head at size" << head.size << "could not be pinned again after the log was accepted";
            } catch (const std::exception& e) {
                qWarning() << "keylog: the head could not be pinned again:" << e.what();
            }
            lock.lock();
            continue;
        }

        // At most one head a second. Appends that come in during the second share its head; an
        // answer waiting for one has it as soon as the second since the last is up.
        while (!stopping_) {
            const auto now = Clock::now();
            const auto at = std::max(lastSigned_ + every, wanted_ > 0 || !dirty_ ? now : dirtySince_ + every);
            if (now >= at) break;
            wake_.wait_until(lock, at);
        }
        if (stopping_) break;
        dirty_ = false;

        // Every try counts, signed or not: one that failed, or found nothing new, is not retried in a loop.
        lastSigned_ = Clock::now();
        lock.unlock();

        try {
            if (!signHead()) qWarning() << "keylog: a head could not be signed; it is tried again at the next append or answer";
        } catch (const std::exception& e) {
            qWarning() << "keylog: a head could not be signed:" << e.what();
        }
        lock.lock();
    }
}

// --- Start and stop ---------------------------------------------------------------

bool KeyLog::reconcile(QSqlDatabase& db, QString* why) {
    // Every identity and every device list on file, by account; a row without its seal is left out.
    std::map<uint64_t, QPair<QByteArray, QByteArray>> identities;
    {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM users WHERE dm_public_key IS NOT NULL AND dm_public_key <> '' "
                                   "AND dm_sign_public_key IS NOT NULL AND dm_sign_public_key <> ''")
                        .arg(rowseal::selectList(QStringLiteral("users"))))) {
            *why = QStringLiteral("the accounts' identity keys could not be read: %1").arg(q.lastError().text());
            return false;
        }
        while (q.next()) {
            if (!rowseal::verify(QStringLiteral("users"), q.record())) continue;
            const uint64_t userId = q.value(QStringLiteral("user_id")).toULongLong();
            const QByteArray dh = QByteArray::fromHex(q.value(QStringLiteral("dm_public_key")).toString().toLatin1());
            const QByteArray sign = QByteArray::fromBase64(q.value(QStringLiteral("dm_sign_public_key")).toString().toLatin1(),
                                                           QByteArray::AbortOnBase64DecodingErrors);
            if (dh.size() != crypto_scalarmult_BYTES || sign.size() != crypto_sign_PUBLICKEYBYTES) {
                qWarning() << "keylog: the identity of" << userId << "is malformed and not logged";
                continue;
            }
            identities[userId] = { dh, sign };
        }
    }

    struct List {
        quint32 version = 0;
        QStringList devices;
        QByteArray signature;
    };
    std::map<uint64_t, List> lists;
    {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM dm_device_lists").arg(rowseal::selectList(QStringLiteral("dm_device_lists"))))) {
            *why = QStringLiteral("the device lists could not be read: %1").arg(q.lastError().text());
            return false;
        }
        while (q.next()) {
            if (!rowseal::verify(QStringLiteral("dm_device_lists"), q.record())) continue;
            const uint64_t userId = q.value(QStringLiteral("user_id")).toULongLong();
            List list;
            list.version = q.value(QStringLiteral("version")).toUInt();
            list.signature = QByteArray::fromBase64(q.value(QStringLiteral("signature")).toString().toLatin1(),
                                                    QByteArray::AbortOnBase64DecodingErrors);
            const QJsonDocument ids = QJsonDocument::fromJson(q.value(QStringLiteral("devices")).toString().toLatin1());
            for (const QJsonValue& v : ids.array()) list.devices << v.toString();
            if (!ids.isArray() || list.version == 0 || list.devices.isEmpty() || !isSortedIdList(list.devices)
                || list.signature.size() != crypto_sign_BYTES) {
                qWarning() << "keylog: the device list of" << userId << "is malformed and not logged";
                continue;
            }
            lists[userId] = list;
        }
    }
    if (identities.empty() && lists.empty()) return true;

    // The newest leaf of each account and kind, in one read: what it holds is on the record already.
    // Compared in memory, so a large server pays one pass over the index, not a lookup per account.
    {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM keylog_leaves WHERE `idx` IN "
                                   "(SELECT MAX(`idx`) FROM keylog_leaves GROUP BY `user_id`, `kind`)")
                        .arg(rowseal::selectList(kLeaves)))) {
            *why = QStringLiteral("the key log's newest leaves could not be read: %1").arg(q.lastError().text());
            return false;
        }
        while (q.next()) {
            if (!rowseal::verify(kLeaves, q.record())) continue;
            const QByteArray payload = q.value(QStringLiteral("payload")).toByteArray();
            if (!sameBytes(q.value(QStringLiteral("leaf_hash")).toByteArray(), keylog::leafHash(payload))) continue;

            const uint64_t userId = q.value(QStringLiteral("user_id")).toULongLong();
            const int kind = q.value(QStringLiteral("kind")).toInt();
            const qint64 at = static_cast<qint64>(q.value(QStringLiteral("created_at")).toULongLong());
            if (kind == static_cast<int>(keylog::Kind::Identity)) {
                const auto it = identities.find(userId);
                if (it != identities.end() && sameBytes(payload, keylog::identityLeaf(userId, it->second.first, it->second.second, at)))
                    identities.erase(it);
            } else if (kind == static_cast<int>(keylog::Kind::DeviceList)) {
                const auto it = lists.find(userId);
                if (it != lists.end()
                    && sameBytes(payload, keylog::deviceListLeaf(userId, it->second.version, it->second.devices, it->second.signature, at)))
                    lists.erase(it);
            }
        }
    }
    if (identities.empty() && lists.empty()) return true;

    // In one transaction: all of it, or none and the next start tries again.
    Append append(*this);
    if (!db.transaction()) {
        *why = QStringLiteral("a transaction could not be started");
        return false;
    }

    std::map<uint64_t, int> accounts;
    for (const auto& entry : identities) accounts[entry.first] |= 1;
    for (const auto& entry : lists) accounts[entry.first] |= 2;

    bool ok = true;
    for (auto it = accounts.cbegin(); ok && it != accounts.cend(); ++it) {
        const uint64_t userId = it->first;
        if (it->second & 1) ok = append.addIdentity(db, userId, identities[userId].first, identities[userId].second);
        if (ok && (it->second & 2)) {
            const List& list = lists[userId];
            ok = append.addDeviceList(db, userId, list.version, list.devices, list.signature);
        }
    }
    if (!ok || !append.sealed(db) || !db.commit()) {
        db.rollback();
        *why = QStringLiteral("the key log could not be brought up to the keys on file");
        return false;
    }
    append.committed();

    qInfo().noquote() << QStringLiteral("Key log: added %1 identities and %2 device lists on file it did not hold")
                             .arg(identities.size()).arg(lists.size());
    return true;
}

bool KeyLog::start(bool freshSchema, QString* why) {
    freshSchema_ = freshSchema;
    try {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();

        {
            std::lock_guard<std::mutex> lock(writerMutex_);
            if (!loadFrontier(db, &frontier_, false)) {
                *why = QStringLiteral("the key log could not be read, or has leaves or subtrees missing or changed");
                return false;
            }
        }

        // The anchor's head: the log must still hold it. Shorter, or another root at that size, is a log
        // rolled back or rewritten; the clients that saw the later head would take it for a split server.
        // As for any part found changed, its tables go read-only and the operator decides.
        const auto pinned = anchor::pinnedKeyLogHead();
        bool held = false;
        if (pinned && pinned->first > 0 && !freshSchema) {
            QString lost;
            if (frontier_.size < pinned->first) {
                lost = QStringLiteral("The key log holds %1 leaves, but the integrity anchor recorded a head of %2: it was "
                                      "rolled back or cut outside the server, for example by putting a backup back. Members' "
                                      "apps that saw the later head will report a split log.")
                           .arg(frontier_.size).arg(pinned->first);
            } else {
                const auto root = rootAt(db, pinned->first);
                if (!root || !sameBytes(*root, QByteArray::fromStdString(pinned->second)))
                    lost = QStringLiteral("The key log's first %1 leaves no longer match the head the integrity anchor "
                                          "recorded: it was rewritten outside the server.").arg(pinned->first);
            }
            if (!lost.isEmpty()) {
                const std::vector<anchor::Part> parts = { { anchor::Store::Sql, kLeaves.toStdString(), std::string() },
                                                          { anchor::Store::Sql, kNodes.toStdString(), std::string() },
                                                          { anchor::Store::Sql, kHeads.toStdString(), std::string() } };
                anchor::holdKeyLog(parts, lost.toStdString());
                held = true;
            }
        }

        // Every key and list on file that the log does not hold goes in: at the first start, all of them.
        if (!held && !reconcile(db, why)) return false;

        if (!loadLatestHead(db)) {
            *why = QStringLiteral("the key log's heads could not be read");
            return false;
        }
    } catch (const std::exception& e) {
        *why = QStringLiteral("the key log could not be read: %1").arg(QString::fromUtf8(e.what()));
        return false;
    }

    try {
        if (!signHead()) {
            *why = QStringLiteral("the key log's head could not be signed");
            return false;
        }
    } catch (const std::exception& e) {
        *why = QStringLiteral("the key log's head could not be signed: %1").arg(QString::fromUtf8(e.what()));
        return false;
    }

    // Still empty on a schema made at this start: what the anchor held of an earlier log goes.
    if (freshSchema_ && !pinned_ && anchor::pinnedKeyLogHead()) {
        anchor::pinKeyLogHead(0, std::string(), true);
        pinned_ = true;
    }

    // Accepted by the operator: the latest head is pinned again at once, and one over the log as it stands follows.
    anchor::onKeyLogAccepted([this] {
        {
            std::lock_guard<std::mutex> lock(wakeMutex_);
            repin_ = true;
            if (!dirty_) dirtySince_ = Clock::now();
            dirty_ = true;
        }
        wake_.notify_all();
    });

    started_ = true;
    signer_ = std::thread([this] { signerLoop(); });
    return true;
}

void KeyLog::stop() {
    {
        std::lock_guard<std::mutex> lock(wakeMutex_);
        if (stopping_) return;
        stopping_ = true;
    }
    wake_.notify_all();
    if (signer_.joinable()) signer_.join();
    if (started_) anchor::onKeyLogAccepted({});

    // Appends that were waiting for a head get it now.
    if (started_) {
        try {
            signHead();
        } catch (const std::exception& e) {
            qWarning() << "keylog: the last head could not be signed:" << e.what();
        }
    }

    {
        std::lock_guard<std::mutex> lock(headMutex_);
        closed_ = true;
    }
    headReady_.notify_all();
}

// --- Proofs ---------------------------------------------------------------------------

std::optional<KeyLog::LeafRow> KeyLog::findLeaf(keylog::Kind kind, uint64_t userId,
                                                const std::function<QByteArray(qint64)>& bytesAt) {
    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();

    // The newest leaves of this account and kind; the one that holds exactly what is handed out.
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT %1 FROM keylog_leaves WHERE `user_id` = :user AND `kind` = :kind ORDER BY `idx` DESC LIMIT %2")
                  .arg(rowseal::selectList(kLeaves)).arg(kLeafCandidates));
    q.bindValue(":user", u64(userId));
    q.bindValue(":kind", static_cast<int>(kind));
    if (!q.exec()) {
        qWarning() << "keylog: the leaves of" << userId << "could not be read:" << q.lastError().text();
        return std::nullopt;
    }

    while (q.next()) {
        if (!rowseal::verify(kLeaves, q.record())) continue;
        const qint64 at = static_cast<qint64>(q.value(QStringLiteral("created_at")).toULongLong());
        const QByteArray payload = q.value(QStringLiteral("payload")).toByteArray();
        if (!sameBytes(payload, bytesAt(at))) continue;
        const QByteArray hash = q.value(QStringLiteral("leaf_hash")).toByteArray();
        if (!sameBytes(hash, keylog::leafHash(payload))) continue;
        return LeafRow{ q.value(QStringLiteral("idx")).toULongLong(), at, hash };
    }
    return std::nullopt;
}

std::optional<KeyLog::LeafRow> KeyLog::findIdentityLeaf(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey) {
    const auto leaf = findLeaf(keylog::Kind::Identity, userId, [&](qint64 at) {
        return keylog::identityLeaf(userId, dhPublicKey, signPublicKey, at);
    });
    if (!leaf) qWarning() << "keylog: no leaf holds the identity handed out for" << userId;
    return leaf;
}

std::optional<KeyLog::LeafRow> KeyLog::findListLeaf(uint64_t userId, quint32 version, const QStringList& deviceIds,
                                                    const QByteArray& listSignature) {
    const auto leaf = findLeaf(keylog::Kind::DeviceList, userId, [&](qint64 at) {
        return keylog::deviceListLeaf(userId, version, deviceIds, listSignature, at);
    });
    if (!leaf) qWarning() << "keylog: no leaf holds the device list handed out for" << userId;
    return leaf;
}

QJsonObject KeyLog::proofFor(const LeafRow& leaf) {
    const auto head = headCovering(leaf.index);
    if (!head) return {};
    return proofFor(leaf, *head);
}

QJsonObject KeyLog::proofFor(const LeafRow& leaf, const Head& head) {
    // The proof's subtrees and the leaf's own, in one read.
    QHash<QPair<int, quint64>, QByteArray> nodes;
    {
        auto guard = db_.acquire();
        if (!readNodes(guard.db(), keylog::inclusionRefs(leaf.index, head.size), &nodes)) return {};
    }

    // Checked before it goes out: a subtree that does not fit the leaf row or the head gives no proof, not a bad one.
    const auto proof = keylog::checkedInclusionProof(leaf.index, head.size, leaf.hash, head.root,
                                                     [&nodes](int level, uint64_t index) -> std::optional<QByteArray> {
        const auto it = nodes.constFind({ level, index });
        if (it == nodes.constEnd()) return std::nullopt;
        return *it;
    });
    if (!proof) {
        static std::atomic<bool> warned{ false };
        if (!warned.exchange(true))
            qWarning() << "keylog: the stored subtrees do not prove leaf" << leaf.index << "under the head of size" << head.size
                       << "; it is handed out without a proof (later cases are not reported)";
        return {};
    }

    return QJsonObject{
        {"index", static_cast<qint64>(leaf.index)},
        {"leafTimestamp", QString::number(leaf.timestampMs)},
        {"sth", head.toJson()},
        {"proof", proofJson(*proof)},
    };
}

QJsonObject KeyLog::identityProof(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey) {
    try {
        const auto leaf = findIdentityLeaf(userId, dhPublicKey, signPublicKey);
        return leaf ? proofFor(*leaf) : QJsonObject();
    } catch (const std::exception& e) {
        qWarning() << "keylog: the proof for" << userId << "could not be made:" << e.what();
        return {};
    }
}

QJsonObject KeyLog::deviceListProof(uint64_t userId, quint32 version, const QStringList& deviceIds, const QByteArray& listSignature) {
    try {
        const auto leaf = findListLeaf(userId, version, deviceIds, listSignature);
        return leaf ? proofFor(*leaf) : QJsonObject();
    } catch (const std::exception& e) {
        qWarning() << "keylog: the proof for" << userId << "could not be made:" << e.what();
        return {};
    }
}

std::pair<QJsonObject, QJsonObject> KeyLog::bundleProofs(uint64_t userId, const QByteArray& dhPublicKey, const QByteArray& signPublicKey,
                                                         quint32 version, const QStringList& deviceIds, const QByteArray& listSignature) {
    try {
        const auto identity = findIdentityLeaf(userId, dhPublicKey, signPublicKey);
        const auto list = findListLeaf(userId, version, deviceIds, listSignature);
        if (!identity && !list) return {};

        // One head for both: the one that covers the later leaf.
        const uint64_t last = std::max(identity ? identity->index : 0, list ? list->index : 0);
        const auto head = headCovering(last);
        if (!head) return {};

        return { identity ? proofFor(*identity, *head) : QJsonObject(), list ? proofFor(*list, *head) : QJsonObject() };
    } catch (const std::exception& e) {
        qWarning() << "keylog: the proofs for" << userId << "could not be made:" << e.what();
        return {};
    }
}

std::optional<QList<QByteArray>> KeyLog::consistency(uint64_t from, uint64_t to) {
    const Head head = latestHead();
    if (from == 0 || from >= to || to > head.size) return std::nullopt;
    try {
        auto guard = db_.acquire();
        return proofWith(guard.db(), [&](const keylog::NodeSource& source) { return keylog::consistencyProof(from, to, source); });
    } catch (const std::exception& e) {
        qWarning() << "keylog: a consistency proof could not be made:" << e.what();
        return std::nullopt;
    }
}

} // namespace synapsys::services
