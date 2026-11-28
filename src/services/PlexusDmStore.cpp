#include "PlexusDmStore.h"
#include "../rules/PlexusPeopleRules.h"

#include "RowSeal.h"
#include "UserDatabase.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QVariant>

#include <exception>
#include <tuple>

namespace synapsys::services::plexusdm {

namespace {
    const QString kSessions = QStringLiteral("dm_remote_sessions");
    const QString kSeen = QStringLiteral("plexus_dm_seen");
    const QString kHeads = QStringLiteral("plexus_peer_heads");

    const QString kRoleCurrent = QStringLiteral("current");
    const QString kRoleForkHeld = QStringLiteral("fork_held");
    const QString kRoleForkHeard = QStringLiteral("fork_heard");

    const QString kPairWhere = QStringLiteral("local_user_id = :seal_l AND link_id = :seal_k AND remote_user_id = :seal_r");

    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

    QVariantMap pairBinds(uint64_t local, quint64 link, uint64_t remote) {
        return { { QStringLiteral(":seal_l"), u64(local) }, { QStringLiteral(":seal_k"), u64(link) },
                 { QStringLiteral(":seal_r"), u64(remote) } };
    }

    /** @brief Runs @p body in a transaction on a borrowed connection; any failure or exception rolls back. */
    template <typename Body>
    bool inTransaction(UserDatabase& pool, const char* what, Body body) {
        try {
            auto guard = pool.acquire();
            QSqlDatabase& db = guard.db();
            if (!db.transaction()) {
                qWarning() << "plexus dm:" << what << "- no transaction:" << db.lastError().text();
                return false;
            }
            if (!body(db) || !db.commit()) {
                db.rollback();
                return false;
            }
            return true;
        } catch (const std::exception& e) {
            qWarning() << "plexus dm:" << what << "failed:" << e.what();
            return false;
        }
    }

    /** @brief Runs @p body on a borrowed connection, without a transaction; never throws. */
    template <typename Body>
    bool reading(UserDatabase& pool, const char* what, Body body) {
        try {
            auto guard = pool.acquire();
            return body(guard.db());
        } catch (const std::exception& e) {
            qWarning() << "plexus dm:" << what << "failed:" << e.what();
            return false;
        }
    }

    bool exec(QSqlQuery& q, const char* what) {
        if (q.exec()) return true;
        qWarning() << "plexus dm:" << what << "failed:" << q.lastError().text();
        return false;
    }

    /** @brief Writes one head row over whatever row of that role was there, sealed. */
    bool writeHead(QSqlDatabase& db, quint64 linkId, const QString& role, const Sth& sth) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_peer_heads (link_id, role, size, root, timestamp, signature) "
                                 "VALUES (:k, :role, :size, :root, :ts, :sig) "
                                 "ON DUPLICATE KEY UPDATE size = VALUES(size), root = VALUES(root), timestamp = VALUES(timestamp), "
                                 "signature = VALUES(signature)"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":role"), role);
        q.bindValue(QStringLiteral(":size"), u64(sth.size));
        q.bindValue(QStringLiteral(":root"), sth.root);
        q.bindValue(QStringLiteral(":ts"), u64(static_cast<quint64>(std::max<qint64>(0, sth.timestampMs))));
        q.bindValue(QStringLiteral(":sig"), sth.signature);
        if (!exec(q, "a head")) return false;
        return rowseal::reseal(db, kHeads, QStringLiteral("link_id = :seal_k AND role = :seal_role"),
                               { { QStringLiteral(":seal_k"), u64(linkId) }, { QStringLiteral(":seal_role"), role } });
    }

    /** @brief Inserts the item's id; false with @p duplicate set when it was there already. */
    bool insertSeen(QSqlDatabase& db, quint64 linkId, const QByteArray& itemId, bool* duplicate) {
        *duplicate = false;
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT IGNORE INTO plexus_dm_seen (link_id, item_id, seen_at) VALUES (:k, :id, :at)"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":id"), itemId);
        q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(nowMs())));
        if (!exec(q, "an item id")) return false;
        if (q.numRowsAffected() == 0) {
            *duplicate = true;
            return false;
        }
        return rowseal::reseal(db, kSeen, QStringLiteral("link_id = :seal_k AND item_id = :seal_id"),
                               { { QStringLiteral(":seal_k"), u64(linkId) }, { QStringLiteral(":seal_id"), itemId } });
    }

    /**
     * @brief Holds one control for a device within its bounds; rowId stays 0 when there is no room.
     * @return false on a SQL error (the transaction is rolled back by the caller).
     */
    bool holdControl(QSqlDatabase& db, quint64 linkId, uint64_t remoteUserId, RemoteControl& c) {
        const QByteArray payload = QJsonDocument(c.payload).toJson(QJsonDocument::Compact);
        if (payload.size() > kMaxControlPayloadBytes) return true;

        // A new request or ending from the same device to the same device replaces the one before it, as locally. An
        // ending the server made (no device: a forget, an operator's block) never replaces one held before it.
        if (!c.fromDeviceId.isEmpty()
            && (c.kind == QLatin1String("REQUEST") || c.kind == QLatin1String("END") || c.kind == QLatin1String("REJECT"))) {
            QSqlQuery supersede(db);
            supersede.prepare(QStringLiteral(
                "DELETE FROM dm_control_mailbox WHERE to_user_id = :to AND to_device_id = :dev AND from_link_id = :k "
                "AND from_remote_user = :ru AND from_device_id = :fdev AND kind = :kind"));
            supersede.bindValue(QStringLiteral(":to"), u64(c.toUserId));
            supersede.bindValue(QStringLiteral(":dev"), c.toDeviceId);
            supersede.bindValue(QStringLiteral(":k"), u64(linkId));
            supersede.bindValue(QStringLiteral(":ru"), u64(remoteUserId));
            supersede.bindValue(QStringLiteral(":fdev"), c.fromDeviceId);
            supersede.bindValue(QStringLiteral(":kind"), c.kind);
            if (!exec(supersede, "superseding a control")) return false;
        }

        // Edits are the kind one sender can pile up: bounded per remote sender too.
        if (c.kind == QLatin1String("EDIT")) {
            QSqlQuery mine(db);
            mine.prepare(QStringLiteral("SELECT COUNT(*) FROM dm_control_mailbox WHERE to_user_id = :to AND to_device_id = :dev "
                                        "AND from_link_id = :k AND from_remote_user = :ru AND kind = 'EDIT'"));
            mine.bindValue(QStringLiteral(":to"), u64(c.toUserId));
            mine.bindValue(QStringLiteral(":dev"), c.toDeviceId);
            mine.bindValue(QStringLiteral(":k"), u64(linkId));
            mine.bindValue(QStringLiteral(":ru"), u64(remoteUserId));
            if (!exec(mine, "counting edits") || !mine.next()) return false;
            if (mine.value(0).toInt() >= kMaxEditsPerSender) return true;
        }

        // One linked server's share of a device's controls: a quarter of its rows and bytes, so one server cannot fill it.
        QSqlQuery share(db);
        share.prepare(QStringLiteral("SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM dm_control_mailbox "
                                     "WHERE to_user_id = :to AND to_device_id = :dev AND from_link_id = :k"));
        share.bindValue(QStringLiteral(":to"), u64(c.toUserId));
        share.bindValue(QStringLiteral(":dev"), c.toDeviceId);
        share.bindValue(QStringLiteral(":k"), u64(linkId));
        if (!exec(share, "counting a link's controls") || !share.next()) return false;
        if (share.value(0).toInt() >= kMaxControlsPerDevice / 4
            || share.value(1).toLongLong() + payload.size() > kMaxControlBytesPerDevice / 4)
            return true;

        QSqlQuery count(db);
        count.prepare(QStringLiteral("SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM dm_control_mailbox "
                                     "WHERE to_user_id = :to AND to_device_id = :dev FOR UPDATE"));
        count.bindValue(QStringLiteral(":to"), u64(c.toUserId));
        count.bindValue(QStringLiteral(":dev"), c.toDeviceId);
        if (!exec(count, "counting controls") || !count.next()) return false;
        if (count.value(0).toInt() >= kMaxControlsPerDevice || count.value(1).toLongLong() + payload.size() > kMaxControlBytesPerDevice)
            return true;

        QSqlQuery insert(db);
        insert.prepare(QStringLiteral(
            "INSERT INTO dm_control_mailbox (to_user_id, to_device_id, from_user_id, from_device_id, kind, payload, from_link_id, "
            "from_remote_user) VALUES (:to, :dev, NULL, :fdev, :kind, :payload, :k, :ru)"));
        insert.bindValue(QStringLiteral(":to"), u64(c.toUserId));
        insert.bindValue(QStringLiteral(":dev"), c.toDeviceId);
        insert.bindValue(QStringLiteral(":fdev"), c.fromDeviceId);
        insert.bindValue(QStringLiteral(":kind"), c.kind);
        insert.bindValue(QStringLiteral(":payload"), QString::fromUtf8(payload));
        insert.bindValue(QStringLiteral(":k"), u64(linkId));
        insert.bindValue(QStringLiteral(":ru"), u64(remoteUserId));
        if (!exec(insert, "holding a control")) return false;
        c.rowId = insert.lastInsertId().toULongLong();
        return true;
    }

    /** @brief Holds one message for a device within its bounds and the sender's share; rowId stays 0 when there is no room. */
    bool holdMessage(QSqlDatabase& db, quint64 linkId, uint64_t remoteUserId, RemoteMessage& m) {
        QSqlQuery count(db);
        count.prepare(QStringLiteral(
            "SELECT COUNT(*), COALESCE(SUM(from_link_id = :k AND from_remote_user = :ru), 0) FROM dm_message_mailbox "
            "WHERE to_user_id = :to AND to_device_id = :dev FOR UPDATE"));
        count.bindValue(QStringLiteral(":k"), u64(linkId));
        count.bindValue(QStringLiteral(":ru"), u64(remoteUserId));
        count.bindValue(QStringLiteral(":to"), u64(m.toUserId));
        count.bindValue(QStringLiteral(":dev"), m.toDeviceId);
        if (!exec(count, "counting messages") || !count.next()) return false;
        if (count.value(0).toInt() >= kMaxMessagesPerDevice || count.value(1).toInt() >= kMaxMessagesPerSender) return true;

        QSqlQuery insert(db);
        insert.prepare(QStringLiteral(
            "INSERT INTO dm_message_mailbox (to_user_id, to_device_id, from_user_id, from_device_id, ciphertext, nonce, timestamp, "
            "ratchet_pub, prev_chain_len, msg_num, key_nonce, key_ciphertext, copy_to, from_link_id, from_remote_user, send_id) "
            "VALUES (:to, :dev, NULL, :fdev, :ct, :nonce, :ts, :ratchet, :prev, :num, :knonce, :kct, NULL, :k, :ru, :send)"));
        insert.bindValue(QStringLiteral(":to"), u64(m.toUserId));
        insert.bindValue(QStringLiteral(":dev"), m.toDeviceId);
        insert.bindValue(QStringLiteral(":fdev"), m.fromDeviceId);
        insert.bindValue(QStringLiteral(":ct"), m.ciphertext);
        insert.bindValue(QStringLiteral(":nonce"), m.nonce);
        insert.bindValue(QStringLiteral(":ts"), m.timestampMs);
        insert.bindValue(QStringLiteral(":ratchet"), m.key.ratchetKey);
        insert.bindValue(QStringLiteral(":prev"), m.key.prevChain);
        insert.bindValue(QStringLiteral(":num"), m.key.msgNum);
        insert.bindValue(QStringLiteral(":knonce"), m.key.nonce);
        insert.bindValue(QStringLiteral(":kct"), m.key.ciphertext);
        insert.bindValue(QStringLiteral(":k"), u64(linkId));
        insert.bindValue(QStringLiteral(":ru"), u64(remoteUserId));
        insert.bindValue(QStringLiteral(":send"), m.sendId);
        if (!exec(insert, "holding a message")) return false;
        m.rowId = insert.lastInsertId().toULongLong();
        return true;
    }
}

// --- Conversations -----------------------------------------------------------------------------------

PairRow Store::pair(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId) {
    PairRow row;
    reading(db_, "reading a conversation", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM dm_remote_sessions WHERE local_user_id = :l AND link_id = :k AND remote_user_id = :r LIMIT 1")
                      .arg(rowseal::selectList(kSessions)));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        if (!exec(q, "reading a conversation")) return false;

        // A row without the server's seal was not written by it: no conversation.
        if (!q.next() || !rowseal::verify(kSessions, q.record())) return true;
        const QString state = q.value(QStringLiteral("state")).toString();
        if (state != QLatin1String("requested") && state != QLatin1String("accepted")) return true;

        row.exists = true;
        row.accepted = state == QLatin1String("accepted");
        row.requestedByLocal = q.value(QStringLiteral("requested_by_local")).toInt() != 0;
        return true;
    });
    return row;
}

bool Store::requestIn(QSqlDatabase& db, uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool byLocal) {
    QSqlQuery q(db);
    q.prepare(QStringLiteral(
        "INSERT INTO dm_remote_sessions (local_user_id, link_id, remote_user_id, state, requested_by_local, updated_at) "
        "VALUES (:l, :k, :r, 'requested', :by, :at) "
        "ON DUPLICATE KEY UPDATE state = 'requested', requested_by_local = VALUES(requested_by_local), updated_at = VALUES(updated_at)"));
    q.bindValue(QStringLiteral(":l"), u64(localUserId));
    q.bindValue(QStringLiteral(":k"), u64(linkId));
    q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
    q.bindValue(QStringLiteral(":by"), byLocal ? 1 : 0);
    q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(nowMs())));
    if (!exec(q, "recording a request")) return false;

    // Every column is the write's own: sealed whole.
    if (!rowseal::reseal(db, kSessions, kPairWhere, pairBinds(localUserId, linkId, remoteUserId))) return false;
    if (byLocal) return true;

    // A member keeps at most kMaxPendingRemoteRequests unanswered requests from other servers: past it the
    // oldest go, so made-up people cannot pile up rows that nothing would ever remove.
    QSqlQuery c(db);
    c.prepare(QStringLiteral("SELECT updated_at FROM dm_remote_sessions WHERE local_user_id = :l AND state = 'requested' "
                             "AND requested_by_local = 0 ORDER BY updated_at DESC LIMIT 1 OFFSET %1").arg(kMaxPendingRemoteRequests));
    c.bindValue(QStringLiteral(":l"), u64(localUserId));
    if (!exec(c, "counting unanswered requests")) return false;
    if (!c.next()) return true;
    const quint64 cut = c.value(0).toULongLong();
    c.finish();
    return rowseal::deleteRows(db, kSessions,
                               QStringLiteral("local_user_id = :l AND state = 'requested' AND requested_by_local = 0 AND updated_at <= :cut"),
                               { { QStringLiteral(":l"), u64(localUserId) }, { QStringLiteral(":cut"), u64(cut) } });
}

Step Store::acceptIn(QSqlDatabase& db, uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool requestedByLocal) {
    rowseal::Hold hold;
    if (!hold.read(db, kSessions, kPairWhere, pairBinds(localUserId, linkId, remoteUserId))) return Step::Fail;
    if (hold.held() != 1) return Step::Skip;

    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE dm_remote_sessions SET state = 'accepted', updated_at = :at WHERE local_user_id = :l "
                             "AND link_id = :k AND remote_user_id = :r AND state = 'requested' AND requested_by_local = :by"));
    q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(nowMs())));
    q.bindValue(QStringLiteral(":l"), u64(localUserId));
    q.bindValue(QStringLiteral(":k"), u64(linkId));
    q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
    q.bindValue(QStringLiteral(":by"), requestedByLocal ? 1 : 0);
    if (!exec(q, "accepting a conversation")) return Step::Fail;
    if (q.numRowsAffected() != 1) return Step::Skip;

    return hold.reseal(db) ? Step::Go : Step::Fail;
}

Step Store::dropIn(QSqlDatabase& db, uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool onlyRequestByRemote) {
    QString where = QStringLiteral("local_user_id = :l AND link_id = :k AND remote_user_id = :r");
    if (onlyRequestByRemote) where += QStringLiteral(" AND state = 'requested' AND requested_by_local = 0");

    int deleted = 0;
    if (!rowseal::deleteRows(db, kSessions, where,
                             { { QStringLiteral(":l"), u64(localUserId) }, { QStringLiteral(":k"), u64(linkId) },
                               { QStringLiteral(":r"), u64(remoteUserId) } }, &deleted))
        return Step::Fail;
    return deleted > 0 ? Step::Go : Step::Skip;
}

bool Store::request(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool byLocal) {
    return inTransaction(db_, "recording a request", [&](QSqlDatabase& db) {
        return requestIn(db, localUserId, linkId, remoteUserId, byLocal);
    });
}

bool Store::accept(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool requestedByLocal) {
    Step step = Step::Fail;
    const bool ok = inTransaction(db_, "accepting a conversation", [&](QSqlDatabase& db) {
        step = acceptIn(db, localUserId, linkId, remoteUserId, requestedByLocal);
        return step != Step::Fail;
    });
    return ok && step == Step::Go;
}

bool Store::drop(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, bool onlyRequestByRemote) {
    Step step = Step::Fail;
    const bool ok = inTransaction(db_, "dropping a conversation", [&](QSqlDatabase& db) {
        step = dropIn(db, localUserId, linkId, remoteUserId, onlyRequestByRemote);
        return step != Step::Fail;
    });
    return ok && step == Step::Go;
}

QSet<uint64_t> Store::acceptedMembers(quint64 linkId, uint64_t remoteUserId) {
    QSet<uint64_t> out;
    reading(db_, "reading conversations", [&](QSqlDatabase& db) {
        // One read for an item that names a person: never one per member it names.
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM dm_remote_sessions WHERE link_id = :k AND remote_user_id = :r AND state = 'accepted' LIMIT 5000")
                      .arg(rowseal::selectList(kSessions)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        if (!exec(q, "reading conversations")) return false;
        while (q.next())
            if (rowseal::verify(kSessions, q.record())) out.insert(q.value(QStringLiteral("local_user_id")).toULongLong());
        return true;
    });
    return out;
}

QHash<quint64, QList<uint64_t>> Store::acceptedPartners(uint64_t localUserId) {
    QHash<quint64, QList<uint64_t>> out;
    reading(db_, "reading conversations", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM dm_remote_sessions WHERE local_user_id = :l AND state = 'accepted' LIMIT 5000")
                      .arg(rowseal::selectList(kSessions)));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        if (!exec(q, "reading conversations")) return false;
        while (q.next()) {
            if (!rowseal::verify(kSessions, q.record())) continue;
            out[q.value(QStringLiteral("link_id")).toULongLong()] << q.value(QStringLiteral("remote_user_id")).toULongLong();
        }
        return true;
    });
    return out;
}

bool Store::dropLink(quint64 linkId) {
    return inTransaction(db_, "dropping what a link kept", [&](QSqlDatabase& db) {
        const QVariantMap binds{ { QStringLiteral(":k"), u64(linkId) } };
        if (!rowseal::deleteRows(db, kSessions, QStringLiteral("link_id = :k"), binds)
            || !rowseal::deleteRows(db, kHeads, QStringLiteral("link_id = :k"), binds)
            || !rowseal::deleteRows(db, kSeen, QStringLiteral("link_id = :k"), binds)
            || !rowseal::deleteRows(db, QStringLiteral("plexus_dm_sent"), QStringLiteral("link_id = :k"), binds)
            || !rowseal::deleteRows(db, QStringLiteral("plexus_remote_profiles"), QStringLiteral("link_id = :k"), binds)
            || !rowseal::deleteRows(db, QStringLiteral("plexus_profile_sent"), QStringLiteral("link_id = :k"), binds)
            || !rowseal::deleteRows(db, QStringLiteral("plexus_member_blocks"), QStringLiteral("link_id = :k"), binds))
            return false;

        // What came over it, and copies of what went to it: they would be shown as the new key's.
        for (const char* sql : { "DELETE FROM dm_message_mailbox WHERE from_link_id = :k OR copy_to_link_id = :k",
                                 "DELETE FROM dm_control_mailbox WHERE from_link_id = :k" }) {
            QSqlQuery q(db);
            q.prepare(QLatin1String(sql));
            q.bindValue(QStringLiteral(":k"), u64(linkId));
            if (!exec(q, "dropping a link's mailbox rows")) return false;
        }
        return true;
    });
}

// --- Heads -------------------------------------------------------------------------------------------

Heads Store::heads(quint64 linkId) {
    Heads out;
    reading(db_, "reading heads", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_peer_heads WHERE link_id = :k").arg(rowseal::selectList(kHeads)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        if (!exec(q, "reading heads")) return false;
        while (q.next()) {
            if (!rowseal::verify(kHeads, q.record())) continue;

            Sth sth;
            sth.size = q.value(QStringLiteral("size")).toULongLong();
            sth.root = q.value(QStringLiteral("root")).toByteArray();
            sth.timestampMs = q.value(QStringLiteral("timestamp")).toLongLong();
            sth.signature = q.value(QStringLiteral("signature")).toByteArray();
            if (sth.size == 0 || sth.root.size() != keylog::kHashBytes || sth.signature.size() != crypto_sign_BYTES) continue;

            const QString role = q.value(QStringLiteral("role")).toString();
            if (role == kRoleCurrent) out.current = sth;
            else if (role == kRoleForkHeld) out.forkHeld = sth;
            else if (role == kRoleForkHeard) out.forkHeard = sth;
        }
        return true;
    });
    return out;
}

bool Store::saveCurrent(quint64 linkId, const Sth& sth) {
    return inTransaction(db_, "keeping a head", [&](QSqlDatabase& db) { return writeHead(db, linkId, kRoleCurrent, sth); });
}

bool Store::saveFork(quint64 linkId, const Sth& held, const Sth& heard) {
    return inTransaction(db_, "keeping a fork's evidence", [&](QSqlDatabase& db) {
        // The first contradiction is the evidence: a later one adds nothing a reader needs.
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COUNT(*) FROM plexus_peer_heads WHERE link_id = :k AND role = :role"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":role"), kRoleForkHeard);
        if (!exec(q, "reading a fork") || !q.next()) return false;
        if (q.value(0).toInt() > 0) return true;

        return writeHead(db, linkId, kRoleForkHeld, held) && writeHead(db, linkId, kRoleForkHeard, heard);
    });
}

// --- Sends waiting for an answer ------------------------------------------------------------------------

namespace {
    const QString kSent = QStringLiteral("plexus_dm_sent");

    const QString kSentWhere = QStringLiteral("link_id = :k AND send_id = :s AND from_user_id = :f AND to_user_id = :t");

    QVariantMap sentBinds(quint64 linkId, const QByteArray& sendId, uint64_t from, uint64_t to) {
        return { { QStringLiteral(":k"), u64(linkId) }, { QStringLiteral(":s"), sendId }, { QStringLiteral(":f"), u64(from) },
                 { QStringLiteral(":t"), u64(to) } };
    }
}

bool Store::recordSent(quint64 linkId, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId) {
    return inTransaction(db_, "recording a send", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT IGNORE INTO plexus_dm_sent (link_id, send_id, from_user_id, to_user_id, created_at) "
                                 "VALUES (:k, :s, :f, :t, :at)"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":s"), sendId);
        q.bindValue(QStringLiteral(":f"), u64(fromUserId));
        q.bindValue(QStringLiteral(":t"), u64(toUserId));
        q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(nowMs())));
        if (!exec(q, "recording a send")) return false;
        if (q.numRowsAffected() == 0) return true;
        return rowseal::reseal(db, kSent, QStringLiteral("link_id = :seal_k AND send_id = :seal_s"),
                               { { QStringLiteral(":seal_k"), u64(linkId) }, { QStringLiteral(":seal_s"), sendId } });
    });
}

bool Store::hasSent(quint64 linkId, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId) {
    bool found = false;
    reading(db_, "reading a send", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_dm_sent WHERE %2 LIMIT 1").arg(rowseal::selectList(kSent), kSentWhere));
        const QVariantMap binds = sentBinds(linkId, sendId, fromUserId, toUserId);
        for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) q.bindValue(it.key(), it.value());
        if (!exec(q, "reading a send")) return false;
        found = q.next() && rowseal::verify(kSent, q.record());
        return true;
    });
    return found;
}

bool Store::takeSent(quint64 linkId, const QByteArray& sendId, uint64_t fromUserId, uint64_t toUserId) {
    if (!hasSent(linkId, sendId, fromUserId, toUserId)) return false;

    // Taken by one answer only: of two at once, one finds it gone.
    int deleted = 0;
    const bool ok = inTransaction(db_, "taking a send", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kSent, kSentWhere, sentBinds(linkId, sendId, fromUserId, toUserId), &deleted);
    });
    return ok && deleted > 0;
}

std::vector<Store::Sent> Store::sentFor(quint64 linkId, int limit) {
    std::vector<Sent> out;
    reading(db_, "reading sends", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_dm_sent WHERE link_id = :k ORDER BY created_at LIMIT %2")
                      .arg(rowseal::selectList(kSent)).arg(std::clamp(limit, 1, 100000)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        if (!exec(q, "reading sends")) return false;
        while (q.next()) {
            if (!rowseal::verify(kSent, q.record())) continue;
            out.push_back(Sent{ q.value(QStringLiteral("send_id")).toByteArray(), q.value(QStringLiteral("from_user_id")).toULongLong(),
                                q.value(QStringLiteral("to_user_id")).toULongLong() });
        }
        return true;
    });
    return out;
}

int Store::pruneRemoteRequests(qint64 beforeMs) {
    int deleted = 0;
    const bool ok = inTransaction(db_, "forgetting unanswered requests", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kSessions, QStringLiteral("state = 'requested' AND requested_by_local = 0 AND updated_at < :before"),
                                   { { QStringLiteral(":before"), u64(static_cast<quint64>(std::max<qint64>(0, beforeMs))) } }, &deleted);
    });
    return ok ? deleted : -1;
}

int Store::pruneSent(qint64 beforeMs) {
    int deleted = 0;
    const bool ok = inTransaction(db_, "forgetting sends", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kSent, QStringLiteral("created_at < :before"),
                                   { { QStringLiteral(":before"), u64(static_cast<quint64>(std::max<qint64>(0, beforeMs))) } }, &deleted);
    });
    return ok ? deleted : -1;
}

bool Store::dropHeldStatus(uint64_t userId, const QString& deviceId, const QString& sendId) {
    // The payload is compact JSON written here; base64 holds neither '%' nor '_', so the pattern matches exactly.
    return reading(db_, "replacing a status", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("DELETE FROM dm_control_mailbox WHERE to_user_id = :u AND to_device_id = :d AND kind = 'STATUS' "
                                 "AND payload LIKE :p"));
        q.bindValue(QStringLiteral(":u"), u64(userId));
        q.bindValue(QStringLiteral(":d"), deviceId);
        q.bindValue(QStringLiteral(":p"), QStringLiteral("%\"sendId\":\"%1\"%").arg(sendId));
        return exec(q, "replacing a status");
    });
}

// --- Item ids ----------------------------------------------------------------------------------------

int Store::pruneSeen(qint64 beforeMs) {
    int deleted = 0;
    const bool ok = inTransaction(db_, "forgetting item ids", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kSeen, QStringLiteral("seen_at < :before"),
                                   { { QStringLiteral(":before"), u64(static_cast<quint64>(std::max<qint64>(0, beforeMs))) } }, &deleted);
    });
    return ok ? deleted : -1;
}

Delivered Store::deliver(quint64 linkId, const QByteArray& itemId, uint64_t remoteUserId,
                         std::vector<RemoteControl>& controls, std::vector<RemoteMessage>& messages, const PairStep& step) {
    bool duplicate = false;
    bool skipped = false;
    const bool ok = inTransaction(db_, "delivering an item", [&](QSqlDatabase& db) {
        if (!insertSeen(db, linkId, itemId, &duplicate)) return false;

        if (step) {
            const Step s = step(db);
            if (s == Step::Skip) skipped = true;
            if (s != Step::Go) return false;
        }

        for (RemoteControl& c : controls)
            if (!holdControl(db, linkId, remoteUserId, c)) return false;
        for (RemoteMessage& m : messages)
            if (!holdMessage(db, linkId, remoteUserId, m)) return false;
        return true;
    });

    if (duplicate) return Delivered::Duplicate;
    if (ok) return Delivered::Done;
    if (skipped) {
        for (RemoteControl& c : controls) c.rowId = 0;
        for (RemoteMessage& m : messages) m.rowId = 0;
        return Delivered::Skipped;
    }

    // Rolled back: none of the rows is held.
    for (RemoteControl& c : controls) c.rowId = 0;
    for (RemoteMessage& m : messages) m.rowId = 0;
    return Delivered::Failed;
}

Delivered Store::markSeen(quint64 linkId, const QByteArray& itemId) {
    std::vector<RemoteControl> none;
    std::vector<RemoteMessage> noMessages;
    return deliver(linkId, itemId, 0, none, noMessages);
}

}

// --- Blocks, profiles, forgetting -------------------------------------------------------------------------

namespace synapsys::services::plexusdm {

namespace {
    const QString kMemberBlocks = QStringLiteral("plexus_member_blocks");
    const QString kBlockedUsers = QStringLiteral("plexus_blocked_users");
    const QString kProfiles = QStringLiteral("plexus_remote_profiles");
    const QString kProfileSent = QStringLiteral("plexus_profile_sent");

    QString avatarHashOf(const QByteArray& base64) {
        return QString::fromLatin1(QCryptographicHash::hash(base64, QCryptographicHash::Sha256).toHex());
    }

    /** @brief Members with a row with the person, verified; @p where adds to the pair's condition. */
    QSet<uint64_t> membersWhere(UserDatabase& pool, quint64 linkId, uint64_t remoteUserId, bool onlyShown) {
        QSet<uint64_t> out;
        reading(pool, "reading conversations", [&](QSqlDatabase& db) {
            QSqlQuery q(db);
            q.prepare(QStringLiteral("SELECT %1 FROM dm_remote_sessions WHERE link_id = :k AND remote_user_id = :r LIMIT 5000")
                          .arg(rowseal::selectList(kSessions)));
            q.bindValue(QStringLiteral(":k"), u64(linkId));
            q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
            if (!exec(q, "reading conversations")) return false;
            while (q.next()) {
                if (!rowseal::verify(kSessions, q.record())) continue;
                const bool accepted = q.value(QStringLiteral("state")).toString() == QLatin1String("accepted");
                const bool byLocal = q.value(QStringLiteral("requested_by_local")).toInt() != 0;
                if (onlyShown && !accepted && !byLocal) continue;
                out.insert(q.value(QStringLiteral("local_user_id")).toULongLong());
            }
            return true;
        });
        return out;
    }
}

QSet<uint64_t> Store::membersWithRow(quint64 linkId, uint64_t remoteUserId) {
    return membersWhere(db_, linkId, remoteUserId, false);
}

QSet<uint64_t> Store::profileMembers(quint64 linkId, uint64_t remoteUserId) {
    return membersWhere(db_, linkId, remoteUserId, true);
}

QHash<quint64, QList<uint64_t>> Store::profilePartners(uint64_t localUserId) {
    QHash<quint64, QList<uint64_t>> out;
    reading(db_, "reading conversations", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        // Accepted ones only, in the query: requests from other servers never crowd the real ones out of the limit.
        q.prepare(QStringLiteral("SELECT %1 FROM dm_remote_sessions WHERE local_user_id = :l AND state = 'accepted' LIMIT 5000")
                      .arg(rowseal::selectList(kSessions)));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        if (!exec(q, "reading conversations")) return false;
        while (q.next()) {
            if (!rowseal::verify(kSessions, q.record())) continue;
            // A changed profile goes only to people the member talks with: accepted conversations.
            if (q.value(QStringLiteral("state")).toString() != QLatin1String("accepted")) continue;
            out[q.value(QStringLiteral("link_id")).toULongLong()] << q.value(QStringLiteral("remote_user_id")).toULongLong();
        }
        return true;
    });
    return out;
}

QSet<quint64> Store::linksOfMember(uint64_t localUserId) {
    QSet<quint64> out;
    reading(db_, "reading a member's links", [&](QSqlDatabase& db) {
        // Only where to tell: a row someone forged here makes a link hear of a deletion, nothing more.
        for (const char* sql : { "SELECT DISTINCT link_id FROM dm_remote_sessions WHERE local_user_id = :u",
                                 "SELECT DISTINCT link_id FROM plexus_profile_sent WHERE user_id = :u",
                                 "SELECT DISTINCT link_id FROM plexus_dm_sent WHERE from_user_id = :u" }) {
            QSqlQuery q(db);
            q.prepare(QLatin1String(sql));
            q.bindValue(QStringLiteral(":u"), u64(localUserId));
            if (!exec(q, "reading a member's links")) return false;
            while (q.next() && out.size() < 4096) out.insert(q.value(0).toULongLong());
        }
        return true;
    });
    return out;
}

Delivered Store::forgetRemote(quint64 linkId, const QByteArray& itemId, uint64_t remoteUserId, std::vector<RemoteControl>& controls) {
    bool duplicate = false;
    const bool ok = inTransaction(db_, "forgetting a person there", [&](QSqlDatabase& db) {
        if (!itemId.isEmpty() && !insertSeen(db, linkId, itemId, &duplicate)) return false;

        const QVariantMap person{ { QStringLiteral(":k"), u64(linkId) }, { QStringLiteral(":r"), u64(remoteUserId) } };
        if (!rowseal::deleteRows(db, kSessions, QStringLiteral("link_id = :k AND remote_user_id = :r"), person)
            || !rowseal::deleteRows(db, QStringLiteral("plexus_dm_sent"), QStringLiteral("link_id = :k AND to_user_id = :r"), person)
            || !rowseal::deleteRows(db, kProfiles, QStringLiteral("link_id = :k AND remote_user_id = :r"), person))
            return false;

        // What came from them, and copies of what went to them: none of it is anyone's conversation any more.
        for (const char* sql : { "DELETE FROM dm_message_mailbox WHERE from_link_id = :k AND from_remote_user = :r",
                                 "DELETE FROM dm_message_mailbox WHERE copy_to_link_id = :k AND copy_to = :r",
                                 "DELETE FROM dm_control_mailbox WHERE from_link_id = :k AND from_remote_user = :r "
                                 "AND NOT (kind = 'END' AND from_device_id = '')" }) {
            QSqlQuery q(db);
            q.prepare(QLatin1String(sql));
            q.bindValue(QStringLiteral(":k"), u64(linkId));
            q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
            if (!exec(q, "dropping a person's mailbox rows")) return false;
        }

        for (RemoteControl& c : controls)
            if (!holdControl(db, linkId, remoteUserId, c)) return false;
        return true;
    });

    if (duplicate) return Delivered::Duplicate;
    if (ok) return Delivered::Done;
    for (RemoteControl& c : controls) c.rowId = 0;
    return Delivered::Failed;
}

bool Store::memberBlocked(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId) {
    bool blocked = false;
    reading(db_, "reading a block", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_member_blocks WHERE local_user_id = :l AND link_id = :k AND remote_user_id = :r")
                      .arg(rowseal::selectList(kMemberBlocks)));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        if (!exec(q, "reading a block")) return false;
        blocked = q.next() && rowseal::verify(kMemberBlocks, q.record());
        return true;
    });
    return blocked;
}

QSet<uint64_t> Store::membersBlocking(quint64 linkId, uint64_t remoteUserId) {
    QSet<uint64_t> out;
    reading(db_, "reading blocks", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_member_blocks WHERE link_id = :k AND remote_user_id = :r LIMIT 5000")
                      .arg(rowseal::selectList(kMemberBlocks)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        if (!exec(q, "reading blocks")) return false;
        while (q.next())
            if (rowseal::verify(kMemberBlocks, q.record())) out.insert(q.value(QStringLiteral("local_user_id")).toULongLong());
        return true;
    });
    return out;
}

std::vector<Store::MemberBlock> Store::memberBlocks(uint64_t localUserId) {
    std::vector<MemberBlock> out;
    reading(db_, "reading blocks", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_member_blocks WHERE local_user_id = :l ORDER BY created_at DESC LIMIT %2")
                      .arg(rowseal::selectList(kMemberBlocks)).arg(kMaxMemberBlocks));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        if (!exec(q, "reading blocks")) return false;
        while (q.next()) {
            if (!rowseal::verify(kMemberBlocks, q.record())) continue;
            out.push_back(MemberBlock{ q.value(QStringLiteral("link_id")).toULongLong(), q.value(QStringLiteral("remote_user_id")).toULongLong(),
                                       q.value(QStringLiteral("created_at")).toLongLong() });
        }
        return true;
    });
    return out;
}

bool Store::addMemberBlock(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId, qint64* atMs) {
    *atMs = 0;
    return inTransaction(db_, "blocking a person there", [&](QSqlDatabase& db) {
        const QString where = QStringLiteral("local_user_id = :seal_l AND link_id = :seal_k AND remote_user_id = :seal_r");
        const QVariantMap binds = pairBinds(localUserId, linkId, remoteUserId);

        // Blocked already: kept, with its time.
        QSqlQuery existing(db);
        existing.prepare(QStringLiteral("SELECT %1 FROM plexus_member_blocks WHERE %2 FOR UPDATE").arg(rowseal::selectList(kMemberBlocks), where));
        for (auto it = binds.constBegin(); it != binds.constEnd(); ++it) existing.bindValue(it.key(), it.value());
        if (!exec(existing, "reading a block")) return false;
        if (existing.next() && rowseal::verify(kMemberBlocks, existing.record())) {
            *atMs = existing.value(QStringLiteral("created_at")).toLongLong();
            return true;
        }
        existing.finish();

        // A row there that failed its seal is written over whole.
        const qint64 now = nowMs();
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_member_blocks (local_user_id, link_id, remote_user_id, created_at) VALUES (:l, :k, :r, :at) "
                                 "ON DUPLICATE KEY UPDATE created_at = VALUES(created_at)"));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(now)));
        if (!exec(q, "saving a block") || !rowseal::reseal(db, kMemberBlocks, where, binds)) return false;

        // What they left for the member goes, and their open request with it; an accepted conversation stays.
        for (const char* sql : { "DELETE FROM dm_message_mailbox WHERE to_user_id = :l AND from_link_id = :k AND from_remote_user = :r",
                                 "DELETE FROM dm_control_mailbox WHERE to_user_id = :l AND from_link_id = :k AND from_remote_user = :r "
                                 "AND NOT (kind = 'END' AND from_device_id = '')" }) {
            QSqlQuery d(db);
            d.prepare(QLatin1String(sql));
            d.bindValue(QStringLiteral(":l"), u64(localUserId));
            d.bindValue(QStringLiteral(":k"), u64(linkId));
            d.bindValue(QStringLiteral(":r"), u64(remoteUserId));
            if (!exec(d, "dropping what a blocked person left")) return false;
        }
        if (dropIn(db, localUserId, linkId, remoteUserId, true) == Step::Fail) return false;

        *atMs = now;
        return true;
    });
}

bool Store::removeMemberBlock(uint64_t localUserId, quint64 linkId, uint64_t remoteUserId) {
    return inTransaction(db_, "unblocking a person there", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kMemberBlocks, QStringLiteral("local_user_id = :l AND link_id = :k AND remote_user_id = :r"),
                                   { { QStringLiteral(":l"), u64(localUserId) }, { QStringLiteral(":k"), u64(linkId) },
                                     { QStringLiteral(":r"), u64(remoteUserId) } });
    });
}

bool Store::loadBlockedUsers(std::vector<BlockedUser>* out, int limit) {
    return reading(db_, "reading blocked people", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM plexus_blocked_users ORDER BY since LIMIT %2")
                        .arg(rowseal::selectList(kBlockedUsers)).arg(std::max(1, limit))))
            return false;
        while (q.next()) {
            if (!rowseal::verify(kBlockedUsers, q.record())) continue;
            out->push_back(BlockedUser{ q.value(QStringLiteral("fingerprint")).toByteArray(), q.value(QStringLiteral("remote_user_id")).toULongLong(),
                                        q.value(QStringLiteral("name")).toString(), q.value(QStringLiteral("alias_at_block")).toString(),
                                        q.value(QStringLiteral("since")).toLongLong() });
        }
        return true;
    });
}

bool Store::insertBlockedUser(const BlockedUser& row) {
    return inTransaction(db_, "blocking a person on another server", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_blocked_users (fingerprint, remote_user_id, name, alias_at_block, since) "
                                 "VALUES (:fp, :r, :name, :alias, :since) "
                                 "ON DUPLICATE KEY UPDATE name = VALUES(name), alias_at_block = VALUES(alias_at_block), since = VALUES(since)"));
        q.bindValue(QStringLiteral(":fp"), row.fingerprint);
        q.bindValue(QStringLiteral(":r"), u64(row.remoteUserId));
        q.bindValue(QStringLiteral(":name"), row.name.isEmpty() ? QVariant(QMetaType::fromType<QString>()) : QVariant(row.name.left(32)));
        q.bindValue(QStringLiteral(":alias"), row.alias.isEmpty() ? QVariant(QMetaType::fromType<QString>()) : QVariant(row.alias.left(32)));
        q.bindValue(QStringLiteral(":since"), u64(static_cast<quint64>(std::max<qint64>(0, row.sinceMs))));
        if (!exec(q, "saving a blocked person")) return false;
        return rowseal::reseal(db, kBlockedUsers, QStringLiteral("fingerprint = :seal_fp AND remote_user_id = :seal_r"),
                               { { QStringLiteral(":seal_fp"), row.fingerprint }, { QStringLiteral(":seal_r"), u64(row.remoteUserId) } });
    });
}

bool Store::deleteBlockedUser(const QByteArray& fingerprint, uint64_t remoteUserId) {
    return inTransaction(db_, "unblocking a person on another server", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kBlockedUsers, QStringLiteral("fingerprint = :fp AND remote_user_id = :r"),
                                   { { QStringLiteral(":fp"), fingerprint }, { QStringLiteral(":r"), u64(remoteUserId) } });
    });
}

namespace {
    Store::Profile profileFrom(const QSqlQuery& q) {
        Store::Profile p;
        p.remoteUserId = q.value(QStringLiteral("remote_user_id")).toULongLong();
        p.username = q.value(QStringLiteral("username")).toString();
        p.displayName = q.value(QStringLiteral("display_name")).toString();
        p.avatarHash = q.value(QStringLiteral("avatar_hash")).toString();
        p.bio = q.value(QStringLiteral("bio")).toString();
        p.customStatus = q.value(QStringLiteral("custom_status")).toString();
        p.bannerHash = q.value(QStringLiteral("banner_hash")).toString();
        return p;
    }
}

std::optional<Store::Profile> Store::profile(quint64 linkId, uint64_t remoteUserId) {
    std::optional<Profile> out;
    reading(db_, "reading a profile", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_remote_profiles WHERE link_id = :k AND remote_user_id = :r")
                      .arg(rowseal::selectList(kProfiles)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        if (!exec(q, "reading a profile")) return false;
        if (q.next() && rowseal::verify(kProfiles, q.record())) out = profileFrom(q);
        return true;
    });
    return out;
}

std::vector<Store::Profile> Store::profilesFor(uint64_t requester, quint64 linkId, const QList<uint64_t>& remoteUserIds) {
    std::vector<Profile> out;
    if (remoteUserIds.isEmpty()) return out;

    // Only of people the requester began or accepted a conversation with; the ids are numbers, bound one by one.
    const QSet<uint64_t> wanted(remoteUserIds.cbegin(), remoteUserIds.cend());
    for (const uint64_t remote : wanted) {
        if (out.size() >= 100) break;
        if (!profileShown(pair(requester, linkId, remote))) continue;
        if (const auto p = profile(linkId, remote)) out.push_back(*p);
    }
    return out;
}

uint64_t Store::remoteUserNamed(quint64 linkId, const QString& username, int* matches) {
    uint64_t found = 0;
    *matches = 0;
    reading(db_, "finding a profile by name", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_remote_profiles WHERE link_id = :k AND username = :n LIMIT 3")
                      .arg(rowseal::selectList(kProfiles)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":n"), username);
        if (!exec(q, "finding a profile by name")) return false;
        while (q.next())
            if (rowseal::verify(kProfiles, q.record()) && q.value(QStringLiteral("username")).toString() == username) {
                found = q.value(QStringLiteral("remote_user_id")).toULongLong();
                ++*matches;
            }
        return true;
    });
    return found;
}

bool Store::saveProfile(quint64 linkId, const Profile& p, const QByteArray& avatarBase64, const QByteArray& bannerBase64) {
    return inTransaction(db_, "keeping a profile", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_remote_profiles (link_id, remote_user_id, username, display_name, avatar, avatar_hash, bio, "
                                 "custom_status, banner, banner_hash, updated_at) "
                                 "VALUES (:k, :r, :name, :shown, :avatar, :hash, :bio, :status, :banner, :bannerHash, :at) "
                                 "ON DUPLICATE KEY UPDATE username = VALUES(username), display_name = VALUES(display_name), "
                                 "avatar = VALUES(avatar), avatar_hash = VALUES(avatar_hash), bio = VALUES(bio), custom_status = VALUES(custom_status), "
                                 "banner = VALUES(banner), banner_hash = VALUES(banner_hash), updated_at = VALUES(updated_at)"));
        const auto orNull = [](const auto& v) { return v.isEmpty() ? QVariant(QMetaType::fromType<std::decay_t<decltype(v)>>()) : QVariant(v); };
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(p.remoteUserId));
        q.bindValue(QStringLiteral(":name"), p.username.left(32));
        q.bindValue(QStringLiteral(":shown"), orNull(p.displayName.left(32)));
        q.bindValue(QStringLiteral(":avatar"), orNull(avatarBase64));
        q.bindValue(QStringLiteral(":hash"), orNull(p.avatarHash));
        q.bindValue(QStringLiteral(":bio"), orNull(p.bio));
        q.bindValue(QStringLiteral(":status"), orNull(p.customStatus));
        q.bindValue(QStringLiteral(":banner"), orNull(bannerBase64));
        q.bindValue(QStringLiteral(":bannerHash"), orNull(p.bannerHash));
        q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(nowMs())));
        if (!exec(q, "keeping a profile")) return false;
        return rowseal::reseal(db, kProfiles, QStringLiteral("link_id = :seal_k AND remote_user_id = :seal_r"),
                               { { QStringLiteral(":seal_k"), u64(linkId) }, { QStringLiteral(":seal_r"), u64(p.remoteUserId) } });
    });
}

bool Store::dropProfile(quint64 linkId, uint64_t remoteUserId) {
    return inTransaction(db_, "forgetting a profile", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kProfiles, QStringLiteral("link_id = :k AND remote_user_id = :r"),
                                   { { QStringLiteral(":k"), u64(linkId) }, { QStringLiteral(":r"), u64(remoteUserId) } });
    });
}

bool Store::dropProfileIfUnused(quint64 linkId, uint64_t remoteUserId) {
    return inTransaction(db_, "forgetting a profile nobody needs", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COUNT(*) FROM dm_remote_sessions WHERE link_id = :k AND remote_user_id = :r"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":r"), u64(remoteUserId));
        if (!exec(q, "counting conversations") || !q.next()) return false;
        if (q.value(0).toLongLong() > 0) return true;
        q.finish();
        return rowseal::deleteRows(db, kProfiles, QStringLiteral("link_id = :k AND remote_user_id = :r"),
                                   { { QStringLiteral(":k"), u64(linkId) }, { QStringLiteral(":r"), u64(remoteUserId) } });
    });
}

QHash<QString, QString> Store::avatarsFor(uint64_t requester, const QSet<QString>& hashes) {
    QHash<QString, QString> out;
    if (hashes.isEmpty()) return out;

    reading(db_, "reading avatars of people there", [&](QSqlDatabase& db) {
        // The hashes are 64 lower-case hex digits, checked by the caller; bound one by one all the same.
        QStringList marks;
        int i = 0;
        for (auto it = hashes.cbegin(); it != hashes.cend() && i < 64; ++it, ++i) marks << QStringLiteral(":h%1").arg(i);
        QSqlQuery q(db);
        // Pictures and banners alike: each served by the hash it is sealed under, and only when it still hashes so.
        const QString in = marks.join(QLatin1Char(','));
        q.prepare(QStringLiteral("SELECT %1, avatar, banner FROM plexus_remote_profiles WHERE avatar_hash IN (%2) OR banner_hash IN (%3) LIMIT 256")
                      .arg(rowseal::selectList(kProfiles), in, QString(in).replace(QLatin1String(":h"), QLatin1String(":b"))));
        i = 0;
        for (auto it = hashes.cbegin(); it != hashes.cend() && i < 64; ++it, ++i) {
            q.bindValue(QStringLiteral(":h%1").arg(i), *it);
            q.bindValue(QStringLiteral(":b%1").arg(i), *it);
        }
        if (!exec(q, "reading avatars of people there")) return false;

        std::vector<std::tuple<quint64, uint64_t, QString, QByteArray>> rows;
        while (q.next()) {
            if (!rowseal::verify(kProfiles, q.record())) continue;
            for (const auto& [column, hashColumn] : { std::pair{ "avatar", "avatar_hash" }, std::pair{ "banner", "banner_hash" } }) {
                const QByteArray picture = q.value(QLatin1String(column)).toByteArray();
                const QString hash = q.value(QLatin1String(hashColumn)).toString();
                if (picture.isEmpty() || !hashes.contains(hash) || avatarHashOf(picture) != hash) continue;
                rows.emplace_back(q.value(QStringLiteral("link_id")).toULongLong(), q.value(QStringLiteral("remote_user_id")).toULongLong(), hash, picture);
            }
        }
        q.finish();

        // Only of a person the requester began or accepted a conversation with.
        for (const auto& [link, remote, hash, avatar] : rows) {
            if (out.contains(hash)) continue;
            QSqlQuery s(db);
            s.prepare(QStringLiteral("SELECT %1 FROM dm_remote_sessions WHERE local_user_id = :l AND link_id = :k AND remote_user_id = :r")
                          .arg(rowseal::selectList(kSessions)));
            s.bindValue(QStringLiteral(":l"), u64(requester));
            s.bindValue(QStringLiteral(":k"), u64(link));
            s.bindValue(QStringLiteral(":r"), u64(remote));
            if (!exec(s, "reading a conversation")) return false;
            if (!s.next() || !rowseal::verify(kSessions, s.record())) continue;
            const bool accepted = s.value(QStringLiteral("state")).toString() == QLatin1String("accepted");
            const bool byLocal = s.value(QStringLiteral("requested_by_local")).toInt() != 0;
            if (accepted || byLocal) out.insert(hash, QString::fromLatin1(avatar));
        }
        return true;
    });
    return out;
}

QByteArray Store::profileSent(quint64 linkId, uint64_t userId) {
    QByteArray out;
    reading(db_, "reading a sent profile", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_profile_sent WHERE link_id = :k AND user_id = :u").arg(rowseal::selectList(kProfileSent)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":u"), u64(userId));
        if (!exec(q, "reading a sent profile")) return false;
        if (q.next() && rowseal::verify(kProfileSent, q.record())) out = q.value(QStringLiteral("hash")).toByteArray();
        return true;
    });
    return out;
}

bool Store::recordProfileSent(quint64 linkId, uint64_t userId, const QByteArray& hash) {
    return inTransaction(db_, "recording a sent profile", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_profile_sent (link_id, user_id, hash, sent_at) VALUES (:k, :u, :h, :at) "
                                 "ON DUPLICATE KEY UPDATE hash = VALUES(hash), sent_at = VALUES(sent_at)"));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":u"), u64(userId));
        q.bindValue(QStringLiteral(":h"), hash);
        q.bindValue(QStringLiteral(":at"), u64(static_cast<quint64>(nowMs())));
        if (!exec(q, "recording a sent profile")) return false;
        return rowseal::reseal(db, kProfileSent, QStringLiteral("link_id = :seal_k AND user_id = :seal_u"),
                               { { QStringLiteral(":seal_k"), u64(linkId) }, { QStringLiteral(":seal_u"), u64(userId) } });
    });
}

}

namespace synapsys::services::plexusdm {

int Store::memberBlockCount(uint64_t localUserId) {
    int n = 0;
    reading(db_, "counting blocks", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COUNT(*) FROM plexus_member_blocks WHERE local_user_id = :l"));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        if (!exec(q, "counting blocks") || !q.next()) return false;
        n = q.value(0).toInt();
        return true;
    });
    return n;
}

bool Store::seen(quint64 linkId, const QByteArray& itemId) {
    bool found = false;
    reading(db_, "reading an item id", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1 FROM plexus_dm_seen WHERE link_id = :k AND item_id = :id").arg(rowseal::selectList(kSeen)));
        q.bindValue(QStringLiteral(":k"), u64(linkId));
        q.bindValue(QStringLiteral(":id"), itemId);
        if (!exec(q, "reading an item id")) return false;
        found = q.next() && rowseal::verify(kSeen, q.record());
        return true;
    });
    return found;
}

std::vector<std::pair<quint64, uint64_t>> Store::pairsOfMember(uint64_t localUserId) {
    std::vector<std::pair<quint64, uint64_t>> out;
    reading(db_, "reading a member's conversations", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        // The people whose profiles may be kept for the member: those it began or accepted a conversation with (an
        // unanswered request from another server keeps no profile, and many of them must not hide those that do).
        q.prepare(QStringLiteral("SELECT link_id, remote_user_id FROM dm_remote_sessions WHERE local_user_id = :l "
                                 "AND (state = 'accepted' OR requested_by_local = 1) LIMIT 5000"));
        q.bindValue(QStringLiteral(":l"), u64(localUserId));
        if (!exec(q, "reading a member's conversations")) return false;
        while (q.next()) out.emplace_back(q.value(0).toULongLong(), q.value(1).toULongLong());
        return true;
    });
    return out;
}

}
