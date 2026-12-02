#include "src/plexus/link/PlexusStore.h"

#include "src/security/ContentCipher.h"
#include "src/plexus/link/PlexusWire.h"
#include "src/security/integrity/RowSeal.h"
#include "src/store/sql/UserDatabase.h"

#include <sodium.h>

#include <QCryptographicHash>
#include <QDebug>
#include <QPair>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QVariant>

#include <algorithm>
#include <cstdint>
#include <exception>
#include <mutex>
#include <optional>

namespace synapsys::services::plexus {

namespace {
    const QString kLinks = QStringLiteral("plexus_links");
    const QString kQueue = QStringLiteral("plexus_queue");
    const QString kBlocked = QStringLiteral("plexus_blocked_servers");

    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    /** @brief A byte column that is NULL when empty, as the seal reads it back. */
    QVariant bytesOrNull(const QByteArray& b) {
        return b.isEmpty() ? QVariant(QMetaType::fromType<QByteArray>()) : QVariant(b);
    }

    /** @brief A text column that is NULL when empty. */
    QVariant textOrNull(const QString& s) {
        return s.isEmpty() ? QVariant(QMetaType::fromType<QString>()) : QVariant(s);
    }

    /**
     * @brief Says once that a queue row is left out (its seal or its body's hash does not hold), at most 1000 rows' worth.
     *
     * A row left out at the end of a queue is read again at every send, so it is told of once, not each time.
     */
    void reportBroken(quint64 linkId, quint64 seq, const char* what) {
        static std::mutex mutex;
        static QSet<QPair<quint64, quint64>> told;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (told.size() >= 1000 || told.contains({ linkId, seq })) return;
            told.insert({ linkId, seq });
        }
        qWarning().noquote() << "plexus: item" << seq << "of link" << linkId << what;
    }

    /** @brief Where a queued body's seal is bound: the queue, the link, the item's number (ContentCipher.h). */
    content::Binding bodyBinding(quint64 linkId, quint64 seq) {
        return content::Binding{ "plexus_queue", "k:link=" + std::to_string(linkId) + ";seq=" + std::to_string(seq) };
    }

    /**
     * @brief A body as it is stored: sealed under the content key for its own item, so what waits for a linked
     *        server (a hub post's words among it) is not readable in the database without the server key.
     *
     * Without an installed key (unit tests) it is stored as it is.
     */
    QByteArray sealedBody(quint64 linkId, quint64 seq, const QByteArray& body) {
        if (body.isEmpty() || !content::ready()) return body;
        const std::vector<std::uint8_t> sealed = content::seal(bodyBinding(linkId, seq), "body", body.constData(),
                                                               static_cast<std::size_t>(body.size()));
        return QByteArray(reinterpret_cast<const char*>(sealed.data()), static_cast<qsizetype>(sealed.size()));
    }

    /**
     * @brief A stored body opened; one written before bodies were sealed (it starts with '{' or "SPF1", never a seal's
     *        version byte) is read as it is. Nothing for a seal that does not open.
     */
    std::optional<QByteArray> openedBody(quint64 linkId, quint64 seq, const QByteArray& stored) {
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(stored.constData());
        if (stored.isEmpty() || !content::looksSealed(bytes, static_cast<std::size_t>(stored.size()))) return stored;
        std::optional<std::string> plain = content::open(bodyBinding(linkId, seq), "body", bytes, static_cast<std::size_t>(stored.size()));
        if (!plain) return std::nullopt;
        QByteArray out(plain->data(), static_cast<qsizetype>(plain->size()));
        sodium_memzero(plain->data(), plain->size());
        return out;
    }

    QByteArray hashOf(const QByteArray& body) {
        QByteArray out(crypto_generichash_BYTES, '\0');
        crypto_generichash(reinterpret_cast<unsigned char*>(out.data()), out.size(),
                           reinterpret_cast<const unsigned char*>(body.constData()), body.size(), nullptr, 0);
        return out;
    }

    LinkRow linkFrom(const QSqlQuery& q) {
        LinkRow r;
        r.id = q.value(QStringLiteral("link_id")).toULongLong();
        r.fingerprint = q.value(QStringLiteral("fingerprint")).toByteArray();
        r.alias = q.value(QStringLiteral("alias")).toString();
        r.address = q.value(QStringLiteral("address")).toString();
        r.state = q.value(QStringLiteral("state")).toString();
        r.paused = q.value(QStringLiteral("paused")).toInt() != 0;
        r.autoPaused = q.value(QStringLiteral("auto_paused")).toInt() != 0;
        r.pendingFingerprint = q.value(QStringLiteral("pending_fingerprint")).toByteArray();
        r.lastError = q.value(QStringLiteral("last_error")).toString();
        r.stateSinceMs = q.value(QStringLiteral("state_since")).toLongLong();
        const QString features = q.value(QStringLiteral("features")).toString();
        r.features = features.isEmpty() ? QStringList() : features.split(QLatin1Char(','));
        r.linkVersion = q.value(QStringLiteral("link_version")).toInt();
        r.peerKey = q.value(QStringLiteral("peer_key")).toByteArray();
        r.txEpoch = q.value(QStringLiteral("tx_epoch")).toByteArray();
        r.txNextSeq = q.value(QStringLiteral("tx_next_seq")).toULongLong();
        r.rxEpoch = q.value(QStringLiteral("rx_epoch")).toByteArray();
        r.rxLastSeq = q.value(QStringLiteral("rx_last_seq")).toULongLong();
        r.createdAtMs = q.value(QStringLiteral("created_at")).toLongLong();
        r.peerMaxFileMb = std::clamp(q.value(QStringLiteral("peer_max_file_mb")).toInt(), 0, kMaxAnnouncedAttachmentMb);
        r.peerName = q.value(QStringLiteral("peer_name")).toString();
        r.peerIconHash = q.value(QStringLiteral("peer_icon_hash")).toString();
        return r;
    }

    /** @brief Binds every column of a link row, as both the insert and the save name them. */
    void bindLink(QSqlQuery& q, const LinkRow& r) {
        q.bindValue(QStringLiteral(":id"), u64(r.id));
        q.bindValue(QStringLiteral(":fp"), r.fingerprint);
        q.bindValue(QStringLiteral(":alias"), r.alias);
        q.bindValue(QStringLiteral(":address"), r.address);
        q.bindValue(QStringLiteral(":state"), r.state);
        q.bindValue(QStringLiteral(":paused"), r.paused ? 1 : 0);
        q.bindValue(QStringLiteral(":auto"), r.autoPaused ? 1 : 0);
        q.bindValue(QStringLiteral(":pending"), bytesOrNull(r.pendingFingerprint));
        q.bindValue(QStringLiteral(":error"), textOrNull(r.lastError.left(200)));
        q.bindValue(QStringLiteral(":since"), u64(static_cast<quint64>(std::max<qint64>(0, r.stateSinceMs))));
        // Never NULL: an empty list is an empty string, as the column says.
        const QString features = r.features.join(QLatin1Char(',')).left(600);
        q.bindValue(QStringLiteral(":features"), features.isEmpty() ? QStringLiteral("") : features);
        q.bindValue(QStringLiteral(":version"), r.linkVersion);
        q.bindValue(QStringLiteral(":peer"), bytesOrNull(r.peerKey));
        q.bindValue(QStringLiteral(":txepoch"), r.txEpoch);
        q.bindValue(QStringLiteral(":txnext"), u64(r.txNextSeq));
        q.bindValue(QStringLiteral(":rxepoch"), bytesOrNull(r.rxEpoch));
        q.bindValue(QStringLiteral(":rxlast"), u64(r.rxLastSeq));
        q.bindValue(QStringLiteral(":created"), u64(static_cast<quint64>(std::max<qint64>(0, r.createdAtMs))));
        q.bindValue(QStringLiteral(":maxfile"), std::clamp(r.peerMaxFileMb, 0, kMaxAnnouncedAttachmentMb));
        q.bindValue(QStringLiteral(":pname"), textOrNull(r.peerName.left(40)));
        q.bindValue(QStringLiteral(":piconhash"), textOrNull(r.peerIconHash.left(64)));
    }

    /** @brief The row of one link, for reseal(). */
    bool resealLink(QSqlDatabase& db, quint64 id) {
        return rowseal::reseal(db, kLinks, QStringLiteral("link_id = :seal_id"), { { QStringLiteral(":seal_id"), u64(id) } });
    }

    /** @brief Writes every column of @p r over its row, inside the caller's transaction. */
    bool writeLink(QSqlDatabase& db, const LinkRow& r) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "UPDATE plexus_links SET fingerprint = :fp, alias = :alias, address = :address, state = :state, paused = :paused, "
            "auto_paused = :auto, pending_fingerprint = :pending, last_error = :error, state_since = :since, features = :features, "
            "link_version = :version, peer_key = :peer, tx_epoch = :txepoch, tx_next_seq = :txnext, rx_epoch = :rxepoch, "
            "rx_last_seq = :rxlast, created_at = :created, peer_max_file_mb = :maxfile, peer_name = :pname, "
            "peer_icon_hash = :piconhash WHERE link_id = :id"));
        bindLink(q, r);
        if (!q.exec()) {
            qWarning() << "plexus: a link row could not be written:" << q.lastError().text();
            return false;
        }
        return resealLink(db, r.id);
    }

    /** @brief Runs @p body in a transaction on a borrowed connection; any failure or exception rolls back. */
    template <typename Body>
    bool inTransaction(UserDatabase& pool, const char* what, Body body) {
        try {
            auto guard = pool.acquire();
            QSqlDatabase& db = guard.db();
            if (!db.transaction()) {
                qWarning() << "plexus:" << what << "- no transaction:" << db.lastError().text();
                return false;
            }
            if (!body(db) || !db.commit()) {
                db.rollback();
                qWarning() << "plexus:" << what << "failed";
                return false;
            }
            return true;
        } catch (const std::exception& e) {
            qWarning() << "plexus:" << what << "failed:" << e.what();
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
            qWarning() << "plexus:" << what << "failed:" << e.what();
            return false;
        }
    }
}

bool Store::loadLinks(std::vector<LinkRow>* out) {
    return reading(db_, "reading the links", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM plexus_links ORDER BY created_at").arg(rowseal::selectList(kLinks)))) {
            qWarning() << "plexus: the links could not be read:" << q.lastError().text();
            return false;
        }

        // A row without the server's seal was not written by it: left out, as not there (never dialed or answered), with
        // a warning; its queued items stay until the operator deals with the row.
        while (q.next()) {
            if (!rowseal::verify(kLinks, q.record())) {
                qWarning().noquote() << "plexus: link" << q.value(QStringLiteral("link_id")).toULongLong()
                                     << "does not carry this server's seal; it is left out";
                continue;
            }
            out->push_back(linkFrom(q));
        }
        return true;
    });
}

bool Store::loadBlocked(std::vector<BlockedRow>* out) {
    return reading(db_, "reading the blocked servers", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        if (!q.exec(QStringLiteral("SELECT %1 FROM plexus_blocked_servers").arg(rowseal::selectList(kBlocked)))) {
            qWarning() << "plexus: the blocked servers could not be read:" << q.lastError().text();
            return false;
        }

        // A block fails closed: a row that fails its seal still blocks the fingerprint it names, with a warning,
        // until the operator blocks it again (sealed anew) or unblocks it. Loosening a block is never a tamper's gain.
        while (q.next()) {
            BlockedRow row{ q.value(QStringLiteral("fingerprint")).toByteArray(), q.value(QStringLiteral("alias_at_block")).toString(),
                            q.value(QStringLiteral("since")).toLongLong() };
            if (!rowseal::verify(kBlocked, q.record())) {
                if (row.fingerprint.size() != crypto_generichash_BYTES) continue;
                qWarning().noquote() << "plexus: a blocked server's row does not carry this server's seal; it stays blocked:"
                                     << plexus::formatFingerprint(row.fingerprint);
                row.sealed = false;
            }
            out->push_back(row);
        }
        return true;
    });
}

bool Store::insertLink(const LinkRow& row) {
    return inTransaction(db_, "adding a link", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "INSERT INTO plexus_links (link_id, fingerprint, alias, address, state, paused, auto_paused, pending_fingerprint, "
            "last_error, state_since, features, link_version, peer_key, tx_epoch, tx_next_seq, rx_epoch, rx_last_seq, created_at, "
            "peer_max_file_mb, peer_name, peer_icon_hash) "
            "VALUES (:id, :fp, :alias, :address, :state, :paused, :auto, :pending, :error, :since, :features, :version, :peer, "
            ":txepoch, :txnext, :rxepoch, :rxlast, :created, :maxfile, :pname, :piconhash)"));
        bindLink(q, row);
        if (!q.exec()) {
            qWarning() << "plexus: a link could not be added:" << q.lastError().text();
            return false;
        }
        return resealLink(db, row.id);
    });
}

bool Store::saveLink(const LinkRow& row) {
    return inTransaction(db_, "saving a link", [&](QSqlDatabase& db) { return writeLink(db, row); });
}

bool Store::deleteLink(quint64 id) {
    return inTransaction(db_, "removing a link", [&](QSqlDatabase& db) {
        const QVariantMap binds{ { QStringLiteral(":id"), u64(id) } };
        return rowseal::deleteRows(db, kQueue, QStringLiteral("link_id = :id"), binds)
            && rowseal::deleteRows(db, kLinks, QStringLiteral("link_id = :id"), binds);
    });
}

bool Store::deleteKinds(quint64 linkId, const QStringList& prefixes) {
    if (prefixes.isEmpty()) return true;

    return inTransaction(db_, "dropping items by kind", [&](QSqlDatabase& db) {
        QStringList clauses;
        QVariantMap binds{ { QStringLiteral(":id"), u64(linkId) } };
        for (int i = 0; i < prefixes.size() && i < 8; ++i) {
            // Kinds are [a-z0-9/._-]: nothing in a prefix that LIKE would read as a pattern but '_', which is escaped.
            QString prefix = prefixes.at(i);
            prefix.replace(QLatin1Char('_'), QStringLiteral("\\_"));
            const QString name = QStringLiteral(":kind%1").arg(i);
            clauses << QStringLiteral("kind LIKE %1").arg(name);
            binds.insert(name, prefix + QLatin1Char('%'));
        }
        return rowseal::deleteRows(db, kQueue, QStringLiteral("link_id = :id AND (%1)").arg(clauses.join(QStringLiteral(" OR "))), binds);
    });
}

bool Store::insertBlocked(const BlockedRow& row) {
    return inTransaction(db_, "blocking a server", [&](QSqlDatabase& db) {
        // A row already there failed its seal (the caller holds every one that did not): written over whole.
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_blocked_servers (fingerprint, alias_at_block, since) VALUES (:fp, :alias, :since) "
                                 "ON DUPLICATE KEY UPDATE alias_at_block = VALUES(alias_at_block), since = VALUES(since)"));
        q.bindValue(QStringLiteral(":fp"), row.fingerprint);
        q.bindValue(QStringLiteral(":alias"), textOrNull(row.alias));
        q.bindValue(QStringLiteral(":since"), u64(static_cast<quint64>(std::max<qint64>(0, row.sinceMs))));
        if (!q.exec()) {
            qWarning() << "plexus: a server could not be blocked:" << q.lastError().text();
            return false;
        }
        return rowseal::reseal(db, kBlocked, QStringLiteral("fingerprint = :seal_fp"), { { QStringLiteral(":seal_fp"), row.fingerprint } });
    });
}

bool Store::deleteBlocked(const QByteArray& fingerprint) {
    return inTransaction(db_, "unblocking a server", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kBlocked, QStringLiteral("fingerprint = :fp"), { { QStringLiteral(":fp"), fingerprint } });
    });
}

bool Store::enqueue(const LinkRow& link, const QueueItem& item) {
    return inTransaction(db_, "queueing an item", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO plexus_queue (link_id, seq, kind, body, body_hash, created_at, expires_at, owner_user_id) "
                                 "VALUES (:id, :seq, :kind, :body, :hash, :created, :expires, :owner)"));
        q.bindValue(QStringLiteral(":id"), u64(link.id));
        q.bindValue(QStringLiteral(":owner"), item.ownerUserId != 0 ? u64(item.ownerUserId) : QVariant(QMetaType::fromType<quint64>()));
        q.bindValue(QStringLiteral(":seq"), u64(item.seq));
        q.bindValue(QStringLiteral(":kind"), item.kind);
        const QByteArray stored = sealedBody(link.id, item.seq, item.body);
        q.bindValue(QStringLiteral(":body"), stored);
        q.bindValue(QStringLiteral(":hash"), hashOf(stored));
        q.bindValue(QStringLiteral(":created"), u64(static_cast<quint64>(item.createdAtMs)));
        q.bindValue(QStringLiteral(":expires"), u64(static_cast<quint64>(item.expiresAtMs)));
        if (!q.exec()) {
            qWarning() << "plexus: an item could not be queued:" << q.lastError().text();
            return false;
        }

        return rowseal::reseal(db, kQueue, QStringLiteral("link_id = :seal_id AND seq = :seal_seq"),
                               { { QStringLiteral(":seal_id"), u64(link.id) }, { QStringLiteral(":seal_seq"), u64(item.seq) } })
            && writeLink(db, link);
    });
}

bool Store::enqueueBatch(const LinkRow& link, quint64 firstSeq, int count, qint64 createdAtMs, qint64 expiresAtMs,
                         quint64 ownerUserId, qint64 maxBytes, int maxItemBytes, const ItemMaker& make, qint64* bytes) {
    *bytes = 0;
    if (count <= 0 || !make) return false;

    return inTransaction(db_, "queueing a batch", [&](QSqlDatabase& db) {
        for (int i = 0; i < count; ++i) {
            QString kind;
            QByteArray body;
            if (!make(i, &kind, &body) || body.size() > maxItemBytes) return false;

            // Never more than the room the caller found for the whole batch.
            *bytes += body.size();
            if (*bytes > maxBytes) return false;

            const quint64 seq = firstSeq + static_cast<quint64>(i);
            QSqlQuery q(db);
            q.prepare(QStringLiteral("INSERT INTO plexus_queue (link_id, seq, kind, body, body_hash, created_at, expires_at, owner_user_id) "
                                     "VALUES (:id, :seq, :kind, :body, :hash, :created, :expires, :owner)"));
            q.bindValue(QStringLiteral(":id"), u64(link.id));
            q.bindValue(QStringLiteral(":seq"), u64(seq));
            q.bindValue(QStringLiteral(":kind"), kind);
            const QByteArray stored = sealedBody(link.id, seq, body);
            q.bindValue(QStringLiteral(":body"), stored);
            q.bindValue(QStringLiteral(":hash"), hashOf(stored));
            q.bindValue(QStringLiteral(":created"), u64(static_cast<quint64>(createdAtMs)));
            q.bindValue(QStringLiteral(":expires"), u64(static_cast<quint64>(expiresAtMs)));
            q.bindValue(QStringLiteral(":owner"), ownerUserId != 0 ? u64(ownerUserId) : QVariant(QMetaType::fromType<quint64>()));
            if (!q.exec()) {
                qWarning() << "plexus: an item of a batch could not be queued:" << q.lastError().text();
                return false;
            }
            if (!rowseal::reseal(db, kQueue, QStringLiteral("link_id = :seal_id AND seq = :seal_seq"),
                                 { { QStringLiteral(":seal_id"), u64(link.id) }, { QStringLiteral(":seal_seq"), u64(seq) } }))
                return false;
        }
        return writeLink(db, link);
    });
}

bool Store::deleteOwned(quint64 linkId, quint64 ownerUserId, const QStringList& prefixes, int* deleted) {
    *deleted = 0;
    if (ownerUserId == 0 || prefixes.isEmpty()) return true;

    return inTransaction(db_, "dropping a member's items", [&](QSqlDatabase& db) {
        QStringList clauses;
        QVariantMap binds{ { QStringLiteral(":id"), u64(linkId) }, { QStringLiteral(":owner"), u64(ownerUserId) } };
        for (int i = 0; i < prefixes.size() && i < 8; ++i) {
            QString prefix = prefixes.at(i);
            prefix.replace(QLatin1Char('_'), QStringLiteral("\\_"));
            const QString name = QStringLiteral(":kind%1").arg(i);
            clauses << QStringLiteral("kind LIKE %1").arg(name);
            binds.insert(name, prefix + QLatin1Char('%'));
        }
        return rowseal::deleteRows(db, kQueue,
                                   QStringLiteral("link_id = :id AND owner_user_id = :owner AND (%1)").arg(clauses.join(QStringLiteral(" OR "))),
                                   binds, deleted);
    });
}

bool Store::deleteOwnedMatching(quint64 linkId, quint64 ownerUserId, const QString& kind,
                                const std::function<bool(const QByteArray&)>& match, int* deleted) {
    *deleted = 0;
    if (!match) return true;

    return inTransaction(db_, "dropping a member's matching items", [&](QSqlDatabase& db) {
        // The member's items of that kind (owner 0: the items no member owns), locked, oldest first.
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT seq, body FROM plexus_queue WHERE link_id = :id AND %1 AND kind = :kind "
                                 "ORDER BY seq LIMIT 10000 FOR UPDATE")
                      .arg(ownerUserId != 0 ? QStringLiteral("owner_user_id = :owner") : QStringLiteral("owner_user_id IS NULL")));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        if (ownerUserId != 0) q.bindValue(QStringLiteral(":owner"), u64(ownerUserId));
        q.bindValue(QStringLiteral(":kind"), kind);
        if (!q.exec()) {
            qWarning() << "plexus: a member's items could not be read:" << q.lastError().text();
            return false;
        }

        std::vector<quint64> seqs;
        while (q.next()) {
            const quint64 seq = q.value(0).toULongLong();
            const auto body = openedBody(linkId, seq, q.value(1).toByteArray());
            if (body && match(*body)) seqs.push_back(seq);
        }
        q.finish();

        for (const quint64 seq : seqs) {
            int one = 0;
            if (!rowseal::deleteRows(db, kQueue, QStringLiteral("link_id = :id AND seq = :seq"),
                                     { { QStringLiteral(":id"), u64(linkId) }, { QStringLiteral(":seq"), u64(seq) } }, &one))
                return false;
            *deleted += one;
        }
        return true;
    });
}

bool Store::kindBytes(quint64 linkId, const QString& kind, quint64 ownerUserId, qint64* linkBytes, qint64* ownerBytes) {
    *linkBytes = 0;
    *ownerBytes = 0;
    return reading(db_, "counting queued bytes", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COALESCE(SUM(LENGTH(body)), 0), COALESCE(SUM(CASE WHEN owner_user_id = :owner THEN LENGTH(body) "
                                 "ELSE 0 END), 0) FROM plexus_queue WHERE link_id = :id AND kind = :kind"));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        q.bindValue(QStringLiteral(":owner"), u64(ownerUserId));
        q.bindValue(QStringLiteral(":kind"), kind);
        if (!q.exec() || !q.next()) {
            qWarning() << "plexus: queued bytes could not be counted:" << q.lastError().text();
            return false;
        }
        *linkBytes = q.value(0).toLongLong();
        *ownerBytes = q.value(1).toLongLong();
        return true;
    });
}

bool Store::savePeerIcon(quint64 linkId, const QByteArray& iconBase64) {
    // Out of the row's seal: the row is sealed again with its hash by the save that follows.
    return reading(db_, "keeping a linked server's icon", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("UPDATE plexus_links SET peer_icon = :icon WHERE link_id = :id"));
        q.bindValue(QStringLiteral(":icon"), bytesOrNull(iconBase64));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        if (q.exec()) return true;
        qWarning() << "plexus: a linked server's icon could not be kept:" << q.lastError().text();
        return false;
    });
}

bool Store::peerIcon(quint64 linkId, const QString& hash, QByteArray* iconBase64) {
    iconBase64->clear();
    return reading(db_, "reading a linked server's icon", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1, peer_icon FROM plexus_links WHERE link_id = :id").arg(rowseal::selectList(kLinks)));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        if (!q.exec()) return false;
        if (!q.next() || !rowseal::verify(kLinks, q.record())) return true;

        // The icon is not in the row's seal; its hash is, as members ask for it (the hash of the base64 text).
        const QByteArray icon = q.value(QStringLiteral("peer_icon")).toByteArray();
        const QString sealed = q.value(QStringLiteral("peer_icon_hash")).toString();
        if (icon.isEmpty() || sealed.isEmpty() || sealed != hash) return true;
        const QString actual = QString::fromLatin1(QCryptographicHash::hash(icon, QCryptographicHash::Sha256).toHex());
        if (actual == sealed) *iconBase64 = icon;
        return true;
    });
}

bool Store::readQueue(quint64 linkId, quint64 afterSeq, int limit, std::vector<QueueItem>* out, std::vector<quint64>* broken) {
    return reading(db_, "reading a queue", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1, body FROM plexus_queue WHERE link_id = :id AND seq > :after ORDER BY seq LIMIT %2")
                      .arg(rowseal::selectList(kQueue)).arg(std::max(1, limit)));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        q.bindValue(QStringLiteral(":after"), u64(afterSeq));
        if (!q.exec()) {
            qWarning() << "plexus: a queue could not be read:" << q.lastError().text();
            return false;
        }

        while (q.next()) {
            const quint64 seq = q.value(QStringLiteral("seq")).toULongLong();
            if (!rowseal::verify(kQueue, q.record())) {
                reportBroken(linkId, seq, "does not carry this server's seal and is not sent");
                if (broken) broken->push_back(seq);
                continue;
            }

            QueueItem item;
            const QByteArray stored = q.value(QStringLiteral("body")).toByteArray();
            // The body is not in the row's seal; its hash is.
            if (hashOf(stored) != q.value(QStringLiteral("body_hash")).toByteArray()) {
                reportBroken(linkId, seq, "has a body that does not match its sealed hash and is not sent");
                if (broken) broken->push_back(seq);
                continue;
            }
            const auto opened = openedBody(linkId, seq, stored);
            if (!opened) {
                reportBroken(linkId, seq, "has a body that does not open under this server's key and is not sent");
                if (broken) broken->push_back(seq);
                continue;
            }
            item.body = *opened;

            item.seq = q.value(QStringLiteral("seq")).toULongLong();
            item.kind = q.value(QStringLiteral("kind")).toString();
            item.createdAtMs = q.value(QStringLiteral("created_at")).toLongLong();
            item.expiresAtMs = q.value(QStringLiteral("expires_at")).toLongLong();
            item.ownerUserId = q.value(QStringLiteral("owner_user_id")).toULongLong();
            out->push_back(std::move(item));
        }
        return true;
    });
}

bool Store::dropBroken(quint64 linkId, const std::vector<quint64>& seqs) {
    if (seqs.empty()) return true;
    return inTransaction(db_, "dropping items that fail their seal", [&](QSqlDatabase& db) {
        for (const quint64 seq : seqs)
            if (!rowseal::deleteRows(db, kQueue, QStringLiteral("link_id = :id AND seq = :seq"),
                                     { { QStringLiteral(":id"), u64(linkId) }, { QStringLiteral(":seq"), u64(seq) } }))
                return false;
        return true;
    });
}

bool Store::readQueueSizes(quint64 linkId, quint64 afterSeq, int limit, std::vector<std::pair<quint64, qint64>>* out) {
    return reading(db_, "reading a queue's sizes", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT seq, LENGTH(body) FROM plexus_queue WHERE link_id = :id AND seq > :after ORDER BY seq LIMIT %1")
                      .arg(std::max(1, limit)));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        q.bindValue(QStringLiteral(":after"), u64(afterSeq));
        if (!q.exec()) {
            qWarning() << "plexus: a queue's sizes could not be read:" << q.lastError().text();
            return false;
        }
        while (q.next()) out->emplace_back(q.value(0).toULongLong(), q.value(1).toLongLong());
        return true;
    });
}

bool Store::deleteUpTo(quint64 linkId, quint64 upTo) {
    return inTransaction(db_, "letting go of acknowledged items", [&](QSqlDatabase& db) {
        return rowseal::deleteRows(db, kQueue, QStringLiteral("link_id = :id AND seq <= :upto"),
                                   { { QStringLiteral(":id"), u64(linkId) }, { QStringLiteral(":upto"), u64(upTo) } });
    });
}

bool Store::takeExpired(quint64 linkId, qint64 nowMs, quint64 afterSeq, int limit, std::vector<QueueItem>* out, int* removed) {
    *removed = 0;
    return inTransaction(db_, "dropping expired items", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT %1, body FROM plexus_queue "
                                 "WHERE link_id = :id AND seq > :after AND expires_at <= :now ORDER BY seq LIMIT %2 FOR UPDATE")
                      .arg(rowseal::selectList(kQueue)).arg(std::max(1, limit)));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        q.bindValue(QStringLiteral(":after"), u64(afterSeq));
        q.bindValue(QStringLiteral(":now"), u64(static_cast<quint64>(std::max<qint64>(0, nowMs))));
        if (!q.exec()) {
            qWarning() << "plexus: expired items could not be read:" << q.lastError().text();
            return false;
        }

        // Every expired row goes; only those that hold their seal and their body's hash reach the hook.
        quint64 highest = 0;
        int rows = 0;
        while (q.next()) {
            QueueItem item;
            item.seq = q.value(QStringLiteral("seq")).toULongLong();
            highest = std::max(highest, item.seq);
            ++rows;

            const QByteArray stored = q.value(QStringLiteral("body")).toByteArray();
            const auto opened = openedBody(linkId, item.seq, stored);
            if (opened) item.body = *opened;
            if (!rowseal::verify(kQueue, q.record()) || hashOf(stored) != q.value(QStringLiteral("body_hash")).toByteArray() || !opened) {
                qWarning().noquote() << "plexus: expired item" << item.seq << "of link" << linkId
                                     << "does not hold its seal; it is dropped without telling the hook";
                continue;
            }

            item.kind = q.value(QStringLiteral("kind")).toString();
            item.createdAtMs = q.value(QStringLiteral("created_at")).toLongLong();
            item.expiresAtMs = q.value(QStringLiteral("expires_at")).toLongLong();
            out->push_back(std::move(item));
        }
        q.finish();
        if (highest == 0) return true;

        *removed = rows;
        return rowseal::deleteRows(db, kQueue, QStringLiteral("link_id = :id AND seq > :after AND seq <= :high AND expires_at <= :now"),
                                   { { QStringLiteral(":id"), u64(linkId) }, { QStringLiteral(":after"), u64(afterSeq) },
                                     { QStringLiteral(":high"), u64(highest) },
                                     { QStringLiteral(":now"), u64(static_cast<quint64>(std::max<qint64>(0, nowMs))) } });
    });
}

bool Store::head(quint64 linkId, qint64* count, qint64* oldestCreatedMs) {
    return reading(db_, "counting a queue", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COUNT(*), COALESCE(MIN(created_at), 0) FROM plexus_queue WHERE link_id = :id"));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        if (!q.exec() || !q.next()) {
            qWarning() << "plexus: a queue could not be counted:" << q.lastError().text();
            return false;
        }

        *count = q.value(0).toLongLong();
        *oldestCreatedMs = q.value(1).toLongLong();
        return true;
    });
}

bool Store::stats(quint64 linkId, QueueStats* out) {
    return reading(db_, "counting a queue", [&](QSqlDatabase& db) {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT COUNT(*), COALESCE(SUM(LENGTH(body)), 0), COALESCE(MIN(created_at), 0) "
                                 "FROM plexus_queue WHERE link_id = :id"));
        q.bindValue(QStringLiteral(":id"), u64(linkId));
        if (!q.exec() || !q.next()) {
            qWarning() << "plexus: a queue could not be counted:" << q.lastError().text();
            return false;
        }

        out->count = q.value(0).toLongLong();
        out->bytes = q.value(1).toLongLong();
        out->oldestCreatedMs = q.value(2).toLongLong();
        return true;
    });
}

}
