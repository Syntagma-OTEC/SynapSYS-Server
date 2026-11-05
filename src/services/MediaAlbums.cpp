#include "MediaAlbums.h"

#include <QDateTime>
#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>
#include <mutex>
#include <stdexcept>

namespace synapsys::services {

namespace media = model::media;

namespace {
    QVariant u64(quint64 v) { return QVariant::fromValue<quint64>(v); }

    int kindNumber(media::Kind k) {
        switch (k) {
            case media::Kind::Picture: return 0;
            case media::Kind::Video:   return 1;
            case media::Kind::Audio:   return 2;
            case media::Kind::Link:    return 3;
        }
        return 0;
    }

    media::Kind kindOf(int n) {
        switch (n) {
            case 1: return media::Kind::Video;
            case 2: return media::Kind::Audio;
            case 3: return media::Kind::Link;
            default: return media::Kind::Picture;
        }
    }

    bool run(QSqlQuery& q, const QString& sql, const QVector<std::pair<const char*, QVariant>>& binds) {
        q.prepare(sql);
        for (const auto& [name, value] : binds) q.bindValue(QString::fromLatin1(name), value);
        if (q.exec()) return true;
        qWarning() << "MediaAlbums: write failed:" << q.lastError().text();
        return false;
    }
}

MediaAlbums::MediaAlbums(UserDatabase& db) : db_(db) {
    load();
}

void MediaAlbums::load() {
    QHash<uint64_t, Album> albums;
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());

    if (!q.exec(QStringLiteral("SELECT album_id, channel_id, name, maker_id, cover_item, updated_at, cover_picture, cover_blob FROM media_albums")))
        throw std::runtime_error("MediaAlbums: cannot read media_albums: " + q.lastError().text().toStdString());
    while (q.next()) {
        Album a;
        a.id = q.value(0).toULongLong();
        a.channelId = q.value(1).toULongLong();
        a.name = q.value(2).toString();
        a.makerId = q.value(3).toULongLong();
        a.coverId = q.value(4).toULongLong();
        a.updatedAt = q.value(5).toLongLong();
        a.coverPicture = q.value(6).toString();
        a.coverBlob = q.value(7).toString();
        albums.insert(a.id, a);
    }

    if (!q.exec(QStringLiteral("SELECT album_id, item_id, kind FROM media_album_items ORDER BY album_id, position")))
        throw std::runtime_error("MediaAlbums: cannot read media_album_items: " + q.lastError().text().toStdString());
    while (q.next()) {
        auto it = albums.find(q.value(0).toULongLong());
        if (it != albums.end()) it->items.append({ q.value(1).toULongLong(), kindOf(q.value(2).toInt()) });
    }

    std::unique_lock lock(mutex_);
    albums_ = std::move(albums);
    byItem_.clear();
    for (const Album& a : std::as_const(albums_)) index(a);
}

void MediaAlbums::index(const Album& album) {
    for (const Entry& e : album.items) byItem_[e.itemId].append(album.id);
}

void MediaAlbums::unindex(const Album& album) {
    for (const Entry& e : album.items) {
        auto it = byItem_.find(e.itemId);
        if (it == byItem_.end()) continue;
        it->removeAll(album.id);
        if (it->isEmpty()) byItem_.erase(it);
    }
}

std::vector<MediaAlbums::Album> MediaAlbums::albums(uint64_t channelId) const {
    std::vector<Album> out;
    {
        std::shared_lock lock(mutex_);
        for (const Album& a : albums_)
            if (a.channelId == channelId) out.push_back(a);
    }
    std::sort(out.begin(), out.end(), [](const Album& a, const Album& b) {
        return a.updatedAt != b.updatedAt ? a.updatedAt > b.updatedAt : a.id > b.id;
    });
    return out;
}

std::vector<uint64_t> MediaAlbums::albumIdsIn(const std::vector<uint64_t>& channelIds) const {
    std::vector<uint64_t> out;
    std::shared_lock lock(mutex_);
    for (const Album& a : albums_)
        if (std::find(channelIds.cbegin(), channelIds.cend(), a.channelId) != channelIds.cend()) out.push_back(a.id);
    return out;
}

std::optional<MediaAlbums::Album> MediaAlbums::album(uint64_t albumId) const {
    std::shared_lock lock(mutex_);
    const auto it = albums_.constFind(albumId);
    if (it == albums_.constEnd()) return std::nullopt;
    return *it;
}

int MediaAlbums::count(uint64_t channelId) const {
    std::shared_lock lock(mutex_);
    return static_cast<int>(std::count_if(albums_.cbegin(), albums_.cend(), [channelId](const Album& a) { return a.channelId == channelId; }));
}

namespace {
    /** @return @p text, empty rather than null: an empty string binds as NULL, which the columns do not take. */
    QString notNull(const QString& text) { return text.isNull() ? QStringLiteral("") : text; }
}

bool MediaAlbums::write(QSqlDatabase& db, const Album& album, bool fresh) {
    QSqlQuery q(db);
    bool ok = fresh || run(q, QStringLiteral("UPDATE media_albums SET name = :n, cover_item = :c, cover_picture = :p, cover_blob = :b, "
                                             "updated_at = :u WHERE album_id = :a"),
                           { { ":n", album.name }, { ":c", u64(album.coverId) }, { ":p", notNull(album.coverPicture) }, { ":b", notNull(album.coverBlob) },
                             { ":u", album.updatedAt }, { ":a", u64(album.id) } });
    ok = ok && run(q, QStringLiteral("DELETE FROM media_album_items WHERE album_id = :a"), { { ":a", u64(album.id) } });
    for (int i = 0; ok && i < album.items.size(); ++i)
        ok = run(q, QStringLiteral("INSERT INTO media_album_items (album_id, item_id, position, kind) VALUES (:a, :i, :p, :k)"),
                 { { ":a", u64(album.id) }, { ":i", u64(album.items.at(i).itemId) }, { ":p", i }, { ":k", kindNumber(album.items.at(i).kind) } });
    return ok;
}

QString MediaAlbums::create(uint64_t channelId, const QString& name, uint64_t makerId, const QVector<Entry>& items, uint64_t* made) {
    // One writer at a time: the count and what is written must agree.
    std::unique_lock lock(mutex_);
    const auto inChannel = std::count_if(albums_.cbegin(), albums_.cend(), [channelId](const Album& a) { return a.channelId == channelId; });
    if (inChannel >= media::kMaxAlbums) return QStringLiteral("ALBUM_LIMIT");

    Album album;
    album.channelId = channelId;
    album.name = name;
    album.makerId = makerId;
    album.updatedAt = QDateTime::currentMSecsSinceEpoch();
    album.items = items;
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(db);
        bool ok = run(q, QStringLiteral("INSERT INTO media_albums (channel_id, name, maker_id, cover_item, updated_at) VALUES (:ch, :n, :m, 0, :u)"),
                      { { ":ch", u64(channelId) }, { ":n", name }, { ":m", u64(makerId) }, { ":u", album.updatedAt } });
        if (ok) album.id = q.lastInsertId().toULongLong();
        ok = ok && album.id != 0 && write(db, album, true);
        if (!ok || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }
    albums_.insert(album.id, album);
    index(album);
    if (made) *made = album.id;
    return {};
}

QString MediaAlbums::edit(uint64_t albumId, const std::function<QString(Album&)>& change) {
    // Read, changed and written under one lock: two changes at once, or one and a delete, never undo each other.
    std::unique_lock lock(mutex_);
    const auto it = albums_.find(albumId);
    if (it == albums_.end()) return QStringLiteral("ALBUM_NOT_FOUND");

    Album album = *it;
    if (const QString refused = change(album); !refused.isEmpty()) return refused;
    album.id = it->id;
    album.channelId = it->channelId;
    album.makerId = it->makerId;
    album.updatedAt = QDateTime::currentMSecsSinceEpoch();
    {
        auto guard = db_.acquire();
        QSqlDatabase& db = guard.db();
        if (!db.transaction()) return QStringLiteral("SERVER_ERROR");
        if (!write(db, album, false) || !db.commit()) {
            db.rollback();
            return QStringLiteral("SERVER_ERROR");
        }
    }
    unindex(*it);
    *it = album;
    index(album);
    return {};
}

QString MediaAlbums::remove(uint64_t albumId) {
    std::unique_lock lock(mutex_);
    const auto it = albums_.find(albumId);
    if (it == albums_.end()) return QStringLiteral("ALBUM_NOT_FOUND");
    {
        auto guard = db_.acquire();
        QSqlQuery q(guard.db());
        if (!run(q, QStringLiteral("DELETE FROM media_albums WHERE album_id = :a"), { { ":a", u64(albumId) } }))
            return QStringLiteral("SERVER_ERROR");
    }
    unindex(*it);
    albums_.erase(it);
    return {};
}

std::vector<MediaAlbums::Album> MediaAlbums::removeItems(const std::vector<uint64_t>& itemIds) {
    std::vector<Album> changed;
    std::unique_lock lock(mutex_);

    // Only the albums that hold one, or have one as their cover: most deletes touch none, and ask nothing of the database.
    QVector<uint64_t> touched;
    for (uint64_t item : itemIds)
        for (uint64_t album : byItem_.value(item))
            if (!touched.contains(album)) touched.append(album);
    for (const Album& a : std::as_const(albums_))
        if (a.coverId != 0 && !touched.contains(a.id) && std::find(itemIds.cbegin(), itemIds.cend(), a.coverId) != itemIds.cend())
            touched.append(a.id);
    if (touched.isEmpty()) return changed;

    auto guard = db_.acquire();
    QSqlDatabase& db = guard.db();
    for (uint64_t id : std::as_const(touched)) {
        auto it = albums_.find(id);
        if (it == albums_.end()) continue;

        Album album = *it;
        album.items.erase(std::remove_if(album.items.begin(), album.items.end(), [&itemIds](const Entry& e) {
            return std::find(itemIds.cbegin(), itemIds.cend(), e.itemId) != itemIds.cend();
        }), album.items.end());
        if (std::find(itemIds.cbegin(), itemIds.cend(), album.coverId) != itemIds.cend()) album.coverId = 0;
        album.updatedAt = QDateTime::currentMSecsSinceEpoch();

        if (!db.transaction()) continue;
        if (!write(db, album, false) || !db.commit()) {
            db.rollback();
            continue;
        }
        unindex(*it);
        *it = album;
        index(album);
        changed.push_back(album);
    }
    return changed;
}

void MediaAlbums::removeChannels(const std::vector<uint64_t>& channelIds) {
    std::unique_lock lock(mutex_);
    auto guard = db_.acquire();
    QSqlQuery q(guard.db());
    for (uint64_t channel : channelIds) {
        bool any = false;
        for (auto it = albums_.begin(); it != albums_.end();) {
            if (it->channelId != channel) {
                ++it;
                continue;
            }
            any = true;
            unindex(*it);
            it = albums_.erase(it);
        }
        if (any && !run(q, QStringLiteral("DELETE FROM media_albums WHERE channel_id = :c"), { { ":c", u64(channel) } }))
            qWarning() << "MediaAlbums: a gone channel's albums were not removed";
    }
}

}
