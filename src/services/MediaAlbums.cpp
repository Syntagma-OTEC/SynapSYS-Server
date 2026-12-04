#include "src/services/MediaAlbums.h"

#include "src/security/integrity/RowSeal.h"

#include <QDateTime>
#include <QDebug>
#include <QSet>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>
#include <mutex>
#include <unordered_set>

namespace synapsys::services {

namespace media = model::media;

namespace {
    using sql::u64;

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
}

MediaAlbums::MediaAlbums(UserDatabase& db) : SqlStore(db.pool(), "MediaAlbums:") {
    load();
}

void MediaAlbums::load() {
    QHash<uint64_t, Album> albums;
    auto guard = acquire();
    QSqlQuery q(guard.db());

    // Unsealed rows are left out (a failed album goes with its items); cover_blob is sealed, as a new cover deletes its file.
    selectAll(q, QStringLiteral("media_albums"));
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("media_albums"), q.record())) continue;
        Album a;
        a.id = q.value("album_id").toULongLong();
        a.channelId = q.value("channel_id").toULongLong();
        a.name = q.value("name").toString();
        a.makerId = q.value("maker_id").toULongLong();
        a.coverId = q.value("cover_item").toULongLong();
        a.updatedAt = q.value("updated_at").toLongLong();
        a.coverPicture = q.value("cover_picture").toString();
        a.coverBlob = q.value("cover_blob").toString();
        albums.insert(a.id, a);
    }

    selectAll(q, QStringLiteral("media_album_items"), QStringLiteral("ORDER BY album_id, position"));
    while (q.next()) {
        if (!rowseal::verify(QStringLiteral("media_album_items"), q.record())) continue;
        auto it = albums.find(q.value("album_id").toULongLong());
        if (it != albums.end()) it->items.append({ q.value("item_id").toULongLong(), kindOf(q.value("kind").toInt()) });
    }

    std::unique_lock lock(mutex_);
    albums_ = std::move(albums);
    byItem_.clear();
    byCover_.clear();
    byChannel_.clear();
    for (const Album& a : std::as_const(albums_)) {
        index(a);
        byChannel_[a.channelId].append(a.id);
    }
}

void MediaAlbums::index(const Album& album) {
    for (const Entry& e : album.items) byItem_[e.itemId].append(album.id);
    if (album.coverId != 0) byCover_[album.coverId].append(album.id);
}

void MediaAlbums::unindex(const Album& album) {
    for (const Entry& e : album.items) {
        auto it = byItem_.find(e.itemId);
        if (it == byItem_.end()) continue;
        it->removeAll(album.id);
        if (it->isEmpty()) byItem_.erase(it);
    }
    if (album.coverId != 0) {
        auto it = byCover_.find(album.coverId);
        if (it != byCover_.end()) {
            it->removeAll(album.id);
            if (it->isEmpty()) byCover_.erase(it);
        }
    }
}

std::vector<MediaAlbums::Album> MediaAlbums::albums(uint64_t channelId) const {
    std::vector<Album> out;
    {
        std::shared_lock lock(mutex_);
        for (uint64_t id : byChannel_.value(channelId))
            if (const auto it = albums_.constFind(id); it != albums_.constEnd()) out.push_back(*it);
    }
    std::sort(out.begin(), out.end(), [](const Album& a, const Album& b) {
        return a.updatedAt != b.updatedAt ? a.updatedAt > b.updatedAt : a.id > b.id;
    });
    return out;
}

std::vector<uint64_t> MediaAlbums::albumIdsIn(const std::vector<uint64_t>& channelIds) const {
    std::vector<uint64_t> out;
    std::shared_lock lock(mutex_);
    for (uint64_t channel : channelIds)
        for (uint64_t id : byChannel_.value(channel)) out.push_back(id);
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
    return static_cast<int>(byChannel_.value(channelId).size());
}

namespace {
    /** @return @p text, empty rather than null: an empty string binds as NULL, which the columns do not take. */
    QString notNull(const QString& text) { return text.isNull() ? QStringLiteral("") : text; }
}

bool MediaAlbums::write(QSqlDatabase& db, const Album& album, bool fresh) {
    // An update leaves the album's channel and maker as they are: sealed again only if the row held.
    const QVariantMap byAlbum{ { QStringLiteral(":a"), u64(album.id) } };
    rowseal::Hold hold;
    if (!fresh && !hold.read(db, QStringLiteral("media_albums"), QStringLiteral("album_id = :a"), byAlbum)) return false;

    QSqlQuery q(db);
    bool ok = fresh || run(q, QStringLiteral("UPDATE media_albums SET name = :n, cover_item = :c, cover_picture = :p, cover_blob = :b, "
                                             "updated_at = :u WHERE album_id = :a"),
                           { { ":n", album.name }, { ":c", u64(album.coverId) }, { ":p", notNull(album.coverPicture) }, { ":b", notNull(album.coverBlob) },
                             { ":u", album.updatedAt }, { ":a", u64(album.id) } }, "write");
    ok = ok && rowseal::deleteRows(db, QStringLiteral("media_album_items"), QStringLiteral("album_id = :a"), byAlbum);
    for (int i = 0; ok && i < album.items.size(); ++i)
        ok = run(q, QStringLiteral("INSERT INTO media_album_items (album_id, item_id, position, kind) VALUES (:a, :i, :p, :k)"),
                 { { ":a", u64(album.id) }, { ":i", u64(album.items.at(i).itemId) }, { ":p", i }, { ":k", kindNumber(album.items.at(i).kind) } }, "write");

    // The album and its items are sealed in the caller's transaction, the fresh row from create() with them.
    return ok && (fresh ? rowseal::reseal(db, QStringLiteral("media_albums"), QStringLiteral("album_id = :a"), byAlbum) : hold.reseal(db))
              && rowseal::reseal(db, QStringLiteral("media_album_items"), QStringLiteral("album_id = :a"), byAlbum);
}

QString MediaAlbums::create(uint64_t channelId, const QString& name, uint64_t makerId, const QVector<Entry>& items, uint64_t* made) {
    // One writer at a time: the count and what is written must agree.
    std::unique_lock lock(mutex_);
    const QVector<uint64_t> here = byChannel_.value(channelId);
    if (here.size() >= media::kMaxAlbums) return QStringLiteral("ALBUM_LIMIT");

    // One member may not use up the channel's albums.
    int theirs = 0;
    for (uint64_t id : here)
        if (const auto it = albums_.constFind(id); it != albums_.constEnd() && it->makerId == makerId) ++theirs;
    if (theirs >= kMaxPerMaker) return QStringLiteral("ALBUM_LIMIT");

    Album album;
    album.channelId = channelId;
    album.name = name;
    album.makerId = makerId;
    album.updatedAt = QDateTime::currentMSecsSinceEpoch();
    album.items = items;
    {
        auto t = transaction("making an album");
        if (!t) return QStringLiteral("SERVER_ERROR");

        QSqlQuery q(t.db());
        bool ok = run(q, QStringLiteral("INSERT INTO media_albums (channel_id, name, maker_id, cover_item, updated_at) VALUES (:ch, :n, :m, 0, :u)"),
                      { { ":ch", u64(channelId) }, { ":n", name }, { ":m", u64(makerId) }, { ":u", album.updatedAt } }, "write");
        if (ok) album.id = q.lastInsertId().toULongLong();
        if (!ok || album.id == 0 || !write(t.db(), album, true) || !t.commit()) return QStringLiteral("SERVER_ERROR");
    }
    albums_.insert(album.id, album);
    index(album);
    byChannel_[channelId].append(album.id);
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
        auto t = transaction("changing an album");
        if (!t || !write(t.db(), album, false) || !t.commit()) return QStringLiteral("SERVER_ERROR");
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
        // The album's items go with it by cascade: deleteRows tells the anchor of both, in one transaction.
        auto t = transaction("removing an album");
        if (!t || !rowseal::deleteRows(t.db(), QStringLiteral("media_albums"), QStringLiteral("album_id = :a"), { { QStringLiteral(":a"), u64(albumId) } })
            || !t.commit())
            return QStringLiteral("SERVER_ERROR");
    }
    unindex(*it);
    if (auto here = byChannel_.find(it->channelId); here != byChannel_.end()) {
        here->removeAll(albumId);
        if (here->isEmpty()) byChannel_.erase(here);
    }
    albums_.erase(it);
    return {};
}

std::vector<MediaAlbums::Album> MediaAlbums::removeItems(const std::vector<uint64_t>& itemIds) {
    std::vector<Album> changed;
    if (itemIds.empty()) return changed;

    // The ids may be a whole author's purge: looked up in a set, never searched in a list.
    const std::unordered_set<uint64_t> gone(itemIds.cbegin(), itemIds.cend());
    std::unique_lock lock(mutex_);

    // Only the albums that hold one, or have one as their cover: most deletes touch none, and ask nothing of the database.
    QVector<uint64_t> touched;
    QSet<uint64_t> seen;
    for (uint64_t item : gone) {
        for (uint64_t album : byItem_.value(item))
            if (!seen.contains(album)) { seen.insert(album); touched.append(album); }
        for (uint64_t album : byCover_.value(item))
            if (!seen.contains(album)) { seen.insert(album); touched.append(album); }
    }
    if (touched.isEmpty()) return changed;

    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    for (uint64_t id : std::as_const(touched)) {
        auto it = albums_.find(id);
        if (it == albums_.end()) continue;

        Album album = *it;
        album.items.erase(std::remove_if(album.items.begin(), album.items.end(), [&gone](const Entry& e) {
            return gone.find(e.itemId) != gone.end();
        }), album.items.end());
        if (gone.find(album.coverId) != gone.end()) album.coverId = 0;
        album.updatedAt = QDateTime::currentMSecsSinceEpoch();

        auto t = transaction(db, "dropping removed items");
        if (!t || !write(db, album, false) || !t.commit()) continue;
        unindex(*it);
        *it = album;
        index(album);
        changed.push_back(album);
    }
    return changed;
}

void MediaAlbums::removeChannels(const std::vector<uint64_t>& channelIds) {
    std::unique_lock lock(mutex_);
    auto guard = acquire();
    QSqlDatabase& db = guard.db();
    for (uint64_t channel : channelIds) {
        const auto here = byChannel_.find(channel);
        if (here == byChannel_.end()) continue;

        auto t = transaction(db, "removing a gone channel's albums");
        if (!t || !rowseal::deleteRows(db, QStringLiteral("media_albums"), QStringLiteral("channel_id = :c"), { { QStringLiteral(":c"), u64(channel) } })
            || !t.commit()) {
            qWarning() << "MediaAlbums: a gone channel's albums were not removed";
            continue;
        }

        for (uint64_t id : std::as_const(*here)) {
            const auto it = albums_.find(id);
            if (it == albums_.end()) continue;
            unindex(*it);
            albums_.erase(it);
        }
        byChannel_.erase(here);
    }
}

}
