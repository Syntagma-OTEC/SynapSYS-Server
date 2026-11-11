/**
 * @file MediaAlbums.h
 * @brief Every media channel's albums, kept in memory and in the database.
 * @author SashexSRB
 *
 * An album is a sealed name, its maker, a cover and the items it holds in
 * order, each with its kind so counts need nothing opened. They are small
 * and few, read whenever a gallery's albums are shown: loaded once and served
 * from memory. Every change is one transaction, made in memory only once it
 * is in the database. Items deleted leave every album they were in; albums
 * go with their channel.
 */
#pragma once

#include "../model/Media.h"
#include "UserDatabase.h"

#include <QHash>
#include <QString>
#include <QVector>

#include <functional>
#include <optional>
#include <shared_mutex>
#include <vector>

namespace synapsys::services {

    /**
     * @class MediaAlbums
     * @brief The media channels' albums. Thread-safe.
     */
    class MediaAlbums {
    public:
        /** @brief One item in an album: what it is, by the message's target. */
        struct Entry {
            uint64_t itemId = 0;
            model::media::Kind kind = model::media::Kind::Picture;
        };

        struct Album {
            uint64_t id = 0;
            uint64_t channelId = 0;
            QString  name;            ///< Sealed under the channel's key.
            uint64_t makerId = 0;
            uint64_t coverId = 0;     ///< An item in it, or a picture of its channel; 0 for none.
            QString  coverPicture;    ///< A picture uploaded for it instead: its token, sealed under the channel's key; empty for none.
            QString  coverBlob;       ///< That picture's file, the album's own; empty for none.
            qint64   updatedAt = 0;
            QVector<Entry> items;
        };

        /** @brief Most albums one member may have in one channel: the channel's own limit is not one person's to use up. */
        static constexpr int kMaxPerMaker = 10;

        /** @brief Loads every album; throws std::runtime_error when the tables cannot be read. */
        explicit MediaAlbums(UserDatabase& db);

        MediaAlbums(const MediaAlbums&) = delete;
        MediaAlbums& operator=(const MediaAlbums&) = delete;

        /** @return The albums of these channels, for the files of their covers to go with them. */
        std::vector<uint64_t> albumIdsIn(const std::vector<uint64_t>& channelIds) const;

        /** @return A channel's albums, newest change first. */
        std::vector<Album> albums(uint64_t channelId) const;

        /** @return One album; nothing for one there is not. */
        std::optional<Album> album(uint64_t albumId) const;

        /** @return How many albums a channel has. */
        int count(uint64_t channelId) const;

        /**
         * @brief Makes an album.
         * @param made Its id, once made.
         * @return Empty, ALBUM_LIMIT (the channel's, or the maker's own, kMaxPerMaker) or SERVER_ERROR.
         */
        QString create(uint64_t channelId, const QString& name, uint64_t makerId, const QVector<Entry>& items, uint64_t* made);

        /**
         * @brief Changes an album as one step: @p change is given it as it is now, under the lock, and what it
         *        leaves is written, unless it refuses. Its channel and maker stay as they were.
         * @param change Returns empty to keep the change, or why not.
         * @return Empty, what @p change refused with, ALBUM_NOT_FOUND or SERVER_ERROR.
         */
        QString edit(uint64_t albumId, const std::function<QString(Album&)>& change);

        /** @return Empty, ALBUM_NOT_FOUND or SERVER_ERROR. */
        QString remove(uint64_t albumId);

        /** @brief Deleted items leave every album they were in. @return The albums that changed. */
        std::vector<Album> removeItems(const std::vector<uint64_t>& itemIds);

        /** @brief Removes the albums of channels that are gone. */
        void removeChannels(const std::vector<uint64_t>& channelIds);

    private:
        void load();

        /** @brief Writes an album's row and its items and seals them again; the caller has a transaction open. */
        bool write(QSqlDatabase& db, const Album& album, bool fresh);

        UserDatabase& db_;
        mutable std::shared_mutex mutex_;
        QHash<uint64_t, Album> albums_;
        QHash<uint64_t, QVector<uint64_t>> byItem_;   ///< Item id to the albums holding it.
        QHash<uint64_t, QVector<uint64_t>> byCover_;  ///< Item id to the albums with it as their cover.
        QHash<uint64_t, QVector<uint64_t>> byChannel_;  ///< Channel id to its albums.

        void index(const Album& album);
        void unindex(const Album& album);
    };
}
