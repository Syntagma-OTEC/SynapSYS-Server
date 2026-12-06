/**
 * @file Media.h
 * @brief Media channels: their items, and how one is kept in a message.
 * @author SashexSRB
 *
 * An item is a message of kind "media" whose target says what it is: the one thing the server knows of it, so the gallery
 * filters without opening anything. Its title and body are sealed under the channel's key; its comments are a thread
 * started from it. An album's name is sealed like a title; which items it holds, by id and in its maker's order, is the
 * server's to keep. Kept byte-identical on both sides.
 */

#pragma once

#include <QJsonObject>
#include <QString>

#include <optional>
#include <utility>

namespace synapsys::model::media {

    inline const QString kMedia = QStringLiteral("media");

    /** @brief The longest an item's title may be, in characters. */
    inline constexpr int kMaxTitleChars = 150;

    /** @brief How many items one page of the gallery holds. */
    inline constexpr int kPageSize = 40;

    /** @brief Most albums a channel has. */
    inline constexpr int kMaxAlbums = 100;

    /** @brief Most items an album holds. */
    inline constexpr int kMaxAlbumItems = 200;

    /** @brief The longest an album's name may be, in characters, before it is sealed. */
    inline constexpr int kMaxAlbumNameChars = 64;

    /** @brief The longest a sealed album name may be, as the server takes it. */
    inline constexpr int kMaxSealedAlbumName = 1024;
    /** @brief An album's own cover: a picture's token, sealed, in UTF-16 units. */
    inline constexpr int kMaxSealedAlbumCover = 2048;

    /** @brief What an item is. */
    enum class Kind {
        Picture,
        Video,
        Audio,
        Link
    };

    /** @brief How a kind is written: the message's target, and the gallery's filter. */
    inline QString kindKey(Kind kind) {
        switch (kind) {
            case Kind::Video: return QStringLiteral("video");
            case Kind::Audio: return QStringLiteral("audio");
            case Kind::Link:  return QStringLiteral("link");
            case Kind::Picture: break;
        }
        return QStringLiteral("picture");
    }

    /** @brief The kind written as @p key; nothing for anything else. */
    inline std::optional<Kind> kindFromKey(const QString& key) {
        if (key == QLatin1String("picture")) return Kind::Picture;
        if (key == QLatin1String("video"))   return Kind::Video;
        if (key == QLatin1String("audio"))   return Kind::Audio;
        if (key == QLatin1String("link"))    return Kind::Link;
        return std::nullopt;
    }

    /** @brief How many files an item of @p kind carries, at least and at most: a picture one; a video or sound itself and an optional poster or cover; a link its preview's picture, if any. */
    inline std::pair<int, int> fileCount(Kind kind) {
        switch (kind) {
            case Kind::Video:
            case Kind::Audio: return { 1, 2 };
            case Kind::Link:  return { 0, 1 };
            case Kind::Picture: break;
        }
        return { 1, 1 };
    }

    /** @brief An item's words, as the content seals them. */
    struct MediaText {
        QString title;
        QString body;   ///< Message markup: the item's tokens.

        QJsonObject toJson() const { return QJsonObject{ {"title", title}, {"body", body} }; }

        /** @brief Read leniently: an item shows what it can of words that do not fit. */
        static MediaText fromJson(const QJsonObject& o) {
            MediaText t;
            t.title = o["title"].toString().left(kMaxTitleChars);
            t.body = o["body"].toString();
            return t;
        }
    };
}
